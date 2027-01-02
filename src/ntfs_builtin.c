/*
 * ntfs_builtin.c - Built-in read-only NTFS directory & file browser.
 *
 * Supports:
 *   - Multi-sector USA fixups on FILE (MFT) and INDX records
 *   - Fragmented $MFT via Record 0 $DATA runlist + $ATTRIBUTE_LIST (0x20)
 *   - Directory listing via $INDEX_ROOT (0x90) + $INDEX_ALLOCATION (0xA0)
 *   - Resident, non-resident, sparse, and LZNT1-compressed $DATA (0x80) copy
 *   - UTF-16LE (including surrogate pairs) to UTF-8 filenames
 *   - Win32/POSIX namespace preference over DOS 8.3 aliases
 *   - Deleted MFT entry recovery matching parent directory (FLAG_LIST_DELETED)
 *
 * Copyright (C) 2027 Christopher W Moriarty <oss@cwmoriarty.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <stdio.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#include "types.h"
#include "common.h"
#include "ntfs_struct.h"
#include "list.h"
#include "list_sort.h"
#include "dir.h"
#include "ntfs_builtin.h"
#include "setdate.h"
#include "log.h"

#define NTFS_FILE_MFT            0ULL
#define NTFS_FILE_ROOT           5ULL
#define NTFS_FIRST_USER_MFT      16ULL

#define NTFS_AT_STD_INFO         0x10U
#define NTFS_AT_ATTR_LIST        0x20U
#define NTFS_AT_FILE_NAME        0x30U
#define NTFS_AT_DATA             0x80U
#define NTFS_AT_INDEX_ROOT       0x90U
#define NTFS_AT_INDEX_ALLOC      0xA0U
#define NTFS_AT_BITMAP           0xB0U
#define NTFS_AT_END              0xFFFFFFFFU

#define NTFS_MFT_IN_USE          0x0001U
#define NTFS_MFT_IS_DIR          0x0002U

#define NTFS_ATTR_COMPRESSED     0x0001U
#define NTFS_ATTR_ENCRYPTED      0x4000U
#define NTFS_ATTR_SPARSE         0x8000U

#define NTFS_IE_SUBNODE          0x0001U
#define NTFS_IE_LAST             0x0002U

#define NTFS_MAX_RUNS            65536U
#define NTFS_MAX_DIR_ENTRIES     65536U
#define NTFS_MAX_DEL_SCAN        65536ULL

typedef struct {
  uint64_t vcn;
  uint64_t len;    /* clusters */
  int64_t  lcn;    /* -1 for sparse hole */
} ntfs_run_t;

typedef struct {
  ntfs_run_t *runs;
  size_t count;
  size_t cap;
} ntfs_runlist_t;

typedef struct {
  disk_t *disk;
  const partition_t *partition;
  uint32_t bytes_per_sector;
  uint32_t cluster_size;
  uint32_t mft_record_size;
  uint32_t index_block_size;
  uint64_t total_clusters;
  uint64_t mft_lcn;
  uint64_t mft_records_total;
  ntfs_runlist_t mft_runs;
} ntfs_fs_t;

static void ntfs_runlist_free(ntfs_runlist_t *rl)
{
  free(rl->runs);
  rl->runs = NULL;
  rl->count = 0;
  rl->cap = 0;
}

static int ntfs_runlist_push(ntfs_runlist_t *rl, uint64_t vcn, uint64_t len, int64_t lcn)
{
  if(rl->count >= NTFS_MAX_RUNS)
    return -1;
  if(rl->count == rl->cap)
  {
    const size_t ncap = (rl->cap == 0) ? 16U : rl->cap * 2U;
    ntfs_run_t *nr = (ntfs_run_t *)realloc(rl->runs, ncap * sizeof(*nr));
    if(nr == NULL)
      return -1;
    rl->runs = nr;
    rl->cap = ncap;
  }
  rl->runs[rl->count].vcn = vcn;
  rl->runs[rl->count].len = len;
  rl->runs[rl->count].lcn = lcn;
  rl->count++;
  return 0;
}

static int ntfs_read_bytes(const ntfs_fs_t *fs, uint64_t rel_off, void *buf, size_t len)
{
  if(len == 0)
    return 0;
  if(rel_off > fs->partition->part_size || (uint64_t)len > fs->partition->part_size - rel_off)
    return -1;
  if(fs->partition->part_offset > UINT64_MAX - rel_off)
    return -1;
  return (fs->disk->pread(fs->disk, buf, (unsigned int)len, fs->partition->part_offset + rel_off) == (int)len) ? 0 : -1;
}

static int ntfs_apply_usa(uint8_t *rec, size_t rec_size, const char magic4[4])
{
  uint16_t usa_ofs, usa_count, usn, i;
  if(rec_size < 48U || memcmp(rec, magic4, 4) != 0)
    return -1;
  usa_ofs = td_read_le16(rec + 4);
  usa_count = td_read_le16(rec + 6);
  if(usa_count < 2U || (size_t)usa_ofs + (size_t)usa_count * 2U > rec_size)
    return -1;
  if((size_t)(usa_count - 1U) * 512U > rec_size)
    return -1;
  usn = td_read_le16(rec + usa_ofs);
  for(i = 1U; i < usa_count; i++)
  {
    const size_t sec_end = (size_t)i * 512U - 2U;
    if(td_read_le16(rec + sec_end) != usn)
      return -1;
    rec[sec_end] = rec[usa_ofs + (size_t)i * 2U];
    rec[sec_end + 1U] = rec[usa_ofs + (size_t)i * 2U + 1U];
  }
  return 0;
}

static time_t ntfs_filetime_to_unix(int64_t ft)
{
  /* 100ns ticks between 1601-01-01 and 1970-01-01 */
  const uint64_t epoch_diff = 116444736000000000ULL;
  if(ft <= 0 || (uint64_t)ft < epoch_diff)
    return (time_t)0;
  return (time_t)(((uint64_t)ft - epoch_diff) / 10000000ULL);
}

static size_t ntfs_utf16le_to_utf8(const uint8_t *src, size_t nchars, char *dst, size_t dst_sz)
{
  size_t i = 0, o = 0;
  if(dst_sz == 0)
    return 0;
  while(i < nchars && o + 4U < dst_sz)
  {
    uint32_t cp = td_read_le16(src + i * 2U);
    i++;
    if(cp >= 0xD800U && cp <= 0xDBFFU && i < nchars)
    {
      const uint32_t lo = td_read_le16(src + i * 2U);
      if(lo >= 0xDC00U && lo <= 0xDFFFU)
      {
        cp = 0x10000U + (((cp - 0xD800U) << 10) | (lo - 0xDC00U));
        i++;
      }
    }
    if(cp == 0)
      break;
    if(cp == '/')
      cp = '_';
    if(cp < 0x80U)
      dst[o++] = (char)cp;
    else if(cp < 0x800U)
    {
      dst[o++] = (char)(0xC0U | (cp >> 6));
      dst[o++] = (char)(0x80U | (cp & 0x3FU));
    }
    else if(cp < 0x10000U)
    {
      dst[o++] = (char)(0xE0U | (cp >> 12));
      dst[o++] = (char)(0x80U | ((cp >> 6) & 0x3FU));
      dst[o++] = (char)(0x80U | (cp & 0x3FU));
    }
    else
    {
      dst[o++] = (char)(0xF0U | (cp >> 18));
      dst[o++] = (char)(0x80U | ((cp >> 12) & 0x3FU));
      dst[o++] = (char)(0x80U | ((cp >> 6) & 0x3FU));
      dst[o++] = (char)(0x80U | (cp & 0x3FU));
    }
  }
  dst[o] = '\0';
  return o;
}

static int ntfs_parse_runlist(const uint8_t *data, size_t max_len, uint64_t start_vcn, ntfs_runlist_t *rl)
{
  size_t pos = 0;
  uint64_t cur_vcn = start_vcn;
  int64_t cur_lcn = 0;

  while(pos < max_len)
  {
    const uint8_t hdr = data[pos++];
    const unsigned int len_sz = hdr & 0x0FU;
    const unsigned int off_sz = (hdr >> 4) & 0x0FU;
    uint64_t run_len = 0;
    uint64_t raw_off = 0;
    int64_t delta_lcn = 0;
    unsigned int k;

    if(hdr == 0)
      break;
    if(len_sz == 0 || len_sz > 8U || off_sz > 8U || pos + len_sz + off_sz > max_len)
      return -1;
    for(k = 0; k < len_sz; k++)
      run_len |= ((uint64_t)data[pos + k] << (8U * k));
    pos += len_sz;
    if(run_len == 0)
      return -1;
    if(off_sz == 0)
    {
      if(ntfs_runlist_push(rl, cur_vcn, run_len, -1) != 0)
        return -1;
    }
    else
    {
      for(k = 0; k < off_sz; k++)
        raw_off |= ((uint64_t)data[pos + k] << (8U * k));
      pos += off_sz;
      /* Sign-extend off_sz-byte signed delta */
      if(off_sz < 8U && (raw_off & (1ULL << (8U * off_sz - 1U))))
        raw_off |= (~0ULL << (8U * off_sz));
      delta_lcn = (int64_t)raw_off;
      cur_lcn += delta_lcn;
      if(cur_lcn < 0)
        return -1;
      if(ntfs_runlist_push(rl, cur_vcn, run_len, cur_lcn) != 0)
        return -1;
    }
    if(cur_vcn > UINT64_MAX - run_len)
      return -1;
    cur_vcn += run_len;
  }
  return 0;
}

/* Read bytes at logical offset from a runlist */
static int ntfs_read_runlist(const ntfs_fs_t *fs, const ntfs_runlist_t *rl,
                             uint64_t off, uint8_t *dst, size_t len)
{
  size_t done = 0;
  size_t r;

  while(done < len)
  {
    const uint64_t cur_off = off + done;
    const uint64_t vcn = cur_off / fs->cluster_size;
    const size_t in_cl = (size_t)(cur_off % fs->cluster_size);
    size_t want = len - done;
    int found = 0;

    for(r = 0; r < rl->count; r++)
    {
      if(vcn >= rl->runs[r].vcn && vcn - rl->runs[r].vcn < rl->runs[r].len)
      {
        const uint64_t cl_rem = rl->runs[r].len - (vcn - rl->runs[r].vcn);
        const uint64_t max_b = cl_rem * (uint64_t)fs->cluster_size - (uint64_t)in_cl;
        const size_t take = ((uint64_t)want < max_b) ? want : (size_t)max_b;
        if(rl->runs[r].lcn < 0)
        {
          memset(dst + done, 0, take);
        }
        else
        {
          const uint64_t phys_cl = (uint64_t)rl->runs[r].lcn + (vcn - rl->runs[r].vcn);
          if(phys_cl > UINT64_MAX / fs->cluster_size)
            return -1;
          if(ntfs_read_bytes(fs, phys_cl * fs->cluster_size + in_cl, dst + done, take) != 0)
            return -1;
        }
        done += take;
        found = 1;
        break;
      }
    }
    if(!found)
    {
      /* Beyond mapped runs: zero-fill */
      memset(dst + done, 0, len - done);
      return 0;
    }
  }
  return 0;
}

static int ntfs_read_mft_record(const ntfs_fs_t *fs, uint64_t mft_no, uint8_t *buf)
{
  const uint64_t mft_off = mft_no * (uint64_t)fs->mft_record_size;
  if(fs->mft_runs.count > 0)
  {
    if(ntfs_read_runlist(fs, &fs->mft_runs, mft_off, buf, fs->mft_record_size) != 0)
      return -1;
  }
  else
  {
    if(fs->mft_lcn > UINT64_MAX / fs->cluster_size)
      return -1;
    if(ntfs_read_bytes(fs, fs->mft_lcn * fs->cluster_size + mft_off, buf, fs->mft_record_size) != 0)
      return -1;
  }
  return ntfs_apply_usa(buf, fs->mft_record_size, "FILE");
}

static int ntfs_attr_name_eq_ascii(const uint8_t *attr, uint32_t attr_len, const char *ascii_name)
{
  const uint8_t c_name = attr[9];
  const uint16_t off_name = td_read_le16(attr + 10);
  const size_t want_len = (ascii_name != NULL) ? strlen(ascii_name) : 0;
  size_t i;

  if(c_name != want_len)
    return 0;
  if(want_len == 0)
    return 1;
  if((size_t)off_name + want_len * 2U > attr_len)
    return 0;
  for(i = 0; i < want_len; i++)
  {
    if(td_read_le16(attr + off_name + i * 2U) != (uint16_t)(unsigned char)ascii_name[i])
      return 0;
  }
  return 1;
}

typedef struct {
  int found;
  int non_resident;
  uint16_t flags;
  uint16_t comp_unit_shift;
  uint64_t data_size;
  uint64_t init_size;
  uint8_t *resident_data;
  size_t resident_len;
  ntfs_runlist_t runs;
} ntfs_stream_t;

static void ntfs_stream_free(ntfs_stream_t *st)
{
  free(st->resident_data);
  st->resident_data = NULL;
  st->resident_len = 0;
  ntfs_runlist_free(&st->runs);
}

static int ntfs_collect_attr_from_rec(const uint8_t *rec, size_t rec_size,
                                      uint32_t want_type, const char *want_name,
                                      ntfs_stream_t *st)
{
  uint16_t off = td_read_le16(rec + 20);
  uint32_t used = td_read_le32(rec + 24);
  if(used > rec_size)
    used = (uint32_t)rec_size;
  while(off + 16U <= used)
  {
    const uint32_t atype = td_read_le32(rec + off);
    const uint32_t alen = td_read_le32(rec + off + 4);
    if(atype == NTFS_AT_END || alen < 16U || off + alen > used)
      break;
    if(atype == want_type && ntfs_attr_name_eq_ascii(rec + off, alen, want_name))
    {
      const uint8_t non_res = rec[off + 8];
      const uint16_t aflags = td_read_le16(rec + off + 12);
      if(!non_res)
      {
        uint32_t vlen;
        uint16_t voff;
        if(alen < 24U)
          return -1;
        vlen = td_read_le32(rec + off + 16);
        voff = td_read_le16(rec + off + 20);
        if((uint64_t)voff + vlen > alen)
          return -1;
        if(!st->found)
        {
          st->found = 1;
          st->non_resident = 0;
          st->flags = aflags;
          st->data_size = vlen;
          st->init_size = vlen;
          st->resident_len = vlen;
          if(vlen > 0)
          {
            st->resident_data = (uint8_t *)malloc(vlen);
            if(st->resident_data == NULL)
              return -1;
            memcpy(st->resident_data, rec + off + voff, vlen);
          }
        }
      }
      else
      {
        uint64_t start_vcn;
        uint16_t runs_off;
        if(alen < 64U)
          return -1;
        start_vcn = td_read_le64(rec + off + 16);
        runs_off = td_read_le16(rec + off + 32);
        if(runs_off >= alen)
          return -1;
        if(!st->found || start_vcn == 0)
        {
          st->found = 1;
          st->non_resident = 1;
          st->flags = aflags;
          st->comp_unit_shift = td_read_le16(rec + off + 34);
          st->data_size = td_read_le64(rec + off + 48);
          st->init_size = td_read_le64(rec + off + 56);
        }
        if(ntfs_parse_runlist(rec + off + runs_off, alen - runs_off, start_vcn, &st->runs) != 0)
          return -1;
      }
    }
    off = (uint16_t)(off + alen);
  }
  return 0;
}

static int ntfs_load_stream(const ntfs_fs_t *fs, uint64_t base_mft_no, const uint8_t *base_rec,
                            uint32_t want_type, const char *want_name, ntfs_stream_t *st)
{
  ntfs_stream_t alist;
  memset(st, 0, sizeof(*st));
  if(ntfs_collect_attr_from_rec(base_rec, fs->mft_record_size, want_type, want_name, st) != 0)
  {
    ntfs_stream_free(st);
    return -1;
  }
  /* Also check $ATTRIBUTE_LIST (0x20) for extension MFT records */
  memset(&alist, 0, sizeof(alist));
  if(ntfs_collect_attr_from_rec(base_rec, fs->mft_record_size, NTFS_AT_ATTR_LIST, NULL, &alist) == 0 && alist.found)
  {
    uint8_t *al_buf = NULL;
    size_t al_len = 0;
    if(!alist.non_resident)
    {
      al_buf = alist.resident_data;
      al_len = alist.resident_len;
    }
    else if(alist.data_size > 0 && alist.data_size <= 262144ULL)
    {
      al_len = (size_t)alist.data_size;
      al_buf = (uint8_t *)malloc(al_len);
      if(al_buf != NULL && ntfs_read_runlist(fs, &alist.runs, 0, al_buf, al_len) != 0)
      {
        free(al_buf);
        al_buf = NULL;
      }
    }
    if(al_buf != NULL)
    {
      size_t pos = 0;
      uint64_t seen[64];
      size_t nseen = 0;
      uint8_t *ext_rec = (uint8_t *)malloc(fs->mft_record_size);
      while(ext_rec != NULL && pos + 26U <= al_len)
      {
        const uint32_t etype = td_read_le32(al_buf + pos);
        const uint16_t elen = td_read_le16(al_buf + pos + 4);
        const uint64_t ref = td_read_le64(al_buf + pos + 16) & 0x0000FFFFFFFFFFFFULL;
        if(elen < 26U || pos + elen > al_len)
          break;
        if(etype == want_type && ref != base_mft_no && nseen < 64U)
        {
          size_t k;
          int dup = 0;
          for(k = 0; k < nseen; k++)
            if(seen[k] == ref) { dup = 1; break; }
          if(!dup)
          {
            seen[nseen++] = ref;
            if(ntfs_read_mft_record(fs, ref, ext_rec) == 0)
              (void)ntfs_collect_attr_from_rec(ext_rec, fs->mft_record_size, want_type, want_name, st);
          }
        }
        pos += elen;
      }
      free(ext_rec);
      if(alist.non_resident)
        free(al_buf);
    }
  }
  ntfs_stream_free(&alist);
  return st->found ? 0 : -1;
}

typedef struct {
  int is_dir;
  int in_use;
  uint64_t size;
  time_t atime;
  time_t mtime;
  time_t ctime;
} ntfs_meta_t;

static int ntfs_stat_mft(const ntfs_fs_t *fs, uint64_t mft_no, ntfs_meta_t *meta)
{
  uint8_t *rec = (uint8_t *)malloc(fs->mft_record_size);
  uint16_t flags, off;
  uint32_t used;
  int have_data = 0;

  memset(meta, 0, sizeof(*meta));
  if(rec == NULL)
    return -1;
  if(ntfs_read_mft_record(fs, mft_no, rec) != 0)
  {
    free(rec);
    return -1;
  }
  flags = td_read_le16(rec + 22);
  meta->in_use = (flags & NTFS_MFT_IN_USE) != 0;
  meta->is_dir = (flags & NTFS_MFT_IS_DIR) != 0;

  off = td_read_le16(rec + 20);
  used = td_read_le32(rec + 24);
  if(used > fs->mft_record_size)
    used = fs->mft_record_size;

  while(off + 16U <= used)
  {
    const uint32_t atype = td_read_le32(rec + off);
    const uint32_t alen = td_read_le32(rec + off + 4);
    if(atype == NTFS_AT_END || alen < 16U || off + alen > used)
      break;
    if(atype == NTFS_AT_STD_INFO && rec[off + 8] == 0 && alen >= 24U)
    {
      const uint32_t vlen = td_read_le32(rec + off + 16);
      const uint16_t voff = td_read_le16(rec + off + 20);
      if(vlen >= 32U && (uint64_t)voff + 32U <= alen)
      {
        const uint8_t *si = rec + off + voff;
        meta->ctime = ntfs_filetime_to_unix((int64_t)td_read_le64(si + 0));
        meta->mtime = ntfs_filetime_to_unix((int64_t)td_read_le64(si + 8));
        meta->atime = ntfs_filetime_to_unix((int64_t)td_read_le64(si + 24));
      }
    }
    else if(atype == NTFS_AT_DATA && rec[off + 9] == 0 && !have_data)
    {
      if(rec[off + 8] == 0 && alen >= 24U)
      {
        meta->size = td_read_le32(rec + off + 16);
        have_data = 1;
      }
      else if(rec[off + 8] != 0 && alen >= 56U && td_read_le64(rec + off + 16) == 0)
      {
        meta->size = td_read_le64(rec + off + 48);
        have_data = 1;
      }
    }
    off = (uint16_t)(off + alen);
  }
  free(rec);
  return 0;
}

typedef struct {
  uint64_t mft_no;
  char name[768];
  uint8_t ns_type;
  int is_dir;
  uint64_t fn_size;
  time_t fn_atime;
  time_t fn_mtime;
  time_t fn_ctime;
  unsigned int status;
} ntfs_dir_item_t;

typedef struct {
  ntfs_dir_item_t *items;
  size_t count;
  size_t cap;
} ntfs_dir_vec_t;

static int ntfs_ns_rank(uint8_t ns)
{
  /* Prefer Win32 (1), Win32+DOS (3), POSIX (0) over DOS-only 8.3 (2) */
  if(ns == 1 || ns == 3) return 3;
  if(ns == 0) return 2;
  return 1;
}

static void ntfs_dir_vec_add(ntfs_dir_vec_t *v, const ntfs_dir_item_t *it)
{
  size_t i;
  for(i = 0; i < v->count; i++)
  {
    if(v->items[i].mft_no == it->mft_no && v->items[i].status == it->status)
    {
      if(ntfs_ns_rank(it->ns_type) > ntfs_ns_rank(v->items[i].ns_type))
        v->items[i] = *it;
      return;
    }
  }
  if(v->count >= NTFS_MAX_DIR_ENTRIES)
    return;
  if(v->count == v->cap)
  {
    const size_t ncap = (v->cap == 0) ? 32U : v->cap * 2U;
    ntfs_dir_item_t *ni = (ntfs_dir_item_t *)realloc(v->items, ncap * sizeof(*ni));
    if(ni == NULL)
      return;
    v->items = ni;
    v->cap = ncap;
  }
  v->items[v->count++] = *it;
}

static void ntfs_parse_index_entries(const uint8_t *entries, size_t max_len,
                                     uint64_t self_mft, int show_system, ntfs_dir_vec_t *vec)
{
  size_t pos = 0;
  while(pos + 16U <= max_len)
  {
    const uint64_t mref = td_read_le64(entries + pos) & 0x0000FFFFFFFFFFFFULL;
    const uint16_t ie_len = td_read_le16(entries + pos + 8);
    const uint16_t key_len = td_read_le16(entries + pos + 10);
    const uint16_t ie_flags = td_read_le16(entries + pos + 12);

    if(ie_len < 16U || pos + ie_len > max_len)
      break;
    if(ie_flags & NTFS_IE_LAST)
      break;
    if(key_len >= 66U && (size_t)16U + key_len <= ie_len)
    {
      const uint8_t *fn = entries + pos + 16U;
      const uint8_t fn_len = fn[64];
      const uint8_t fn_ns = fn[65];
      if((size_t)66U + (size_t)fn_len * 2U <= key_len && fn_len > 0)
      {
        if(mref != self_mft && (show_system || mref >= NTFS_FIRST_USER_MFT))
        {
          ntfs_dir_item_t it;
          memset(&it, 0, sizeof(it));
          it.mft_no = mref;
          it.ns_type = fn_ns;
          it.fn_ctime = ntfs_filetime_to_unix((int64_t)td_read_le64(fn + 8));
          it.fn_mtime = ntfs_filetime_to_unix((int64_t)td_read_le64(fn + 16));
          it.fn_atime = ntfs_filetime_to_unix((int64_t)td_read_le64(fn + 32));
          it.fn_size = td_read_le64(fn + 48);
          it.is_dir = (td_read_le32(fn + 56) & 0x10000000U) != 0;
          ntfs_utf16le_to_utf8(fn + 66, fn_len, it.name, sizeof(it.name));
          if(it.name[0] != '\0' && strcmp(it.name, ".") != 0 && strcmp(it.name, "..") != 0)
            ntfs_dir_vec_add(vec, &it);
        }
      }
    }
    pos += ie_len;
  }
}

static int ntfs_builtin_dir(disk_t *disk_car, const partition_t *partition,
                            dir_data_t *dir_data, const unsigned long int cluster,
                            file_info_t *dir_list)
{
  const ntfs_fs_t *fs = (const ntfs_fs_t *)dir_data->private_dir_data;
  const uint64_t dir_mft = (uint64_t)cluster;
  const int show_system = (dir_data->param & FLAG_LIST_SYSTEM) != 0;
  const int show_deleted = (dir_data->param & FLAG_LIST_DELETED) != 0;
  uint8_t *rec;
  ntfs_stream_t iroot, ialloc, ibmp;
  ntfs_dir_vec_t vec;
  uint64_t parent_mft = NTFS_FILE_ROOT;
  size_t i;

  (void)disk_car;
  (void)partition;
  if(fs == NULL)
    return -1;
  rec = (uint8_t *)malloc(fs->mft_record_size);
  if(rec == NULL)
    return -1;
  if(ntfs_read_mft_record(fs, dir_mft, rec) != 0)
  {
    free(rec);
    return -1;
  }

  /* Find parent directory from dir's own $FILE_NAME */
  {
    uint16_t off = td_read_le16(rec + 20);
    uint32_t used = td_read_le32(rec + 24);
    if(used > fs->mft_record_size) used = fs->mft_record_size;
    while(off + 16U <= used)
    {
      const uint32_t atype = td_read_le32(rec + off);
      const uint32_t alen = td_read_le32(rec + off + 4);
      if(atype == NTFS_AT_END || alen < 16U || off + alen > used) break;
      if(atype == NTFS_AT_FILE_NAME && rec[off + 8] == 0 && alen >= 24U)
      {
        const uint32_t vlen = td_read_le32(rec + off + 16);
        const uint16_t voff = td_read_le16(rec + off + 20);
        if(vlen >= 8U && (uint64_t)voff + 8U <= alen)
        {
          parent_mft = td_read_le64(rec + off + voff) & 0x0000FFFFFFFFFFFFULL;
          break;
        }
      }
      off = (uint16_t)(off + alen);
    }
  }

  memset(&vec, 0, sizeof(vec));

  /* 1. Parse $INDEX_ROOT (0x90, "$I30") */
  if(ntfs_load_stream(fs, dir_mft, rec, NTFS_AT_INDEX_ROOT, "$I30", &iroot) == 0)
  {
    if(!iroot.non_resident && iroot.resident_data != NULL && iroot.resident_len >= 32U)
    {
      const uint32_t ent_off = td_read_le32(iroot.resident_data + 16);
      const uint32_t idx_len = td_read_le32(iroot.resident_data + 20);
      if(16U + ent_off < iroot.resident_len)
      {
        size_t avail = iroot.resident_len - (16U + ent_off);
        if(idx_len > ent_off && (size_t)(idx_len - ent_off) < avail)
          avail = (size_t)(idx_len - ent_off);
        ntfs_parse_index_entries(iroot.resident_data + 16U + ent_off, avail, dir_mft, show_system, &vec);
      }
    }
    ntfs_stream_free(&iroot);
  }

  /* 2. Parse $INDEX_ALLOCATION (0xA0, "$I30") + optional $BITMAP (0xB0, "$I30") */
  if(ntfs_load_stream(fs, dir_mft, rec, NTFS_AT_INDEX_ALLOC, "$I30", &ialloc) == 0)
  {
    uint8_t *bmp_data = NULL;
    size_t bmp_len = 0;
    uint64_t nblocks = ialloc.data_size / fs->index_block_size;
    uint64_t bi;
    uint8_t *iblk;

    if(ntfs_load_stream(fs, dir_mft, rec, NTFS_AT_BITMAP, "$I30", &ibmp) == 0)
    {
      if(!ibmp.non_resident && ibmp.resident_data != NULL)
      {
        bmp_data = (uint8_t *)malloc(ibmp.resident_len);
        if(bmp_data != NULL)
        {
          memcpy(bmp_data, ibmp.resident_data, ibmp.resident_len);
          bmp_len = ibmp.resident_len;
        }
      }
      else if(ibmp.non_resident && ibmp.data_size > 0 && ibmp.data_size <= 65536ULL)
      {
        bmp_len = (size_t)ibmp.data_size;
        bmp_data = (uint8_t *)malloc(bmp_len);
        if(bmp_data != NULL && ntfs_read_runlist(fs, &ibmp.runs, 0, bmp_data, bmp_len) != 0)
        {
          free(bmp_data);
          bmp_data = NULL;
          bmp_len = 0;
        }
      }
      ntfs_stream_free(&ibmp);
    }

    if(nblocks > 16384ULL)
      nblocks = 16384ULL;
    iblk = (uint8_t *)malloc(fs->index_block_size);
    for(bi = 0; iblk != NULL && bi < nblocks && vec.count < NTFS_MAX_DIR_ENTRIES; bi++)
    {
      if(bmp_data != NULL && (bi / 8ULL) < (uint64_t)bmp_len &&
         ((bmp_data[bi / 8ULL] >> (bi % 8ULL)) & 1U) == 0U)
        continue;
      if(ntfs_read_runlist(fs, &ialloc.runs, bi * fs->index_block_size, iblk, fs->index_block_size) != 0)
        continue;
      if(ntfs_apply_usa(iblk, fs->index_block_size, "INDX") != 0)
        continue;
      if(fs->index_block_size >= 40U)
      {
        const uint32_t ent_off = td_read_le32(iblk + 24);
        const uint32_t idx_len = td_read_le32(iblk + 28);
        if(24U + ent_off < fs->index_block_size)
        {
          size_t avail = fs->index_block_size - (24U + ent_off);
          if(idx_len > ent_off && (size_t)(idx_len - ent_off) < avail)
            avail = (size_t)(idx_len - ent_off);
          ntfs_parse_index_entries(iblk + 24U + ent_off, avail, dir_mft, show_system, &vec);
        }
      }
    }
    free(iblk);
    free(bmp_data);
    ntfs_stream_free(&ialloc);
  }
  free(rec);

  /* 3. Optional deleted-file scan of MFT records referencing dir_mft */
  if(show_deleted && fs->mft_records_total > NTFS_FIRST_USER_MFT)
  {
    const uint64_t max_scan = (fs->mft_records_total < NTFS_MAX_DEL_SCAN) ? fs->mft_records_total : NTFS_MAX_DEL_SCAN;
    uint8_t *mrec = (uint8_t *)malloc(fs->mft_record_size);
    uint64_t mno;
    for(mno = NTFS_FIRST_USER_MFT; mrec != NULL && mno < max_scan && vec.count < NTFS_MAX_DIR_ENTRIES; mno++)
    {
      uint16_t flags, off;
      uint32_t used;
      if(ntfs_read_mft_record(fs, mno, mrec) != 0)
        continue;
      flags = td_read_le16(mrec + 22);
      if((flags & NTFS_MFT_IN_USE) != 0)
        continue;
      off = td_read_le16(mrec + 20);
      used = td_read_le32(mrec + 24);
      if(used > fs->mft_record_size) used = fs->mft_record_size;
      while(off + 16U <= used)
      {
        const uint32_t atype = td_read_le32(mrec + off);
        const uint32_t alen = td_read_le32(mrec + off + 4);
        if(atype == NTFS_AT_END || alen < 16U || off + alen > used) break;
        if(atype == NTFS_AT_FILE_NAME && mrec[off + 8] == 0 && alen >= 24U)
        {
          const uint32_t vlen = td_read_le32(mrec + off + 16);
          const uint16_t voff = td_read_le16(mrec + off + 20);
          if(vlen >= 66U && (uint64_t)voff + vlen <= alen)
          {
            const uint8_t *fn = mrec + off + voff;
            const uint64_t pref = td_read_le64(fn + 0) & 0x0000FFFFFFFFFFFFULL;
            const uint8_t fn_len = fn[64];
            if(pref == dir_mft && fn_len > 0 && (size_t)66U + (size_t)fn_len * 2U <= vlen)
            {
              ntfs_dir_item_t it;
              memset(&it, 0, sizeof(it));
              it.mft_no = mno;
              it.ns_type = fn[65];
              it.is_dir = (flags & NTFS_MFT_IS_DIR) != 0;
              it.fn_ctime = ntfs_filetime_to_unix((int64_t)td_read_le64(fn + 8));
              it.fn_mtime = ntfs_filetime_to_unix((int64_t)td_read_le64(fn + 16));
              it.fn_atime = ntfs_filetime_to_unix((int64_t)td_read_le64(fn + 32));
              it.fn_size = td_read_le64(fn + 48);
              it.status = FILE_STATUS_DELETED;
              ntfs_utf16le_to_utf8(fn + 66, fn_len, it.name, sizeof(it.name));
              if(it.name[0] != '\0')
                ntfs_dir_vec_add(&vec, &it);
            }
          }
        }
        off = (uint16_t)(off + alen);
      }
    }
    free(mrec);
  }

  /* Emit "." and ".." */
  {
    file_info_t *dot = (file_info_t *)MALLOC(sizeof(*dot));
    memset(dot, 0, sizeof(*dot));
    dot->name = strdup(".");
    dot->st_ino = (unsigned long int)dir_mft;
    dot->st_mode = LINUX_S_IFDIR | 0555;
    td_list_add_tail(&dot->list, &dir_list->list);

    file_info_t *dotdot = (file_info_t *)MALLOC(sizeof(*dotdot));
    memset(dotdot, 0, sizeof(*dotdot));
    dotdot->name = strdup("..");
    dotdot->st_ino = (unsigned long int)parent_mft;
    dotdot->st_mode = LINUX_S_IFDIR | 0555;
    td_list_add_tail(&dotdot->list, &dir_list->list);
  }

  for(i = 0; i < vec.count; i++)
  {
    const ntfs_dir_item_t *it = &vec.items[i];
    ntfs_meta_t meta;
    file_info_t *f = (file_info_t *)MALLOC(sizeof(*f));
    memset(f, 0, sizeof(*f));
    f->name = strdup(it->name);
    f->st_ino = (unsigned long int)it->mft_no;
    f->status = it->status;
    if(ntfs_stat_mft(fs, it->mft_no, &meta) == 0)
    {
      f->st_mode = meta.is_dir ? (LINUX_S_IFDIR | 0555) : (LINUX_S_IFREG | 0444);
      f->st_size = meta.is_dir ? 0ULL : (meta.size > 0 ? meta.size : it->fn_size);
      f->td_atime = meta.atime ? meta.atime : it->fn_atime;
      f->td_mtime = meta.mtime ? meta.mtime : it->fn_mtime;
      f->td_ctime = meta.ctime ? meta.ctime : it->fn_ctime;
    }
    else
    {
      f->st_mode = it->is_dir ? (LINUX_S_IFDIR | 0555) : (LINUX_S_IFREG | 0444);
      f->st_size = it->is_dir ? 0ULL : it->fn_size;
      f->td_atime = it->fn_atime;
      f->td_mtime = it->fn_mtime;
      f->td_ctime = it->fn_ctime;
    }
    td_list_add_tail(&f->list, &dir_list->list);
  }
  free(vec.items);
  td_list_sort(&dir_list->list, filesort);
  return 0;
}

/* Decompress a single NTFS LZNT1 compression block (up to 4096B chunks) */
static int ntfs_lznt1_decompress(const uint8_t *src, size_t src_len,
                                 uint8_t *dst, size_t dst_cap, size_t *out_len)
{
  size_t sp = 0, dp = 0;
  while(sp + 2U <= src_len && dp < dst_cap)
  {
    const uint16_t hdr = td_read_le16(src + sp);
    const size_t chunk_len = (size_t)(hdr & 0x0FFFU) + 1U;
    const int is_comp = (hdr & 0x8000U) != 0;
    const size_t chunk_start_dp = dp;
    size_t cend;

    sp += 2U;
    if(hdr == 0)
      break;
    if(sp + chunk_len > src_len)
      return -1;
    cend = sp + chunk_len;

    if(!is_comp)
    {
      if(dp + chunk_len > dst_cap)
        return -1;
      memcpy(dst + dp, src + sp, chunk_len);
      dp += chunk_len;
      sp = cend;
      continue;
    }

    while(sp < cend && dp < dst_cap)
    {
      const uint8_t flags = src[sp++];
      unsigned int bit;
      for(bit = 0; bit < 8U && sp < cend && dp < dst_cap; bit++)
      {
        if(((flags >> bit) & 1U) == 0U)
        {
          dst[dp++] = src[sp++];
        }
        else
        {
          uint16_t tok;
          size_t rel_out = dp - chunk_start_dp;
          unsigned int disp_bits = 4U;
          size_t len_mask, dist, mlen, k;
          if(sp + 2U > cend)
            return -1;
          tok = td_read_le16(src + sp);
          sp += 2U;
          while((size_t)(1U << disp_bits) < rel_out && disp_bits < 12U)
            disp_bits++;
          len_mask = (1U << (16U - disp_bits)) - 1U;
          mlen = (size_t)(tok & len_mask) + 3U;
          dist = (size_t)(tok >> (16U - disp_bits)) + 1U;
          if(dist == 0 || dist > dp - chunk_start_dp)
            return -1;
          for(k = 0; k < mlen && dp < dst_cap; k++)
          {
            dst[dp] = dst[dp - dist];
            dp++;
          }
        }
      }
    }
    sp = cend;
  }
  *out_len = dp;
  return 0;
}

static copy_file_t ntfs_builtin_copy(disk_t *disk_car, const partition_t *partition,
                                     dir_data_t *dir_data, const file_info_t *file)
{
  const ntfs_fs_t *fs = (const ntfs_fs_t *)dir_data->private_dir_data;
  uint8_t *rec;
  ntfs_stream_t st;
  char *new_file = NULL;
  FILE *f_out;
  copy_file_t err = CP_OK;

  (void)disk_car;
  (void)partition;
  if(fs == NULL || file == NULL)
    return CP_READ_FAILED;
  if(LINUX_S_ISDIR(file->st_mode))
    return CP_OK;

  rec = (uint8_t *)malloc(fs->mft_record_size);
  if(rec == NULL)
    return CP_READ_FAILED;
  if(ntfs_read_mft_record(fs, (uint64_t)file->st_ino, rec) != 0)
  {
    free(rec);
    return CP_READ_FAILED;
  }
  if(ntfs_load_stream(fs, (uint64_t)file->st_ino, rec, NTFS_AT_DATA, NULL, &st) != 0)
  {
    free(rec);
    /* Empty file with no $DATA attribute is valid in NTFS */
    f_out = fopen_local(&new_file, dir_data->local_dir, dir_data->current_directory);
    if(f_out == NULL) { free(new_file); return CP_CREATE_FAILED; }
    fclose(f_out);
    set_date(new_file, file->td_atime, file->td_mtime);
    free(new_file);
    return CP_OK;
  }
  free(rec);

  f_out = fopen_local(&new_file, dir_data->local_dir, dir_data->current_directory);
  if(f_out == NULL)
  {
    ntfs_stream_free(&st);
    free(new_file);
    return CP_CREATE_FAILED;
  }

  if(!st.non_resident)
  {
    if(st.resident_len > 0 && fwrite(st.resident_data, 1, st.resident_len, f_out) != st.resident_len)
      err = CP_NOSPACE;
  }
  else if((st.flags & NTFS_ATTR_COMPRESSED) && st.comp_unit_shift > 0 && st.comp_unit_shift <= 8U)
  {
    /* LZNT1 compression unit decode */
    const uint64_t cu_clusters = 1ULL << st.comp_unit_shift;
    const size_t cu_bytes = (size_t)(cu_clusters * fs->cluster_size);
    uint8_t *raw_cu = (uint8_t *)malloc(cu_bytes);
    uint8_t *dec_cu = (uint8_t *)malloc(cu_bytes);
    uint64_t total_out = 0;
    size_t r = 0;
    if(raw_cu == NULL || dec_cu == NULL)
      err = CP_READ_FAILED;
    else
    {
      while(total_out < st.data_size && r < st.runs.count)
      {
        const uint64_t unit_vcn = (total_out / fs->cluster_size);
        const uint64_t unit_end = unit_vcn + cu_clusters;
        uint64_t data_cls = 0;
        size_t r2 = r;
        int has_sparse = 0;
        while(r2 < st.runs.count && st.runs.runs[r2].vcn < unit_end)
        {
          if(st.runs.runs[r2].lcn < 0)
            has_sparse = 1;
          else
            data_cls += (st.runs.runs[r2].vcn + st.runs.runs[r2].len > unit_end)
                        ? (unit_end - st.runs.runs[r2].vcn) : st.runs.runs[r2].len;
          r2++;
        }
        r = r2;
        if(data_cls == 0)
        {
          const size_t take = ((st.data_size - total_out) < cu_bytes) ? (size_t)(st.data_size - total_out) : cu_bytes;
          memset(dec_cu, 0, take);
          if(fwrite(dec_cu, 1, take, f_out) != take) { err = CP_NOSPACE; break; }
          total_out += take;
        }
        else if(!has_sparse && data_cls >= cu_clusters)
        {
          const size_t take = ((st.data_size - total_out) < cu_bytes) ? (size_t)(st.data_size - total_out) : cu_bytes;
          if(ntfs_read_runlist(fs, &st.runs, unit_vcn * fs->cluster_size, raw_cu, take) != 0) { err = CP_READ_FAILED; break; }
          if(fwrite(raw_cu, 1, take, f_out) != take) { err = CP_NOSPACE; break; }
          total_out += take;
        }
        else
        {
          const size_t comp_len = (size_t)(data_cls * fs->cluster_size);
          size_t dec_len = 0;
          size_t take;
          if(comp_len > cu_bytes || ntfs_read_runlist(fs, &st.runs, unit_vcn * fs->cluster_size, raw_cu, comp_len) != 0)
          {
            err = CP_READ_FAILED;
            break;
          }
          if(ntfs_lznt1_decompress(raw_cu, comp_len, dec_cu, cu_bytes, &dec_len) != 0)
          {
            err = CP_READ_FAILED;
            break;
          }
          if(dec_len < cu_bytes)
            memset(dec_cu + dec_len, 0, cu_bytes - dec_len);
          take = ((st.data_size - total_out) < cu_bytes) ? (size_t)(st.data_size - total_out) : cu_bytes;
          if(fwrite(dec_cu, 1, take, f_out) != take) { err = CP_NOSPACE; break; }
          total_out += take;
        }
      }
    }
    free(raw_cu);
    free(dec_cu);
  }
  else
  {
    const size_t buf_sz = 65536U;
    uint8_t *buf = (uint8_t *)malloc(buf_sz);
    uint64_t pos = 0;
    const uint64_t init_lim = (st.init_size > 0 && st.init_size < st.data_size) ? st.init_size : st.data_size;

    if(buf == NULL)
      err = CP_READ_FAILED;
    while(err == CP_OK && pos < st.data_size)
    {
      const size_t chunk = ((st.data_size - pos) < buf_sz) ? (size_t)(st.data_size - pos) : buf_sz;
      if(pos >= init_lim)
      {
        memset(buf, 0, chunk);
      }
      else
      {
        const size_t read_part = ((init_lim - pos) < chunk) ? (size_t)(init_lim - pos) : chunk;
        if(ntfs_read_runlist(fs, &st.runs, pos, buf, read_part) != 0)
        {
          err = CP_READ_FAILED;
          break;
        }
        if(read_part < chunk)
          memset(buf + read_part, 0, chunk - read_part);
      }
      if(fwrite(buf, 1, chunk, f_out) != chunk)
      {
        err = CP_NOSPACE;
        break;
      }
      pos += chunk;
    }
    free(buf);
  }

  ntfs_stream_free(&st);
  if(fclose(f_out) != 0 && err == CP_OK)
    err = CP_NOSPACE;
  if(err != CP_OK)
    unlink(new_file);
  else
    set_date(new_file, file->td_atime, file->td_mtime);
  free(new_file);
  return err;
}

static void ntfs_builtin_close(dir_data_t *dir_data)
{
  ntfs_fs_t *fs = (ntfs_fs_t *)dir_data->private_dir_data;
  if(fs != NULL)
  {
    ntfs_runlist_free(&fs->mft_runs);
    free(fs);
    dir_data->private_dir_data = NULL;
  }
}

dir_partition_t dir_partition_ntfs_builtin_init(disk_t *disk_car,
                                                const partition_t *partition,
                                                dir_data_t *dir_data,
                                                const int verbose,
                                                const int expert)
{
  uint8_t bs[512];
  uint16_t bps;
  uint8_t spc_raw;
  uint32_t spc, cluster_size, mft_rec_sz, idx_blk_sz;
  int8_t c_mft, c_idx;
  uint64_t sectors_nbr, mft_lcn;
  ntfs_fs_t *fs;
  uint8_t *rec0;
  ntfs_stream_t mft_st;

  if(disk_car == NULL || partition == NULL || dir_data == NULL)
    return DIR_PART_EIO;
  if(partition->part_size < 4096ULL)
    return DIR_PART_EIO;
  if(disk_car->pread(disk_car, bs, sizeof(bs), partition->part_offset) != (int)sizeof(bs))
    return DIR_PART_EIO;
  if(memcmp(bs + 3, "NTFS    ", 8) != 0)
    return DIR_PART_EIO;

  bps = td_read_le16(bs + 11);
  if(bps < 512U || bps > 4096U || (bps & (bps - 1U)) != 0U)
    return DIR_PART_EIO;
  spc_raw = bs[13];
  if(spc_raw == 0)
    return DIR_PART_EIO;
  if(spc_raw <= 128U)
  {
    if((spc_raw & (spc_raw - 1U)) != 0U)
      return DIR_PART_EIO;
    spc = spc_raw;
  }
  else
  {
    const unsigned int shift = 256U - (unsigned int)spc_raw;
    if(shift > 12U)
      return DIR_PART_EIO;
    spc = 1U << shift;
  }
  cluster_size = (uint32_t)bps * spc;
  if(cluster_size < 512U || cluster_size > 2097152U)
    return DIR_PART_EIO;

  sectors_nbr = td_read_le64(bs + 40);
  mft_lcn = td_read_le64(bs + 48);
  c_mft = (int8_t)bs[64];
  c_idx = (int8_t)bs[68];

  if(c_mft > 0)
    mft_rec_sz = (uint32_t)c_mft * cluster_size;
  else if(c_mft >= -16 && c_mft < 0)
    mft_rec_sz = 1U << (unsigned int)(-c_mft);
  else
    return DIR_PART_EIO;
  if(mft_rec_sz < 512U || mft_rec_sz > 65536U)
    return DIR_PART_EIO;

  if(c_idx > 0)
    idx_blk_sz = (uint32_t)c_idx * cluster_size;
  else if(c_idx >= -16 && c_idx < 0)
    idx_blk_sz = 1U << (unsigned int)(-c_idx);
  else
    return DIR_PART_EIO;
  if(idx_blk_sz < 512U || idx_blk_sz > 65536U)
    return DIR_PART_EIO;

  fs = (ntfs_fs_t *)MALLOC(sizeof(*fs));
  memset(fs, 0, sizeof(*fs));
  fs->disk = disk_car;
  fs->partition = partition;
  fs->bytes_per_sector = bps;
  fs->cluster_size = cluster_size;
  fs->mft_record_size = mft_rec_sz;
  fs->index_block_size = idx_blk_sz;
  fs->total_clusters = (sectors_nbr > 0) ? (sectors_nbr / spc) : (partition->part_size / cluster_size);
  fs->mft_lcn = mft_lcn;

  /* Bootstrap $MFT runlist from Record 0 */
  rec0 = (uint8_t *)malloc(mft_rec_sz);
  if(rec0 == NULL)
  {
    free(fs);
    return DIR_PART_EIO;
  }
  if(ntfs_read_mft_record(fs, NTFS_FILE_MFT, rec0) != 0)
  {
    free(rec0);
    free(fs);
    return DIR_PART_EIO;
  }
  if(ntfs_load_stream(fs, NTFS_FILE_MFT, rec0, NTFS_AT_DATA, NULL, &mft_st) == 0 && mft_st.non_resident)
  {
    fs->mft_runs = mft_st.runs;
    mft_st.runs.runs = NULL;
    mft_st.runs.count = 0;
    mft_st.runs.cap = 0;
    fs->mft_records_total = mft_st.data_size / mft_rec_sz;
    ntfs_stream_free(&mft_st);
  }
  else
  {
    ntfs_stream_free(&mft_st);
  }
  /* Verify root directory (MFT record 5) is readable */
  if(ntfs_read_mft_record(fs, NTFS_FILE_ROOT, rec0) != 0)
  {
    free(rec0);
    ntfs_runlist_free(&fs->mft_runs);
    free(fs);
    return DIR_PART_EIO;
  }
  free(rec0);

  strncpy(dir_data->current_directory, "/", sizeof(dir_data->current_directory) - 1U);
  dir_data->current_directory[sizeof(dir_data->current_directory) - 1U] = '\0';
  dir_data->current_inode = (unsigned long int)NTFS_FILE_ROOT;
  dir_data->param = FLAG_LIST_DELETED;
  if(expert != 0)
    dir_data->param |= FLAG_LIST_SYSTEM;
  dir_data->verbose = verbose;
  dir_data->capabilities = CAPA_LIST_DELETED;
  dir_data->get_dir = &ntfs_builtin_dir;
  dir_data->copy_file = &ntfs_builtin_copy;
  dir_data->close = &ntfs_builtin_close;
  dir_data->local_dir = NULL;
  dir_data->private_dir_data = fs;
  return DIR_PART_OK;
}
