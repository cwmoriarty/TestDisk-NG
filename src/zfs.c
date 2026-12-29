/*

    File: ZFS.c

    Copyright (C) 2009 Christophe GRENIER <grenier@cgsecurity.org>

    This software is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along
    with this program; if not, write the Free Software Foundation, Inc., 51
    Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

 */
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#include <stdio.h>
#include "types.h"
#include "common.h"
#include "zfs.h"
#include "fnctdsk.h"
#include "log.h"
#include "guid_cpy.h"

static void set_ZFS_info(const struct vdev_boot_header *sb, partition_t *partition)
{
  partition->upart_type=UP_ZFS;
  snprintf(partition->info, sizeof(partition->info), "ZFS %lu (Data size unknown)", (long unsigned)le64(sb->vb_version));
}

static uint64_t td_zfs_u64(const unsigned char *p, const int is_le)
{
  if(is_le)
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
  return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
         ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) | ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

static int check_openzfs_uberblocks(disk_t *disk, partition_t *partition)
{
  const unsigned int ring_sz = 128U * 1024U;
  unsigned char *ring;
  uint64_t avail_sz;
  uint64_t label_rings[4];
  unsigned int num_labels = 0U;
  unsigned int li;
  uint64_t best_txg = 0;
  uint64_t best_ver = 0;

  if(disk == NULL || partition == NULL)
    return 1;
  if(partition->part_offset > disk->disk_size)
    return 1;
  avail_sz = disk->disk_size - partition->part_offset;
  if(partition->part_size > 0ULL && partition->part_size < avail_sz)
    avail_sz = partition->part_size;
  /* Never read past the partition boundary into an adjacent partition */
  if(avail_sz < 0x40000ULL)
    return 1;

  /* Label 0 (+0x00000 -> ring +0x20000) and Label 1 (+0x40000 -> ring +0x60000) */
  label_rings[num_labels++] = 0x20000ULL;
  if(avail_sz >= 0x80000ULL)
    label_rings[num_labels++] = 0x60000ULL;
  /* Labels 2 & 3 at end of vdev (aligned down to 256 KiB) when partition size is known */
  if(partition->part_size >= 0x100000ULL && avail_sz >= 0x100000ULL)
  {
    const uint64_t aligned_sz = avail_sz & ~0x3FFFFULL;
    if(aligned_sz >= 0x100000ULL)
    {
      label_rings[num_labels++] = aligned_sz - 0x80000ULL + 0x20000ULL;
      label_rings[num_labels++] = aligned_sz - 0x40000ULL + 0x20000ULL;
    }
  }

  ring = (unsigned char *)MALLOC(ring_sz);
  for(li = 0U; li < num_labels; li++)
  {
    unsigned int off;
    if(label_rings[li] + (uint64_t)ring_sz > avail_sz)
      continue;
    if(disk->pread(disk, ring, ring_sz, partition->part_offset + label_rings[li]) != (ssize_t)ring_sz)
      continue;

    for(off = 0; off + 64U <= ring_sz; off += 1024U)
    {
      int is_le = -1;
      uint64_t ver;
      uint64_t txg;
      if(td_zfs_u64(ring + off, 1) == 0x00bab10cULL)
        is_le = 1;
      else if(td_zfs_u64(ring + off, 0) == 0x00bab10cULL)
        is_le = 0;
      if(is_le < 0)
        continue;
      ver = td_zfs_u64(ring + off + 8U, is_le);
      txg = td_zfs_u64(ring + off + 16U, is_le);
      if(ver >= 1ULL && ver <= 5000ULL && txg > best_txg)
      {
        best_txg = txg;
        best_ver = ver;
      }
    }
  }
  free(ring);
  if(best_txg == 0)
    return 1;

  partition->upart_type = UP_ZFS;
  partition->fsname[0] = '\0';
  snprintf(partition->info, sizeof(partition->info), "OpenZFS v%llu (txg=%llu)",
           (unsigned long long)best_ver, (unsigned long long)best_txg);
  return 0;
}

static int test_ZFS(const disk_t *disk, const struct vdev_boot_header *sb, const partition_t *partition, const int dump_ind)
{
  if(le64(sb->vb_magic)!=VDEV_BOOT_MAGIC)
    return 1;
  if(dump_ind!=0)
  {
    if(partition!=NULL && disk!=NULL)
      log_info("\nZFS magic value at %u/%u/%u\n",
          offset2cylinder(disk,partition->part_offset),
          offset2head(disk,partition->part_offset),
          offset2sector(disk,partition->part_offset));
    dump_log(sb,DEFAULT_SECTOR_SIZE);
  }
  return 0;
}

int check_ZFS(disk_t *disk,partition_t *partition)
{
  unsigned char *buffer=(unsigned char*)MALLOC(DEFAULT_SECTOR_SIZE);
  if(disk->pread(disk, buffer, DEFAULT_SECTOR_SIZE, partition->part_offset+0x2000) != DEFAULT_SECTOR_SIZE)
  {
    free(buffer);
    return 1;
  }
  if(test_ZFS(disk, (struct vdev_boot_header*)buffer, partition, 0)!=0)
  {
    free(buffer);
    return check_openzfs_uberblocks(disk, partition);
  }
  set_ZFS_info((struct vdev_boot_header*)buffer, partition);
  free(buffer);
  return 0;
}

int recover_ZFS(const disk_t *disk, const struct vdev_boot_header *sb,partition_t *partition,const int verbose, const int dump_ind)
{
  if(test_ZFS(disk, sb, partition, dump_ind)!=0)
    return 1;
  if(partition==NULL)
    return 0;
  set_ZFS_info(sb, partition);
  partition->part_type_i386=P_LINUX;
  partition->part_type_mac=PMAC_LINUX;
  partition->part_type_sun=PSUN_LINUX;
  partition->part_type_gpt=GPT_ENT_TYPE_SOLARIS_USR;
  partition->part_size=(uint64_t)le64(sb->vb_offset);
  partition->blocksize=0;
  partition->sborg_offset=0;
  partition->sb_offset=0;
  if(verbose>0)
  {
    log_info("\n");
  }
  return 0;
}

static uint32_t td_zfs_be32(const unsigned char *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t td_zfs_be64(const unsigned char *p)
{
  return ((uint64_t)td_zfs_be32(p) << 32) | (uint64_t)td_zfs_be32(p + 4);
}

static int td_zfs_is_nvlist_hdr(const unsigned char *h)
{
  return h[0] == 0x01 && (h[1] == 0x00 || h[1] == 0x01) &&
         h[2] == 0x00 && h[3] == 0x00 &&
         h[4] == 0x00 && h[5] == 0x00 && h[6] == 0x00 && h[7] == 0x00 &&
         h[8] == 0x00 && h[9] == 0x00 && h[10] == 0x00 &&
         (h[11] >= 0x01 && h[11] <= 0x03);
}

static size_t td_zfs_parse_child_asize(const unsigned char *buf, size_t len, uint64_t *out_guid, uint64_t *out_asize)
{
  size_t pos = 8U;
  if(len < 16U)
    return 0U;
  while(pos + 8U <= len)
  {
    const uint32_t enc_sz = td_zfs_be32(buf + pos);
    const uint32_t dec_sz = td_zfs_be32(buf + pos + 4U);
    uint32_t name_len, name_pad, dtype, nelem;
    size_t p;
    if(enc_sz == 0U && dec_sz == 0U)
      return pos + 8U;
    if(enc_sz < 16U || enc_sz > len - pos)
      return 0U;
    p = pos + 8U;
    if(p + 4U > pos + enc_sz)
      return 0U;
    name_len = td_zfs_be32(buf + p);
    p += 4U;
    name_pad = (name_len + 3U) & ~3U;
    if(name_pad > pos + enc_sz - p || p + name_pad + 8U > pos + enc_sz)
      return 0U;
    dtype = td_zfs_be32(buf + p + name_pad);
    nelem = td_zfs_be32(buf + p + name_pad + 4U);
    if(dtype == 8U && nelem == 1U && p + name_pad + 16U <= pos + enc_sz)
    {
      const unsigned char *name = buf + p;
      const uint64_t val = td_zfs_be64(buf + p + name_pad + 8U);
      if(name_len == 4U && memcmp(name, "guid", 4) == 0 && out_guid != NULL)
        *out_guid = val;
      else if(name_len == 5U && memcmp(name, "asize", 5) == 0 && out_asize != NULL)
        *out_asize = val;
    }
    pos += enc_sz;
  }
  return pos;
}

static void td_zfs_parse_vdev_tree(const unsigned char *buf, size_t len, uint64_t dev_guid, uint64_t *out_asize)
{
  size_t pos = 8U;
  uint64_t top_asize = 0ULL;
  uint64_t child_asize = 0ULL;
  unsigned int is_raidz = 0U;
  unsigned int nchildren = 0U;
  if(len < 16U)
    return;
  while(pos + 8U <= len)
  {
    const uint32_t enc_sz = td_zfs_be32(buf + pos);
    const uint32_t dec_sz = td_zfs_be32(buf + pos + 4U);
    uint32_t name_len, name_pad, dtype, nelem;
    size_t p, vpos;
    if(enc_sz == 0U && dec_sz == 0U)
      break;
    if(enc_sz < 16U || enc_sz > len - pos)
      break;
    p = pos + 8U;
    if(p + 4U > pos + enc_sz)
      break;
    name_len = td_zfs_be32(buf + p);
    p += 4U;
    name_pad = (name_len + 3U) & ~3U;
    if(name_pad > pos + enc_sz - p || p + name_pad + 8U > pos + enc_sz)
      break;
    dtype = td_zfs_be32(buf + p + name_pad);
    nelem = td_zfs_be32(buf + p + name_pad + 4U);
    vpos = p + name_pad + 8U;
    if(dtype == 8U && nelem == 1U && vpos + 8U <= pos + enc_sz)
    {
      if(name_len == 5U && memcmp(buf + p, "asize", 5) == 0)
        top_asize = td_zfs_be64(buf + vpos);
    }
    else if(dtype == 9U && nelem == 1U && vpos + 4U <= pos + enc_sz)
    {
      const uint32_t slen = td_zfs_be32(buf + vpos);
      if(name_len == 4U && memcmp(buf + p, "type", 4) == 0 && slen == 5U && vpos + 9U <= pos + enc_sz &&
         memcmp(buf + vpos + 4U, "raidz", 5) == 0)
        is_raidz = 1U;
    }
    else if(dtype == 20U && name_len == 8U && memcmp(buf + p, "children", 8) == 0)
    {
      size_t cpos = vpos;
      uint32_t ci;
      nchildren = nelem;
      for(ci = 0U; ci < nelem && cpos < pos + enc_sz; ci++)
      {
        uint64_t cg = 0ULL, ca = 0ULL;
        const size_t adv = td_zfs_parse_child_asize(buf + cpos, (pos + enc_sz) - cpos, &cg, &ca);
        if(adv == 0U)
          break;
        if(dev_guid != 0ULL && cg == dev_guid && ca > 0ULL)
          child_asize = ca;
        cpos += adv;
      }
    }
    pos += enc_sz;
  }
  if(child_asize > 0ULL)
    *out_asize = child_asize;
  else if(is_raidz && nchildren > 0U && top_asize > 0ULL)
    *out_asize = top_asize / (uint64_t)nchildren;
  else if(top_asize > 0ULL)
    *out_asize = top_asize;
}

static void td_zfs_parse_label_nvlist(const unsigned char *buf, size_t len, uint64_t *out_asize, char *pool_name, size_t pool_name_sz)
{
  size_t pos = 12U; /* skip 4-byte xdr encoding header + 8-byte nvlist version/flags */
  uint64_t dev_guid = 0ULL;
  const unsigned char *vtree_buf = NULL;
  size_t vtree_len = 0U;
  if(len < 20U || !td_zfs_is_nvlist_hdr(buf))
    return;
  while(pos + 8U <= len)
  {
    const uint32_t enc_sz = td_zfs_be32(buf + pos);
    const uint32_t dec_sz = td_zfs_be32(buf + pos + 4U);
    uint32_t name_len, name_pad, dtype, nelem;
    size_t p, vpos;
    if(enc_sz == 0U && dec_sz == 0U)
      break;
    if(enc_sz < 16U || enc_sz > len - pos)
      break;
    p = pos + 8U;
    if(p + 4U > pos + enc_sz)
      break;
    name_len = td_zfs_be32(buf + p);
    p += 4U;
    name_pad = (name_len + 3U) & ~3U;
    if(name_pad > pos + enc_sz - p || p + name_pad + 8U > pos + enc_sz)
      break;
    dtype = td_zfs_be32(buf + p + name_pad);
    nelem = td_zfs_be32(buf + p + name_pad + 4U);
    vpos = p + name_pad + 8U;
    if(dtype == 8U && nelem == 1U && vpos + 8U <= pos + enc_sz)
    {
      if(name_len == 4U && memcmp(buf + p, "guid", 4) == 0)
        dev_guid = td_zfs_be64(buf + vpos);
    }
    else if(dtype == 9U && nelem == 1U && vpos + 4U <= pos + enc_sz && pool_name != NULL && pool_name_sz > 1U)
    {
      if(name_len == 4U && memcmp(buf + p, "name", 4) == 0)
      {
        const uint32_t slen = td_zfs_be32(buf + vpos);
        if(slen > 0U && vpos + 4U + slen <= pos + enc_sz)
        {
          const size_t cpy = (slen < pool_name_sz - 1U) ? slen : (pool_name_sz - 1U);
          memcpy(pool_name, buf + vpos + 4U, cpy);
          pool_name[cpy] = '\0';
        }
      }
    }
    else if(dtype == 19U && nelem == 1U && name_len == 9U && memcmp(buf + p, "vdev_tree", 9) == 0)
    {
      vtree_buf = buf + vpos;
      vtree_len = (pos + enc_sz) - vpos;
    }
    pos += enc_sz;
  }
  if(vtree_buf != NULL && out_asize != NULL)
    td_zfs_parse_vdev_tree(vtree_buf, vtree_len, dev_guid, out_asize);
}

int recover_openzfs(disk_t *disk, partition_t *partition)
{
  unsigned char nv_hdr[DEFAULT_SECTOR_SIZE];
  unsigned char prev_hdr[16];
  unsigned char *nv_buf;
  const unsigned int nv_read_sz = 16U * 1024U;
  uint64_t asize = 0ULL;
  uint64_t vdev_size = 0ULL;
  char pool_name[32] = "";

  if(disk == NULL || partition == NULL)
    return 1;
  if(partition->part_offset > disk->disk_size || disk->disk_size - partition->part_offset < 0x40000ULL)
    return 1;
  /* Fast pre-filter: OpenZFS vdev L0 XDR nvlist header at +0x4000 */
  if(disk->pread(disk, nv_hdr, DEFAULT_SECTOR_SIZE, partition->part_offset + 0x4000ULL) != DEFAULT_SECTOR_SIZE)
    return 1;
  if(!td_zfs_is_nvlist_hdr(nv_hdr))
    return 1;
  /* Reject Label 1 (at L0 + 0x40000) and Label 3 (at L2 + 0x40000) so they do not overlap Label 0 */
  if(partition->part_offset >= 0x40000ULL &&
     disk->pread(disk, prev_hdr, sizeof(prev_hdr), partition->part_offset - 0x40000ULL + 0x4000ULL) == (ssize_t)sizeof(prev_hdr) &&
     td_zfs_is_nvlist_hdr(prev_hdr))
    return 1;

  /* Parse XDR nvlist to extract vdev asize and pool name */
  nv_buf = (unsigned char *)MALLOC(nv_read_sz);
  if(disk->pread(disk, nv_buf, nv_read_sz, partition->part_offset + 0x4000ULL) == (ssize_t)nv_read_sz)
    td_zfs_parse_label_nvlist(nv_buf, nv_read_sz, &asize, pool_name, sizeof(pool_name));
  free(nv_buf);

  if(asize > 0ULL && asize <= UINT64_MAX - 0x480000ULL)
  {
    const uint64_t l2_delta = asize + 0x400000ULL;
    /* Reject Label 2 when its corresponding Label 0 exists earlier on disk */
    if(partition->part_offset >= l2_delta &&
       disk->pread(disk, prev_hdr, sizeof(prev_hdr), partition->part_offset - l2_delta + 0x4000ULL) == (ssize_t)sizeof(prev_hdr) &&
       td_zfs_is_nvlist_hdr(prev_hdr))
      return 1;
    /* If Label 2's predicted vdev_size runs past EOF, this is a trailing label (L2), not L0 */
    if(asize + 0x480000ULL <= disk->disk_size - partition->part_offset)
      vdev_size = asize + 0x480000ULL;
    else if(asize + 0x400000ULL <= disk->disk_size - partition->part_offset)
      vdev_size = asize + 0x400000ULL;
    else
      return 1;
  }

  if(vdev_size > 0ULL && partition->part_size == 0ULL)
    partition->part_size = vdev_size;

  if(check_openzfs_uberblocks(disk, partition) != 0)
    return 1;
  partition->part_type_i386 = P_LINUX;
  partition->part_type_mac = PMAC_LINUX;
  partition->part_type_sun = PSUN_LINUX;
  partition->part_type_gpt = GPT_ENT_TYPE_SOLARIS_USR;
  if(pool_name[0] != '\0')
    set_part_name(partition, pool_name, (unsigned int)strlen(pool_name));
  if(partition->part_size == 0ULL && disk->disk_size > partition->part_offset)
    partition->part_size = disk->disk_size - partition->part_offset;
  partition->blocksize = 0;
  partition->sborg_offset = 0;
  partition->sb_offset = 0;
  return 0;
}
