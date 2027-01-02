/*
 * ext4_builtin.c - Built-in read-only ext2/ext3/ext4 directory & file browser.
 *
 * Supports:
 *   - ext2/ext3 classic indirect block maps (direct, single, double, triple)
 *   - ext4 extent trees (depth 0..5, 48-bit physical blocks, uninitialized extents)
 *   - 64-bit block group descriptors (EXT4_FEATURE_INCOMPAT_64BIT)
 *   - Fast inline symlinks and regular/directory/symlink metadata
 *   - Deleted directory entry discovery in rec_len slack space (FLAG_LIST_DELETED)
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
#include <ctype.h>

#include "types.h"
#include "common.h"
#include "ext2_common.h"
#include "list.h"
#include "list_sort.h"
#include "dir.h"
#include "ext4_builtin.h"
#include "setdate.h"
#include "log.h"

#define EXT4_ROOT_INO            2U
#define EXT4_EXTENTS_FL          0x00080000U
#define EXT4_EXT_MAGIC           0xF30AU
#define EXT4_MAX_EXTENT_DEPTH    5U
#define EXT4_MAX_DIR_ENTRIES     65536U
#define EXT4_MAX_DIR_BYTES       (64ULL * 1024ULL * 1024ULL)

typedef struct {
  disk_t *disk;
  const partition_t *partition;
  uint32_t block_size;
  uint32_t first_data_block;
  uint32_t inodes_count;
  uint32_t inodes_per_group;
  uint32_t blocks_per_group;
  uint32_t inode_size;
  uint32_t desc_size;
  uint32_t feature_incompat;
  uint64_t blocks_count;
  uint64_t group_count;
  uint64_t gdt_offset;
} ext4_fs_t;

typedef struct {
  uint16_t mode;
  uint32_t uid;
  uint32_t gid;
  uint64_t size;
  uint32_t atime;
  uint32_t ctime;
  uint32_t mtime;
  uint32_t dtime;
  uint32_t flags;
  uint32_t blocks_lo;
  uint8_t  i_block[60];
} ext4_inode_t;

static int ext4_read_bytes(const ext4_fs_t *fs, uint64_t rel_off, void *buf, size_t len)
{
  if(fs == NULL || fs->disk == NULL || fs->partition == NULL || buf == NULL)
    return -1;
  if(len == 0)
    return 0;
  if(rel_off > fs->partition->part_size || (uint64_t)len > fs->partition->part_size - rel_off)
    return -1;
  if(fs->partition->part_offset > UINT64_MAX - rel_off)
    return -1;
  return (fs->disk->pread(fs->disk, buf, (unsigned int)len, fs->partition->part_offset + rel_off) == (int)len) ? 0 : -1;
}

static int ext4_read_block(const ext4_fs_t *fs, uint64_t block_nr, void *buf)
{
  uint64_t off;
  if(block_nr == 0 || block_nr >= fs->blocks_count)
    return -1;
  if(block_nr > UINT64_MAX / (uint64_t)fs->block_size)
    return -1;
  off = block_nr * (uint64_t)fs->block_size;
  return ext4_read_bytes(fs, off, buf, fs->block_size);
}

static int ext4_read_inode(const ext4_fs_t *fs, uint32_t ino, ext4_inode_t *out)
{
  uint64_t group, index, desc_off, itable_blk, ino_off;
  uint8_t desc[64];
  uint8_t raw[256];
  size_t to_read;
  uint32_t size_lo, size_hi;

  if(ino == 0 || ino > fs->inodes_count || fs->inodes_per_group == 0)
    return -1;
  group = (uint64_t)(ino - 1U) / (uint64_t)fs->inodes_per_group;
  index = (uint64_t)(ino - 1U) % (uint64_t)fs->inodes_per_group;
  if(group >= fs->group_count)
    return -1;
  if(group > UINT64_MAX / (uint64_t)fs->desc_size)
    return -1;
  desc_off = fs->gdt_offset + group * (uint64_t)fs->desc_size;
  memset(desc, 0, sizeof(desc));
  if(ext4_read_bytes(fs, desc_off, desc, (fs->desc_size <= 64U) ? fs->desc_size : 64U) != 0)
    return -1;
  itable_blk = (uint64_t)td_read_le32(desc + 8);
  if((fs->feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) && fs->desc_size >= 64U)
    itable_blk |= ((uint64_t)td_read_le32(desc + 40) << 32);
  if(itable_blk == 0 || itable_blk >= fs->blocks_count)
    return -1;
  if(itable_blk > UINT64_MAX / (uint64_t)fs->block_size)
    return -1;
  if(index > UINT64_MAX / (uint64_t)fs->inode_size)
    return -1;
  ino_off = itable_blk * (uint64_t)fs->block_size + index * (uint64_t)fs->inode_size;
  to_read = (fs->inode_size < sizeof(raw)) ? fs->inode_size : sizeof(raw);
  if(to_read < 128U)
    return -1;
  memset(raw, 0, sizeof(raw));
  if(ext4_read_bytes(fs, ino_off, raw, to_read) != 0)
    return -1;

  memset(out, 0, sizeof(*out));
  out->mode = td_read_le16(raw + 0);
  out->uid = (uint32_t)td_read_le16(raw + 2) | ((uint32_t)td_read_le16(raw + 120) << 16);
  size_lo = td_read_le32(raw + 4);
  out->atime = td_read_le32(raw + 8);
  out->ctime = td_read_le32(raw + 12);
  out->mtime = td_read_le32(raw + 16);
  out->dtime = td_read_le32(raw + 20);
  out->gid = (uint32_t)td_read_le16(raw + 24) | ((uint32_t)td_read_le16(raw + 122) << 16);
  out->blocks_lo = td_read_le32(raw + 28);
  out->flags = td_read_le32(raw + 32);
  memcpy(out->i_block, raw + 40, 60U);
  size_hi = td_read_le32(raw + 108);
  if(LINUX_S_ISREG(out->mode))
    out->size = (uint64_t)size_lo | ((uint64_t)size_hi << 32);
  else
    out->size = (uint64_t)size_lo;
  return 0;
}

/* Map logical file block -> physical block (0 = sparse/uninitialized hole). */
static int ext4_extent_lookup(const ext4_fs_t *fs, const uint8_t *node_buf, size_t node_len,
                              uint32_t lblock, unsigned int depth_guard, uint64_t *out_pblock)
{
  uint16_t magic, entries, depth;
  uint16_t i;

  *out_pblock = 0;
  if(node_len < 12U || depth_guard > EXT4_MAX_EXTENT_DEPTH)
    return -1;
  magic = td_read_le16(node_buf + 0);
  entries = td_read_le16(node_buf + 2);
  depth = td_read_le16(node_buf + 6);
  if(magic != EXT4_EXT_MAGIC || depth > EXT4_MAX_EXTENT_DEPTH)
    return -1;
  if(12U + (size_t)entries * 12U > node_len)
    entries = (uint16_t)((node_len - 12U) / 12U);
  if(entries == 0)
    return 0;

  if(depth == 0)
  {
    for(i = 0; i < entries; i++)
    {
      const uint8_t *e = node_buf + 12U + (size_t)i * 12U;
      const uint32_t ee_block = td_read_le32(e + 0);
      uint16_t ee_len_raw = td_read_le16(e + 4);
      const int uninit = (ee_len_raw > 32768U);
      const uint32_t ee_len = uninit ? (uint32_t)(ee_len_raw - 32768U) : (uint32_t)ee_len_raw;
      const uint64_t ee_start = (uint64_t)td_read_le32(e + 8) | ((uint64_t)td_read_le16(e + 6) << 32);
      if(lblock < ee_block)
        return 0; /* sparse hole */
      if(ee_len > 0 && lblock - ee_block < ee_len)
      {
        *out_pblock = uninit ? 0ULL : (ee_start + (uint64_t)(lblock - ee_block));
        return 0;
      }
    }
    return 0;
  }
  else
  {
    uint64_t child_blk = 0;
    int found = 0;
    uint8_t *child_buf;
    int rc;

    for(i = 0; i < entries; i++)
    {
      const uint8_t *idx = node_buf + 12U + (size_t)i * 12U;
      const uint32_t ei_block = td_read_le32(idx + 0);
      if(lblock < ei_block)
        break;
      child_blk = (uint64_t)td_read_le32(idx + 4) | ((uint64_t)td_read_le16(idx + 8) << 32);
      found = 1;
    }
    if(!found || child_blk == 0)
      return 0;
    child_buf = (uint8_t *)malloc(fs->block_size);
    if(child_buf == NULL)
      return -1;
    if(ext4_read_block(fs, child_blk, child_buf) != 0)
    {
      free(child_buf);
      return -1;
    }
    rc = ext4_extent_lookup(fs, child_buf, fs->block_size, lblock, depth_guard + 1U, out_pblock);
    free(child_buf);
    return rc;
  }
}

static int ext4_indirect_lookup(const ext4_fs_t *fs, const ext4_inode_t *ino,
                                uint32_t lblock, uint64_t *out_pblock)
{
  const uint32_t ptrs = fs->block_size / 4U;
  uint8_t *ibuf;
  uint32_t blk;

  *out_pblock = 0;
  if(ptrs == 0)
    return -1;
  if(lblock < 12U)
  {
    *out_pblock = td_read_le32(ino->i_block + (size_t)lblock * 4U);
    return 0;
  }
  lblock -= 12U;
  ibuf = (uint8_t *)malloc(fs->block_size);
  if(ibuf == NULL)
    return -1;

  /* Single indirect */
  if(lblock < ptrs)
  {
    blk = td_read_le32(ino->i_block + 12U * 4U);
    if(blk == 0) { free(ibuf); return 0; }
    if(ext4_read_block(fs, blk, ibuf) != 0) { free(ibuf); return -1; }
    *out_pblock = td_read_le32(ibuf + (size_t)lblock * 4U);
    free(ibuf);
    return 0;
  }
  lblock -= ptrs;

  /* Double indirect */
  if((uint64_t)lblock < (uint64_t)ptrs * (uint64_t)ptrs)
  {
    blk = td_read_le32(ino->i_block + 13U * 4U);
    if(blk == 0) { free(ibuf); return 0; }
    if(ext4_read_block(fs, blk, ibuf) != 0) { free(ibuf); return -1; }
    blk = td_read_le32(ibuf + (size_t)(lblock / ptrs) * 4U);
    if(blk == 0) { free(ibuf); return 0; }
    if(ext4_read_block(fs, blk, ibuf) != 0) { free(ibuf); return -1; }
    *out_pblock = td_read_le32(ibuf + (size_t)(lblock % ptrs) * 4U);
    free(ibuf);
    return 0;
  }
  lblock -= (uint32_t)((uint64_t)ptrs * (uint64_t)ptrs);

  /* Triple indirect */
  {
    const uint64_t ptrs2 = (uint64_t)ptrs * (uint64_t)ptrs;
    if((uint64_t)lblock < ptrs2 * (uint64_t)ptrs)
    {
      blk = td_read_le32(ino->i_block + 14U * 4U);
      if(blk == 0) { free(ibuf); return 0; }
      if(ext4_read_block(fs, blk, ibuf) != 0) { free(ibuf); return -1; }
      blk = td_read_le32(ibuf + (size_t)((uint64_t)lblock / ptrs2) * 4U);
      if(blk == 0) { free(ibuf); return 0; }
      if(ext4_read_block(fs, blk, ibuf) != 0) { free(ibuf); return -1; }
      blk = td_read_le32(ibuf + (size_t)(((uint64_t)lblock % ptrs2) / (uint64_t)ptrs) * 4U);
      if(blk == 0) { free(ibuf); return 0; }
      if(ext4_read_block(fs, blk, ibuf) != 0) { free(ibuf); return -1; }
      *out_pblock = td_read_le32(ibuf + (size_t)((uint64_t)lblock % (uint64_t)ptrs) * 4U);
      free(ibuf);
      return 0;
    }
  }
  free(ibuf);
  return 0;
}

static int ext4_bmap(const ext4_fs_t *fs, const ext4_inode_t *ino, uint32_t lblock, uint64_t *out_pblock)
{
  if(ino->flags & EXT4_EXTENTS_FL)
    return ext4_extent_lookup(fs, ino->i_block, sizeof(ino->i_block), lblock, 0, out_pblock);
  return ext4_indirect_lookup(fs, ino, lblock, out_pblock);
}

static int ext4_name_is_plausible(const uint8_t *name, size_t len)
{
  size_t i;
  if(len == 0 || len > 255U)
    return 0;
  for(i = 0; i < len; i++)
  {
    if(name[i] == 0 || name[i] == '/')
      return 0;
    if(name[i] < 0x20U)
      return 0;
  }
  return 1;
}

static void ext4_add_dirent(const ext4_fs_t *fs, file_info_t *dir_list,
                            uint32_t ino_nr, const char *name, size_t name_len,
                            unsigned int status, unsigned int *entry_count)
{
  ext4_inode_t ino;
  file_info_t *f;

  if(*entry_count >= EXT4_MAX_DIR_ENTRIES)
    return;
  if(ext4_read_inode(fs, ino_nr, &ino) != 0)
    return;
  if(status == FILE_STATUS_DELETED && ino.mode == 0)
    return;
  f = (file_info_t *)MALLOC(sizeof(*f));
  memset(f, 0, sizeof(*f));
  f->name = (char *)MALLOC(name_len + 1U);
  memcpy(f->name, name, name_len);
  f->name[name_len] = '\0';
  f->st_ino = ino_nr;
  f->st_mode = ino.mode;
  f->st_uid = ino.uid;
  f->st_gid = ino.gid;
  f->st_size = ino.size;
  f->td_atime = (time_t)ino.atime;
  f->td_ctime = (time_t)ino.ctime;
  f->td_mtime = (time_t)ino.mtime;
  f->status = status;
  td_list_add_tail(&f->list, &dir_list->list);
  (*entry_count)++;
}

static int ext4_builtin_dir(disk_t *disk_car, const partition_t *partition,
                            dir_data_t *dir_data, const unsigned long int cluster,
                            file_info_t *dir_list)
{
  const ext4_fs_t *fs = (const ext4_fs_t *)dir_data->private_dir_data;
  ext4_inode_t dir_ino;
  uint64_t dir_size, num_blocks, b;
  uint8_t *blk_buf;
  unsigned int entry_count = 0;
  const int show_deleted = (dir_data->param & FLAG_LIST_DELETED) != 0;

  (void)disk_car;
  (void)partition;
  if(fs == NULL)
    return -1;
  if(ext4_read_inode(fs, (uint32_t)cluster, &dir_ino) != 0)
    return -1;
  if(!LINUX_S_ISDIR(dir_ino.mode))
    return -1;

  dir_size = dir_ino.size;
  if(dir_size > EXT4_MAX_DIR_BYTES)
    dir_size = EXT4_MAX_DIR_BYTES;
  num_blocks = (dir_size + fs->block_size - 1U) / fs->block_size;
  blk_buf = (uint8_t *)malloc(fs->block_size);
  if(blk_buf == NULL)
    return -1;

  for(b = 0; b < num_blocks && entry_count < EXT4_MAX_DIR_ENTRIES; b++)
  {
    uint64_t pblk = 0;
    size_t off = 0;
    if(ext4_bmap(fs, &dir_ino, (uint32_t)b, &pblk) != 0 || pblk == 0)
      continue;
    if(ext4_read_block(fs, pblk, blk_buf) != 0)
      continue;

    while(off + 8U <= fs->block_size && entry_count < EXT4_MAX_DIR_ENTRIES)
    {
      const uint32_t ino_nr = td_read_le32(blk_buf + off);
      const uint16_t rec_len = td_read_le16(blk_buf + off + 4);
      const uint8_t name_len = blk_buf[off + 6];
      const uint8_t ftype = blk_buf[off + 7];
      size_t actual_len;

      if(rec_len < 8U || (rec_len & 3U) != 0U || off + rec_len > fs->block_size)
        break;
      /* Checksum tail entry (file_type == 0xDE, ino == 0, rec_len == 12) */
      if(ino_nr == 0 && ftype == 0xDEU && rec_len == 12U)
        break;

      if(ino_nr != 0 && name_len > 0 && 8U + name_len <= rec_len)
      {
        ext4_add_dirent(fs, dir_list, ino_nr, (const char *)(blk_buf + off + 8U),
                        name_len, 0, &entry_count);
        actual_len = (size_t)((8U + name_len + 3U) & ~3U);
      }
      else
      {
        actual_len = 8U;
      }

      /* Recover deleted entries left in slack space of rec_len */
      if(show_deleted && rec_len > actual_len + 8U)
      {
        size_t slack = off + actual_len;
        const size_t end = off + rec_len;
        while(slack + 8U <= end && entry_count < EXT4_MAX_DIR_ENTRIES)
        {
          const uint32_t dino = td_read_le32(blk_buf + slack);
          const uint16_t drec = td_read_le16(blk_buf + slack + 4);
          const uint8_t dnlen = blk_buf[slack + 6];
          if(drec < 8U || (drec & 3U) != 0U || slack + drec > end)
            break;
          if(dino != 0 && dino <= fs->inodes_count && dnlen > 0 &&
             8U + dnlen <= drec && ext4_name_is_plausible(blk_buf + slack + 8U, dnlen))
          {
            ext4_add_dirent(fs, dir_list, dino, (const char *)(blk_buf + slack + 8U),
                            dnlen, FILE_STATUS_DELETED, &entry_count);
          }
          slack += drec;
        }
      }
      off += rec_len;
    }
  }

  free(blk_buf);
  td_list_sort(&dir_list->list, filesort);
  return 0;
}

static copy_file_t ext4_builtin_copy(disk_t *disk_car, const partition_t *partition,
                                     dir_data_t *dir_data, const file_info_t *file)
{
  const ext4_fs_t *fs = (const ext4_fs_t *)dir_data->private_dir_data;
  ext4_inode_t ino;
  char *new_file = NULL;
  FILE *f_out;
  uint8_t *blk_buf;
  uint64_t remaining;
  uint32_t lblock = 0;
  copy_file_t err = CP_OK;

  (void)disk_car;
  (void)partition;
  if(fs == NULL || file == NULL)
    return CP_READ_FAILED;
  if(ext4_read_inode(fs, (uint32_t)file->st_ino, &ino) != 0)
    return CP_READ_FAILED;
  if(LINUX_S_ISDIR(ino.mode))
    return CP_OK;

  f_out = fopen_local(&new_file, dir_data->local_dir, dir_data->current_directory);
  if(f_out == NULL)
  {
    free(new_file);
    return CP_CREATE_FAILED;
  }

  /* Fast inline symlink */
  if(LINUX_S_ISLNK(ino.mode) && ino.size <= 60ULL && ino.blocks_lo == 0)
  {
    if(ino.size > 0 && fwrite(ino.i_block, 1, (size_t)ino.size, f_out) != (size_t)ino.size)
      err = CP_NOSPACE;
    if(fclose(f_out) != 0 && err == CP_OK)
      err = CP_NOSPACE;
    if(err != CP_OK)
      unlink(new_file);
    else
      set_date(new_file, file->td_atime, file->td_mtime);
    free(new_file);
    return err;
  }

  blk_buf = (uint8_t *)malloc(fs->block_size);
  if(blk_buf == NULL)
  {
    fclose(f_out);
    unlink(new_file);
    free(new_file);
    return CP_READ_FAILED;
  }

  remaining = ino.size;
  while(remaining > 0)
  {
    const size_t chunk = (remaining < fs->block_size) ? (size_t)remaining : (size_t)fs->block_size;
    uint64_t pblk = 0;
    if(ext4_bmap(fs, &ino, lblock, &pblk) != 0)
    {
      err = CP_READ_FAILED;
      break;
    }
    if(pblk == 0)
      memset(blk_buf, 0, chunk);
    else if(ext4_read_block(fs, pblk, blk_buf) != 0)
    {
      err = CP_READ_FAILED;
      break;
    }
    if(fwrite(blk_buf, 1, chunk, f_out) != chunk)
    {
      err = CP_NOSPACE;
      break;
    }
    remaining -= chunk;
    lblock++;
  }

  free(blk_buf);
  if(fclose(f_out) != 0 && err == CP_OK)
    err = CP_NOSPACE;
  if(err != CP_OK)
  {
    unlink(new_file);
  }
  else
  {
    set_date(new_file, file->td_atime, file->td_mtime);
    (void)set_mode(new_file, file->st_mode);
  }
  free(new_file);
  return err;
}

static void ext4_builtin_close(dir_data_t *dir_data)
{
  free(dir_data->private_dir_data);
  dir_data->private_dir_data = NULL;
}

dir_partition_t dir_partition_ext4_builtin_init(disk_t *disk_car,
                                                const partition_t *partition,
                                                dir_data_t *dir_data,
                                                const int verbose)
{
  uint8_t sb[1024];
  uint16_t magic;
  uint32_t log_bsize, block_size, first_data_block, inodes_count;
  uint32_t inodes_per_group, blocks_per_group, rev_level, inode_size;
  uint32_t feature_incompat, desc_size;
  uint64_t blocks_count, group_count;
  ext4_fs_t *fs;
  ext4_inode_t root_ino;

  if(disk_car == NULL || partition == NULL || dir_data == NULL)
    return DIR_PART_EIO;
  if(partition->part_size < 2048ULL)
    return DIR_PART_EIO;
  if(disk_car->pread(disk_car, sb, sizeof(sb), partition->part_offset + 1024ULL) != (int)sizeof(sb))
    return DIR_PART_EIO;

  magic = td_read_le16(sb + 0x38);
  if(magic != EXT2_SUPER_MAGIC)
    return DIR_PART_EIO;

  log_bsize = td_read_le32(sb + 0x18);
  if(log_bsize > 6U)
    return DIR_PART_EIO;
  block_size = 1024U << log_bsize;
  inodes_count = td_read_le32(sb + 0x00);
  blocks_count = td_read_le32(sb + 0x04);
  first_data_block = td_read_le32(sb + 0x14);
  blocks_per_group = td_read_le32(sb + 0x20);
  inodes_per_group = td_read_le32(sb + 0x28);
  rev_level = td_read_le32(sb + 0x4C);
  feature_incompat = (rev_level >= 1U) ? td_read_le32(sb + 0x60) : 0U;
  if(feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT)
    blocks_count |= ((uint64_t)td_read_le32(sb + 0x150) << 32);
  inode_size = (rev_level >= 1U) ? td_read_le16(sb + 0x58) : 128U;
  if(inode_size < 128U || inode_size > block_size || (inode_size & (inode_size - 1U)) != 0U)
    return DIR_PART_EIO;
  if(inodes_count < EXT4_ROOT_INO || inodes_per_group == 0 || blocks_per_group == 0 || blocks_count == 0)
    return DIR_PART_EIO;
  if(first_data_block >= blocks_count)
    return DIR_PART_EIO;

  desc_size = 32U;
  if(feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT)
  {
    const uint16_t raw_ds = td_read_le16(sb + 0xFE);
    if(raw_ds >= 64U && raw_ds <= 1024U && (raw_ds & (raw_ds - 1U)) == 0U)
      desc_size = raw_ds;
    else
      desc_size = 64U;
  }

  group_count = ((blocks_count - first_data_block) + blocks_per_group - 1ULL) / blocks_per_group;
  if(group_count == 0 || group_count > 1048576ULL)
    return DIR_PART_EIO;

  fs = (ext4_fs_t *)MALLOC(sizeof(*fs));
  memset(fs, 0, sizeof(*fs));
  fs->disk = disk_car;
  fs->partition = partition;
  fs->block_size = block_size;
  fs->first_data_block = first_data_block;
  fs->inodes_count = inodes_count;
  fs->inodes_per_group = inodes_per_group;
  fs->blocks_per_group = blocks_per_group;
  fs->inode_size = inode_size;
  fs->desc_size = desc_size;
  fs->feature_incompat = feature_incompat;
  fs->blocks_count = blocks_count;
  fs->group_count = group_count;
  fs->gdt_offset = (block_size == 1024U) ? 2048ULL : (uint64_t)block_size;

  /* Verify root inode (2) is readable and is a directory */
  if(ext4_read_inode(fs, EXT4_ROOT_INO, &root_ino) != 0 || !LINUX_S_ISDIR(root_ino.mode))
  {
    free(fs);
    return DIR_PART_EIO;
  }

  strncpy(dir_data->current_directory, "/", sizeof(dir_data->current_directory) - 1U);
  dir_data->current_directory[sizeof(dir_data->current_directory) - 1U] = '\0';
  dir_data->current_inode = EXT4_ROOT_INO;
  dir_data->param = FLAG_LIST_DELETED;
  dir_data->verbose = verbose;
  dir_data->capabilities = CAPA_LIST_DELETED;
  dir_data->get_dir = &ext4_builtin_dir;
  dir_data->copy_file = &ext4_builtin_copy;
  dir_data->close = &ext4_builtin_close;
  dir_data->local_dir = NULL;
  dir_data->private_dir_data = fs;
  return DIR_PART_OK;
}
