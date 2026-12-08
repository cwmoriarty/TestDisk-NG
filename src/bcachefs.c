/*

    File: bcachefs.c

    Copyright (C) 2026 Christopher W Moriarty <oss@cwmoriarty.com>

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
#include "bcachefs.h"
#include "fnctdsk.h"
#include "log.h"

/* 16-byte Bcachefs superblock magic at offset +24 inside superblock (disk offset 4096) */
static const unsigned char bcachefs_magic[16] = {
  0xc6, 0x85, 0x73, 0xf6, 0x66, 0xce, 0x90, 0xa9,
  0xd9, 0x6a, 0x60, 0xcf, 0x80, 0x3d, 0xf7, 0xef
};

static uint16_t bch_le16(const unsigned char *p)
{
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t bch_le32(const unsigned char *p)
{
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t bch_le64(const unsigned char *p)
{
  return (uint64_t)bch_le32(p) | ((uint64_t)bch_le32(p + 4) << 32);
}

/* Compute member device size in bytes from members_v1 (type 1) or members_v2 (type 16) within sb[0..sb_len). */
static uint64_t bch_member_device_bytes(const unsigned char *sb, size_t sb_len)
{
  const unsigned int dev_idx = sb[122];
  const uint32_t sb_u64s = bch_le32(sb + 124);
  size_t var_end;
  size_t pos;

  if (sb_len <= 752U || sb_u64s == 0U || sb_u64s > (1024U * 1024U) / 8U)
    return 0ULL;
  var_end = 752U + (size_t)sb_u64s * 8U;
  if (var_end < 752U || var_end > sb_len)
    var_end = sb_len;

  pos = 752U;
  while (pos + 8U <= var_end)
  {
    const uint32_t fu64s = bch_le32(sb + pos);
    const uint32_t ftype = bch_le32(sb + pos + 4U);
    size_t fbytes;
    if (fu64s == 0U || fu64s > (var_end - pos) / 8U)
      break;
    fbytes = (size_t)fu64s * 8U;
    if (ftype == 1U && fbytes >= 8U + 56U) /* BCH_SB_FIELD_members_v1 */
    {
      const size_t moff = 8U + (size_t)dev_idx * 56U;
      if (moff + 56U <= fbytes)
      {
        const uint64_t nbuckets = bch_le64(sb + pos + moff + 16U);
        const uint16_t bsz_sec = bch_le16(sb + pos + moff + 26U);
        if (nbuckets > 0ULL && bsz_sec > 0U && nbuckets <= UINT64_MAX / ((uint64_t)bsz_sec * 512ULL))
          return nbuckets * (uint64_t)bsz_sec * 512ULL;
      }
    }
    else if (ftype == 16U && fbytes >= 16U) /* BCH_SB_FIELD_members_v2 */
    {
      const uint16_t mbytes = bch_le16(sb + pos + 8U);
      if (mbytes >= 28U && (size_t)dev_idx <= (fbytes - 16U) / (size_t)mbytes)
      {
        const size_t moff = 16U + (size_t)dev_idx * (size_t)mbytes;
        if (moff + (size_t)mbytes <= fbytes)
        {
          const uint64_t nbuckets = bch_le64(sb + pos + moff + 16U);
          const uint16_t bsz_sec = bch_le16(sb + pos + moff + 26U);
          if (nbuckets > 0ULL && bsz_sec > 0U && nbuckets <= UINT64_MAX / ((uint64_t)bsz_sec * 512ULL))
            return nbuckets * (uint64_t)bsz_sec * 512ULL;
        }
      }
    }
    pos += fbytes;
  }
  return 0ULL;
}

int test_bcachefs(const unsigned char *sb)
{
  uint16_t bsec;
  if (sb == NULL)
    return 1;
  if (memcmp(sb + 24, bcachefs_magic, sizeof(bcachefs_magic)) != 0)
    return 1;
  bsec = bch_le16(sb + 120);
  /* Block size in 512B sectors must be a power of 2 in 1..128 (512B..64KiB) */
  if (bsec < 1U || bsec > 128U || (bsec & (bsec - 1U)) != 0U)
    return 1;
  return 0;
}

static void set_bcachefs_info(partition_t *partition, const unsigned char *sb)
{
  const uint16_t bsec = bch_le16(sb + 120);
  partition->upart_type = UP_BCACHEFS;
  partition->blocksize = (bsec >= 1U && bsec <= 128U) ? ((uint32_t)bsec * 512U) : 4096U;
  set_part_name(partition, (const char *)(sb + 72), 32);
  snprintf(partition->info, sizeof(partition->info), "Bcachefs, blocksize=%u", partition->blocksize);
}

int check_bcachefs(disk_t *disk, partition_t *partition)
{
  unsigned char *buffer = (unsigned char *)MALLOC(BCACHEFS_SUPER_SIZE);
  if (disk->pread(disk, buffer, BCACHEFS_SUPER_SIZE, partition->part_offset + BCACHEFS_SUPER_OFFSET) != BCACHEFS_SUPER_SIZE)
  {
    free(buffer);
    return 1;
  }
  if (test_bcachefs(buffer) != 0)
  {
    free(buffer);
    return 1;
  }
  set_bcachefs_info(partition, buffer);
  free(buffer);
  return 0;
}

int recover_bcachefs(const disk_t *disk, const unsigned char *sb, partition_t *partition)
{
  uint64_t sb_off_sec;
  if (test_bcachefs(sb) != 0)
    return 1;
  if (partition == NULL)
    return 0;
  /* Rewind backup superblocks (offset > 8 sectors) to the real partition start so they are not reported as separate partitions. */
  sb_off_sec = bch_le64(sb + 104);
  if (sb_off_sec != 0ULL && sb_off_sec < 8ULL)
    return 1;
  if (sb_off_sec > 8ULL)
  {
    const uint64_t delta_sec = sb_off_sec - 8ULL;
    if (delta_sec > UINT64_MAX / 512ULL || partition->part_offset < delta_sec * 512ULL)
      return 1;
    partition->part_offset -= delta_sec * 512ULL;
    partition->sb_offset = sb_off_sec * 512ULL;
  }
  else
  {
    partition->sb_offset = BCACHEFS_SUPER_OFFSET;
  }
  partition->sborg_offset = BCACHEFS_SUPER_OFFSET;
  partition->sb_size = BCACHEFS_SUPER_SIZE;
  partition->part_type_i386 = P_LINUX;
  partition->part_type_mac = PMAC_LINUX;
  partition->part_type_sun = PSUN_LINUX;
  partition->part_type_gpt = GPT_ENT_TYPE_LINUX_DATA;
  if (partition->part_size == 0)
  {
    const uint64_t member_sz = bch_member_device_bytes(sb, BCACHEFS_SUPER_SIZE);
    if (member_sz > 0ULL && (disk == NULL || disk->disk_size <= partition->part_offset || member_sz <= disk->disk_size - partition->part_offset))
      partition->part_size = member_sz;
    else if (disk != NULL && disk->disk_size > partition->part_offset)
      partition->part_size = disk->disk_size - partition->part_offset;
  }
  set_bcachefs_info(partition, sb);
  return 0;
}
