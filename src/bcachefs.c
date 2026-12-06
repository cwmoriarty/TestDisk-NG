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

int test_bcachefs(const unsigned char *sb)
{
  uint16_t bsec;
  if (sb == NULL)
    return 1;
  if (memcmp(sb + 24, bcachefs_magic, sizeof(bcachefs_magic)) != 0)
    return 1;
  bsec = bch_le16(sb + 120);
  if (bsec < 1U || bsec > 128U)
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
  if (test_bcachefs(sb) != 0)
    return 1;
  if (partition == NULL)
    return 0;
  partition->sborg_offset = BCACHEFS_SUPER_OFFSET;
  partition->sb_size = BCACHEFS_SUPER_SIZE;
  partition->part_type_i386 = P_LINUX;
  partition->part_type_mac = PMAC_LINUX;
  partition->part_type_sun = PSUN_LINUX;
  partition->part_type_gpt = GPT_ENT_TYPE_LINUX_DATA;
  if (partition->part_size == 0 && disk != NULL && disk->disk_size > partition->part_offset)
    partition->part_size = disk->disk_size - partition->part_offset;
  set_bcachefs_info(partition, sb);
  return 0;
}
