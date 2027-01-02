/*
 * ext4_builtin.h - Built-in read-only ext2/ext3/ext4 directory & file browser
 *                  for TestDisk-NG when external libext2fs is not linked.
 *
 * Copyright (C) 2027 Christopher W Moriarty <oss@cwmoriarty.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef _EXT4_BUILTIN_H
#define _EXT4_BUILTIN_H
#ifdef __cplusplus
extern "C" {
#endif

#include "types.h"
#include "common.h"
#include "dir_common.h"

dir_partition_t dir_partition_ext4_builtin_init(disk_t *disk_car,
                                                const partition_t *partition,
                                                dir_data_t *dir_data,
                                                const int verbose);

#ifdef __cplusplus
}
#endif
#endif
