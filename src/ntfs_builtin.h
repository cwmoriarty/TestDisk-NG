/*
 * ntfs_builtin.h - Built-in read-only NTFS directory & file browser
 *                  for TestDisk-NG when external libntfs/libntfs-3g is absent.
 *
 * Copyright (C) 2027 Christopher W Moriarty <oss@cwmoriarty.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef _NTFS_BUILTIN_H
#define _NTFS_BUILTIN_H
#ifdef __cplusplus
extern "C" {
#endif

#include "types.h"
#include "common.h"
#include "dir_common.h"

dir_partition_t dir_partition_ntfs_builtin_init(disk_t *disk_car,
                                                const partition_t *partition,
                                                dir_data_t *dir_data,
                                                const int verbose,
                                                const int expert);

#ifdef __cplusplus
}
#endif
#endif
