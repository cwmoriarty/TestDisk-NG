/*

    File: bcachefs.h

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
#ifndef _BCACHEFS_H
#define _BCACHEFS_H
#ifdef __cplusplus
extern "C" {
#endif

#define BCACHEFS_SUPER_OFFSET 4096U
#define BCACHEFS_SUPER_SIZE   4096U

int check_bcachefs(disk_t *disk, partition_t *partition);
int test_bcachefs(const unsigned char *sb);
int recover_bcachefs(const disk_t *disk, const unsigned char *sb, partition_t *partition);

#ifdef __cplusplus
} /* closing brace for extern "C" */
#endif
#endif
