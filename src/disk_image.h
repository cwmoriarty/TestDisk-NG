/*
 * disk_image.h - Safe read-only bad-sector disk imager with GNU ddrescue mapfiles.
 *
 * Copyright (C) 2027 Christopher W Moriarty <oss@cwmoriarty.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef _TESTDISK_DISK_IMAGE_H
#define _TESTDISK_DISK_IMAGE_H

#ifdef __cplusplus
extern "C" {
#endif

int testdisk_image_disk(const char *src_path,
                        const char *dst_path,
                        const char *mapfile_path,
                        unsigned int forced_sector_size,
                        int allow_same_device,
                        int json_output,
                        int progress_json,
                        int verbose);

#ifdef __cplusplus
}
#endif

#endif /* _TESTDISK_DISK_IMAGE_H */
