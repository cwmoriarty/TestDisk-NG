/*

    File: json_out.h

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
#ifndef _JSON_OUT_H
#define _JSON_OUT_H

#include <stdio.h>
#include "common.h"

#ifdef __cplusplus
extern "C" {
#endif

void json_write_escaped_str(FILE *out, const char *s);
void json_testdisk_set_enabled(int enabled);
int json_testdisk_is_enabled(void);
void json_print_search_results(FILE *out, const disk_t *disk,
                               const list_part_t *initial_parts,
                               const list_part_t *recovered_parts);
int json_print_disk_list(FILE *out, const char *tool_name, list_disk_t *list_disk,
                         const int testdisk_mode, const int safe, const int verbose);
int td_run_doctor(const char *tool_name, int json_output, const char *output_dir);

#ifdef __cplusplus
}
#endif
#endif
