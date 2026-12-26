/*

    File: json_out.c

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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "types.h"
#include "common.h"
#include "fnctdsk.h"
#include "hdaccess.h"
#include "hdcache.h"
#include "partauto.h"
#include "json_out.h"

void json_write_escaped_str(FILE *out, const char *s)
{
  const unsigned char *p;
  if(s == NULL)
  {
    fputs("null", out);
    return;
  }
  fputc('"', out);
  for(p = (const unsigned char *)s; *p != '\0'; p++)
  {
    switch(*p)
    {
      case '"':  fputs("\\\"", out); break;
      case '\\': fputs("\\\\", out); break;
      case '\b': fputs("\\b", out); break;
      case '\f': fputs("\\f", out); break;
      case '\n': fputs("\\n", out); break;
      case '\r': fputs("\\r", out); break;
      case '\t': fputs("\\t", out); break;
      default:
        if(*p < 0x20)
          fprintf(out, "\\u%04x", (unsigned int)*p);
        else
          fputc((int)*p, out);
        break;
    }
  }
  fputc('"', out);
}

static int g_json_testdisk_enabled = 0;

void json_testdisk_set_enabled(int enabled)
{
  g_json_testdisk_enabled = (enabled != 0) ? 1 : 0;
}

int json_testdisk_is_enabled(void)
{
  return g_json_testdisk_enabled;
}

static const char *json_part_status_str(const status_type_t st)
{
  switch(st)
  {
    case STATUS_PRIM:      return "primary";
    case STATUS_PRIM_BOOT: return "primary_boot";
    case STATUS_LOG:       return "logical";
    case STATUS_EXT:       return "extended";
    case STATUS_EXT_IN_EXT:return "extended_in_extended";
    case STATUS_DELETED:   return "deleted";
    default:               return "unknown";
  }
}

static void json_write_partition_array(FILE *out, const disk_t *disk,
                                       const list_part_t *list_part,
                                       const char *indent)
{
  const list_part_t *element_part;
  const unsigned int ss = (disk != NULL && disk->sector_size > 0) ? disk->sector_size : DEFAULT_SECTOR_SIZE;
  int part_idx = 0;

  fputc('[', out);
  for(element_part = list_part; element_part != NULL; element_part = element_part->next)
  {
    const partition_t *part = element_part->part;
    const uint64_t start_sec = part->part_offset / ss;
    const uint64_t sectors = part->part_size / ss;
    const uint64_t end_sec = (sectors > 0) ? (start_sec + sectors - 1ULL) : start_sec;
    const char *tname = (part->arch != NULL && part->arch->get_partition_typename != NULL)
                        ? part->arch->get_partition_typename(part) : NULL;

    if(part_idx++ > 0)
      fputc(',', out);
    fprintf(out, "\n%s  {\n", indent);
    fprintf(out, "%s    \"order\": %u,\n", indent, part->order);
    fprintf(out, "%s    \"offset_bytes\": %llu,\n", indent, (unsigned long long)part->part_offset);
    fprintf(out, "%s    \"size_bytes\": %llu,\n", indent, (unsigned long long)part->part_size);
    fprintf(out, "%s    \"start_sector\": %llu,\n", indent, (unsigned long long)start_sec);
    fprintf(out, "%s    \"end_sector\": %llu,\n", indent, (unsigned long long)end_sec);
    fprintf(out, "%s    \"sectors\": %llu,\n", indent, (unsigned long long)sectors);
    fprintf(out, "%s    \"status\": ", indent);
    json_write_escaped_str(out, json_part_status_str(part->status));
    fprintf(out, ",\n%s    \"type_name\": ", indent);
    json_write_escaped_str(out, tname);
    fprintf(out, ",\n%s    \"name\": ", indent);
    json_write_escaped_str(out, part->partname[0] != '\0' ? part->partname : NULL);
    fprintf(out, ",\n%s    \"fsname\": ", indent);
    json_write_escaped_str(out, part->fsname[0] != '\0' ? part->fsname : NULL);
    fprintf(out, ",\n%s    \"info\": ", indent);
    json_write_escaped_str(out, part->info[0] != '\0' ? part->info : NULL);
    fprintf(out, "\n%s  }", indent);
  }
  if(part_idx > 0)
    fprintf(out, "\n%s", indent);
  fputc(']', out);
}

void json_print_search_results(FILE *out, const disk_t *disk,
                               const list_part_t *initial_parts,
                               const list_part_t *recovered_parts)
{
  fputs("{\n  \"tool\": \"testdisk-ng\",\n  \"version\": ", out);
  json_write_escaped_str(out, VERSION);
  fputs(",\n  \"device\": ", out);
  json_write_escaped_str(out, disk != NULL ? disk->device : NULL);
  fprintf(out, ",\n  \"disk_size\": %llu,\n  \"sector_size\": %u,\n  \"partition_table\": ",
          (unsigned long long)(disk != NULL ? disk->disk_size : 0ULL),
          disk != NULL ? disk->sector_size : DEFAULT_SECTOR_SIZE);
  json_write_escaped_str(out, (disk != NULL && disk->arch != NULL) ? disk->arch->part_name : NULL);
  fputs(",\n  \"initial_partitions\": ", out);
  json_write_partition_array(out, disk, initial_parts, "  ");
  fputs(",\n  \"recovered_partitions\": ", out);
  json_write_partition_array(out, disk, recovered_parts, "  ");
  fputs("\n}\n", out);
  fflush(out);
}

int json_print_disk_list(FILE *out, const char *tool_name, list_disk_t *list_disk,
                         const int testdisk_mode, const int safe, const int verbose)
{
  list_disk_t *element_disk;
  int disk_idx = 0;

  if(list_disk == NULL)
    list_disk = hd_parse(list_disk, verbose, testdisk_mode);

  if(list_disk != NULL)
  {
    for(element_disk = list_disk; element_disk != NULL; element_disk = element_disk->next)
      element_disk->disk = new_diskcache(element_disk->disk, testdisk_mode);
    if(safe == 0)
      hd_update_all_geometry(list_disk, verbose);
  }

  fputs("{\n  \"tool\": ", out);
  json_write_escaped_str(out, tool_name ? tool_name : "testdisk-ng");
  fputs(",\n  \"version\": ", out);
  json_write_escaped_str(out, VERSION);
  fputs(",\n  \"disks\": [", out);

  for(element_disk = list_disk; element_disk != NULL; element_disk = element_disk->next)
  {
    disk_t *disk = element_disk->disk;
    list_part_t *list_part = NULL;

    autodetect_arch(disk, NULL);
    if(disk->arch != NULL && disk->arch->read_part != NULL)
      list_part = disk->arch->read_part(disk, verbose, 0);

    if(disk_idx++ > 0)
      fputc(',', out);
    fputs("\n    {\n", out);
    fputs("      \"device\": ", out);
    json_write_escaped_str(out, disk->device);
    fputs(",\n      \"description\": ", out);
    json_write_escaped_str(out, disk->description ? disk->description(disk) : NULL);
    fputs(",\n      \"model\": ", out);
    json_write_escaped_str(out, disk->model);
    fputs(",\n      \"serial\": ", out);
    json_write_escaped_str(out, disk->serial_no);
    fputs(",\n      \"firmware\": ", out);
    json_write_escaped_str(out, disk->fw_rev);
    fputs(",\n      \"bus_type\": ", out);
    json_write_escaped_str(out, disk->bus_type);
    fputs(",\n      \"medium_type\": ", out);
    json_write_escaped_str(out, disk->medium_type);
    fprintf(out, ",\n      \"is_ssd\": %s", disk->is_ssd ? "true" : "false");
    fprintf(out, ",\n      \"is_usb_adapter\": %s", disk->is_usb_adapter ? "true" : "false");
    fprintf(out, ",\n      \"disk_size\": %llu", (unsigned long long)disk->disk_size);
    fprintf(out, ",\n      \"disk_real_size\": %llu", (unsigned long long)disk->disk_real_size);
    fprintf(out, ",\n      \"sector_size\": %u", disk->sector_size);
    fprintf(out, ",\n      \"geometry\": {\"cylinders\": %lu, \"heads\": %u, \"sectors\": %u}",
            (unsigned long)disk->geom.cylinders, disk->geom.heads_per_cylinder, disk->geom.sectors_per_head);
    fputs(",\n      \"partition_table\": ", out);
    json_write_escaped_str(out, (disk->arch != NULL) ? disk->arch->part_name : NULL);
    fputs(",\n      \"partitions\": ", out);
    json_write_partition_array(out, disk, list_part, "      ");
    fputs("\n    }", out);
    part_free_list(list_part);
  }

  if(disk_idx > 0)
    fputs("\n  ", out);
  fputs("]\n}\n", out);
  fflush(out);
  delete_list_disk(list_disk);
  return 0;
}
