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
#include <errno.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif
#if !defined(__MINGW32__) && !defined(DJGPP)
#include <sys/statvfs.h>
#include <sys/stat.h>
#endif
#if defined(TARGET_LINUX) || defined(__linux__)
#include <dirent.h>
#endif
#include "types.h"
#include "common.h"
#include "misc.h"
#include "fnctdsk.h"
#include "hdaccess.h"
#include "hdcache.h"
#include "partauto.h"
#include "json_out.h"
#include "guardrails.h"

void json_write_escaped_str(FILE *out, const char *s)
{
  const unsigned char *p;
  if(s == NULL)
  {
    fputs("null", out);
    return;
  }
  fputc('"', out);
  p = (const unsigned char *)s;
  while(*p != '\0')
  {
    const unsigned char c = *p;
    if(c < 0x80u)
    {
      switch(c)
      {
        case '"':   fputs("\\\"", out); break;
        case '\\':  fputs("\\\\", out); break;
        case '\b':  fputs("\\b", out); break;
        case '\f':  fputs("\\f", out); break;
        case '\n':  fputs("\\n", out); break;
        case '\r':  fputs("\\r", out); break;
        case '\t':  fputs("\\t", out); break;
        case 0x7Fu: fputs("\\u007f", out); break;
        default:
          if(c < 0x20u)
            fprintf(out, "\\u%04x", (unsigned int)c);
          else
            fputc((int)c, out);
          break;
      }
      p++;
    }
    else if((c & 0xE0u) == 0xC0u && c >= 0xC2u && (p[1] & 0xC0u) == 0x80u)
    {
      fputc((int)p[0], out);
      fputc((int)p[1], out);
      p += 2;
    }
    else if((c & 0xF0u) == 0xE0u && (p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u &&
            !(c == 0xE0u && p[1] < 0xA0u) && !(c == 0xEDu && p[1] >= 0xA0u))
    {
      if(c == 0xE2u && p[1] == 0x80u && (p[2] == 0xA8u || p[2] == 0xA9u))
        fputs(p[2] == 0xA8u ? "\\u2028" : "\\u2029", out);
      else
      {
        fputc((int)p[0], out);
        fputc((int)p[1], out);
        fputc((int)p[2], out);
      }
      p += 3;
    }
    else if((c & 0xF8u) == 0xF0u && c <= 0xF4u &&
            (p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u && (p[3] & 0xC0u) == 0x80u &&
            !(c == 0xF0u && p[1] < 0x90u) && !(c == 0xF4u && p[1] >= 0x90u))
    {
      fputc((int)p[0], out);
      fputc((int)p[1], out);
      fputc((int)p[2], out);
      fputc((int)p[3], out);
      p += 4;
    }
    else
    {
      fputs("\\ufffd", out);
      p++;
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
    td_media_diag_t enc_diag;
    char unlock_cmd[320];

    memset(&enc_diag, 0, sizeof(enc_diag));
    unlock_cmd[0] = '\0';
    if(disk != NULL)
    {
      td_probe_encryption((disk_t *)disk, part, &enc_diag);
      if(enc_diag.enc_type != TD_ENC_NONE)
        td_format_unlock_command(enc_diag.enc_type, disk, part, unlock_cmd, sizeof(unlock_cmd));
    }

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
    fprintf(out, ",\n%s    \"encrypted\": %s,\n", indent, enc_diag.enc_type != TD_ENC_NONE ? "true" : "false");
    fprintf(out, "%s    \"encryption_type\": ", indent);
    json_write_escaped_str(out, td_enc_type_name(enc_diag.enc_type));
    fprintf(out, ",\n%s    \"unlock_command\": ", indent);
    json_write_escaped_str(out, unlock_cmd[0] != '\0' ? unlock_cmd : NULL);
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
    {
      const int trim_likely = td_disk_trim_likely(disk, NULL);
      td_media_diag_t d_enc;
      char d_unlock[320];
      memset(&d_enc, 0, sizeof(d_enc));
      d_unlock[0] = '\0';
      td_probe_encryption(disk, NULL, &d_enc);
      if(d_enc.enc_type != TD_ENC_NONE)
        td_format_unlock_command(d_enc.enc_type, disk, NULL, d_unlock, sizeof(d_unlock));
      fprintf(out, ",\n      \"is_ssd\": %s", (disk->is_ssd || trim_likely) ? "true" : "false");
      fprintf(out, ",\n      \"trim_likely\": %s", trim_likely ? "true" : "false");
      fprintf(out, ",\n      \"encrypted\": %s", d_enc.enc_type != TD_ENC_NONE ? "true" : "false");
      fputs(",\n      \"encryption_type\": ", out);
      json_write_escaped_str(out, td_enc_type_name(d_enc.enc_type));
      fputs(",\n      \"unlock_command\": ", out);
      json_write_escaped_str(out, d_unlock[0] != '\0' ? d_unlock : NULL);
    }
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

int td_run_doctor(const char *tool_name, int json_output, const char *output_dir)
{
  const char *os_str = get_os();
  const int is_photorec = (tool_name != NULL && strncmp(tool_name, "photorec", 8) == 0);
  long ncpu = 1;
  int is_root = 0;
  int raw_ok = 0;
  int raw_warn = 0;
  const char *raw_status = "unknown";
  const char *raw_hint = "";
  int cwd_writable = 0;
  int have_free_bytes = 0;
  uint64_t cwd_free_bytes = 0;
  char check_dir[1024] = ".";
  int warnings = 0;
  int hard_fail = 0;

#ifdef _SC_NPROCESSORS_ONLN
  ncpu = sysconf(_SC_NPROCESSORS_ONLN);
  if(ncpu < 1)
    ncpu = 1;
#endif
#if defined(HAVE_GETEUID) && !defined(__CYGWIN__) && !defined(__MINGW32__) && !defined(DJGPP)
  is_root = (geteuid() == 0) ? 1 : 0;
#endif
  if(output_dir != NULL && output_dir[0] != '\0')
  {
    struct stat st;
    snprintf(check_dir, sizeof(check_dir), "%s", output_dir);
#if !defined(__MINGW32__) && !defined(DJGPP)
    /* Walk up to existing parent if output_dir hasn't been created yet */
    while(stat(check_dir, &st) != 0)
    {
      char *sl = strrchr(check_dir, '/');
      if(sl == NULL)
      {
        snprintf(check_dir, sizeof(check_dir), ".");
        break;
      }
      if(sl == check_dir)
      {
        check_dir[1] = '\0';
        break;
      }
      *sl = '\0';
    }
#endif
  }
  else
  {
#ifdef HAVE_UNISTD_H
    if(getcwd(check_dir, sizeof(check_dir)) == NULL)
      snprintf(check_dir, sizeof(check_dir), ".");
#endif
  }
#ifdef HAVE_UNISTD_H
  cwd_writable = (access(check_dir, W_OK) == 0) ? 1 : 0;
#else
  cwd_writable = 1;
#endif
  have_free_bytes = td_get_dest_free_bytes(check_dir, &cwd_free_bytes, NULL, 0);

#if defined(__APPLE__)
  {
    int fd = open("/dev/rdisk0", O_RDONLY);
    if(fd >= 0)
    {
      close(fd);
      raw_ok = 1;
      raw_status = "pass";
      raw_hint = "Raw block devices (/dev/rdisk*) are readable (Full Disk Access granted).";
    }
    else if(errno == EBUSY)
    {
      int bfd = open("/dev/disk0", O_RDONLY);
      if(bfd >= 0)
      {
        close(bfd);
        raw_ok = 1;
        raw_status = "pass";
        raw_hint = "Disk access granted (/dev/rdisk0 busy while boot volume is mounted; unmount external disks with 'diskutil unmountDisk /dev/diskN' before writing).";
      }
      else
      {
        raw_status = "info";
        raw_hint = "Boot disk /dev/rdisk0 is busy while mounted; unmount external disks with 'diskutil unmountDisk /dev/diskN' before recovery.";
      }
    }
    else if(errno == EPERM)
    {
      raw_status = "warn";
      raw_warn = 1;
      raw_hint = is_root
        ? "macOS TCC denied /dev/rdisk0 (EPERM) even as root. Grant Full Disk Access to your Terminal app in System Settings -> Privacy & Security -> Full Disk Access, then quit (Cmd+Q) and reopen Terminal."
        : "macOS denied /dev/rdisk0 (EPERM). Grant Full Disk Access to your Terminal app in System Settings -> Privacy & Security -> Full Disk Access, quit/reopen Terminal, and verify with 'sudo testdisk-ng --doctor'.";
    }
    else if(errno == EACCES)
    {
      raw_status = "warn";
      raw_warn = is_root ? 1 : 0; /* Don't double-count with !is_root */
      raw_hint = is_root
        ? "Permission denied on /dev/rdisk0 (EACCES) even as root."
        : "Permission denied on /dev/rdisk0 (EACCES). Run 'sudo testdisk-ng --doctor' to verify root + Full Disk Access (disk images work without sudo).";
    }
    else
    {
      raw_status = "info";
      raw_hint = "Could not probe /dev/rdisk0; disk image files can still be scanned directly.";
    }
  }
#elif defined(TARGET_LINUX) || defined(__linux__)
  {
    int probed = 0;
    int saw_denied = 0;
    DIR *bd = opendir("/sys/block");
    if(bd != NULL)
    {
      struct dirent *de;
      while((de = readdir(bd)) != NULL)
      {
        char devpath[300];
        int fd;
        if(de->d_name[0] == '.' ||
           strncmp(de->d_name, "loop", 4) == 0 ||
           strncmp(de->d_name, "ram", 3) == 0 ||
           strncmp(de->d_name, "zram", 4) == 0)
          continue;
        snprintf(devpath, sizeof(devpath), "/dev/%s", de->d_name);
        fd = open(devpath, O_RDONLY);
        if(fd >= 0)
        {
          close(fd);
          raw_ok = 1;
          probed = 1;
          raw_status = "pass";
          raw_hint = "Physical block devices (/dev/*) are readable.";
          break;
        }
        if(errno == EACCES || errno == EPERM)
          saw_denied = 1;
      }
      closedir(bd);
    }
    if(!probed && saw_denied)
    {
      probed = 1;
      raw_status = "warn";
      raw_warn = is_root ? 1 : 0;
      raw_hint = is_root
        ? "Block device access denied even as root (check container capabilities / device cgroup)."
        : "Raw block device access denied. Run with sudo or add your user to the 'disk' group (disk images work without sudo).";
    }
    if(!probed)
    {
      raw_status = "info";
      raw_ok = 0;
      raw_hint = "No physical block devices exposed in /sys/block (container or VM without attached disks; disk image files still work).";
    }
  }
#else
  raw_ok = is_root;
  raw_status = is_root ? "pass" : "info";
  raw_hint = is_root ? "Elevated privileges detected." : "Run with administrator privileges for physical disks.";
#endif

#if defined(HAVE_LIBJPEG) && defined(HAVE_JPEGLIB_H)
  const int jpeg_ok = 1;
#else
  const int jpeg_ok = 0;
#endif
  const int ext2fs_ok = 1;
  const int ntfs_ok = 1;
#if defined(HAVE_LIBEWF)
  const int ewf_ok = 1;
#else
  const int ewf_ok = 0;
#endif
  if(!is_root)
    warnings++;
  if(raw_warn)
    warnings++;
  if(!cwd_writable)
  {
    warnings++;
    hard_fail = 1;
  }
  if(have_free_bytes && cwd_free_bytes < (1024ULL * 1024ULL * 1024ULL))
    warnings++;
  if(is_photorec && !jpeg_ok)
    warnings++;

  if(json_output)
  {
    fputs("{\n  \"tool\": ", stdout);
    json_write_escaped_str(stdout, tool_name);
    fputs(",\n  \"command\": \"doctor\",\n  \"version\": ", stdout);
    json_write_escaped_str(stdout, VERSION);
    fputs(",\n  \"os\": ", stdout);
    json_write_escaped_str(stdout, os_str);
    fprintf(stdout, ",\n  \"cpus\": %ld,\n  \"is_root\": %s,\n  \"raw_disk_access\": %s,\n  \"raw_disk_status\": ",
            ncpu, is_root ? "true" : "false", raw_ok ? "true" : "false");
    json_write_escaped_str(stdout, raw_status);
    fputs(",\n  \"raw_disk_hint\": ", stdout);
    json_write_escaped_str(stdout, raw_hint);
    fputs(",\n  \"cwd\": ", stdout);
    json_write_escaped_str(stdout, check_dir);
    fprintf(stdout, ",\n  \"cwd_writable\": %s,\n  \"cwd_free_bytes\": %llu,\n  \"jpeg_validation\": %s,\n  \"ext2fs_browse\": %s,\n  \"ntfs_browse\": %s,\n  \"ewf_support\": %s,\n  \"warnings\": %d,\n  \"ok\": %s\n}\n",
            cwd_writable ? "true" : "false",
            (unsigned long long)cwd_free_bytes,
            jpeg_ok ? "true" : "false",
            ext2fs_ok ? "true" : "false",
            ntfs_ok ? "true" : "false",
            ewf_ok ? "true" : "false",
            warnings,
            hard_fail ? "false" : "true");
    fflush(stdout);
    return hard_fail ? 1 : 0;
  }

  printf("\n%s %s -- System Diagnostics\n", tool_name, VERSION);
  printf("------------------------------------------------------------\n");
  printf("[PASS] Platform        : %s (%ld CPU core%s)\n", os_str, ncpu, ncpu == 1 ? "" : "s");
  if(is_root)
    printf("[PASS] Privileges      : Running as root (physical disks enabled)\n");
  else
    printf("[WARN] Privileges      : Non-root user (disk images work; use sudo for physical drives)\n");

  if(strcmp(raw_status, "pass") == 0)
    printf("[PASS] Raw Disk Access : %s\n", raw_hint);
  else if(strcmp(raw_status, "warn") == 0)
    printf("[WARN] Raw Disk Access : %s\n", raw_hint);
  else
    printf("[INFO] Raw Disk Access : %s\n", raw_hint);

  if(cwd_writable)
    printf("[PASS] Output Dir      : %s (writable)\n", check_dir);
  else if(is_photorec)
    printf("[FAIL] Output Dir      : %s is NOT writable (choose another folder with -o / /d)\n", check_dir);
  else
    printf("[FAIL] Output Dir      : %s is NOT writable (cd to a writable folder for logs/snapshots)\n", check_dir);

  if(have_free_bytes)
  {
    const double gib = (double)cwd_free_bytes / (1024.0 * 1024.0 * 1024.0);
    if(gib >= 1.0)
      printf("[PASS] Free Space      : %.2f GiB available in output directory\n", gib);
    else
      printf("[WARN] Free Space      : %.1f MiB available (< 1 GiB; save recovered files to a larger drive)\n",
             (double)cwd_free_bytes / (1024.0 * 1024.0));
  }
  if(is_photorec)
  {
#if defined(HAVE_LIBJPEG) && defined(HAVE_JPEGLIB_H)
    printf("[PASS] JPEG Validation : libjpeg active (strict MCU decode validation)\n");
#else
    printf("[WARN] JPEG Validation : libjpeg not linked (header-only JPEG check)\n");
#endif
    printf("[PASS] Safety Defaults : Read-only carving; same-device and free-space guards active\n");
  }
  else
  {
    printf("[INFO] FS Browsing     : Built-in FAT/exFAT/APFS/HFS+/Btrfs/ZFS/XFS/F2FS/UFS/UDF/ISO; ext2/3/4=%s, NTFS=%s, E01=%s\n",
           ext2fs_ok ? "yes" : "no", ntfs_ok ? "yes" : "no", ewf_ok ? "yes" : "no");
    printf("[PASS] Safety Defaults : Read-only scan; same-device copy guard and --snapshot / --undo active\n");
  }
  printf("[INFO] SSD / Encrypted : Unmount or image SSDs promptly (TRIM); unlock FileVault/BitLocker/LUKS read-only first\n");
  printf("------------------------------------------------------------\n");
  if(hard_fail)
    printf("Diagnostic check failed: output directory is not writable.\n");
  else if(warnings == 0)
    printf("All checks passed. Ready for disk and image recovery.\n");
  else
    printf("%d warning%s noted above (disk image files still work without root).\n",
           warnings, warnings == 1 ? "" : "s");
  return hard_fail ? 1 : 0;
}
