/*
    File: rollback.c

    Safety Rollback Journal and Recovery Engine for TestDisk-NG
    Automated pre-write snapshot capture and --undo command restoration.

    Copyright (C) 1998-2024 Christophe GRENIER <grenier@cgsecurity.org>
    https://www.cgsecurity.org
    Modernization & Rollback Engine (C) November 2026 Christopher W Moriarty <oss@cwmoriarty.com>

    This software is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.
*/

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef __APPLE__
#include <sys/ioctl.h>
#include <sys/disk.h>
#endif
#ifdef __linux__
#include <sys/ioctl.h>
#include <linux/fs.h>
#endif
#if defined(__FreeBSD__) || defined(__DragonFly__)
#include <sys/ioctl.h>
#include <sys/disk.h>
#endif
#include <sys/stat.h>

#include "types.h"
#include "common.h"
#include "guardrails.h"
#include "crc.h"
#include "log.h"
#include "json_out.h"
#include "rollback.h"

static void sanitize_dev_name(const char *dev, char *out, size_t out_sz)
{
  if(out == NULL || out_sz == 0)
    return;
  if(dev == NULL || *dev == '\0')
  {
    strncpy(out, "disk", out_sz - 1);
    out[out_sz - 1] = '\0';
    return;
  }

  /* Strip leading /dev/rdisk -> disk, /dev/ -> ..., or \\.\ */
  const char *p = dev;
  if(strncmp(p, "/dev/rdisk", 10) == 0)
    p += 6;
  else if(strncmp(p, "/dev/", 5) == 0)
    p += 5;
  else if(strncmp(p, "\\\\.\\", 4) == 0)
    p += 4;

  size_t j = 0;
  for(size_t i = 0; p[i] != '\0' && j < out_sz - 1; i++)
  {
    char c = p[i];
    if((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_')
    {
      out[j++] = c;
    }
    else
    {
      out[j++] = '_';
    }
  }
  out[j] = '\0';
}

static unsigned char *rollback_alloc_aligned(size_t sz)
{
#if defined(_POSIX_VERSION) && !defined(__MINGW32__) && !defined(DJGPP)
  void *ptr = NULL;
  if(posix_memalign(&ptr, 4096U, sz) == 0)
    return (unsigned char *)ptr;
  return NULL;
#else
  return (unsigned char *)malloc(sz);
#endif
}

static void rollback_serialize_v2_hdr(unsigned char raw[TD_UNDO_V2_HDR_SIZE],
                                      const td_rollback_header_t *hdr)
{
  memset(raw, 0, TD_UNDO_V2_HDR_SIZE);
  memcpy(raw + 0, TD_UNDO_MAGIC, TD_UNDO_MAGIC_LEN);
  td_write_le64(raw + 8, hdr->timestamp);
  td_write_le64(raw + 16, hdr->disk_size);
  td_write_le32(raw + 24, hdr->sector_size);
  td_write_le32(raw + 28, hdr->num_chunks);
  memcpy(raw + 32, hdr->device, sizeof(hdr->device));
  memcpy(raw + 160, hdr->model, sizeof(hdr->model));
  memcpy(raw + 224, hdr->serial_no, sizeof(hdr->serial_no));
  memcpy(raw + 288, hdr->action_desc, sizeof(hdr->action_desc));
  td_write_le32(raw + 352, 0U);
  td_write_le32(raw + 356, get_crc32(raw, 356U, 0xFFFFFFFFU));
}

int safety_rollback_backup(disk_t *disk_car, const char *action_desc, char *out_journal_path, size_t path_max)
{
  const uint64_t snap_disk_size = (disk_car != NULL && disk_car->disk_real_size > 0)
      ? disk_car->disk_real_size
      : (disk_car != NULL ? disk_car->disk_size : 0ULL);

  if(disk_car == NULL || disk_car->pread == NULL ||
     disk_car->sector_size < 512U || disk_car->sector_size > 65536U ||
     (disk_car->sector_size & (disk_car->sector_size - 1U)) != 0U ||
     snap_disk_size < disk_car->sector_size)
  {
    log_error("[SAFETY ROLLBACK] Invalid disk structure, cannot capture snapshot.\n");
    return -1;
  }
  if(disk_car->offset != 0)
  {
    log_error("[SAFETY ROLLBACK] Refusing snapshot on offset-shifted container (offset=%llu).\n",
              (unsigned long long)disk_car->offset);
    return -1;
  }

  const unsigned int ss = disk_car->sector_size;
  const uint32_t head_bytes = TD_UNDO_HEAD_SECTORS * ss;
  const uint64_t aligned_disk_size = (snap_disk_size / ss) * ss;
  uint32_t chunk0_sz = (aligned_disk_size < head_bytes) ? (uint32_t)aligned_disk_size : head_bytes;

  unsigned char *chunk0_buf = rollback_alloc_aligned(chunk0_sz);
  if(chunk0_buf == NULL)
  {
    log_error("[SAFETY ROLLBACK] Memory allocation failed for head snapshot.\n");
    return -2;
  }

  /* Read Chunk 0: Head of disk */
  int r0 = disk_car->pread(disk_car, chunk0_buf, chunk0_sz, 0);
  if(r0 != (int)chunk0_sz)
  {
    log_error("[SAFETY ROLLBACK] Failed to read head sectors for backup (got %d / %u bytes): %s\n",
              r0, chunk0_sz, strerror(errno));
    free(chunk0_buf);
    return -3;
  }

  /* Capture tail chunk (backup GPT at end of disk) whenever disk extends past head chunk.
   * Fail closed if tail allocation or tail read fails so backup GPT cannot be silently omitted. */
  const uint32_t tail_bytes = TD_UNDO_TAIL_SECTORS * ss;
  unsigned char *chunk1_buf = NULL;
  uint64_t chunk1_offset = 0;
  uint32_t chunk1_sz = 0;
  uint32_t num_chunks = 1;

  if(aligned_disk_size > (uint64_t)chunk0_sz)
  {
    const uint64_t rem = aligned_disk_size - (uint64_t)chunk0_sz;
    chunk1_sz = (rem >= (uint64_t)tail_bytes) ? tail_bytes : (uint32_t)rem;
    chunk1_offset = aligned_disk_size - (uint64_t)chunk1_sz;
    chunk1_buf = rollback_alloc_aligned(chunk1_sz);
    if(chunk1_buf == NULL)
    {
      log_error("[SAFETY ROLLBACK] Memory allocation failed for tail snapshot (%u bytes).\n", chunk1_sz);
      free(chunk0_buf);
      return -2;
    }
    {
      int r1 = disk_car->pread(disk_car, chunk1_buf, chunk1_sz, chunk1_offset);
      if(r1 != (int)chunk1_sz)
      {
        log_error("[SAFETY ROLLBACK] Failed to read tail sectors for backup GPT snapshot (got %d / %u bytes): %s\n",
                  r1, chunk1_sz, strerror(errno));
        free(chunk1_buf);
        free(chunk0_buf);
        return -3;
      }
      num_chunks = 2;
    }
  }

  /* Generate unique filename and open without following symlinks or clobbering existing snapshots */
  char clean_dev[64];
  sanitize_dev_name(disk_car->device, clean_dev, sizeof(clean_dev));

  time_t now = time(NULL);
  struct tm tm_info;
  char time_str[32];
  if(localtime_r(&now, &tm_info) != NULL)
    strftime(time_str, sizeof(time_str), "%Y%m%d_%H%M%S", &tm_info);
  else
    snprintf(time_str, sizeof(time_str), "%llu", (unsigned long long)now);

  char filename[512];
  char tmp_filename[544];
  char dir_for_sync[512];
  const char *dirs[2];
  unsigned int dir_idx;
  int sfd = -1;
  int open_flags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_NOFOLLOW
  open_flags |= O_NOFOLLOW;
#endif
  dirs[0] = ".";
  dirs[1] = getenv("TMPDIR");
  if(dirs[1] == NULL || dirs[1][0] == '\0')
    dirs[1] = "/tmp";
  dir_for_sync[0] = '\0';
  filename[0] = '\0';
  tmp_filename[0] = '\0';
  for(dir_idx = 0; dir_idx < 2U && sfd < 0; dir_idx++)
  {
    const char *base_dir = dirs[dir_idx];
    for(unsigned int attempt = 0; attempt < 100U && sfd < 0; attempt++)
    {
      if(dir_idx == 0)
      {
        if(attempt == 0)
          snprintf(filename, sizeof(filename), "testdisk_undo_%s_%s.bin", clean_dev, time_str);
        else
          snprintf(filename, sizeof(filename), "testdisk_undo_%s_%s_%u_%u.bin",
                   clean_dev, time_str, (unsigned int)getpid(), attempt);
      }
      else
      {
        if(attempt == 0)
          snprintf(filename, sizeof(filename), "%s/testdisk_undo_%s_%s.bin", base_dir, clean_dev, time_str);
        else
          snprintf(filename, sizeof(filename), "%s/testdisk_undo_%s_%s_%u_%u.bin",
                   base_dir, clean_dev, time_str, (unsigned int)getpid(), attempt);
      }
      snprintf(tmp_filename, sizeof(tmp_filename), "%s.tmp", filename);
      sfd = open(tmp_filename, open_flags, 0600);
      if(sfd >= 0)
      {
        snprintf(dir_for_sync, sizeof(dir_for_sync), "%s", base_dir);
        break;
      }
      if(errno != EEXIST)
        break;
    }
  }
  FILE *fp = (sfd >= 0) ? fdopen(sfd, "wb") : NULL;
  if(fp == NULL && sfd >= 0)
  {
    int saved_errno = errno;
    close(sfd);
    unlink(tmp_filename);
    errno = saved_errno;
  }
  if(fp == NULL)
  {
    int saved_errno = errno;
    log_error("[SAFETY ROLLBACK] Failed to create journal file '%s': %s\n", filename, strerror(saved_errno));
    free(chunk0_buf);
    if(chunk1_buf)
      free(chunk1_buf);
    errno = saved_errno;
    return -4;
  }

  /* Build and serialize TDUNDO02 fixed-endian header */
  td_rollback_header_t hdr;
  unsigned char raw_hdr[TD_UNDO_V2_HDR_SIZE];
  memset(&hdr, 0, sizeof(hdr));
  memcpy(hdr.magic, TD_UNDO_MAGIC, TD_UNDO_MAGIC_LEN);
  hdr.timestamp = (uint64_t)now;
  hdr.disk_size = snap_disk_size;
  hdr.sector_size = ss;
  if(disk_car->device)
    strncpy(hdr.device, disk_car->device, sizeof(hdr.device) - 1);
  if(disk_car->model)
    strncpy(hdr.model, disk_car->model, sizeof(hdr.model) - 1);
  if(disk_car->serial_no)
    strncpy(hdr.serial_no, disk_car->serial_no, sizeof(hdr.serial_no) - 1);
  if(action_desc)
    strncpy(hdr.action_desc, action_desc, sizeof(hdr.action_desc) - 1);
  else
    strncpy(hdr.action_desc, "Write Partition Table", sizeof(hdr.action_desc) - 1);
  hdr.num_chunks = num_chunks;
  hdr.version = 2;
  rollback_serialize_v2_hdr(raw_hdr, &hdr);

  if(fwrite(raw_hdr, sizeof(raw_hdr), 1, fp) != 1)
  {
    log_error("[SAFETY ROLLBACK] Failed writing header to journal.\n");
    fclose(fp);
    unlink(tmp_filename);
    free(chunk0_buf);
    if(chunk1_buf) free(chunk1_buf);
    return -5;
  }

  /* Write Chunk 0 with CRC32 covering (offset_bytes || size_bytes || payload) */
  {
    unsigned char raw_ch[TD_UNDO_V2_CHUNK_SIZE];
    uint32_t crc;
    td_write_le64(raw_ch + 0, 0ULL);
    td_write_le32(raw_ch + 8, chunk0_sz);
    crc = get_crc32(raw_ch, 12U, 0xFFFFFFFFU);
    crc = get_crc32(chunk0_buf, chunk0_sz, crc);
    td_write_le32(raw_ch + 12, crc);
    if(fwrite(raw_ch, sizeof(raw_ch), 1, fp) != 1 || fwrite(chunk0_buf, chunk0_sz, 1, fp) != 1)
    {
      log_error("[SAFETY ROLLBACK] Failed writing chunk 0 data.\n");
      fclose(fp);
      unlink(tmp_filename);
      free(chunk0_buf);
      if(chunk1_buf) free(chunk1_buf);
      return -6;
    }
  }
  free(chunk0_buf);

  /* Write Chunk 1 if present */
  if(num_chunks > 1 && chunk1_buf != NULL)
  {
    unsigned char raw_ch[TD_UNDO_V2_CHUNK_SIZE];
    uint32_t crc;
    td_write_le64(raw_ch + 0, chunk1_offset);
    td_write_le32(raw_ch + 8, chunk1_sz);
    crc = get_crc32(raw_ch, 12U, 0xFFFFFFFFU);
    crc = get_crc32(chunk1_buf, chunk1_sz, crc);
    td_write_le32(raw_ch + 12, crc);
    if(fwrite(raw_ch, sizeof(raw_ch), 1, fp) != 1 || fwrite(chunk1_buf, chunk1_sz, 1, fp) != 1)
    {
      log_error("[SAFETY ROLLBACK] Failed writing chunk 1 data.\n");
      fclose(fp);
      unlink(tmp_filename);
      free(chunk1_buf);
      return -7;
    }
    free(chunk1_buf);
  }

  if(fflush(fp) != 0)
  {
    int saved_errno = errno;
    log_error("[SAFETY ROLLBACK] Failed flushing journal file '%s': %s\n", tmp_filename, strerror(saved_errno));
    fclose(fp);
    unlink(tmp_filename);
    errno = saved_errno;
    return -8;
  }
#if defined(__APPLE__) && defined(F_FULLFSYNC)
  if(fcntl(fileno(fp), F_FULLFSYNC) != 0 && fsync(fileno(fp)) != 0)
  {
    int saved_errno = errno;
    log_error("[SAFETY ROLLBACK] Failed syncing journal file '%s' to disk: %s\n", tmp_filename, strerror(saved_errno));
    fclose(fp);
    unlink(tmp_filename);
    errno = saved_errno;
    return -8;
  }
#elif defined(HAVE_FSYNC)
  if(fsync(fileno(fp)) != 0)
  {
    int saved_errno = errno;
    log_error("[SAFETY ROLLBACK] Failed syncing journal file '%s' to disk: %s\n", tmp_filename, strerror(saved_errno));
    fclose(fp);
    unlink(tmp_filename);
    errno = saved_errno;
    return -8;
  }
#endif
  if(fclose(fp) != 0)
  {
    int saved_errno = errno;
    log_error("[SAFETY ROLLBACK] Failed closing journal file '%s': %s\n", tmp_filename, strerror(saved_errno));
    unlink(tmp_filename);
    errno = saved_errno;
    return -9;
  }
  if(rename(tmp_filename, filename) != 0)
  {
    int saved_errno = errno;
    log_error("[SAFETY ROLLBACK] Failed committing journal file '%s': %s\n", filename, strerror(saved_errno));
    unlink(tmp_filename);
    errno = saved_errno;
    return -10;
  }
#if defined(HAVE_FSYNC) && defined(O_RDONLY)
  if(dir_for_sync[0] != '\0')
  {
    int dfd = open(dir_for_sync, O_RDONLY);
    if(dfd >= 0)
    {
      (void)fsync(dfd);
      close(dfd);
    }
  }
#endif

  if(out_journal_path != NULL && path_max > 0)
  {
    strncpy(out_journal_path, filename, path_max - 1);
    out_journal_path[path_max - 1] = '\0';
  }

  log_info("[SAFETY ROLLBACK] Created snapshot: %s (%u chunks saved)\n", filename, num_chunks);
  log_info("[SAFETY ROLLBACK] To undo changes, run: testdisk-ng --undo %s\n", filename);

  return 0;
}

int rollback_create_snapshot(disk_t *disk_car, const char *action_desc, char *out_journal_path, size_t path_max)
{
  return safety_rollback_backup(disk_car, action_desc, out_journal_path, path_max);
}

int testdisk_rollback_inspect(const char *undo_filename, int json_output)
{
  FILE *fp;
  td_rollback_header_t hdr;
  char magic[TD_UNDO_MAGIC_LEN];
  td_rollback_chunk_hdr_t chunk_hdrs[TD_ROLLBACK_MAX_CHUNKS];
  uint32_t i;

  if(undo_filename == NULL || *undo_filename == '\0')
  {
    fprintf(stderr, "Error: No rollback journal file specified.\n");
    return -1;
  }
  fp = fopen(undo_filename, "rb");
  if(fp == NULL)
  {
    fprintf(stderr, "Error: Cannot open rollback journal '%s': %s\n", undo_filename, strerror(errno));
    return -2;
  }
  memset(&hdr, 0, sizeof(hdr));
  memset(chunk_hdrs, 0, sizeof(chunk_hdrs));
  if(fread(magic, sizeof(magic), 1, fp) != 1)
  {
    fprintf(stderr, "Error: Corrupted journal '%s' (truncated header).\n", undo_filename);
    fclose(fp);
    return -3;
  }
  if(memcmp(magic, TD_UNDO_MAGIC, TD_UNDO_MAGIC_LEN) == 0)
  {
    unsigned char raw_hdr[TD_UNDO_V2_HDR_SIZE];
    memcpy(raw_hdr, magic, TD_UNDO_MAGIC_LEN);
    if(fread(raw_hdr + TD_UNDO_MAGIC_LEN, TD_UNDO_V2_HDR_SIZE - TD_UNDO_MAGIC_LEN, 1, fp) != 1)
    {
      fprintf(stderr, "Error: Corrupted journal '%s' (truncated v2 header).\n", undo_filename);
      fclose(fp);
      return -3;
    }
    if(td_read_le32(raw_hdr + 356) != get_crc32(raw_hdr, 356U, 0xFFFFFFFFU))
    {
      fprintf(stderr, "Error: Rollback journal header checksum failure (header corrupted)!\n");
      fclose(fp);
      return -5;
    }
    memcpy(hdr.magic, raw_hdr, TD_UNDO_MAGIC_LEN);
    hdr.timestamp = td_read_le64(raw_hdr + 8);
    hdr.disk_size = td_read_le64(raw_hdr + 16);
    hdr.sector_size = td_read_le32(raw_hdr + 24);
    hdr.num_chunks = td_read_le32(raw_hdr + 28);
    memcpy(hdr.device, raw_hdr + 32, sizeof(hdr.device));
    memcpy(hdr.model, raw_hdr + 160, sizeof(hdr.model));
    memcpy(hdr.serial_no, raw_hdr + 224, sizeof(hdr.serial_no));
    memcpy(hdr.action_desc, raw_hdr + 288, sizeof(hdr.action_desc));
    hdr.header_crc32 = td_read_le32(raw_hdr + 356);
    hdr.version = 2;
  }
  else if(memcmp(magic, TD_UNDO_MAGIC_V1, TD_UNDO_MAGIC_LEN) == 0)
  {
    td_rollback_header_v1_t v1;
    memcpy(v1.magic, magic, TD_UNDO_MAGIC_LEN);
    if(fread(((unsigned char *)&v1) + TD_UNDO_MAGIC_LEN, sizeof(v1) - TD_UNDO_MAGIC_LEN, 1, fp) != 1)
    {
      fprintf(stderr, "Error: Corrupted journal '%s' (truncated v1 header).\n", undo_filename);
      fclose(fp);
      return -3;
    }
    if(v1.header_crc32 != get_crc32(&v1, (unsigned int)offsetof(td_rollback_header_v1_t, header_crc32), 0xFFFFFFFFU))
    {
      fprintf(stderr, "Error: Rollback journal header checksum failure (header corrupted)!\n");
      fclose(fp);
      return -5;
    }
    memcpy(hdr.magic, v1.magic, TD_UNDO_MAGIC_LEN);
    hdr.timestamp = v1.timestamp;
    hdr.disk_size = v1.disk_size;
    hdr.sector_size = v1.sector_size;
    memcpy(hdr.device, v1.device, sizeof(hdr.device));
    memcpy(hdr.model, v1.model, sizeof(hdr.model));
    memcpy(hdr.action_desc, v1.action_desc, sizeof(hdr.action_desc));
    hdr.num_chunks = v1.num_chunks;
    hdr.header_crc32 = v1.header_crc32;
    hdr.version = 1;
  }
  else
  {
    fprintf(stderr, "Error: '%s' is not a valid TestDisk safety rollback journal (invalid magic).\n", undo_filename);
    fclose(fp);
    return -4;
  }

  hdr.device[sizeof(hdr.device) - 1] = '\0';
  hdr.model[sizeof(hdr.model) - 1] = '\0';
  hdr.serial_no[sizeof(hdr.serial_no) - 1] = '\0';
  hdr.action_desc[sizeof(hdr.action_desc) - 1] = '\0';

  if(hdr.sector_size < 512U || hdr.sector_size > 65536U ||
     (hdr.sector_size & (hdr.sector_size - 1U)) != 0U ||
     hdr.disk_size < hdr.sector_size ||
     hdr.num_chunks == 0 || hdr.num_chunks > TD_ROLLBACK_MAX_CHUNKS)
  {
    fprintf(stderr, "Error: Invalid header geometry or chunk count in '%s'.\n", undo_filename);
    fclose(fp);
    return -6;
  }

  for(i = 0; i < hdr.num_chunks; i++)
  {
    unsigned char raw_ch[TD_UNDO_V2_CHUNK_SIZE];
    unsigned char *buf;
    uint32_t c_crc;
    if(hdr.version == 2)
    {
      if(fread(raw_ch, sizeof(raw_ch), 1, fp) != 1)
      {
        fprintf(stderr, "Error: Truncated chunk header #%u.\n", i);
        fclose(fp);
        return -7;
      }
      chunk_hdrs[i].offset_bytes = td_read_le64(raw_ch + 0);
      chunk_hdrs[i].size_bytes = td_read_le32(raw_ch + 8);
      chunk_hdrs[i].chunk_crc32 = td_read_le32(raw_ch + 12);
    }
    else
    {
      if(fread(&chunk_hdrs[i], sizeof(td_rollback_chunk_hdr_t), 1, fp) != 1)
      {
        fprintf(stderr, "Error: Truncated chunk header #%u.\n", i);
        fclose(fp);
        return -7;
      }
    }
    if(chunk_hdrs[i].size_bytes == 0 || chunk_hdrs[i].size_bytes > (1024U * 1024U * 64U) ||
       (chunk_hdrs[i].offset_bytes % hdr.sector_size) != 0 ||
       (chunk_hdrs[i].size_bytes % hdr.sector_size) != 0 ||
       chunk_hdrs[i].offset_bytes > hdr.disk_size ||
       (uint64_t)chunk_hdrs[i].size_bytes > hdr.disk_size - chunk_hdrs[i].offset_bytes)
    {
      fprintf(stderr, "Error: Invalid chunk #%u bounds.\n", i);
      fclose(fp);
      return -8;
    }
    buf = (unsigned char *)malloc(chunk_hdrs[i].size_bytes);
    if(buf == NULL)
    {
      fclose(fp);
      return -9;
    }
    if(fread(buf, chunk_hdrs[i].size_bytes, 1, fp) != 1)
    {
      fprintf(stderr, "Error: Truncated payload in chunk #%u.\n", i);
      free(buf);
      fclose(fp);
      return -10;
    }
    if(hdr.version == 2)
    {
      c_crc = get_crc32(raw_ch, 12U, 0xFFFFFFFFU);
      c_crc = get_crc32(buf, chunk_hdrs[i].size_bytes, c_crc);
    }
    else
    {
      c_crc = get_crc32(buf, chunk_hdrs[i].size_bytes, 0xFFFFFFFFU);
    }
    free(buf);
    if(c_crc != chunk_hdrs[i].chunk_crc32)
    {
      fprintf(stderr, "Error: Checksum mismatch in chunk #%u! Journal data is corrupted.\n", i);
      fclose(fp);
      return -11;
    }
  }
  fclose(fp);

  {
    time_t snap_time = (time_t)hdr.timestamp;
    struct tm tm_snap;
    char time_buf[64];
    if(gmtime_r(&snap_time, &tm_snap) != NULL)
      strftime(time_buf, sizeof(time_buf), "%Y-%m-%dT%H:%M:%SZ", &tm_snap);
    else
      snprintf(time_buf, sizeof(time_buf), "%llu", (unsigned long long)hdr.timestamp);

    if(json_output)
    {
      fputs("{\n  \"tool\": \"testdisk-ng\",\n  \"command\": \"inspect\",\n  \"valid\": true,\n  \"journal\": ", stdout);
      json_write_escaped_str(stdout, undo_filename);
      fprintf(stdout, ",\n  \"format_version\": %d,\n  \"timestamp_utc\": ", hdr.version);
      json_write_escaped_str(stdout, time_buf);
      fputs(",\n  \"action\": ", stdout);
      json_write_escaped_str(stdout, hdr.action_desc);
      fputs(",\n  \"device\": ", stdout);
      json_write_escaped_str(stdout, hdr.device);
      fputs(",\n  \"model\": ", stdout);
      json_write_escaped_str(stdout, hdr.model);
      fputs(",\n  \"serial\": ", stdout);
      json_write_escaped_str(stdout, hdr.serial_no);
      fprintf(stdout, ",\n  \"disk_size_bytes\": %llu,\n  \"sector_size\": %u,\n  \"chunks\": [",
              (unsigned long long)hdr.disk_size, hdr.sector_size);
      for(i = 0; i < hdr.num_chunks; i++)
      {
        if(i > 0) fputc(',', stdout);
        fprintf(stdout, "\n    {\"index\": %u, \"offset_bytes\": %llu, \"sector\": %llu, \"size_bytes\": %u, \"crc32\": \"0x%08x\"}",
                i, (unsigned long long)chunk_hdrs[i].offset_bytes,
                (unsigned long long)(chunk_hdrs[i].offset_bytes / hdr.sector_size),
                chunk_hdrs[i].size_bytes, chunk_hdrs[i].chunk_crc32);
      }
      fputs("\n  ]\n}\n", stdout);
      return 0;
    }

    printf("Journal verified (CRC32 OK, no disk writes performed):\n");
    printf("  File:        %s (format v%d)\n", undo_filename, hdr.version);
    printf("  Timestamp:   %s\n", time_buf);
    printf("  Action:      %s\n", hdr.action_desc);
    printf("  Device:      %s\n", hdr.device);
    if(hdr.model[0])
      printf("  Model:       %s\n", hdr.model);
    if(hdr.serial_no[0])
      printf("  Serial:      %s\n", hdr.serial_no);
    printf("  Capacity:    %llu bytes (sector size %u B)\n",
           (unsigned long long)hdr.disk_size, hdr.sector_size);
    printf("  Chunks:      %u\n", hdr.num_chunks);
    for(i = 0; i < hdr.num_chunks; i++)
    {
      printf("    [%u] offset %llu bytes (sector %llu), %u bytes, CRC32 0x%08x\n",
             i, (unsigned long long)chunk_hdrs[i].offset_bytes,
             (unsigned long long)(chunk_hdrs[i].offset_bytes / hdr.sector_size),
             chunk_hdrs[i].size_bytes, chunk_hdrs[i].chunk_crc32);
    }
  }
  return 0;
}

int testdisk_rollback_restore(const char *undo_filename, const char *override_device, int non_interactive)
{
  if(undo_filename == NULL || *undo_filename == '\0')
  {
    fprintf(stderr, "Error: No rollback journal file specified.\n");
    return -1;
  }

  FILE *fp = fopen(undo_filename, "rb");
  if(fp == NULL)
  {
    fprintf(stderr, "Error: Cannot open rollback journal '%s': %s\n", undo_filename, strerror(errno));
    return -2;
  }

  td_rollback_header_t hdr;
  char magic[TD_UNDO_MAGIC_LEN];
  memset(&hdr, 0, sizeof(hdr));
  if(fread(magic, sizeof(magic), 1, fp) != 1)
  {
    fprintf(stderr, "Error: Corrupted journal '%s' (truncated header).\n", undo_filename);
    fclose(fp);
    return -3;
  }

  if(memcmp(magic, TD_UNDO_MAGIC, TD_UNDO_MAGIC_LEN) == 0)
  {
    unsigned char raw_hdr[TD_UNDO_V2_HDR_SIZE];
    memcpy(raw_hdr, magic, TD_UNDO_MAGIC_LEN);
    if(fread(raw_hdr + TD_UNDO_MAGIC_LEN, TD_UNDO_V2_HDR_SIZE - TD_UNDO_MAGIC_LEN, 1, fp) != 1)
    {
      fprintf(stderr, "Error: Corrupted journal '%s' (truncated v2 header).\n", undo_filename);
      fclose(fp);
      return -3;
    }
    {
      const uint32_t expected_crc = get_crc32(raw_hdr, 356U, 0xFFFFFFFFU);
      const uint32_t stored_crc = td_read_le32(raw_hdr + 356);
      if(stored_crc != expected_crc)
      {
        fprintf(stderr, "Error: Rollback journal header checksum failure (header corrupted)!\n");
        fclose(fp);
        return -5;
      }
      memcpy(hdr.magic, raw_hdr, TD_UNDO_MAGIC_LEN);
      hdr.timestamp = td_read_le64(raw_hdr + 8);
      hdr.disk_size = td_read_le64(raw_hdr + 16);
      hdr.sector_size = td_read_le32(raw_hdr + 24);
      hdr.num_chunks = td_read_le32(raw_hdr + 28);
      memcpy(hdr.device, raw_hdr + 32, sizeof(hdr.device));
      memcpy(hdr.model, raw_hdr + 160, sizeof(hdr.model));
      memcpy(hdr.serial_no, raw_hdr + 224, sizeof(hdr.serial_no));
      memcpy(hdr.action_desc, raw_hdr + 288, sizeof(hdr.action_desc));
      hdr.header_crc32 = stored_crc;
      hdr.version = 2;
    }
  }
  else if(memcmp(magic, TD_UNDO_MAGIC_V1, TD_UNDO_MAGIC_LEN) == 0)
  {
    td_rollback_header_v1_t v1;
    memcpy(v1.magic, magic, TD_UNDO_MAGIC_LEN);
    if(fread(((unsigned char *)&v1) + TD_UNDO_MAGIC_LEN, sizeof(v1) - TD_UNDO_MAGIC_LEN, 1, fp) != 1)
    {
      fprintf(stderr, "Error: Corrupted journal '%s' (truncated v1 header).\n", undo_filename);
      fclose(fp);
      return -3;
    }
    {
      const uint32_t expected_crc = get_crc32(&v1, (unsigned int)offsetof(td_rollback_header_v1_t, header_crc32), 0xFFFFFFFFU);
      if(v1.header_crc32 != expected_crc)
      {
        fprintf(stderr, "Error: Rollback journal header checksum failure (header corrupted)!\n");
        fclose(fp);
        return -5;
      }
      memcpy(hdr.magic, v1.magic, TD_UNDO_MAGIC_LEN);
      hdr.timestamp = v1.timestamp;
      hdr.disk_size = v1.disk_size;
      hdr.sector_size = v1.sector_size;
      memcpy(hdr.device, v1.device, sizeof(hdr.device));
      memcpy(hdr.model, v1.model, sizeof(hdr.model));
      memcpy(hdr.action_desc, v1.action_desc, sizeof(hdr.action_desc));
      hdr.num_chunks = v1.num_chunks;
      hdr.header_crc32 = v1.header_crc32;
      hdr.version = 1;
    }
  }
  else
  {
    fprintf(stderr, "Error: '%s' is not a valid TestDisk safety rollback journal (invalid magic).\n", undo_filename);
    fclose(fp);
    return -4;
  }

  /* Force NUL-termination on all untrusted strings read from disk */
  hdr.device[sizeof(hdr.device) - 1] = '\0';
  hdr.model[sizeof(hdr.model) - 1] = '\0';
  hdr.serial_no[sizeof(hdr.serial_no) - 1] = '\0';
  hdr.action_desc[sizeof(hdr.action_desc) - 1] = '\0';

  if(hdr.sector_size < 512U || hdr.sector_size > 65536U ||
     (hdr.sector_size & (hdr.sector_size - 1U)) != 0U ||
     hdr.disk_size < hdr.sector_size)
  {
    fprintf(stderr, "Error: Invalid disk geometry in rollback journal (sector_size=%u, disk_size=%llu).\n",
            hdr.sector_size, (unsigned long long)hdr.disk_size);
    fclose(fp);
    return -6;
  }

  if(hdr.num_chunks == 0 || hdr.num_chunks > TD_ROLLBACK_MAX_CHUNKS)
  {
    fprintf(stderr, "Error: Invalid number of chunks in rollback journal: %u\n", hdr.num_chunks);
    fclose(fp);
    return -6;
  }

  /* Read and verify chunks into 4096-byte aligned memory */
  typedef struct {
    td_rollback_chunk_hdr_t chunk_hdr;
    unsigned char *data;
  } loaded_chunk_t;

  loaded_chunk_t chunks[TD_ROLLBACK_MAX_CHUNKS];
  memset(chunks, 0, sizeof(chunks));

  for(uint32_t i = 0; i < hdr.num_chunks; i++)
  {
    unsigned char raw_ch[TD_UNDO_V2_CHUNK_SIZE];
    if(hdr.version == 2)
    {
      if(fread(raw_ch, sizeof(raw_ch), 1, fp) != 1)
      {
        fprintf(stderr, "Error: Failed to read chunk header #%u.\n", i);
        fclose(fp);
        for(uint32_t k = 0; k < i; k++) free(chunks[k].data);
        return -7;
      }
      chunks[i].chunk_hdr.offset_bytes = td_read_le64(raw_ch + 0);
      chunks[i].chunk_hdr.size_bytes = td_read_le32(raw_ch + 8);
      chunks[i].chunk_hdr.chunk_crc32 = td_read_le32(raw_ch + 12);
    }
    else
    {
      if(fread(&chunks[i].chunk_hdr, sizeof(td_rollback_chunk_hdr_t), 1, fp) != 1)
      {
        fprintf(stderr, "Error: Failed to read chunk header #%u.\n", i);
        fclose(fp);
        for(uint32_t k = 0; k < i; k++) free(chunks[k].data);
        return -7;
      }
    }

    uint64_t off = chunks[i].chunk_hdr.offset_bytes;
    uint32_t sz = chunks[i].chunk_hdr.size_bytes;
    if(sz == 0 || sz > (1024U * 1024U * 64U) ||
       (off % hdr.sector_size) != 0 || (sz % hdr.sector_size) != 0 ||
       off > hdr.disk_size || (uint64_t)sz > hdr.disk_size - off)
    {
      fprintf(stderr, "Error: Invalid or unaligned chunk bounds (offset=%llu, size=%u) in chunk #%u.\n",
              (unsigned long long)off, sz, i);
      fclose(fp);
      for(uint32_t k = 0; k < i; k++) free(chunks[k].data);
      return -8;
    }

    chunks[i].data = rollback_alloc_aligned(sz);
    if(chunks[i].data == NULL)
    {
      fprintf(stderr, "Error: Out of memory reading chunk #%u.\n", i);
      fclose(fp);
      for(uint32_t k = 0; k < i; k++) free(chunks[k].data);
      return -9;
    }

    if(fread(chunks[i].data, sz, 1, fp) != 1)
    {
      fprintf(stderr, "Error: Truncated data in chunk #%u.\n", i);
      fclose(fp);
      for(uint32_t k = 0; k <= i; k++) free(chunks[k].data);
      return -10;
    }

    /* Verify chunk CRC (v2 covers offset+size+payload; v1 covers payload) */
    {
      uint32_t c_crc;
      if(hdr.version == 2)
      {
        c_crc = get_crc32(raw_ch, 12U, 0xFFFFFFFFU);
        c_crc = get_crc32(chunks[i].data, sz, c_crc);
      }
      else
      {
        c_crc = get_crc32(chunks[i].data, sz, 0xFFFFFFFFU);
      }
      if(c_crc != chunks[i].chunk_hdr.chunk_crc32)
      {
        fprintf(stderr, "Error: Checksum mismatch in chunk #%u! Journal data is corrupted.\n", i);
        fclose(fp);
        for(uint32_t k = 0; k <= i; k++) free(chunks[k].data);
        return -11;
      }
    }
  }
  fclose(fp);

  /* Determine target device */
  const char *target_dev = (override_device != NULL && *override_device != '\0') ? override_device : hdr.device;
  if(target_dev == NULL || *target_dev == '\0')
  {
    fprintf(stderr, "Error: No target device recorded in journal and none provided on CLI.\n");
    for(uint32_t k = 0; k < hdr.num_chunks; k++) free(chunks[k].data);
    return -12;
  }

  /* Display restore summary */
  time_t snap_time = (time_t)hdr.timestamp;
  struct tm tm_snap;
  char time_buf[64];
  if(gmtime_r(&snap_time, &tm_snap) != NULL)
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S UTC", &tm_snap);
  else
    snprintf(time_buf, sizeof(time_buf), "%llu", (unsigned long long)hdr.timestamp);

  printf("\n");
  printf("========================================================================\n");
  printf("              TESTDISK-NG SAFETY ROLLBACK RESTORE ENGINE                \n");
  printf("========================================================================\n");
  printf(" Journal File:    %s (format v%d)\n", undo_filename, hdr.version);
  printf(" Snapshot Taken:  %s\n", time_buf);
  printf(" Action Saved:    %s\n", hdr.action_desc);
  printf(" Recorded Device: %s\n", hdr.device);
  printf(" Recorded Model:  %s\n", hdr.model[0] ? hdr.model : "N/A");
  if(hdr.serial_no[0])
    printf(" Recorded Serial: %s\n", hdr.serial_no);
  printf(" Disk Capacity:   %llu bytes (sector size: %u bytes)\n",
         (unsigned long long)hdr.disk_size, hdr.sector_size);
  printf(" Target Device:   %s%s\n", target_dev, (override_device ? " (CLI override)" : ""));
  printf(" Chunks to Write: %u chunks\n", hdr.num_chunks);
  for(uint32_t i = 0; i < hdr.num_chunks; i++)
  {
    printf("   Chunk %u:       offset %llu bytes (%llu sectors), size %u bytes\n",
           i, (unsigned long long)chunks[i].chunk_hdr.offset_bytes,
           (unsigned long long)(chunks[i].chunk_hdr.offset_bytes / hdr.sector_size),
           chunks[i].chunk_hdr.size_bytes);
  }
  printf("========================================================================\n\n");

  if(!non_interactive)
  {
    printf("WARNING: This will overwrite sectors on '%s' with the saved snapshot.\n", target_dev);
    printf("Are you sure you want to proceed with the rollback? (Y/N): ");
    fflush(stdout);

    char resp[32];
    if(fgets(resp, sizeof(resp), stdin) == NULL || (resp[0] != 'y' && resp[0] != 'Y'))
    {
      printf("Restore aborted by user. No disk modifications were made.\n");
      for(uint32_t k = 0; k < hdr.num_chunks; k++) free(chunks[k].data);
      return 2;
    }
  }

  /* Open target device without following symlinks, except validated /dev/ device-mapper/by-id symlinks */
  int target_flags = O_RDWR;
#ifdef O_SYNC
  target_flags |= O_SYNC;
#endif
#ifdef O_NOFOLLOW
  {
    struct stat dev_st;
    int allow_dev_symlink = 0;
    if(strncmp(target_dev, "/dev/", 5) == 0 && stat(target_dev, &dev_st) == 0 &&
       (S_ISBLK(dev_st.st_mode) || S_ISCHR(dev_st.st_mode)))
      allow_dev_symlink = 1;
    if(!allow_dev_symlink)
      target_flags |= O_NOFOLLOW;
  }
#endif
  int fd = open(target_dev, target_flags);
  if(fd < 0)
  {
    int saved_errno = errno;
    td_print_open_error(stderr, target_dev, saved_errno, "testdisk-ng");
#if defined(HAVE_GETEUID) && !defined(__CYGWIN__) && !defined(__MINGW32__) && !defined(DJGPP)
    if(geteuid() != 0)
    {
      fprintf(stderr, "Hint: Restoring partition sectors requires root privileges. Run with: sudo testdisk-ng --undo %s\n", undo_filename);
    }
#endif
    for(uint32_t k = 0; k < hdr.num_chunks; k++) free(chunks[k].data);
    errno = saved_errno;
    return -13;
  }

  /* Verify target capacity & sector size match the journal to prevent wrong-disk overwrites */
  int target_is_chr = 0;
  {
    struct stat st_target;
    uint64_t target_size = 0;
    uint32_t target_ss = 0;
    int have_size = 0;
    if(fstat(fd, &st_target) != 0)
    {
      int saved_errno = errno;
      fprintf(stderr, "\nError: Cannot stat target '%s': %s\n", target_dev, strerror(saved_errno));
      close(fd);
      for(uint32_t k = 0; k < hdr.num_chunks; k++) free(chunks[k].data);
      errno = saved_errno;
      return -15;
    }
    target_is_chr = S_ISCHR(st_target.st_mode) ? 1 : 0;
    if((override_device == NULL || *override_device == '\0') &&
       strncmp(hdr.device, "/dev/", 5) == 0 &&
       !S_ISBLK(st_target.st_mode) && !S_ISCHR(st_target.st_mode))
    {
      fprintf(stderr, "\nError: Recorded target '%s' is under /dev/ but is not a block/char device. Refusing to write.\n", target_dev);
      close(fd);
      for(uint32_t k = 0; k < hdr.num_chunks; k++) free(chunks[k].data);
      return -13;
    }
    if(S_ISREG(st_target.st_mode))
    {
      target_size = (uint64_t)st_target.st_size;
      have_size = 1;
    }
    else if(S_ISBLK(st_target.st_mode) || S_ISCHR(st_target.st_mode))
    {
#if defined(__APPLE__) && defined(DKIOCGETBLOCKCOUNT) && defined(DKIOCGETBLOCKSIZE)
      uint64_t blk_cnt = 0;
      uint32_t blk_sz = 0;
      if(ioctl(fd, DKIOCGETBLOCKSIZE, &blk_sz) == 0 && ioctl(fd, DKIOCGETBLOCKCOUNT, &blk_cnt) == 0 && blk_sz > 0)
      {
        target_ss = blk_sz;
        target_size = blk_cnt * (uint64_t)blk_sz;
        have_size = 1;
      }
#elif defined(__linux__) && defined(BLKGETSIZE64)
      uint64_t bytes = 0;
      if(ioctl(fd, BLKGETSIZE64, &bytes) == 0)
      {
        target_size = bytes;
        have_size = 1;
      }
#ifdef BLKSSZGET
      {
        int ss_linux = 0;
        if(ioctl(fd, BLKSSZGET, &ss_linux) == 0 && ss_linux > 0)
          target_ss = (uint32_t)ss_linux;
      }
#endif
#elif defined(DIOCGMEDIASIZE)
      off_t media_sz = 0;
      if(ioctl(fd, DIOCGMEDIASIZE, &media_sz) == 0 && media_sz > 0)
      {
        target_size = (uint64_t)media_sz;
        have_size = 1;
      }
#ifdef DIOCGSECTORSIZE
      {
        unsigned int bsd_ss = 0;
        if(ioctl(fd, DIOCGSECTORSIZE, &bsd_ss) == 0 && bsd_ss > 0)
          target_ss = (uint32_t)bsd_ss;
      }
#endif
#endif
      if(!have_size)
      {
        off_t end_off = lseek(fd, 0, SEEK_END);
        if(end_off > 0)
        {
          target_size = (uint64_t)end_off;
          have_size = 1;
        }
      }
    }
    else
    {
      fprintf(stderr, "\nError: Refusing to restore onto unsupported file type '%s'.\n", target_dev);
      close(fd);
      for(uint32_t k = 0; k < hdr.num_chunks; k++) free(chunks[k].data);
      return -15;
    }

    if(!have_size)
    {
#if defined(__APPLE__) || defined(__linux__)
      fprintf(stderr, "\nError: Could not verify size of target device '%s'; aborting for safety.\n", target_dev);
      close(fd);
      for(uint32_t k = 0; k < hdr.num_chunks; k++) free(chunks[k].data);
      return -15;
#else
      fprintf(stderr, "\nWarning: Could not query size of target device '%s' on this platform; proceeding with recorded bounds.\n", target_dev);
#endif
    }
    else if(target_size != hdr.disk_size)
    {
      fprintf(stderr, "\nError: Target size mismatch on '%s' (target=%llu bytes, journal=%llu bytes).\n"
                      "Refusing to overwrite what may be a different disk or renumbered device!\n",
              target_dev, (unsigned long long)target_size, (unsigned long long)hdr.disk_size);
      close(fd);
      for(uint32_t k = 0; k < hdr.num_chunks; k++) free(chunks[k].data);
      return -16;
    }
    if(target_ss != 0 && target_ss != hdr.sector_size)
    {
      fprintf(stderr, "\nError: Target sector size mismatch on '%s' (target=%u, journal=%u); aborting.\n",
              target_dev, target_ss, hdr.sector_size);
      close(fd);
      for(uint32_t k = 0; k < hdr.num_chunks; k++) free(chunks[k].data);
      return -16;
    }
  }

  printf("\nRestoring sectors...\n");
  for(uint32_t i = 0; i < hdr.num_chunks; i++)
  {
    uint64_t off = chunks[i].chunk_hdr.offset_bytes;
    uint32_t sz = chunks[i].chunk_hdr.size_bytes;
    uint32_t total_written = 0;

    while(total_written < sz)
    {
      errno = 0;
      ssize_t w = pwrite(fd, chunks[i].data + total_written, sz - total_written, (off_t)(off + total_written));
      if(w < 0)
      {
        int saved_errno = errno;
        if(saved_errno == EINTR)
          continue;
        fprintf(stderr, "Error: Failed writing chunk %u at LBA offset %llu: %s\n",
                i, (unsigned long long)((off + total_written) / hdr.sector_size), strerror(saved_errno));
        if(i > 0 || total_written > 0)
          fprintf(stderr, "CRITICAL WARNING: Earlier chunk(s) were already written to '%s'!\n", target_dev);
        close(fd);
        for(uint32_t k = 0; k < hdr.num_chunks; k++) free(chunks[k].data);
        errno = saved_errno;
        return -14;
      }
      if(w == 0)
      {
        fprintf(stderr, "Error: Short write (0 bytes) writing chunk %u at offset %llu.\n",
                i, (unsigned long long)(off + total_written));
        if(i > 0 || total_written > 0)
          fprintf(stderr, "CRITICAL WARNING: Earlier chunk(s) were already written to '%s'!\n", target_dev);
        close(fd);
        for(uint32_t k = 0; k < hdr.num_chunks; k++) free(chunks[k].data);
        return -14;
      }
      total_written += (uint32_t)w;
    }
    printf("  [OK] Restored chunk %u (%u bytes at offset %llu)\n", i, sz, (unsigned long long)off);
  }

  /* Flush buffers to physical disk and verify errors */
  int sync_failed = 0;
#if defined(HAVE_FSYNC)
  if(fsync(fd) != 0)
  {
    int fsync_err = errno;
    if(!(target_is_chr && (fsync_err == EINVAL || fsync_err == ENOTSUP || fsync_err == ENOTTY)))
    {
      fprintf(stderr, "Error: fsync() failed on '%s': %s\n", target_dev, strerror(fsync_err));
      sync_failed = 1;
    }
  }
#endif
#ifdef __APPLE__
  if(target_is_chr)
  {
#ifdef DKIOCSYNCHRONIZECACHE
    (void)ioctl(fd, DKIOCSYNCHRONIZECACHE);
#endif
  }
  if(fcntl(fd, F_FULLFSYNC) != 0)
  {
    int ff_err = errno;
    if(ff_err != ENOTSUP && ff_err != EINVAL && ff_err != ENOTTY)
    {
      fprintf(stderr, "Error: F_FULLFSYNC failed on '%s': %s\n", target_dev, strerror(ff_err));
      sync_failed = 1;
    }
  }
#endif
  if(close(fd) != 0)
  {
    int close_err = errno;
    fprintf(stderr, "Error: close() failed on '%s': %s\n", target_dev, strerror(close_err));
    sync_failed = 1;
  }

  for(uint32_t k = 0; k < hdr.num_chunks; k++)
    free(chunks[k].data);

  if(sync_failed)
    return -17;

  printf("\n========================================================================\n");
  printf(" SUCCESS: Rollback completed successfully!\n");
  printf(" All critical partition table sectors on '%s' have been reverted\n", target_dev);
  printf(" to their exact state prior to '%s'.\n", hdr.action_desc);
  printf(" Please disconnect/reconnect the drive or reboot to reload partitions.\n");
  printf("========================================================================\n\n");

  return 0;
}
