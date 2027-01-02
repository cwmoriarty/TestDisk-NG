/*
 * disk_image.c - Safe read-only bad-sector disk imager with GNU ddrescue mapfiles.
 *
 * Implements a 3-phase read-only imaging loop (Copy -> Trim -> Scrape) with:
 * - Same-physical-device destination refusal (unless --allow-same-device)
 * - Upfront destination free-space verification
 * - Atomic GNU ddrescue v1 mapfile checkpointing & seamless resume
 * - Zero-filled bad sectors at exact offsets so output preserves disk geometry
 * - Optional NDJSON --progress-json streaming and final --json summary
 *
 * Copyright (C) 2027 Christopher W Moriarty <oss@cwmoriarty.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <stdio.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif
#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif
#ifdef HAVE_TIME_H
#include <time.h>
#endif
#ifdef HAVE_SIGNAL_H
#include <signal.h>
#endif
#include <errno.h>

#include "types.h"
#include "common.h"
#include "hdaccess.h"
#include "guardrails.h"
#include "json_out.h"
#include "disk_image.h"

#ifdef HAVE_SIGACTION
extern volatile sig_atomic_t need_to_stop;
#else
static volatile int need_to_stop = 0;
#endif

#define IMG_CHUNK_SIZE      (1024U * 1024U)      /* 1 MiB copy pass chunk */
#define IMG_SKIP_MIN        (1024U * 1024U)      /* 1 MiB initial skip on error */
#define IMG_SKIP_MAX        (16U * 1024U * 1024U)/* 16 MiB max backoff skip */
#define IMG_SCRAPE_RETRIES  2U
#define IMG_CHECKPOINT_SEC  5

typedef struct {
  uint64_t pos;
  uint64_t size;
  char status; /* '?' non-tried, '+' rescued, '*' non-trimmed, '/' non-scraped, '-' bad */
} td_map_ext_t;

typedef struct {
  td_map_ext_t *exts;
  size_t count;
  size_t cap;
  uint64_t total_size;
} td_map_t;

static void td_map_free(td_map_t *m)
{
  free(m->exts);
  m->exts = NULL;
  m->count = 0;
  m->cap = 0;
}

static int td_map_init(td_map_t *m, uint64_t total_size)
{
  memset(m, 0, sizeof(*m));
  m->total_size = total_size;
  if(total_size == 0)
    return 0;
  m->exts = (td_map_ext_t *)malloc(16U * sizeof(*m->exts));
  if(m->exts == NULL)
    return -1;
  m->cap = 16U;
  m->count = 1U;
  m->exts[0].pos = 0;
  m->exts[0].size = total_size;
  m->exts[0].status = '?';
  return 0;
}

static int td_map_ensure(td_map_t *m, size_t need)
{
  if(need <= m->cap)
    return 0;
  {
    size_t ncap = (m->cap == 0) ? 16U : m->cap;
    td_map_ext_t *ne;
    while(ncap < need)
    {
      if(ncap > SIZE_MAX / 2U)
        return -1;
      ncap *= 2U;
    }
    ne = (td_map_ext_t *)realloc(m->exts, ncap * sizeof(*ne));
    if(ne == NULL)
      return -1;
    m->exts = ne;
    m->cap = ncap;
  }
  return 0;
}

static void td_map_coalesce(td_map_t *m)
{
  size_t r, w = 0;
  for(r = 0; r < m->count; r++)
  {
    if(m->exts[r].size == 0)
      continue;
    if(w > 0 && m->exts[w - 1].status == m->exts[r].status &&
       m->exts[w - 1].pos + m->exts[w - 1].size == m->exts[r].pos)
    {
      m->exts[w - 1].size += m->exts[r].size;
    }
    else
    {
      m->exts[w++] = m->exts[r];
    }
  }
  m->count = w;
}

/* Set [off, off + len) to new_status inside the contiguous extent map. */
static int td_map_set_range(td_map_t *m, uint64_t off, uint64_t len, char new_status)
{
  uint64_t end;
  size_t i;
  td_map_ext_t *out;
  size_t out_n = 0, out_cap;

  if(len == 0 || off >= m->total_size)
    return 0;
  if(len > m->total_size - off)
    len = m->total_size - off;
  end = off + len;

  /* Fast path: updating the start or end of a single matching extent without realloc */
  for(i = 0; i < m->count; i++)
  {
    const uint64_t ep = m->exts[i].pos;
    const uint64_t ee = ep + m->exts[i].size;
    if(off >= ep && end <= ee)
    {
      if(m->exts[i].status == new_status)
        return 0;
      if(off == ep && end == ee)
      {
        m->exts[i].status = new_status;
        /* Coalesce with neighbors */
        if(i + 1U < m->count && m->exts[i + 1U].status == new_status)
        {
          m->exts[i].size += m->exts[i + 1U].size;
          memmove(&m->exts[i + 1U], &m->exts[i + 2U], (m->count - i - 2U) * sizeof(*m->exts));
          m->count--;
        }
        if(i > 0 && m->exts[i - 1U].status == new_status)
        {
          m->exts[i - 1U].size += m->exts[i].size;
          memmove(&m->exts[i], &m->exts[i + 1U], (m->count - i - 1U) * sizeof(*m->exts));
          m->count--;
        }
        return 0;
      }
      if(off == ep)
      {
        /* Merge left if possible */
        if(i > 0 && m->exts[i - 1U].status == new_status)
        {
          m->exts[i - 1U].size += len;
          m->exts[i].pos += len;
          m->exts[i].size -= len;
          return 0;
        }
        if(td_map_ensure(m, m->count + 1U) != 0)
          return -1;
        memmove(&m->exts[i + 1U], &m->exts[i], (m->count - i) * sizeof(*m->exts));
        m->exts[i].pos = off;
        m->exts[i].size = len;
        m->exts[i].status = new_status;
        m->exts[i + 1U].pos = end;
        m->exts[i + 1U].size -= len;
        m->count++;
        return 0;
      }
      if(end == ee)
      {
        /* Merge right if possible */
        if(i + 1U < m->count && m->exts[i + 1U].status == new_status)
        {
          m->exts[i].size -= len;
          m->exts[i + 1U].pos -= len;
          m->exts[i + 1U].size += len;
          return 0;
        }
        if(td_map_ensure(m, m->count + 1U) != 0)
          return -1;
        memmove(&m->exts[i + 2U], &m->exts[i + 1U], (m->count - i - 1U) * sizeof(*m->exts));
        m->exts[i].size -= len;
        m->exts[i + 1U].pos = off;
        m->exts[i + 1U].size = len;
        m->exts[i + 1U].status = new_status;
        m->count++;
        return 0;
      }
      /* Split middle into 3 extents */
      if(td_map_ensure(m, m->count + 2U) != 0)
        return -1;
      memmove(&m->exts[i + 3U], &m->exts[i + 1U], (m->count - i - 1U) * sizeof(*m->exts));
      {
        const char old_st = m->exts[i].status;
        m->exts[i].size = off - ep;
        m->exts[i + 1U].pos = off;
        m->exts[i + 1U].size = len;
        m->exts[i + 1U].status = new_status;
        m->exts[i + 2U].pos = end;
        m->exts[i + 2U].size = ee - end;
        m->exts[i + 2U].status = old_st;
        m->count += 2U;
      }
      return 0;
    }
  }

  /* General path: spans multiple extents */
  out_cap = m->count + 4U;
  out = (td_map_ext_t *)malloc(out_cap * sizeof(*out));
  if(out == NULL)
    return -1;
  {
    int inserted = 0;
    for(i = 0; i < m->count; i++)
    {
      const uint64_t ep = m->exts[i].pos;
      const uint64_t ee = ep + m->exts[i].size;
      if(ee <= off)
      {
        out[out_n++] = m->exts[i];
      }
      else if(ep >= end)
      {
        if(!inserted)
        {
          out[out_n].pos = off; out[out_n].size = len; out[out_n].status = new_status;
          out_n++;
          inserted = 1;
        }
        out[out_n++] = m->exts[i];
      }
      else
      {
        if(ep < off)
        {
          out[out_n].pos = ep; out[out_n].size = off - ep; out[out_n].status = m->exts[i].status;
          out_n++;
        }
        if(!inserted)
        {
          out[out_n].pos = off; out[out_n].size = len; out[out_n].status = new_status;
          out_n++;
          inserted = 1;
        }
        if(ee > end)
        {
          out[out_n].pos = end; out[out_n].size = ee - end; out[out_n].status = m->exts[i].status;
          out_n++;
        }
      }
    }
    if(!inserted)
    {
      out[out_n].pos = off; out[out_n].size = len; out[out_n].status = new_status;
      out_n++;
    }
  }
  free(m->exts);
  m->exts = out;
  m->count = out_n;
  m->cap = out_cap;
  td_map_coalesce(m);
  return 0;
}

static void td_map_stats(const td_map_t *m, uint64_t *rescued, uint64_t *bad, uint64_t *remaining)
{
  size_t i;
  uint64_t r = 0, b = 0, rem = 0;
  for(i = 0; i < m->count; i++)
  {
    switch(m->exts[i].status)
    {
      case '+': r += m->exts[i].size; break;
      case '-': b += m->exts[i].size; break;
      default:  rem += m->exts[i].size; break;
    }
  }
  if(rescued) *rescued = r;
  if(bad) *bad = b;
  if(remaining) *remaining = rem;
}

static int td_map_load(td_map_t *m, const char *path)
{
  FILE *fp = fopen(path, "r");
  char line[512];
  int saw_status = 0;
  if(fp == NULL)
    return 0; /* New mapfile */
  while(fgets(line, sizeof(line), fp) != NULL)
  {
    char *p = line, *e1 = NULL, *e2 = NULL;
    uint64_t pos, sz;
    char st;
    while(*p == ' ' || *p == '\t') p++;
    if(*p == '#' || *p == '\n' || *p == '\r' || *p == '\0')
      continue;
    if(!saw_status)
    {
      saw_status = 1;
      continue;
    }
    pos = (uint64_t)strtoull(p, &e1, 0);
    if(e1 == p) continue;
    p = e1;
    while(*p == ' ' || *p == '\t') p++;
    sz = (uint64_t)strtoull(p, &e2, 0);
    if(e2 == p || sz == 0) continue;
    p = e2;
    while(*p == ' ' || *p == '\t') p++;
    st = *p;
    if(st == '+' || st == '?' || st == '*' || st == '/' || st == '-')
      (void)td_map_set_range(m, pos, sz, st);
  }
  fclose(fp);
  return 1;
}

static int td_map_save_atomic(const td_map_t *m, const char *path,
                              uint64_t cur_pos, char cur_status, unsigned int cur_pass,
                              const char *src_path, const char *dst_path)
{
  char tmp_path[2200];
  FILE *fp = NULL;
  size_t i;
  int ok = 1;

  if(path == NULL || path[0] == '\0')
    return 0;
  if(snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%lu", path, (unsigned long)getpid()) >= (int)sizeof(tmp_path))
    return -1;
#if !defined(__MINGW32__) && !defined(_WIN32) && defined(HAVE_FCNTL_H)
  {
    int flags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    int fd = open(tmp_path, flags, 0644);
    if(fd < 0)
      return -1;
    fp = fdopen(fd, "wb");
    if(fp == NULL)
    {
      close(fd);
      (void)unlink(tmp_path);
      return -1;
    }
  }
#else
  fp = fopen(tmp_path, "wb");
  if(fp == NULL)
    return -1;
#endif

  fprintf(fp, "# Mapfile. Created by TestDisk-NG %s\n", VERSION);
  fprintf(fp, "# Command line: testdisk-ng --image %s %s\n", src_path, dst_path);
  fprintf(fp, "# current_pos  current_status  current_pass\n");
  fprintf(fp, "0x%08llX     %c               %u\n",
          (unsigned long long)cur_pos, cur_status, cur_pass);
  fprintf(fp, "#      pos        size  status\n");
  for(i = 0; i < m->count; i++)
  {
    fprintf(fp, "0x%08llX  0x%08llX  %c\n",
            (unsigned long long)m->exts[i].pos,
            (unsigned long long)m->exts[i].size,
            m->exts[i].status);
  }

  if(ferror(fp) || fflush(fp) != 0)
    ok = 0;
#if !defined(__MINGW32__) && !defined(_WIN32)
  if(ok && fsync(fileno(fp)) != 0)
    ok = 0;
#endif
  if(fclose(fp) != 0)
    ok = 0;
  if(!ok)
  {
    (void)unlink(tmp_path);
    return -1;
  }
#if defined(__MINGW32__) || defined(_WIN32)
  (void)unlink(path);
#endif
  if(rename(tmp_path, path) != 0)
  {
    (void)unlink(tmp_path);
    return -1;
  }
  return 0;
}

static int td_pwrite_all(int fd, const void *buf, size_t len, uint64_t off)
{
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0;
  while(done < len)
  {
#if defined(__MINGW32__) || defined(_WIN32)
    if(lseek(fd, (off_t)(off + done), SEEK_SET) == (off_t)-1)
      return -1;
    {
      ssize_t w = write(fd, p + done, len - done);
      if(w <= 0)
      {
        if(w < 0 && errno == EINTR) continue;
        return -1;
      }
      done += (size_t)w;
    }
#else
    ssize_t w = pwrite(fd, p + done, len - done, (off_t)(off + done));
    if(w <= 0)
    {
      if(w < 0 && errno == EINTR) continue;
      return -1;
    }
    done += (size_t)w;
#endif
  }
  return 0;
}

static void td_emit_progress(int progress_json, int json_output, const char *phase,
                             const td_map_t *m, uint64_t start_rescued, time_t t0, time_t now,
                             unsigned int sector_size)
{
  uint64_t rescued = 0, bad = 0, rem = 0;
  const double elapsed = (now > t0) ? (double)(now - t0) : 0.0;
  double mb_s = 0.0, pct = 100.0;
  long long eta = 0;

  td_map_stats(m, &rescued, &bad, &rem);
  if(m->total_size > 0)
    pct = 100.0 * (double)(rescued + bad) / (double)m->total_size;
  if(elapsed > 0.0 && rescued > start_rescued)
  {
    const double bps = (double)(rescued - start_rescued) / elapsed;
    mb_s = bps / (1024.0 * 1024.0);
    if(bps > 1.0 && rem > 0)
      eta = (long long)((double)rem / bps);
  }

  if(progress_json)
  {
    const char *ev = (strcmp(phase, "done") == 0) ? "done" : "progress";
    fprintf(stderr,
            "{\"event\":\"%s\",\"tool\":\"testdisk-ng\",\"command\":\"image\",\"phase\":\"%s\","
            "\"bytes_rescued\":%llu,\"bytes_bad\":%llu,\"bytes_remaining\":%llu,\"bytes_total\":%llu,"
            "\"bad_sectors\":%llu,\"pct\":%.2f,\"mb_s\":%.2f,\"eta_sec\":%lld}\n",
            ev, phase,
            (unsigned long long)rescued, (unsigned long long)bad,
            (unsigned long long)rem, (unsigned long long)m->total_size,
            (unsigned long long)(sector_size > 0 ? bad / sector_size : 0ULL),
            pct, mb_s, eta);
    fflush(stderr);
  }
  else if(!json_output)
  {
    fprintf(stderr, "\r[%s] %.1f%% | rescued %.1f / %.1f MiB | bad %llu sectors | %.1f MiB/s | ETA %llds   ",
            phase, pct,
            (double)rescued / (1024.0 * 1024.0),
            (double)m->total_size / (1024.0 * 1024.0),
            (unsigned long long)(sector_size > 0 ? bad / sector_size : 0ULL),
            mb_s, eta);
    fflush(stderr);
  }
}

static void td_print_image_json(int ok, int interrupted, const char *src_path, const char *dst_path,
                                const char *map_path, const td_map_t *m, unsigned int sector_size,
                                long long elapsed, double mb_s, const char *err)
{
  uint64_t rescued = 0, bad = 0, rem = 0;
  td_map_stats(m, &rescued, &bad, &rem);
  fputs("{\n  \"tool\": \"testdisk-ng\",\n  \"command\": \"image\",\n  \"ok\": ", stdout);
  fputs(ok ? "true" : "false", stdout);
  fputs(",\n  \"interrupted\": ", stdout);
  fputs(interrupted ? "true" : "false", stdout);
  fputs(",\n  \"source\": ", stdout); json_write_escaped_str(stdout, src_path);
  fputs(",\n  \"destination\": ", stdout); json_write_escaped_str(stdout, dst_path);
  fputs(",\n  \"mapfile\": ", stdout); json_write_escaped_str(stdout, map_path);
  fprintf(stdout, ",\n  \"total_bytes\": %llu,\n  \"rescued_bytes\": %llu,\n  \"bad_bytes\": %llu,"
                  "\n  \"remaining_bytes\": %llu,\n  \"bad_sectors\": %llu,\n  \"sector_size\": %u,"
                  "\n  \"elapsed_sec\": %lld,\n  \"mb_s\": %.2f",
          (unsigned long long)m->total_size,
          (unsigned long long)rescued, (unsigned long long)bad,
          (unsigned long long)rem,
          (unsigned long long)(sector_size > 0 ? bad / sector_size : 0ULL),
          sector_size, elapsed, mb_s);
  if(err != NULL && err[0] != '\0')
  {
    fputs(",\n  \"error\": ", stdout);
    json_write_escaped_str(stdout, err);
  }
  fputs("\n}\n", stdout);
  fflush(stdout);
}

int testdisk_image_disk(const char *src_path,
                        const char *dst_path,
                        const char *mapfile_path,
                        unsigned int forced_sector_size,
                        int allow_same_device,
                        int json_output,
                        int progress_json,
                        int verbose)
{
  char auto_map[2048];
  const char *eff_map = mapfile_path;
  disk_t *disk = NULL;
  td_map_t map;
  int dst_fd = -1;
  uint8_t *buf = NULL;
  uint8_t *zero_sec = NULL;
  unsigned int ss = 512U;
  char err[512] = "";
  time_t t0 = 0, last_prog = 0, last_ckpt = 0;
  uint64_t start_rescued = 0;
  int interrupted = 0;
  int rc = 1;

  memset(&map, 0, sizeof(map));

  if(src_path == NULL || src_path[0] == '\0' || dst_path == NULL || dst_path[0] == '\0')
  {
    snprintf(err, sizeof(err), "Usage: testdisk-ng --image <source> <dest.img> [--mapfile <file.map>]");
    goto finish;
  }
  if(eff_map == NULL || eff_map[0] == '\0')
  {
    if(snprintf(auto_map, sizeof(auto_map), "%s.map", dst_path) >= (int)sizeof(auto_map))
    {
      snprintf(err, sizeof(err), "Destination path too long for auto mapfile");
      goto finish;
    }
    eff_map = auto_map;
  }

  /* 1. Open source strictly read-only */
  disk = file_test_availability(src_path, verbose, TESTDISK_O_RDONLY);
  if(disk == NULL)
  {
    if(!json_output)
      td_print_open_error(stderr, src_path, errno, "testdisk-ng");
    snprintf(err, sizeof(err), "Cannot open source '%s': %s", src_path, strerror(errno));
    goto finish;
  }
  if(forced_sector_size > 0)
    disk->sector_size = forced_sector_size;
  ss = (disk->sector_size >= 512U && disk->sector_size <= 65536U) ? disk->sector_size : 512U;

  if(disk->disk_size == 0)
  {
    snprintf(err, sizeof(err), "Source '%s' has zero size", src_path);
    goto finish;
  }

  /* 2. Safety checks: reject symlink/dir target, same file, same physical device, insufficient free space */
  {
    struct stat st_src, st_dst;
    uint64_t existing_dst_bytes = 0;
    uint64_t free_bytes = 0;
    char resolved_dir[2048] = "";

#if defined(HAVE_LSTAT) && !defined(__MINGW32__) && !defined(_WIN32)
    if(lstat(dst_path, &st_dst) == 0)
    {
      if(S_ISLNK(st_dst.st_mode) || S_ISDIR(st_dst.st_mode))
      {
        snprintf(err, sizeof(err), "Refusing destination '%s': target is a symlink or directory", dst_path);
        goto finish;
      }
      if(S_ISREG(st_dst.st_mode) && st_dst.st_size > 0)
        existing_dst_bytes = (uint64_t)st_dst.st_size;
      if(stat(src_path, &st_src) == 0 && st_src.st_dev == st_dst.st_dev && st_src.st_ino == st_dst.st_ino)
      {
        snprintf(err, sizeof(err), "Refusing destination '%s': identical to source file", dst_path);
        goto finish;
      }
    }
#else
    if(stat(dst_path, &st_dst) == 0 && S_ISREG(st_dst.st_mode) && st_dst.st_size > 0)
      existing_dst_bytes = (uint64_t)st_dst.st_size;
#endif

    if(!allow_same_device && td_is_same_device_dest(disk, dst_path, resolved_dir, sizeof(resolved_dir)))
    {
      snprintf(err, sizeof(err),
               "Safety refusal: destination '%s' (on '%s') is on the SAME physical disk as source '%s'. "
               "Image to a different drive, or pass --allow-same-device to override.",
               dst_path, resolved_dir, src_path);
      goto finish;
    }

    if(td_get_dest_free_bytes(dst_path, &free_bytes, resolved_dir, sizeof(resolved_dir)))
    {
      if(disk->disk_size > existing_dst_bytes && (disk->disk_size - existing_dst_bytes) > free_bytes)
      {
        snprintf(err, sizeof(err),
                 "Insufficient free space on '%s': need %llu bytes more, only %llu bytes available",
                 resolved_dir,
                 (unsigned long long)(disk->disk_size - existing_dst_bytes),
                 (unsigned long long)free_bytes);
        goto finish;
      }
    }
  }

  /* 3. Initialize or load existing mapfile */
  if(td_map_init(&map, disk->disk_size) != 0)
  {
    snprintf(err, sizeof(err), "Out of memory initializing mapfile");
    goto finish;
  }
  (void)td_map_load(&map, eff_map);
  td_map_stats(&map, &start_rescued, NULL, NULL);

  /* 4. Open destination image (preserving existing data on resume) */
  {
    int flags = O_RDWR | O_CREAT;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_BINARY
    flags |= O_BINARY;
#endif
    dst_fd = open(dst_path, flags, 0644);
    if(dst_fd < 0)
    {
      snprintf(err, sizeof(err), "Cannot open destination '%s': %s", dst_path, strerror(errno));
      goto finish;
    }
  }

  buf = (uint8_t *)malloc(IMG_CHUNK_SIZE);
  zero_sec = (uint8_t *)calloc(1U, ss);
  if(buf == NULL || zero_sec == NULL)
  {
    snprintf(err, sizeof(err), "Out of memory allocating imaging buffers");
    goto finish;
  }

  t0 = time(NULL);
  last_prog = t0;
  last_ckpt = t0;

  /* ---------------- PHASE 1: FAST COPY (1 MiB, exponential backoff on I/O error) ---------------- */
  {
    uint64_t skip = IMG_SKIP_MIN;
    uint64_t pos = 0;
    while(!need_to_stop && pos < map.total_size)
    {
      /* Advance pos to next '?' extent */
      size_t ei;
      uint64_t next_pos = map.total_size;
      uint64_t ext_end = map.total_size;
      for(ei = 0; ei < map.count; ei++)
      {
        if(map.exts[ei].status == '?' && map.exts[ei].pos + map.exts[ei].size > pos)
        {
          next_pos = (map.exts[ei].pos > pos) ? map.exts[ei].pos : pos;
          ext_end = map.exts[ei].pos + map.exts[ei].size;
          break;
        }
      }
      if(next_pos >= map.total_size)
        break;
      pos = next_pos;

      while(!need_to_stop && pos < ext_end)
      {
        uint64_t remain = ext_end - pos;
        size_t chunk = (remain < IMG_CHUNK_SIZE) ? (size_t)remain : IMG_CHUNK_SIZE;
        int r = disk->pread(disk, buf, (unsigned int)chunk, pos);
        if(r == (int)chunk)
        {
          if(td_pwrite_all(dst_fd, buf, chunk, pos) != 0)
          {
            snprintf(err, sizeof(err), "Destination write error at offset %llu: %s",
                     (unsigned long long)pos, strerror(errno));
            goto finish;
          }
          (void)td_map_set_range(&map, pos, chunk, '+');
          pos += chunk;
          skip = IMG_SKIP_MIN;
        }
        else
        {
          /* Mark failed block non-trimmed and skip ahead to rescue healthy regions first */
          (void)td_map_set_range(&map, pos, chunk, '*');
          pos += chunk;
          if(skip < ext_end - pos)
            pos += skip;
          else
            pos = ext_end;
          if(skip < IMG_SKIP_MAX)
            skip *= 2ULL;
        }

        {
          const time_t now = time(NULL);
          if(now - last_prog >= 1)
          {
            td_emit_progress(progress_json, json_output, "copy", &map, start_rescued, t0, now, ss);
            last_prog = now;
          }
          if(now - last_ckpt >= IMG_CHECKPOINT_SEC)
          {
            (void)td_map_save_atomic(&map, eff_map, pos, '?', 1U, src_path, dst_path);
            last_ckpt = now;
          }
        }
      }
    }
    /* Second pass over skipped '?' gaps (linear without skipping) */
    pos = 0;
    while(!need_to_stop && pos < map.total_size)
    {
      size_t ei;
      uint64_t next_pos = map.total_size, ext_end = map.total_size;
      for(ei = 0; ei < map.count; ei++)
      {
        if(map.exts[ei].status == '?' && map.exts[ei].pos + map.exts[ei].size > pos)
        {
          next_pos = (map.exts[ei].pos > pos) ? map.exts[ei].pos : pos;
          ext_end = map.exts[ei].pos + map.exts[ei].size;
          break;
        }
      }
      if(next_pos >= map.total_size)
        break;
      pos = next_pos;
      while(!need_to_stop && pos < ext_end)
      {
        uint64_t remain = ext_end - pos;
        size_t chunk = (remain < IMG_CHUNK_SIZE) ? (size_t)remain : IMG_CHUNK_SIZE;
        int r = disk->pread(disk, buf, (unsigned int)chunk, pos);
        if(r == (int)chunk)
        {
          if(td_pwrite_all(dst_fd, buf, chunk, pos) != 0)
          {
            snprintf(err, sizeof(err), "Destination write error at offset %llu: %s",
                     (unsigned long long)pos, strerror(errno));
            goto finish;
          }
          (void)td_map_set_range(&map, pos, chunk, '+');
        }
        else
        {
          (void)td_map_set_range(&map, pos, chunk, '*');
        }
        pos += chunk;
      }
    }
    (void)td_map_save_atomic(&map, eff_map, map.total_size, '*', 1U, src_path, dst_path);
  }

  /* ---------------- PHASE 2: TRIM NON-TRIMMED ('*') EDGES AT SECTOR GRANULARITY ---------------- */
  while(!need_to_stop)
  {
    size_t ei;
    int found = 0;
    uint64_t bpos = 0, bsize = 0;
    for(ei = 0; ei < map.count; ei++)
    {
      if(map.exts[ei].status == '*')
      {
        bpos = map.exts[ei].pos;
        bsize = map.exts[ei].size;
        found = 1;
        break;
      }
    }
    if(!found)
      break;

    {
      uint64_t lo = bpos;
      uint64_t hi = bpos + bsize;
      /* Trim from front */
      while(!need_to_stop && lo < hi)
      {
        const size_t step = (hi - lo < ss) ? (size_t)(hi - lo) : ss;
        if(disk->pread(disk, buf, (unsigned int)step, lo) == (int)step)
        {
          if(td_pwrite_all(dst_fd, buf, step, lo) != 0)
          {
            snprintf(err, sizeof(err), "Destination write error during trim: %s", strerror(errno));
            goto finish;
          }
          (void)td_map_set_range(&map, lo, step, '+');
          lo += step;
        }
        else
        {
          break;
        }
      }
      /* Trim from back */
      while(!need_to_stop && hi > lo)
      {
        const size_t step = (hi - lo < ss) ? (size_t)(hi - lo) : ss;
        const uint64_t off = hi - step;
        if(disk->pread(disk, buf, (unsigned int)step, off) == (int)step)
        {
          if(td_pwrite_all(dst_fd, buf, step, off) != 0)
          {
            snprintf(err, sizeof(err), "Destination write error during trim: %s", strerror(errno));
            goto finish;
          }
          (void)td_map_set_range(&map, off, step, '+');
          hi -= step;
        }
        else
        {
          break;
        }
      }
      /* Remaining interior becomes non-scraped '/' */
      if(hi > lo)
        (void)td_map_set_range(&map, lo, hi - lo, '/');
    }

    {
      const time_t now = time(NULL);
      if(now - last_prog >= 1)
      {
        td_emit_progress(progress_json, json_output, "trim", &map, start_rescued, t0, now, ss);
        last_prog = now;
      }
      if(now - last_ckpt >= IMG_CHECKPOINT_SEC)
      {
        (void)td_map_save_atomic(&map, eff_map, bpos, '*', 1U, src_path, dst_path);
        last_ckpt = now;
      }
    }
  }

  /* ---------------- PHASE 3: SCRAPE ('/') SECTOR BY SECTOR WITH RETRIES ---------------- */
  while(!need_to_stop)
  {
    size_t ei;
    int found = 0;
    uint64_t bpos = 0, bsize = 0;
    for(ei = 0; ei < map.count; ei++)
    {
      if(map.exts[ei].status == '/')
      {
        bpos = map.exts[ei].pos;
        bsize = map.exts[ei].size;
        found = 1;
        break;
      }
    }
    if(!found)
      break;

    {
      uint64_t cur = bpos;
      const uint64_t end = bpos + bsize;
      while(!need_to_stop && cur < end)
      {
        const size_t step = (end - cur < ss) ? (size_t)(end - cur) : ss;
        unsigned int attempt;
        int ok = 0;
        for(attempt = 0; attempt < IMG_SCRAPE_RETRIES && !need_to_stop; attempt++)
        {
          if(disk->pread(disk, buf, (unsigned int)step, cur) == (int)step)
          {
            ok = 1;
            break;
          }
        }
        if(ok)
        {
          if(td_pwrite_all(dst_fd, buf, step, cur) != 0)
          {
            snprintf(err, sizeof(err), "Destination write error during scrape: %s", strerror(errno));
            goto finish;
          }
          (void)td_map_set_range(&map, cur, step, '+');
        }
        else
        {
          /* Zero-fill bad sector to keep destination image aligned */
          if(td_pwrite_all(dst_fd, zero_sec, step, cur) != 0)
          {
            snprintf(err, sizeof(err), "Destination write error zero-filling bad sector: %s", strerror(errno));
            goto finish;
          }
          (void)td_map_set_range(&map, cur, step, '-');
        }
        cur += step;
      }
    }

    {
      const time_t now = time(NULL);
      if(now - last_prog >= 1)
      {
        td_emit_progress(progress_json, json_output, "scrape", &map, start_rescued, t0, now, ss);
        last_prog = now;
      }
      if(now - last_ckpt >= IMG_CHECKPOINT_SEC)
      {
        (void)td_map_save_atomic(&map, eff_map, bpos, '/', 1U, src_path, dst_path);
        last_ckpt = now;
      }
    }
  }

  interrupted = (need_to_stop != 0);
  (void)td_map_save_atomic(&map, eff_map, map.total_size, interrupted ? '?' : '+', 1U, src_path, dst_path);
#if !defined(__MINGW32__) && !defined(_WIN32)
  (void)fsync(dst_fd);
#endif
  td_emit_progress(progress_json, json_output, interrupted ? "interrupted" : "done",
                   &map, start_rescued, t0, time(NULL), ss);
  rc = interrupted ? 2 : 0;

finish:
  if(dst_fd >= 0)
    close(dst_fd);
  if(disk != NULL)
    disk->clean(disk);
  free(buf);
  free(zero_sec);

  {
    const time_t t1 = time(NULL);
    const long long elapsed = (t1 >= t0 && rc != 1) ? (long long)(t1 - t0) : 0LL;
    uint64_t rescued = 0, bad = 0, rem = 0;
    double mb_s = 0.0;
    td_map_stats(&map, &rescued, &bad, &rem);
    if(elapsed > 0 && rescued > start_rescued)
      mb_s = ((double)(rescued - start_rescued) / (double)elapsed) / (1024.0 * 1024.0);

    if(json_output)
    {
      td_print_image_json(rc == 0, interrupted, src_path ? src_path : "", dst_path ? dst_path : "",
                          eff_map ? eff_map : "", &map, ss, elapsed, mb_s, err);
    }
    else if(rc == 0 || rc == 2)
    {
      fprintf(stderr, "\n");
      printf("%s: %s -> %s\n", interrupted ? "Imaging paused (resumable)" : "Imaging complete",
             src_path, dst_path);
      printf("  Mapfile   : %s\n", eff_map);
      printf("  Rescued   : %llu / %llu bytes (%.2f%%)\n",
             (unsigned long long)rescued, (unsigned long long)map.total_size,
             map.total_size > 0 ? (100.0 * (double)rescued / (double)map.total_size) : 100.0);
      printf("  Bad       : %llu bytes (%llu sectors)\n",
             (unsigned long long)bad, (unsigned long long)(ss > 0 ? bad / ss : 0ULL));
      if(rem > 0)
        printf("  Remaining : %llu bytes (re-run the same command to resume)\n", (unsigned long long)rem);
      else
        printf("  Next step : photorec-ng --mapfile %s %s\n", eff_map, dst_path);
    }
    else
    {
      fprintf(stderr, "testdisk-ng --image failed: %s\n", err);
    }
  }
  td_map_free(&map);
  return rc;
}
