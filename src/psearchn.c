/*

    File: psearchn.c

    Copyright (C) 1998-2013 Christophe GRENIER <grenier@cgsecurity.org>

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

#if defined(DISABLED_FOR_FRAMAC)
#undef HAVE_NCURSES
#endif

#include <stdio.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_TIME_H
#include <time.h>
#endif
#ifdef HAVE_SYS_TIME_H
#include <sys/time.h>
#endif
#ifdef HAVE_WINDEF_H
#include <windef.h>
#endif
#ifdef HAVE_WINBASE_H
#include <stdarg.h>
#include <winbase.h>
#endif
#include "types.h"
#include "common.h"
#include "intrf.h"
#include <errno.h>
#include "dir.h"
#include "fat.h"
#include "fat_dir.h"
#include "list.h"
#include "filegen.h"
#include "photorec.h"
#include "sessionp.h"
#include "log.h"
#include "file_tar.h"
#include "pnext.h"
#include "file_found.h"
#include "psearch.h"
#ifdef HAVE_NCURSES
#include "intrfn.h"
#include "phnc.h"
#endif
#include "psearchn.h"
#include "photorec_check_header.h"
#include "phreport.h"

extern const file_hint_t file_hint_mov;
#include <signal.h>
#if defined(HAVE_PTHREAD) && !defined(DISABLED_FOR_FRAMAC)
#include <pthread.h>
#endif
#define READ_SIZE (4*1024*1024)
extern volatile sig_atomic_t need_to_stop;

#ifndef DISABLED_FOR_FRAMAC
typedef struct {
  disk_t *disk;
  unsigned int blocksize;
  unsigned int io_read_size;
  unsigned int read_size;
  unsigned int buffer_size;
  unsigned int nblocks;
  unsigned char *raw[2];
  unsigned char *buf[2];
  uint8_t *cand_flags[2];
  int all_zero[2];
  int active;
  int use_thread;
#ifdef HAVE_PTHREAD
  pthread_t thread;
  pthread_mutex_t mu;
  pthread_cond_t cv_worker;
  pthread_cond_t cv_main;
  int shutdown;
  int busy;
  int req_pending;
  int req_slot;
  uint64_t req_offset;
  unsigned int req_len;
  int ready;
  int ready_slot;
  uint64_t ready_offset;
  unsigned int ready_len;
  int ready_ret;
  uint64_t ready_bad_sectors;
  unsigned int ready_consec_errors;
#endif
} ph_reader_t;

static unsigned int ph_calc_read_len(const uint64_t off,
                                     const alloc_data_t *list_search_space,
                                     const alloc_data_t *cur_sp,
                                     const unsigned int io_read_size)
{
  uint64_t contig_end;
  const alloc_data_t *sp = cur_sp;
  if(sp == NULL || sp == list_search_space || sp->end < off)
    return io_read_size;
  contig_end = sp->end;
  while(contig_end - off + 1ULL < (uint64_t)io_read_size &&
        sp->list.next != &list_search_space->list)
  {
    const alloc_data_t *nxt = td_list_entry_const(sp->list.next, const alloc_data_t, list);
    if(contig_end == UINT64_MAX || nxt->start != contig_end + 1ULL)
      break;
    contig_end = nxt->end;
    sp = nxt;
  }
  {
    const uint64_t avail = (contig_end < UINT64_MAX) ? ((contig_end - off) + 1ULL) : UINT64_MAX;
    if(avail < (uint64_t)io_read_size)
      return (avail > 0ULL) ? (unsigned int)avail : 1u;
  }
  return io_read_size;
}

#ifdef HAVE_PTHREAD
static void *ph_reader_worker(void *arg)
{
  ph_reader_t *r = (ph_reader_t *)arg;
  pthread_mutex_lock(&r->mu);
  for(;;)
  {
    int slot;
    uint64_t off;
    unsigned int rlen;
    int ret;
    int all_zero;
    uint64_t bad_sec;
    unsigned int consec_err;
    unsigned int valid_bytes;
    while(!r->req_pending && !r->shutdown)
      pthread_cond_wait(&r->cv_worker, &r->mu);
    if(r->shutdown)
      break;
    slot = r->req_slot;
    off = r->req_offset;
    rlen = r->req_len;
    r->req_pending = 0;
    r->busy = 1;
    pthread_mutex_unlock(&r->mu);

    ret = r->disk->pread(r->disk, r->buf[slot] + r->blocksize, rlen, off);
    valid_bytes = (ret > 0) ? (unsigned int)ret : 0u;
    if(valid_bytes < r->io_read_size)
      memset(r->buf[slot] + r->blocksize + valid_bytes, 0, r->io_read_size - valid_bytes);
    bad_sec = r->disk->total_bad_sectors;
    consec_err = (r->disk->consecutive_read_errors > 0) ? (unsigned int)r->disk->consecutive_read_errors : 0u;
    all_zero = fast_sig_scan_blocks_mt(r->buf[slot] + r->blocksize,
                                       r->io_read_size,
                                       valid_bytes,
                                       r->blocksize, r->read_size,
                                       r->nblocks, 0, r->cand_flags[slot]);

    pthread_mutex_lock(&r->mu);
    r->all_zero[slot] = all_zero;
    r->busy = 0;
    r->ready = 1;
    r->ready_slot = slot;
    r->ready_offset = off;
    r->ready_len = rlen;
    r->ready_ret = ret;
    r->ready_bad_sectors = bad_sec;
    r->ready_consec_errors = consec_err;
    pthread_cond_signal(&r->cv_main);
  }
  pthread_mutex_unlock(&r->mu);
  return NULL;
}
#endif

static void ph_reader_init(ph_reader_t *r, disk_t *disk,
                           const unsigned int blocksize,
                           const unsigned int io_read_size,
                           const unsigned int read_size)
{
  memset(r, 0, sizeof(*r));
  r->disk = disk;
  r->blocksize = blocksize;
  r->io_read_size = io_read_size;
  r->read_size = read_size;
  r->buffer_size = blocksize + io_read_size;
  r->nblocks = (io_read_size > read_size) ? ((io_read_size - read_size) / blocksize) : 1U;
  {
    const unsigned int pad = (blocksize < 4096U) ? 4096U : ((blocksize + 4095U) & ~4095U);
    const size_t alloc_sz = (size_t)pad + (size_t)io_read_size;
    int s;
    for(s = 0; s < 2; s++)
    {
      void *aligned_p = NULL;
#if defined(_POSIX_VERSION) && _POSIX_VERSION >= 200112L && !defined(__MINGW32__) && !defined(DJGPP)
      if(posix_memalign(&aligned_p, 4096U, alloc_sz) == 0 && aligned_p != NULL)
      {
        memset(aligned_p, 0, alloc_sz);
        r->raw[s] = (unsigned char *)aligned_p;
      }
      else
#endif
      {
        r->raw[s] = (unsigned char *)MALLOC(alloc_sz);
      }
      r->buf[s] = r->raw[s] + (pad - blocksize);
    }
  }
  r->cand_flags[0] = (uint8_t *)MALLOC(r->nblocks);
  r->cand_flags[1] = (uint8_t *)MALLOC(r->nblocks);
  r->active = 0;
  r->use_thread = 0;
#ifdef HAVE_PTHREAD
  if(pthread_mutex_init(&r->mu, NULL) == 0)
  {
    if(pthread_cond_init(&r->cv_worker, NULL) == 0)
    {
      if(pthread_cond_init(&r->cv_main, NULL) == 0)
      {
        if(pthread_create(&r->thread, NULL, ph_reader_worker, r) == 0)
        {
          r->use_thread = 1;
        }
        else
        {
          pthread_cond_destroy(&r->cv_main);
          pthread_cond_destroy(&r->cv_worker);
          pthread_mutex_destroy(&r->mu);
        }
      }
      else
      {
        pthread_cond_destroy(&r->cv_worker);
        pthread_mutex_destroy(&r->mu);
      }
    }
    else
    {
      pthread_mutex_destroy(&r->mu);
    }
  }
#endif
}

static int ph_reader_fetch(ph_reader_t *r, const uint64_t off, const unsigned int rlen,
                           unsigned char **out_buf,
                           const uint8_t **out_flags, int *out_all_zero,
                           uint64_t *out_bad_sectors, unsigned int *out_consec_errors)
{
  int target;
  int ret;
  unsigned int valid_bytes;
#ifdef HAVE_PTHREAD
  if(r->use_thread)
  {
    uint64_t bad_sec;
    unsigned int consec_err;
    pthread_mutex_lock(&r->mu);
    while(r->busy || r->req_pending)
      pthread_cond_wait(&r->cv_main, &r->mu);
    if(r->ready && r->ready_offset == off && r->ready_len == rlen)
    {
      target = r->ready_slot;
      ret = r->ready_ret;
      bad_sec = r->ready_bad_sectors;
      consec_err = r->ready_consec_errors;
      r->ready = 0;
      r->active = target;
      pthread_mutex_unlock(&r->mu);
      *out_buf = r->buf[target];
      *out_flags = r->cand_flags[target];
      *out_all_zero = r->all_zero[target];
      if(out_bad_sectors != NULL) *out_bad_sectors = bad_sec;
      if(out_consec_errors != NULL) *out_consec_errors = consec_err;
      return ret;
    }
    r->ready = 0;
    target = 1 - r->active;
    r->req_slot = target;
    r->req_offset = off;
    r->req_len = rlen;
    r->req_pending = 1;
    pthread_cond_signal(&r->cv_worker);
    while(!r->ready)
      pthread_cond_wait(&r->cv_main, &r->mu);
    ret = r->ready_ret;
    bad_sec = r->ready_bad_sectors;
    consec_err = r->ready_consec_errors;
    r->ready = 0;
    r->active = target;
    pthread_mutex_unlock(&r->mu);
    *out_buf = r->buf[target];
    *out_flags = r->cand_flags[target];
    *out_all_zero = r->all_zero[target];
    if(out_bad_sectors != NULL) *out_bad_sectors = bad_sec;
    if(out_consec_errors != NULL) *out_consec_errors = consec_err;
    return ret;
  }
#endif
  target = 1 - r->active;
  ret = r->disk->pread(r->disk, r->buf[target] + r->blocksize, rlen, off);
  valid_bytes = (ret > 0) ? (unsigned int)ret : 0u;
  if(valid_bytes < r->io_read_size)
    memset(r->buf[target] + r->blocksize + valid_bytes, 0, r->io_read_size - valid_bytes);
  if(out_bad_sectors != NULL)
    *out_bad_sectors = r->disk->total_bad_sectors;
  if(out_consec_errors != NULL)
    *out_consec_errors = (r->disk->consecutive_read_errors > 0) ? (unsigned int)r->disk->consecutive_read_errors : 0u;
  r->all_zero[target] = fast_sig_scan_blocks_mt(
      r->buf[target] + r->blocksize, r->io_read_size,
      valid_bytes,
      r->blocksize, r->read_size,
      r->nblocks, 0, r->cand_flags[target]);
  r->active = target;
  *out_buf = r->buf[target];
  *out_flags = r->cand_flags[target];
  *out_all_zero = r->all_zero[target];
  return ret;
}

static void ph_reader_prefetch(ph_reader_t *r, const uint64_t off, const unsigned int rlen)
{
#ifdef HAVE_PTHREAD
  if(!r->use_thread)
    return;
  pthread_mutex_lock(&r->mu);
  if(!r->busy && !r->req_pending)
  {
    r->ready = 0;
    r->req_slot = 1 - r->active;
    r->req_offset = off;
    r->req_len = rlen;
    r->req_pending = 1;
    pthread_cond_signal(&r->cv_worker);
  }
  pthread_mutex_unlock(&r->mu);
#else
  (void)r;
  (void)off;
  (void)rlen;
#endif
}

static void ph_reader_destroy(ph_reader_t *r)
{
#ifdef HAVE_PTHREAD
  if(r->use_thread)
  {
    pthread_mutex_lock(&r->mu);
    r->shutdown = 1;
    pthread_cond_signal(&r->cv_worker);
    pthread_mutex_unlock(&r->mu);
    pthread_join(r->thread, NULL);
    pthread_cond_destroy(&r->cv_main);
    pthread_cond_destroy(&r->cv_worker);
    pthread_mutex_destroy(&r->mu);
    r->use_thread = 0;
  }
#endif
  free(r->raw[0]);
  free(r->raw[1]);
  free(r->cand_flags[0]);
  free(r->cand_flags[1]);
  r->raw[0] = NULL;
  r->raw[1] = NULL;
  r->buf[0] = NULL;
  r->buf[1] = NULL;
  r->cand_flags[0] = NULL;
  r->cand_flags[1] = NULL;
}

static inline unsigned int ph_zero_map_val(const struct ph_param *params, const uint64_t chunk_idx)
{
  if(params->zero_map == NULL || chunk_idx >= (uint64_t)params->zero_map_chunks)
    return 0u;
  return (unsigned int)((params->zero_map[chunk_idx >> 2] >> ((chunk_idx & 3ULL) * 2ULL)) & 3u);
}

static void ph_record_chunk_telemetry(struct ph_param *params, const unsigned char *data,
                                      unsigned int io_read_size, int read_ret, int chunk_all_zero,
                                      uint64_t offset, uint64_t part_end)
{
  uint64_t valid_len;
  unsigned int nsamples;
  if(params->status != STATUS_EXT2_OFF && params->status != STATUS_EXT2_ON &&
     params->status != STATUS_EXT2_OFF_SAVE_EVERYTHING && params->status != STATUS_EXT2_ON_SAVE_EVERYTHING)
    return;
  /* Avoid double-counting if SAVE_EVERYTHING runs after primary pass already recorded full scan */
  if((params->status == STATUS_EXT2_OFF_SAVE_EVERYTHING || params->status == STATUS_EXT2_ON_SAVE_EVERYTHING) &&
     params->scan_total_bytes > 0ULL && offset == 0ULL)
    return;
  if(read_ret <= 0)
    return;
  valid_len = (uint64_t)read_ret;
  if(part_end > offset && valid_len > part_end - offset)
    valid_len = part_end - offset;
  if(valid_len == 0ULL)
    return;
  (void)io_read_size;
  params->scan_total_bytes += valid_len;
  {
    const unsigned int target_samples = (params->scan_hist_samples < 8192ULL) ? 4096u : 256u;
    nsamples = (valid_len >= (uint64_t)target_samples) ? target_samples : (unsigned int)valid_len;
  }
  if(chunk_all_zero == 1)
  {
    params->scan_zero_bytes += valid_len;
    params->scan_byte_hist[0x00u] += (uint64_t)nsamples;
    params->scan_hist_samples += (uint64_t)nsamples;
  }
  else if(chunk_all_zero == 2)
  {
    params->scan_ff_bytes += valid_len;
    params->scan_byte_hist[0xFFu] += (uint64_t)nsamples;
    params->scan_hist_samples += (uint64_t)nsamples;
  }
  else
  {
    const uint64_t step = (nsamples > 0u && valid_len > (uint64_t)nsamples)
        ? ((valid_len / (uint64_t)nsamples) | 1ULL) : 1ULL;
    const uint64_t jitter = (((offset >> 12) * 2654435761ULL) % valid_len);
    unsigned int si;
    unsigned int s_zero = 0u;
    unsigned int s_ff = 0u;
    for(si = 0u; si < nsamples; si++)
    {
      const size_t pos = (size_t)((jitter + (uint64_t)si * step) % valid_len);
      const unsigned char b = data[pos];
      params->scan_byte_hist[b]++;
      if(b == 0x00u) s_zero++;
      else if(b == 0xFFu) s_ff++;
    }
    params->scan_hist_samples += (uint64_t)nsamples;
    if(nsamples > 0u)
    {
      params->scan_zero_bytes += (valid_len * (uint64_t)s_zero) / (uint64_t)nsamples;
      params->scan_ff_bytes   += (valid_len * (uint64_t)s_ff) / (uint64_t)nsamples;
    }
  }
}

pstatus_t ph_check_io_health(struct ph_param *params, uint64_t bad_sec,
                             unsigned int consec_err, int read_ret,
                             unsigned int expected_read, uint64_t offset)
{
  const uint64_t avail = (params->disk != NULL && offset < params->disk->disk_real_size)
      ? (params->disk->disk_real_size - offset) : 0ULL;
  const unsigned int want = (avail < (uint64_t)expected_read) ? (unsigned int)avail : expected_read;

  if(bad_sec > params->io_bad_sectors)
    params->io_bad_sectors = bad_sec;
  params->io_consec_errors = consec_err;
  if(want > 0u && (read_ret < 0 || (unsigned int)read_ret < want))
    params->io_failed_reads++;

  if(params->disk != NULL && params->disk->io_fatal_errno != 0)
  {
    const char *dev = (params->disk->device != NULL) ? params->disk->device : "drive";
    log_error("[DEVICE DISCONNECTED] Stopping scan on %s (errno=%d: %s).\n",
              dev, params->disk->io_fatal_errno, strerror(params->disk->io_fatal_errno));
    fprintf(stderr, "Error: Source device '%s' disconnected or became unreadable (%s). Stopping scan.\n",
            dev, strerror(params->disk->io_fatal_errno));
    params->offset = offset;
    params->io_user_aborted = 1;
    return PSTATUS_STOP;
  }

  if(params->io_err_warn_next == 0u)
    params->io_err_warn_next = 16u;
  if(consec_err >= params->io_err_warn_next || params->io_failed_reads >= params->io_err_warn_next)
  {
    const char *dev = (params->disk != NULL && params->disk->device != NULL) ? params->disk->device : "drive";
    const unsigned int err_cnt = (consec_err >= params->io_failed_reads) ? consec_err : params->io_failed_reads;
    log_warning("[DRIVE HEALTH WARNING] %u I/O read errors (%llu bad sectors total) on %s. "
                "Drive may be failing -- stop and image first with: ddrescue -d -r3 %s rescue.img rescue.map\n",
                err_cnt, (unsigned long long)params->io_bad_sectors, dev, dev);
    params->io_err_warn_next = (params->io_err_warn_next < 256u)
        ? (params->io_err_warn_next * 4u)
        : (params->io_err_warn_next + 256u);
    if(params->cmd_run != NULL && consec_err >= 512u)
    {
      fprintf(stderr, "Error: Aborting scan after %u consecutive I/O read errors on '%s'. "
                      "Image the failing drive first with GNU ddrescue.\n", consec_err, dev);
      params->offset = offset;
      params->io_user_aborted = 1;
      return PSTATUS_STOP;
    }
#ifdef HAVE_NCURSES
    if(params->cmd_run == NULL)
    {
      if(ask_confirmation("WARNING: %u I/O read errors (%llu bad sectors) on %s. "
                          "Drive may be failing! Stop now and image with GNU ddrescue first? (Y/N)",
                          err_cnt, (unsigned long long)params->io_bad_sectors, dev) != 0)
      {
        params->offset = offset;
        params->io_user_aborted = 1;
        return PSTATUS_STOP;
      }
      touchwin(stdscr);
      wrefresh(stdscr);
    }
#endif
  }
  return PSTATUS_OK;
}

static void ph_tally_skipped_empty(struct ph_param *params, uint64_t start_off, uint64_t skipped)
{
  uint64_t cur = start_off;
  uint64_t rem = skipped;
  params->scan_total_bytes += skipped;
  while(rem > 0ULL)
  {
    const uint64_t c = cur >> 20;
    const uint64_t next_bound = (c + 1ULL) << 20;
    const uint64_t take = (next_bound > cur && (next_bound - cur) < rem) ? (next_bound - cur) : rem;
    const unsigned int tag = ph_zero_map_val(params, c);
    const uint64_t ns = (take >= 1048576ULL) ? 64ULL : ((take >= 16384ULL) ? (take / 16384ULL) : 1ULL);
    if(tag == 2u)
    {
      params->scan_ff_bytes += take;
      params->scan_byte_hist[0xFFu] += ns;
    }
    else
    {
      params->scan_zero_bytes += take;
      params->scan_byte_hist[0x00u] += ns;
    }
    params->scan_hist_samples += ns;
    cur += take;
    rem -= take;
  }
}

static void ph_skip_zero_map(struct ph_param *params,
                             const alloc_data_t *list_search_space,
                             alloc_data_t **current_search_space_p,
                             uint64_t *offset_p,
                             const unsigned int blocksize,
                             const unsigned int read_size)
{
  const uint64_t part_end = (params->partition != NULL)
      ? (params->partition->part_offset + params->partition->part_size) : 0;
  const int track_tel = (params->status == STATUS_EXT2_OFF || params->status == STATUS_EXT2_ON);
  if(params->zero_map == NULL || params->zero_map_chunks == 0)
    return;
  while(*current_search_space_p != list_search_space)
  {
    alloc_data_t *sp = *current_search_space_p;
    const uint64_t off = *offset_p;
    const uint64_t c0 = off >> 20;
    const uint64_t end_req = (off <= UINT64_MAX - read_size) ? (off + read_size) : UINT64_MAX;
    uint64_t c_end;
    uint64_t zero_end;
    uint64_t sp_end_excl;
    if(off > sp->end || ph_zero_map_val(params, c0) == 0u)
      break;
    c_end = c0;
    while(ph_zero_map_val(params, c_end + 1ULL) != 0u)
      c_end++;
    zero_end = (c_end + 1ULL) << 20;
    if(zero_end < end_req && (part_end == 0 || zero_end < part_end))
      break;
    sp_end_excl = (sp->end < UINT64_MAX) ? (sp->end + 1ULL) : UINT64_MAX;
    if(zero_end >= sp_end_excl && (part_end == 0 || zero_end >= part_end ||
       (sp_end_excl <= UINT64_MAX - read_size && zero_end >= sp_end_excl + read_size)))
    {
      alloc_data_t *next_sp = td_list_next_entry(sp, list);
      if(track_tel && sp_end_excl > off)
        ph_tally_skipped_empty(params, off, sp_end_excl - off);
      *current_search_space_p = next_sp;
      if(next_sp != list_search_space)
        *offset_p = next_sp->start;
      continue;
    }
    if(zero_end > read_size && zero_end - read_size > off)
    {
      uint64_t limit = zero_end - read_size;
      uint64_t steps;
      if(limit > sp->end)
        limit = sp->end;
      if(limit > off)
      {
        steps = (limit - off) / blocksize;
        if(steps > 0)
        {
          const uint64_t skipped = steps * (uint64_t)blocksize;
          if(track_tel)
            ph_tally_skipped_empty(params, off, skipped);
          *offset_p = off + skipped;
        }
      }
    }
    break;
  }
}
#endif

pstatus_t photorec_aux(struct ph_param *params, const struct ph_options *options, alloc_data_t *list_search_space)
{
  pstatus_t ind_stop=PSTATUS_OK;
#ifndef DISABLED_FOR_FRAMAC
  uint64_t offset;
  unsigned char *buffer_start;
  unsigned char *buffer_olddata;
  unsigned char *buffer;
  const uint8_t *cand_flags = NULL;
  int chunk_all_zero = 0;
  unsigned int blk_idx = 0;
  uint64_t chunk_offset = 0;
  uint64_t chunk_valid_start = 0;
  uint64_t chunk_valid_end = 0;
  char *write_buf = (char *)MALLOC(262144);
  time_t start_time;
  time_t previous_time;
  time_t next_checkpoint;
  const unsigned int blocksize=params->blocksize;
  const unsigned int io_read_size=(blocksize>READ_SIZE?blocksize:READ_SIZE);
  const unsigned int buffer_size=blocksize + io_read_size;
  /*@ assert buffer_size==blocksize + io_read_size; */
  const unsigned int read_size=(blocksize>65536?blocksize:65536);
  const unsigned int chunk_nblocks=(io_read_size > read_size) ? ((io_read_size - read_size) / blocksize) : 1U;
  const uint64_t next_stride=(uint64_t)chunk_nblocks * (uint64_t)blocksize;
  const uint64_t part_end=(params->partition!=NULL ? params->partition->part_offset + params->partition->part_size : 0);
  ph_reader_t reader;
  uint64_t offset_before_back=0;
  unsigned int back=0;
  /*@ assert blocksize == 512; */
  /*@ assert buffer_size == blocksize + READ_SIZE ; */
#ifdef DISABLED_FOR_FRAMAC
  char buffer_start_tmp[512+READ_SIZE];
#endif
  pfstatus_t file_recovered_old=PFSTATUS_BAD;
  alloc_data_t *current_search_space;
  file_recovery_t file_recovery;
  memset(&file_recovery, 0, sizeof(file_recovery));
  reset_file_recovery(&file_recovery);
  file_recovery.blocksize=blocksize;
  /*@ assert valid_file_recovery(&file_recovery); */
  ph_reader_init(&reader, params->disk, blocksize, io_read_size, read_size);
  start_time=time(NULL);
  previous_time=start_time;
  next_checkpoint=start_time+5*60;
  current_search_space=td_list_first_entry(&list_search_space->list, alloc_data_t, list);
  offset=(current_search_space!=list_search_space)
      ? set_search_start(params, &current_search_space, list_search_space)
      : 0;
  if(options->verbose > 0)
    info_list_search_space(list_search_space, current_search_space, params->disk->sector_size, 0, options->verbose);
#ifndef DISABLED_FOR_FRAMAC
  if(options->verbose > 1 && params->partition != NULL)
  {
    log_verbose("Reading sector %10llu/%llu\n",
	(unsigned long long)((offset-params->partition->part_offset)/params->disk->sector_size),
	(unsigned long long)((params->partition->part_size-1)/params->disk->sector_size));
  }
#endif
  (void)ph_skip_zero_map(params, list_search_space, &current_search_space, &offset, blocksize, read_size);
  if(current_search_space != list_search_space)
  {
    uint64_t init_bad = 0;
    unsigned int init_consec = 0;
    const unsigned int init_want = ph_calc_read_len(offset, list_search_space, current_search_space, io_read_size);
    const int init_ret = ph_reader_fetch(&reader, offset, init_want, &buffer_start, &cand_flags, &chunk_all_zero, &init_bad, &init_consec);
    ph_record_chunk_telemetry(params, buffer_start + blocksize, io_read_size, init_ret, chunk_all_zero, offset, part_end);
    ind_stop = ph_check_io_health(params, init_bad, init_consec, init_ret, init_want, offset);
    chunk_offset = offset;
    chunk_valid_start = offset;
    chunk_valid_end = offset + ((init_ret > 0) ? (uint64_t)init_ret : 0ULL);
    blk_idx = 0;
    buffer_olddata=buffer_start;
    buffer=buffer_olddata+blocksize;
    memset(buffer_olddata,0,blocksize);
    if(ind_stop == PSTATUS_OK && offset <= UINT64_MAX - next_stride &&
       offset + next_stride <= current_search_space->end && offset + next_stride < part_end &&
       ph_zero_map_val(params, (offset + next_stride) >> 20) == 0u)
    {
      const unsigned int pre_want = ph_calc_read_len(offset + next_stride, list_search_space, current_search_space, io_read_size);
      ph_reader_prefetch(&reader, offset + next_stride, pre_want);
    }
    if(ind_stop != PSTATUS_OK)
    {
      ph_reader_destroy(&reader);
      free(write_buf);
      return ind_stop;
    }
  }
  else
  {
    buffer_start = reader.buf[0];
    buffer_olddata = buffer_start;
    buffer = buffer_olddata + blocksize;
  }
  header_ignored(NULL);
#ifndef DISABLED_FOR_FRAMAC
  /*@ loop invariant valid_file_recovery(&file_recovery); */
  while(current_search_space!=list_search_space)
#else
  if(current_search_space!=list_search_space)
#endif
  {
    pfstatus_t file_recovered=PFSTATUS_BAD;
    uint64_t old_offset=offset;
    data_check_t data_check_status=DC_SCAN;
#ifdef DEBUG
    log_debug("sector %llu\n",
        (unsigned long long)((offset-params->partition->part_offset)/params->disk->sector_size));
    if(!(current_search_space->start<=offset && offset<=current_search_space->end))
    {
      log_critical("BUG: offset=%llu not in [%llu-%llu]\n",
          (unsigned long long)(offset/params->disk->sector_size),
          (unsigned long long)(current_search_space->start/params->disk->sector_size),
          (unsigned long long)(current_search_space->end/params->disk->sector_size));
      log_close();
      exit(1);
    }
#endif
    /* Fast O(1) skip across contiguous non-candidate blocks when no file is being carved */
    if(file_recovery.file_stat == NULL && file_recovered_old != PFSTATUS_OK &&
       (chunk_all_zero || (blk_idx < chunk_nblocks && cand_flags[blk_idx] == 0)) &&
       offset <= current_search_space->end)
    {
      const uint64_t span_rem_bytes = (current_search_space->end - offset) + 1ULL;
      unsigned int max_skip = chunk_nblocks - blk_idx;
      const uint64_t span_blocks = span_rem_bytes / blocksize;
      unsigned int run = 0;
      if(span_blocks < (uint64_t)max_skip)
        max_skip = (unsigned int)span_blocks;
      if(chunk_all_zero)
      {
        run = max_skip;
      }
      else
      {
        while(run < max_skip && cand_flags[blk_idx + run] == 0)
          run++;
      }
      if(run > 1U)
      {
        const unsigned int jump = run - 1U;
        const uint64_t delta = (uint64_t)jump * (uint64_t)blocksize;
        offset += delta;
        old_offset = offset;
        buffer_olddata += delta;
        buffer += delta;
        blk_idx += jump;
      }
    }
    /*@ assert valid_file_recovery(&file_recovery); */
    if(!chunk_all_zero && (blk_idx >= chunk_nblocks || cand_flags[blk_idx] != 0))
    {
      const uint8_t hint = (blk_idx < chunk_nblocks) ? cand_flags[blk_idx] : (uint8_t)FAST_CAND_ALL;
      ind_stop=photorec_check_header_hint(&file_recovery, params, options, list_search_space, buffer, &file_recovered, offset, hint);
      if(file_recovery.handle != NULL && file_recovery.file_size == 0)
      {
        setvbuf(file_recovery.handle, write_buf, _IOFBF, 262144);
        if(params->report != NULL)
          ph_report_stream_begin(params->report, file_recovery.location.start);
      }
    }
    /*@ assert valid_file_recovery(&file_recovery); */
    if(file_recovery.file_stat!=NULL)
    {
    /* try to skip ext2/ext3 indirect block */
      if((params->status==STATUS_EXT2_ON || params->status==STATUS_EXT2_ON_SAVE_EVERYTHING) &&
          file_recovery.file_size >= 12*blocksize &&
          ind_block(buffer,blocksize)!=0)
      {
	/*@ assert valid_file_recovery(&file_recovery); */
	file_block_append(&file_recovery, list_search_space, &current_search_space, &offset, blocksize, 0);
	/*@ assert valid_file_recovery(&file_recovery); */
	data_check_status=DC_CONTINUE;
#ifndef DISABLED_FOR_FRAMAC
        if(options->verbose > 1)
        {
          log_verbose("Skipping sector %10lu/%lu\n",
              (unsigned long)((offset-params->partition->part_offset)/params->disk->sector_size),
              (unsigned long)((params->partition->part_size-1)/params->disk->sector_size));
        }
#endif
        memcpy(buffer, buffer_olddata, blocksize);
      }
      else
      {
	unsigned int batch_run = 1U;
	if(ind_stop == PSTATUS_OK &&
	   file_recovery.handle != NULL &&
	   params->status != STATUS_EXT2_ON &&
	   params->status != STATUS_EXT2_ON_SAVE_EVERYTHING &&
	   ((file_recovery.data_check == NULL) ||
	    ((file_recovery.data_check == &data_check_size ||
	      (file_recovery.file_stat->file_hint == &file_hint_mov && file_recovery.data_check != NULL)) &&
	     file_recovery.calculated_file_size > file_recovery.file_size + (uint64_t)blocksize * 2ULL)) &&
	   blk_idx + 1U < chunk_nblocks &&
	   offset <= current_search_space->end)
	{
	  const uint64_t span_blocks = ((current_search_space->end - offset) + 1ULL) / (uint64_t)blocksize;
	  unsigned int max_run = chunk_nblocks - blk_idx;
	  const unsigned int cap_blocks = (blocksize < 1048576U) ? (1048576U / blocksize) : 1U;
	  if(max_run > cap_blocks)
	    max_run = cap_blocks;
	  if(span_blocks < (uint64_t)max_run)
	    max_run = (unsigned int)span_blocks;
	  if(file_recovery.data_check != NULL)
	  {
	    const uint64_t calc_blocks = (file_recovery.calculated_file_size - 1ULL - file_recovery.file_size) / (uint64_t)blocksize;
	    if(calc_blocks < (uint64_t)max_run)
	      max_run = (unsigned int)calc_blocks;
	  }
	  if(file_recovery.file_stat->file_hint->max_filesize > 0)
	  {
	    if(file_recovery.file_size + (uint64_t)blocksize >= file_recovery.file_stat->file_hint->max_filesize)
	      max_run = 1U;
	    else
	    {
	      const uint64_t mf_blocks = (file_recovery.file_stat->file_hint->max_filesize - 1ULL - file_recovery.file_size) / (uint64_t)blocksize;
	      if(mf_blocks < (uint64_t)max_run)
	        max_run = (unsigned int)mf_blocks;
	    }
	  }
	  if(is_fat(params->partition))
	  {
	    if(file_recovery.file_size + (uint64_t)blocksize * 2ULL >= PHOTOREC_MAX_SIZE_FAT32)
	      max_run = 1U;
	    else
	    {
	      const uint64_t fat_blocks = (PHOTOREC_MAX_SIZE_FAT32 - (uint64_t)blocksize - 1ULL - file_recovery.file_size) / (uint64_t)blocksize;
	      if(fat_blocks < (uint64_t)max_run)
	        max_run = (unsigned int)fat_blocks;
	    }
	  }
	  if(max_run > 1U)
	  {
	    if(chunk_all_zero)
	    {
	      batch_run = max_run;
	    }
	    else
	    {
	      while(batch_run < max_run && cand_flags[blk_idx + batch_run] == 0)
	        batch_run++;
	    }
	  }
	}
	if(batch_run > 1U)
	{
	  const uint64_t run_bytes = (uint64_t)batch_run * (uint64_t)blocksize;
	  if(fwrite(buffer, blocksize, batch_run, file_recovery.handle) < batch_run)
	  {
#ifndef DISABLED_FOR_FRAMAC
	    log_critical("Cannot write to file %s after %llu bytes: %s\n", file_recovery.filename, (long long unsigned)file_recovery.file_size, strerror(errno));
#endif
	    if(errno == EFBIG)
	    {
	      data_check_status = DC_STOP;
	    }
	    else
	    {
	      ind_stop = PSTATUS_ENOSPC;
	      params->offset = file_recovery.location.start;
	    }
	  }
	  if(ind_stop == PSTATUS_OK && data_check_status != DC_STOP)
	  {
	    if(params->report != NULL)
	      ph_report_stream_feed(params->report, file_recovery.location.start, buffer, (size_t)run_bytes);
	    old_offset = offset + run_bytes - (uint64_t)blocksize;
	    file_block_append(&file_recovery, list_search_space, &current_search_space, &offset, (unsigned int)run_bytes, 1);
	    file_recovery.file_size += run_bytes;
	    data_check_status = DC_CONTINUE;
	    buffer += run_bytes - (uint64_t)blocksize;
	    buffer_olddata += run_bytes - (uint64_t)blocksize;
	    blk_idx += batch_run - 1U;
	  }
	}
	else
	{
	if(file_recovery.handle!=NULL)
	{
	  if(fwrite(buffer,blocksize,1,file_recovery.handle)<1)
	  { 
#ifndef DISABLED_FOR_FRAMAC
	    log_critical("Cannot write to file %s after %llu bytes: %s\n", file_recovery.filename, (long long unsigned)file_recovery.file_size, strerror(errno));
#endif
	    if(errno==EFBIG)
	    {
	      /* File is too big for the destination filesystem */
	      data_check_status=DC_STOP;
	    }
	    else
	    {
	      /* Warn the user */
	      ind_stop=PSTATUS_ENOSPC;
	      params->offset=file_recovery.location.start;
	    }
	  }
	  else if(params->report != NULL)
	  {
	    ph_report_stream_feed(params->report, file_recovery.location.start, buffer, blocksize);
	  }
	}
	if(ind_stop==PSTATUS_OK)
	{
	  /*@ assert valid_file_recovery(&file_recovery); */
	  file_block_append(&file_recovery, list_search_space, &current_search_space, &offset, blocksize, 1);
	  /*@ assert valid_file_recovery(&file_recovery); */
	  if(file_recovery.data_check!=NULL)
	    data_check_status=file_recovery.data_check(buffer_olddata,2*blocksize,&file_recovery);
	  else
	    data_check_status=DC_CONTINUE;
	  file_recovery.file_size+=blocksize;
#ifndef DISABLED_FOR_FRAMAC
	  if(data_check_status==DC_STOP)
	  {
	    if(options->verbose > 1)
	      log_trace("EOF found\n");
	  }
#endif
	}
	}
      }
      if(data_check_status!=DC_STOP && data_check_status!=DC_ERROR && file_recovery.file_stat->file_hint->max_filesize>0 && file_recovery.file_size>=file_recovery.file_stat->file_hint->max_filesize)
      {
	data_check_status=DC_STOP;
#ifndef DISABLED_FOR_FRAMAC
	log_verbose("File should not be bigger than %llu, stopped adding data\n",
	    (long long unsigned)file_recovery.file_stat->file_hint->max_filesize);
#endif
      }
      if(data_check_status!=DC_STOP && data_check_status!=DC_ERROR && file_recovery.file_size + blocksize >= PHOTOREC_MAX_SIZE_FAT32 && is_fat(params->partition))
      {
	data_check_status=DC_STOP;
#ifndef DISABLED_FOR_FRAMAC
	log_verbose("File should not be bigger than %llu, stopped adding data\n",
	    (long long unsigned)file_recovery.file_stat->file_hint->max_filesize);
#endif
      }
      if(data_check_status==DC_STOP || data_check_status==DC_ERROR)
      {
	if(data_check_status==DC_ERROR)
	  file_recovery.file_size=0;
	file_recovered=file_finish2(&file_recovery, params, options->paranoid, list_search_space);
	if(params->enospc_hit != 0)
	{
	  params->enospc_hit = 0;
	  ind_stop = PSTATUS_ENOSPC;
	  params->offset = file_recovery.location.start;
	}
	if(options->lowmem > 0)
	  forget(list_search_space,current_search_space);
      }
    }
    if(params->enospc_hit != 0)
    {
      params->enospc_hit = 0;
      ind_stop = PSTATUS_ENOSPC;
      params->offset = offset;
    }
    if(ind_stop!=PSTATUS_OK)
    {
#ifndef DISABLED_FOR_FRAMAC
      log_info("PhotoRec has been stopped\n");
#endif
      /*@ assert valid_file_recovery(&file_recovery); */
      file_recovery_aborted(&file_recovery, params, list_search_space);
      /*@ assert valid_file_recovery(&file_recovery); */
      ph_reader_destroy(&reader);
      free(write_buf);
      return ind_stop;
    }
    if(file_recovered==PFSTATUS_BAD)
    {
      if(data_check_status==DC_SCAN)
      {
	if(file_recovered_old==PFSTATUS_OK)
	{
	  offset_before_back=offset;
	  if(back < 5 &&
	      get_prev_file_header(list_search_space, &current_search_space, &offset)==0)
	  {
	    back++;
	  }
	  else
	  {
	    back=0;
	    get_prev_location_smart(list_search_space, &current_search_space, &offset, file_recovery.location.start);
	  }
	}
	else
	{
	  get_next_sector(list_search_space, &current_search_space,&offset,blocksize);
	  if(offset > offset_before_back)
	    back=0;
	}
      }
    }
    else if(file_recovered==PFSTATUS_OK_TRUNCATED)
    {
      /* try to recover the previous file, otherwise stay at the current location */
      offset_before_back=offset;
      if(back < 5 &&
	  get_prev_file_header(list_search_space, &current_search_space, &offset)==0)
      {
	back++;
      }
      else
      {
	back=0;
	get_prev_location_smart(list_search_space, &current_search_space, &offset, file_recovery.location.start);
      }
    }
    if(current_search_space==list_search_space)
    {
#ifdef DEBUG_GET_NEXT_SECTOR
      log_trace("current_search_space==list_search_space=%p (prev=%p,next=%p)\n",
	  current_search_space, current_search_space->list.prev, current_search_space->list.next);
      log_trace("End of media\n");
#endif
      file_recovered=file_finish2(&file_recovery, params, options->paranoid, list_search_space);
      if(params->enospc_hit != 0)
      {
        params->enospc_hit = 0;
        ind_stop = PSTATUS_ENOSPC;
        params->offset = file_recovery.location.start;
        ph_reader_destroy(&reader);
        free(write_buf);
        return ind_stop;
      }
      if(file_recovered!=PFSTATUS_BAD)
	get_prev_location_smart(list_search_space, &current_search_space, &offset, file_recovery.location.start);
      if(options->lowmem > 0)
	forget(list_search_space,current_search_space);
    }
    buffer_olddata+=blocksize;
    buffer+=blocksize;
    blk_idx++;
    if(current_search_space!=list_search_space &&
        (old_offset+blocksize!=offset ||
         buffer+read_size>buffer_start+buffer_size ||
         (offset < chunk_valid_end && offset + read_size > chunk_valid_end && chunk_valid_end < part_end) ||
         offset >= chunk_valid_end))
    {
      /* Fast path: if offset still lies inside the already-loaded & pre-scanned 4 MiB chunk, reuse it in RAM! */
      if(file_recovery.file_stat == NULL &&
         offset >= chunk_valid_start &&
         offset >= chunk_offset &&
         offset < chunk_valid_end &&
         (offset + read_size <= chunk_valid_end || chunk_valid_end >= part_end) &&
         offset - chunk_offset <= (uint64_t)(io_read_size - read_size) &&
         ((offset - chunk_offset) % (uint64_t)blocksize) == 0)
      {
        const uint64_t rel = offset - chunk_offset;
        blk_idx = (unsigned int)(rel / (uint64_t)blocksize);
        buffer = buffer_start + blocksize + rel;
        buffer_olddata = buffer - blocksize;
        if(blk_idx == 0)
          memset(buffer_start, 0, blocksize);
      }
      else
      {
      unsigned char *new_buffer_start = NULL;
      int read_ret;
      if(file_recovery.file_stat == NULL && file_recovered != PFSTATUS_OK && params->zero_map != NULL)
      {
        ph_skip_zero_map(params, list_search_space, &current_search_space, &offset, blocksize, read_size);
        if(current_search_space == list_search_space)
        {
          file_recovered_old = file_recovered;
          continue;
        }
      }
#ifndef DISABLED_FOR_FRAMAC
      if(options->verbose > 1)
      {
        log_verbose("Reading sector %10llu/%llu\n",
	    (unsigned long long)((offset-params->partition->part_offset)/params->disk->sector_size),
	    (unsigned long long)((params->partition->part_size-1)/params->disk->sector_size));
      }
#endif
      {
        uint64_t cur_bad = 0;
        unsigned int cur_consec = 0;
        const unsigned int read_want = ph_calc_read_len(offset, list_search_space, current_search_space, io_read_size);
        read_ret = ph_reader_fetch(&reader, offset, read_want, &new_buffer_start, &cand_flags, &chunk_all_zero, &cur_bad, &cur_consec);
        ph_record_chunk_telemetry(params, new_buffer_start + blocksize, io_read_size, read_ret, chunk_all_zero, offset, part_end);
        ind_stop = ph_check_io_health(params, cur_bad, cur_consec, read_ret, read_want, offset);
      }
      chunk_offset = offset;
      chunk_valid_start = offset;
      chunk_valid_end = offset + ((read_ret > 0) ? (uint64_t)read_ret : 0ULL);
      blk_idx = 0;
      if(file_recovery.file_stat==NULL)
        memset(new_buffer_start,0,blocksize);
      else
        memmove(new_buffer_start,buffer_olddata,blocksize);
      buffer_start=new_buffer_start;
      buffer_olddata=buffer_start;
      buffer=buffer_olddata + blocksize;
      if(ind_stop == PSTATUS_OK && offset <= UINT64_MAX - next_stride &&
         offset + next_stride <= current_search_space->end && offset + next_stride < part_end &&
         ph_zero_map_val(params, (offset + next_stride) >> 20) == 0u)
      {
        const unsigned int pre_want = ph_calc_read_len(offset + next_stride, list_search_space, current_search_space, io_read_size);
        ph_reader_prefetch(&reader, offset + next_stride, pre_want);
      }
      if(ind_stop != PSTATUS_OK)
      {
        file_recovery_aborted(&file_recovery, params, list_search_space);
        ph_reader_destroy(&reader);
        free(write_buf);
        return ind_stop;
      }
      if(read_ret < 0)
      {
#ifdef HAVE_NCURSES
	wmove(stdscr,12,2);
	wclrtoeol(stdscr);
	wprintw(stdscr,"Error reading sector %10lu",
	    (unsigned long)((offset-params->partition->part_offset)/params->disk->sector_size));
#endif
      }
      if(ind_stop==PSTATUS_OK)
      {
        const time_t current_time=time(NULL);
        if(current_time>previous_time)
        {
          previous_time=current_time;
#ifdef HAVE_NCURSES
          ind_stop=photorec_progressbar(stdscr, params->pass, params, offset, current_time);
#endif
#ifndef DISABLED_FOR_FRAMAC
          if(options->progress_json && params->partition != NULL)
          {
            const uint64_t p_off = params->partition->part_offset;
            const uint64_t p_sz  = params->partition->part_size;
            const uint64_t b_done = (offset >= p_off) ? (offset - p_off) : 0ULL;
            const double pct = (p_sz > 0ULL) ? ((double)b_done * 100.0 / (double)p_sz) : 0.0;
            const long long el = (current_time > params->real_start_time) ? (long long)(current_time - params->real_start_time) : 0LL;
            const double mb_s = (el > 0) ? ((double)b_done / (1024.0 * 1024.0 * (double)el)) : 0.0;
            const long long eta = (el > 0 && b_done > 0 && b_done < p_sz)
                                  ? (long long)(((double)(p_sz - b_done) * (double)el) / (double)b_done) : 0LL;
            fprintf(stderr,
                    "{\"event\":\"progress\",\"tool\":\"photorec-ng\",\"phase\":\"search\",\"pass\":%u,"
                    "\"bytes_done\":%llu,\"bytes_total\":%llu,\"pct\":%.2f,\"mb_s\":%.2f,\"eta_sec\":%lld,"
                    "\"files\":%u,\"bad_sectors\":%llu}\n",
                    params->pass, (unsigned long long)b_done, (unsigned long long)p_sz,
                    pct > 100.0 ? 100.0 : pct, mb_s, eta,
                    params->file_nbr, (unsigned long long)params->io_bad_sectors);
            fflush(stderr);
          }
#endif
	  params->offset=offset;
	  if(need_to_stop!=0 || ind_stop!=PSTATUS_OK)
	  {
#ifndef DISABLED_FOR_FRAMAC
	    log_info("PhotoRec has been stopped\n");
#endif
	    file_recovery_aborted(&file_recovery, params, list_search_space);
	    ph_reader_destroy(&reader);
	    free(write_buf);
	    return PSTATUS_STOP;
	  }
	  if(current_time >= next_checkpoint)
	    next_checkpoint=regular_session_save(list_search_space, params, options, current_time);
        }
      }
      }
    }
    else if(file_recovery.file_stat==NULL && file_recovered!=PFSTATUS_BAD)
    {
      /* No active file: clear previous file's trailing block in place without discarding buffered read-ahead */
      if(blk_idx == 0)
        memset(buffer_olddata,0,blocksize);
      else
      {
        memset(buffer_olddata,0,blocksize);
        chunk_valid_start = offset;
      }
    }
    file_recovered_old=file_recovered;
  } /* end while(current_search_space!=list_search_space) */
  ph_reader_destroy(&reader);
  free(write_buf);
#endif
#ifdef HAVE_NCURSES
  photorec_info(stdscr, params->file_stats);
#endif
  return ind_stop;
}
