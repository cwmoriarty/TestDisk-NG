/*

    File: filegen.c

    Copyright (C) 2007-2009 Christophe GRENIER <grenier@cgsecurity.org>
  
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

#ifdef DISABLED_FOR_FRAMAC
#undef HAVE_FTELLO
#undef HAVE_FSEEKO
#endif

#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#include <stdio.h>
#include <ctype.h>
#include <assert.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#if defined(HAVE_PTHREAD) && !defined(DISABLED_FOR_FRAMAC)
#include <pthread.h>
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_ATOMICS__)
#include <stdatomic.h>
#define FAST_SCAN_HAVE_ATOMIC 1
#endif
#endif
#ifdef HAVE_TIME_H
#include <time.h>
#endif
#include "types.h"
#include "common.h"
#include "filegen.h"
#include "log.h"

static int file_check_cmp(const struct td_list_head *a, const struct td_list_head *b);

#ifndef __FRAMAC__
#include "list_add_sorted.h"
/*@ requires compar == file_check_cmp; */
static inline void td_list_add_sorted(struct td_list_head *newe, struct td_list_head *head,
    int (*compar)(const struct td_list_head *a, const struct td_list_head *b));
#else

/*@
  @ requires \valid(newe);
  @ requires \valid(head);
  @ requires separation: \separated(newe, head);
  @ requires list_separated(head->prev, newe);
  @ requires list_separated(head, newe);
  @ requires finite(head->prev);
  @ requires finite(head);
  @*/
static inline void td_list_add_sorted_fcc(struct td_list_head *newe, struct td_list_head *head)
{
  struct td_list_head *pos;
  /*@
    @ loop invariant \valid(pos);
    @ loop invariant \valid(pos->prev);
    @ loop invariant \valid(pos->next);
    @ loop invariant pos == head || \separated(pos, head);
    @ loop assigns pos;
    @*/
  td_list_for_each(pos, head)
  {
    /*@ assert \valid_read(newe); */
    /*@ assert \valid_read(pos); */
    if(file_check_cmp(newe,pos)<0)
      break;
  }
  if(pos != head)
  {
      __td_list_add(newe, pos->prev, pos);
  }
  else
  {
    /*@ assert finite(head->prev); */
    /*@ assert finite(head); */
    /*@ assert list_separated(head->prev, newe); */
    /*@ assert list_separated(head, newe); */
    td_list_add_tail(newe, head);
  }
}
#endif


uint64_t gpls_nbr=0;
static uint64_t offset_skipped_header=0;

static  file_check_t file_check_plist={
  .list = TD_LIST_HEAD_INIT(file_check_plist.list)
};

file_check_list_t file_check_list={
    .list = TD_LIST_HEAD_INIT(file_check_list.list)
};

#ifndef DISABLED_FOR_FRAMAC
typedef struct {
  uint64_t val8;
  uint64_t mask8;
  const unsigned char *value;
  uint32_t offset;
  uint32_t length;
  uint8_t special; /* 0=normal, 1=txt_1b, 2=ecryptfs_2b, 3=le16_txt_1b, 4=pcx_1b, 5=gpg_1b */
  int (*header_check)(const unsigned char *buffer, const unsigned int buffer_size,
      const unsigned int safe_header_only, const file_recovery_t *file_recovery,
      file_recovery_t *file_recovery_new);
  file_stat_t *file_stat;
} fast_sig_entry_t;

typedef struct {
  uint32_t offset;
  uint16_t is_single;
  uint16_t pad;
  uint64_t b1_mask[4];
  fast_sig_entry_t single_entry;
} fast_sig_group_t;

typedef struct {
  uint32_t start[256];
  uint16_t count[256];
} fast_sig_bucket_t;

typedef struct {
  uint64_t off0_b2_mask[1024]; /* 8 KiB L1-resident 2-byte prefix bitmap for offset 0 (excluding special prefiltered sigs) */
  uint64_t txt_b0_mask[4];     /* exact registered byte-0 bitmap for 1-byte txt signatures */
  uint64_t txt_ok_mask[4];     /* exact filtre() byte bitmap for header_check_txt */
  fast_sig_group_t *groups;
  fast_sig_bucket_t *buckets;
  fast_sig_entry_t *entries;
  unsigned int group_count;
  unsigned int entry_count;
  unsigned int first_ge512_group;
  int has_off0_group;
  int has_txt_sig;
  int has_ecryptfs_sig;
  int has_le16_txt_sig;
  int has_gpg_sig;
  int has_wildcard;
  int zero_can_match;
  int ff_can_match;
  int zero_can_match_lt512;
  int ff_can_match_lt512;
} fast_sig_index_t;

static fast_sig_index_t g_fast_sig = { {0}, {0}, {0}, NULL, NULL, NULL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

static void fast_sig_scan_range(const unsigned char *data, const unsigned int total_bytes,
    const unsigned int start_blk, const unsigned int end_blk,
    const unsigned int blocksize, const unsigned int read_size,
    const unsigned int safe_only, uint8_t *cand_flags);

#ifdef HAVE_PTHREAD
#define FAST_SCAN_MAX_WORKERS 16
#define FAST_SCAN_TILE_BLOCKS 256U
typedef struct fast_scan_pool fast_scan_pool_t;
typedef struct {
  fast_scan_pool_t *pool;
  unsigned int id;
} fast_scan_worker_arg_t;

struct fast_scan_pool {
  pthread_t threads[FAST_SCAN_MAX_WORKERS];
  fast_scan_worker_arg_t args[FAST_SCAN_MAX_WORKERS];
  pthread_mutex_t mu;
  pthread_cond_t cv_work;
  pthread_cond_t cv_done;
  unsigned int nworkers;
  unsigned int gen;
  unsigned int pending;
  int shutdown;
#ifdef FAST_SCAN_HAVE_ATOMIC
  _Atomic unsigned int next_blk;
#else
  unsigned int next_blk;
#endif
  const unsigned char *data;
  uint8_t *cand_flags;
  unsigned int total_bytes;
  unsigned int nblocks;
  unsigned int blocksize;
  unsigned int read_size;
  unsigned int safe_header_only;
};

static fast_scan_pool_t g_scan_pool;
static int g_scan_pool_inited = 0;

static void fast_scan_pool_work_tiles(fast_scan_pool_t *s,
    const unsigned char *data, const unsigned int total_bytes,
    uint8_t *flags, const unsigned int nblocks,
    const unsigned int blocksize, const unsigned int read_size,
    const unsigned int safe_only)
{
  for(;;)
  {
    unsigned int t0;
    unsigned int t1;
#ifdef FAST_SCAN_HAVE_ATOMIC
    t0 = atomic_fetch_add_explicit(&s->next_blk, FAST_SCAN_TILE_BLOCKS, memory_order_relaxed);
#else
    pthread_mutex_lock(&s->mu);
    t0 = s->next_blk;
    if(t0 < nblocks)
      s->next_blk = t0 + FAST_SCAN_TILE_BLOCKS;
    pthread_mutex_unlock(&s->mu);
#endif
    if(t0 >= nblocks)
      break;
    t1 = t0 + FAST_SCAN_TILE_BLOCKS;
    if(t1 > nblocks)
      t1 = nblocks;
    fast_sig_scan_range(data, total_bytes, t0, t1, blocksize, read_size, safe_only, flags);
  }
}

static void *fast_scan_worker(void *varg)
{
  fast_scan_worker_arg_t *wa = (fast_scan_worker_arg_t *)varg;
  fast_scan_pool_t *s = wa->pool;
  unsigned int local_gen = 0;

  pthread_mutex_lock(&s->mu);
  for(;;)
  {
    const unsigned char *data;
    uint8_t *flags;
    unsigned int total_bytes, nblocks, blocksize, read_size, safe_only;

    while(s->gen == local_gen && !s->shutdown)
      pthread_cond_wait(&s->cv_work, &s->mu);
    if(s->shutdown)
      break;
    local_gen = s->gen;
    data = s->data;
    flags = s->cand_flags;
    total_bytes = s->total_bytes;
    nblocks = s->nblocks;
    blocksize = s->blocksize;
    read_size = s->read_size;
    safe_only = s->safe_header_only;
    pthread_mutex_unlock(&s->mu);

    fast_scan_pool_work_tiles(s, data, total_bytes, flags, nblocks, blocksize, read_size, safe_only);

    pthread_mutex_lock(&s->mu);
    if(--s->pending == 0)
      pthread_cond_signal(&s->cv_done);
  }
  pthread_mutex_unlock(&s->mu);
  return NULL;
}

static void fast_scan_pool_init(void)
{
  long ncpu = 1;
  unsigned int want, i;
  if(g_scan_pool_inited)
    return;
#ifdef _SC_NPROCESSORS_ONLN
  ncpu = sysconf(_SC_NPROCESSORS_ONLN);
#endif
  if(ncpu < 2)
    return;
  if(ncpu > FAST_SCAN_MAX_WORKERS)
    ncpu = FAST_SCAN_MAX_WORKERS;
  /* Caller thread processes slice 0, so spawn ncpu - 1 background workers */
  want = (unsigned int)(ncpu - 1);
  if(want < 1U)
    return;
  memset(&g_scan_pool, 0, sizeof(g_scan_pool));
  if(pthread_mutex_init(&g_scan_pool.mu, NULL) != 0)
    return;
  if(pthread_cond_init(&g_scan_pool.cv_work, NULL) != 0)
  {
    pthread_mutex_destroy(&g_scan_pool.mu);
    return;
  }
  if(pthread_cond_init(&g_scan_pool.cv_done, NULL) != 0)
  {
    pthread_cond_destroy(&g_scan_pool.cv_work);
    pthread_mutex_destroy(&g_scan_pool.mu);
    return;
  }
  for(i = 0; i < want; i++)
  {
    g_scan_pool.args[i].pool = &g_scan_pool;
    g_scan_pool.args[i].id = i;
    if(pthread_create(&g_scan_pool.threads[i], NULL, fast_scan_worker, &g_scan_pool.args[i]) != 0)
      break;
    g_scan_pool.nworkers++;
  }
  if(g_scan_pool.nworkers < 1)
  {
    pthread_cond_destroy(&g_scan_pool.cv_done);
    pthread_cond_destroy(&g_scan_pool.cv_work);
    pthread_mutex_destroy(&g_scan_pool.mu);
    return;
  }
  g_scan_pool_inited = 1;
}

static void fast_scan_pool_destroy(void)
{
  unsigned int i;
  if(!g_scan_pool_inited)
    return;
  pthread_mutex_lock(&g_scan_pool.mu);
  g_scan_pool.shutdown = 1;
  pthread_cond_broadcast(&g_scan_pool.cv_work);
  pthread_mutex_unlock(&g_scan_pool.mu);
  for(i = 0; i < g_scan_pool.nworkers; i++)
    pthread_join(g_scan_pool.threads[i], NULL);
  g_scan_pool.nworkers = 0;
  pthread_cond_destroy(&g_scan_pool.cv_done);
  pthread_cond_destroy(&g_scan_pool.cv_work);
  pthread_mutex_destroy(&g_scan_pool.mu);
  g_scan_pool_inited = 0;
}
#endif

static void fast_sig_free(void)
{
#ifdef HAVE_PTHREAD
  fast_scan_pool_destroy();
#endif
  free(g_fast_sig.groups);
  free(g_fast_sig.buckets);
  free(g_fast_sig.entries);
  memset(&g_fast_sig, 0, sizeof(g_fast_sig));
}

static inline int fast_sig_entry_match(const fast_sig_entry_t *e,
                                       const unsigned char *buffer,
                                       const unsigned int buffer_size)
{
  const unsigned int len = e->length;
  const unsigned int off = e->offset;
  if(len == 0)
    return 1;
  if(off > buffer_size || len > buffer_size - off)
    return 0;
  if(len <= 8U && off + 8U <= buffer_size)
  {
    uint64_t w;
    memcpy(&w, buffer + off, sizeof(w));
    return ((w & e->mask8) == e->val8);
  }
  if(off + 8U <= buffer_size)
  {
    uint64_t w;
    memcpy(&w, buffer + off, sizeof(w));
    if((w & e->mask8) != e->val8)
      return 0;
    return (memcmp(buffer + off + 8U, e->value + 8U, len - 8U) == 0);
  }
  return (memcmp(buffer + off, e->value, len) == 0);
}

static inline int fast_txt_safe_prefix(const unsigned char *buffer)
{
  const unsigned char b0 = buffer[0];
  if(b0 >= '0' && b0 <= '9')
  {
    unsigned int i = 1U;
    while(i < 10U && buffer[i] >= '0' && buffer[i] <= '9')
      i++;
    return (buffer[i] == 0x0a && buffer[i + 1U] == 'R');
  }
  if(b0 == '#' && buffer[1] == '!')
    return 1;
  if(b0 == '@' && (buffer[1] | 0x20U) == 'e' && (buffer[2] | 0x20U) == 'c')
    return 1;
  if(b0 == '<' && buffer[1] == '%' && buffer[2] == '@')
    return 1;
  if((b0 | 0x20U) == 'v' && (buffer[1] | 0x20U) == 'e' && (buffer[2] | 0x20U) == 'r')
    return 1;
  if((b0 | 0x20U) == 'b' && (buffer[1] | 0x20U) == 'e' && (buffer[2] | 0x20U) == 'g')
    return 1;
  return 0;
}

static inline int fast_txt_plausible(const unsigned char *buffer,
                                     const unsigned int buffer_size,
                                     const unsigned int safe_header_only)
{
  unsigned int b0;
  unsigned int pos = 0;
  unsigned int out = 0;
  unsigned int seen_nl = 0;
  unsigned int lim;
  if(buffer_size < 512U)
    return 0;
  b0 = buffer[0];
  if((g_fast_sig.txt_b0_mask[b0 >> 6] & (1ULL << (b0 & 63U))) == 0)
    return 0;
  if(fast_txt_safe_prefix(buffer))
    return 1;
  if(safe_header_only != 0)
    return 0;
  /* header_check_txt requires UTF2Lat() >= 10 AND a '\n' within the first min(l, 512) decoded chars. */
  lim = (buffer_size < 2048U ? buffer_size : 2048U);
  while(pos < lim && out < 512U)
  {
    const unsigned char c = buffer[pos];
    if(c == 0)
      return 0;
    if(c >= 0xF0U && c <= 0xF4U && pos + 3U < lim &&
       (buffer[pos + 1U] & 0xC0U) == 0x80U &&
       (buffer[pos + 2U] & 0xC0U) == 0x80U &&
       (buffer[pos + 3U] & 0xC0U) == 0x80U &&
       !(c == 0xF0U && buffer[pos + 1U] < 0x90U) &&
       !(c == 0xF4U && buffer[pos + 1U] >= 0x90U))
    {
      pos += 4U;
      out++;
    }
    else if((c & 0xF0U) == 0xE0U && pos + 2U < lim &&
            (buffer[pos + 1U] & 0xC0U) == 0x80U &&
            (buffer[pos + 2U] & 0xC0U) == 0x80U &&
            !(c == 0xE0U && buffer[pos + 1U] < 0xA0U) &&
            !(c == 0xEDU && buffer[pos + 1U] >= 0xA0U))
    {
      pos += 3U;
      out++;
    }
    else if((c & 0xE0U) == 0xC0U && c >= 0xC2U && pos + 1U < lim &&
            (buffer[pos + 1U] & 0xC0U) == 0x80U)
    {
      pos += 2U;
      out++;
    }
    else
    {
      if((g_fast_sig.txt_ok_mask[c >> 6] & (1ULL << (c & 63U))) == 0)
        return 0;
      if(c == '\n')
        seen_nl = 1U;
      pos++;
      out++;
    }
    if(seen_nl && out >= 10U)
      return 1;
  }
  return 0;
}

static inline int fast_ecryptfs_plausible(const unsigned char *buffer, const unsigned int buffer_size)
{
  if(buffer_size < 24U)
    return 0;
  if(buffer[0] != 0 || buffer[1] != 0)
    return 0;
  return ((td_read_be32(buffer + 8) ^ td_read_be32(buffer + 12)) == 0x3c81b7f5U);
}

static inline int fast_le16_txt_plausible(const unsigned char *buffer, const unsigned int buffer_size)
{
  unsigned int i;
  if(buffer_size < 40U)
    return 0;
  for(i = 0; i < 16U; i += 2U)
  {
    const unsigned char c = buffer[i];
    if(buffer[i + 1U] != 0)
      return 0;
    if(!((c >= 0x20U && c <= 0x7EU) || c == '\n' || c == '\r' || c == 0xBBU))
      return 0;
  }
  return 1;
}

static inline int fast_pcx_plausible(const unsigned char *buffer, const unsigned int buffer_size)
{
  return (buffer_size >= 128U &&
          buffer[0] == 0x0aU &&
          buffer[1] <= 5U && buffer[1] != 1U &&
          buffer[2] <= 1U &&
          (buffer[3] == 1U || buffer[3] == 4U || buffer[3] == 8U || buffer[3] == 24U));
}

static inline int fast_gpg_is_pubkey_algo(const unsigned int a)
{
  return (a == 1U || a == 2U || a == 3U || a == 16U || a == 17U || a == 20U);
}

static inline int fast_gpg_is_sym_algo(const unsigned int a)
{
  return ((a >= 1U && a <= 4U) || (a >= 7U && a <= 10U));
}

static inline int fast_gpg_plausible(const unsigned char *buffer, const unsigned int buffer_size)
{
  const unsigned int b0 = buffer[0];
  if(b0 < 0x85U || b0 > 0x99U ||
     (((1U << 0) | (1U << 7) | (1U << 16) | (1U << 20)) & (1U << (b0 - 0x85U))) == 0)
    return 0;
  if(buffer_size < 24U)
    return 0;
  if(b0 == 0x85U)
    return (buffer[3] == 3U && fast_gpg_is_pubkey_algo(buffer[12]));
  if(b0 == 0x8cU)
    return (buffer[2] == 4U && fast_gpg_is_sym_algo(buffer[3]) &&
            (buffer[4] == 0U || buffer[4] == 1U || buffer[4] == 3U));
  if(b0 == 0x95U || b0 == 0x99U)
  {
    const unsigned int ver = buffer[3];
    if(ver == 4U)
      return fast_gpg_is_pubkey_algo(buffer[8]);
    if(ver == 2U || ver == 3U)
      return fast_gpg_is_pubkey_algo(buffer[10]);
    return 0;
  }
  return 0;
}

static int fast_is_txt_1b(const file_check_t *fc)
{
  return (fc->offset == 0 && fc->length == 1U &&
          fc->file_stat != NULL && fc->file_stat->file_hint != NULL &&
          fc->file_stat->file_hint->extension != NULL &&
          strcmp(fc->file_stat->file_hint->extension, "txt") == 0);
}

static int fast_is_ecryptfs_2b(const file_check_t *fc)
{
  return (fc->offset == 0 && fc->length == 2U &&
          ((const unsigned char *)fc->value)[0] == 0 &&
          ((const unsigned char *)fc->value)[1] == 0 &&
          fc->file_stat != NULL && fc->file_stat->file_hint != NULL &&
          fc->file_stat->file_hint->extension != NULL &&
          strcmp(fc->file_stat->file_hint->extension, "eCryptfs") == 0);
}

static int fast_is_le16_txt_1b(const file_check_t *fc)
{
  return (fc->offset == 1U && fc->length == 1U &&
          ((const unsigned char *)fc->value)[0] == 0 &&
          fc->file_stat != NULL && fc->file_stat->file_hint != NULL &&
          fc->file_stat->file_hint->extension != NULL &&
          strcmp(fc->file_stat->file_hint->extension, "txt") == 0);
}

static int fast_is_pcx_1b(const file_check_t *fc)
{
  return (fc->offset == 0 && fc->length == 1U &&
          ((const unsigned char *)fc->value)[0] == 0x0aU &&
          fc->file_stat != NULL && fc->file_stat->file_hint != NULL &&
          fc->file_stat->file_hint->extension != NULL &&
          strcmp(fc->file_stat->file_hint->extension, "pcx") == 0);
}

static int fast_is_gpg_1b(const file_check_t *fc)
{
  if(fc->offset != 0 || fc->length != 1U ||
     fc->file_stat == NULL || fc->file_stat->file_hint == NULL ||
     fc->file_stat->file_hint->extension == NULL ||
     strcmp(fc->file_stat->file_hint->extension, "gpg") != 0)
    return 0;
  {
    const unsigned char b0 = ((const unsigned char *)fc->value)[0];
    return (b0 == 0x85U || b0 == 0x8cU || b0 == 0x95U || b0 == 0x99U);
  }
}

static void fast_sig_build(void)
{
  const struct td_list_head *tmpl;
  unsigned int gcount = 0;
  unsigned int ecount = 0;
  unsigned int gidx = 0;
  unsigned int eidx = 0;
  unsigned int c;

  fast_sig_free();

  /* Build txt_ok_mask: exact match of filtre() in file_txt.c */
  for(c = 0; c < 256U; c++)
  {
    if(c == '\b' || c == '\t' || c == '\n' || c == '\r' ||
       (c >= 0x20U && c <= 0x7EU) ||
       c == 0x80U || (c >= 0x82U && c <= 0x8DU) ||
       (c >= 0x92U && c <= 0x99U) || c == 0x9CU ||
       (c >= 0xA0U && c <= 0xA3U) || (c >= 0xA7U && c <= 0xA9U) ||
       c == 0xABU || c == 0xAEU ||
       c == 0xB0U || c == 0xB4U || c == 0xB7U || c == 0xBBU ||
       c == 0xC0U || c == 0xC7U || c == 0xC9U ||
       c == 0xD6U || c == 0xD7U || c == 0xD9U || c == 0xDFU ||
       (c >= 0xE0U && c <= 0xE4U) || (c >= 0xE6U && c <= 0xEBU) ||
       (c >= 0xEDU && c <= 0xEFU) || c == 0xF4U || c == 0xF6U ||
       (c >= 0xF8U && c <= 0xFCU))
    {
      g_fast_sig.txt_ok_mask[c >> 6] |= (1ULL << (c & 63U));
    }
  }

  td_list_for_each(tmpl, &file_check_list.list)
  {
    const file_check_list_t *pos = td_list_entry_const(tmpl, const file_check_list_t, list);
    unsigned int b;
    gcount++;
    for(b = 0; b < 256U; b++)
    {
      const struct td_list_head *tmp;
      td_list_for_each(tmp, &pos->file_checks[b].list)
        ecount++;
    }
  }
  if(gcount == 0 || ecount == 0)
    return;

  g_fast_sig.groups = (fast_sig_group_t *)calloc(gcount, sizeof(fast_sig_group_t));
  g_fast_sig.buckets = (fast_sig_bucket_t *)calloc(gcount, sizeof(fast_sig_bucket_t));
  g_fast_sig.entries = (fast_sig_entry_t *)calloc(ecount, sizeof(fast_sig_entry_t));
  if(g_fast_sig.groups == NULL || g_fast_sig.buckets == NULL || g_fast_sig.entries == NULL)
  {
    fast_sig_free();
    return;
  }
  g_fast_sig.group_count = gcount;
  g_fast_sig.entry_count = ecount;
  g_fast_sig.first_ge512_group = gcount;

  td_list_for_each(tmpl, &file_check_list.list)
  {
    const file_check_list_t *pos = td_list_entry_const(tmpl, const file_check_list_t, list);
    fast_sig_group_t *grp = &g_fast_sig.groups[gidx];
    fast_sig_bucket_t *bkt = &g_fast_sig.buckets[gidx];
    unsigned int b;
    unsigned int grp_total = 0;
    unsigned int last_eidx = 0;

    grp->offset = pos->offset;
    if(pos->offset >= 512U && g_fast_sig.first_ge512_group == gcount)
      g_fast_sig.first_ge512_group = gidx;
    if(gidx == 0 && pos->offset == 0)
      g_fast_sig.has_off0_group = 1;

    for(b = 0; b < 256U; b++)
    {
      const struct td_list_head *tmp;
      unsigned int cnt = 0;
      bkt->start[b] = eidx;
      td_list_for_each(tmp, &pos->file_checks[b].list)
      {
        const file_check_t *fc = td_list_entry_const(tmp, const file_check_t, list);
        fast_sig_entry_t *e = &g_fast_sig.entries[eidx];
        unsigned char vbuf[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        unsigned char mbuf[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        unsigned int n8 = (fc->length < 8U ? fc->length : 8U);
        unsigned int k;
        int all_zero = 1;
        int all_ff = 1;
        const int is_txt = fast_is_txt_1b(fc);
        const int is_ecr = fast_is_ecryptfs_2b(fc);
        const int is_le16 = fast_is_le16_txt_1b(fc);
        const int is_pcx = fast_is_pcx_1b(fc);
        const int is_gpg = fast_is_gpg_1b(fc);

        last_eidx = eidx;
        eidx++;

        e->value = (const unsigned char *)fc->value;
        e->offset = fc->offset;
        e->length = fc->length;
        e->special = (uint8_t)(is_txt ? 1 : (is_ecr ? 2 : (is_le16 ? 3 : (is_pcx ? 4 : (is_gpg ? 5 : 0)))));
        e->header_check = fc->header_check;
        e->file_stat = fc->file_stat;

        if(fc->length == 0)
        {
          g_fast_sig.has_wildcard = 1;
          g_fast_sig.zero_can_match = 1;
          g_fast_sig.ff_can_match = 1;
          g_fast_sig.zero_can_match_lt512 = 1;
          g_fast_sig.ff_can_match_lt512 = 1;
        }
        else
        {
          int lt512_zero = 1;
          int lt512_ff = 1;
          for(k = 0; k < n8; k++)
          {
            vbuf[k] = e->value[k];
            mbuf[k] = 0xFFU;
          }
          memcpy(&e->val8, vbuf, sizeof(e->val8));
          memcpy(&e->mask8, mbuf, sizeof(e->mask8));
          for(k = 0; k < fc->length; k++)
          {
            if(e->value[k] != 0)
            {
              all_zero = 0;
              if(fc->offset + k < 512U)
                lt512_zero = 0;
            }
            if(e->value[k] != 0xFFU)
            {
              all_ff = 0;
              if(fc->offset + k < 512U)
                lt512_ff = 0;
            }
          }
          if(all_zero && !is_ecr && !is_le16)
            g_fast_sig.zero_can_match = 1;
          if(all_ff)
            g_fast_sig.ff_can_match = 1;
          if(pos->offset < 512U)
          {
            if(lt512_zero && !is_ecr && !is_le16)
              g_fast_sig.zero_can_match_lt512 = 1;
            if(lt512_ff)
              g_fast_sig.ff_can_match_lt512 = 1;
          }
        }

        if(is_le16)
          g_fast_sig.has_le16_txt_sig = 1;

        if(gidx == 0 && pos->offset == 0)
        {
          if(fc->length == 0)
          {
            memset(g_fast_sig.off0_b2_mask, 0xFF, sizeof(g_fast_sig.off0_b2_mask));
          }
          else if(is_txt)
          {
            const unsigned int b0 = e->value[0];
            g_fast_sig.has_txt_sig = 1;
            g_fast_sig.txt_b0_mask[b0 >> 6] |= (1ULL << (b0 & 63U));
          }
          else if(is_ecr)
          {
            g_fast_sig.has_ecryptfs_sig = 1;
          }
          else if(is_gpg)
          {
            g_fast_sig.has_gpg_sig = 1;
          }
          else if(is_pcx)
          {
            static const unsigned int pcx_vers[5] = { 0U, 2U, 3U, 4U, 5U };
            unsigned int vi;
            for(vi = 0; vi < 5U; vi++)
            {
              const unsigned int key = 0x0aU | (pcx_vers[vi] << 8);
              g_fast_sig.off0_b2_mask[key >> 6] |= (1ULL << (key & 63U));
            }
          }
          else if(fc->offset == 0 && fc->length == 1)
          {
            unsigned int b1;
            const unsigned int b0 = e->value[0];
            for(b1 = 0; b1 < 256U; b1++)
            {
              const unsigned int key = b0 | (b1 << 8);
              g_fast_sig.off0_b2_mask[key >> 6] |= (1ULL << (key & 63U));
            }
          }
          else if(fc->offset == 0 && fc->length >= 2)
          {
            const unsigned int key = (unsigned int)e->value[0] | ((unsigned int)e->value[1] << 8);
            g_fast_sig.off0_b2_mask[key >> 6] |= (1ULL << (key & 63U));
          }
        }
        cnt++;
        grp_total++;
      }
      bkt->count[b] = (uint16_t)cnt;
      if(cnt > 0)
        grp->b1_mask[b >> 6] |= (1ULL << (b & 63U));
    }
    if(gidx > 0 && grp_total == 1U)
    {
      grp->is_single = 1;
      grp->single_entry = g_fast_sig.entries[last_eidx];
    }
    gidx++;
  }
}

int fast_sig_zero_can_match(void)
{
  if(g_fast_sig.groups == NULL)
    return 1;
  return g_fast_sig.zero_can_match;
}

int fast_sig_ff_can_match(void)
{
  if(g_fast_sig.groups == NULL)
    return 1;
  return g_fast_sig.ff_can_match;
}

static inline int fast_sig_entry_match_pre(const fast_sig_entry_t *e,
                                           const unsigned char *buffer,
                                           const unsigned int buffer_size)
{
  if(e->special == 1 || e->special == 2 || e->special == 5)
    return 0; /* Handled by fast_txt/ecryptfs/gpg_plausible */
  if(e->special == 3)
    return fast_le16_txt_plausible(buffer, buffer_size);
  if(e->special == 4)
    return fast_pcx_plausible(buffer, buffer_size);
  return fast_sig_entry_match(e, buffer, buffer_size);
}

int fast_sig_precheck(const unsigned char *buffer, const unsigned int buffer_size,
    const unsigned int safe_header_only)
{
  unsigned int g = 0;
  unsigned int mask = 0;
  const unsigned int gcount = g_fast_sig.group_count;
  const fast_sig_group_t *groups = g_fast_sig.groups;
  const fast_sig_bucket_t *buckets = g_fast_sig.buckets;
  const fast_sig_entry_t *entries = g_fast_sig.entries;

  if(groups == NULL || g_fast_sig.has_wildcard)
    return (int)FAST_CAND_ALL;

  if(g_fast_sig.has_off0_group)
  {
    if(buffer_size >= 2U)
    {
      const unsigned int key = (unsigned int)buffer[0] | ((unsigned int)buffer[1] << 8);
      if((g_fast_sig.off0_b2_mask[key >> 6] & (1ULL << (key & 63U))) != 0)
      {
        const unsigned int b0 = buffer[0];
        const unsigned int start = buckets[0].start[b0];
        const unsigned int end = start + buckets[0].count[b0];
        unsigned int i;
        for(i = start; i < end; i++)
        {
          if(fast_sig_entry_match_pre(&entries[i], buffer, buffer_size))
          {
            mask |= FAST_CAND_OFF0 | FAST_CAND_B2;
            break;
          }
        }
      }
      if(g_fast_sig.has_txt_sig && fast_txt_plausible(buffer, buffer_size, safe_header_only))
        mask |= FAST_CAND_OFF0 | FAST_CAND_TXT;
      if(g_fast_sig.has_ecryptfs_sig && fast_ecryptfs_plausible(buffer, buffer_size))
        mask |= FAST_CAND_OFF0 | FAST_CAND_ECR;
      if(g_fast_sig.has_gpg_sig && fast_gpg_plausible(buffer, buffer_size))
        mask |= FAST_CAND_OFF0 | FAST_CAND_GPG;
    }
    g = 1;
  }

  for(; g < gcount; g++)
  {
    const fast_sig_group_t *grp = &groups[g];
    if(grp->is_single)
    {
      if(fast_sig_entry_match_pre(&grp->single_entry, buffer, buffer_size))
      {
        mask |= FAST_CAND_OTHER;
        break;
      }
      continue;
    }
    if(grp->offset >= buffer_size)
      continue;
    {
      const unsigned int b = buffer[grp->offset];
      if((grp->b1_mask[b >> 6] & (1ULL << (b & 63U))) != 0)
      {
        const unsigned int start = buckets[g].start[b];
        const unsigned int end = start + buckets[g].count[b];
        unsigned int i;
        for(i = start; i < end; i++)
        {
          if(fast_sig_entry_match_pre(&entries[i], buffer, buffer_size))
          {
            mask |= FAST_CAND_OTHER;
            return (int)mask;
          }
        }
      }
    }
  }
  return (int)mask;
}

static inline int fast_sig_precheck_from_group(const unsigned char *buffer,
    const unsigned int buffer_size, unsigned int g)
{
  const unsigned int gcount = g_fast_sig.group_count;
  const fast_sig_group_t *groups = g_fast_sig.groups;
  const fast_sig_bucket_t *buckets = g_fast_sig.buckets;
  const fast_sig_entry_t *entries = g_fast_sig.entries;

  for(; g < gcount; g++)
  {
    const fast_sig_group_t *grp = &groups[g];
    if(grp->is_single)
    {
      if(fast_sig_entry_match_pre(&grp->single_entry, buffer, buffer_size))
        return (int)FAST_CAND_OTHER;
      continue;
    }
    if(grp->offset >= buffer_size)
      continue;
    {
      const unsigned int b = buffer[grp->offset];
      if((grp->b1_mask[b >> 6] & (1ULL << (b & 63U))) != 0)
      {
        const unsigned int start = buckets[g].start[b];
        const unsigned int end = start + buckets[g].count[b];
        unsigned int i;
        for(i = start; i < end; i++)
        {
          if(fast_sig_entry_match_pre(&entries[i], buffer, buffer_size))
            return (int)FAST_CAND_OTHER;
        }
      }
    }
  }
  return 0;
}

static void fast_sig_scan_range(const unsigned char *data, const unsigned int total_bytes,
    const unsigned int start_blk, const unsigned int end_blk,
    const unsigned int blocksize, const unsigned int read_size,
    const unsigned int safe_only, uint8_t *cand_flags)
{
  const int can_skip_zero = (blocksize >= 512U && g_fast_sig.groups != NULL &&
      !g_fast_sig.has_wildcard && !g_fast_sig.zero_can_match && !g_fast_sig.zero_can_match_lt512);
  const int can_skip_ff = (blocksize >= 512U && g_fast_sig.groups != NULL &&
      !g_fast_sig.has_wildcard && !g_fast_sig.ff_can_match && !g_fast_sig.ff_can_match_lt512);
  const unsigned int max_probe_blk = total_bytes / blocksize;
  const unsigned int read_blks = (read_size + blocksize - 1U) / blocksize;
  unsigned int i;

  for(i = start_blk; i < end_blk; i++)
  {
    const unsigned char *p = data + (size_t)i * (size_t)blocksize;
    if(can_skip_zero || can_skip_ff)
    {
      uint64_t w0;
      memcpy(&w0, p, sizeof(w0));
      if(w0 == 0ULL && can_skip_zero && td_mem_is_zero(p, blocksize))
      {
        unsigned int probe_lim = end_blk + read_blks;
        unsigned int z = i + 1U;
        unsigned int stop;
        if(probe_lim > max_probe_blk)
          probe_lim = max_probe_blk;
        while(z < probe_lim && td_mem_is_zero(data + (size_t)z * (size_t)blocksize, blocksize))
          z++;
        stop = (z < end_blk) ? z : end_blk;
        if(z >= i + read_blks)
        {
          unsigned int full_end = z - read_blks + 1U;
          if(full_end > stop)
            full_end = stop;
          memset(cand_flags + i, 0, full_end - i);
          i = full_end;
        }
        while(i < stop)
        {
          cand_flags[i] = (uint8_t)fast_sig_precheck_from_group(
              data + (size_t)i * (size_t)blocksize, read_size, g_fast_sig.first_ge512_group);
          i++;
        }
        i--;
        continue;
      }
      if(w0 == ~0ULL && can_skip_ff && td_mem_is_ff(p, blocksize))
      {
        unsigned int probe_lim = end_blk + read_blks;
        unsigned int z = i + 1U;
        unsigned int stop;
        if(probe_lim > max_probe_blk)
          probe_lim = max_probe_blk;
        while(z < probe_lim && td_mem_is_ff(data + (size_t)z * (size_t)blocksize, blocksize))
          z++;
        stop = (z < end_blk) ? z : end_blk;
        if(z >= i + read_blks)
        {
          unsigned int full_end = z - read_blks + 1U;
          if(full_end > stop)
            full_end = stop;
          memset(cand_flags + i, 0, full_end - i);
          i = full_end;
        }
        while(i < stop)
        {
          cand_flags[i] = (uint8_t)fast_sig_precheck_from_group(
              data + (size_t)i * (size_t)blocksize, read_size, g_fast_sig.first_ge512_group);
          i++;
        }
        i--;
        continue;
      }
    }
    cand_flags[i] = (uint8_t)fast_sig_precheck(p, read_size, safe_only);
  }
}

int fast_sig_scan_blocks_mt(const unsigned char *data, const unsigned int io_read_size,
    const unsigned int valid_len,
    const unsigned int blocksize, const unsigned int read_size,
    const unsigned int nblocks, const unsigned int safe_header_only, uint8_t *cand_flags)
{
  const unsigned int check_len = (valid_len > 0u && valid_len < io_read_size) ? valid_len : io_read_size;
  if(!fast_sig_zero_can_match() && td_mem_is_zero(data, check_len))
    return 1;
  if(!fast_sig_ff_can_match() && td_mem_is_ff(data, check_len))
    return 2;
#ifdef HAVE_PTHREAD
  if(nblocks >= FAST_SCAN_TILE_BLOCKS)
  {
    if(!g_scan_pool_inited)
      fast_scan_pool_init();
    if(g_scan_pool_inited && g_scan_pool.nworkers >= 1)
    {
      pthread_mutex_lock(&g_scan_pool.mu);
      g_scan_pool.data = data;
      g_scan_pool.cand_flags = cand_flags;
      g_scan_pool.total_bytes = io_read_size;
      g_scan_pool.nblocks = nblocks;
      g_scan_pool.blocksize = blocksize;
      g_scan_pool.read_size = read_size;
      g_scan_pool.safe_header_only = safe_header_only;
#ifdef FAST_SCAN_HAVE_ATOMIC
      atomic_store_explicit(&g_scan_pool.next_blk, 0U, memory_order_relaxed);
#else
      g_scan_pool.next_blk = 0U;
#endif
      g_scan_pool.pending = g_scan_pool.nworkers;
      g_scan_pool.gen++;
      pthread_cond_broadcast(&g_scan_pool.cv_work);
      pthread_mutex_unlock(&g_scan_pool.mu);

      /* Caller thread steals 256-block tiles alongside workers */
      fast_scan_pool_work_tiles(&g_scan_pool, data, io_read_size, cand_flags,
                                nblocks, blocksize, read_size, safe_header_only);

      pthread_mutex_lock(&g_scan_pool.mu);
      while(g_scan_pool.pending > 0)
        pthread_cond_wait(&g_scan_pool.cv_done, &g_scan_pool.mu);
      pthread_mutex_unlock(&g_scan_pool.mu);
      return 0;
    }
  }
#endif
  fast_sig_scan_range(data, io_read_size, 0U, nblocks, blocksize, read_size, safe_header_only, cand_flags);
  return 0;
}

file_stat_t *fast_sig_check_header_hint(const unsigned char *buffer, const unsigned int buffer_size,
    const unsigned int safe_header_only, const file_recovery_t *file_recovery,
    file_recovery_t *file_recovery_new, const uint8_t hint_mask)
{
  unsigned int g = 0;
  const unsigned int gcount = g_fast_sig.group_count;
  const fast_sig_group_t *groups = g_fast_sig.groups;
  const fast_sig_bucket_t *buckets = g_fast_sig.buckets;
  const fast_sig_entry_t *entries = g_fast_sig.entries;

  if(groups == NULL)
  {
    const struct td_list_head *tmpl;
    td_list_for_each(tmpl, &file_check_list.list)
    {
      const struct td_list_head *tmp;
      const file_check_list_t *pos = td_list_entry_const(tmpl, const file_check_list_t, list);
      if(pos->offset >= buffer_size)
        continue;
      td_list_for_each(tmp, &pos->file_checks[buffer[pos->offset]].list)
      {
        const file_check_t *fc = td_list_entry_const(tmp, const file_check_t, list);
        if((fc->length == 0 || (fc->offset <= buffer_size && fc->length <= buffer_size - fc->offset &&
            memcmp(buffer + fc->offset, fc->value, fc->length) == 0)) &&
           fc->header_check(buffer, buffer_size, safe_header_only, file_recovery, file_recovery_new) != 0)
          return fc->file_stat;
      }
    }
    return NULL;
  }

  if(g_fast_sig.has_off0_group && !g_fast_sig.has_wildcard && buffer_size >= 2U)
  {
    if((hint_mask & FAST_CAND_OFF0) != 0)
    {
      int b2_hit, txt_ok, ecr_ok, gpg_ok;
      if((hint_mask & FAST_CAND_RAW) != 0)
      {
        const unsigned int key = (unsigned int)buffer[0] | ((unsigned int)buffer[1] << 8);
        b2_hit = ((g_fast_sig.off0_b2_mask[key >> 6] & (1ULL << (key & 63U))) != 0);
        txt_ok = (g_fast_sig.has_txt_sig && fast_txt_plausible(buffer, buffer_size, safe_header_only));
        ecr_ok = (g_fast_sig.has_ecryptfs_sig && fast_ecryptfs_plausible(buffer, buffer_size));
        gpg_ok = (g_fast_sig.has_gpg_sig && fast_gpg_plausible(buffer, buffer_size));
      }
      else
      {
        b2_hit = ((hint_mask & FAST_CAND_B2) != 0);
        txt_ok = ((hint_mask & FAST_CAND_TXT) != 0);
        ecr_ok = ((hint_mask & FAST_CAND_ECR) != 0);
        gpg_ok = ((hint_mask & FAST_CAND_GPG) != 0);
      }
      if(b2_hit || txt_ok || ecr_ok || gpg_ok)
      {
        const unsigned int b0 = buffer[0];
        const unsigned int start = buckets[0].start[b0];
        const unsigned int end = start + buckets[0].count[b0];
        unsigned int i;
        for(i = start; i < end; i++)
        {
          const fast_sig_entry_t *e = &entries[i];
          if((e->special == 0 || e->special == 4) && !b2_hit)
            continue;
          if(e->special == 1 && !txt_ok)
            continue;
          if(e->special == 2 && !ecr_ok)
            continue;
          if(e->special == 4 && !fast_pcx_plausible(buffer, buffer_size))
            continue;
          if(e->special == 5 && !gpg_ok)
            continue;
          if(fast_sig_entry_match(e, buffer, buffer_size) &&
             e->header_check(buffer, buffer_size, safe_header_only, file_recovery, file_recovery_new) != 0)
            return e->file_stat;
        }
      }
    }
    g = 1;
  }

  if(!g_fast_sig.has_wildcard && (hint_mask & FAST_CAND_OTHER) == 0)
    return NULL;

  for(; g < gcount; g++)
  {
    const fast_sig_group_t *grp = &groups[g];
    if(grp->is_single)
    {
      const fast_sig_entry_t *e = &grp->single_entry;
      if(e->special == 3 && !fast_le16_txt_plausible(buffer, buffer_size))
        continue;
      if(fast_sig_entry_match(e, buffer, buffer_size) &&
         e->header_check(buffer, buffer_size, safe_header_only, file_recovery, file_recovery_new) != 0)
        return e->file_stat;
      continue;
    }
    if(grp->offset >= buffer_size)
      continue;
    {
      const unsigned int b = buffer[grp->offset];
      if((grp->b1_mask[b >> 6] & (1ULL << (b & 63U))) != 0)
      {
        const unsigned int start = buckets[g].start[b];
        const unsigned int end = start + buckets[g].count[b];
        unsigned int i;
        for(i = start; i < end; i++)
        {
          const fast_sig_entry_t *e = &entries[i];
          if(e->special == 3 && !fast_le16_txt_plausible(buffer, buffer_size))
            continue;
          if(fast_sig_entry_match(e, buffer, buffer_size) &&
             e->header_check(buffer, buffer_size, safe_header_only, file_recovery, file_recovery_new) != 0)
            return e->file_stat;
        }
      }
    }
  }
  return NULL;
}

file_stat_t *fast_sig_check_header(const unsigned char *buffer, const unsigned int buffer_size,
    const unsigned int safe_header_only, const file_recovery_t *file_recovery,
    file_recovery_t *file_recovery_new)
{
  return fast_sig_check_header_hint(buffer, buffer_size, safe_header_only,
      file_recovery, file_recovery_new, (uint8_t)FAST_CAND_ALL);
}
#endif

/*@
  @ requires \valid_read(a);
  @ requires \valid_read(b);
  @ assigns \nothing;
  @*/
static int file_check_cmp(const struct td_list_head *a, const struct td_list_head *b)
{
#ifdef DISABLED_FOR_FRAMAC
  return 1;
#else
  const file_check_t *fc_a=td_list_entry_const(a, const file_check_t, list);
  const file_check_t *fc_b=td_list_entry_const(b, const file_check_t, list);
  /*@ requires valid_file_check_node(fc_a); */
  /*@ requires valid_file_check_node(fc_b); */
  int res;
  unsigned int min_length;
  /*@ assert \valid_read(fc_a); */
  /*@ assert \valid_read(fc_b); */
  /*@ assert fc_a->length==0 ==> fc_a->offset == 0; */
  /*@ assert fc_b->length==0 ==> fc_b->offset == 0; */
  if(fc_a->length==0 && fc_b->length!=0)
    return -1;
  if(fc_a->length!=0 && fc_b->length==0)
    return 1;
  /*@ assert (fc_a->length > 0 && fc_b->length > 0) || (fc_a->length == 0 && fc_b->length == 0) ; */
  res=(int)fc_a->offset-(int)fc_b->offset;
  if(res!=0)
    return res;
  /*@ assert fc_a->offset == fc_b->offset; */
  if(fc_a->length==0 && fc_b->length==0)
    return 0;
  /*@ assert fc_a->length > 0 && fc_b->length > 0; */
  /*@ assert \valid_read((char *)fc_a->value + (0 .. fc_a->length - 1)); */
  /*@ assert \valid_read((char *)fc_b->value + (0 .. fc_b->length - 1)); */
  /*@ assert \initialized((char *)fc_a->value + (0 .. fc_a->length - 1)); */
  /*@ assert \initialized((char *)fc_b->value + (0 .. fc_b->length - 1)); */
  min_length=fc_a->length<=fc_b->length?fc_a->length:fc_b->length;
  res=memcmp(fc_a->value,fc_b->value, min_length);
  if(res!=0)
    return res;
  return (int)fc_b->length-(int)fc_a->length;
#endif
}

/*@
  @ requires \valid(file_check_new);
  @ requires \valid(pos);
  @ requires initialization: \initialized(&file_check_new->offset) && \initialized(&file_check_new->length);
  @ requires valid_file_check_node(file_check_new);
  @*/
static void file_check_add_tail(file_check_t *file_check_new, file_check_list_t *pos)
{
  unsigned int i;
  const unsigned int tmp=(file_check_new->length==0?0:((const unsigned char *)file_check_new->value)[0]);
  file_check_list_t *newe=(file_check_list_t *)MALLOC(sizeof(*newe));
  /*@ assert \valid(newe); */
  newe->offset=file_check_new->offset;
  /*@
    @ loop unroll 256;
    @ loop invariant 0 <= i <= 256;
    @ loop invariant \forall integer j; (0 <= j < i) ==> newe->file_checks[j].list.prev == &newe->file_checks[j].list;
    @ loop invariant \forall integer j; (0 <= j < i) ==> newe->file_checks[j].list.next == &newe->file_checks[j].list;
    @ loop assigns i, newe->file_checks[0 .. i-1].list.prev, newe->file_checks[0 .. i-1].list.next;
    @ loop variant 255-i;
    @*/
  for(i=0;i<256;i++)
  {
    TD_INIT_LIST_HEAD(&newe->file_checks[i].list);
    /*@ assert newe->file_checks[i].list.prev == &newe->file_checks[i].list; */
    /*@ assert newe->file_checks[i].list.next == &newe->file_checks[i].list; */
  }
  /*@ assert 0 <= tmp <= 255; */
  /*@ assert newe->file_checks[tmp].list.prev == &newe->file_checks[tmp].list; */
  /*@ assert newe->file_checks[tmp].list.next == &newe->file_checks[tmp].list; */
  td_list_add_tail(&file_check_new->list, &newe->file_checks[tmp].list);
  td_list_add_tail(&newe->list, &pos->list);
}

#ifndef DISABLED_FOR_FRAMAC
/*@
  @ requires separation: \separated(file_stat, &file_check_plist);
  @*/
#endif
void register_header_check(const unsigned int offset, const void *value, const unsigned int length,
    int (*header_check)(const unsigned char *buffer, const unsigned int buffer_size,
      const unsigned int safe_header_only, const file_recovery_t *file_recovery, file_recovery_t *file_recovery_new),
    file_stat_t *file_stat)
{
  file_check_t *file_check_new=(file_check_t *)MALLOC(sizeof(*file_check_new));
  /*@ assert \valid(file_check_new); */
  file_check_new->value=value;
  file_check_new->length=length;
  file_check_new->offset=offset;
  file_check_new->header_check=header_check;
  file_check_new->file_stat=file_stat;

  /*@ assert \valid_read(file_check_new); */
  /*@ assert \initialized(&file_check_new->offset); */
  /*@ assert \initialized(&file_check_new->length); */
  /*@ assert file_check_new->offset <= PHOTOREC_MAX_SIG_OFFSET; */
  /*@ assert 0 < file_check_new->length <= PHOTOREC_MAX_SIG_SIZE; */
  /*@ assert file_check_new->offset + file_check_new->length <= PHOTOREC_MAX_SIG_OFFSET; */
  /*@ assert \valid_read((const char *)file_check_new->value+(0..file_check_new->length-1)); */
  /*@ assert \valid_function(file_check_new->header_check); */
  /*@ assert \valid(file_check_new->file_stat); */

  /*@ assert valid_file_check_node(file_check_new); */
#ifdef __FRAMAC__
  td_list_add_sorted_fcc(&file_check_new->list, &file_check_plist.list);
#else
  td_list_add_sorted(&file_check_new->list, &file_check_plist.list, file_check_cmp);
#endif
}

/*@
  @ requires \valid(file_check_new);
  @ requires valid_file_check_node(file_check_new);
  @*/
static void index_header_check_aux(file_check_t *file_check_new)
{
  /* file_check_list is sorted by increasing offset */
  if(file_check_new->length>0)
  {
    /*@ assert file_check_new->offset < 0x80000000; */
    /*@ assert 0 < file_check_new->length <= 4096; */
    struct td_list_head *tmp;
#ifndef DISABLED_FOR_FRAMAC
    /* Always keep offset-0 signatures in the offset-0 group so fast_sig_build's
     * 2-byte off0_b2_mask covers all offset-0 headers (JPG, PNG, ZIP, PDF, MP3, etc.)
     * instead of folding them into offset-1 groups created earlier in reverse order. */
    if(file_check_new->offset == 0)
    {
      struct td_list_head *first = file_check_list.list.next;
      if(first != &file_check_list.list)
      {
        file_check_list_t *pos0 = td_list_entry(first, file_check_list_t, list);
        if(pos0->offset == 0)
        {
          td_list_add_sorted(&file_check_new->list,
              &pos0->file_checks[((const unsigned char *)file_check_new->value)[0]].list,
              file_check_cmp);
          return;
        }
        file_check_add_tail(file_check_new, pos0);
        return;
      }
      file_check_add_tail(file_check_new, &file_check_list);
      return;
    }
#endif
    /*@
      @ loop invariant \valid(tmp);
      @*/
    td_list_for_each(tmp, &file_check_list.list)
    {
      file_check_list_t *pos=td_list_entry(tmp, file_check_list_t, list);
      if(pos->offset >= file_check_new->offset &&
	  pos->offset < file_check_new->offset+file_check_new->length)
      {
#ifdef __FRAMAC__
	td_list_add_sorted_fcc(&file_check_new->list,
	    &pos->file_checks[((const unsigned char *)file_check_new->value)[pos->offset-file_check_new->offset]].list);
#else
	td_list_add_sorted(&file_check_new->list,
	    &pos->file_checks[((const unsigned char *)file_check_new->value)[pos->offset-file_check_new->offset]].list,
	    file_check_cmp);
#endif
	return ;
      }
      if(pos->offset>file_check_new->offset)
      {
	file_check_add_tail(file_check_new, pos);
	return ;
      }
    }
  }
  file_check_add_tail(file_check_new, &file_check_list);
}

static unsigned int index_header_check(void)
{
  struct td_list_head *tmp;
  struct td_list_head *next;
  unsigned int nbr=0;
  /* Initialize file_check_list from file_check_plist */
  /*@
    @ loop invariant \valid_read(tmp);
    @ loop invariant \valid_read(next);
    @*/
  td_list_for_each_prev_safe(tmp, next, &file_check_plist.list)
  {
    file_check_t *current_check;
    current_check=td_list_entry(tmp, file_check_t, list);
    /*@ assert valid_file_check_node(current_check); */
    /* dettach current_check from file_check_plist */
    td_list_del(tmp);
    /*@ assert \initialized(&current_check->offset) && \initialized(&current_check->length); */
    index_header_check_aux(current_check);
    nbr++;
  }
#ifndef DISABLED_FOR_FRAMAC
  fast_sig_build();
#endif
  return nbr;
}

void free_header_check(void)
{
#ifndef DISABLED_FOR_FRAMAC
  fast_sig_free();
  struct td_list_head *tmpl;
  struct td_list_head *nextl;
  td_list_for_each_safe(tmpl, nextl, &file_check_list.list)
  {
    unsigned int i;
    file_check_list_t *pos=td_list_entry(tmpl, file_check_list_t, list);
    /*@
      @ loop unroll 256;
      @ loop invariant 0 <= i <= 256;
      @*/
    /* TODO loop variant 255-i; */
    for(i=0;i<256;i++)
    {
      struct td_list_head *tmp;
      struct td_list_head *next;
      /* TODO loop invariant \valid(next); */
      td_list_for_each_safe(tmp, next, &pos->file_checks[i].list)
      {
#ifdef DEBUG_HEADER_CHECK
	unsigned int j;
	const unsigned char *data;
#endif
	file_check_t *current_check;
	current_check=td_list_entry(tmp, file_check_t, list);
	/*@ assert valid_file_check_node(current_check); */
#ifdef DEBUG_HEADER_CHECK
	data=(const char *)current_check->value;
	log_info("[%u]=%02x length=%u offset=%u", pos->offset, i, current_check->length, current_check->offset);
	if(current_check->file_stat!=NULL && current_check->file_stat->file_hint!=NULL)
	  log_info(" %s", current_check->file_stat->file_hint->description);
	for(j=0; j<current_check->length; j++)
	  log_info(" %02x", data[j]);
	log_info("\n");
#endif
	td_list_del(tmp);
	free(current_check);
      }
    }
#ifdef DEBUG_HEADER_CHECK
    log_info("\n");
#endif
    td_list_del(tmpl);
    free(pos);
  }
#endif
}

void file_allow_nl(file_recovery_t *file_recovery, const unsigned int nl_mode)
{
  /*@ assert valid_file_recovery(file_recovery); */
  /*@ assert valid_file_check_result(file_recovery); */
  char buffer[4096];
  int taille;
  if(file_recovery->file_size >= 0x8000000000000000-2)
  {
    /*@ assert valid_file_check_result(file_recovery); */
    return ;
  }
  /*@ assert \valid(file_recovery->handle); */
  if(my_fseek(file_recovery->handle, file_recovery->file_size,SEEK_SET)<0)
  {
    /*@ assert \valid(file_recovery->handle); */
    /*@ assert valid_file_recovery(file_recovery); */
    /*@ assert valid_file_check_result(file_recovery); */
    return;
  }
  /*@ assert valid_file_recovery(file_recovery); */
  taille=fread(buffer,1, 4096,file_recovery->handle);
  /*@ assert valid_file_recovery(file_recovery); */
#ifdef __FRAMAC__
  Frama_C_make_unknown(&buffer, 4096);
#endif
  /*@ assert valid_file_recovery(file_recovery); */
  /*@ assert file_recovery->file_size < 0x8000000000000000-2; */
  if(taille > 0 && buffer[0]=='\n' && (nl_mode&NL_BARENL)==NL_BARENL)
    file_recovery->file_size++;
  else if(taille > 1 && buffer[0]=='\r' && buffer[1]=='\n' && (nl_mode&NL_CRLF)==NL_CRLF)
    file_recovery->file_size+=2;
  else if(taille > 0 && buffer[0]=='\r' && (nl_mode&NL_BARECR)==NL_BARECR)
    file_recovery->file_size++;
  /*@ assert file_recovery->file_size < 0x8000000000000000; */
  /*@ assert \valid(file_recovery->handle); */
  /*@ assert valid_file_recovery(file_recovery); */
  /*@ assert valid_file_check_result(file_recovery); */
}

uint64_t file_rsearch(FILE *handle, uint64_t offset, const void*footer, const unsigned int footer_length)
{
  char stack_buf[8192];
  unsigned int chunk_sz = 4096U;
  char *buffer = stack_buf;
  char *heap_buf = NULL;
  const char first_byte = *(const char *)footer;
  int first_iter = 1;
  assert(footer_length > 0 && footer_length < 4096);
  /*@ assert 0 < footer_length < 4096; */
#ifndef DISABLED_FOR_FRAMAC
  heap_buf = (char *)malloc(65536U + footer_length);
  if(heap_buf != NULL)
  {
    buffer = heap_buf;
    chunk_sz = 65536U;
  }
#endif
  memset(&buffer[chunk_sz], 0, footer_length - 1);
  do
  {
    int i;
    int start_i;
    int taille;
    unsigned int want;
    const uint64_t prev_end = offset;
    if(offset <= chunk_sz)
      offset = 0;
    else if(offset % chunk_sz == 0)
      offset -= chunk_sz;
    else
      offset = offset - (offset % chunk_sz);
    want = (unsigned int)(prev_end - offset);
    if(want > chunk_sz)
      want = chunk_sz;
    if(my_fseek(handle, offset, SEEK_SET) < 0)
    {
      free(heap_buf);
      return 0;
    }
    taille = (int)fread(buffer, 1, want, handle);
    if(taille <= 0)
    {
      free(heap_buf);
      return 0;
    }
#ifdef __FRAMAC__
    Frama_C_make_unknown(buffer, 4096);
#endif
    start_i = first_iter ? (taille - (int)footer_length) : (taille - 1);
    for(i = start_i; i >= 0; i--)
    {
      if(buffer[i] == first_byte && memcmp(&buffer[i], footer, footer_length) == 0)
      {
        free(heap_buf);
        return offset + (uint64_t)i;
      }
    }
    if(footer_length > 1U)
    {
      const unsigned int copy_len = ((unsigned int)taille < footer_length - 1U)
          ? (unsigned int)taille : (footer_length - 1U);
      memcpy(buffer + chunk_sz, buffer, copy_len);
      if(copy_len < footer_length - 1U)
        memset(buffer + chunk_sz + copy_len, 0, (footer_length - 1U) - copy_len);
    }
    first_iter = 0;
  } while(offset > 0);
  free(heap_buf);
  return 0;
}

void file_search_footer(file_recovery_t *file_recovery, const void*footer, const unsigned int footer_length, const unsigned int extra_length)
{
  /*@ assert \valid(file_recovery); */
  if(footer_length==0 || file_recovery->file_size <= extra_length)
    return ;
  file_recovery->file_size=file_rsearch(file_recovery->handle, file_recovery->file_size-extra_length, footer, footer_length);
  /*@ assert 0 < footer_length < 4096; */
  /*@ assert extra_length <= PHOTOREC_MAX_FILE_SIZE; */
  /*@ assert file_recovery->file_size < 0x8000000000000000; */
  if(file_recovery->file_size > 0)
    file_recovery->file_size+= (uint64_t)footer_length + extra_length;
  /*@ assert \valid(file_recovery->handle); */
  /*@ assert valid_file_check_result(file_recovery); */
}

data_check_t data_check_size(const unsigned char *buffer, const unsigned int buffer_size, file_recovery_t *file_recovery)
{
  /*@ assert \valid_read(file_recovery); */
  /*@ assert valid_file_recovery(file_recovery); */
  /*@ assert file_recovery->file_size <= PHOTOREC_MAX_FILE_SIZE; */
  /*@ assert buffer_size <= 2 * PHOTOREC_MAX_BLOCKSIZE; */
  if(file_recovery->file_size + buffer_size/2 >= file_recovery->calculated_file_size)
  {
    /*@ assert valid_file_recovery(file_recovery); */
    return DC_STOP;
  }
  /*@ assert valid_file_recovery(file_recovery); */
  return DC_CONTINUE;
}

void file_check_size(file_recovery_t *file_recovery)
{
  /*@ assert \valid(file_recovery); */
  if(file_recovery->file_size<file_recovery->calculated_file_size)
    file_recovery->file_size=0;
  else
    file_recovery->file_size=file_recovery->calculated_file_size;
  /*@ assert valid_file_check_result(file_recovery); */
}

void file_check_size_min(file_recovery_t *file_recovery)
{
  /*@ assert \valid(file_recovery); */
  if(file_recovery->file_size<file_recovery->calculated_file_size)
    file_recovery->file_size=0;
  /*@ assert valid_file_check_result(file_recovery); */
}

void file_check_size_max(file_recovery_t *file_recovery)
{
  /*@ assert \valid(file_recovery); */
  if(file_recovery->file_size > file_recovery->calculated_file_size)
    file_recovery->file_size=file_recovery->calculated_file_size;
  /*@ assert valid_file_check_result(file_recovery); */
}

void reset_file_recovery(file_recovery_t *file_recovery)
{
  file_recovery->filename[0]='\0';
  file_recovery->time=0;
  file_recovery->file_stat=NULL;
  file_recovery->handle=NULL;
  file_recovery->file_size=0;
  file_recovery->location.list.prev=&file_recovery->location.list;
  file_recovery->location.list.next=&file_recovery->location.list;
  file_recovery->location.end=0;
  file_recovery->location.data=0;
  file_recovery->extension=NULL;
  file_recovery->min_filesize=0;
  file_recovery->calculated_file_size=0;
  file_recovery->data_check=NULL;
  file_recovery->file_check=NULL;
  file_recovery->file_rename=NULL;
  file_recovery->offset_error=0;
  file_recovery->offset_ok=0;
  file_recovery->checkpoint_status=0;
  file_recovery->checkpoint_offset=0;
  file_recovery->flags=0;
  file_recovery->extra=0;
  file_recovery->data_check_tmp=0;
}

file_stat_t * init_file_stats(file_enable_t *files_enable)
{
  file_stat_t *file_stats;
  file_enable_t *file_enable;
  unsigned int enable_count=1;	/* Lists are terminated by NULL */
  unsigned int sign_nbr;
  unsigned int i;
  /*@
    @ loop invariant valid_file_enable_node(file_enable);
    @ loop assigns enable_count, file_enable;
    @*/
  for(file_enable=files_enable;file_enable->file_hint!=NULL;file_enable++)
  {
    if(file_enable->enable>0 && file_enable->file_hint->register_header_check!=NULL)
    {
      enable_count++;
    }
  }
  /*@ assert enable_count > 0; */
  file_stats=(file_stat_t *)MALLOC(enable_count * sizeof(file_stat_t));
  /*@ assert \valid(file_stats + (0 .. enable_count-1)); */
  i=0;
  /*@
    @ loop invariant \valid(file_stats + (0 .. enable_count-1));
    @ loop invariant valid_file_enable_node(file_enable);
    @ loop invariant 1 <= enable_count;
    @ loop invariant 0 <= i < enable_count;
    @ loop invariant \forall integer j; 0 <= j < i ==> valid_file_stat(&file_stats[j]);
    @*/
  for(file_enable=files_enable;file_enable->file_hint!=NULL;file_enable++)
  {
    /*@ assert i < enable_count; */
    /*@ assert \valid_read(file_enable); */
    /*@ assert \valid_read(file_enable->file_hint); */
    if(file_enable->enable>0 && file_enable->file_hint->register_header_check!=NULL)
    {
      file_stats[i].file_hint=file_enable->file_hint;
      file_stats[i].not_recovered=0;
      file_stats[i].recovered=0;
      /*@ assert \valid_function((file_enable->file_hint)->register_header_check); */
      file_enable->file_hint->register_header_check(&file_stats[i]);
      /*@ assert valid_file_stat(&file_stats[i]); */
      i++;
    }
  }
  sign_nbr=index_header_check();
  /*@ assert \valid(file_stats + (0 .. enable_count-1)); */
  /*@ assert 1 <= enable_count; */
  file_stats[enable_count-1].file_hint=NULL;
#ifndef DISABLED_FOR_FRAMAC
  log_info("%u first-level signatures enabled\n", sign_nbr);
#endif
  return file_stats;
}

/*@
  @ requires \valid(file_recovery);
  @ requires valid_file_recovery(file_recovery);
  @ requires strlen(&file_recovery->filename[0]) > 0;
  @ requires valid_read_string(new_ext);
  @ requires strlen(new_ext) < (1<<30);
  @ requires separation: \separated(file_recovery, new_ext);
  @ ensures  valid_file_recovery(file_recovery);
  @*/
static int file_rename_aux(file_recovery_t *file_recovery, const char *new_ext)
{
  /*@ assert valid_file_recovery(file_recovery); */
  /*@ assert valid_string((char *)&file_recovery->filename); */
  char new_filename[sizeof(file_recovery->filename)];
  char *dst;
  char *dst_dir_sep;
  /*@ assert strlen((char *)&file_recovery->filename) < 2048; */
  /*@ assert strlen(new_ext) < (1<<30); */
  const unsigned int len=strlen(file_recovery->filename)+1+strlen(new_ext)+1;
  /*@ assert valid_read_string(&file_recovery->filename[0]); */
  if(len > sizeof(file_recovery->filename))
  {
    /*@ assert valid_string((char *)&file_recovery->filename); */
    /*@ assert valid_file_recovery(file_recovery); */
    return -1;
  }
  /*@ assert len <= sizeof(file_recovery->filename); */
  /*@ assert valid_read_string((char*)&file_recovery->filename); */
  /*@ assert \initialized((char *)&file_recovery->filename +(0..strlen(&file_recovery->filename[0]))); */
  /*@ assert valid_read_string(new_ext); */
  /*@ assert strlen(new_ext) < (1<<30); */
  /*@ assert \separated(file_recovery, new_ext); */
  memcpy(new_filename, (char *)&file_recovery->filename, sizeof(file_recovery->filename));
  /*@ assert valid_string(&new_filename[0]); */
  /*@ assert \initialized((char *)&new_filename[0] +(0..strlen(&new_filename[0]))); */
  /*@ assert valid_read_string(new_ext); */
  /*@ assert strlen(new_ext) < (1<<30); */
#ifdef DISABLED_FOR_FRAMAC
  dst_dir_sep=new_filename;
#else
  dst_dir_sep=strrchr(new_filename, '/');
  /*@ assert dst_dir_sep==\null || valid_string(dst_dir_sep); */
  /*@ assert dst_dir_sep==\null || \subset(dst_dir_sep, &new_filename[0] +(0..strlen(&new_filename[0]))); */
  /*@ assert dst_dir_sep==\null || \initialized(dst_dir_sep +(0..strlen(dst_dir_sep))); */
  if(dst_dir_sep==NULL)
    dst_dir_sep=new_filename;
#endif
  /*@ assert valid_string(dst_dir_sep); */
  /*@ assert \initialized((char *)dst_dir_sep +(0..strlen(dst_dir_sep))); */
  dst=dst_dir_sep;
  /*@ assert valid_string(dst); */
  /*@ assert \initialized(dst); */
  /*@ ghost char *odst = dst; */
  /*@
    @ loop invariant valid_string(dst);
    @ loop invariant \initialized(dst);
    @ loop invariant odst <= dst <= odst + strlen(odst);
    @ loop invariant valid_read_string(new_ext);
    @ loop invariant strlen(new_ext) < (1<<30);
    @ loop assigns dst;
    @ loop variant strlen(dst);
    @*/
  while(*dst!='.' && *dst!='\0')
    dst++;
  /* Add extension */
  *dst++ = '.';
  /*@ assert strlen(new_ext) < (1<<30); */
#ifdef DISABLED_FOR_FRAMAC
  memcpy(dst, new_ext, strlen(new_ext)+1);
#else
  strcpy(dst, new_ext);
#endif
  /*@ assert valid_string(&new_filename[0]); */
  if(strlen(new_filename) >= sizeof(file_recovery->filename))
  {
    /*@ assert valid_read_string((const char *)&file_recovery->filename); */
    /*@ assert valid_file_recovery(file_recovery); */
    return -1;
  }
  /*@ assert valid_read_string(&new_filename[0]); */
  if(rename(&file_recovery->filename[0], new_filename)<0)
  {
    /* Rename has failed */
    /*@ assert valid_read_string((const char *)&file_recovery->filename); */
    /*@ assert valid_file_recovery(file_recovery); */
    return -1;
  }
  /*@ assert valid_file_recovery(file_recovery); */
  /*@ assert valid_read_string(&new_filename[0]); */
  memcpy(file_recovery->filename, new_filename, sizeof(file_recovery->filename));
  /*@ assert valid_read_string((const char *)&file_recovery->filename); */
  /*@ assert valid_file_recovery(file_recovery); */
  return 0;
}

/*@
  @ requires valid_string(filename);
  @ requires \valid(filename +(0..2047));
  @ requires 0 < strlen(filename) < 1<<30;
  @ requires 0 <= offset < buffer_size;
  @ requires buffer_size < 1<<30;
  @ requires \valid_read((char *)buffer+(0..buffer_size-1));
  @ requires new_ext==\null || (valid_read_string(new_ext) && strlen(new_ext) < 1<<30);
  @ ensures  new_ext==\null || (valid_read_string(new_ext) && strlen(new_ext) < 1<<30);
  @ ensures  valid_string(filename);
  @ ensures 0 < strlen(filename) < 1<<30;
  @*/
static int _file_rename(char *filename, const void *buffer, const int buffer_size, const int offset, const char *new_ext, const int append_original_ext)
{
  char *new_filename;
  const char *src=filename;
  const char *ext=NULL;
  char *dst;
  char *directory_sep;
  size_t len;
  len=strlen(src)+1;
  /*@ assert offset < buffer_size; */
  len+=buffer_size-offset+1;
  if(new_ext!=NULL)
    len+=strlen(new_ext)+1;
#ifndef DISABLED_FOR_FRAMAC
  new_filename=(char*)MALLOC(len);
  /*@ assert \valid(new_filename); */
  dst=new_filename;
  directory_sep=dst;
  strcpy(dst, src);
  /*@ ghost char *osrc = src; */
  /*@ ghost char *odst = dst; */
  /*@ assert valid_read_string(osrc); */
  //X loop assigns src, dst, odst[0..strlen(osrc)];
  //X loop assigns directory_sep, ext;
  /*@ loop invariant osrc <= src <= osrc + strlen(osrc);
    loop invariant odst <= dst <= odst + strlen(osrc);
    loop invariant valid_read_string(src);
    loop invariant dst - odst == src - osrc;
    loop invariant strlen(src) == strlen(osrc) - (src - osrc);
    loop invariant \forall integer i; 0 <= i < src - osrc ==> odst[i] == osrc[i];
    loop variant strlen(osrc) - (src - osrc);
    */
  while(*src!='\0')
  {
    if(*src=='/')
    {
      directory_sep=dst;
      ext=NULL;
    }
    if(*src=='.')
      ext=src;
    *dst++ = *src++;
  }
  *dst='\0';
  //@ assert *dst == '\0' && *src == '\0';
  //@ assert valid_string(odst);
  dst=directory_sep;
  /*@
    @ loop invariant valid_string(dst);
    @ loop assigns dst;
    @*/
  while(*dst!='.' && *dst!='\0')
    dst++;
  /* Add original filename */
  {
    char *dst_old=dst;
    /*@ assert valid_string(dst_old); */
    int off;
    int ok=0;
    int bad=0;
    *dst++ = '_';
    /*@
      @ loop invariant offset <= off <= buffer_size;
      @ loop variant buffer_size - off;
      @*/
    for(off=offset; off<buffer_size; off++)
    {
      const char c=((const char *)buffer)[off];
      if(c=='\0')
	break;
      switch(c)
      {
	case '/':
	case '\\':
	case ':':
	case '*':
	case '<':
	case '>':
	case '|':
	case '\'':
	  if(*(dst-1) != '_')
	    *dst++ = '_';
	  bad++;
	  break;
	default:
	  if(isprint(c) && !isspace(c) && !ispunct(c) && !iscntrl(c))
	  {
	    *dst++ = c;
	    ok++;
	  }
	  else
	  {
	    if(*(dst-1) != '_')
	      *dst++ = '_';
	    bad++;
	  }
	  break;
      }
    }
    if(ok <= bad)
      dst=dst_old;
    else
    {
      /*@
        @ loop invariant dst_old <= dst;
        @ loop assigns dst;
	@ loop variant dst;
	@*/
      while(dst > dst_old && *(dst-1)=='_')
	dst--;
    }
  }
  /* Add extension */
  if(new_ext!=NULL)
  {
    *dst++ = '.';
    strcpy(dst, new_ext);
  }
  else if(append_original_ext>0)
  {
    if(ext!=NULL)
    {
      strcpy(dst, ext);
    }
  }
  /*@ assert valid_read_string(new_filename); */
  /*@ assert valid_string(filename); */
  if(strlen(new_filename)<2048 && rename(filename, new_filename)==0)
  {
    strcpy(filename, new_filename);
    free(new_filename);
    /*@ assert valid_string(filename); */
    return 0;

  }
  free(new_filename);
#endif
  /*@ assert valid_string(filename); */
  return -1;
}

/* The original filename begins at offset in buffer and is null terminated */
int file_rename(file_recovery_t *file_recovery, const void *buffer, const int buffer_size, const int offset, const char *new_ext, const int append_original_ext)
{
  /*@ assert valid_file_recovery(file_recovery); */
  if(file_recovery->filename[0] == 0)
    return 0;
  /*@ assert strlen((char *)&file_recovery->filename) > 0; */
  /*@ assert new_ext==\null || valid_read_string(new_ext); */
  if(buffer!=NULL && 0 <= offset && offset < buffer_size &&
      _file_rename(file_recovery->filename, buffer, buffer_size, offset, new_ext, append_original_ext)==0)
    return 0;
  /*@ assert valid_string((char *)(&file_recovery->filename)); */
  /*@ assert new_ext==\null || valid_read_string(new_ext); */
  if(new_ext==NULL)
    return 0;
  /* Try without the original filename */
  return file_rename_aux(file_recovery, new_ext);
}

/* The original filename begins at offset in buffer and is null terminated */
/*@
  @ requires \valid(file_recovery);
  @ requires strlen((char*)&file_recovery->filename) < 1<<30;
  @ requires valid_file_recovery(file_recovery);
  @ requires valid_read_string((char*)&file_recovery->filename);
  @ requires 0 <= offset < buffer_size;
  @ requires buffer_size < 1<<30;
  @ requires \valid_read((char *)buffer+(0..buffer_size-1));
  @ requires new_ext==\null || (valid_read_string(new_ext) && strlen(new_ext) < 1<<30);
  @ requires \separated(file_recovery, new_ext);
  @ ensures  new_ext==\null || (valid_read_string(new_ext) && strlen(new_ext) < 1<<30);
  @ ensures  valid_read_string((char*)&file_recovery->filename);
  @ ensures  valid_file_recovery(file_recovery);
  @*/
static int _file_rename_unicode(file_recovery_t *file_recovery, const void *buffer, const int buffer_size, const int offset, const char *new_ext, const int append_original_ext)
{
  char *new_filename;
  const char *src=file_recovery->filename;
  const char *src_ext=NULL;
  char *dst;
  char *dst_dir_sep;
  size_t len=strlen(src)+4;
  /*@ assert offset < buffer_size; */
  len+=(size_t)(buffer_size-offset);
  if(new_ext!=NULL)
    len+=strlen(new_ext)+1;
#ifndef DISABLED_FOR_FRAMAC
  new_filename=(char*)MALLOC(len);
  /*@ assert \valid(new_filename); */
  dst=new_filename;
  dst_dir_sep=dst;
  while(*src!='\0')
  {
    if(*src=='/')
    {
      dst_dir_sep=dst;
      src_ext=NULL;
    }
    if(*src=='.')
      src_ext=src;
    *dst++ = *src++;
  }
  *dst='\0';
  dst=dst_dir_sep;
  while(*dst!='.' && *dst!='\0')
    dst++;
  /* Add original filename */
  {
    char *dst_old=dst;
    int off;
    int ok=0;
    int bad=0;
    *dst++ = '_';
    src=&((const char *)buffer)[offset];
    for(off=offset; off<buffer_size && *src!='\0'; off+=2, src+=2)
    {
      const unsigned char ch = (unsigned char)*src;
      switch(ch)
      {
	case '/':
	case '\\':
	case ':':
	case '*':
	case '<':
	case '>':
	case '|':
	case '\'':
	  if(*(dst-1) != '_')
	    *dst++ = '_';
	  bad++;
	  break;
	default:
	  if(isprint(ch) && !isspace(ch) && !ispunct(ch) && !iscntrl(ch))
	  {
	    *dst++ = (char)ch;
	    ok++;
	  }
	  else
	  {
	    if(*(dst-1) != '_')
	      *dst++ = '_';
	    bad++;
	  }
	  break;
      }
    }
    if(ok <= bad)
      dst=dst_old;
    else
    {
      while(dst > dst_old && *(dst-1)=='_')
	dst--;
    }
  }
  /* Add extension */
  if(new_ext!=NULL)
  {
    src=new_ext;
    *dst++ = '.';
    while(*src!='\0')
      *dst++ = *src++;
  }
  else if(append_original_ext>0 && src_ext!=NULL)
  {
    while(*src_ext!='\0')
      *dst++ = *src_ext++;
  }
  *dst='\0';
  if(strlen(new_filename)<sizeof(file_recovery->filename) && rename(file_recovery->filename, new_filename)==0)
  {
    strcpy(file_recovery->filename, new_filename);
    free(new_filename);
    /*@ assert valid_read_string(&file_recovery->filename[0]); */
    return 0;
  }
  free(new_filename);
#endif
  /*@ assert valid_read_string(&file_recovery->filename[0]); */
  /*@ assert valid_file_recovery(file_recovery); */
  return -1;
}

int file_rename_unicode(file_recovery_t *file_recovery, const void *buffer, const int buffer_size, const int offset, const char *new_ext, const int append_original_ext)
{
  if(buffer!=NULL && 0 <= offset && offset < buffer_size &&
      _file_rename_unicode(file_recovery, buffer, buffer_size, offset, new_ext, append_original_ext)==0)
    return 0;
  /*@ assert valid_file_recovery(file_recovery); */
  if(new_ext==NULL)
    return 0;
  return file_rename_aux(file_recovery, new_ext);
}

/*@
  @ assigns offset_skipped_header;
  @*/
void header_ignored_cond_reset(uint64_t start, uint64_t end)
{
  if(start <= offset_skipped_header && offset_skipped_header <= end)
    offset_skipped_header=0;
}

/* 0: file_recovery_new->location.start has been taken into account, offset_skipped_header may have been updated
 * 1: file_recovery_new->location.start has been ignored */
int header_ignored_adv(const file_recovery_t *file_recovery, const file_recovery_t *file_recovery_new)
{
  /*@ assert \separated(file_recovery, file_recovery->handle, file_recovery_new, &errno, &offset_skipped_header); */
  file_recovery_t fr_test;
  off_t offset;
  assert(file_recovery!=NULL);
  assert(file_recovery_new!=NULL);
  /*@ assert \valid_read(file_recovery); */
  /*@ assert \valid_read(file_recovery_new); */
  if(file_recovery->file_check==NULL)
  {
    log_warning("header_ignored_adv: file_check==NULL\n");
    /*@ assert \valid_read(file_recovery); */
    /*@ assert \valid_read(file_recovery_new); */
    return 1;
  }
  if(file_recovery->handle==NULL)
  {
    if(file_recovery_new->location.start < offset_skipped_header || offset_skipped_header==0)
    {
      offset_skipped_header=file_recovery_new->location.start;
    }
    /*@ assert \valid_read(file_recovery); */
    /*@ assert \valid_read(file_recovery_new); */
    return 0;
  }

  memcpy(&fr_test, file_recovery, sizeof(fr_test));
#if defined(HAVE_FTELLO)
  if((offset=ftello(file_recovery->handle)) < 0)
    offset=ftell(file_recovery->handle);
#else
  offset=ftell(file_recovery->handle);
#endif
  assert(offset >= 0);
  file_recovery->file_check(&fr_test);
  if(my_fseek(file_recovery->handle, offset, SEEK_SET) < 0)
  {
    log_error("BUG in header_ignored_adv: my_fseek() failed\n");
    /*@ assert \valid_read(file_recovery); */
    /*@ assert \valid_read(file_recovery_new); */
    return 1;
  }
  if(fr_test.file_size>0)
    return 1;
  if(file_recovery_new->location.start < offset_skipped_header || offset_skipped_header==0)
  {
    offset_skipped_header=file_recovery_new->location.start;
  }
  /*@ assert \valid_read(file_recovery); */
  /*@ assert \valid_read(file_recovery_new); */
  return 0;
}

/*@
  @ requires \separated(file_recovery_new, &offset_skipped_header);
  @ assigns offset_skipped_header;
  @*/
void header_ignored(const file_recovery_t *file_recovery_new)
{
  if(file_recovery_new==NULL)
  {
    offset_skipped_header=0;
    return ;
  }
  /*@ assert \valid_read(file_recovery_new); */
  if(file_recovery_new->location.start < offset_skipped_header || offset_skipped_header==0)
    offset_skipped_header=file_recovery_new->location.start;
}

/*@
  @ requires \separated(list_search_space, current_search_space, offset, &gpls_nbr, &offset_skipped_header);
  @ assigns gpls_nbr, offset_skipped_header, *current_search_space, *offset;
  @*/
void get_prev_location_smart(const alloc_data_t *list_search_space, alloc_data_t **current_search_space, uint64_t *offset, const uint64_t prev_location)
{
  alloc_data_t *file_space=*current_search_space;
  if(offset_skipped_header==0)
    return ;
#ifndef __FRAMAC__
  gpls_nbr++;
#endif
  /*@
    @ loop invariant \valid_read(file_space);
    @ loop invariant \separated(file_space, current_search_space, offset);
    @ loop assigns file_space, offset_skipped_header, *current_search_space, *offset;
    @*/
  while(1)
  {
    file_space=td_list_prev_entry(file_space, list);
    /*@ assert \valid_read(file_space); */
    if(file_space==list_search_space)
      break;
    if(file_space->start <= offset_skipped_header && offset_skipped_header < file_space->end)
    {
      *current_search_space=file_space;
      *offset=offset_skipped_header;
      offset_skipped_header=0;
      return ;
    }
    if(file_space->start < prev_location)
      break;
  }
#ifdef DEBUG_PREV_LOCATION
  log_info("get_prev_location_smart: reset offset_skipped_header=%llu, offset=%llu\n",
      (long long unsigned)(offset_skipped_header/512),
      (long long unsigned)(*offset/512));
#endif
  /*@
    @ loop invariant \valid_read(file_space);
    @ loop invariant \separated(file_space, current_search_space, offset);
    @ loop assigns file_space, offset_skipped_header, *current_search_space, *offset;
    @*/
  while(1)
  {
    file_space=td_list_prev_entry(file_space, list);
    /*@ assert \valid_read(file_space); */
    if(file_space==list_search_space)
    {
      offset_skipped_header=0;
      return;
    }
    *current_search_space=file_space;
    if(file_space->start < offset_skipped_header)
    {
#ifdef DEBUG_PREV_LOCATION
      log_info("get_prev_location_smart: file_space->start < offset_skipped_header, prev_location=%llu (in 512-bytes sectors), offset=%llu => %llu\n",
	  (long long unsigned)(prev_location/512),
	  (long long unsigned)(*offset/512),
	  (long long unsigned)(offset_skipped_header/512));
#endif
      *offset=offset_skipped_header;
      offset_skipped_header=0;
      return ;
    }
    *offset=file_space->start;
  }
}

int my_fseek(FILE *stream, off_t offset, int whence)
{
#if defined(HAVE_FSEEKO) && !defined(__MINGW32__) && !defined(__ARM_EABI__)
  {
    int res;
    if((res=fseeko(stream, offset, whence))>=0)
      return res;
  }
#endif
 return fseek(stream, offset, whence);
}

time_t get_time_from_YYMMDDHHMMSS(const char *date_asc)
{
  struct tm tm_time;
  tm_time.tm_sec=(date_asc[10]-'0')*10+(date_asc[11]-'0');	/* seconds 0-59 */
  tm_time.tm_min=(date_asc[8]-'0')*10+(date_asc[9]-'0');      /* minutes 0-59 */
  tm_time.tm_hour=(date_asc[6]-'0')*10+(date_asc[7]-'0');     /* hours   0-23*/
  tm_time.tm_mday=(date_asc[4]-'0')*10+(date_asc[5]-'0');	/* day of the month 1-31 */
  tm_time.tm_mon=(date_asc[2]-'0')*10+(date_asc[3]-'0')-1;	/* month 1-12 */
  tm_time.tm_year=(date_asc[0]-'0')*10+(date_asc[1]-'0');        	/* year */
  if(tm_time.tm_year<80)
    tm_time.tm_year+=100;	/* year 2000 - 2079 */
  tm_time.tm_isdst = -1;	/* unknown daylight saving time */
  return mktime(&tm_time);
}

time_t get_time_from_YYYY_MM_DD_HH_MM_SS(const unsigned char *date_asc)
{
  struct tm tm_time;
  if(memcmp(date_asc, "0000", 4)==0)
    return (time_t)0;
  tm_time.tm_sec=(date_asc[17]-'0')*10+(date_asc[18]-'0');      /* seconds 0-59 */
  tm_time.tm_min=(date_asc[14]-'0')*10+(date_asc[15]-'0');      /* minutes 0-59 */
  tm_time.tm_hour=(date_asc[11]-'0')*10+(date_asc[12]-'0');     /* hours   0-23*/
  tm_time.tm_mday=(date_asc[8]-'0')*10+(date_asc[9]-'0');	/* day of the month 1-31 */
  tm_time.tm_mon=(date_asc[5]-'0')*10+(date_asc[6]-'0')-1;	/* month 0-11 */
  tm_time.tm_year=(date_asc[0]-'0')*1000+(date_asc[1]-'0')*100+
    (date_asc[2]-'0')*10+(date_asc[3]-'0')-1900;        	/* year */
  tm_time.tm_isdst = -1;		/* unknown daylight saving time */
  return mktime(&tm_time);
}

time_t get_time_from_YYYY_MM_DD_HHMMSS(const char *date_asc)
{
  struct tm tm_time;
  if(memcmp(date_asc, "0000", 4)==0)
    return (time_t)0;
  tm_time.tm_sec=(date_asc[15]-'0')*10+(date_asc[16]-'0');      /* seconds 0-59 */
  tm_time.tm_min=(date_asc[13]-'0')*10+(date_asc[14]-'0');      /* minutes 0-59 */
  tm_time.tm_hour=(date_asc[11]-'0')*10+(date_asc[12]-'0');     /* hours   0-23*/
  tm_time.tm_mday=(date_asc[8]-'0')*10+(date_asc[9]-'0');	/* day of the month 1-31 */
  tm_time.tm_mon=(date_asc[5]-'0')*10+(date_asc[6]-'0')-1;	/* month 0-11 */
  tm_time.tm_year=(date_asc[0]-'0')*1000+(date_asc[1]-'0')*100+
    (date_asc[2]-'0')*10+(date_asc[3]-'0')-1900;        	/* year */
  tm_time.tm_isdst = -1;		/* unknown daylight saving time */
  return mktime(&tm_time);
}

time_t get_time_from_YYYYMMDD_HHMMSS(const char *date_asc)
{
  struct tm tm_time;
  tm_time.tm_sec=(date_asc[13]-'0')*10+(date_asc[14]-'0');      /* seconds 0-59 */
  tm_time.tm_min=(date_asc[11]-'0')*10+(date_asc[12]-'0');      /* minutes 0-59 */
  tm_time.tm_hour=(date_asc[9]-'0')*10+(date_asc[10]-'0');      /* hours   0-23*/
  tm_time.tm_mday=(date_asc[6]-'0')*10+(date_asc[7]-'0');	/* day of the month 1-31 */
  tm_time.tm_mon=(date_asc[4]-'0')*10+(date_asc[5]-'0')-1;	/* month 0-11 */
  tm_time.tm_year=(date_asc[0]-'0')*1000+(date_asc[1]-'0')*100+
    (date_asc[2]-'0')*10+(date_asc[3]-'0')-1900;		/* year */
  tm_time.tm_isdst = -1;		/* unknown daylight saving time */
  return mktime(&tm_time);
}

static uint16_t exif_rd16(const unsigned char *p, int is_le)
{
  return is_le ? (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8))
               : (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t exif_rd32(const unsigned char *p, int is_le)
{
  return is_le ? ((uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24))
               : (((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3]);
}

static int exif_days_in_month(int year, int mon)
{
  static const int days[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
  if(mon < 1 || mon > 12)
    return 0;
  if(mon == 2 && ((year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)))
    return 29;
  return days[mon - 1];
}

static int exif_parse_date_str(const char *s, size_t count, char *date_str, size_t date_sz, time_t *out_time)
{
  int year, mon, day, hour, min, sec;
  struct tm tm_date;
  time_t t;
  if(count < 19 || date_str == NULL || date_sz < 16)
    return 0;
  if(!isdigit((unsigned char)s[0]) || !isdigit((unsigned char)s[1]) ||
     !isdigit((unsigned char)s[2]) || !isdigit((unsigned char)s[3]) || s[4] != ':' ||
     !isdigit((unsigned char)s[5]) || !isdigit((unsigned char)s[6]) || s[7] != ':' ||
     !isdigit((unsigned char)s[8]) || !isdigit((unsigned char)s[9]) || (s[10] != ' ' && s[10] != 'T') ||
     !isdigit((unsigned char)s[11]) || !isdigit((unsigned char)s[12]) || s[13] != ':' ||
     !isdigit((unsigned char)s[14]) || !isdigit((unsigned char)s[15]) || s[16] != ':' ||
     !isdigit((unsigned char)s[17]) || !isdigit((unsigned char)s[18]))
    return 0;
  year = (s[0]-'0')*1000 + (s[1]-'0')*100 + (s[2]-'0')*10 + (s[3]-'0');
  mon  = (s[5]-'0')*10 + (s[6]-'0');
  day  = (s[8]-'0')*10 + (s[9]-'0');
  hour = (s[11]-'0')*10 + (s[12]-'0');
  min  = (s[14]-'0')*10 + (s[15]-'0');
  sec  = (s[17]-'0')*10 + (s[18]-'0');
  if(year < 1970 || year > 2099 || mon < 1 || mon > 12 ||
     day < 1 || day > exif_days_in_month(year, mon) ||
     hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 60)
    return 0;
  memset(&tm_date, 0, sizeof(tm_date));
  tm_date.tm_year = year - 1900;
  tm_date.tm_mon = mon - 1;
  tm_date.tm_mday = day;
  tm_date.tm_hour = hour;
  tm_date.tm_min = min;
  tm_date.tm_sec = sec;
  tm_date.tm_isdst = -1;
  t = mktime(&tm_date);
  if(t == (time_t)-1)
    return 0;
  snprintf(date_str, date_sz, "%04d%02d%02d_%02d%02d%02d", year, mon, day, hour, min, sec);
  if(out_time != NULL)
    *out_time = t;
  return 1;
}

static void exif_walk_ifd(const unsigned char *base, size_t len, size_t ifd_off, int is_le, int depth,
                          char *date_str, size_t date_sz, int *date_prio, time_t *out_time,
                          char *model_str, size_t model_sz)
{
  uint16_t nentries;
  uint16_t i;
  if(depth > 3 || ifd_off > len || len - ifd_off < 2U)
    return;
  nentries = exif_rd16(base + ifd_off, is_le);
  if(nentries > 512U)
    nentries = 512U;
  for(i = 0; i < nentries; i++)
  {
    const size_t entry_off = ifd_off + 2U + (size_t)i * 12U;
    uint16_t tag, type;
    uint32_t count, val_off;
    if(entry_off > len || len - entry_off < 12U)
      break;
    tag = exif_rd16(base + entry_off, is_le);
    type = exif_rd16(base + entry_off + 2U, is_le);
    count = exif_rd32(base + entry_off + 4U, is_le);
    val_off = exif_rd32(base + entry_off + 8U, is_le);

    if((tag == 0x8769U || tag == 0x014AU) && (type == 4U || type == 13U) && count == 1U)
    {
      if((size_t)val_off < len)
        exif_walk_ifd(base, len, (size_t)val_off, is_le, depth + 1,
                      date_str, date_sz, date_prio, out_time, model_str, model_sz);
      continue;
    }

    if(type == 2U && count > 1U && count < 128U)
    {
      const char *str_val = NULL;
      if(count <= 4U)
        str_val = (const char *)(base + entry_off + 8U);
      else if((size_t)val_off <= len && (size_t)count <= len - (size_t)val_off)
        str_val = (const char *)(base + (size_t)val_off);

      if(str_val != NULL)
      {
        int prio = 0;
        if(tag == 0x9003U) prio = 3;      /* DateTimeOriginal (highest priority) */
        else if(tag == 0x9004U) prio = 2; /* CreateDate */
        else if(tag == 0x0132U) prio = 1; /* DateTime */

        if(prio > *date_prio)
        {
          if(exif_parse_date_str(str_val, (size_t)count, date_str, date_sz, out_time))
            *date_prio = prio;
        }
        else if(tag == 0x0110U && model_str != NULL && model_sz > 1U && model_str[0] == '\0')
        {
          size_t k = 0, m = 0;
          while(k < (size_t)count && str_val[k] != '\0' && m < model_sz - 1U)
          {
            const char c = str_val[k++];
            if(isalnum((unsigned char)c) || c == '_' || c == '-')
              model_str[m++] = c;
            else if(c == ' ' && m > 0 && model_str[m - 1] != '_')
              model_str[m++] = '_';
          }
          while(m > 0 && model_str[m - 1] == '_')
            m--;
          model_str[m] = '\0';
        }
      }
    }
  }
}

int file_extract_tiff_exif_meta(const unsigned char *tiff_base, size_t tiff_len,
                                char *date_str, size_t date_sz,
                                char *model_str, size_t model_sz,
                                time_t *out_time)
{
  int is_le;
  uint16_t magic;
  uint32_t ifd0_off;
  int date_prio = 0;
  if(tiff_base == NULL || tiff_len < 14U)
    return 0;
  if(tiff_base[0] == 'I' && tiff_base[1] == 'I')
    is_le = 1;
  else if(tiff_base[0] == 'M' && tiff_base[1] == 'M')
    is_le = 0;
  else
    return 0;
  magic = exif_rd16(tiff_base + 2U, is_le);
  /* Standard TIFF (42), Olympus ORF (0x4f52 'RO' / 0x5352 'RS'), Panasonic RW2 (0x0055) */
  if(magic != 0x002AU && magic != 0x4F52U && magic != 0x5352U && magic != 0x0055U)
    return 0;
  ifd0_off = exif_rd32(tiff_base + 4U, is_le);
  if(ifd0_off < 8U || (size_t)ifd0_off >= tiff_len)
    return 0;
  if(date_str != NULL && date_sz > 0)
    date_str[0] = '\0';
  if(model_str != NULL && model_sz > 0)
    model_str[0] = '\0';
  if(out_time != NULL)
    *out_time = (time_t)0;
  exif_walk_ifd(tiff_base, tiff_len, (size_t)ifd0_off, is_le, 0,
                date_str, date_sz, &date_prio, out_time, model_str, model_sz);
  return (date_prio > 0) ? 1 : 0;
}
