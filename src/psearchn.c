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
#include <signal.h>
#if defined(HAVE_PTHREAD) && !defined(DISABLED_FOR_FRAMAC)
#include <pthread.h>
#endif
#define READ_SIZE (1024*1024)
extern volatile sig_atomic_t need_to_stop;

#ifndef DISABLED_FOR_FRAMAC
typedef struct {
  disk_t *disk;
  unsigned int blocksize;
  unsigned int io_read_size;
  unsigned int read_size;
  unsigned int buffer_size;
  unsigned int nblocks;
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
  int ready;
  int ready_slot;
  uint64_t ready_offset;
  int ready_ret;
#endif
} ph_reader_t;

#ifdef HAVE_PTHREAD
static void *ph_reader_worker(void *arg)
{
  ph_reader_t *r = (ph_reader_t *)arg;
  pthread_mutex_lock(&r->mu);
  for(;;)
  {
    int slot;
    uint64_t off;
    int ret;
    int all_zero;
    while(!r->req_pending && !r->shutdown)
      pthread_cond_wait(&r->cv_worker, &r->mu);
    if(r->shutdown)
      break;
    slot = r->req_slot;
    off = r->req_offset;
    r->req_pending = 0;
    r->busy = 1;
    pthread_mutex_unlock(&r->mu);

    ret = r->disk->pread(r->disk, r->buf[slot] + r->blocksize, r->io_read_size, off);
    all_zero = fast_sig_scan_blocks_mt(r->buf[slot] + r->blocksize,
                                       r->io_read_size, r->blocksize, r->read_size,
                                       r->nblocks, r->cand_flags[slot]);

    pthread_mutex_lock(&r->mu);
    r->all_zero[slot] = all_zero;
    r->busy = 0;
    r->ready = 1;
    r->ready_slot = slot;
    r->ready_offset = off;
    r->ready_ret = ret;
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
  r->nblocks = ((io_read_size - read_size) / blocksize) + 1U;
  r->buf[0] = (unsigned char *)MALLOC(r->buffer_size);
  r->buf[1] = (unsigned char *)MALLOC(r->buffer_size);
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

static int ph_reader_fetch(ph_reader_t *r, const uint64_t off, unsigned char **out_buf,
                           const uint8_t **out_flags, int *out_all_zero)
{
  int target;
  int ret;
#ifdef HAVE_PTHREAD
  if(r->use_thread)
  {
    pthread_mutex_lock(&r->mu);
    while(r->busy || r->req_pending)
      pthread_cond_wait(&r->cv_main, &r->mu);
    if(r->ready && r->ready_offset == off)
    {
      target = r->ready_slot;
      ret = r->ready_ret;
      r->ready = 0;
      r->active = target;
      pthread_mutex_unlock(&r->mu);
      *out_buf = r->buf[target];
      *out_flags = r->cand_flags[target];
      *out_all_zero = r->all_zero[target];
      return ret;
    }
    r->ready = 0;
    target = 1 - r->active;
    r->req_slot = target;
    r->req_offset = off;
    r->req_pending = 1;
    pthread_cond_signal(&r->cv_worker);
    while(!r->ready)
      pthread_cond_wait(&r->cv_main, &r->mu);
    ret = r->ready_ret;
    r->ready = 0;
    r->active = target;
    pthread_mutex_unlock(&r->mu);
    *out_buf = r->buf[target];
    *out_flags = r->cand_flags[target];
    *out_all_zero = r->all_zero[target];
    return ret;
  }
#endif
  target = 1 - r->active;
  ret = r->disk->pread(r->disk, r->buf[target] + r->blocksize, r->io_read_size, off);
  r->all_zero[target] = fast_sig_scan_blocks_mt(
      r->buf[target] + r->blocksize, r->io_read_size, r->blocksize, r->read_size,
      r->nblocks, r->cand_flags[target]);
  r->active = target;
  *out_buf = r->buf[target];
  *out_flags = r->cand_flags[target];
  *out_all_zero = r->all_zero[target];
  return ret;
}

static void ph_reader_prefetch(ph_reader_t *r, const uint64_t off)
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
    r->req_pending = 1;
    pthread_cond_signal(&r->cv_worker);
  }
  pthread_mutex_unlock(&r->mu);
#else
  (void)r;
  (void)off;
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
  free(r->buf[0]);
  free(r->buf[1]);
  free(r->cand_flags[0]);
  free(r->cand_flags[1]);
  r->buf[0] = NULL;
  r->buf[1] = NULL;
  r->cand_flags[0] = NULL;
  r->cand_flags[1] = NULL;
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
  char *write_buf = (char *)MALLOC(262144);
  FILE *last_buf_handle = NULL;
  time_t start_time;
  time_t previous_time;
  time_t next_checkpoint;
  const unsigned int blocksize=params->blocksize;
  const unsigned int io_read_size=(blocksize>READ_SIZE?blocksize:READ_SIZE);
  const unsigned int buffer_size=blocksize + io_read_size;
  /*@ assert buffer_size==blocksize + io_read_size; */
  const unsigned int read_size=(blocksize>65536?blocksize:65536);
  const unsigned int chunk_nblocks=((io_read_size - read_size) / blocksize) + 1U;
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
  offset=set_search_start(params, &current_search_space, list_search_space);
  if(options->verbose > 0)
    info_list_search_space(list_search_space, current_search_space, params->disk->sector_size, 0, options->verbose);
#ifndef DISABLED_FOR_FRAMAC
  if(options->verbose > 1)
  {
    log_verbose("Reading sector %10llu/%llu\n",
	(unsigned long long)((offset-params->partition->part_offset)/params->disk->sector_size),
	(unsigned long long)((params->partition->part_size-1)/params->disk->sector_size));
  }
#endif
  (void)ph_reader_fetch(&reader, offset, &buffer_start, &cand_flags, &chunk_all_zero);
  chunk_offset = offset;
  chunk_valid_start = offset;
  blk_idx = 0;
  buffer_olddata=buffer_start;
  buffer=buffer_olddata+blocksize;
  memset(buffer_olddata,0,blocksize);
  if(offset <= UINT64_MAX - next_stride && offset + next_stride < part_end)
    ph_reader_prefetch(&reader, offset + next_stride);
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
    if(file_recovery.handle == NULL)
      last_buf_handle = NULL;
    /*@ assert valid_file_recovery(&file_recovery); */
    if(!chunk_all_zero && (blk_idx >= chunk_nblocks || cand_flags[blk_idx] != 0))
    {
      ind_stop=photorec_check_header(&file_recovery, params, options, list_search_space, buffer, &file_recovered, offset);
      if(file_recovery.handle != NULL && file_recovery.handle != last_buf_handle)
      {
        setvbuf(file_recovery.handle, write_buf, _IOFBF, 262144);
        last_buf_handle = file_recovery.handle;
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
      if(data_check_status!=DC_STOP && data_check_status!=DC_ERROR && file_recovery.file_stat->file_hint->max_filesize>0 && file_recovery.file_size>=file_recovery.file_stat->file_hint->max_filesize)
      {
	data_check_status=DC_STOP;
#ifndef DISABLED_FOR_FRAMAC
	log_verbose("File should not be bigger than %llu, stopped adding data\n",
	    (long long unsigned)file_recovery.file_stat->file_hint->max_filesize);
#endif
      }
      if(data_check_status!=DC_STOP && data_check_status!=DC_ERROR && file_recovery.file_size + blocksize >= PHOTOREC_MAX_SIZE_32 && is_fat(params->partition))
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
	if(options->lowmem > 0)
	  forget(list_search_space,current_search_space);
      }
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
         buffer+read_size>buffer_start+buffer_size))
    {
      /* Fast path: if offset still lies inside the already-loaded & pre-scanned 4 MiB chunk, reuse it in RAM! */
      if(file_recovery.file_stat == NULL &&
         offset >= chunk_valid_start &&
         offset >= chunk_offset &&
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
#ifndef DISABLED_FOR_FRAMAC
      if(options->verbose > 1)
      {
        log_verbose("Reading sector %10llu/%llu\n",
	    (unsigned long long)((offset-params->partition->part_offset)/params->disk->sector_size),
	    (unsigned long long)((params->partition->part_size-1)/params->disk->sector_size));
      }
#endif
      read_ret = ph_reader_fetch(&reader, offset, &new_buffer_start, &cand_flags, &chunk_all_zero);
      chunk_offset = offset;
      chunk_valid_start = offset;
      blk_idx = 0;
      if(file_recovery.file_stat==NULL)
        memset(new_buffer_start,0,blocksize);
      else
        memmove(new_buffer_start,buffer_olddata,blocksize);
      buffer_start=new_buffer_start;
      buffer_olddata=buffer_start;
      buffer=buffer_olddata + blocksize;
      if(offset <= UINT64_MAX - next_stride && offset + next_stride < part_end)
        ph_reader_prefetch(&reader, offset + next_stride);
      if(read_ret != (int)io_read_size)
      {
#ifdef HAVE_NCURSES
	wmove(stdscr,11,0);
	wclrtoeol(stdscr);
	wprintw(stdscr,"Error reading sector %10lu\n",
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
