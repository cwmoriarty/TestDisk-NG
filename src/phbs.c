/*

    File: phbs.c

    Copyright (C) 1998-2009 Christophe GRENIER <grenier@cgsecurity.org>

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
#include "types.h"
#include "common.h"
#include "intrf.h"
#ifdef HAVE_NCURSES
#include "intrfn.h"
#endif
#include "list.h"
#include "filegen.h"
#include "photorec.h"
#include "log.h"
#include "file_tar.h"
#include "pnext.h"
#include "phnc.h"
#include "phbs.h"
#include "psearchn.h"
#include "file_found.h"

#define READ_SIZE (4*1024*1024)

#if !defined(SINGLE_FORMAT) || defined(SINGLE_FORMAT_tar)
extern const file_hint_t file_hint_tar;
#endif
extern file_check_list_t file_check_list;
#include <signal.h>
extern volatile sig_atomic_t need_to_stop;

/*@
  @ requires \valid(dst);
  @ requires \valid_read(src);
  @ requires \separated(src, dst);
  @*/
static inline void file_recovery_cpy(file_recovery_t *dst, const file_recovery_t *src)
{
  memcpy(dst, src, sizeof(*dst));
  dst->location.list.prev=&dst->location.list;
  dst->location.list.next=&dst->location.list;
}

#ifndef DISABLED_FOR_FRAMAC
static void phbs_record_zero_chunk(struct ph_param *params,
    uint64_t *zstart, uint64_t *zend, uint8_t *ztag,
    const uint64_t offset, const unsigned int io_read_size,
    const int got, const int chunk_all_zero)
{
  if(params->zero_map == NULL || params->zero_map_chunks == 0)
    return;
  if(!chunk_all_zero || got <= 0)
  {
    *zstart = 0;
    *zend = 0;
    *ztag = 0;
    return;
  }
  {
    const uint64_t valid_len = (got >= (int)io_read_size) ? (uint64_t)io_read_size : (uint64_t)got;
    const uint64_t cur_end = offset + valid_len;
    const uint8_t tag = (chunk_all_zero == 2) ? 2u : 1u;
    uint64_t first_c;
    uint64_t end_c;
    uint64_t c;
    if(chunk_all_zero == 2)
      params->phbs_ff_bytes += valid_len;
    else
      params->phbs_zero_bytes += valid_len;
    if(*zend > *zstart && *ztag == tag && offset >= *zstart && offset <= *zend)
    {
      if(cur_end > *zend)
        *zend = cur_end;
    }
    else
    {
      *zstart = offset;
      *zend = cur_end;
      *ztag = tag;
    }
    first_c = (*zstart + ((1ULL << 20) - 1ULL)) >> 20;
    end_c = (*zend) >> 20;
    for(c = first_c; c < end_c && c < (uint64_t)params->zero_map_chunks; c++)
    {
      const unsigned int sh = (unsigned int)((c & 3ULL) * 2ULL);
      params->zero_map[c >> 2] = (uint8_t)((params->zero_map[c >> 2] & ~(3u << sh)) | (tag << sh));
    }
    if(params->disk != NULL && *zend >= params->disk->disk_real_size &&
       ((*zend) & ((1ULL << 20) - 1ULL)) != 0)
    {
      const uint64_t last_c = (*zend) >> 20;
      if(*zstart <= (last_c << 20) && last_c < (uint64_t)params->zero_map_chunks)
      {
        const unsigned int sh = (unsigned int)((last_c & 3ULL) * 2ULL);
        params->zero_map[last_c >> 2] = (uint8_t)((params->zero_map[last_c >> 2] & ~(3u << sh)) | (tag << sh));
      }
    }
  }
}
static unsigned int phbs_calc_read_len(const uint64_t off,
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
#endif

pstatus_t photorec_find_blocksize(struct ph_param *params, const struct ph_options *options, alloc_data_t *list_search_space)
{
  uint64_t offset=0;
  unsigned char *buffer_start;
  unsigned char *buffer_olddata;
  unsigned char *buffer;
  time_t start_time;
  time_t previous_time;
  unsigned int buffer_size;
  const unsigned int blocksize=params->blocksize;
  const unsigned int io_read_size=(blocksize>READ_SIZE?blocksize:READ_SIZE);
  const unsigned int read_size=(blocksize>65536?blocksize:65536);
  const unsigned int chunk_nblocks=(io_read_size > read_size) ? ((io_read_size - read_size) / blocksize) : 1U;
  uint8_t *cand_flags=(uint8_t *)MALLOC(chunk_nblocks);
  int chunk_all_zero=0;
  unsigned int blk_idx=0;
  uint64_t zero_run_start=0;
  uint64_t zero_run_end=0;
  uint8_t zero_run_tag=0;
  int read_got=0;
  pstatus_t ret_status=PSTATUS_OK;
  /*@ assert read_size >= 65536; */
  alloc_data_t *current_search_space;
  file_recovery_t file_recovery;
#ifndef DISABLED_FOR_FRAMAC
  params->file_nbr=0;
  reset_file_recovery(&file_recovery);
  file_recovery.blocksize=blocksize;
  buffer_size=blocksize + io_read_size;
  buffer_start=(unsigned char *)MALLOC(buffer_size);
  buffer_olddata=buffer_start;
  buffer=buffer_olddata + blocksize;
  start_time=time(NULL);
  previous_time=start_time;
  memset(buffer_olddata, 0, blocksize);
  current_search_space=td_list_first_entry(&list_search_space->list, alloc_data_t, list);
  if(current_search_space!=list_search_space)
    offset=current_search_space->start;
  if(options->verbose>0)
    info_list_search_space(list_search_space, current_search_space, params->disk->sector_size, 0, options->verbose);
  if(current_search_space!=list_search_space)
  {
    const unsigned int req_len = phbs_calc_read_len(offset, list_search_space, current_search_space, io_read_size);
    if(req_len < io_read_size)
      memset(buffer + req_len, 0, io_read_size - req_len);
    read_got=params->disk->pread(params->disk, buffer, req_len, offset);
    if(ph_check_io_health(params, params->disk->total_bad_sectors,
                          (params->disk->consecutive_read_errors > 0 ? (unsigned int)params->disk->consecutive_read_errors : 0u),
                          read_got, req_len, offset) != PSTATUS_OK)
    {
      free(cand_flags);
      free(buffer_start);
      return PSTATUS_STOP;
    }
    chunk_all_zero=fast_sig_scan_blocks_mt(buffer, io_read_size, (read_got > 0 ? (unsigned int)read_got : 0u), blocksize, read_size, chunk_nblocks, 1, cand_flags);
    phbs_record_zero_chunk(params, &zero_run_start, &zero_run_end, &zero_run_tag, offset, req_len, read_got, chunk_all_zero);
  }
  blk_idx=0;
  while(current_search_space!=list_search_space)
  {
    uint64_t old_offset=offset;
    /* Fast O(1) skip across contiguous non-candidate blocks when no active file is tracked */
    if(file_recovery.file_stat == NULL &&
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
    if(!chunk_all_zero && (blk_idx >= chunk_nblocks || cand_flags[blk_idx] != 0))
    {
      file_recovery_t file_recovery_new;
      file_recovery_new.blocksize=blocksize;
      file_recovery_new.location.start=offset;
#if !defined(SINGLE_FORMAT) || defined(SINGLE_FORMAT_tar)
      if(file_recovery.file_stat!=NULL && file_recovery.file_stat->file_hint==&file_hint_tar &&
          blocksize >= 0x200 &&
          is_valid_tar_header((const struct tar_posix_header *)(buffer-0x200)))
      { /* Currently saving a tar, do not check the data for know header */
      }
      else
#endif
      {
        const uint8_t hint = (blk_idx < chunk_nblocks) ? cand_flags[blk_idx] : (uint8_t)FAST_CAND_ALL;
        file_recovery_new.file_stat = fast_sig_check_header_hint(buffer, read_size, 1, &file_recovery, &file_recovery_new, hint);
        if(file_recovery_new.file_stat!=NULL && file_recovery_new.file_stat->file_hint!=NULL)
	{
	  /* A new file begins, backup file offset */
	  current_search_space=file_found(current_search_space, offset, file_recovery_new.file_stat);
	  params->file_nbr++;
	  file_recovery_cpy(&file_recovery, &file_recovery_new);
	}
      }
    }
    /* Check for data EOF */
    if(file_recovery.file_stat!=NULL)
    {
      data_check_t res=DC_CONTINUE;
      if(file_recovery.data_check!=NULL)
	res=file_recovery.data_check(buffer_olddata, 2*blocksize, &file_recovery);
      file_recovery.file_size+=blocksize;
      if(res==DC_STOP || res==DC_ERROR)
      {
	/* EOF found */
	reset_file_recovery(&file_recovery);
      }
    }
    /* Check for maximum filesize */
    if(file_recovery.file_stat!=NULL && file_recovery.file_stat->file_hint->max_filesize>0 && file_recovery.file_size>=file_recovery.file_stat->file_hint->max_filesize)
    {
      reset_file_recovery(&file_recovery);
    }

    if(params->file_nbr >= 10)
    {
      current_search_space=list_search_space;
    }
    else
      get_next_sector(list_search_space, &current_search_space, &offset, blocksize);
    if(current_search_space==list_search_space)
    {
      /* End of disk found => EOF */
      reset_file_recovery(&file_recovery);
    }
    buffer_olddata+=blocksize;
    buffer+=blocksize;
    blk_idx++;
    if(current_search_space!=list_search_space &&
        (old_offset+blocksize!=offset ||
         buffer+read_size>buffer_start+buffer_size))
    {
      memcpy(buffer_start, buffer_olddata, blocksize);
      buffer_olddata=buffer_start;
      buffer=buffer_olddata+blocksize;
      if(options->verbose>1)
      {
        log_verbose("Reading sector %10llu/%llu\n",
	    (unsigned long long)((offset - params->partition->part_offset) / params->disk->sector_size),
	    (unsigned long long)((params->partition->part_size-1) / params->disk->sector_size));
      }
      {
        const unsigned int req_len = phbs_calc_read_len(offset, list_search_space, current_search_space, io_read_size);
        if(req_len < io_read_size)
          memset(buffer + req_len, 0, io_read_size - req_len);
        read_got=params->disk->pread(params->disk, buffer, req_len, offset);
        if(ph_check_io_health(params, params->disk->total_bad_sectors,
                              (params->disk->consecutive_read_errors > 0 ? (unsigned int)params->disk->consecutive_read_errors : 0u),
                              read_got, req_len, offset) != PSTATUS_OK)
        {
          free(cand_flags);
          free(buffer_start);
          return PSTATUS_STOP;
        }
        if(read_got != (int)req_len)
        {
#ifdef HAVE_NCURSES
          wmove(stdscr,12,2);
          wclrtoeol(stdscr);
          wprintw(stdscr,"Error reading sector %10lu",
              (unsigned long)((offset - params->partition->part_offset) / params->disk->sector_size));
#endif
        }
        chunk_all_zero=fast_sig_scan_blocks_mt(buffer, io_read_size, (read_got > 0 ? (unsigned int)read_got : 0u), blocksize, read_size, chunk_nblocks, 1, cand_flags);
        phbs_record_zero_chunk(params, &zero_run_start, &zero_run_end, &zero_run_tag, offset, req_len, read_got, chunk_all_zero);
      }
      blk_idx=0;
#ifdef HAVE_NCURSES
      {
        time_t current_time;
        current_time=time(NULL);
        if(current_time>previous_time)
        {
          previous_time=current_time;
          if(photorec_progressbar(stdscr, 0, params, offset, current_time))
	  {
	    log_info("PhotoRec has been stopped\n");
	    ret_status=PSTATUS_STOP;
	    current_search_space=list_search_space;
	  }
	}
      }
#endif
      if(need_to_stop!=0)
      {
	log_info("PhotoRec has been stopped\n");
	ret_status=PSTATUS_STOP;
	current_search_space=list_search_space;
      }
    }
  } /* end while(current_search_space!=list_search_space) */
  free(cand_flags);
  free(buffer_start);
#endif
  return ret_status;
}
