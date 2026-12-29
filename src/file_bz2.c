/*

    File: file_bz2.c

    Copyright (C) 1998-2005,2007 Christophe GRENIER <grenier@cgsecurity.org>
  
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

#if !defined(SINGLE_FORMAT) || defined(SINGLE_FORMAT_bz2)
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#include <stdio.h>
#include "types.h"
#include "filegen.h"

/*@ requires valid_register_header_check(file_stat); */
static void register_header_check_bz2(file_stat_t *file_stat);

const file_hint_t file_hint_bz2= {
  .extension="bz2",
  .description="bzip2 compressed data",
  .max_filesize=PHOTOREC_MAX_FILE_SIZE,
  .recover=1,
  .enable_by_default=1,
  .register_header_check=&register_header_check_bz2
};

/*
 * Locate the exact byte-aligned end of single- or multi-stream bzip2 files by
 * scanning for the 48-bit end-of-stream magic (sqrt(pi) = 0x177245385090) at
 * any bit offset 0..7, followed by the 32-bit combined CRC and zero-padding bits.
 */
static void file_check_bz2(file_recovery_t *file_recovery)
{
  /* 48-bit EOS magic 0x177245385090; shifted across 8 bit positions (0..7) */
  static const uint64_t eos_magic = 0x177245385090ULL;
  unsigned char buf[65536 + 16];
  uint64_t pos = 10; /* Skip initial "BZh[1-9]1AY&SY" header */
  uint64_t valid_end = 0;
  const uint64_t fsize = file_recovery->file_size;

  if(file_recovery->handle == NULL || fsize < 14)
    return;

  while(pos < fsize)
  {
    const uint64_t remain = fsize - pos;
    const size_t to_read = (remain > 65536ULL) ? 65536U : (size_t)remain;
    size_t got;
    size_t i;
    if(my_fseek(file_recovery->handle, pos, SEEK_SET) < 0)
      break;
    got = fread(buf, 1, to_read, file_recovery->handle);
    if(got < 10)
      break;
    for(i = 0; i + 10 <= got; i++)
    {
      uint64_t w = ((uint64_t)buf[i]     << 56) |
                   ((uint64_t)buf[i + 1] << 48) |
                   ((uint64_t)buf[i + 2] << 40) |
                   ((uint64_t)buf[i + 3] << 32) |
                   ((uint64_t)buf[i + 4] << 24) |
                   ((uint64_t)buf[i + 5] << 16) |
                   ((uint64_t)buf[i + 6] <<  8) |
                   ((uint64_t)buf[i + 7]);
      unsigned int shift;
      for(shift = 0; shift < 8U; shift++)
      {
        const uint64_t cand = (w >> (16U - shift)) & 0xFFFFFFFFFFFFULL;
        if(cand == eos_magic)
        {
          uint64_t end_off;
          if(shift == 0)
          {
            end_off = pos + (uint64_t)i + 10ULL;
          }
          else
          {
            unsigned char pad_byte;
            const unsigned int pad_mask = (1U << (8U - shift)) - 1U;
            if(i + 11 <= got)
              pad_byte = buf[i + 10];
            else
            {
              if(pos + (uint64_t)i + 11ULL > fsize)
                continue;
              if(my_fseek(file_recovery->handle, pos + (uint64_t)i + 10ULL, SEEK_SET) < 0 ||
                 fread(&pad_byte, 1, 1, file_recovery->handle) != 1)
                continue;
            }
            /* bzip2 always zero-pads remaining bits of the final byte */
            if((pad_byte & pad_mask) != 0)
              continue;
            end_off = pos + (uint64_t)i + 11ULL;
          }
          if(end_off <= fsize)
          {
            valid_end = end_off;
            /* Check if another concatenated bzip2 stream follows immediately (pbzip2/lbzip2) */
            if(end_off + 10ULL <= fsize)
            {
              unsigned char next_hdr[10];
              if(my_fseek(file_recovery->handle, end_off, SEEK_SET) == 0 &&
                 fread(next_hdr, 1, sizeof(next_hdr), file_recovery->handle) == sizeof(next_hdr) &&
                 next_hdr[0] == 'B' && next_hdr[1] == 'Z' && next_hdr[2] == 'h' &&
                 next_hdr[3] >= '1' && next_hdr[3] <= '9' &&
                 next_hdr[4] == '1' && next_hdr[5] == 'A' && next_hdr[6] == 'Y' &&
                 next_hdr[7] == '&' && next_hdr[8] == 'S' && next_hdr[9] == 'Y')
              {
                pos = end_off + 10ULL;
                goto next_chunk;
              }
            }
            file_recovery->file_size = valid_end;
            return;
          }
        }
      }
    }
    if(got < 65536U)
      break;
    pos += (uint64_t)(got - 11U);
next_chunk:
    ;
  }
  if(valid_end > 0 && valid_end <= fsize)
    file_recovery->file_size = valid_end;
}

/*@
  @ requires buffer_size >= 10;
  @ requires separation: \separated(&file_hint_bz2, buffer+(..), file_recovery, file_recovery_new);
  @ requires valid_header_check_param(buffer, buffer_size, safe_header_only, file_recovery, file_recovery_new);
  @ ensures  valid_header_check_result(\result, file_recovery_new);
  @ assigns  *file_recovery_new;
  @*/
static int header_check_bz2(const unsigned char *buffer, const unsigned int buffer_size, const unsigned int safe_header_only, const file_recovery_t *file_recovery, file_recovery_t *file_recovery_new)
{
  if(buffer[0]=='B' && buffer[1]=='Z' && buffer[2]=='h' && buffer[3]>='1' && buffer[3]<='9' && buffer[4]=='1' && buffer[5]=='A' && buffer[6]=='Y' && buffer[7]=='&' && buffer[8]=='S' && buffer[9]=='Y')
  {
    reset_file_recovery(file_recovery_new);
    file_recovery_new->extension=file_hint_bz2.extension;
    file_recovery_new->min_filesize=14;
    file_recovery_new->file_check=&file_check_bz2;
    return 1;
  }
  return 0;
}

static void register_header_check_bz2(file_stat_t *file_stat)
{
  static const unsigned char bz2_header[3]= {'B','Z','h'};
  register_header_check(0, bz2_header,sizeof(bz2_header), &header_check_bz2, file_stat);
}
#endif
