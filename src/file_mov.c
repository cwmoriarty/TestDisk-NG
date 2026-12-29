/*

    File: file_mov.c

    Copyright (C) 1998-2008 Christophe GRENIER <grenier@cgsecurity.org>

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

#if !defined(SINGLE_FORMAT) || defined(SINGLE_FORMAT_mov) || defined(SINGLE_FORMAT_mov_mdat)
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#include <stdio.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#include <ctype.h>
#include <time.h>
#include "types.h"
#include "filegen.h"
#include "setdate.h"
#include "common.h"
#include "log.h"
#if defined(__FRAMAC__)
#include "__fc_builtin.h"
#endif

/*@ requires valid_register_header_check(file_stat); */
static void register_header_check_mov(file_stat_t *file_stat);
/*@ requires valid_register_header_check(file_stat); */
static void register_header_check_mov_mdat(file_stat_t *file_stat);

const file_hint_t file_hint_mov= {
  .extension="mov",
  .description="mov/mp4/m4a/3gp/3g2/jp2/heic/avif/jxl/cr3/braw",
  .max_filesize=PHOTOREC_MAX_FILE_SIZE,
  .recover=1,
  .enable_by_default=1,
  .register_header_check=&register_header_check_mov
};

const file_hint_t file_hint_mov_mdat= {
  .extension="mov/mdat",
  .description="Recover mdat atom as a separate file",
  .max_filesize=PHOTOREC_MAX_FILE_SIZE,
  .recover=1,
  .enable_by_default=0,
  .register_header_check=&register_header_check_mov_mdat
};

static const char *extension_mp4="mp4";
static const char *extension_m4a="m4a";
static const char *extension_m4v="m4v";
static const char *extension_3gp="3gp";
static const char *extension_3g2="3g2";
static const char *extension_heic="heic";
static const char *extension_avif="avif";
static const char *extension_braw="braw";
static const char *extension_jxl="jxl";
static const char *extension_jp2="jp2";
static const char *extension_cr3="cr3";

struct atom_struct
{
  uint32_t size;
  uint32_t type;
} __attribute__ ((gcc_struct, __packed__));

struct atom64_struct
{
  uint32_t size1;
  uint32_t type;
  uint64_t size;
} __attribute__ ((gcc_struct, __packed__));

/*@
  @ requires file_recovery->file_rename == &file_rename_mov;
  @ requires valid_file_rename_param(file_recovery);
  @ ensures  valid_file_rename_result(file_recovery);
  @*/
static uint32_t mov_rd32_be(const unsigned char *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t mov_rd64_be(const unsigned char *p)
{
  return ((uint64_t)mov_rd32_be(p) << 32) | (uint64_t)mov_rd32_be(p + 4);
}

static int mov_scan_mvhd_date(const unsigned char *buffer, size_t n, char *date_str, size_t date_sz, time_t *out_time)
{
  size_t off;
  for(off = 4; off + 16U <= n; off++)
  {
    if(buffer[off] == 'm' && buffer[off+1] == 'v' && buffer[off+2] == 'h' && buffer[off+3] == 'd')
    {
      const uint32_t box_size = mov_rd32_be(&buffer[off - 4]);
      const unsigned int version = buffer[off + 4];
      uint64_t creation_time = 0;
      /* Verify FullBox flags are 0 and box size matches mvhd before accepting */
      if(buffer[off + 5] != 0 || buffer[off + 6] != 0 || buffer[off + 7] != 0)
        continue;
      if(version == 0 && box_size >= 108U && box_size <= 160U && off + 12U <= n)
        creation_time = mov_rd32_be(&buffer[off + 8]);
      else if(version == 1 && box_size >= 120U && box_size <= 176U && off + 16U <= n)
        creation_time = mov_rd64_be(&buffer[off + 8]);
      else
        continue;
      if(creation_time > 2082844800ULL)
      {
        const uint64_t unix_sec = creation_time - 2082844800ULL;
        if(unix_sec >= 946684800ULL && unix_sec <= 2524608000ULL)
        {
          const time_t t = (time_t)unix_sec;
          struct tm *tm_ptr;
#if defined(__MINGW32__) || defined(DISABLED_FOR_FRAMAC)
          tm_ptr = localtime(&t);
#else
          struct tm tm_date;
          tm_ptr = localtime_r(&t, &tm_date);
#endif
          if(tm_ptr != NULL)
          {
            snprintf(date_str, date_sz, "%04d%02d%02d_%02d%02d%02d",
                     tm_ptr->tm_year + 1900, tm_ptr->tm_mon + 1, tm_ptr->tm_mday,
                     tm_ptr->tm_hour, tm_ptr->tm_min, tm_ptr->tm_sec);
            if(out_time != NULL)
              *out_time = t;
            return 1;
          }
        }
      }
    }
  }
  return 0;
}

static void file_rename_mov(file_recovery_t *file_recovery)
{
  FILE *file;
  unsigned char *buffer;
  const size_t buf_sz = 65536U;
  size_t n;
  char brand[8] = "";
  char date_str[32] = "";
  time_t mvhd_time = (time_t)0;

  if((file=fopen(file_recovery->filename, "rb"))==NULL)
    return;
  buffer = (unsigned char *)MALLOC(buf_sz);
  n = fread(buffer, 1, buf_sz, file);

  if(n >= 12U && buffer[4]=='f' && buffer[5]=='t' && buffer[6]=='y' && buffer[7]=='p')
  {
    int b, m = 0;
    for(b = 0; b < 4; b++)
    {
      const unsigned char c = buffer[8 + b];
      if(isalnum(c))
        brand[m++] = (char)c;
      else if((c == ' ' || c == '_' || c == '-') && m > 0 && brand[m - 1] != '_')
        brand[m++] = '_';
    }
    while(m > 0 && brand[m - 1] == '_')
      m--;
    brand[m] = '\0';
  }

  if(!mov_scan_mvhd_date(buffer, n, date_str, sizeof(date_str), &mvhd_time))
  {
    /* Walk top-level ISO BMFF boxes directly to moov (handles >64 KiB moov after mdat) */
    uint64_t pos = 0;
    unsigned int steps = 0;
    while(pos + 8ULL <= file_recovery->file_size && steps < 64U)
    {
      unsigned char hdr[16];
      uint64_t sz;
      if(my_fseek(file, pos, SEEK_SET) != 0 || fread(hdr, 1, 8, file) != 8)
        break;
      sz = ((uint64_t)hdr[0] << 24) | ((uint64_t)hdr[1] << 16) |
           ((uint64_t)hdr[2] << 8) | (uint64_t)hdr[3];
      if(sz == 1ULL)
      {
        if(pos + 16ULL > file_recovery->file_size || fread(hdr + 8, 1, 8, file) != 8)
          break;
        sz = ((uint64_t)hdr[8] << 56) | ((uint64_t)hdr[9] << 48) |
             ((uint64_t)hdr[10] << 40) | ((uint64_t)hdr[11] << 32) |
             ((uint64_t)hdr[12] << 24) | ((uint64_t)hdr[13] << 16) |
             ((uint64_t)hdr[14] << 8) | (uint64_t)hdr[15];
        if(sz < 16ULL)
          break;
      }
      else if(sz == 0ULL)
      {
        sz = file_recovery->file_size - pos;
      }
      else if(sz < 8ULL)
      {
        break;
      }
      if(hdr[4]=='m' && hdr[5]=='o' && hdr[6]=='o' && hdr[7]=='v')
      {
        size_t to_read = (sz > (uint64_t)buf_sz) ? buf_sz : (size_t)sz;
        if(my_fseek(file, pos, SEEK_SET) == 0)
        {
          n = fread(buffer, 1, to_read, file);
          if(mov_scan_mvhd_date(buffer, n, date_str, sizeof(date_str), &mvhd_time))
            break;
        }
      }
      if(sz > file_recovery->file_size - pos)
        break;
      pos += sz;
      steps++;
    }
    if(date_str[0] == '\0' && file_recovery->file_size > (uint64_t)buf_sz)
    {
      const uint64_t tail_off = file_recovery->file_size - (uint64_t)buf_sz;
      if(my_fseek(file, tail_off, SEEK_SET) == 0)
      {
        n = fread(buffer, 1, buf_sz, file);
        mov_scan_mvhd_date(buffer, n, date_str, sizeof(date_str), &mvhd_time);
      }
    }
  }
  free(buffer);
  fclose(file);

  if(date_str[0] != '\0')
  {
    char prefix[64];
    if(mvhd_time != (time_t)0)
    {
      file_recovery->time = mvhd_time;
      set_date(file_recovery->filename, mvhd_time, mvhd_time);
    }
    if(brand[0] != '\0')
      snprintf(prefix, sizeof(prefix), "%s_%s", date_str, brand);
    else
      snprintf(prefix, sizeof(prefix), "%s", date_str);
    file_rename(file_recovery, prefix, strlen(prefix), 0, NULL, 1);
  }
  else if(brand[0] != '\0')
  {
    file_rename(file_recovery, brand, strlen(brand), 0, NULL, 1);
  }
}

/*@
  @ requires \valid_read(atom + (0 .. 3));
  @ terminates \true;
  @ assigns  \nothing;
  @*/
static inline int is_known_atom(const unsigned char *atom)
{
  if( (atom[0]=='a' && atom[1]=='s' && atom[2]=='o' && atom[3]=='c') ||
      (atom[0]=='b' && atom[1]=='e' && atom[2]=='a' && atom[3]=='m') ||
      (atom[0]=='b' && atom[1]=='r' && atom[2]=='o' && atom[3]=='b') ||
      (atom[0]=='b' && atom[1]=='x' && atom[2]=='m' && atom[3]=='l') ||
      (atom[0]=='B' && atom[1]=='C' && atom[2]=='I' && atom[3]=='D') ||
      (atom[0]=='C' && atom[1]=='A' && atom[2]=='M' && atom[3]=='E') ||
      (atom[0]=='c' && atom[1]=='h' && atom[2]=='p' && atom[3]=='l') ||
      (atom[0]=='C' && atom[1]=='M' && atom[2]=='T' && atom[3]>='1' && atom[3]<='4') ||
      (atom[0]=='c' && atom[1]=='m' && atom[2]=='o' && atom[3]=='v') ||
      (atom[0]=='c' && atom[1]=='m' && atom[2]=='v' && atom[3]=='d') ||
      (atom[0]=='C' && atom[1]=='N' && atom[2]=='C' && atom[3]=='V') ||
      (atom[0]=='C' && atom[1]=='N' && atom[2]=='D' && atom[3]=='A') ||
      (atom[0]=='C' && atom[1]=='N' && atom[2]=='O' && atom[3]=='P') ||
      (atom[0]=='C' && atom[1]=='N' && atom[2]=='T' && atom[3]=='H') ||
      (atom[0]=='c' && atom[1]=='o' && atom[2]=='l' && atom[3]=='r') ||
      (atom[0]=='c' && atom[1]=='p' && atom[2]=='r' && atom[3]=='t') ||
      (atom[0]=='c' && atom[1]=='t' && atom[2]=='b' && atom[3]=='o') ||
      (atom[0]=='d' && atom[1]=='b' && atom[2]=='g' && atom[3]=='i') ||
      (atom[0]=='d' && atom[1]=='c' && atom[2]=='o' && atom[3]=='m') ||
      (atom[0]=='d' && atom[1]=='j' && atom[2]=='m' && atom[3]=='d') ||
      (atom[0]=='e' && atom[1]=='d' && atom[2]=='t' && atom[3]=='s') ||
      (atom[0]=='e' && atom[1]=='m' && atom[2]=='s' && atom[3]=='g') ||
      (atom[0]=='E' && atom[1]=='x' && atom[2]=='i' && atom[3]=='f') ||
      (atom[0]=='F' && atom[1]=='I' && atom[2]=='R' && atom[3]=='M') ||
      (atom[0]=='f' && atom[1]=='r' && atom[2]=='e' && atom[3]=='a') ||
      (atom[0]=='f' && atom[1]=='r' && atom[2]=='e' && atom[3]=='e') ||
      (atom[0]=='f' && atom[1]=='t' && atom[2]=='y' && atom[3]=='p') ||
      (atom[0]=='G' && atom[1]=='o' && atom[2]=='P' && atom[3]=='r') ||
      (atom[0]=='G' && atom[1]=='P' && atom[2]=='M' && atom[3]=='F') ||
      (atom[0]=='g' && atom[1]=='p' && atom[2]=='m' && atom[3]=='f') ||
      (atom[0]=='G' && atom[1]=='U' && atom[2]=='M' && atom[3]=='I') ||
      (atom[0]=='H' && atom[1]=='M' && atom[2]=='M' && atom[3]=='T') ||
      (atom[0]=='h' && atom[1]=='r' && atom[2]=='g' && atom[3]=='m') ||
      (atom[0]=='i' && atom[1]=='l' && atom[2]=='s' && atom[3]=='t') ||
      (atom[0]=='i' && atom[1]=='o' && atom[2]=='d' && atom[3]=='s') ||
      (atom[0]=='j' && atom[1]=='b' && atom[2]=='r' && atom[3]=='d') ||
      (atom[0]=='j' && atom[1]=='p' && atom[2]=='2' && atom[3]=='c') ||
      (atom[0]=='j' && atom[1]=='p' && atom[2]=='2' && atom[3]=='h') ||
      (atom[0]=='j' && atom[1]=='u' && atom[2]=='m' && atom[3]=='b') ||
      (atom[0]=='j' && atom[1]=='u' && atom[2]=='n' && atom[3]=='k') ||
      (atom[0]=='j' && atom[1]=='x' && atom[2]=='l' && atom[3]=='c') ||
      (atom[0]=='j' && atom[1]=='x' && atom[2]=='l' && atom[3]=='i') ||
      (atom[0]=='j' && atom[1]=='x' && atom[2]=='l' && atom[3]=='l') ||
      (atom[0]=='j' && atom[1]=='x' && atom[2]=='l' && atom[3]=='p') ||
      (atom[0]=='j' && atom[1]=='x' && atom[2]=='l' && atom[3]=='r') ||
      (atom[0]=='k' && atom[1]=='e' && atom[2]=='y' && atom[3]=='s') ||
      (atom[0]=='L' && atom[1]=='E' && atom[2]=='N' && atom[3]=='S') ||
      (atom[0]=='l' && atom[1]=='o' && atom[2]=='c' && atom[3]=='i') ||
      (atom[0]=='m' && atom[1]=='d' && atom[2]=='i' && atom[3]=='a') ||
      (atom[0]=='m' && atom[1]=='e' && atom[2]=='c' && atom[3]=='o') ||
      (atom[0]=='m' && atom[1]=='e' && atom[2]=='t' && atom[3]=='a') ||
      (atom[0]=='m' && atom[1]=='f' && atom[2]=='r' && atom[3]=='a') ||
      (atom[0]=='m' && atom[1]=='o' && atom[2]=='o' && atom[3]=='f') ||
      (atom[0]=='m' && atom[1]=='o' && atom[2]=='o' && atom[3]=='v') ||
      (atom[0]=='M' && atom[1]=='T' && atom[2]=='R' && atom[3]=='X') ||
      (atom[0]=='M' && atom[1]=='U' && atom[2]=='I' && atom[3]=='D') ||
      (atom[0]=='m' && atom[1]=='v' && atom[2]=='e' && atom[3]=='x') ||
      (atom[0]=='P' && atom[1]=='A' && atom[2]=='N' && atom[3]=='A') ||
      (atom[0]=='p' && atom[1]=='d' && atom[2]=='i' && atom[3]=='n') ||
      (atom[0]=='P' && atom[1]=='I' && atom[2]=='C' && atom[3]=='T') ||
      (atom[0]=='p' && atom[1]=='n' && atom[2]=='o' && atom[3]=='t') ||
      (atom[0]=='p' && atom[1]=='r' && atom[2]=='f' && atom[3]=='t') ||
      (atom[0]=='P' && atom[1]=='R' && atom[2]=='V' && atom[3]=='W') ||
      (atom[0]=='r' && atom[1]=='r' && atom[2]=='e' && atom[3]=='q') ||
      (atom[0]=='S' && atom[1]=='E' && atom[2]=='T' && atom[3]=='T') ||
      (atom[0]=='s' && atom[1]=='i' && atom[2]=='d' && atom[3]=='x') ||
      (atom[0]=='s' && atom[1]=='k' && atom[2]=='i' && atom[3]=='p') ||
      (atom[0]=='s' && atom[1]=='s' && atom[2]=='i' && atom[3]=='x') ||
      (atom[0]=='s' && atom[1]=='t' && atom[2]=='b' && atom[3]=='l') ||
      (atom[0]=='s' && atom[1]=='t' && atom[2]=='y' && atom[3]=='p') ||
      (atom[0]=='t' && atom[1]=='a' && atom[2]=='p' && atom[3]=='t') ||
      (atom[0]=='T' && atom[1]=='H' && atom[2]=='M' && atom[3]=='B') ||
      (atom[0]=='t' && atom[1]=='h' && atom[2]=='u' && atom[3]=='m') ||
      (atom[0]=='t' && atom[1]=='r' && atom[2]=='a' && atom[3]=='k') ||
      (atom[0]=='u' && atom[1]=='d' && atom[2]=='t' && atom[3]=='a') ||
      (atom[0]=='u' && atom[1]=='u' && atom[2]=='i' && atom[3]=='d') ||
      (atom[0]=='w' && atom[1]=='i' && atom[2]=='d' && atom[3]=='e') ||
      (atom[0]=='X' && atom[1]=='M' && atom[2]=='P' && atom[3]=='_') ||
      (atom[0]=='x' && atom[1]=='m' && atom[2]=='l' && atom[3]==' ') )
    return 1;
  return 0;
}

/*@
  @ requires buffer_size >= 16;
  @ requires file_recovery->data_check==&data_check_mov;
  @ requires valid_data_check_param(buffer, buffer_size, file_recovery);
  @ terminates \true;
  @ ensures  valid_data_check_result(\result, file_recovery);
  @ assigns file_recovery->calculated_file_size;
  @*/
static data_check_t data_check_mov(const unsigned char *buffer, const unsigned int buffer_size, file_recovery_t *file_recovery)
{
  /*@ assert file_recovery->calculated_file_size <= PHOTOREC_MAX_FILE_SIZE; */
  /*@ assert file_recovery->file_size <= PHOTOREC_MAX_FILE_SIZE; */
  /*@
    @ loop assigns file_recovery->calculated_file_size;
    @ loop variant file_recovery->file_size + buffer_size/2 - (file_recovery->calculated_file_size + 8);
    @*/
  while(file_recovery->calculated_file_size + buffer_size/2  >= file_recovery->file_size &&
      file_recovery->calculated_file_size + 8 <= file_recovery->file_size + buffer_size/2)
  {
    const unsigned int i=file_recovery->calculated_file_size + buffer_size/2 - file_recovery->file_size;
    /*@ assert 0 <= i <= buffer_size - 8 ; */
    const struct atom_struct *atom=(const struct atom_struct*)&buffer[i];
    /*@ assert \valid_read(atom); */
    uint64_t atom_size=be32(atom->size);
    if(atom_size==1)
    {
      const struct atom64_struct *atom64;
      if(i + 16 > buffer_size)
      {
	return DC_CONTINUE;
      }
      /*@ assert i + 16 <= buffer_size; */
      atom64=(const struct atom64_struct*)&buffer[i];
      /*@ assert \valid_read(atom64); */
      atom_size=be64(atom64->size);
      if(atom_size<16)
	return DC_STOP;
      /*@ assert atom_size >= 16; */
    }
    else if(atom_size==0 &&
        ((file_recovery->extension==extension_jxl &&
          buffer[i+4]=='j' && buffer[i+5]=='x' && buffer[i+6]=='l' &&
          (buffer[i+7]=='c' || buffer[i+7]=='p')) ||
         (buffer[i+4]=='m' && buffer[i+5]=='d' && buffer[i+6]=='a' && buffer[i+7]=='t')))
    {
      /* ISO 14496-12 / ISO 18181-2 allow final mdat or jxlc/jxlp box to declare size 0 (until EOF) */
      file_recovery->calculated_file_size=0;
      file_recovery->file_check=NULL;
      file_recovery->data_check=NULL;
      return DC_CONTINUE;
    }
    else if(atom_size<8)
      return DC_STOP;
    /*@ assert atom_size >= 8; */
    if(atom_size >= 0x800000000000)
      return DC_STOP;
    /*@ assert 8 <= atom_size < 0x800000000000; */
#ifdef DEBUG_MOV
    log_trace("file_mov.c: %s atom %c%c%c%c (0x%02x%02x%02x%02x) size %llu, calculated_file_size %llu\n",
	file_recovery->filename,
        buffer[i+4],buffer[i+5],buffer[i+6],buffer[i+7],
        buffer[i+4],buffer[i+5],buffer[i+6],buffer[i+7],
        (long long unsigned)atom_size,
        (long long unsigned)file_recovery->calculated_file_size);
#endif
    if(buffer[i+4]=='m' && buffer[i+5]=='d' && buffer[i+6]=='a' && buffer[i+7]=='t')
    {
      file_recovery->calculated_file_size+=atom_size;
#if 0
      if(i+8 == buffer_size)
      {
	return -((atom_size + buffer_size/2 - 1)/ (buffer_size/2));
      }
#endif
    }
    else if(is_known_atom(&buffer[i+4]))
    {
      file_recovery->calculated_file_size+=atom_size;
    }
    else
    {
#ifndef DISABLED_FOR_FRAMAC
      if(!(buffer[i+4]==0 && buffer[i+5]==0 && buffer[i+6]==0 && buffer[i+7]==0))
        log_warning("file_mov.c: unknown atom 0x%02x%02x%02x%02x at %llu\n",
            buffer[i+4],buffer[i+5],buffer[i+6],buffer[i+7],
            (long long unsigned)file_recovery->calculated_file_size);
#endif
      return DC_STOP;
    }
  }
#ifdef DEBUG_MOV
  log_trace("file_mov.c: new calculated_file_size %llu\n",
      (long long unsigned)file_recovery->calculated_file_size);
#endif
  return DC_CONTINUE;
}

/*@
  @ requires buffer_size >= 16;
  @ requires separation: \separated(file_recovery, file_recovery_new);
  @ requires valid_header_check_param(buffer, buffer_size, safe_header_only, file_recovery, file_recovery_new);
  @ ensures  valid_header_check_result(\result, file_recovery_new);
  @ ensures (\result == 1) ==> (file_recovery_new->file_stat == \null);
  @ ensures (\result == 1) ==> (file_recovery_new->handle == \null);
  @ ensures (\result == 1) ==> (file_recovery_new->extension == file_hint_mov.extension ||
				file_recovery_new->extension == extension_3g2 ||
				file_recovery_new->extension == extension_3gp ||
				file_recovery_new->extension == extension_avif ||
				file_recovery_new->extension == extension_braw ||
				file_recovery_new->extension == extension_cr3 ||
				file_recovery_new->extension == extension_heic ||
				file_recovery_new->extension == extension_jp2 ||
				file_recovery_new->extension == extension_jxl ||
				file_recovery_new->extension == extension_m4a ||
				file_recovery_new->extension == extension_mp4);
  @ ensures (\result == 1) ==> (file_recovery_new->time == 0);
  @ ensures (\result == 1) ==> (valid_read_string(file_recovery_new->extension));
  @ ensures (\result == 1) ==> (file_recovery_new->file_rename == &file_rename_mov || file_recovery_new->file_rename == \null);
  @ ensures (\result == 1 && file_recovery_new->extension == file_hint_mov.extension) ==> (file_recovery_new->file_rename == file_rename_mov);
  @ ensures (\result == 1 && file_recovery_new->extension != file_hint_mov.extension) ==> (file_recovery_new->file_rename == \null);
  @ ensures (\result == 1 && (file_recovery_new->extension == extension_jp2 || file_recovery_new->blocksize < 16)) ==> (file_recovery_new->data_check == \null && file_recovery_new->file_check == \null && file_recovery_new->file_rename == \null && file_recovery_new->min_filesize > 0);
  @ ensures (\result == 1 && file_recovery_new->extension != extension_jp2 && file_recovery_new->blocksize >= 16) ==> (file_recovery_new->calculated_file_size > 0 && file_recovery_new->file_check == &file_check_size && file_recovery_new->data_check == &data_check_mov);
  @ ensures (\result == 1) ==> \separated(file_recovery_new, file_recovery_new->extension);
  @*/
static int header_check_mov_aux(const unsigned char *buffer, const unsigned int buffer_size, const unsigned int safe_header_only, const file_recovery_t *file_recovery, file_recovery_t *file_recovery_new)
{
  uint64_t i=0;
  /*@
    @ loop variant buffer_size-16 - i;
    @*/
  while(i <= buffer_size-16)
  {
    /*@ assert i <= buffer_size - 16; */
    const struct atom_struct *atom=(const struct atom_struct*)&buffer[i];
    uint64_t calculated_file_size;
    uint64_t atom_size=be32(atom->size);
    if(atom_size==1)
    {
      const struct atom64_struct *atom64=(const struct atom64_struct*)&buffer[i];
      atom_size=be64(atom64->size);
      if(atom_size<16)
	return 0;
      /*@ assert atom_size >= 16; */
    }
    else if(atom_size<8)
      return 0;
    /*@ assert 8 <= atom_size; */
    if(atom_size >= 0x800000000000)
      return 0;
    /*@ assert 8 <= atom_size < 0x800000000000; */
    calculated_file_size=atom_size+i;
    /* check for commun atom type */
    if(buffer[i+4]=='p' && buffer[i+5]=='n' && buffer[i+6]=='o' && buffer[i+7]=='t')
    {
      if(atom_size != 20)
	return 0;
      /*@ assert atom_size == 20; */
      reset_file_recovery(file_recovery_new);
      file_recovery_new->extension=file_hint_mov.extension;
      file_recovery_new->file_rename=&file_rename_mov;
      if(file_recovery_new->blocksize < 16)
      {
	file_recovery_new->min_filesize=calculated_file_size;
	return 1;
      }
      file_recovery_new->data_check=&data_check_mov;
      file_recovery_new->file_check=&file_check_size;
      file_recovery_new->calculated_file_size=calculated_file_size;
      return 1;
    }
    if(buffer[i+4]=='w' && buffer[i+5]=='i' && buffer[i+6]=='d' && buffer[i+7]=='e')
    {
      if(atom_size != 8)
	return 0;
      /*@ assert atom_size == 8; */
      reset_file_recovery(file_recovery_new);
      file_recovery_new->extension=file_hint_mov.extension;
      file_recovery_new->file_rename=&file_rename_mov;
      if(file_recovery_new->blocksize < 16)
      {
	file_recovery_new->min_filesize=calculated_file_size;
	return 1;
      }
      file_recovery_new->data_check=&data_check_mov;
      file_recovery_new->file_check=&file_check_size;
      file_recovery_new->calculated_file_size=calculated_file_size;
      return 1;
    }
    if(buffer[i+4]=='m' && buffer[i+5]=='o' && buffer[i+6]=='o' && buffer[i+7]=='v')
    {
      if(atom_size > 128ULL * 1024ULL * 1024ULL)
	return 0;
      /*@ assert atom_size <= 128ULL * 1024ULL * 1024ULL; */
      reset_file_recovery(file_recovery_new);
      file_recovery_new->extension=file_hint_mov.extension;
      file_recovery_new->file_rename=&file_rename_mov;
      if(file_recovery_new->blocksize < 16)
      {
	file_recovery_new->min_filesize=calculated_file_size;
	return 1;
      }
      /*
      if(i==0 && buffer[12]=='m' && buffer[13]=='v' && buffer[14]=='h' && buffer[15]=='d')
      {
	file_recovery_new->calculated_file_size=atom_size;
	file_recovery_new->data_check=&data_check_size;
      }
      else
	*/
	file_recovery_new->data_check=&data_check_mov;
      file_recovery_new->file_check=&file_check_size;
      file_recovery_new->calculated_file_size=calculated_file_size;
      return 1;
    }
    if(buffer[i+4]=='f' && buffer[i+5]=='t' && buffer[i+6]=='y' && buffer[i+7]=='p')
    {
      if(atom_size < 16 || (atom_size&3)!=0 || atom_size>256)
	return 0;
      /*@ assert 16 <= atom_size <= 256; */
      {
        const char *ext = NULL;
        int want_rename = 0;
        const unsigned char *major = &buffer[i + 8];
        const int major_is_video =
            (memcmp(major, "isom", 4)==0 || memcmp(major, "iso2", 4)==0 ||
             memcmp(major, "iso3", 4)==0 || memcmp(major, "iso4", 4)==0 ||
             memcmp(major, "iso5", 4)==0 || memcmp(major, "iso6", 4)==0 ||
             memcmp(major, "iso7", 4)==0 || memcmp(major, "iso8", 4)==0 ||
             memcmp(major, "iso9", 4)==0 || memcmp(major, "isob", 4)==0 ||
             memcmp(major, "isoc", 4)==0 || memcmp(major, "mp41", 4)==0 ||
             memcmp(major, "mp42", 4)==0 || memcmp(major, "mmp4", 4)==0 ||
             memcmp(major, "mp71", 4)==0 || memcmp(major, "dash", 4)==0 ||
             memcmp(major, "cmfc", 4)==0 || memcmp(major, "cmf2", 4)==0 ||
             memcmp(major, "piff", 4)==0 || memcmp(major, "avc1", 4)==0 ||
             memcmp(major, "hev1", 4)==0 || memcmp(major, "hvc1", 4)==0 ||
             memcmp(major, "av01", 4)==0 || memcmp(major, "dby1", 4)==0 ||
             memcmp(major, "MSNV", 4)==0 || memcmp(major, "SNY1", 4)==0 ||
             memcmp(major, "CAEP", 4)==0 || memcmp(major, "pana", 4)==0 ||
             memcmp(major, "niko", 4)==0 || memcmp(major, "f4v ", 4)==0 ||
             memcmp(major, "qt  ", 4)==0 || memcmp(major, "M4V ", 4)==0);
        if(memcmp(major, "avif", 4)==0 || memcmp(major, "avis", 4)==0)
          ext = extension_avif;
        else if(memcmp(major, "heic", 4)==0 || memcmp(major, "heix", 4)==0 ||
                memcmp(major, "heim", 4)==0 || memcmp(major, "heis", 4)==0 ||
                memcmp(major, "hevc", 4)==0 || memcmp(major, "hevm", 4)==0 ||
                memcmp(major, "hevs", 4)==0 || memcmp(major, "heif", 4)==0)
        {
          ext = extension_heic;
          want_rename = 1;
        }
        else if(memcmp(major, "jxl ", 4)==0)
          ext = extension_jxl;
        else if(memcmp(major, "jp2 ", 4)==0)
        {
          reset_file_recovery(file_recovery_new);
          file_recovery_new->extension=extension_jp2;
          file_recovery_new->min_filesize=calculated_file_size;
          /* jP + ftyp "jp2 " + jp2h + jp2c (atom_size=0) => no data check */
          return 1;
        }
        else if(memcmp(major, "crx ", 4)==0 || memcmp(major, "cr3 ", 4)==0)
        {
          ext = extension_cr3;
          want_rename = 1;
        }
        else if(memcmp(major, "braw", 4)==0)
          ext = extension_braw;
        else if(memcmp(major, "M4A ", 4)==0 || memcmp(major, "m4a ", 4)==0 || memcmp(major, "mp4a", 4)==0)
        {
          ext = extension_m4a;
          want_rename = 1;
        }
        else if(memcmp(major, "M4V ", 4)==0)
        {
          ext = extension_m4v;
          want_rename = 1;
        }
        else if(memcmp(major, "3gp", 3)==0)
        {
          ext = extension_3gp;
          want_rename = 1;
        }
        else if(memcmp(major, "3g2", 3)==0)
        {
          ext = extension_3g2;
          want_rename = 1;
        }
        else if(memcmp(major, "M4B", 3)==0 || memcmp(major, "M4P", 3)==0 ||
                memcmp(major, "XAVC", 4)==0)
        {
          ext = extension_mp4;
          want_rename = 1;
        }
        else
        {
          /* Scan compatible brands before falling back to generic container major brands
           * (e.g. mif1+avif, qt  +braw, isom+crx , isom+M4A , MSNV+mp42). Avoid misclassifying
           * Android Motion Photos (mp42+mif1) as HEIC. */
          uint64_t b;
          const char *compat_heic = NULL;
          const char *compat_video = NULL;
          for(b = i + 16; b + 4 <= i + atom_size && b + 4 <= buffer_size; b += 4)
          {
            if(memcmp(&buffer[b], "avif", 4)==0 || memcmp(&buffer[b], "avis", 4)==0)
            {
              ext = extension_avif;
              break;
            }
            else if(memcmp(&buffer[b], "crx ", 4)==0 || memcmp(&buffer[b], "cr3 ", 4)==0)
            {
              ext = extension_cr3;
              want_rename = 1;
              break;
            }
            else if(memcmp(&buffer[b], "braw", 4)==0)
            {
              ext = extension_braw;
              break;
            }
            else if(memcmp(&buffer[b], "M4A ", 4)==0 || memcmp(&buffer[b], "m4a ", 4)==0)
            {
              ext = extension_m4a;
              want_rename = 1;
              break;
            }
            else if(compat_heic == NULL &&
                    (memcmp(&buffer[b], "heic", 4)==0 || memcmp(&buffer[b], "heix", 4)==0 ||
                     memcmp(&buffer[b], "heim", 4)==0 || memcmp(&buffer[b], "heis", 4)==0 ||
                     memcmp(&buffer[b], "hevc", 4)==0 || memcmp(&buffer[b], "hevm", 4)==0 ||
                     memcmp(&buffer[b], "hevs", 4)==0 || memcmp(&buffer[b], "heif", 4)==0 ||
                     (!major_is_video &&
                      (memcmp(&buffer[b], "mif1", 4)==0 || memcmp(&buffer[b], "mif2", 4)==0 ||
                       memcmp(&buffer[b], "msf1", 4)==0))))
            {
              compat_heic = extension_heic;
            }
            else if(compat_video == NULL)
            {
              if(memcmp(&buffer[b], "qt  ", 4)==0)
                compat_video = file_hint_mov.extension;
              else if(memcmp(&buffer[b], "3gp", 3)==0)
                compat_video = extension_3gp;
              else if(memcmp(&buffer[b], "3g2", 3)==0)
                compat_video = extension_3g2;
              else if(memcmp(&buffer[b], "isom", 4)==0 ||
                      (memcmp(&buffer[b], "iso", 3)==0 && buffer[b+3]>='2' && buffer[b+3]<='9') ||
                      memcmp(&buffer[b], "mp41", 4)==0 || memcmp(&buffer[b], "mp42", 4)==0 ||
                      memcmp(&buffer[b], "avc1", 4)==0 || memcmp(&buffer[b], "hvc1", 4)==0 ||
                      memcmp(&buffer[b], "hev1", 4)==0)
                compat_video = extension_mp4;
            }
          }
          if(ext == NULL)
          {
            if(compat_heic != NULL)
            {
              ext = compat_heic;
              want_rename = 1;
            }
            else if(memcmp(major, "mif1", 4)==0 || memcmp(major, "mif2", 4)==0 || memcmp(major, "msf1", 4)==0)
            {
              ext = extension_heic;
              want_rename = 1;
            }
            else if(memcmp(major, "qt  ", 4)==0)
            {
              ext = file_hint_mov.extension;
              want_rename = 1;
            }
            else if(major_is_video)
            {
              ext = extension_mp4;
              want_rename = 1;
            }
            else if(compat_video != NULL)
            {
              ext = compat_video;
              want_rename = 1;
            }
          }
        }
        if(ext != NULL)
        {
          reset_file_recovery(file_recovery_new);
          file_recovery_new->extension = ext;
          if(want_rename)
            file_recovery_new->file_rename = &file_rename_mov;
          if(file_recovery_new->blocksize < 16)
          {
            file_recovery_new->min_filesize = calculated_file_size;
            return 1;
          }
          file_recovery_new->data_check = &data_check_mov;
          file_recovery_new->file_check = &file_check_size;
          file_recovery_new->calculated_file_size = calculated_file_size;
          return 1;
        }
      }
    }
    if(buffer[i+4]=='m' && buffer[i+5]=='d' && buffer[i+6]=='a' && buffer[i+7]=='t')
    {
      if(memcmp(&buffer[i], "der.mdat\" anim=\"", 16)==0)
	return 0;
      if(file_recovery->file_stat!=NULL &&
	  file_recovery->file_check!=NULL &&
	  buffer[8]=='a' && isprint(buffer[0]) && isprint(buffer[1]) && isprint(buffer[2]) && isprint(buffer[3]))
      {
	header_ignored(file_recovery_new);
	return 0;
      }
      reset_file_recovery(file_recovery_new);
      file_recovery_new->extension=file_hint_mov.extension;
      file_recovery_new->file_rename=&file_rename_mov;
      if(file_recovery_new->blocksize < 16)
      {
	file_recovery_new->min_filesize=calculated_file_size;
	return 1;
      }
      file_recovery_new->data_check=&data_check_mov;
      file_recovery_new->file_check=&file_check_size;
      file_recovery_new->calculated_file_size=calculated_file_size;
      return 1;
    }
    if(atom_size > buffer_size)
      return 0;
    i+=atom_size;
  }
  return 0;
}

/*@
  @ requires buffer_size >= 16;
  @ requires separation: \separated(file_recovery, file_recovery_new);
  @ requires valid_header_check_param(buffer, buffer_size, safe_header_only, file_recovery, file_recovery_new);
  @ ensures  valid_header_check_result(\result, file_recovery_new);
  @ ensures (\result == 1) ==> (file_recovery_new->extension == file_hint_mov.extension ||
				file_recovery_new->extension == extension_3g2 ||
				file_recovery_new->extension == extension_3gp ||
				file_recovery_new->extension == extension_avif ||
				file_recovery_new->extension == extension_braw ||
				file_recovery_new->extension == extension_cr3 ||
				file_recovery_new->extension == extension_heic ||
				file_recovery_new->extension == extension_jp2 ||
				file_recovery_new->extension == extension_jxl ||
				file_recovery_new->extension == extension_m4a ||
				file_recovery_new->extension == extension_mp4);
  @ ensures (\result == 1) ==> (valid_read_string(file_recovery_new->extension));
  @ ensures (\result == 1) ==> (file_recovery_new->file_rename == &file_rename_mov || file_recovery_new->file_rename == \null);
  @ ensures (\result == 1 && file_recovery_new->extension == file_hint_mov.extension) ==> (file_recovery_new->file_rename == file_rename_mov);
  @ ensures (\result == 1 && file_recovery_new->extension != file_hint_mov.extension) ==> (file_recovery_new->file_rename == \null);
  @ ensures (\result == 1 && (file_recovery_new->extension == extension_jp2 || file_recovery_new->blocksize < 16)) ==> (file_recovery_new->data_check == \null && file_recovery_new->file_check == \null && file_recovery_new->file_rename == \null && file_recovery_new->min_filesize > 0);
  @ ensures (\result == 1 && file_recovery_new->extension != extension_jp2 && file_recovery_new->blocksize >= 16) ==> (file_recovery_new->calculated_file_size > 0 && file_recovery_new->file_check == &file_check_size && file_recovery_new->data_check == &data_check_mov);
  @*/
static int header_check_mov(const unsigned char *buffer, const unsigned int buffer_size, const unsigned int safe_header_only, const file_recovery_t *file_recovery, file_recovery_t *file_recovery_new)
{
  if(file_recovery->file_stat!=NULL &&
      file_recovery->file_check!=NULL &&
      file_recovery->file_stat->file_hint==&file_hint_mov &&
      file_recovery->file_size <= file_recovery->calculated_file_size)
  { /* PhotoRec is already inside or at a box boundary of this ISO BMFF / MOV file */
    header_ignored(file_recovery_new);
    return 0;
  }
  return header_check_mov_aux(buffer, buffer_size, safe_header_only, file_recovery, file_recovery_new);
}

/*@
  @ requires valid_register_header_check(file_stat);
  @*/
static void register_header_check_mov_mdat(file_stat_t *file_stat)
{
  register_header_check(4, (const unsigned char*)"mdat",4, &header_check_mov_aux, file_stat);
}

/*@
  @ requires valid_register_header_check(file_stat);
  @*/
static void register_header_check_mov(file_stat_t *file_stat)
{
  register_header_check(4, (const unsigned char*)"cmov",4, &header_check_mov, file_stat);
#ifndef DISABLED_FOR_FRAMAC
  register_header_check(4, (const unsigned char*)"cmvd",4, &header_check_mov, file_stat);
  register_header_check(4, (const unsigned char*)"dcom",4, &header_check_mov, file_stat);
  register_header_check(4, (const unsigned char*)"free",4, &header_check_mov, file_stat);
  register_header_check(4, (const unsigned char*)"ftyp",4, &header_check_mov, file_stat);
  register_header_check(4, (const unsigned char*)"jp2h",4, &header_check_mov, file_stat);
  register_header_check(4, (const unsigned char*)"mdat",4, &header_check_mov, file_stat);
  register_header_check(4, (const unsigned char*)"mdia",4, &header_check_mov, file_stat);
  register_header_check(4, (const unsigned char*)"moov",4, &header_check_mov, file_stat);
  register_header_check(4, (const unsigned char*)"PICT",4, &header_check_mov, file_stat);
  register_header_check(4, (const unsigned char*)"pnot",4, &header_check_mov, file_stat);
  register_header_check(4, (const unsigned char*)"skip",4, &header_check_mov, file_stat);
  register_header_check(4, (const unsigned char*)"stbl",4, &header_check_mov, file_stat);
  register_header_check(4, (const unsigned char*)"trak",4, &header_check_mov, file_stat);
  register_header_check(4, (const unsigned char*)"wide",4, &header_check_mov, file_stat);
  register_header_check(4, (const unsigned char*)"jP  ",4, &header_check_mov, file_stat);
  {
    static const unsigned char jxl_sig[12] = {
      0x00, 0x00, 0x00, 0x0c, 'J', 'X', 'L', ' ', 0x0d, 0x0a, 0x87, 0x0a
    };
    register_header_check(0, jxl_sig, sizeof(jxl_sig), &header_check_mov_aux, file_stat);
  }
#endif
}
#endif

#if defined(MAIN_mov)
#define BLOCKSIZE 65536u
int main()
{
  const char fn[] = "recup_dir.1/f0000000.mov";
  unsigned char buffer[BLOCKSIZE];
  file_recovery_t file_recovery_new;
  file_recovery_t file_recovery;
  file_stat_t file_stats;

  /*@ assert \valid(buffer + (0 .. (BLOCKSIZE - 1))); */
#if defined(__FRAMAC__)
  Frama_C_make_unknown((char *)buffer, BLOCKSIZE);
#endif

  reset_file_recovery(&file_recovery);
  file_recovery.blocksize=BLOCKSIZE;
  file_recovery_new.blocksize=BLOCKSIZE;
  file_recovery_new.data_check=NULL;
  file_recovery_new.file_stat=NULL;
  file_recovery_new.file_check=NULL;
  file_recovery_new.file_rename=NULL;
  file_recovery_new.calculated_file_size=0;
  file_recovery_new.file_size=0;
  file_recovery_new.offset_ok=0;
  file_recovery_new.checkpoint_status=0;
  file_recovery_new.location.start=0;
  file_recovery_new.offset_error=0;

  file_stats.file_hint=&file_hint_mov;
  file_stats.not_recovered=0;
  file_stats.recovered=0;
  register_header_check_mov(&file_stats);
  /*@ assert file_recovery_new.blocksize >= 16; */
  if(header_check_mov(buffer, BLOCKSIZE, 0u, &file_recovery, &file_recovery_new)!=1)
    return 0;
  /*@ assert file_recovery_new.blocksize >= 16; */
  /*@ assert valid_read_string(file_recovery_new.extension); */
  /*@ assert file_recovery_new.file_size == 0;	*/
  /*@ assert file_recovery_new.offset_ok == 0;	*/
  /*@ assert valid_read_string((char *)&fn); */
  memcpy(file_recovery_new.filename, fn, sizeof(fn));
  /*@ assert valid_read_string((char *)&file_recovery_new.filename); */
  /*@ assert file_recovery_new.offset_ok == 0;	*/
  file_recovery_new.file_stat=&file_stats;
  if(file_recovery_new.data_check != NULL)
  {
    /*@ assert file_recovery_new.data_check == &data_check_mov; */
    /*@ assert file_recovery_new.file_check == file_check_size; */
    unsigned char big_buffer[2*BLOCKSIZE];
    data_check_t res_data_check=DC_CONTINUE;
    memset(big_buffer, 0, BLOCKSIZE);
    memcpy(big_buffer + BLOCKSIZE, buffer, BLOCKSIZE);
    /*@ assert file_recovery_new.file_size == 0; */;
    res_data_check=data_check_mov(big_buffer, 2*BLOCKSIZE, &file_recovery_new);
    file_recovery_new.file_size+=BLOCKSIZE;
    if(res_data_check == DC_CONTINUE)
    {
      /*@ assert file_recovery_new.calculated_file_size > file_recovery_new.file_size - 16; */
      memcpy(big_buffer, big_buffer + BLOCKSIZE, BLOCKSIZE);
#if defined(__FRAMAC__)
      Frama_C_make_unknown((char *)big_buffer + BLOCKSIZE, BLOCKSIZE);
#endif
      data_check_mov(big_buffer, 2*BLOCKSIZE, &file_recovery_new);
    }
  }
  /*@ assert file_recovery_new.offset_ok == 0;	*/
  {
    file_recovery_t file_recovery_new2;
    /* Test when another file of the same is detected in the next block */
    file_recovery_new2.blocksize=BLOCKSIZE;
    file_recovery_new2.file_stat=NULL;
    file_recovery_new2.file_check=NULL;
    file_recovery_new2.location.start=BLOCKSIZE;
    file_recovery_new.handle=NULL;	/* In theory should be not null */
    header_check_mov(buffer, BLOCKSIZE, 0, &file_recovery_new, &file_recovery_new2);
  }
  /*@ assert file_recovery_new.offset_ok == 0;	*/
  if(file_recovery_new.file_check != NULL)
  {
    /*@ assert file_recovery_new.file_check == file_check_size; */
    file_recovery_new.handle=fopen(fn, "rb");
    if(file_recovery_new.handle!=NULL)
    {
      file_check_size(&file_recovery_new);
      fclose(file_recovery_new.handle);
    }
  }
  /*@ assert valid_read_string((char *)file_recovery_new.filename); */
  file_rename_mov(&file_recovery_new);
  return 0;
}
#endif
