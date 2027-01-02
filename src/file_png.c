/*

    File: file_png.c

    Copyright (C) 1998-2009 Christophe GRENIER <grenier@cgsecurity.org>
    Thanks to Holger Klemm for JNG (JPEG Network Graphics) and
    MNG (Multiple-Image Network Graphics) support (2006)
  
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
/*
   MNG (Multiple-image Network Graphics) Format
   http://www.libpng.org/pub/mng/spec/
*/

#if !defined(SINGLE_FORMAT) || defined(SINGLE_FORMAT_png)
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
#include "common.h"
#include "setdate.h"
#include "filegen.h"

extern const file_hint_t file_hint_doc;
extern const file_hint_t file_hint_mov;

/*@ requires valid_register_header_check(file_stat); */
static void register_header_check_png(file_stat_t *file_stat);

const file_hint_t file_hint_png= {
  .extension="png",
  .description="Portable/JPEG/Multiple-Image Network Graphics",
  .max_filesize=PHOTOREC_MAX_FILE_SIZE,
  .recover=1,
  .enable_by_default=1,
  .register_header_check=&register_header_check_png
};

struct png_chunk
{
  uint32_t length;
  uint32_t type;
#if 0
  char data[0];
#endif
  /* data is followed by uint32_t crc; */
} __attribute__ ((gcc_struct, __packed__));

struct png_ihdr
{
  uint32_t width;
  uint32_t height;
  uint8_t  bit_depth;
  uint8_t  color_type;
  uint8_t  compression;
  uint8_t  filter;
  uint8_t  interlace;
} __attribute__ ((gcc_struct, __packed__));

/* png_check_ihdr: return 1 if valid */
/*@
  @ requires \valid_read(ihdr);
  @ requires \initialized(ihdr);
  @ terminates \true;
  @ ensures  \result == 0 || \result == 1;
  @ assigns  \nothing;
  @ */
static int png_check_ihdr(const struct png_ihdr *ihdr)
{
  if(be32(ihdr->width)==0 || be32(ihdr->height)==0)
    return 0;
  switch(ihdr->color_type)
  {
    case 0:	/* Greyscale */
      if(ihdr->bit_depth!=1 && ihdr->bit_depth!=2 && ihdr->bit_depth!=4 && ihdr->bit_depth!=8 && ihdr->bit_depth!=16)
	return 0;
      break;
    case 3:	/* Indexed-colour*/
      if(ihdr->bit_depth!=1 && ihdr->bit_depth!=2 && ihdr->bit_depth!=4 && ihdr->bit_depth!=8)
	return 0;
      break;
    case 2:	/* Truecolour */
    case 4:	/* Greyscale with alpha */
    case 6:	/* Truecolour with alpha */
      if(ihdr->bit_depth!=8 && ihdr->bit_depth!=16)
	return 0;
      break;
    default:
      return 0;
  }
  return 1;
}

/*@
  @ requires fr->file_check == &file_check_png;
  @ requires valid_file_check_param(fr);
  @ ensures  valid_file_check_result(fr);
  @ assigns *fr->handle, errno, fr->file_size;
  @ assigns Frama_C_entropy_source;
  @*/
static void file_check_png(file_recovery_t *fr)
{
  if(fr->file_size<fr->calculated_file_size)
  {
    fr->file_size=0;
    return ;
  }
  fr->file_size=8;
  /*@
    @ loop invariant valid_file_recovery(fr);
    @ loop invariant fr->file_size < 0x8000000000000000;
    @ loop assigns *fr->handle, errno, fr->file_size;
    @ loop assigns Frama_C_entropy_source;
    @ loop variant 0x8000000000000000 - fr->file_size;
    @*/
  while(1)
  {
    char buffer[8];
    const struct png_chunk *chunk=(const struct png_chunk *)&buffer;
    uint32_t length;
    if(my_fseek(fr->handle, fr->file_size, SEEK_SET) < 0 ||
	fread(&buffer, sizeof(buffer), 1, fr->handle) != 1)
    {
      fr->file_size=0;
      return ;
    }
#ifdef __FRAMAC__
    Frama_C_make_unknown(&buffer, sizeof(buffer));
#endif
    length = be32(chunk->length);
    fr->file_size+=(uint64_t)12 + length;
    if(fr->file_size >= 0x8000000000000000)
      return ;
    if(memcmp(&buffer[4], "IEND", 4)==0)
      return ;
    if(memcmp(&buffer[4], "IHDR", 4) == 0)
    {
      char buf_ihdr[sizeof(struct png_ihdr)];
      const struct png_ihdr *ihdr=(const struct png_ihdr *)&buf_ihdr;
      if(fread(&buf_ihdr, sizeof(buf_ihdr), 1, fr->handle) != 1)
      {
	fr->file_size=0;
	return ;
      }
#ifdef __FRAMAC__
      Frama_C_make_unknown(&buf_ihdr, sizeof(buf_ihdr));
#endif
      if(png_check_ihdr(ihdr)==0)
      {
	fr->file_size=0;
	return ;
      }
    }
  }
}

/*@
  @ requires file_recovery->data_check==&data_check_mng;
  @ requires valid_data_check_param(buffer, buffer_size, file_recovery);
  @ ensures  valid_data_check_result(\result, file_recovery);
  @ assigns  file_recovery->calculated_file_size, file_recovery->offset_ok, file_recovery->offset_error;
  @*/
static data_check_t data_check_mng(const unsigned char *buffer, const unsigned int buffer_size, file_recovery_t *file_recovery)
{
  static const unsigned char mng_footer[4]= {'M','E','N','D'};
  /*@ assert file_recovery->calculated_file_size <= PHOTOREC_MAX_FILE_SIZE; */
  /*@ assert file_recovery->file_size <= PHOTOREC_MAX_FILE_SIZE; */
  /*@
    @ loop assigns file_recovery->calculated_file_size, file_recovery->offset_ok;
    @ loop variant file_recovery->file_size + buffer_size/2 - (file_recovery->calculated_file_size + 8);
    @*/
  while(file_recovery->calculated_file_size + buffer_size/2  >= file_recovery->file_size &&
      file_recovery->calculated_file_size + 8 <= file_recovery->file_size + buffer_size/2)
  {
    const unsigned int i=file_recovery->calculated_file_size + buffer_size/2 - file_recovery->file_size;
    /*@ assert 0 <= i <= buffer_size - 8 ; */
    const struct png_chunk *chunk=(const struct png_chunk *)&buffer[i];
    const uint32_t length=be32(chunk->length);
    if(length > 0x7FFFFFFFU)
    {
      file_recovery->offset_error=file_recovery->calculated_file_size;
      return DC_ERROR;
    }
    if(memcmp(&buffer[i+4], mng_footer, sizeof(mng_footer))==0)
    {
      file_recovery->calculated_file_size+=(uint64_t)12 + length;
      return DC_STOP;
    }
    if( !((isupper(buffer[i+4]) || islower(buffer[i+4])) &&
	  (isupper(buffer[i+5]) || islower(buffer[i+5])) &&
	  (isupper(buffer[i+6]) || islower(buffer[i+6])) &&
	  (isupper(buffer[i+7]) || islower(buffer[i+7]))))
    {
      file_recovery->offset_error=file_recovery->calculated_file_size+7;
      return DC_ERROR;
    }
    file_recovery->offset_ok=file_recovery->calculated_file_size+7;
    file_recovery->calculated_file_size+=(uint64_t)12 + length;
  }
  return DC_CONTINUE;
}

/*@
  @ requires file_recovery->data_check==&data_check_png;
  @ requires valid_data_check_param(buffer, buffer_size, file_recovery);
  @ ensures  valid_data_check_result(\result, file_recovery);
  @ assigns  file_recovery->calculated_file_size, file_recovery->offset_ok, file_recovery->offset_error;
  @*/
static data_check_t data_check_png(const unsigned char *buffer, const unsigned int buffer_size, file_recovery_t *file_recovery)
{
  /*@ assert file_recovery->calculated_file_size <= PHOTOREC_MAX_FILE_SIZE; */
  /*@ assert file_recovery->file_size <= PHOTOREC_MAX_FILE_SIZE; */
  /*@
    @ loop assigns file_recovery->calculated_file_size, file_recovery->offset_ok;
    @ loop variant file_recovery->file_size + buffer_size/2 - (file_recovery->calculated_file_size + 8);
    @*/
  while(file_recovery->calculated_file_size + buffer_size/2  >= file_recovery->file_size &&
      file_recovery->calculated_file_size + 8 <= file_recovery->file_size + buffer_size/2)
  {
    const unsigned int i=file_recovery->calculated_file_size + buffer_size/2 - file_recovery->file_size;
    /*@ assert 0 <= i <= buffer_size - 8 ; */
    const struct png_chunk *chunk=(const struct png_chunk *)&buffer[i];
    const uint32_t length=be32(chunk->length);
    if(length > 0x7FFFFFFFU)
    {
      file_recovery->offset_error=file_recovery->calculated_file_size;
      return DC_ERROR;
    }
    if(memcmp(&buffer[i+4], "IEND", 4)==0)
    {
      if(length != 0)
      {
        file_recovery->offset_error=file_recovery->calculated_file_size;
        return DC_ERROR;
      }
      file_recovery->calculated_file_size+=12ULL;
      return DC_STOP;
    }
// PNG chunk code
// IDAT IHDR PLTE bKGD cHRM fRAc gAMA gIFg gIFt gIFx hIST iCCP
// iTXt oFFs pCAL pHYs sBIT sCAL sPLT sRGB sTER tEXt tRNS zTXt
    if( !((isupper(buffer[i+4]) || islower(buffer[i+4])) &&
	  (isupper(buffer[i+5]) || islower(buffer[i+5])) &&
	  (isupper(buffer[i+6]) || islower(buffer[i+6])) &&
	  (isupper(buffer[i+7]) || islower(buffer[i+7]))))
    {
      file_recovery->offset_error=file_recovery->calculated_file_size+7;
      return DC_ERROR;
    }
    file_recovery->offset_ok=file_recovery->calculated_file_size+7;
    file_recovery->calculated_file_size+=(uint64_t)12 + length;
  }
  return DC_CONTINUE;
}

/*@
  @ requires buffer_size >= 16;
  @ requires separation: \separated(&file_hint_png, buffer+(..), file_recovery, file_recovery_new);
  @ requires valid_header_check_param(buffer, buffer_size, safe_header_only, file_recovery, file_recovery_new);
  @ ensures  valid_header_check_result(\result, file_recovery_new);
  @ assigns  *file_recovery_new;
  @*/
static int header_check_jng(const unsigned char *buffer, const unsigned int buffer_size, const unsigned int safe_header_only, const file_recovery_t *file_recovery, file_recovery_t *file_recovery_new)
{
  if( !((isupper(buffer[8+4]) || islower(buffer[8+4])) &&
	(isupper(buffer[8+5]) || islower(buffer[8+5])) &&
	(isupper(buffer[8+6]) || islower(buffer[8+6])) &&
	(isupper(buffer[8+7]) || islower(buffer[8+7]))))
    return 0;
  reset_file_recovery(file_recovery_new);
  file_recovery_new->extension="jng";
  file_recovery_new->min_filesize=16;
  if(file_recovery_new->blocksize < 8)
  {
    /*@ assert valid_file_recovery(file_recovery_new); */
    return 1;
  }
  file_recovery_new->calculated_file_size=8;
  file_recovery_new->data_check=&data_check_png;
  file_recovery_new->file_check=&file_check_size;
  /*@ assert valid_file_recovery(file_recovery_new); */
  return 1;
}

/*@
  @ requires buffer_size >= 16;
  @ requires separation: \separated(&file_hint_png, buffer+(..), file_recovery, file_recovery_new);
  @ requires valid_header_check_param(buffer, buffer_size, safe_header_only, file_recovery, file_recovery_new);
  @ ensures  valid_header_check_result(\result, file_recovery_new);
  @ assigns  *file_recovery_new;
  @*/
static int header_check_mng(const unsigned char *buffer, const unsigned int buffer_size, const unsigned int safe_header_only, const file_recovery_t *file_recovery, file_recovery_t *file_recovery_new)
{
  if( !((isupper(buffer[8+4]) || islower(buffer[8+4])) &&
	(isupper(buffer[8+5]) || islower(buffer[8+5])) &&
	(isupper(buffer[8+6]) || islower(buffer[8+6])) &&
	(isupper(buffer[8+7]) || islower(buffer[8+7]))))
    return 0;
  reset_file_recovery(file_recovery_new);
  file_recovery_new->extension="mng";
  file_recovery_new->min_filesize=16;
  if(file_recovery_new->blocksize < 8)
  {
    /*@ assert valid_file_recovery(file_recovery_new); */
    return 1;
  }
  file_recovery_new->calculated_file_size=8;
  file_recovery_new->data_check=&data_check_mng;
  file_recovery_new->file_check=&file_check_size;
  /*@ assert valid_file_recovery(file_recovery_new); */
  return 1;
}

static void file_rename_png(file_recovery_t *file_recovery)
{
  FILE *file;
  unsigned char sig[8];
  unsigned char chdr[8];
  unsigned int chunks = 0;
  char date_str[32] = "";
  char model_str[64] = "";
  time_t meta_time = (time_t)0;

  if((file = fopen(file_recovery->filename, "rb")) == NULL)
    return;
  if(fread(sig, 1, sizeof(sig), file) != sizeof(sig) || memcmp(sig, "\x89PNG\r\n\x1a\n", 8) != 0)
  {
    fclose(file);
    return;
  }

  while(chunks++ < 4096U && fread(chdr, 1, sizeof(chdr), file) == sizeof(chdr))
  {
    const uint32_t chunk_len = ((uint32_t)chdr[0] << 24) | ((uint32_t)chdr[1] << 16) | ((uint32_t)chdr[2] << 8) | chdr[3];
    const unsigned char *chunk_type = &chdr[4];

    if(memcmp(chunk_type, "IEND", 4) == 0)
      break;

    if(memcmp(chunk_type, "tIME", 4) == 0 && chunk_len >= 7U && chunk_len <= 64U && date_str[0] == '\0')
    {
      unsigned char tdata[7];
      if(fread(tdata, 1, sizeof(tdata), file) != sizeof(tdata))
        break;
      {
        const uint16_t year = (uint16_t)(((uint16_t)tdata[0] << 8) | tdata[1]);
        const uint8_t mon = tdata[2];
        const uint8_t day = tdata[3];
        const uint8_t hour = tdata[4];
        const uint8_t min = tdata[5];
        const uint8_t sec = tdata[6];
        if(year >= 1970 && year <= 2099 && mon >= 1 && mon <= 12 && day >= 1 && day <= 31 && hour < 24 && min < 60 && sec <= 60)
        {
          struct tm tm_date;
          time_t t;
          memset(&tm_date, 0, sizeof(tm_date));
          tm_date.tm_year = year - 1900;
          tm_date.tm_mon = mon - 1;
          tm_date.tm_mday = day;
          tm_date.tm_hour = hour;
          tm_date.tm_min = min;
          tm_date.tm_sec = sec;
#if defined(__APPLE__) || defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
          t = timegm(&tm_date);
#else
          tm_date.tm_isdst = 0;
          t = mktime(&tm_date);
#endif
          if(t != (time_t)-1)
          {
            snprintf(date_str, sizeof(date_str), "%04d%02d%02d_%02d%02d%02d",
                     year, mon, day, hour, min, sec);
            meta_time = t;
            /* Continue scanning in case an eXIf chunk follows with camera model + original capture time */
          }
        }
      }
      if(my_fseek(file, (off_t)(chunk_len - 7U + 4U), SEEK_CUR) < 0)
        break;
    }
    else if(memcmp(chunk_type, "eXIf", 4) == 0 && chunk_len >= 14U && chunk_len <= 65536U)
    {
      unsigned char *ebuf = (unsigned char *)MALLOC(chunk_len);
      if(fread(ebuf, 1, chunk_len, file) != chunk_len)
      {
        free(ebuf);
        break;
      }
      {
        const unsigned char *exif_buf = ebuf;
        size_t exif_len = (size_t)chunk_len;
        if(exif_len >= 6U && memcmp(exif_buf, "Exif\0\0", 6) == 0)
        {
          exif_buf += 6;
          exif_len -= 6;
        }
        if(file_extract_tiff_exif_meta(exif_buf, exif_len, date_str, sizeof(date_str),
                                       model_str, sizeof(model_str), &meta_time))
        {
          free(ebuf);
          break;
        }
      }
      free(ebuf);
      if(my_fseek(file, 4, SEEK_CUR) < 0)
        break;
    }
    else
    {
      if((uint64_t)chunk_len > 0x7FFFFFF0ULL || my_fseek(file, (off_t)chunk_len + 4, SEEK_CUR) < 0)
        break;
    }
  }
  fclose(file);

  if(date_str[0] != '\0')
  {
    char prefix[128];
    if(meta_time != (time_t)0)
    {
      file_recovery->time = meta_time;
      set_date(file_recovery->filename, meta_time, meta_time);
    }
    if(model_str[0] != '\0')
      snprintf(prefix, sizeof(prefix), "%s_%s", date_str, model_str);
    else
      snprintf(prefix, sizeof(prefix), "%s", date_str);
    file_rename(file_recovery, prefix, strlen(prefix), 0, NULL, 1);
  }
}

/*@
  @ requires buffer_size >= 16 + sizeof(struct png_ihdr);
  @ requires separation: \separated(&file_hint_png, buffer+(..), file_recovery, file_recovery_new);
  @ requires valid_header_check_param(buffer, buffer_size, safe_header_only, file_recovery, file_recovery_new);
  @ ensures  valid_header_check_result(\result, file_recovery_new);
  @ assigns  *file_recovery_new;
  @*/
static int header_check_png(const unsigned char *buffer, const unsigned int buffer_size, const unsigned int safe_header_only, const file_recovery_t *file_recovery, file_recovery_t *file_recovery_new)
{
  if( !((isupper(buffer[8+4]) || islower(buffer[8+4])) &&
	(isupper(buffer[8+5]) || islower(buffer[8+5])) &&
	(isupper(buffer[8+6]) || islower(buffer[8+6])) &&
	(isupper(buffer[8+7]) || islower(buffer[8+7]))))
    return 0;
  if(memcmp(&buffer[8+4], "IHDR", 4) == 0 &&
      png_check_ihdr((const struct png_ihdr *)&buffer[16])==0)
    return 0;
#if !defined(SINGLE_FORMAT)
  /* SolidWorks files contain a png */
  if(file_recovery->file_stat!=NULL &&
      file_recovery->file_stat->file_hint==&file_hint_doc)
  {
    if(header_ignored_adv(file_recovery, file_recovery_new)==0)
      return 0;
  }
  /* Don't split active MOV/MP4/HEIC/CR3 containers on embedded PNG cover art/thumbnails */
  if(file_recovery->file_stat!=NULL &&
      file_recovery->file_check!=NULL &&
      file_recovery->file_stat->file_hint==&file_hint_mov &&
      file_recovery->file_size < file_recovery->calculated_file_size)
  {
    header_ignored(file_recovery_new);
    return 0;
  }
#endif
  reset_file_recovery(file_recovery_new);
  file_recovery_new->extension=file_hint_png.extension;
  file_recovery_new->min_filesize=16;
  if(file_recovery_new->blocksize < 8)
  {
    /*@ assert valid_file_recovery(file_recovery_new); */
    return 1;
  }
  file_recovery_new->calculated_file_size=8;
  file_recovery_new->data_check=&data_check_png;
  file_recovery_new->file_check=&file_check_png;
  file_recovery_new->file_rename=&file_rename_png;
  /*@ assert valid_file_recovery(file_recovery_new); */
  return 1;
}

static void register_header_check_png(file_stat_t *file_stat)
{
  static const unsigned char jng_header[8]= { 0x8b, 'J', 'N','G', 0x0d, 0x0a, 0x1a, 0x0a};
  static const unsigned char mng_header[8]= { 0x8a, 'M', 'N','G', 0x0d, 0x0a, 0x1a, 0x0a};
  static const unsigned char png_header[8]= { 0x89, 'P', 'N','G', 0x0d, 0x0a, 0x1a, 0x0a};
  register_header_check(0, jng_header, sizeof(jng_header), &header_check_jng, file_stat);
  register_header_check(0, mng_header, sizeof(mng_header), &header_check_mng, file_stat);
  register_header_check(0, png_header, sizeof(png_header), &header_check_png, file_stat);
}
#endif
