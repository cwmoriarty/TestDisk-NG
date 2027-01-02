/*

    File: exfat_dir.c

    Copyright (C) 2011 Christophe GRENIER <grenier@cgsecurity.org>
  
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
#include <ctype.h>
#ifdef HAVE_ICONV_H
#include <iconv.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_TIME_H
#include <time.h>
#endif
#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#include <errno.h>
#include "types.h"
#include "common.h"
#include "exfat.h"
#include "lang.h"
#include "intrf.h"
#include "dir.h"
#include "exfat_dir.h"
#include "log.h"
#include "setdate.h"
#include "fat.h"

#define EXFAT_MKMODE(a,m) ((m & ((a & ATTR_RO) ? LINUX_S_IRUGO|LINUX_S_IXUGO : LINUX_S_IRWXUGO)) | ((a & ATTR_DIR) ? LINUX_S_IFDIR : LINUX_S_IFREG))
struct exfat_dir_struct
{
  struct exfat_super_block*boot_sector;
#ifdef HAVE_ICONV
  iconv_t cd;
#endif
  /* 1-sector FAT lookup cache (avoids malloc+pread per cluster) */
  unsigned char *fat_cache_buf;
  uint64_t fat_cache_sec;
  int fat_cache_valid;
  /* Allocation Bitmap (0x81) for accurate deleted-file cluster skipping */
  unsigned char *alloc_bitmap;
  uint64_t alloc_bitmap_bytes;
};


static int exfat_dir(disk_t *disk, const partition_t *partition, dir_data_t *dir_data, const unsigned long int first_cluster, file_info_t *dir_list);
static copy_file_t exfat_copy(disk_t *disk, const partition_t *partition, dir_data_t *dir_data, const file_info_t *file);
static void dir_partition_exfat_close(dir_data_t *dir_data);

#if 0
static inline void exfat16_towchar(wchar_t *dst, const uint8_t *src, size_t len)
{
	while (len--) {
		*dst++ = src[0] | (src[1] << 8);
		src += 2;
	}
}
#endif

#ifdef HAVE_ICONV
static int exfat_ucstoutf8(iconv_t cd, const unsigned char *ins, const unsigned int ins_len, char **outs, const unsigned int outs_len)
{
  const char *inp;
  char *outp;
  size_t inb_left, outb_left;
  if (cd == (iconv_t)(-1))
    return -1;

  outp = *outs;
  inp = (const char *)ins;
  inb_left = ins_len;
  outb_left = outs_len - 1;   // reserve 1 byte for NUL

  if (iconv(cd, (char **)&inp, &inb_left, &outp, &outb_left) == (size_t)(-1))
  {
    // Regardless of the value of errno
    log_error("exfat_ucstoutf8: iconv failed %s\n", strerror(errno));
    return -1;
  }
  *outp = '\0';
  return 0;
}
#else
/*
 *              Convert a UTF-16LE text to UTF-8
 *      Note : wcstombs() not used because on Linux it fails for characters
 *      not present in current locale
 *      Returns size or zero for invalid input
 */

static unsigned int makeutf8(char *utf8, const char *utf16, int length)
{
        int i;
        unsigned int size;
        unsigned int rem;
        enum { BASE, SURR, ERR } state;

        size = 0;
        rem = 0;
        state = BASE;
        for (i=0; i<2*length; i+=2) {
                switch (state) {
                case BASE :
                        if (utf16[i+1] & 0xf8) {
                                if ((utf16[i+1] & 0xf8) == 0xd8) {
                                        if (utf16[i+1] & 4)
                                                state = ERR;
                                        else {
                                                utf8[size++] = 0xf0 + (utf16[i+1] & 7)
                                                                    + ((utf16[i] & 0xc0) == 0xc0);
                                                utf8[size++] = 0x80 + (((utf16[i] + 64) >> 2) & 63);
                                                rem = utf16[i] & 3;
                                                state = SURR;
                                        }
                                } else {
                                        utf8[size++] = 0xe0 + ((utf16[i+1] >> 4) & 15);
                                        utf8[size++] = 0x80
                                                + ((utf16[i+1] & 15) << 2)
                                                + ((utf16[i] >> 6) & 3);
                                        utf8[size++] = 0x80 + (utf16[i] & 63);
                                }
                        } else
                                if ((utf16[i] & 0x80) || utf16[i+1]) {
                                        utf8[size++] = 0xc0
                                                + ((utf16[i+1] & 15) << 2)
                                                + ((utf16[i] >> 6) & 3);
                                        utf8[size++] = 0x80 + (utf16[i] & 63);
                                } else
                                        utf8[size++] = utf16[i];
                        break;
                case SURR :
                        if ((utf16[i+1] & 0xfc) == 0xdc) {
                                utf8[size++] = 0x80 + (rem << 4)
                                                 + ((utf16[i+1] & 3) << 2)
                                                 + ((utf16[i] >> 6) & 3);
                                utf8[size++] = 0x80 + (utf16[i] & 63);
                                state = BASE;
                        } else
                                state = ERR;
                        break;
                case ERR :
                        break;
                }
        }
        utf8[size] = 0;
        if (state != BASE)
                state = ERR;
        return (state == ERR ? 0 : size);
}
#endif

#define ATTR_RO      1  /* read-only */
#define ATTR_HIDDEN  2  /* hidden */
#define ATTR_SYS     4  /* system */
#define ATTR_DIR     16 /* directory */
#define ATTR_ARCH    32 /* archived */

static unsigned int exfat_get_next_cluster(disk_t *disk_car, const partition_t *partition, struct exfat_dir_struct *ls, const uint64_t offset, const unsigned int cluster)
{
  const unsigned int ss = disk_car->sector_size;
  const uint64_t offset_s = (uint64_t)cluster / (ss / 4U);
  const unsigned int offset_o = (unsigned int)(cluster % (ss / 4U));
  if(ls->fat_cache_buf == NULL)
    ls->fat_cache_buf = (unsigned char *)MALLOC(ss);
  if(!ls->fat_cache_valid || ls->fat_cache_sec != offset_s)
  {
    if((unsigned)disk_car->pread(disk_car, ls->fat_cache_buf, ss,
          partition->part_offset + offset + offset_s * ss) != ss)
    {
      log_error("exfat_get_next_cluster read error\n");
      ls->fat_cache_valid = 0;
      return 0;
    }
    ls->fat_cache_sec = offset_s;
    ls->fat_cache_valid = 1;
  }
  /* 0x00000000: free cluster
   * 0xFFFFFFF7: bad cluster
   * 0xFFFFFFFF: EOC End of cluster
   */
  return td_read_le32(ls->fat_cache_buf + offset_o * 4U);
}

static int exfat_bitmap_is_allocated(const struct exfat_dir_struct *ls, const unsigned int cluster)
{
  if(ls->alloc_bitmap == NULL || cluster < 2U)
    return 0;
  {
    const uint64_t bit_idx = (uint64_t)(cluster - 2U);
    const uint64_t byte_idx = bit_idx >> 3;
    if(byte_idx >= ls->alloc_bitmap_bytes)
      return 0;
    return (ls->alloc_bitmap[byte_idx] >> (bit_idx & 7U)) & 1;
  }
}

static int dir_exfat_aux(const unsigned char*buffer, const unsigned int size, const dir_data_t *dir_data, file_info_t *dir_list)
{
#ifdef HAVE_ICONV
  const struct exfat_dir_struct *ls=(const struct exfat_dir_struct*)dir_data->private_dir_data;
#endif
  /*
   * 0x83 Volume label
   * 0x81 Allocation bitmap
   * 0x82 Upcase tabel
   * 0x85 File			-> 0x05
   * 0xC0 Stream extension	-> 0x40
   * 0xC1 File name extension	-> 0x41
   * 0xA0 Volume GUID
   * 0xA1 TexFAT padding
   * 0xE2 Windows CE ACL
   *
   */
  file_info_t *current_file=NULL;
  unsigned int offset=0;
  unsigned int sec_count=0;
  uint8_t current_inuse=0;
  for(offset=0; offset<size; offset+=0x20)
  {
    const uint8_t etype = buffer[offset];
    if(etype == 0x00)
      break;
    if((etype & 0x80)==0 &&
	(dir_data->param & FLAG_LIST_DELETED)!=FLAG_LIST_DELETED)
      continue;
    if((etype & 0x7f)==0x05)
    { /* File directory entry */
      const struct exfat_file_entry *entry=(const struct exfat_file_entry *)&buffer[offset];
      file_info_t *new_file=(file_info_t *)MALLOC(sizeof(*new_file));
      sec_count=entry->sec_count;
      current_inuse=(uint8_t)(etype & 0x80);
      new_file->name=(char *)MALLOC(1024);
      new_file->name[0]=0;
      new_file->st_ino=0;
      new_file->st_mode = EXFAT_MKMODE(le16(entry->attr),(LINUX_S_IRWXUGO & ~(LINUX_S_IWGRP|LINUX_S_IWOTH)));
      new_file->st_uid=0;
      new_file->st_gid=0;
      new_file->st_size=0;
      new_file->td_atime=date_dos2unix(le16(entry->atime),le16(entry->adate));
      new_file->td_ctime=date_dos2unix(le16(entry->ctime),le16(entry->cdate));
      new_file->td_mtime=date_dos2unix(le16(entry->mtime),le16(entry->mdate));
      new_file->status=(current_inuse ? 0 : FILE_STATUS_DELETED);
      current_file=new_file;
      td_list_add_tail(&new_file->list, &dir_list->list);
    }
    else if(sec_count>0 && current_file!=NULL && (uint8_t)(etype & 0x80) == current_inuse)
    {
      if((etype & 0x7f)==0x40)
      {
	/* Stream extension */
	const struct exfat_stream_ext_entry *entry=(const struct exfat_stream_ext_entry*)&buffer[offset];
	const uint64_t data_len = le64(entry->data_length);
	const uint64_t valid_len = le64(entry->valid_data_length);
	current_file->st_size = (valid_len > 0 && valid_len <= data_len) ? valid_len : data_len;
	current_file->st_ino = le32(entry->first_cluster);
	if((entry->sec_flags & 0x02U) != 0)
	  current_file->status |= FILE_STATUS_CONTIGUOUS;
      }
      else if((etype & 0x7f)==0x41)
      {
	char *outs;
	unsigned int i;
	unsigned int j;
	for(j=0;
	    j<960 && current_file->name[j]!='\0';
	    j++);
	for(i=2;
	    i<32 && (buffer[offset+i]!=0 || buffer[offset+i+1]!=0);
	    i+=2);
	i-=2;
	outs=&current_file->name[j];
#ifdef HAVE_ICONV
	if(i > 0 && exfat_ucstoutf8(ls->cd, &buffer[offset+2], i, &outs, 1024-j) < 0)
	{
	  unsigned int k;
	  for(k=2; k<2+i && j < 1023; k+=2)
	    current_file->name[j++]=(char)buffer[offset+k];
	  current_file->name[j]='\0';
	}
#else
	if(i > 0 && j + (i / 2U) * 3U + 1U < 1024U)
	  makeutf8(outs, (const char *)&buffer[offset+2], (int)(i / 2U));
#endif
      }
      sec_count--;
    }
    else if(sec_count > 0)
    {
      sec_count = 0;
      current_file = NULL;
    }
  }
  return 0;
}

typedef enum {exFAT_FOLLOW_CLUSTER, exFAT_NEXT_FREE_CLUSTER, exFAT_NEXT_CLUSTER} exfat_method_t;

static int is_EOC(const unsigned int cluster)
{
  return(cluster==0xFFFFFFFF);
}

#define EXFAT_DIR_MAX_BYTES (32U * 1024U * 1024U)
static int exfat_dir(disk_t *disk, const partition_t *partition, dir_data_t *dir_data, const unsigned long int first_cluster, file_info_t *dir_list)
{
  struct exfat_dir_struct *ls=(struct exfat_dir_struct*)dir_data->private_dir_data;
  const struct exfat_super_block*exfat_header=ls->boot_sector;
  const unsigned int cluster_shift=exfat_header->block_per_clus_bits + exfat_header->blocksize_bits;
  const uint64_t cluster_bytes = 1ULL << cluster_shift;
  unsigned int nbr_cluster_max = (unsigned int)(EXFAT_DIR_MAX_BYTES / cluster_bytes);
  unsigned int cluster;
  unsigned char *buffer_dir;
  unsigned int nbr_cluster;
  const uint64_t total_clusters=le32(exfat_header->total_clusters);
  exfat_method_t exfat_meth=exFAT_FOLLOW_CLUSTER;
  int stop=0;
  const uint64_t start_exfat1=(uint64_t)le32(exfat_header->fat_blocknr) << exfat_header->blocksize_bits;
  if(nbr_cluster_max < 1U)
    nbr_cluster_max = 1U;
  if(nbr_cluster_max > 1024U)
    nbr_cluster_max = 1024U;
  buffer_dir=(unsigned char *)MALLOC((size_t)(cluster_bytes * nbr_cluster_max));
  if(first_cluster<2)
    cluster=le32(exfat_header->rootdir_clusnr);
  else
    cluster=(unsigned int)first_cluster;
  memset(buffer_dir, 0, (size_t)(cluster_bytes * nbr_cluster_max));
  nbr_cluster=0;
  while(!is_EOC(cluster) && cluster>=2 && (uint64_t)cluster <= total_clusters + 1ULL && nbr_cluster<nbr_cluster_max && stop==0)
  {
    unsigned char *dst_slot = buffer_dir + (uint64_t)nbr_cluster * cluster_bytes;
    if((uint64_t)exfat_read_cluster(disk, partition, exfat_header, dst_slot, cluster) != cluster_bytes)
    {
      log_error("exFAT: Can't read directory cluster.\n");
      stop=1;
    }
    if(stop==0)
    {
      /* Check if this cluster already ends with an end-of-directory (0x00) entry */
      int has_eod = 0;
      {
        uint64_t off;
        for(off = 0; off < cluster_bytes; off += 0x20U)
        {
          if(dst_slot[off] == 0x00)
          {
            has_eod = 1;
            break;
          }
        }
      }
      if(exfat_meth==exFAT_FOLLOW_CLUSTER)
      {
	const unsigned int next_cluster=exfat_get_next_cluster(disk, partition, ls, start_exfat1, cluster);
	if((next_cluster>=2 && (uint64_t)next_cluster <= total_clusters + 1ULL) ||
	    is_EOC(next_cluster))
	  cluster=next_cluster;
	else if(next_cluster==0)
	{
	  /* exFAT directories with NoFatChain=1 leave FAT entries as 0; continue contiguously if no 0x00 EOD marker yet */
	  if(!has_eod && (uint64_t)(cluster + 1U) <= total_clusters + 1ULL)
	    exfat_meth = exFAT_NEXT_CLUSTER;
	  else
	    cluster = 0;
	}
	else
	  exfat_meth=exFAT_NEXT_CLUSTER;		/* exFAT is corrupted, don't trust it */
      }
      if(exfat_meth==exFAT_NEXT_CLUSTER)
      {
	if(has_eod)
	  cluster = 0;
	else
	  cluster++;
      }
      nbr_cluster++;
    }
  }
  if(nbr_cluster>0)
    dir_exfat_aux(buffer_dir, (unsigned int)(cluster_bytes * nbr_cluster), dir_data, dir_list);
  free(buffer_dir);
  return 0;
}

dir_partition_t dir_partition_exfat_init(disk_t *disk, const partition_t *partition, dir_data_t *dir_data, const int verbose)
{
  struct exfat_dir_struct *ls;
  struct exfat_super_block *exfat_header;
  set_secwest();
  /* Load boot sector */
  exfat_header=(struct exfat_super_block *)MALLOC(0x200);
  if(disk->pread(disk, exfat_header, 0x200, partition->part_offset) != 0x200)
  {
    log_error("Can't read exFAT boot sector.\n");
    free(exfat_header);
    return DIR_PART_EIO;
  }
  if(le16(exfat_header->signature)!=0xAA55 ||
      memcmp(exfat_header->oem_id, "EXFAT   ", sizeof(exfat_header->oem_id))!=0 ||
      exfat_header->blocksize_bits < 9U || exfat_header->blocksize_bits > 12U ||
      exfat_header->block_per_clus_bits > 25U - exfat_header->blocksize_bits)
  {
    log_error("Not a valid exFAT boot sector.\n");
    free(exfat_header);
    return DIR_PART_EIO;
  }
  ls=(struct exfat_dir_struct *)MALLOC(sizeof(*ls));
  memset(ls, 0, sizeof(*ls));
  ls->boot_sector=exfat_header;
#ifdef HAVE_ICONV
  if ((ls->cd = iconv_open("UTF-8", "UTF-16LE")) == (iconv_t)(-1))
  {
    log_error("dir_partition_exfat_init: iconv_open failed\n");
  }
#endif
  /* Preload Allocation Bitmap (0x81) from root directory if <= 16 MiB so deleted-file recovery skips live NoFatChain clusters */
  {
    const unsigned int cshift = exfat_header->block_per_clus_bits + exfat_header->blocksize_bits;
    const uint64_t cbytes = 1ULL << cshift;
    const uint64_t total_clusters = le32(exfat_header->total_clusters);
    const unsigned int root_clus = le32(exfat_header->rootdir_clusnr);
    if(root_clus >= 2U && (uint64_t)root_clus <= total_clusters + 1ULL && cbytes <= (32ULL << 20))
    {
      unsigned char *rbuf = (unsigned char *)malloc((size_t)cbytes);
      if(rbuf != NULL && (uint64_t)exfat_read_cluster(disk, partition, exfat_header, rbuf, root_clus) == cbytes)
      {
        uint64_t off;
        for(off = 0; off < cbytes; off += 0x20U)
        {
          if(rbuf[off] == 0x00)
            break;
          if(rbuf[off] == 0x81)
          {
            const struct exfat_alloc_bitmap_entry *bm = (const struct exfat_alloc_bitmap_entry *)&rbuf[off];
            const uint64_t bsize = le64(bm->data_length);
            unsigned int bclus = le32(bm->first_cluster);
            if(bsize > 0 && bsize <= (16ULL << 20) && bclus >= 2U && (uint64_t)bclus <= total_clusters + 1ULL)
            {
              unsigned char *bdata = (unsigned char *)calloc(1, (size_t)bsize);
              if(bdata != NULL)
              {
                const uint64_t start_fat = (uint64_t)le32(exfat_header->fat_blocknr) << exfat_header->blocksize_bits;
                unsigned char *ctmp = (unsigned char *)malloc((size_t)cbytes);
                uint64_t got = 0;
                int ok = (ctmp != NULL);
                while(ok && got < bsize && bclus >= 2U && (uint64_t)bclus <= total_clusters + 1ULL)
                {
                  const uint64_t take = (bsize - got < cbytes) ? (bsize - got) : cbytes;
                  unsigned int nxt;
                  if((uint64_t)exfat_read_cluster(disk, partition, exfat_header, ctmp, bclus) != cbytes)
                  {
                    ok = 0;
                    break;
                  }
                  memcpy(bdata + got, ctmp, (size_t)take);
                  got += take;
                  nxt = exfat_get_next_cluster(disk, partition, ls, start_fat, bclus);
                  if(nxt >= 2U && (uint64_t)nxt <= total_clusters + 1ULL)
                    bclus = nxt;
                  else if(nxt == 0U)
                    bclus++;
                  else
                    break;
                }
                free(ctmp);
                if(ok && got == bsize)
                {
                  ls->alloc_bitmap = bdata;
                  ls->alloc_bitmap_bytes = bsize;
                }
                else
                  free(bdata);
              }
            }
            break;
          }
        }
      }
      free(rbuf);
    }
  }
#ifdef DEBUG_EXFAT
  log_info("start_sector=%llu\n", (long long unsigned)le64(exfat_header->start_sector));
  log_info("nr_sectors  =%llu\n", (long long unsigned)le64(exfat_header->nr_sectors));
  log_info("fat_blocknr =%u\n",le32(exfat_header->fat_blocknr));
  log_info("fat_block_counts=%u\n", le32(exfat_header->fat_block_counts));
  log_info("clus_blocknr=%u\n",	le32(exfat_header->clus_blocknr));
  log_info("total_clusters=%u\n",	le32(exfat_header->total_clusters));
  log_info("rootdir_clusnr=%u\n",	le32(exfat_header->rootdir_clusnr));
  log_info("serial_number=0x%08x\n", le32(exfat_header->serial_number));
  log_info("state=0x%x\n",	le16(exfat_header->state));
  log_info("blocksize_bits=%u\n",	exfat_header->blocksize_bits);
  log_info("block_per_clus_bits=%u\n",	exfat_header->block_per_clus_bits);
  log_info("number_of_fats=%u\n",		exfat_header->number_of_fats);
  log_info("drive_select=0x%x\n",		exfat_header->drive_select);
  log_info("allocated_percent=%u\n",	exfat_header->allocated_percent);
#endif
  strncpy(dir_data->current_directory,"/",sizeof(dir_data->current_directory));
  dir_data->current_inode=0;
  dir_data->param=FLAG_LIST_DELETED;
  dir_data->verbose=verbose;
  dir_data->capabilities=CAPA_LIST_DELETED;
  dir_data->copy_file=&exfat_copy;
  dir_data->close=&dir_partition_exfat_close;
  dir_data->local_dir=NULL;
  dir_data->private_dir_data=ls;
  dir_data->get_dir=&exfat_dir;
  return DIR_PART_OK;
}

static void dir_partition_exfat_close(dir_data_t *dir_data)
{
  struct exfat_dir_struct *ls=(struct exfat_dir_struct*)dir_data->private_dir_data;
  free(ls->boot_sector);
  free(ls->fat_cache_buf);
  free(ls->alloc_bitmap);
#ifdef HAVE_ICONV
  if (ls->cd != (iconv_t)(-1))
    iconv_close(ls->cd);
#endif
  free(ls);
}

static copy_file_t exfat_copy(disk_t *disk, const partition_t *partition, dir_data_t *dir_data, const file_info_t *file)
{
  char *new_file = NULL;
  FILE *f_out;
  struct exfat_dir_struct *ls=(struct exfat_dir_struct*)dir_data->private_dir_data;
  const struct exfat_super_block *exfat_header=ls->boot_sector;
  const unsigned int cluster_shift=exfat_header->block_per_clus_bits + exfat_header->blocksize_bits;
  const uint64_t cluster_bytes = 1ULL << cluster_shift;
  unsigned char *buffer_file=(unsigned char *)MALLOC((size_t)cluster_bytes);
  unsigned int cluster;
  uint64_t file_size=file->st_size;
  exfat_method_t exfat_meth=((file->status & FILE_STATUS_CONTIGUOUS) != 0)
    ? exFAT_NEXT_CLUSTER : exFAT_FOLLOW_CLUSTER;
  uint64_t start_exfat1;
  uint64_t clus_blocknr;
  uint64_t total_clusters;
  copy_file_t res = CP_OK;
  f_out=fopen_local(&new_file, dir_data->local_dir, dir_data->current_directory);
  if(!f_out)
  {
    const int open_err = errno;
    log_critical("Can't create file %s: %s\n", (new_file ? new_file : dir_data->current_directory), strerror(open_err));
    free(new_file);
    free(buffer_file);
    if(open_err == ENOSPC
#ifdef EDQUOT
       || open_err == EDQUOT
#endif
      )
      return CP_NOSPACE;
    return CP_CREATE_FAILED;
  }
  cluster = (unsigned int)file->st_ino;
  start_exfat1=(uint64_t)le32(exfat_header->fat_blocknr) << exfat_header->blocksize_bits;
  clus_blocknr=le32(exfat_header->clus_blocknr);
  total_clusters=le32(exfat_header->total_clusters);
  if((file->status & FILE_STATUS_DELETED) != 0 && (file->status & FILE_STATUS_CONTIGUOUS) == 0)
  {
    /* Deleted file with FAT chain cleared: prefer free clusters via Allocation Bitmap */
    exfat_meth = exFAT_FOLLOW_CLUSTER;
  }
  log_trace("exfat_copy dst=%s first_cluster=%u (%llu) size=%llu contig=%d\n", new_file,
      cluster,
      (long long unsigned)((((uint64_t)(cluster >= 2 ? cluster - 2 : 0)) << exfat_header->block_per_clus_bits) + clus_blocknr),
      (long long unsigned)file_size,
      (file->status & FILE_STATUS_CONTIGUOUS) ? 1 : 0);

  while(cluster>=2U && (uint64_t)cluster <= total_clusters + 1ULL && file_size>0)
  {
    unsigned int toread = (unsigned int)cluster_bytes;
    if ((uint64_t)toread > file_size)
      toread = (unsigned int)file_size;
    memset(buffer_file, 0, toread);
    if((unsigned)exfat_read_cluster(disk, partition, exfat_header, buffer_file, cluster) < toread)
    {
      log_error("exfat_copy: Can't read cluster %u.\n", cluster);
    }
    if(fwrite(buffer_file, 1, toread, f_out) != toread)
    {
      log_error("exfat_copy: no space left on destination.\n");
      res = CP_NOSPACE;
      break;
    }
    file_size -= toread;
    if(file_size>0)
    {
      if(exfat_meth==exFAT_FOLLOW_CLUSTER)
      {
	const unsigned int next_cluster=exfat_get_next_cluster(disk, partition, ls, start_exfat1, cluster);
	if(next_cluster>=2U && (uint64_t)next_cluster <= total_clusters + 1ULL)
	  cluster=next_cluster;
	else if(cluster==file->st_ino && next_cluster==0)
	  exfat_meth = ((file->status & FILE_STATUS_DELETED) != 0)
	    ? exFAT_NEXT_FREE_CLUSTER : exFAT_NEXT_CLUSTER;
	else
	  exfat_meth=exFAT_NEXT_CLUSTER;		/* exFAT is corrupted, don't trust it */
      }
      if(exfat_meth==exFAT_NEXT_CLUSTER)
	cluster++;
      else if(exfat_meth==exFAT_NEXT_FREE_CLUSTER)
      {	/* Deleted file clusters: skip clusters still allocated in Allocation Bitmap or FAT */
	while((uint64_t)(++cluster) <= total_clusters + 1ULL &&
	    (exfat_bitmap_is_allocated(ls, cluster) ||
	     exfat_get_next_cluster(disk, partition, ls, start_exfat1, cluster)!=0));
      }
    }
  }
  if(fclose(f_out) != 0 && res == CP_OK)
  {
    const int close_err = errno;
    res = (close_err == ENOSPC
#ifdef EDQUOT
           || close_err == EDQUOT
#endif
          ) ? CP_NOSPACE : CP_CLOSE_FAILED;
  }
  if(res != CP_OK)
    unlink(new_file);
  else
    set_date(new_file, file->td_atime, file->td_mtime);
  free(new_file);
  free(buffer_file);
  return res;
}
