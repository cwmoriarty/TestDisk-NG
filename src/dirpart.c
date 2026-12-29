/*

    File: dirpart.c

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
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
 
#include <stdio.h>
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#include "types.h"
#include "common.h"
#include "fat.h"
#include "intrf.h"
#ifdef HAVE_NCURSES
#include "intrfn.h"
#endif
#include "dir.h"
#include "dirn.h"
#include "exfat_dir.h"
#include "ext2_dir.h"
#include "fat_dir.h"
#include "apple_dir.h"
#include "legacyfs_dir.h"
#include "ntfs_dir.h"
#include "rfs_dir.h"
#include "dirpart.h"
#include "ntfs.h"
#include "adv.h"
#include "log.h"
#include "log_part.h"
#include "guardrails.h"

static void dirpart_add_wrapped(const char *prefix, const char *text)
{
  char line[80];
  const size_t max_w = 76u;
  const char *p;
  if(text == NULL || text[0] == '\0')
    return;
  if(prefix != NULL && prefix[0] != '\0')
    screen_buffer_add("%s", prefix);
  p = text;
  while(*p != '\0')
  {
    size_t rem = strlen(p);
    size_t take = rem;
    if(take > max_w)
    {
      size_t sp = max_w;
      while(sp > 20u && p[sp] != ' ')
        sp--;
      take = (p[sp] == ' ') ? sp : max_w;
    }
    if(take >= sizeof(line))
      take = sizeof(line) - 1u;
    memcpy(line, p, take);
    line[take] = '\0';
    screen_buffer_add("%s\n", line);
    p += take;
    while(*p == ' ')
      p++;
  }
}

static dir_partition_t dir_part_merge_err(const dir_partition_t cur, const dir_partition_t next)
{
  if(next==DIR_PART_OK || cur==DIR_PART_OK)
    return DIR_PART_OK;
  if(cur==DIR_PART_EIO || next==DIR_PART_EIO)
    return DIR_PART_EIO;
  if(cur==DIR_PART_ENOSYS || next==DIR_PART_ENOSYS)
    return DIR_PART_ENOSYS;
  return DIR_PART_ENOIMP;
}

static dir_partition_t dir_partition_init(disk_t *disk, const partition_t *partition, const int verbose, const int expert, dir_data_t *dir_data)
{
  dir_partition_t res=DIR_PART_ENOIMP;
  int tried_fat=0;
  int tried_ntfs=0;
  int tried_exfat=0;
  int tried_ext2=0;
  int tried_reiser=0;
  int tried_legacyfs=0;
  int tried_apple=0;
  dir_partition_t fat_prev=DIR_PART_ENOIMP;
  dir_partition_t ntfs_prev=DIR_PART_ENOIMP;
  dir_partition_t exfat_prev=DIR_PART_ENOIMP;
  dir_partition_t ext2_prev=DIR_PART_ENOIMP;
  dir_partition_t reiser_prev=DIR_PART_ENOIMP;
  dir_partition_t lfs_prev=DIR_PART_ENOIMP;
  dir_partition_t aex_prev=DIR_PART_ENOIMP;
  if(is_part_fat(partition))
  {
    tried_fat=1;
    fat_prev=dir_partition_fat_init(disk, partition, dir_data, verbose);
    res=dir_part_merge_err(res, fat_prev);
  }
  else if(is_part_ntfs(partition))
  {
    tried_ntfs=1;
    ntfs_prev=dir_partition_ntfs_init(disk, partition, dir_data, verbose, expert);
    res=dir_part_merge_err(res, ntfs_prev);
    if(res!=DIR_PART_OK)
    {
      tried_exfat=1;
      exfat_prev=dir_partition_exfat_init(disk, partition, dir_data, verbose);
      res=dir_part_merge_err(res, exfat_prev);
    }
  }
  else if(is_part_linux(partition))
  {
    tried_ext2=1;
    ext2_prev=dir_partition_ext2_init(disk, partition, dir_data, verbose);
    res=dir_part_merge_err(res, ext2_prev);
    if(res!=DIR_PART_OK)
    {
      tried_reiser=1;
      reiser_prev=dir_partition_reiser_init(disk, partition, dir_data, verbose);
      res=dir_part_merge_err(res, reiser_prev);
    }
    if(res!=DIR_PART_OK)
    {
      tried_legacyfs=1;
      lfs_prev=dir_partition_legacyfs_init(disk, partition, dir_data, verbose);
      res=dir_part_merge_err(res, lfs_prev);
    }
    if(res!=DIR_PART_OK)
    {
      tried_apple=1;
      aex_prev=dir_partition_apple_init(disk, partition, dir_data, verbose);
      res=dir_part_merge_err(res, aex_prev);
    }
  }
  if(res==DIR_PART_OK)
    return DIR_PART_OK;
  switch(partition->upart_type)
  {
    case UP_APFS:
    case UP_HFS:
    case UP_HFSP:
    case UP_HFSX:
      return tried_apple ? aex_prev : dir_partition_apple_init(disk, partition, dir_data, verbose);
    case UP_FAT12:
    case UP_FAT16:
    case UP_FAT32:
      return tried_fat ? fat_prev : dir_partition_fat_init(disk, partition, dir_data, verbose);
    case UP_EXT4:
    case UP_EXT3:
    case UP_EXT2:
      return tried_ext2 ? ext2_prev : dir_partition_ext2_init(disk, partition, dir_data, verbose);
    case UP_RFS:
    case UP_RFS2:
    case UP_RFS3:
      {
        const dir_partition_t rfs_res=tried_reiser ? reiser_prev : dir_partition_reiser_init(disk, partition, dir_data, verbose);
        if(rfs_res==DIR_PART_OK)
          return DIR_PART_OK;
        {
          const dir_partition_t lfs_res=tried_legacyfs ? lfs_prev : dir_partition_legacyfs_init(disk, partition, dir_data, verbose);
          return dir_part_merge_err(rfs_res, lfs_res);
        }
      }
    case UP_BCACHEFS:
    case UP_BTRFS:
    case UP_CRAMFS:
    case UP_EROFS:
    case UP_F2FS:
    case UP_FREEBSD:
    case UP_ISO:
    case UP_JFS:
    case UP_MINIX:
    case UP_OPENBSD:
    case UP_ROMFS:
    case UP_SQUASHFS:
    case UP_SUN:
    case UP_SYSV4:
    case UP_UDF:
    case UP_UFS:
    case UP_UFS2:
    case UP_UFS_LE:
    case UP_UFS2_LE:
    case UP_XFS:
    case UP_XFS2:
    case UP_XFS3:
    case UP_XFS4:
    case UP_XFS5:
    case UP_ZFS:
      return tried_legacyfs ? lfs_prev : dir_partition_legacyfs_init(disk, partition, dir_data, verbose);
    case UP_NTFS:
      return tried_ntfs ? ntfs_prev : dir_partition_ntfs_init(disk, partition, dir_data, verbose, expert);
    case UP_EXFAT:
      return tried_exfat ? exfat_prev : dir_partition_exfat_init(disk, partition, dir_data, verbose);
    default:
      {
        if(!tried_apple)
        {
          const dir_partition_t aex_res=dir_partition_apple_init(disk, partition, dir_data, verbose);
          if(aex_res==DIR_PART_OK)
            return DIR_PART_OK;
          res=dir_part_merge_err(res, aex_res);
        }
        if(!tried_legacyfs)
        {
          const dir_partition_t lfs_res=dir_partition_legacyfs_init(disk, partition, dir_data, verbose);
          if(lfs_res==DIR_PART_OK)
            return DIR_PART_OK;
          res=dir_part_merge_err(res, lfs_res);
        }
        return res;
      }
  }
}

dir_partition_t dir_partition(disk_t *disk, const partition_t *partition, const int verbose, const int expert, char **current_cmd)
{
  dir_data_t dir_data;
#ifdef HAVE_NCURSES
  WINDOW *window;
#endif
  dir_partition_t res;
  fflush(stderr);
  dir_data.local_dir=NULL;
  res=dir_partition_init(disk, partition, verbose, expert, &dir_data);
#ifdef HAVE_NCURSES
  window=newwin(LINES, COLS, 0, 0);	/* full screen */
  dir_data.display=window;
  aff_copy(window);
#else
  dir_data.display=NULL;
#endif
  log_info("\n");
  switch(res)
  {
    case DIR_PART_ENOIMP:
      screen_buffer_reset();
#ifdef HAVE_NCURSES
      aff_copy(window);
      wmove(window,4,0);
      aff_part(window,AFF_PART_ORDER|AFF_PART_STATUS,disk,partition);
#endif
      log_partition(disk,partition);
      screen_buffer_add("Support for this filesystem hasn't been implemented.\n");
      {
	td_media_diag_t diag;
	td_probe_encryption(disk, partition, &diag);
	if(diag.enc_type != TD_ENC_NONE && diag.summary != NULL && diag.hint != NULL)
	{
	  screen_buffer_add("\n");
	  dirpart_add_wrapped("Note: ", diag.summary);
	  dirpart_add_wrapped("", diag.hint);
	}
      }
      screen_buffer_to_log();
      if(current_cmd==NULL || *current_cmd==NULL)
      {
#ifdef HAVE_NCURSES
	screen_buffer_display(window,"",NULL);
#endif
      }
      break;
    case DIR_PART_ENOSYS:
      screen_buffer_reset();
#ifdef HAVE_NCURSES
      aff_copy(window);
      wmove(window,4,0);
      aff_part(window,AFF_PART_ORDER|AFF_PART_STATUS,disk,partition);
#endif
      log_partition(disk,partition);
      screen_buffer_add("Support for this filesystem wasn't enabled during compilation.\n");
      screen_buffer_to_log();
      if(current_cmd==NULL || *current_cmd==NULL)
      {
#ifdef HAVE_NCURSES
	screen_buffer_display(window,"",NULL);
#endif
      }
      break;
    case DIR_PART_EIO:
      screen_buffer_reset();
#ifdef HAVE_NCURSES
      aff_copy(window);
      wmove(window,4,0);
      aff_part(window,AFF_PART_ORDER|AFF_PART_STATUS,disk,partition);
#endif
      log_partition(disk,partition);
      screen_buffer_add("Can't open filesystem. Filesystem seems damaged.\n");
      {
	td_media_diag_t diag;
	td_probe_encryption(disk, partition, &diag);
	if(diag.enc_type != TD_ENC_NONE && diag.summary != NULL && diag.hint != NULL)
	{
	  screen_buffer_add("\n");
	  dirpart_add_wrapped("Note: ", diag.summary);
	  dirpart_add_wrapped("", diag.hint);
	}
      }
      screen_buffer_to_log();
      if(current_cmd==NULL || *current_cmd==NULL)
      {
#ifdef HAVE_NCURSES
	screen_buffer_display(window,"",NULL);
#endif
      }
      break;
    case DIR_PART_OK:
      {
	int recursive=0;
	int copy_files=0;
	if(current_cmd!=NULL && *current_cmd!=NULL)
	{
	  int do_continue;
	  do
	  {
	    do_continue=0;
	    skip_comma_in_command(current_cmd);
	    if(check_command(current_cmd,"recursive",9)==0)
	    {
	      recursive=1;
	      do_continue=1;
	    }
	    else if(check_command(current_cmd,"fullpathname",12)==0)
	    {
	      dir_data.param|=FLAG_LIST_PATHNAME;
	      do_continue=1;
	    }
	    else if(check_command(current_cmd, "filecopy", 8)==0)
	    {
	      copy_files=1;
	      do_continue=1;
	    }
	  } while(do_continue==1);
	}
	if(recursive>0)
	  dir_whole_partition_log(disk,partition,&dir_data,dir_data.current_inode);
	else
	{
#ifdef HAVE_NCURSES
	  dir_partition_aff(disk, partition, &dir_data, dir_data.current_inode, current_cmd);
#else
	  if(dir_data.verbose>0)
	  {
	    log_info("\ndir_partition inode=%lu\n", dir_data.current_inode);
	    log_partition(disk, partition);
	  }
	  {
	    file_info_t dir_list;
	    TD_INIT_LIST_HEAD(&dir_list.list);
	    dir_data.get_dir(disk, partition, &dir_data, dir_data.current_inode, &dir_list);
	    dir_aff_log(&dir_data, &dir_list);
	    delete_list_file(&dir_list);
	  }
#endif
	}
	if(copy_files>0)
	{
	  /* dir_whole_partition_copy() always writes to getcwd() ("."), so validate "." */
	  char resolved_dir[4096];
	  if(td_is_same_device_dest(disk, ".", resolved_dir, sizeof(resolved_dir)) && !td_get_allow_same_device())
	  {
	    td_set_filecopy_refused(1);
	    log_warning("Refusing filecopy to '%s' on the same physical device as source '%s' (pass --allow-same-device to override).\n",
		resolved_dir[0] ? resolved_dir : ".", disk->device ? disk->device : "");
	    fprintf(stderr, "Error: Destination '%s' is on the same physical device as source '%s'.\n"
			    "Run from a directory on another drive, or pass --allow-same-device to override.\n",
		resolved_dir[0] ? resolved_dir : ".", disk->device ? disk->device : "");
	  }
	  else
	  {
	    dir_whole_partition_copy(disk,partition,&dir_data,dir_data.current_inode);
	  }
	}
	dir_data.close(&dir_data);
      }
      break;
  }
#ifdef HAVE_NCURSES
  delwin(window);
  (void) clearok(stdscr, TRUE);
#ifdef HAVE_TOUCHWIN
  touchwin(stdscr);
#endif
  wrefresh(stdscr);
#endif
  fflush(stderr);
  free(dir_data.local_dir);
  return res;
}
