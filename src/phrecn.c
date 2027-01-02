/*

    File: phrecn.c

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

#if defined(DISABLED_FOR_FRAMAC)
#undef HAVE_NCURSES
#undef ENABLE_DFXML
#endif

#include <stdio.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>	/* unlink, ftruncate */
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
#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif
#include <ctype.h>      /* tolower */
#include "types.h"
#include "common.h"
#include "fnctdsk.h"
#include "intrf.h"
#ifdef HAVE_NCURSES
#include "intrfn.h"
#endif
#include <errno.h>
#ifdef HAVE_WINDEF_H
#include <windef.h>
#endif
#ifdef HAVE_WINBASE_H
#include <stdarg.h>
#include <winbase.h>
#endif
#include "dir.h"
#include "fat.h"
#include "fat_dir.h"
#include "list.h"
#include "lang.h"
#include "filegen.h"
#include "photorec.h"
#include "phreport.h"
#include "sessionp.h"
#include "phrecn.h"
#include "json_out.h"
#include "guardrails.h"
#include "log.h"
#include "log_part.h"
#include "file_tar.h"
#include "phcfg.h"
#include "pblocksize.h"
#include "askloc.h"
#include "fat_unformat.h"
#include "pnext.h"
#include "phbf.h"
#include "phnc.h"
#include "phbs.h"
#include "file_found.h"
#include "dfxml.h"
#include "poptions.h"
#include "psearchn.h"

/* #define DEBUG */
/* #define DEBUG_BF */
#define DEFAULT_IMAGE_NAME "image_remaining.dd"
#define PH_ZERO_MAP_MAX_BYTES (16U * 1024U * 1024U)

#ifndef DISABLED_FOR_FRAMAC
/* Parse a GNU ddrescue mapfile and remove every non-'+' (unrescued / bad) range
 * from list_search_space so PhotoRec-NG never wastes I/O on dead drive regions. */
static void ph_apply_ddrescue_mapfile(const char *mapfile_path, alloc_data_t *list_search_space)
{
  FILE *fp;
  char line[512];
  int saw_status_line = 0;
  uint64_t rescued_bytes = 0;
  uint64_t skipped_bytes = 0;
  unsigned long ranges_pruned = 0;

  if(mapfile_path == NULL || mapfile_path[0] == '\0')
    return;
  fp = fopen(mapfile_path, "r");
  if(fp == NULL)
  {
    log_error("Cannot open ddrescue mapfile '%s': %s\n", mapfile_path, strerror(errno));
    return;
  }
  while(fgets(line, sizeof(line), fp) != NULL)
  {
    char *p = line;
    char *end1 = NULL;
    char *end2 = NULL;
    uint64_t pos;
    uint64_t size;
    char status;

    while(*p == ' ' || *p == '\t')
      p++;
    if(*p == '#' || *p == '\n' || *p == '\r' || *p == '\0')
      continue;
    if(!saw_status_line)
    {
      /* First non-comment line is ddrescue's status line: <pos> <status> [<pass>] */
      saw_status_line = 1;
      continue;
    }
    pos = (uint64_t)strtoull(p, &end1, 0);
    if(end1 == p)
      continue;
    p = end1;
    while(*p == ' ' || *p == '\t')
      p++;
    size = (uint64_t)strtoull(p, &end2, 0);
    if(end2 == p || size == 0)
      continue;
    p = end2;
    while(*p == ' ' || *p == '\t')
      p++;
    status = *p;
    if(status == '+')
    {
      rescued_bytes += size;
    }
    else if(status == '?' || status == '*' || status == '/' || status == '-')
    {
      const uint64_t end = (pos <= UINT64_MAX - size) ? (pos + size - 1ULL) : UINT64_MAX;
      del_search_space(list_search_space, pos, end);
      skipped_bytes += size;
      ranges_pruned++;
    }
  }
  fclose(fp);
  log_info("Applied ddrescue mapfile '%s': rescued %llu bytes, skipped %llu bytes across %lu unrescued ranges.\n",
      mapfile_path, (unsigned long long)rescued_bytes, (unsigned long long)skipped_bytes, ranges_pruned);
}

/* Detect if destination directory resides on the same physical block/char device
 * being recovered, to protect users from overwriting lost data.
 * Returns 1 if recovery should abort, 0 to continue. */
static int ph_check_same_device_dest(const disk_t *disk, const char *recup_dir,
                                     const char *cmd_run, int allow_same_device)
{
  char parent_dir[2048];
  if(!td_is_same_device_dest(disk, recup_dir, parent_dir, sizeof(parent_dir)))
    return 0;

  if(allow_same_device)
  {
    log_warning("WARNING: Destination '%s' is on the same physical device as source '%s' (--allow-same-device set).\n",
        parent_dir, disk->device);
    return 0;
  }

  log_warning("WARNING: Destination '%s' is on the same physical device as source '%s'. Writing recovered files to the source drive can overwrite lost data!\n",
      parent_dir, disk->device);
#ifdef HAVE_NCURSES
  if(cmd_run == NULL)
  {
    if(ask_confirmation("WARNING: Destination is on the SAME drive as the source! Writing here may overwrite lost data. Continue anyway? (Y/N)") == 0)
      return 1;
    return 0;
  }
#endif
  fprintf(stderr, "Error: Destination '%s' is on the same physical device as source '%s'.\n"
                  "Writing recovered files to the source drive can permanently overwrite lost data.\n"
                  "Choose a destination on another drive with -o <dir>, or pass --allow-same-device to override.\n",
      parent_dir, disk->device);
  return 1;
}

/* Warn upfront if destination filesystem has less free space than the target partition
 * (or critically low < 64 MiB). Returns 1 if interactive user cancels, 0 to continue. */
static int ph_check_dest_free_space(const struct ph_param *params, const struct ph_options *options)
{
  uint64_t free_bytes = 0;
  char resolved_dir[2048];
  const uint64_t part_size = (params->partition != NULL) ? params->partition->part_size : 0ULL;
  const uint64_t low_floor = 64ULL * 1024ULL * 1024ULL;

  if(!td_get_dest_free_bytes(params->recup_dir, &free_bytes, resolved_dir, sizeof(resolved_dir)))
    return 0;
  if((part_size > 0ULL && free_bytes < part_size) || free_bytes < low_floor)
  {
    char free_buf[64];
    char part_buf[64];
    size_to_unit(free_bytes, free_buf);
    size_to_unit(part_size, part_buf);
    if(part_size > 0ULL && free_bytes < part_size)
    {
      log_warning("WARNING: Destination '%s' has %s free, smaller than target partition (%s). Carving may run out of space.\n",
          resolved_dir, free_buf, part_buf);
#ifdef HAVE_NCURSES
      if(params->cmd_run == NULL)
      {
        if(ask_confirmation("WARNING: Destination has %s free, smaller than source (%s). Continue anyway? (Y/N)",
                            free_buf, part_buf) == 0)
          return 1;
        return 0;
      }
#endif
      if(!options->json_output)
      {
        fprintf(stderr, "Warning: Destination '%s' has %s free, smaller than source (%s).\n",
                resolved_dir, free_buf, part_buf);
      }
    }
    else
    {
      log_warning("WARNING: Destination '%s' has only %s free (< 64 MiB).\n", resolved_dir, free_buf);
#ifdef HAVE_NCURSES
      if(params->cmd_run == NULL)
      {
        if(ask_confirmation("WARNING: Destination has only %s free (< 64 MiB). Continue anyway? (Y/N)", free_buf) == 0)
          return 1;
        return 0;
      }
#endif
      if(!options->json_output)
      {
        fprintf(stderr, "Warning: Destination '%s' has only %s free (< 64 MiB).\n", resolved_dir, free_buf);
      }
    }
  }
  return 0;
}
#endif

#include <signal.h>
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif
extern volatile sig_atomic_t need_to_stop;

#ifndef DISABLED_FOR_FRAMAC
static void ph_open_report_in_browser(const char *path)
{
  if(path == NULL || path[0] == '\0')
    return;
#if !defined(__MINGW32__) && !defined(_WIN32) && !defined(DJGPP) && defined(HAVE_UNISTD_H)
  {
    pid_t pid = fork();
    if(pid == 0)
    {
      int devnull = open("/dev/null", O_RDWR);
      if(devnull >= 0)
      {
        (void)dup2(devnull, STDIN_FILENO);
        (void)dup2(devnull, STDOUT_FILENO);
        (void)dup2(devnull, STDERR_FILENO);
        if(devnull > 2)
          close(devnull);
      }
#if defined(__APPLE__)
      execlp("open", "open", path, (char *)NULL);
#else
      execlp("xdg-open", "xdg-open", path, (char *)NULL);
#endif
      _exit(127);
    }
  }
#endif
}
#endif

static int interface_cannot_create_file(void);

#ifdef HAVE_NCURSES
static void recovery_finished(const struct ph_param *params, const pstatus_t ind_stop)
{
  disk_t *disk = params->disk;
  const partition_t *partition = params->partition;
  const unsigned int file_nbr = params->file_nbr;
  const char *recup_dir = params->recup_dir;
  const ph_report_ctx_t *report = params->report;
  const char *report_html = ph_report_html_path(report);
  int next_y = 12;
  aff_copy(stdscr);
  wmove(stdscr,4,0);
  wprintw(stdscr,"%s", disk->description_short(disk));
  mvwaddstr(stdscr,5,0,msg_PART_HEADER_LONG);
  wmove(stdscr,6,0);
  aff_part(stdscr,AFF_PART_ORDER|AFF_PART_STATUS, disk, partition);
  wmove(stdscr,9,0);
  wclrtoeol(stdscr);
  if(report != NULL)
  {
    char vol_buf[64];
    const unsigned int total_files = (ph_report_total_count(report) > file_nbr)
        ? ph_report_total_count(report) : file_nbr;
    size_to_unit(ph_report_total_bytes(report), vol_buf);
    wprintw(stdscr,"%u files saved (%s, %u unique, %u dup) in %s.\n",
        total_files, vol_buf, ph_report_unique_count(report), ph_report_duplicate_count(report), recup_dir);
  }
  else
  {
    wprintw(stdscr,"%u files saved in %s directory.\n", file_nbr, recup_dir);
  }
  wmove(stdscr,10,0);
  wclrtoeol(stdscr);
  switch(ind_stop)
  {
    case PSTATUS_OK:
      wprintw(stdscr,"Recovery completed.");
      break;
    case PSTATUS_STOP:
      if(params->disk != NULL && params->disk->io_fatal_errno != 0)
        wprintw(stdscr,"Recovery stopped: source drive disconnected or unreadable (%s).",
                strerror(params->disk->io_fatal_errno));
      else if(params->io_user_aborted != 0)
        wprintw(stdscr,"Recovery stopped due to drive read errors.");
      else
        wprintw(stdscr,"Recovery aborted by the user.");
      break;
    case PSTATUS_EACCES:
      wprintw(stdscr,"Cannot create file in current directory.");
      break;
    case PSTATUS_ENOSPC:
      wprintw(stdscr,"Cannot write file, no space left.");
      break;
  }
  if((ind_stop == PSTATUS_OK || ind_stop == PSTATUS_STOP) &&
     report_html != NULL && report_html[0] != '\0')
  {
    const int max_path_w = (COLS > 24) ? (COLS - 18) : 20;
    wmove(stdscr, next_y++, 0);
    wclrtoeol(stdscr);
    wprintw(stdscr, "Dossier : %.*s", max_path_w, report_html);
    wmove(stdscr, next_y++, 0);
    wclrtoeol(stdscr);
#if defined(__APPLE__)
    wprintw(stdscr, "Open    : open \"%.*s\"", max_path_w, report_html);
#else
    wprintw(stdscr, "Open    : xdg-open \"%.*s\"", max_path_w, report_html);
#endif
    next_y++;
  }
  if(params->io_bad_sectors > 0ULL && next_y < 20)
  {
    wmove(stdscr, next_y++, 0);
    wclrtoeol(stdscr);
    if(has_colors()) wattron(stdscr, COLOR_PAIR(1) | A_BOLD);
    wprintw(stdscr, "I/O Warn: %llu bad sector(s) encountered -- image drive first with GNU ddrescue.",
            (unsigned long long)params->io_bad_sectors);
    if(has_colors()) wattroff(stdscr, COLOR_PAIR(1) | A_BOLD);
  }
  if(params->diag_summary != NULL && next_y < 20)
  {
    wmove(stdscr, next_y++, 0);
    wclrtoeol(stdscr);
    if(has_colors()) wattron(stdscr, COLOR_PAIR(4) | A_BOLD);
    wprintw(stdscr, "Diagnosis: %s", params->diag_summary);
    if(has_colors()) wattroff(stdscr, COLOR_PAIR(4) | A_BOLD);
    if(params->diag_hint != NULL && next_y < 21)
    {
      wmove(stdscr, next_y++, 0);
      wclrtoeol(stdscr);
      wprintw(stdscr, "Next step: %s", params->diag_hint);
    }
  }
  wmove(stdscr,22,0);
  wclrtoeol(stdscr);
  if((ind_stop == PSTATUS_OK || ind_stop == PSTATUS_STOP) &&
     report_html != NULL && report_html[0] != '\0')
  {
    wattrset(stdscr, A_REVERSE);
    waddstr(stdscr,"[ O: Open Dossier ]");
    wattroff(stdscr, A_REVERSE);
    waddstr(stdscr,"  ");
  }
  wattrset(stdscr, A_REVERSE);
  waddstr(stdscr,"[ Quit ]");
  wattroff(stdscr, A_REVERSE);
  wrefresh(stdscr);
  log_flush();
  while(1)
  {
    switch(wgetch(stdscr))
    {
      case 'o':
      case 'O':
	if((ind_stop == PSTATUS_OK || ind_stop == PSTATUS_STOP) &&
	   report_html != NULL && report_html[0] != '\0')
	  ph_open_report_in_browser(report_html);
	break;
      case ERR:
      case KEY_ENTER:
#ifdef PADENTER
      case PADENTER:
#endif
      case '\n':
      case '\r':
      case 'q':
      case 'Q':
	return;
    }
  }
}
#endif

#if defined(HAVE_NCURSES) && (defined(__CYGWIN__) || defined(__MINGW32__))
static int interface_cannot_create_file(void)
{
  static const struct MenuItem menuMain[]=
  {
    { 'C', "Continue", "Continue the recovery."},
    { 'Q', "Quit", "Abort the recovery."},
    { 0,NULL,NULL}
  };
  unsigned int menu=0;
  int car;
  aff_copy(stdscr);
  wmove(stdscr,4,0);
  wprintw(stdscr,"PhotoRec-NG has been unable to create new file.");
  wmove(stdscr,5,0);
  wprintw(stdscr,"This problem may be due to antivirus blocking write access while scanning files created by PhotoRec-NG.");
  wmove(stdscr,6,0);
  wprintw(stdscr,"If possible, temporarily disable your live antivirus protection.");
  car= wmenuSelect_ext(stdscr, 23, INTER_MAIN_Y, INTER_MAIN_X, menuMain, 10,
      "CQ", MENU_VERT | MENU_VERT_WARN | MENU_BUTTON, &menu,NULL);
  if(car=='c' || car=='C')
    return 0;
  return 1;
}
#else
/*@ assigns \nothing; */
static int interface_cannot_create_file(void)
{
  return 1;
}
#endif

#ifdef HAVE_NCURSES
/*@
  @ requires valid_read_string(filename);
  @ requires \valid_read(list_search_space);
  @*/
static void gen_image(const char *filename, disk_t *disk, const alloc_data_t *list_search_space)
{
  struct td_list_head *search_walker = NULL;
  const unsigned int buffer_size=64*512;
  FILE *out;
  unsigned char *buffer;
  if(td_list_empty(&list_search_space->list))
    return ;
  if(!(out=fopen(filename,"w+b")))
    return ;
  buffer=(unsigned char *)MALLOC(buffer_size);
  td_list_for_each(search_walker, &list_search_space->list)
  {
    uint64_t offset;
    alloc_data_t *current_search_space;
    current_search_space=td_list_entry(search_walker, alloc_data_t, list);
    for(offset=current_search_space->start; offset <= current_search_space->end; offset+=buffer_size)
    {
      const unsigned int read_size=(current_search_space->end - offset + 1 < buffer_size ?
	  current_search_space->end - offset + 1 : buffer_size);
      disk->pread(disk, buffer, read_size, offset);
      if(fwrite(buffer, read_size, 1, out)<1)
      {
	log_critical("Cannot write to file %s: %s\n", filename, strerror(errno));
	free(buffer);
	fclose(out);
	return ;
      }
    }
  }
  free(buffer);
  fclose(out);
}
#endif

int photorec(struct ph_param *params, const struct ph_options *options, alloc_data_t *list_search_space)
{
  pstatus_t ind_stop=PSTATUS_OK;
  const unsigned int blocksize_is_known=params->blocksize;
  /*@ assert valid_read_string(params->recup_dir); */
  params_reset(params, options);
  params->filter_min_size = options->min_size;
  params->filter_max_size = options->max_size;
  params->filter_ext_spec = options->only_subext_spec;
  params->dry_run_bytes = 0ULL;
  params->dry_run_files = 0u;
  /*@ assert valid_read_string(params->recup_dir); */
#ifndef DISABLED_FOR_FRAMAC
  if(options->mapfile_path != NULL && options->mapfile_path[0] != '\0')
    ph_apply_ddrescue_mapfile(options->mapfile_path, list_search_space);
  params->zero_map = NULL;
  params->zero_map_chunks = 0;
  if(params->disk != NULL && params->disk->disk_real_size > 0)
  {
    const uint64_t nchunks = (params->disk->disk_real_size + ((1ULL << 20) - 1ULL)) >> 20;
    const uint64_t map_bytes = (nchunks + 3ULL) >> 2;
    if(map_bytes > 0 && map_bytes <= PH_ZERO_MAP_MAX_BYTES)
    {
      params->zero_map = (uint8_t *)calloc((size_t)map_bytes, 1);
      if(params->zero_map != NULL)
        params->zero_map_chunks = (size_t)nchunks;
    }
  }
#endif
  if(params->cmd_run!=NULL && params->cmd_run[0]!='\0')
  {
    skip_comma_in_command(&params->cmd_run);
    /*@ assert valid_read_string(params->recup_dir); */
#ifndef DISABLED_FOR_FRAMAC
    if(check_command(&params->cmd_run,"status=unformat",15)==0)
    {
      params->status=STATUS_UNFORMAT;
    }
    else if(check_command(&params->cmd_run,"status=find_offset",18)==0)
    {
      params->status=STATUS_FIND_OFFSET;
    }
    else if(check_command(&params->cmd_run,"status=ext2_on_bf",17)==0)
    {
      params->status=STATUS_EXT2_ON_BF;
    }
    else if(check_command(&params->cmd_run,"status=ext2_on_save_everything",30)==0)
    {
      params->status=STATUS_EXT2_ON_SAVE_EVERYTHING;
    }
    else if(check_command(&params->cmd_run,"status=ext2_on",14)==0)
    {
      params->status=STATUS_EXT2_ON;
    }
    else if(check_command(&params->cmd_run,"status=ext2_off_bf",18)==0)
    {
      params->status=STATUS_EXT2_OFF_BF;
    }
    else if(check_command(&params->cmd_run,"status=ext2_off_save_everything",31)==0)
    {
      params->status=STATUS_EXT2_OFF_SAVE_EVERYTHING;
    }
    else if(check_command(&params->cmd_run,"status=ext2_off",15)==0)
    {
      params->status=STATUS_EXT2_OFF;
    }
#endif
  }
  else
  {
#ifdef HAVE_NCURSES
    if(options->expert>0 &&
	ask_confirmation("Try to unformat a FAT filesystem (Y/N)")!=0)
      params->status=STATUS_UNFORMAT;
#endif
  }
  /*@ assert valid_read_string(params->recup_dir); */
  screen_buffer_reset();
#ifndef DISABLED_FOR_FRAMAC
  log_info("\nAnalyse\n");
  log_partition(params->disk, params->partition);
#endif
  /*@ assert valid_read_string(params->recup_dir); */
#ifndef DISABLED_FOR_FRAMAC
  if(options->dry_run)
  {
    uint64_t start_offset = 0;
    struct td_list_head *sw;
    unsigned int j;
    int first_ext = 1;
    if(blocksize_is_known > 0)
    {
      ind_stop = PSTATUS_OK;
      if(!td_list_empty(&list_search_space->list))
        start_offset = (td_list_first_entry(&list_search_space->list, alloc_data_t, list))->start % params->blocksize;
    }
    else
    {
      ind_stop = photorec_find_blocksize(params, options, list_search_space);
      params->blocksize = find_blocksize(list_search_space, params->disk->sector_size, &start_offset);
    }
    if(ind_stop == PSTATUS_OK)
      update_blocksize(params->blocksize, list_search_space, start_offset);
    td_list_for_each(sw, &list_search_space->list)
    {
      const alloc_data_t *sp = td_list_entry_const(sw, const alloc_data_t, list);
      if(sp->file_stat != NULL && sp->file_stat->file_hint != NULL)
      {
        const uint64_t span = (sp->end >= sp->start) ? (sp->end - sp->start + 1ULL) : 0ULL;
        const uint64_t est = (sp->file_stat->file_hint->max_filesize > 0 && span > sp->file_stat->file_hint->max_filesize)
            ? sp->file_stat->file_hint->max_filesize : span;
        if((options->min_size > 0 && est < options->min_size) ||
           (options->max_size > 0 && est > options->max_size))
          continue;
        params->dry_run_files++;
        params->dry_run_bytes += est;
        sp->file_stat->recovered++;
      }
    }
    {
      const time_t now_t = time(NULL);
      const long long elapsed = (now_t >= params->real_start_time) ? (long long)(now_t - params->real_start_time) : 0LL;
      if(options->json_output)
      {
        fputs("{\n  \"tool\": \"photorec-ng\",\n  \"version\": ", stdout);
        json_write_escaped_str(stdout, VERSION);
        fputs(",\n  \"command\": \"dry-run\",\n  \"dry_run\": true,\n  \"device\": ", stdout);
        json_write_escaped_str(stdout, params->disk ? params->disk->device : NULL);
        fprintf(stdout, ",\n  \"blocksize\": %u,\n  \"estimated_files\": %u,\n  \"estimated_bytes\": %llu,\n  \"bad_sectors\": %llu,\n  \"elapsed_sec\": %lld,\n  \"by_extension\": {",
                params->blocksize, params->dry_run_files,
                (unsigned long long)params->dry_run_bytes,
                (unsigned long long)params->io_bad_sectors, elapsed);
        if(params->file_stats != NULL)
        {
          for(j = 0; params->file_stats[j].file_hint != NULL; j++)
          {
            if(params->file_stats[j].recovered > 0)
            {
              if(!first_ext)
                fputc(',', stdout);
              first_ext = 0;
              fputs("\n    ", stdout);
              json_write_escaped_str(stdout, params->file_stats[j].file_hint->extension);
              fprintf(stdout, ": %u", params->file_stats[j].recovered);
            }
          }
        }
        if(!first_ext)
          fputs("\n  ", stdout);
        fputs("}\n}\n", stdout);
        fflush(stdout);
      }
      else
      {
        char sz_buf[64];
        size_to_unit(params->dry_run_bytes, sz_buf);
        printf("Dry run complete (no files written): %u candidate files (~%s, blocksize %u B, %lld s)\n",
               params->dry_run_files, sz_buf, params->blocksize, elapsed);
        if(params->file_stats != NULL)
        {
          for(j = 0; params->file_stats[j].file_hint != NULL; j++)
          {
            if(params->file_stats[j].recovered > 0)
              printf("  %-10s %u\n", params->file_stats[j].file_hint->extension, params->file_stats[j].recovered);
          }
        }
      }
    }
    free_search_space(list_search_space);
    free(params->zero_map);
    params->zero_map = NULL;
    params->zero_map_chunks = 0;
    free(params->file_stats);
    params->file_stats = NULL;
    free_header_check();
    return 0;
  }
  if(ph_check_same_device_dest(params->disk, params->recup_dir, params->cmd_run, options->allow_same_device) != 0 ||
     ph_check_dest_free_space(params, options) != 0)
  {
    params->exit_status = 1;
    free_search_space(list_search_space);
    free(params->zero_map);
    params->zero_map = NULL;
    params->zero_map_chunks = 0;
    free(params->file_stats);
    params->file_stats = NULL;
    free_header_check();
    return 1;
  }
#endif
  /* make the first recup_dir */
  params->dir_num=photorec_mkdir(params->recup_dir, params->dir_num);
#ifndef DISABLED_FOR_FRAMAC
  {
    char check_dir[2048];
    struct stat dir_st;
    snprintf(check_dir, sizeof(check_dir), "%s.%u", params->recup_dir, params->dir_num);
    if(stat(check_dir, &dir_st) != 0 || !S_ISDIR(dir_st.st_mode))
    {
      const int mk_err = errno;
      log_critical("Cannot create recovery directory '%s': %s\n", check_dir, strerror(mk_err));
      fprintf(stderr, "Error: Cannot create recovery directory '%s': %s\n", check_dir, strerror(mk_err));
      params->exit_status = 1;
      free_search_space(list_search_space);
      free(params->zero_map);
      params->zero_map = NULL;
      params->zero_map_chunks = 0;
      free(params->file_stats);
      params->file_stats = NULL;
      free_header_check();
      return 1;
    }
  }
#endif
#ifndef DISABLED_FOR_FRAMAC
  {
    const int is_resumed = (params->status != STATUS_FIND_OFFSET && params->status != STATUS_UNFORMAT);
    params->report = (!options->no_report)
        ? ph_report_create(params->recup_dir, params->dir_num, options->dedup, options->organize)
        : NULL;
    if(params->report != NULL)
    {
      (void)ph_report_load_prior_session(
          params->report,
          params->disk ? params->disk->device : NULL,
          params->partition ? params->partition->part_offset : 0ULL,
          params->dir_num,
          is_resumed);
    }
  }
#endif

#ifdef ENABLE_DFXML
  /* Open the XML output file */
  xml_open(params->recup_dir, params->dir_num);
  xml_setup(params->disk, params->partition);
#endif
  
  /*@
    @ loop invariant valid_ph_param(params);
    @*/
  for(params->pass=0; params->status!=STATUS_QUIT; params->pass++)
  {
    const unsigned int old_file_nbr=params->file_nbr;
#ifndef DISABLED_FOR_FRAMAC
    log_info("Pass %u (blocksize=%u) ", params->pass, params->blocksize);
    log_info("%s\n", status_to_name(params->status));
#endif

#ifdef HAVE_NCURSES
    aff_copy(stdscr);
    wmove(stdscr, 4, 0);
    wprintw(stdscr, "%s", params->disk->description_short(params->disk));
    mvwaddstr(stdscr, 5, 0, msg_PART_HEADER_LONG);
    wmove(stdscr, 6, 0);
    aff_part(stdscr, AFF_PART_ORDER|AFF_PART_STATUS, params->disk, params->partition);
    wmove(stdscr, 22, 0);
    wattrset(stdscr, A_REVERSE);
    waddstr(stdscr, "  Stop  ");
    wattroff(stdscr, A_REVERSE);
    wrefresh(stdscr);
#endif
    switch(params->status)
    {
      case STATUS_UNFORMAT:
#ifndef DISABLED_FOR_FRAMAC
	ind_stop=fat_unformat(params, options, list_search_space);
#endif
	params->blocksize=blocksize_is_known;
	break;
      case STATUS_FIND_OFFSET:
#ifndef DISABLED_FOR_FRAMAC
	{
	  uint64_t start_offset=0;
	  if(blocksize_is_known>0)
	  {
	    ind_stop=PSTATUS_OK;
	    if(!td_list_empty(&list_search_space->list))
	      start_offset=(td_list_first_entry(&list_search_space->list, alloc_data_t, list))->start % params->blocksize;
	  }
	  else
	  {
	    ind_stop=photorec_find_blocksize(params, options, list_search_space);
	    params->blocksize=find_blocksize(list_search_space, params->disk->sector_size, &start_offset);
	  }
#ifdef HAVE_NCURSES
	  if(options->expert>0)
	    menu_choose_blocksize(&params->blocksize, &start_offset, params->disk->sector_size);
#endif
	  update_blocksize(params->blocksize, list_search_space, start_offset);
	}
#else
	params->blocksize=512;
#endif
	break;
      case STATUS_EXT2_ON_BF:
      case STATUS_EXT2_OFF_BF:
#ifndef DISABLED_FOR_FRAMAC
	ind_stop=photorec_bf(params, options, list_search_space);
#endif
	break;
      default:
	ind_stop=photorec_aux(params, options, list_search_space);
	break;
    }
    session_save(list_search_space, params, options);
    if(need_to_stop!=0)
      ind_stop=PSTATUS_STOP;
    switch(ind_stop)
    {
      case PSTATUS_ENOSPC:
	{ /* no more space */
	  log_critical("Destination out of free space during recovery.\n");
#ifdef HAVE_NCURSES
	  if(params->cmd_run != NULL || options->json_output)
	  {
	    fprintf(stderr, "Error: Destination drive is full (no space left on device).\n");
	    params->exit_status = 1;
	    params->status = STATUS_QUIT;
	    break;
	  }
	  {
	    char dst_directory[4096];
	    char *res;
	    strncpy(dst_directory, params->recup_dir, sizeof(dst_directory)-1);
	    dst_directory[4095]='\0';
	    res=strrchr(dst_directory, '/');
	    if(res!=NULL)
	      *res='\0';
	    ask_location(dst_directory, sizeof(dst_directory), "Warning: not enough free space available. Please select a destination to save the recovered files to.\nDo not choose to write the files to the same partition they were stored on.", "");
	    if(dst_directory[0]=='\0')
	    {
	      params->exit_status = 1;
	      params->status=STATUS_QUIT;
	    }
	    else
	    {
	      free(params->recup_dir);
	      params->recup_dir=(char *)MALLOC(strlen(dst_directory)+1+strlen(DEFAULT_RECUP_DIR)+1);
	      strcpy(params->recup_dir, dst_directory);
	      if(strcmp(params->recup_dir,"/")!=0)
	        strcat(params->recup_dir,"/");
	      strcat(params->recup_dir,DEFAULT_RECUP_DIR);
	      /* Create the directory and re-check same-device safety */
	      if(ph_check_same_device_dest(params->disk, params->recup_dir, params->cmd_run, options->allow_same_device) != 0)
	      {
	        params->exit_status = 1;
	        params->status=STATUS_QUIT;
	      }
	      else
	      {
	        params->dir_num=photorec_mkdir(params->recup_dir,params->dir_num);
#ifndef DISABLED_FOR_FRAMAC
	        ph_report_update_dir(params->report, params->recup_dir, params->dir_num);
#endif
	      }
	    }
	  }
#else
	  params->exit_status = 1;
	  params->status=STATUS_QUIT;
#endif
	}
	break;
      case PSTATUS_EACCES:
	params->exit_status = 1;
	if(params->cmd_run != NULL || options->json_output || interface_cannot_create_file()!=0)
	  params->status=STATUS_QUIT;
	break;
      case PSTATUS_STOP:
	if(session_save(list_search_space, params, options) < 0)
	{
	  /* Failed to save the session! */
#ifdef HAVE_NCURSES
	  if(need_to_stop!=0 || params->io_user_aborted!=0 || params->cmd_run!=NULL || options->json_output ||
	     ask_confirmation("PhotoRec-NG has been unable to save its session status. Answer Y to really Quit, N to resume the recovery")!=0)
#endif
	    params->status=STATUS_QUIT;
	}
	else
	{
	  log_flush();
#ifdef HAVE_NCURSES
	  if(need_to_stop!=0 || params->io_user_aborted!=0 || params->cmd_run!=NULL || options->json_output ||
	     ask_confirmation("Answer Y to really Quit, N to resume the recovery")!=0)
#endif
	    params->status=STATUS_QUIT;
	}
	if(params->io_user_aborted != 0 && (params->cmd_run != NULL || (params->disk != NULL && params->disk->io_fatal_errno != 0)))
	  params->exit_status = 1;
	break;
      case PSTATUS_OK:
	status_inc(params, options);
	if(params->status==STATUS_QUIT)
	  unlink("photorec.ses");
	break;
    }
#ifndef DISABLED_FOR_FRAMAC
    {
      const time_t current_time=time(NULL);
      log_info("Elapsed time %uh%02um%02us\n",
          (unsigned)((current_time-params->real_start_time)/60/60),
          (unsigned)((current_time-params->real_start_time)/60%60),
          (unsigned)((current_time-params->real_start_time)%60));
    }
    update_stats(params->file_stats, list_search_space);
    if(params->pass>0)
    {
      log_info("Pass %u +%u file%s\n",params->pass,params->file_nbr-old_file_nbr,(params->file_nbr-old_file_nbr<=1?"":"s"));
      write_stats_log(params->file_stats);
    }
    log_flush();
#endif
  }
#ifdef HAVE_NCURSES
  if(options->expert>0 && !td_list_empty(&list_search_space->list))
  {
    char msg[256];
    uint64_t data_size=0;
    struct td_list_head *search_walker = NULL;
    td_list_for_each(search_walker, &list_search_space->list)
    {
      const alloc_data_t *current_search_space;
      current_search_space=td_list_entry(search_walker, alloc_data_t, list);
      data_size += current_search_space->end - current_search_space->start + 1;
    }
    snprintf(msg, sizeof(msg),
	"Create an image_remaining.dd (%u MB) file with the unknown data (Answer N if not sure) (Y/N)",
	(unsigned int)(data_size/1000/1000));
    if(ask_confirmation("%s", msg)!=0)
    {
      char *filename;
      char *res;
      char *dst_path=strdup(params->recup_dir);
      res=strrchr(dst_path, '/');
      if(res!=NULL)
	*res='\0';
      else
      {
	dst_path[0]='.';
	dst_path[1]='\0';
      }
      filename=(char *)MALLOC(strlen(dst_path) + 1 + strlen(DEFAULT_IMAGE_NAME) + 1);
      strcpy(filename, dst_path);
      if(strcmp(params->recup_dir,"/")!=0)
	strcat(filename, "/");
      strcat(filename, DEFAULT_IMAGE_NAME);
      gen_image(filename, params->disk, list_search_space);
      free(filename);
      free(dst_path);
    }
  }
#endif
  info_list_search_space(list_search_space, NULL, params->disk->sector_size, options->keep_corrupted_file, options->verbose);
  /* Free memory */
  free_search_space(list_search_space);
#ifndef DISABLED_FOR_FRAMAC
  if(params->disk != NULL && params->disk->total_bad_sectors > params->io_bad_sectors)
    params->io_bad_sectors = params->disk->total_bad_sectors;
  {
    td_media_diag_t diag;
    const unsigned int total_recovered = (params->report != NULL && ph_report_total_count(params->report) > params->file_nbr)
        ? ph_report_total_count(params->report) : params->file_nbr;
    int only_luks_headers = 0;
    if(total_recovered > 0u &&
       (params->report == NULL || ph_report_resumed_count(params->report) == 0u) &&
       params->file_stats != NULL)
    {
      unsigned int si;
      int saw_luks = 0;
      int saw_other = 0;
      for(si = 0u; params->file_stats[si].file_hint != NULL; si++)
      {
        if(params->file_stats[si].recovered > 0u)
        {
          const char *ext = params->file_stats[si].file_hint->extension;
          if(ext != NULL && strcmp(ext, "luks") == 0)
            saw_luks = 1;
          else
            saw_other = 1;
        }
      }
      if(saw_luks && !saw_other)
        only_luks_headers = 1;
    }
    if(total_recovered == 0u || only_luks_headers)
    {
      td_diagnose_zero_files(params->disk, params->partition,
                             params->scan_total_bytes, params->scan_zero_bytes, params->scan_ff_bytes,
                             params->scan_byte_hist, params->scan_hist_samples,
                             params->io_bad_sectors, &diag);
      params->diag_valid = (params->scan_total_bytes > 0ULL || diag.entropy_bits > 0.0 ||
                            diag.zero_pct > 0.0 || diag.ff_pct > 0.0) ? 1 : 0;
      params->diag_zero_pct = diag.zero_pct;
      params->diag_ff_pct = diag.ff_pct;
      params->diag_entropy_bits = diag.entropy_bits;
      params->diag_cause = diag.cause_code;
      params->diag_summary = diag.summary;
      params->diag_hint = diag.hint;
      if(diag.summary != NULL)
        log_info("Media diagnosis: %s (%s)\n", diag.summary, diag.hint ? diag.hint : "");
    }
    else if(params->scan_total_bytes > 0ULL)
    {
      params->diag_valid = 1;
      params->diag_zero_pct = (100.0 * (double)params->scan_zero_bytes) / (double)params->scan_total_bytes;
      params->diag_ff_pct = (100.0 * (double)params->scan_ff_bytes) / (double)params->scan_total_bytes;
      if(params->diag_zero_pct > 100.0) params->diag_zero_pct = 100.0;
      if(params->diag_ff_pct > 100.0) params->diag_ff_pct = 100.0;
      params->diag_entropy_bits = td_compute_entropy_bits(params->scan_byte_hist, params->scan_hist_samples);
    }
  }
  if(params->report != NULL)
  {
    const time_t end_t = time(NULL);
    if(ph_report_finalize(params->report, params, options, end_t) != 0)
    {
      log_error("Failed writing recovery dossier files (disk full or permission denied).\n");
      fprintf(stderr, "Warning: Failed to finalize recovery dossier in %s.%u.\n",
              params->recup_dir, params->dir_num);
      params->exit_status = 1;
    }
    else if(options->open_report && !options->dry_run)
    {
      ph_open_report_in_browser(ph_report_html_path(params->report));
    }
  }
  if(options->progress_json)
  {
    const time_t end_t = time(NULL);
    const long long elapsed = (end_t >= params->real_start_time) ? (long long)(end_t - params->real_start_time) : 0LL;
    const uint64_t total_b = (params->partition != NULL) ? params->partition->part_size : 0ULL;
    const double mb_s = (elapsed > 0 && total_b > 0) ? ((double)total_b / (1024.0 * 1024.0 * (double)elapsed)) : 0.0;
    fprintf(stderr,
            "{\"event\":\"done\",\"tool\":\"photorec-ng\",\"phase\":\"done\",\"pass\":%u,"
            "\"bytes_done\":%llu,\"bytes_total\":%llu,\"pct\":100.00,\"mb_s\":%.2f,\"eta_sec\":0,"
            "\"files\":%u,\"bad_sectors\":%llu}\n",
            params->pass, (unsigned long long)total_b, (unsigned long long)total_b,
            mb_s, params->file_nbr, (unsigned long long)params->io_bad_sectors);
    fflush(stderr);
  }
#endif
#ifdef HAVE_NCURSES
  if(params->cmd_run==NULL)
    recovery_finished(params, ind_stop);
#endif
  if(options->json_output)
  {
    const time_t end_t = time(NULL);
    const long long elapsed = (end_t >= params->real_start_time) ? (long long)(end_t - params->real_start_time) : 0LL;
    unsigned int j;
    int first_ext = 1;
    fputs("{\n  \"tool\": \"photorec-ng\",\n  \"version\": ", stdout);
    json_write_escaped_str(stdout, VERSION);
    fputs(",\n  \"device\": ", stdout);
    json_write_escaped_str(stdout, params->disk ? params->disk->device : NULL);
    fputs(",\n  \"recup_dir\": ", stdout);
    json_write_escaped_str(stdout, params->recup_dir);
    if(params->report != NULL)
    {
      fputs(",\n  \"report_html\": ", stdout);
      json_write_escaped_str(stdout, ph_report_html_path(params->report));
      fputs(",\n  \"manifest_json\": ", stdout);
      json_write_escaped_str(stdout, ph_report_manifest_path(params->report));
      fputs(",\n  \"sha256sums\": ", stdout);
      json_write_escaped_str(stdout, ph_report_sha256_path(params->report));
      fprintf(stdout, ",\n  \"total_bytes\": %llu,\n  \"prior_files_preserved\": %u,\n  \"unique_files\": %u,\n  \"duplicates_found\": %u,\n  \"duplicates_removed\": %u,\n  \"bytes_saved\": %llu",
              (unsigned long long)ph_report_total_bytes(params->report),
              ph_report_resumed_count(params->report),
              ph_report_unique_count(params->report),
              ph_report_duplicate_count(params->report),
              ph_report_removed_count(params->report),
              (unsigned long long)ph_report_bytes_saved(params->report));
    }
    fprintf(stdout, ",\n  \"blocksize\": %u,\n  \"files_recovered\": %u,\n  \"bad_sectors\": %llu,\n  \"elapsed_sec\": %lld",
            params->blocksize,
            (params->report != NULL && ph_report_resumed_count(params->report) > 0u)
                ? ph_report_total_count(params->report) : params->file_nbr,
            (unsigned long long)params->io_bad_sectors, elapsed);
    if(params->diag_valid)
    {
      const unsigned int z10 = (unsigned int)(params->diag_zero_pct * 10.0 + 0.5);
      const unsigned int f10 = (unsigned int)(params->diag_ff_pct * 10.0 + 0.5);
      const unsigned int e100 = (unsigned int)(params->diag_entropy_bits * 100.0 + 0.5);
      fprintf(stdout, ",\n  \"zero_pct\": %u.%u,\n  \"ff_pct\": %u.%u,\n  \"entropy_bits\": %u.%02u",
              z10 / 10u, z10 % 10u, f10 / 10u, f10 % 10u, e100 / 100u, e100 % 100u);
    }
    if(params->diag_cause != NULL)
    {
      fputs(",\n  \"likely_cause\": ", stdout);
      json_write_escaped_str(stdout, params->diag_cause);
      fputs(",\n  \"likely_cause_summary\": ", stdout);
      json_write_escaped_str(stdout, params->diag_summary);
      fputs(",\n  \"likely_cause_hint\": ", stdout);
      json_write_escaped_str(stdout, params->diag_hint);
    }
    fputs(",\n  \"by_extension\": {", stdout);
    if(params->report != NULL && ph_report_resumed_count(params->report) > 0u)
    {
      if(ph_report_write_by_extension(stdout, params->report) > 0)
        first_ext = 0;
    }
    else if(params->file_stats != NULL)
    {
      for(j = 0; params->file_stats[j].file_hint != NULL; j++)
      {
        if(params->file_stats[j].recovered > 0)
        {
          if(!first_ext)
            fputc(',', stdout);
          first_ext = 0;
          fputs("\n    ", stdout);
          json_write_escaped_str(stdout, params->file_stats[j].file_hint->extension);
          fprintf(stdout, ": %u", params->file_stats[j].recovered);
        }
      }
    }
    if(!first_ext)
      fputs("\n  ", stdout);
    fputs("}\n}\n", stdout);
    fflush(stdout);
  }
#ifndef DISABLED_FOR_FRAMAC
  ph_report_destroy(params->report);
  params->report = NULL;
  free(params->zero_map);
  params->zero_map = NULL;
  params->zero_map_chunks = 0;
#endif
  free(params->file_stats);
  params->file_stats=NULL;
  free_header_check();
#ifdef ENABLE_DFXML
  xml_shutdown();
  xml_close();
#endif
  return 0;
}

#ifdef HAVE_NCURSES
void interface_options_photorec_ncurses(struct ph_options *options)
{
  unsigned int menu = 7;
  struct MenuItem menuOptions[]=
  {
    { 'P', NULL, "Validate recovered file structure and headers" },
    { 'K',NULL,"Keep corrupted files"},
    { 'S',NULL,"Try to skip ext2/ext3/ext4 indirect blocks"},
    { 'E',NULL,"Provide additional controls"},
    { 'L',NULL,"Use less RAM when carving large disks"},
    { 'D',NULL,"Remove exact SHA-256 duplicates"},
    { 'O',NULL,"Sort into category/YYYY-MM folders"},
    { 'Q',"Quit","Return to main menu"},
    { 0, NULL, NULL }
  };
  while (1)
  {
    int car;
    int real_key;
    switch(options->paranoid)
    {
      case 0:
	menuOptions[0].name="Paranoid : No";
	break;
      case 1:
	menuOptions[0].name="Paranoid : Yes (Brute force disabled)";
	break;
      default:
	menuOptions[0].name="Paranoid : Yes (Brute force enabled)";
	break;
    }
    menuOptions[1].name=options->keep_corrupted_file?"Keep corrupted files : Yes":"Keep corrupted files : No";
    menuOptions[2].name=options->mode_ext2?"ext2/ext3/ext4 mode : Yes":"ext2/ext3/ext4 mode : No";
    menuOptions[3].name=options->expert?"Expert mode : Yes":"Expert mode : No";
    menuOptions[4].name=options->lowmem?"Low memory : Yes":"Low memory : No";
    menuOptions[5].name=options->dedup?"Deduplicate : Yes":"Deduplicate : No";
    menuOptions[6].name=options->organize?"Organize : Yes":"Organize : No";
    aff_copy(stdscr);
    car=wmenuSelect_ext(stdscr, 23, INTER_OPTION_Y, INTER_OPTION_X, menuOptions, 0, "PKSELDOQ", MENU_VERT|MENU_VERT_ARROW2VALID, &menu,&real_key);
    switch(car)
    {
      case 'p':
      case 'P':
	if(options->paranoid<2)
	  options->paranoid++;
	else
	  options->paranoid=0;
	break;
      case 'k':
      case 'K':
	options->keep_corrupted_file=!options->keep_corrupted_file;
	break;
      case 's':
      case 'S':
	options->mode_ext2=!options->mode_ext2;
	break;
      case 'e':
      case 'E':
	options->expert=!options->expert;
	break;
      case 'l':
      case 'L':
	options->lowmem=!options->lowmem;
	break;
      case 'd':
      case 'D':
	options->dedup=!options->dedup;
	break;
      case 'o':
      case 'O':
	options->organize=!options->organize;
	break;
      case key_ESC:
      case 'q':
      case 'Q':
	interface_options_photorec_log(options);
	return;
    }
  }
}

#define INTER_FSELECT_X	0
#define INTER_FSELECT_Y	(LINES-2)
#define INTER_FSELECT	(LINES-10)

void interface_file_select_ncurses(file_enable_t *files_enable)
{
  int current_element_num=0;
  int offset=0;
  int old_LINES=0;	/* Screen will be cleared */
  unsigned int menu=0;
  int enable_status=files_enable[0].enable;
  static const struct MenuItem menuAdv[]=
  {
    {'q',"Quit","Return to main menu"},
    {0,NULL,NULL}
  };
  log_info("\nInterface File Select\n");
  while(1)
  {
    int i;
    int command;
    if(old_LINES!=LINES)
    {
      aff_copy(stdscr);
      wmove(stdscr,4,0);
      wprintw(stdscr,"PhotoRec-NG will try to locate the following files");
      current_element_num=0;
      offset=0;
      old_LINES=LINES;
    }
    wmove(stdscr,5,0);
    wclrtoeol(stdscr);
    wmove(stdscr,5,4);
    if(offset>0)
      wprintw(stdscr,"Previous");
    for(i=offset; i<offset+INTER_FSELECT && files_enable[i].file_hint!=NULL; i++)
    {
      wmove(stdscr,6+i-offset,0);
      wclrtoeol(stdscr);	/* before addstr for BSD compatibility */
      if(i==current_element_num)
      {
	wattrset(stdscr, A_REVERSE);
	wprintw(stdscr,">[%c] %-4s %s", (files_enable[i].enable==0?' ':'X'),
	    (files_enable[i].file_hint->extension!=NULL?
	     files_enable[i].file_hint->extension:""),
	    files_enable[i].file_hint->description);
	wattroff(stdscr, A_REVERSE);
      }
      else
      {
	wprintw(stdscr," [%c] %-4s %s", (files_enable[i].enable==0?' ':'X'),
	    (files_enable[i].file_hint->extension!=NULL?
	     files_enable[i].file_hint->extension:""),
	    files_enable[i].file_hint->description);
      }
    }
    wmove(stdscr,6+INTER_FSELECT,4);
    wclrtoeol(stdscr);	/* before addstr for BSD compatibility */
    if(files_enable[i].file_hint!=NULL)
      wprintw(stdscr,"Next");
    wmove(stdscr,6+INTER_FSELECT+1,0);
    wclrtoeol(stdscr);
    wprintw(stdscr,"Press ");
    if(has_colors())
      wbkgdset(stdscr,' ' | A_BOLD | COLOR_PAIR(0));
    wprintw(stdscr,"s");
    if(has_colors())
      wbkgdset(stdscr,' ' | COLOR_PAIR(0));
    if(enable_status==0)
      wprintw(stdscr," for default selection, ");
    else
      wprintw(stdscr," to disable all file families, ");
    if(has_colors())
      wbkgdset(stdscr,' ' | A_BOLD | COLOR_PAIR(0));
    wprintw(stdscr,"b");
    if(has_colors())
      wbkgdset(stdscr,' ' | COLOR_PAIR(0));
    wprintw(stdscr," to save the settings");
    command = wmenuSelect(stdscr, LINES-1, INTER_FSELECT_Y, INTER_FSELECT_X, menuAdv, 8,
	"q", MENU_BUTTON | MENU_ACCEPT_OTHERS, menu);
    switch(command)
    {
      case KEY_UP:
      case '8':
	if(current_element_num>0)
	  current_element_num--;
	break;
      case KEY_PPAGE:
      case '9':
	for(i=0; i<INTER_FSELECT-1 && current_element_num>0; i++)
	  current_element_num--;
	break;
      case KEY_DOWN:
      case '2':
	if(files_enable[current_element_num+1].file_hint!=NULL)
	  current_element_num++;
	break;
      case KEY_NPAGE:
      case '3':
	for(i=0; i<INTER_FSELECT-1 && files_enable[current_element_num+1].file_hint!=NULL; i++)
	  current_element_num++;
	break;
      case KEY_RIGHT:
      case '+':
      case ' ':
      case KEY_LEFT:
      case '-':
      case 'x':
      case 'X':
      case '4':
      case '5':
      case '6':
	files_enable[current_element_num].enable=1-files_enable[current_element_num].enable;
	break;
      case 's':
      case 'S':
	{
	  enable_status=1-enable_status;
	  if(enable_status==0)
	  {
	    file_enable_t *file_enable;
	    for(file_enable=&files_enable[0];file_enable->file_hint!=NULL;file_enable++)
	      file_enable->enable=0;
	  }
	  else
	    reset_array_file_enable(files_enable);
	}
	break;
      case 'b':
      case 'B':
	if(file_options_save(files_enable)<0)
	{
	  display_message("Failed to save the settings.");
	}
	else
	{
	  display_message("Settings recorded successfully.");
	}
	break;
      case 'q':
      case 'Q':
	return;
    }
    if(current_element_num<offset)
      offset=current_element_num;
    if(current_element_num>=offset+INTER_FSELECT)
      offset=current_element_num-INTER_FSELECT+1;
  }
}
#endif
