/*

    File: phnc.c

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
#endif

#ifdef HAVE_NCURSES
#include <stdio.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#include <time.h>
#include "types.h"
#include "common.h"
#include "intrf.h"
#include "intrfn.h"
#include "filegen.h"
#include "photorec.h"
#include "phnc.h"

void photorec_info(WINDOW *window, const file_stat_t *file_stats)
{
  unsigned int i, nbr;
  unsigned int total_img = 0, total_vid = 0, total_doc = 0, total_arc = 0, total_other = 0;
  file_stat_t *new_file_stats;
  int start_y = 13;
  int box_h = LINES - start_y - 1;
  int col_w;
  int inner_w = COLS - 4;
  char sum_buf[160];

  if(file_stats == NULL || box_h < 4 || inner_w < 10)
    return;

  for(i = 0; file_stats[i].file_hint != NULL; i++);
  nbr = i;
  if(nbr == 0)
    return;

  tui_draw_box(window, start_y, 0, box_h, COLS, "Carved File Types Breakdown", 5);

  /* Compute category sums by badge label */
  for(i = 0; i < nbr; i++)
  {
    if(file_stats[i].recovered > 0 && file_stats[i].file_hint != NULL && file_stats[i].file_hint->extension != NULL)
    {
      char badge[16];
      int cpair = 10;
      tui_get_file_badge(file_stats[i].file_hint->extension, 0, badge, sizeof(badge), &cpair);
      if(strcmp(badge, "[IMG ]") == 0) total_img += file_stats[i].recovered;
      else if(strcmp(badge, "[VID ]") == 0) total_vid += file_stats[i].recovered;
      else if(strcmp(badge, "[DOC ]") == 0) total_doc += file_stats[i].recovered;
      else if(strcmp(badge, "[ARC ]") == 0) total_arc += file_stats[i].recovered;
      else total_other += file_stats[i].recovered;
    }
  }

  /* Summary Row (bounded write preserves right box border) */
  snprintf(sum_buf, sizeof(sum_buf),
           "Images: %u   Videos: %u   Docs: %u   Archives: %u   Other: %u",
           total_img, total_vid, total_doc, total_arc, total_other);
  mvwprintw(window, start_y + 1, 2, "%-*.*s", inner_w, inner_w, sum_buf);

  /* Top file extensions */
  new_file_stats = (file_stat_t*)MALLOC(nbr * sizeof(file_stat_t));
  memcpy(new_file_stats, file_stats, nbr * sizeof(file_stat_t));
  qsort(new_file_stats, nbr, sizeof(file_stat_t), sorfile_stat_ts);

  col_w = (COLS - 6) / 3;
  if(col_w < 20) col_w = 20;

  for(i = 0; i < nbr && new_file_stats[i].recovered > 0; i++)
  {
    int row = i % (box_h - 3);
    int col = i / (box_h - 3);
    int print_x = 2 + col * col_w;
    int print_y = start_y + 2 + row;
    char badge[16];
    int cpair = 10;

    if(col >= 3 || print_y >= start_y + box_h - 1 || print_x + 22 > COLS - 1)
      break;

    tui_get_file_badge(new_file_stats[i].file_hint->extension, 0, badge, sizeof(badge), &cpair);

    wmove(window, print_y, print_x);
    if(cpair != 10 && has_colors())
      wattron(window, COLOR_PAIR(cpair));
    wprintw(window, "%-6s ", badge);
    if(cpair != 10 && has_colors())
      wattroff(window, COLOR_PAIR(cpair));
    wprintw(window, "%-7.7s: %5u",
            (new_file_stats[i].file_hint->extension ? new_file_stats[i].file_hint->extension : "???"),
            new_file_stats[i].recovered);
  }
  free(new_file_stats);
}

pstatus_t photorec_progressbar(WINDOW *window, const unsigned int pass, struct ph_param *params, const uint64_t offset, const time_t current_time)
{
  const partition_t *partition = params->partition;
  const unsigned int sector_size = params->disk->sector_size;
  int key_action;
  uint64_t bytes_done = 0;
  double pct = 0.0;
  double speed_mb_s = 0.0;
  time_t elapsed_time = 0;
  time_t eta = 0;
  int block_map_h = (LINES > 28 ? 3 : 2);

  if(partition->part_size > 0 && offset >= partition->part_offset)
  {
    bytes_done = offset - partition->part_offset;
    pct = ((double)bytes_done * 100.0) / (double)partition->part_size;
    if(pct > 100.0) pct = 100.0;
    if(pct < 0.0) pct = 0.0;
  }

  if(current_time > params->real_start_time)
  {
    elapsed_time = current_time - params->real_start_time;
    if(elapsed_time > 0)
      speed_mb_s = (double)bytes_done / (1024.0 * 1024.0 * (double)elapsed_time);
    if(offset > partition->part_offset && bytes_done > 0 && bytes_done < partition->part_size)
    {
      eta = (time_t)(((double)(partition->part_size - bytes_done) * (double)elapsed_time) / (double)bytes_done);
    }
  }

  tui_draw_header(window, "PhotoRec-NG", "Recovery Dashboard");

  /* Top Box: Telemetry and Sector Block Map */
  {
    const int box_y = 3;
    const int box_h = 9;
    const int inner_w = (COLS > 4 ? COLS - 4 : 1);
    char line_buf[256];
    tui_draw_box(window, box_y, 0, box_h, COLS, "Scan Progress & Telemetry", 3);

    /* Row box_y + 1: Pass & Destination (or Bad Sector Warning) */
    if(params->io_bad_sectors > 0ULL)
    {
      snprintf(line_buf, sizeof(line_buf),
               "Pass %u | [! BAD SECTORS: %llu -- consider GNU ddrescue] | Dest: %s",
               pass, (unsigned long long)params->io_bad_sectors,
               (params->recup_dir ? params->recup_dir : ""));
      if(has_colors()) wattron(window, COLOR_PAIR(1) | A_BOLD);
      mvwprintw(window, box_y + 1, 2, "%-*.*s", inner_w, inner_w, line_buf);
      if(has_colors()) wattroff(window, COLOR_PAIR(1) | A_BOLD);
    }
    else
    {
      snprintf(line_buf, sizeof(line_buf), "Pass %u (Block: %u B) | Dest: %s",
               pass, params->blocksize, (params->recup_dir ? params->recup_dir : ""));
      mvwprintw(window, box_y + 1, 2, "%-*.*s", inner_w, inner_w, line_buf);
    }

    /* Row box_y + 2: Progress Bar & Speed */
    {
      char spd_buf[32];
      int bar_w = inner_w - 42;
      if(speed_mb_s >= 1024.0)
        snprintf(spd_buf, sizeof(spd_buf), "%5.2f GB/s", speed_mb_s / 1024.0);
      else
        snprintf(spd_buf, sizeof(spd_buf), "%5.1f MB/s", speed_mb_s);
      if(bar_w < 6)
      {
        snprintf(line_buf, sizeof(line_buf), "Progress: %5.1f%%  Speed: %s", pct, spd_buf);
        mvwprintw(window, box_y + 2, 2, "%-*.*s", inner_w, inner_w, line_buf);
      }
      else
      {
        int filled, b;
        if(bar_w > 44) bar_w = 44;
        filled = (int)(pct * (double)bar_w / 100.0);
        if(filled > bar_w) filled = bar_w;
        if(filled < 0) filled = 0;

        mvwprintw(window, box_y + 2, 2, "Progress: [");
        if(has_colors()) wattron(window, A_BOLD | COLOR_PAIR(3));
        for(b = 0; b < filled; b++)
          waddch(window, '=');
        if(filled < bar_w)
          waddch(window, '>');
        for(b = filled + 1; b < bar_w; b++)
          waddch(window, ' ');
        if(has_colors()) wattroff(window, A_BOLD | COLOR_PAIR(3));
        wprintw(window, "] %5.1f%%  Speed: %s", pct, spd_buf);
      }
    }

    /* Visual Block Map */
    tui_draw_block_map(window, box_y + 3, 2, inner_w, block_map_h, pct);

    /* Timing, Sectors & Files Carved (clamped so it never wraps at 80 cols) */
    snprintf(line_buf, sizeof(line_buf),
             "Time %02u:%02u:%02u | ETA %02u:%02u:%02u | Sec %llu/%llu | Carved: %u",
             (unsigned)(elapsed_time / 3600), (unsigned)((elapsed_time / 60) % 60), (unsigned)(elapsed_time % 60),
             (unsigned)(eta / 3600), (unsigned)((eta / 60) % 60), (unsigned)(eta % 60),
             (unsigned long long)(sector_size > 0 && offset >= partition->part_offset ? (offset - partition->part_offset) / sector_size : 0),
             (unsigned long long)(sector_size > 0 ? partition->part_size / sector_size : 0),
             params->file_nbr);
    mvwprintw(window, box_y + 3 + block_map_h + 1, 2, "%-*.*s", inner_w, inner_w, line_buf);
  }

  /* Carved Files Breakdown Box */
  photorec_info(window, params->file_stats);

  /* Hotkey footer (only list handled keys) */
  tui_draw_footer(window, "[Space/P] Pause/Resume   [Enter/S] Stop Carving");

  wrefresh(window);

  key_action = check_scan_key(window);
  if(key_action == 1)
    return PSTATUS_STOP;
  if(key_action == 4)
  {
    /* Opaque Paused Modal (clears interior to prevent background bleed-through) */
    const time_t pause_start = time(NULL);
    int modal_w = (COLS >= 60 ? 58 : (COLS > 12 ? COLS - 2 : COLS));
    int modal_h = 5;
    int modal_x = (COLS - modal_w) / 2;
    int modal_y = (LINES - modal_h) / 2;
    int my;
    const char *prompt = "Press [Space] or [P] to Resume, or [S] to Stop";
    if(modal_x < 0) modal_x = 0;
    if(modal_y < 0) modal_y = 0;

    for(my = modal_y; my < modal_y + modal_h && my < LINES; my++)
      mvwprintw(window, my, modal_x, "%*s", modal_w, "");
    tui_draw_box(window, modal_y, modal_x, modal_h, modal_w, "RECOVERY PAUSED", 1);
    if(modal_w > 4)
    {
      int plen = (int)strlen(prompt);
      int max_p = modal_w - 4;
      int px = modal_x + 2 + (plen < max_p ? (max_p - plen) / 2 : 0);
      mvwprintw(window, modal_y + 2, px, "%.*s", max_p, prompt);
    }
    wrefresh(window);

    while(1)
    {
      const int ch = wgetch(window);
      if(ch == ERR)
        return PSTATUS_STOP;
      /* Resume only on Space/P (never Enter, to prevent accidental double-Enter stop) */
      if(ch == ' ' || ch == 'p' || ch == 'P')
      {
        const time_t pause_end = time(NULL);
        if(pause_end > pause_start)
          params->real_start_time += (pause_end - pause_start);
        break;
      }
      if(ch == 'q' || ch == 'Q' || ch == 's' || ch == 'S')
        return PSTATUS_STOP;
    }
  }
  return PSTATUS_OK;
}
#endif
