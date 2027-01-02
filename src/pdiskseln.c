/*

    File: pdiskseln.c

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

#if defined(__CYGWIN__) || defined(__MINGW32__) || defined(DJGPP) || !defined(HAVE_GETEUID)
#undef SUDO_BIN
#endif

#if defined(DISABLED_FOR_FRAMAC)
#undef HAVE_NCURSES
#endif

#include <stdio.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>	/* geteuid */
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#include "types.h"
#include "common.h"
#include "intrf.h"
#if defined(HAVE_NCURSES)
#include "intrfn.h"
#endif
#include "dir.h"
#include "list.h"
#include "filegen.h"
#include "photorec.h"
#include "sessionp.h"
#include "partauto.h"
#include "log.h"
#include "pdisksel.h"
#include "pdiskseln.h"
#include "ppartseln.h"
#include "hidden.h"
#include "hiddenn.h"
#include "nodisk.h"
#include "chgarch.h"
#include "chgarchn.h"
#include "autoset.h"
#include "guardrails.h"
#include "pwizard.h"

#if defined(HAVE_NCURSES)
#define NBR_DISK_MAX 		(LINES-6-8)
#define INTER_DISK_X		0
#define INTER_DISK_Y		(8+NBR_DISK_MAX)
#define INTER_NOTE_Y		(LINES-4)
#endif

extern const arch_fnct_t arch_none;


#if defined(HAVE_NCURSES)
static int disk_matches_filter(const disk_t *disk, const char *query)
{
  if(query == NULL || *query == '\0')
    return 1;
  if(disk == NULL)
    return 0;
  if(disk->device && strcasestr(disk->device, query) != NULL)
    return 1;
  if(disk->model && strcasestr(disk->model, query) != NULL)
    return 1;
  if(disk->description_txt[0] != '\0' && strcasestr(disk->description_txt, query) != NULL)
    return 1;
  if(disk->description_short_txt[0] != '\0' && strcasestr(disk->description_short_txt, query) != NULL)
    return 1;
  if(disk->bus_type && strcasestr(disk->bus_type, query) != NULL)
    return 1;
  if(disk->serial_no && strcasestr(disk->serial_no, query) != NULL)
    return 1;
  return 0;
}

static void draw_media_inspector(WINDOW *win, int top_y, int left_x, int box_h, int box_w, const disk_t *disk)
{
  char size_str[32];
  char badge[16];
  char val_buf[160];
  int badge_color = 10;
  int cur_y = top_y + 1;
  const int max_y = top_y + box_h - 1;
  const int inner_w = box_w - 4;
  const int label_w = 15;
  const int val_w = (inner_w > label_w) ? (inner_w - label_w) : 1;
  int sep_i;

  if(box_w < 10 || box_h < 3)
    return;

  tui_draw_box(win, top_y, left_x, box_h, box_w, "Live Media Inspector", 3);

  if(disk == NULL)
  {
    if(cur_y < max_y)
      mvwprintw(win, cur_y, left_x + 2, "%.*s", inner_w, "No media selected");
    return;
  }

  tui_get_disk_badge(disk, badge, sizeof(badge), &badge_color);
  tui_format_size(disk->disk_size, size_str, sizeof(size_str));

  /* Device and Badge */
  if(cur_y < max_y)
  {
    const char *dev = (disk->device ? disk->device : "Unknown");
    const int badge_len = (int)strlen(badge);
    mvwprintw(win, cur_y, left_x + 2, "Device:        ");
    if(val_w > badge_len + 2)
    {
      int dev_w = val_w - badge_len - 1;
      if(dev_w > 28)
        dev_w = 28;
      wprintw(win, "%-*.*s ", dev_w, dev_w, dev);
      if(has_colors() && badge_color != 10)
        wattron(win, COLOR_PAIR(badge_color) | A_BOLD);
      else
        wattron(win, A_BOLD);
      wprintw(win, "%s", badge);
      if(has_colors() && badge_color != 10)
        wattroff(win, COLOR_PAIR(badge_color) | A_BOLD);
      else
        wattroff(win, A_BOLD);
    }
    else
    {
      wprintw(win, "%.*s", val_w, dev);
    }
    cur_y++;
  }

  /* Model */
  {
    const int is_img = (disk->device != NULL &&
                        strncmp(disk->device, "/dev/", 5) != 0 &&
                        strncmp(disk->device, "\\\\.\\", 4) != 0);
    if(cur_y < max_y)
    {
      mvwprintw(win, cur_y++, left_x + 2, "Model:         %.*s", val_w,
                (disk->model && disk->model[0] != '\0' ? disk->model :
                 (is_img ? "Disk Image File" : "Generic Storage Device")));
    }

    /* Protocol / Bus */
    if(cur_y < max_y)
    {
      mvwprintw(win, cur_y++, left_x + 2, "Protocol:      %.*s", val_w,
                (disk->bus_type && disk->bus_type[0] != '\0' ? disk->bus_type :
                 (is_img ? "File-Backed Image" : (disk->is_usb_adapter ? "USB Storage" : "Standard Block Device"))));
    }

    /* Media Type */
    if(cur_y < max_y)
    {
      mvwprintw(win, cur_y++, left_x + 2, "Media Type:    %.*s", val_w,
                (disk->medium_type ? disk->medium_type :
                 (is_img ? "Raw / Forensic Disk Image" : (disk->is_ssd ? "Solid State Drive (SSD)" : "Direct-Access Block Media"))));
    }
  }

  /* Capacity */
  if(cur_y < max_y)
  {
    snprintf(val_buf, sizeof(val_buf), "%s (%llu bytes)",
             size_str, (unsigned long long)disk->disk_size);
    mvwprintw(win, cur_y++, left_x + 2, "Capacity:      %.*s", val_w, val_buf);
  }

  /* Sector Size (report logical sector size only; avoid guessing physical size) */
  if(cur_y < max_y)
  {
    snprintf(val_buf, sizeof(val_buf), "%u bytes logical", disk->sector_size);
    mvwprintw(win, cur_y++, left_x + 2, "Sector Size:   %.*s", val_w, val_buf);
  }

  /* Total Sectors */
  if(disk->sector_size > 0 && cur_y < max_y)
  {
    snprintf(val_buf, sizeof(val_buf), "%llu sectors",
             (unsigned long long)(disk->disk_size / disk->sector_size));
    mvwprintw(win, cur_y++, left_x + 2, "Total Sectors: %.*s", val_w, val_buf);
  }

  /* Geometry CHS */
  if(cur_y < max_y)
  {
    snprintf(val_buf, sizeof(val_buf), "%lu cyl / %u heads / %u sec",
             disk->geom.cylinders, disk->geom.heads_per_cylinder, disk->geom.sectors_per_head);
    mvwprintw(win, cur_y++, left_x + 2, "Geometry:      %.*s", val_w, val_buf);
  }

  /* Serial Number */
  if(disk->serial_no && disk->serial_no[0] != '\0' && cur_y < max_y)
  {
    mvwprintw(win, cur_y, left_x + 2, "Serial No:     ");
    if(has_colors())
      wattron(win, COLOR_PAIR(2));
    wprintw(win, "%.*s", val_w, disk->serial_no);
    if(has_colors())
      wattroff(win, COLOR_PAIR(2));
    cur_y++;
  }

  /* Firmware */
  if(disk->fw_rev && disk->fw_rev[0] != '\0' && cur_y < max_y)
  {
    mvwprintw(win, cur_y++, left_x + 2, "Firmware Rev:  %.*s", val_w, disk->fw_rev);
  }

  /* Divider */
  if(cur_y < max_y - 4)
  {
    wmove(win, cur_y++, left_x + 1);
    if(has_colors())
      wattron(win, COLOR_PAIR(5) | A_DIM);
    else
      wattron(win, A_DIM);
    for(sep_i = 0; sep_i < box_w - 2; sep_i++)
      waddch(win, ACS_HLINE);
    if(has_colors())
      wattroff(win, COLOR_PAIR(5) | A_DIM);
    else
      wattroff(win, A_DIM);
  }

  /* Privilege & Status */
  if(cur_y < max_y)
  {
    const int is_dev = (disk->device != NULL && strncmp(disk->device, "/dev/", 5) == 0);
    mvwprintw(win, cur_y, left_x + 2, "Access Mode:   ");
    if(!is_dev)
    {
      if(has_colors())
        wattron(win, COLOR_PAIR(2));
      wprintw(win, "%.*s", val_w, "Disk image file (Read-Only safe)");
      if(has_colors())
        wattroff(win, COLOR_PAIR(2));
    }
#if defined(HAVE_GETEUID) && !defined(__CYGWIN__) && !defined(__MINGW32__) && !defined(DJGPP)
    else if(geteuid() != 0)
    {
      if(has_colors())
        wattron(win, COLOR_PAIR(1) | A_BOLD);
      wprintw(win, "%.*s", val_w, "NON-ROOT (Run sudo for raw access)");
      if(has_colors())
        wattroff(win, COLOR_PAIR(1) | A_BOLD);
    }
#endif
    else
    {
      if(has_colors())
        wattron(win, COLOR_PAIR(2));
      wprintw(win, "%.*s", val_w, "Root Access (Read-Only safe mode)");
      if(has_colors())
        wattroff(win, COLOR_PAIR(2));
    }
    cur_y++;
  }

  /* Partition Architecture */
  if(disk->arch != NULL && disk->arch->part_name != NULL && cur_y < max_y)
  {
    mvwprintw(win, cur_y++, left_x + 2, "Partition Map: %.*s", val_w, disk->arch->part_name);
  }

  /* S.M.A.R.T. Health Diagnostics */
  if(disk->smart_status != NULL && cur_y < max_y)
  {
    mvwprintw(win, cur_y, left_x + 2, "SMART Health:  ");
    if(disk->smart_healthy > 0)
    {
      if(has_colors()) wattron(win, COLOR_PAIR(2) | A_BOLD);
      wprintw(win, "%.*s", val_w, disk->smart_status);
      if(has_colors()) wattroff(win, COLOR_PAIR(2) | A_BOLD);
    }
    else if(disk->smart_healthy < 0)
    {
      if(has_colors()) wattron(win, COLOR_PAIR(1) | A_BOLD);
      wprintw(win, "%.*s", val_w, disk->smart_status);
      if(has_colors()) wattroff(win, COLOR_PAIR(1) | A_BOLD);
    }
    else
    {
      if(has_colors()) wattron(win, COLOR_PAIR(5) | A_DIM);
      else wattron(win, A_DIM);
      wprintw(win, "%.*s", val_w, disk->smart_status);
      if(has_colors()) wattroff(win, COLOR_PAIR(5) | A_DIM);
      else wattroff(win, A_DIM);
    }
    cur_y++;
  }

  /* SSD / TRIM & Encryption Advisory (cached per disk so redraws avoid repeated I/O) */
  if(cur_y < max_y - 1)
  {
    static const disk_t *cached_disk = NULL;
    static int cached_trim = 0;
    static int cached_sup = 0;
    static td_media_diag_t cached_enc;
    static char cached_unlock[256];
    if(disk != cached_disk)
    {
      cached_disk = disk;
      cached_sup = 0;
      cached_trim = td_disk_trim_likely(disk, &cached_sup);
      memset(&cached_enc, 0, sizeof(cached_enc));
      cached_unlock[0] = '\0';
      td_probe_encryption((disk_t *)disk, NULL, &cached_enc);
      if(cached_enc.enc_type != TD_ENC_NONE)
        td_format_unlock_command(cached_enc.enc_type, disk, NULL, cached_unlock, sizeof(cached_unlock));
    }
    if(cached_enc.enc_type != TD_ENC_NONE && cur_y < max_y)
    {
      mvwprintw(win, cur_y, left_x + 2, "Encryption:    ");
      if(has_colors()) wattron(win, COLOR_PAIR(4) | A_BOLD);
      wprintw(win, "%.*s", val_w, cached_enc.summary ? cached_enc.summary : "Encrypted volume");
      if(has_colors()) wattroff(win, COLOR_PAIR(4) | A_BOLD);
      cur_y++;
      if(cached_unlock[0] != '\0' && cur_y < max_y)
        mvwprintw(win, cur_y++, left_x + 2, "Unlock:        %.*s", val_w, cached_unlock);
    }
    if(cached_trim && cur_y < max_y)
    {
      mvwprintw(win, cur_y, left_x + 2, "TRIM Risk:     ");
      if(has_colors()) wattron(win, COLOR_PAIR(4) | A_BOLD);
      wprintw(win, "%.*s", val_w,
              cached_sup ? "SSD/TRIM active (image/unmount first)" : "SSD media (check TRIM / Snapshots)");
      if(has_colors()) wattroff(win, COLOR_PAIR(4) | A_BOLD);
      cur_y++;
#if defined(__APPLE__)
      if(cur_y < max_y - 1 &&
         (disk->arch == NULL || (disk->arch->part_name != NULL && strstr(disk->arch->part_name, "GPT") != NULL)))
      {
        mvwprintw(win, cur_y++, left_x + 2, "APFS Tip:      %.*s", val_w,
                  "Try testdisk-ng [P] -> /Snapshots first");
      }
#endif
    }
  }

  /* Recommended Action */
  if(cur_y < max_y)
  {
    cur_y = max_y - 1;
    mvwprintw(win, cur_y, left_x + 2, "Action:        ");
    if(has_colors())
      wattron(win, COLOR_PAIR(3) | A_BOLD);
    wprintw(win, "%.*s", val_w, "Press [Enter] to carve and recover files");
    if(has_colors())
      wattroff(win, COLOR_PAIR(3) | A_BOLD);
  }
}

static int photorec_disk_selection_ncurses(struct ph_param *params, struct ph_options *options, const list_disk_t *list_disk, alloc_data_t *list_search_space)
{
  int pos_num = 0;
  int offset = 0;
  char filter_str[64] = "";
  int filter_mode = 0;
  const list_disk_t *element_disk;
  const list_disk_t *current_disk = list_disk;
  const list_disk_t *matched_disks[256];
  int match_count = 0;
#ifdef SUDO_BIN
  const int can_sudo = (geteuid() != 0);
#else
  const int can_sudo = 0;
#endif

  if(list_disk == NULL)
  {
    log_critical("No disk found\n");
    return intrf_no_disk_ncurses("PhotoRec-NG");
  }

  while(1)
  {
    int top_y, bottom_y, box_h, is_split;
    int left_x, left_w, right_x, right_w, left_h;
    int max_items, i, ch;

    /* Build matching disks */
    match_count = 0;
    for(element_disk = list_disk; element_disk != NULL && match_count < 256; element_disk = element_disk->next)
    {
      if(disk_matches_filter(element_disk->disk, filter_str))
      {
        matched_disks[match_count++] = element_disk;
      }
    }

    if(match_count > 0)
    {
      if(pos_num < 0) pos_num = 0;
      if(pos_num >= match_count) pos_num = match_count - 1;
      current_disk = matched_disks[pos_num];
    }
    else
    {
      pos_num = 0;
      current_disk = NULL;
    }

    /* Layout calculations */
    top_y = 3;
    bottom_y = (LINES > 2) ? (LINES - 2) : 0;
    box_h = bottom_y - top_y + 1;
    if(box_h < 4) box_h = 4;
    if(LINES > top_y + 1 && box_h > LINES - top_y - 1)
      box_h = LINES - top_y - 1;
    is_split = (COLS >= 90 && box_h >= 10);

    if(is_split)
    {
      left_x = 0;
      left_w = COLS * 52 / 100;
      right_x = left_w;
      right_w = COLS - left_w;
      left_h = box_h;
    }
    else
    {
      left_x = 0;
      left_w = COLS;
      right_x = 0;
      right_w = COLS;
      left_h = (box_h > 14) ? (box_h / 2) : box_h;
    }

    /* Header */
    tui_draw_header(stdscr, "PhotoRec-NG", "Media Selection");

    /* Draw Left Pane (Media List) */
    tui_draw_box(stdscr, top_y, left_x, left_h, left_w, "Detected Storage Media", 3);

    /* Filter prompt line if filter active */
    {
      const int prompt_w = (left_w > 4) ? (left_w - 4) : 1;
      if(filter_mode || filter_str[0] != '\0')
      {
        int max_f = prompt_w - 26;
        if(max_f < 1) max_f = 1;
        mvwprintw(stdscr, top_y + 1, left_x + 2, "Search: [");
        if(has_colors())
          wattron(stdscr, COLOR_PAIR(3) | A_BOLD);
        wprintw(stdscr, "%.*s", max_f, filter_str);
        if(filter_mode && prompt_w > 11)
          waddch(stdscr, '_');
        if(has_colors())
          wattroff(stdscr, COLOR_PAIR(3) | A_BOLD);
        if(prompt_w >= 27)
          wprintw(stdscr, "] (Esc to clear)");
        else
          waddch(stdscr, ']');
      }
      else
      {
        mvwprintw(stdscr, top_y + 1, left_x + 2, "%.*s", prompt_w,
                  "Select a drive (Enter: Proceed, /: Search):");
      }
    }
    max_items = left_h - 3;

    if(max_items < 1) max_items = 1;

    /* Adjust scrolling offset */
    if(pos_num < offset)
      offset = pos_num;
    if(pos_num >= offset + max_items)
      offset = pos_num - max_items + 1;

    if(match_count == 0)
    {
      const int msg_w = (left_w > 6) ? (left_w - 6) : 1;
      char msg_buf[128];
      snprintf(msg_buf, sizeof(msg_buf), "No media matches '%s'", filter_str);
      if(top_y + 3 < top_y + left_h - 1)
        mvwprintw(stdscr, top_y + 3, left_x + 4, "%.*s", msg_w, msg_buf);
      if(top_y + 4 < top_y + left_h - 1)
        mvwprintw(stdscr, top_y + 4, left_x + 4, "%.*s", msg_w, "Press Esc to clear search filter.");
    }
    else
    {
      const int inner_w = left_w - 4;
      for(i = 0; i < max_items && (offset + i) < match_count; i++)
      {
        const int item_idx = offset + i;
        const disk_t *d = matched_disks[item_idx]->disk;
        const int is_sel = (item_idx == pos_num);
        const int row_y = top_y + 2 + i;
        char badge[16];
        char sz_str[32];
        char rest_buf[256];
        char row_buf[288];
        int badge_color = 10;

        if(inner_w < 1 || row_y >= top_y + left_h - 1)
          break;

        tui_get_disk_badge(d, badge, sizeof(badge), &badge_color);
        tui_format_size(d->disk_size, sz_str, sizeof(sz_str));

        snprintf(rest_buf, sizeof(rest_buf), "%-18.18s %8.8s  %s",
                 (d->device ? d->device : ""), sz_str,
                 (d->model ? d->model : ""));

        if(is_sel)
        {
          snprintf(row_buf, sizeof(row_buf), " > %-6.6s %s", badge, rest_buf);
          wattron(stdscr, A_REVERSE | A_BOLD);
          mvwprintw(stdscr, row_y, left_x + 2, "%-*.*s", inner_w, inner_w, row_buf);
          wattroff(stdscr, A_REVERSE | A_BOLD);
        }
        else if(inner_w > 10)
        {
          mvwprintw(stdscr, row_y, left_x + 2, "   ");
          if(badge_color != 10 && has_colors())
            wattron(stdscr, COLOR_PAIR(badge_color));
          wprintw(stdscr, "%-6.6s", badge);
          if(badge_color != 10 && has_colors())
            wattroff(stdscr, COLOR_PAIR(badge_color));
          wprintw(stdscr, " %-*.*s", inner_w - 10, inner_w - 10, rest_buf);
        }
        else
        {
          snprintf(row_buf, sizeof(row_buf), "   %-6.6s", badge);
          mvwprintw(stdscr, row_y, left_x + 2, "%-*.*s", inner_w, inner_w, row_buf);
        }
      }
    }

    /* Autodetect partition table for the focused disk so Live Media Inspector shows Partition Map immediately */
    if(current_disk != NULL && current_disk->disk != NULL && current_disk->disk->arch == NULL)
      autodetect_arch(current_disk->disk, NULL);

    /* Draw Right Pane (Live Inspector) */
    if(is_split)
    {
      draw_media_inspector(stdscr, top_y, right_x, box_h, right_w, current_disk ? current_disk->disk : NULL);
    }
    else if(box_h > 14)
    {
      draw_media_inspector(stdscr, top_y + left_h, 0, box_h - left_h, COLS, current_disk ? current_disk->disk : NULL);
    }

    /* Footer */
    if(filter_mode)
      tui_draw_footer(stdscr, "Type to filter   [Enter] Accept search   [Esc] Clear filter");
    else if(can_sudo)
      tui_draw_footer(stdscr, "[Enter] Proceed  [W] Wizard  [Up/Dn] Select  [/] Search  [s] Sudo  [q] Quit");
    else
      tui_draw_footer(stdscr, "[Enter] Proceed  [W] Wizard  [Up/Dn] Select  [/] Search  [q] Quit");

    wrefresh(stdscr);

    ch = wgetch(stdscr);
    if(ch == ERR)
      return 0;

    if(filter_mode)
    {
      if(ch == 27) /* Esc */
      {
        filter_mode = 0;
        filter_str[0] = '\0';
        pos_num = 0;
        offset = 0;
      }
      else if(ch == '\n' || ch == '\r' || ch == KEY_ENTER)
      {
        filter_mode = 0;
      }
      else if(ch == KEY_BACKSPACE || ch == 127 || ch == '\b')
      {
        size_t flen = strlen(filter_str);
        if(flen > 0)
        {
          filter_str[flen - 1] = '\0';
          pos_num = 0;
          offset = 0;
        }
      }
      else if(ch >= 32 && ch <= 126)
      {
        size_t flen = strlen(filter_str);
        if(flen < sizeof(filter_str) - 2)
        {
          filter_str[flen] = (char)ch;
          filter_str[flen + 1] = '\0';
          pos_num = 0;
          offset = 0;
        }
      }
      continue;
    }

    /* Normal Navigation Mode */
    switch(ch)
    {
      case '/':
        filter_mode = 1;
        break;
      case 'p':
      case 'P':
      case 'k':
      case 'K':
      case KEY_UP:
        if(pos_num > 0)
          pos_num--;
        break;
      case 'n':
      case 'N':
      case 'j':
      case 'J':
      case KEY_DOWN:
        if(pos_num + 1 < match_count)
          pos_num++;
        break;
      case 'g':
      case KEY_HOME:
        pos_num = 0;
        break;
      case 'G':
      case KEY_END:
        pos_num = (match_count > 0 ? match_count - 1 : 0);
        break;
      case KEY_PPAGE:
        pos_num -= (max_items - 1);
        if(pos_num < 0) pos_num = 0;
        break;
      case KEY_NPAGE:
        pos_num += (max_items - 1);
        if(pos_num >= match_count) pos_num = (match_count > 0 ? match_count - 1 : 0);
        break;
      case 27: /* Esc clears filter if set */
        if(filter_str[0] != '\0')
        {
          filter_str[0] = '\0';
          pos_num = 0;
          offset = 0;
        }
        break;
#ifdef KEY_MOUSE
      case KEY_MOUSE:
      {
        MEVENT event;
        if(getmouse(&event) == OK)
        {
#if NCURSES_MOUSE_VERSION > 1
          if(event.bstate & BUTTON4_PRESSED)
          {
            if(pos_num > 0) pos_num--;
          }
          else if(event.bstate & BUTTON5_PRESSED)
          {
            if(pos_num + 1 < match_count) pos_num++;
          }
          else
#endif
          if((event.bstate & (BUTTON1_CLICKED | BUTTON1_PRESSED | BUTTON1_DOUBLE_CLICKED)) &&
             event.x >= left_x + 1 && event.x < left_x + left_w - 1)
          {
            const int click_row = event.y - (top_y + 2);
            if(click_row >= 0 && click_row < max_items && (offset + click_row) < match_count)
            {
              pos_num = offset + click_row;
              current_disk = matched_disks[pos_num];
              if(event.bstate & BUTTON1_DOUBLE_CLICKED)
                goto do_proceed;
            }
          }
        }
        break;
      }
#endif
      case '\n':
      case '\r':
      case KEY_ENTER:
      case 'o':
      case 'O':
#ifdef KEY_MOUSE
do_proceed:
#endif
        if(current_disk != NULL)
        {
          disk_t *disk = current_disk->disk;
          const int hpa_dco = is_hpa_or_dco(disk);
          autodetect_arch(disk, &arch_none);
          autoset_unit(disk);
          params->disk = disk;
          if((hpa_dco == 0 || interface_check_hidden_ncurses(disk, hpa_dco) == 0) &&
              (options->expert == 0 ||
               change_arch_type_ncurses(disk, options->verbose) == 0))
            menu_photorec(params, options, list_search_space);
        }
        break;
      case 'w':
      case 'W':
        photorec_wizard_ncurses(params, options, list_disk, list_search_space);
        break;
      case 's':
      case 'S':
        if(can_sudo)
          return 1;
        break;
      case 'q':
      case 'Q':
        return 0;
      case KEY_RESIZE:
        break;
    }
  }
}
#endif

int do_curses_photorec(struct ph_param *params, struct ph_options *options, const list_disk_t *list_disk)
{
  static alloc_data_t list_search_space={
    .list = TD_LIST_HEAD_INIT(list_search_space.list)
  };
  const int resume_session=(params->cmd_device!=NULL && strcmp(params->cmd_device,"resume")==0);
#ifndef DISABLED_FOR_FRAMAC
  if(params->cmd_device==NULL || resume_session!=0)
  {
    char *saved_device=NULL;
    char *saved_cmd=NULL;
    session_load(&saved_device, &saved_cmd,&list_search_space);
    if(saved_device!=NULL && saved_cmd!=NULL && !td_list_empty(&list_search_space.list)
#if defined(HAVE_NCURSES)
	&& ( resume_session!=0 || ask_confirmation("Continue previous session ? (Y/N)")!=0)
#endif
      )
    {
#if defined(HAVE_NCURSES)
      {
	WINDOW *window=newwin(LINES, COLS, 0, 0);	/* full screen */
	aff_copy(window);
	mvwaddstr(window,5,0,"Resuming the recovery. Please wait...");
	wrefresh(window);
	delwin(window);
	(void) clearok(stdscr, TRUE);
#ifdef HAVE_TOUCHWIN
	touchwin(stdscr);
#endif
      }
#endif
      params->cmd_run=saved_cmd;
      params->cmd_device=saved_device;
    }
    else
    {
      free(saved_device);
      free(saved_cmd);
      free_list_search_space(&list_search_space);
      rename("photorec.ses", "photorec.se2");
    }
  }
#endif
  if(params->cmd_device!=NULL && params->cmd_run!=NULL)
  {
    /*@ assert valid_read_string(params->cmd_run); */
    params->disk=photorec_disk_selection_cli(params->cmd_device, list_disk, &list_search_space);
    /*@ assert params->disk == \null || valid_disk(params->disk); */
#if defined(HAVE_NCURSES)
    if(params->disk==NULL)
    {
      log_critical("No disk found\n");
      return intrf_no_disk_ncurses("PhotoRec-NG");
    }
    /*@ assert valid_disk(params->disk); */
    if(change_arch_type_cli(params->disk, options->verbose, &params->cmd_run)==0 ||
	change_arch_type_ncurses(params->disk, options->verbose)==0)
    {
      autoset_unit(params->disk);
      menu_photorec(params, options, &list_search_space);
    }
    return 0;
#else
    if(params->disk==NULL)
    {
      log_critical("No disk found\n");
      /*@ assert params->cmd_run == \null || valid_read_string(params->cmd_run); */
      return 0;
    }
    /*@ assert valid_disk(params->disk); */
    change_arch_type_cli(params->disk, options->verbose, &params->cmd_run);
    autoset_unit(params->disk);
    menu_photorec(params, options, &list_search_space);
    /*@ assert params->cmd_run == \null || valid_read_string(params->cmd_run); */
    return 0;
#endif
  }
  /*@ assert params->cmd_run == \null || valid_read_string(params->cmd_run); */
#if defined(HAVE_NCURSES)
  if(options->wizard)
    return photorec_wizard_ncurses(params, options, list_disk, &list_search_space);
  return photorec_disk_selection_ncurses(params, options, list_disk, &list_search_space);
#else
  return 0;
#endif
}
