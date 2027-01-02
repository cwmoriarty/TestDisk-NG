/*
 * pwizard.c - Guided 4-step ncurses TUI recovery wizard for PhotoRec-NG.
 *
 * Steps:
 *   1. Select source drive / disk image
 *   2. Choose file type preset (All, Photos, RAW, Videos, Audio, Docs, Archives)
 *   3. Choose safe output folder (with live free-space & same-device guard)
 *   4. Toggle options (Deduplicate, Organize, Open Dossier) & Start
 *
 * Copyright (C) 2027 Christopher W Moriarty <oss@cwmoriarty.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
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
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#include "types.h"
#include "common.h"
#include "intrf.h"
#include "intrfn.h"
#include "dir.h"
#include "list.h"
#include "filegen.h"
#include "photorec.h"
#include "phcfg.h"
#include "phrecn.h"
#include "askloc.h"
#include "autoset.h"
#include "partauto.h"
#include "guardrails.h"
#include "pwizard.h"

extern const arch_fnct_t arch_none;

static void wiz_enable_list(file_enable_t *list, const char *const *exts)
{
  file_enable_t *fe;
  unsigned int k;
  for(fe = list; fe->file_hint != NULL; fe++)
    fe->enable = 0;
  for(k = 0; exts[k] != NULL; k++)
  {
    for(fe = list; fe->file_hint != NULL; fe++)
    {
      if(fe->file_hint->extension != NULL &&
         strcasecmp(fe->file_hint->extension, exts[k]) == 0)
        fe->enable = 1;
    }
  }
}

static void wiz_apply_preset(file_enable_t *list, int preset_idx)
{
  static const char *const p_photos[] = {
    "jpg","png","tif","mov","jxl","riff","gif","bmp","psd","raf","rw2","orf","mrw",
    "x3f","crw","hdr","exr","pcx","ico","icns","xcf",NULL
  };
  static const char *const p_raw[] = {
    "tif","mov","raf","rw2","orf","mrw","x3f","crw","r3d",NULL
  };
  static const char *const p_videos[] = {
    "mov","mkv","riff","mpg","m2ts","mxf","flv","asf","r3d","ogg","ivf",NULL
  };
  static const char *const p_audio[] = {
    "mp3","flac","riff","ogg","aif","mid","ape","wv","amr","au","caf","mov",NULL
  };
  static const char *const p_docs[] = {
    "pdf","doc","zip","txt","tx?","sqlite","pst","one",NULL
  };
  static const char *const p_archives[] = {
    "zip","7z","rar","tar","gz","bz2","xz","zst","lz4","cab","iso","vmdk","cow",NULL
  };

  switch(preset_idx)
  {
    case 1: wiz_enable_list(list, p_photos); break;
    case 2: wiz_enable_list(list, p_raw); break;
    case 3: wiz_enable_list(list, p_videos); break;
    case 4: wiz_enable_list(list, p_audio); break;
    case 5: wiz_enable_list(list, p_docs); break;
    case 6: wiz_enable_list(list, p_archives); break;
    case 0:
    default:
      reset_array_file_enable(list);
      break;
  }
}

int photorec_wizard_ncurses(struct ph_param *params,
                            struct ph_options *options,
                            const list_disk_t *list_disk,
                            alloc_data_t *list_search_space)
{
  static const char *const preset_names[7] = {
    "All formats (default)",
    "Photos (JPEG, PNG, HEIC, WebP, RAW)",
    "RAW Photos (DNG, CR2, CR3, NEF, ARW, RAF, ORF, RW2)",
    "Videos (MP4, MOV, MKV, AVI, MXF)",
    "Audio (MP3, FLAC, WAV, M4A, OGG)",
    "Documents (PDF, Office, Text, SQLite)",
    "Archives (ZIP, 7z, RAR, TAR, ZST)"
  };
  disk_t *disks[256];
  int ndisks = 0;
  const list_disk_t *el;
  int step = 1;
  int sel_disk = 0;
  int sel_preset = 0;
  char out_dir[2048];
  int opt_dedup = options->dedup;
  int opt_organize = options->organize;
  int opt_open = options->open_report;
  int sel_opt = 0;

  for(el = list_disk; el != NULL && ndisks < 256; el = el->next)
  {
    if(el->disk != NULL)
      disks[ndisks++] = el->disk;
  }
  if(ndisks == 0)
    return 0;

  out_dir[0] = '\0';
  if(params->recup_dir != NULL && params->recup_dir[0] != '\0')
  {
    snprintf(out_dir, sizeof(out_dir), "%s", params->recup_dir);
  }
  else
  {
    char *def = get_default_location();
    if(def != NULL)
    {
      snprintf(out_dir, sizeof(out_dir), "%s", def);
      free(def);
    }
    else if(getcwd(out_dir, sizeof(out_dir)) == NULL)
    {
      snprintf(out_dir, sizeof(out_dir), ".");
    }
  }

  while(1)
  {
    const int top_y = 3;
    const int box_h = (LINES > 6) ? (LINES - 5) : 6;
    const int inner_w = (COLS > 6) ? (COLS - 4) : 10;
    int ch, i;
    char title[64];

    snprintf(title, sizeof(title), "Guided Recovery (%d/4)", step);
    tui_draw_header(stdscr, "PhotoRec-NG", title);
    tui_draw_box(stdscr, top_y, 0, box_h, COLS,
                 step == 1 ? "1. Source" :
                 step == 2 ? "2. Formats" :
                 step == 3 ? "3. Output" : "4. Confirm", 3);

    if(step == 1)
    {
      const int max_rows = (box_h > 4) ? (box_h - 4) : 1;
      for(i = 0; i < ndisks && i < max_rows; i++)
      {
        char sz[32], line[256];
        tui_format_size(disks[i]->disk_size, sz, sizeof(sz));
        snprintf(line, sizeof(line), " %c %-24.24s %10.10s  %s",
                 (i == sel_disk ? '>' : ' '),
                 disks[i]->device ? disks[i]->device : "",
                 sz,
                 disks[i]->model ? disks[i]->model : "");
        if(i == sel_disk) wattron(stdscr, A_REVERSE | A_BOLD);
        mvwprintw(stdscr, top_y + 1 + i, 2, "%-*.*s", inner_w, inner_w, line);
        if(i == sel_disk) wattroff(stdscr, A_REVERSE | A_BOLD);
      }
      tui_draw_footer(stdscr, "[Enter] Next  [Up/Dn] Select  [q] Cancel");
    }
    else if(step == 2)
    {
      for(i = 0; i < 7 && top_y + 1 + i < top_y + box_h - 1; i++)
      {
        char line[160];
        snprintf(line, sizeof(line), " %c %s", (i == sel_preset ? '>' : ' '), preset_names[i]);
        if(i == sel_preset) wattron(stdscr, A_REVERSE | A_BOLD);
        mvwprintw(stdscr, top_y + 1 + i, 2, "%-*.*s", inner_w, inner_w, line);
        if(i == sel_preset) wattroff(stdscr, A_REVERSE | A_BOLD);
      }
      tui_draw_footer(stdscr, "[Enter] Next  [Up/Dn] Select  [b] Back  [q] Cancel");
    }
    else if(step == 3)
    {
      uint64_t free_b = 0;
      char free_s[32] = "unknown";
      char res_dir[1024] = "";
      const int same_dev = td_is_same_device_dest(disks[sel_disk], out_dir, res_dir, sizeof(res_dir));
      if(td_get_dest_free_bytes(out_dir, &free_b, res_dir, sizeof(res_dir)))
        tui_format_size(free_b, free_s, sizeof(free_s));
      mvwprintw(stdscr, top_y + 2, 2, "Folder : %.*s", inner_w - 9, out_dir);
      mvwprintw(stdscr, top_y + 3, 2, "Free   : %s", free_s);
      if(same_dev)
      {
        if(has_colors()) wattron(stdscr, COLOR_PAIR(1) | A_BOLD);
        mvwprintw(stdscr, top_y + 5, 2, "%.*s", inner_w,
                  "WARNING: Output is on the SAME physical drive as source. Press [C] to change.");
        if(has_colors()) wattroff(stdscr, COLOR_PAIR(1) | A_BOLD);
      }
      tui_draw_footer(stdscr, "[C] Change Folder  [Enter] Next  [b] Back  [q] Cancel");
    }
    else
    {
      char sz[32];
      tui_format_size(disks[sel_disk]->disk_size, sz, sizeof(sz));
      mvwprintw(stdscr, top_y + 1, 2, "Source  : %.*s (%s)", inner_w - 22,
                disks[sel_disk]->device ? disks[sel_disk]->device : "", sz);
      mvwprintw(stdscr, top_y + 2, 2, "Formats : %.*s", inner_w - 10, preset_names[sel_preset]);
      mvwprintw(stdscr, top_y + 3, 2, "Output  : %.*s", inner_w - 10, out_dir);

      {
        const char *labels[4] = {
          opt_dedup    ? "[X] Deduplicate (remove exact SHA-256 duplicates)" : "[ ] Deduplicate (remove exact SHA-256 duplicates)",
          opt_organize ? "[X] Organize (sort into category/YYYY-MM folders)" : "[ ] Organize (sort into category/YYYY-MM folders)",
          opt_open     ? "[X] Open HTML dossier in browser when done"        : "[ ] Open HTML dossier in browser when done",
          ">>> Start Recovery <<<"
        };
        for(i = 0; i < 4 && top_y + 5 + i < top_y + box_h - 1; i++)
        {
          if(i == sel_opt) wattron(stdscr, A_REVERSE | A_BOLD);
          mvwprintw(stdscr, top_y + 5 + i, 2, " %-*.*s", inner_w - 1, inner_w - 1, labels[i]);
          if(i == sel_opt) wattroff(stdscr, A_REVERSE | A_BOLD);
        }
      }
      tui_draw_footer(stdscr, "[Space] Toggle  [Enter] Start  [b] Back  [q] Cancel");
    }

    wrefresh(stdscr);
    ch = wgetch(stdscr);
    if(ch == ERR || ch == 'q' || ch == 'Q' || ch == 27)
      return 0;

    if(step == 1)
    {
      if((ch == KEY_UP || ch == 'k') && sel_disk > 0) sel_disk--;
      else if((ch == KEY_DOWN || ch == 'j') && sel_disk + 1 < ndisks) sel_disk++;
      else if(ch == '\n' || ch == '\r' || ch == KEY_ENTER) step = 2;
    }
    else if(step == 2)
    {
      if((ch == KEY_UP || ch == 'k') && sel_preset > 0) sel_preset--;
      else if((ch == KEY_DOWN || ch == 'j') && sel_preset < 6) sel_preset++;
      else if(ch == 'b' || ch == 'B') step = 1;
      else if(ch == '\n' || ch == '\r' || ch == KEY_ENTER) step = 3;
    }
    else if(step == 3)
    {
      if(ch == 'c' || ch == 'C')
      {
        char chosen[2048];
        snprintf(chosen, sizeof(chosen), "%s", out_dir);
        ask_location(chosen, sizeof(chosen), "Select output directory for recovered files:", "");
        if(chosen[0] != '\0')
          snprintf(out_dir, sizeof(out_dir), "%s", chosen);
      }
      else if(ch == 'b' || ch == 'B') step = 2;
      else if(ch == '\n' || ch == '\r' || ch == KEY_ENTER)
      {
        char res_dir[1024] = "";
        if(td_is_same_device_dest(disks[sel_disk], out_dir, res_dir, sizeof(res_dir)) &&
           !options->allow_same_device)
        {
          if(ask_confirmation("Output is on the SAME physical drive as source. Continue anyway? (Y/N)") == 0)
            continue;
        }
        step = 4;
      }
    }
    else
    {
      if((ch == KEY_UP || ch == 'k') && sel_opt > 0) sel_opt--;
      else if((ch == KEY_DOWN || ch == 'j') && sel_opt < 3) sel_opt++;
      else if(ch == 'b' || ch == 'B') step = 3;
      else if(ch == 'd' || ch == 'D') opt_dedup = !opt_dedup;
      else if(ch == 'o' || ch == 'O') opt_organize = !opt_organize;
      else if(ch == ' ' && sel_opt == 0) opt_dedup = !opt_dedup;
      else if(ch == ' ' && sel_opt == 1) opt_organize = !opt_organize;
      else if(ch == ' ' && sel_opt == 2) opt_open = !opt_open;
      else if(ch == '\n' || ch == '\r' || ch == KEY_ENTER)
      {
        if(sel_opt == 0) { opt_dedup = !opt_dedup; continue; }
        if(sel_opt == 1) { opt_organize = !opt_organize; continue; }
        if(sel_opt == 2) { opt_open = !opt_open; continue; }

        /* Launch recovery on whole disk with chosen preset, output dir, and options */
        {
          disk_t *disk = disks[sel_disk];
          partition_t *whole;
          size_t olen;

          autodetect_arch(disk, &arch_none);
          autoset_unit(disk);
          wiz_apply_preset(options->list_file_format, sel_preset);
          options->dedup = opt_dedup;
          options->organize = opt_organize;
          options->open_report = opt_open;

          free(params->recup_dir);
          olen = strlen(out_dir);
          if(olen > 0 && out_dir[olen - 1] == '/')
          {
            params->recup_dir = (char *)MALLOC(olen + strlen(DEFAULT_RECUP_DIR) + 1);
            sprintf(params->recup_dir, "%s%s", out_dir, DEFAULT_RECUP_DIR);
          }
          else
          {
            params->recup_dir = (char *)MALLOC(olen + 1 + strlen(DEFAULT_RECUP_DIR) + 1);
            sprintf(params->recup_dir, "%s/%s", out_dir, DEFAULT_RECUP_DIR);
          }

          params->disk = disk;
          whole = new_whole_disk(disk);
          if(whole != NULL)
          {
            params->partition = whole;
            params->carve_free_space_only = 0;
            photorec(params, options, list_search_space);
            free(whole);
            params->partition = NULL;
          }
          return 0;
        }
      }
    }
  }
}
#endif
