/*

    File: phmain.c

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

#if defined(__CYGWIN__) || defined(__MINGW32__) || defined(DJGPP) || !defined(HAVE_GETEUID)
#undef SUDO_BIN
#endif

#if defined(DISABLED_FOR_FRAMAC)
#undef HAVE_LIBEWF
#undef HAVE_SIGACTION
#undef HAVE_NCURSES
#undef ENABLE_DFXML
#undef HAVE_SETLOCALE
#undef HAVE_GETEUID
#endif

#include <stdio.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#include <stdarg.h>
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
#ifdef HAVE_LOCALE_H
#include <locale.h>	/* setlocale */
#endif
#ifdef HAVE_SIGNAL_H
#include <signal.h>
#endif
#ifdef HAVE_SYS_WAIT_H
#include <sys/wait.h>
#endif
#include <errno.h>
#include "types.h"
#include "common.h"
#include "intrf.h"
#include "fnctdsk.h"
#include "intrfn.h"
#include "dir.h"
#include "filegen.h"
#include "photorec.h"
#include "hdcache.h"
#include "ewf.h"
#include "log.h"
#include "hdaccess.h"
#include "sudo.h"
#include "phcfg.h"
#include "misc.h"
#include "ext2_dir.h"
#include "file_jpg.h"
#include "file_gz.h"
#include "ntfs_dir.h"
#include "pdiskseln.h"
#include "nodisk.h"
#include "dfxml.h"
#include "json_out.h"
#include "guardrails.h"
#include "partauto.h"
#include "mp4_repair.h"

volatile sig_atomic_t need_to_stop=0;
extern file_enable_t array_file_enable[];
#ifndef DISABLED_FOR_FRAMAC
extern uint64_t gpfh_nbr;
extern uint64_t gpls_nbr;
#endif

#ifdef HAVE_SIGACTION
static struct sigaction action;
static void sighup_hdlr(int sig);

static void sighup_hdlr(int sig)
{
  const char *msg = "SIGTERM detected! PhotoRec has been killed.\n";
  size_t len = 44;
  if(sig == SIGINT)
  {
    msg = "SIGINT detected! PhotoRec has been killed.\n";
    len = 43;
  }
  else if(sig == SIGHUP)
  {
    msg = "SIGHUP detected! PhotoRec has been killed.\n";
    len = 43;
  }
  if(write(STDERR_FILENO, msg, len) < 0)
  {
    /* ignore write error inside signal handler */
  }
  if(need_to_stop==1)
  {
    action.sa_handler=SIG_DFL;
    sigaction(sig,&action,NULL);
    raise(sig);
    return ;
  }
  need_to_stop=1;
}
#endif

#ifndef DISABLED_FOR_FRAMAC
static int ph_enable_family(file_enable_t *list, const char *family_ext)
{
  file_enable_t *fe;
  int found = 0;
  for(fe = list; fe->file_hint != NULL; fe++)
  {
    if(fe->file_hint->extension != NULL &&
       strcasecmp(fe->file_hint->extension, family_ext) == 0)
    {
      fe->enable = 1;
      found = 1;
    }
  }
  return found;
}

static int ph_enable_preset_list(file_enable_t *list, const char *const *exts)
{
  unsigned int k;
  int any = 0;
  for(k = 0; exts[k] != NULL; k++)
  {
    if(ph_enable_family(list, exts[k]))
      any = 1;
  }
  return any;
}

static int ph_parse_size_arg(const char *s, uint64_t *out)
{
  char *end = NULL;
  unsigned long long v;
  uint64_t mult = 1ULL;
  if(s == NULL || s[0] == '\0' || s[0] == '-' || s[0] == '+')
    return -1;
  errno = 0;
  v = strtoull(s, &end, 10);
  if(errno != 0 || end == s)
    return -1;
  if(*end != '\0')
  {
    if(strcasecmp(end, "b") == 0)
      mult = 1ULL;
    else if(strcasecmp(end, "k") == 0 || strcasecmp(end, "kb") == 0 || strcasecmp(end, "kib") == 0)
      mult = 1024ULL;
    else if(strcasecmp(end, "m") == 0 || strcasecmp(end, "mb") == 0 || strcasecmp(end, "mib") == 0)
      mult = 1024ULL * 1024ULL;
    else if(strcasecmp(end, "g") == 0 || strcasecmp(end, "gb") == 0 || strcasecmp(end, "gib") == 0)
      mult = 1024ULL * 1024ULL * 1024ULL;
    else if(strcasecmp(end, "t") == 0 || strcasecmp(end, "tb") == 0 || strcasecmp(end, "tib") == 0)
      mult = 1024ULL * 1024ULL * 1024ULL * 1024ULL;
    else
      return -1;
  }
  if(v > UINT64_MAX / mult)
    return -1;
  *out = (uint64_t)v * mult;
  return 0;
}

static void ph_print_formats(const file_enable_t *list, int json_output)
{
  const file_enable_t *fe;
  if(json_output)
  {
    int first = 1;
    fputs("{\n  \"tool\": \"photorec-ng\",\n  \"version\": ", stdout);
    json_write_escaped_str(stdout, VERSION);
    fputs(",\n  \"presets\": [\"photos\", \"raw\", \"videos\", \"audio\", \"docs\", \"archives\"],\n  \"formats\": [", stdout);
    for(fe = list; fe->file_hint != NULL; fe++)
    {
      if(!first)
        fputc(',', stdout);
      first = 0;
      fputs("\n    {\"ext\": ", stdout);
      json_write_escaped_str(stdout, fe->file_hint->extension ? fe->file_hint->extension : "");
      fputs(", \"description\": ", stdout);
      json_write_escaped_str(stdout, fe->file_hint->description ? fe->file_hint->description : "");
      fprintf(stdout, ", \"default_enabled\": %s}", fe->file_hint->enable_by_default ? "true" : "false");
    }
    if(!first)
      fputs("\n  ", stdout);
    fputs("]\n}\n", stdout);
    return;
  }
  printf("Presets for --only:\n"
         "  photos, raw, videos, audio, docs, archives\n\n"
         "Common aliases accepted by --only (sub-extension filtered automatically):\n"
         "  jpeg, dng, cr2, cr3, arw, nef, nrw, pef, dcr, sr2, 3fr, iiq, arq,\n"
         "  mp4, m4a, m4v, heic, heif, avif, braw, jxl, jp2, webp, wav, avi,\n"
         "  docx, xlsx, pptx, odt, ods, odp, epub, apk, jar, pages, numbers,\n"
         "  rtf, xml, svg, html, csv, json, webm, opus, mbox, dbx, qcow2\n\n"
         "Format families:\n");
  for(fe = list; fe->file_hint != NULL; fe++)
  {
    printf("  [%c] %-10s %s\n",
           fe->file_hint->enable_by_default ? 'x' : ' ',
           fe->file_hint->extension ? fe->file_hint->extension : "",
           fe->file_hint->description ? fe->file_hint->description : "");
  }
}

static int ph_apply_only_filter(file_enable_t *list, const char *spec, int *out_needs_subfilter)
{
  static const char *const preset_photos[] = {
    "jpg","png","tif","mov","jxl","riff","gif","bmp","psd","raf","rw2","orf","mrw",
    "x3f","crw","hdr","exr","pcx","ico","icns","xcf",NULL
  };
  static const char *const preset_raw[] = {
    "tif","mov","raf","rw2","orf","mrw","x3f","crw","r3d",NULL
  };
  static const char *const preset_videos[] = {
    "mov","mkv","riff","mpg","m2ts","mxf","flv","asf","r3d","ogg","ivf",NULL
  };
  static const char *const preset_audio[] = {
    "mp3","flac","riff","ogg","aif","mid","ape","wv","amr","au","caf","mov",NULL
  };
  static const char *const preset_docs[] = {
    "pdf","doc","zip","txt","tx?","sqlite","pst","one",NULL
  };
  static const char *const preset_archives[] = {
    "zip","7z","rar","tar","gz","bz2","xz","zst","lz4","cab","iso","vmdk","cow",NULL
  };
  static const struct { const char *alias; const char *family; } ext_aliases[] = {
    {"jpeg","jpg"}, {"tiff","tif"}, {"dng","tif"}, {"cr2","tif"}, {"arw","tif"},
    {"nef","tif"}, {"nrw","tif"}, {"pef","tif"}, {"dcr","tif"}, {"sr2","tif"},
    {"3fr","tif"}, {"iiq","tif"}, {"arq","tif"},
    {"mp4","mov"}, {"m4a","mov"}, {"m4v","mov"}, {"3gp","mov"}, {"3g2","mov"},
    {"heic","mov"}, {"heif","mov"}, {"avif","mov"}, {"cr3","mov"}, {"braw","mov"},
    {"jxl","mov"}, {"jp2","mov"},
    {"webp","riff"}, {"wav","riff"}, {"avi","riff"},
    {"docx","zip"}, {"xlsx","zip"}, {"pptx","zip"}, {"odt","zip"}, {"ods","zip"},
    {"odp","zip"}, {"epub","zip"}, {"apk","zip"}, {"jar","zip"}, {"pages","zip"}, {"numbers","zip"},
    {"rtf","tx?"}, {"xml","tx?"}, {"svg","tx?"}, {"html","txt"}, {"csv","txt"}, {"json","txt"},
    {"mbox","txt"}, {"eml","txt"}, {"dbx","pst"},
    {"webm","mkv"}, {"mka","mkv"}, {"opus","ogg"}, {"ts","ts"}, {"mts","m2ts"},
    {"qcow","cow"}, {"qcow2","cow"},
    {NULL, NULL}
  };
  file_enable_t *fe;
  char *copy;
  char *tok;
  char *saveptr = NULL;
  int used_preset = 0;
  int used_alias = 0;

  if(out_needs_subfilter != NULL)
    *out_needs_subfilter = 0;
  if(spec == NULL || spec[0] == '\0')
  {
    fprintf(stderr, "photorec-ng: --only requires a comma-separated list of extensions or presets.\n");
    return -1;
  }
  for(fe = list; fe->file_hint != NULL; fe++)
    fe->enable = 0;

  copy = strdup(spec);
  if(copy == NULL)
    return -1;
  for(tok = strtok_r(copy, ",", &saveptr); tok != NULL; tok = strtok_r(NULL, ",", &saveptr))
  {
    int matched = 0;
    while(*tok == ' ' || *tok == '\t')
      tok++;
    if(*tok == '.')
      tok++;
    if(*tok == '\0')
      continue;
    if(strcasecmp(tok, "photos") == 0 || strcasecmp(tok, "images") == 0)
    {
      matched = ph_enable_preset_list(list, preset_photos);
      used_preset = 1;
    }
    else if(strcasecmp(tok, "raw") == 0)
    {
      matched = ph_enable_preset_list(list, preset_raw);
      used_preset = 1;
    }
    else if(strcasecmp(tok, "videos") == 0 || strcasecmp(tok, "video") == 0)
    {
      matched = ph_enable_preset_list(list, preset_videos);
      used_preset = 1;
    }
    else if(strcasecmp(tok, "audio") == 0)
    {
      matched = ph_enable_preset_list(list, preset_audio);
      used_preset = 1;
    }
    else if(strcasecmp(tok, "docs") == 0 || strcasecmp(tok, "documents") == 0)
    {
      matched = ph_enable_preset_list(list, preset_docs);
      used_preset = 1;
    }
    else if(strcasecmp(tok, "archives") == 0)
    {
      matched = ph_enable_preset_list(list, preset_archives);
      used_preset = 1;
    }
    else if(strcasecmp(tok, "jxl") == 0)
    {
      /* JPEG XL exists as both bare codestream (file_hint_jxl) and ISOBMFF container (file_hint_mov) */
      matched = ph_enable_family(list, "jxl") | ph_enable_family(list, "mov");
      used_alias = 1;
    }
    else if(ph_enable_family(list, tok))
    {
      matched = 1;
    }
    else
    {
      unsigned int ai;
      for(ai = 0; ext_aliases[ai].alias != NULL; ai++)
      {
        if(strcasecmp(tok, ext_aliases[ai].alias) == 0)
        {
          matched = ph_enable_family(list, ext_aliases[ai].family);
          used_alias = 1;
          break;
        }
      }
    }
    if(!matched)
    {
      fprintf(stderr, "photorec-ng: unknown format or preset '%s' in --only (use --list-formats to see options)\n", tok);
      free(copy);
      return -1;
    }
  }
  free(copy);
  if(out_needs_subfilter != NULL && used_alias && !used_preset)
    *out_needs_subfilter = 1;
  return 0;
}
#endif

static void display_help(void)
{
  printf("\nUsage: photorec-ng [--log] [--debug] [-o recup_dir] [--only exts|preset]\n"\
      "                   [--min-size N] [--max-size N] [--dry-run]\n"\
      "                   [--dedup] [--organize] [--no-report] [--open] [--mapfile file.map]\n"\
      "                   [--wizard] [--progress-json]\n"\
      "                   [--case-id ID] [--examiner NAME] [--notes TEXT]\n"\
      "                   [--list] [--list-formats] [--doctor] [--json] [file.dd|file.e01|device]\n"\
      "       photorec-ng --repair-video <corrupt.mp4> --reference <good.mp4> -o <fixed.mp4> [--json]\n"\
      "       photorec-ng --version\n" \
      "\n" \
      "-o, --output <path>   : destination directory prefix (or output file for --repair-video)\n" \
      "--repair-video <file> : reconstruct missing moov atom in an unfinalized MP4/MOV\n" \
      "--reference <file>    : working MP4/MOV from the same camera/profile (for --repair-video)\n" \
      "--only <list>         : carve only listed extensions or presets (photos,raw,videos,audio,docs,archives)\n" \
      "--list-formats        : list all supported file families, presets, and aliases\n" \
      "--min-size <N[K|M|G]> : skip recovered files smaller than N bytes\n" \
      "--max-size <N[K|M|G]> : skip recovered files larger than N bytes\n" \
      "--dry-run             : scan and estimate recoverable files/bytes without writing files\n" \
      "--dedup               : remove exact SHA-256 duplicate files during recovery\n" \
      "--organize            : sort recovered files into category and YYYY-MM folders\n" \
      "--no-report           : skip SHA-256 hashing and HTML/JSON dossier generation\n" \
      "--open                : open recovery_report.html in the default browser when finished\n" \
      "--wizard              : launch the guided 4-step TUI recovery wizard\n" \
      "--progress-json       : stream NDJSON progress updates to stderr during recovery\n" \
      "--mapfile <path>      : skip unrescued/bad ranges from a GNU ddrescue mapfile\n" \
      "--allow-same-device   : allow non-interactive output on the same physical disk as source\n" \
      "--case-id <id>        : case identifier embedded in the recovery report\n" \
      "--examiner <name>     : examiner name embedded in the recovery report\n" \
      "--notes <text>        : case notes embedded in the recovery report\n" \
      "--list, -l, /list     : display current disks and partitions\n" \
      "--doctor              : run system permissions and environment diagnostics\n" \
      "--json                : output machine-readable JSON (defaults to --list if no --cmd)\n" \
      "--log, /log           : create a photorec.log file\n" \
      "--debug, /debug       : add debug information\n" \
      "--cmd <dev> <cmds>    : run scripted non-interactive carving commands (or --cmd resume)\n" \
      "\n" \
      "Note: Legacy /flag and -flag forms remain supported alongside standard --flag options.\n" \
      "\n" \
      "PhotoRec-NG searches for various file formats (JPEG, RAW, Office...) and writes\n" \
      "recovered files plus recovery_report.html, recovery_manifest.json, and SHA256SUMS.txt.\n");
}

#ifndef DISABLED_FOR_FRAMAC
static void display_version(void)
{
  printf("\n");
  printf("Version: %s\n", VERSION);
  printf("Compiler: %s\n", get_compiler());
#ifdef RECORD_COMPILATION_DATE
  printf("Compilation date: %s\n", get_compilation_date());
#endif
  printf("ext2fs lib: %s, ntfs lib: %s, ewf lib: %s, libjpeg: %s, curses lib: %s, zlib: %s\n",
      td_ext2fs_version(), td_ntfs_version(), td_ewf_version(), td_jpeg_version(), td_curses_version(), td_zlib_version());
#ifdef HAVE_ICONV
  printf("iconv support: yes\n");
#else
  printf("iconv support: no\n");
#endif
  printf("OS: %s\n" , get_os());
}
#endif

int main( int argc, char **argv )
{
  list_disk_t *list_disk=NULL;
  /*@ assert list_disk == \null; */
  /*@ assert valid_list_disk(list_disk); */
  int i;
#ifdef DISABLED_FOR_FRAMAC
  char *argv_framac[]={ "photorec", "/cmd", "file.dd", "search", NULL };
#endif
#ifdef SUDO_BIN
  int use_sudo=0;
#endif
  int create_log=TD_LOG_NONE;
  int run_setlocale=1;
  int do_list=0;
  int do_list_formats=0;
  int do_doctor=0;
  int end_of_opts=0;
  int syntax_err=0;
  const char *only_spec=NULL;
  const char *repair_corrupt=NULL;
  const char *repair_ref=NULL;
  const char *raw_output_arg=NULL;
  int only_subfilter=0;
  int testdisk_mode=TESTDISK_O_RDONLY|TESTDISK_O_READAHEAD_32K;
  list_disk_t *element_disk;
  const char *logfile="photorec.log";
  int log_opened=0;
  int log_errno=0;
#ifdef HAVE_NCURSES
  SCREEN *json_screen=NULL;
  FILE *json_devnull_out=NULL;
  FILE *json_devnull_in=NULL;
#endif
  struct ph_options options={
    .paranoid=1,
    .keep_corrupted_file=0,
    .mode_ext2=0,
    .expert=0,
    .lowmem=0,
    .dedup=0,
    .organize=0,
    .no_report=0,
    .allow_same_device=0,
    .dry_run=0,
    .open_report=0,
    .progress_json=0,
    .wizard=0,
    .verbose=0,
    .json_output=0,
    .min_size=0,
    .max_size=0,
    .only_subext_spec=NULL,
    .mapfile_path=NULL,
    .case_id=NULL,
    .examiner=NULL,
    .case_notes=NULL,
    .list_file_format=array_file_enable
  };
  struct ph_param params;
  if(argc <= 0)
    return 1;
  /*@ assert valid_list_disk(list_disk); */ ;
  memset(&params, 0, sizeof(params));
  params.recup_dir=NULL;
  params.cmd_device=NULL;
  params.cmd_run=NULL;
  params.carve_free_space_only=0;
  params.disk=NULL;
  params.report=NULL;
  params.zero_map=NULL;
  params.zero_map_chunks=0;
  /*@ assert valid_ph_param(&params); */
  /* random (weak is ok) is needed for GPT */
  srand(time(NULL)& (long)0xffffffff);
  /*@ assert valid_list_disk(list_disk); */ ;
#ifdef HAVE_SIGACTION
  /* set up the signal handler for SIGINT & SIGHUP */
  sigemptyset(&action.sa_mask);
  sigaddset(&action.sa_mask, SIGINT);
  sigaddset(&action.sa_mask, SIGHUP);
  sigaddset(&action.sa_mask, SIGTERM);
  action.sa_handler  = &sighup_hdlr;
  action.sa_flags = 0;
  if(sigaction(SIGINT, &action, NULL)==-1)
  {
    printf("Error on SIGACTION call\n");
    return -1;
  }
  if(sigaction(SIGHUP, &action, NULL)==-1)
  {
    printf("Error on SIGACTION call\n");
    return -1;
  }
  if(sigaction(SIGTERM, &action, NULL)==-1)
  {
    printf("Error on SIGACTION call\n");
    return -1;
  }
#endif
#ifndef DISABLED_FOR_FRAMAC
  for(i=1;i<argc;i++)
  {
    if(strcmp(argv[i],"--")==0)
      break;
    if(strcmp(argv[i],"--json")==0 || strcmp(argv[i],"/json")==0 || strcmp(argv[i],"-json")==0)
    {
      options.json_output=1;
      break;
    }
  }
  if(!options.json_output)
    printf("PhotoRec-NG %s, Data Recovery Utility, %s\nChristophe GRENIER <grenier@cgsecurity.org>\nhttps://www.cgsecurity.org\nChristopher W Moriarty <oss@cwmoriarty.com>\n",VERSION,TESTDISKDATE);
#endif
#if defined(DISABLED_FOR_FRAMAC)
  argc=4;
  argv=argv_framac;
#endif
  /*@ assert valid_list_disk(list_disk); */
  /*@
    @ loop unroll 256;
    @ loop invariant valid_list_disk(list_disk);
    @*/
  for(i=1;i<argc;i++)
  {
#ifndef DISABLED_FOR_FRAMAC
    if(!end_of_opts && strcmp(argv[i],"--")==0)
    {
      end_of_opts=1;
      continue;
    }
    if(end_of_opts)
    {
      disk_t *disk_car=file_test_availability(argv[i], options.verbose, testdisk_mode);
      if(disk_car==NULL)
      {
        td_print_open_error(stderr, argv[i], errno, "photorec-ng");
        delete_list_disk(list_disk);
        free(params.recup_dir);
        return 1;
      }
      list_disk=insert_new_disk(list_disk,disk_car);
      continue;
    }
    if((strcmp(argv[i],"/logname")==0) ||(strcmp(argv[i],"-logname")==0) || (strcmp(argv[i],"--logname")==0))
    {
      if(i+1>=argc)
      {
	fprintf(stderr, "Missing argument for %s\n", argv[i]);
	delete_list_disk(list_disk);
	free(params.recup_dir);
	return 1;
      }
      /*@ assert valid_read_string(argv[i+1]); */
      logfile=argv[++i];
      /*@ assert valid_read_string(logfile); */
    }
    else if((strcmp(argv[i],"/nolog")==0) ||(strcmp(argv[i],"-nolog")==0) || (strcmp(argv[i],"--nolog")==0))
    {
      create_log=TD_LOG_NONE;
    }
    else if((strcmp(argv[i],"/log")==0) ||(strcmp(argv[i],"-log")==0) || (strcmp(argv[i],"--log")==0))
    {
      if(create_log==TD_LOG_NONE)
        create_log=TD_LOG_APPEND;
    }
    else if((strcmp(argv[i],"/debug")==0) || (strcmp(argv[i],"-debug")==0) || (strcmp(argv[i],"--debug")==0))
    {
      options.verbose++;
      if(create_log==TD_LOG_NONE)
        create_log=TD_LOG_APPEND;
    }
    else if((strcmp(argv[i],"/d")==0)||(strcmp(argv[i],"-d")==0)||
            (strcmp(argv[i],"-o")==0)||(strcmp(argv[i],"--output")==0)||
            (strcmp(argv[i],"-output")==0)||(strcmp(argv[i],"/output")==0))
    {
      if(i+1>=argc)
      {
        fprintf(stderr, "Missing directory argument for %s\n", argv[i]);
        delete_list_disk(list_disk);
        free(params.recup_dir);
        return 1;
      }
      {
        const size_t len=strlen(argv[i+1]);
        raw_output_arg=argv[i+1];
        free(params.recup_dir);
        params.recup_dir=NULL;
        if(len>0 && (argv[i+1][len-1]=='\\' || argv[i+1][len-1]=='/'))
        {
          params.recup_dir=(char *)MALLOC(len + strlen(DEFAULT_RECUP_DIR) + 1);
          strcpy(params.recup_dir,argv[i+1]);
          strcat(params.recup_dir,DEFAULT_RECUP_DIR);
        }
        else if(len>0)
        {
#ifdef HAVE_SYS_STAT_H
          struct stat out_st;
          if(stat(argv[i+1], &out_st)==0 && S_ISDIR(out_st.st_mode))
          {
            params.recup_dir=(char *)MALLOC(len + 1 + strlen(DEFAULT_RECUP_DIR) + 1);
            strcpy(params.recup_dir, argv[i+1]);
            strcat(params.recup_dir, "/");
            strcat(params.recup_dir, DEFAULT_RECUP_DIR);
          }
          else
#endif
          {
            params.recup_dir=strdup(argv[i+1]);
          }
        }
      }
      i++;
    }
    else if((strcmp(argv[i],"/all")==0) || (strcmp(argv[i],"-all")==0) || (strcmp(argv[i],"--all")==0))
      testdisk_mode|=TESTDISK_O_ALL;
    else if((strcmp(argv[i],"/direct")==0) || (strcmp(argv[i],"-direct")==0) || (strcmp(argv[i],"--direct")==0))
      testdisk_mode|=TESTDISK_O_DIRECT;
    else if((strcmp(argv[i],"/help")==0) || (strcmp(argv[i],"-help")==0) || (strcmp(argv[i],"--help")==0) ||
      (strcmp(argv[i],"/h")==0) || (strcmp(argv[i],"-h")==0) ||
      (strcmp(argv[i],"/?")==0) || (strcmp(argv[i],"-?")==0))
    {
      display_help();
      delete_list_disk(list_disk);
      free(params.recup_dir);
      return 0;
    }
    else if((strcmp(argv[i],"/version")==0) || (strcmp(argv[i],"-version")==0) || (strcmp(argv[i],"--version")==0) ||
      (strcmp(argv[i],"/v")==0) || (strcmp(argv[i],"-v")==0) || (strcmp(argv[i],"-V")==0))
    {
      display_version();
      delete_list_disk(list_disk);
      free(params.recup_dir);
      return 0;
    }
    else if((strcmp(argv[i],"--repair-video")==0) || (strcmp(argv[i],"-repair-video")==0) || (strcmp(argv[i],"/repair-video")==0))
    {
      if(i+1>=argc)
      {
        fprintf(stderr, "Missing corrupt video path for %s\n", argv[i]);
        delete_list_disk(list_disk);
        free(params.recup_dir);
        return 1;
      }
      repair_corrupt=argv[++i];
    }
    else if((strcmp(argv[i],"--reference")==0) || (strcmp(argv[i],"--ref")==0) ||
            (strcmp(argv[i],"-reference")==0) || (strcmp(argv[i],"/reference")==0))
    {
      if(i+1>=argc)
      {
        fprintf(stderr, "Missing reference video path for %s\n", argv[i]);
        delete_list_disk(list_disk);
        free(params.recup_dir);
        return 1;
      }
      repair_ref=argv[++i];
    }
    else if((strcmp(argv[i],"--doctor")==0) || (strcmp(argv[i],"-doctor")==0) || (strcmp(argv[i],"/doctor")==0))
    {
      do_doctor=1;
    }
    else if((strcmp(argv[i],"/nosetlocale")==0) || (strcmp(argv[i],"-nosetlocale")==0) || (strcmp(argv[i],"--nosetlocale")==0))
      run_setlocale=0;
    else if((strcmp(argv[i],"--json")==0) || (strcmp(argv[i],"/json")==0) || (strcmp(argv[i],"-json")==0))
      options.json_output=1;
    else if((strcmp(argv[i],"--dedup")==0) || (strcmp(argv[i],"/dedup")==0) || (strcmp(argv[i],"-dedup")==0))
      options.dedup=1;
    else if((strcmp(argv[i],"--organize")==0) || (strcmp(argv[i],"/organize")==0) || (strcmp(argv[i],"-organize")==0))
      options.organize=1;
    else if((strcmp(argv[i],"--no-report")==0) || (strcmp(argv[i],"/no-report")==0) || (strcmp(argv[i],"-no-report")==0))
      options.no_report=1;
    else if((strcmp(argv[i],"--dry-run")==0) || (strcmp(argv[i],"/dry-run")==0) || (strcmp(argv[i],"-dry-run")==0))
      options.dry_run=1;
    else if((strcmp(argv[i],"--open")==0) || (strcmp(argv[i],"/open")==0) || (strcmp(argv[i],"-open")==0))
      options.open_report=1;
    else if((strcmp(argv[i],"--progress-json")==0) || (strcmp(argv[i],"/progress-json")==0) || (strcmp(argv[i],"-progress-json")==0))
      options.progress_json=1;
    else if((strcmp(argv[i],"--wizard")==0) || (strcmp(argv[i],"/wizard")==0) || (strcmp(argv[i],"-wizard")==0))
      options.wizard=1;
    else if((strcmp(argv[i],"--list-formats")==0) || (strcmp(argv[i],"/list-formats")==0) || (strcmp(argv[i],"-list-formats")==0))
      do_list_formats=1;
    else if((strcmp(argv[i],"--allow-same-device")==0) || (strcmp(argv[i],"/allow-same-device")==0) || (strcmp(argv[i],"-allow-same-device")==0))
      options.allow_same_device=1;
    else if((strcmp(argv[i],"--min-size")==0) || (strcmp(argv[i],"/min-size")==0) || (strcmp(argv[i],"-min-size")==0))
    {
      if(i+1>=argc || ph_parse_size_arg(argv[i+1], &options.min_size) != 0)
      {
        fprintf(stderr, "photorec-ng: invalid size for %s (examples: 1024, 64K, 5M, 1G)\n", argv[i]);
        delete_list_disk(list_disk);
        free(params.recup_dir);
        return 1;
      }
      i++;
    }
    else if((strcmp(argv[i],"--max-size")==0) || (strcmp(argv[i],"/max-size")==0) || (strcmp(argv[i],"-max-size")==0))
    {
      if(i+1>=argc || ph_parse_size_arg(argv[i+1], &options.max_size) != 0)
      {
        fprintf(stderr, "photorec-ng: invalid size for %s (examples: 1024, 64K, 5M, 1G)\n", argv[i]);
        delete_list_disk(list_disk);
        free(params.recup_dir);
        return 1;
      }
      i++;
    }
    else if((strcmp(argv[i],"--only")==0) || (strcmp(argv[i],"--ext")==0) || (strcmp(argv[i],"/only")==0) ||
            (strcmp(argv[i],"-only")==0) || (strcmp(argv[i],"-ext")==0) || (strcmp(argv[i],"/ext")==0))
    {
      if(i+1>=argc)
      {
        fprintf(stderr, "Missing value for %s\n", argv[i]);
        delete_list_disk(list_disk);
        free(params.recup_dir);
        return 1;
      }
      only_spec=argv[++i];
    }
    else if((strcmp(argv[i],"--mapfile")==0) || (strcmp(argv[i],"/mapfile")==0) || (strcmp(argv[i],"-mapfile")==0))
    {
      if(i+1>=argc)
      {
        fprintf(stderr, "Missing path argument for --mapfile\n");
        delete_list_disk(list_disk);
        free(params.recup_dir);
        return 1;
      }
      options.mapfile_path=argv[++i];
      {
        FILE *mf = fopen(options.mapfile_path, "r");
        if(mf == NULL)
        {
          fprintf(stderr, "Unable to open ddrescue mapfile '%s': %s\n", options.mapfile_path, strerror(errno));
          delete_list_disk(list_disk);
          free(params.recup_dir);
          return 1;
        }
        fclose(mf);
      }
    }
    else if((strcmp(argv[i],"--case-id")==0) || (strcmp(argv[i],"-case-id")==0) || (strcmp(argv[i],"/case-id")==0))
    {
      if(i+1>=argc)
      {
        fprintf(stderr, "Missing value for --case-id\n");
        delete_list_disk(list_disk);
        free(params.recup_dir);
        return 1;
      }
      options.case_id=argv[++i];
    }
    else if((strcmp(argv[i],"--examiner")==0) || (strcmp(argv[i],"-examiner")==0) || (strcmp(argv[i],"/examiner")==0))
    {
      if(i+1>=argc)
      {
        fprintf(stderr, "Missing value for --examiner\n");
        delete_list_disk(list_disk);
        free(params.recup_dir);
        return 1;
      }
      options.examiner=argv[++i];
    }
    else if((strcmp(argv[i],"--notes")==0) || (strcmp(argv[i],"-notes")==0) || (strcmp(argv[i],"/notes")==0))
    {
      if(i+1>=argc)
      {
        fprintf(stderr, "Missing value for --notes\n");
        delete_list_disk(list_disk);
        free(params.recup_dir);
        return 1;
      }
      options.case_notes=argv[++i];
    }
    else if((strcmp(argv[i],"/list")==0) || (strcmp(argv[i],"-list")==0) || (strcmp(argv[i],"--list")==0) || (strcmp(argv[i],"-l")==0))
      do_list=1;
    else
#endif
    if(strcmp(argv[i],"/cmd")==0 || strcmp(argv[i],"-cmd")==0 || strcmp(argv[i],"--cmd")==0)
    {
#ifndef DISABLED_FOR_FRAMAC
      if(i+1<argc && strcmp(argv[i+1],"resume")==0)
      {
        params.cmd_device=argv[++i];
      }
      else
#endif
      {
        disk_t *disk_car;
        if(i+2>=argc)
        {
          fprintf(stderr, "Missing arguments for %s (expected: %s <device> <commands> or %s resume)\n", argv[i], argv[i], argv[i]);
          delete_list_disk(list_disk);
          free(params.recup_dir);
          return 1;
        }
        params.cmd_device=argv[++i];
#ifdef DISABLED_FOR_FRAMAC
        params.cmd_device="disk.dd";
#endif
        params.cmd_run=argv[++i];
        /* There is no log currently */
        disk_car=file_test_availability(params.cmd_device, options.verbose, testdisk_mode);
	/*@ assert disk_car == \null || valid_disk(disk_car); */
        if(disk_car==NULL)
        {
          td_print_open_error(stderr, params.cmd_device, errno, "photorec-ng");
	  delete_list_disk(list_disk);
	  free(params.recup_dir);
	  return 1;
        }
	list_disk=insert_new_disk(list_disk,disk_car);
      }
    }
#ifndef DISABLED_FOR_FRAMAC
    else if(argv[i][0] == '-' && argv[i][1] != '\0')
    {
      fprintf(stderr, "photorec-ng: unknown option '%s' (see --help)\n", argv[i]);
      delete_list_disk(list_disk);
      free(params.recup_dir);
      return 1;
    }
    else
    {
      disk_t *disk_car=file_test_availability(argv[i], options.verbose, testdisk_mode);
      /*@ assert  valid_disk(disk_car); */
      if(disk_car==NULL)
      {
        td_print_open_error(stderr, argv[i], errno, "photorec-ng");
	delete_list_disk(list_disk);
	free(params.recup_dir);
	return 1;
      }
      list_disk=insert_new_disk(list_disk,disk_car);
    }
#endif
  }
#ifndef DISABLED_FOR_FRAMAC
  if(repair_corrupt != NULL || repair_ref != NULL)
  {
    int rc;
    if(repair_corrupt == NULL || repair_ref == NULL || raw_output_arg == NULL)
    {
      fprintf(stderr, "Usage: photorec-ng --repair-video <corrupt.mp4> --reference <good.mp4> -o <fixed.mp4> [--json]\n");
      delete_list_disk(list_disk);
      free(params.recup_dir);
      return 1;
    }
    rc = ph_repair_mp4_video(repair_corrupt, repair_ref, raw_output_arg, options.json_output, NULL);
    delete_list_disk(list_disk);
    free(params.recup_dir);
    return rc;
  }
  if(do_list_formats!=0)
  {
    ph_print_formats(options.list_file_format, options.json_output);
    delete_list_disk(list_disk);
    free(params.recup_dir);
    return 0;
  }
  if(options.min_size > 0 && options.max_size > 0 && options.min_size > options.max_size)
  {
    fprintf(stderr, "photorec-ng: --min-size (%llu) cannot exceed --max-size (%llu)\n",
            (unsigned long long)options.min_size, (unsigned long long)options.max_size);
    delete_list_disk(list_disk);
    free(params.recup_dir);
    return 1;
  }
  if(do_doctor!=0)
  {
    int rc = td_run_doctor("photorec-ng", options.json_output, params.recup_dir);
    delete_list_disk(list_disk);
    free(params.recup_dir);
    return rc;
  }
  if(only_spec != NULL)
  {
    /* Validate --only early before initializing ncurses */
    reset_array_file_enable(options.list_file_format);
    if(ph_apply_only_filter(options.list_file_format, only_spec, &only_subfilter) != 0)
    {
      delete_list_disk(list_disk);
      free(params.recup_dir);
      return 1;
    }
    if(only_subfilter)
      options.only_subext_spec = only_spec;
  }
#endif
  /*@ assert valid_ph_param(&params); */
#if defined(ENABLE_DFXML)
  xml_set_command_line(argc, argv);
#endif
  /*@ assert valid_read_string(logfile); */
  if(create_log!=TD_LOG_NONE)
    log_opened=log_open(logfile, create_log, &log_errno);
#ifdef HAVE_SETLOCALE
  if(run_setlocale>0)
  {
    const char *locale;
    locale = setlocale (LC_ALL, "");
    if (locale==NULL) {
      locale = setlocale (LC_ALL, NULL);
      log_error("Failed to set locale, using default '%s'.\n", locale);
    } else {
      log_info("Using locale '%s'.\n", locale);
    }
  }
#endif
  if(create_log!=TD_LOG_NONE && log_opened==0)
    log_opened=log_open_default(logfile, create_log, &log_errno);
#ifndef DISABLED_FOR_FRAMAC
  if(options.dry_run != 0 && params.cmd_run == NULL && do_list == 0 &&
     list_disk != NULL && list_disk->disk != NULL)
  {
    static char dry_run_cmd[] = "partition_none,search";
    params.cmd_device = list_disk->disk->device;
    params.cmd_run = dry_run_cmd;
  }
  if(options.json_output && params.cmd_run == NULL && do_list == 0 && options.dry_run == 0)
    do_list = 1;
  if(do_list!=0)
  {
    int res=0;
    if(options.json_output)
    {
      res=json_print_disk_list(stdout, "photorec-ng", list_disk, testdisk_mode, 0, options.verbose);
    }
    else
    {
      if(list_disk==NULL)
        list_disk=hd_parse(list_disk, options.verbose, testdisk_mode);
      if(list_disk==NULL)
      {
        printf("No disk detected.\n");
#if defined(HAVE_GETEUID) && !defined(__CYGWIN__) && !defined(__MINGW32__) && !defined(DJGPP)
        if(geteuid()!=0)
          printf("You need to be root to list physical disks (try: sudo photorec-ng --list).\n");
#if defined(__APPLE__)
        else
          printf("macOS Full Disk Access may be blocking raw disks.\n"
                 "Enable your Terminal app in System Settings -> Privacy & Security -> Full Disk Access,\n"
                 "quit (Cmd+Q) and reopen Terminal, then run 'sudo photorec-ng --doctor'.\n");
#endif
#endif
        res = 1;
      }
      else
      {
        for(element_disk=list_disk; element_disk!=NULL; element_disk=element_disk->next)
          element_disk->disk=new_diskcache(element_disk->disk, testdisk_mode);
        hd_update_all_geometry(list_disk, options.verbose);
        for(element_disk=list_disk; element_disk!=NULL; element_disk=element_disk->next)
        {
          disk_t *disk = element_disk->disk;
          list_part_t *list_part = NULL;
          list_part_t *el_part;
          const unsigned int ss = (disk->sector_size > 0) ? disk->sector_size : DEFAULT_SECTOR_SIZE;
          if(disk->description!=NULL)
            printf("%s\n", disk->description(disk));
          autodetect_arch(disk, NULL);
          if(disk->arch != NULL)
          {
            printf("Partition table type: %s\n", disk->arch->part_name ? disk->arch->part_name : "Unknown");
            if(disk->arch->read_part != NULL)
              list_part = disk->arch->read_part(disk, options.verbose, 0);
          }
          for(el_part = list_part; el_part != NULL; el_part = el_part->next)
          {
            const partition_t *p = el_part->part;
            const char *tname = (p->arch != NULL && p->arch->get_partition_typename != NULL)
                                ? p->arch->get_partition_typename(p) : NULL;
            printf("  %2u %-16s %10llu %10llu %10llu",
                   p->order,
                   tname ? tname : "Unknown",
                   (unsigned long long)(p->part_offset / ss),
                   (unsigned long long)((p->part_offset + p->part_size) / ss),
                   (unsigned long long)(p->part_size / ss));
            if(p->partname[0] != '\0')
              printf(" [%s]", p->partname);
            else if(p->fsname[0] != '\0')
              printf(" [%s]", p->fsname);
            printf("\n");
          }
          part_free_list(list_part);
          printf("\n");
        }
        delete_list_disk(list_disk);
      }
    }
    free(params.recup_dir);
    log_close();
    return res;
  }
#endif
#ifdef HAVE_NCURSES
  /* ncurses need locale for correct unicode support */
  {
    const int is_cmd_resume = (params.cmd_device != NULL && strcmp(params.cmd_device, "resume") == 0);
#if !defined(DJGPP) && !defined(__MINGW32__) && defined(HAVE_UNISTD_H)
    if(params.cmd_run == NULL && !is_cmd_resume && (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)))
    {
      fprintf(stderr, "photorec-ng: interactive TUI requires a terminal (TTY).\n"
                      "For scripts or pipes, use --list, --list-formats, --doctor, --json, --dry-run, or --cmd.\n");
      delete_list_disk(list_disk);
      free(params.recup_dir);
      log_close();
      return 1;
    }
#endif
    if((params.cmd_run!=NULL || is_cmd_resume) && (options.json_output || options.dry_run
#if !defined(DJGPP) && !defined(__MINGW32__) && defined(HAVE_UNISTD_H)
       || !isatty(STDOUT_FILENO)
#endif
      ))
    {
#if !defined(DJGPP) && !defined(__MINGW32__)
    static char dumb_term[]="dumb";
    json_devnull_out=fopen("/dev/null", "w");
    json_devnull_in=fopen("/dev/null", "r");
    if(json_devnull_out!=NULL && json_devnull_in!=NULL)
      json_screen=newterm(dumb_term, json_devnull_out, json_devnull_in);
    if(json_screen==NULL)
    {
      fprintf(stderr, "Unable to initialize headless terminal.\n");
      if(json_devnull_out!=NULL)
        fclose(json_devnull_out);
      if(json_devnull_in!=NULL)
        fclose(json_devnull_in);
      delete_list_disk(list_disk);
      free(params.recup_dir);
      log_close();
      return 1;
    }
    noecho();
    nonl();
    cbreak();
#else
    if(start_ncurses("PhotoRec-NG", argv[0]))
    {
      free(params.recup_dir);
      log_close();
      return 1;
    }
#endif
  }
  else if(start_ncurses("PhotoRec-NG", argv[0]))
  {
    free(params.recup_dir);
    log_close();
    return 1;
  }
  }
#if defined(HAVE_GETEUID) && !defined(__CYGWIN__) && !defined(__MINGW32__) && !defined(DJGPP)
  if(geteuid()!=0 && argc==1)
  {
    const int root_action = prompt_root_ncurses("PhotoRec-NG");
    if(root_action == 1)
    {
      end_ncurses();
      printf("\nPhotoRec-NG will try to restart itself using the sudo command to get\n");
      printf("root (superuser) privileges.\n\n");
      run_sudo(argc, argv, -1);
      delete_list_disk(list_disk);
      free(params.recup_dir);
      log_close();
      return 1;
    }
    else if(root_action == 2)
    {
      end_ncurses();
      free(params.recup_dir);
      log_close();
      return 0;
    }
  }
#endif
  {
    const char*filename=logfile;
    while(create_log!=TD_LOG_NONE && log_opened==0)
    {
      filename=ask_log_location(filename, log_errno);
      if(filename!=NULL)
	log_opened=log_open(filename, create_log, &log_errno);
      else
	create_log=TD_LOG_NONE;
    }
  }
  aff_copy(stdscr);
  wmove(stdscr,5,0);
  wprintw(stdscr, "Disk identification, please wait...\n");
  wrefresh(stdscr);
#endif
  {
    time_t my_time;
    my_time=time(NULL);
    log_info("\n\n%s",ctime(&my_time));
  }
  log_info("Command line: PhotoRec-NG");
  for(i=1;i<argc;i++)
    log_info(" %s", argv[i]);
  log_info("\n\n");
  log_info("PhotoRec-NG %s, Data Recovery Utility, %s\nChristophe GRENIER <grenier@cgsecurity.org>\nhttps://www.cgsecurity.org\nChristopher W Moriarty <oss@cwmoriarty.com>\n", VERSION, TESTDISKDATE);
  log_info("OS: %s\n" , get_os());
  log_info("Compiler: %s\n", get_compiler());
#ifdef RECORD_COMPILATION_DATE
  log_info("Compilation date: %s\n", get_compilation_date());
#endif
  log_info("ext2fs lib: %s, ntfs lib: %s, ewf lib: %s, libjpeg: %s, curses lib: %s\n",
      td_ext2fs_version(), td_ntfs_version(), td_ewf_version(), td_jpeg_version(), td_curses_version());
#if defined(HAVE_GETEUID) && !defined(__CYGWIN__) && !defined(__MINGW32__) && !defined(DJGPP)
  if(geteuid()!=0)
  {
    log_warning("User is not root!\n");
  }
#endif
  log_flush();
  screen_buffer_reset();
#ifndef DISABLED_FOR_FRAMAC
  /* Scan for available device only if no device or image has been supplied in parameter */
  if(list_disk==NULL)
    list_disk=hd_parse(list_disk, options.verbose, testdisk_mode);
  hd_update_all_geometry(list_disk, options.verbose);
  /* Activate the cache, even if photorec has its own */
  for(element_disk=list_disk;element_disk!=NULL;element_disk=element_disk->next)
  {
    element_disk->disk=new_diskcache(element_disk->disk, testdisk_mode);
  }
  log_disk_list(list_disk);
#endif
  reset_array_file_enable(options.list_file_format);
  file_options_load(options.list_file_format);
#ifndef DISABLED_FOR_FRAMAC
  if(only_spec != NULL)
  {
    (void)ph_apply_only_filter(options.list_file_format, only_spec, &only_subfilter);
    options.only_subext_spec = only_subfilter ? only_spec : NULL;
  }
#endif
#ifdef SUDO_BIN
  if(list_disk==NULL && geteuid()!=0)
  {
      use_sudo=2;
  }
  if(use_sudo==0)
    use_sudo=do_curses_photorec(&params, &options, list_disk);
#else
  do_curses_photorec(&params, &options, list_disk);
#endif
#ifdef HAVE_NCURSES
  end_ncurses();
  if(json_screen!=NULL)
  {
#ifdef HAVE_DELSCREEN
    delscreen(json_screen);
#endif
    json_screen=NULL;
  }
  if(json_devnull_out!=NULL)
  {
    fclose(json_devnull_out);
    json_devnull_out=NULL;
  }
  if(json_devnull_in!=NULL)
  {
    fclose(json_devnull_in);
    json_devnull_in=NULL;
  }
#endif
#ifndef DISABLED_FOR_FRAMAC
  if(options.verbose > 0)
  {
    log_info("perf: get_prev_file_header: %lu, get_prev_location_smart: %lu\n", (long unsigned)gpfh_nbr, (long unsigned)gpls_nbr);
  }
  log_info("PhotoRec-NG exited normally.\n");
#endif
  if(log_close()!=0)
  {
#ifndef DISABLED_FOR_FRAMAC
    fprintf(options.json_output ? stderr : stdout, "PhotoRec-NG: Log file corrupted!\n");
#endif
  }
  else if(params.cmd_run!=NULL && params.cmd_run[0]!='\0')
  {
    /*@ assert valid_read_string(params.cmd_run); */
#ifndef DISABLED_FOR_FRAMAC
    while(params.cmd_run[0]!='\0')
    {
      skip_comma_in_command(&params.cmd_run);
      if(check_command(&params.cmd_run,"quit",4)!=0)
        break;
    }
    if(params.cmd_run[0]!='\0')
    {
      fprintf(stderr, "PhotoRec-NG syntax error: %s\n", params.cmd_run);
      syntax_err=1;
    }
#endif
  }
#ifdef SUDO_BIN
  if(use_sudo>0)
  {
    printf("\n");
    if(use_sudo>1)
      printf("No disk found.\n");
    printf("PhotoRec-NG will try to restart itself using the sudo command to get\n");
    printf("root (superuser) privileges.\n");
    printf("\n");
    run_sudo(argc, argv, create_log);
    delete_list_disk(list_disk);
    free(params.recup_dir);
#ifdef ENABLE_DFXML
    xml_clear_command_line();
#endif
    return 1;
  }
#endif
#ifndef DISABLED_FOR_FRAMAC
  delete_list_disk(list_disk);
#endif
  free(params.recup_dir);
#ifdef ENABLE_DFXML
  xml_clear_command_line();
#endif
  return (syntax_err || params.exit_status != 0) ? 1 : 0;
}
