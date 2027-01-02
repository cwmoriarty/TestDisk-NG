/*

    File: testdisk.c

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

#ifndef SUDO_BIN
#if defined(HAVE_GETEUID) && !defined(__CYGWIN__) && !defined(__MINGW32__) && !defined(DJGPP)
#define SUDO_BIN "/usr/bin/sudo"
#endif
#endif

#if defined(DISABLED_FOR_FRAMAC)
#undef HAVE_LIBEWF
#endif

#include <stdio.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_LOCALE_H
#include <locale.h>	/* setlocale */
#endif
#ifdef HAVE_SIGNAL_H
#include <signal.h>
#endif
#ifdef HAVE_TIME_H
#include <time.h>
#endif
#include "types.h"
#include "common.h"
#include "intrf.h"
#include "intrfn.h"
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#include <errno.h>
#include "intrface.h"
#include "fnctdsk.h"
#include "dir.h"
#include "ext2_dir.h"
#include "apple_dir.h"
#include "legacyfs_dir.h"
#include "rfs_dir.h"
#include "ntfs_dir.h"
#include "hdcache.h"
#include "ewf.h"
#include "log.h"
#include "hdaccess.h"
#include "sudo.h"
#include "partauto.h"
#include "misc.h"
#include "tdisksel.h"
#include "tlog.h"
#include "nodisk.h"
#include "autoset.h"
#include "hidden.h"
#include "rollback.h"
#include "json_out.h"
#include "guardrails.h"
#include "disk_image.h"

#ifdef HAVE_SIGACTION
volatile sig_atomic_t need_to_stop=0;
static struct sigaction action;

static void sighup_hdlr(int sig)
{
  const char *msg = "SIGTERM detected! TestDisk-NG has been interrupted.\n";
  size_t len = 52;
  if(sig == SIGINT)
  {
    msg = "SIGINT detected! TestDisk-NG has been interrupted.\n";
    len = 51;
  }
  else if(sig == SIGHUP)
  {
    msg = "SIGHUP detected! TestDisk-NG has been interrupted.\n";
    len = 51;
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

static int is_testdisk_slash_flag(const char *arg)
{
  if(arg == NULL || arg[0] != '/')
    return 0;
  return (strcmp(arg, "/log") == 0 || strcmp(arg, "/nolog") == 0 ||
          strcmp(arg, "/debug") == 0 || strcmp(arg, "/logname") == 0 ||
          strcmp(arg, "/dump") == 0 || strcmp(arg, "/all") == 0 ||
          strcmp(arg, "/backup") == 0 || strcmp(arg, "/direct") == 0 ||
          strcmp(arg, "/list") == 0 || strcmp(arg, "/safe") == 0 ||
          strcmp(arg, "/saveheader") == 0 || strcmp(arg, "/cmd") == 0 ||
          strcmp(arg, "/nosetlocale") == 0 || strcmp(arg, "/help") == 0 ||
          strcmp(arg, "/h") == 0 || strcmp(arg, "/?") == 0 ||
          strcmp(arg, "/version") == 0 || strcmp(arg, "/v") == 0 ||
          strcmp(arg, "/json") == 0 || strcmp(arg, "/doctor") == 0 ||
          strcmp(arg, "/undo") == 0 || strcmp(arg, "/inspect") == 0 ||
          strcmp(arg, "/dry-run") == 0 || strcmp(arg, "/sector-size") == 0 ||
          strcmp(arg, "/yes") == 0 || strcmp(arg, "/noconfirm") == 0 ||
          strcmp(arg, "/allow-same-device") == 0 ||
          strcmp(arg, "/image") == 0 || strcmp(arg, "/mapfile") == 0 ||
          strcmp(arg, "/progress-json") == 0 ||
          strcmp(arg, "/auto-snapshot") == 0 || strcmp(arg, "/handoff-report") == 0);
}

static void display_help(void)
{
  printf("\n" \
      "Usage: testdisk-ng [--log] [--debug] [file.dd|file.e01|device]\n"\
      "       testdisk-ng --list [--log] [--json] [file.dd|file.e01|device]\n" \
      "       testdisk-ng --doctor [--json]\n" \
      "       testdisk-ng --snapshot <device> [description]\n" \
      "       testdisk-ng --auto-snapshot [--log] [--handoff-report <path>] <device>\n" \
      "       testdisk-ng --inspect <file.bin> [--json]\n" \
      "       testdisk-ng --undo <file.bin> [device] [--yes] [--dry-run]\n" \
      "       testdisk-ng --image <src> <dst.img> [--mapfile <file.map>] [--json] [--progress-json]\n" \
      "       testdisk-ng --version\n" \
      "\n" \
      "--log, /log             : create a testdisk.log file\n" \
      "--debug, /debug         : add debug information\n" \
      "--list, -l, /list       : display current partitions\n" \
      "--doctor                : check permissions, Full Disk Access, and free space\n" \
      "--json                  : emit machine-readable JSON output with --list, --doctor, --inspect, --image, or --cmd\n" \
      "--progress-json         : emit NDJSON progress events to stderr during --image\n" \
      "--image <src> <dst.img> : read-only bad-sector disk clone with resumable GNU ddrescue mapfile\n" \
      "--mapfile <path>        : mapfile path for --image (default: <dst.img>.map)\n" \
      "--sector-size <bytes>   : override logical sector size for raw disk images (512, 1024, 2048, 4096)\n" \
      "--snapshot <device>     : capture safety rollback journal before disk modifications\n" \
      "--auto-snapshot         : capture pre-recovery rollback journal and continue session\n" \
      "--handoff-report <path> : record diagnostic report path in testdisk.log\n" \
      "--inspect <file>        : verify CRC32 checksums and display rollback journal details without writing\n" \
      "--undo <file>           : restore partition table from safety rollback journal\n" \
      "--allow-same-device     : allow copying files onto the same physical disk as source\n" \
      "--cmd <dev> <commands>  : run scripted non-interactive recovery commands\n" \
      "\n" \
      "Note: Legacy /flag and -flag forms remain supported alongside standard --flag options.\n" \
      "\n" \
      "TestDisk-NG checks and recovers lost partitions\n" \
      "It works with :\n" \
      "- BeFS (BeOS)                           - BSD disklabel (Free/Open/Net BSD)\n" \
      "- CramFS, Compressed File System        - DOS/Windows FAT12, FAT16 and FAT32\n" \
      "- XBox FATX                             - Windows exFAT\n" \
      "- Apple APFS, HFS, HFS+                 - JFS, IBM's Journaled File System\n" \
      "- Linux btrfs                           - Linux ext2, ext3 and ext4\n" \
      "- Linux GFS2                            - Linux LUKS\n" \
      "- Linux Raid                            - Linux Swap\n" \
      "- LVM, LVM2, Logical Volume Manager     - Netware NSS\n" \
      "- Windows NTFS                          - ReiserFS 3.5, 3.6 and 4\n" \
      "- Sun Solaris i386 disklabel            - UFS and UFS2 (Sun/BSD/...)\n" \
      "- XFS, SGI's Journaled File System      - Wii WBFS\n" \
      "- Sun ZFS\n");
}

static void display_version(void)
{
  printf("\n");
  printf("Version: %s\n", VERSION);
  printf("Compiler: %s\n", get_compiler());
#ifdef RECORD_COMPILATION_DATE
  printf("Compilation date: %s\n", get_compilation_date());
#endif
  printf("ext2fs lib: %s, ntfs lib: %s, reiserfs lib: %s, legacyfs lib: %s, apple-explorer lib: %s, ewf lib: %s, curses lib: %s\n",
      td_ext2fs_version(), td_ntfs_version(), td_reiserfs_version(), td_legacyfs_version(), td_apple_explorer_version(), td_ewf_version(), td_curses_version());
#ifdef HAVE_ICONV
  printf("iconv support: yes\n");
#else
  printf("iconv support: no\n");
#endif
  printf("OS: %s\n" , get_os());
}

static int display_disk_list(list_disk_t *list_disk, const int testdisk_mode, 
    const int create_backup, const int safe, const int saveheader, const int unit, const int verbose)
{
  list_disk_t *element_disk;
  printf("Please wait...\n");
  /* Scan for available device only if no device or image has been supplied in parameter */
  if(list_disk==NULL)
    list_disk=hd_parse(list_disk, verbose, testdisk_mode);
  if(list_disk==NULL)
  {
    printf("No disk detected.\n");
#if defined(HAVE_GETEUID) && !defined(__CYGWIN__) && !defined(__MINGW32__) && !defined(DJGPP)
    if(geteuid()!=0)
    {
      printf("You need to be root to list physical disks (try: sudo testdisk-ng --list).\n");
    }
#if defined(__APPLE__)
    else
    {
      printf("macOS Full Disk Access may be blocking raw disks.\n"
             "Enable your Terminal app in System Settings -> Privacy & Security -> Full Disk Access,\n"
             "quit (Cmd+Q) and reopen Terminal, then run 'sudo testdisk-ng --doctor'.\n");
    }
#endif
#endif
    return 1;
  }

  /* Activate the cache */
  for(element_disk=list_disk;element_disk!=NULL;element_disk=element_disk->next)
    element_disk->disk=new_diskcache(element_disk->disk,testdisk_mode);
  if(safe==0)
    hd_update_all_geometry(list_disk, verbose);
  for(element_disk=list_disk;element_disk!=NULL;element_disk=element_disk->next)
  {
    disk_t *disk=element_disk->disk;
    const int hpa_dco=is_hpa_or_dco(disk);
    printf("%s\n", disk->description(disk));
    printf("Sector size:%u\n", disk->sector_size);
    if(disk->model!=NULL)
      printf("Model: %s", disk->model);
    if(disk->serial_no!=NULL)
      printf(", S/N:%s", disk->serial_no);
    if(disk->fw_rev!=NULL)
      printf(", FW:%s", disk->fw_rev);
    printf("\n");
    if(hpa_dco!=0)
    {
      if(disk->sector_size!=0)
	printf("size       %llu sectors\n", (long long unsigned)(disk->disk_real_size/disk->sector_size));
      if(disk->user_max!=0)
	printf("user_max   %llu sectors\n", (long long unsigned)disk->user_max);
      if(disk->native_max!=0)
	printf("native_max %llu sectors\n", (long long unsigned)(disk->native_max+1));
      if(disk->dco!=0)
	printf("dco        %llu sectors\n", (long long unsigned)(disk->dco+1));
      if(hpa_dco&1)
	printf("Host Protected Area (HPA) present.\n");
      if(hpa_dco&2)
	printf("Device Configuration Overlay (DCO) present.\n");
    }
    printf("\n");
  }

  for(element_disk=list_disk;element_disk!=NULL;element_disk=element_disk->next)
  {
    disk_t *disk=element_disk->disk;
    autodetect_arch(disk, NULL);
    if(unit==UNIT_DEFAULT)
      autoset_unit(disk);
    else
      disk->unit=unit;
    interface_list(disk, verbose, saveheader, create_backup);
    printf("\n");
  }
  delete_list_disk(list_disk);
  return 0;
}


int main( int argc, char **argv )
{
  int i;
#ifdef SUDO_BIN
  int use_sudo=0;
#endif
  int verbose=0, dump_ind=0;
  int create_log=TD_LOG_NONE;
  int do_list=0;
  int do_doctor=0;
  int json_output=0;
  int syntax_err=0;
  int end_of_opts=0;
  int unit=UNIT_DEFAULT;
  int write_used;
  int saveheader=0;
  int create_backup=0;
  int run_setlocale=1;
  int done=0;
  int safe=0;
  int testdisk_mode=TESTDISK_O_RDWR|TESTDISK_O_READAHEAD_32K;
  list_disk_t *list_disk=NULL;
  list_disk_t *element_disk;
  const char *cmd_device=NULL;
  char *cmd_run=NULL;
  const char *logfile="testdisk.log";
  int log_opened=0;
  int log_errno=0;
  int auto_snapshot=0;
  int undo_yes=0;
  int undo_dry_run=0;
  unsigned int forced_sector_size=0;
  const char *inspect_file=NULL;
  const char *handoff_report_path=NULL;
  const char *image_src=NULL;
  const char *image_dst=NULL;
  const char *image_mapfile=NULL;
  int progress_json=0;
#ifdef HAVE_NCURSES
  SCREEN *json_screen=NULL;
  FILE *json_devnull_out=NULL;
  FILE *json_devnull_in=NULL;
#endif
  if(argc <= 0)
    return 1;
  /* srand needed for GPT creation (weak is ok) */
  srand(time(NULL));
#ifdef HAVE_SIGACTION
  /* set up the signal handler for SIGINT & SIGHUP */
  sigemptyset(&action.sa_mask);
  sigaddset(&action.sa_mask, SIGINT);
  sigaddset(&action.sa_mask, SIGHUP);
  sigaddset(&action.sa_mask, SIGTERM);
  action.sa_handler  = &sighup_hdlr;
  action.sa_flags = 0;
  if( sigaction(SIGINT,  &action, NULL)==-1 ||
      sigaction(SIGHUP,  &action, NULL)==-1 ||
      sigaction(SIGTERM, &action, NULL)==-1 )
  {
    printf("Error on SIGACTION call\n");
    return -1;
  }
#endif
  for(i=1;i<argc;i++)
  {
    if(strcmp(argv[i],"--")==0)
      break;
    if(strcmp(argv[i],"--json")==0 || strcmp(argv[i],"/json")==0 || strcmp(argv[i],"-json")==0)
      json_output=1;
  }
  if(!json_output)
    printf("TestDisk-NG %s, Data Recovery Utility, %s\nChristophe GRENIER <grenier@cgsecurity.org>\nhttps://www.cgsecurity.org\nChristopher W Moriarty <oss@cwmoriarty.com>\n",VERSION,TESTDISKDATE);
  for(i=1;i<argc;i++)
  {
    if(!end_of_opts && strcmp(argv[i],"--")==0)
    {
      end_of_opts=1;
      continue;
    }
    if(end_of_opts)
    {
      disk_t *disk_car=file_test_availability(argv[i], verbose, testdisk_mode);
      if(disk_car==NULL)
      {
	td_print_open_error(stderr, argv[i], errno, "testdisk-ng");
	delete_list_disk(list_disk);
	log_close();
	return 1;
      }
      list_disk=insert_new_disk(list_disk,disk_car);
      continue;
    }
    if((strcmp(argv[i],"/dump")==0) || (strcmp(argv[i],"-dump")==0) || (strcmp(argv[i],"--dump")==0))
      dump_ind=1;
    else if((strcmp(argv[i],"/logname")==0) ||(strcmp(argv[i],"-logname")==0) || (strcmp(argv[i],"--logname")==0))
    {
      if(i+1>=argc)
      {
	fprintf(stderr, "Missing argument for %s\n", argv[i]);
	delete_list_disk(list_disk);
	log_close();
	return 1;
      }
      logfile=argv[++i];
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
      verbose++;
      if(create_log==TD_LOG_NONE)
        create_log=TD_LOG_APPEND;
    }
    else if(strcmp(argv[i],"-y")==0 || strcmp(argv[i],"--yes")==0 || strcmp(argv[i],"/yes")==0 ||
            strcmp(argv[i],"-noconfirm")==0 || strcmp(argv[i],"--noconfirm")==0 || strcmp(argv[i],"/noconfirm")==0)
    {
      undo_yes=1;
    }
    else if(strcmp(argv[i],"--dry-run")==0 || strcmp(argv[i],"-dry-run")==0 || strcmp(argv[i],"/dry-run")==0)
    {
      undo_dry_run=1;
    }
    else if(strcmp(argv[i],"--sector-size")==0 || strcmp(argv[i],"-sector-size")==0 || strcmp(argv[i],"/sector-size")==0)
    {
      char *endp = NULL;
      unsigned long ss_val;
      if(i+1>=argc)
      {
        fprintf(stderr, "Missing value for --sector-size (512, 1024, 2048, or 4096)\n");
        delete_list_disk(list_disk);
        return 1;
      }
      ss_val = strtoul(argv[++i], &endp, 10);
      if(endp == NULL || *endp != '\0' ||
         (ss_val != 512UL && ss_val != 1024UL && ss_val != 2048UL && ss_val != 4096UL))
      {
        fprintf(stderr, "Invalid --sector-size '%s' (supported: 512, 1024, 2048, 4096)\n", argv[i]);
        delete_list_disk(list_disk);
        return 1;
      }
      forced_sector_size = (unsigned int)ss_val;
    }
    else if(strcmp(argv[i],"--image")==0 || strcmp(argv[i],"-image")==0 || strcmp(argv[i],"/image")==0)
    {
      if(i+2>=argc)
      {
        fprintf(stderr, "Usage: testdisk-ng --image <source> <dest.img> [--mapfile <file.map>]\n");
        delete_list_disk(list_disk);
        return 1;
      }
      image_src = argv[++i];
      image_dst = argv[++i];
    }
    else if(strcmp(argv[i],"--mapfile")==0 || strcmp(argv[i],"-mapfile")==0 || strcmp(argv[i],"/mapfile")==0)
    {
      if(i+1>=argc)
      {
        fprintf(stderr, "Missing path argument for --mapfile\n");
        delete_list_disk(list_disk);
        return 1;
      }
      image_mapfile = argv[++i];
    }
    else if(strcmp(argv[i],"--progress-json")==0 || strcmp(argv[i],"-progress-json")==0 || strcmp(argv[i],"/progress-json")==0)
    {
      progress_json = 1;
    }
    else if(strcmp(argv[i],"--inspect")==0 || strcmp(argv[i],"-inspect")==0 || strcmp(argv[i],"/inspect")==0)
    {
      if(i+1>=argc)
      {
        fprintf(stderr, "Missing journal path for --inspect\n");
        delete_list_disk(list_disk);
        return 1;
      }
      inspect_file = argv[++i];
    }
    else if((strcmp(argv[i],"/all")==0) || (strcmp(argv[i],"-all")==0) || (strcmp(argv[i],"--all")==0))
      testdisk_mode|=TESTDISK_O_ALL;
    else if((strcmp(argv[i],"/backup")==0) || (strcmp(argv[i],"-backup")==0) || (strcmp(argv[i],"--backup")==0))
      create_backup=1;
    else if((strcmp(argv[i],"/direct")==0) || (strcmp(argv[i],"-direct")==0) || (strcmp(argv[i],"--direct")==0))
      testdisk_mode|=TESTDISK_O_DIRECT;
    else if(strcmp(argv[i], "--snapshot")==0 || strcmp(argv[i], "/snapshot")==0 || strcmp(argv[i], "-snapshot")==0 || strcmp(argv[i], "--backup-journal")==0)
    {
      const char *target_dev;
      const char *desc;
      disk_t *disk_car;
      char journal_path[256];
      int res;
      if(i + 1 >= argc)
      {
        fprintf(stderr, "Missing device argument for --snapshot\n");
        delete_list_disk(list_disk);
        log_close();
        return 1;
      }
      target_dev = argv[++i];
      desc = (i + 1 < argc && argv[i + 1][0] != '-' && !is_testdisk_slash_flag(argv[i + 1])) ? argv[++i] : "Manual Safety Snapshot";
      disk_car = file_test_availability(target_dev, verbose, TESTDISK_O_RDONLY);
      if(disk_car == NULL)
      {
        td_print_open_error(stderr, target_dev, errno, "testdisk-ng");
        delete_list_disk(list_disk);
        log_close();
        return 1;
      }
      journal_path[0] = '\0';
      res = safety_rollback_backup(disk_car, desc, journal_path, sizeof(journal_path));
      if(res == 0)
        printf("Created safety rollback journal: %s\n", journal_path);
      else
        fprintf(stderr, "Failed to create safety rollback journal (code %d).\n", res);
      disk_car->clean(disk_car);
      delete_list_disk(list_disk);
      log_close();
      return (res == 0 ? 0 : 1);
    }
    else if(strcmp(argv[i], "--undo")==0 || strcmp(argv[i], "/undo")==0 || strcmp(argv[i], "-undo")==0)
    {
      const char *undo_file;
      const char *override_dev = NULL;
      int non_interactive = undo_yes;
      int is_dry = undo_dry_run;
      int res;
      if(i + 1 >= argc)
      {
        fprintf(stderr, "Missing journal path for --undo\n");
        delete_list_disk(list_disk);
        log_close();
        return 1;
      }
      undo_file = argv[++i];
      while(i + 1 < argc)
      {
        if(strcmp(argv[i + 1], "-y") == 0 || strcmp(argv[i + 1], "--yes") == 0 ||
           strcmp(argv[i + 1], "/yes") == 0 || strcmp(argv[i + 1], "-noconfirm") == 0 ||
           strcmp(argv[i + 1], "--noconfirm") == 0 || strcmp(argv[i + 1], "/noconfirm") == 0)
        {
          non_interactive = 1;
          i++;
        }
        else if(strcmp(argv[i + 1], "--dry-run") == 0 || strcmp(argv[i + 1], "-dry-run") == 0 ||
                strcmp(argv[i + 1], "/dry-run") == 0)
        {
          is_dry = 1;
          i++;
        }
        else if(strcmp(argv[i + 1], "--json") == 0 || strcmp(argv[i + 1], "/json") == 0 ||
                strcmp(argv[i + 1], "-json") == 0)
        {
          json_output = 1;
          i++;
        }
        else if(override_dev == NULL && argv[i + 1][0] != '-' && !is_testdisk_slash_flag(argv[i + 1]))
        {
          override_dev = argv[++i];
        }
        else
        {
          break;
        }
      }
      res = is_dry
          ? testdisk_rollback_inspect(undo_file, json_output)
          : testdisk_rollback_restore(undo_file, override_dev, non_interactive);
      delete_list_disk(list_disk);
      log_close();
      return (res == 0 ? 0 : (res == 2 ? 2 : 1));
    }
    else if(strcmp(argv[i], "--auto-snapshot")==0 || strcmp(argv[i], "-auto-snapshot")==0 || strcmp(argv[i], "/auto-snapshot")==0)
    {
      auto_snapshot = 1;
    }
    else if(strcmp(argv[i], "--handoff-report")==0 || strcmp(argv[i], "-handoff-report")==0 || strcmp(argv[i], "/handoff-report")==0)
    {
      if(i + 1 >= argc)
      {
        fprintf(stderr, "Missing path argument for --handoff-report\n");
        delete_list_disk(list_disk);
        log_close();
        return 1;
      }
      handoff_report_path = argv[++i];
    }
    else if((strcmp(argv[i],"/help")==0) || (strcmp(argv[i],"-help")==0) || (strcmp(argv[i],"--help")==0) ||
      (strcmp(argv[i],"/h")==0) || (strcmp(argv[i],"-h")==0) ||
      (strcmp(argv[i],"/?")==0) || (strcmp(argv[i],"-?")==0))
    {
      display_help();
      delete_list_disk(list_disk);
      log_close();
      return 0;
    }
    else if((strcmp(argv[i],"/version")==0) || (strcmp(argv[i],"-version")==0) || (strcmp(argv[i],"--version")==0) ||
      (strcmp(argv[i],"/v")==0) || (strcmp(argv[i],"-v")==0) || (strcmp(argv[i],"-V")==0))
    {
      display_version();
      delete_list_disk(list_disk);
      log_close();
      return 0;
    }
    else if(strcmp(argv[i],"--doctor")==0 || strcmp(argv[i],"-doctor")==0 || strcmp(argv[i],"/doctor")==0)
    {
      do_doctor = 1;
    }
    else if(strcmp(argv[i],"--json")==0 || strcmp(argv[i],"/json")==0 || strcmp(argv[i],"-json")==0)
    {
      json_output=1;
    }
    else if(strcmp(argv[i],"/list")==0 || strcmp(argv[i],"-list")==0 || strcmp(argv[i],"--list")==0 || strcmp(argv[i],"-l")==0)
    {
      do_list=1;
    }
    else if(strcmp(argv[i],"-lu")==0)
    {
      do_list=1;
      unit=UNIT_SECTOR;
    }
    else if((strcmp(argv[i],"/nosetlocale")==0) || (strcmp(argv[i],"-nosetlocale")==0) || (strcmp(argv[i],"--nosetlocale")==0))
      run_setlocale=0;
    else if((strcmp(argv[i],"/safe")==0) || (strcmp(argv[i],"-safe")==0) || (strcmp(argv[i],"--safe")==0))
      safe=1;
    else if((strcmp(argv[i],"/allow-same-device")==0) || (strcmp(argv[i],"-allow-same-device")==0) || (strcmp(argv[i],"--allow-same-device")==0))
      td_set_allow_same_device(1);
    else if((strcmp(argv[i],"/saveheader")==0) || (strcmp(argv[i],"-saveheader")==0) || (strcmp(argv[i],"--saveheader")==0))
      saveheader=1;
    else if(strcmp(argv[i],"/cmd")==0 || strcmp(argv[i],"-cmd")==0 || strcmp(argv[i],"--cmd")==0)
    {
      if(i+2>=argc)
      {
	fprintf(stderr, "Missing arguments for %s (expected: %s <device> <commands>)\n", argv[i], argv[i]);
	delete_list_disk(list_disk);
	log_close();
	return 1;
      }
      {
	disk_t *disk_car;
	cmd_device=argv[++i];
	cmd_run=argv[++i];
	disk_car=file_test_availability(cmd_device, verbose, testdisk_mode);
	if(disk_car==NULL)
	{
	  td_print_open_error(stderr, cmd_device, errno, "testdisk-ng");
	  delete_list_disk(list_disk);
	  log_close();
	  return 1;
	}
	list_disk=insert_new_disk(list_disk,disk_car);
      }
    }
    else if(argv[i][0] == '-' && argv[i][1] != '\0')
    {
      fprintf(stderr, "testdisk-ng: unknown option '%s' (see --help)\n", argv[i]);
      delete_list_disk(list_disk);
      log_close();
      return 1;
    }
    else
    {
      disk_t *disk_car=file_test_availability(argv[i], verbose, testdisk_mode);
      if(disk_car==NULL)
      {
	td_print_open_error(stderr, argv[i], errno, "testdisk-ng");
	delete_list_disk(list_disk);
	log_close();
	return 1;
      }
      list_disk=insert_new_disk(list_disk,disk_car);
    }
  }
  if(image_src != NULL)
  {
    int rc = testdisk_image_disk(image_src, image_dst, image_mapfile, forced_sector_size,
                                 td_get_allow_same_device(), json_output, progress_json, verbose);
    delete_list_disk(list_disk);
    return rc;
  }
  if(inspect_file != NULL)
  {
    int rc = testdisk_rollback_inspect(inspect_file, json_output);
    delete_list_disk(list_disk);
    return (rc == 0 ? 0 : 1);
  }
  if(forced_sector_size > 0)
  {
    for(element_disk = list_disk; element_disk != NULL; element_disk = element_disk->next)
    {
      disk_t *d = element_disk->disk;
      if(d != NULL)
      {
        d->sector_size = forced_sector_size;
        d->geom.bytes_per_sector = forced_sector_size;
        if(d->geom.heads_per_cylinder > 0 && d->geom.sectors_per_head > 0)
          d->geom.cylinders = (unsigned long)(d->disk_size /
              ((uint64_t)d->geom.heads_per_cylinder * d->geom.sectors_per_head * forced_sector_size));
      }
    }
  }
  if(create_log!=TD_LOG_NONE && log_opened==0)
    log_opened=log_open(logfile, create_log, &log_errno);
  if(do_doctor != 0)
  {
    int rc = td_run_doctor("testdisk-ng", json_output, NULL);
    delete_list_disk(list_disk);
    log_close();
    return rc;
  }
  if(handoff_report_path != NULL)
  {
    char safe_path[512];
    size_t sp_i;
    if(create_log == TD_LOG_NONE)
      create_log = TD_LOG_APPEND;
    if(log_opened == 0)
      log_opened = log_open(logfile, create_log, &log_errno);
    for(sp_i = 0; handoff_report_path[sp_i] != '\0' && sp_i < sizeof(safe_path) - 1; sp_i++)
    {
      const unsigned char c = (unsigned char)handoff_report_path[sp_i];
      safe_path[sp_i] = (c < 0x20 || c == 0x7f) ? ' ' : (char)c;
    }
    safe_path[sp_i] = '\0';
    log_info("Montserrat handoff diagnostic report: %s\n", safe_path);
    log_flush();
  }
  if(auto_snapshot != 0)
  {
    FILE *snap_out = json_output ? stderr : stdout;
    if(list_disk == NULL)
    {
      fprintf(snap_out, "Warning: --auto-snapshot requested without a target device or image; continuing.\n");
      log_warning("--auto-snapshot requested without a target device or image; continuing.\n");
    }
    for(element_disk = list_disk; element_disk != NULL; element_disk = element_disk->next)
    {
      char journal_path[256];
      int snap_res;
      journal_path[0] = '\0';
      snap_res = rollback_create_snapshot(element_disk->disk, "Automated Pre-Recovery Snapshot", journal_path, sizeof(journal_path));
      if(snap_res == 0)
      {
        fprintf(snap_out, "Created safety rollback journal: %s\n", journal_path);
        log_info("Created safety rollback journal: %s\n", journal_path);
      }
      else
      {
        fprintf(snap_out, "Warning: Could not create safety rollback journal for %s (code %d); continuing.\n",
            element_disk->disk->device != NULL ? element_disk->disk->device : "target", snap_res);
        log_warning("Could not create safety rollback journal for %s (code %d); continuing.\n",
            element_disk->disk->device != NULL ? element_disk->disk->device : "target", snap_res);
      }
    }
    log_flush();
  }
  screen_buffer_reset();
  if(json_output && cmd_run == NULL && do_list == 0)
    do_list = 1;
  if(do_list!=0)
  {
    const int res = json_output
        ? json_print_disk_list(stdout, "testdisk-ng", list_disk, testdisk_mode, safe, verbose)
        : display_disk_list(list_disk, testdisk_mode, create_backup, safe, saveheader, unit, verbose);
    log_close();
    return res;
  }
  if(json_output && cmd_run != NULL)
    json_testdisk_set_enabled(1);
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
#ifdef HAVE_NCURSES
  /* ncurses need locale for correct unicode support */
#if !defined(DJGPP) && !defined(__MINGW32__) && defined(HAVE_UNISTD_H)
  if(cmd_run == NULL && (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)))
  {
    fprintf(stderr, "testdisk-ng: interactive TUI requires a terminal (TTY).\n"
                    "For scripts or pipes, use --list, --doctor, --json, --snapshot, --undo, or --cmd.\n");
    delete_list_disk(list_disk);
    log_close();
    return 1;
  }
#endif
  if(cmd_run != NULL && (json_output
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
      log_close();
      return 1;
    }
    noecho();
    nonl();
    cbreak();
#else
    if(start_ncurses("TestDisk-NG",argv[0]))
    {
      log_close();
      return 1;
    }
#endif
  }
  else if(start_ncurses("TestDisk-NG",argv[0]))
  {
    log_close();
    return 1;
  }
#if defined(HAVE_GETEUID) && !defined(__CYGWIN__) && !defined(__MINGW32__) && !defined(DJGPP)
  if(geteuid()!=0 && argc==1)
  {
    const int root_action = prompt_root_ncurses("TestDisk-NG");
    if(root_action == 1)
    {
      end_ncurses();
      printf("\nTestDisk-NG will try to restart itself using the sudo command to get\n");
      printf("root (superuser) privileges.\n\n");
      run_sudo(argc, argv, -1);
      delete_list_disk(list_disk);
      log_close();
      return 1;
    }
    else if(root_action == 2)
    {
      end_ncurses();
      log_close();
      return 0;
    }
  }
#endif
  if(argc==1 && create_log==TD_LOG_NONE)
  {
    verbose=1;
    create_log=ask_testdisk_log_creation();
    if(create_log==TD_LOG_CREATE || create_log==TD_LOG_APPEND)
      log_opened=log_open(logfile, create_log, &log_errno);
  }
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
#endif
  {
    time_t my_time;
    my_time=time(NULL);
    log_info("\n\n%s",ctime(&my_time));
  }
  log_info("Command line: TestDisk-NG");
  for(i=1;i<argc;i++)
    log_info(" %s", argv[i]);
  log_info("\n\n");
  log_info("TestDisk-NG %s, Data Recovery Utility, %s\nChristophe GRENIER <grenier@cgsecurity.org>\nhttps://www.cgsecurity.org\nChristopher W Moriarty <oss@cwmoriarty.com>\n", VERSION, TESTDISKDATE);
  log_info("OS: %s\n" , get_os());
  log_info("Compiler: %s\n", get_compiler());
#ifdef RECORD_COMPILATION_DATE
  log_info("Compilation date: %s\n", get_compilation_date());
#endif
  log_info("ext2fs lib: %s, ntfs lib: %s, reiserfs lib: %s, legacyfs lib: %s, apple-explorer lib: %s, ewf lib: %s, curses lib: %s\n",
      td_ext2fs_version(), td_ntfs_version(), td_reiserfs_version(), td_legacyfs_version(), td_apple_explorer_version(), td_ewf_version(), td_curses_version());
#if defined(HAVE_GETEUID) && !defined(__CYGWIN__) && !defined(__MINGW32__) && !defined(DJGPP)
  if(geteuid()!=0)
  {
    log_warning("User is not root!\n");
  }
#endif
  log_flush();
#ifdef HAVE_NCURSES
  aff_copy(stdscr);
  wmove(stdscr,5,0);
  wprintw(stdscr, "Please wait...\n");
  wrefresh(stdscr);
#endif
  /* Scan for available device only if no device or image has been supplied in parameter */
  if(list_disk==NULL)
    list_disk=hd_parse(list_disk, verbose, testdisk_mode);
  /* Activate the cache */
  for(element_disk=list_disk;element_disk!=NULL;element_disk=element_disk->next)
    element_disk->disk=new_diskcache(element_disk->disk,testdisk_mode);
#ifdef HAVE_NCURSES
  wmove(stdscr,6,0);
  for(element_disk=list_disk;element_disk!=NULL;element_disk=element_disk->next)
  {
    wprintw(stdscr,"%s\n",element_disk->disk->description(element_disk->disk));
  }
  wrefresh(stdscr);
#endif
  if(safe==0)
    hd_update_all_geometry(list_disk, verbose);
  log_disk_list(list_disk);
  legacyfs_dir_set_disk_list(list_disk);
#ifdef SUDO_BIN
  if(list_disk==NULL && geteuid()!=0)
  {
    use_sudo=2;
  }
  if(use_sudo==0)
    use_sudo=do_curses_testdisk(verbose,dump_ind,list_disk,saveheader,cmd_device,&cmd_run);
#else
  do_curses_testdisk(verbose,dump_ind,list_disk,saveheader,cmd_device,&cmd_run);
#endif
#ifdef HAVE_NCURSES
  end_ncurses();
  if(json_screen != NULL)
  {
#ifdef HAVE_DELSCREEN
    delscreen(json_screen);
#endif
    json_screen = NULL;
  }
  if(json_devnull_out != NULL)
  {
    fclose(json_devnull_out);
    json_devnull_out = NULL;
  }
  if(json_devnull_in != NULL)
  {
    fclose(json_devnull_in);
    json_devnull_in = NULL;
  }
#endif
  log_info("\n");
  while(done==0)
  {
    int command='Q';
    if(cmd_run!=NULL)
    {
      skip_comma_in_command(&cmd_run);
      if(check_command(&cmd_run,"list",4)==0)
      {
	command='L';
      }
      else if(check_command(&cmd_run,"quit",4)==0)
      {
	command='Q';
	while(cmd_run[0]!='\0')
	{
	  skip_comma_in_command(&cmd_run);
	  if(check_command(&cmd_run,"quit",4)!=0)
	    break;
	}
      }
      else if(cmd_run[0]!='\0')
      {
	log_critical("Syntax error in command line: %s\n",cmd_run);
	fprintf(stderr, "Syntax error in command line: %s\n",cmd_run);
	syntax_err=1;
      }
    }
    switch(command)
    {
      case 'L':
	for(element_disk=list_disk;element_disk!=NULL;element_disk=element_disk->next)
	  interface_list(element_disk->disk, verbose, saveheader, create_backup);
	break;
      case 'q':
      case 'Q':
	done = 1;
	break;
    }
  }
  cmd_device=NULL;
  cmd_run=NULL;
  legacyfs_dir_set_disk_list(NULL);
  write_used=delete_list_disk(list_disk);
  log_info("TestDisk-NG exited normally.\n");
  if(log_close()!=0)
  {
    printf("TestDisk-NG: Log file corrupted!\n");
  }
  if(write_used!=0)
  {
    printf("You have to reboot for the change to take effect.\n");
  }
#ifdef SUDO_BIN
  if(use_sudo>0)
  {
    printf("\n");
    if(use_sudo>1)
      printf("No disk found.\n");
    printf("TestDisk-NG will try to restart itself using the sudo command to get\n");
    printf("root (superuser) privileges.\n");
    printf("\n");
    run_sudo(argc, argv, create_log);
    return 1;
  }
#endif
  return (syntax_err || td_get_filecopy_refused() != 0) ? 1 : 0;
}
