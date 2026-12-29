/*

    File: sudo.c

    Copyright (C) 2007 Christophe GRENIER <grenier@cgsecurity.org>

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

#ifdef SUDO_BIN
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>	/* execv, readlink */
#endif
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#include <limits.h>
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#include <stdio.h>
#include <errno.h>
#include "types.h"
#include "common.h"
#include "sudo.h"
#include "log.h"

static const char *resolve_self_path(const char *fallback, char *buf, size_t bufsz)
{
#if defined(__APPLE__)
  uint32_t sz = (uint32_t)bufsz;
  if(_NSGetExecutablePath(buf, &sz) == 0 && buf[0] == '/')
  {
    buf[bufsz - 1] = '\0';
    return buf;
  }
#elif defined(__linux__)
  ssize_t n = readlink("/proc/self/exe", buf, bufsz - 1);
  if(n > 0 && buf[0] == '/')
  {
    buf[n] = '\0';
    return buf;
  }
#endif
  (void)buf;
  (void)bufsz;
  return fallback;
}

void run_sudo(const int argc, char **argv, const int create_log)
{
  char **argv2;
  char self_buf[PATH_MAX];
  const char *prog = (argc > 0 && argv != NULL && argv[0] != NULL) ? argv[0] : "testdisk-ng";
  const char *self_path = resolve_self_path(prog, self_buf, sizeof(self_buf));
  char *extra_arg = NULL;
  if(argc <= 1)
  {
    if(create_log < 0)
    {
      argv2 = (char **)MALLOC(sizeof(char *) * 4);
      argv2[0] = strdup(SUDO_BIN);
      argv2[1] = strdup("--");
      argv2[2] = strdup(self_path);
      argv2[3] = NULL;
    }
    else
    {
      extra_arg = strdup(create_log==TD_LOG_NONE?"/nolog":"/log");
      argv2 = (char **)MALLOC(sizeof(char *) * 5);
      argv2[0] = strdup(SUDO_BIN);
      argv2[1] = strdup("--");
      argv2[2] = strdup(self_path);
      argv2[3] = extra_arg;
      argv2[4] = NULL;
    }
  }
  else
  {
    int i;
    argv2 = (char **)MALLOC(sizeof(char *) * ((size_t)argc + 3));
    argv2[0] = strdup(SUDO_BIN);
    argv2[1] = strdup("--");
    argv2[2] = strdup(self_path);
    for (i = 1; i < argc; i++)
      argv2[i + 2] = argv[i];
    argv2[argc + 2] = NULL;
  }
  if(argv2[0] == NULL || argv2[1] == NULL || argv2[2] == NULL)
  {
    free(argv2[0]);
    free(argv2[1]);
    free(argv2[2]);
    free(extra_arg);
    free(argv2);
    return;
  }
  printf("sudo may ask your user password, it doesn't ask for the root password.\n");
  printf("Usually there is no echo or '*' displayed when you type your password.\n");
  printf("\n");
  fflush(stdout);
  if(execv(argv2[0], argv2)<0)
  {
    printf("%s failed: %s\n", SUDO_BIN, strerror(errno));
    printf("Press Enter key to quit.\n");
    (void)getchar();
  }
  free(argv2[0]);
  free(argv2[1]);
  free(argv2[2]);
  free(extra_arg);
  free(argv2);
}
#endif
