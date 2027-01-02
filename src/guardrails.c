/*

    File: guardrails.c

    Shared recovery safety guardrails for TestDisk-NG and PhotoRec-NG:
    - Same-physical-device destination detection (macOS IOKit, Linux sysfs/Btrfs)
    - Upfront destination free-space checks (64-bit safe, macOS statfs)
    - SSD / TRIM detection (macOS IOStorageFeatures Unmap, Linux sysfs queue)
    - Encryption header detection (LUKS1/2, BitLocker, FileVault/APFS) and
      Shannon entropy zero-file root-cause diagnosis

    This software is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

 */
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <stdio.h>
#include <errno.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif
#if !defined(__MINGW32__) && !defined(DJGPP)
#include <sys/statvfs.h>
#endif
#if defined(__APPLE__)
#include <sys/param.h>
#include <sys/mount.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOBSD.h>
#include <IOKit/storage/IOMedia.h>
#endif
#if defined(__linux__)
#include <dirent.h>
#include <sys/sysmacros.h>
#endif
#include "types.h"
#include "common.h"
#include "apfs_common.h"
#include "guardrails.h"

static int g_td_allow_same_device = 0;
static int g_td_filecopy_refused = 0;

void td_set_allow_same_device(int allow)
{
  g_td_allow_same_device = (allow != 0) ? 1 : 0;
}

int td_get_allow_same_device(void)
{
  return g_td_allow_same_device;
}

void td_set_filecopy_refused(int refused)
{
  g_td_filecopy_refused = (refused != 0) ? 1 : 0;
}

int td_get_filecopy_refused(void)
{
  return g_td_filecopy_refused;
}

const char *td_enc_type_name(td_enc_type_t enc_type)
{
  switch(enc_type)
  {
    case TD_ENC_LUKS:         return "luks";
    case TD_ENC_BITLOCKER:    return "bitlocker";
    case TD_ENC_FILEVAULT:    return "filevault";
    case TD_ENC_CORESTORAGE:  return "corestorage";
    case TD_ENC_HIGH_ENTROPY: return "high_entropy";
    case TD_ENC_NONE:
    default:                  return NULL;
  }
}

void td_format_unlock_command(td_enc_type_t enc_type, const disk_t *disk,
                              const partition_t *partition, char *out, size_t out_sz)
{
  char dev_buf[256];
  const char *raw = (disk != NULL && disk->device != NULL && disk->device[0] != '\0')
                    ? disk->device : "<device>";
  const unsigned int ord = (partition != NULL) ? partition->order : 0u;

  if(out == NULL || out_sz == 0u)
    return;
  out[0] = '\0';
  if(enc_type == TD_ENC_NONE)
    return;

  if(ord > 0u && strncmp(raw, "/dev/rdisk", 10u) == 0 && strchr(raw + 10u, 's') == NULL)
    snprintf(dev_buf, sizeof(dev_buf), "/dev/disk%ss%u", raw + 10u, ord);
  else if(ord > 0u && strncmp(raw, "/dev/disk", 9u) == 0 && strchr(raw + 9u, 's') == NULL)
    snprintf(dev_buf, sizeof(dev_buf), "%ss%u", raw, ord);
  else if(ord > 0u && (strncmp(raw, "/dev/nvme", 9u) == 0 || strncmp(raw, "/dev/mmcblk", 11u) == 0 || strncmp(raw, "/dev/loop", 9u) == 0))
    snprintf(dev_buf, sizeof(dev_buf), "%sp%u", raw, ord);
  else if(ord > 0u && strncmp(raw, "/dev/", 5u) == 0)
    snprintf(dev_buf, sizeof(dev_buf), "%s%u", raw, ord);
  else
    snprintf(dev_buf, sizeof(dev_buf), "%s", raw);

  switch(enc_type)
  {
    case TD_ENC_LUKS:
      snprintf(out, out_sz, "sudo cryptsetup open --readonly %s rescue_vol", dev_buf);
      break;
    case TD_ENC_BITLOCKER:
      snprintf(out, out_sz, "dislocker -r -V %s -u -- /mnt/bde", dev_buf);
      break;
    case TD_ENC_FILEVAULT:
      snprintf(out, out_sz, "diskutil apfs unlockVolume %s -readonly", dev_buf);
      break;
    case TD_ENC_CORESTORAGE:
      snprintf(out, out_sz, "diskutil cs unlockVolume <UUID>");
      break;
    case TD_ENC_HIGH_ENTROPY:
      snprintf(out, out_sz, "Unlock encrypted volume read-only at OS layer before scanning");
      break;
    case TD_ENC_NONE:
    default:
      break;
  }
}

static void td_fill_enc_messages(td_media_diag_t *out)
{
  switch(out->enc_type)
  {
    case TD_ENC_LUKS:
      out->cause_code = "encrypted_luks";
      out->summary = "LUKS encrypted volume detected";
      out->hint = "Unlock read-only first: sudo cryptsetup open --readonly <dev> rescue_vol, then scan /dev/mapper/rescue_vol.";
      break;
    case TD_ENC_BITLOCKER:
      out->cause_code = "encrypted_bitlocker";
      out->summary = "BitLocker encrypted volume detected";
      out->hint = "Unlock read-only first (Windows: manage-bde -unlock; Linux/macOS: dislocker -r -V <dev> -p<key> -- /mnt/bde), then scan the unlocked image.";
      break;
    case TD_ENC_FILEVAULT:
      out->cause_code = "encrypted_filevault";
      out->summary = "FileVault / encrypted APFS volume detected";
      out->hint = "Unlock read-only first: diskutil apfs unlockVolume <diskXsY> -readonly, then scan the unlocked volume (or check APFS /Snapshots in testdisk-ng).";
      break;
    case TD_ENC_CORESTORAGE:
      out->cause_code = "encrypted_filevault";
      out->summary = "Encrypted CoreStorage FileVault volume detected";
      out->hint = "Unlock read-only first: diskutil cs unlockVolume <UUID>, then scan the unlocked logical volume.";
      break;
    case TD_ENC_HIGH_ENTROPY:
      out->cause_code = "encrypted_or_high_entropy";
      out->summary = "High-entropy ciphertext detected (no readable headers) - likely encrypted volume";
      out->hint = "Data appears encrypted (FileVault, BitLocker, LUKS, or VeraCrypt). Unlock it read-only at the OS layer, then scan the unlocked volume.";
      break;
    case TD_ENC_NONE:
    default:
      break;
  }
}

#ifndef DISABLED_FOR_FRAMAC

static char *td_last_path_sep(char *s)
{
  char *slash = strrchr(s, '/');
#if defined(__MINGW32__) || defined(_WIN32)
  char *bslash = strrchr(s, '\\');
  if(bslash != NULL && (slash == NULL || bslash > slash))
    slash = bslash;
#endif
  return slash;
}

/* Walk up non-existent path components until stat() succeeds.
 * Returns 1 on success, 0 on error or path truncation. */
static int td_resolve_existing_dir(const char *path, char *out_dir, size_t out_dir_sz, struct stat *out_st)
{
  struct stat st;
  char buf[4096];
  char *slash;
  int n;

  if(path == NULL || path[0] == '\0' || out_dir == NULL || out_dir_sz < 2u)
    return 0;

  n = snprintf(buf, sizeof(buf), "%s", path);
  if(n < 0 || (size_t)n >= sizeof(buf))
    return 0;

  /* Strip trailing separators except root "/" */
  {
    size_t len = (size_t)n;
    while(len > 1u && (buf[len - 1u] == '/'
#if defined(__MINGW32__) || defined(_WIN32)
          || buf[len - 1u] == '\\'
#endif
          ))
      buf[--len] = '\0';
  }

  while(stat(buf, &st) != 0)
  {
    slash = td_last_path_sep(buf);
    if(slash == NULL)
    {
      snprintf(buf, sizeof(buf), ".");
      if(stat(buf, &st) != 0)
        return 0;
      break;
    }
    if(slash == buf)
    {
      if(buf[1] == '\0')
        return 0;
      buf[1] = '\0';
    }
    else
    {
      *slash = '\0';
    }
  }

  if(!S_ISDIR(st.st_mode))
  {
    slash = td_last_path_sep(buf);
    if(slash == NULL)
      snprintf(buf, sizeof(buf), ".");
    else if(slash == buf)
      buf[1] = '\0';
    else
      *slash = '\0';
    if(stat(buf, &st) != 0)
      return 0;
  }

  n = snprintf(out_dir, out_dir_sz, "%s", buf);
  if(n < 0 || (size_t)n >= out_dir_sz)
    return 0;
  if(out_st != NULL)
    *out_st = st;
  return 1;
}

#if defined(__APPLE__)
static mach_port_t td_apple_iokit_port(void)
{
#if defined(__MAC_OS_X_VERSION_MIN_REQUIRED) && __MAC_OS_X_VERSION_MIN_REQUIRED >= 120000
  return kIOMainPortDefault;
#else
  return kIOMasterPortDefault;
#endif
}

#define TD_APPLE_MAX_ANCESTORS 32

typedef struct {
  char names[TD_APPLE_MAX_ANCESTORS][64];
  unsigned int count;
} td_apple_bsd_set_t;

static void td_apple_bsd_set_add(td_apple_bsd_set_t *set, const char *name)
{
  unsigned int i;
  if(name == NULL || name[0] == '\0' || set->count >= TD_APPLE_MAX_ANCESTORS)
    return;
  for(i = 0u; i < set->count; i++)
  {
    if(strcmp(set->names[i], name) == 0)
      return;
  }
  snprintf(set->names[set->count], sizeof(set->names[0]), "%s", name);
  set->count++;
}

static void td_apple_collect_bsd_ancestors(const char *bsd, td_apple_bsd_set_t *set)
{
  mach_port_t port;
  CFMutableDictionaryRef match;
  io_service_t svc;
  io_iterator_t iter = 0;

  set->count = 0u;
  if(bsd == NULL || bsd[0] == '\0')
    return;
  td_apple_bsd_set_add(set, bsd);

  /* Also add whole-disk stem if bsd is diskNsM (catches sibling slices even if IOKit hides one) */
  if(strncmp(bsd, "disk", 4u) == 0 && bsd[4] >= '0' && bsd[4] <= '9')
  {
    const char *s = strchr(bsd + 4u, 's');
    if(s != NULL && (size_t)(s - bsd) < 64u)
    {
      char stem[64];
      memcpy(stem, bsd, (size_t)(s - bsd));
      stem[s - bsd] = '\0';
      td_apple_bsd_set_add(set, stem);
    }
  }

  port = td_apple_iokit_port();
  match = IOBSDNameMatching(port, 0, bsd);
  if(match == NULL)
    return;
  svc = IOServiceGetMatchingService(port, match);
  if(svc == 0)
    return;
  if(IORegistryEntryCreateIterator(svc, kIOServicePlane,
      kIORegistryIterateParents | kIORegistryIterateRecursively, &iter) == KERN_SUCCESS)
  {
    io_registry_entry_t entry;
    while((entry = IOIteratorNext(iter)) != 0)
    {
      CFTypeRef bsd_ref = IORegistryEntryCreateCFProperty(entry, CFSTR(kIOBSDNameKey), kCFAllocatorDefault, 0);
      if(bsd_ref != NULL)
      {
        if(CFGetTypeID(bsd_ref) == CFStringGetTypeID())
        {
          char bsd_name[64];
          if(CFStringGetCString((CFStringRef)bsd_ref, bsd_name, sizeof(bsd_name), kCFStringEncodingUTF8))
            td_apple_bsd_set_add(set, bsd_name);
        }
        CFRelease(bsd_ref);
      }
      IOObjectRelease(entry);
    }
    IOObjectRelease(iter);
  }
  IOObjectRelease(svc);
}

static int td_apple_bsd_sets_intersect(const td_apple_bsd_set_t *a, const td_apple_bsd_set_t *b)
{
  unsigned int i, j;
  for(i = 0u; i < a->count; i++)
  {
    for(j = 0u; j < b->count; j++)
    {
      if(strcmp(a->names[i], b->names[j]) == 0)
        return 1;
    }
  }
  return 0;
}

static void td_apple_probe_ssd_and_unmap(const char *dev_path, int *out_is_ssd, int *out_unmap)
{
  const char *bsd;
  char *rp = NULL;
  const char *eff = dev_path;
  mach_port_t port;
  CFMutableDictionaryRef match;
  io_service_t svc;

  *out_is_ssd = 0;
  *out_unmap = 0;
  if(dev_path == NULL)
    return;
  rp = realpath(dev_path, NULL);
  if(rp != NULL)
    eff = rp;
  if(strncmp(eff, "/dev/", 5u) != 0)
  {
    free(rp);
    return;
  }
  bsd = eff + 5u;
  while(*bsd == '/')
    bsd++;
  if(strncmp(bsd, "rdisk", 5u) == 0)
    bsd++;
  if(bsd[0] == '\0')
  {
    free(rp);
    return;
  }
  port = td_apple_iokit_port();
  match = IOBSDNameMatching(port, 0, bsd);
  free(rp);
  if(match == NULL)
    return;
  svc = IOServiceGetMatchingService(port, match);
  if(svc == 0)
    return;
  {
    CFTypeRef charProp = IORegistryEntrySearchCFProperty(
        svc, kIOServicePlane, CFSTR("Device Characteristics"),
        kCFAllocatorDefault, kIORegistryIterateParents | kIORegistryIterateRecursively);
    if(charProp != NULL)
    {
      if(CFGetTypeID(charProp) == CFDictionaryGetTypeID())
      {
        CFTypeRef mt = CFDictionaryGetValue((CFDictionaryRef)charProp, CFSTR("Medium Type"));
        if(mt != NULL && CFGetTypeID(mt) == CFStringGetTypeID())
        {
          char buf[64];
          if(CFStringGetCString((CFStringRef)mt, buf, sizeof(buf), kCFStringEncodingUTF8))
          {
            if(strstr(buf, "Solid State") != NULL)
              *out_is_ssd = 1;
          }
        }
      }
      CFRelease(charProp);
    }
  }
  if(!*out_is_ssd)
  {
    CFTypeRef protoProp = IORegistryEntrySearchCFProperty(
        svc, kIOServicePlane, CFSTR("Protocol Characteristics"),
        kCFAllocatorDefault, kIORegistryIterateParents | kIORegistryIterateRecursively);
    if(protoProp != NULL)
    {
      if(CFGetTypeID(protoProp) == CFDictionaryGetTypeID())
      {
        CFTypeRef pt = CFDictionaryGetValue((CFDictionaryRef)protoProp, CFSTR("Physical Interconnect"));
        if(pt != NULL && CFGetTypeID(pt) == CFStringGetTypeID())
        {
          char buf[64];
          if(CFStringGetCString((CFStringRef)pt, buf, sizeof(buf), kCFStringEncodingUTF8))
          {
            if(strstr(buf, "NVMe") != NULL || strstr(buf, "Apple Fabric") != NULL)
              *out_is_ssd = 1;
          }
        }
      }
      CFRelease(protoProp);
    }
  }
  {
    CFTypeRef featProp = IORegistryEntrySearchCFProperty(
        svc, kIOServicePlane, CFSTR("IOStorageFeatures"),
        kCFAllocatorDefault, kIORegistryIterateParents | kIORegistryIterateRecursively);
    if(featProp != NULL)
    {
      if(CFGetTypeID(featProp) == CFDictionaryGetTypeID())
      {
        CFTypeRef unmap = CFDictionaryGetValue((CFDictionaryRef)featProp, CFSTR("Unmap"));
        if(unmap != NULL && CFGetTypeID(unmap) == CFBooleanGetTypeID() &&
           CFBooleanGetValue((CFBooleanRef)unmap))
          *out_unmap = 1;
      }
      CFRelease(featProp);
    }
  }
  IOObjectRelease(svc);
}
#endif

#if defined(__linux__)
static int td_linux_read_dev_id(const char *sys_dev_file, dev_t *out_dev)
{
  FILE *fp = fopen(sys_dev_file, "r");
  unsigned int maj = 0, min = 0;
  if(fp == NULL)
    return 0;
  if(fscanf(fp, "%u:%u", &maj, &min) == 2)
  {
    fclose(fp);
    *out_dev = makedev(maj, min);
    return 1;
  }
  fclose(fp);
  return 0;
}

#define TD_LINUX_MAX_DEVS 64

typedef struct {
  dev_t devs[TD_LINUX_MAX_DEVS];
  unsigned int count;
} td_linux_dev_set_t;

static int td_linux_dev_set_contains(const td_linux_dev_set_t *s, dev_t d)
{
  unsigned int i;
  for(i = 0u; i < s->count; i++)
  {
    if(s->devs[i] == d)
      return 1;
  }
  return 0;
}

static void td_linux_dev_set_add(td_linux_dev_set_t *s, dev_t d)
{
  if(s->count >= TD_LINUX_MAX_DEVS || td_linux_dev_set_contains(s, d))
    return;
  s->devs[s->count++] = d;
}

/* Collect a block device's ancestor/slave chain and root physical backing devices. */
static void td_linux_collect_backing_devs(dev_t dev, td_linux_dev_set_t *visited,
                                          td_linux_dev_set_t *leaves, int depth)
{
  char path[64];
  dev_t parent_dev;
  DIR *d;
  int has_lower = 0;

  if(depth > 6 || td_linux_dev_set_contains(visited, dev))
    return;
  td_linux_dev_set_add(visited, dev);

  /* Parent whole-disk if dev is a partition */
  if(snprintf(path, sizeof(path), "/sys/dev/block/%u:%u/../dev", major(dev), minor(dev)) < (int)sizeof(path))
  {
    if(td_linux_read_dev_id(path, &parent_dev) && parent_dev != dev)
    {
      has_lower = 1;
      td_linux_collect_backing_devs(parent_dev, visited, leaves, depth + 1);
    }
  }
  /* Underlying dm/md/LUKS/LVM slave devices */
  if(snprintf(path, sizeof(path), "/sys/dev/block/%u:%u/slaves", major(dev), minor(dev)) < (int)sizeof(path))
  {
    d = opendir(path);
    if(d != NULL)
    {
      struct dirent *de;
      while((de = readdir(d)) != NULL)
      {
        char spath[384];
        dev_t slave_dev;
        int n;
        if(de->d_name[0] == '.')
          continue;
        n = snprintf(spath, sizeof(spath), "%s/%s/dev", path, de->d_name);
        if(n > 0 && (size_t)n < sizeof(spath) &&
           td_linux_read_dev_id(spath, &slave_dev) && slave_dev != dev)
        {
          has_lower = 1;
          td_linux_collect_backing_devs(slave_dev, visited, leaves, depth + 1);
        }
      }
      closedir(d);
    }
  }
  if(!has_lower)
    td_linux_dev_set_add(leaves, dev);
}

static int td_linux_dev_sets_intersect(const td_linux_dev_set_t *a, const td_linux_dev_set_t *b)
{
  unsigned int i;
  for(i = 0u; i < a->count; i++)
  {
    if(td_linux_dev_set_contains(b, a->devs[i]))
      return 1;
  }
  return 0;
}

/* Decode /proc/self/mountinfo octal escapes (\040, \011, \012, \134) */
static size_t td_linux_unescape_mountinfo(const char *src, size_t src_len, char *dst, size_t dst_sz)
{
  size_t i = 0u, out = 0u;
  if(dst_sz == 0u)
    return 0u;
  while(i < src_len && out + 1u < dst_sz)
  {
    if(src[i] == '\\' && i + 3u < src_len &&
       src[i + 1u] >= '0' && src[i + 1u] <= '3' &&
       src[i + 2u] >= '0' && src[i + 2u] <= '7' &&
       src[i + 3u] >= '0' && src[i + 3u] <= '7')
    {
      const unsigned int oct = (unsigned int)((src[i + 1u] - '0') * 64 +
                                              (src[i + 2u] - '0') * 8 +
                                              (src[i + 3u] - '0'));
      dst[out++] = (char)oct;
      i += 4u;
    }
    else
    {
      dst[out++] = src[i++];
    }
  }
  dst[out] = '\0';
  return out;
}

static int td_linux_resolve_btrfs_dev(const char *dir_path, dev_t *out_dev)
{
  char *rp = realpath(dir_path, NULL);
  const char *resolved = (rp != NULL) ? rp : dir_path;
  FILE *fp;
  char line[4096];
  size_t best_len = 0u;
  char best_src[1024] = "";

  fp = fopen("/proc/self/mountinfo", "r");
  if(fp == NULL)
  {
    free(rp);
    return 0;
  }
  while(fgets(line, sizeof(line), fp) != NULL)
  {
    size_t llen = strlen(line);
    char *sep;
    char *p;
    int col = 0;
    char *mnt;

    /* Discard remainder of any over-long line so the next iteration starts fresh */
    if(llen == sizeof(line) - 1u && line[llen - 1u] != '\n')
    {
      int ch;
      while((ch = fgetc(fp)) != EOF && ch != '\n')
        ;
    }

    sep = strstr(line, " - ");
    if(sep == NULL)
      continue;
    p = line;
    while(col < 4 && p < sep)
    {
      p = strchr(p, ' ');
      if(p == NULL) break;
      p++;
      col++;
    }
    if(col != 4 || p >= sep)
      continue;
    mnt = p;
    {
      char *mend = strchr(mnt, ' ');
      char mnt_dec[4096];
      size_t mlen;
      if(mend == NULL || mend > sep)
        continue;
      mlen = td_linux_unescape_mountinfo(mnt, (size_t)(mend - mnt), mnt_dec, sizeof(mnt_dec));
      if(mlen >= best_len && mlen > 0u && strncmp(resolved, mnt_dec, mlen) == 0 &&
         (mlen == 1u || resolved[mlen] == '\0' || resolved[mlen] == '/'))
      {
        char *src = strchr(sep + 3, ' ');
        best_len = mlen;
        best_src[0] = '\0';
        if(src != NULL)
        {
          char *send;
          src++;
          send = strchr(src, ' ');
          if(send == NULL)
            send = strchr(src, '\n');
          if(send != NULL && send > src)
          {
            (void)td_linux_unescape_mountinfo(src, (size_t)(send - src), best_src, sizeof(best_src));
          }
        }
      }
    }
  }
  fclose(fp);
  free(rp);
  if(best_src[0] == '/')
  {
    struct stat st;
    if(stat(best_src, &st) == 0 && S_ISBLK(st.st_mode))
    {
      *out_dev = st.st_rdev;
      return 1;
    }
  }
  return 0;
}

static int td_linux_read_u64_file(const char *path, uint64_t *out)
{
  FILE *fp = fopen(path, "r");
  unsigned long long v = 0;
  if(fp == NULL)
    return 0;
  if(fscanf(fp, "%llu", &v) == 1)
  {
    fclose(fp);
    *out = (uint64_t)v;
    return 1;
  }
  fclose(fp);
  return 0;
}

static int td_linux_is_virtual_block(const char *dev_path, dev_t rdev)
{
  const unsigned int maj = major(rdev);
  const char *base;
  /* Major 1 = RAM disk, Major 7 = loop device */
  if(maj == 1u || maj == 7u)
    return 1;
  if(dev_path != NULL)
  {
    base = strrchr(dev_path, '/');
    base = (base != NULL) ? (base + 1) : dev_path;
    if(strncmp(base, "loop", 4u) == 0 || strncmp(base, "ram", 3u) == 0 || strncmp(base, "zram", 4u) == 0)
      return 1;
  }
  return 0;
}
#endif

#endif /* !DISABLED_FOR_FRAMAC */

int td_is_same_device_dest(const disk_t *disk, const char *dest_path,
                            char *resolved_dir, size_t resolved_dir_sz)
{
#ifdef DISABLED_FOR_FRAMAC
  (void)disk;
  (void)dest_path;
  (void)resolved_dir;
  (void)resolved_dir_sz;
  return 0;
#else
  struct stat src_st;
  struct stat dst_st;
  char parent_dir[4096];
  int same_dev = 0;

  if(resolved_dir != NULL && resolved_dir_sz > 0u)
    resolved_dir[0] = '\0';
  if(disk == NULL || disk->device == NULL || dest_path == NULL || dest_path[0] == '\0')
    return 0;
  if(stat(disk->device, &src_st) != 0)
    return 0;
  /* Regular disk image files on the local filesystem are safe to recover alongside */
  if(!S_ISBLK(src_st.st_mode) && !S_ISCHR(src_st.st_mode))
    return 0;

  if(!td_resolve_existing_dir(dest_path, parent_dir, sizeof(parent_dir), &dst_st))
    return 0;
  if(resolved_dir != NULL && resolved_dir_sz > 0u)
    snprintf(resolved_dir, resolved_dir_sz, "%s", parent_dir);

  /* Block major:minor and char major:minor are separate namespaces; only compare S_ISBLK */
  if(S_ISBLK(src_st.st_mode) && src_st.st_rdev == dst_st.st_dev)
    same_dev = 1;
#if defined(__APPLE__)
  if(!same_dev)
  {
    char *src_rp = realpath(disk->device, NULL);
    const char *src_path = (src_rp != NULL) ? src_rp : disk->device;
    if(strncmp(src_path, "/dev/", 5u) == 0)
    {
      struct statfs sfs;
      if(statfs(parent_dir, &sfs) == 0)
      {
        const char *dst_dev_path = NULL;
        if(strncmp(sfs.f_mntfromname, "/dev/", 5u) == 0)
          dst_dev_path = sfs.f_mntfromname;
        else
        {
          /* APFS snapshots mount as "com.apple.TimeMachine...@/dev/disk3s5" */
          const char *at_dev = strstr(sfs.f_mntfromname, "@/dev/");
          if(at_dev != NULL)
            dst_dev_path = at_dev + 1u;
        }
        if(dst_dev_path != NULL)
        {
          const char *src_bsd = src_path + 5u;
          const char *dst_bsd = dst_dev_path + 5u;
          td_apple_bsd_set_t src_set, dst_set;
          while(*src_bsd == '/') src_bsd++;
          while(*dst_bsd == '/') dst_bsd++;
          if(strncmp(src_bsd, "rdisk", 5u) == 0)
            src_bsd++;
          if(strncmp(dst_bsd, "rdisk", 5u) == 0)
            dst_bsd++;
          td_apple_collect_bsd_ancestors(src_bsd, &src_set);
          td_apple_collect_bsd_ancestors(dst_bsd, &dst_set);
          if(td_apple_bsd_sets_intersect(&src_set, &dst_set))
            same_dev = 1;
        }
      }
    }
    free(src_rp);
  }
#elif defined(__linux__)
  if(!same_dev && S_ISBLK(src_st.st_mode))
  {
    dev_t check_dst = dst_st.st_dev;
    if(major(check_dst) == 0)
      (void)td_linux_resolve_btrfs_dev(parent_dir, &check_dst);
    if(major(check_dst) != 0)
    {
      td_linux_dev_set_t src_vis, src_leaves, dst_vis, dst_leaves;
      src_vis.count = 0u;
      src_leaves.count = 0u;
      dst_vis.count = 0u;
      dst_leaves.count = 0u;
      td_linux_collect_backing_devs(src_st.st_rdev, &src_vis, &src_leaves, 0);
      td_linux_collect_backing_devs(check_dst, &dst_vis, &dst_leaves, 0);
      if(td_linux_dev_sets_intersect(&src_vis, &dst_vis) ||
         td_linux_dev_sets_intersect(&src_leaves, &dst_leaves))
        same_dev = 1;
      /* Check all member devices of multi-device Btrfs pools via /sys/fs/btrfs/<fsid>/devices/ */
      if(!same_dev && major(dst_st.st_dev) == 0)
      {
        DIR *bdir = opendir("/sys/fs/btrfs");
        if(bdir != NULL)
        {
          struct dirent *be;
          while(!same_dev && (be = readdir(bdir)) != NULL)
          {
            char dpath[512];
            DIR *ddir;
            int pool_matches_dst = 0;
            int pool_matches_src = 0;
            if(be->d_name[0] == '.')
              continue;
            snprintf(dpath, sizeof(dpath), "/sys/fs/btrfs/%s/devices", be->d_name);
            ddir = opendir(dpath);
            if(ddir == NULL)
              continue;
            {
              struct dirent *de;
              while((de = readdir(ddir)) != NULL)
              {
                char devfile[640];
                dev_t mdev = 0;
                if(de->d_name[0] == '.')
                  continue;
                snprintf(devfile, sizeof(devfile), "%s/%s/dev", dpath, de->d_name);
                if(td_linux_read_dev_id(devfile, &mdev))
                {
                  td_linux_dev_set_t m_vis, m_leaves;
                  m_vis.count = 0u;
                  m_leaves.count = 0u;
                  td_linux_collect_backing_devs(mdev, &m_vis, &m_leaves, 0);
                  if(td_linux_dev_sets_intersect(&m_vis, &dst_vis) ||
                     td_linux_dev_sets_intersect(&m_leaves, &dst_leaves))
                    pool_matches_dst = 1;
                  if(td_linux_dev_sets_intersect(&m_vis, &src_vis) ||
                     td_linux_dev_sets_intersect(&m_leaves, &src_leaves))
                    pool_matches_src = 1;
                }
              }
            }
            closedir(ddir);
            if(pool_matches_dst && pool_matches_src)
              same_dev = 1;
          }
          closedir(bdir);
        }
      }
    }
  }
#endif
  return same_dev;
#endif
}

int td_get_dest_free_bytes(const char *dest_path, uint64_t *out_free_bytes,
                           char *resolved_dir, size_t resolved_dir_sz)
{
#if defined(DISABLED_FOR_FRAMAC) || defined(__MINGW32__) || defined(DJGPP)
  (void)dest_path;
  (void)out_free_bytes;
  (void)resolved_dir;
  (void)resolved_dir_sz;
  return 0;
#else
  char dir_buf[4096];
  uint64_t avail = 0ULL;
  uint64_t bsize = 0ULL;

  if(resolved_dir != NULL && resolved_dir_sz > 0u)
    resolved_dir[0] = '\0';
  if(out_free_bytes == NULL)
    return 0;
  *out_free_bytes = 0ULL;

  if(!td_resolve_existing_dir(dest_path, dir_buf, sizeof(dir_buf), NULL))
    return 0;
  if(resolved_dir != NULL && resolved_dir_sz > 0u)
    snprintf(resolved_dir, resolved_dir_sz, "%s", dir_buf);

#if defined(__APPLE__)
  {
    /* macOS statfs uses 64-bit f_bavail (statvfs uses 32-bit fsblkcnt_t which wraps >= 16 TiB) */
    struct statfs sfs;
    if(statfs(dir_buf, &sfs) != 0)
      return 0;
    avail = (uint64_t)sfs.f_bavail;
    bsize = (uint64_t)sfs.f_bsize;
  }
#else
  {
    struct statvfs sv;
    if(statvfs(dir_buf, &sv) != 0)
      return 0;
    avail = (uint64_t)sv.f_bavail;
    bsize = (sv.f_frsize > 0) ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
  }
#endif
  if(bsize == 0ULL)
    return 0;
  if(avail > UINT64_MAX / bsize)
    *out_free_bytes = UINT64_MAX;
  else
    *out_free_bytes = avail * bsize;
  return 1;
#endif
}

int td_disk_trim_likely(const disk_t *disk, int *out_trim_supported)
{
  int is_ssd = 0;
  int trim_sup = 0;

  if(out_trim_supported != NULL)
    *out_trim_supported = 0;
  if(disk == NULL || disk->device == NULL)
    return 0;
  /* Ignore regular disk image files */
  if(strncmp(disk->device, "/dev/", 5u) != 0 && strncmp(disk->device, "\\\\.\\", 4u) != 0)
    return 0;

  if(disk->is_ssd)
    is_ssd = 1;
  if(disk->medium_type != NULL && strstr(disk->medium_type, "Solid State") != NULL)
    is_ssd = 1;

#if defined(__APPLE__) && !defined(DISABLED_FOR_FRAMAC)
  {
    int apple_ssd = 0;
    int apple_unmap = 0;
    td_apple_probe_ssd_and_unmap(disk->device, &apple_ssd, &apple_unmap);
    if(apple_ssd)
      is_ssd = 1;
    if(apple_unmap)
      trim_sup = 1;
  }
#elif defined(__linux__) && !defined(DISABLED_FOR_FRAMAC)
  {
    struct stat st;
    if(stat(disk->device, &st) == 0 && S_ISBLK(st.st_mode) &&
       !td_linux_is_virtual_block(disk->device, st.st_rdev))
    {
      char qpath[64];
      uint64_t val = 1;
      dev_t blk_dev = st.st_rdev;
      dev_t parent_dev = blk_dev;
      if(snprintf(qpath, sizeof(qpath), "/sys/dev/block/%u:%u/../dev", major(blk_dev), minor(blk_dev)) < (int)sizeof(qpath) &&
         td_linux_read_dev_id(qpath, &parent_dev))
        blk_dev = parent_dev;
      if(snprintf(qpath, sizeof(qpath), "/sys/dev/block/%u:%u/queue/rotational", major(blk_dev), minor(blk_dev)) < (int)sizeof(qpath) &&
         td_linux_read_u64_file(qpath, &val) && val == 0ULL)
        is_ssd = 1;
      if(snprintf(qpath, sizeof(qpath), "/sys/dev/block/%u:%u/queue/discard_max_bytes", major(blk_dev), minor(blk_dev)) < (int)sizeof(qpath) &&
         td_linux_read_u64_file(qpath, &val) && val > 0ULL)
        trim_sup = 1;
    }
  }
#endif

  if(out_trim_supported != NULL)
    *out_trim_supported = trim_sup;
  return (is_ssd || trim_sup) ? 1 : 0;
}

/* Pure-C base-2 logarithm for positive doubles without requiring -lm.
 * Accurate to < 1e-8 across (0, 1]. */
static double td_log2_pos(double x)
{
  int exp2_v = 0;
  int guard = 0;
  double y, y2, term, sum;
  int k;

  if(x <= 0.0)
    return 0.0;
  while(x >= 2.0 && guard++ < 1024)
  {
    x *= 0.5;
    exp2_v++;
  }
  guard = 0;
  while(x < 1.0 && guard++ < 1024)
  {
    x *= 2.0;
    exp2_v--;
  }
  y = (x - 1.0) / (x + 1.0);
  y2 = y * y;
  term = y;
  sum = 0.0;
  for(k = 1; k <= 15; k += 2)
  {
    sum += term / (double)k;
    term *= y2;
  }
  return (double)exp2_v + (2.0 * sum * 1.44269504088896340736);
}

double td_compute_entropy_bits(const uint64_t byte_hist[256], uint64_t total_samples)
{
  double h = 0.0;
  unsigned int i;

  if(byte_hist == NULL || total_samples == 0ULL)
    return 0.0;
  for(i = 0; i < 256u; i++)
  {
    if(byte_hist[i] > 0ULL)
    {
      const double p = (double)byte_hist[i] / (double)total_samples;
      h -= p * td_log2_pos(p);
    }
  }
  if(h < 0.0)
    h = 0.0;
  if(h > 8.0)
    h = 8.0;
  return h;
}

#ifndef DISABLED_FOR_FRAMAC
static td_enc_type_t td_check_enc_header_buf(const unsigned char *buf, size_t len,
                                             int *out_is_apfs, int *out_is_cs)
{
  static const unsigned char luks1_magic[6] = { 'L', 'U', 'K', 'S', 0xba, 0xbe };
  static const unsigned char luks2_magic[6] = { 'S', 'K', 'U', 'L', 0xba, 0xbe };
  static const unsigned char bitlocker_to_go_guid[16] = {
    0x3b, 0xd6, 0x67, 0x49, 0x29, 0x2e, 0xd8, 0x4a,
    0x83, 0x99, 0xf6, 0xa3, 0x39, 0xe3, 0xd0, 0x01
  };
  size_t i;

  if(buf == NULL || len < 16u)
    return TD_ENC_NONE;

  /* LUKS1 / LUKS2 header */
  if(memcmp(buf, luks1_magic, 6u) == 0)
    return TD_ENC_LUKS;
  if(len >= 0x4006u && memcmp(buf + 0x4000u, luks2_magic, 6u) == 0)
    return TD_ENC_LUKS;

  /* BitLocker VBR ("-FVE-FS-" at +3) or raw FVE metadata block at +0 */
  if(memcmp(buf + 3u, "-FVE-FS-", 8u) == 0 || memcmp(buf, "-FVE-FS-", 8u) == 0)
    return TD_ENC_BITLOCKER;

  /* BitLocker-To-Go GUID inside VBR (first 512 bytes) */
  if(len >= 512u)
  {
    for(i = 0; i + 16u <= 512u; i++)
    {
      if(buf[i] == 0x3bu && buf[i + 1u] == 0xd6u &&
         memcmp(buf + i, bitlocker_to_go_guid, 16u) == 0)
        return TD_ENC_BITLOCKER;
    }
  }

  /* Apple CoreStorage header (may be encrypted FileVault2 or unencrypted Fusion Drive) */
  if(len >= 0x60u && buf[0x58] == 'C' && buf[0x59] == 'S' &&
     td_read_le16(buf + 0x08u) == 1u && td_read_le16(buf + 0x0Au) == 0x10u)
  {
    if(out_is_cs != NULL)
      *out_is_cs = 1;
  }

  /* Apple APFS container superblock (NXSB) -- strict-aliasing-safe copy via union */
  if(len >= APFS_SUPERBLOCK_SIZE)
  {
    union {
      nx_superblock_t sb;
      unsigned char raw[APFS_SUPERBLOCK_SIZE];
    } u;
    memcpy(u.raw, buf, APFS_SUPERBLOCK_SIZE);
    if(test_APFS(&u.sb, NULL) == 0)
    {
      if(out_is_apfs != NULL)
        *out_is_apfs = 1;
    }
  }
  return TD_ENC_NONE;
}

static td_enc_type_t td_probe_whole_disk_parts(disk_t *disk, const unsigned char *head_buf,
                                               size_t head_len, int *out_is_apfs, int *out_is_cs,
                                               uint64_t *out_part_off, uint64_t *out_part_size)
{
  const unsigned int ss = (disk->sector_size >= 512u && disk->sector_size <= 4096u) ? disk->sector_size : 512u;
  unsigned char *part_buf;
  const unsigned int part_probe_len = 20480u; /* Covers +0x4000 LUKS2 secondary header */
  td_enc_type_t enc = TD_ENC_NONE;

  part_buf = (unsigned char *)malloc(part_probe_len);
  if(part_buf == NULL)
    return TD_ENC_NONE;

  /* Probe GPT partition table if present at LBA 1 */
  if(head_len >= (size_t)ss + 92u && memcmp(head_buf + ss, "EFI PART", 8u) == 0)
  {
    const uint64_t ent_lba = td_read_le64(head_buf + ss + 72u);
    const uint32_t num_ent = td_read_le32(head_buf + ss + 80u);
    const uint32_t ent_sz  = td_read_le32(head_buf + ss + 84u);
    if(ent_sz >= 128u && ent_sz <= 512u && num_ent > 0u &&
       ent_lba <= disk->disk_real_size / (uint64_t)ss)
    {
      const unsigned int check_n = (num_ent < 16u) ? num_ent : 16u;
      const unsigned int tbl_bytes = check_n * ent_sz;
      unsigned char *tbl = (unsigned char *)calloc(1u, tbl_bytes);
      if(tbl != NULL)
      {
        const uint64_t tbl_off = ent_lba * (uint64_t)ss;
        if(tbl_off < disk->disk_real_size)
        {
          const int tbl_got = disk->pread(disk, tbl, tbl_bytes, tbl_off);
          if(tbl_got >= (int)ent_sz)
          {
            static const unsigned char zero_guid[16] = {0};
            static const unsigned char esp_guid[16] = {
              0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11,
              0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b
            };
            static const unsigned char cs_guid[16] = {
              0x72, 0x6f, 0x74, 0x53, 0x67, 0x61, 0xaa, 0x11,
              0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac
            };
            unsigned int got_n = (unsigned int)tbl_got / ent_sz;
            unsigned int i;
            if(got_n > check_n)
              got_n = check_n;
            for(i = 0u; i < got_n; i++)
            {
              const unsigned char *ent = tbl + (size_t)i * ent_sz;
              uint64_t first_lba, last_lba, part_off, part_sz = 0ULL;
              if(memcmp(ent, zero_guid, 16u) == 0 || memcmp(ent, esp_guid, 16u) == 0)
                continue;
              first_lba = td_read_le64(ent + 32u);
              last_lba  = td_read_le64(ent + 40u);
              if(first_lba == 0ULL || first_lba > disk->disk_real_size / (uint64_t)ss)
                continue;
              part_off = first_lba * (uint64_t)ss;
              if(last_lba >= first_lba && (last_lba - first_lba) < (UINT64_MAX / (uint64_t)ss))
                part_sz = (last_lba - first_lba + 1ULL) * (uint64_t)ss;
              if(memcmp(ent, cs_guid, 16u) == 0)
              {
                if(out_is_cs != NULL) *out_is_cs = 1;
                if(out_part_off != NULL) *out_part_off = part_off;
                if(out_part_size != NULL) *out_part_size = part_sz;
              }
              if(part_off < disk->disk_real_size)
              {
                const int pgot = disk->pread(disk, part_buf, part_probe_len, part_off);
                if(pgot >= 512)
                {
                  int local_apfs = 0;
                  int local_cs = 0;
                  enc = td_check_enc_header_buf(part_buf, (size_t)pgot, &local_apfs, &local_cs);
                  if(local_apfs)
                  {
                    if(out_is_apfs != NULL) *out_is_apfs = 1;
                    if(out_part_off != NULL) *out_part_off = part_off;
                    if(out_part_size != NULL) *out_part_size = part_sz;
                  }
                  if(local_cs)
                  {
                    if(out_is_cs != NULL) *out_is_cs = 1;
                    if(out_part_off != NULL) *out_part_off = part_off;
                    if(out_part_size != NULL) *out_part_size = part_sz;
                  }
                  if(enc != TD_ENC_NONE)
                    break;
                }
              }
            }
          }
        }
        free(tbl);
      }
    }
    free(part_buf);
    return enc;
  }

  /* Probe MBR partition table only if all 4 boot flags are valid (0x00 or 0x80) */
  if(head_len >= 512u && head_buf[510] == 0x55u && head_buf[511] == 0xAAu)
  {
    unsigned int i;
    int valid_mbr = 1;
    for(i = 0u; i < 4u; i++)
    {
      const uint8_t bf = head_buf[446u + i * 16u];
      if(bf != 0x00u && bf != 0x80u)
      {
        valid_mbr = 0;
        break;
      }
    }
    for(i = 0u; valid_mbr && i < 4u; i++)
    {
      const unsigned char *pe = head_buf + 446u + i * 16u;
      const uint8_t ptype = pe[4];
      const uint32_t start_lba = td_read_le32(pe + 8u);
      const uint32_t sec_cnt = td_read_le32(pe + 12u);
      if(ptype == 0u || ptype == 0xEEu || start_lba == 0u || sec_cnt == 0u ||
         (uint64_t)start_lba > disk->disk_real_size / (uint64_t)ss)
        continue;
      {
        const uint64_t part_off = (uint64_t)start_lba * (uint64_t)ss;
        if(part_off < disk->disk_real_size)
        {
          const int pgot = disk->pread(disk, part_buf, part_probe_len, part_off);
          if(pgot >= 512)
          {
            enc = td_check_enc_header_buf(part_buf, (size_t)pgot, out_is_apfs, out_is_cs);
            if(enc != TD_ENC_NONE)
              break;
          }
        }
      }
    }
  }
  free(part_buf);
  return enc;
}

static void td_sample_region_stats(disk_t *disk, uint64_t base_off, uint64_t span,
                                   double *out_entropy, double *out_zero_pct, double *out_ff_pct)
{
  uint64_t hist[256];
  uint64_t samples = 0ULL;
  uint64_t zero_bytes = 0ULL;
  uint64_t ff_bytes = 0ULL;
  unsigned char sbuf[4096];
  unsigned int s_idx;
  const unsigned int nsamples = (span >= 65536ULL) ? 16u : 4u;

  if(disk == NULL || disk->pread == NULL || span < 4096ULL || base_off >= disk->disk_real_size)
    return;
  if(span > disk->disk_real_size - base_off)
    span = disk->disk_real_size - base_off;
  if(span < 4096ULL)
    return;

  memset(hist, 0, sizeof(hist));
  for(s_idx = 0u; s_idx < nsamples; s_idx++)
  {
    const uint64_t start_skip = (span >= 65536ULL) ? 16384ULL : 0ULL;
    const uint64_t usable = (span > start_skip + 4096ULL) ? (span - start_skip - 4096ULL) : 0ULL;
    const uint64_t soff = base_off + start_skip +
        ((nsamples > 1u) ? (usable * (uint64_t)s_idx) / (uint64_t)(nsamples - 1u) : 0ULL);
    const uint64_t aligned = (disk->sector_size > 0u) ? (soff / disk->sector_size) * disk->sector_size : soff;
    if(aligned <= disk->disk_real_size - sizeof(sbuf))
    {
      const int sg = disk->pread(disk, sbuf, sizeof(sbuf), aligned);
      if(sg > 0)
      {
        int bi;
        for(bi = 0; bi < sg; bi++)
        {
          const unsigned char b = sbuf[bi];
          hist[b]++;
          if(b == 0x00u) zero_bytes++;
          else if(b == 0xFFu) ff_bytes++;
        }
        samples += (uint64_t)sg;
      }
    }
  }
  if(samples > 0ULL)
  {
    if(out_entropy != NULL)
      *out_entropy = td_compute_entropy_bits(hist, samples);
    if(out_zero_pct != NULL)
      *out_zero_pct = (100.0 * (double)zero_bytes) / (double)samples;
    if(out_ff_pct != NULL)
      *out_ff_pct = (100.0 * (double)ff_bytes) / (double)samples;
  }
}
#endif

void td_probe_encryption(disk_t *disk, const partition_t *partition, td_media_diag_t *out)
{
  if(out == NULL)
    return;
  memset(out, 0, sizeof(*out));
  if(disk == NULL)
    return;
  out->is_ssd = td_disk_trim_likely(disk, &out->trim_supported);

#ifdef DISABLED_FOR_FRAMAC
  (void)partition;
#else
  if(partition != NULL && partition->upart_type == UP_LUKS)
  {
    out->enc_type = TD_ENC_LUKS;
    td_fill_enc_messages(out);
    return;
  }
  if(disk->pread == NULL || disk->disk_real_size < 512ULL)
    return;

  {
    const uint64_t base_off = (partition != NULL) ? partition->part_offset : 0ULL;
    const uint64_t max_avail = (base_off < disk->disk_real_size) ? (disk->disk_real_size - base_off) : 0ULL;
    unsigned int want = 32768u;
    unsigned char *buf;
    int got;
    int is_cs = 0;
    uint64_t apple_off = base_off;
    uint64_t apple_sz = (partition != NULL && partition->part_size > 0ULL && partition->part_size <= max_avail)
                        ? partition->part_size : max_avail;

    if(max_avail < 512ULL)
      return;
    if(disk->sector_size > want && (uint64_t)disk->sector_size <= max_avail)
      want = disk->sector_size;
    if((uint64_t)want > max_avail)
      want = (unsigned int)max_avail;
    if(disk->sector_size > 0u && want >= disk->sector_size)
      want = (want / disk->sector_size) * disk->sector_size;
    if(want < 512u)
      want = 512u;

    buf = (unsigned char *)malloc(want);
    if(buf == NULL)
      return;
    got = disk->pread(disk, buf, want, base_off);
    if(got >= 512)
    {
      out->enc_type = td_check_enc_header_buf(buf, (size_t)got, &out->is_apfs, &is_cs);
      if(out->enc_type == TD_ENC_NONE && base_off == 0ULL)
      {
        out->enc_type = td_probe_whole_disk_parts(disk, buf, (size_t)got,
                                                  &out->is_apfs, &is_cs, &apple_off, &apple_sz);
      }
      if(out->enc_type == TD_ENC_NONE && (is_cs || out->is_apfs))
      {
        double ent = 0.0, zp = 0.0, fp = 0.0;
        td_sample_region_stats(disk, apple_off, apple_sz, &ent, &zp, &fp);
        out->entropy_bits = ent;
        if(ent >= 7.85 && (zp + fp) <= 20.0)
          out->enc_type = is_cs ? TD_ENC_CORESTORAGE : TD_ENC_FILEVAULT;
      }
    }
    free(buf);
  }
  if(out->enc_type != TD_ENC_NONE)
    td_fill_enc_messages(out);
#endif
}

void td_diagnose_zero_files(disk_t *disk, const partition_t *partition,
                            uint64_t total_bytes, uint64_t zero_bytes, uint64_t ff_bytes,
                            const uint64_t byte_hist[256], uint64_t hist_samples,
                            uint64_t io_bad_sectors,
                            td_media_diag_t *out)
{
  if(out == NULL)
    return;
  memset(out, 0, sizeof(*out));
  if(disk != NULL)
    out->is_ssd = td_disk_trim_likely(disk, &out->trim_supported);

  /* Avoid extra disk I/O if media already experienced hardware read errors and read 0 bytes */
  if(io_bad_sectors > 0ULL && total_bytes == 0ULL)
  {
    out->cause_code = "io_read_errors";
    out->summary = "Read errors prevented scanning the target media";
    out->hint = "Drive may be failing. Stop direct recovery and image it first with GNU ddrescue (ddrescue -d -r3 <dev> rescue.img rescue.map).";
    return;
  }

  if(io_bad_sectors == 0ULL)
    td_probe_encryption(disk, partition, out);

  if(total_bytes > 0ULL)
  {
    out->zero_pct = (100.0 * (double)zero_bytes) / (double)total_bytes;
    out->ff_pct   = (100.0 * (double)ff_bytes) / (double)total_bytes;
    if(out->zero_pct > 100.0) out->zero_pct = 100.0;
    if(out->ff_pct > 100.0)   out->ff_pct = 100.0;
  }

  if(byte_hist != NULL && hist_samples >= 4096ULL)
  {
    out->entropy_bits = td_compute_entropy_bits(byte_hist, hist_samples);
  }
#ifndef DISABLED_FOR_FRAMAC
  else if(io_bad_sectors == 0ULL && disk != NULL && disk->pread != NULL && disk->disk_real_size >= 4096ULL)
  {
    const uint64_t base_off = (partition != NULL) ? partition->part_offset : 0ULL;
    const uint64_t max_avail = (base_off < disk->disk_real_size) ? (disk->disk_real_size - base_off) : 0ULL;
    const uint64_t span = (partition != NULL && partition->part_size > 0ULL && partition->part_size <= max_avail)
                          ? partition->part_size : max_avail;
    double s_ent = 0.0, s_zero = 0.0, s_ff = 0.0;
    td_sample_region_stats(disk, base_off, span, &s_ent, &s_zero, &s_ff);
    if(s_ent > 0.0 || s_zero > 0.0 || s_ff > 0.0)
    {
      out->entropy_bits = s_ent;
      if(total_bytes == 0ULL)
      {
        out->zero_pct = s_zero;
        out->ff_pct = s_ff;
      }
    }
  }
#endif
  else if(byte_hist != NULL && hist_samples > 0ULL)
  {
    out->entropy_bits = td_compute_entropy_bits(byte_hist, hist_samples);
  }

  if(out->enc_type != TD_ENC_NONE)
  {
    td_fill_enc_messages(out);
    return;
  }

  if((out->zero_pct + out->ff_pct) >= 98.0)
  {
    out->cause_code = "trimmed_or_zeroed";
    if(out->is_ssd)
    {
      out->summary = "Scanned region is >=98% empty (0x00/0xFF) - likely SSD TRIM or wiped media";
      out->hint = out->is_apfs
        ? "SSD TRIM clears deleted blocks. Check macOS APFS snapshots first via testdisk-ng [P] List Files -> /Snapshots or backups."
        : "SSD TRIM/discard clears deleted blocks to 0x00/0xFF. Check OS backups or snapshots; carved recovery cannot restore trimmed blocks.";
    }
    else
    {
      out->summary = "Scanned region is >=98% empty (0x00/0xFF) - zeroed or wiped media";
      out->hint = "Media contains almost no non-empty blocks. Verify the selected disk/partition or check OS backups.";
    }
    return;
  }

  if(out->entropy_bits >= 7.85 && (out->zero_pct + out->ff_pct) <= 20.0)
  {
    out->enc_type = out->is_apfs ? TD_ENC_FILEVAULT : TD_ENC_HIGH_ENTROPY;
    td_fill_enc_messages(out);
    return;
  }

  out->cause_code = "no_known_signatures";
  out->summary = "No enabled file signatures found in scanned region";
  out->hint = out->is_apfs
    ? "Check [File Opt] enabled formats, try Whole disk or Paranoid: No, or inspect APFS /Snapshots in testdisk-ng."
    : "Check [File Opt] enabled formats, try Whole disk or Paranoid: No, or browse filesystem metadata in testdisk-ng.";
}

void td_print_open_error(FILE *out, const char *device, int errnum, const char *prog_name)
{
  const char *prog = (prog_name != NULL && prog_name[0] != '\0') ? prog_name : "testdisk-ng";
  const char *dev = (device != NULL && device[0] != '\0') ? device : "(null)";
  if(out == NULL)
    return;
  if(errnum != 0)
    fprintf(out, "Unable to open file or device %s: %s\n", dev, strerror(errnum));
  else
    fprintf(out, "Unable to open file or device %s\n", dev);

#if defined(__APPLE__)
  if(errnum == EBUSY && strncmp(dev, "/dev/", 5u) == 0)
  {
    const char *base = dev + 5u;
    unsigned int dnum = 0;
    if(strncmp(base, "rdisk", 5u) == 0)
      base += 5u;
    else if(strncmp(base, "disk", 4u) == 0)
      base += 4u;
    else
      base = NULL;
    if(base != NULL && *base >= '0' && *base <= '9')
    {
      while(*base >= '0' && *base <= '9')
      {
        dnum = dnum * 10u + (unsigned int)(*base - '0');
        base++;
      }
      fprintf(out, "Hint: Disk is mounted and busy. Unmount it (do not eject) first:\n"
                   "      diskutil unmountDisk /dev/disk%u\n", dnum);
    }
    else
    {
      fprintf(out, "Hint: Disk is mounted and busy. Unmount it first with: diskutil unmountDisk <disk>\n");
    }
  }
  else if(errnum == EPERM && strncmp(dev, "/dev/", 5u) == 0)
  {
    fprintf(out, "Hint: macOS Full Disk Access is blocking raw device access.\n"
                 "      Enable your terminal app in System Settings > Privacy & Security > Full Disk Access,\n"
                 "      then quit and reopen your terminal app and run again.\n");
  }
#endif
#if defined(HAVE_GETEUID) && !defined(DISABLED_FOR_FRAMAC)
  if(errnum == EACCES && geteuid() != 0 && strncmp(dev, "/dev/", 5u) == 0)
  {
    fprintf(out, "Hint: Raw disks require root privileges. Re-run with: sudo %s %s\n", prog, dev);
  }
#else
  (void)prog;
#endif
}
