#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <stdio.h>
#include <limits.h>
#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_ERRNO_H
#include <errno.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#include "types.h"
#include "common.h"
#include "intrf.h"
#include "dir.h"
#include "list_sort.h"
#include "legacyfs_dir.h"
#include "fnctdsk.h"
#include "partauto.h"
#include "log.h"
#include "setdate.h"

#ifdef HAVE_LIBLEGACYFS
#include "legacyfs.h"

#define LEGACYFS_MAX_POOL_VDEVS 32U
#define LEGACYFS_STACK_BOUNCE_SIZE 8192U
#define LEGACYFS_COPY_BUF_SIZE (1024U * 1024U)
#define LEGACYFS_READDIR_GETATTR_CAP 16384U
#define LEGACYFS_READDIR_UNKNOWN_CAP 16384U

extern const arch_fnct_t arch_none;

struct legacyfs_slice_io
{
  disk_t *disk_car;
  uint64_t part_offset;
  uint64_t slice_size;
  unsigned char *bounce_buf;
  size_t bounce_cap;
};

struct legacyfs_dir_state
{
  disk_t *disk_car;
  const partition_t *partition;
  uint64_t slice_size;
  struct legacyfs_slice_io primary_slice;
  struct legacyfs_slice_io *slices;
  size_t slice_count;
  legacyfs_t *fs;
  unsigned char *copy_buf;
  size_t copy_cap;
  uint64_t *ino_slots;
  uint32_t *parent_slots;
  uint32_t slot_count;
  uint32_t slot_cap;
  uint32_t *ht_slots;
  uint32_t ht_cap;
};

static const list_disk_t *g_legacyfs_disk_list = NULL;

static int legacyfs_slice_read_cb(void *io_ctx, uint64_t offset, size_t length, void *buffer)
{
  struct legacyfs_slice_io *sl = (struct legacyfs_slice_io *)io_ctx;
  uint64_t abs_off;
  unsigned int sector_sz;

  if (sl == NULL || sl->disk_car == NULL || buffer == NULL)
    return -EINVAL;
  if (length == 0)
    return 0;
  if (length > (64U << 20))
    return -EIO;
  if (sl->slice_size == 0 ||
      offset > sl->slice_size || sl->slice_size - offset < (uint64_t)length)
    return -EIO;
  if (UINT64_MAX - sl->part_offset < offset)
    return -EIO;

  abs_off = sl->part_offset + offset;
  sector_sz = (sl->disk_car->sector_size >= 512U) ? sl->disk_car->sector_size : 512U;

  if ((abs_off % sector_sz) == 0 && (length % sector_sz) == 0)
  {
    if ((size_t)sl->disk_car->pread(sl->disk_car, buffer, (unsigned int)length, abs_off) != length)
      return -EIO;
    return 0;
  }

  {
    const uint64_t aligned_start = (abs_off / sector_sz) * sector_sz;
    uint64_t end;
    uint64_t aligned_end;
    uint64_t aligned_len_u64;
    size_t aligned_len;
    unsigned char stack_bounce[LEGACYFS_STACK_BOUNCE_SIZE];
    unsigned char *bounce;
    ssize_t got;
    size_t head_skip;

    if (UINT64_MAX - abs_off < (uint64_t)length)
      return -EIO;
    end = abs_off + (uint64_t)length;
    if (UINT64_MAX - end < (uint64_t)(sector_sz - 1U))
      return -EIO;
    aligned_end = ((end + (uint64_t)(sector_sz - 1U)) / sector_sz) * sector_sz;
    if (aligned_end <= aligned_start)
      return -EIO;
    aligned_len_u64 = aligned_end - aligned_start;
    if (aligned_len_u64 > (uint64_t)UINT_MAX || aligned_len_u64 > (uint64_t)SIZE_MAX)
      return -EIO;
    aligned_len = (size_t)aligned_len_u64;
    if (aligned_len <= sizeof(stack_bounce))
    {
      bounce = stack_bounce;
    }
    else
    {
      if (aligned_len > sl->bounce_cap)
      {
        unsigned char *nb = (unsigned char *)realloc(sl->bounce_buf, aligned_len);
        if (nb == NULL)
          return -ENOMEM;
        sl->bounce_buf = nb;
        sl->bounce_cap = aligned_len;
      }
      bounce = sl->bounce_buf;
    }
    got = sl->disk_car->pread(sl->disk_car, bounce, (unsigned int)aligned_len, aligned_start);
    head_skip = (size_t)(abs_off - aligned_start);

    if (got < 0 || (size_t)got < head_skip || (size_t)got - head_skip < length)
      return -EIO;
    memcpy(buffer, bounce + head_skip, length);
    return 0;
  }
}

static int legacyfs_slice_already_added(
    const struct legacyfs_slice_io *slices,
    size_t count,
    const disk_t *disk,
    uint64_t part_offset)
{
  size_t i;
  for (i = 0; i < count; i++)
  {
    if (slices[i].disk_car == disk && slices[i].part_offset == part_offset)
      return 1;
  }
  return 0;
}

static void legacyfs_free_slices(struct legacyfs_slice_io *slices, size_t count)
{
  size_t i;
  if (slices == NULL)
    return;
  for (i = 0; i < count; i++)
    free(slices[i].bounce_buf);
  free(slices);
}

static void legacyfs_try_add_pool_member(
    struct legacyfs_slice_io *slices,
    size_t *count,
    disk_t *disk,
    uint64_t part_offset,
    uint64_t slice_size,
    legacyfs_kind_t target_kind,
    const char *pool_uuid)
{
  struct legacyfs_slice_io cand;
  legacyfs_probe_info_t info;
  if (*count >= LEGACYFS_MAX_POOL_VDEVS || disk == NULL || slice_size < 0x40000ULL)
    return;
  if (legacyfs_slice_already_added(slices, *count, disk, part_offset))
    return;
  memset(&cand, 0, sizeof(cand));
  cand.disk_car = disk;
  cand.part_offset = part_offset;
  cand.slice_size = slice_size;
  memset(&info, 0, sizeof(info));
  if (legacyfs_probe_io(&legacyfs_slice_read_cb, &cand, slice_size, &info) == 0 &&
      info.kind == target_kind &&
      info.uuid[0] != '\0' &&
      strcmp(info.uuid, pool_uuid) == 0)
  {
    slices[*count] = cand;
    (*count)++;
  }
  else
  {
    free(cand.bounce_buf);
  }
}

static int legacyfs_open_pool_multi(struct legacyfs_dir_state *ls, legacyfs_kind_t target_kind)
{
  struct legacyfs_slice_io primary;
  legacyfs_probe_info_t pinfo;
  struct legacyfs_slice_io *slices;
  legacyfs_device_io_t devs[LEGACYFS_MAX_POOL_VDEVS];
  size_t count = 0;
  const list_disk_t *elem;
  size_t i;
  int rc;

  if (g_legacyfs_disk_list == NULL || ls->slice_size < 0x40000ULL)
    return -ENOENT;

  memset(&primary, 0, sizeof(primary));
  primary.disk_car = ls->disk_car;
  primary.part_offset = ls->partition->part_offset;
  primary.slice_size = ls->slice_size;
  memset(&pinfo, 0, sizeof(pinfo));
  if (legacyfs_probe_io(&legacyfs_slice_read_cb, &primary, primary.slice_size, &pinfo) != 0 ||
      pinfo.kind != target_kind ||
      pinfo.uuid[0] == '\0')
  {
    free(primary.bounce_buf);
    return -ENOENT;
  }

  slices = (struct legacyfs_slice_io *)calloc(LEGACYFS_MAX_POOL_VDEVS, sizeof(*slices));
  if (slices == NULL)
  {
    free(primary.bounce_buf);
    return -ENOMEM;
  }

  slices[count++] = primary;

  for (elem = g_legacyfs_disk_list; elem != NULL && count < LEGACYFS_MAX_POOL_VDEVS; elem = elem->next)
  {
    disk_t *d = elem->disk;
    const arch_fnct_t *orig_arch;
    const arch_fnct_t *orig_auto;
    int did_auto;
    if (d == NULL || d->disk_size < 0x40000ULL)
      continue;
    /* Probe whole-disk pool member */
    legacyfs_try_add_pool_member(slices, &count, d, 0ULL, d->disk_size, target_kind, pinfo.uuid);
    /* Probe sibling partitions on this disk (hdaccess initializes arch to &arch_none) */
    orig_arch = d->arch;
    orig_auto = d->arch_autodetected;
    did_auto = (d->arch == NULL || d->arch == &arch_none);
    if (did_auto)
      autodetect_arch(d, NULL);
    if (d->arch != NULL && d->arch != &arch_none && d->arch->read_part != NULL)
    {
      list_part_t *parts = d->arch->read_part(d, 0, 0);
      const list_part_t *pe;
      for (pe = parts; pe != NULL && count < LEGACYFS_MAX_POOL_VDEVS; pe = pe->next)
      {
        const partition_t *p = pe->part;
        if (p == NULL || p->part_size < 0x40000ULL)
          continue;
        legacyfs_try_add_pool_member(slices, &count, d, p->part_offset, p->part_size, target_kind, pinfo.uuid);
      }
      part_free_list(parts);
    }
    if (did_auto)
    {
      d->arch = orig_arch;
      d->arch_autodetected = orig_auto;
    }
  }

  if (count <= 1U)
  {
    legacyfs_free_slices(slices, count);
    return -ENOENT;
  }

  for (i = 0; i < count; i++)
  {
    devs[i].read_fn = &legacyfs_slice_read_cb;
    devs[i].io_ctx = &slices[i];
    devs[i].size = slices[i].slice_size;
  }

  log_info("legacyfs: opening multi-device %s pool (%u members, uuid=%s)\n",
           (target_kind == LEGACYFS_KIND_BTRFS) ? "Btrfs" : "OpenZFS",
           (unsigned int)count, pinfo.uuid);
  rc = legacyfs_open_multi_io(devs, count, target_kind, &ls->fs);
  if (rc != 0 || ls->fs == NULL)
  {
    legacyfs_free_slices(slices, count);
    ls->fs = NULL;
    return rc ? rc : -EIO;
  }
  ls->slices = slices;
  ls->slice_count = count;
  return 0;
}

static uint32_t lfs_hash_u64(uint64_t x)
{
  x ^= x >> 33;
  x *= 0xff51afd7ed558ccdULL;
  x ^= x >> 33;
  x *= 0xc4ceb9fe1a85ec53ULL;
  x ^= x >> 33;
  return (uint32_t)x;
}

static int lfs_ht_grow(struct legacyfs_dir_state *ls)
{
  const uint32_t new_cap = (ls->ht_cap == 0U) ? 512U : (ls->ht_cap * 2U);
  uint32_t *new_ht;
  uint32_t s;
  uint32_t mask;

  if (new_cap <= ls->ht_cap || (size_t)new_cap > SIZE_MAX / sizeof(uint32_t))
    return -1;
  new_ht = (uint32_t *)calloc((size_t)new_cap, sizeof(uint32_t));
  if (new_ht == NULL)
    return -1;
  mask = new_cap - 1U;
  for (s = 2U; s < ls->slot_count; s++)
  {
    uint32_t idx = lfs_hash_u64(ls->ino_slots[s]) & mask;
    while (new_ht[idx] != 0U)
      idx = (idx + 1U) & mask;
    new_ht[idx] = s;
  }
  free(ls->ht_slots);
  ls->ht_slots = new_ht;
  ls->ht_cap = new_cap;
  return 0;
}

static uint32_t intern_lfs_ino(struct legacyfs_dir_state *ls, uint64_t lfs_ino, uint32_t parent_slot)
{
  if (ls->ht_slots != NULL && ls->ht_cap > 0U)
  {
    const uint32_t mask = ls->ht_cap - 1U;
    uint32_t idx = lfs_hash_u64(lfs_ino) & mask;
    while (ls->ht_slots[idx] != 0U)
    {
      const uint32_t s = ls->ht_slots[idx];
      if (ls->ino_slots[s] == lfs_ino)
        return s;
      idx = (idx + 1U) & mask;
    }
  }
  if (ls->slot_count >= ls->slot_cap)
  {
    const uint32_t new_cap = (ls->slot_cap == 0) ? 256U : (ls->slot_cap * 2U);
    uint64_t *new_inos;
    uint32_t *new_parents;
    if (ls->slot_count == UINT32_MAX || new_cap <= ls->slot_cap ||
        (size_t)new_cap > SIZE_MAX / sizeof(uint64_t) ||
        (size_t)new_cap > SIZE_MAX / sizeof(uint32_t))
      return 0U;
    new_inos = (uint64_t *)malloc((size_t)new_cap * sizeof(uint64_t));
    if (new_inos == NULL)
      return 0U;
    new_parents = (uint32_t *)malloc((size_t)new_cap * sizeof(uint32_t));
    if (new_parents == NULL)
    {
      free(new_inos);
      return 0U;
    }
    if (ls->slot_count > 0)
    {
      memcpy(new_inos, ls->ino_slots, (size_t)ls->slot_count * sizeof(uint64_t));
      memcpy(new_parents, ls->parent_slots, (size_t)ls->slot_count * sizeof(uint32_t));
    }
    free(ls->ino_slots);
    free(ls->parent_slots);
    ls->ino_slots = new_inos;
    ls->parent_slots = new_parents;
    ls->slot_cap = new_cap;
  }
  if (ls->ht_slots == NULL || ls->ht_cap == 0U ||
      (uint64_t)(ls->slot_count + 1U) * 10ULL >= (uint64_t)ls->ht_cap * 7ULL)
  {
    if (lfs_ht_grow(ls) != 0)
      return 0U;
  }
  {
    const uint32_t slot = ls->slot_count++;
    const uint32_t mask = ls->ht_cap - 1U;
    uint32_t idx = lfs_hash_u64(lfs_ino) & mask;
    ls->ino_slots[slot] = lfs_ino;
    ls->parent_slots[slot] = (parent_slot >= 2U) ? parent_slot : 2U;
    while (ls->ht_slots[idx] != 0U)
      idx = (idx + 1U) & mask;
    ls->ht_slots[idx] = slot;
    return slot;
  }
}

static uint64_t slot_to_lfs_ino(const struct legacyfs_dir_state *ls, unsigned long int slot)
{
  if (slot >= 2UL && slot < (unsigned long int)ls->slot_count)
    return ls->ino_slots[slot];
  return legacyfs_root_ino(ls->fs);
}

static uint32_t translate_lfs_mode(const legacyfs_attr_t *attr)
{
  uint32_t perm = attr->mode & 07777U;
  switch (attr->ftype)
  {
    case LEGACYFS_FT_DIR:
      return LINUX_S_IFDIR | (perm ? perm : 0755U);
    case LEGACYFS_FT_SYMLINK:
      return LINUX_S_IFLNK | (perm ? perm : 0777U);
    case LEGACYFS_FT_CHRDEV:
      return LINUX_S_IFCHR | perm;
    case LEGACYFS_FT_BLKDEV:
      return LINUX_S_IFBLK | perm;
    case LEGACYFS_FT_FIFO:
      return LINUX_S_IFIFO | perm;
    case LEGACYFS_FT_SOCK:
      return LINUX_S_IFSOCK | perm;
    case LEGACYFS_FT_REG:
    default:
      return LINUX_S_IFREG | (perm ? perm : 0644U);
  }
}

static void append_file_entry(
    file_info_t *dir_list,
    const char *name,
    uint32_t slot_ino,
    uint64_t fs_ino,
    const legacyfs_attr_t *attr)
{
  file_info_t *entry = (file_info_t *)MALLOC(sizeof(*entry));
  const size_t nlen = strlen(name);
  size_t i;
  entry->name = (char *)MALLOC(nlen + 1U);
  memcpy(entry->name, name, nlen + 1U);
  if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0)
  {
    for (i = 0; i < nlen; i++)
    {
      const unsigned char ch = (unsigned char)entry->name[i];
      if (ch == '/' || ch == '\\' || ch < 0x20U || ch == 0x7FU)
        entry->name[i] = '_';
    }
  }
  entry->st_ino = slot_ino;
  entry->fs_ino = fs_ino;
  entry->st_mode = translate_lfs_mode(attr);
  entry->st_uid = attr->uid;
  entry->st_gid = attr->gid;
  entry->st_size = attr->size;
  entry->td_atime = (time_t)attr->atime_sec;
  entry->td_mtime = (time_t)attr->mtime_sec;
  entry->td_ctime = (time_t)attr->ctime_sec;
  entry->status = 0;
  td_list_add_tail(&entry->list, &dir_list->list);
}

struct lfs_readdir_pack
{
  struct legacyfs_dir_state *ls;
  uint32_t dir_slot;
  file_info_t *dir_list;
  uint32_t getattr_count;
  uint32_t unknown_getattr_count;
  int err;
};

static int lfs_dir_visitor(void *user_ctx, const char *name, uint64_t child_ino, legacyfs_ftype_t ftype)
{
  struct lfs_readdir_pack *pack = (struct lfs_readdir_pack *)user_ctx;
  legacyfs_attr_t attr;
  uint32_t child_slot;
  int need_getattr;

  if (pack == NULL || name == NULL || name[0] == '\0')
    return 0;
  if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
    return 0;

  memset(&attr, 0, sizeof(attr));
  need_getattr = (ftype == LEGACYFS_FT_UNKNOWN && pack->unknown_getattr_count < LEGACYFS_READDIR_UNKNOWN_CAP) ||
      ((ftype == LEGACYFS_FT_REG || ftype == LEGACYFS_FT_DIR) && pack->getattr_count < LEGACYFS_READDIR_GETATTR_CAP);
  if (need_getattr)
  {
    if (ftype == LEGACYFS_FT_UNKNOWN)
      pack->unknown_getattr_count++;
    else
      pack->getattr_count++;
    if (legacyfs_getattr(pack->ls->fs, child_ino, &attr) != 0)
    {
      attr.ino = child_ino;
      attr.ftype = ftype;
      attr.mode = (ftype == LEGACYFS_FT_DIR) ? (LINUX_S_IFDIR | 0755U) : (LINUX_S_IFREG | 0644U);
    }
  }
  else
  {
    attr.ino = child_ino;
    attr.ftype = ftype;
    if (ftype == LEGACYFS_FT_DIR)
      attr.mode = LINUX_S_IFDIR | 0755U;
    else if (ftype == LEGACYFS_FT_SYMLINK)
      attr.mode = LINUX_S_IFLNK | 0777U;
    else
      attr.mode = LINUX_S_IFREG | 0644U;
  }

  if (attr.ftype == LEGACYFS_FT_DIR)
  {
    child_slot = intern_lfs_ino(pack->ls, child_ino, pack->dir_slot);
    if (child_slot == 0U)
    {
      pack->err = -ENOMEM;
      return 1;
    }
  }
  else
  {
    child_slot = (child_ino >= 2ULL && child_ino <= (uint64_t)UINT32_MAX)
        ? (uint32_t)child_ino
        : (uint32_t)(lfs_hash_u64(child_ino) | 0x80000000U);
  }
  append_file_entry(pack->dir_list, name, child_slot, child_ino, &attr);
  return 0;
}

static int legacyfs_get_dir(
    disk_t *disk_car,
    const partition_t *partition,
    dir_data_t *dir_data,
    const unsigned long int first_inode,
    file_info_t *dir_list)
{
  struct legacyfs_dir_state *ls = (struct legacyfs_dir_state *)dir_data->private_dir_data;
  const uint32_t cur_slot = (first_inode >= 2UL && first_inode < (unsigned long int)ls->slot_count)
      ? (uint32_t)first_inode : 2U;
  const uint32_t parent_slot = ls->parent_slots[cur_slot];
  const uint64_t dir_ino = slot_to_lfs_ino(ls, cur_slot);
  const uint64_t parent_ino = slot_to_lfs_ino(ls, parent_slot);
  legacyfs_attr_t dir_attr;
  struct lfs_readdir_pack pack;
  int rc;

  (void)disk_car;
  (void)partition;

  memset(&dir_attr, 0, sizeof(dir_attr));
  dir_attr.ftype = LEGACYFS_FT_DIR;
  dir_attr.mode = LINUX_S_IFDIR | 0755U;
  append_file_entry(dir_list, ".", cur_slot, dir_ino, &dir_attr);
  append_file_entry(dir_list, "..", parent_slot, parent_ino, &dir_attr);

  memset(&pack, 0, sizeof(pack));
  pack.ls = ls;
  pack.dir_slot = cur_slot;
  pack.dir_list = dir_list;
  rc = legacyfs_readdir(ls->fs, dir_ino, &lfs_dir_visitor, &pack);
  if (pack.err != 0 || rc != 0)
    return -1;
  td_list_sort(&dir_list->list, filesort);
  return 0;
}

static copy_file_t legacyfs_copy_file(
    disk_t *disk_car,
    const partition_t *partition,
    dir_data_t *dir_data,
    const file_info_t *file)
{
  struct legacyfs_dir_state *ls = (struct legacyfs_dir_state *)dir_data->private_dir_data;
  const uint64_t lfs_ino = file->fs_ino;
  legacyfs_attr_t attr;
  char *new_file = NULL;
  FILE *f_out;
  unsigned char *buf;
  size_t buf_sz = LEGACYFS_COPY_BUF_SIZE;
  uint64_t off = 0;
  uint64_t max_size;
  time_t atime;
  time_t mtime;
  uint32_t mode;
  copy_file_t status = CP_OK;

  (void)disk_car;

  if (dir_data == NULL || dir_data->local_dir == NULL)
    return CP_CREATE_FAILED;

  memset(&attr, 0, sizeof(attr));
  if (legacyfs_getattr(ls->fs, lfs_ino, &attr) == 0)
  {
    max_size = attr.size;
    atime = (time_t)attr.atime_sec;
    mtime = (time_t)attr.mtime_sec;
    mode = translate_lfs_mode(&attr);
  }
  else
  {
    log_error("legacyfs_copy_file: legacyfs_getattr failed on %s\n", dir_data->current_directory);
    return CP_READ_FAILED;
  }

  /* Guard against damaged inodes reporting an astronomical sparse size on a small partition/pool */
  {
    uint64_t pool_bytes = 0ULL;
    if (ls->slices != NULL && ls->slice_count > 0)
    {
      size_t si;
      for (si = 0; si < ls->slice_count; si++)
      {
        if (UINT64_MAX - pool_bytes < ls->slices[si].slice_size)
        {
          pool_bytes = UINT64_MAX;
          break;
        }
        pool_bytes += ls->slices[si].slice_size;
      }
    }
    else if (partition != NULL && partition->part_size > 0)
    {
      pool_bytes = partition->part_size;
    }
    else
    {
      pool_bytes = ls->slice_size;
    }
    if (pool_bytes > 0ULL && pool_bytes <= UINT64_MAX / 64ULL)
    {
      const uint64_t clamp_limit = pool_bytes * 64ULL;
      if (max_size > clamp_limit && max_size > (256ULL << 20))
      {
        log_error("legacyfs_copy_file: clamping implausible size %llu on %s\n",
            (unsigned long long)max_size, dir_data->current_directory);
        max_size = clamp_limit;
      }
    }
  }

  f_out = fopen_local(&new_file, dir_data->local_dir, dir_data->current_directory);
  if (f_out == NULL)
  {
    const int open_err = errno;
    log_critical("Can't create file %s: %s\n", (new_file ? new_file : dir_data->current_directory), strerror(open_err));
    free(new_file);
    if (open_err == ENOSPC
#ifdef EDQUOT
        || open_err == EDQUOT
#endif
       )
      return CP_NOSPACE;
    return CP_CREATE_FAILED;
  }

  if (ls->copy_buf == NULL)
  {
    ls->copy_buf = (unsigned char *)malloc(buf_sz);
    if (ls->copy_buf == NULL)
    {
      buf_sz = 65536U;
      ls->copy_buf = (unsigned char *)malloc(buf_sz);
    }
    if (ls->copy_buf != NULL)
      ls->copy_cap = buf_sz;
  }
  buf = ls->copy_buf;
  buf_sz = ls->copy_cap;
  if (buf == NULL || buf_sz == 0)
  {
    fclose(f_out);
    free(new_file);
    return CP_NOMEM;
  }
  while (off < max_size)
  {
    size_t got = 0;
    const size_t want = (max_size - off > (uint64_t)buf_sz) ? buf_sz : (size_t)(max_size - off);
    const int rc = legacyfs_read(ls->fs, lfs_ino, off, want, buf, &got);
    if (rc != 0)
    {
      log_error("legacyfs_read failed on %s (rc=%d)\n", dir_data->current_directory, rc);
      status = CP_READ_FAILED;
      break;
    }
    if (got == 0)
      break;
    if (fwrite(buf, 1, got, f_out) != got)
    {
      log_error("legacyfs_copy_file: write failed on %s\n", new_file);
      status = CP_NOSPACE;
      break;
    }
    off += (uint64_t)got;
  }

  if (fclose(f_out) != 0 && status == CP_OK)
  {
    const int close_err = errno;
    status = (close_err == ENOSPC
#ifdef EDQUOT
              || close_err == EDQUOT
#endif
             ) ? CP_NOSPACE : CP_CLOSE_FAILED;
  }
  if (status != CP_OK)
  {
    if (new_file != NULL)
      unlink(new_file);
  }
  else
  {
    set_date(new_file, atime, mtime);
    (void)set_mode(new_file, mode);
  }
  free(new_file);
  return status;
}

static void dir_partition_legacyfs_close(dir_data_t *dir_data)
{
  struct legacyfs_dir_state *ls = (struct legacyfs_dir_state *)dir_data->private_dir_data;
  if (ls == NULL)
    return;
  if (ls->fs != NULL)
    legacyfs_close(ls->fs);
  free(ls->copy_buf);
  free(ls->primary_slice.bounce_buf);
  legacyfs_free_slices(ls->slices, ls->slice_count);
  free(ls->ht_slots);
  free(ls->ino_slots);
  free(ls->parent_slots);
  free(ls);
  dir_data->private_dir_data = NULL;
}
#endif /* HAVE_LIBLEGACYFS */

void legacyfs_dir_set_disk_list(const list_disk_t *list_disk)
{
#ifdef HAVE_LIBLEGACYFS
  g_legacyfs_disk_list = list_disk;
#else
  (void)list_disk;
#endif
}

int is_legacyfs_browsable(const partition_t *partition)
{
#ifdef HAVE_LIBLEGACYFS
  if (partition == NULL)
    return 0;
  switch (partition->upart_type)
  {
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
    case UP_RFS:
    case UP_RFS2:
    case UP_RFS3:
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
      return 1;
    default:
      break;
  }
  if (partition->part_type_i386 == 0x80 ||
      partition->part_type_i386 == P_OLDLINUX)
    return 1;
  return 0;
#else
  (void)partition;
  return 0;
#endif
}

dir_partition_t dir_partition_legacyfs_init(
    disk_t *disk_car,
    const partition_t *partition,
    dir_data_t *dir_data,
    const int verbose)
{
#ifdef HAVE_LIBLEGACYFS
  struct legacyfs_dir_state *ls;
  int rc;

  if (disk_car == NULL || partition == NULL || dir_data == NULL)
    return DIR_PART_EIO;

  ls = (struct legacyfs_dir_state *)MALLOC(sizeof(*ls));
  memset(ls, 0, sizeof(*ls));
  ls->disk_car = disk_car;
  ls->partition = partition;
  if (partition->part_size > 0)
    ls->slice_size = partition->part_size;
  else if (disk_car->disk_size > partition->part_offset)
    ls->slice_size = disk_car->disk_size - partition->part_offset;
  if (ls->slice_size == 0)
  {
    free(ls);
    return DIR_PART_EIO;
  }

  ls->primary_slice.disk_car = disk_car;
  ls->primary_slice.part_offset = partition->part_offset;
  ls->primary_slice.slice_size = ls->slice_size;

  rc = -ENOENT;
  if (partition->upart_type == UP_ZFS)
    rc = legacyfs_open_pool_multi(ls, LEGACYFS_KIND_ZFS);
  else if (partition->upart_type == UP_BTRFS)
    rc = legacyfs_open_pool_multi(ls, LEGACYFS_KIND_BTRFS);
  if (rc != 0 || ls->fs == NULL)
    rc = legacyfs_open_io(&legacyfs_slice_read_cb, &ls->primary_slice, ls->slice_size, LEGACYFS_KIND_UNKNOWN, &ls->fs);
  if (rc != 0 || ls->fs == NULL)
  {
    free(ls->primary_slice.bounce_buf);
    legacyfs_free_slices(ls->slices, ls->slice_count);
    free(ls);
    return (rc == -ENOTSUP || rc == -EINVAL) ? DIR_PART_ENOIMP : DIR_PART_EIO;
  }

  ls->slot_cap = 256U;
  ls->ino_slots = (uint64_t *)calloc(ls->slot_cap, sizeof(uint64_t));
  ls->parent_slots = (uint32_t *)calloc(ls->slot_cap, sizeof(uint32_t));
  ls->ht_cap = 512U;
  ls->ht_slots = (uint32_t *)calloc(ls->ht_cap, sizeof(uint32_t));
  if (ls->ino_slots == NULL || ls->parent_slots == NULL || ls->ht_slots == NULL)
  {
    legacyfs_close(ls->fs);
    free(ls->primary_slice.bounce_buf);
    legacyfs_free_slices(ls->slices, ls->slice_count);
    free(ls->ht_slots);
    free(ls->ino_slots);
    free(ls->parent_slots);
    free(ls);
    return DIR_PART_EIO;
  }
  ls->slot_count = 2U;
  if (intern_lfs_ino(ls, legacyfs_root_ino(ls->fs), 2U) == 0U)
  {
    legacyfs_close(ls->fs);
    free(ls->primary_slice.bounce_buf);
    legacyfs_free_slices(ls->slices, ls->slice_count);
    free(ls->ht_slots);
    free(ls->ino_slots);
    free(ls->parent_slots);
    free(ls);
    return DIR_PART_EIO;
  }

  strncpy(dir_data->current_directory, "/", sizeof(dir_data->current_directory));
  dir_data->current_directory[sizeof(dir_data->current_directory) - 1U] = '\0';
  dir_data->current_inode = 2UL;
  dir_data->param = 0;
  dir_data->verbose = verbose;
  dir_data->capabilities = 0;
  dir_data->get_dir = &legacyfs_get_dir;
  dir_data->copy_file = &legacyfs_copy_file;
  dir_data->close = &dir_partition_legacyfs_close;
  dir_data->local_dir = NULL;
  dir_data->private_dir_data = ls;
  return DIR_PART_OK;
#else
  (void)disk_car;
  (void)partition;
  (void)dir_data;
  (void)verbose;
  return DIR_PART_ENOSYS;
#endif
}

const char *td_legacyfs_version(void)
{
#ifdef HAVE_LIBLEGACYFS
  return legacyfs_version();
#else
  return "none";
#endif
}
