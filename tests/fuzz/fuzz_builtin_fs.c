/*
 * fuzz_builtin_fs.c - libFuzzer harness for built-in ext2/3/4 and NTFS browsers.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "config.h"
#include "types.h"
#include "common.h"
#include "dir.h"
#include "ext4_builtin.h"
#include "ntfs_builtin.h"

void log_partition(const disk_t *disk_car, const partition_t *partition)
{
  (void)disk_car;
  (void)partition;
}

typedef struct {
  const uint8_t *buf;
  size_t len;
} mem_disk_ctx_t;

static int mem_pread(disk_t *disk, void *buf, const unsigned int count, const uint64_t offset)
{
  const mem_disk_ctx_t *ctx = (const mem_disk_ctx_t *)disk->data;
  if(offset >= ctx->len)
    return 0;
  {
    size_t avail = ctx->len - (size_t)offset;
    size_t take = (count < avail) ? (size_t)count : avail;
    memcpy(buf, ctx->buf + offset, take);
    return (int)take;
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  mem_disk_ctx_t ctx;
  disk_t disk;
  partition_t part;
  dir_data_t dd;

  if(size < 1024 || size > 4U * 1024U * 1024U)
    return 0;

  ctx.buf = data;
  ctx.len = size;
  memset(&disk, 0, sizeof(disk));
  memset(&part, 0, sizeof(part));
  disk.data = &ctx;
  disk.pread = &mem_pread;
  disk.sector_size = 512;
  disk.disk_size = size;
  disk.disk_real_size = size;
  part.part_offset = 0;
  part.part_size = size;

  memset(&dd, 0, sizeof(dd));
  dd.param = FLAG_LIST_DELETED;
  if(dir_partition_ext4_builtin_init(&disk, &part, &dd, 0) == DIR_PART_OK && dd.private_dir_data != NULL)
  {
    file_info_t flist;
    TD_INIT_LIST_HEAD(&flist.list);
    if(dd.get_dir)
      dd.get_dir(&disk, &part, &dd, dd.current_inode, &flist);
    delete_list_file(&flist);
    if(dd.close)
      dd.close(&dd);
  }

  memset(&dd, 0, sizeof(dd));
  dd.param = FLAG_LIST_DELETED;
  if(dir_partition_ntfs_builtin_init(&disk, &part, &dd, 0, 0) == DIR_PART_OK && dd.private_dir_data != NULL)
  {
    file_info_t flist;
    TD_INIT_LIST_HEAD(&flist.list);
    if(dd.get_dir)
      dd.get_dir(&disk, &part, &dd, dd.current_inode, &flist);
    delete_list_file(&flist);
    if(dd.close)
      dd.close(&dd);
  }

  return 0;
}
