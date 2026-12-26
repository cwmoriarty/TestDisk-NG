/*

    File: phreport.c

    Forensic recovery reporting, FIPS 180-4 SHA-256 verification,
    exact-content deduplication, and categorized folder organization
    for PhotoRec-NG.

    This software is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif
#ifdef __MINGW32__
#include <direct.h>
#endif
#include "types.h"
#include "common.h"
#include "filegen.h"
#include "photorec.h"
#include "json_out.h"
#include "log.h"
#include "phreport.h"

/* =========================================================================
 * Self-contained FIPS 180-4 SHA-256 (zero external library dependencies)
 * ========================================================================= */
typedef struct {
  uint32_t state[8];
  uint64_t bitlen;
  uint8_t data[64];
  size_t datalen;
} ph_sha256_t;

static const uint32_t ph_sha256_k[64] = {
  0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
  0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
  0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
  0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
  0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
  0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
  0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
  0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
  0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
  0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
  0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
  0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
  0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
  0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
  0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
  0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t ph_rotr32(uint32_t x, unsigned int n)
{
  return (x >> n) | (x << (32u - n));
}

static void ph_sha256_transform(ph_sha256_t *ctx, const uint8_t block[64])
{
  uint32_t m[64];
  uint32_t a, b, c, d, e, f, g, h;
  unsigned int i;

  for(i = 0; i < 16u; i++)
    m[i] = td_read_be32(block + i * 4u);
  for(i = 16u; i < 64u; i++)
  {
    const uint32_t s0 = ph_rotr32(m[i - 15u], 7u) ^ ph_rotr32(m[i - 15u], 18u) ^ (m[i - 15u] >> 3u);
    const uint32_t s1 = ph_rotr32(m[i - 2u], 17u) ^ ph_rotr32(m[i - 2u], 19u) ^ (m[i - 2u] >> 10u);
    m[i] = m[i - 16u] + s0 + m[i - 7u] + s1;
  }

  a = ctx->state[0];
  b = ctx->state[1];
  c = ctx->state[2];
  d = ctx->state[3];
  e = ctx->state[4];
  f = ctx->state[5];
  g = ctx->state[6];
  h = ctx->state[7];

  for(i = 0; i < 64u; i++)
  {
    const uint32_t S1 = ph_rotr32(e, 6u) ^ ph_rotr32(e, 11u) ^ ph_rotr32(e, 25u);
    const uint32_t ch = (e & f) ^ ((~e) & g);
    const uint32_t t1 = h + S1 + ch + ph_sha256_k[i] + m[i];
    const uint32_t S0 = ph_rotr32(a, 2u) ^ ph_rotr32(a, 13u) ^ ph_rotr32(a, 22u);
    const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    const uint32_t t2 = S0 + maj;

    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }

  ctx->state[0] += a;
  ctx->state[1] += b;
  ctx->state[2] += c;
  ctx->state[3] += d;
  ctx->state[4] += e;
  ctx->state[5] += f;
  ctx->state[6] += g;
  ctx->state[7] += h;
}

static void ph_sha256_init(ph_sha256_t *ctx)
{
  ctx->datalen = 0;
  ctx->bitlen = 0;
  ctx->state[0] = 0x6a09e667u;
  ctx->state[1] = 0xbb67ae85u;
  ctx->state[2] = 0x3c6ef372u;
  ctx->state[3] = 0xa54ff53au;
  ctx->state[4] = 0x510e527fu;
  ctx->state[5] = 0x9b05688cu;
  ctx->state[6] = 0x1f83d9abu;
  ctx->state[7] = 0x5be0cd19u;
}

static void ph_sha256_update(ph_sha256_t *ctx, const uint8_t *data, size_t len)
{
  size_t off = 0;
  if(ctx->datalen > 0)
  {
    const size_t need = 64u - ctx->datalen;
    const size_t take = (len < need ? len : need);
    memcpy(ctx->data + ctx->datalen, data, take);
    ctx->datalen += take;
    off += take;
    if(ctx->datalen == 64u)
    {
      ph_sha256_transform(ctx, ctx->data);
      ctx->bitlen += 512u;
      ctx->datalen = 0;
    }
  }
  while(off + 64u <= len)
  {
    ph_sha256_transform(ctx, data + off);
    ctx->bitlen += 512u;
    off += 64u;
  }
  if(off < len)
  {
    const size_t rem = len - off;
    memcpy(ctx->data, data + off, rem);
    ctx->datalen = rem;
  }
}

static void ph_sha256_final(ph_sha256_t *ctx, uint8_t hash[32])
{
  size_t i = ctx->datalen;
  uint64_t total_bits = ctx->bitlen + (uint64_t)ctx->datalen * 8ULL;

  ctx->data[i++] = 0x80u;
  if(i > 56u)
  {
    while(i < 64u)
      ctx->data[i++] = 0;
    ph_sha256_transform(ctx, ctx->data);
    i = 0;
  }
  while(i < 56u)
    ctx->data[i++] = 0;

  ctx->data[56] = (uint8_t)(total_bits >> 56);
  ctx->data[57] = (uint8_t)(total_bits >> 48);
  ctx->data[58] = (uint8_t)(total_bits >> 40);
  ctx->data[59] = (uint8_t)(total_bits >> 32);
  ctx->data[60] = (uint8_t)(total_bits >> 24);
  ctx->data[61] = (uint8_t)(total_bits >> 16);
  ctx->data[62] = (uint8_t)(total_bits >> 8);
  ctx->data[63] = (uint8_t)(total_bits);
  ph_sha256_transform(ctx, ctx->data);

  for(i = 0; i < 8u; i++)
  {
    hash[i * 4u]     = (uint8_t)(ctx->state[i] >> 24);
    hash[i * 4u + 1] = (uint8_t)(ctx->state[i] >> 16);
    hash[i * 4u + 2] = (uint8_t)(ctx->state[i] >> 8);
    hash[i * 4u + 3] = (uint8_t)(ctx->state[i]);
  }
}

static void ph_sha256_hex(const uint8_t hash[32], char hex[65])
{
  static const char digits[16] = {
    '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'
  };
  unsigned int i;
  for(i = 0; i < 32u; i++)
  {
    hex[i * 2u] = digits[(hash[i] >> 4) & 0x0Fu];
    hex[i * 2u + 1u] = digits[hash[i] & 0x0Fu];
  }
  hex[64] = '\0';
}

/* =========================================================================
 * Categories & Helper Utilities
 * ========================================================================= */
enum ph_cat_id {
  PH_CAT_RAW = 0,
  PH_CAT_PHOTO = 1,
  PH_CAT_VIDEO = 2,
  PH_CAT_AUDIO = 3,
  PH_CAT_DOC = 4,
  PH_CAT_ARCHIVE = 5,
  PH_CAT_OTHER = 6,
  PH_CAT_COUNT = 7
};

static const char *const ph_cat_names[PH_CAT_COUNT] = {
  "Photos_RAW", "Photos", "Videos", "Audio", "Documents", "Archives", "Other"
};

static const char *const ph_cat_labels[PH_CAT_COUNT] = {
  "RAW Photos", "Photos", "Videos", "Audio", "Documents", "Archives", "Other"
};

static int ph_strcasecmp_ascii(const char *a, const char *b)
{
  while(*a != '\0' && *b != '\0')
  {
    const int ca = tolower((unsigned char)*a);
    const int cb = tolower((unsigned char)*b);
    if(ca != cb)
      return ca - cb;
    a++;
    b++;
  }
  return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

static int ph_ext_in_list(const char *ext, const char *const *list)
{
  unsigned int i;
  if(ext == NULL || ext[0] == '\0')
    return 0;
  for(i = 0; list[i] != NULL; i++)
  {
    if(ph_strcasecmp_ascii(ext, list[i]) == 0)
      return 1;
  }
  return 0;
}

static unsigned int ph_classify_ext(const char *ext)
{
  static const char *const raw_exts[] = {
    "dng","cr2","cr3","arw","nef","nrw","orf","rw2","pef","raf","sr2",
    "dcr","mrw","x3f","rwl","3fr","iiq","gpr","tif","tiff","crw",NULL
  };
  static const char *const photo_exts[] = {
    "jpg","jpeg","png","heic","heif","webp","avif","jxl","gif","bmp",
    "psd","psb","svg","ico","icns","jp2","hdr","exr","tga","pcx","qoi","xcf","bpg",NULL
  };
  static const char *const video_exts[] = {
    "mp4","mov","m4v","mkv","webm","avi","mpg","mpeg","mts","m2ts","ts",
    "flv","wmv","3gp","3g2","mxf","r3d","braw","vob","ogv","asf","rm","mlv","ivf",NULL
  };
  static const char *const audio_exts[] = {
    "mp3","flac","wav","m4a","aac","ogg","oga","opus","aif","aiff","wma",
    "mid","midi","alac","ape","wv","dsf","caf","amr","au",NULL
  };
  static const char *const doc_exts[] = {
    "pdf","doc","docx","xls","xlsx","ppt","pptx","odt","ods","odp","rtf",
    "txt","md","csv","html","htm","xml","json","epub","mobi","azw","pages",
    "numbers","key","indd","ai","eps","ps","tex","vcf","ics","eml","emlx",
    "mbox","msg","pst","one","sqlite","db","mdb","c","h","py","sh","log",NULL
  };
  static const char *const arc_exts[] = {
    "zip","7z","rar","tar","gz","bz2","xz","zst","lz4","lz","lzh","cab",
    "dmg","iso","img","wim","vhd","vhdx","vmdk","qcow","par2","deb","rpm",
    "apk","ipa","jar","xar","arj","ace",NULL
  };
  if(ph_ext_in_list(ext, raw_exts)) return PH_CAT_RAW;
  if(ph_ext_in_list(ext, photo_exts)) return PH_CAT_PHOTO;
  if(ph_ext_in_list(ext, video_exts)) return PH_CAT_VIDEO;
  if(ph_ext_in_list(ext, audio_exts)) return PH_CAT_AUDIO;
  if(ph_ext_in_list(ext, doc_exts)) return PH_CAT_DOC;
  if(ph_ext_in_list(ext, arc_exts)) return PH_CAT_ARCHIVE;
  return PH_CAT_OTHER;
}

static int ph_mkdir_one(const char *path)
{
#ifdef __MINGW32__
  if(mkdir(path) == 0 || errno == EEXIST)
    return 0;
#else
  if(mkdir(path, 0775) == 0 || errno == EEXIST)
    return 0;
#endif
  return -1;
}

static int ph_file_exists(const char *path)
{
  struct stat st;
  return (stat(path, &st) == 0);
}

static const char *ph_basename(const char *path)
{
  const char *s = strrchr(path, '/');
  const char *b = strrchr(path, '\\');
  if(b != NULL && (s == NULL || b > s))
    s = b;
  return (s != NULL ? s + 1 : path);
}

/* Extract lowercase extension from filename (or fallback hint extension) */
static void ph_extract_ext(const char *filename, const char *fallback_ext, char *out, size_t out_sz)
{
  const char *base = ph_basename(filename);
  const char *dot = strrchr(base, '.');
  const char *src = (dot != NULL && dot[1] != '\0') ? (dot + 1) : fallback_ext;
  size_t i = 0;
  if(src == NULL)
    src = "";
  while(src[i] != '\0' && i + 1u < out_sz)
  {
    out[i] = (char)tolower((unsigned char)src[i]);
    i++;
  }
  out[i] = '\0';
}

/* Compute relative path of `full_path` from `report_dir` (`<recup_dir>.<first_dir>`). */
static void ph_compute_rel_path(const char *report_dir, const char *recup_base,
                                const char *full_path, char *out, size_t out_sz)
{
  const size_t rlen = strlen(report_dir);
  const size_t blen = strlen(recup_base);
  if(strncmp(full_path, report_dir, rlen) == 0 && (full_path[rlen] == '/' || full_path[rlen] == '\\'))
  {
    snprintf(out, out_sz, "%s", full_path + rlen + 1u);
    return;
  }
  if(strncmp(full_path, recup_base, blen) == 0 && full_path[blen] == '.')
  {
    /* Sibling directory e.g. ../recup_dir.2/f001234.jpg */
    const char *dir_start = strrchr(recup_base, '/');
    const char *parent_prefix = (dir_start != NULL ? (dir_start + 1) : recup_base);
    const size_t prefix_offset = (size_t)(parent_prefix - recup_base);
    snprintf(out, out_sz, "../%s", full_path + prefix_offset);
    return;
  }
  snprintf(out, out_sz, "%s", ph_basename(full_path));
}

/* =========================================================================
 * Deduplication Table + File Record List
 * ========================================================================= */
typedef struct {
  char *rel_path;
  char *name;
  char *duplicate_of;
  char ext[24];
  char sha256[65];
  uint64_t size;
  uint64_t disk_offset;
  uint64_t sector;
  time_t mtime;
  uint8_t category;
  uint8_t is_corrupted;
  uint8_t is_duplicate;
} ph_report_entry_t;

typedef struct {
  uint8_t digest[32];
  uint32_t entry_idx;
  uint8_t occupied;
} ph_hash_slot_t;

struct ph_report_ctx {
  char recup_base[1536];
  char report_dir[1600];
  char html_path[1700];
  char manifest_path[1700];
  char sha256_path[1700];
  int dedup;
  int organize;
  unsigned char *io_buf;
  size_t io_buf_size;

  ph_report_entry_t *entries;
  size_t count;
  size_t capacity;

  ph_hash_slot_t *ht;
  size_t ht_cap;
  size_t ht_used;

  uint64_t total_bytes;
  uint64_t bytes_saved;
  unsigned int unique_count;
  unsigned int duplicate_count;
  unsigned int removed_count;
  unsigned int corrupted_count;
  unsigned int cat_counts[PH_CAT_COUNT];
  uint64_t cat_bytes[PH_CAT_COUNT];
};

static uint64_t ph_digest_hash(const uint8_t d[32])
{
  return td_read_le64(d) ^ td_read_le64(d + 8);
}

static int ph_ht_grow(ph_report_ctx_t *ctx)
{
  const size_t new_cap = (ctx->ht_cap == 0 ? 1024u : ctx->ht_cap * 2u);
  ph_hash_slot_t *nht = (ph_hash_slot_t *)calloc(new_cap, sizeof(ph_hash_slot_t));
  size_t i;
  if(nht == NULL)
    return -1;
  for(i = 0; i < ctx->ht_cap; i++)
  {
    if(ctx->ht[i].occupied)
    {
      size_t idx = (size_t)(ph_digest_hash(ctx->ht[i].digest) & (uint64_t)(new_cap - 1u));
      while(nht[idx].occupied)
        idx = (idx + 1u) & (new_cap - 1u);
      nht[idx] = ctx->ht[i];
    }
  }
  free(ctx->ht);
  ctx->ht = nht;
  ctx->ht_cap = new_cap;
  return 0;
}

/* Returns existing entry_idx if duplicate, or (int64_t)-1 if new (and inserts new_idx). */
static int64_t ph_ht_lookup_or_insert(ph_report_ctx_t *ctx, const uint8_t digest[32], uint32_t new_idx)
{
  size_t idx;
  if(ctx->ht_cap == 0 || (ctx->ht_used + 1u) * 10u >= ctx->ht_cap * 6u)
  {
    if(ph_ht_grow(ctx) != 0)
      return -1;
  }
  idx = (size_t)(ph_digest_hash(digest) & (uint64_t)(ctx->ht_cap - 1u));
  while(ctx->ht[idx].occupied)
  {
    if(memcmp(ctx->ht[idx].digest, digest, 32u) == 0)
      return (int64_t)ctx->ht[idx].entry_idx;
    idx = (idx + 1u) & (ctx->ht_cap - 1u);
  }
  memcpy(ctx->ht[idx].digest, digest, 32u);
  ctx->ht[idx].entry_idx = new_idx;
  ctx->ht[idx].occupied = 1;
  ctx->ht_used++;
  return -1;
}

static int ph_hash_file(ph_report_ctx_t *ctx, const char *path, uint8_t out_digest[32])
{
  FILE *fp = fopen(path, "rb");
  ph_sha256_t sha;
  size_t n;
  if(fp == NULL)
    return -1;
  ph_sha256_init(&sha);
  while((n = fread(ctx->io_buf, 1u, ctx->io_buf_size, fp)) > 0)
    ph_sha256_update(&sha, ctx->io_buf, n);
  fclose(fp);
  ph_sha256_final(&sha, out_digest);
  return 0;
}

ph_report_ctx_t *ph_report_create(const char *recup_dir, unsigned int first_dir_num,
                                  int dedup, int organize)
{
  ph_report_ctx_t *ctx;
  if(recup_dir == NULL || recup_dir[0] == '\0')
    return NULL;
  ctx = (ph_report_ctx_t *)calloc(1u, sizeof(*ctx));
  if(ctx == NULL)
    return NULL;
  ctx->io_buf_size = 65536u;
  ctx->io_buf = (unsigned char *)malloc(ctx->io_buf_size);
  if(ctx->io_buf == NULL)
  {
    free(ctx);
    return NULL;
  }
  ctx->dedup = dedup;
  ctx->organize = organize;
  snprintf(ctx->recup_base, sizeof(ctx->recup_base), "%s", recup_dir);
  snprintf(ctx->report_dir, sizeof(ctx->report_dir), "%s.%u", recup_dir, first_dir_num);
  snprintf(ctx->html_path, sizeof(ctx->html_path), "%s/recovery_report.html", ctx->report_dir);
  snprintf(ctx->manifest_path, sizeof(ctx->manifest_path), "%s/recovery_manifest.json", ctx->report_dir);
  snprintf(ctx->sha256_path, sizeof(ctx->sha256_path), "%s/SHA256SUMS.txt", ctx->report_dir);
  return ctx;
}

static struct tm *ph_gmtime_safe(const time_t *t, struct tm *out)
{
#if defined(__MINGW32__) || defined(_WIN32)
  const struct tm *p = gmtime(t);
  if(p == NULL)
    return NULL;
  *out = *p;
  return out;
#else
  return gmtime_r(t, out);
#endif
}

static void ph_organize_move(ph_report_ctx_t *ctx, file_recovery_t *file_recovery, unsigned int cat_id)
{
  char target_dir[1800];
  char target_path[2048];
  const char *base = ph_basename(file_recovery->filename);
  const char *cat_dir = ph_cat_names[cat_id < PH_CAT_COUNT ? cat_id : PH_CAT_OTHER];
  int has_ym = 0;
  int year = 0, mon = 0;

  if(file_recovery->time != 0 && file_recovery->time != (time_t)-1)
  {
    struct tm tm_buf;
    struct tm *tm_p = ph_gmtime_safe(&file_recovery->time, &tm_buf);
    if(tm_p != NULL && tm_p->tm_year + 1900 >= 1980 && tm_p->tm_year + 1900 <= 2099)
    {
      year = tm_p->tm_year + 1900;
      mon = tm_p->tm_mon + 1;
      has_ym = 1;
    }
  }

  snprintf(target_dir, sizeof(target_dir), "%s/%s", ctx->report_dir, cat_dir);
  if(ph_mkdir_one(target_dir) != 0)
    return;

  if(has_ym)
  {
    char ym_dir[1850];
    snprintf(ym_dir, sizeof(ym_dir), "%s/%04d-%02d", target_dir, year, mon);
    if(ph_mkdir_one(ym_dir) == 0)
      snprintf(target_dir, sizeof(target_dir), "%s", ym_dir);
  }

  snprintf(target_path, sizeof(target_path), "%s/%s", target_dir, base);
  if(strcmp(target_path, file_recovery->filename) == 0)
    return;

  if(ph_file_exists(target_path))
  {
    const char *dot = strrchr(base, '.');
    unsigned int seq;
    for(seq = 1u; seq < 10000u; seq++)
    {
      if(dot != NULL && dot > base)
      {
        const int stem_len = (int)(dot - base);
        snprintf(target_path, sizeof(target_path), "%s/%.*s_%u%s", target_dir, stem_len, base, seq, dot);
      }
      else
      {
        snprintf(target_path, sizeof(target_path), "%s/%s_%u", target_dir, base, seq);
      }
      if(!ph_file_exists(target_path))
        break;
    }
  }

  if(rename(file_recovery->filename, target_path) == 0)
  {
    snprintf(file_recovery->filename, sizeof(file_recovery->filename), "%s", target_path);
  }
}

int ph_report_record_file(ph_report_ctx_t *ctx,
                          file_recovery_t *file_recovery,
                          const struct ph_param *params,
                          int is_corrupted)
{
  uint8_t digest[32];
  char hex[65];
  char ext[24];
  char rel[2048];
  unsigned int cat_id;
  int64_t existing_idx;
  int is_dup = 0;
  ph_report_entry_t *ent;

  if(ctx == NULL || file_recovery == NULL || file_recovery->filename[0] == '\0')
    return 0;

  if(ph_hash_file(ctx, file_recovery->filename, digest) != 0)
    return 0;
  ph_sha256_hex(digest, hex);

  /* Check for duplicate before organizing or recording */
  existing_idx = ph_ht_lookup_or_insert(ctx, digest, (uint32_t)ctx->count);
  if(existing_idx >= 0)
  {
    is_dup = 1;
    ctx->duplicate_count++;
    if(ctx->dedup)
    {
      unlink(file_recovery->filename);
      ctx->removed_count++;
      ctx->bytes_saved += file_recovery->file_size;
      return 1;
    }
  }
  else
  {
    ctx->unique_count++;
  }

  ph_extract_ext(file_recovery->filename,
                 (file_recovery->extension != NULL ? file_recovery->extension :
                  (file_recovery->file_stat != NULL && file_recovery->file_stat->file_hint != NULL
                   ? file_recovery->file_stat->file_hint->extension : "")),
                 ext, sizeof(ext));
  cat_id = ph_classify_ext(ext);

  if(ctx->organize)
    ph_organize_move(ctx, file_recovery, cat_id);

  if(ctx->count == ctx->capacity)
  {
    const size_t new_cap = (ctx->capacity == 0 ? 256u : ctx->capacity * 2u);
    ph_report_entry_t *n = (ph_report_entry_t *)realloc(ctx->entries, new_cap * sizeof(ph_report_entry_t));
    if(n == NULL)
      return 0;
    ctx->entries = n;
    ctx->capacity = new_cap;
  }

  ph_compute_rel_path(ctx->report_dir, ctx->recup_base, file_recovery->filename, rel, sizeof(rel));

  ent = &ctx->entries[ctx->count++];
  memset(ent, 0, sizeof(*ent));
  ent->rel_path = strdup(rel);
  ent->name = strdup(ph_basename(file_recovery->filename));
  if(is_dup && existing_idx >= 0 && (size_t)existing_idx < ctx->count - 1u &&
     ctx->entries[existing_idx].rel_path != NULL)
    ent->duplicate_of = strdup(ctx->entries[existing_idx].rel_path);
  snprintf(ent->ext, sizeof(ent->ext), "%s", ext);
  memcpy(ent->sha256, hex, 65u);
  ent->size = file_recovery->file_size;
  ent->disk_offset = file_recovery->location.start;
  ent->sector = (params != NULL && params->disk != NULL && params->disk->sector_size > 0)
                ? (file_recovery->location.start / params->disk->sector_size)
                : (file_recovery->location.start / 512ULL);
  ent->mtime = file_recovery->time;
  ent->category = (uint8_t)cat_id;
  ent->is_corrupted = (uint8_t)(is_corrupted ? 1 : 0);
  ent->is_duplicate = (uint8_t)(is_dup ? 1 : 0);

  ctx->total_bytes += ent->size;
  ctx->cat_counts[cat_id]++;
  ctx->cat_bytes[cat_id] += ent->size;
  if(is_corrupted)
    ctx->corrupted_count++;
  return 0;
}

/* =========================================================================
 * Escaping & Formatting Helpers for Manifest + HTML Dossier
 * ========================================================================= */
static void ph_write_html_escaped(FILE *fp, const char *s)
{
  if(s == NULL)
    return;
  for(; *s != '\0'; s++)
  {
    switch(*s)
    {
      case '&': fputs("&amp;", fp); break;
      case '<': fputs("&lt;", fp); break;
      case '>': fputs("&gt;", fp); break;
      case '"': fputs("&quot;", fp); break;
      case '\'': fputs("&#39;", fp); break;
      default: fputc(*s, fp); break;
    }
  }
}

/* JSON string escape that also neutralizes "</" so it is safe inside <script> */
static void ph_write_json_script_str(FILE *fp, const char *s)
{
  fputc('"', fp);
  if(s != NULL)
  {
    const unsigned char *p = (const unsigned char *)s;
    for(; *p != '\0'; p++)
    {
      switch(*p)
      {
        case '"':  fputs("\\\"", fp); break;
        case '\\': fputs("\\\\", fp); break;
        case '\b': fputs("\\b", fp); break;
        case '\f': fputs("\\f", fp); break;
        case '\n': fputs("\\n", fp); break;
        case '\r': fputs("\\r", fp); break;
        case '\t': fputs("\\t", fp); break;
        case '<':  fputs("\\u003c", fp); break;
        case '>':  fputs("\\u003e", fp); break;
        case '&':  fputs("\\u0026", fp); break;
        default:
          if(*p < 0x20u)
            fprintf(fp, "\\u%04x", (unsigned int)*p);
          else
            fputc((int)*p, fp);
          break;
      }
    }
  }
  fputc('"', fp);
}

static void ph_format_bytes(uint64_t bytes, char *buf, size_t sz)
{
  if(bytes >= 1099511627776ULL)
    snprintf(buf, sz, "%.2f TiB", (double)bytes / 1099511627776.0);
  else if(bytes >= 1073741824ULL)
    snprintf(buf, sz, "%.2f GiB", (double)bytes / 1073741824.0);
  else if(bytes >= 1048576ULL)
    snprintf(buf, sz, "%.2f MiB", (double)bytes / 1048576.0);
  else if(bytes >= 1024ULL)
    snprintf(buf, sz, "%.1f KiB", (double)bytes / 1024.0);
  else
    snprintf(buf, sz, "%llu B", (unsigned long long)bytes);
}

static void ph_format_utc(time_t t, char *buf, size_t sz)
{
  struct tm tm_buf;
  struct tm *tm_p;
  if(t == 0 || t == (time_t)-1)
  {
    buf[0] = '\0';
    return;
  }
  tm_p = ph_gmtime_safe(&t, &tm_buf);
  if(tm_p == NULL)
  {
    buf[0] = '\0';
    return;
  }
  snprintf(buf, sz, "%04d-%02d-%02dT%02d:%02d:%02dZ",
           tm_p->tm_year + 1900, tm_p->tm_mon + 1, tm_p->tm_mday,
           tm_p->tm_hour, tm_p->tm_min, tm_p->tm_sec);
}

static void ph_write_manifest_body(FILE *fp, const ph_report_ctx_t *ctx,
                                   const struct ph_param *params,
                                   const struct ph_options *options,
                                   time_t end_time, int script_safe)
{
  char utc_now[32];
  const long long elapsed = (params != NULL && end_time >= params->real_start_time)
                            ? (long long)(end_time - params->real_start_time) : 0LL;
  const uint64_t part_size = (params != NULL && params->partition != NULL) ? params->partition->part_size : 0ULL;
  const double mb_s = (elapsed > 0 && part_size > 0)
                      ? ((double)part_size / (1024.0 * 1024.0 * (double)elapsed)) : 0.0;
  unsigned int i;
  size_t k;
  int first_ext = 1;

  ph_format_utc(end_time, utc_now, sizeof(utc_now));
  fputs("{\n", fp);
  fputs("  \"tool\": \"photorec-ng\",\n", fp);
  fputs("  \"version\": ", fp);
  ph_write_json_script_str(fp, VERSION);
  fputs(",\n  \"generated_utc\": ", fp);
  ph_write_json_script_str(fp, utc_now);
  fputs(",\n  \"device\": ", fp);
  ph_write_json_script_str(fp, (params != NULL && params->disk != NULL) ? params->disk->device : "");
  fputs(",\n  \"device_model\": ", fp);
  ph_write_json_script_str(fp, (params != NULL && params->disk != NULL && params->disk->model != NULL) ? params->disk->model : "");
  fprintf(fp, ",\n  \"device_size_bytes\": %llu",
          (unsigned long long)((params != NULL && params->disk != NULL) ? params->disk->disk_size : 0ULL));
  fprintf(fp, ",\n  \"partition_offset\": %llu",
          (unsigned long long)((params != NULL && params->partition != NULL) ? params->partition->part_offset : 0ULL));
  fprintf(fp, ",\n  \"partition_size\": %llu", (unsigned long long)part_size);
  fprintf(fp, ",\n  \"blocksize\": %u", (params != NULL ? params->blocksize : 512u));
  fprintf(fp, ",\n  \"elapsed_sec\": %lld", elapsed);
  fprintf(fp, ",\n  \"throughput_mb_s\": %.1f", mb_s);
  fprintf(fp, ",\n  \"dedup_enabled\": %s", (options != NULL && options->dedup ? "true" : "false"));
  fprintf(fp, ",\n  \"organize_enabled\": %s", (options != NULL && options->organize ? "true" : "false"));
  fputs(",\n  \"summary\": {\n", fp);
  fprintf(fp, "    \"files_recovered\": %zu,\n", ctx->count);
  fprintf(fp, "    \"unique_files\": %u,\n", ctx->unique_count);
  fprintf(fp, "    \"duplicates_found\": %u,\n", ctx->duplicate_count);
  fprintf(fp, "    \"duplicates_removed\": %u,\n", ctx->removed_count);
  fprintf(fp, "    \"total_bytes\": %llu,\n", (unsigned long long)ctx->total_bytes);
  fprintf(fp, "    \"bytes_saved\": %llu,\n", (unsigned long long)ctx->bytes_saved);
  fprintf(fp, "    \"corrupted_saved\": %u\n", ctx->corrupted_count);
  fputs("  },\n  \"by_category\": {", fp);
  for(i = 0; i < PH_CAT_COUNT; i++)
  {
    if(i > 0)
      fputc(',', fp);
    fprintf(fp, "\n    \"%s\": {\"label\": \"%s\", \"count\": %u, \"bytes\": %llu}",
            ph_cat_names[i], ph_cat_labels[i], ctx->cat_counts[i],
            (unsigned long long)ctx->cat_bytes[i]);
  }
  fputs("\n  },\n  \"by_extension\": {", fp);
  if(params != NULL && params->file_stats != NULL)
  {
    for(i = 0; params->file_stats[i].file_hint != NULL; i++)
    {
      if(params->file_stats[i].recovered > 0)
      {
        if(!first_ext)
          fputc(',', fp);
        first_ext = 0;
        fputs("\n    ", fp);
        ph_write_json_script_str(fp, params->file_stats[i].file_hint->extension);
        fprintf(fp, ": %u", params->file_stats[i].recovered);
      }
    }
  }
  if(!first_ext)
    fputs("\n  ", fp);
  fputs("},\n  \"files\": [", fp);
  for(k = 0; k < ctx->count; k++)
  {
    const ph_report_entry_t *e = &ctx->entries[k];
    char ts[32];
    ph_format_utc(e->mtime, ts, sizeof(ts));
    if(k > 0)
      fputc(',', fp);
    fputs(script_safe ? "\n{" : "\n    {", fp);
    fputs("\"path\":", fp); ph_write_json_script_str(fp, e->rel_path ? e->rel_path : "");
    fputs(",\"name\":", fp); ph_write_json_script_str(fp, e->name ? e->name : "");
    fputs(",\"ext\":", fp); ph_write_json_script_str(fp, e->ext);
    fprintf(fp, ",\"cat\":\"%s\"", ph_cat_names[e->category < PH_CAT_COUNT ? e->category : PH_CAT_OTHER]);
    fprintf(fp, ",\"size\":%llu,\"offset\":%llu,\"sector\":%llu",
            (unsigned long long)e->size,
            (unsigned long long)e->disk_offset,
            (unsigned long long)e->sector);
    fputs(",\"time\":", fp); ph_write_json_script_str(fp, ts);
    fprintf(fp, ",\"sha256\":\"%s\"", e->sha256);
    fprintf(fp, ",\"status\":\"%s\"", e->is_corrupted ? "partial" : "verified");
    fprintf(fp, ",\"dup\":%s", e->is_duplicate ? "true" : "false");
    if(e->duplicate_of != NULL)
    {
      fputs(",\"dup_of\":", fp);
      ph_write_json_script_str(fp, e->duplicate_of);
    }
    fputc('}', fp);
  }
  fputs("\n  ]\n}\n", fp);
}

static int ph_write_sha256sums(const ph_report_ctx_t *ctx)
{
  FILE *fp = fopen(ctx->sha256_path, "wb");
  size_t k;
  if(fp == NULL)
    return -1;
  for(k = 0; k < ctx->count; k++)
  {
    const ph_report_entry_t *e = &ctx->entries[k];
    fprintf(fp, "%s  %s\n", e->sha256, e->rel_path ? e->rel_path : "");
  }
  fclose(fp);
  return 0;
}

static int ph_write_manifest_json(const ph_report_ctx_t *ctx,
                                  const struct ph_param *params,
                                  const struct ph_options *options,
                                  time_t end_time)
{
  FILE *fp = fopen(ctx->manifest_path, "wb");
  if(fp == NULL)
    return -1;
  ph_write_manifest_body(fp, ctx, params, options, end_time, 0);
  fclose(fp);
  return 0;
}

static int ph_write_html_report(const ph_report_ctx_t *ctx,
                                const struct ph_param *params,
                                const struct ph_options *options,
                                time_t end_time)
{
  FILE *fp = fopen(ctx->html_path, "wb");
  char total_str[32], saved_str[32], part_str[32], utc_str[32], dur_str[32];
  const long long elapsed = (params != NULL && end_time >= params->real_start_time)
                            ? (long long)(end_time - params->real_start_time) : 0LL;
  const uint64_t part_size = (params != NULL && params->partition != NULL) ? params->partition->part_size : 0ULL;
  const char *dev = (params != NULL && params->disk != NULL && params->disk->device != NULL) ? params->disk->device : "Unknown media";

  if(fp == NULL)
    return -1;

  ph_format_bytes(ctx->total_bytes, total_str, sizeof(total_str));
  ph_format_bytes(ctx->bytes_saved, saved_str, sizeof(saved_str));
  ph_format_bytes(part_size, part_str, sizeof(part_str));
  ph_format_utc(end_time, utc_str, sizeof(utc_str));
  snprintf(dur_str, sizeof(dur_str), "%02lld:%02lld:%02lld",
           elapsed / 3600LL, (elapsed / 60LL) % 60LL, elapsed % 60LL);

  fputs("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
        "<title>Recovery Report &mdash; PhotoRec-NG</title>\n<style>\n"
        ":root{--bg:#f8f9fa;--card:#ffffff;--ink:#14181f;--muted:#5b6472;--line:#e2e6ec;"
        "--accent:#2d6a4f;--accent-h:#23533d;--accent-soft:rgba(45,106,79,0.11);--on-accent:#ffffff;"
        "--warn:#9a5b00;--warn-bg:rgba(154,91,0,0.10);--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
        "--sans:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;}\n"
        "@media(prefers-color-scheme:dark){:root{--bg:#0e1216;--card:#151b22;--ink:#eef2f6;--muted:#9aa5b4;--line:#26303d;"
        "--accent:#74c69d;--accent-h:#8fd4b2;--accent-soft:rgba(116,198,157,0.14);--on-accent:#0c1f17;"
        "--warn:#f0b45a;--warn-bg:rgba(240,180,90,0.14);}}\n"
        "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 var(--sans);}\n"
        ".wrap{max-width:1280px;margin:0 auto;padding:28px 24px 56px;}\n"
        ".head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:16px;padding-bottom:20px;border-bottom:1px solid var(--line);}\n"
        ".brand{font:600 12px/1 var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--accent);margin-bottom:6px;}\n"
        "h1{margin:0 0 6px;font-size:24px;font-weight:700;letter-spacing:-.02em;}\n"
        ".meta{color:var(--muted);font-size:13px;font-family:var(--mono);}\n"
        ".actions{display:flex;gap:8px;flex-wrap:wrap;}\n"
        "button,.btn{appearance:none;border:1px solid var(--line);background:var(--card);color:var(--ink);"
        "padding:8px 14px;border-radius:6px;font:500 13px/1 var(--sans);cursor:pointer;transition:border-color .15s,background .15s;}\n"
        "button:hover{border-color:var(--accent);}\n"
        ".btn-primary{background:var(--accent);border-color:var(--accent);color:var(--on-accent);}\n"
        ".btn-primary:hover{background:var(--accent-h);border-color:var(--accent-h);}\n"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin:20px 0;}\n"
        ".kpi{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px;}\n"
        ".kpi-label{font-size:12px;color:var(--muted);margin-bottom:4px;}\n"
        ".kpi-val{font-size:22px;font-weight:700;letter-spacing:-.02em;}\n"
        ".kpi-sub{font-size:12px;color:var(--muted);font-family:var(--mono);margin-top:2px;}\n"
        ".card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:18px;margin-bottom:18px;}\n"
        ".card h2{margin:0 0 12px;font-size:15px;font-weight:600;}\n"
        ".bar{display:flex;height:10px;border-radius:5px;overflow:hidden;background:var(--line);margin-bottom:14px;}\n"
        ".bar span{display:block;height:100%;}\n"
        ".cats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;}\n"
        ".cat-item{display:flex;align-items:center;gap:8px;font-size:13px;}\n"
        ".dot{width:10px;height:10px;border-radius:50%;flex:none;}\n"
        ".toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;margin-bottom:12px;}\n"
        ".search{flex:1;min-width:220px;padding:8px 12px;border:1px solid var(--line);border-radius:6px;"
        "background:var(--bg);color:var(--ink);font:13px var(--sans);}\n"
        ".search:focus{outline:2px solid var(--accent);outline-offset:-1px;}\n"
        ".chips{display:flex;flex-wrap:wrap;gap:6px;}\n"
        ".chip{padding:5px 11px;border-radius:999px;border:1px solid var(--line);background:var(--card);color:var(--ink);font-size:12px;cursor:pointer;}\n"
        ".chip.active{background:var(--accent);border-color:var(--accent);color:var(--on-accent);}\n"
        ".table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:8px;background:var(--card);}\n"
        "table{width:100%;border-collapse:collapse;font-size:13px;}\n"
        "th,td{padding:9px 12px;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap;}\n"
        "th{font-size:12px;color:var(--muted);font-weight:600;cursor:pointer;user-select:none;background:var(--bg);}\n"
        "th:hover{color:var(--ink);}tr:last-child td{border-bottom:none;}\n"
        "a.file-link{color:var(--accent);text-decoration:none;font-family:var(--mono);font-size:12.5px;}\n"
        "a.file-link:hover{text-decoration:underline;}\n"
        ".tag{display:inline-block;padding:2px 7px;border-radius:4px;font:600 11px/1.4 var(--mono);background:var(--accent-soft);color:var(--accent);}\n"
        ".tag-warn{background:var(--warn-bg);color:var(--warn);}\n"
        ".hash{font:12px var(--mono);color:var(--muted);cursor:pointer;}\n"
        ".hash:hover{color:var(--accent);}\n"
        ".gallery{display:grid;grid-template-columns:repeat(auto-fill,minmax(175px,1fr));gap:12px;}\n"
        ".thumb{border:1px solid var(--line);border-radius:8px;overflow:hidden;background:var(--card);display:flex;flex-direction:column;}\n"
        ".thumb img{width:100%;height:140px;object-fit:cover;background:var(--bg);cursor:pointer;}\n"
        ".thumb-cap{padding:8px 10px;font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:var(--mono);}\n"
        ".pager{display:flex;justify-content:space-between;align-items:center;margin-top:12px;font-size:13px;color:var(--muted);}\n"
        ".custody{margin-top:24px;padding:14px 16px;border:1px solid var(--line);border-radius:8px;background:var(--card);font-size:12.5px;color:var(--muted);}\n"
        ".custody code{font-family:var(--mono);color:var(--ink);background:var(--bg);padding:2px 6px;border-radius:4px;}\n"
        "#lb{position:fixed;inset:0;background:rgba(0,0,0,.85);display:none;align-items:center;justify-content:center;padding:24px;z-index:50;}\n"
        "#lb.open{display:flex;}#lb img{max-width:92vw;max-height:86vh;border-radius:6px;}\n"
        "@media print{.actions,.toolbar,.pager,#lb{display:none!important;}body{background:#fff;color:#000;}"
        ".card,.kpi,.table-wrap,.custody{border-color:#ccc;box-shadow:none;}}\n"
        "</style>\n</head>\n<body>\n<div class=\"wrap\">\n", fp);

  fputs("<div class=\"head\"><div>\n<div class=\"brand\">PhotoRec-NG ", fp);
  ph_write_html_escaped(fp, VERSION);
  fputs(" &middot; Recovery Dossier</div>\n<h1>Recovered Files Report</h1>\n<div class=\"meta\">", fp);
  ph_write_html_escaped(fp, dev);
  fprintf(fp, " &middot; %s &middot; Block %u B &middot; %s</div>\n</div>\n",
          part_str, (params != NULL ? params->blocksize : 512u), utc_str);
  fputs("<div class=\"actions\">"
        "<button type=\"button\" id=\"btn-csv\">Export CSV</button>"
        "<button type=\"button\" class=\"btn-primary\" onclick=\"window.print()\">Print / Save PDF</button>"
        "</div></div>\n", fp);

  fputs("<div class=\"kpis\">\n", fp);
  fprintf(fp, "<div class=\"kpi\"><div class=\"kpi-label\">Files Recovered</div><div class=\"kpi-val\">%zu</div>"
              "<div class=\"kpi-sub\">%u unique &middot; %u duplicate%s</div></div>\n",
          ctx->count, ctx->unique_count, ctx->duplicate_count, (ctx->duplicate_count == 1u ? "" : "s"));
  fprintf(fp, "<div class=\"kpi\"><div class=\"kpi-label\">Total Volume</div><div class=\"kpi-val\">%s</div>"
              "<div class=\"kpi-sub\">%llu bytes</div></div>\n",
          total_str, (unsigned long long)ctx->total_bytes);
  fprintf(fp, "<div class=\"kpi\"><div class=\"kpi-label\">Integrity</div><div class=\"kpi-val\">%zu verified</div>"
              "<div class=\"kpi-sub\">%u partial &middot; SHA-256 hashed</div></div>\n",
          ctx->count - (size_t)ctx->corrupted_count, ctx->corrupted_count);
  fprintf(fp, "<div class=\"kpi\"><div class=\"kpi-label\">Session</div><div class=\"kpi-val\">%s</div>"
              "<div class=\"kpi-sub\">%s%s</div></div>\n",
          dur_str,
          (options != NULL && options->dedup ? "Dedup ON" : "Dedup OFF"),
          (options != NULL && options->organize ? " &middot; Organized" : ""));
  if(ctx->removed_count > 0)
  {
    fprintf(fp, "<div class=\"kpi\"><div class=\"kpi-label\">Duplicates Removed</div><div class=\"kpi-val\">%u</div>"
                "<div class=\"kpi-sub\">%s saved</div></div>\n",
            ctx->removed_count, saved_str);
  }
  fputs("</div>\n", fp);

  fputs("<div class=\"card\"><h2>Breakdown by Category</h2>"
        "<div class=\"bar\" id=\"cat-bar\"></div>"
        "<div class=\"cats\" id=\"cat-legend\"></div></div>\n", fp);

  fputs("<div class=\"card\">\n"
        "<div class=\"toolbar\">\n"
        "<input id=\"q\" class=\"search\" type=\"search\" placeholder=\"Filter by filename, extension, path, or SHA-256...\">\n"
        "<div class=\"chips\" id=\"chips\"></div>\n"
        "<div class=\"chips\">"
        "<button type=\"button\" class=\"chip active\" id=\"view-table\">Table</button>"
        "<button type=\"button\" class=\"chip\" id=\"view-gallery\">Gallery</button>"
        "</div></div>\n"
        "<div id=\"results\"></div>\n"
        "<div class=\"pager\" id=\"pager\"></div>\n"
        "</div>\n", fp);

  fputs("<div class=\"custody\"><strong>Verification:</strong> "
        "Run <code>shasum -a 256 -c SHA256SUMS.txt</code> in this folder to verify every file against its recorded digest. "
        "Machine-readable inventory: <code>recovery_manifest.json</code>.</div>\n", fp);
  fputs("</div>\n<div id=\"lb\" onclick=\"this.classList.remove('open')\"><img id=\"lb-img\" alt=\"\"></div>\n", fp);

  fputs("<script>\nconst MANIFEST = ", fp);
  ph_write_manifest_body(fp, ctx, params, options, end_time, 1);
  fputs(";\n"
        "const COLORS={Photos_RAW:'#2d6a4f',Photos:'#40916c',Videos:'#2b6cb0',Audio:'#805ad5',Documents:'#b7791f',Archives:'#c05621',Other:'#718096'};\n"
        "const IMG_EXT=new Set(['jpg','jpeg','png','webp','gif','avif','svg','bmp','ico']);\n"
        "const fmtB=b=>b>=1073741824?(b/1073741824).toFixed(2)+' GiB':b>=1048576?(b/1048576).toFixed(2)+' MiB':b>=1024?(b/1024).toFixed(1)+' KiB':b+' B';\n"
        "const esc=s=>String(s).replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));\n"
        "let cat='ALL',q='',sortKey='sector',sortDir=1,view='table',page=0;const PAGE=200;\n"
        "const bar=document.getElementById('cat-bar'),leg=document.getElementById('cat-legend');\n"
        "const totB=Math.max(1,MANIFEST.summary.total_bytes);\n"
        "for(const [k,v] of Object.entries(MANIFEST.by_category)){\n"
        "  if(!v.count)continue;\n"
        "  const pct=(v.bytes*100/totB).toFixed(2);\n"
        "  bar.innerHTML+=`<span style=\"width:${Math.max(0.5,pct)}%;background:${COLORS[k]||'#718096'}\" title=\"${esc(v.label)}: ${v.count} (${fmtB(v.bytes)})\"></span>`;\n"
        "  leg.innerHTML+=`<div class=\"cat-item\"><span class=\"dot\" style=\"background:${COLORS[k]||'#718096'}\"></span><strong>${esc(v.label)}</strong> <span>${v.count} &middot; ${fmtB(v.bytes)}</span></div>`;\n"
        "}\n"
        "const chips=document.getElementById('chips');\n"
        "const cats=[['ALL','All ('+MANIFEST.files.length+')'],...Object.entries(MANIFEST.by_category).filter(([,v])=>v.count>0).map(([k,v])=>[k,v.label+' ('+v.count+')'])];\n"
        "function drawChips(){chips.innerHTML=cats.map(([k,l])=>`<button type=\"button\" class=\"chip${cat===k?' active':''}\" data-c=\"${k}\">${esc(l)}</button>`).join('');}\n"
        "chips.onclick=e=>{const b=e.target.closest('[data-c]');if(!b)return;cat=b.dataset.c;page=0;drawChips();render();};\n"
        "document.getElementById('q').oninput=e=>{q=e.target.value.trim().toLowerCase();page=0;render();};\n"
        "document.getElementById('view-table').onclick=()=>{view='table';page=0;toggleV();render();};\n"
        "document.getElementById('view-gallery').onclick=()=>{view='gallery';page=0;toggleV();render();};\n"
        "function toggleV(){document.getElementById('view-table').classList.toggle('active',view==='table');document.getElementById('view-gallery').classList.toggle('active',view==='gallery');}\n"
        "function filtered(){\n"
        "  let list=MANIFEST.files.filter(f=>(cat==='ALL'||f.cat===cat)&&(!q||f.path.toLowerCase().includes(q)||f.ext.includes(q)||f.sha256.includes(q)));\n"
        "  if(view==='gallery')list=list.filter(f=>IMG_EXT.has(f.ext));\n"
        "  list.sort((a,b)=>{const av=a[sortKey]??'',bv=b[sortKey]??'';return (av<bv?-1:av>bv?1:0)*sortDir;});\n"
        "  return list;\n"
        "}\n"
        "function copyHash(el,h){if(navigator.clipboard)navigator.clipboard.writeText(h);const old=el.textContent;el.textContent='Copied';setTimeout(()=>el.textContent=old,900);}\n"
        "function render(){\n"
        "  const list=filtered(),res=document.getElementById('results'),pg=document.getElementById('pager');\n"
        "  const pages=Math.max(1,Math.ceil(list.length/PAGE));if(page>=pages)page=pages-1;\n"
        "  const slice=list.slice(page*PAGE,(page+1)*PAGE);\n"
        "  if(!list.length){res.innerHTML='<p style=\"color:var(--muted);padding:12px 0\">No matching files.</p>';pg.innerHTML='';return;}\n"
        "  if(view==='gallery'){\n"
        "    res.innerHTML='<div class=\"gallery\">'+slice.map(f=>`<div class=\"thumb\"><img loading=\"lazy\" src=\"${encodeURI(f.path)}\" alt=\"${esc(f.name)}\" onclick=\"openLb(this.src)\"><div class=\"thumb-cap\" title=\"${esc(f.path)}\">${esc(f.name)} &middot; ${fmtB(f.size)}</div></div>`).join('')+'</div>';\n"
        "  }else{\n"
        "    res.innerHTML='<div class=\"table-wrap\"><table><thead><tr>'+"
        "      [['path','File'],['cat','Category'],['ext','Ext'],['size','Size'],['sector','Sector'],['time','Timestamp'],['status','Status'],['sha256','SHA-256']].map(([k,l])=>`<th data-s=\"${k}\">${l}${sortKey===k?(sortDir>0?' &#9650;':' &#9660;'):''}</th>`).join('')+"
        "      '</tr></thead><tbody>'+slice.map(f=>`<tr><td><a class=\"file-link\" href=\"${encodeURI(f.path)}\" target=\"_blank\">${esc(f.path)}</a></td><td>${esc(f.cat)}</td><td>${esc(f.ext)}</td><td>${fmtB(f.size)}</td><td>${f.sector}</td><td>${esc(f.time||'-')}</td><td><span class=\"tag${f.status==='partial'||f.dup?' tag-warn':''}\">${f.dup?'duplicate':f.status}</span></td><td><span class=\"hash\" title=\"Click to copy full SHA-256\" onclick=\"copyHash(this,'${f.sha256}')\">${f.sha256.slice(0,12)}&hellip;</span></td></tr>`).join('')+'</tbody></table></div>';\n"
        "    res.querySelectorAll('th[data-s]').forEach(th=>th.onclick=()=>{const k=th.dataset.s;if(sortKey===k)sortDir=-sortDir;else{sortKey=k;sortDir=1;}render();});\n"
        "  }\n"
        "  pg.innerHTML=`<span>Showing ${page*PAGE+1}&ndash;${Math.min(list.length,(page+1)*PAGE)} of ${list.length}</span>`+"
        "    `<div><button type=\"button\" ${page<=0?'disabled':''} onclick=\"page--;render()\">Prev</button> <button type=\"button\" ${page+1>=pages?'disabled':''} onclick=\"page++;render()\">Next</button></div>`;\n"
        "}\n"
        "function openLb(src){document.getElementById('lb-img').src=src;document.getElementById('lb').classList.add('open');}\n"
        "document.getElementById('btn-csv').onclick=()=>{\n"
        "  const rows=[['path','category','extension','bytes','offset','sector','timestamp','status','duplicate','sha256'],"
        "    ...MANIFEST.files.map(f=>[f.path,f.cat,f.ext,f.size,f.offset,f.sector,f.time,f.status,f.dup,f.sha256])];\n"
        "  const csv=rows.map(r=>r.map(v=>'\"'+String(v).replace(/\"/g,'\"\"')+'\"').join(',')).join('\\n');\n"
        "  const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));a.download='recovery_manifest.csv';a.click();\n"
        "};\n"
        "drawChips();render();\n"
        "</script>\n</body>\n</html>\n", fp);

  fclose(fp);
  return 0;
}

int ph_report_finalize(ph_report_ctx_t *ctx,
                       const struct ph_param *params,
                       const struct ph_options *options,
                       time_t end_time)
{
  int rc = 0;
  if(ctx == NULL)
    return 0;
  if(ph_write_sha256sums(ctx) != 0)
    rc = -1;
  if(ph_write_manifest_json(ctx, params, options, end_time) != 0)
    rc = -1;
  if(ph_write_html_report(ctx, params, options, end_time) != 0)
    rc = -1;
  return rc;
}

const char *ph_report_html_path(const ph_report_ctx_t *ctx)
{
  return (ctx != NULL ? ctx->html_path : NULL);
}

const char *ph_report_manifest_path(const ph_report_ctx_t *ctx)
{
  return (ctx != NULL ? ctx->manifest_path : NULL);
}

const char *ph_report_sha256_path(const ph_report_ctx_t *ctx)
{
  return (ctx != NULL ? ctx->sha256_path : NULL);
}

uint64_t ph_report_total_bytes(const ph_report_ctx_t *ctx)
{
  return (ctx != NULL ? ctx->total_bytes : 0ULL);
}

unsigned int ph_report_unique_count(const ph_report_ctx_t *ctx)
{
  return (ctx != NULL ? ctx->unique_count : 0u);
}

unsigned int ph_report_duplicate_count(const ph_report_ctx_t *ctx)
{
  return (ctx != NULL ? ctx->duplicate_count : 0u);
}

unsigned int ph_report_removed_count(const ph_report_ctx_t *ctx)
{
  return (ctx != NULL ? ctx->removed_count : 0u);
}

uint64_t ph_report_bytes_saved(const ph_report_ctx_t *ctx)
{
  return (ctx != NULL ? ctx->bytes_saved : 0ULL);
}

void ph_report_destroy(ph_report_ctx_t *ctx)
{
  size_t i;
  if(ctx == NULL)
    return;
  for(i = 0; i < ctx->count; i++)
  {
    free(ctx->entries[i].rel_path);
    free(ctx->entries[i].name);
    free(ctx->entries[i].duplicate_of);
  }
  free(ctx->entries);
  free(ctx->ht);
  free(ctx->io_buf);
  free(ctx);
}
