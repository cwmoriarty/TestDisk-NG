/*

    File: phreport.c

    Forensic recovery reporting, FIPS 180-4 SHA-256 verification (with ARMv8
    Crypto acceleration when available), EXIF & image dimension extraction,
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
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif
#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif
#ifdef __MINGW32__
#include <direct.h>
#endif
#if (defined(__ARM_FEATURE_SHA2) || defined(__ARM_FEATURE_CRYPTO)) && defined(__aarch64__) && !defined(__AARCH64EB__) && !defined(DISABLED_FOR_FRAMAC)
#include <arm_neon.h>
#define PH_USE_ARM64_SHA256 1
#elif defined(__APPLE__) && !defined(DISABLED_FOR_FRAMAC)
#include <CommonCrypto/CommonDigest.h>
#define PH_USE_COMMONCRYPTO_SHA256 1
#endif
#include "types.h"
#include "common.h"
#include "filegen.h"
#include "photorec.h"
#include "json_out.h"
#include "log.h"
#include "setdate.h"
#include "phreport.h"

/* =========================================================================
 * Self-contained FIPS 180-4 SHA-256 (ARMv8 Crypto / Apple CommonCrypto / C)
 * ========================================================================= */
#ifdef PH_USE_COMMONCRYPTO_SHA256
typedef struct {
  CC_SHA256_CTX cc;
} ph_sha256_t;

static void ph_sha256_init(ph_sha256_t *ctx)
{
  CC_SHA256_Init(&ctx->cc);
}

static void ph_sha256_update(ph_sha256_t *ctx, const uint8_t *data, size_t len)
{
  size_t off = 0;
  if(len == 0 || data == NULL)
    return;
  while(off < len)
  {
    const size_t rem = len - off;
    const CC_LONG chunk = (rem > 0x40000000u) ? 0x40000000u : (CC_LONG)rem;
    CC_SHA256_Update(&ctx->cc, data + off, chunk);
    off += (size_t)chunk;
  }
}

static void ph_sha256_final(ph_sha256_t *ctx, uint8_t hash[32])
{
  CC_SHA256_Final(hash, &ctx->cc);
}
#else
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

#ifdef PH_USE_ARM64_SHA256
#define PH_SHA256_ROUND4(m0, m1, m2, m3, idx, update_msg) \
  do { \
    const uint32x4_t wk = vaddq_u32((m0), vld1q_u32(&ph_sha256_k[(idx)])); \
    const uint32x4_t tmp = abcd; \
    abcd = vsha256hq_u32(abcd, efgh, wk); \
    efgh = vsha256h2q_u32(efgh, tmp, wk); \
    if(update_msg) \
      (m0) = vsha256su1q_u32(vsha256su0q_u32((m0), (m1)), (m2), (m3)); \
  } while(0)

static void ph_sha256_transform_blocks(ph_sha256_t *ctx, const uint8_t *blocks, size_t nblocks)
{
  uint32x4_t abcd = vld1q_u32(&ctx->state[0]);
  uint32x4_t efgh = vld1q_u32(&ctx->state[4]);
  size_t b;

  for(b = 0; b < nblocks; b++)
  {
    const uint8_t *block = blocks + b * 64u;
    const uint32x4_t abcd_save = abcd;
    const uint32x4_t efgh_save = efgh;

    uint32x4_t m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block + 0)));
    uint32x4_t m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block + 16)));
    uint32x4_t m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block + 32)));
    uint32x4_t m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block + 48)));

    PH_SHA256_ROUND4(m0, m1, m2, m3,  0, 1);
    PH_SHA256_ROUND4(m1, m2, m3, m0,  4, 1);
    PH_SHA256_ROUND4(m2, m3, m0, m1,  8, 1);
    PH_SHA256_ROUND4(m3, m0, m1, m2, 12, 1);
    PH_SHA256_ROUND4(m0, m1, m2, m3, 16, 1);
    PH_SHA256_ROUND4(m1, m2, m3, m0, 20, 1);
    PH_SHA256_ROUND4(m2, m3, m0, m1, 24, 1);
    PH_SHA256_ROUND4(m3, m0, m1, m2, 28, 1);
    PH_SHA256_ROUND4(m0, m1, m2, m3, 32, 1);
    PH_SHA256_ROUND4(m1, m2, m3, m0, 36, 1);
    PH_SHA256_ROUND4(m2, m3, m0, m1, 40, 1);
    PH_SHA256_ROUND4(m3, m0, m1, m2, 44, 1);
    PH_SHA256_ROUND4(m0, m1, m2, m3, 48, 0);
    PH_SHA256_ROUND4(m1, m2, m3, m0, 52, 0);
    PH_SHA256_ROUND4(m2, m3, m0, m1, 56, 0);
    PH_SHA256_ROUND4(m3, m0, m1, m2, 60, 0);

    abcd = vaddq_u32(abcd, abcd_save);
    efgh = vaddq_u32(efgh, efgh_save);
  }
  vst1q_u32(&ctx->state[0], abcd);
  vst1q_u32(&ctx->state[4], efgh);
}

static void ph_sha256_transform(ph_sha256_t *ctx, const uint8_t block[64])
{
  ph_sha256_transform_blocks(ctx, block, 1u);
}
#undef PH_SHA256_ROUND4
#else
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
#endif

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
  if(len == 0 || data == NULL)
    return;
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
#ifdef PH_USE_ARM64_SHA256
  if(off + 64u <= len)
  {
    const size_t nblocks = (len - off) / 64u;
    ph_sha256_transform_blocks(ctx, data + off, nblocks);
    ctx->bitlen += (uint64_t)nblocks * 512ULL;
    off += nblocks * 64u;
  }
#else
  while(off + 64u <= len)
  {
    ph_sha256_transform(ctx, data + off);
    ctx->bitlen += 512u;
    off += 64u;
  }
#endif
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
#endif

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
 * Zero-extra-I/O Rich Media Metadata Extraction (EXIF Camera, Date, WxH)
 * ========================================================================= */
typedef struct {
  char camera[64];
  char captured[32];
  uint32_t width;
  uint32_t height;
} ph_media_meta_t;

static void ph_trim_ascii(const unsigned char *src, size_t max_len, char *dst, size_t dst_sz)
{
  size_t s = 0, e = 0, out_i = 0;
  if(dst_sz == 0)
    return;
  dst[0] = '\0';
  while(e < max_len && src[e] != '\0')
    e++;
  while(s < e && (src[s] == ' ' || src[s] == '\t' || src[s] == '\r' || src[s] == '\n'))
    s++;
  while(e > s && (src[e - 1] == ' ' || src[e - 1] == '\t' || src[e - 1] == '\r' || src[e - 1] == '\n'))
    e--;
  while(s < e && out_i + 1u < dst_sz)
  {
    const unsigned char c = src[s++];
    if(c >= 0x20u && c <= 0x7Eu)
      dst[out_i++] = (char)c;
  }
  dst[out_i] = '\0';
}

static inline uint16_t ph_tiff_u16(const unsigned char *p, int le)
{
  return le ? td_read_le16(p) : td_read_be16(p);
}

static inline uint32_t ph_tiff_u32(const unsigned char *p, int le)
{
  return le ? td_read_le32(p) : td_read_be32(p);
}

static int ph_parse_digits(const char *s, int n)
{
  int v = 0, i;
  for(i = 0; i < n; i++)
  {
    if(!isdigit((unsigned char)s[i]))
      return -1;
    v = v * 10 + (s[i] - '0');
  }
  return v;
}

static int ph_normalize_exif_date(const char *raw, char out[32])
{
  /* Expected EXIF format: "YYYY:MM:DD HH:MM:SS" (or '-' separators) */
  int y, mo, d, hh, mi, ss;
  if(strlen(raw) < 19u)
    return 0;
  if((raw[4] != ':' && raw[4] != '-') || (raw[7] != ':' && raw[7] != '-') ||
     (raw[10] != ' ' && raw[10] != 'T') || raw[13] != ':' || raw[16] != ':')
    return 0;
  y  = ph_parse_digits(raw, 4);
  mo = ph_parse_digits(raw + 5, 2);
  d  = ph_parse_digits(raw + 8, 2);
  hh = ph_parse_digits(raw + 11, 2);
  mi = ph_parse_digits(raw + 14, 2);
  ss = ph_parse_digits(raw + 17, 2);
  if(y < 1970 || y > 2099 || mo < 1 || mo > 12 || d < 1 || d > 31 ||
     hh < 0 || hh > 23 || mi < 0 || mi > 59 || ss < 0 || ss > 59)
    return 0;
  snprintf(out, 32u, "%04d-%02d-%02d %02d:%02d:%02d", y, mo, d, hh, mi, ss);
  return 1;
}

static void ph_parse_tiff_ifd(const unsigned char *base, size_t len, uint32_t ifd_off,
                              int le, int depth, int chain,
                              char make_out[32], char model_out[48],
                              char date_out[32], int *date_prio,
                              uint32_t *w_out, uint32_t *h_out)
{
  uint16_t count;
  uint16_t i;
  uint32_t cur_w = 0, cur_h = 0;
  uint32_t exif_w = 0, exif_h = 0;
  if(base == NULL || depth > 3 || chain > 6 || ifd_off < 8u || (size_t)ifd_off + 2u > len)
    return;
  count = ph_tiff_u16(base + ifd_off, le);
  if(count > 256u)
    count = 256u;
  for(i = 0; i < count; i++)
  {
    const size_t eoff = (size_t)ifd_off + 2u + (size_t)i * 12u;
    uint16_t tag, type;
    uint32_t cnt, val_off;
    if(eoff + 12u > len)
      break;
    tag = ph_tiff_u16(base + eoff, le);
    type = ph_tiff_u16(base + eoff + 2u, le);
    cnt = ph_tiff_u32(base + eoff + 4u, le);
    val_off = ph_tiff_u32(base + eoff + 8u, le);

    if((tag == 0x0100u || tag == 0x0101u || tag == 0xA002u || tag == 0xA003u) && cnt == 1u)
    {
      uint32_t v = 0;
      if(type == 3u)
        v = ph_tiff_u16(base + eoff + 8u, le);
      else if(type == 4u)
        v = val_off;
      if(v > 0 && v < 100000u)
      {
        if(tag == 0x0100u) cur_w = v;
        else if(tag == 0x0101u) cur_h = v;
        else if(tag == 0xA002u) exif_w = v;
        else if(tag == 0xA003u) exif_h = v;
      }
    }
    else if(type == 2u && cnt > 0 && cnt <= 128u &&
            (tag == 0x010Fu || tag == 0x0110u || tag == 0x0132u || tag == 0x9003u || tag == 0x9004u))
    {
      const unsigned char *str_ptr = NULL;
      size_t str_max = 0;
      if(cnt <= 4u)
      {
        str_ptr = base + eoff + 8u;
        str_max = cnt;
      }
      else if((size_t)val_off < len)
      {
        str_ptr = base + val_off;
        str_max = ((size_t)cnt < len - (size_t)val_off) ? (size_t)cnt : (len - (size_t)val_off);
      }
      if(str_ptr != NULL && str_max > 0)
      {
        if(tag == 0x010Fu && make_out[0] == '\0')
          ph_trim_ascii(str_ptr, str_max, make_out, 32u);
        else if(tag == 0x0110u && model_out[0] == '\0')
          ph_trim_ascii(str_ptr, str_max, model_out, 48u);
        else if(tag == 0x9003u || tag == 0x9004u || tag == 0x0132u)
        {
          const int prio = (tag == 0x9003u) ? 3 : ((tag == 0x9004u) ? 2 : 1);
          if(prio > *date_prio)
          {
            char raw[32];
            char norm[32];
            ph_trim_ascii(str_ptr, str_max, raw, sizeof(raw));
            if(ph_normalize_exif_date(raw, norm))
            {
              snprintf(date_out, 32u, "%s", norm);
              *date_prio = prio;
            }
          }
        }
      }
    }
    else if(tag == 0x8769u && (type == 4u || type == 13u) && cnt == 1u &&
            val_off >= 8u && (size_t)val_off < len && val_off != ifd_off)
    {
      ph_parse_tiff_ifd(base, len, val_off, le, depth + 1, 0,
                        make_out, model_out, date_out, date_prio, w_out, h_out);
    }
    else if(tag == 0x014Au && (type == 4u || type == 13u) && cnt >= 1u)
    {
      if(cnt == 1u)
      {
        if(val_off >= 8u && (size_t)val_off < len && val_off != ifd_off)
          ph_parse_tiff_ifd(base, len, val_off, le, depth + 1, 0,
                            make_out, model_out, date_out, date_prio, w_out, h_out);
      }
      else
      {
        const uint32_t sub_n = (cnt < 8u ? cnt : 8u);
        uint32_t si;
        for(si = 0; si < sub_n; si++)
        {
          const size_t ptr_off = (size_t)val_off + (size_t)si * 4u;
          if(ptr_off + 4u > len)
            break;
          {
            const uint32_t sub_off = ph_tiff_u32(base + ptr_off, le);
            if(sub_off >= 8u && (size_t)sub_off < len && sub_off != ifd_off)
              ph_parse_tiff_ifd(base, len, sub_off, le, depth + 1, 0,
                                make_out, model_out, date_out, date_prio, w_out, h_out);
          }
        }
      }
    }
  }
  /* Prefer largest full-resolution image dimensions across IFD0, SubIFDs, and ExifIFD */
  if(cur_w > 0 && cur_h > 0 && (uint64_t)cur_w * (uint64_t)cur_h > (uint64_t)(*w_out) * (uint64_t)(*h_out))
  {
    *w_out = cur_w;
    *h_out = cur_h;
  }
  if(exif_w > 0 && exif_h > 0 && (uint64_t)exif_w * (uint64_t)exif_h > (uint64_t)(*w_out) * (uint64_t)(*h_out))
  {
    *w_out = exif_w;
    *h_out = exif_h;
  }
  /* Walk chained top-level IFDs (e.g. CR2 IFD3 full-res RAW, multi-page TIFF) */
  if(depth == 0)
  {
    const size_t next_ptr = (size_t)ifd_off + 2u + (size_t)count * 12u;
    if(next_ptr + 4u <= len)
    {
      const uint32_t next_ifd = ph_tiff_u32(base + next_ptr, le);
      if(next_ifd >= 8u && (size_t)next_ifd < len && next_ifd != ifd_off)
        ph_parse_tiff_ifd(base, len, next_ifd, le, 0, chain + 1,
                          make_out, model_out, date_out, date_prio, w_out, h_out);
    }
  }
}

static void ph_set_camera_make_model(ph_media_meta_t *meta, const char *make, const char *model)
{
  if(meta->camera[0] != '\0')
    return;
  if(make != NULL && make[0] != '\0' && model != NULL && model[0] != '\0')
  {
    const size_t mlen = strlen(make);
    size_t fw_len = 0;
    int model_has_make = 1;
    size_t k;
    for(k = 0; k < mlen; k++)
    {
      if(tolower((unsigned char)make[k]) != tolower((unsigned char)model[k]))
      {
        model_has_make = 0;
        break;
      }
    }
    /* Also catch "NIKON CORPORATION" + "NIKON Z 8" or "Canon Inc." + "Canon EOS R5" */
    if(!model_has_make)
    {
      while(fw_len < mlen && make[fw_len] != ' ' && make[fw_len] != ',' && make[fw_len] != '.')
        fw_len++;
      if(fw_len >= 3u && strlen(model) >= fw_len)
      {
        int fw_match = 1;
        for(k = 0; k < fw_len; k++)
        {
          if(tolower((unsigned char)make[k]) != tolower((unsigned char)model[k]))
          {
            fw_match = 0;
            break;
          }
        }
        if(fw_match && (model[fw_len] == '\0' || model[fw_len] == ' ' || model[fw_len] == '-' || model[fw_len] == '_'))
          model_has_make = 1;
      }
    }
    if(model_has_make)
      snprintf(meta->camera, sizeof(meta->camera), "%s", model);
    else
      snprintf(meta->camera, sizeof(meta->camera), "%s %s", make, model);
  }
  else if(model != NULL && model[0] != '\0')
    snprintf(meta->camera, sizeof(meta->camera), "%s", model);
  else if(make != NULL && make[0] != '\0')
    snprintf(meta->camera, sizeof(meta->camera), "%s", make);
}

static void ph_parse_tiff_blob(const unsigned char *buf, size_t len, ph_media_meta_t *meta)
{
  int le;
  uint16_t magic;
  uint32_t ifd0;
  char make[32] = "";
  char model[48] = "";
  char date[32] = "";
  int date_prio = 0;
  uint32_t w = 0, h = 0;

  if(buf == NULL || len < 16u)
    return;
  if(buf[0] == 'I' && buf[1] == 'I')
    le = 1;
  else if(buf[0] == 'M' && buf[1] == 'M')
    le = 0;
  else
    return;
  magic = ph_tiff_u16(buf + 2u, le);
  if(magic != 42u && magic != 0x0055u && magic != 0x4F52u && magic != 0x5352u) /* TIFF, RW2, ORF */
    return;
  ifd0 = ph_tiff_u32(buf + 4u, le);
  ph_parse_tiff_ifd(buf, len, ifd0, le, 0, 0, make, model, date, &date_prio, &w, &h);

  ph_set_camera_make_model(meta, make, model);
  if(date[0] != '\0' && meta->captured[0] == '\0')
    snprintf(meta->captured, sizeof(meta->captured), "%s", date);
  if(w > 0 && h > 0 && (uint64_t)w * (uint64_t)h > (uint64_t)meta->width * (uint64_t)meta->height)
  {
    meta->width = w;
    meta->height = h;
  }
}

typedef struct {
  int found;
  uint64_t off;
  uint64_t len;
} ph_heic_exif_loc_t;

static uint64_t ph_read_be_n(const unsigned char *p, unsigned int nbytes)
{
  uint64_t v = 0;
  unsigned int i;
  for(i = 0; i < nbytes && i < 8u; i++)
    v = (v << 8) | p[i];
  return v;
}

static void ph_parse_heic_exif_item(const unsigned char *buf, size_t len, ph_media_meta_t *meta)
{
  uint32_t tiff_off;
  if(buf == NULL || len < 16u)
    return;
  tiff_off = td_read_be32(buf);
  if((uint64_t)tiff_off + 16ULL <= (uint64_t)(len - 4u))
  {
    const unsigned char *eb = buf + 4u + tiff_off;
    size_t el = len - 4u - tiff_off;
    if(el >= 6u && memcmp(eb, "Exif\0\0", 6u) == 0)
    {
      eb += 6u;
      el -= 6u;
    }
    ph_parse_tiff_blob(eb, el, meta);
    return;
  }
  if(len >= 22u && memcmp(buf, "Exif\0\0", 6u) == 0)
    ph_parse_tiff_blob(buf + 6u, len - 6u, meta);
  else
    ph_parse_tiff_blob(buf, len, meta);
}

static void ph_parse_qt_meta_keys_ilst(const unsigned char *buf, size_t start, size_t end,
                                       ph_media_meta_t *meta)
{
  size_t pos = start;
  unsigned int iter = 0;
  uint32_t key_make = 0, key_model = 0, key_date = 0;
  size_t ilst_start = 0, ilst_end = 0;
  char make[32] = "";
  char model[48] = "";

  while(pos + 8u <= end && iter++ < 64u)
  {
    uint64_t bsize = td_read_be32(buf + pos);
    const unsigned char *btype = buf + pos + 4u;
    size_t hdr = 8u;
    size_t b_end;
    if(bsize == 1u)
    {
      if(pos + 16u > end) break;
      bsize = td_read_be64(buf + pos + 8u);
      hdr = 16u;
    }
    else if(bsize == 0u)
      bsize = (uint64_t)(end - pos);
    if(bsize < hdr || bsize > (uint64_t)(end - pos))
      break;
    b_end = pos + (size_t)bsize;

    if(memcmp(btype, "keys", 4u) == 0 && b_end - (pos + hdr) >= 8u)
    {
      const uint32_t count = td_read_be32(buf + pos + hdr + 4u);
      size_t kp = pos + hdr + 8u;
      uint32_t ki;
      for(ki = 1u; ki <= count && ki <= 128u && kp + 8u <= b_end; ki++)
      {
        const uint32_t ksize = td_read_be32(buf + kp);
        if(ksize < 8u || (uint64_t)ksize > (uint64_t)(b_end - kp))
          break;
        {
          const unsigned char *kval = buf + kp + 8u;
          const size_t klen = (size_t)ksize - 8u;
          if(klen == sizeof("com.apple.quicktime.make") - 1u &&
             memcmp(kval, "com.apple.quicktime.make", sizeof("com.apple.quicktime.make") - 1u) == 0)
            key_make = ki;
          else if(klen == sizeof("com.apple.quicktime.model") - 1u &&
                  memcmp(kval, "com.apple.quicktime.model", sizeof("com.apple.quicktime.model") - 1u) == 0)
            key_model = ki;
          else if(klen == sizeof("com.apple.quicktime.creationdate") - 1u &&
                  memcmp(kval, "com.apple.quicktime.creationdate", sizeof("com.apple.quicktime.creationdate") - 1u) == 0)
            key_date = ki;
        }
        kp += ksize;
      }
    }
    else if(memcmp(btype, "ilst", 4u) == 0)
    {
      ilst_start = pos + hdr;
      ilst_end = b_end;
    }
    pos = b_end;
  }

  if(ilst_start >= ilst_end || (key_make == 0 && key_model == 0 && key_date == 0))
    return;

  pos = ilst_start;
  iter = 0;
  while(pos + 8u <= ilst_end && iter++ < 128u)
  {
    const uint32_t isize = td_read_be32(buf + pos);
    const uint32_t kidx = td_read_be32(buf + pos + 4u);
    if(isize < 16u || (uint64_t)isize > (uint64_t)(ilst_end - pos))
      break;
    if(kidx == key_make || kidx == key_model || kidx == key_date)
    {
      const size_t dp = pos + 8u;
      const uint32_t dsize = td_read_be32(buf + dp);
      if(dsize > 16u && dp + dsize <= pos + isize && memcmp(buf + dp + 4u, "data", 4u) == 0)
      {
        const unsigned char *val = buf + dp + 16u;
        const size_t vlen = (size_t)dsize - 16u;
        if(kidx == key_make && make[0] == '\0')
          ph_trim_ascii(val, vlen, make, sizeof(make));
        else if(kidx == key_model && model[0] == '\0')
          ph_trim_ascii(val, vlen, model, sizeof(model));
        else if(kidx == key_date && meta->captured[0] == '\0')
        {
          char raw[32], norm[32];
          ph_trim_ascii(val, vlen, raw, sizeof(raw));
          if(ph_normalize_exif_date(raw, norm))
            snprintf(meta->captured, sizeof(meta->captured), "%s", norm);
        }
      }
    }
    pos += isize;
  }
  ph_set_camera_make_model(meta, make, model);
}

static void ph_parse_heic_meta_exif(const unsigned char *root_buf, size_t root_len,
                                    size_t start, size_t end,
                                    ph_media_meta_t *meta, ph_heic_exif_loc_t *exif_loc)
{
  size_t pos = start;
  unsigned int iter = 0;
  uint32_t exif_id = 0;
  int have_exif_id = 0;
  size_t iloc_start = 0, iloc_end = 0;

  while(pos + 8u <= end && iter++ < 64u)
  {
    uint64_t bsize = td_read_be32(root_buf + pos);
    const unsigned char *btype = root_buf + pos + 4u;
    size_t hdr = 8u;
    size_t b_end;
    if(bsize == 1u)
    {
      if(pos + 16u > end) break;
      bsize = td_read_be64(root_buf + pos + 8u);
      hdr = 16u;
    }
    else if(bsize == 0u)
      bsize = (uint64_t)(end - pos);
    if(bsize < hdr || bsize > (uint64_t)(end - pos))
      break;
    b_end = pos + (size_t)bsize;

    if(memcmp(btype, "iinf", 4u) == 0 && b_end - (pos + hdr) >= 6u)
    {
      const unsigned int ver = root_buf[pos + hdr];
      const size_t cnt_off = pos + hdr + 4u;
      uint32_t icnt = 0;
      size_t ip;
      uint32_t ii;
      if(ver == 0u && cnt_off + 2u <= b_end)
      {
        icnt = td_read_be16(root_buf + cnt_off);
        ip = cnt_off + 2u;
      }
      else if(ver >= 1u && cnt_off + 4u <= b_end)
      {
        icnt = td_read_be32(root_buf + cnt_off);
        ip = cnt_off + 4u;
      }
      else
        ip = b_end;

      for(ii = 0; ii < icnt && ii < 256u && ip + 8u <= b_end; ii++)
      {
        const uint32_t esize = td_read_be32(root_buf + ip);
        if(esize < 12u || (uint64_t)esize > (uint64_t)(b_end - ip))
          break;
        if(memcmp(root_buf + ip + 4u, "infe", 4u) == 0)
        {
          const unsigned int ever = root_buf[ip + 8u];
          if(ever == 2u && esize >= 20u && memcmp(root_buf + ip + 16u, "Exif", 4u) == 0)
          {
            exif_id = td_read_be16(root_buf + ip + 12u);
            have_exif_id = 1;
            break;
          }
          if(ever == 3u && esize >= 22u && memcmp(root_buf + ip + 18u, "Exif", 4u) == 0)
          {
            exif_id = td_read_be32(root_buf + ip + 12u);
            have_exif_id = 1;
            break;
          }
        }
        ip += esize;
      }
    }
    else if(memcmp(btype, "iloc", 4u) == 0 && b_end - (pos + hdr) >= 8u)
    {
      iloc_start = pos + hdr;
      iloc_end = b_end;
    }
    pos = b_end;
  }

  if(!have_exif_id || iloc_start >= iloc_end)
    return;

  {
    const unsigned int ver = root_buf[iloc_start];
    const unsigned int off_sz = (root_buf[iloc_start + 4u] >> 4) & 0x0Fu;
    const unsigned int len_sz = root_buf[iloc_start + 4u] & 0x0Fu;
    const unsigned int base_sz = (root_buf[iloc_start + 5u] >> 4) & 0x0Fu;
    const unsigned int idx_sz = (ver == 1u || ver == 2u) ? (root_buf[iloc_start + 5u] & 0x0Fu) : 0u;
    size_t lp = iloc_start + 6u;
    uint32_t icnt = 0;
    uint32_t ii;

    if(off_sz > 8u || len_sz > 8u || base_sz > 8u || idx_sz > 8u)
      return;
    if(ver < 2u)
    {
      if(lp + 2u > iloc_end) return;
      icnt = td_read_be16(root_buf + lp);
      lp += 2u;
    }
    else if(ver == 2u)
    {
      if(lp + 4u > iloc_end) return;
      icnt = td_read_be32(root_buf + lp);
      lp += 4u;
    }
    else
      return;

    for(ii = 0; ii < icnt && ii < 256u; ii++)
    {
      uint32_t item_id;
      unsigned int cmeth = 0;
      uint64_t base_off = 0;
      uint16_t ext_cnt;
      uint16_t ei;
      if(ver < 2u)
      {
        if(lp + 2u > iloc_end) break;
        item_id = td_read_be16(root_buf + lp);
        lp += 2u;
      }
      else
      {
        if(lp + 4u > iloc_end) break;
        item_id = td_read_be32(root_buf + lp);
        lp += 4u;
      }
      if(ver == 1u || ver == 2u)
      {
        if(lp + 2u > iloc_end) break;
        cmeth = td_read_be16(root_buf + lp) & 0x0Fu;
        lp += 2u;
      }
      if(lp + 2u + base_sz + 2u > iloc_end) break;
      lp += 2u; /* data_reference_index */
      if(base_sz > 0u)
      {
        base_off = ph_read_be_n(root_buf + lp, base_sz);
        lp += base_sz;
      }
      ext_cnt = td_read_be16(root_buf + lp);
      lp += 2u;
      for(ei = 0; ei < ext_cnt && ei < 16u; ei++)
      {
        uint64_t eoff = 0, elen = 0;
        if(lp + idx_sz + off_sz + len_sz > iloc_end)
          return;
        lp += idx_sz;
        if(off_sz > 0u)
        {
          eoff = ph_read_be_n(root_buf + lp, off_sz);
          lp += off_sz;
        }
        if(len_sz > 0u)
        {
          elen = ph_read_be_n(root_buf + lp, len_sz);
          lp += len_sz;
        }
        if(item_id == exif_id && cmeth == 0u && ei == 0u && elen >= 16ULL && elen <= 262144ULL)
        {
          const uint64_t abs_off = base_off + eoff;
          if(abs_off >= base_off)
          {
            if(abs_off < (uint64_t)root_len && elen <= (uint64_t)root_len - abs_off)
              ph_parse_heic_exif_item(root_buf + abs_off, (size_t)elen, meta);
            else if(exif_loc != NULL)
            {
              exif_loc->found = 1;
              exif_loc->off = abs_off;
              exif_loc->len = elen;
            }
          }
          return;
        }
      }
    }
  }
}

static void ph_extract_isobmff_boxes(const unsigned char *buf, size_t root_len,
                                     size_t start, size_t end,
                                     int depth, ph_media_meta_t *meta,
                                     ph_heic_exif_loc_t *exif_loc)
{
  static const unsigned char canon_uuid[16] = {
    0x85, 0xc0, 0xb6, 0x87, 0x82, 0x0f, 0x11, 0xe0,
    0x81, 0x11, 0xf4, 0xce, 0x46, 0x2b, 0x6a, 0x48
  };
  size_t pos = start;
  unsigned int iter = 0;
  if(depth > 5)
    return;
  while(pos + 8u <= end && iter++ < 128u)
  {
    uint64_t bsize = td_read_be32(buf + pos);
    const unsigned char *btype = buf + pos + 4u;
    size_t hdr = 8u;
    size_t b_end;
    if(bsize == 1u)
    {
      if(pos + 16u > end)
        break;
      bsize = td_read_be64(buf + pos + 8u);
      hdr = 16u;
    }
    else if(bsize == 0u)
    {
      bsize = (uint64_t)(end - pos);
    }
    if(bsize < hdr || bsize > (uint64_t)(end - pos))
      break;
    b_end = pos + (size_t)bsize;

    if(memcmp(btype, "moov", 4u) == 0 || memcmp(btype, "trak", 4u) == 0 ||
       memcmp(btype, "udta", 4u) == 0 ||
       memcmp(btype, "iprp", 4u) == 0 || memcmp(btype, "ipco", 4u) == 0)
    {
      ph_extract_isobmff_boxes(buf, root_len, pos + hdr, b_end, depth + 1, meta, exif_loc);
    }
    else if(memcmp(btype, "meta", 4u) == 0 && b_end - (pos + hdr) >= 12u)
    {
      /* ISO BMFF meta has 4-byte version+flags; QuickTime meta inside moov may omit them */
      size_t mstart = pos + hdr + 4u;
      if(b_end - (pos + hdr) >= 12u)
      {
        const unsigned char *t0 = buf + pos + hdr + 4u;
        if(memcmp(t0, "hdlr", 4u) == 0 || memcmp(t0, "keys", 4u) == 0 || memcmp(t0, "ilst", 4u) == 0)
          mstart = pos + hdr;
      }
      ph_parse_qt_meta_keys_ilst(buf, mstart, b_end, meta);
      ph_parse_heic_meta_exif(buf, root_len, mstart, b_end, meta, exif_loc);
      ph_extract_isobmff_boxes(buf, root_len, mstart, b_end, depth + 1, meta, exif_loc);
    }
    else if(memcmp(btype, "uuid", 4u) == 0 && b_end - (pos + hdr) >= 24u &&
            memcmp(buf + pos + hdr, canon_uuid, 16u) == 0)
    {
      /* Canon CR3 metadata container (CMT1 = IFD0, CMT2 = ExifIFD) */
      size_t cp = pos + hdr + 16u;
      unsigned int citer = 0;
      while(cp + 8u <= b_end && citer++ < 32u)
      {
        const uint32_t csize = td_read_be32(buf + cp);
        if(csize < 8u || (uint64_t)csize > (uint64_t)(b_end - cp))
          break;
        if((memcmp(buf + cp + 4u, "CMT1", 4u) == 0 || memcmp(buf + cp + 4u, "CMT2", 4u) == 0) && csize >= 24u)
          ph_parse_tiff_blob(buf + cp + 8u, (size_t)csize - 8u, meta);
        cp += csize;
      }
    }
    else if(btype[0] == 0xA9u && b_end - (pos + hdr) >= 6u &&
            (memcmp(btype + 1u, "mak", 3u) == 0 || memcmp(btype + 1u, "mod", 3u) == 0 ||
             memcmp(btype + 1u, "day", 3u) == 0))
    {
      const unsigned char *vp = NULL;
      size_t vlen = 0;
      if(b_end - (pos + hdr) >= 16u && memcmp(buf + pos + hdr + 4u, "data", 4u) == 0)
      {
        const uint32_t dsz = td_read_be32(buf + pos + hdr);
        if(dsz > 16u && pos + hdr + dsz <= b_end)
        {
          vp = buf + pos + hdr + 16u;
          vlen = (size_t)dsz - 16u;
        }
      }
      else
      {
        const uint16_t slen = td_read_be16(buf + pos + hdr);
        if(slen > 0u && pos + hdr + 4u + slen <= b_end)
        {
          vp = buf + pos + hdr + 4u;
          vlen = slen;
        }
      }
      if(vp != NULL && vlen > 0u)
      {
        if(memcmp(btype + 1u, "day", 3u) == 0 && meta->captured[0] == '\0')
        {
          char raw[32], norm[32];
          ph_trim_ascii(vp, vlen, raw, sizeof(raw));
          if(ph_normalize_exif_date(raw, norm))
            snprintf(meta->captured, sizeof(meta->captured), "%s", norm);
        }
        else if(memcmp(btype + 1u, "mod", 3u) == 0)
        {
          char mod[48];
          ph_trim_ascii(vp, vlen, mod, sizeof(mod));
          ph_set_camera_make_model(meta, NULL, mod);
        }
        else if(memcmp(btype + 1u, "mak", 3u) == 0)
        {
          char mak[32];
          ph_trim_ascii(vp, vlen, mak, sizeof(mak));
          ph_set_camera_make_model(meta, mak, NULL);
        }
      }
    }
    else if(memcmp(btype, "ispe", 4u) == 0 && b_end - (pos + hdr) >= 12u)
    {
      const uint32_t w = td_read_be32(buf + pos + hdr + 4u);
      const uint32_t h = td_read_be32(buf + pos + hdr + 8u);
      if(w > 0 && w < 100000u && h > 0 && h < 100000u &&
         (uint64_t)w * (uint64_t)h > (uint64_t)meta->width * (uint64_t)meta->height)
      {
        meta->width = w;
        meta->height = h;
      }
    }
    else if(memcmp(btype, "tkhd", 4u) == 0 && b_end - (pos + hdr) >= 84u)
    {
      const unsigned int ver = buf[pos + hdr];
      const size_t dim_off = pos + hdr + ((ver == 1u) ? 88u : 76u);
      if(dim_off + 8u <= b_end)
      {
        const uint32_t w = td_read_be32(buf + dim_off) >> 16;
        const uint32_t h = td_read_be32(buf + dim_off + 4u) >> 16;
        if(w > 0 && w < 100000u && h > 0 && h < 100000u &&
           (uint64_t)w * (uint64_t)h > (uint64_t)meta->width * (uint64_t)meta->height)
        {
          meta->width = w;
          meta->height = h;
        }
      }
    }
    else if(memcmp(btype, "mvhd", 4u) == 0 && meta->captured[0] == '\0' && b_end - (pos + hdr) >= 12u)
    {
      const unsigned int ver = buf[pos + hdr];
      uint64_t ctime_mac = 0;
      if(ver == 0u && b_end - (pos + hdr) >= 12u)
        ctime_mac = td_read_be32(buf + pos + hdr + 4u);
      else if(ver == 1u && b_end - (pos + hdr) >= 20u)
        ctime_mac = td_read_be64(buf + pos + hdr + 4u);
      if(ctime_mac > 2082844800ULL)
      {
        const uint64_t unix_sec = ctime_mac - 2082844800ULL;
        if(unix_sec >= 946684800ULL && unix_sec <= 2524608000ULL)
        {
          const time_t t = (time_t)unix_sec;
          struct tm tm_buf;
          struct tm *tm_p;
#if defined(__MINGW32__) || defined(_WIN32)
          tm_p = gmtime(&t);
          if(tm_p != NULL) { tm_buf = *tm_p; tm_p = &tm_buf; }
#else
          tm_p = gmtime_r(&t, &tm_buf);
#endif
          if(tm_p != NULL)
          {
            snprintf(meta->captured, sizeof(meta->captured), "%04d-%02d-%02d %02d:%02d:%02d",
                     tm_p->tm_year + 1900, tm_p->tm_mon + 1, tm_p->tm_mday,
                     tm_p->tm_hour, tm_p->tm_min, tm_p->tm_sec);
          }
        }
      }
    }
    pos = b_end;
  }
}

static void ph_extract_media_meta_ex(const unsigned char *buf, size_t len,
                                     ph_media_meta_t *meta, ph_heic_exif_loc_t *exif_loc)
{
  memset(meta, 0, sizeof(*meta));
  if(exif_loc != NULL)
    memset(exif_loc, 0, sizeof(*exif_loc));
  if(buf == NULL || len < 12u)
    return;

  /* PNG: 89 50 4E 47 0D 0A 1A 0A + IHDR + optional eXIf/tIME chunks */
  if(len >= 24u && buf[0] == 0x89u && buf[1] == 'P' && buf[2] == 'N' && buf[3] == 'G' &&
     buf[12] == 'I' && buf[13] == 'H' && buf[14] == 'D' && buf[15] == 'R')
  {
    const uint32_t w = td_read_be32(buf + 16u);
    const uint32_t h = td_read_be32(buf + 20u);
    size_t pos = 8u;
    unsigned int chunks = 0;
    if(w > 0 && w < 100000u && h > 0 && h < 100000u)
    {
      meta->width = w;
      meta->height = h;
    }
    while(pos + 12u <= len && chunks++ < 64u)
    {
      const uint32_t clen = td_read_be32(buf + pos);
      const unsigned char *ctype = buf + pos + 4u;
      if((uint64_t)clen > (uint64_t)(len - pos - 12u))
        break;
      if(memcmp(ctype, "eXIf", 4u) == 0 && clen >= 16u)
      {
        const unsigned char *eb = buf + pos + 8u;
        size_t el = clen;
        if(el >= 6u && memcmp(eb, "Exif\0\0", 6u) == 0)
        {
          eb += 6u;
          el -= 6u;
        }
        ph_parse_tiff_blob(eb, el, meta);
      }
      else if(memcmp(ctype, "tIME", 4u) == 0 && clen == 7u && meta->captured[0] == '\0')
      {
        const unsigned int yr = td_read_be16(buf + pos + 8u);
        const unsigned int mo = buf[pos + 10u], dy = buf[pos + 11u];
        const unsigned int hh = buf[pos + 12u], mi = buf[pos + 13u], ss = buf[pos + 14u];
        if(yr >= 1970u && yr <= 2099u && mo >= 1u && mo <= 12u && dy >= 1u && dy <= 31u &&
           hh <= 23u && mi <= 59u && ss <= 59u)
          snprintf(meta->captured, sizeof(meta->captured), "%04u-%02u-%02u %02u:%02u:%02u", yr, mo, dy, hh, mi, ss);
      }
      else if(memcmp(ctype, "IEND", 4u) == 0)
      {
        break;
      }
      pos += 12u + (size_t)clen;
    }
    return;
  }

  /* JPEG: FF D8 -> walk markers for APP1 Exif and SOF0/1/2 dimensions */
  if(buf[0] == 0xFFu && buf[1] == 0xD8u)
  {
    size_t pos = 2u;
    while(pos + 4u <= len)
    {
      unsigned char marker;
      uint16_t seg_len;
      if(buf[pos] != 0xFFu)
        break;
      while(pos < len && buf[pos] == 0xFFu)
        pos++;
      if(pos >= len)
        break;
      marker = buf[pos++];
      if(marker == 0xD9u || marker == 0xDAu) /* EOI or SOS */
        break;
      if(marker == 0x01u || (marker >= 0xD0u && marker <= 0xD7u))
        continue;
      if(pos + 2u > len)
        break;
      seg_len = td_read_be16(buf + pos);
      if(seg_len < 2u || pos + seg_len > len)
        break;
      if(marker == 0xE1u && seg_len > 14u &&
         memcmp(buf + pos + 2u, "Exif\0\0", 6u) == 0 && meta->camera[0] == '\0')
      {
        ph_parse_tiff_blob(buf + pos + 8u, (size_t)seg_len - 8u, meta);
      }
      else if((marker == 0xC0u || marker == 0xC1u || marker == 0xC2u) && seg_len >= 9u)
      {
        const uint32_t h = td_read_be16(buf + pos + 3u);
        const uint32_t w = td_read_be16(buf + pos + 5u);
        if(w > 0 && h > 0)
        {
          meta->width = w;
          meta->height = h;
        }
      }
      pos += seg_len;
    }
    return;
  }

  /* TIFF / RAW (DNG, CR2, NEF, ARW, ORF, PEF, RW2, etc.) */
  if((buf[0] == 'I' && buf[1] == 'I') || (buf[0] == 'M' && buf[1] == 'M'))
  {
    ph_parse_tiff_blob(buf, len, meta);
    return;
  }

  /* Fujifilm RAF ("FUJIFILMCCD-RAW ") */
  if(len >= 92u && memcmp(buf, "FUJIFILMCCD-RAW ", 16u) == 0)
  {
    const uint32_t jpg_off = td_read_be32(buf + 84u);
    const uint32_t jpg_len = td_read_be32(buf + 88u);
    if(jpg_off >= 92u && jpg_len >= 64u && (uint64_t)jpg_off < (uint64_t)len)
    {
      const size_t avail = len - (size_t)jpg_off;
      const size_t take = ((uint64_t)jpg_len < (uint64_t)avail) ? (size_t)jpg_len : avail;
      if(take >= 16u)
        ph_extract_media_meta_ex(buf + jpg_off, take, meta, NULL);
    }
    if(meta->camera[0] == '\0')
    {
      char mod[33];
      ph_trim_ascii(buf + 28u, 32u, mod, sizeof(mod));
      ph_set_camera_make_model(meta, "FUJIFILM", mod);
    }
    return;
  }

  /* ISO BMFF (MP4, MOV, M4V, HEIC, AVIF, CR3) */
  if(len >= 16u && memcmp(buf + 4u, "ftyp", 4u) == 0)
  {
    ph_extract_isobmff_boxes(buf, len, 0u, len, 0, meta, exif_loc);
    return;
  }

  /* GIF87a / GIF89a */
  if(len >= 10u && memcmp(buf, "GIF8", 4u) == 0 && (buf[4] == '7' || buf[4] == '9') && buf[5] == 'a')
  {
    const uint32_t w = td_read_le16(buf + 6u);
    const uint32_t h = td_read_le16(buf + 8u);
    if(w > 0 && h > 0)
    {
      meta->width = w;
      meta->height = h;
    }
    return;
  }

  /* WebP (RIFF....WEBP) + EXIF chunk */
  if(len >= 30u && memcmp(buf, "RIFF", 4u) == 0 && memcmp(buf + 8u, "WEBP", 4u) == 0)
  {
    size_t pos = 12u;
    unsigned int chunks = 0;
    if(memcmp(buf + 12u, "VP8X", 4u) == 0 && len >= 30u)
    {
      meta->width  = 1u + ((uint32_t)buf[24] | ((uint32_t)buf[25] << 8) | ((uint32_t)buf[26] << 16));
      meta->height = 1u + ((uint32_t)buf[27] | ((uint32_t)buf[28] << 8) | ((uint32_t)buf[29] << 16));
    }
    else if(memcmp(buf + 12u, "VP8L", 4u) == 0 && len >= 25u && buf[20] == 0x2Fu)
    {
      const uint32_t bits = td_read_le32(buf + 21u);
      meta->width  = (bits & 0x3FFFu) + 1u;
      meta->height = ((bits >> 14u) & 0x3FFFu) + 1u;
    }
    else if(memcmp(buf + 12u, "VP8 ", 4u) == 0 && len >= 30u &&
            buf[23] == 0x9Du && buf[24] == 0x01u && buf[25] == 0x2Au)
    {
      meta->width  = td_read_le16(buf + 26u) & 0x3FFFu;
      meta->height = td_read_le16(buf + 28u) & 0x3FFFu;
    }
    while(pos + 8u <= len && chunks++ < 64u)
    {
      const uint32_t clen = td_read_le32(buf + pos + 4u);
      const size_t step = (size_t)clen + (size_t)(clen & 1u);
      if((uint64_t)clen > (uint64_t)(len - pos - 8u))
        break;
      if(memcmp(buf + pos, "EXIF", 4u) == 0 && clen >= 16u)
      {
        const unsigned char *eb = buf + pos + 8u;
        size_t el = clen;
        if(el >= 6u && memcmp(eb, "Exif\0\0", 6u) == 0)
        {
          eb += 6u;
          el -= 6u;
        }
        ph_parse_tiff_blob(eb, el, meta);
        break;
      }
      if(step > len - pos - 8u)
        break;
      pos += 8u + step;
    }
    return;
  }

  /* BMP */
  if(len >= 26u && buf[0] == 'B' && buf[1] == 'M' && td_read_le32(buf + 14u) >= 40u)
  {
    const int32_t w = (int32_t)td_read_le32(buf + 18u);
    const int32_t h = (int32_t)td_read_le32(buf + 22u);
    if(w > 0 && w < 100000 && h != 0 && h > -100000 && h < 100000)
    {
      meta->width = (uint32_t)w;
      meta->height = (uint32_t)(h < 0 ? -h : h);
    }
  }
}

static void ph_inspect_file_seek(FILE *fp, uint64_t file_size,
                                 const unsigned char *hdr, size_t hdr_len,
                                 unsigned char *scratch, size_t scratch_sz,
                                 const ph_heic_exif_loc_t *heic_loc,
                                 ph_media_meta_t *meta)
{
  if(fp == NULL || hdr == NULL || hdr_len < 16u || scratch == NULL || scratch_sz < 4096u)
    return;

  /* 1. HEIC/HEIF Exif item located past first chunk */
  if(heic_loc != NULL && heic_loc->found && heic_loc->len >= 16ULL && heic_loc->off < file_size)
  {
    const uint64_t rem = file_size - heic_loc->off;
    const size_t want = (size_t)((heic_loc->len < rem ? heic_loc->len : rem) < 65536ULL
                                 ? (heic_loc->len < rem ? heic_loc->len : rem) : 65536ULL);
    if(want >= 16u && my_fseek(fp, (int64_t)heic_loc->off, SEEK_SET) == 0)
    {
      const size_t got = fread(scratch, 1u, want, fp);
      if(got >= 16u)
        ph_parse_heic_exif_item(scratch, got, meta);
    }
  }

  /* 2. ISO BMFF (MP4/MOV/CR3): jump past large mdat to reach trailing moov */
  if(memcmp(hdr + 4u, "ftyp", 4u) == 0 &&
     (meta->camera[0] == '\0' || meta->captured[0] == '\0' || meta->width == 0))
  {
    uint64_t pos = 0;
    unsigned int iter = 0;
    while(pos + 8ULL <= file_size && iter++ < 64u)
    {
      unsigned char bh[16];
      uint64_t bsize;
      uint64_t bhdr = 8ULL;
      if(my_fseek(fp, (int64_t)pos, SEEK_SET) != 0)
        break;
      if(fread(bh, 1u, 8u, fp) != 8u)
        break;
      bsize = td_read_be32(bh);
      if(bsize == 1ULL)
      {
        if(pos + 16ULL > file_size || fread(bh + 8u, 1u, 8u, fp) != 8u)
          break;
        bsize = td_read_be64(bh + 8u);
        bhdr = 16ULL;
      }
      else if(bsize == 0ULL)
        bsize = file_size - pos;
      if(bsize < bhdr || bsize > file_size - pos)
        break;
      if(memcmp(bh + 4u, "moov", 4u) == 0 && pos >= (uint64_t)hdr_len)
      {
        if(bsize <= (uint64_t)scratch_sz)
        {
          if(my_fseek(fp, (int64_t)pos, SEEK_SET) == 0)
          {
            const size_t got = fread(scratch, 1u, (size_t)bsize, fp);
            if(got >= 16u)
              ph_extract_isobmff_boxes(scratch, got, 0u, got, 0, meta, NULL);
          }
        }
        else
        {
          /* Large >512 KiB moov box (4K/60fps video): walk direct children on disk,
           * skipping giant sample tables while still reading mvhd, tkhd, udta, and meta. */
          uint64_t cpos = pos + bhdr;
          const uint64_t cend = pos + bsize;
          unsigned int citer = 0;
          while(cpos + 8ULL <= cend && citer++ < 64u)
          {
            unsigned char ch[16];
            uint64_t csize;
            uint64_t chdr = 8ULL;
            if(my_fseek(fp, (int64_t)cpos, SEEK_SET) != 0 || fread(ch, 1u, 8u, fp) != 8u)
              break;
            csize = td_read_be32(ch);
            if(csize == 1ULL)
            {
              if(cpos + 16ULL > cend || fread(ch + 8u, 1u, 8u, fp) != 8u)
                break;
              csize = td_read_be64(ch + 8u);
              chdr = 16ULL;
            }
            else if(csize == 0ULL)
              csize = cend - cpos;
            if(csize < chdr || csize > cend - cpos)
              break;
            if(memcmp(ch + 4u, "mvhd", 4u) == 0 || memcmp(ch + 4u, "udta", 4u) == 0 ||
               memcmp(ch + 4u, "meta", 4u) == 0)
            {
              const size_t want = (csize < (uint64_t)scratch_sz) ? (size_t)csize : scratch_sz;
              if(my_fseek(fp, (int64_t)cpos, SEEK_SET) == 0)
              {
                const size_t got = fread(scratch, 1u, want, fp);
                if(got >= 16u)
                  ph_extract_isobmff_boxes(scratch, got, 0u, got, 1, meta, NULL);
              }
            }
            else if(memcmp(ch + 4u, "trak", 4u) == 0 && meta->width == 0)
            {
              /* tkhd is normally the first child box inside trak (~92-104 bytes) */
              const uint64_t tremain = csize - chdr;
              const size_t want = (tremain < 4096ULL) ? (size_t)tremain : 4096u;
              if(want >= 16u && my_fseek(fp, (int64_t)(cpos + chdr), SEEK_SET) == 0)
              {
                const size_t got = fread(scratch, 1u, want, fp);
                if(got >= 16u)
                  ph_extract_isobmff_boxes(scratch, got, 0u, got, 2, meta, NULL);
              }
            }
            cpos += csize;
          }
        }
        break;
      }
      pos += bsize;
    }
    return;
  }

  /* 3. PNG: jump past IDAT chunks to find trailing eXIf / tIME */
  if(hdr[0] == 0x89u && hdr[1] == 'P' && hdr[2] == 'N' && hdr[3] == 'G' &&
     (meta->camera[0] == '\0' || meta->captured[0] == '\0'))
  {
    uint64_t pos = 8ULL;
    unsigned int iter = 0;
    while(pos + 12ULL <= file_size && iter++ < 256u)
    {
      unsigned char ch[8];
      uint32_t clen;
      if(my_fseek(fp, (int64_t)pos, SEEK_SET) != 0)
        break;
      if(fread(ch, 1u, 8u, fp) != 8u)
        break;
      clen = td_read_be32(ch);
      if((uint64_t)clen > file_size - pos - 12ULL)
        break;
      if(memcmp(ch + 4u, "IEND", 4u) == 0)
        break;
      if(pos >= (uint64_t)hdr_len && memcmp(ch + 4u, "eXIf", 4u) == 0 && clen >= 16u)
      {
        const size_t want = (clen < 65536u) ? (size_t)clen : 65536u;
        const size_t got = fread(scratch, 1u, want, fp);
        if(got >= 16u)
        {
          const unsigned char *eb = scratch;
          size_t el = got;
          if(el >= 6u && memcmp(eb, "Exif\0\0", 6u) == 0) { eb += 6u; el -= 6u; }
          ph_parse_tiff_blob(eb, el, meta);
        }
      }
      else if(pos >= (uint64_t)hdr_len && memcmp(ch + 4u, "tIME", 4u) == 0 && clen == 7u && meta->captured[0] == '\0')
      {
        unsigned char tb[7];
        if(fread(tb, 1u, 7u, fp) == 7u)
        {
          const unsigned int yr = td_read_be16(tb);
          const unsigned int mo = tb[2], dy = tb[3], hh = tb[4], mi = tb[5], ss = tb[6];
          if(yr >= 1970u && yr <= 2099u && mo >= 1u && mo <= 12u && dy >= 1u && dy <= 31u &&
             hh <= 23u && mi <= 59u && ss <= 59u)
            snprintf(meta->captured, sizeof(meta->captured), "%04u-%02u-%02u %02u:%02u:%02u", yr, mo, dy, hh, mi, ss);
        }
      }
      pos += 12ULL + (uint64_t)clen;
    }
    return;
  }

  /* 4. WebP: jump past VP8/VP8L/ANIM to trailing EXIF chunk */
  if(memcmp(hdr, "RIFF", 4u) == 0 && memcmp(hdr + 8u, "WEBP", 4u) == 0 &&
     (meta->camera[0] == '\0' || meta->captured[0] == '\0'))
  {
    uint64_t pos = 12ULL;
    unsigned int iter = 0;
    while(pos + 8ULL <= file_size && iter++ < 64u)
    {
      unsigned char ch[8];
      uint32_t clen;
      uint64_t step;
      if(my_fseek(fp, (int64_t)pos, SEEK_SET) != 0)
        break;
      if(fread(ch, 1u, 8u, fp) != 8u)
        break;
      clen = td_read_le32(ch + 4u);
      step = (uint64_t)clen + (uint64_t)(clen & 1u);
      if((uint64_t)clen > file_size - pos - 8ULL)
        break;
      if(pos >= (uint64_t)hdr_len && memcmp(ch, "EXIF", 4u) == 0 && clen >= 16u)
      {
        const size_t want = (clen < 65536u) ? (size_t)clen : 65536u;
        const size_t got = fread(scratch, 1u, want, fp);
        if(got >= 16u)
        {
          const unsigned char *eb = scratch;
          size_t el = got;
          if(el >= 6u && memcmp(eb, "Exif\0\0", 6u) == 0) { eb += 6u; el -= 6u; }
          ph_parse_tiff_blob(eb, el, meta);
        }
        break;
      }
      if(step > file_size - pos - 8ULL)
        break;
      pos += 8ULL + step;
    }
    return;
  }

  /* 5. Fujifilm RAF: seek to embedded JPEG preview if located past first chunk */
  if(hdr_len >= 92u && memcmp(hdr, "FUJIFILMCCD-RAW ", 16u) == 0 && meta->captured[0] == '\0')
  {
    const uint32_t jpg_off = td_read_be32(hdr + 84u);
    const uint32_t jpg_len = td_read_be32(hdr + 88u);
    if(jpg_off >= hdr_len && (uint64_t)jpg_off < file_size && jpg_len >= 64u)
    {
      const uint64_t rem = file_size - (uint64_t)jpg_off;
      const size_t want = (size_t)(((uint64_t)jpg_len < rem ? (uint64_t)jpg_len : rem) < 65536ULL
                                   ? ((uint64_t)jpg_len < rem ? (uint64_t)jpg_len : rem) : 65536ULL);
      if(want >= 16u && my_fseek(fp, (int64_t)jpg_off, SEEK_SET) == 0)
      {
        const size_t got = fread(scratch, 1u, want, fp);
        if(got >= 16u)
        {
          ph_media_meta_t jmeta;
          ph_extract_media_meta_ex(scratch, got, &jmeta, NULL);
          if(jmeta.camera[0] != '\0')
            snprintf(meta->camera, sizeof(meta->camera), "%s", jmeta.camera);
          if(jmeta.captured[0] != '\0')
            snprintf(meta->captured, sizeof(meta->captured), "%s", jmeta.captured);
          if(jmeta.width > 0 && jmeta.height > 0 && meta->width == 0)
          {
            meta->width = jmeta.width;
            meta->height = jmeta.height;
          }
        }
      }
    }
  }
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
    "dng","cr2","cr3","arw","arq","nef","nrw","orf","rw2","pef","raf","sr2",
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
  char *duplicate_of;
  char *camera;
  char *thumb_rel;
  char captured[32];
  char ext[24];
  uint8_t digest[32];
  uint64_t size;
  uint64_t disk_offset;
  uint64_t sector;
  time_t mtime;
  uint32_t width;
  uint32_t height;
  uint8_t category;
  uint8_t is_corrupted;
  uint8_t is_duplicate;
  uint8_t integrity_tier; /* 0=partial, 1=header-only, 2=structure, 3=verified */
} ph_report_entry_t;

typedef struct {
  uint8_t digest[32];
  uint32_t entry_idx;
  uint8_t occupied;
} ph_hash_slot_t;

#define PH_STREAM_HDR_CAP   65536u
#define PH_STREAM_TAIL_KEEP 65536u
#define PH_STREAM_TAIL_CAP  131072u
#define PH_DIR_CACHE_MAX    64u

struct ph_report_ctx {
  char recup_base[1536];
  char report_dir[1600];
  char html_path[1700];
  char manifest_path[1700];
  char sha256_path[1700];
  unsigned int first_dir_num;
  int dedup;
  int organize;
  unsigned char *io_buf;
  size_t io_buf_size;

  /* Inline streaming SHA-256 + 64 KiB header + 64-128 KiB tail holdback */
  int stream_active;
  uint64_t stream_start;
  uint64_t stream_hashed;
  ph_sha256_t stream_sha;
  unsigned char *stream_hdr;
  size_t stream_hdr_len;
  unsigned char *stream_tail;
  size_t stream_tail_len;

  /* Created-directory cache for --organize (avoids redundant mkdir syscalls) */
  char dir_cache[PH_DIR_CACHE_MAX][1850];
  unsigned int dir_cache_count;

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
  unsigned int resumed_count;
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

/* Returns >= 0 (index of first copy) on duplicate, -1 on newly inserted, -2 on OOM. */
static int64_t ph_ht_lookup_or_insert(ph_report_ctx_t *ctx, const uint8_t digest[32], uint32_t new_idx)
{
  size_t idx;
  if(ctx->ht_cap == 0 || (ctx->ht_used + 1u) * 10u >= ctx->ht_cap * 6u)
  {
    if(ph_ht_grow(ctx) != 0)
      return -2;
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

static int ph_hash_and_inspect_file(ph_report_ctx_t *ctx, const char *path,
                                    uint8_t out_digest[32], ph_media_meta_t *out_meta)
{
  FILE *fp = fopen(path, "rb");
  ph_sha256_t sha;
  size_t n;
  uint64_t total_read = 0;
  int first_chunk = 1;
  int had_err;
  unsigned char hdr_save[96];
  size_t hdr_save_len = 0;
  size_t first_chunk_len = 0;
  ph_heic_exif_loc_t heic_loc;
  memset(&heic_loc, 0, sizeof(heic_loc));
  if(out_meta != NULL)
    memset(out_meta, 0, sizeof(*out_meta));
  if(fp == NULL)
    return -1;
  ph_sha256_init(&sha);
  while((n = fread(ctx->io_buf, 1u, ctx->io_buf_size, fp)) > 0)
  {
    if(first_chunk)
    {
      first_chunk = 0;
      first_chunk_len = n;
      hdr_save_len = (n < sizeof(hdr_save)) ? n : sizeof(hdr_save);
      memcpy(hdr_save, ctx->io_buf, hdr_save_len);
      if(out_meta != NULL)
        ph_extract_media_meta_ex(ctx->io_buf, n, out_meta, &heic_loc);
    }
    total_read += (uint64_t)n;
    ph_sha256_update(&sha, ctx->io_buf, n);
  }
  had_err = ferror(fp);
  if(!had_err && out_meta != NULL && total_read > (uint64_t)first_chunk_len &&
     (out_meta->camera[0] == '\0' || out_meta->captured[0] == '\0' || out_meta->width == 0 || heic_loc.found))
  {
    ph_inspect_file_seek(fp, total_read, hdr_save, hdr_save_len,
                         ctx->io_buf, ctx->io_buf_size, &heic_loc, out_meta);
  }
  fclose(fp);
  if(had_err)
    return -1;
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
  ctx->io_buf_size = 524288u; /* 512 KiB buffer for fast sequential hashing & header inspection */
  ctx->io_buf = (unsigned char *)malloc(ctx->io_buf_size);
  if(ctx->io_buf == NULL)
  {
    ctx->io_buf_size = 65536u;
    ctx->io_buf = (unsigned char *)malloc(ctx->io_buf_size);
  }
  if(ctx->io_buf == NULL)
  {
    free(ctx);
    return NULL;
  }
  ctx->dedup = dedup;
  ctx->organize = organize;
  ctx->first_dir_num = first_dir_num;
  ctx->stream_hdr = (unsigned char *)malloc(PH_STREAM_HDR_CAP);
  ctx->stream_tail = (unsigned char *)malloc(PH_STREAM_TAIL_CAP);
  ph_report_update_dir(ctx, recup_dir, first_dir_num);
  return ctx;
}

void ph_report_stream_begin(ph_report_ctx_t *ctx, uint64_t location_start)
{
  if(ctx == NULL || ctx->stream_hdr == NULL || ctx->stream_tail == NULL)
    return;
  ctx->stream_active = 1;
  ctx->stream_start = location_start;
  ctx->stream_hashed = 0ULL;
  ctx->stream_hdr_len = 0u;
  ctx->stream_tail_len = 0u;
  ph_sha256_init(&ctx->stream_sha);
}

void ph_report_stream_feed(ph_report_ctx_t *ctx, uint64_t location_start,
                           const unsigned char *data, size_t len)
{
  if(ctx == NULL || !ctx->stream_active || ctx->stream_start != location_start ||
     data == NULL || len == 0u)
    return;
  if(ctx->stream_hdr_len < PH_STREAM_HDR_CAP)
  {
    const size_t need = PH_STREAM_HDR_CAP - ctx->stream_hdr_len;
    const size_t take = (len < need) ? len : need;
    memcpy(ctx->stream_hdr + ctx->stream_hdr_len, data, take);
    ctx->stream_hdr_len += take;
  }
  if(ctx->stream_tail_len + len <= PH_STREAM_TAIL_CAP)
  {
    memcpy(ctx->stream_tail + ctx->stream_tail_len, data, len);
    ctx->stream_tail_len += len;
    return;
  }
  if(len >= PH_STREAM_TAIL_KEEP)
  {
    const size_t hash_new = len - PH_STREAM_TAIL_KEEP;
    if(ctx->stream_tail_len > 0u)
    {
      ph_sha256_update(&ctx->stream_sha, ctx->stream_tail, ctx->stream_tail_len);
      ctx->stream_hashed += (uint64_t)ctx->stream_tail_len;
    }
    if(hash_new > 0u)
    {
      ph_sha256_update(&ctx->stream_sha, data, hash_new);
      ctx->stream_hashed += (uint64_t)hash_new;
    }
    memcpy(ctx->stream_tail, data + hash_new, PH_STREAM_TAIL_KEEP);
    ctx->stream_tail_len = PH_STREAM_TAIL_KEEP;
    return;
  }
  /* len < PH_STREAM_TAIL_KEEP and stream_tail_len + len > PH_STREAM_TAIL_CAP
   * guarantees stream_tail_len > PH_STREAM_TAIL_KEEP. Flush oldest chunk so
   * memmove runs at most once per 64 KiB of streamed data. */
  {
    const size_t flush_len = ctx->stream_tail_len - PH_STREAM_TAIL_KEEP;
    ph_sha256_update(&ctx->stream_sha, ctx->stream_tail, flush_len);
    ctx->stream_hashed += (uint64_t)flush_len;
    memmove(ctx->stream_tail, ctx->stream_tail + flush_len, PH_STREAM_TAIL_KEEP);
    memcpy(ctx->stream_tail + PH_STREAM_TAIL_KEEP, data, len);
    ctx->stream_tail_len = PH_STREAM_TAIL_KEEP + len;
  }
}

void ph_report_stream_abort(ph_report_ctx_t *ctx)
{
  if(ctx != NULL)
    ctx->stream_active = 0;
}

static int ph_stream_needs_seek(const unsigned char *hdr, size_t hdr_len,
                                const ph_media_meta_t *meta,
                                const ph_heic_exif_loc_t *heic_loc)
{
  if(heic_loc != NULL && heic_loc->found)
    return 1;
  if(hdr == NULL || hdr_len < 16u || meta == NULL)
    return 0;
  if(memcmp(hdr + 4u, "ftyp", 4u) == 0 &&
     (meta->camera[0] == '\0' || meta->captured[0] == '\0' || meta->width == 0))
    return 1;
  if(hdr[0] == 0x89u && hdr[1] == 'P' && hdr[2] == 'N' && hdr[3] == 'G' &&
     (meta->camera[0] == '\0' || meta->captured[0] == '\0'))
    return 1;
  if(memcmp(hdr, "RIFF", 4u) == 0 && memcmp(hdr + 8u, "WEBP", 4u) == 0 &&
     (meta->camera[0] == '\0' || meta->captured[0] == '\0'))
    return 1;
  if(hdr_len >= 92u && memcmp(hdr, "FUJIFILMCCD-RAW ", 16u) == 0 && meta->captured[0] == '\0')
    return 1;
  return 0;
}

void ph_report_update_dir(ph_report_ctx_t *ctx, const char *recup_dir, unsigned int dir_num)
{
  char old_report_dir[1600];
  char old_recup_base[1536];
  if(ctx == NULL || recup_dir == NULL || recup_dir[0] == '\0')
    return;
  snprintf(old_report_dir, sizeof(old_report_dir), "%s", ctx->report_dir);
  snprintf(old_recup_base, sizeof(old_recup_base), "%s", ctx->recup_base);

  snprintf(ctx->recup_base, sizeof(ctx->recup_base), "%s", recup_dir);
  snprintf(ctx->report_dir, sizeof(ctx->report_dir), "%s.%u", recup_dir, dir_num);
  snprintf(ctx->html_path, sizeof(ctx->html_path), "%s/recovery_report.html", ctx->report_dir);
  snprintf(ctx->manifest_path, sizeof(ctx->manifest_path), "%s/recovery_manifest.json", ctx->report_dir);
  snprintf(ctx->sha256_path, sizeof(ctx->sha256_path), "%s/SHA256SUMS.txt", ctx->report_dir);

  /* If destination changed mid-session (e.g. ENOSPC), rebase already-recorded relative paths */
  if(ctx->count > 0u && old_report_dir[0] != '\0' && strcmp(old_report_dir, ctx->report_dir) != 0)
  {
    const int same_base = (strcmp(old_recup_base, ctx->recup_base) == 0);
    const char *old_base = ph_basename(old_report_dir);
    size_t i;
    for(i = 0u; i < ctx->count; i++)
    {
      char **fields[3];
      int fi;
      fields[0] = &ctx->entries[i].rel_path;
      fields[1] = &ctx->entries[i].duplicate_of;
      fields[2] = &ctx->entries[i].thumb_rel;
      for(fi = 0; fi < 3; fi++)
      {
        char *cur = *fields[fi];
        if(cur == NULL || cur[0] == '\0' || cur[0] == '/')
          continue;
        if(same_base && strncmp(cur, "../", 3u) == 0)
          continue;
        {
          char rebased[3800];
          char *dup;
          if(same_base)
            snprintf(rebased, sizeof(rebased), "../%s/%s", old_base, cur);
          else if(strncmp(cur, "../", 3u) == 0)
          {
            const char *slash = strrchr(old_report_dir, '/');
            if(slash != NULL && slash > old_report_dir)
              snprintf(rebased, sizeof(rebased), "%.*s/%s", (int)(slash - old_report_dir), old_report_dir, cur + 3u);
            else
              snprintf(rebased, sizeof(rebased), "%s", cur + 3u);
          }
          else
            snprintf(rebased, sizeof(rebased), "%s/%s", old_report_dir, cur);
          dup = strdup(rebased);
          if(dup != NULL)
          {
            free(cur);
            *fields[fi] = dup;
          }
        }
      }
    }
  }
}

/* =========================================================================
 * Prior Session Dossier Loader (preserves files & dedup state across resume)
 * ========================================================================= */
static const char *ph_json_ws(const char *p)
{
  while(*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
    p++;
  return p;
}

static int ph_hex_nibble(int c)
{
  if(c >= '0' && c <= '9') return c - '0';
  if(c >= 'a' && c <= 'f') return c - 'a' + 10;
  if(c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int ph_hex_to_sha256(const char *hex, uint8_t out[32])
{
  unsigned int i;
  if(hex == NULL || strlen(hex) != 64u)
    return 0;
  for(i = 0u; i < 32u; i++)
  {
    const int hi = ph_hex_nibble((unsigned char)hex[i * 2u]);
    const int lo = ph_hex_nibble((unsigned char)hex[i * 2u + 1u]);
    if(hi < 0 || lo < 0)
      return 0;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return 1;
}

static int ph_json_parse_hex4(const char *p, unsigned int *out_cp)
{
  int h0, h1, h2, h3;
  if(!p[0] || !p[1] || !p[2] || !p[3])
    return 0;
  h0 = ph_hex_nibble((unsigned char)p[0]);
  h1 = ph_hex_nibble((unsigned char)p[1]);
  h2 = ph_hex_nibble((unsigned char)p[2]);
  h3 = ph_hex_nibble((unsigned char)p[3]);
  if(h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0)
    return 0;
  *out_cp = (unsigned int)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
  return 1;
}

static void ph_emit_utf8_cp(unsigned int cp, char *out, size_t out_sz, size_t *len_p, int *trunc_p)
{
  if(out == NULL || out_sz == 0u)
    return;
  if(*trunc_p)
    return;
  if(cp < 0x80u)
  {
    if(*len_p + 1u < out_sz)
      out[(*len_p)++] = (char)cp;
    else
      *trunc_p = 1;
  }
  else if(cp < 0x800u)
  {
    if(*len_p + 2u < out_sz)
    {
      out[(*len_p)++] = (char)(0xC0u | (cp >> 6));
      out[(*len_p)++] = (char)(0x80u | (cp & 0x3Fu));
    }
    else
      *trunc_p = 1;
  }
  else if(cp < 0x10000u)
  {
    if(*len_p + 3u < out_sz)
    {
      out[(*len_p)++] = (char)(0xE0u | (cp >> 12));
      out[(*len_p)++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
      out[(*len_p)++] = (char)(0x80u | (cp & 0x3Fu));
    }
    else
      *trunc_p = 1;
  }
  else if(cp <= 0x10FFFFu)
  {
    if(*len_p + 4u < out_sz)
    {
      out[(*len_p)++] = (char)(0xF0u | (cp >> 18));
      out[(*len_p)++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
      out[(*len_p)++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
      out[(*len_p)++] = (char)(0x80u | (cp & 0x3Fu));
    }
    else
      *trunc_p = 1;
  }
}

static int ph_json_parse_str(const char **pp, char *out, size_t out_sz, int *out_truncated)
{
  const char *p = ph_json_ws(*pp);
  size_t len = 0u;
  int truncated = 0;
  if(out != NULL && out_sz > 0u)
    out[0] = '\0';
  if(out_truncated != NULL)
    *out_truncated = 0;
  if(*p != '"')
    return 0;
  p++;
  while(*p != '\0' && *p != '"')
  {
    unsigned char ch;
    if((unsigned char)*p < 0x20u)
      return 0; /* Unescaped control character is invalid JSON */
    if(*p == '\\')
    {
      p++;
      if(*p == '\0')
        return 0;
      switch(*p)
      {
        case '"':  ch = '"'; p++; break;
        case '\\': ch = '\\'; p++; break;
        case '/':  ch = '/'; p++; break;
        case 'b':  ch = '\b'; p++; break;
        case 'f':  ch = '\f'; p++; break;
        case 'n':  ch = '\n'; p++; break;
        case 'r':  ch = '\r'; p++; break;
        case 't':  ch = '\t'; p++; break;
        case 'u':
        {
          unsigned int cp = 0u;
          p++;
          if(!ph_json_parse_hex4(p, &cp))
            return 0;
          p += 4;
          if(cp == 0u)
            return 0; /* Reject NUL injection */
          if(cp >= 0xD800u && cp <= 0xDBFFu)
          {
            unsigned int lo = 0u;
            if(p[0] != '\\' || p[1] != 'u' || !ph_json_parse_hex4(p + 2, &lo) ||
               lo < 0xDC00u || lo > 0xDFFFu)
              return 0; /* Reject unpaired high surrogate */
            p += 6;
            cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
          }
          else if(cp >= 0xDC00u && cp <= 0xDFFFu)
          {
            return 0; /* Reject lone low surrogate */
          }
          ph_emit_utf8_cp(cp, out, out_sz, &len, &truncated);
          continue;
        }
        default:
          return 0; /* Unknown escape sequence */
      }
    }
    else
    {
      ch = (unsigned char)*p++;
    }
    if(out != NULL && out_sz > 0u && !truncated)
    {
      if(len + 1u < out_sz)
        out[len++] = (char)ch;
      else
        truncated = 1;
    }
  }
  if(*p != '"')
    return 0;
  p++;
  if(out != NULL && out_sz > 0u)
    out[len] = '\0';
  if(out_truncated != NULL)
    *out_truncated = truncated;
  *pp = p;
  return 1;
}

static int ph_json_parse_u64(const char **pp, uint64_t *out)
{
  const char *p = ph_json_ws(*pp);
  uint64_t v = 0ULL;
  int overflow = 0;
  if(*p < '0' || *p > '9')
    return 0;
  while(*p >= '0' && *p <= '9')
  {
    const uint64_t d = (uint64_t)(*p - '0');
    if(v > (UINT64_MAX - d) / 10ULL)
      overflow = 1;
    else
      v = v * 10ULL + d;
    p++;
  }
  if(*p == '.')
  {
    p++;
    if(*p < '0' || *p > '9')
      return 0;
    while(*p >= '0' && *p <= '9')
      p++;
  }
  if(*p == 'e' || *p == 'E')
  {
    if(out != NULL)
      return 0; /* Reject exponent form for integer fields */
    p++;
    if(*p == '+' || *p == '-')
      p++;
    if(*p < '0' || *p > '9')
      return 0;
    while(*p >= '0' && *p <= '9')
      p++;
  }
  if(out != NULL)
  {
    if(overflow)
      return 0;
    *out = v;
  }
  *pp = p;
  return 1;
}

static int ph_json_skip_val(const char **pp, int depth)
{
  const char *p = ph_json_ws(*pp);
  if(depth > 32)
    return 0;
  if(*p == '"')
    return ph_json_parse_str(&p, NULL, 0u, NULL) ? ((*pp = p), 1) : 0;
  if(*p == '{')
  {
    p = ph_json_ws(p + 1);
    if(*p == '}')
    {
      *pp = p + 1;
      return 1;
    }
    for(;;)
    {
      if(!ph_json_parse_str(&p, NULL, 0u, NULL))
        return 0;
      p = ph_json_ws(p);
      if(*p != ':')
        return 0;
      p++;
      if(!ph_json_skip_val(&p, depth + 1))
        return 0;
      p = ph_json_ws(p);
      if(*p == ',')
      {
        p++;
        continue;
      }
      if(*p == '}')
      {
        *pp = p + 1;
        return 1;
      }
      return 0;
    }
  }
  if(*p == '[')
  {
    p = ph_json_ws(p + 1);
    if(*p == ']')
    {
      *pp = p + 1;
      return 1;
    }
    for(;;)
    {
      if(!ph_json_skip_val(&p, depth + 1))
        return 0;
      p = ph_json_ws(p);
      if(*p == ',')
      {
        p++;
        continue;
      }
      if(*p == ']')
      {
        *pp = p + 1;
        return 1;
      }
      return 0;
    }
  }
  if(strncmp(p, "true", 4u) == 0)  { *pp = p + 4; return 1; }
  if(strncmp(p, "false", 5u) == 0) { *pp = p + 5; return 1; }
  if(strncmp(p, "null", 4u) == 0)  { *pp = p + 4; return 1; }
  if(*p == '-' || (*p >= '0' && *p <= '9'))
  {
    if(*p == '-')
      p++;
    if(!ph_json_parse_u64(&p, NULL))
      return 0;
    *pp = p;
    return 1;
  }
  return 0;
}

static unsigned int ph_cat_id_from_name(const char *name, const char *ext)
{
  unsigned int i;
  if(name != NULL)
  {
    for(i = 0u; i < PH_CAT_COUNT; i++)
    {
      if(strcmp(ph_cat_names[i], name) == 0)
        return i;
    }
  }
  return ph_classify_ext(ext != NULL ? ext : "");
}

/* Strictly validate a relative manifest path against directory traversal,
 * control characters, Windows drive/backslash prefixes, and escape outside sibling recup dirs. */
static int ph_is_safe_rel_path(const char *rel, const char *recup_base)
{
  const char *p;
  const char *seg;
  const char *base_prefix;
  size_t base_len;
  int first_seg = 1;

  if(rel == NULL || rel[0] == '\0' || rel[0] == '/')
    return 0;
  for(p = rel; *p != '\0'; p++)
  {
    const unsigned char c = (unsigned char)*p;
    if(c < 0x20u || c == 0x7Fu || c == '\\')
      return 0;
  }

  p = rel;
  /* Allow at most one leading "../<basename(recup_base)>.<digits>/" sibling prefix */
  if(strncmp(p, "../", 3u) == 0)
  {
    const char *sib = p + 3u;
    const char *slash;
    const char *digits;
    base_prefix = ph_basename(recup_base != NULL ? recup_base : DEFAULT_RECUP_DIR);
    base_len = strlen(base_prefix);
    if(base_len == 0u || strncmp(sib, base_prefix, base_len) != 0 || sib[base_len] != '.')
      return 0;
    digits = sib + base_len + 1u;
    slash = strchr(digits, '/');
    if(slash == NULL || slash == digits)
      return 0;
    for(; digits < slash; digits++)
    {
      if(*digits < '0' || *digits > '9')
        return 0;
    }
    p = slash + 1u;
    if(*p == '\0')
      return 0;
  }

  /* Verify remaining segments contain no empty segments, '.', '..', or drive ':' */
  seg = p;
  while(*seg != '\0')
  {
    const char *end = strchr(seg, '/');
    const size_t slen = (end != NULL) ? (size_t)(end - seg) : strlen(seg);
    if(slen == 0u)
      return 0;
    if((slen == 1u && seg[0] == '.') || (slen == 2u && seg[0] == '.' && seg[1] == '.'))
      return 0;
    if(first_seg && memchr(seg, ':', slen) != NULL)
      return 0;
    first_seg = 0;
    if(end == NULL)
      break;
    seg = end + 1u;
    if(*seg == '\0')
      return 0;
  }
  return 1;
}

static void ph_rebase_rel_path(const char *prior_dir, const char *report_dir,
                               const char *rel_in, char *out, size_t out_sz)
{
  if(strcmp(prior_dir, report_dir) == 0 || strncmp(rel_in, "../", 3u) == 0)
  {
    snprintf(out, out_sz, "%s", rel_in);
    return;
  }
  snprintf(out, out_sz, "../%s/%s", ph_basename(prior_dir), rel_in);
}

static int ph_backup_file_prev(const char *path)
{
  char prev_path[1800];
#if defined(HAVE_LSTAT) && !defined(__MINGW32__) && !defined(DJGPP)
  struct stat st;
  if(lstat(path, &st) != 0)
    return 0;
  if(S_ISLNK(st.st_mode) || S_ISDIR(st.st_mode))
    return -1;
#else
  if(!ph_file_exists(path))
    return 0;
#endif
  snprintf(prev_path, sizeof(prev_path), "%s.prev", path);
#if defined(HAVE_LSTAT) && !defined(__MINGW32__) && !defined(DJGPP)
  if(lstat(prev_path, &st) == 0 && (S_ISLNK(st.st_mode) || S_ISDIR(st.st_mode)))
    return -1;
#endif
#if defined(__MINGW32__) || defined(_WIN32)
  (void)unlink(prev_path);
#endif
  return rename(path, prev_path);
}

/* Returns >= 0 (loaded count) on valid matching manifest,
 * -2 if valid manifest belongs to a different device/partition_offset (when require_match != 0),
 * or -1 if manifest file exists but is unreadable/corrupt/truncated. */
static int ph_report_load_manifest_from_dir(ph_report_ctx_t *ctx,
                                            const char *prior_dir,
                                            const char *expected_device,
                                            uint64_t expected_part_offset,
                                            int require_match)
{
  char mpath[1800];
  struct stat st;
  FILE *fp;
  char *buf;
  size_t nread;
  const char *p;
  char found_dev[512] = "";
  uint64_t found_part_off = 0ULL;
  int have_dev = 0;
  int have_part_off = 0;
  const char *files_arr = NULL;
  int loaded = 0;

  snprintf(mpath, sizeof(mpath), "%s/recovery_manifest.json", prior_dir);
  if(stat(mpath, &st) != 0 || !S_ISREG(st.st_mode))
    return 0;
  if(st.st_size <= 0 || st.st_size > (off_t)(256ULL * 1024ULL * 1024ULL))
    return -1;
  fp = fopen(mpath, "rb");
  if(fp == NULL)
    return -1;
  buf = (char *)malloc((size_t)st.st_size + 1u);
  if(buf == NULL)
  {
    fclose(fp);
    return -1;
  }
  nread = fread(buf, 1u, (size_t)st.st_size, fp);
  {
    const int had_err = ferror(fp);
    fclose(fp);
    if(had_err || nread != (size_t)st.st_size || memchr(buf, '\0', nread) != NULL)
    {
      free(buf);
      return -1;
    }
  }
  buf[nread] = '\0';

  p = ph_json_ws(buf);
  if(*p != '{')
  {
    free(buf);
    return -1;
  }
  p = ph_json_ws(p + 1);
  while(*p != '\0' && *p != '}')
  {
    char key[64];
    if(!ph_json_parse_str(&p, key, sizeof(key), NULL))
    {
      free(buf);
      return -1;
    }
    p = ph_json_ws(p);
    if(*p != ':')
    {
      free(buf);
      return -1;
    }
    p = ph_json_ws(p + 1);
    if(strcmp(key, "device") == 0 && *p == '"')
    {
      int dev_trunc = 0;
      if(!ph_json_parse_str(&p, found_dev, sizeof(found_dev), &dev_trunc) || dev_trunc)
      {
        free(buf);
        return -1;
      }
      have_dev = 1;
    }
    else if(strcmp(key, "partition_offset") == 0)
    {
      if(!ph_json_parse_u64(&p, &found_part_off))
      {
        free(buf);
        return -1;
      }
      have_part_off = 1;
    }
    else if(strcmp(key, "files") == 0 && *p == '[')
    {
      files_arr = p;
      if(!ph_json_skip_val(&p, 0))
      {
        free(buf);
        return -1;
      }
    }
    else
    {
      if(!ph_json_skip_val(&p, 0))
      {
        free(buf);
        return -1;
      }
    }
    p = ph_json_ws(p);
    if(*p == ',')
    {
      p = ph_json_ws(p + 1);
      if(*p == '}')
      {
        free(buf);
        return -1;
      }
    }
    else if(*p != '}')
    {
      free(buf);
      return -1;
    }
  }
  if(*p != '}')
  {
    free(buf);
    return -1;
  }
  p = ph_json_ws(p + 1);
  if(*p != '\0')
  {
    free(buf);
    return -1;
  }

  if(require_match)
  {
    if(!have_dev || !have_part_off || expected_device == NULL ||
       strcmp(found_dev, expected_device) != 0 || found_part_off != expected_part_offset)
    {
      free(buf);
      return -2;
    }
  }

  if(files_arr == NULL)
  {
    free(buf);
    return 0;
  }

  p = ph_json_ws(files_arr + 1);
  while(*p != '\0' && *p != ']')
  {
    char rel_in[2048] = "";
    char ext_in[24] = "";
    char cat_in[32] = "";
    char time_in[32] = "";
    char cam_in[64] = "";
    char sha_in[80] = "";
    char status_in[24] = "";
    char integrity_in[24] = "";
    char dup_of_in[2048] = "";
    char thumb_in[256] = "";
    int rel_trunc = 0;
    int dup_trunc = 0;
    int thumb_trunc = 0;
    uint64_t fsize = 0ULL;
    uint64_t foff = 0ULL;
    uint64_t fsec = 0ULL;
    uint64_t fw = 0ULL;
    uint64_t fh = 0ULL;
    uint8_t digest[32];

    if(*p != '{')
    {
      free(buf);
      return -1;
    }
    p = ph_json_ws(p + 1);
    while(*p != '\0' && *p != '}')
    {
      char fk[32];
      int ok = 1;
      if(!ph_json_parse_str(&p, fk, sizeof(fk), NULL))
      {
        free(buf);
        return -1;
      }
      p = ph_json_ws(p);
      if(*p != ':')
      {
        free(buf);
        return -1;
      }
      p = ph_json_ws(p + 1);
      if(strcmp(fk, "path") == 0 && *p == '"')         ok = ph_json_parse_str(&p, rel_in, sizeof(rel_in), &rel_trunc);
      else if(strcmp(fk, "ext") == 0 && *p == '"')     ok = ph_json_parse_str(&p, ext_in, sizeof(ext_in), NULL);
      else if(strcmp(fk, "cat") == 0 && *p == '"')     ok = ph_json_parse_str(&p, cat_in, sizeof(cat_in), NULL);
      else if(strcmp(fk, "time") == 0 && *p == '"')    ok = ph_json_parse_str(&p, time_in, sizeof(time_in), NULL);
      else if(strcmp(fk, "camera") == 0 && *p == '"')  ok = ph_json_parse_str(&p, cam_in, sizeof(cam_in), NULL);
      else if(strcmp(fk, "sha256") == 0 && *p == '"')  ok = ph_json_parse_str(&p, sha_in, sizeof(sha_in), NULL);
      else if(strcmp(fk, "status") == 0 && *p == '"')  ok = ph_json_parse_str(&p, status_in, sizeof(status_in), NULL);
      else if(strcmp(fk, "integrity") == 0 && *p == '"') ok = ph_json_parse_str(&p, integrity_in, sizeof(integrity_in), NULL);
      else if(strcmp(fk, "dup_of") == 0 && *p == '"')  ok = ph_json_parse_str(&p, dup_of_in, sizeof(dup_of_in), &dup_trunc);
      else if(strcmp(fk, "thumb") == 0 && *p == '"')   ok = ph_json_parse_str(&p, thumb_in, sizeof(thumb_in), &thumb_trunc);
      else if(strcmp(fk, "size") == 0 && *p >= '0' && *p <= '9')   ok = ph_json_parse_u64(&p, &fsize);
      else if(strcmp(fk, "offset") == 0 && *p >= '0' && *p <= '9') ok = ph_json_parse_u64(&p, &foff);
      else if(strcmp(fk, "sector") == 0 && *p >= '0' && *p <= '9') ok = ph_json_parse_u64(&p, &fsec);
      else if(strcmp(fk, "w") == 0 && *p >= '0' && *p <= '9')      ok = ph_json_parse_u64(&p, &fw);
      else if(strcmp(fk, "h") == 0 && *p >= '0' && *p <= '9')      ok = ph_json_parse_u64(&p, &fh);
      else                                             ok = ph_json_skip_val(&p, 0);
      if(!ok)
      {
        free(buf);
        return -1;
      }
      p = ph_json_ws(p);
      if(*p == ',')
        p = ph_json_ws(p + 1);
      else if(*p != '}')
      {
        free(buf);
        return -1;
      }
    }
    if(*p != '}')
    {
      free(buf);
      return -1;
    }
    p = ph_json_ws(p + 1);
    if(*p == ',')
      p = ph_json_ws(p + 1);
    else if(*p != ']')
    {
      free(buf);
      return -1;
    }

    if(rel_trunc || !ph_is_safe_rel_path(rel_in, ctx->recup_base) || !ph_hex_to_sha256(sha_in, digest))
      continue;
    if(dup_trunc || (dup_of_in[0] != '\0' && !ph_is_safe_rel_path(dup_of_in, ctx->recup_base)))
      dup_of_in[0] = '\0';
    if(thumb_trunc || (thumb_in[0] != '\0' && !ph_is_safe_rel_path(thumb_in, ctx->recup_base)))
      thumb_in[0] = '\0';

    /* Verify prior file still exists as a non-symlink regular file with matching size */
    {
      char check_path[3800];
      struct stat fst;
      int n = snprintf(check_path, sizeof(check_path), "%s/%s", prior_dir, rel_in);
      if(n < 0 || (size_t)n >= sizeof(check_path))
        continue;
#if defined(HAVE_LSTAT) && !defined(__MINGW32__) && !defined(DJGPP)
      if(lstat(check_path, &fst) != 0 || !S_ISREG(fst.st_mode))
        continue;
#else
      if(stat(check_path, &fst) != 0 || !S_ISREG(fst.st_mode))
        continue;
#endif
      if(fst.st_size < 0 || (uint64_t)fst.st_size != fsize)
        continue;
    }

    if(ctx->count == ctx->capacity)
    {
      const size_t new_cap = (ctx->capacity == 0u ? 256u : ctx->capacity * 2u);
      ph_report_entry_t *n = (ph_report_entry_t *)realloc(ctx->entries, new_cap * sizeof(ph_report_entry_t));
      if(n == NULL)
        break;
      ctx->entries = n;
      ctx->capacity = new_cap;
    }

    {
      char rebased[2200];
      const int64_t existing_idx = ph_ht_lookup_or_insert(ctx, digest, (uint32_t)ctx->count);
      const int is_dup = (existing_idx >= 0) ? 1 : 0;
      const int is_corrupted = (strcmp(status_in, "partial") == 0) ? 1 : 0;
      const unsigned int cat_id = ph_cat_id_from_name(cat_in, ext_in);
      ph_report_entry_t *ent = &ctx->entries[ctx->count++];

      memset(ent, 0, sizeof(*ent));
      ph_rebase_rel_path(prior_dir, ctx->report_dir, rel_in, rebased, sizeof(rebased));
      ent->rel_path = strdup(rebased);
      if(is_dup)
      {
        ctx->duplicate_count++;
        if((size_t)existing_idx < ctx->count - 1u && ctx->entries[existing_idx].rel_path != NULL)
          ent->duplicate_of = strdup(ctx->entries[existing_idx].rel_path);
        else if(dup_of_in[0] != '\0')
        {
          char rebased_dup[2200];
          ph_rebase_rel_path(prior_dir, ctx->report_dir, dup_of_in, rebased_dup, sizeof(rebased_dup));
          ent->duplicate_of = strdup(rebased_dup);
        }
      }
      else
      {
        ctx->unique_count++;
      }
      if(cam_in[0] != '\0')
        ent->camera = strdup(cam_in);
      if(thumb_in[0] != '\0')
      {
        char tchk[2200];
        if(snprintf(tchk, sizeof(tchk), "%s/%s", prior_dir, thumb_in) < (int)sizeof(tchk) && ph_file_exists(tchk))
        {
          char rebased_t[2200];
          ph_rebase_rel_path(prior_dir, ctx->report_dir, thumb_in, rebased_t, sizeof(rebased_t));
          ent->thumb_rel = strdup(rebased_t);
        }
      }
      if(time_in[0] != '\0')
        snprintf(ent->captured, sizeof(ent->captured), "%s", time_in);
      snprintf(ent->ext, sizeof(ent->ext), "%s", ext_in);
      memcpy(ent->digest, digest, 32u);
      ent->size = fsize;
      ent->disk_offset = foff;
      ent->sector = fsec;
      ent->width = (uint32_t)fw;
      ent->height = (uint32_t)fh;
      ent->category = (uint8_t)cat_id;
      ent->is_corrupted = (uint8_t)is_corrupted;
      ent->is_duplicate = (uint8_t)is_dup;
      if(is_corrupted || strcmp(integrity_in, "partial") == 0)
        ent->integrity_tier = 0u;
      else if(strcmp(integrity_in, "header-only") == 0)
        ent->integrity_tier = 1u;
      else if(strcmp(integrity_in, "structure") == 0)
        ent->integrity_tier = 2u;
      else
        ent->integrity_tier = 3u;

      ctx->total_bytes += ent->size;
      ctx->cat_counts[cat_id]++;
      ctx->cat_bytes[cat_id] += ent->size;
      if(is_corrupted)
        ctx->corrupted_count++;
      ctx->resumed_count++;
      loaded++;
    }
  }
  if(*p != ']')
  {
    free(buf);
    return -1;
  }

  free(buf);
  return loaded;
}

unsigned int ph_report_load_prior_session(ph_report_ctx_t *ctx,
                                          const char *expected_device,
                                          uint64_t expected_part_offset,
                                          unsigned int current_dir_num,
                                          int is_resumed)
{
  if(ctx == NULL)
    return 0u;

  /* 1. If a manifest already exists in the exact active report directory, preserve matching
   *    entries or back up any corrupt / different-device dossier to .prev before writing. */
  if(ph_file_exists(ctx->manifest_path))
  {
    const int n = ph_report_load_manifest_from_dir(ctx, ctx->report_dir, expected_device, expected_part_offset, 1);
    if(n < 0)
    {
      log_warning("Existing manifest '%s' %s; backing up prior dossier to .prev\n",
                  ctx->manifest_path, (n == -2 ? "belongs to a different device/partition" : "could not be parsed"));
      (void)ph_backup_file_prev(ctx->manifest_path);
      (void)ph_backup_file_prev(ctx->html_path);
      (void)ph_backup_file_prev(ctx->sha256_path);
    }
    else if(n > 0)
    {
      log_info("Preserved %d prior dossier entries from %s\n", n, ctx->report_dir);
    }
    return ctx->resumed_count;
  }

  /* 2. On session resume into a new recup_dir.<N>, inherit from the latest matching sibling */
  if(is_resumed && current_dir_num > 1u)
  {
    unsigned int prev;
    for(prev = current_dir_num - 1u; prev >= 1u; prev--)
    {
      char prior_dir[1600];
      char prior_manifest[1700];
      snprintf(prior_dir, sizeof(prior_dir), "%s.%u", ctx->recup_base, prev);
      snprintf(prior_manifest, sizeof(prior_manifest), "%s/recovery_manifest.json", prior_dir);
      if(ph_file_exists(prior_manifest))
      {
        const int n = ph_report_load_manifest_from_dir(ctx, prior_dir, expected_device, expected_part_offset, 1);
        if(n == -1)
        {
          log_warning("Prior sibling manifest '%s' is unreadable or corrupt; skipping.\n", prior_manifest);
        }
        else if(n > 0)
        {
          log_info("Resumed recovery dossier from %s (%d prior files preserved).\n", prior_dir, n);
          break;
        }
      }
      if(prev == 1u)
        break;
    }
  }
  return ctx->resumed_count;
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

static struct tm *ph_localtime_safe(const time_t *t, struct tm *out)
{
#if defined(__MINGW32__) || defined(_WIN32)
  const struct tm *p = localtime(t);
  if(p == NULL)
    return NULL;
  *out = *p;
  return out;
#else
  return localtime_r(t, out);
#endif
}

static int ph_mkdir_cached(ph_report_ctx_t *ctx, const char *path)
{
  unsigned int i;
  for(i = 0u; i < ctx->dir_cache_count; i++)
  {
    if(strcmp(ctx->dir_cache[i], path) == 0)
      return 0;
  }
  if(ph_mkdir_one(path) != 0)
    return -1;
  if(ctx->dir_cache_count < PH_DIR_CACHE_MAX)
  {
    snprintf(ctx->dir_cache[ctx->dir_cache_count], sizeof(ctx->dir_cache[0]), "%s", path);
    ctx->dir_cache_count++;
  }
  return 0;
}

static int ph_move_file(ph_report_ctx_t *ctx, const char *src, const char *dst)
{
  if(rename(src, dst) == 0)
    return 0;
  if(errno != EXDEV || ctx == NULL || ctx->io_buf == NULL)
    return -1;
  /* Cross-filesystem fallback (e.g. after ENOSPC destination switch): copy + unlink */
  {
    FILE *in = fopen(src, "rb");
    FILE *out;
    size_t n;
    int ok = 1;
    if(in == NULL)
      return -1;
    out = fopen(dst, "wb");
    if(out == NULL)
    {
      fclose(in);
      return -1;
    }
    while((n = fread(ctx->io_buf, 1u, ctx->io_buf_size, in)) > 0u)
    {
      if(fwrite(ctx->io_buf, 1u, n, out) != n)
      {
        ok = 0;
        break;
      }
    }
    if(ferror(in) || ferror(out) || fflush(out) != 0)
      ok = 0;
    if(fclose(out) != 0)
      ok = 0;
    fclose(in);
    if(!ok)
    {
      (void)unlink(dst);
      return -1;
    }
    (void)unlink(src);
    return 0;
  }
}

static void ph_organize_move(ph_report_ctx_t *ctx, file_recovery_t *file_recovery,
                             unsigned int cat_id, const char *captured_date)
{
  char target_dir[1800];
  char target_path[2048];
  const char *base = ph_basename(file_recovery->filename);
  const char *cat_dir = ph_cat_names[cat_id < PH_CAT_COUNT ? cat_id : PH_CAT_OTHER];
  int has_ym = 0;
  int year = 0, mon = 0;

  /* Prefer exact camera wall-clock date so photos never shift across month boundaries by UTC offset */
  if(captured_date != NULL && strlen(captured_date) >= 7u && captured_date[4] == '-')
  {
    const int cy = ph_parse_digits(captured_date, 4);
    const int cm = ph_parse_digits(captured_date + 5, 2);
    if(cy >= 1970 && cy <= 2099 && cm >= 1 && cm <= 12)
    {
      year = cy;
      mon = cm;
      has_ym = 1;
    }
  }
  if(!has_ym && file_recovery->time != 0 && file_recovery->time != (time_t)-1)
  {
    struct tm tm_buf;
    struct tm *tm_p = ph_localtime_safe(&file_recovery->time, &tm_buf);
    if(tm_p != NULL && tm_p->tm_year + 1900 >= 1980 && tm_p->tm_year + 1900 <= 2099)
    {
      year = tm_p->tm_year + 1900;
      mon = tm_p->tm_mon + 1;
      has_ym = 1;
    }
  }

  snprintf(target_dir, sizeof(target_dir), "%s/%s", ctx->report_dir, cat_dir);
  if(ph_mkdir_cached(ctx, target_dir) != 0)
    return;

  if(has_ym)
  {
    char ym_dir[1850];
    snprintf(ym_dir, sizeof(ym_dir), "%s/%04d-%02d", target_dir, year, mon);
    if(ph_mkdir_cached(ctx, ym_dir) == 0)
      snprintf(target_dir, sizeof(target_dir), "%s", ym_dir);
  }

  snprintf(target_path, sizeof(target_path), "%s/%s", target_dir, base);
  if(strcmp(target_path, file_recovery->filename) == 0)
    return;

  if(ph_file_exists(target_path))
  {
    const char *dot = strrchr(base, '.');
    unsigned int seq;
    int found_slot = 0;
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
      {
        found_slot = 1;
        break;
      }
    }
    if(!found_slot)
      return; /* Refuse to overwrite existing file if all collision suffixes are exhausted */
  }

  if(ph_move_file(ctx, file_recovery->filename, target_path) == 0)
  {
    if(file_recovery->time != 0 && file_recovery->time != (time_t)-1)
      set_date(target_path, file_recovery->time, file_recovery->time);
    snprintf(file_recovery->filename, sizeof(file_recovery->filename), "%s", target_path);
  }
}

static int ph_open_atomic_tmp(const char *dest_path, char *tmp_path, size_t tmp_sz, FILE **out_fp);
static int ph_commit_atomic_tmp(FILE *fp, const char *tmp_path, const char *dest_path);

#define PH_RAW_THUMB_MIN 128u
#define PH_RAW_THUMB_MAX (4u * 1024u * 1024u)

typedef struct {
  uint64_t off;
  uint32_t len;
} ph_thumb_cand_t;

static void ph_thumb_consider(ph_thumb_cand_t *best, uint64_t off, uint64_t len, uint64_t fsize)
{
  if(len < PH_RAW_THUMB_MIN || len > PH_RAW_THUMB_MAX || off >= fsize || len > fsize - off)
    return;
  /* Prefer a crisp medium preview (e.g. 20 KiB - 1 MiB) over tiny 5 KiB thumbs,
   * otherwise take the largest valid preview <= 4 MiB. */
  if(best->len == 0 || (uint32_t)len > best->len)
  {
    best->off = off;
    best->len = (uint32_t)len;
  }
}

static void ph_tiff_find_thumb_ifd(FILE *fp, uint64_t fsize, uint32_t ifd_off, int le,
                                   int depth, uint32_t visited[32], unsigned int *nvisited,
                                   ph_thumb_cand_t *best)
{
  unsigned char cnt_buf[2];
  unsigned char ent[12];
  uint16_t count, i;
  uint32_t jpeg_off = 0, jpeg_len = 0;
  uint32_t strip_off = 0, strip_len = 0;
  uint32_t comp = 0;
  uint32_t sub_ifds[8];
  unsigned int n_sub = 0;

  if(depth > 4 || ifd_off < 8u || (uint64_t)ifd_off + 2ULL > fsize)
    return;
  for(i = 0; i < *nvisited; i++)
    if(visited[i] == ifd_off)
      return;
  if(*nvisited < 32u)
    visited[(*nvisited)++] = ifd_off;

  if(my_fseek(fp, (int64_t)ifd_off, SEEK_SET) != 0 || fread(cnt_buf, 1u, 2u, fp) != 2u)
    return;
  count = ph_tiff_u16(cnt_buf, le);
  if(count > 256u)
    count = 256u;

  for(i = 0; i < count; i++)
  {
    const uint64_t eoff = (uint64_t)ifd_off + 2ULL + (uint64_t)i * 12ULL;
    uint16_t tag, type;
    uint32_t cnt, val_off;
    if(eoff + 12ULL > fsize)
      break;
    if(my_fseek(fp, (int64_t)eoff, SEEK_SET) != 0 || fread(ent, 1u, 12u, fp) != 12u)
      break;
    tag = ph_tiff_u16(ent, le);
    type = ph_tiff_u16(ent + 2u, le);
    cnt = ph_tiff_u32(ent + 4u, le);
    val_off = ph_tiff_u32(ent + 8u, le);

    if(tag == 0x0201u && cnt == 1u && (type == 4u || type == 3u))
      jpeg_off = (type == 3u) ? ph_tiff_u16(ent + 8u, le) : val_off;
    else if(tag == 0x0202u && cnt == 1u && (type == 4u || type == 3u))
      jpeg_len = (type == 3u) ? ph_tiff_u16(ent + 8u, le) : val_off;
    else if(tag == 0x0103u && cnt == 1u && (type == 3u || type == 4u))
      comp = (type == 3u) ? ph_tiff_u16(ent + 8u, le) : val_off;
    else if(tag == 0x0111u && cnt == 1u && (type == 4u || type == 3u))
      strip_off = (type == 3u) ? ph_tiff_u16(ent + 8u, le) : val_off;
    else if(tag == 0x0117u && cnt == 1u && (type == 4u || type == 3u))
      strip_len = (type == 3u) ? ph_tiff_u16(ent + 8u, le) : val_off;
    else if(tag == 0x002Eu && type == 7u && cnt >= PH_RAW_THUMB_MIN) /* Panasonic RW2 JpgFromRaw */
      ph_thumb_consider(best, val_off, cnt, fsize);
    else if(tag == 0x014Au && (type == 4u || type == 13u) && cnt >= 1u)
    {
      if(cnt == 1u)
      {
        if(n_sub < 8u) sub_ifds[n_sub++] = val_off;
      }
      else
      {
        unsigned char sbuf[32];
        const uint32_t take = (cnt < 8u) ? cnt : 8u;
        if((uint64_t)val_off + (uint64_t)take * 4ULL <= fsize &&
           my_fseek(fp, (int64_t)val_off, SEEK_SET) == 0 &&
           fread(sbuf, 1u, (size_t)take * 4u, fp) == (size_t)take * 4u)
        {
          uint32_t k;
          for(k = 0; k < take && n_sub < 8u; k++)
            sub_ifds[n_sub++] = ph_tiff_u32(sbuf + (size_t)k * 4u, le);
        }
      }
    }
  }

  if(jpeg_off > 0 && jpeg_len > 0)
    ph_thumb_consider(best, jpeg_off, jpeg_len, fsize);
  if((comp == 6u || comp == 7u) && strip_off > 0 && strip_len > 0)
    ph_thumb_consider(best, strip_off, strip_len, fsize);

  {
    unsigned int k;
    for(k = 0; k < n_sub; k++)
      ph_tiff_find_thumb_ifd(fp, fsize, sub_ifds[k], le, depth + 1, visited, nvisited, best);
  }

  /* Walk chained top-level IFDs (IFD1 thumbnail, CR2 IFD1/IFD2, etc.) */
  if(depth == 0)
  {
    unsigned char nb[4];
    const uint64_t next_ptr = (uint64_t)ifd_off + 2ULL + (uint64_t)count * 12ULL;
    if(next_ptr + 4ULL <= fsize && my_fseek(fp, (int64_t)next_ptr, SEEK_SET) == 0 &&
       fread(nb, 1u, 4u, fp) == 4u)
    {
      const uint32_t next_ifd = ph_tiff_u32(nb, le);
      if(next_ifd >= 8u && next_ifd != ifd_off)
        ph_tiff_find_thumb_ifd(fp, fsize, next_ifd, le, 0, visited, nvisited, best);
    }
  }
}

static void ph_cr3_scan_boxes_for_thumb(FILE *fp, uint64_t start, uint64_t end, int depth, ph_thumb_cand_t *best)
{
  static const unsigned char uuid_cmt[16]  = {0x85,0xc0,0xb6,0x87,0x82,0x0f,0x11,0xe0,0x81,0x11,0xf4,0xce,0x46,0x2b,0x6a,0x48};
  static const unsigned char uuid_prvw[16] = {0xea,0xf4,0x2b,0x5e,0x1c,0x98,0x4b,0x88,0xb9,0xfb,0xb7,0xdc,0x40,0x6e,0x4d,0x16};
  uint64_t pos = start;
  unsigned int iter = 0;

  if(depth > 3)
    return;
  while(pos + 8ULL <= end && iter++ < 64u)
  {
    unsigned char hdr[16];
    uint64_t bsize;
    uint64_t bhdr = 8ULL;
    if(my_fseek(fp, (int64_t)pos, SEEK_SET) != 0 || fread(hdr, 1u, 8u, fp) != 8u)
      break;
    bsize = td_read_be32(hdr);
    if(bsize == 1ULL)
    {
      if(pos + 16ULL > end || fread(hdr + 8u, 1u, 8u, fp) != 8u)
        break;
      bsize = td_read_be64(hdr + 8u);
      bhdr = 16ULL;
    }
    else if(bsize == 0ULL)
      bsize = end - pos;
    if(bsize < bhdr || bsize > end - pos)
      break;

    if(memcmp(hdr + 4u, "moov", 4u) == 0)
    {
      ph_cr3_scan_boxes_for_thumb(fp, pos + bhdr, pos + bsize, depth + 1, best);
    }
    else if(memcmp(hdr + 4u, "uuid", 4u) == 0 && bsize >= bhdr + 24ULL)
    {
      unsigned char u[16];
      if(my_fseek(fp, (int64_t)(pos + bhdr), SEEK_SET) == 0 && fread(u, 1u, 16u, fp) == 16u)
      {
        if(memcmp(u, uuid_cmt, 16u) == 0 || memcmp(u, uuid_prvw, 16u) == 0)
          ph_cr3_scan_boxes_for_thumb(fp, pos + bhdr + 16ULL, pos + bsize, depth + 1, best);
      }
    }
    else if(memcmp(hdr + 4u, "PRVW", 4u) == 0 || memcmp(hdr + 4u, "THMB", 4u) == 0)
    {
      unsigned char probe[48];
      const uint64_t plen = bsize - bhdr;
      const size_t ptake = (plen < sizeof(probe)) ? (size_t)plen : sizeof(probe);
      if(ptake >= 8u && my_fseek(fp, (int64_t)(pos + bhdr), SEEK_SET) == 0 &&
         fread(probe, 1u, ptake, fp) == ptake)
      {
        size_t j;
        for(j = 0; j + 3u <= ptake; j++)
        {
          if(probe[j] == 0xFFu && probe[j + 1u] == 0xD8u && probe[j + 2u] == 0xFFu)
          {
            ph_thumb_consider(best, pos + bhdr + j, plen - j, end);
            break;
          }
        }
      }
    }
    pos += bsize;
  }
}

static int ph_extract_raw_thumb(ph_report_ctx_t *ctx, const char *raw_path,
                                const uint8_t digest[32], char *out_rel, size_t out_rel_sz)
{
  FILE *fp;
  unsigned char hdr[96];
  size_t hn;
  uint64_t fsize;
  ph_thumb_cand_t best;
  char hex[65];
  char thumbs_dir[1700];
  char dst_path[1800];
  char tmp_path[1900];
  unsigned char *jbuf = NULL;
  size_t jlen;
  FILE *ofp = NULL;
  struct stat st;

  out_rel[0] = '\0';
  if(ctx == NULL || raw_path == NULL || raw_path[0] == '\0')
    return 0;

  ph_sha256_hex(digest, hex);
  hex[16] = '\0';
  snprintf(out_rel, out_rel_sz, "thumbs/%s.jpg", hex);
  snprintf(thumbs_dir, sizeof(thumbs_dir), "%s/thumbs", ctx->report_dir);
  snprintf(dst_path, sizeof(dst_path), "%s/%s", ctx->report_dir, out_rel);

  /* Reuse already-extracted thumbnail for duplicate RAW content */
  if(ph_file_exists(dst_path))
    return 1;

  if(stat(raw_path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)PH_RAW_THUMB_MIN)
  {
    out_rel[0] = '\0';
    return 0;
  }
  fsize = (uint64_t)st.st_size;

  fp = fopen(raw_path, "rb");
  if(fp == NULL)
  {
    out_rel[0] = '\0';
    return 0;
  }
  hn = fread(hdr, 1u, sizeof(hdr), fp);
  memset(&best, 0, sizeof(best));

  if(hn >= 92u && memcmp(hdr, "FUJIFILMCCD-RAW ", 16u) == 0)
  {
    const uint32_t joff = td_read_be32(hdr + 84u);
    const uint32_t jsz  = td_read_be32(hdr + 88u);
    ph_thumb_consider(&best, joff, jsz, fsize);
  }
  else if(hn >= 16u && memcmp(hdr + 4u, "ftyp", 4u) == 0 &&
          (memcmp(hdr + 8u, "crx ", 4u) == 0 || memcmp(hdr + 8u, "cr3 ", 4u) == 0))
  {
    ph_cr3_scan_boxes_for_thumb(fp, 0ULL, fsize, 0, &best);
  }
  else if(hn >= 16u && ((hdr[0] == 'I' && hdr[1] == 'I') || (hdr[0] == 'M' && hdr[1] == 'M')))
  {
    const int le = (hdr[0] == 'I');
    const uint16_t magic = ph_tiff_u16(hdr + 2u, le);
    if(magic == 42u || magic == 0x0055u || magic == 0x4F52u || magic == 0x5352u)
    {
      uint32_t visited[32];
      unsigned int nvisited = 0;
      const uint32_t ifd0 = ph_tiff_u32(hdr + 4u, le);
      ph_tiff_find_thumb_ifd(fp, fsize, ifd0, le, 0, visited, &nvisited, &best);
    }
  }

  if(best.len < PH_RAW_THUMB_MIN || best.len > PH_RAW_THUMB_MAX)
  {
    fclose(fp);
    out_rel[0] = '\0';
    return 0;
  }

  jbuf = (unsigned char *)malloc(best.len);
  if(jbuf == NULL)
  {
    fclose(fp);
    out_rel[0] = '\0';
    return 0;
  }
  if(my_fseek(fp, (int64_t)best.off, SEEK_SET) != 0 || fread(jbuf, 1u, best.len, fp) != best.len)
  {
    free(jbuf);
    fclose(fp);
    out_rel[0] = '\0';
    return 0;
  }
  fclose(fp);

  /* Validate JPEG SOI (FF D8 FF) and trim trailing padding after EOI (FF D9) */
  if(jbuf[0] != 0xFFu || jbuf[1] != 0xD8u || jbuf[2] != 0xFFu)
  {
    free(jbuf);
    out_rel[0] = '\0';
    return 0;
  }
  jlen = best.len;
  {
    size_t scan_lim = (jlen > 64u) ? (jlen - 64u) : 3u;
    size_t k;
    int found_eoi = 0;
    for(k = jlen; k >= scan_lim + 2u; k--)
    {
      if(jbuf[k - 2u] == 0xFFu && jbuf[k - 1u] == 0xD9u)
      {
        jlen = k;
        found_eoi = 1;
        break;
      }
    }
    if(!found_eoi)
    {
      free(jbuf);
      out_rel[0] = '\0';
      return 0;
    }
  }

  if(ph_mkdir_cached(ctx, thumbs_dir) != 0 ||
     ph_open_atomic_tmp(dst_path, tmp_path, sizeof(tmp_path), &ofp) != 0)
  {
    free(jbuf);
    out_rel[0] = '\0';
    return 0;
  }
  if(fwrite(jbuf, 1u, jlen, ofp) != jlen)
  {
    fclose(ofp);
    (void)unlink(tmp_path);
    free(jbuf);
    out_rel[0] = '\0';
    return 0;
  }
  if(ph_commit_atomic_tmp(ofp, tmp_path, dst_path) != 0)
  {
    free(jbuf);
    out_rel[0] = '\0';
    return 0;
  }
  free(jbuf);
  return 1;
}

int ph_report_record_file(ph_report_ctx_t *ctx,
                          file_recovery_t *file_recovery,
                          const struct ph_param *params,
                          int is_corrupted)
{
  uint8_t digest[32];
  ph_media_meta_t meta;
  char ext[24];
  char rel[2048];
  unsigned int cat_id;
  int64_t existing_idx;
  int is_dup = 0;
  int hashed_from_stream = 0;
  ph_report_entry_t *ent;

  if(ctx == NULL || file_recovery == NULL || file_recovery->filename[0] == '\0')
  {
    ph_report_stream_abort(ctx);
    return 0;
  }

  if(ctx->stream_active &&
     ctx->stream_start == file_recovery->location.start &&
     file_recovery->file_size >= ctx->stream_hashed &&
     file_recovery->file_size <= ctx->stream_hashed + (uint64_t)ctx->stream_tail_len)
  {
    const size_t rem = (size_t)(file_recovery->file_size - ctx->stream_hashed);
    const size_t hdr_n = (file_recovery->file_size < (uint64_t)ctx->stream_hdr_len)
                         ? (size_t)file_recovery->file_size : ctx->stream_hdr_len;
    ph_heic_exif_loc_t heic_loc;
    memset(&heic_loc, 0, sizeof(heic_loc));
    if(rem > 0u)
      ph_sha256_update(&ctx->stream_sha, ctx->stream_tail, rem);
    ph_sha256_final(&ctx->stream_sha, digest);
    ph_extract_media_meta_ex(ctx->stream_hdr, hdr_n, &meta, &heic_loc);
    if(file_recovery->file_size > (uint64_t)hdr_n &&
       ph_stream_needs_seek(ctx->stream_hdr, hdr_n, &meta, &heic_loc))
    {
      FILE *fp = fopen(file_recovery->filename, "rb");
      if(fp != NULL)
      {
        ph_inspect_file_seek(fp, file_recovery->file_size, ctx->stream_hdr, hdr_n,
                             ctx->io_buf, ctx->io_buf_size, &heic_loc, &meta);
        fclose(fp);
      }
    }
    ctx->stream_active = 0;
    hashed_from_stream = 1;
  }
  else
  {
    ctx->stream_active = 0;
  }

  if(!hashed_from_stream &&
     ph_hash_and_inspect_file(ctx, file_recovery->filename, digest, &meta) != 0)
    return 0;

  /* Grow entries array BEFORE inserting into hash table so OOM cannot leave stale indices */
  if(ctx->count == ctx->capacity)
  {
    const size_t new_cap = (ctx->capacity == 0u ? 256u : ctx->capacity * 2u);
    ph_report_entry_t *n = (ph_report_entry_t *)realloc(ctx->entries, new_cap * sizeof(ph_report_entry_t));
    if(n == NULL)
      return 0;
    ctx->entries = n;
    ctx->capacity = new_cap;
  }

  ph_compute_rel_path(ctx->report_dir, ctx->recup_base, file_recovery->filename, rel, sizeof(rel));
  existing_idx = ph_ht_lookup_or_insert(ctx, digest, (uint32_t)ctx->count);
  if(existing_idx >= 0)
  {
    const int same_path = ((size_t)existing_idx < ctx->count &&
                           ctx->entries[existing_idx].rel_path != NULL &&
                           strcmp(ctx->entries[existing_idx].rel_path, rel) == 0);
    if(same_path)
      return 0; /* Already recorded at this exact path; never unlink the only copy */
    is_dup = 1;
    ctx->duplicate_count++;
    if(ctx->dedup)
    {
      if(unlink(file_recovery->filename) == 0)
      {
        ctx->removed_count++;
        ctx->bytes_saved += file_recovery->file_size;
        return 1;
      }
      log_warning("Cannot unlink duplicate '%s': %s\n", file_recovery->filename, strerror(errno));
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
  {
    ph_organize_move(ctx, file_recovery, cat_id, meta.captured);
    ph_compute_rel_path(ctx->report_dir, ctx->recup_base, file_recovery->filename, rel, sizeof(rel));
  }

  ent = &ctx->entries[ctx->count++];
  memset(ent, 0, sizeof(*ent));
  ent->rel_path = strdup(rel);
  if(cat_id == PH_CAT_RAW)
  {
    char thumb_rel[128];
    if(ph_extract_raw_thumb(ctx, file_recovery->filename, digest, thumb_rel, sizeof(thumb_rel)))
      ent->thumb_rel = strdup(thumb_rel);
  }
  if(is_dup && existing_idx >= 0 && (size_t)existing_idx < ctx->count - 1u &&
     ctx->entries[existing_idx].rel_path != NULL)
    ent->duplicate_of = strdup(ctx->entries[existing_idx].rel_path);
  if(meta.camera[0] != '\0')
    ent->camera = strdup(meta.camera);
  if(meta.captured[0] != '\0')
    snprintf(ent->captured, sizeof(ent->captured), "%s", meta.captured);
  ent->width = meta.width;
  ent->height = meta.height;
  snprintf(ent->ext, sizeof(ent->ext), "%s", ext);
  memcpy(ent->digest, digest, 32u);
  ent->size = file_recovery->file_size;
  ent->disk_offset = file_recovery->location.start;
  ent->sector = (params != NULL && params->disk != NULL && params->disk->sector_size > 0)
                ? (file_recovery->location.start / params->disk->sector_size)
                : (file_recovery->location.start / 512ULL);
  ent->mtime = file_recovery->time;
  ent->category = (uint8_t)cat_id;
  ent->is_corrupted = (uint8_t)(is_corrupted ? 1 : 0);
  ent->is_duplicate = (uint8_t)(is_dup ? 1 : 0);
  if(is_corrupted)
    ent->integrity_tier = 0u;
  else if(file_recovery->file_check != NULL)
    ent->integrity_tier = 3u;
  else if(file_recovery->data_check != NULL)
    ent->integrity_tier = 2u;
  else
    ent->integrity_tier = 1u;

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

static void ph_write_json_script_str(FILE *fp, const char *s)
{
  fputc('"', fp);
  if(s != NULL)
  {
    const unsigned char *p = (const unsigned char *)s;
    while(*p != '\0')
    {
      const unsigned char *run = p;
      while(*p >= 0x20u && *p < 0x7Fu &&
            *p != '"' && *p != '\\' && *p != '<' && *p != '>' && *p != '&')
        p++;
      if(p > run)
        fwrite(run, 1u, (size_t)(p - run), fp);
      if(*p == '\0')
        break;
      {
        const unsigned char c = *p;
        if(c < 0x80u)
        {
          switch(c)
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
            case 0x7Fu: fputs("\\u007f", fp); break;
            default:
              fprintf(fp, "\\u%04x", (unsigned int)c);
              break;
          }
          p++;
        }
        else if((c & 0xE0u) == 0xC0u && c >= 0xC2u &&
                p[1] != '\0' && (p[1] & 0xC0u) == 0x80u)
        {
          fwrite(p, 1u, 2u, fp);
          p += 2;
        }
        else if((c & 0xF0u) == 0xE0u &&
                p[1] != '\0' && (p[1] & 0xC0u) == 0x80u &&
                p[2] != '\0' && (p[2] & 0xC0u) == 0x80u &&
                !(c == 0xE0u && p[1] < 0xA0u) && !(c == 0xEDu && p[1] >= 0xA0u))
        {
          /* Escape JS line/paragraph separators U+2028 and U+2029 */
          if(c == 0xE2u && p[1] == 0x80u && (p[2] == 0xA8u || p[2] == 0xA9u))
            fputs(p[2] == 0xA8u ? "\\u2028" : "\\u2029", fp);
          else
            fwrite(p, 1u, 3u, fp);
          p += 3;
        }
        else if((c & 0xF8u) == 0xF0u && c <= 0xF4u &&
                p[1] != '\0' && (p[1] & 0xC0u) == 0x80u &&
                p[2] != '\0' && (p[2] & 0xC0u) == 0x80u &&
                p[3] != '\0' && (p[3] & 0xC0u) == 0x80u &&
                !(c == 0xF0u && p[1] < 0x90u) && !(c == 0xF4u && p[1] >= 0x90u))
        {
          fwrite(p, 1u, 4u, fp);
          p += 4;
        }
        else
        {
          fputs("\\ufffd", fp);
          p++;
        }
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

#define PH_HTML_MAX_FILES 25000u

static int ph_open_atomic_tmp(const char *dest_path, char *tmp_path, size_t tmp_sz, FILE **out_fp)
{
  *out_fp = NULL;
  if(dest_path == NULL || dest_path[0] == '\0' || tmp_path == NULL || tmp_sz < 16u)
    return -1;
#if !defined(__MINGW32__) && !defined(_WIN32) && !defined(DJGPP) && defined(HAVE_FCNTL_H)
  {
    struct stat st;
    unsigned int attempt;
    const unsigned long pid = (unsigned long)getpid();
#ifdef HAVE_LSTAT
    if(lstat(dest_path, &st) == 0 && (S_ISLNK(st.st_mode) || S_ISDIR(st.st_mode)))
      return -1;
#endif
    for(attempt = 0u; attempt < 32u; attempt++)
    {
      int fd;
      int n = snprintf(tmp_path, tmp_sz, "%s.tmp.%lu.%u", dest_path, pid, attempt);
      if(n < 0 || (size_t)n >= tmp_sz)
        return -1;
      {
        int flags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_NOFOLLOW
        flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
        flags |= O_CLOEXEC;
#endif
        fd = open(tmp_path, flags, 0644);
      }
      if(fd >= 0)
      {
        FILE *fp = fdopen(fd, "wb");
        if(fp == NULL)
        {
          close(fd);
          (void)unlink(tmp_path);
          return -1;
        }
        setvbuf(fp, NULL, _IOFBF, 262144u);
        *out_fp = fp;
        return 0;
      }
      if(errno != EEXIST)
        return -1;
    }
    return -1;
  }
#else
  {
    int n = snprintf(tmp_path, tmp_sz, "%s.tmp", dest_path);
    FILE *fp;
    if(n < 0 || (size_t)n >= tmp_sz)
      return -1;
    fp = fopen(tmp_path, "wb");
    if(fp == NULL)
      return -1;
    setvbuf(fp, NULL, _IOFBF, 262144u);
    *out_fp = fp;
    return 0;
  }
#endif
}

static int ph_commit_atomic_tmp(FILE *fp, const char *tmp_path, const char *dest_path)
{
  int ok = 1;
  if(fp == NULL)
    return -1;
  if(ferror(fp) || fflush(fp) != 0)
    ok = 0;
#if !defined(__MINGW32__) && !defined(_WIN32) && !defined(DJGPP)
  if(ok && fsync(fileno(fp)) != 0)
    ok = 0;
#endif
  if(fclose(fp) != 0)
    ok = 0;
  if(!ok)
  {
    (void)unlink(tmp_path);
    return -1;
  }
#if defined(__MINGW32__) || defined(_WIN32)
  (void)unlink(dest_path);
#endif
  if(rename(tmp_path, dest_path) != 0)
  {
    (void)unlink(tmp_path);
    return -1;
  }
  return 0;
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
  /* Locale-independent tenths-of-MB/s integer formatting so decimal point is always '.' */
  const uint64_t mb_x10 = (elapsed > 0 && part_size > 0)
                          ? ((part_size / 104858ULL) / (uint64_t)elapsed) : 0ULL;
  const size_t emit_count = (script_safe && ctx->count > PH_HTML_MAX_FILES) ? PH_HTML_MAX_FILES : ctx->count;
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
  fputs(",\n  \"case\": {\n    \"id\": ", fp);
  ph_write_json_script_str(fp, (options != NULL && options->case_id != NULL) ? options->case_id : "");
  fputs(",\n    \"examiner\": ", fp);
  ph_write_json_script_str(fp, (options != NULL && options->examiner != NULL) ? options->examiner : "");
  fputs(",\n    \"notes\": ", fp);
  ph_write_json_script_str(fp, (options != NULL && options->case_notes != NULL) ? options->case_notes : "");
  fputs("\n  },\n  \"device\": ", fp);
  ph_write_json_script_str(fp, (params != NULL && params->disk != NULL) ? params->disk->device : "");
  fputs(",\n  \"device_model\": ", fp);
  ph_write_json_script_str(fp, (params != NULL && params->disk != NULL && params->disk->model != NULL) ? params->disk->model : "");
  fputs(",\n  \"device_serial\": ", fp);
  ph_write_json_script_str(fp, (params != NULL && params->disk != NULL && params->disk->serial_no != NULL) ? params->disk->serial_no : "");
  fprintf(fp, ",\n  \"device_size_bytes\": %llu",
          (unsigned long long)((params != NULL && params->disk != NULL) ? params->disk->disk_size : 0ULL));
  fprintf(fp, ",\n  \"sector_size\": %u",
          (params != NULL && params->disk != NULL && params->disk->sector_size > 0) ? params->disk->sector_size : 512u);
  fprintf(fp, ",\n  \"partition_offset\": %llu",
          (unsigned long long)((params != NULL && params->partition != NULL) ? params->partition->part_offset : 0ULL));
  fprintf(fp, ",\n  \"partition_size\": %llu", (unsigned long long)part_size);
  fprintf(fp, ",\n  \"blocksize\": %u", (params != NULL ? params->blocksize : 512u));
  fprintf(fp, ",\n  \"elapsed_sec\": %lld", elapsed);
  fprintf(fp, ",\n  \"throughput_mb_s\": %llu.%u", (unsigned long long)(mb_x10 / 10ULL), (unsigned int)(mb_x10 % 10ULL));
  fprintf(fp, ",\n  \"dedup_enabled\": %s", (options != NULL && options->dedup ? "true" : "false"));
  fprintf(fp, ",\n  \"organize_enabled\": %s", (options != NULL && options->organize ? "true" : "false"));
  fputs(",\n  \"mapfile\": ", fp);
  ph_write_json_script_str(fp, (options != NULL && options->mapfile_path != NULL) ? options->mapfile_path : "");
  fputs(",\n  \"summary\": {\n", fp);
  fprintf(fp, "    \"files_recovered\": %zu,\n", ctx->count);
  if(script_safe && ctx->count > PH_HTML_MAX_FILES)
  {
    fprintf(fp, "    \"files_embedded\": %zu,\n", emit_count);
    fprintf(fp, "    \"files_omitted\": %zu,\n", ctx->count - emit_count);
  }
  fprintf(fp, "    \"prior_files_preserved\": %u,\n", ctx->resumed_count);
  fprintf(fp, "    \"unique_files\": %u,\n", ctx->unique_count);
  fprintf(fp, "    \"duplicates_found\": %u,\n", ctx->duplicate_count);
  fprintf(fp, "    \"duplicates_removed\": %u,\n", ctx->removed_count);
  fprintf(fp, "    \"total_bytes\": %llu,\n", (unsigned long long)ctx->total_bytes);
  fprintf(fp, "    \"bytes_saved\": %llu,\n", (unsigned long long)ctx->bytes_saved);
  fprintf(fp, "    \"corrupted_saved\": %u\n", ctx->corrupted_count);
  fputs("  }", fp);
  if(params != NULL && (params->diag_valid || params->io_bad_sectors > 0ULL))
  {
    fputs(",\n  \"scan_diagnostics\": {\n", fp);
    fprintf(fp, "    \"bad_sectors\": %llu", (unsigned long long)params->io_bad_sectors);
    if(params->diag_valid)
    {
      const unsigned int z10 = (unsigned int)(params->diag_zero_pct * 10.0 + 0.5);
      const unsigned int f10 = (unsigned int)(params->diag_ff_pct * 10.0 + 0.5);
      const unsigned int e100 = (unsigned int)(params->diag_entropy_bits * 100.0 + 0.5);
      fprintf(fp, ",\n    \"zero_pct\": %u.%u,\n    \"ff_pct\": %u.%u,\n    \"entropy_bits\": %u.%02u",
              z10 / 10u, z10 % 10u, f10 / 10u, f10 % 10u, e100 / 100u, e100 % 100u);
    }
    if(params->diag_cause != NULL)
    {
      fputs(",\n    \"likely_cause\": ", fp);
      ph_write_json_script_str(fp, params->diag_cause);
      fputs(",\n    \"summary\": ", fp);
      ph_write_json_script_str(fp, params->diag_summary);
      fputs(",\n    \"hint\": ", fp);
      ph_write_json_script_str(fp, params->diag_hint);
    }
    fputs("\n  }", fp);
  }
  fputs(",\n  \"by_category\": {", fp);
  for(i = 0; i < PH_CAT_COUNT; i++)
  {
    if(i > 0)
      fputc(',', fp);
    fprintf(fp, "\n    \"%s\": {\"label\": \"%s\", \"count\": %u, \"bytes\": %llu}",
            ph_cat_names[i], ph_cat_labels[i], ctx->cat_counts[i],
            (unsigned long long)ctx->cat_bytes[i]);
  }
  fputs("\n  },\n  \"by_extension\": {", fp);
  if(ctx->count > 0u)
  {
    if(ph_report_write_by_extension(fp, ctx) > 0)
      first_ext = 0;
  }
  else if(params != NULL && params->file_stats != NULL)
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
  for(k = 0; k < emit_count; k++)
  {
    const ph_report_entry_t *e = &ctx->entries[k];
    const char *rel = e->rel_path ? e->rel_path : "";
    char hex[65];
    char ts[32];
    if(ferror(fp))
      break;
    ph_sha256_hex(e->digest, hex);
    if(e->captured[0] != '\0')
      snprintf(ts, sizeof(ts), "%s", e->captured);
    else
      ph_format_utc(e->mtime, ts, sizeof(ts));
    if(k > 0)
      fputc(',', fp);
    fputs(script_safe ? "\n{" : "\n    {", fp);
    fputs("\"path\":", fp); ph_write_json_script_str(fp, rel);
    fputs(",\"name\":", fp); ph_write_json_script_str(fp, ph_basename(rel));
    fputs(",\"ext\":", fp); ph_write_json_script_str(fp, e->ext);
    fprintf(fp, ",\"cat\":\"%s\"", ph_cat_names[e->category < PH_CAT_COUNT ? e->category : PH_CAT_OTHER]);
    fprintf(fp, ",\"size\":%llu,\"offset\":%llu,\"sector\":%llu",
            (unsigned long long)e->size,
            (unsigned long long)e->disk_offset,
            (unsigned long long)e->sector);
    fputs(",\"time\":", fp); ph_write_json_script_str(fp, ts);
    if(e->camera != NULL)
    {
      fputs(",\"camera\":", fp);
      ph_write_json_script_str(fp, e->camera);
    }
    if(e->width > 0 && e->height > 0)
      fprintf(fp, ",\"w\":%u,\"h\":%u", e->width, e->height);
    if(e->thumb_rel != NULL)
    {
      fputs(",\"thumb\":", fp);
      ph_write_json_script_str(fp, e->thumb_rel);
    }
    fprintf(fp, ",\"sha256\":\"%s\"", hex);
    fprintf(fp, ",\"status\":\"%s\"", e->is_corrupted ? "partial" : "verified");
    {
      static const char *const tier_names[4] = { "partial", "header-only", "structure", "verified" };
      const unsigned int tier = e->is_corrupted ? 0u : (e->integrity_tier <= 3u ? e->integrity_tier : 3u);
      fprintf(fp, ",\"integrity\":\"%s\"", tier_names[tier]);
    }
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
  char tmp_path[1800];
  FILE *fp = NULL;
  size_t k;
  if(ph_open_atomic_tmp(ctx->sha256_path, tmp_path, sizeof(tmp_path), &fp) != 0)
    return -1;
  for(k = 0; k < ctx->count; k++)
  {
    const ph_report_entry_t *e = &ctx->entries[k];
    char hex[65];
    if(ferror(fp))
      break;
    ph_sha256_hex(e->digest, hex);
    fprintf(fp, "%s  %s\n", hex, e->rel_path ? e->rel_path : "");
  }
  return ph_commit_atomic_tmp(fp, tmp_path, ctx->sha256_path);
}

static int ph_write_manifest_json(const ph_report_ctx_t *ctx,
                                  const struct ph_param *params,
                                  const struct ph_options *options,
                                  time_t end_time)
{
  char tmp_path[1800];
  FILE *fp = NULL;
  if(ph_open_atomic_tmp(ctx->manifest_path, tmp_path, sizeof(tmp_path), &fp) != 0)
    return -1;
  ph_write_manifest_body(fp, ctx, params, options, end_time, 0);
  return ph_commit_atomic_tmp(fp, tmp_path, ctx->manifest_path);
}

static int ph_write_html_report(const ph_report_ctx_t *ctx,
                                const struct ph_param *params,
                                const struct ph_options *options,
                                time_t end_time)
{
  char tmp_path[1800];
  FILE *fp = NULL;
  char total_str[32], saved_str[32], part_str[32], utc_str[32], dur_str[32];
  const long long elapsed = (params != NULL && end_time >= params->real_start_time)
                            ? (long long)(end_time - params->real_start_time) : 0LL;
  const uint64_t part_size = (params != NULL && params->partition != NULL) ? params->partition->part_size : 0ULL;
  const char *dev = (params != NULL && params->disk != NULL && params->disk->device != NULL) ? params->disk->device : "Unknown media";
  const char *model = (params != NULL && params->disk != NULL && params->disk->model != NULL) ? params->disk->model : "";
  const char *serial = (params != NULL && params->disk != NULL && params->disk->serial_no != NULL) ? params->disk->serial_no : "";
  const char *case_id = (options != NULL && options->case_id != NULL) ? options->case_id : "";
  const char *examiner = (options != NULL && options->examiner != NULL) ? options->examiner : "";
  const char *notes = (options != NULL && options->case_notes != NULL) ? options->case_notes : "";

  if(ph_open_atomic_tmp(ctx->html_path, tmp_path, sizeof(tmp_path), &fp) != 0)
    return -1;

  ph_format_bytes(ctx->total_bytes, total_str, sizeof(total_str));
  ph_format_bytes(ctx->bytes_saved, saved_str, sizeof(saved_str));
  ph_format_bytes(part_size, part_str, sizeof(part_str));
  ph_format_utc(end_time, utc_str, sizeof(utc_str));
  snprintf(dur_str, sizeof(dur_str), "%02lld:%02lld:%02lld",
           elapsed / 3600LL, (elapsed / 60LL) % 60LL, elapsed % 60LL);

  fputs("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
        "<meta name=\"color-scheme\" content=\"light dark\">\n"
        "<script>try{const s=localStorage.getItem('color-scheme');if(s==='light'||s==='dark')document.querySelector('meta[name=\"color-scheme\"]').content=s;}catch{}</script>\n"
        "<meta name=\"description\" content=\"Offline forensic file recovery report generated by PhotoRec-NG with SHA-256 verification.\">\n"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; connect-src 'self'; img-src 'self' data:; media-src 'self'; frame-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'none';\">\n"
        "<link rel=\"icon\" type=\"image/svg+xml\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%232d6a4f'/%3E%3Cpath d='M8 11h16v3H8zm0 6h11v3H8zm13 0h3v3h-3z' fill='%23ffffff'/%3E%3C/svg%3E\">\n"
        "<title>Recovery Dossier &mdash; PhotoRec-NG</title>\n<style>\n"
        ":root{color-scheme:light dark;"
        "--bg-l:#f6f7f9;--bg-d:#0e1216;--card-l:#ffffff;--card-d:#151b22;--ink-l:#14181f;--ink-d:#eef2f6;"
        "--muted-l:#525b68;--muted-d:#9aa5b4;--line-l:#e2e6ec;--line-d:#26303d;"
        "--accent-l:#2d6a4f;--accent-d:#74c69d;--accent-h-l:#23533d;--accent-h-d:#8fd4b2;"
        "--accent-soft-l:rgba(45,106,79,0.11);--accent-soft-d:rgba(116,198,157,0.14);"
        "--on-accent-l:#ffffff;--on-accent-d:#0c1f17;--warn-l:#8a4f00;--warn-d:#f0b45a;"
        "--warn-bg-l:rgba(154,91,0,0.10);--warn-bg-d:rgba(240,180,90,0.14);"
        "--bg:var(--bg-l);--card:var(--card-l);--ink:var(--ink-l);--muted:var(--muted-l);--line:var(--line-l);"
        "--accent:var(--accent-l);--accent-h:var(--accent-h-l);--accent-soft:var(--accent-soft-l);"
        "--on-accent:var(--on-accent-l);--warn:var(--warn-l);--warn-bg:var(--warn-bg-l);"
        "--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
        "--sans:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;accent-color:var(--accent);}\n"
        "@media(prefers-color-scheme:dark){:root:not(:has(>head>meta[name=\"color-scheme\"][content=\"light\"])){--bg:var(--bg-d);--card:var(--card-d);--ink:var(--ink-d);--muted:var(--muted-d);--line:var(--line-d);--accent:var(--accent-d);--accent-h:var(--accent-h-d);--accent-soft:var(--accent-soft-d);--on-accent:var(--on-accent-d);--warn:var(--warn-d);--warn-bg:var(--warn-bg-d);}}\n"
        ":root:has(>head>meta[name=\"color-scheme\"][content=\"dark\"]){color-scheme:dark;--bg:var(--bg-d);--card:var(--card-d);--ink:var(--ink-d);--muted:var(--muted-d);--line:var(--line-d);--accent:var(--accent-d);--accent-h:var(--accent-h-d);--accent-soft:var(--accent-soft-d);--on-accent:var(--on-accent-d);--warn:var(--warn-d);--warn-bg:var(--warn-bg-d);}\n"
        ":root:has(>head>meta[name=\"color-scheme\"][content=\"light\"]){color-scheme:light;}\n"
        "@supports(color:light-dark(white,black)){:root{--bg:light-dark(var(--bg-l),var(--bg-d));--card:light-dark(var(--card-l),var(--card-d));--ink:light-dark(var(--ink-l),var(--ink-d));--muted:light-dark(var(--muted-l),var(--muted-d));--line:light-dark(var(--line-l),var(--line-d));--accent:light-dark(var(--accent-l),var(--accent-d));--accent-h:light-dark(var(--accent-h-l),var(--accent-h-d));--accent-soft:light-dark(var(--accent-soft-l),var(--accent-soft-d));--on-accent:light-dark(var(--on-accent-l),var(--on-accent-d));--warn:light-dark(var(--warn-l),var(--warn-d));--warn-bg:light-dark(var(--warn-bg-l),var(--warn-bg-d));}}\n"
        "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 var(--sans);}\n"
        ".visually-hidden:where(:not(:focus-within,:active)){position:absolute!important;clip-path:inset(50%)!important;overflow:hidden!important;width:1px!important;height:1px!important;margin:-1px!important;padding:0!important;border:0!important;white-space:nowrap!important;}\n"
        ":where(a,button,input,select,[tabindex]):focus-visible{outline:2px solid var(--accent);outline-offset:2px;}\n"
        ".wrap{max-width:1320px;margin:0 auto;padding:28px 24px 60px;}\n"
        ".head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:16px;padding-bottom:18px;border-bottom:1px solid var(--line);}\n"
        ".head>div:first-child{flex:1 1 360px;min-width:0;}\n"
        ".brand{font:600 12px/1 var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--accent);margin-bottom:6px;}\n"
        "h1{margin:0 0 6px;font-size:24px;font-weight:700;letter-spacing:-.02em;}\n"
        ".meta{color:var(--muted);font-size:12.5px;font-family:var(--mono);overflow-wrap:anywhere;}\n"
        ".actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center;flex:0 0 auto;margin-left:auto;}\n"
        "button,.btn{appearance:none;border:1px solid var(--line);background:var(--card);color:var(--ink);"
        "padding:8px 13px;min-block-size:32px;border-radius:6px;font:500 13px/1 var(--sans);cursor:pointer;transition:border-color .15s,background .15s;}\n"
        "button:hover{border-color:var(--accent);}button:disabled{opacity:.45;cursor:default;}\n"
        ".btn-primary{background:var(--accent);border-color:var(--accent);color:var(--on-accent);}\n"
        ".btn-primary:hover{background:var(--accent-h);border-color:var(--accent-h);}\n"
        ".theme-btn{width:34px;height:34px;padding:0;display:inline-flex;align-items:center;justify-content:center;}\n"
        ".theme-btn svg{width:16px;height:16px;display:block;}\n"
        ".theme-btn .if-dark{display:none;}\n"
        "@media(prefers-color-scheme:dark){:root:not(:has(>head>meta[name=\"color-scheme\"][content=\"light\"])) .theme-btn .if-dark{display:inline-flex;}:root:not(:has(>head>meta[name=\"color-scheme\"][content=\"light\"])) .theme-btn .if-light{display:none;}}\n"
        ":root:has(>head>meta[name=\"color-scheme\"][content=\"dark\"]) .theme-btn .if-dark{display:inline-flex;}\n"
        ":root:has(>head>meta[name=\"color-scheme\"][content=\"dark\"]) .theme-btn .if-light{display:none;}\n"
        ".case-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px 18px;margin-top:16px;"
        "padding:14px 16px;border:1px solid var(--line);border-radius:8px;background:var(--card);font-size:13px;}\n"
        ".case-k{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);font-family:var(--mono);}\n"
        ".case-v{font-weight:600;margin-top:2px;word-break:break-word;}\n"
        ".diag-banner{margin-top:16px;padding:14px 16px;border:1px solid var(--warn);border-radius:8px;background:var(--warn-bg);font-size:13px;}\n"
        ".diag-banner strong{color:var(--warn);display:block;margin-bottom:4px;}\n"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(185px,1fr));gap:12px;margin:18px 0;}\n"
        ".kpi{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px;}\n"
        ".kpi-label{font-size:12px;color:var(--muted);margin-bottom:4px;}\n"
        ".kpi-val{font-size:22px;font-weight:700;letter-spacing:-.02em;}\n"
        ".kpi-sub{font-size:12px;color:var(--muted);font-family:var(--mono);margin-top:2px;}\n"
        ".card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:18px;margin-bottom:18px;}\n"
        ".card-head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;margin-bottom:12px;}\n"
        ".card h2{margin:0;font-size:15px;font-weight:600;}\n"
        ".bar{display:flex;height:10px;border-radius:5px;overflow:hidden;background:var(--line);margin-bottom:14px;}\n"
        ".bar span{display:block;height:100%;}\n"
        ".cats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;}\n"
        ".cat-item{display:flex;align-items:center;gap:8px;font-size:13px;}\n"
        ".dot{width:10px;height:10px;border-radius:50%;flex:none;}\n"
        ".hmap{display:flex;align-items:flex-end;gap:2px;height:44px;padding:4px 0;overflow-x:auto;}\n"
        ".hcell{flex:1 0 24px;min-inline-size:24px;height:100%;min-block-size:32px;display:flex;align-items:flex-end;cursor:pointer;border:none;padding:0;border-radius:2px;background:var(--bg);}\n"
        ".hcell:hover{outline:1px solid var(--accent);}.hcell.active{outline:2px solid var(--accent);}\n"
        ".hcell i{display:block;width:100%;border-radius:1px;}\n"
        ".hmap-foot{display:flex;justify-content:space-between;font:11.5px var(--mono);color:var(--muted);margin-top:4px;}\n"
        ".toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;margin-bottom:10px;}\n"
        ".search{flex:1;min-width:220px;padding:8px 12px;border:1px solid var(--line);border-radius:6px;"
        "background:var(--bg);color:var(--ink);font:13px var(--sans);}\n"
        "select.sel{padding:7px 10px;min-block-size:32px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--ink);font:12.5px var(--sans);}\n"
        ".chips{display:flex;flex-wrap:wrap;gap:6px;align-items:center;}\n"
        ".chip{padding:5px 11px;min-block-size:28px;border-radius:999px;border:1px solid var(--line);background:var(--card);color:var(--ink);font-size:12px;cursor:pointer;}\n"
        ".chip.active{background:var(--accent);border-color:var(--accent);color:var(--on-accent);}\n"
        ".table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:8px;background:var(--card);}\n"
        "table{width:100%;min-inline-size:760px;border-collapse:collapse;font-size:13px;}\n"
        "th,td{padding:8px 11px;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap;}\n"
        "th{font-size:12px;color:var(--muted);font-weight:600;background:var(--bg);}\n"
        "th:has(>button){padding:0;}\n"
        "th>button{width:100%;min-block-size:32px;padding:8px 11px;border:none;border-radius:0;background:transparent;color:inherit;font:inherit;text-align:left;display:flex;align-items:center;gap:5px;}\n"
        "th>button:hover{color:var(--ink);border-color:transparent;}\n"
        "th[aria-sort] .sort-ind::after{font-size:10px;color:var(--accent);}\n"
        "th[aria-sort='ascending'] .sort-ind::after{content:'\\25B2';}\n"
        "th[aria-sort='descending'] .sort-ind::after{content:'\\25BC';}\n"
        "tr:last-child td{border-bottom:none;}\n"
        "a.file-link{color:var(--accent);text-decoration:underline;text-underline-offset:2px;font-family:var(--mono);font-size:12.5px;}\n"
        ".tag{display:inline-block;padding:2px 7px;border-radius:4px;font:600 11px/1.4 var(--mono);background:var(--accent-soft);color:var(--accent);}\n"
        ".tag-warn{background:var(--warn-bg);color:var(--warn);}\n"
        ".hash{font:12px var(--mono);color:var(--muted);background:transparent;border:none;padding:3px 6px;min-block-size:24px;border-radius:4px;cursor:pointer;}\n"
        ".hash:hover{color:var(--accent);background:var(--accent-soft);border-color:transparent;}\n"
        ".prev-btn{padding:3px 8px;min-block-size:24px;font-size:11px;border-radius:4px;margin-left:6px;}\n"
        ".gallery{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:12px;}\n"
        ".thumb{border:1px solid var(--line);border-radius:8px;overflow:hidden;background:var(--card);display:flex;flex-direction:column;}\n"
        ".thumb-btn{padding:0;border:none;border-radius:0;background:var(--bg);width:100%;display:block;overflow:hidden;position:relative;}\n"
        ".thumb-badge{position:absolute;top:6px;left:6px;padding:2px 6px;border-radius:4px;font:600 10px/1.3 var(--mono);background:rgba(14,18,22,.78);color:#fff;}\n"
        ".thumb-btn:hover{border-color:transparent;opacity:.94;}\n"
        ".thumb img{width:100%;height:145px;object-fit:cover;display:block;background:var(--bg);}\n"
        ".thumb-media{height:145px;display:flex;flex-direction:column;align-items:center;justify-content:center;background:var(--bg);font-family:var(--mono);color:var(--accent);font-weight:700;gap:6px;}\n"
        ".thumb-cap{padding:8px 10px;font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:var(--mono);}\n"
        ".thumb-sub{padding:0 10px 8px;font-size:11.5px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}\n"
        ".cluster{border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin-bottom:10px;background:var(--bg);}\n"
        ".cluster-h{display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;font:600 12.5px var(--mono);margin-bottom:8px;}\n"
        ".cluster ul{margin:0;padding-left:18px;font:12.5px/1.6 var(--mono);}\n"
        ".pager{display:flex;justify-content:space-between;align-items:center;margin-top:12px;font-size:13px;color:var(--muted);}\n"
        ".custody{margin-top:20px;padding:14px 16px;border:1px solid var(--line);border-radius:8px;background:var(--card);font-size:12.5px;color:var(--muted);}\n"
        ".custody code{font-family:var(--mono);color:var(--ink);background:var(--bg);padding:2px 6px;border-radius:4px;}\n"
        "dialog#lb{border:1px solid var(--line);border-radius:10px;background:var(--card);color:var(--ink);padding:18px;max-width:min(96vw,1080px);max-height:92vh;margin:auto;box-shadow:0 24px 64px rgba(0,0,0,.45);}\n"
        "dialog#lb[open]{display:flex;flex-direction:column;align-items:center;gap:12px;}\n"
        "dialog#lb:modal{overscroll-behavior:contain;}\n"
        "dialog#lb::backdrop{background:rgba(8,12,16,.86);overflow:hidden;overscroll-behavior:contain;}\n"
        ".lb-bar{width:100%;display:flex;justify-content:space-between;align-items:center;gap:12px;}\n"
        "#lb-title{margin:0;font:600 14px/1.3 var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}\n"
        ".lb-controls{display:flex;gap:6px;align-items:center;flex:none;}\n"
        ".lb-controls form{margin:0;}\n"
        "#lb-body{max-width:90vw;max-height:70vh;display:flex;align-items:center;justify-content:center;}\n"
        "#lb-body img,#lb-body video{max-width:88vw;max-height:68vh;border-radius:6px;background:#000;}\n"
        "#lb-body audio{width:min(540px,84vw);}#lb-body iframe{width:min(920px,86vw);height:66vh;border:1px solid var(--line);border-radius:6px;background:#fff;}\n"
        "#lb-meta{color:var(--muted);font:12px var(--mono);text-align:center;max-width:86vw;word-break:break-word;}\n"
        "@media print{.actions,.toolbar,.pager,dialog#lb,.prev-btn{display:none!important;}body{background:#fff;color:#000;}"
        ".card,.kpi,.table-wrap,.custody,.case-grid{border-color:#ccc;box-shadow:none;}}\n"
        "</style>\n</head>\n<body>\n<div class=\"wrap\">\n", fp);

  fputs("<header class=\"head\"><div>\n<div class=\"brand\">PhotoRec-NG ", fp);
  ph_write_html_escaped(fp, VERSION);
  fputs(" &middot; Forensic Recovery Dossier</div>\n<h1>Recovered Files Report</h1>\n<div class=\"meta\">", fp);
  ph_write_html_escaped(fp, dev);
  if(model[0] != '\0')
  {
    fputs(" (", fp);
    ph_write_html_escaped(fp, model);
    fputc(')', fp);
  }
  fprintf(fp, " &middot; %s &middot; Block %u B &middot; %s</div>\n</div>\n",
          part_str, (params != NULL ? params->blocksize : 512u), utc_str);
  fputs("<div class=\"actions\">"
        "<button type=\"button\" id=\"btn-csv\">Export CSV</button>"
        "<button type=\"button\" class=\"btn-primary\" id=\"btn-print\">Print / Save PDF</button>"
        "<button type=\"button\" class=\"theme-btn\" id=\"btn-theme\" title=\"Switch color scheme\" aria-label=\"Switch color scheme\">"
        "<span class=\"if-light\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z\"/></svg><span class=\"visually-hidden\">Switch to dark mode</span></span>"
        "<span class=\"if-dark\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"4\"/><path d=\"M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4\"/></svg><span class=\"visually-hidden\">Switch to light mode</span></span>"
        "</button>"
        "</div></header>\n<main>\n", fp);

  if(case_id[0] != '\0' || examiner[0] != '\0' || notes[0] != '\0' || serial[0] != '\0')
  {
    fputs("<div class=\"case-grid\">\n", fp);
    if(case_id[0] != '\0')
    {
      fputs("<div><div class=\"case-k\">Case ID</div><div class=\"case-v\">", fp);
      ph_write_html_escaped(fp, case_id);
      fputs("</div></div>\n", fp);
    }
    if(examiner[0] != '\0')
    {
      fputs("<div><div class=\"case-k\">Examiner</div><div class=\"case-v\">", fp);
      ph_write_html_escaped(fp, examiner);
      fputs("</div></div>\n", fp);
    }
    if(serial[0] != '\0')
    {
      fputs("<div><div class=\"case-k\">Media Serial</div><div class=\"case-v\">", fp);
      ph_write_html_escaped(fp, serial);
      fputs("</div></div>\n", fp);
    }
    if(notes[0] != '\0')
    {
      fputs("<div><div class=\"case-k\">Notes</div><div class=\"case-v\">", fp);
      ph_write_html_escaped(fp, notes);
      fputs("</div></div>\n", fp);
    }
    fputs("</div>\n", fp);
  }

  if(params != NULL && params->io_bad_sectors > 0ULL)
  {
    fprintf(fp, "<div class=\"diag-banner\"><strong>Hardware I/O Warning: %llu bad sector(s) encountered</strong>"
                "Media read errors occurred during carving. Stop direct reads and image the drive first with "
                "<code>ddrescue -d -r3</code> before further recovery attempts.</div>\n",
            (unsigned long long)params->io_bad_sectors);
  }
  if(params != NULL && params->diag_summary != NULL)
  {
    fputs("<div class=\"diag-banner\"><strong>Media Diagnosis: ", fp);
    ph_write_html_escaped(fp, params->diag_summary);
    fputs("</strong>", fp);
    if(params->diag_hint != NULL)
      ph_write_html_escaped(fp, params->diag_hint);
    fputs("</div>\n", fp);
  }
  if(ctx->count > PH_HTML_MAX_FILES)
  {
    fprintf(fp, "<div class=\"diag-banner\"><strong>Large Recovery Notice: Showing first %u of %zu files in browser</strong>"
                "Browser table, gallery, and CSV export are capped at %u entries to prevent memory exhaustion. "
                "All %zu files, paths, and SHA-256 digests are preserved in <code>recovery_manifest.json</code> "
                "and <code>SHA256SUMS.txt</code>.</div>\n",
            (unsigned int)PH_HTML_MAX_FILES, ctx->count,
            (unsigned int)PH_HTML_MAX_FILES, ctx->count);
  }

  fputs("<div class=\"kpis\">\n", fp);
  fprintf(fp, "<div class=\"kpi\"><div class=\"kpi-label\">Files Recovered</div><div class=\"kpi-val\">%zu</div>"
              "<div class=\"kpi-sub\">%u unique &middot; %u duplicate%s",
          ctx->count, ctx->unique_count, ctx->duplicate_count, (ctx->duplicate_count == 1u ? "" : "s"));
  if(ctx->resumed_count > 0u)
    fprintf(fp, " &middot; %u resumed", ctx->resumed_count);
  fputs("</div></div>\n", fp);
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

  fputs("<div class=\"card\" id=\"cat-card\"><div class=\"card-head\"><h2>Breakdown by Category</h2></div>"
        "<div class=\"bar\" id=\"cat-bar\"></div>"
        "<div class=\"cats\" id=\"cat-legend\"></div></div>\n", fp);

  fputs("<div class=\"card\" id=\"hmap-card\"><div class=\"card-head\">"
        "<h2>Disk Recovery Map</h2></div>"
        "<div class=\"hmap\" id=\"hmap\"></div>"
        "<div class=\"hmap-foot\"><span id=\"hmap-start\"></span><span id=\"hmap-end\"></span></div></div>\n", fp);

  fputs("<div class=\"card\">\n"
        "<div class=\"toolbar\">\n"
        "<input id=\"q\" class=\"search\" type=\"search\" aria-label=\"Filter recovered files\" placeholder=\"Filter by filename, extension, camera, path, or SHA-256...\">\n"
        "<select id=\"cam-sel\" class=\"sel\" aria-label=\"Filter by camera model\" style=\"display:none\"></select>\n"
        "<div class=\"chips\" id=\"status-chips\">"
        "<button type=\"button\" class=\"chip active\" aria-pressed=\"true\" data-st=\"ALL\">All</button>"
        "<button type=\"button\" class=\"chip\" aria-pressed=\"false\" data-st=\"unique\">Unique</button>"
        "<button type=\"button\" class=\"chip\" aria-pressed=\"false\" data-st=\"dup\">Duplicates</button>"
        "<button type=\"button\" class=\"chip\" aria-pressed=\"false\" data-st=\"partial\">Partial</button>"
        "</div>\n"
        "<div class=\"chips\">"
        "<button type=\"button\" class=\"chip active\" aria-pressed=\"true\" id=\"view-table\">Table</button>"
        "<button type=\"button\" class=\"chip\" aria-pressed=\"false\" id=\"view-gallery\">Gallery</button>"
        "<button type=\"button\" class=\"chip\" aria-pressed=\"false\" id=\"view-dups\">Duplicates</button>"
        "</div></div>\n"
        "<div class=\"toolbar\"><div class=\"chips\" id=\"chips\"></div>"
        "<div id=\"sector-pill\"></div></div>\n"
        "<div id=\"results\"></div>\n"
        "<div class=\"pager\" id=\"pager\"></div>\n"
        "</div>\n"
        "<div id=\"sr-status\" class=\"visually-hidden\" role=\"status\"></div>\n"
        "</main>\n", fp);

  fputs("<footer class=\"custody\"><strong>Chain of Custody &amp; Verification:</strong> "
        "Run <code>shasum -a 256 -c SHA256SUMS.txt</code> (macOS/BSD) or <code>sha256sum -c SHA256SUMS.txt</code> (Linux) "
        "in this directory to verify every recovered file against its recorded SHA-256 digest. "
        "Machine-readable inventory: <code>recovery_manifest.json</code>.</footer>\n", fp);

  fputs("</div>\n<dialog id=\"lb\" closedby=\"any\" aria-labelledby=\"lb-title\">"
        "<div class=\"lb-bar\"><h2 id=\"lb-title\">File Preview</h2>"
        "<div class=\"lb-controls\">"
        "<button type=\"button\" id=\"lb-prev\">Prev</button>"
        "<button type=\"button\" id=\"lb-next\">Next</button>"
        "<form method=\"dialog\"><button type=\"submit\" value=\"close\" autofocus>Close</button></form>"
        "</div></div>"
        "<div id=\"lb-body\"></div><div id=\"lb-meta\"></div></dialog>\n", fp);

  fputs("<script type=\"application/json\" id=\"manifest-data\">\n", fp);
  ph_write_manifest_body(fp, ctx, params, options, end_time, 1);
  fputs("</script>\n<script>\n"
        "const MANIFEST=JSON.parse(document.getElementById('manifest-data').textContent);\n"
        "for(const f of MANIFEST.files){f._s=(f.path+' '+f.ext+' '+f.sha256+' '+(f.camera||'')).toLowerCase();}\n"
        "const COLORS={Photos_RAW:'#2d6a4f',Photos:'#40916c',Videos:'#2b6cb0',Audio:'#805ad5',Documents:'#b7791f',Archives:'#c05621',Other:'#718096'};\n"
        "const IMG_EXT=new Set(['jpg','jpeg','png','webp','gif','avif','bmp','ico','heic','heif','jxl']);\n"
        "const VID_EXT=new Set(['mp4','mov','m4v','webm','ogv']);\n"
        "const AUD_EXT=new Set(['mp3','wav','m4a','ogg','opus','flac','aac']);\n"
        "const DOC_EXT=new Set(['txt','md','csv','json','log']);\n"
        "const ACTIVE_EXT=new Set(['html','htm','xhtml','xht','mhtml','mht','svg','svgz','xml','xsl','xslt','swf','hta','pdf']);\n"
        "const COLL=new Intl.Collator(undefined,{numeric:true,sensitivity:'base'});\n"
        "const srStatus=document.getElementById('sr-status');\n"
        "const announce=msg=>{srStatus.textContent='';requestAnimationFrame(()=>{srStatus.textContent=msg;});};\n"
        "const fmtB=b=>b>=1073741824?(b/1073741824).toFixed(2)+' GiB':b>=1048576?(b/1048576).toFixed(2)+' MiB':b>=1024?(b/1024).toFixed(1)+' KiB':b+' B';\n"
        "const esc=s=>String(s).replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));\n"
        "const encPath=p=>String(p).split('/').map(encodeURIComponent).join('/');\n"
        "const canPreview=f=>!!f.thumb||IMG_EXT.has(f.ext)||VID_EXT.has(f.ext)||AUD_EXT.has(f.ext)||DOC_EXT.has(f.ext);\n"
        "const safeLink=(f,cls)=>{const u=esc(encPath(f.path));const extra=ACTIVE_EXT.has(f.ext)?'download':'target=\"_blank\" rel=\"noopener noreferrer\"';return `<a class=\"${cls}\" href=\"${u}\" ${extra}>${esc(f.path)}</a>`;};\n"
        "let cat='ALL',stFilter='ALL',camFilter='ALL',secRange=null,secLast=false,q='',sortKey='sector',sortDir=1,view='table',page=0,dupPage=0;const PAGE=200,DUP_PAGE=50;\n"
        "const themeMeta=document.querySelector('meta[name=\"color-scheme\"]'),themeMq=matchMedia('(prefers-color-scheme:dark)'),themeBtn=document.getElementById('btn-theme');\n"
        "const getThemeOv=()=>themeMeta.content==='light'||themeMeta.content==='dark'?themeMeta.content:null;\n"
        "const syncThemeUi=()=>{const cur=getThemeOv()||(themeMq.matches?'dark':'light');const lbl=cur==='dark'?'Switch to light mode':'Switch to dark mode';themeBtn.title=lbl;themeBtn.setAttribute('aria-label',lbl);};\n"
        "themeBtn.onclick=()=>{const sys=themeMq.matches?'dark':'light',cur=getThemeOv()||sys,next=cur==='dark'?'light':'dark';if(next===sys){try{localStorage.removeItem('color-scheme');}catch{}themeMeta.content='light dark';}else{try{localStorage.setItem('color-scheme',next);}catch{}themeMeta.content=next;}syncThemeUi();};\n"
        "themeMq.addEventListener('change',syncThemeUi);\n"
        "window.addEventListener('storage',e=>{if(e.key==='color-scheme'||e.key===null){let s=null;try{const v=localStorage.getItem('color-scheme');if(v==='light'||v==='dark')s=v;}catch{}themeMeta.content=s||'light dark';syncThemeUi();}});\n"
        "syncThemeUi();\n"
        "document.getElementById('btn-print').onclick=()=>window.print();\n"
        "const bar=document.getElementById('cat-bar'),leg=document.getElementById('cat-legend');\n"
        "if(!MANIFEST.files.length){document.getElementById('cat-card').style.display='none';}\n"
        "const totB=Math.max(1,MANIFEST.summary.total_bytes);\n"
        "for(const [k,v] of Object.entries(MANIFEST.by_category)){\n"
        "  if(!v.count)continue;\n"
        "  const pct=(v.bytes*100/totB).toFixed(2);\n"
        "  bar.innerHTML+=`<span style=\"width:${Math.max(0.5,pct)}%;background:${COLORS[k]||'#718096'}\" title=\"${esc(v.label)}: ${v.count} (${fmtB(v.bytes)})\"></span>`;\n"
        "  leg.innerHTML+=`<div class=\"cat-item\"><span class=\"dot\" style=\"background:${COLORS[k]||'#718096'}\"></span><strong>${esc(v.label)}</strong> <span>${v.count} &middot; ${fmtB(v.bytes)}</span></div>`;\n"
        "}\n"
        "const camCounts=new Map();for(const f of MANIFEST.files){if(f.camera)camCounts.set(f.camera,(camCounts.get(f.camera)||0)+1);}\n"
        "const camSel=document.getElementById('cam-sel'),camKeys=[...camCounts.keys()].sort();\n"
        "if(camKeys.length){\n"
        "  camSel.style.display='';\n"
        "  camSel.innerHTML='<option value=\"ALL\">All Cameras ('+camKeys.length+')</option>'+camKeys.map(c=>`<option value=\"${esc(c)}\">${esc(c)} (${camCounts.get(c)})</option>`).join('');\n"
        "  camSel.onchange=()=>{camFilter=camSel.value;page=0;dupPage=0;rebuild();};\n"
        "}\n"
        "(function buildHeatmap(){\n"
        "  const hm=document.getElementById('hmap'),card=document.getElementById('hmap-card');\n"
        "  if(!MANIFEST.files.length){card.style.display='none';return;}\n"
        "  const ss=Math.max(512,MANIFEST.sector_size||512);\n"
        "  const pStart=MANIFEST.partition_offset||0;\n"
        "  const maxOff=MANIFEST.files.reduce((m,f)=>Math.max(m,(f.offset||0)+(f.size||0)),pStart+ss);\n"
        "  const span=Math.max(ss,MANIFEST.partition_size||(maxOff-pStart));\n"
        "  const N=40,buckets=Array.from({length:N},()=>({count:0,bytes:0,cats:new Map()}));\n"
        "  let maxC=1;\n"
        "  for(const f of MANIFEST.files){\n"
        "    const rel=Math.max(0,(f.offset||0)-pStart);\n"
        "    const bi=Math.min(N-1,Math.floor(rel*N/span));\n"
        "    const b=buckets[bi];b.count++;b.bytes+=f.size||0;b.cats.set(f.cat,(b.cats.get(f.cat)||0)+1);\n"
        "    if(b.count>maxC)maxC=b.count;\n"
        "  }\n"
        "  document.getElementById('hmap-start').textContent='Sector '+Math.floor(pStart/ss);\n"
        "  document.getElementById('hmap-end').textContent='Sector '+Math.floor((pStart+span)/ss);\n"
        "  hm.innerHTML=buckets.map((b,i)=>{\n"
        "    const s0=Math.floor((pStart+i*span/N)/ss),s1=Math.floor((pStart+(i+1)*span/N)/ss);\n"
        "    let dom='Other',dc=0;for(const [k,v] of b.cats.entries()){if(v>dc){dc=v;dom=k;}}\n"
        "    const h=b.count?Math.max(16,Math.round(b.count*100/maxC)):0;\n"
        "    const lbl=`Sectors ${s0}-${s1}: ${b.count} files (${fmtB(b.bytes)})`;\n"
        "    return `<button type=\"button\" class=\"hcell\" aria-pressed=\"false\" aria-label=\"${esc(lbl)}\" title=\"${esc(lbl)}\" data-i=\"${i}\" data-s0=\"${s0}\" data-s1=\"${s1}\"><i style=\"height:${h}%;background:${COLORS[dom]||'#718096'}\"></i></button>`;\n"
        "  }).join('');\n"
        "  hm.onclick=e=>{\n"
        "    const c=e.target.closest('.hcell');if(!c)return;\n"
        "    const s0=+c.dataset.s0,s1=+c.dataset.s1,bi=+c.dataset.i;\n"
        "    if(secRange&&secRange[0]===s0&&secRange[1]===s1){secRange=null;secLast=false;}\n"
        "    else{secRange=[s0,s1];secLast=(bi===N-1);}\n"
        "    hm.querySelectorAll('.hcell').forEach(el=>{const on=!!secRange&&+el.dataset.i===bi;el.classList.toggle('active',on);el.setAttribute('aria-pressed',on?'true':'false');});\n"
        "    page=0;dupPage=0;rebuild();\n"
        "  };\n"
        "})();\n"
        "const chips=document.getElementById('chips');\n"
        "const cats=[['ALL','All ('+MANIFEST.files.length+')'],...Object.entries(MANIFEST.by_category).filter(([,v])=>v.count>0).map(([k,v])=>[k,v.label+' ('+v.count+')'])];\n"
        "function drawChips(){chips.innerHTML=cats.map(([k,l])=>`<button type=\"button\" class=\"chip${cat===k?' active':''}\" aria-pressed=\"${cat===k?'true':'false'}\" data-c=\"${k}\">${esc(l)}</button>`).join('');}\n"
        "chips.onclick=e=>{const b=e.target.closest('[data-c]');if(!b)return;cat=b.dataset.c;page=0;dupPage=0;drawChips();rebuild();};\n"
        "document.getElementById('status-chips').onclick=e=>{const b=e.target.closest('[data-st]');if(!b)return;stFilter=b.dataset.st;document.querySelectorAll('#status-chips .chip').forEach(x=>{const on=x===b;x.classList.toggle('active',on);x.setAttribute('aria-pressed',on?'true':'false');});page=0;dupPage=0;rebuild();};\n"
        "let qTimer=0;document.getElementById('q').oninput=e=>{const val=e.target.value.trim().toLowerCase();clearTimeout(qTimer);qTimer=setTimeout(()=>{q=val;page=0;dupPage=0;rebuild();},120);};\n"
        "document.getElementById('view-table').onclick=()=>{view='table';page=0;toggleV();rebuild();};\n"
        "document.getElementById('view-gallery').onclick=()=>{view='gallery';page=0;toggleV();rebuild();};\n"
        "document.getElementById('view-dups').onclick=()=>{view='dups';dupPage=0;toggleV();rebuild();};\n"
        "function toggleV(){['table','gallery','dups'].forEach(v=>{const el=document.getElementById('view-'+v);const on=view===v;el.classList.toggle('active',on);el.setAttribute('aria-pressed',on?'true':'false');});}\n"
        "let curList=[];\n"
        "const COLS=[['path','File','text'],['cat','Category','text'],['ext','Ext','text'],['size','Size','number'],['w','Dimensions','number'],['camera','Camera','text'],['sector','Sector','number'],['time','Timestamp','text'],['status','Status','text'],['sha256','SHA-256','text']];\n"
        "function matchFilters(f,ignoreStatus){\n"
        "  if(cat!=='ALL'&&f.cat!==cat)return false;\n"
        "  if(camFilter!=='ALL'&&f.camera!==camFilter)return false;\n"
        "  if(!ignoreStatus){\n"
        "    if(stFilter==='unique'&&f.dup)return false;\n"
        "    if(stFilter==='dup'&&!f.dup)return false;\n"
        "    if(stFilter==='partial'&&f.status!=='partial')return false;\n"
        "  }\n"
        "  if(secRange&&(f.sector<secRange[0]||(secLast?f.sector>secRange[1]:f.sector>=secRange[1])))return false;\n"
        "  if(q&&!f._s.includes(q))return false;\n"
        "  return true;\n"
        "}\n"
        "const ALL_DUP_CLUSTERS=(()=>{const byHash=new Map();for(const f of MANIFEST.files){if(!byHash.has(f.sha256))byHash.set(f.sha256,[]);byHash.get(f.sha256).push(f);}return [...byHash.entries()].filter(([,a])=>a.length>1).map(([sha256,files])=>({sha256,files,wasted:(files.length-1)*(files[0].size||0)})).sort((a,b)=>b.wasted-a.wasted);})();\n"
        "function getDupClusters(){return ALL_DUP_CLUSTERS.filter(g=>g.files.some(f=>matchFilters(f,true)));}\n"
        "function sortVal(f,k){\n"
        "  if(k==='w')return (f.w||0)*(f.h||0);\n"
        "  if(k==='size'||k==='sector')return f[k]||0;\n"
        "  return f[k]==null?'':String(f[k]);\n"
        "}\n"
        "function rebuild(){\n"
        "  let list=MANIFEST.files.filter(f=>matchFilters(f,false));\n"
        "  if(view==='gallery')list=list.filter(f=>!!f.thumb||IMG_EXT.has(f.ext)||VID_EXT.has(f.ext)||AUD_EXT.has(f.ext));\n"
        "  const isNum=(sortKey==='size'||sortKey==='sector'||sortKey==='w');\n"
        "  list.sort((a,b)=>{const av=sortVal(a,sortKey),bv=sortVal(b,sortKey);return (isNum?(av-bv):COLL.compare(av,bv))*sortDir;});\n"
        "  curList=list;\n"
        "  renderPage();\n"
        "}\n"
        "function fallbackCopy(text){\n"
        "  try{const ta=document.createElement('textarea');ta.value=text;ta.setAttribute('readonly','');ta.style.cssText='position:fixed;left:-9999px;top:0;opacity:0';document.body.appendChild(ta);ta.select();const ok=document.execCommand('copy');ta.remove();return ok;}catch{return false;}\n"
        "}\n"
        "async function copyHash(btn,h){\n"
        "  let ok=false;\n"
        "  if(navigator.clipboard&&navigator.clipboard.writeText){try{await navigator.clipboard.writeText(h);ok=true;}catch{ok=false;}}\n"
        "  if(!ok)ok=fallbackCopy(h);\n"
        "  const old=btn.dataset.short||btn.textContent;\n"
        "  btn.dataset.short=old;\n"
        "  btn.textContent=ok?'Copied':'Copy failed';\n"
        "  announce(ok?'SHA-256 hash copied to clipboard':'Could not copy SHA-256 hash');\n"
        "  setTimeout(()=>{btn.textContent=old;},1000);\n"
        "}\n"
        "const shQuote=s=>\"'\"+String(s).replace(/\\0/g,'').replace(/'/g,\"'\\\\''\")+\"'\";\n"
        "const shComment=s=>String(s).replace(/[\\r\\n\\0]/g,' ');\n"
        "const isSafeScriptPath=p=>{if(!p||p[0]==='/'||/[\\0\\r\\n\\\\]/.test(p))return false;const segs=p.split('/');let i=0;if(segs[0]==='..'&&segs.length>=3&&/^[A-Za-z0-9._-]+\\.[0-9]+$/.test(segs[1]))i=2;for(;i<segs.length;i++){if(!segs[i]||segs[i]==='.'||segs[i]==='..')return false;}return true;};\n"
        "function downloadDedupScript(clusters){\n"
        "  const lines=['#!/bin/sh','set -eu','# Safely remove exact SHA-256 duplicate copies recovered by PhotoRec-NG',"
        "    '# Run from the recovery directory containing recovery_manifest.json and SHA256SUMS.txt.',"
        "    '[ -f ./recovery_manifest.json ] && [ -f ./SHA256SUMS.txt ] || { echo \"Error: run this script inside the PhotoRec-NG recovery folder.\" >&2; exit 1; }',"
        "    'if command -v shasum >/dev/null 2>&1; then hash_of() { shasum -a 256 -- \"$1\" | cut -c1-64; };',"
        "    'elif command -v sha256sum >/dev/null 2>&1; then hash_of() { sha256sum -- \"$1\" | cut -c1-64; };',"
        "    'else echo \"Error: neither shasum nor sha256sum is installed.\" >&2; exit 1; fi',"
        "    'rm_dup() { keep=\"$1\"; dup=\"$2\"; sha=\"$3\"; [ -f \"$keep\" ] && [ ! -L \"$keep\" ] || return 0; [ -f \"$dup\" ] && [ ! -L \"$dup\" ] || return 0; [ ! \"$dup\" -ef \"$keep\" ] || return 0; [ \"$(hash_of \"$keep\")\" = \"$sha\" ] && [ \"$(hash_of \"$dup\")\" = \"$sha\" ] && rm -f -- \"$dup\"; }',''];\n"
        "  for(const g of clusters){\n"
        "    const keep=g.files[0].path;\n"
        "    if(!isSafeScriptPath(keep)||!/^[0-9a-f]{64}$/.test(g.sha256))continue;\n"
        "    lines.push('# Keep: '+shComment(keep)+' ('+g.sha256.slice(0,16)+')');\n"
        "    for(let i=1;i<g.files.length;i++){\n"
        "      const dp=g.files[i].path;\n"
        "      if(!isSafeScriptPath(dp)||dp===keep)continue;\n"
        "      lines.push('rm_dup '+shQuote(keep)+' '+shQuote(dp)+' '+shQuote(g.sha256));\n"
        "    }\n"
        "  }\n"
        "  const url=URL.createObjectURL(new Blob([lines.join('\\n')+'\\n'],{type:'text/x-shellscript'}));\n"
        "  const a=document.createElement('a');a.href=url;a.download='remove_duplicates.sh';a.click();\n"
        "  setTimeout(()=>URL.revokeObjectURL(url),60000);\n"
        "}\n"
        "function sortByBtn(btn){\n"
        "  const k=btn.dataset.s;\n"
        "  if(sortKey===k)sortDir=-sortDir;else{sortKey=k;sortDir=1;}\n"
        "  rebuild();\n"
        "  const dir=sortDir>0?'ascending':'descending';\n"
        "  announce(`Sorted by ${btn.textContent.trim()}, ${dir}, ${curList.length} files`);\n"
        "}\n"
        "function ensureTable(res){\n"
        "  let tbl=document.getElementById('files-tbl');\n"
        "  if(tbl)return tbl;\n"
        "  res.innerHTML='<div class=\"table-wrap\" role=\"region\" aria-labelledby=\"tbl-cap\" tabindex=\"0\"><table id=\"files-tbl\"><caption id=\"tbl-cap\" class=\"visually-hidden\">Recovered files</caption><thead><tr>'+\n"
        "    COLS.map(([k,l,t])=>`<th scope=\"col\" data-s=\"${k}\" data-type=\"${t}\"><button type=\"button\" commandfor=\"files-tbl\" command=\"--sort\" data-s=\"${k}\" aria-description=\"Sortable\">${l}<span class=\"sort-ind\" aria-hidden=\"true\"></span></button></th>`).join('')+\n"
        "    '</tr></thead><tbody></tbody></table></div>';\n"
        "  tbl=document.getElementById('files-tbl');\n"
        "  tbl.addEventListener('command',e=>{if(e.command==='--sort'&&e.source)sortByBtn(e.source);});\n"
        "  if(!('commandForElement' in HTMLButtonElement.prototype)){\n"
        "    tbl.tHead.querySelectorAll('button[command=\"--sort\"]').forEach(b=>b.addEventListener('click',()=>sortByBtn(b)));\n"
        "  }\n"
        "  return tbl;\n"
        "}\n"
        "function renderPage(){\n"
        "  const sp=document.getElementById('sector-pill');\n"
        "  sp.innerHTML=secRange?`<button type=\"button\" class=\"chip active\" id=\"clear-sec\">Sectors ${secRange[0]}&ndash;${secRange[1]} &times;</button>`:'';\n"
        "  const cs=document.getElementById('clear-sec');\n"
        "  if(cs)cs.onclick=()=>{secRange=null;secLast=false;document.querySelectorAll('.hcell').forEach(x=>{x.classList.remove('active');x.setAttribute('aria-pressed','false');});page=0;dupPage=0;rebuild();};\n"
        "  const res=document.getElementById('results'),pg=document.getElementById('pager');\n"
        "  if(view==='dups'){\n"
        "    const clusters=getDupClusters();\n"
        "    if(!clusters.length){res.innerHTML='<p style=\"color:var(--muted);padding:12px 0\">No matching duplicate clusters found.</p>';pg.innerHTML='';return;}\n"
        "    const totW=clusters.reduce((s,c)=>s+c.wasted,0);\n"
        "    const dPages=Math.max(1,Math.ceil(clusters.length/DUP_PAGE));if(dupPage>=dPages)dupPage=dPages-1;\n"
        "    const dSlice=clusters.slice(dupPage*DUP_PAGE,(dupPage+1)*DUP_PAGE);\n"
        "    res.innerHTML=`<div class=\"toolbar\"><span><strong>${clusters.length}</strong> duplicate cluster${clusters.length===1?'':'s'} &middot; <strong>${fmtB(totW)}</strong> reclaimable</span><button type=\"button\" class=\"btn-primary\" id=\"btn-dedup-sh\">Download Dedup Script (.sh)</button></div>`+\n"
        "      dSlice.map(g=>`<div class=\"cluster\"><div class=\"cluster-h\"><span>${g.files.length} copies &middot; ${fmtB(g.files[0].size)} each (${fmtB(g.wasted)} extra)</span><span>${g.sha256.slice(0,16)}&hellip;</span></div><ul>`+\n"
        "      g.files.map((f,idx)=>`<li>${idx===0?'<span class=\"tag\">keep</span> ':'<span class=\"tag tag-warn\">dup</span> '}${safeLink(f,'file-link')} (sector ${f.sector})</li>`).join('')+'</ul></div>').join('');\n"
        "    document.getElementById('btn-dedup-sh').onclick=()=>downloadDedupScript(clusters);\n"
        "    pg.innerHTML=`<span>Showing clusters ${dupPage*DUP_PAGE+1}&ndash;${Math.min(clusters.length,(dupPage+1)*DUP_PAGE)} of ${clusters.length}</span>`+\n"
        "      `<div><button type=\"button\" id=\"pg-prev\" ${dupPage<=0?'disabled':''}>Prev</button> <button type=\"button\" id=\"pg-next\" ${dupPage+1>=dPages?'disabled':''}>Next</button></div>`;\n"
        "    document.getElementById('pg-prev').onclick=()=>{dupPage--;renderPage();};\n"
        "    document.getElementById('pg-next').onclick=()=>{dupPage++;renderPage();};\n"
        "    return;\n"
        "  }\n"
        "  const list=curList;\n"
        "  const pages=Math.max(1,Math.ceil(list.length/PAGE));if(page>=pages)page=pages-1;\n"
        "  const slice=list.slice(page*PAGE,(page+1)*PAGE);\n"
        "  if(!list.length){res.innerHTML='<p style=\"color:var(--muted);padding:12px 0\">No matching files.</p>';pg.innerHTML='';return;}\n"
        "  if(view==='gallery'){\n"
        "    res.innerHTML='<div class=\"gallery\">'+slice.map((f,idx)=>{\n"
        "      const gi=page*PAGE+idx;\n"
        "      const dims=(f.w&&f.h)?(f.w+'x'+f.h):'';\n"
        "      const sub=[fmtB(f.size),dims,f.camera||''].filter(Boolean).join(' · ');\n"
        "      const inner=(IMG_EXT.has(f.ext)||f.thumb)?`<img loading=\"lazy\" src=\"${esc(encPath(f.thumb||f.path))}\" alt=\"${esc(f.name)}\">${f.thumb&&!IMG_EXT.has(f.ext)?`<span class=\"thumb-badge\">${esc(f.ext.toUpperCase())}</span>`:''}`:`<div class=\"thumb-media\"><span>${esc(f.ext.toUpperCase())}</span><span style=\"font-size:11px;color:var(--muted)\">Preview</span></div>`;\n"
        "      return `<div class=\"thumb\"><button type=\"button\" class=\"thumb-btn\" data-lb=\"${gi}\" aria-label=\"Preview ${esc(f.name)}\">${inner}</button><div class=\"thumb-cap\" title=\"${esc(f.path)}\">${esc(f.name)}</div><div class=\"thumb-sub\" title=\"${esc(sub)}\">${esc(sub)}</div></div>`;\n"
        "    }).join('')+'</div>';\n"
        "    res.querySelectorAll('[data-lb]').forEach(b=>b.onclick=()=>openLb(+b.dataset.lb));\n"
        "  }else{\n"
        "    const tbl=ensureTable(res);\n"
        "    for(const th of tbl.tHead.rows[0].cells){\n"
        "      if(th.dataset.s===sortKey)th.setAttribute('aria-sort',sortDir>0?'ascending':'descending');\n"
        "      else th.removeAttribute('aria-sort');\n"
        "    }\n"
        "    tbl.tBodies[0].innerHTML=slice.map((f,idx)=>{\n"
        "      const gi=page*PAGE+idx;\n"
        "      const dims=(f.w&&f.h)?(f.w+'&times;'+f.h):'-';\n"
        "      const prev=canPreview(f)?`<button type=\"button\" class=\"prev-btn\" data-lb=\"${gi}\">View</button>`:'';\n"
        "      return `<tr><td>${safeLink(f,'file-link')}${prev}</td><td>${esc(f.cat)}</td><td>${esc(f.ext)}</td><td>${fmtB(f.size)}</td><td>${dims}</td><td>${esc(f.camera||'-')}</td><td>${f.sector}</td><td>${esc(f.time||'-')}</td><td><span class=\"tag${f.status==='partial'||f.dup?' tag-warn':''}\" title=\"Validation: ${esc(f.integrity||f.status)}\">${f.dup?'duplicate':f.status}</span></td><td><button type=\"button\" class=\"hash\" data-copy=\"${f.sha256}\" aria-description=\"Copy full SHA-256 hash\" title=\"Copy full SHA-256\">${f.sha256.slice(0,12)}&hellip;</button></td></tr>`;\n"
        "    }).join('');\n"
        "    tbl.tBodies[0].querySelectorAll('[data-lb]').forEach(b=>b.onclick=()=>openLb(+b.dataset.lb));\n"
        "    tbl.tBodies[0].querySelectorAll('[data-copy]').forEach(b=>b.onclick=()=>copyHash(b,b.dataset.copy));\n"
        "  }\n"
        "  pg.innerHTML=`<span>Showing ${page*PAGE+1}&ndash;${Math.min(list.length,(page+1)*PAGE)} of ${list.length}</span>`+\n"
        "    `<div><button type=\"button\" id=\"pg-prev\" ${page<=0?'disabled':''}>Prev</button> <button type=\"button\" id=\"pg-next\" ${page+1>=pages?'disabled':''}>Next</button></div>`;\n"
        "  document.getElementById('pg-prev').onclick=()=>{page--;renderPage();};\n"
        "  document.getElementById('pg-next').onclick=()=>{page++;renderPage();};\n"
        "}\n"
        "const lb=document.getElementById('lb'),lbBody=document.getElementById('lb-body'),lbMeta=document.getElementById('lb-meta'),lbTitle=document.getElementById('lb-title');\n"
        "let lbIdx=-1;\n"
        "function openLb(idx){\n"
        "  const f=curList[idx];if(!f||!canPreview(f))return;lbIdx=idx;\n"
        "  lbTitle.textContent=f.name;\n"
        "  lbBody.replaceChildren();\n"
        "  const u=encPath(f.path);\n"
        "  if(IMG_EXT.has(f.ext)||f.thumb){const el=document.createElement('img');el.src=encPath(f.thumb||f.path);el.alt=f.name;lbBody.appendChild(el);}\n"
        "  else if(VID_EXT.has(f.ext)){const el=document.createElement('video');el.controls=true;el.autoplay=true;el.src=u;lbBody.appendChild(el);}\n"
        "  else if(AUD_EXT.has(f.ext)){const el=document.createElement('audio');el.controls=true;el.autoplay=true;el.src=u;lbBody.appendChild(el);}\n"
        "  else{const el=document.createElement('iframe');el.src=u;el.sandbox='';el.title='Preview of '+f.name;lbBody.appendChild(el);}\n"
        "  const dims=(f.w&&f.h)?(f.w+'x'+f.h):'';\n"
        "  lbMeta.textContent=[f.path,fmtB(f.size),dims,f.camera||'',f.time||'','sector '+f.sector,'SHA-256 '+f.sha256].filter(Boolean).join('  |  ');\n"
        "  if(!lb.open)lb.showModal();\n"
        "}\n"
        "function stepLb(dir){let i=lbIdx+dir;while(i>=0&&i<curList.length){if(canPreview(curList[i])){openLb(i);return;}i+=dir;}}\n"
        "document.getElementById('lb-prev').onclick=()=>stepLb(-1);\n"
        "document.getElementById('lb-next').onclick=()=>stepLb(1);\n"
        "lb.addEventListener('close',()=>{lb.returnValue='';lbBody.replaceChildren();lbIdx=-1;});\n"
        "if(!('closedBy' in HTMLDialogElement.prototype)){\n"
        "  const outside=(e,d)=>{const r=d.getBoundingClientRect();return e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom;};\n"
        "  let pressedOutside=false;\n"
        "  lb.addEventListener('pointerdown',e=>{pressedOutside=outside(e,lb);});\n"
        "  lb.addEventListener('pointerup',e=>{if(pressedOutside&&outside(e,lb))lb.close();});\n"
        "}\n"
        "lb.addEventListener('keydown',e=>{if(!lb.open)return;if(e.key==='ArrowRight')stepLb(1);else if(e.key==='ArrowLeft')stepLb(-1);});\n"
        "const csvCell=v=>{let s=String(v==null?'':v);if(/^[=+\\-@\\t\\r]/.test(s))s=\"'\"+s;return '\"'+s.replace(/\"/g,'\"\"')+'\"';};\n"
        "document.getElementById('btn-csv').onclick=()=>{\n"
        "  const rows=[['path','category','extension','bytes','width','height','camera','offset','sector','timestamp','status','integrity','duplicate','sha256'],"
        "    ...MANIFEST.files.map(f=>[f.path,f.cat,f.ext,f.size,f.w||'',f.h||'',f.camera||'',f.offset,f.sector,f.time,f.status,f.integrity||f.status,f.dup,f.sha256])];\n"
        "  const csv=rows.map(r=>r.map(csvCell).join(',')).join('\\n');\n"
        "  const url=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));\n"
        "  const a=document.createElement('a');a.href=url;a.download='recovery_manifest.csv';a.click();\n"
        "  setTimeout(()=>URL.revokeObjectURL(url),60000);\n"
        "};\n"
        "drawChips();rebuild();\n"
        "</script>\n</body>\n</html>\n", fp);

  return ph_commit_atomic_tmp(fp, tmp_path, ctx->html_path);
}

int ph_report_finalize(ph_report_ctx_t *ctx,
                       const struct ph_param *params,
                       const struct ph_options *options,
                       time_t end_time)
{
  int rc = 0;
  if(ctx == NULL)
    return 0;
  if(ctx->organize && params != NULL && params->dir_num > ctx->first_dir_num)
  {
    unsigned int d;
    for(d = ctx->first_dir_num + 1u; d <= params->dir_num; d++)
    {
      char sib[1600];
      snprintf(sib, sizeof(sib), "%s.%u", ctx->recup_base, d);
      (void)rmdir(sib);
    }
  }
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

unsigned int ph_report_total_count(const ph_report_ctx_t *ctx)
{
  return (ctx != NULL ? (unsigned int)ctx->count : 0u);
}

unsigned int ph_report_resumed_count(const ph_report_ctx_t *ctx)
{
  return (ctx != NULL ? ctx->resumed_count : 0u);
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

int ph_report_write_by_extension(FILE *fp, const ph_report_ctx_t *ctx)
{
  typedef struct {
    char ext[24];
    unsigned int count;
    int occupied;
  } ext_slot_t;
  size_t cap = 256u;
  ext_slot_t *tbl;
  size_t k, i;
  int written = 0;

  if(fp == NULL || ctx == NULL || ctx->count == 0u)
    return 0;
  tbl = (ext_slot_t *)calloc(cap, sizeof(ext_slot_t));
  if(tbl == NULL)
    return 0;
  {
    size_t used = 0u;
    for(k = 0u; k < ctx->count; k++)
    {
      const char *e = ctx->entries[k].ext;
      uint32_t h = 2166136261u;
      const unsigned char *p;
      size_t idx;
      if(e[0] == '\0')
        continue;
      if((used + 1u) * 10u >= cap * 6u)
      {
        const size_t ncap = cap * 2u;
        ext_slot_t *ntbl = (ext_slot_t *)calloc(ncap, sizeof(ext_slot_t));
        if(ntbl != NULL)
        {
          for(i = 0u; i < cap; i++)
          {
            if(tbl[i].occupied)
            {
              uint32_t rh = 2166136261u;
              size_t ridx;
              for(p = (const unsigned char *)tbl[i].ext; *p != '\0'; p++)
              {
                rh ^= *p;
                rh *= 16777619u;
              }
              ridx = (size_t)(rh & (uint32_t)(ncap - 1u));
              while(ntbl[ridx].occupied)
                ridx = (ridx + 1u) & (ncap - 1u);
              ntbl[ridx] = tbl[i];
            }
          }
          free(tbl);
          tbl = ntbl;
          cap = ncap;
        }
        else if(used + 1u >= cap)
        {
          break;
        }
      }
      for(p = (const unsigned char *)e; *p != '\0'; p++)
      {
        h ^= *p;
        h *= 16777619u;
      }
      idx = (size_t)(h & (uint32_t)(cap - 1u));
      while(tbl[idx].occupied)
      {
        if(strcmp(tbl[idx].ext, e) == 0)
        {
          tbl[idx].count++;
          break;
        }
        idx = (idx + 1u) & (cap - 1u);
      }
      if(!tbl[idx].occupied)
      {
        snprintf(tbl[idx].ext, sizeof(tbl[idx].ext), "%s", e);
        tbl[idx].count = 1u;
        tbl[idx].occupied = 1;
        used++;
      }
    }
  }
  for(i = 0u; i < cap; i++)
  {
    if(tbl[i].occupied)
    {
      if(written > 0)
        fputc(',', fp);
      fputs("\n    ", fp);
      ph_write_json_script_str(fp, tbl[i].ext);
      fprintf(fp, ": %u", tbl[i].count);
      written++;
    }
  }
  free(tbl);
  return written;
}

void ph_report_destroy(ph_report_ctx_t *ctx)
{
  size_t i;
  if(ctx == NULL)
    return;
  for(i = 0; i < ctx->count; i++)
  {
    free(ctx->entries[i].rel_path);
    free(ctx->entries[i].duplicate_of);
    free(ctx->entries[i].camera);
    free(ctx->entries[i].thumb_rel);
  }
  free(ctx->entries);
  free(ctx->ht);
  free(ctx->io_buf);
  free(ctx->stream_hdr);
  free(ctx->stream_tail);
  free(ctx);
}
