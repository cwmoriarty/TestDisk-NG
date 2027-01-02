/*
 * mp4_repair.c - Reference-based ISO BMFF (MP4/MOV) moov atom reconstructor.
 *
 * Recovers unfinalized / power-loss MP4 and QuickTime MOV camera clips that
 * have a valid mdat stream (H.264/AVC or H.265/HEVC, plus optional PCM, ADTS,
 * or single-frame interleaved AAC audio) but are missing their trailing moov.
 *
 * Copyright (C) 2027 Christopher W Moriarty <oss@cwmoriarty.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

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
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif
#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif
#include <errno.h>

#include "types.h"
#include "common.h"
#include "json_out.h"
#include "mp4_repair.h"

#define MP4_FOURCC(a,b,c,d) \
  (((uint32_t)(uint8_t)(a) << 24) | ((uint32_t)(uint8_t)(b) << 16) | \
   ((uint32_t)(uint8_t)(c) << 8)  | (uint32_t)(uint8_t)(d))

#define MP4_MAX_REF_MOOV   (32U * 1024U * 1024U)
#define MP4_MAX_NAL_SIZE   (16U * 1024U * 1024U)
#define MP4_MAX_SAMPLES    4000000U

static int mp4_fseek(FILE *fp, uint64_t off, int whence)
{
#ifdef HAVE_FSEEKO
  return fseeko(fp, (off_t)off, whence);
#else
  return fseek(fp, (long)off, whence);
#endif
}

typedef struct {
  uint8_t *data;
  size_t len;
  size_t cap;
} mp4_buf_t;

static void mp4_buf_free(mp4_buf_t *b)
{
  free(b->data);
  b->data = NULL;
  b->len = 0;
  b->cap = 0;
}

static int mp4_buf_reserve(mp4_buf_t *b, size_t extra)
{
  if(b->len > SIZE_MAX - extra)
    return -1;
  if(b->len + extra <= b->cap)
    return 0;
  {
    size_t ncap = (b->cap == 0) ? 256U : b->cap;
    uint8_t *nd;
    while(ncap < b->len + extra)
    {
      if(ncap > SIZE_MAX / 2U)
        return -1;
      ncap *= 2U;
    }
    nd = (uint8_t *)realloc(b->data, ncap);
    if(nd == NULL)
      return -1;
    b->data = nd;
    b->cap = ncap;
  }
  return 0;
}

static int mp4_buf_append(mp4_buf_t *b, const void *src, size_t n)
{
  if(n == 0)
    return 0;
  if(mp4_buf_reserve(b, n) != 0)
    return -1;
  memcpy(b->data + b->len, src, n);
  b->len += n;
  return 0;
}

static int mp4_buf_u32(mp4_buf_t *b, uint32_t v)
{
  uint8_t tmp[4];
  tmp[0] = (uint8_t)((v >> 24) & 0xFFU);
  tmp[1] = (uint8_t)((v >> 16) & 0xFFU);
  tmp[2] = (uint8_t)((v >> 8) & 0xFFU);
  tmp[3] = (uint8_t)(v & 0xFFU);
  return mp4_buf_append(b, tmp, 4U);
}

static int mp4_buf_u64(mp4_buf_t *b, uint64_t v)
{
  if(mp4_buf_u32(b, (uint32_t)(v >> 32)) != 0)
    return -1;
  return mp4_buf_u32(b, (uint32_t)(v & 0xFFFFFFFFULL));
}

static int mp4_buf_box(mp4_buf_t *dst, uint32_t tag, const void *payload, size_t payload_len)
{
  if(payload_len > 0xFFFFFFF0U)
    return -1;
  if(mp4_buf_u32(dst, (uint32_t)(8U + payload_len)) != 0)
    return -1;
  if(mp4_buf_u32(dst, tag) != 0)
    return -1;
  return mp4_buf_append(dst, payload, payload_len);
}

static void mp4_put_be32(uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t)((v >> 24) & 0xFFU);
  p[1] = (uint8_t)((v >> 16) & 0xFFU);
  p[2] = (uint8_t)((v >> 8) & 0xFFU);
  p[3] = (uint8_t)(v & 0xFFU);
}

static void mp4_put_be64(uint8_t *p, uint64_t v)
{
  mp4_put_be32(p, (uint32_t)(v >> 32));
  mp4_put_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFULL));
}

static int mp4_find_child_box(const uint8_t *buf, size_t len, uint32_t want_tag,
                              const uint8_t **out_box, size_t *out_box_len,
                              const uint8_t **out_pay, size_t *out_pay_len)
{
  size_t pos = 0;
  while(pos + 8U <= len)
  {
    uint64_t sz = td_read_be32(buf + pos);
    const uint32_t tag = td_read_be32(buf + pos + 4);
    size_t hdr_len = 8U;
    if(sz == 0)
      sz = len - pos;
    else if(sz == 1)
    {
      if(pos + 16U > len)
        break;
      sz = td_read_be64(buf + pos + 8);
      hdr_len = 16U;
    }
    if(sz < hdr_len || sz > (uint64_t)(len - pos))
      break;
    if(tag == want_tag)
    {
      if(out_box) *out_box = buf + pos;
      if(out_box_len) *out_box_len = (size_t)sz;
      if(out_pay) *out_pay = buf + pos + hdr_len;
      if(out_pay_len) *out_pay_len = (size_t)(sz - hdr_len);
      return 0;
    }
    pos += (size_t)sz;
  }
  return -1;
}

typedef enum {
  MP4_V_NONE = 0,
  MP4_V_AVC  = 1,
  MP4_V_HEVC = 2
} mp4_vcodec_t;

typedef enum {
  MP4_A_NONE = 0,
  MP4_A_AAC  = 1,
  MP4_A_PCM  = 2
} mp4_acodec_t;

typedef struct {
  int valid;
  uint8_t *tkhd; size_t tkhd_len;
  uint8_t *mdhd; size_t mdhd_len;
  uint8_t *hdlr; size_t hdlr_len;
  uint8_t *mh;   size_t mh_len;   /* vmhd or smhd */
  uint8_t *dinf; size_t dinf_len;
  uint8_t *stsd; size_t stsd_len;
  uint32_t timescale;
  uint32_t sample_delta;
  uint32_t width;
  uint32_t height;
  uint32_t nal_len_size;
  mp4_vcodec_t vcodec;
  mp4_acodec_t acodec;
  char codec_name[8];
  uint32_t pcm_frame_bytes;
  uint32_t aac_max_sample;
  uint32_t aac_min_sample;
  int aac_syn_ele; /* -1 unknown, else 0..7 */
} mp4_ref_track_t;

typedef struct {
  uint8_t *ftyp; size_t ftyp_len;
  uint8_t *mvhd; size_t mvhd_len;
  uint32_t movie_timescale;
  mp4_ref_track_t video;
  mp4_ref_track_t audio;
} mp4_ref_info_t;

static void mp4_ref_track_free(mp4_ref_track_t *t)
{
  free(t->tkhd); free(t->mdhd); free(t->hdlr);
  free(t->mh); free(t->dinf); free(t->stsd);
  memset(t, 0, sizeof(*t));
}

static void mp4_ref_info_free(mp4_ref_info_t *r)
{
  free(r->ftyp);
  free(r->mvhd);
  mp4_ref_track_free(&r->video);
  mp4_ref_track_free(&r->audio);
  memset(r, 0, sizeof(*r));
}

static uint8_t *mp4_dup_bytes(const uint8_t *src, size_t len)
{
  uint8_t *p;
  if(src == NULL || len == 0)
    return NULL;
  p = (uint8_t *)malloc(len);
  if(p != NULL)
    memcpy(p, src, len);
  return p;
}

static int mp4_parse_ref_trak(const uint8_t *trak_pay, size_t trak_len, mp4_ref_info_t *ref)
{
  const uint8_t *tkhd_b, *mdia_p, *mdhd_b, *mdhd_p, *hdlr_b, *hdlr_p;
  const uint8_t *minf_p, *mh_b, *dinf_b, *stbl_p, *stsd_b, *stsd_p, *stts_p, *stsz_p;
  size_t tkhd_l, mdia_l, mdhd_l, mdhd_pl, hdlr_l, hdlr_pl;
  size_t minf_l, mh_l, dinf_l, stbl_l, stsd_l, stsd_pl, stts_pl, stsz_pl;
  uint32_t hdlr_type;
  mp4_ref_track_t *dst;

  if(mp4_find_child_box(trak_pay, trak_len, MP4_FOURCC('t','k','h','d'), &tkhd_b, &tkhd_l, NULL, NULL) != 0)
    return -1;
  if(mp4_find_child_box(trak_pay, trak_len, MP4_FOURCC('m','d','i','a'), NULL, NULL, &mdia_p, &mdia_l) != 0)
    return -1;
  if(mp4_find_child_box(mdia_p, mdia_l, MP4_FOURCC('m','d','h','d'), &mdhd_b, &mdhd_l, &mdhd_p, &mdhd_pl) != 0)
    return -1;
  if(mp4_find_child_box(mdia_p, mdia_l, MP4_FOURCC('h','d','l','r'), &hdlr_b, &hdlr_l, &hdlr_p, &hdlr_pl) != 0)
    return -1;
  if(hdlr_pl < 12U)
    return -1;
  hdlr_type = td_read_be32(hdlr_p + 8);
  if(hdlr_type == MP4_FOURCC('v','i','d','e') && !ref->video.valid)
    dst = &ref->video;
  else if(hdlr_type == MP4_FOURCC('s','o','u','n') && !ref->audio.valid)
    dst = &ref->audio;
  else
    return 0;

  if(mp4_find_child_box(mdia_p, mdia_l, MP4_FOURCC('m','i','n','f'), NULL, NULL, &minf_p, &minf_l) != 0)
    return -1;
  if(mp4_find_child_box(minf_p, minf_l, MP4_FOURCC('d','i','n','f'), &dinf_b, &dinf_l, NULL, NULL) != 0)
    return -1;
  if(mp4_find_child_box(minf_p, minf_l, MP4_FOURCC('s','t','b','l'), NULL, NULL, &stbl_p, &stbl_l) != 0)
    return -1;
  if(mp4_find_child_box(stbl_p, stbl_l, MP4_FOURCC('s','t','s','d'), &stsd_b, &stsd_l, &stsd_p, &stsd_pl) != 0)
    return -1;
  if(stsd_pl < 16U)
    return -1;

  if(hdlr_type == MP4_FOURCC('v','i','d','e'))
  {
    if(mp4_find_child_box(minf_p, minf_l, MP4_FOURCC('v','m','h','d'), &mh_b, &mh_l, NULL, NULL) != 0)
      return -1;
  }
  else
  {
    if(mp4_find_child_box(minf_p, minf_l, MP4_FOURCC('s','m','h','d'), &mh_b, &mh_l, NULL, NULL) != 0)
      return -1;
  }

  /* Parse media timescale from mdhd (v0 or v1) */
  if(mdhd_pl >= 24U && mdhd_p[0] == 0)
    dst->timescale = td_read_be32(mdhd_p + 12);
  else if(mdhd_pl >= 36U && mdhd_p[0] == 1)
    dst->timescale = td_read_be32(mdhd_p + 20);
  if(dst->timescale == 0)
    dst->timescale = (hdlr_type == MP4_FOURCC('v','i','d','e')) ? 30000U : 48000U;

  /* Parse default sample delta from stts */
  dst->sample_delta = (hdlr_type == MP4_FOURCC('v','i','d','e')) ? (dst->timescale / 30U) : 1024U;
  if(mp4_find_child_box(stbl_p, stbl_l, MP4_FOURCC('s','t','t','s'), NULL, NULL, &stts_p, &stts_pl) == 0 &&
     stts_pl >= 16U && td_read_be32(stts_p + 4) >= 1U)
  {
    const uint32_t d = td_read_be32(stts_p + 12);
    if(d > 0)
      dst->sample_delta = d;
  }

  /* Inspect first stsd sample entry */
  {
    const uint8_t *ent = stsd_p + 8;
    const size_t ent_avail = stsd_pl - 8U;
    const uint32_t ent_sz = (ent_avail >= 8U) ? td_read_be32(ent) : 0U;
    const uint32_t ctag = (ent_avail >= 8U) ? td_read_be32(ent + 4) : 0U;
    if(ent_sz < 16U || ent_sz > ent_avail)
      return -1;
    dst->codec_name[0] = (char)((ctag >> 24) & 0xFFU);
    dst->codec_name[1] = (char)((ctag >> 16) & 0xFFU);
    dst->codec_name[2] = (char)((ctag >> 8) & 0xFFU);
    dst->codec_name[3] = (char)(ctag & 0xFFU);
    dst->codec_name[4] = '\0';

    if(hdlr_type == MP4_FOURCC('v','i','d','e'))
    {
      if(ent_sz < 86U)
        return -1;
      dst->width = td_read_be16(ent + 32);
      dst->height = td_read_be16(ent + 34);
      dst->nal_len_size = 4U;
      if(ctag == MP4_FOURCC('a','v','c','1') || ctag == MP4_FOURCC('a','v','c','3'))
      {
        const uint8_t *avcc_p; size_t avcc_l;
        dst->vcodec = MP4_V_AVC;
        if(mp4_find_child_box(ent + 86U, ent_sz - 86U, MP4_FOURCC('a','v','c','C'), NULL, NULL, &avcc_p, &avcc_l) == 0 && avcc_l >= 5U)
          dst->nal_len_size = (uint32_t)(avcc_p[4] & 3U) + 1U;
      }
      else if(ctag == MP4_FOURCC('h','v','c','1') || ctag == MP4_FOURCC('h','e','v','1'))
      {
        const uint8_t *hvcc_p; size_t hvcc_l;
        dst->vcodec = MP4_V_HEVC;
        if(mp4_find_child_box(ent + 86U, ent_sz - 86U, MP4_FOURCC('h','v','c','C'), NULL, NULL, &hvcc_p, &hvcc_l) == 0 && hvcc_l >= 22U)
          dst->nal_len_size = (uint32_t)(hvcc_p[21] & 3U) + 1U;
      }
      else
      {
        return 0; /* unsupported video codec for NALU framing */
      }
    }
    else
    {
      dst->aac_syn_ele = -1;
      if(ctag == MP4_FOURCC('m','p','4','a'))
      {
        dst->acodec = MP4_A_AAC;
        if(mp4_find_child_box(stbl_p, stbl_l, MP4_FOURCC('s','t','s','z'), NULL, NULL, &stsz_p, &stsz_pl) == 0 && stsz_pl >= 12U)
        {
          const uint32_t fixed_sz = td_read_be32(stsz_p + 4);
          const uint32_t cnt = td_read_be32(stsz_p + 8);
          if(fixed_sz > 0)
          {
            dst->aac_min_sample = fixed_sz;
            dst->aac_max_sample = fixed_sz;
          }
          else
          {
            uint32_t k, lim = cnt;
            if(12U + (size_t)lim * 4U > stsz_pl)
              lim = (uint32_t)((stsz_pl - 12U) / 4U);
            if(lim > 2048U) lim = 2048U;
            dst->aac_min_sample = 0xFFFFFFFFU;
            for(k = 0; k < lim; k++)
            {
              const uint32_t s = td_read_be32(stsz_p + 12U + (size_t)k * 4U);
              if(s > 0 && s < dst->aac_min_sample) dst->aac_min_sample = s;
              if(s > dst->aac_max_sample) dst->aac_max_sample = s;
            }
            if(dst->aac_min_sample == 0xFFFFFFFFU) dst->aac_min_sample = 0;
          }
        }
      }
      else if(ctag == MP4_FOURCC('s','o','w','t') || ctag == MP4_FOURCC('t','w','o','s') ||
              ctag == MP4_FOURCC('l','p','c','m') || ctag == MP4_FOURCC('i','n','2','4'))
      {
        if(ent_sz >= 36U)
        {
          const uint16_t ch = td_read_be16(ent + 24);
          const uint16_t bits = td_read_be16(ent + 26);
          if(ch >= 1U && ch <= 8U && (bits == 8U || bits == 16U || bits == 24U || bits == 32U))
          {
            dst->acodec = MP4_A_PCM;
            dst->pcm_frame_bytes = (uint32_t)ch * (uint32_t)(bits / 8U);
          }
        }
      }
      else
      {
        return 0;
      }
    }
  }

  dst->tkhd = mp4_dup_bytes(tkhd_b, tkhd_l); dst->tkhd_len = tkhd_l;
  dst->mdhd = mp4_dup_bytes(mdhd_b, mdhd_l); dst->mdhd_len = mdhd_l;
  dst->hdlr = mp4_dup_bytes(hdlr_b, hdlr_l); dst->hdlr_len = hdlr_l;
  dst->mh   = mp4_dup_bytes(mh_b,   mh_l);   dst->mh_len   = mh_l;
  dst->dinf = mp4_dup_bytes(dinf_b, dinf_l); dst->dinf_len = dinf_l;
  dst->stsd = mp4_dup_bytes(stsd_b, stsd_l); dst->stsd_len = stsd_l;
  if(!dst->tkhd || !dst->mdhd || !dst->hdlr || !dst->mh || !dst->dinf || !dst->stsd)
  {
    mp4_ref_track_free(dst);
    return -1;
  }
  dst->valid = 1;
  return 0;
}

static int mp4_parse_reference(const char *ref_path, mp4_ref_info_t *ref, char *err, size_t err_sz)
{
  FILE *fp = fopen(ref_path, "rb");
  uint64_t fsize, pos = 0;
  uint8_t *moov_buf = NULL;
  size_t moov_len = 0;

  memset(ref, 0, sizeof(*ref));
  if(fp == NULL)
  {
    snprintf(err, err_sz, "Cannot open reference file '%s': %s", ref_path, strerror(errno));
    return -1;
  }
  if(mp4_fseek(fp, 0, SEEK_END) != 0)
  {
    fclose(fp);
    snprintf(err, err_sz, "Cannot seek reference file");
    return -1;
  }
  {
    const off_t end_off = ftello(fp);
    if(end_off < 16)
    {
      fclose(fp);
      snprintf(err, err_sz, "Reference file is too small");
      return -1;
    }
    fsize = (uint64_t)end_off;
  }

  while(pos + 8ULL <= fsize)
  {
    uint8_t hdr[16];
    uint64_t sz;
    uint32_t tag;
    uint64_t hdr_len = 8ULL;
    if(mp4_fseek(fp, pos, SEEK_SET) != 0 || fread(hdr, 1, 8, fp) != 8)
      break;
    sz = td_read_be32(hdr);
    tag = td_read_be32(hdr + 4);
    if(sz == 0)
      sz = fsize - pos;
    else if(sz == 1)
    {
      if(pos + 16ULL > fsize || fread(hdr + 8, 1, 8, fp) != 8)
        break;
      sz = td_read_be64(hdr + 8);
      hdr_len = 16ULL;
    }
    if(sz < hdr_len || sz > fsize - pos)
      break;
    if(tag == MP4_FOURCC('f','t','y','p') && ref->ftyp == NULL && sz <= 4096ULL)
    {
      ref->ftyp = (uint8_t *)malloc((size_t)sz);
      if(ref->ftyp != NULL && mp4_fseek(fp, pos, SEEK_SET) == 0 &&
         fread(ref->ftyp, 1, (size_t)sz, fp) == (size_t)sz)
        ref->ftyp_len = (size_t)sz;
      else
      {
        free(ref->ftyp);
        ref->ftyp = NULL;
      }
    }
    else if(tag == MP4_FOURCC('m','o','o','v') && moov_buf == NULL)
    {
      if(sz > MP4_MAX_REF_MOOV)
      {
        fclose(fp);
        snprintf(err, err_sz, "Reference moov atom exceeds 32 MiB limit");
        mp4_ref_info_free(ref);
        return -1;
      }
      moov_len = (size_t)(sz - hdr_len);
      moov_buf = (uint8_t *)malloc(moov_len);
      if(moov_buf == NULL || fread(moov_buf, 1, moov_len, fp) != moov_len)
      {
        free(moov_buf);
        fclose(fp);
        mp4_ref_info_free(ref);
        snprintf(err, err_sz, "Failed reading reference moov atom");
        return -1;
      }
    }
    pos += sz;
  }
  fclose(fp);

  if(moov_buf == NULL)
  {
    mp4_ref_info_free(ref);
    snprintf(err, err_sz, "Reference file does not contain a valid moov atom");
    return -1;
  }

  /* Parse mvhd and all trak children */
  {
    const uint8_t *mvhd_b, *mvhd_p;
    size_t mvhd_l, mvhd_pl;
    size_t cpos = 0;

    if(mp4_find_child_box(moov_buf, moov_len, MP4_FOURCC('m','v','h','d'), &mvhd_b, &mvhd_l, &mvhd_p, &mvhd_pl) != 0)
    {
      free(moov_buf);
      mp4_ref_info_free(ref);
      snprintf(err, err_sz, "Reference moov missing mvhd atom");
      return -1;
    }
    ref->mvhd = mp4_dup_bytes(mvhd_b, mvhd_l);
    ref->mvhd_len = mvhd_l;
    if(mvhd_pl >= 20U && mvhd_p[0] == 0)
      ref->movie_timescale = td_read_be32(mvhd_p + 12);
    else if(mvhd_pl >= 32U && mvhd_p[0] == 1)
      ref->movie_timescale = td_read_be32(mvhd_p + 20);
    if(ref->movie_timescale == 0)
      ref->movie_timescale = 1000U;

    while(cpos + 8U <= moov_len)
    {
      uint64_t csz = td_read_be32(moov_buf + cpos);
      const uint32_t ctag = td_read_be32(moov_buf + cpos + 4);
      size_t chdr = 8U;
      if(csz == 0) csz = moov_len - cpos;
      else if(csz == 1 && cpos + 16U <= moov_len)
      {
        csz = td_read_be64(moov_buf + cpos + 8);
        chdr = 16U;
      }
      if(csz < chdr || csz > (uint64_t)(moov_len - cpos))
        break;
      if(ctag == MP4_FOURCC('t','r','a','k'))
        (void)mp4_parse_ref_trak(moov_buf + cpos + chdr, (size_t)(csz - chdr), ref);
      cpos += (size_t)csz;
    }
  }
  free(moov_buf);

  if(!ref->video.valid)
  {
    mp4_ref_info_free(ref);
    snprintf(err, err_sz, "Reference file has no supported H.264 (avc1/avc3) or H.265 (hvc1/hev1) video track");
    return -1;
  }
  return 0;
}

typedef struct {
  uint64_t mdat_rel_off;
  uint32_t size;
  uint8_t  is_key;
} mp4_sample_t;

typedef struct {
  mp4_sample_t *items;
  uint32_t count;
  uint32_t cap;
} mp4_sample_vec_t;

static int mp4_svec_push(mp4_sample_vec_t *v, uint64_t rel_off, uint32_t size, uint8_t is_key)
{
  if(v->count >= MP4_MAX_SAMPLES)
    return -1;
  if(v->count == v->cap)
  {
    const uint32_t ncap = (v->cap == 0) ? 256U : v->cap * 2U;
    mp4_sample_t *ni = (mp4_sample_t *)realloc(v->items, (size_t)ncap * sizeof(*ni));
    if(ni == NULL)
      return -1;
    v->items = ni;
    v->cap = ncap;
  }
  v->items[v->count].mdat_rel_off = rel_off;
  v->items[v->count].size = size;
  v->items[v->count].is_key = is_key;
  v->count++;
  return 0;
}

static uint32_t mp4_read_nal_len(const uint8_t *p, uint32_t nls)
{
  if(nls == 4U) return td_read_be32(p);
  if(nls == 2U) return td_read_be16(p);
  if(nls == 1U) return p[0];
  return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

static int mp4_read_ue(const uint8_t *buf, size_t len, size_t *bit_pos, uint32_t *out)
{
  unsigned int zeros = 0;
  uint32_t val = 0;
  unsigned int k;
  while(*bit_pos < len * 8U)
  {
    const uint8_t bit = (buf[*bit_pos >> 3] >> (7U - (*bit_pos & 7U))) & 1U;
    (*bit_pos)++;
    if(bit != 0)
      break;
    zeros++;
    if(zeros > 24U)
      return -1;
  }
  if(*bit_pos + zeros > len * 8U)
    return -1;
  for(k = 0; k < zeros; k++)
  {
    const uint8_t bit = (buf[*bit_pos >> 3] >> (7U - (*bit_pos & 7U))) & 1U;
    (*bit_pos)++;
    val = (val << 1) | bit;
  }
  *out = ((1U << zeros) - 1U) + val;
  return 0;
}

/* Classify a single length-prefixed NALU at p[0..avail).
 * Returns: 0 = invalid, 1 = non-VCL prefix/meta, 2 = VCL slice (start of pic), 3 = VCL continuation slice.
 * Sets *out_key = 1 for IDR/IRAP keyframes. */
static int mp4_classify_nalu_one(const uint8_t *p, size_t avail, mp4_vcodec_t codec,
                                 uint32_t nls, uint32_t *out_total_len, int *out_key)
{
  uint32_t nlen;
  const uint8_t *nal;

  *out_total_len = 0;
  *out_key = 0;
  if(avail < nls + 2U)
    return 0;
  nlen = mp4_read_nal_len(p, nls);
  if(nlen < 2U || nlen > MP4_MAX_NAL_SIZE || (uint64_t)nls + nlen > avail)
    return 0;
  nal = p + nls;
  *out_total_len = nls + nlen;

  if(codec == MP4_V_AVC)
  {
    const uint8_t b0 = nal[0];
    const uint8_t ref_idc = (b0 >> 5) & 0x03U;
    const uint8_t ntype = b0 & 0x1FU;
    if((b0 & 0x80U) != 0U)
      return 0;
    if(ntype == 5U || ntype == 1U) /* IDR or Non-IDR slice */
    {
      size_t bp = 0;
      uint32_t first_mb = 0, slice_type = 0, pps_id = 0;
      const size_t sh_len = (nlen - 1U > 16U) ? 16U : (nlen - 1U);
      if(ntype == 5U && ref_idc == 0U)
        return 0;
      if(mp4_read_ue(nal + 1, sh_len, &bp, &first_mb) != 0 ||
         mp4_read_ue(nal + 1, sh_len, &bp, &slice_type) != 0 ||
         mp4_read_ue(nal + 1, sh_len, &bp, &pps_id) != 0)
        return 0;
      if(slice_type > 9U || pps_id > 255U || first_mb > 131072U)
        return 0;
      if(ntype == 5U)
      {
        if(slice_type != 2U && slice_type != 4U && slice_type != 7U && slice_type != 9U)
          return 0;
        *out_key = 1;
      }
      return (first_mb == 0U) ? 2 : 3;
    }
    if(ntype == 6U) /* SEI */
      return (ref_idc == 0U && nlen <= 65536U) ? 1 : 0;
    if(ntype == 9U) /* AUD */
      return (ref_idc == 0U && nlen == 2U) ? 1 : 0;
    if(ntype == 7U || ntype == 8U) /* SPS / PPS */
      return (ref_idc != 0U && nlen <= 4096U) ? 1 : 0;
    if(ntype == 10U || ntype == 11U || ntype == 12U) /* EOS/EOB/Filler */
      return (ref_idc == 0U && nlen <= 65536U) ? 1 : 0;
    return 0;
  }
  else if(codec == MP4_V_HEVC)
  {
    const uint8_t b0 = nal[0];
    const uint8_t b1 = nal[1];
    const uint8_t ntype = (b0 >> 1) & 0x3FU;
    const uint8_t layer_id = (uint8_t)(((b0 & 1U) << 5) | (b1 >> 3));
    const uint8_t tid_p1 = b1 & 0x07U;
    if((b0 & 0x80U) != 0U || tid_p1 == 0U || layer_id != 0U || nlen < 3U)
      return 0;
    if(ntype >= 16U && ntype <= 21U) /* BLA/IDR/CRA */
    {
      *out_key = 1;
      return (nal[2] & 0x80U) ? 2 : 3;
    }
    if(ntype <= 9U) /* TRAIL / TSA / STSA / RADL / RASL */
    {
      return (nal[2] & 0x80U) ? 2 : 3;
    }
    if(ntype >= 32U && ntype <= 40U) /* VPS/SPS/PPS/AUD/EOS/EOB/FD/SEI */
      return (nlen <= 65536U) ? 1 : 0;
    return 0;
  }
  return 0;
}

static int mp4_classify_nalu(const uint8_t *p, size_t avail, mp4_vcodec_t codec,
                             uint32_t nls, uint32_t *out_total_len, int *out_key)
{
  const int cls = mp4_classify_nalu_one(p, avail, codec, nls, out_total_len, out_key);
  if(cls == 1)
  {
    /* Non-VCL prefix must be immediately followed by another valid NALU (rejects stray matches in audio) */
    uint32_t next_len = 0;
    int next_key = 0;
    if(*out_total_len >= avail ||
       mp4_classify_nalu_one(p + *out_total_len, avail - *out_total_len, codec, nls, &next_len, &next_key) == 0)
    {
      *out_total_len = 0;
      *out_key = 0;
      return 0;
    }
  }
  return cls;
}

static void mp4_try_record_audio_gap(const uint8_t *buf, size_t gap_len, uint64_t gap_rel_off,
                                     const mp4_ref_track_t *aud, mp4_sample_vec_t *avec)
{
  if(!aud->valid || gap_len == 0)
    return;
  if(aud->acodec == MP4_A_PCM && aud->pcm_frame_bytes > 0)
  {
    if((gap_len % aud->pcm_frame_bytes) == 0 && gap_len <= UINT32_MAX)
      (void)mp4_svec_push(avec, gap_rel_off, (uint32_t)gap_len, 1);
    return;
  }
  if(aud->acodec == MP4_A_AAC)
  {
    /* ADTS syncword 0xFFFx framed AAC packets */
    if(gap_len >= 7U && buf[0] == 0xFFU && (buf[1] & 0xF6U) == 0xF0U)
    {
      size_t p = 0;
      while(p + 7U <= gap_len && buf[p] == 0xFFU && (buf[p + 1] & 0xF6U) == 0xF0U)
      {
        const uint32_t flen = (((uint32_t)(buf[p + 3] & 0x03U)) << 11) |
                              ((uint32_t)buf[p + 4] << 3) |
                              ((uint32_t)(buf[p + 5] >> 5));
        if(flen < 7U || p + flen > gap_len)
          break;
        (void)mp4_svec_push(avec, gap_rel_off + p, flen, 1);
        p += flen;
      }
      return;
    }
    /* Single raw AAC access unit matching reference bounds */
    if(aud->aac_max_sample > 0)
    {
      const uint32_t lo = (aud->aac_min_sample > 4U) ? (aud->aac_min_sample / 2U) : 4U;
      const uint32_t hi = aud->aac_max_sample + (aud->aac_max_sample / 2U) + 16U;
      const uint8_t syn = buf[0] >> 5;
      if(gap_len >= lo && gap_len <= hi && (syn == 0 || syn == 1 || syn == 3 || syn == 4 || syn == 6))
        (void)mp4_svec_push(avec, gap_rel_off, (uint32_t)gap_len, 1);
    }
  }
}

static int mp4_locate_corrupt_mdat(FILE *fp, uint64_t fsize, uint64_t *out_off, uint64_t *out_len)
{
  uint64_t pos = 0;
  while(pos + 8ULL <= fsize)
  {
    uint8_t hdr[16];
    uint64_t sz;
    uint32_t tag;
    uint64_t hdr_len = 8ULL;
    if(mp4_fseek(fp, pos, SEEK_SET) != 0 || fread(hdr, 1, 8, fp) != 8)
      break;
    sz = td_read_be32(hdr);
    tag = td_read_be32(hdr + 4);
    if(sz == 0)
      sz = fsize - pos;
    else if(sz == 1)
    {
      if(pos + 16ULL > fsize || fread(hdr + 8, 1, 8, fp) != 8)
        break;
      sz = td_read_be64(hdr + 8);
      hdr_len = 16ULL;
    }
    if(tag == MP4_FOURCC('m','d','a','t'))
    {
      const uint64_t avail = fsize - (pos + hdr_len);
      *out_off = pos + hdr_len;
      if(sz < hdr_len || (sz - hdr_len) > avail)
        *out_len = avail;
      else
        *out_len = sz - hdr_len;
      return (*out_len > 0) ? 0 : -1;
    }
    if(sz < hdr_len || sz > fsize - pos)
      break;
    pos += sz;
  }
  return -1;
}

static int mp4_build_trak_box(mp4_buf_t *moov_pay, const mp4_ref_track_t *rt,
                              const mp4_sample_vec_t *svec, uint64_t mdat_out_data_off,
                              uint32_t movie_timescale, int is_video)
{
  mp4_buf_t stbl, minf, mdia, trak;
  uint64_t media_dur;
  uint64_t movie_dur;
  uint8_t *tkhd_copy = NULL, *mdhd_copy = NULL;
  uint32_t i;

  const int is_pcm = (!is_video && rt->acodec == MP4_A_PCM && rt->pcm_frame_bytes > 0);
  uint64_t total_samples = svec->count;

  if(svec->count == 0)
    return 0;
  memset(&stbl, 0, sizeof(stbl));
  memset(&minf, 0, sizeof(minf));
  memset(&mdia, 0, sizeof(mdia));
  memset(&trak, 0, sizeof(trak));

  if(is_pcm)
  {
    total_samples = 0;
    for(i = 0; i < svec->count; i++)
      total_samples += (uint64_t)(svec->items[i].size / rt->pcm_frame_bytes);
    if(total_samples == 0 || total_samples > 0xFFFFFFFFULL)
      return 0;
  }

  media_dur = total_samples * (uint64_t)(is_pcm ? 1U : rt->sample_delta);
  movie_dur = (rt->timescale > 0)
              ? ((media_dur * (uint64_t)movie_timescale) / (uint64_t)rt->timescale)
              : media_dur;

  /* 1. stbl = stsd + stts + [stss] + stsc + stsz + co64 */
  if(mp4_buf_append(&stbl, rt->stsd, rt->stsd_len) != 0) goto fail;
  {
    uint8_t stts_p[16];
    memset(stts_p, 0, sizeof(stts_p));
    mp4_put_be32(stts_p + 4, 1U);
    mp4_put_be32(stts_p + 8, (uint32_t)total_samples);
    mp4_put_be32(stts_p + 12, is_pcm ? 1U : rt->sample_delta);
    if(mp4_buf_box(&stbl, MP4_FOURCC('s','t','t','s'), stts_p, sizeof(stts_p)) != 0) goto fail;
  }
  if(is_video)
  {
    uint32_t nkeys = 0;
    for(i = 0; i < svec->count; i++)
      if(svec->items[i].is_key) nkeys++;
    if(nkeys > 0 && nkeys < svec->count)
    {
      mp4_buf_t stss;
      memset(&stss, 0, sizeof(stss));
      if(mp4_buf_u32(&stss, 0) != 0 || mp4_buf_u32(&stss, nkeys) != 0) { mp4_buf_free(&stss); goto fail; }
      for(i = 0; i < svec->count; i++)
      {
        if(svec->items[i].is_key && mp4_buf_u32(&stss, i + 1U) != 0)
        {
          mp4_buf_free(&stss);
          goto fail;
        }
      }
      if(mp4_buf_box(&stbl, MP4_FOURCC('s','t','s','s'), stss.data, stss.len) != 0) { mp4_buf_free(&stss); goto fail; }
      mp4_buf_free(&stss);
    }
  }
  if(is_pcm)
  {
    mp4_buf_t stsc;
    uint32_t entries = 0, prev_spc = 0;
    memset(&stsc, 0, sizeof(stsc));
    if(mp4_buf_u32(&stsc, 0) != 0 || mp4_buf_u32(&stsc, 0) != 0) { mp4_buf_free(&stsc); goto fail; }
    for(i = 0; i < svec->count; i++)
    {
      const uint32_t spc = svec->items[i].size / rt->pcm_frame_bytes;
      if(i == 0 || spc != prev_spc)
      {
        if(mp4_buf_u32(&stsc, i + 1U) != 0 || mp4_buf_u32(&stsc, spc) != 0 || mp4_buf_u32(&stsc, 1U) != 0)
        {
          mp4_buf_free(&stsc);
          goto fail;
        }
        prev_spc = spc;
        entries++;
      }
    }
    mp4_put_be32(stsc.data + 4, entries);
    if(mp4_buf_box(&stbl, MP4_FOURCC('s','t','s','c'), stsc.data, stsc.len) != 0) { mp4_buf_free(&stsc); goto fail; }
    mp4_buf_free(&stsc);
    {
      uint8_t stsz_p[12];
      memset(stsz_p, 0, sizeof(stsz_p));
      mp4_put_be32(stsz_p + 4, rt->pcm_frame_bytes);
      mp4_put_be32(stsz_p + 8, (uint32_t)total_samples);
      if(mp4_buf_box(&stbl, MP4_FOURCC('s','t','s','z'), stsz_p, sizeof(stsz_p)) != 0) goto fail;
    }
  }
  else
  {
    /* stsc: 1 sample per chunk -> direct 1-to-1 sample offset mapping via co64 */
    uint8_t stsc_p[20];
    memset(stsc_p, 0, sizeof(stsc_p));
    mp4_put_be32(stsc_p + 4, 1U);
    mp4_put_be32(stsc_p + 8, 1U);
    mp4_put_be32(stsc_p + 12, 1U);
    mp4_put_be32(stsc_p + 16, 1U);
    if(mp4_buf_box(&stbl, MP4_FOURCC('s','t','s','c'), stsc_p, sizeof(stsc_p)) != 0) goto fail;
    {
      mp4_buf_t stsz;
      memset(&stsz, 0, sizeof(stsz));
      if(mp4_buf_reserve(&stsz, 12U + (size_t)svec->count * 4U) != 0) { mp4_buf_free(&stsz); goto fail; }
      (void)mp4_buf_u32(&stsz, 0);
      (void)mp4_buf_u32(&stsz, 0);
      (void)mp4_buf_u32(&stsz, svec->count);
      for(i = 0; i < svec->count; i++)
        (void)mp4_buf_u32(&stsz, svec->items[i].size);
      if(mp4_buf_box(&stbl, MP4_FOURCC('s','t','s','z'), stsz.data, stsz.len) != 0) { mp4_buf_free(&stsz); goto fail; }
      mp4_buf_free(&stsz);
    }
  }
  {
    mp4_buf_t co64;
    memset(&co64, 0, sizeof(co64));
    if(mp4_buf_reserve(&co64, 8U + (size_t)svec->count * 8U) != 0) { mp4_buf_free(&co64); goto fail; }
    (void)mp4_buf_u32(&co64, 0);
    (void)mp4_buf_u32(&co64, svec->count);
    for(i = 0; i < svec->count; i++)
      (void)mp4_buf_u64(&co64, mdat_out_data_off + svec->items[i].mdat_rel_off);
    if(mp4_buf_box(&stbl, MP4_FOURCC('c','o','6','4'), co64.data, co64.len) != 0) { mp4_buf_free(&co64); goto fail; }
    mp4_buf_free(&co64);
  }

  /* 2. minf = vmhd/smhd + dinf + stbl */
  if(mp4_buf_append(&minf, rt->mh, rt->mh_len) != 0) goto fail;
  if(mp4_buf_append(&minf, rt->dinf, rt->dinf_len) != 0) goto fail;
  if(mp4_buf_box(&minf, MP4_FOURCC('s','t','b','l'), stbl.data, stbl.len) != 0) goto fail;

  /* 3. mdia = mdhd (updated duration) + hdlr + minf */
  mdhd_copy = mp4_dup_bytes(rt->mdhd, rt->mdhd_len);
  if(mdhd_copy == NULL) goto fail;
  if(rt->mdhd_len >= 32U && mdhd_copy[8] == 0)
    mp4_put_be32(mdhd_copy + 24, (media_dur > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (uint32_t)media_dur);
  else if(rt->mdhd_len >= 44U && mdhd_copy[8] == 1)
    mp4_put_be64(mdhd_copy + 32, media_dur);
  if(mp4_buf_append(&mdia, mdhd_copy, rt->mdhd_len) != 0) goto fail;
  if(mp4_buf_append(&mdia, rt->hdlr, rt->hdlr_len) != 0) goto fail;
  if(mp4_buf_box(&mdia, MP4_FOURCC('m','i','n','f'), minf.data, minf.len) != 0) goto fail;

  /* 4. trak = tkhd (updated duration) + mdia */
  tkhd_copy = mp4_dup_bytes(rt->tkhd, rt->tkhd_len);
  if(tkhd_copy == NULL) goto fail;
  if(rt->tkhd_len >= 36U && tkhd_copy[8] == 0)
    mp4_put_be32(tkhd_copy + 28, (movie_dur > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (uint32_t)movie_dur);
  else if(rt->tkhd_len >= 48U && tkhd_copy[8] == 1)
    mp4_put_be64(tkhd_copy + 36, movie_dur);
  if(mp4_buf_append(&trak, tkhd_copy, rt->tkhd_len) != 0) goto fail;
  if(mp4_buf_box(&trak, MP4_FOURCC('m','d','i','a'), mdia.data, mdia.len) != 0) goto fail;

  if(mp4_buf_box(moov_pay, MP4_FOURCC('t','r','a','k'), trak.data, trak.len) != 0) goto fail;

  free(tkhd_copy); free(mdhd_copy);
  mp4_buf_free(&stbl); mp4_buf_free(&minf); mp4_buf_free(&mdia); mp4_buf_free(&trak);
  return 0;

fail:
  free(tkhd_copy); free(mdhd_copy);
  mp4_buf_free(&stbl); mp4_buf_free(&minf); mp4_buf_free(&mdia); mp4_buf_free(&trak);
  return -1;
}

static void mp4_print_json(const mp4_repair_result_t *res, const char *corrupt_path,
                           const char *ref_path, const char *output_path)
{
  fputs("{\n  \"tool\": \"photorec-ng\",\n  \"command\": \"repair-video\",\n  \"ok\": ", stdout);
  fputs(res->ok ? "true" : "false", stdout);
  fputs(",\n  \"input\": ", stdout); json_write_escaped_str(stdout, corrupt_path);
  fputs(",\n  \"reference\": ", stdout); json_write_escaped_str(stdout, ref_path);
  fputs(",\n  \"output\": ", stdout); json_write_escaped_str(stdout, output_path);
  fputs(",\n  \"video_codec\": ", stdout); json_write_escaped_str(stdout, res->video_codec);
  fputs(",\n  \"audio_codec\": ", stdout); json_write_escaped_str(stdout, res->audio_codec);
  fprintf(stdout, ",\n  \"width\": %u,\n  \"height\": %u,\n  \"video_frames\": %u,\n  \"video_keyframes\": %u,\n  \"audio_frames\": %u,\n  \"mdat_bytes\": %llu,\n  \"output_bytes\": %llu,\n  \"duration_sec\": %.3f",
          res->width, res->height, res->video_frames, res->video_keyframes,
          res->audio_frames, (unsigned long long)res->mdat_bytes,
          (unsigned long long)res->output_bytes, res->duration_sec);
  if(res->error[0] != '\0')
  {
    fputs(",\n  \"error\": ", stdout);
    json_write_escaped_str(stdout, res->error);
  }
  fputs("\n}\n", stdout);
  fflush(stdout);
}

int ph_repair_mp4_video(const char *corrupt_path,
                        const char *ref_path,
                        const char *output_path,
                        int json_output,
                        mp4_repair_result_t *out_res)
{
  mp4_repair_result_t res;
  mp4_ref_info_t ref;
  FILE *cfp = NULL;
  FILE *ofp = NULL;
  char tmp_out[2048];
  uint64_t corrupt_fsize = 0, mdat_off = 0, mdat_len = 0;
  mp4_sample_vec_t vvec, avec;
  mp4_buf_t moov_pay, moov_box;
  uint8_t *win = NULL;
  const size_t win_cap = 2U * 1024U * 1024U;
  uint64_t mdat_out_data_off = 0;
  int rc = 1;

  memset(&res, 0, sizeof(res));
  memset(&ref, 0, sizeof(ref));
  memset(&vvec, 0, sizeof(vvec));
  memset(&avec, 0, sizeof(avec));
  memset(&moov_pay, 0, sizeof(moov_pay));
  memset(&moov_box, 0, sizeof(moov_box));
  tmp_out[0] = '\0';

  if(!corrupt_path || !ref_path || !output_path || !corrupt_path[0] || !ref_path[0] || !output_path[0])
  {
    snprintf(res.error, sizeof(res.error), "Missing required paths (--repair-video <corrupt> --reference <good> -o <out>)");
    goto done;
  }

  if(mp4_parse_reference(ref_path, &ref, res.error, sizeof(res.error)) != 0)
    goto done;

  snprintf(res.video_codec, sizeof(res.video_codec), "%s", ref.video.codec_name);
  if(ref.audio.valid)
    snprintf(res.audio_codec, sizeof(res.audio_codec), "%s", ref.audio.codec_name);
  res.width = ref.video.width;
  res.height = ref.video.height;

  cfp = fopen(corrupt_path, "rb");
  if(cfp == NULL)
  {
    snprintf(res.error, sizeof(res.error), "Cannot open corrupt video '%s': %s", corrupt_path, strerror(errno));
    goto done;
  }
  if(mp4_fseek(cfp, 0, SEEK_END) != 0)
  {
    snprintf(res.error, sizeof(res.error), "Cannot seek corrupt video");
    goto done;
  }
  {
    const off_t eo = ftello(cfp);
    if(eo < 16)
    {
      snprintf(res.error, sizeof(res.error), "Corrupt video file is too small");
      goto done;
    }
    corrupt_fsize = (uint64_t)eo;
  }

  if(mp4_locate_corrupt_mdat(cfp, corrupt_fsize, &mdat_off, &mdat_len) != 0)
  {
    /* Fallback: if file starts directly with raw AVCC/HVCC NALUs (no ftyp/mdat header) */
    mdat_off = 0;
    mdat_len = corrupt_fsize;
  }
  res.mdat_bytes = mdat_len;

  /* Streaming scan across corrupt mdat to index all video frames & audio packets */
  win = (uint8_t *)malloc(win_cap);
  if(win == NULL)
  {
    snprintf(res.error, sizeof(res.error), "Out of memory allocating scan window");
    goto done;
  }

  {
    uint64_t cur_rel = 0;
    int in_au = 0;
    uint64_t au_off = 0;
    uint32_t au_size = 0;
    uint8_t au_key = 0;
    int au_has_vcl = 0;
    uint64_t gap_start = 0;
    int in_gap = 0;
    uint64_t buf_rel = 0;
    size_t buf_valid = 0;

    if(mp4_fseek(cfp, mdat_off, SEEK_SET) != 0)
    {
      snprintf(res.error, sizeof(res.error), "Failed seeking to mdat");
      goto done;
    }

    while(cur_rel < mdat_len)
    {
      /* Refill sliding window when remaining buffered bytes < 512 KiB (or < next NALU) */
      if(cur_rel < buf_rel || cur_rel >= buf_rel + buf_valid ||
         (buf_rel + buf_valid < mdat_len && (buf_rel + buf_valid - cur_rel) < (512U * 1024U)))
      {
        size_t keep = 0;
        size_t to_read;
        uint64_t file_rem;
        if(cur_rel >= buf_rel && cur_rel < buf_rel + buf_valid)
        {
          keep = (size_t)(buf_rel + buf_valid - cur_rel);
          if(keep > 0)
            memmove(win, win + (size_t)(cur_rel - buf_rel), keep);
        }
        buf_rel = cur_rel;
        buf_valid = keep;
        file_rem = mdat_len - (buf_rel + buf_valid);
        to_read = ((uint64_t)(win_cap - buf_valid) < file_rem) ? (win_cap - buf_valid) : (size_t)file_rem;
        if(to_read > 0)
        {
          if(mp4_fseek(cfp, mdat_off + buf_rel + buf_valid, SEEK_SET) != 0)
            break;
          buf_valid += fread(win + buf_valid, 1, to_read, cfp);
        }
        if(cur_rel >= buf_rel + buf_valid)
          break;
      }

      {
        const size_t wpos = (size_t)(cur_rel - buf_rel);
        const size_t wavail = buf_valid - wpos;
        uint32_t total_len = 0;
        int is_key = 0;
        const int cls = mp4_classify_nalu(win + wpos, wavail, ref.video.vcodec,
                                          ref.video.nal_len_size, &total_len, &is_key);
        if(cls > 0 && total_len > 0)
        {
          if(in_gap)
          {
            const uint64_t gap_len = cur_rel - gap_start;
            if(gap_len > 0 && gap_len <= win_cap && gap_start >= buf_rel &&
               (gap_start - buf_rel) + gap_len <= buf_valid)
            {
              mp4_try_record_audio_gap(win + (size_t)(gap_start - buf_rel), (size_t)gap_len,
                                       gap_start, &ref.audio, &avec);
            }
            in_gap = 0;
          }
          if(cls == 1)
          {
            /* Non-VCL prefix (AUD/SPS/PPS/SEI): flush prior complete AU first */
            if(in_au && au_has_vcl)
            {
              (void)mp4_svec_push(&vvec, au_off, au_size, au_key);
              in_au = 0;
              au_has_vcl = 0;
              au_size = 0;
              au_key = 0;
            }
            if(!in_au)
            {
              in_au = 1;
              au_off = cur_rel;
              au_size = 0;
              au_key = 0;
              au_has_vcl = 0;
            }
            if(au_size <= UINT32_MAX - total_len)
              au_size += total_len;
          }
          else if(cls == 2)
          {
            /* New VCL slice starting a picture: flush previous AU if it already had a VCL slice */
            if(in_au && au_has_vcl)
            {
              (void)mp4_svec_push(&vvec, au_off, au_size, au_key);
              in_au = 0;
              au_size = 0;
              au_key = 0;
            }
            if(!in_au)
            {
              in_au = 1;
              au_off = cur_rel;
              au_size = 0;
              au_key = 0;
            }
            if(is_key) au_key = 1;
            au_has_vcl = 1;
            if(au_size <= UINT32_MAX - total_len)
              au_size += total_len;
          }
          else /* cls == 3: continuation slice of current picture */
          {
            if(!in_au)
            {
              in_au = 1;
              au_off = cur_rel;
              au_size = 0;
              au_key = 0;
            }
            if(is_key) au_key = 1;
            au_has_vcl = 1;
            if(au_size <= UINT32_MAX - total_len)
              au_size += total_len;
          }
          cur_rel += total_len;
        }
        else
        {
          /* Non-NALU byte (interleaved audio or padding): flush open video AU */
          if(in_au && au_has_vcl)
          {
            (void)mp4_svec_push(&vvec, au_off, au_size, au_key);
            in_au = 0;
            au_has_vcl = 0;
            au_size = 0;
            au_key = 0;
          }
          else if(in_au)
          {
            in_au = 0;
            au_size = 0;
            au_key = 0;
          }
          if(!in_gap)
          {
            in_gap = 1;
            gap_start = cur_rel;
          }
          cur_rel++;
        }
      }
    }
    if(in_au && au_has_vcl)
      (void)mp4_svec_push(&vvec, au_off, au_size, au_key);
    if(in_gap && cur_rel > gap_start)
    {
      const uint64_t gap_len = cur_rel - gap_start;
      if(gap_len <= win_cap && gap_start >= buf_rel && (gap_start - buf_rel) + gap_len <= buf_valid)
        mp4_try_record_audio_gap(win + (size_t)(gap_start - buf_rel), (size_t)gap_len, gap_start, &ref.audio, &avec);
    }
  }

  if(vvec.count == 0)
  {
    snprintf(res.error, sizeof(res.error), "No valid %s video frames found in corrupt mdat", ref.video.codec_name);
    goto done;
  }

  res.video_frames = vvec.count;
  if(ref.audio.valid && ref.audio.acodec == MP4_A_PCM && ref.audio.pcm_frame_bytes > 0)
  {
    uint32_t k;
    uint64_t total_pcm = 0;
    for(k = 0; k < avec.count; k++)
      total_pcm += (uint64_t)(avec.items[k].size / ref.audio.pcm_frame_bytes);
    res.audio_frames = (total_pcm > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (uint32_t)total_pcm;
  }
  else
  {
    res.audio_frames = avec.count;
  }
  {
    uint32_t k;
    for(k = 0; k < vvec.count; k++)
      if(vvec.items[k].is_key) res.video_keyframes++;
  }
  if(ref.video.timescale > 0)
    res.duration_sec = ((double)vvec.count * (double)ref.video.sample_delta) / (double)ref.video.timescale;

  /* Open atomic output temp file */
  {
    int fd;
    int n = snprintf(tmp_out, sizeof(tmp_out), "%s.tmp.%lu", output_path, (unsigned long)getpid());
    if(n < 0 || (size_t)n >= sizeof(tmp_out))
    {
      snprintf(res.error, sizeof(res.error), "Output path too long");
      goto done;
    }
#if !defined(__MINGW32__) && !defined(_WIN32) && defined(HAVE_FCNTL_H)
    {
      int flags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_NOFOLLOW
      flags |= O_NOFOLLOW;
#endif
      fd = open(tmp_out, flags, 0644);
      if(fd < 0)
      {
        snprintf(res.error, sizeof(res.error), "Cannot create output '%s': %s", tmp_out, strerror(errno));
        tmp_out[0] = '\0';
        goto done;
      }
      ofp = fdopen(fd, "wb");
      if(ofp == NULL)
      {
        close(fd);
        unlink(tmp_out);
        tmp_out[0] = '\0';
        snprintf(res.error, sizeof(res.error), "fdopen failed on output");
        goto done;
      }
    }
#else
    (void)fd;
    ofp = fopen(tmp_out, "wb");
    if(ofp == NULL)
    {
      snprintf(res.error, sizeof(res.error), "Cannot create output '%s': %s", tmp_out, strerror(errno));
      tmp_out[0] = '\0';
      goto done;
    }
#endif
  }

  /* 1. Write ftyp box */
  if(ref.ftyp != NULL && ref.ftyp_len >= 8U)
  {
    if(fwrite(ref.ftyp, 1, ref.ftyp_len, ofp) != ref.ftyp_len)
    {
      snprintf(res.error, sizeof(res.error), "Write failed on ftyp");
      goto done;
    }
    mdat_out_data_off += ref.ftyp_len;
  }
  else
  {
    static const uint8_t default_ftyp[24] = {
      0,0,0,24, 'f','t','y','p', 'i','s','o','m', 0,0,2,0, 'i','s','o','m', 'm','p','4','1'
    };
    if(fwrite(default_ftyp, 1, sizeof(default_ftyp), ofp) != sizeof(default_ftyp))
    {
      snprintf(res.error, sizeof(res.error), "Write failed on default ftyp");
      goto done;
    }
    mdat_out_data_off += sizeof(default_ftyp);
  }

  /* 2. Write mdat header (64-bit extended size if >= 4 GiB) + stream mdat payload */
  {
    uint8_t mhdr[16];
    size_t mhdr_len;
    uint64_t rem = mdat_len;
    if(mdat_len + 8ULL <= 0xFFFFFFFFULL)
    {
      mp4_put_be32(mhdr, (uint32_t)(mdat_len + 8ULL));
      mp4_put_be32(mhdr + 4, MP4_FOURCC('m','d','a','t'));
      mhdr_len = 8U;
    }
    else
    {
      mp4_put_be32(mhdr, 1U);
      mp4_put_be32(mhdr + 4, MP4_FOURCC('m','d','a','t'));
      mp4_put_be64(mhdr + 8, mdat_len + 16ULL);
      mhdr_len = 16U;
    }
    if(fwrite(mhdr, 1, mhdr_len, ofp) != mhdr_len)
    {
      snprintf(res.error, sizeof(res.error), "Write failed on mdat header");
      goto done;
    }
    mdat_out_data_off += mhdr_len;

    if(mp4_fseek(cfp, mdat_off, SEEK_SET) != 0)
    {
      snprintf(res.error, sizeof(res.error), "Seek failed copying mdat");
      goto done;
    }
    while(rem > 0)
    {
      const size_t chunk = (rem < win_cap) ? (size_t)rem : win_cap;
      if(fread(win, 1, chunk, cfp) != chunk || fwrite(win, 1, chunk, ofp) != chunk)
      {
        snprintf(res.error, sizeof(res.error), "I/O error copying mdat payload");
        goto done;
      }
      rem -= chunk;
    }
  }

  /* 3. Synthesize updated moov box */
  {
    uint8_t *mvhd_copy = mp4_dup_bytes(ref.mvhd, ref.mvhd_len);
    const uint64_t v_movie_dur = (ref.video.timescale > 0)
      ? (((uint64_t)vvec.count * (uint64_t)ref.video.sample_delta * (uint64_t)ref.movie_timescale) / (uint64_t)ref.video.timescale)
      : 0ULL;
    if(mvhd_copy == NULL)
    {
      snprintf(res.error, sizeof(res.error), "Out of memory building mvhd");
      goto done;
    }
    if(ref.mvhd_len >= 32U && mvhd_copy[8] == 0)
      mp4_put_be32(mvhd_copy + 24, (v_movie_dur > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (uint32_t)v_movie_dur);
    else if(ref.mvhd_len >= 44U && mvhd_copy[8] == 1)
      mp4_put_be64(mvhd_copy + 32, v_movie_dur);
    if(mp4_buf_append(&moov_pay, mvhd_copy, ref.mvhd_len) != 0)
    {
      free(mvhd_copy);
      snprintf(res.error, sizeof(res.error), "Out of memory building moov");
      goto done;
    }
    free(mvhd_copy);

    if(mp4_build_trak_box(&moov_pay, &ref.video, &vvec, mdat_out_data_off, ref.movie_timescale, 1) != 0)
    {
      snprintf(res.error, sizeof(res.error), "Failed building video track table");
      goto done;
    }
    if(ref.audio.valid && avec.count > 0)
    {
      if(mp4_build_trak_box(&moov_pay, &ref.audio, &avec, mdat_out_data_off, ref.movie_timescale, 0) != 0)
      {
        snprintf(res.error, sizeof(res.error), "Failed building audio track table");
        goto done;
      }
    }
    if(mp4_buf_box(&moov_box, MP4_FOURCC('m','o','o','v'), moov_pay.data, moov_pay.len) != 0)
    {
      snprintf(res.error, sizeof(res.error), "Failed wrapping moov box");
      goto done;
    }
    if(fwrite(moov_box.data, 1, moov_box.len, ofp) != moov_box.len)
    {
      snprintf(res.error, sizeof(res.error), "Write failed on moov box");
      goto done;
    }
    res.output_bytes = mdat_out_data_off + mdat_len + moov_box.len;
  }

  {
    int flush_ok = (fflush(ofp) == 0);
#if !defined(__MINGW32__) && !defined(_WIN32)
    if(flush_ok && fsync(fileno(ofp)) != 0)
      flush_ok = 0;
#endif
    if(fclose(ofp) != 0)
      flush_ok = 0;
    ofp = NULL;
    if(!flush_ok)
    {
      snprintf(res.error, sizeof(res.error), "Failed flushing repaired video");
      goto done;
    }
  }

#if defined(__MINGW32__) || defined(_WIN32)
  (void)unlink(output_path);
#endif
  if(rename(tmp_out, output_path) != 0)
  {
    snprintf(res.error, sizeof(res.error), "Failed committing output '%s': %s", output_path, strerror(errno));
    goto done;
  }
  tmp_out[0] = '\0';
  res.ok = 1;
  rc = 0;

done:
  if(ofp != NULL)
    fclose(ofp);
  if(tmp_out[0] != '\0')
    (void)unlink(tmp_out);
  if(cfp != NULL)
    fclose(cfp);
  free(win);
  free(vvec.items);
  free(avec.items);
  mp4_buf_free(&moov_pay);
  mp4_buf_free(&moov_box);
  mp4_ref_info_free(&ref);

  if(out_res != NULL)
    *out_res = res;

  if(json_output)
  {
    mp4_print_json(&res, corrupt_path, ref_path, output_path);
  }
  else if(res.ok)
  {
    printf("Repaired video written to %s\n", output_path);
    printf("  Video : %s %ux%u (%u frames, %u keyframes, %.2fs)\n",
           res.video_codec, res.width, res.height,
           res.video_frames, res.video_keyframes, res.duration_sec);
    if(res.audio_frames > 0)
      printf("  Audio : %s (%u packets)\n", res.audio_codec, res.audio_frames);
    printf("  Size  : %llu bytes\n", (unsigned long long)res.output_bytes);
  }
  else
  {
    fprintf(stderr, "photorec-ng --repair-video failed: %s\n", res.error);
  }
  return rc;
}
