/*

    File: file_jxl.c

    Copyright (C) 2026 Christopher W Moriarty <oss@cwmoriarty.com>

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

#if !defined(SINGLE_FORMAT) || defined(SINGLE_FORMAT_jxl)
#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#include <stdio.h>
#include "types.h"
#include "filegen.h"
#include "common.h"

#if !defined(SINGLE_FORMAT)
extern const file_hint_t file_hint_mov;
extern const file_hint_t file_hint_pdf;
extern const file_hint_t file_hint_tiff;
extern const file_hint_t file_hint_zip;
#endif

/* Bare JPEG XL codestream carver (ISO/IEC 18181-1, magic 0xFF 0x0A).
 * Container-wrapped .jxl files (00 00 00 0C 'JXL ') are handled by file_mov.c. */

static void register_header_check_jxl(file_stat_t *file_stat);

const file_hint_t file_hint_jxl = {
  .extension = "jxl",
  .description = "JPEG XL bare codestream",
  .max_filesize = 50U * 1024U * 1024U,
  .recover = 1,
  .enable_by_default = 1,
  .register_header_check = &register_header_check_jxl
};

typedef struct {
  const unsigned char *buf;
  unsigned int len;
  unsigned int bit_pos;
} jxl_br_t;

static int jxl_rd_bits(jxl_br_t *br, unsigned int n, uint32_t *out)
{
  uint32_t val = 0;
  unsigned int i;
  if(n == 0U)
  {
    *out = 0U;
    return 1;
  }
  if(n > 32U || br->bit_pos > br->len * 8U || n > br->len * 8U - br->bit_pos)
    return 0;
  for(i = 0; i < n; i++)
  {
    const unsigned int bp = br->bit_pos + i;
    const uint32_t bit = (br->buf[bp >> 3] >> (bp & 7U)) & 1U;
    val |= (bit << i);
  }
  br->bit_pos += n;
  *out = val;
  return 1;
}

static int jxl_rd_u32(jxl_br_t *br, uint32_t c0, unsigned int b0,
                      uint32_t c1, unsigned int b1,
                      uint32_t c2, unsigned int b2,
                      uint32_t c3, unsigned int b3,
                      uint32_t *out)
{
  uint32_t sel = 0, extra = 0;
  if(!jxl_rd_bits(br, 2U, &sel))
    return 0;
  switch(sel)
  {
    case 0U:
      if(!jxl_rd_bits(br, b0, &extra)) return 0;
      *out = c0 + extra;
      return 1;
    case 1U:
      if(!jxl_rd_bits(br, b1, &extra)) return 0;
      *out = c1 + extra;
      return 1;
    case 2U:
      if(!jxl_rd_bits(br, b2, &extra)) return 0;
      *out = c2 + extra;
      return 1;
    default:
      if(!jxl_rd_bits(br, b3, &extra)) return 0;
      *out = c3 + extra;
      return 1;
  }
}

static int jxl_rd_u64(jxl_br_t *br, uint64_t *out)
{
  uint32_t sel = 0, v = 0;
  if(!jxl_rd_bits(br, 2U, &sel))
    return 0;
  switch(sel)
  {
    case 0U:
      *out = 0ULL;
      return 1;
    case 1U:
      if(!jxl_rd_bits(br, 4U, &v)) return 0;
      *out = 1ULL + (uint64_t)v;
      return 1;
    case 2U:
      if(!jxl_rd_bits(br, 8U, &v)) return 0;
      *out = 17ULL + (uint64_t)v;
      return 1;
    default:
      {
        uint64_t acc = 0;
        unsigned int shift = 12U;
        if(!jxl_rd_bits(br, 12U, &v)) return 0;
        acc = (uint64_t)v;
        for(;;)
        {
          uint32_t cont = 0, chunk = 0;
          if(!jxl_rd_bits(br, 1U, &cont)) return 0;
          if(cont == 0U) break;
          if(shift == 60U)
          {
            if(!jxl_rd_bits(br, 4U, &chunk)) return 0;
            acc |= ((uint64_t)chunk << shift);
            break;
          }
          if(!jxl_rd_bits(br, 8U, &chunk)) return 0;
          acc |= ((uint64_t)chunk << shift);
          shift += 8U;
        }
        *out = acc;
        return 1;
      }
  }
}

static int jxl_rd_enum(jxl_br_t *br, uint32_t *out)
{
  uint32_t b = 0;
  if(!jxl_rd_bits(br, 1U, &b)) return 0;
  if(b == 0U) { *out = 0U; return 1; }
  if(!jxl_rd_bits(br, 1U, &b)) return 0;
  if(b == 0U) { *out = 1U; return 1; }
  if(!jxl_rd_bits(br, 1U, &b)) return 0;
  if(b == 0U)
  {
    uint32_t v = 0;
    if(!jxl_rd_bits(br, 4U, &v)) return 0;
    *out = 2U + v;
    return 1;
  }
  else
  {
    uint32_t v = 0;
    if(!jxl_rd_bits(br, 6U, &v)) return 0;
    *out = 18U + v;
    return 1;
  }
}

static int jxl_zero_pad_to_byte(jxl_br_t *br)
{
  if((br->bit_pos & 7U) != 0U)
  {
    uint32_t pad = 0;
    if(!jxl_rd_bits(br, 8U - (br->bit_pos & 7U), &pad) || pad != 0U)
      return 0;
  }
  return 1;
}

static int jxl_rd_bit_depth(jxl_br_t *br)
{
  uint32_t fp_sample = 0, bps = 0;
  if(!jxl_rd_bits(br, 1U, &fp_sample))
    return 0;
  if(fp_sample == 0U)
  {
    if(!jxl_rd_u32(br, 8U, 0U, 10U, 0U, 12U, 0U, 1U, 6U, &bps))
      return 0;
    if(bps < 1U || bps > 32U)
      return 0;
  }
  else
  {
    uint32_t exp_m1 = 0;
    if(!jxl_rd_u32(br, 32U, 0U, 16U, 0U, 24U, 0U, 1U, 6U, &bps) ||
       !jxl_rd_bits(br, 4U, &exp_m1))
      return 0;
    if(bps < 8U || bps > 32U || exp_m1 + 2U >= bps)
      return 0;
  }
  return 1;
}

static int jxl_parse_size_header(jxl_br_t *br, uint32_t *out_w, uint32_t *out_h)
{
  uint32_t small = 0, ratio = 0, w = 0, h = 0;
  if(!jxl_rd_bits(br, 1U, &small))
    return 0;
  if(small != 0U)
  {
    uint32_t y5 = 0;
    if(!jxl_rd_bits(br, 5U, &y5)) return 0;
    h = (y5 + 1U) * 8U;
    if(!jxl_rd_bits(br, 3U, &ratio)) return 0;
    if(ratio == 0U)
    {
      uint32_t x5 = 0;
      if(!jxl_rd_bits(br, 5U, &x5)) return 0;
      w = (x5 + 1U) * 8U;
    }
  }
  else
  {
    if(!jxl_rd_u32(br, 1U, 9U, 1U, 13U, 1U, 18U, 1U, 30U, &h))
      return 0;
    if(!jxl_rd_bits(br, 3U, &ratio))
      return 0;
    if(ratio == 0U)
    {
      if(!jxl_rd_u32(br, 1U, 9U, 1U, 13U, 1U, 18U, 1U, 30U, &w))
        return 0;
    }
  }
  if(ratio != 0U)
  {
    switch(ratio)
    {
      case 1U: w = h; break;
      case 2U: w = (uint32_t)(((uint64_t)h * 12ULL) / 10ULL); break;
      case 3U: w = (uint32_t)(((uint64_t)h * 4ULL) / 3ULL); break;
      case 4U: w = (uint32_t)(((uint64_t)h * 3ULL) / 2ULL); break;
      case 5U: w = (uint32_t)(((uint64_t)h * 16ULL) / 9ULL); break;
      case 6U: w = (uint32_t)(((uint64_t)h * 5ULL) / 4ULL); break;
      case 7U: w = h * 2U; break;
      default: return 0;
    }
  }
  if(w < 8U || h < 8U || w > 32768U || h > 32768U)
    return 0;
  *out_w = w;
  *out_h = h;
  return 1;
}

static int jxl_skip_colour_encoding(jxl_br_t *br, uint32_t *out_want_icc)
{
  uint32_t ce_def = 0, want_icc = 0, cs = 0;
  *out_want_icc = 0U;
  if(!jxl_rd_bits(br, 1U, &ce_def))
    return 0;
  if(ce_def != 0U)
    return 1;
  if(!jxl_rd_bits(br, 1U, &want_icc) || !jxl_rd_enum(br, &cs))
    return 0;
  /* ColourSpace: 0=RGB, 1=Gray, 2=XYB, 3=Unknown */
  if(cs > 3U)
    return 0;
  *out_want_icc = want_icc;
  if(want_icc != 0U)
    return 1;
  if(cs != 2U)
  {
    uint32_t wp = 0;
    if(!jxl_rd_enum(br, &wp)) return 0;
    /* WhitePoint: 1=D65, 2=Custom, 10=E, 11=DCI */
    if(wp != 1U && wp != 2U && wp != 10U && wp != 11U)
      return 0;
    if(wp == 2U)
    {
      uint32_t dummy = 0;
      if(!jxl_rd_u32(br, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, &dummy)) return 0;
      return 0; /* custom white point too uncommon for 2-byte magic carving */
    }
    if(cs != 1U)
    {
      uint32_t prim = 0;
      if(!jxl_rd_enum(br, &prim)) return 0;
      /* Primaries: 1=sRGB, 2=Custom, 9=2100, 11=P3 */
      if(prim != 1U && prim != 9U && prim != 11U)
        return 0;
    }
    {
      uint32_t have_gamma = 0;
      if(!jxl_rd_bits(br, 1U, &have_gamma)) return 0;
      if(have_gamma != 0U)
      {
        uint32_t gamma = 0;
        if(!jxl_rd_bits(br, 24U, &gamma)) return 0;
        if(gamma == 0U || gamma > 10000000U) return 0;
      }
      else
      {
        uint32_t tf = 0;
        if(!jxl_rd_enum(br, &tf)) return 0;
        /* TransferFunction: 1=709, 2=Unknown, 8=Linear, 13=sRGB, 16=PQ, 17=DCI, 18=HLG */
        if(tf != 1U && tf != 2U && tf != 8U && tf != 13U && tf != 16U && tf != 17U && tf != 18U)
          return 0;
      }
    }
    {
      uint32_t intent = 0;
      if(!jxl_rd_enum(br, &intent) || intent > 3U)
        return 0;
    }
  }
  return 1;
}

static int jxl_skip_blending_info(jxl_br_t *br, const uint32_t num_ec, uint32_t *out_mode)
{
  uint32_t bmode = 0;
  if(!jxl_rd_u32(br, 0U, 0U, 1U, 0U, 2U, 0U, 3U, 2U, &bmode)) return 0;
  if(bmode > 4U) return 0;
  if(num_ec > 0U && (bmode == 2U || bmode == 3U))
  {
    uint32_t alpha_c = 0;
    if(!jxl_rd_u32(br, 0U, 0U, 1U, 0U, 2U, 0U, 3U, 3U, &alpha_c)) return 0;
    if(alpha_c >= num_ec) return 0;
  }
  if((num_ec > 0U && (bmode == 2U || bmode == 3U)) || bmode == 4U)
  {
    uint32_t clamp = 0;
    if(!jxl_rd_bits(br, 1U, &clamp)) return 0;
  }
  if(bmode != 0U)
  {
    uint32_t source = 0;
    if(!jxl_rd_bits(br, 2U, &source)) return 0;
  }
  if(out_mode != NULL) *out_mode = bmode;
  return 1;
}

static int jxl_validate_frame_prefix(jxl_br_t *br, const uint32_t xyb_encoded, const uint32_t num_ec, const uint32_t have_anim, const uint32_t have_timecodes)
{
  uint32_t fh_def = 0;
  if(!jxl_rd_bits(br, 1U, &fh_def))
    return 0;
  if(fh_def != 0U)
  {
    /* FrameHeader all_default == 1 ends immediately with ZeroPadToByte() == 0 (full byte == 0x01) */
    if(!jxl_zero_pad_to_byte(br))
      return 0;
    /* Start of TOC: permuted_toc (1 bit) + first section size U32 (must be non-zero) */
    {
      uint32_t perm = 0, sec0 = 0;
      if(!jxl_rd_bits(br, 1U, &perm))
        return 0;
      if(perm == 0U)
      {
        if(!jxl_rd_u32(br, 0U, 10U, 1024U, 14U, 17408U, 22U, 4211712U, 30U, &sec0))
          return 0;
        if(sec0 == 0U || sec0 > 50U * 1024U * 1024U)
          return 0;
      }
    }
    return 1;
  }
  else
  {
    uint32_t ftype = 0, enc = 0, do_ycbcr = 0, ups = 0, is_last = 0, have_crop = 0, name_len = 0;
    uint64_t flags = 0;
    if(!jxl_rd_bits(br, 2U, &ftype) || !jxl_rd_bits(br, 1U, &enc) || !jxl_rd_u64(br, &flags))
      return 0;
    /* ISO/IEC 18181-1 defines flags bits 0..7 only */
    if(flags > 0xFFULL)
      return 0;
    /* FrameType 0=Regular, 1=LF, 2=ReferenceOnly, 3=SkipProgressive; first frame is never ReferenceOnly */
    if(ftype == 2U)
      return 0;
    if(xyb_encoded == 0U)
    {
      if(!jxl_rd_bits(br, 1U, &do_ycbcr)) return 0;
    }
    if((flags & 0x80ULL) == 0ULL)
    {
      if(do_ycbcr != 0U)
      {
        uint32_t jup = 0;
        if(!jxl_rd_bits(br, 6U, &jup)) return 0;
      }
      if(!jxl_rd_u32(br, 1U, 0U, 2U, 0U, 4U, 0U, 8U, 0U, &ups))
        return 0;
      {
        uint32_t ec_i;
        for(ec_i = 0; ec_i < num_ec; ec_i++)
        {
          uint32_t ecu = 0;
          if(!jxl_rd_bits(br, 2U, &ecu)) return 0;
        }
      }
    }
    if(enc == 1U)
    {
      uint32_t gss = 0;
      if(!jxl_rd_bits(br, 2U, &gss)) return 0;
    }
    if(xyb_encoded != 0U && enc == 0U)
    {
      uint32_t xqm = 0, bqm = 0;
      if(!jxl_rd_bits(br, 3U, &xqm) || !jxl_rd_bits(br, 3U, &bqm))
        return 0;
    }
    /* Passes */
    {
      uint32_t num_passes = 0;
      if(!jxl_rd_u32(br, 1U, 0U, 2U, 0U, 3U, 0U, 4U, 3U, &num_passes))
        return 0;
      if(num_passes > 11U)
        return 0;
      if(num_passes > 1U)
      {
        uint32_t num_ds = 0, di;
        if(!jxl_rd_u32(br, 0U, 0U, 1U, 0U, 2U, 0U, 3U, 1U, &num_ds)) return 0;
        if(num_ds >= num_passes) return 0;
        for(di = 0; di < num_passes - 1U; di++)
        {
          uint32_t sh = 0;
          if(!jxl_rd_bits(br, 2U, &sh)) return 0;
        }
        for(di = 0; di < num_ds; di++)
        {
          uint32_t ds = 0;
          if(!jxl_rd_bits(br, 2U, &ds)) return 0;
        }
        for(di = 0; di < num_ds; di++)
        {
          uint32_t lp = 0;
          if(!jxl_rd_u32(br, 0U, 0U, 1U, 0U, 2U, 0U, 0U, 3U, &lp)) return 0;
        }
      }
    }
    if(ftype == 1U)
    {
      uint32_t lf_level = 0;
      if(!jxl_rd_bits(br, 2U, &lf_level)) return 0;
    }
    else
    {
      if(!jxl_rd_bits(br, 1U, &have_crop)) return 0;
      if(have_crop != 0U)
        return 0; /* cropped first frame is extremely rare; avoid unparsed bits */
    }
    /* BlendingInfo (only if Regular or SkipProgressive, full_frame=1 -> !have_crop) */
    {
      uint32_t bmode = 0, dur = 0, save_ref = 0;
      if(ftype == 0U || ftype == 3U)
      {
        uint32_t ec_i;
        if(!jxl_skip_blending_info(br, num_ec, &bmode)) return 0;
        for(ec_i = 0; ec_i < num_ec; ec_i++)
        {
          uint32_t ebm = 0;
          if(!jxl_skip_blending_info(br, num_ec, &ebm)) return 0;
        }
        if(have_anim != 0U)
        {
          if(!jxl_rd_u32(br, 0U, 0U, 1U, 0U, 0U, 8U, 0U, 32U, &dur)) return 0;
          if(have_timecodes != 0U)
          {
            uint32_t timecode = 0;
            if(!jxl_rd_bits(br, 32U, &timecode)) return 0;
          }
        }
        if(!jxl_rd_bits(br, 1U, &is_last)) return 0;
      }
      if(ftype != 1U && is_last == 0U)
      {
        if(!jxl_rd_bits(br, 2U, &save_ref)) return 0;
      }
      if(ftype != 1U && is_last == 0U && (dur == 0U || save_ref != 0U) &&
         bmode == 0U && (ftype == 0U || ftype == 3U))
      {
        uint32_t save_before_ct = 0;
        if(!jxl_rd_bits(br, 1U, &save_before_ct)) return 0;
      }
    }
    /* frame name_len: U32(0, 0, 16+Bits(4), 48+Bits(10)) - almost always 0 */
    if(!jxl_rd_u32(br, 0U, 0U, 0U, 4U, 16U, 4U, 48U, 10U, &name_len))
      return 0;
    if(name_len > 32U)
      return 0;
    {
      uint32_t ni;
      for(ni = 0; ni < name_len; ni++)
      {
        uint32_t ch = 0;
        if(!jxl_rd_bits(br, 8U, &ch) || ch < 0x20U || ch > 0x7EU)
          return 0;
      }
    }
    /* RestorationFilter */
    {
      uint32_t rf_def = 0;
      if(!jxl_rd_bits(br, 1U, &rf_def)) return 0;
      if(rf_def == 0U)
      {
        uint32_t gab = 0, epf = 0;
        uint64_t rf_ext = 0;
        if(!jxl_rd_bits(br, 1U, &gab)) return 0;
        if(gab != 0U)
        {
          uint32_t gab_custom = 0;
          if(!jxl_rd_bits(br, 1U, &gab_custom)) return 0;
          if(gab_custom != 0U) return 0;
        }
        if(!jxl_rd_bits(br, 2U, &epf)) return 0;
        if(epf != 0U)
        {
          if(enc == 0U)
          {
            uint32_t sh_cust = 0;
            if(!jxl_rd_bits(br, 1U, &sh_cust)) return 0;
            if(sh_cust != 0U) return 0;
          }
          {
            uint32_t w_cust = 0, s_cust = 0;
            if(!jxl_rd_bits(br, 1U, &w_cust) || !jxl_rd_bits(br, 1U, &s_cust)) return 0;
            if(w_cust != 0U || s_cust != 0U) return 0;
          }
        }
        if(!jxl_rd_u64(br, &rf_ext) || rf_ext != 0ULL)
          return 0;
      }
    }
    /* FrameHeader extensions (must be 0) + ZeroPadToByte() == 0 */
    {
      uint64_t fh_ext = 0;
      if(!jxl_rd_u64(br, &fh_ext) || fh_ext != 0ULL)
        return 0;
      if(!jxl_zero_pad_to_byte(br))
        return 0;
    }
    return 1;
  }
}

static int jxl_validate_codestream(const unsigned char *buffer, const unsigned int buffer_size)
{
  jxl_br_t br;
  uint32_t w = 0, h = 0;
  uint32_t all_default = 0;
  uint32_t xyb_encoded = 1U;
  uint32_t num_ec = 0U;
  uint32_t have_anim = 0U;
  uint32_t have_timecodes = 0U;
  uint32_t want_icc = 0U;
  uint32_t default_m = 0U;

  if(buffer_size < 32U || buffer[0] != 0xFF || buffer[1] != 0x0A)
    return 0;

  br.buf = buffer;
  br.len = (buffer_size < 128U) ? buffer_size : 128U;
  br.bit_pos = 16U;

  if(!jxl_parse_size_header(&br, &w, &h))
    return 0;

  /* ImageMetadata (ISO/IEC 18181-1 Annex A.6) */
  if(!jxl_rd_bits(&br, 1U, &all_default))
    return 0;

  if(all_default == 0U)
  {
    uint32_t extra_fields = 0, mod16 = 0;
    uint64_t ext = 0;
    if(!jxl_rd_bits(&br, 1U, &extra_fields))
      return 0;
    if(extra_fields != 0U)
    {
      uint32_t orient = 0, have_intr = 0, have_prev = 0;
      if(!jxl_rd_bits(&br, 3U, &orient) ||
         !jxl_rd_bits(&br, 1U, &have_intr) ||
         !jxl_rd_bits(&br, 1U, &have_prev) ||
         !jxl_rd_bits(&br, 1U, &have_anim))
        return 0;
      if(have_intr != 0U)
      {
        uint32_t iw = 0, ih = 0;
        if(!jxl_parse_size_header(&br, &iw, &ih))
          return 0;
      }
      if(have_prev != 0U)
      {
        uint32_t div8 = 0, ph = 0, pr = 0, pw = 0;
        if(!jxl_rd_bits(&br, 1U, &div8)) return 0;
        if(div8 != 0U)
        {
          if(!jxl_rd_u32(&br, 16U, 0U, 32U, 0U, 1U, 5U, 33U, 9U, &ph)) return 0;
        }
        else
        {
          if(!jxl_rd_u32(&br, 1U, 6U, 65U, 8U, 321U, 10U, 1345U, 12U, &ph)) return 0;
        }
        if(!jxl_rd_bits(&br, 3U, &pr)) return 0;
        if(pr == 0U)
        {
          if(div8 != 0U)
          {
            if(!jxl_rd_u32(&br, 16U, 0U, 32U, 0U, 1U, 5U, 33U, 9U, &pw)) return 0;
          }
          else
          {
            if(!jxl_rd_u32(&br, 1U, 6U, 65U, 8U, 321U, 10U, 1345U, 12U, &pw)) return 0;
          }
        }
        if(ph == 0U || ph > 4096U || pw > 4096U)
          return 0;
      }
      if(have_anim != 0U)
      {
        uint32_t tps_n = 0, tps_d = 0, loops = 0;
        if(!jxl_rd_u32(&br, 100U, 0U, 1000U, 0U, 1U, 10U, 1U, 30U, &tps_n) ||
           !jxl_rd_u32(&br, 1U, 0U, 1001U, 0U, 1U, 8U, 1U, 10U, &tps_d) ||
           !jxl_rd_u32(&br, 0U, 0U, 0U, 3U, 0U, 16U, 0U, 32U, &loops) ||
           !jxl_rd_bits(&br, 1U, &have_timecodes))
          return 0;
        if(tps_n == 0U || tps_d == 0U)
          return 0;
      }
    }

    if(!jxl_rd_bit_depth(&br))
      return 0;
    if(!jxl_rd_bits(&br, 1U, &mod16))
      return 0;
    if(!jxl_rd_u32(&br, 0U, 0U, 1U, 0U, 2U, 0U, 1U, 12U, &num_ec))
      return 0;
    if(num_ec > 2U)
      return 0;
    /* Parse each ExtraChannelInfo (default alpha = 1 bit '1'; non-default rejected if invalid) */
    {
      uint32_t ec_i;
      for(ec_i = 0; ec_i < num_ec; ec_i++)
      {
        uint32_t d_alpha = 0;
        if(!jxl_rd_bits(&br, 1U, &d_alpha)) return 0;
        if(d_alpha == 0U)
        {
          uint32_t ec_type = 0, dim_shift = 0, name_len = 0, ni;
          if(!jxl_rd_enum(&br, &ec_type) || ec_type > 7U) return 0;
          if(!jxl_rd_bit_depth(&br)) return 0;
          if(!jxl_rd_u32(&br, 0U, 0U, 3U, 0U, 4U, 0U, 1U, 3U, &dim_shift)) return 0;
          if(!jxl_rd_u32(&br, 0U, 0U, 0U, 4U, 16U, 4U, 48U, 10U, &name_len) || name_len > 32U) return 0;
          for(ni = 0; ni < name_len; ni++)
          {
            uint32_t ch = 0;
            if(!jxl_rd_bits(&br, 8U, &ch) || ch < 0x20U || ch > 0x7EU) return 0;
          }
          if(ec_type == 0U)
          {
            uint32_t alpha_assoc = 0;
            if(!jxl_rd_bits(&br, 1U, &alpha_assoc)) return 0;
          }
          else
          {
            /* SpotColor/CFA/etc. extra fields: rare in bare codestreams */
            return 0;
          }
        }
      }
    }

    if(!jxl_rd_bits(&br, 1U, &xyb_encoded))
      return 0;
    if(!jxl_skip_colour_encoding(&br, &want_icc))
      return 0;
    if(extra_fields != 0U)
    {
      uint32_t tm_def = 0;
      if(!jxl_rd_bits(&br, 1U, &tm_def)) return 0;
      if(tm_def == 0U)
      {
        uint32_t tm_dummy = 0;
        /* intensity_target(16), min_nits(16), relative(1), linear_below(16) = 49 bits */
        if(!jxl_rd_bits(&br, 32U, &tm_dummy) || !jxl_rd_bits(&br, 17U, &tm_dummy))
          return 0;
      }
    }
    /* ImageMetadata extensions: must be 0 in ISO 18181-1 */
    if(!jxl_rd_u64(&br, &ext) || ext != 0ULL)
      return 0;
  }

  /* default_transform_data (1 bit, immediately after ImageMetadata for both all_default=0 and 1) */
  if(!jxl_rd_bits(&br, 1U, &default_m) || default_m != 1U)
    return 0;

  /* ZeroPadToByte(): all padding bits to byte boundary MUST be zero per ISO 18181-1 */
  if(!jxl_zero_pad_to_byte(&br))
    return 0;

  /* When no embedded ICC profile precedes the first frame, validate FrameHeader + ZeroPadToByte */
  if(want_icc == 0U)
  {
    if(!jxl_validate_frame_prefix(&br, xyb_encoded, num_ec, have_anim, have_timecodes))
      return 0;
  }
  else
  {
    /* ICC profile starts with encoded_size U64 > 0 */
    uint64_t icc_sz = 0;
    if(!jxl_rd_u64(&br, &icc_sz) || icc_sz < 128ULL || icc_sz > 4ULL * 1024ULL * 1024ULL)
      return 0;
  }

  /* Reject trivial all-zero or all-0xFF bodies */
  {
    unsigned int k, nz = 0;
    const unsigned int check_len = (buffer_size < 32U) ? buffer_size : 32U;
    for(k = 2U; k < check_len; k++)
    {
      if(buffer[k] != 0x00 && buffer[k] != 0xFF)
        nz++;
    }
    if(nz < 4U)
      return 0;
  }

  return 1;
}

static int header_check_jxl(const unsigned char *buffer, const unsigned int buffer_size, const unsigned int safe_header_only, const file_recovery_t *file_recovery, file_recovery_t *file_recovery_new)
{
  (void)safe_header_only;
  if(buffer_size < 32U)
    return 0;
  /* Do not carve an embedded bare codestream out of an active .jxl, DNG 1.7 TIFF, MOV, ZIP, or PDF */
  if(file_recovery->file_stat != NULL &&
     ((file_recovery->extension != NULL && strcmp(file_recovery->extension, "jxl") == 0)
#if !defined(SINGLE_FORMAT)
      || file_recovery->file_stat->file_hint == &file_hint_tiff
      || file_recovery->file_stat->file_hint == &file_hint_mov
      || file_recovery->file_stat->file_hint == &file_hint_zip
      || file_recovery->file_stat->file_hint == &file_hint_pdf
#endif
     ))
  {
    header_ignored(file_recovery_new);
    return 0;
  }
  if(!jxl_validate_codestream(buffer, buffer_size))
    return 0;

  reset_file_recovery(file_recovery_new);
  file_recovery_new->extension = file_hint_jxl.extension;
  file_recovery_new->min_filesize = 64ULL;
  return 1;
}

static void register_header_check_jxl(file_stat_t *file_stat)
{
  static const unsigned char jxl_codestream_magic[2] = { 0xFF, 0x0A };
  register_header_check(0, jxl_codestream_magic, sizeof(jxl_codestream_magic), &header_check_jxl, file_stat);
}
#endif
