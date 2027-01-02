/*
 * mp4_repair.h - Reference-based ISO BMFF (MP4/MOV) moov atom reconstruction
 *                for unfinalized / power-loss camera recordings.
 *
 * Copyright (C) 2027 Christopher W Moriarty <oss@cwmoriarty.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef _MP4_REPAIR_H
#define _MP4_REPAIR_H
#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

typedef struct {
  int ok;
  char video_codec[8];
  char audio_codec[8];
  uint32_t width;
  uint32_t height;
  uint32_t video_frames;
  uint32_t video_keyframes;
  uint32_t audio_frames;
  uint64_t mdat_bytes;
  uint64_t output_bytes;
  double duration_sec;
  char error[256];
} mp4_repair_result_t;

int ph_repair_mp4_video(const char *corrupt_path,
                        const char *ref_path,
                        const char *output_path,
                        int json_output,
                        mp4_repair_result_t *out_res);

#ifdef __cplusplus
}
#endif
#endif
