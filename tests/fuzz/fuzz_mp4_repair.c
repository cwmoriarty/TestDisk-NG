/*
 * fuzz_mp4_repair.c - libFuzzer harness for MP4/MOV reference moov repair.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "config.h"
#include "types.h"
#include "common.h"
#include "mp4_repair.h"

void json_write_escaped_str(FILE *out, const char *s)
{
  fputs(s ? "\"\"" : "null", out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  char ref_p[128], cor_p[128], out_p[128];
  size_t split;
  FILE *f;
  mp4_repair_result_t res;

  if(size < 32 || size > 512U * 1024U)
    return 0;

  split = (size_t)data[0] * 16U;
  if(split < 16U || split >= size - 16U)
    split = size / 2U;

  snprintf(ref_p, sizeof(ref_p), "/tmp/fuzz_mp4_ref_%lu.mp4", (unsigned long)getpid());
  snprintf(cor_p, sizeof(cor_p), "/tmp/fuzz_mp4_cor_%lu.mp4", (unsigned long)getpid());
  snprintf(out_p, sizeof(out_p), "/tmp/fuzz_mp4_out_%lu.mp4", (unsigned long)getpid());

  f = fopen(ref_p, "wb");
  if(f) { fwrite(data + 1, 1, split - 1, f); fclose(f); }
  f = fopen(cor_p, "wb");
  if(f) { fwrite(data + split, 1, size - split, f); fclose(f); }

  (void)ph_repair_mp4_video(cor_p, ref_p, out_p, 0, &res);

  unlink(ref_p);
  unlink(cor_p);
  unlink(out_p);
  return 0;
}
