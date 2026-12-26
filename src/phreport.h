/*

    File: phreport.h

    Forensic recovery reporting, SHA-256 verification, exact deduplication,
    and categorized folder organization for PhotoRec-NG.

    This software is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

 */
#ifndef _PHREPORT_H
#define _PHREPORT_H
#ifdef __cplusplus
extern "C" {
#endif

typedef struct ph_report_ctx ph_report_ctx_t;

ph_report_ctx_t *ph_report_create(const char *recup_dir, unsigned int first_dir_num,
                                  int dedup, int organize);

/* Process a finalized recovered file: computes SHA-256, detects/removes duplicates
 * when dedup is enabled, moves into organized category/date folders when organize
 * is enabled, and records metadata for the recovery dossier.
 * Returns 1 if the file was removed as a duplicate (caller should not count it),
 * or 0 if the file was kept. */
int ph_report_record_file(ph_report_ctx_t *ctx,
                          file_recovery_t *file_recovery,
                          const struct ph_param *params,
                          int is_corrupted);

/* Write SHA256SUMS.txt, recovery_manifest.json, and recovery_report.html into
 * <recup_dir>.<first_dir_num>/. Returns 0 on success, -1 on I/O failure. */
int ph_report_finalize(ph_report_ctx_t *ctx,
                       const struct ph_param *params,
                       const struct ph_options *options,
                       time_t end_time);

/* Accessors for TUI summary and --json output */
const char *ph_report_html_path(const ph_report_ctx_t *ctx);
const char *ph_report_manifest_path(const ph_report_ctx_t *ctx);
const char *ph_report_sha256_path(const ph_report_ctx_t *ctx);
uint64_t ph_report_total_bytes(const ph_report_ctx_t *ctx);
unsigned int ph_report_unique_count(const ph_report_ctx_t *ctx);
unsigned int ph_report_duplicate_count(const ph_report_ctx_t *ctx);
unsigned int ph_report_removed_count(const ph_report_ctx_t *ctx);
uint64_t ph_report_bytes_saved(const ph_report_ctx_t *ctx);

void ph_report_destroy(ph_report_ctx_t *ctx);

#ifdef __cplusplus
}
#endif
#endif
