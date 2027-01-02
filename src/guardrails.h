/*

    File: guardrails.h

    Shared recovery safety guardrails for TestDisk-NG and PhotoRec-NG:
    - Same-physical-device destination detection (macOS IOKit, Linux sysfs/Btrfs)
    - Upfront destination free-space checks
    - SSD / TRIM detection
    - Encryption header detection (LUKS, BitLocker, FileVault/APFS) and
      Shannon entropy zero-file root-cause diagnosis

    This software is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

 */
#ifndef _TESTDISK_GUARDRAILS_H
#define _TESTDISK_GUARDRAILS_H
#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  TD_ENC_NONE = 0,
  TD_ENC_LUKS = 1,
  TD_ENC_BITLOCKER = 2,
  TD_ENC_FILEVAULT = 3,
  TD_ENC_CORESTORAGE = 4,
  TD_ENC_HIGH_ENTROPY = 5
} td_enc_type_t;

typedef struct {
  td_enc_type_t enc_type;
  double entropy_bits;
  double zero_pct;
  double ff_pct;
  int is_ssd;
  int trim_supported;
  int is_apfs;
  const char *cause_code;
  const char *summary;
  const char *hint;
} td_media_diag_t;

/* Global --allow-same-device override and filecopy refusal status for TestDisk-NG */
void td_set_allow_same_device(int allow);
int td_get_allow_same_device(void);
void td_set_filecopy_refused(int refused);
int td_get_filecopy_refused(void);

/* Returns 1 if dest_path resides on the same physical block/char device (or shares
 * a physical disk / APFS container / LVM PV) as disk->device, 0 otherwise. */
int td_is_same_device_dest(const disk_t *disk, const char *dest_path,
                            char *resolved_dir, size_t resolved_dir_sz);

/* Queries available free bytes on the filesystem hosting dest_path (walking up
 * non-existent path components). Returns 1 on success, 0 on failure. */
int td_get_dest_free_bytes(const char *dest_path, uint64_t *out_free_bytes,
                           char *resolved_dir, size_t resolved_dir_sz);

/* Returns 1 if disk is an SSD/NVMe physical device where TRIM/discard may clear
 * deleted blocks. Sets *out_trim_supported = 1 when OS confirms UNMAP/discard. */
int td_disk_trim_likely(const disk_t *disk, int *out_trim_supported);

/* Compute Shannon entropy (0.0 .. 8.0 bits/byte) from a 256-bin byte histogram. */
double td_compute_entropy_bits(const uint64_t byte_hist[256], uint64_t total_samples);

/* Read-only probe for explicit encryption signatures (LUKS1/2, BitLocker, FileVault/APFS)
 * and SSD/TRIM status on disk/partition. */
void td_probe_encryption(disk_t *disk, const partition_t *partition, td_media_diag_t *out);

/* Return short canonical lowercase identifier ("luks", "bitlocker", "filevault",
 * "corestorage", "high_entropy") or NULL when unencrypted. */
const char *td_enc_type_name(td_enc_type_t enc_type);

/* Format a concrete read-only unlock command for the given encryption type and disk/partition. */
void td_format_unlock_command(td_enc_type_t enc_type, const disk_t *disk,
                              const partition_t *partition, char *out, size_t out_sz);

/* Full zero-file recovery root-cause diagnosis combining scanned block stats,
 * byte-histogram entropy, I/O bad-sector count, encryption signatures, and SSD/TRIM status. */
void td_diagnose_zero_files(disk_t *disk, const partition_t *partition,
                            uint64_t total_bytes, uint64_t zero_bytes, uint64_t ff_bytes,
                            const uint64_t byte_hist[256], uint64_t hist_samples,
                            uint64_t io_bad_sectors,
                            td_media_diag_t *out);

/* Print actionable OS-specific hint for device/image open failures (macOS EBUSY
 * diskutil unmountDisk, macOS EPERM Full Disk Access, non-root EACCES sudo). */
void td_print_open_error(FILE *out, const char *device, int errnum, const char *prog_name);

#ifdef __cplusplus
}
#endif
#endif
