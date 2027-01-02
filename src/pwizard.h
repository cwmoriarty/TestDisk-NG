/*
 * pwizard.h - Guided 4-step ncurses TUI recovery wizard for PhotoRec-NG.
 *
 * Copyright (C) 2027 Christopher W Moriarty <oss@cwmoriarty.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef _PHOTOREC_PWIZARD_H
#define _PHOTOREC_PWIZARD_H

#ifdef __cplusplus
extern "C" {
#endif

#if defined(HAVE_NCURSES) && !defined(DISABLED_FOR_FRAMAC)
/* Runs the 4-step guided TUI wizard (Source -> Formats -> Output -> Options/Start).
 * Returns 0 on normal exit/completion. */
int photorec_wizard_ncurses(struct ph_param *params,
                            struct ph_options *options,
                            const list_disk_t *list_disk,
                            alloc_data_t *list_search_space);
#endif

#ifdef __cplusplus
}
#endif

#endif /* _PHOTOREC_PWIZARD_H */
