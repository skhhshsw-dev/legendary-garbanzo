#pragma once
#ifndef RR_LOADER_ARMOR_H
#define RR_LOADER_ARMOR_H

#ifdef __cplusplus
extern "C" {
#endif

/* Returns 1 if the environment looks real (not a sandbox/VM/emulator).
 * Returns 0 if sandbox artifacts were detected — caller should exit clean. */
int loader_armor_check_environment(void);

/* Erases PE Rich header, zeros debug directory, randomizes timestamp.
 * Call once after image is loaded. */
void loader_armor_scrub_pe(void);

/* Verifies timing consistency — returns 0 if emulator detected. */
int loader_armor_timing_gate(void);

#ifdef __cplusplus
}
#endif
#endif
