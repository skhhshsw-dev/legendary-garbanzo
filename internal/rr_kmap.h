/* rr_kmap.h - Kernel-assisted PE64 manual mapper for protected targets. */
#ifndef RR_KMAP_H
#define RR_KMAP_H

#include <stdint.h>
#include <stddef.h>
#include "internal/rr_map.h"

#ifdef __cplusplus
extern "C" {
#endif

void rr_kmap_set_dxgi_hint(uint64_t vt_rva, uint64_t sec_rva, uint32_t hwnd_off);
void rr_kmap_set_session_hint(int64_t expiry_unix, const char* label);
void rr_kmap_set_monitor_url(const char* url);
void rr_kmap_set_monitor_ctx(const char* dc_id, const char* dc_user, const char* key_tag,
                             const char* anchor, const char* hw_fp, const char* sess_tok);

/* Maps dll_path into target pid without usermode VM/thread handles or
 * NtCreateThreadEx. Temporarily loads the helper driver via driver_path and
 * unloads it with trace cleanup before returning. Return 1 on success, 0 on error. */
int rr_kmap_dll(uint32_t pid, const char* dll_path, const wchar_t* driver_path,
                RR_MAP_RESULT* out, char* err, size_t err_cap);

/* Maps an already-decrypted PE64 buffer directly from memory without writing
 * any plaintext payload to disk. Return 1 on success, 0 on error. */
int rr_kmap_memory(uint32_t pid, const uint8_t* pe_bytes, size_t pe_size,
                   const wchar_t* driver_path, RR_MAP_RESULT* out,
                   char* err, size_t err_cap);
int rr_kmap_masked_memory(uint32_t pid, const uint8_t* masked_bytes, size_t pe_size,
                          uint64_t mask_key, const wchar_t* driver_path,
                          RR_MAP_RESULT* out, char* err, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif /* RR_KMAP_H */
