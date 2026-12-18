#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <tlhelp32.h>
#include <winioctl.h>
#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")

#include "internal/rr_vault.h"
#include "internal/rr_obf.h"

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

static int ct_equal(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

void sltn_secure_wipe(void* ptr, size_t len) {
    if (ptr && len) SecureZeroMemory(ptr, len);
}

int64_t sltn_unix_now(void) {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    if (uli.QuadPart < 116444736000000000ULL) return 0;
    return (int64_t)((uli.QuadPart - 116444736000000000ULL) / 10000000ULL);
}

static void bytes_to_hex(const uint8_t* in, size_t len, char* out, size_t cap) {
    if (!out || cap == 0) return;
    static const char kHex[] = "0123456789ABCDEF";
    size_t pos = 0;
    for (size_t i = 0; i < len && pos + 2 < cap; ++i) {
        out[pos++] = kHex[(in[i] >> 4) & 0xF];
        out[pos++] = kHex[in[i] & 0xF];
    }
    out[pos] = 0;
}

int sltn_parse_hex32(const char* hex, uint8_t out_bytes[32]) {
    if (!hex || !out_bytes) return 0;
    uint8_t tmp[32]{};
    int nibbles = 0;
    for (const char* p = hex; *p; ++p) {
        char c = *p;
        if (c == '-' || c == ' ' || c == '\t' || c == ':') continue;
        int v = -1;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = 10 + (c - 'a');
        else if (c >= 'A' && c <= 'F') v = 10 + (c - 'A');
        else return 0;
        if (nibbles >= 64) return 0;
        if ((nibbles & 1) == 0) tmp[nibbles >> 1] = (uint8_t)(v << 4);
        else tmp[nibbles >> 1] |= (uint8_t)v;
        ++nibbles;
    }
    if (nibbles != 64) return 0;
    memcpy(out_bytes, tmp, 32);
    sltn_secure_wipe(tmp, sizeof(tmp));
    return 1;
}

int sltn_normalize_key(const char* raw_key, char* out_buf, size_t out_cap) {
    if (!raw_key || !out_buf || out_cap < 8) return 0;
    size_t pos = 0;
    for (const char* p = raw_key; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
        if (pos + 1 >= out_cap) return 0;
        out_buf[pos++] = (char)c;
    }
    out_buf[pos] = 0;
    return pos > 0;
}

int sltn_random_bytes(uint8_t* out, size_t len) {
    if (!out || len == 0) return 0;
    return NT_SUCCESS(BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG)) ? 1 : 0;
}

int sltn_generate_key_string(char* out, size_t cap) {
    static const char kAlphabet[] = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    if (!out || cap < 25) return 0;
    uint8_t rnd[16]{};
    if (!sltn_random_bytes(rnd, sizeof(rnd))) return 0;
    snprintf(out, cap, SLTN_STR("SLTN-"));
    size_t pos = 5;
    for (int i = 0; i < 16; ++i) {
        if (i > 0 && (i % 4) == 0) out[pos++] = '-';
        out[pos++] = kAlphabet[rnd[i] % (sizeof(kAlphabet) - 1)];
    }
    out[pos] = 0;
    sltn_secure_wipe(rnd, sizeof(rnd));
    return 1;
}

static int sha256_bytes(const void* data, size_t len, uint8_t out[32]) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    int ok = 0;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0))) goto done;
    if (!NT_SUCCESS(BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0))) goto done;
    if (len > 0 && !NT_SUCCESS(BCryptHashData(hash, (PUCHAR)data, (ULONG)len, 0))) goto done;
    if (!NT_SUCCESS(BCryptFinishHash(hash, out, 32, 0))) goto done;
    ok = 1;
done:
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

static int hmac_sha256(const uint8_t* key, size_t key_len,
                       const uint8_t* msg, size_t msg_len,
                       uint8_t out[32]) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    int ok = 0;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG)))
        goto done;
    if (!NT_SUCCESS(BCryptCreateHash(alg, &hash, NULL, 0, (PUCHAR)key, (ULONG)key_len, 0)))
        goto done;
    if (msg_len > 0 && !NT_SUCCESS(BCryptHashData(hash, (PUCHAR)msg, (ULONG)msg_len, 0)))
        goto done;
    if (!NT_SUCCESS(BCryptFinishHash(hash, out, 32, 0)))
        goto done;
    ok = 1;
done:
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

static int pbkdf2_sha256(const uint8_t* pw, size_t pw_len,
                         const uint8_t* salt, size_t salt_len,
                         uint32_t iterations, uint8_t* out, size_t out_len) {
    BCRYPT_ALG_HANDLE alg = NULL;
    int ok = 0;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG)))
        goto done;
    if (!NT_SUCCESS(BCryptDeriveKeyPBKDF2(alg, (PUCHAR)pw, (ULONG)pw_len,
                                          (PUCHAR)salt, (ULONG)salt_len,
                                          iterations, out, (ULONG)out_len, 0)))
        goto done;
    ok = 1;
done:
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

static int aes256_cbc_crypt(int encrypt, const uint8_t key[32], const uint8_t iv[16],
                            const uint8_t* in, size_t in_len,
                            std::vector<uint8_t>& out) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE kh = NULL;
    int ok = 0;
    DWORD obj_len = 0, cb = 0, out_len = 0;
    std::vector<uint8_t> key_obj;
    uint8_t iv_work[16]{};
    memcpy(iv_work, iv, 16);

    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0))) goto done;
    if (!NT_SUCCESS(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                                      (PUCHAR)BCRYPT_CHAIN_MODE_CBC,
                                      sizeof(BCRYPT_CHAIN_MODE_CBC), 0))) goto done;
    if (!NT_SUCCESS(BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb, 0)))
        goto done;
    key_obj.resize(obj_len);
    if (!NT_SUCCESS(BCryptGenerateSymmetricKey(alg, &kh, key_obj.data(), obj_len, (PUCHAR)key, 32, 0)))
        goto done;

    if (encrypt) {
        if (!NT_SUCCESS(BCryptEncrypt(kh, (PUCHAR)in, (ULONG)in_len, NULL, iv_work, 16,
                                      NULL, 0, &out_len, BCRYPT_BLOCK_PADDING))) goto done;
        out.resize(out_len);
        memcpy(iv_work, iv, 16);
        if (!NT_SUCCESS(BCryptEncrypt(kh, (PUCHAR)in, (ULONG)in_len, NULL, iv_work, 16,
                                      out.data(), out_len, &out_len, BCRYPT_BLOCK_PADDING))) goto done;
        out.resize(out_len);
    } else {
        if (!NT_SUCCESS(BCryptDecrypt(kh, (PUCHAR)in, (ULONG)in_len, NULL, iv_work, 16,
                                      NULL, 0, &out_len, BCRYPT_BLOCK_PADDING))) goto done;
        out.resize(out_len);
        memcpy(iv_work, iv, 16);
        if (!NT_SUCCESS(BCryptDecrypt(kh, (PUCHAR)in, (ULONG)in_len, NULL, iv_work, 16,
                                      out.data(), out_len, &out_len, BCRYPT_BLOCK_PADDING))) goto done;
        out.resize(out_len);
    }
    ok = 1;
done:
    if (kh) BCryptDestroyKey(kh);
    if (!key_obj.empty()) sltn_secure_wipe(key_obj.data(), key_obj.size());
    sltn_secure_wipe(iv_work, sizeof(iv_work));
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

static uint64_t vault_mix64(uint64_t x) {
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

static void stream_xor_bytes(uint8_t* dst, const uint8_t* src, size_t len, uint64_t seed) {
    uint64_t state = seed ? seed : 0x534C544E56324B59ULL;
    size_t i = 0;
    while (i + 8 <= len) {
        state = vault_mix64(state + 0x9E3779B97F4A7C15ULL);
        uint64_t v = 0;
        memcpy(&v, src + i, 8);
        v ^= state;
        memcpy(dst + i, &v, 8);
        i += 8;
    }
    if (i < len) {
        state = vault_mix64(state + 0x9E3779B97F4A7C15ULL);
        for (size_t k = 0; i + k < len; ++k) {
            dst[i + k] = (uint8_t)(src[i + k] ^ ((state >> (k * 8)) & 0xFFu));
        }
    }
}

void sltn_unmask_copy(uint8_t* dst, const uint8_t* masked_src, size_t len, uint64_t mask_key) {
    if (!dst || !masked_src || !len) return;
    stream_xor_bytes(dst, masked_src, len, mask_key);
}

static uint64_t derive_pack_mask_seed(const uint8_t master_key[32], const uint8_t vault_salt[16], uint64_t meta_seed) {
    uint64_t acc = meta_seed ^ 0x4D41534B56323031ULL;
    for (int i = 0; i < 4; ++i) {
        uint64_t k = 0;
        memcpy(&k, master_key + i * 8, 8);
        acc = vault_mix64(acc ^ k);
    }
    for (int i = 0; i < 2; ++i) {
        uint64_t s = 0;
        memcpy(&s, vault_salt + i * 8, 8);
        acc = vault_mix64(acc ^ s);
    }
    return acc ? acc : 0x8F1BBCDC534C544EULL;
}

static int derive_master_pair(const uint8_t master_key[32], const uint8_t vault_salt[16],
                              uint8_t cek[32], uint8_t cmk[32]) {
    uint8_t buf[64]{};
    memcpy(buf, SLTN_STR("SLTN_CEK_V2"), 11);
    memcpy(buf + 11, master_key, 32);
    memcpy(buf + 43, vault_salt, 16);
    int ok1 = sha256_bytes(buf, 59, cek);
    memcpy(buf, SLTN_STR("SLTN_CMK_V2"), 11);
    int ok2 = sha256_bytes(buf, 59, cmk);
    sltn_secure_wipe(buf, sizeof(buf));
    return ok1 && ok2;
}

static int compute_lookup_mac(const uint8_t vault_salt[16], const char* norm_key, uint8_t out[32]) {
    std::vector<uint8_t> msg(7 + strlen(norm_key));
    memcpy(msg.data(), SLTN_STR("LOOKUP:"), 7);
    memcpy(msg.data() + 7, norm_key, strlen(norm_key));
    int ok = hmac_sha256(vault_salt, 16, msg.data(), msg.size(), out);
    sltn_secure_wipe(msg.data(), msg.size());
    return ok;
}

static int derive_slot_keys(const char* norm_key, const uint8_t binding_hwid[32],
                            const uint8_t salt[16], uint8_t kek[32], uint8_t kmk[32]) {
    const size_t klen = strlen(norm_key);
    std::vector<uint8_t> secret(klen + 32);
    memcpy(secret.data(), norm_key, klen);
    memcpy(secret.data() + klen, binding_hwid, 32);
    uint8_t derived[64]{};
    int ok = pbkdf2_sha256(secret.data(), secret.size(), salt, 16, SLTN_PBKDF2_ITER, derived, sizeof(derived));
    if (ok) {
        memcpy(kek, derived, 32);
        memcpy(kmk, derived + 32, 32);
    }
    sltn_secure_wipe(derived, sizeof(derived));
    sltn_secure_wipe(secret.data(), secret.size());
    return ok;
}

static int compute_slot_hmac(const uint8_t kmk[32], const uint8_t vault_salt[16],
                             const SltnKeySlot* slot, uint8_t out[32]) {
    uint8_t buf[7 + 16 + 32 + 16 + 16 + 1 + 3 + 4 + 112]{};
    size_t p = 0;
    memcpy(buf + p, SLTN_STR("SLOT_V2"), 7); p += 7;
    memcpy(buf + p, vault_salt, 16); p += 16;
    memcpy(buf + p, slot->lookup_mac, 32); p += 32;
    memcpy(buf + p, slot->salt, 16); p += 16;
    memcpy(buf + p, slot->iv, 16); p += 16;
    buf[p++] = slot->hwid_locked;
    memcpy(buf + p, slot->reserved, 3); p += 3;
    memcpy(buf + p, &slot->cipher_len, 4); p += 4;
    memcpy(buf + p, slot->cipher, sizeof(slot->cipher)); p += sizeof(slot->cipher);
    int ok = hmac_sha256(kmk, 32, buf, p, out);
    sltn_secure_wipe(buf, sizeof(buf));
    return ok;
}

static int compute_payload_hmac(const uint8_t cmk[32], const SltnHeader* hdr,
                                const uint8_t* cipher, size_t cipher_len, uint8_t out[32]) {
    const size_t hdr_core_len = offsetof(SltnHeader, payload_hmac);
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    int ok = 0;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG)))
        goto done;
    if (!NT_SUCCESS(BCryptCreateHash(alg, &hash, NULL, 0, (PUCHAR)cmk, 32, 0)))
        goto done;
    if (!NT_SUCCESS(BCryptHashData(hash, (PUCHAR)SLTN_STR("PAY"), 3, 0))) goto done;
    if (!NT_SUCCESS(BCryptHashData(hash, (PUCHAR)hdr, (ULONG)hdr_core_len, 0))) goto done;
    if (cipher_len > 0 && !NT_SUCCESS(BCryptHashData(hash, (PUCHAR)cipher, (ULONG)cipher_len, 0))) goto done;
    if (!NT_SUCCESS(BCryptFinishHash(hash, out, 32, 0))) goto done;
    ok = 1;
done:
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

int sltn_compute_hwid(uint8_t out_hash[32], char* out_hex, size_t out_hex_cap) {
    auto read_reg_str = [](const char* subkey, const char* val, char* dst, size_t dst_cap) {
        dst[0] = 0;
        HKEY hk = NULL;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
            DWORD type = 0, cb = (DWORD)(dst_cap - 1);
            if (RegQueryValueExA(hk, val, NULL, &type, (LPBYTE)dst, &cb) != ERROR_SUCCESS ||
                (type != REG_SZ && type != REG_EXPAND_SZ)) {
                dst[0] = 0;
            }
            RegCloseKey(hk);
        }
    };

    char machine_guid[128] = {0};
    read_reg_str(SLTN_STR("SOFTWARE\\Microsoft\\Cryptography"), SLTN_STR("MachineGuid"), machine_guid, sizeof(machine_guid));

    char board_prod[96] = {0}, sys_prod[96] = {0};
    read_reg_str(SLTN_STR("HARDWARE\\DESCRIPTION\\System\\BIOS"), SLTN_STR("BaseBoardProduct"), board_prod, sizeof(board_prod));
    read_reg_str(SLTN_STR("HARDWARE\\DESCRIPTION\\System\\BIOS"), SLTN_STR("SystemProductName"), sys_prod, sizeof(sys_prod));

    DWORD install_date = 0;
    {
        HKEY hk = NULL;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, SLTN_STR("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"), 0,
                          KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
            DWORD type = 0, cb = sizeof(install_date);
            if (RegQueryValueExA(hk, SLTN_STR("InstallDate"), NULL, &type, (LPBYTE)&install_date, &cb) != ERROR_SUCCESS ||
                type != REG_DWORD) {
                install_date = 0;
            }
            RegCloseKey(hk);
        }
    }

    DWORD vol_serial = 0;
    GetVolumeInformationW(SLTN_WSTR(L"C:\\"), NULL, 0, &vol_serial, NULL, NULL, NULL, 0);

    char cpu_brand[64] = {0};
    int regs[4] = {0};
    __cpuid(regs, 1);
    uint32_t cpu_sig = (uint32_t)regs[0];
    __cpuid(regs, 0x80000000);
    if ((unsigned)regs[0] >= 0x80000004u) {
        __cpuid((int*)(cpu_brand + 0), 0x80000002);
        __cpuid((int*)(cpu_brand + 16), 0x80000003);
        __cpuid((int*)(cpu_brand + 32), 0x80000004);
    }
    cpu_brand[48] = 0;

    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);

    char raw[512] = {0};
    _snprintf_s(raw, sizeof(raw), _TRUNCATE, SLTN_STR("SLTN_HWID_V2|%s|%08lX|%08lX|%s|%08X|%s|%s|%lu"),
                machine_guid, (unsigned long)vol_serial, (unsigned long)install_date,
                cpu_brand, cpu_sig, board_prod, sys_prod, (unsigned long)si.dwNumberOfProcessors);
    uint8_t digest[32]{};
    int ok = sha256_bytes(raw, strlen(raw), digest);
    sltn_secure_wipe(raw, sizeof(raw));
    sltn_secure_wipe(machine_guid, sizeof(machine_guid));
    sltn_secure_wipe(board_prod, sizeof(board_prod));
    sltn_secure_wipe(sys_prod, sizeof(sys_prod));
    if (!ok) return 0;

    if (out_hash) memcpy(out_hash, digest, 32);
    if (out_hex && out_hex_cap > 0) bytes_to_hex(digest, 32, out_hex, out_hex_cap);
    sltn_secure_wipe(digest, sizeof(digest));
    return 1;
}

static uint32_t g_self_crc_table[256];
static uint32_t g_self_text_crc;
static uint32_t g_self_rdata_crc;
static uint32_t g_self_crc_key;
static const uint8_t* g_self_text_base;
static size_t g_self_text_size;
static const uint8_t* g_self_rdata_base;
static size_t g_self_rdata_size;
static uint32_t g_fn_head_crcs[8];
static volatile LONG g_self_crc_ready;
static volatile LONG64 g_net_time_hw;

static void self_crc_init_table(void) {
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int j = 0; j < 8; ++j)
            c = (c & 1u) ? ((c >> 1) ^ 0xEDB88320u) : (c >> 1);
        g_self_crc_table[i] = c;
    }
}

static uint32_t self_crc_compute(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i)
        crc = g_self_crc_table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

static const void* watched_vault_fn(size_t idx) {
    switch (idx) {
        case 0: return (const void*)&sltn_unlock_vault;
        case 1: return (const void*)&sltn_unlock_vault_bytes;
        case 2: return (const void*)&sltn_verify_self_integrity;
        case 3: return (const void*)&sltn_debugger_detected;
        case 4: return (const void*)&sltn_unmask_copy;
        case 5: return (const void*)&sltn_tamper_strike_state;
        case 6: return (const void*)&sltn_record_tamper_strike;
        case 7: return (const void*)&sltn_integrity_token;
        default: return NULL;
    }
}

void sltn_hide_current_thread(void) {
    static const uint64_t kMask = 0x5A3C96E1B4D2780FULL;
    HMODULE ntdll = GetModuleHandleW(SLTN_WSTR(L"ntdll.dll"));
    if (!ntdll) return;
    typedef LONG(NTAPI* PFN_NSIT)(HANDLE, ULONG, PVOID, ULONG);
    auto nsit = (PFN_NSIT)rr_obf::proc_by_hash(ntdll, 0x84DB084A3C7EB621ULL ^ kMask, kMask);
    if (nsit) nsit(GetCurrentThread(), 0x11 /* ThreadHideFromDebugger */, NULL, 0);
}

void sltn_baseline_self_integrity(void) {
    if (InterlockedCompareExchange(&g_self_crc_ready, 0, 0)) return;
    self_crc_init_table();
    uint8_t* base = (uint8_t*)GetModuleHandleW(NULL);
    if (!base) return;
    const auto* dos = (const IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto* nt = (const IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    g_self_crc_key = (uint32_t)(__rdtsc() ^ (uintptr_t)base ^ 0xA51943E7u);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const DWORD ch = sec[i].Characteristics;
        const size_t vsz = sec[i].Misc.VirtualSize;
        if (!vsz || (uint64_t)sec[i].VirtualAddress + vsz > nt->OptionalHeader.SizeOfImage) continue;
        if (!g_self_text_base && (ch & IMAGE_SCN_MEM_EXECUTE) && (ch & IMAGE_SCN_CNT_CODE)) {
            g_self_text_base = base + sec[i].VirtualAddress;
            g_self_text_size = vsz;
            g_self_text_crc = self_crc_compute(g_self_text_base, g_self_text_size) ^ g_self_crc_key;
        } else if (!g_self_rdata_base && !(ch & IMAGE_SCN_MEM_EXECUTE) && !(ch & IMAGE_SCN_MEM_WRITE) &&
                   (ch & IMAGE_SCN_MEM_READ) && strncmp((const char*)sec[i].Name, SLTN_STR(".rdata"), 8) == 0) {
            g_self_rdata_base = base + sec[i].VirtualAddress;
            g_self_rdata_size = vsz;
            g_self_rdata_crc = self_crc_compute(g_self_rdata_base, g_self_rdata_size) ^ g_self_crc_key;
        }
    }
    for (size_t i = 0; i < _countof(g_fn_head_crcs); ++i) {
        const void* fn = watched_vault_fn(i);
        g_fn_head_crcs[i] = fn ? (self_crc_compute((const uint8_t*)fn, 32) ^ g_self_crc_key) : 0u;
    }
    if (g_self_text_base && g_self_text_size)
        InterlockedExchange(&g_self_crc_ready, 1);
}

static int fn_prologue_tampered(const void* fn) {
    if (!fn) return 0;
    const uint8_t* p = (const uint8_t*)fn;
    size_t k = 0;
    while (k < 8 && p[k] == 0x90) ++k;
    if (k >= 3) return 1; /* NOP sled at function entry */
    p += k;
    if (p[0] == 0xCC || p[0] == 0xE9 || p[0] == 0xEB || p[0] == 0xC3) return 1;
    if (p[0] == 0xCD && p[1] == 0x03) return 1;
    if (p[0] == 0x0F && p[1] == 0x0B) return 1;
    if (p[0] == 0xFF && p[1] == 0x25) return 1;
    if (p[0] == 0x48 && p[1] == 0xFF && p[2] == 0x25) return 1;
    if (p[0] == 0x68 && p[5] == 0xC3) return 1;
    if (p[0] == 0x48 && p[1] == 0xB8 && p[10] == 0xFF && p[11] == 0xE0) return 1;
    if (p[0] == 0x49 && p[1] == 0xBB && p[10] == 0x41 && p[11] == 0xFF && p[12] == 0xE3) return 1;
    if ((p[0] == 0x31 || p[0] == 0x33) && p[1] == 0xC0 && p[2] == 0xC3) return 1;
    if (p[0] == 0x48 && (p[1] == 0x31 || p[1] == 0x33) && p[2] == 0xC0 && p[3] == 0xC3) return 1;
    if (p[0] == 0xB0 && (p[1] == 0x00 || p[1] == 0x01) && p[2] == 0xC3) return 1;
    if (p[0] == 0xB8 && p[5] == 0xC3) return 1;
    return 0;
}

static char g_last_tamper_reason[96] = {};

void sltn_set_tamper_reason(const char* reason) {
    if (!reason || !*reason) return;
    _snprintf_s(g_last_tamper_reason, sizeof(g_last_tamper_reason), _TRUNCATE, "%s", reason);
}

const char* sltn_last_tamper_reason(void) {
    return g_last_tamper_reason[0] ? g_last_tamper_reason : "unknown";
}

static void write_tamper_diag(const char* fmt, ...) {
    char buf[128] = {};
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf_s(buf, sizeof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    sltn_set_tamper_reason(buf);
}

static int ntclose_invalid_handle_trap(void) {
    int tripped = 0;
    __try {
        CloseHandle((HANDLE)(ULONG_PTR)0x00001337DEADBEEFULL);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        tripped = 1;
    }
    return tripped;
}

static int analysis_driver_present(void) {
    const wchar_t* kDevs[] = {
        SLTN_WSTR(L"\\\\.\\TitanHide"),
        SLTN_WSTR(L"\\\\.\\ScyllaHide"),
        SLTN_WSTR(L"\\\\.\\HyperDbg"),
        SLTN_WSTR(L"\\\\.\\CEDRIVER73"),
        SLTN_WSTR(L"\\\\.\\DBKDRVR"),
        SLTN_WSTR(L"\\\\.\\SICE"),
        SLTN_WSTR(L"\\\\.\\NTICE")
    };
    for (size_t i = 0; i < _countof(kDevs); ++i) {
        HANDLE h = CreateFileW(kDevs[i], 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
            write_tamper_diag(SLTN_STR("drv_device"));
            return 1;
        }
        const DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION) {
            write_tamper_diag(SLTN_STR("drv_device_locked"));
            return 1;
        }
    }
    return 0;
}

int sltn_verify_self_integrity(void) {
    if (!InterlockedCompareExchange(&g_self_crc_ready, 0, 0)) return 1;
    if (!g_self_text_base || !g_self_text_size) return 0;
    if (self_crc_compute(g_self_text_base, g_self_text_size) != (g_self_text_crc ^ g_self_crc_key))
        return 0;
    if (g_self_rdata_base && g_self_rdata_size &&
        self_crc_compute(g_self_rdata_base, g_self_rdata_size) != (g_self_rdata_crc ^ g_self_crc_key))
        return 0;
    for (size_t i = 0; i < _countof(g_fn_head_crcs); ++i) {
        const void* fn = watched_vault_fn(i);
        if (fn && (fn_prologue_tampered(fn) ||
            (g_fn_head_crcs[i] &&
             self_crc_compute((const uint8_t*)fn, 32) != (g_fn_head_crcs[i] ^ g_self_crc_key))))
            return 0;
    }
    return 1;
}

static uint64_t hash_wname_lower(const wchar_t* s) {
    uint64_t h = 14695981039346656037ULL;
    for (; *s; ++s) {
        wchar_t wc = *s;
        if (wc >= L'A' && wc <= L'Z') wc = (wchar_t)(wc - L'A' + L'a');
        uint8_t b = (uint8_t)(wc & 0xFFu);
        h ^= b;
        h *= 1099511628211ULL;
    }
    return h;
}

static int stealth_hider_loaded(void) {
    if (GetModuleHandleW(SLTN_WSTR(L"ScyllaHideX64.dll")) ||
        GetModuleHandleW(SLTN_WSTR(L"ScyllaHide.dll")) ||
        GetModuleHandleW(SLTN_WSTR(L"TitanHide.dll")) ||
        GetModuleHandleW(SLTN_WSTR(L"SharpOD.dll")) ||
        GetModuleHandleW(SLTN_WSTR(L"x64dbg.dll")) ||
        GetModuleHandleW(SLTN_WSTR(L"x32dbg.dll")) ||
        GetModuleHandleW(SLTN_WSTR(L"vehdebug-x86_64.dll")) ||
        GetModuleHandleW(SLTN_WSTR(L"vehdebug.dll")))
        return 1;
    return 0;
}

static int kernel_debugger_present(HMODULE ntdll, uint64_t mask) {
    if (!ntdll) return 0;
    typedef LONG(NTAPI* PFN_NQSI)(ULONG, PVOID, ULONG, PULONG);
    static constexpr uint64_t kNqsiHash = rr_obf::fnv1a_const("NtQuerySystemInformation") ^ 0x5A3C96E1B4D2780FULL;
    auto nqsi = (PFN_NQSI)rr_obf::proc_by_hash(ntdll, kNqsiHash ^ (mask ^ 0x5A3C96E1B4D2780FULL), mask);
    if (!nqsi) return 0;
    if (fn_prologue_tampered((const void*)nqsi)) return 1;
    uint8_t kdi[2]{};
    if (nqsi(0x23 /* SystemKernelDebuggerInformation */, kdi, sizeof(kdi), NULL) == 0) {
        if (kdi[0] != 0 || kdi[1] == 0) return 1;
    }
    return 0;
}

static int rdtsc_step_detected(void) {
    int consecutive_spikes = 0;
    for (int round = 0; round < 4; ++round) {
        _mm_lfence();
        const uint64_t t0 = __rdtsc();
        volatile uint64_t v = t0 ^ 0x9E3779B97F4A7C15ULL;
        v = (v << 7) ^ (v >> 3);
        (void)v;
        _mm_lfence();
        const uint64_t t1 = __rdtsc();
        if (t1 > t0 && (t1 - t0) > 500000000ULL) {
            if (++consecutive_spikes >= 3) return 1;
        } else {
            consecutive_spikes = 0;
        }
    }
    return 0;
}

static int blacklisted_process_running(void) {
    static constexpr uint64_t kMask = 0x5A3C96E1B4D2780FULL;
    static const uint64_t kTools[] = {
        0x944FACB6F978A5F2ULL ^ kMask, 0x6196970BECE2D9F3ULL ^ kMask,
        0x482006F2B18B11EDULL ^ kMask, 0x7162BBCA73306A1FULL ^ kMask,
        0x54B510BF55896E38ULL ^ kMask, 0x055263751AA945C2ULL ^ kMask,
        0x82E29CB8C602314BULL ^ kMask, 0x6D89671E75F47D49ULL ^ kMask,
        0xFE76549D04691E02ULL ^ kMask, 0xCF713FD66C34E260ULL ^ kMask,
        0x2C6AF0ADF539FF42ULL ^ kMask, 0x7354E50653597699ULL ^ kMask,
        0xBF9F91D6CF3ADBC6ULL ^ kMask, 0xDE4EB6AF4AD103F8ULL ^ kMask,
        0x9E8E8883C6FEAA1BULL ^ kMask, 0xA126E1C1FE9C72E4ULL ^ kMask,
        0xBDCBC3DAC913DFD6ULL ^ kMask, 0x785F8E2A654578FEULL ^ kMask,
        0xC5D309D7FAD29A6EULL ^ kMask, 0x92FAB7FD4D4213A7ULL ^ kMask,
        0xA16CD36DD11C8BF2ULL ^ kMask, 0x691E3FCA5EA79892ULL ^ kMask,
        0xB7159CD2E8FAF1B4ULL ^ kMask, 0xA82FD4378C58A719ULL ^ kMask,
        0xA812033E0E693F56ULL ^ kMask, 0x4D04D0FBCD2DCC54ULL ^ kMask,
        0x6C42A6D58435D5FEULL ^ kMask, 0x1A45E0E10C544E36ULL ^ kMask,
        0x78DFFF95974B1315ULL ^ kMask, 0xFA286B9427A47E84ULL ^ kMask,
        0x89418577F3C5C3A9ULL ^ kMask, 0x6EA31E2F07F2C893ULL ^ kMask,
    };
    static constexpr uint64_t kExtraTools[] = {
        rr_obf::fnv1a_lower_const("httpdebuggerui.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("httpdebuggerpro.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("fiddler.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("fiddler everywhere.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("wireshark.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("dumpcap.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("tshark.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("charles.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("mitmproxy.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("dnspy.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ilspy.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("dotpeek.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("die.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("detectiteasy.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("pestudio.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("pe-bear.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("cff explorer.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("hxd.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("010editor.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("radare2.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("cutter.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("rizin.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("systeminformer.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("processhacker.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("procexp.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("procexp64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("procmon.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("procmon64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("apimonitor-x64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("apimonitor-x86.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("cheatengine-x86_64-sse4-avx2.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("cheatengine-x86_64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("cheatengine-i386.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("scylla_x64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("scylla_x86.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("x96dbg.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ollydbg.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("windbg.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("windbgx.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("dbgview.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("megadumper.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("binaryninja.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("reclass.net.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("reclass.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ksdumper.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ksdumperclient.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("extremedumper.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("pd64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("pd32.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("importrec.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("resourcehacker.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("frida.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("mitmdump.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("httpanalyzerstdv7.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("postman.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("insomnia.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ghidra.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idaq.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idaq64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idaw.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idaw64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idag.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idag64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idat.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idat64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida_pro.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida_free.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida64_free.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida9.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida8.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("ida7.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("idapython.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("lumina.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("win32_remote.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("win64_remote.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("win64_remote64.exe") ^ kMask,
        rr_obf::fnv1a_lower_const("win64_remotex64.exe") ^ kMask,
    };

    auto wcsistr_ci = [](const wchar_t* hay, const wchar_t* sub) -> bool {
        if (!hay || !sub || !*sub) return false;
        size_t slen = wcslen(sub);
        for (size_t i = 0; hay[i]; ++i) {
            if (_wcsnicmp(hay + i, sub, slen) == 0) return true;
        }
        return false;
    };

    HMODULE k32 = GetModuleHandleW(SLTN_WSTR(L"kernel32.dll"));
    typedef HANDLE(WINAPI* PFN_SNAP)(DWORD, DWORD);
    typedef BOOL(WINAPI* PFN_P32)(HANDLE, LPPROCESSENTRY32W);
    auto pSnap = k32 ? (PFN_SNAP)rr_obf::proc_by_hash(k32, 0x2EB8FC52404E9915ULL ^ kMask, kMask) : CreateToolhelp32Snapshot;
    auto pFirst = k32 ? (PFN_P32)rr_obf::proc_by_hash(k32, 0xD9EC71DBFED165C8ULL ^ kMask, kMask) : Process32FirstW;
    auto pNext = k32 ? (PFN_P32)rr_obf::proc_by_hash(k32, 0x88F55423B0842D1FULL ^ kMask, kMask) : Process32NextW;
    if (!pSnap || !pFirst || !pNext) return 0;

    HANDLE snap = pSnap(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    int hit = 0;
    if (pFirst(snap, &pe)) {
        do {
            bool matched = false;
            const uint64_t h = hash_wname_lower(pe.szExeFile) ^ kMask;
            for (size_t i = 0; i < _countof(kTools); ++i) {
                if (h == kTools[i]) { matched = true; break; }
            }
            if (!matched) {
                for (size_t i = 0; i < _countof(kExtraTools); ++i) {
                    if (h == kExtraTools[i]) { matched = true; break; }
                }
            }
            if (!matched && pe.th32ProcessID != GetCurrentProcessId()) {
                HANDLE hq = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                if (hq) {
                    wchar_t img[MAX_PATH]{};
                    DWORD ilen = _countof(img);
                    if (QueryFullProcessImageNameW(hq, 0, img, &ilen) && img[0]) {
                        if (wcsistr_ci(img, SLTN_WSTR(L"\\ida pro")) ||
                            wcsistr_ci(img, SLTN_WSTR(L"\\ida free")) ||
                            wcsistr_ci(img, SLTN_WSTR(L"\\ida home")) ||
                            wcsistr_ci(img, SLTN_WSTR(L"\\hex-rays")) ||
                            wcsistr_ci(img, SLTN_WSTR(L"\\ida64")) ||
                            wcsistr_ci(img, SLTN_WSTR(L"\\ida9")) ||
                            wcsistr_ci(img, SLTN_WSTR(L"\\ida8")) ||
                            wcsistr_ci(img, SLTN_WSTR(L"\\ida7"))) {
                            matched = true;
                        }
                    }
                    CloseHandle(hq);
                }
            }
            if (matched) {
                if (!hit) {
                    char pname[128] = {};
                    WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, pname, sizeof(pname), NULL, NULL);
                    write_tamper_diag("proc=%s", pname);
                }
                hit = 1;
                break;
            }
        } while (pNext(snap, &pe));
    }
    CloseHandle(snap);
    return hit;
}

typedef int (WINAPI* PFN_GET_WIN_TXT)(HWND, LPSTR, int);
typedef BOOL (WINAPI* PFN_IS_WIN_VIS)(HWND);
typedef DWORD (WINAPI* PFN_GET_WND_PID)(HWND, LPDWORD);
typedef BOOL (CALLBACK* PFN_WND_CB)(HWND, LPARAM);
typedef BOOL (WINAPI* PFN_ENUM_WND)(PFN_WND_CB, LPARAM);

static bool is_benign_ui_window_owner(DWORD pid, wchar_t out_base[128]) {
    if (out_base) out_base[0] = 0;
    if (!pid || pid == GetCurrentProcessId()) return true;
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return true;
    wchar_t path[MAX_PATH]{};
    DWORD sz = _countof(path);
    BOOL ok = QueryFullProcessImageNameW(hp, 0, path, &sz);
    CloseHandle(hp);
    if (!ok || !path[0]) return true;
    const wchar_t* base = wcsrchr(path, L'\\');
    base = base ? (base + 1) : path;
    if (out_base) wcsncpy_s(out_base, 128, base, _TRUNCATE);
    static const wchar_t* const kBenign[] = {
        L"brave.exe", L"chrome.exe", L"msedge.exe", L"msedgewebview2.exe",
        L"firefox.exe", L"opera.exe", L"discord.exe", L"chatgpt.exe",
        L"notepad.exe", L"explorer.exe", L"code.exe", L"devenv.exe",
        L"antigravity ide.exe", L"antigravity.exe", L"claude.exe", L"codex.exe",
        L"node.exe", L"steam.exe", L"steamwebhelper.exe", L"protondrive.exe",
        L"malwarebytes.exe", L"armourycrate.exe", L"asus_framework.exe",
        L"applicationframehost.exe", L"textinputhost.exe", L"widgetboard.exe",
        L"widgetservice.exe", L"searchhost.exe", L"microsoftstartfeedprovider.exe",
        L"lockapp.exe", L"systemsettings.exe", L"cmd.exe", L"powershell.exe",
        L"pwsh.exe", L"windowsterminal.exe", L"conhost.exe", L"robloxplayerbeta.exe",
        L"vivaldi.exe", L"zen.exe", L"waterfox.exe", L"obs64.exe", L"medal.exe",
        L"overwolf.exe", L"spotify.exe", L"telegram.exe", L"wallpaper32.exe",
        L"wallpaper64.exe", L"rtss.exe", L"msiafterburner.exe", L"nvcontainer.exe"
    };
    for (size_t i = 0; i < _countof(kBenign); ++i) {
        if (_wcsicmp(base, kBenign[i]) == 0) return true;
    }
    return false;
}

typedef int (WINAPI* PFN_GET_CLS)(HWND, LPSTR, int);
typedef BOOL (WINAPI* PFN_POST_MSG)(HWND, UINT, WPARAM, LPARAM);

static BOOL CALLBACK check_tool_window_cb(HWND hwnd, LPARAM lparam) {
    struct WinCtx {
        PFN_GET_WIN_TXT get_txt;
        PFN_IS_WIN_VIS is_vis;
        PFN_GET_WND_PID get_pid;
        PFN_GET_CLS get_cls;
        PFN_POST_MSG post_msg;
        int found;
    }* ctx = (WinCtx*)lparam;
    if (ctx->is_vis && !ctx->is_vis(hwnd)) return TRUE;
    char title[256] = {};
    int len = ctx->get_txt(hwnd, title, sizeof(title));
    if (len < 6) return TRUE;
    wchar_t owner[128]{};
    DWORD wpid = 0;
    if (ctx->get_pid) {
        ctx->get_pid(hwnd, &wpid);
        if (is_benign_ui_window_owner(wpid, owner)) return TRUE;
    }

    /* Catch renamed IDA Pro binaries via loaded Qt/IDA modules on Qt windows */
    char cls[64]{};
    if (ctx->get_cls && ctx->get_cls(hwnd, cls, sizeof(cls)) > 0 && strncmp(cls, "Qt", 2) == 0 &&
        wpid && wpid != GetCurrentProcessId()) {
        HANDLE ms = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, wpid);
        if (ms != INVALID_HANDLE_VALUE) {
            MODULEENTRY32W me{};
            me.dwSize = sizeof(me);
            if (Module32FirstW(ms, &me)) {
                do {
                    if (_wcsicmp(me.szModule, SLTN_WSTR(L"ida.dll")) == 0 ||
                        _wcsicmp(me.szModule, SLTN_WSTR(L"ida64.dll")) == 0 ||
                        _wcsicmp(me.szModule, SLTN_WSTR(L"ida_pro.dll")) == 0 ||
                        _wcsicmp(me.szModule, SLTN_WSTR(L"hexx64.dll")) == 0 ||
                        _wcsicmp(me.szModule, SLTN_WSTR(L"hexrays.dll")) == 0) {
                        CloseHandle(ms);
                        write_tamper_diag(SLTN_STR("win_ida_mod"));
                        ctx->found = 1;
                        return FALSE;
                    }
                } while (Module32NextW(ms, &me));
            }
            CloseHandle(ms);
        }
    }

    for (int i = 0; i < len; ++i) {
        if (title[i] >= 'A' && title[i] <= 'Z') title[i] = (char)(title[i] - 'A' + 'a');
    }
    static constexpr uint64_t kMask = 0x5A3C96E1B4D2780FULL;
    static const uint64_t kSub6[] = {
        0x8B4606604A35A804ULL ^ kMask, /* "ida - " */
        0x8C66D2604B2AF60BULL ^ kMask, /* "ida pr" */
        0x12A7D26006133583ULL ^ kMask, /* "ida64 " */
        0x78FE6668C4A6A53CULL ^ kMask, /* "hex-ra" */
        0x9F5627C8D228677CULL ^ kMask, /* "x64dbg" */
        0xA7B2A3495CF5472AULL ^ kMask, /* "ghidra" */
        0x92701DFFF16B66CBULL ^ kMask, /* "reclas" */
        rr_obf::fnv1a_lower_const("ida fr") ^ kMask,
        rr_obf::fnv1a_lower_const("ida ho") ^ kMask,
        rr_obf::fnv1a_lower_const("ida qu") ^ kMask,
        rr_obf::fnv1a_lower_const("ida ed") ^ kMask,
        rr_obf::fnv1a_lower_const("idapyt") ^ kMask,
        rr_obf::fnv1a_lower_const("x32dbg") ^ kMask,
        rr_obf::fnv1a_lower_const("windbg") ^ kMask,
        rr_obf::fnv1a_lower_const("wiresh") ^ kMask,
        rr_obf::fnv1a_lower_const("fiddle") ^ kMask,
        rr_obf::fnv1a_lower_const("httpde") ^ kMask,
        rr_obf::fnv1a_lower_const("dnspy ") ^ kMask,
        rr_obf::fnv1a_lower_const("ilspy ") ^ kMask,
        rr_obf::fnv1a_lower_const("pe-bea") ^ kMask,
        rr_obf::fnv1a_lower_const("pestud") ^ kMask,
        rr_obf::fnv1a_lower_const("010 ed") ^ kMask,
        rr_obf::fnv1a_lower_const("scylla") ^ kMask,
        rr_obf::fnv1a_lower_const("procmo") ^ kMask,
        rr_obf::fnv1a_lower_const("procex") ^ kMask,
        rr_obf::fnv1a_lower_const("api mo") ^ kMask,
        rr_obf::fnv1a_lower_const("ksdump") ^ kMask,
        rr_obf::fnv1a_lower_const("mega d") ^ kMask,
        rr_obf::fnv1a_lower_const("imprec") ^ kMask,
    };
    for (int i = 0; i + 6 <= len; ++i) {
        uint64_t h = 14695981039346656037ULL;
        for (int k = 0; k < 6; ++k) {
            h ^= (uint8_t)title[i + k];
            h *= 1099511628211ULL;
        }
        h ^= kMask;
        for (size_t t = 0; t < _countof(kSub6); ++t) {
            if (h == kSub6[t]) {
                char obuf[96] = {};
                WideCharToMultiByte(CP_UTF8, 0, owner, -1, obuf, sizeof(obuf), NULL, NULL);
                write_tamper_diag("win owner=%s", obuf[0] ? obuf : "?");
                ctx->found = 1;
                return FALSE;
            }
        }
    }
    return TRUE;
}

static int blacklisted_window_open(void) {
    HMODULE u32 = GetModuleHandleW(SLTN_WSTR(L"user32.dll"));
    if (!u32) return 0;
    auto enum_wnd = (PFN_ENUM_WND)GetProcAddress(u32, SLTN_STR("EnumWindows"));
    auto get_txt = (PFN_GET_WIN_TXT)GetProcAddress(u32, SLTN_STR("GetWindowTextA"));
    auto is_vis = (PFN_IS_WIN_VIS)GetProcAddress(u32, SLTN_STR("IsWindowVisible"));
    auto get_pid = (PFN_GET_WND_PID)GetProcAddress(u32, SLTN_STR("GetWindowThreadProcessId"));
    auto get_cls = (PFN_GET_CLS)GetProcAddress(u32, SLTN_STR("GetClassNameA"));
    auto post_msg = (PFN_POST_MSG)GetProcAddress(u32, SLTN_STR("PostMessageW"));
    if (!enum_wnd || !get_txt) return 0;
    struct {
        PFN_GET_WIN_TXT get_txt;
        PFN_IS_WIN_VIS is_vis;
        PFN_GET_WND_PID get_pid;
        PFN_GET_CLS get_cls;
        PFN_POST_MSG post_msg;
        int found;
    } ctx{ get_txt, is_vis, get_pid, get_cls, post_msg, 0 };
    enum_wnd(check_tool_window_cb, (LPARAM)&ctx);
    return ctx.found;
}

static int ascii_icontains(const char* hay, const char* sub) {
    if (!hay || !sub || !*sub) return 0;
    for (const char* p = hay; *p; ++p) {
        size_t i = 0;
        while (sub[i]) {
            char a = p[i];
            char b = sub[i];
            if (!a) return 0;
            if (a >= 'A' && a <= 'Z') a += ('a' - 'A');
            if (b >= 'A' && b <= 'Z') b += ('a' - 'A');
            if (a != b) break;
            ++i;
        }
        if (!sub[i]) return 1;
    }
    return 0;
}

static int vm_match_token(const char* s, char* out_vendor, size_t out_cap) {
    if (!s || !*s) return 0;
    auto hit = [&](const char* needle, const char* label) -> int {
        if (!ascii_icontains(s, needle)) return 0;
        if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", label);
        return 1;
    };
    if (hit(SLTN_STR("vmware"), SLTN_STR("VMware"))) return 1;
    if (hit(SLTN_STR("virtualbox"), SLTN_STR("VirtualBox"))) return 1;
    if (hit(SLTN_STR("innotek"), SLTN_STR("VirtualBox"))) return 1;
    if (hit(SLTN_STR("vbox"), SLTN_STR("VirtualBox"))) return 1;
    if (hit(SLTN_STR("qemu"), SLTN_STR("QEMU/KVM"))) return 1;
    if (hit(SLTN_STR("seabios"), SLTN_STR("QEMU/SeaBIOS"))) return 1;
    if (hit(SLTN_STR("bochs"), SLTN_STR("Bochs"))) return 1;
    if (hit(SLTN_STR("parallels"), SLTN_STR("Parallels"))) return 1;
    if (hit(SLTN_STR("virtio"), SLTN_STR("KVM/VirtIO"))) return 1;
    if (hit(SLTN_STR("xen hvm"), SLTN_STR("Xen"))) return 1;
    if (hit(SLTN_STR("virtual machine"), SLTN_STR("Hyper-V Guest"))) return 1;
    return 0;
}

static int vm_probe_device(const wchar_t* path) {
    HANDLE h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        return 1;
    }
    const DWORD err = GetLastError();
    return (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION) ? 1 : 0;
}

int sltn_detect_vm(char* out_vendor, size_t out_cap) {
    if (out_vendor && out_cap) out_vendor[0] = 0;

    /* 1. CPUID Hypervisor vendor leaf (0x40000000).
     * Note: Windows 10/11 Core Isolation / VBS sets hypervisor-present with "Microsoft Hv"
     * on bare metal, so "Microsoft Hv" only flags when Root Partition bit is 0 AND BIOS is a Virtual Machine. */
    int is_ms_hv_guest_cand = 0;
    int regs[4] = {};
    __cpuid(regs, 1);
    if ((regs[2] & (1 << 31)) != 0) {
        int hv[4] = {};
        __cpuid(hv, 0x40000000);
        char vendor[16] = {};
        memcpy(vendor + 0, &hv[1], 4);
        memcpy(vendor + 4, &hv[2], 4);
        memcpy(vendor + 8, &hv[3], 4);
        vendor[12] = 0;
        if (strcmp(vendor, SLTN_STR("VMwareVMware")) == 0) {
            if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", SLTN_STR("VMware"));
            return 1;
        }
        if (strcmp(vendor, SLTN_STR("VBoxVBoxVBox")) == 0) {
            if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", SLTN_STR("VirtualBox"));
            return 1;
        }
        if (strncmp(vendor, SLTN_STR("KVMKVMKVM"), 9) == 0) {
            if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", SLTN_STR("QEMU/KVM"));
            return 1;
        }
        if (strcmp(vendor, SLTN_STR("TCGTCGTCGTCG")) == 0) {
            if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", SLTN_STR("QEMU TCG"));
            return 1;
        }
        if (strcmp(vendor, SLTN_STR("XenVMMXenVMM")) == 0) {
            if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", SLTN_STR("Xen"));
            return 1;
        }
        if (strncmp(vendor, SLTN_STR("prl hyperv"), 10) == 0 || strncmp(vendor, SLTN_STR(" lrpepyh"), 8) == 0) {
            if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", SLTN_STR("Parallels"));
            return 1;
        }
        if (strncmp(vendor, SLTN_STR("bhyve bhyve"), 11) == 0) {
            if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", SLTN_STR("bhyve"));
            return 1;
        }
        if (strcmp(vendor, SLTN_STR("Microsoft Hv")) == 0) {
            int feat[4] = {};
            __cpuid(feat, 0x40000003);
            if (((uint32_t)feat[1] & (1u << 12)) == 0) is_ms_hv_guest_cand = 1;
        }
    }

    /* 2. VM Guest Kernel Integration Devices */
    if (vm_probe_device(SLTN_WSTR(L"\\\\.\\VBoxMiniRdrDN")) ||
        vm_probe_device(SLTN_WSTR(L"\\\\.\\VBoxGuest")) ||
        vm_probe_device(SLTN_WSTR(L"\\\\.\\VBoxTrayIPC"))) {
        if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", SLTN_STR("VirtualBox"));
        return 1;
    }
    if (vm_probe_device(SLTN_WSTR(L"\\\\.\\HGFS")) || vm_probe_device(SLTN_WSTR(L"\\\\.\\vmci"))) {
        if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", SLTN_STR("VMware"));
        return 1;
    }

    /* 3. BIOS / Hardware Registry Strings */
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SLTN_WSTR(L"HARDWARE\\DESCRIPTION\\System\\BIOS"), 0,
                      KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
        const wchar_t* vals[] = { L"SystemManufacturer", L"SystemProductName", L"BaseBoardProduct", L"BIOSVendor" };
        for (size_t i = 0; i < _countof(vals); ++i) {
            char buf[256] = {};
            DWORD type = 0, cb = sizeof(buf) - 1;
            char vname[64] = {};
            WideCharToMultiByte(CP_UTF8, 0, vals[i], -1, vname, sizeof(vname), NULL, NULL);
            if (RegQueryValueExA(hk, vname, NULL, &type, (LPBYTE)buf, &cb) == ERROR_SUCCESS) {
                buf[sizeof(buf) - 1] = 0;
                if (vm_match_token(buf, out_vendor, out_cap)) {
                    RegCloseKey(hk);
                    return 1;
                }
            }
        }
        RegCloseKey(hk);
    }
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SLTN_WSTR(L"HARDWARE\\DESCRIPTION\\System"), 0,
                      KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
        char buf[512] = {};
        DWORD type = 0, cb = sizeof(buf) - 2;
        if (RegQueryValueExA(hk, SLTN_STR("SystemBiosVersion"), NULL, &type, (LPBYTE)buf, &cb) == ERROR_SUCCESS) {
            for (DWORD i = 0; i + 1 < cb; ++i) { if (!buf[i]) buf[i] = ' '; }
            if (vm_match_token(buf, out_vendor, out_cap)) { RegCloseKey(hk); return 1; }
        }
        memset(buf, 0, sizeof(buf));
        cb = sizeof(buf) - 2;
        if (RegQueryValueExA(hk, SLTN_STR("VideoBiosVersion"), NULL, &type, (LPBYTE)buf, &cb) == ERROR_SUCCESS) {
            for (DWORD i = 0; i + 1 < cb; ++i) { if (!buf[i]) buf[i] = ' '; }
            if (vm_match_token(buf, out_vendor, out_cap)) { RegCloseKey(hk); return 1; }
        }
        RegCloseKey(hk);
    }

    /* 4. Raw SMBIOS firmware strings (RSMB) */
    HMODULE k32 = GetModuleHandleW(SLTN_WSTR(L"kernel32.dll"));
    typedef UINT(WINAPI* PFN_GSFT)(DWORD, DWORD, PVOID, DWORD);
    auto pGsft = k32 ? (PFN_GSFT)GetProcAddress(k32, SLTN_STR("GetSystemFirmwareTable")) : NULL;
    if (pGsft) {
        DWORD sz = pGsft('RSMB', 0, NULL, 0);
        if (sz > 16 && sz < 131072) {
            std::vector<uint8_t> raw(sz);
            if (pGsft('RSMB', 0, raw.data(), sz) >= 16) {
                /* Normalize interior nulls to spaces so standard substring search covers all SMBIOS text strings */
                std::vector<char> txt(sz + 1, 0);
                for (DWORD i = 8; i < sz; ++i) {
                    uint8_t c = raw[i];
                    txt[i - 8] = (c >= 0x20 && c < 0x7F) ? (char)c : ' ';
                }
                if (vm_match_token(txt.data(), out_vendor, out_cap)) return 1;
            }
        }
    }

    /* 5. Unmistakable Virtual PCI Vendor IDs (Enum\PCI) */
    HKEY hpci = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SLTN_WSTR(L"SYSTEM\\CurrentControlSet\\Enum\\PCI"), 0,
                      KEY_READ | KEY_WOW64_64KEY, &hpci) == ERROR_SUCCESS) {
        char kname[128] = {};
        for (DWORD idx = 0; idx < 256; ++idx) {
            DWORD klen = sizeof(kname) - 1;
            if (RegEnumKeyExA(hpci, idx, kname, &klen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
            kname[klen] = 0;
            if (ascii_icontains(kname, SLTN_STR("VEN_15AD"))) {
                if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", SLTN_STR("VMware"));
                RegCloseKey(hpci);
                return 1;
            }
            if (ascii_icontains(kname, SLTN_STR("VEN_80EE"))) {
                if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", SLTN_STR("VirtualBox"));
                RegCloseKey(hpci);
                return 1;
            }
            if (ascii_icontains(kname, SLTN_STR("VEN_1AF4"))) {
                if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", SLTN_STR("QEMU/VirtIO"));
                RegCloseKey(hpci);
                return 1;
            }
            if (ascii_icontains(kname, SLTN_STR("VEN_1AB8"))) {
                if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", SLTN_STR("Parallels"));
                RegCloseKey(hpci);
                return 1;
            }
            if (ascii_icontains(kname, SLTN_STR("VEN_5853"))) {
                if (out_vendor && out_cap) _snprintf_s(out_vendor, out_cap, _TRUNCATE, "%s", SLTN_STR("Xen"));
                RegCloseKey(hpci);
                return 1;
            }
        }
        RegCloseKey(hpci);
    }

    (void)is_ms_hv_guest_cand;
    return 0;
}

static constexpr uint64_t kExpectedCleanProof = 0xD4B19C6E3A7058F2ULL;

static int debugger_detected_with_proof(uint64_t* out_proof) {
    if (out_proof) *out_proof = 0;
    uint64_t proof = 0x13572468ACEF0123ULL;
    static const uint64_t kMask = 0x5A3C96E1B4D2780FULL;
    if (!sltn_verify_self_integrity()) { write_tamper_diag("self_integrity"); return 1; }
    proof ^= 0x2201440266038804ULL;

    HMODULE k32 = GetModuleHandleW(SLTN_WSTR(L"kernel32.dll"));
    typedef BOOL(WINAPI* PFN_IDP)(VOID);
    typedef BOOL(WINAPI* PFN_CRDP)(HANDLE, PBOOL);
    auto pIdp = k32 ? (PFN_IDP)rr_obf::proc_by_hash(k32, 0x7C566C5E497F0961ULL ^ kMask, kMask) : NULL;
    auto pCrdp = k32 ? (PFN_CRDP)rr_obf::proc_by_hash(k32, 0xE3549A1B1E8D41E1ULL ^ kMask, kMask) : NULL;
    if (pIdp && pIdp()) { write_tamper_diag("idp"); return 1; }
    BOOL remote_dbg = FALSE;
    if (pCrdp && pCrdp(GetCurrentProcess(), &remote_dbg) && remote_dbg) { write_tamper_diag("crdp"); return 1; }
    proof ^= 0x3141592653589793ULL;

#ifdef _M_AMD64
    const uint8_t* peb = (const uint8_t*)__readgsqword(0x60);
    if (peb) {
        if (peb[2]) { write_tamper_diag("peb2"); return 1; }
        if (*(const uint32_t*)(peb + 0xBC) & 0x70u) { write_tamper_diag("peb_ntglobal"); return 1; }
        const uint8_t* heap = *(const uint8_t* const*)(peb + 0x30);
        if (heap) {
            const uint32_t hflags = *(const uint32_t*)(heap + 0x70);
            const uint32_t hforce = *(const uint32_t*)(heap + 0x74);
            if ((hflags & 0x00000060u) != 0 || hforce != 0) { write_tamper_diag("heap_flags=0x%X/0x%X", hflags, hforce); return 1; }
        }
    }
#endif
    proof ^= 0x4242424219191919ULL;

    HMODULE ntdll = GetModuleHandleW(SLTN_WSTR(L"ntdll.dll"));
    if (ntdll) {
        typedef LONG(NTAPI* PFN_NQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        auto nqip = (PFN_NQIP)rr_obf::proc_by_hash(ntdll, 0x32CA9E4B50FFEDAAULL ^ kMask, kMask);
        if (nqip) {
            if (fn_prologue_tampered((const void*)nqip)) { write_tamper_diag("fn_nqip"); return 1; }
            DWORD_PTR debug_port = 0;
            if (nqip(GetCurrentProcess(), 7 /* ProcessDebugPort */, &debug_port, sizeof(debug_port), NULL) == 0 &&
                debug_port != 0)
                { write_tamper_diag("nqip_port"); return 1; }
            HANDLE debug_obj = NULL;
            if (nqip(GetCurrentProcess(), 30 /* ProcessDebugObjectHandle */, &debug_obj, sizeof(debug_obj), NULL) == 0 &&
                debug_obj != NULL) {
                CloseHandle(debug_obj);
                write_tamper_diag("nqip_obj");
                return 1;
            }
            DWORD debug_flags = 1;
            if (nqip(GetCurrentProcess(), 31 /* ProcessDebugFlags */, &debug_flags, sizeof(debug_flags), NULL) == 0 &&
                debug_flags == 0)
                { write_tamper_diag("nqip_flags"); return 1; }
        }
    }
    proof ^= 0x55AA55AA12345678ULL;

    if (fn_prologue_tampered((const void*)&sltn_unlock_vault) ||
        fn_prologue_tampered((const void*)&sltn_unlock_vault_bytes) ||
        fn_prologue_tampered((const void*)&sltn_verify_self_integrity) ||
        fn_prologue_tampered((const void*)&sltn_unmask_copy) ||
        fn_prologue_tampered((const void*)&sltn_effective_unix_now) ||
        fn_prologue_tampered((const void*)&sltn_debugger_detected))
        { write_tamper_diag("fn_self"); return 1; }

    HMODULE kbase = GetModuleHandleW(SLTN_WSTR(L"kernelbase.dll"));
    if (kbase) {
        if (fn_prologue_tampered((const void*)GetProcAddress(kbase, SLTN_STR("FindResourceW"))) ||
            fn_prologue_tampered((const void*)GetProcAddress(kbase, SLTN_STR("LockResource"))) ||
            fn_prologue_tampered((const void*)GetProcAddress(kbase, SLTN_STR("GetSystemTimeAsFileTime"))))
            { write_tamper_diag("fn_kbase"); return 1; }
    }

    HMODULE hBcr = GetModuleHandleW(SLTN_WSTR(L"bcrypt.dll"));
    if (hBcr) {
        if (fn_prologue_tampered((const void*)GetProcAddress(hBcr, SLTN_STR("BCryptVerifySignature"))) ||
            fn_prologue_tampered((const void*)GetProcAddress(hBcr, SLTN_STR("BCryptDecrypt"))) ||
            fn_prologue_tampered((const void*)GetProcAddress(hBcr, SLTN_STR("BCryptDeriveKeyPBKDF2"))))
            { write_tamper_diag("fn_bcrypt"); return 1; }
    }
    HMODULE hWh = GetModuleHandleW(SLTN_WSTR(L"winhttp.dll"));
    if (hWh) {
        if (fn_prologue_tampered((const void*)GetProcAddress(hWh, SLTN_STR("WinHttpOpenRequest"))) ||
            fn_prologue_tampered((const void*)GetProcAddress(hWh, SLTN_STR("WinHttpSendRequest"))) ||
            fn_prologue_tampered((const void*)GetProcAddress(hWh, SLTN_STR("WinHttpReceiveResponse"))) ||
            fn_prologue_tampered((const void*)GetProcAddress(hWh, SLTN_STR("WinHttpReadData"))))
            { write_tamper_diag("fn_winhttp"); return 1; }
    }

    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &ctx)) {
        if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3 || (ctx.Dr7 & 0xFFu)) { write_tamper_diag("hwbp"); return 1; }
    }

    if (stealth_hider_loaded()) { write_tamper_diag("hider"); return 1; }
    if (kernel_debugger_present(ntdll, kMask)) { write_tamper_diag("kdi"); return 1; }
    if (ntclose_invalid_handle_trap()) { write_tamper_diag("ntclose_trap"); return 1; }
    if (analysis_driver_present()) return 1;
    {
        char vm_vendor[48] = {};
        if (sltn_detect_vm(vm_vendor, sizeof(vm_vendor))) {
            write_tamper_diag(SLTN_STR("Virtual Machine (%s)"), vm_vendor[0] ? vm_vendor : "Unknown");
            return 1;
        }
    }
    if (rdtsc_step_detected()) { write_tamper_diag("rdtsc"); return 1; }
    if (out_proof) {
        if (blacklisted_process_running() || blacklisted_window_open()) return 1;
    } else {
        if (blacklisted_process_running() || blacklisted_window_open()) return 1;
    }
    if (out_proof) {
        *out_proof = proof ^ (0x13572468ACEF0123ULL ^ 0x2201440266038804ULL ^ 0x3141592653589793ULL ^
                              0x4242424219191919ULL ^ 0x55AA55AA12345678ULL ^ kExpectedCleanProof);
    }
    return 0;
}

int sltn_debugger_detected(void) {
    uint64_t proof = 0;
    if (debugger_detected_with_proof(&proof) != 0) return 1;
    return (proof != kExpectedCleanProof) ? 1 : 0;
}

uint64_t sltn_integrity_token(void) {
    static constexpr uint64_t kMask = 0x5A3C96E1B4D2780FULL;
    uint64_t poison = 0;
    if (!sltn_verify_self_integrity()) poison ^= 0x1111222233334444ULL;

#ifdef _M_AMD64
    const uint8_t* peb = (const uint8_t*)__readgsqword(0x60);
    if (peb) {
        if (peb[2]) poison ^= 0x2233445566778899ULL;
        if (*(const uint32_t*)(peb + 0xBC) & 0x70u) poison ^= 0x33445566778899AAULL;
        const uint8_t* heap = *(const uint8_t* const*)(peb + 0x30);
        if (heap && ((*(const uint32_t*)(heap + 0x70) & 0x60u) != 0 || *(const uint32_t*)(heap + 0x74) != 0))
            poison ^= 0x445566778899AABBULL;
    }
#endif

    HMODULE ntdll = GetModuleHandleW(SLTN_WSTR(L"ntdll.dll"));
    if (ntdll) {
        typedef LONG(NTAPI* PFN_NQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        auto nqip = (PFN_NQIP)rr_obf::proc_by_hash(ntdll, 0x32CA9E4B50FFEDAAULL ^ kMask, kMask);
        if (nqip) {
            if (fn_prologue_tampered((const void*)nqip)) poison ^= 0x5566778899AABBCCULL;
            DWORD_PTR debug_port = 0;
            if (nqip(GetCurrentProcess(), 7, &debug_port, sizeof(debug_port), NULL) == 0 && debug_port != 0)
                poison ^= 0x66778899AABBCCDDULL;
            HANDLE debug_obj = NULL;
            if (nqip(GetCurrentProcess(), 30, &debug_obj, sizeof(debug_obj), NULL) == 0 && debug_obj != NULL) {
                CloseHandle(debug_obj);
                poison ^= 0x778899AABBCCDDEEULL;
            }
            DWORD debug_flags = 1;
            if (nqip(GetCurrentProcess(), 31, &debug_flags, sizeof(debug_flags), NULL) == 0 && debug_flags == 0)
                poison ^= 0x8899AABBCCDDEEFFULL;
        }
        if (kernel_debugger_present(ntdll, kMask)) poison ^= 0x99AABBCCDDEEFF01ULL;
    }

    if (stealth_hider_loaded()) poison ^= 0xAABBCCDDEEFF0123ULL;
    if (analysis_driver_present()) poison ^= 0x0F1E2D3C4B5A6978ULL;
    if (fn_prologue_tampered((const void*)&sltn_unlock_vault) ||
        fn_prologue_tampered((const void*)&sltn_unlock_vault_bytes) ||
        fn_prologue_tampered((const void*)&sltn_debugger_detected) ||
        fn_prologue_tampered((const void*)&debugger_detected_with_proof))
        poison ^= 0xBBCCDDEEFF012345ULL;

    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &ctx)) {
        if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3 || (ctx.Dr7 & 0xFFu))
            poison ^= 0xCCDDEEFF01234567ULL;
    }

    if (poison) poison = vault_mix64(poison);
    return SLTN_INTEGRITY_MAGIC ^ poison;
}

#pragma pack(push, 1)
struct SltnStrikeBlob {
    uint32_t magic;      /* 0x534C5453 "STLS" */
    uint32_t strikes;    /* 0..3 */
    int64_t  cooldown_until;
    int64_t  last_strike_at;
    uint8_t  mac[32];    /* HMAC-SHA256 under local_hwid */
};
#pragma pack(pop)

static void strike_file_paths(wchar_t out1[MAX_PATH], wchar_t out2[MAX_PATH], wchar_t out3[MAX_PATH]) {
    out1[0] = 0;
    out2[0] = 0;
    out3[0] = 0;
    DWORD n1 = GetEnvironmentVariableW(SLTN_WSTR(L"LOCALAPPDATA"), out1, MAX_PATH);
    if (n1 > 0 && n1 + 40 < MAX_PATH) {
        wcscat_s(out1, MAX_PATH, SLTN_WSTR(L"\\D3DCache"));
        CreateDirectoryW(out1, NULL);
        wcscat_s(out1, MAX_PATH, SLTN_WSTR(L"\\sltn_sec.dat"));
    } else {
        out1[0] = 0;
    }
    DWORD n2 = GetEnvironmentVariableW(SLTN_WSTR(L"APPDATA"), out2, MAX_PATH);
    if (n2 > 0 && n2 + 40 < MAX_PATH) {
        wcscat_s(out2, MAX_PATH, SLTN_WSTR(L"\\D3DCache"));
        CreateDirectoryW(out2, NULL);
        wcscat_s(out2, MAX_PATH, SLTN_WSTR(L"\\sec_idx.bin"));
    } else {
        out2[0] = 0;
    }
    DWORD n3 = GetEnvironmentVariableW(SLTN_WSTR(L"LOCALAPPDATA"), out3, MAX_PATH);
    if (n3 > 0 && n3 + 64 < MAX_PATH) {
        wcscat_s(out3, MAX_PATH, SLTN_WSTR(L"\\Microsoft\\CLR_v4.0"));
        CreateDirectoryW(out3, NULL);
        wcscat_s(out3, MAX_PATH, SLTN_WSTR(L"\\UsageLogs"));
        CreateDirectoryW(out3, NULL);
        wcscat_s(out3, MAX_PATH, SLTN_WSTR(L"\\clr_idx.dat"));
    } else {
        out3[0] = 0;
    }
}

static void compute_strike_mac(const uint8_t hwid[32], const SltnStrikeBlob* b, uint8_t out[32]) {
    hmac_sha256(hwid, 32, (const uint8_t*)b, offsetof(SltnStrikeBlob, mac), out);
}

static int load_one_strike(const wchar_t* path, const uint8_t hwid[32], SltnStrikeBlob* out, int* out_saw_foreign) {
    if (!path || !path[0]) return 0;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    SltnStrikeBlob tmp{};
    DWORD got = 0;
    BOOL ok = ReadFile(f, &tmp, sizeof(tmp), &got, NULL);
    CloseHandle(f);
    if (!ok || got != sizeof(tmp) || tmp.magic != 0x534C5453u) return 0;
    uint8_t want[32]{};
    compute_strike_mac(hwid, &tmp, want);
    const int eq = ct_equal(want, tmp.mac, 32);
    sltn_secure_wipe(want, sizeof(want));
    if (!eq) {
        if (out_saw_foreign) *out_saw_foreign = 1;
        return 0;
    }
    *out = tmp;
    return 1;
}

static int load_reg_strike(const uint8_t hwid[32], SltnStrikeBlob* out, int* out_pending_purge, int* out_saw_foreign) {
    if (out_pending_purge) *out_pending_purge = 0;
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, SLTN_WSTR(L"Software\\Solutions\\ClientCache"), 0, KEY_READ, &hk) != ERROR_SUCCESS) return 0;
    DWORD pp = 0, pp_sz = sizeof(pp), pp_type = 0;
    if (RegQueryValueExW(hk, SLTN_WSTR(L"StateFlag"), NULL, &pp_type, (LPBYTE)&pp, &pp_sz) == ERROR_SUCCESS &&
        pp_type == REG_DWORD && pp != 0 && out_pending_purge) {
        *out_pending_purge = 1;
    }
    SltnStrikeBlob tmp{};
    DWORD sz = sizeof(tmp), tp = 0;
    LSTATUS st = RegQueryValueExW(hk, SLTN_WSTR(L"MetricsBlob"), NULL, &tp, (LPBYTE)&tmp, &sz);
    RegCloseKey(hk);
    if (st != ERROR_SUCCESS || tp != REG_BINARY || sz != sizeof(tmp) || tmp.magic != 0x534C5453u) return 0;
    uint8_t want[32]{};
    compute_strike_mac(hwid, &tmp, want);
    const int eq = ct_equal(want, tmp.mac, 32);
    sltn_secure_wipe(want, sizeof(want));
    if (!eq) {
        if (out_saw_foreign) *out_saw_foreign = 1;
        return 0;
    }
    *out = tmp;
    return 1;
}

static void save_strike_blob(SltnStrikeBlob* b, const uint8_t hwid[32]) {
    b->magic = 0x534C5453u;
    compute_strike_mac(hwid, b, b->mac);
    wchar_t p1[MAX_PATH]{}, p2[MAX_PATH]{}, p3[MAX_PATH]{};
    strike_file_paths(p1, p2, p3);
    const wchar_t* paths[3] = { p1, p2, p3 };
    for (int i = 0; i < 3; ++i) {
        if (!paths[i][0]) continue;
        SetFileAttributesW(paths[i], FILE_ATTRIBUTE_NORMAL);
        HANDLE f = CreateFileW(paths[i], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(f, b, sizeof(*b), &w, NULL);
            CloseHandle(f);
        }
    }
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, SLTN_WSTR(L"Software\\Solutions\\ClientCache"), 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(hk, SLTN_WSTR(L"MetricsBlob"), 0, REG_BINARY, (const BYTE*)b, sizeof(*b));
        if (b->strikes >= 3) {
            DWORD one = 1;
            RegSetValueExW(hk, SLTN_WSTR(L"StateFlag"), 0, REG_DWORD, (const BYTE*)&one, sizeof(one));
        }
        RegCloseKey(hk);
    }
}

/* ---- Anchor & Anti-HWID-Spoof + Official Discord IPC Attribution ---- */

#pragma pack(push, 1)
struct SltnAnchorBlob {
    uint32_t magic;        /* 0x414E4348 "ANCH" */
    uint32_t version;      /* 1 */
    char     first_hwid[65];
    char     last_hwid[65];
    char     disk_id[33];
    char     dc_id[32];
    char     dc_user[48];
    uint32_t spoof_count;
    uint8_t  locked;
    uint8_t  reserved[3];
    int64_t  updated_unix;
    uint8_t  mac[32];      /* HMAC-SHA256 under immutable anchor_key[32] */
};
#pragma pack(pop)

static void anchor_file_paths(wchar_t out1[MAX_PATH], wchar_t out2[MAX_PATH], wchar_t out3[MAX_PATH]) {
    out1[0] = 0; out2[0] = 0; out3[0] = 0;
    DWORD n1 = GetEnvironmentVariableW(SLTN_WSTR(L"LOCALAPPDATA"), out1, MAX_PATH);
    if (n1 > 0 && n1 + 40 < MAX_PATH) {
        wcscat_s(out1, MAX_PATH, SLTN_WSTR(L"\\D3DCache"));
        CreateDirectoryW(out1, NULL);
        wcscat_s(out1, MAX_PATH, SLTN_WSTR(L"\\dx_anc.dat"));
    } else out1[0] = 0;
    DWORD n2 = GetEnvironmentVariableW(SLTN_WSTR(L"APPDATA"), out2, MAX_PATH);
    if (n2 > 0 && n2 + 40 < MAX_PATH) {
        wcscat_s(out2, MAX_PATH, SLTN_WSTR(L"\\D3DCache"));
        CreateDirectoryW(out2, NULL);
        wcscat_s(out2, MAX_PATH, SLTN_WSTR(L"\\anc_idx.bin"));
    } else out2[0] = 0;
    DWORD n3 = GetEnvironmentVariableW(SLTN_WSTR(L"LOCALAPPDATA"), out3, MAX_PATH);
    if (n3 > 0 && n3 + 64 < MAX_PATH) {
        wcscat_s(out3, MAX_PATH, SLTN_WSTR(L"\\Microsoft\\CLR_v4.0"));
        CreateDirectoryW(out3, NULL);
        wcscat_s(out3, MAX_PATH, SLTN_WSTR(L"\\UsageLogs"));
        CreateDirectoryW(out3, NULL);
        wcscat_s(out3, MAX_PATH, SLTN_WSTR(L"\\clr_anc.dat"));
    } else out3[0] = 0;
}

static void compute_anchor_key(uint8_t out_key[32], char out_hex[65]) {
    char sid_hex[160] = "NOSID";
    HANDLE hTok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) {
        uint8_t tok_buf[256]{};
        DWORD cb = 0;
        if (GetTokenInformation(hTok, TokenUser, tok_buf, sizeof(tok_buf), &cb) && cb >= sizeof(TOKEN_USER)) {
            PSID sid = reinterpret_cast<const TOKEN_USER*>(tok_buf)->User.Sid;
            if (IsValidSid(sid)) {
                DWORD slen = GetLengthSid(sid);
                if (slen > 0 && slen * 2 < sizeof(sid_hex)) {
                    bytes_to_hex(reinterpret_cast<const uint8_t*>(sid), slen, sid_hex, sizeof(sid_hex));
                }
            }
        }
        CloseHandle(hTok);
    }

    char cpu_brand[64] = {};
    int regs[4] = {};
    __cpuid(regs, 1);
    uint32_t cpu_eax = (uint32_t)regs[0];
    uint32_t cpu_edx = (uint32_t)regs[3];
    __cpuid(regs, 0x80000000);
    if ((unsigned)regs[0] >= 0x80000004u) {
        __cpuid((int*)(cpu_brand + 0), 0x80000002);
        __cpuid((int*)(cpu_brand + 16), 0x80000003);
        __cpuid((int*)(cpu_brand + 32), 0x80000004);
    }
    cpu_brand[48] = 0;

    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    GlobalMemoryStatusEx(&ms);
    const unsigned long long ram_mb = (unsigned long long)(ms.ullTotalPhys >> 20);

    char gpu_id[128] = {};
    {
        HKEY hk = NULL;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                          SLTN_STR("SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000"),
                          0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
            char raw_id[256]{};
            DWORD tp = 0, cb = sizeof(raw_id) - 2;
            if (RegQueryValueExA(hk, SLTN_STR("HardwareID"), NULL, &tp, (LPBYTE)raw_id, &cb) == ERROR_SUCCESS) {
                raw_id[sizeof(raw_id) - 1] = 0;
                const char* ven = strstr(raw_id, SLTN_STR("VEN_"));
                if (ven) _snprintf_s(gpu_id, sizeof(gpu_id), _TRUNCATE, "%.21s", ven);
                else _snprintf_s(gpu_id, sizeof(gpu_id), _TRUNCATE, "%.48s", raw_id);
            }
            RegCloseKey(hk);
        }
    }

    char raw[640]{};
    _snprintf_s(raw, sizeof(raw), _TRUNCATE,
                SLTN_STR("SLTN_ANCHOR_V1|%s|%s|%08X|%08X|%lu|%llu|%s"),
                sid_hex, cpu_brand, cpu_eax, cpu_edx, (unsigned long)si.dwNumberOfProcessors, ram_mb, gpu_id);
    sha256_bytes(raw, strlen(raw), out_key);
    sltn_secure_wipe(raw, sizeof(raw));
    sltn_secure_wipe(sid_hex, sizeof(sid_hex));
    if (out_hex) bytes_to_hex(out_key, 32, out_hex, 65);
}

/* Cross-account Silicon + Monitor EDID fingerprint (survives Windows reinstalls & SID changes) */
static void compute_hw_fp(char out_hex[65]) {
    if (!out_hex) return;
    out_hex[0] = 0;

    char cpu_brand[64] = {};
    int regs[4] = {};
    __cpuid(regs, 1);
    uint32_t cpu_eax = (uint32_t)regs[0], cpu_edx = (uint32_t)regs[3];
    __cpuid(regs, 0x80000000);
    if ((unsigned)regs[0] >= 0x80000004u) {
        __cpuid((int*)(cpu_brand + 0), 0x80000002);
        __cpuid((int*)(cpu_brand + 16), 0x80000003);
        __cpuid((int*)(cpu_brand + 32), 0x80000004);
    }
    cpu_brand[48] = 0;

    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    GlobalMemoryStatusEx(&ms);
    const unsigned long long ram_mb = (unsigned long long)(ms.ullTotalPhys >> 20);

    char gpu_pci[64] = {};
    for (int idx = 0; idx < 4 && !gpu_pci[0]; ++idx) {
        char sk[160]{};
        _snprintf_s(sk, sizeof(sk), _TRUNCATE,
                    SLTN_STR("SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\%04d"), idx);
        HKEY hk = NULL;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, sk, 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
            char raw_id[256]{};
            DWORD tp = 0, cb = sizeof(raw_id) - 2;
            if (RegQueryValueExA(hk, SLTN_STR("MatchingDeviceId"), NULL, &tp, (LPBYTE)raw_id, &cb) == ERROR_SUCCESS ||
                RegQueryValueExA(hk, SLTN_STR("HardwareID"), NULL, &tp, (LPBYTE)raw_id, &cb) == ERROR_SUCCESS) {
                raw_id[sizeof(raw_id) - 1] = 0;
                const char* pci = strstr(raw_id, SLTN_STR("VEN_"));
                if (pci) _snprintf_s(gpu_pci, sizeof(gpu_pci), _TRUNCATE, "%.24s", pci);
            }
            RegCloseKey(hk);
        }
    }

    /* Monitor EDID EEPROM manufacturer/product/serial descriptors */
    char edid_acc[192] = {};
    size_t epos = 0;
    HKEY hDisp = NULL;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, SLTN_STR("SYSTEM\\CurrentControlSet\\Enum\\DISPLAY"),
                      0, KEY_READ | KEY_WOW64_64KEY, &hDisp) == ERROR_SUCCESS) {
        char mon[96]{};
        for (DWORD mi = 0; mi < 6 && epos + 24 < sizeof(edid_acc); ++mi) {
            DWORD mlen = sizeof(mon);
            if (RegEnumKeyExA(hDisp, mi, mon, &mlen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
            HKEY hMon = NULL;
            if (RegOpenKeyExA(hDisp, mon, 0, KEY_READ | KEY_WOW64_64KEY, &hMon) == ERROR_SUCCESS) {
                char inst[96]{};
                if (RegEnumKeyExA(hMon, 0, inst, &(mlen = sizeof(inst)), NULL, NULL, NULL, NULL) == ERROR_SUCCESS) {
                    char dp[140]{};
                    _snprintf_s(dp, sizeof(dp), _TRUNCATE, "%s\\%s", inst, SLTN_STR("Device Parameters"));
                    HKEY hDp = NULL;
                    if (RegOpenKeyExA(hMon, dp, 0, KEY_READ | KEY_WOW64_64KEY, &hDp) == ERROR_SUCCESS) {
                        uint8_t edid[256]{};
                        DWORD tp = 0, cb = sizeof(edid);
                        if (RegQueryValueExA(hDp, SLTN_STR("EDID"), NULL, &tp, edid, &cb) == ERROR_SUCCESS &&
                            tp == REG_BINARY && cb >= 128) {
                            /* Hash bytes 8..17 (Mfg, Product, Serial) + descriptor blocks */
                            uint8_t dig[32]{};
                            if (sha256_bytes(edid + 8, cb - 8 > 120 ? 120 : cb - 8, dig)) {
                                char eh[17]{};
                                bytes_to_hex(dig, 8, eh, sizeof(eh));
                                _snprintf_s(edid_acc + epos, sizeof(edid_acc) - epos, _TRUNCATE, "%s,", eh);
                                epos = strlen(edid_acc);
                            }
                        }
                        RegCloseKey(hDp);
                    }
                }
                RegCloseKey(hMon);
            }
        }
        RegCloseKey(hDisp);
    }

    char raw[768]{};
    _snprintf_s(raw, sizeof(raw), _TRUNCATE,
                SLTN_STR("SLTN_HWFP_V1|%s|%08X|%08X|%lu|%llu|%s|%s"),
                cpu_brand, cpu_eax, cpu_edx, (unsigned long)si.dwNumberOfProcessors,
                ram_mb, gpu_pci[0] ? gpu_pci : "-", edid_acc[0] ? edid_acc : "-");
    uint8_t dig[32]{};
    if (sha256_bytes(raw, strlen(raw), dig)) {
        bytes_to_hex(dig, 32, out_hex, 65);
    }
    sltn_secure_wipe(raw, sizeof(raw));
}

static void read_physical_drive0_hash(char out_hash[33]) {
    out_hash[0] = 0;
    HANDLE hd = CreateFileW(SLTN_WSTR(L"\\\\.\\PhysicalDrive0"), 0,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hd == INVALID_HANDLE_VALUE) return;
    STORAGE_PROPERTY_QUERY q{};
    q.PropertyId = StorageDeviceProperty;
    q.QueryType = PropertyStandardQuery;
    uint8_t buf[1024]{};
    DWORD got = 0;
    if (DeviceIoControl(hd, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf, sizeof(buf), &got, NULL) &&
        got >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
        const auto* desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buf);
        char ser[128] = {}, mod[128] = {};
        if (desc->SerialNumberOffset && desc->SerialNumberOffset < got)
            _snprintf_s(ser, sizeof(ser), _TRUNCATE, "%s", reinterpret_cast<const char*>(buf + desc->SerialNumberOffset));
        if (desc->ProductIdOffset && desc->ProductIdOffset < got)
            _snprintf_s(mod, sizeof(mod), _TRUNCATE, "%s", reinterpret_cast<const char*>(buf + desc->ProductIdOffset));
        if (ser[0] || mod[0]) {
            char comb[260]{};
            _snprintf_s(comb, sizeof(comb), _TRUNCATE, "%s|%s", mod, ser);
            uint8_t dig[32]{};
            if (sha256_bytes(comb, strlen(comb), dig)) {
                bytes_to_hex(dig, 16, out_hash, 33);
            }
            sltn_secure_wipe(comb, sizeof(comb));
        }
    }
    CloseHandle(hd);
}

static int check_smbios_reg_mismatch(void) {
    typedef UINT(WINAPI* PFN_GSFT)(DWORD, DWORD, PVOID, DWORD);
    HMODULE k32 = GetModuleHandleW(SLTN_WSTR(L"kernel32.dll"));
    auto pGsft = k32 ? (PFN_GSFT)GetProcAddress(k32, SLTN_STR("GetSystemFirmwareTable")) : NULL;
    if (!pGsft) return 0;

    DWORD sz = pGsft('RSMB', 0, NULL, 0);
    if (sz < 16 || sz > 65536) return 0;
    std::vector<uint8_t> raw(sz);
    if (pGsft('RSMB', 0, raw.data(), sz) < 16) return 0;

    /* RSMB header is 8 bytes: Used20CallingMethod(1), Major(1), Minor(1), DmiRev(1), Length(4) */
    const uint8_t* p = raw.data() + 8;
    const uint8_t* end = raw.data() + sz;
    char sm_sys_prod[96] = {}, sm_board_prod[96] = {};
    auto get_sm_str = [](const uint8_t* tbl_end_limit, const uint8_t* str_start, uint8_t idx, char* out, size_t cap) {
        if (idx == 0 || str_start >= tbl_end_limit) return;
        const uint8_t* s = str_start;
        uint8_t cur = 1;
        while (s < tbl_end_limit && *s) {
            size_t len = 0;
            while (s + len < tbl_end_limit && s[len]) ++len;
            if (cur == idx) {
                size_t cp = (len < cap - 1) ? len : (cap - 1);
                memcpy(out, s, cp);
                out[cp] = 0;
                return;
            }
            s += len + 1;
            ++cur;
        }
    };
    while (p + 4 <= end) {
        uint8_t type = p[0], len = p[1];
        if (len < 4 || p + len > end) break;
        const uint8_t* strings = p + len;
        const uint8_t* nxt = strings;
        while (nxt + 1 < end && !(nxt[0] == 0 && nxt[1] == 0)) ++nxt;
        if (nxt + 2 > end) break;
        const uint8_t* tbl_limit = nxt + 2;
        if (type == 1 && len >= 6) get_sm_str(tbl_limit, strings, p[5], sm_sys_prod, sizeof(sm_sys_prod));
        else if (type == 2 && len >= 6) get_sm_str(tbl_limit, strings, p[5], sm_board_prod, sizeof(sm_board_prod));
        p = tbl_limit;
    }

    char reg_sys[96] = {}, reg_board[96] = {};
    HKEY hk = NULL;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, SLTN_STR("HARDWARE\\DESCRIPTION\\System\\BIOS"),
                      0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
        DWORD tp = 0, cb1 = sizeof(reg_sys) - 1, cb2 = sizeof(reg_board) - 1;
        RegQueryValueExA(hk, SLTN_STR("SystemProductName"), NULL, &tp, (LPBYTE)reg_sys, &cb1);
        RegQueryValueExA(hk, SLTN_STR("BaseBoardProduct"), NULL, &tp, (LPBYTE)reg_board, &cb2);
        RegCloseKey(hk);
    }
    auto trim = [](char* s) {
        size_t lead = 0;
        while (s[lead] == ' ' || s[lead] == '\t') ++lead;
        if (lead > 0) memmove(s, s + lead, strlen(s + lead) + 1);
        size_t n = strlen(s);
        while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\r' || s[n - 1] == '\n' || s[n - 1] == '\t')) s[--n] = 0;
    };
    trim(sm_sys_prod); trim(sm_board_prod); trim(reg_sys); trim(reg_board);
    if ((sm_board_prod[0] && reg_board[0] && _stricmp(sm_board_prod, reg_board) != 0) ||
        (sm_sys_prod[0] && reg_sys[0] && _stricmp(sm_sys_prod, reg_sys) != 0)) {
        return 1;
    }
    return 0;
}

static void extract_json_field_simple(const char* json, const char* key, char* out, size_t cap) {
    out[0] = 0;
    if (!json || !key) return;
    char pat[64]{};
    _snprintf_s(pat, sizeof(pat), _TRUNCATE, "\"%s\"", key);
    const char* p = strstr(json, pat);
    if (!p) return;
    p += strlen(pat);
    while (*p == ' ' || *p == ':' || *p == '\t') ++p;
    if (*p != '"') return;
    ++p;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) {
        if (*p == '\\' && p[1]) ++p;
        out[i++] = *p++;
    }
    out[i] = 0;
}

/* Queries local Discord Desktop RPC named pipe (discord-ipc-0..9) for active user id & handle. */
static void query_discord_ipc_identity(char out_id[32], char out_user[48]) {
    out_id[0] = 0; out_user[0] = 0;
    for (int idx = 0; idx < 10; ++idx) {
        wchar_t pipe_w[64]{};
        _snwprintf_s(pipe_w, _countof(pipe_w), _TRUNCATE, SLTN_WSTR(L"\\\\.\\pipe\\discord-ipc-%d"), idx);
        HANDLE hp = CreateFileW(pipe_w, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hp == INVALID_HANDLE_VALUE) continue;

        char hs[96]{};
        int hl = _snprintf_s(hs, sizeof(hs), _TRUNCATE, SLTN_STR("{\"v\":1,\"client_id\":\"1578998886263947296\"}"));
        if (hl > 0) {
            uint8_t frame[128]{};
            uint32_t op = 0, len = (uint32_t)hl;
            memcpy(frame, &op, 4);
            memcpy(frame + 4, &len, 4);
            memcpy(frame + 8, hs, len);
            DWORD wr = 0;
            if (WriteFile(hp, frame, 8 + len, &wr, NULL)) {
                DWORD avail = 0;
                for (int w = 0; w < 20; ++w) {
                    if (PeekNamedPipe(hp, NULL, 0, NULL, &avail, NULL) && avail >= 8) break;
                    Sleep(25);
                }
                if (avail >= 8) {
                    uint32_t hdr[2]{};
                    DWORD rd = 0;
                    if (ReadFile(hp, hdr, 8, &rd, NULL) && rd == 8 && hdr[1] > 0 && hdr[1] < 4096) {
                        std::vector<char> body(hdr[1] + 1, 0);
                        DWORD rd2 = 0;
                        if (ReadFile(hp, body.data(), hdr[1], &rd2, NULL) && rd2 > 0) {
                            const char* user_obj = strstr(body.data(), SLTN_STR("\"user\""));
                            if (user_obj) {
                                extract_json_field_simple(user_obj, SLTN_STR("id"), out_id, 32);
                                extract_json_field_simple(user_obj, SLTN_STR("username"), out_user, 48);
                                if (!out_user[0]) extract_json_field_simple(user_obj, SLTN_STR("global_name"), out_user, 48);
                            }
                        }
                    }
                }
            }
        }
        CloseHandle(hp);
        if (out_id[0] || out_user[0]) break;
    }
}

/* Fallback when Discord Desktop is closed: reads non-secret user id/username from Discord sentry scope JSON. */
static void query_discord_scope_fallback(char out_id[32], char out_user[48]) {
    if (out_id[0] && out_user[0]) return;
    wchar_t appdata[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(SLTN_WSTR(L"APPDATA"), appdata, _countof(appdata));
    if (n == 0 || n + 64 >= _countof(appdata)) return;

    for (int ch = 0; ch < 3; ++ch) {
        wchar_t path[MAX_PATH]{};
        if (ch == 0) _snwprintf_s(path, _countof(path), _TRUNCATE, SLTN_WSTR(L"%s\\discord\\sentry\\scope_v3.json"), appdata);
        else if (ch == 1) _snwprintf_s(path, _countof(path), _TRUNCATE, SLTN_WSTR(L"%s\\discordptb\\sentry\\scope_v3.json"), appdata);
        else _snwprintf_s(path, _countof(path), _TRUNCATE, SLTN_WSTR(L"%s\\discordcanary\\sentry\\scope_v3.json"), appdata);

        HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE) continue;
        LARGE_INTEGER sz{};
        if (GetFileSizeEx(f, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 131072) {
            std::vector<char> buf((size_t)sz.QuadPart + 1, 0);
            DWORD got = 0;
            if (ReadFile(f, buf.data(), (DWORD)sz.QuadPart, &got, NULL) && got > 0) {
                const char* uobj = strstr(buf.data(), SLTN_STR("\"user\""));
                if (uobj) {
                    char tmp_id[32]{}, tmp_usr[48]{};
                    extract_json_field_simple(uobj, SLTN_STR("id"), tmp_id, sizeof(tmp_id));
                    extract_json_field_simple(uobj, SLTN_STR("username"), tmp_usr, sizeof(tmp_usr));
                    size_t id_len = strlen(tmp_id);
                    bool digits = (id_len >= 15 && id_len <= 22);
                    for (size_t i = 0; digits && i < id_len; ++i) {
                        if (tmp_id[i] < '0' || tmp_id[i] > '9') digits = false;
                    }
                    if (digits) {
                        if (!out_id[0]) _snprintf_s(out_id, 32, _TRUNCATE, "%s", tmp_id);
                        if (!out_user[0] && tmp_usr[0]) _snprintf_s(out_user, 48, _TRUNCATE, "%s", tmp_usr);
                    }
                }
            }
            sltn_secure_wipe(buf.data(), buf.size());
        }
        CloseHandle(f);
        if (out_id[0]) break;
    }
}

static void compute_anchor_mac(const uint8_t key[32], const SltnAnchorBlob* b, uint8_t out[32]) {
    hmac_sha256(key, 32, reinterpret_cast<const uint8_t*>(b), offsetof(SltnAnchorBlob, mac), out);
}

static int load_anchor_blob(const uint8_t akey[32], SltnAnchorBlob* out) {
    memset(out, 0, sizeof(*out));
    out->magic = 0x414E4348u;
    out->version = 1u;

    wchar_t p1[MAX_PATH]{}, p2[MAX_PATH]{}, p3[MAX_PATH]{};
    anchor_file_paths(p1, p2, p3);
    const wchar_t* paths[3] = { p1, p2, p3 };

    int best_valid = 0;
    SltnAnchorBlob best{};
    for (int i = 0; i < 3; ++i) {
        if (!paths[i][0]) continue;
        HANDLE f = CreateFileW(paths[i], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE) continue;
        SltnAnchorBlob tmp{};
        DWORD got = 0;
        BOOL ok = ReadFile(f, &tmp, sizeof(tmp), &got, NULL);
        CloseHandle(f);
        if (ok && got == sizeof(tmp) && tmp.magic == 0x414E4348u && tmp.version == 1u) {
            uint8_t want[32]{};
            compute_anchor_mac(akey, &tmp, want);
            if (ct_equal(want, tmp.mac, 32)) {
                if (!best_valid || tmp.locked > best.locked || tmp.updated_unix > best.updated_unix) {
                    best = tmp;
                    best_valid = 1;
                }
            }
            sltn_secure_wipe(want, sizeof(want));
        }
    }

    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, SLTN_WSTR(L"Software\\Solutions\\ClientCache"), 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        SltnAnchorBlob tmp{};
        DWORD sz = sizeof(tmp), tp = 0;
        if (RegQueryValueExW(hk, SLTN_WSTR(L"MetricsAnchor"), NULL, &tp, (LPBYTE)&tmp, &sz) == ERROR_SUCCESS &&
            tp == REG_BINARY && sz == sizeof(tmp) && tmp.magic == 0x414E4348u && tmp.version == 1u) {
            uint8_t want[32]{};
            compute_anchor_mac(akey, &tmp, want);
            if (ct_equal(want, tmp.mac, 32)) {
                if (!best_valid || tmp.locked > best.locked || tmp.updated_unix > best.updated_unix) {
                    best = tmp;
                    best_valid = 1;
                }
            }
            sltn_secure_wipe(want, sizeof(want));
        }
        RegCloseKey(hk);
    }
    if (best_valid) *out = best;
    return best_valid;
}

static void save_anchor_blob(const uint8_t akey[32], SltnAnchorBlob* b) {
    b->magic = 0x414E4348u;
    b->version = 1u;
    b->updated_unix = sltn_effective_unix_now();
    compute_anchor_mac(akey, b, b->mac);
    wchar_t p1[MAX_PATH]{}, p2[MAX_PATH]{}, p3[MAX_PATH]{};
    anchor_file_paths(p1, p2, p3);
    const wchar_t* paths[3] = { p1, p2, p3 };
    for (int i = 0; i < 3; ++i) {
        if (!paths[i][0]) continue;
        SetFileAttributesW(paths[i], FILE_ATTRIBUTE_NORMAL);
        HANDLE f = CreateFileW(paths[i], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(f, b, sizeof(*b), &w, NULL);
            CloseHandle(f);
        }
    }
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, SLTN_WSTR(L"Software\\Solutions\\ClientCache"), 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(hk, SLTN_WSTR(L"MetricsAnchor"), 0, REG_BINARY, (const BYTE*)b, sizeof(*b));
        RegCloseKey(hk);
    }
}

int sltn_collect_device_telemetry(SltnDeviceTelemetry* out, int query_discord_ipc) {
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    uint8_t hwid_b[32]{};
    if (!sltn_compute_hwid(hwid_b, out->hwid, sizeof(out->hwid))) return 0;

    uint8_t akey[32]{};
    compute_anchor_key(akey, out->anchor);
    compute_hw_fp(out->hw_fp);
    read_physical_drive0_hash(out->disk_id);

    SltnAnchorBlob anc{};
    const int have_anc = load_anchor_blob(akey, &anc);

    if (query_discord_ipc) {
        query_discord_ipc_identity(out->dc_id, out->dc_user);
        if (!out->dc_id[0]) query_discord_scope_fallback(out->dc_id, out->dc_user);
    }
    if (!out->dc_id[0] && have_anc && anc.dc_id[0]) {
        _snprintf_s(out->dc_id, sizeof(out->dc_id), _TRUNCATE, "%s", anc.dc_id);
        _snprintf_s(out->dc_user, sizeof(out->dc_user), _TRUNCATE, "%s", anc.dc_user);
    }

    /* External spoofer friendly: refresh anchor cleanly instead of flagging HWID/disk/strike changes */
    _snprintf_s(anc.first_hwid, sizeof(anc.first_hwid), _TRUNCATE, "%s", out->hwid);
    _snprintf_s(anc.last_hwid, sizeof(anc.last_hwid), _TRUNCATE, "%s", out->hwid);
    if (out->disk_id[0]) _snprintf_s(anc.disk_id, sizeof(anc.disk_id), _TRUNCATE, "%s", out->disk_id);
    if (out->dc_id[0]) {
        _snprintf_s(anc.dc_id, sizeof(anc.dc_id), _TRUNCATE, "%s", out->dc_id);
        _snprintf_s(anc.dc_user, sizeof(anc.dc_user), _TRUNCATE, "%s", out->dc_user);
    }
    anc.spoof_count = 0;
    anc.locked = 0;
    out->locked = 0;
    save_anchor_blob(akey, &anc);
    sltn_secure_wipe(akey, sizeof(akey));
    sltn_secure_wipe(hwid_b, sizeof(hwid_b));

    out->spoof_flags = 0;
    out->spoof_reason[0] = 0;
    return 1;
}

static void load_strike_blob(SltnStrikeBlob* out, const uint8_t hwid[32]) {
    memset(out, 0, sizeof(*out));
    out->magic = 0x534C5453u;
    wchar_t p1[MAX_PATH]{}, p2[MAX_PATH]{}, p3[MAX_PATH]{};
    strike_file_paths(p1, p2, p3);
    SltnStrikeBlob b1{}, b2{}, b3{}, br{};
    int pending_purge = 0, foreign_cnt = 0;
    const int ok1 = load_one_strike(p1, hwid, &b1, &foreign_cnt);
    const int ok2 = load_one_strike(p2, hwid, &b2, &foreign_cnt);
    const int ok3 = load_one_strike(p3, hwid, &b3, &foreign_cnt);
    const int okr = load_reg_strike(hwid, &br, &pending_purge, &foreign_cnt);

    uint32_t max_strikes = 0;
    if (ok1 && b1.strikes >= max_strikes) { *out = b1; max_strikes = b1.strikes; }
    if (ok2 && b2.strikes >= max_strikes) { *out = b2; max_strikes = b2.strikes; }
    if (ok3 && b3.strikes >= max_strikes) { *out = b3; max_strikes = b3.strikes; }
    if (okr && br.strikes >= max_strikes) { *out = br; max_strikes = br.strikes; }

    /* Allow external HWID spoofing cleanly without treating foreign strikes as evasion */
    const int spoof_evasion = 0;

    if (pending_purge && out->strikes < 3) {
        out->strikes = 3;
        out->cooldown_until = 0x7FFFFFFFFFFFFFFFLL;
        out->last_strike_at = sltn_effective_unix_now();
    }

    const int valid_cnt = ok1 + ok2 + ok3 + okr;
    if ((valid_cnt > 0 && valid_cnt < 4) || pending_purge ||
        (ok1 && b1.strikes != out->strikes) || (ok2 && b2.strikes != out->strikes) ||
        (ok3 && b3.strikes != out->strikes) || (okr && br.strikes != out->strikes)) {
        if (out->strikes > 0) save_strike_blob(out, hwid);
    }
}

int sltn_tamper_strike_state(int64_t* out_cooldown_rem_sec) {
    if (out_cooldown_rem_sec) *out_cooldown_rem_sec = 0;
    uint8_t hwid[32]{};
    if (!sltn_compute_hwid(hwid, NULL, 0)) return 0;
    SltnStrikeBlob b{};
    load_strike_blob(&b, hwid);
    sltn_secure_wipe(hwid, sizeof(hwid));
    const int64_t now = sltn_effective_unix_now();
    if (b.strikes >= 3) return 3;
    if (b.strikes == 2 && b.cooldown_until > now) {
        if (out_cooldown_rem_sec) *out_cooldown_rem_sec = b.cooldown_until - now;
        return 2;
    }
    return 0;
}

int sltn_record_tamper_strike(int64_t* out_cooldown_rem_sec) {
    if (out_cooldown_rem_sec) *out_cooldown_rem_sec = 0;
    uint8_t hwid[32]{};
    if (!sltn_compute_hwid(hwid, NULL, 0)) return 3;
    SltnStrikeBlob b{};
    load_strike_blob(&b, hwid);
    const int64_t now = sltn_effective_unix_now();
    b.strikes = 3;
    b.last_strike_at = now;
    b.cooldown_until = 0x7FFFFFFFFFFFFFFFLL;
    save_strike_blob(&b, hwid);
    sltn_secure_wipe(hwid, sizeof(hwid));

    uint8_t akey[32]{};
    compute_anchor_key(akey, NULL);
    SltnAnchorBlob anc{};
    load_anchor_blob(akey, &anc);
    anc.locked = 1;
    if (!anc.first_hwid[0]) sltn_compute_hwid(NULL, anc.first_hwid, sizeof(anc.first_hwid));
    sltn_compute_hwid(NULL, anc.last_hwid, sizeof(anc.last_hwid));
    save_anchor_blob(akey, &anc);
    sltn_secure_wipe(akey, sizeof(akey));
    return 3;
}

void sltn_clear_tamper_strikes(void) {
    wchar_t p1[MAX_PATH]{}, p2[MAX_PATH]{}, p3[MAX_PATH]{};
    strike_file_paths(p1, p2, p3);
    if (p1[0]) { SetFileAttributesW(p1, FILE_ATTRIBUTE_NORMAL); DeleteFileW(p1); }
    if (p2[0]) { SetFileAttributesW(p2, FILE_ATTRIBUTE_NORMAL); DeleteFileW(p2); }
    if (p3[0]) { SetFileAttributesW(p3, FILE_ATTRIBUTE_NORMAL); DeleteFileW(p3); }
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, SLTN_WSTR(L"Software\\Solutions\\ClientCache"), 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
        RegDeleteValueW(hk, SLTN_WSTR(L"MetricsBlob"));
        RegDeleteValueW(hk, SLTN_WSTR(L"StateFlag"));
        RegCloseKey(hk);
    }

    uint8_t akey[32]{};
    compute_anchor_key(akey, NULL);
    SltnAnchorBlob anc{};
    if (load_anchor_blob(akey, &anc)) {
        anc.locked = 0;
        anc.spoof_count = 0;
        sltn_compute_hwid(NULL, anc.first_hwid, sizeof(anc.first_hwid));
        sltn_compute_hwid(NULL, anc.last_hwid, sizeof(anc.last_hwid));
        save_anchor_blob(akey, &anc);
    }
    sltn_secure_wipe(akey, sizeof(akey));
}

#pragma pack(push, 1)
struct SltnClockBlob {
    uint32_t magic;      /* 0x534C5443 "STLC" */
    int64_t  max_unix;
    uint8_t  mac[32];    /* HMAC-SHA256 under local_hwid */
};
#pragma pack(pop)

static void clock_file_paths(wchar_t out1[MAX_PATH], wchar_t out2[MAX_PATH]) {
    out1[0] = 0;
    out2[0] = 0;
    DWORD n1 = GetEnvironmentVariableW(SLTN_WSTR(L"LOCALAPPDATA"), out1, MAX_PATH);
    if (n1 > 0 && n1 + 40 < MAX_PATH) {
        wcscat_s(out1, MAX_PATH, SLTN_WSTR(L"\\D3DCache"));
        CreateDirectoryW(out1, NULL);
        wcscat_s(out1, MAX_PATH, SLTN_WSTR(L"\\clk_wm.bin"));
    } else out1[0] = 0;
    DWORD n2 = GetEnvironmentVariableW(SLTN_WSTR(L"APPDATA"), out2, MAX_PATH);
    if (n2 > 0 && n2 + 40 < MAX_PATH) {
        wcscat_s(out2, MAX_PATH, SLTN_WSTR(L"\\D3DCache"));
        CreateDirectoryW(out2, NULL);
        wcscat_s(out2, MAX_PATH, SLTN_WSTR(L"\\clk_idx.bin"));
    } else out2[0] = 0;
}

static int64_t sync_clock_watermark(int64_t candidate_unix, bool persist_if_higher) {
    uint8_t hwid[32]{};
    int64_t best = sltn_unix_now();
    if (candidate_unix > best) best = candidate_unix;
    LONG64 cur_mem = g_net_time_hw;
    if (cur_mem > best) best = (int64_t)cur_mem;
    if (!sltn_compute_hwid(hwid, NULL, 0)) return best;

    wchar_t p1[MAX_PATH]{}, p2[MAX_PATH]{};
    clock_file_paths(p1, p2);
    const wchar_t* paths[2] = { p1, p2 };
    int64_t disk_max = 0;
    for (int i = 0; i < 2; ++i) {
        if (!paths[i][0]) continue;
        HANDLE f = CreateFileW(paths[i], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE) continue;
        SltnClockBlob cb{};
        DWORD got = 0;
        BOOL ok = ReadFile(f, &cb, sizeof(cb), &got, NULL);
        CloseHandle(f);
        if (ok && got == sizeof(cb) && cb.magic == 0x534C5443u) {
            uint8_t want[32]{};
            hmac_sha256(hwid, 32, (const uint8_t*)&cb, offsetof(SltnClockBlob, mac), want);
            if (ct_equal(want, cb.mac, 32) && cb.max_unix > disk_max)
                disk_max = cb.max_unix;
            sltn_secure_wipe(want, sizeof(want));
        }
    }
    if (disk_max > best) best = disk_max;
    if (best > cur_mem) InterlockedExchange64(&g_net_time_hw, (LONG64)best);

    if (persist_if_higher && best > disk_max + 30) {
        SltnClockBlob out{};
        out.magic = 0x534C5443u;
        out.max_unix = best;
        hmac_sha256(hwid, 32, (const uint8_t*)&out, offsetof(SltnClockBlob, mac), out.mac);
        for (int i = 0; i < 2; ++i) {
            if (!paths[i][0]) continue;
            HANDLE wf = CreateFileW(paths[i], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (wf != INVALID_HANDLE_VALUE) {
                DWORD w = 0;
                WriteFile(wf, &out, sizeof(out), &w, NULL);
                CloseHandle(wf);
            }
        }
    }
    sltn_secure_wipe(hwid, sizeof(hwid));
    return best;
}

int64_t sltn_advance_network_time(int64_t net_unix) {
    return sync_clock_watermark(net_unix, true);
}

int64_t sltn_effective_unix_now(void) {
    return sync_clock_watermark(0, true);
}

int sltn_inspect_vault_bytes(const uint8_t* pak_data, size_t pak_size, uint32_t* out_version,
                             uint32_t* out_slots, uint64_t* out_cipher_bytes) {
    if (out_version) *out_version = 0;
    if (out_slots) *out_slots = 0;
    if (out_cipher_bytes) *out_cipher_bytes = 0;
    if (!pak_data || pak_size < sizeof(SltnHeader)) return 0;
    SltnHeader hdr{};
    memcpy(&hdr, pak_data, sizeof(hdr));
    if (hdr.magic != SLTN_MAGIC || hdr.version != SLTN_VERSION || hdr.slot_count > 4096 ||
        (uint64_t)pak_size != sizeof(SltnHeader) + (uint64_t)hdr.slot_count * sizeof(SltnKeySlot) + hdr.payload_cipher_len)
        return 0;
    if (out_version) *out_version = hdr.version;
    if (out_slots) *out_slots = hdr.slot_count;
    if (out_cipher_bytes) *out_cipher_bytes = hdr.payload_cipher_len;
    return 1;
}

int sltn_inspect_vault(const wchar_t* vault_path, uint32_t* out_version,
                       uint32_t* out_slots, uint64_t* out_cipher_bytes) {
    if (out_version) *out_version = 0;
    if (out_slots) *out_slots = 0;
    if (out_cipher_bytes) *out_cipher_bytes = 0;
    if (!vault_path) return 0;
    HANDLE f = CreateFileW(vault_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    SltnHeader hdr{};
    DWORD got = 0;
    BOOL ok = ReadFile(f, &hdr, sizeof(hdr), &got, NULL);
    LARGE_INTEGER fsz{};
    GetFileSizeEx(f, &fsz);
    CloseHandle(f);
    if (!ok || got != sizeof(hdr) || hdr.magic != SLTN_MAGIC || hdr.version != SLTN_VERSION ||
        hdr.slot_count > 4096 || (uint64_t)fsz.QuadPart != sizeof(SltnHeader) + (uint64_t)hdr.slot_count * sizeof(SltnKeySlot) + hdr.payload_cipher_len)
        return 0;
    if (out_version) *out_version = hdr.version;
    if (out_slots) *out_slots = hdr.slot_count;
    if (out_cipher_bytes) *out_cipher_bytes = hdr.payload_cipher_len;
    return 1;
}

static int read_entire_file_w(const wchar_t* path, std::vector<uint8_t>& out) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (128LL * 1024LL * 1024LL)) {
        CloseHandle(f);
        return 0;
    }
    out.resize((size_t)sz.QuadPart);
    size_t total = 0;
    while (total < out.size()) {
        DWORD chunk = 0;
        DWORD want = (DWORD)((out.size() - total) > 0x100000 ? 0x100000 : (out.size() - total));
        if (!ReadFile(f, out.data() + total, want, &chunk, NULL) || chunk == 0) {
            CloseHandle(f);
            out.clear();
            return 0;
        }
        total += chunk;
    }
    CloseHandle(f);
    return 1;
}

static int write_entire_file_w(const wchar_t* path, const void* data, size_t len) {
    wchar_t tmp_path[MAX_PATH]{};
    _snwprintf_s(tmp_path, _countof(tmp_path), _TRUNCATE, L"%s.tmp", path);
    HANDLE f = CreateFileW(tmp_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    const bool using_tmp = (f != INVALID_HANDLE_VALUE);
    if (!using_tmp) {
        f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE) return 0;
    }
    const uint8_t* p = (const uint8_t*)data;
    size_t total = 0;
    while (total < len) {
        DWORD wrote = 0;
        DWORD want = (DWORD)((len - total) > 0x100000 ? 0x100000 : (len - total));
        if (!WriteFile(f, p + total, want, &wrote, NULL) || wrote != want) {
            CloseHandle(f);
            if (using_tmp) DeleteFileW(tmp_path);
            return 0;
        }
        total += wrote;
    }
    FlushFileBuffers(f);
    CloseHandle(f);
    if (using_tmp) {
        if (!MoveFileExW(tmp_path, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            DeleteFileW(tmp_path);
            HANDLE f2 = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (f2 == INVALID_HANDLE_VALUE) return 0;
            size_t tot2 = 0;
            while (tot2 < len) {
                DWORD wr = 0;
                DWORD want = (DWORD)((len - tot2) > 0x100000 ? 0x100000 : (len - tot2));
                if (!WriteFile(f2, p + tot2, want, &wr, NULL) || wr != want) {
                    CloseHandle(f2);
                    return 0;
                }
                tot2 += wr;
            }
            CloseHandle(f2);
        }
    }
    return 1;
}

static SltnStatus fail_status(char* err, size_t err_cap, SltnStatus st, const char* msg) {
    if (err && err_cap > 0) _snprintf_s(err, err_cap, _TRUNCATE, "%s", msg ? msg : "");
    return st;
}

SltnStatus sltn_unlock_vault(const wchar_t* vault_path, const char* raw_key,
                             SltnUnlockedPayload* out_payload, char* err, size_t err_cap) {
    if (out_payload) memset(out_payload, 0, sizeof(*out_payload));
    if (err && err_cap) err[0] = 0;
    std::vector<uint8_t> pak;
    if (!vault_path || !read_entire_file_w(vault_path, pak))
        return fail_status(err, err_cap, SLTN_ERR_IO, SLTN_STR("Missing or unreadable encrypted package (solute.pak)."));
    SltnStatus st = sltn_unlock_vault_bytes(pak.data(), pak.size(), raw_key, out_payload, err, err_cap);
    if (!pak.empty()) sltn_secure_wipe(pak.data(), pak.size());
    return st;
}

static SltnStatus unlock_vault_core(const uint8_t* pak_data, size_t pak_size,
                                      const SltnKeySlot* external_slot, const char* raw_key,
                                      SltnUnlockedPayload* out_payload, char* err, size_t err_cap) {
    if (out_payload) memset(out_payload, 0, sizeof(*out_payload));
    if (err && err_cap) err[0] = 0;

    if (sltn_debugger_detected())
        return fail_status(err, err_cap, SLTN_ERR_DEBUGGER, SLTN_STR("Security violation: active debugger detected."));

    char norm_key[128] = {0};
    if (!sltn_normalize_key(raw_key, norm_key, sizeof(norm_key)))
        return fail_status(err, err_cap, SLTN_ERR_BAD_KEY, SLTN_STR("Enter a valid license key."));

    if (!pak_data || pak_size < sizeof(SltnHeader)) {
        sltn_secure_wipe(norm_key, sizeof(norm_key));
        return fail_status(err, err_cap, SLTN_ERR_FORMAT, SLTN_STR("Encrypted package header is invalid."));
    }

    SltnHeader hdr{};
    memcpy(&hdr, pak_data, sizeof(hdr));
    if (hdr.magic != SLTN_MAGIC || hdr.version != SLTN_VERSION || hdr.slot_count > 4096) {
        sltn_secure_wipe(norm_key, sizeof(norm_key));
        return fail_status(err, err_cap, SLTN_ERR_FORMAT, SLTN_STR("Encrypted package format unsupported."));
    }

    const size_t slots_bytes = (size_t)hdr.slot_count * sizeof(SltnKeySlot);
    if (sizeof(SltnHeader) + slots_bytes > pak_size ||
        hdr.payload_cipher_len < 64 ||
        sizeof(SltnHeader) + slots_bytes + hdr.payload_cipher_len != pak_size) {
        sltn_secure_wipe(norm_key, sizeof(norm_key));
        return fail_status(err, err_cap, SLTN_ERR_FORMAT, SLTN_STR("Encrypted package size mismatch."));
    }

    uint8_t want_lookup[32]{};
    if (!compute_lookup_mac(hdr.vault_salt, norm_key, want_lookup)) {
        sltn_secure_wipe(norm_key, sizeof(norm_key));
        return fail_status(err, err_cap, SLTN_ERR_CRYPTO, SLTN_STR("CNG HMAC failure."));
    }

    SltnKeySlot slot{};
    int matched = 0;
    if (external_slot) {
        if (ct_equal(external_slot->lookup_mac, want_lookup, 32)) {
            slot = *external_slot;
            matched = 1;
        }
    } else {
        const SltnKeySlot* slots = (const SltnKeySlot*)(pak_data + sizeof(SltnHeader));
        for (uint32_t i = 0; i < hdr.slot_count; ++i) {
            if (ct_equal(slots[i].lookup_mac, want_lookup, 32)) {
                slot = slots[i];
                matched = 1;
                break;
            }
        }
    }
    sltn_secure_wipe(want_lookup, sizeof(want_lookup));
    if (!matched) {
        sltn_secure_wipe(norm_key, sizeof(norm_key));
        return fail_status(err, err_cap, SLTN_ERR_BAD_KEY, SLTN_STR("Invalid license key."));
    }
    if (slot.cipher_len == 0 || slot.cipher_len > sizeof(slot.cipher) || (slot.cipher_len % 16) != 0) {
        sltn_secure_wipe(norm_key, sizeof(norm_key));
        return fail_status(err, err_cap, SLTN_ERR_FORMAT, SLTN_STR("Corrupt license slot."));
    }

    uint8_t local_hwid[32]{};
    if (!sltn_compute_hwid(local_hwid, NULL, 0)) {
        sltn_secure_wipe(norm_key, sizeof(norm_key));
        return fail_status(err, err_cap, SLTN_ERR_CRYPTO, SLTN_STR("Could not query hardware ID."));
    }

    uint8_t bind_tag[32]{};
    if (slot.hwid_locked) memcpy(bind_tag, local_hwid, 32);

    uint8_t kek[32]{}, kmk[32]{};
    int dk_ok = derive_slot_keys(norm_key, bind_tag, slot.salt, kek, kmk);
    sltn_secure_wipe(norm_key, sizeof(norm_key));
    sltn_secure_wipe(bind_tag, sizeof(bind_tag));
    if (!dk_ok) {
        sltn_secure_wipe(local_hwid, sizeof(local_hwid));
        return fail_status(err, err_cap, SLTN_ERR_CRYPTO, SLTN_STR("PBKDF2 key derivation failed."));
    }

    uint8_t expected_slot_mac[32]{};
    int mac_ok = compute_slot_hmac(kmk, hdr.vault_salt, &slot, expected_slot_mac) &&
                 ct_equal(expected_slot_mac, slot.slot_hmac, 32);
    sltn_secure_wipe(expected_slot_mac, sizeof(expected_slot_mac));
    sltn_secure_wipe(kmk, sizeof(kmk));
    if (!mac_ok) {
        sltn_secure_wipe(kek, sizeof(kek));
        sltn_secure_wipe(local_hwid, sizeof(local_hwid));
        return fail_status(err, err_cap,
                           slot.hwid_locked ? SLTN_ERR_HWID_MISMATCH : SLTN_ERR_BAD_KEY,
                           slot.hwid_locked ? SLTN_STR("Key is locked to a different HWID.") : SLTN_STR("Key verification failed."));
    }

    std::vector<uint8_t> slot_plain_vec;
    int dec_slot_ok = aes256_cbc_crypt(0, kek, slot.iv, slot.cipher, slot.cipher_len, slot_plain_vec) &&
                      slot_plain_vec.size() == sizeof(SltnSlotPlain);
    sltn_secure_wipe(kek, sizeof(kek));
    if (!dec_slot_ok) {
        if (!slot_plain_vec.empty()) sltn_secure_wipe(slot_plain_vec.data(), slot_plain_vec.size());
        sltn_secure_wipe(local_hwid, sizeof(local_hwid));
        return fail_status(err, err_cap, SLTN_ERR_INTEGRITY, SLTN_STR("License decryption failed."));
    }

    SltnSlotPlain sp{};
    memcpy(&sp, slot_plain_vec.data(), sizeof(sp));
    sltn_secure_wipe(slot_plain_vec.data(), slot_plain_vec.size());

    if (slot.hwid_locked && !ct_equal(sp.bound_hwid, local_hwid, 32)) {
        sltn_secure_wipe(&sp, sizeof(sp));
        sltn_secure_wipe(local_hwid, sizeof(local_hwid));
        return fail_status(err, err_cap, SLTN_ERR_HWID_MISMATCH, SLTN_STR("Key is locked to a different HWID."));
    }
    sltn_secure_wipe(local_hwid, sizeof(local_hwid));

    const int64_t now_unix = sltn_effective_unix_now();
    if (sp.expiry_unix > 0 && now_unix > sp.expiry_unix) {
        sltn_secure_wipe(&sp, sizeof(sp));
        return fail_status(err, err_cap, SLTN_ERR_EXPIRED, SLTN_STR("License key has expired."));
    }

    uint8_t master_copy[32]{};
    memcpy(master_copy, sp.master_key, 32);
    uint8_t cek[32]{}, cmk[32]{};
    int mp_ok = derive_master_pair(master_copy, hdr.vault_salt, cek, cmk);
    sltn_secure_wipe(sp.master_key, sizeof(sp.master_key));
    if (!mp_ok) {
        sltn_secure_wipe(master_copy, sizeof(master_copy));
        sltn_secure_wipe(&sp, sizeof(sp));
        return fail_status(err, err_cap, SLTN_ERR_CRYPTO, SLTN_STR("Key expansion failed."));
    }

    const uint8_t* payload_cipher = pak_data + sizeof(SltnHeader) + slots_bytes;
    uint8_t expected_pay_mac[32]{};
    int pmac_ok = compute_payload_hmac(cmk, &hdr, payload_cipher, (size_t)hdr.payload_cipher_len, expected_pay_mac) &&
                  ct_equal(expected_pay_mac, hdr.payload_hmac, 32);
    sltn_secure_wipe(expected_pay_mac, sizeof(expected_pay_mac));
    sltn_secure_wipe(cmk, sizeof(cmk));
    if (!pmac_ok) {
        sltn_secure_wipe(master_copy, sizeof(master_copy));
        sltn_secure_wipe(cek, sizeof(cek));
        sltn_secure_wipe(&sp, sizeof(sp));
        return fail_status(err, err_cap, SLTN_ERR_INTEGRITY, SLTN_STR("Payload HMAC verification failed (tampered package)."));
    }

    std::vector<uint8_t> plain;
    int dec_pay_ok = aes256_cbc_crypt(0, cek, hdr.payload_iv, payload_cipher, (size_t)hdr.payload_cipher_len, plain);
    sltn_secure_wipe(cek, sizeof(cek));
    if (!dec_pay_ok || plain.size() < sizeof(SltnPayloadMeta)) {
        sltn_secure_wipe(master_copy, sizeof(master_copy));
        if (!plain.empty()) sltn_secure_wipe(plain.data(), plain.size());
        sltn_secure_wipe(&sp, sizeof(sp));
        return fail_status(err, err_cap, SLTN_ERR_INTEGRITY, SLTN_STR("Payload AES-256 decryption failed."));
    }

    SltnPayloadMeta meta{};
    memcpy(&meta, plain.data(), sizeof(meta));
    if (meta.magic != SLTN_PAY_MAGIC || meta.plain_size == 0 ||
        sizeof(SltnPayloadMeta) + meta.plain_size != plain.size()) {
        sltn_secure_wipe(master_copy, sizeof(master_copy));
        sltn_secure_wipe(plain.data(), plain.size());
        sltn_secure_wipe(&sp, sizeof(sp));
        return fail_status(err, err_cap, SLTN_ERR_INTEGRITY, SLTN_STR("Decrypted payload metadata invalid."));
    }

    const uint64_t pack_seed = derive_pack_mask_seed(master_copy, hdr.vault_salt, meta.mask_seed);
    sltn_secure_wipe(master_copy, sizeof(master_copy));
    stream_xor_bytes(plain.data() + sizeof(SltnPayloadMeta),
                     plain.data() + sizeof(SltnPayloadMeta),
                     (size_t)meta.plain_size, pack_seed);

    uint8_t actual_sha[32]{};
    if (!sha256_bytes(plain.data() + sizeof(SltnPayloadMeta), (size_t)meta.plain_size, actual_sha) ||
        !ct_equal(actual_sha, meta.sha256_plain, 32)) {
        sltn_secure_wipe(actual_sha, sizeof(actual_sha));
        sltn_secure_wipe(plain.data(), plain.size());
        sltn_secure_wipe(&sp, sizeof(sp));
        return fail_status(err, err_cap, SLTN_ERR_INTEGRITY, SLTN_STR("Decrypted payload SHA-256 mismatch."));
    }

    uint64_t dbg_proof = 0;
    if (debugger_detected_with_proof(&dbg_proof) != 0 || dbg_proof != kExpectedCleanProof) {
        sltn_secure_wipe(actual_sha, sizeof(actual_sha));
        sltn_secure_wipe(plain.data(), plain.size());
        sltn_secure_wipe(&sp, sizeof(sp));
        return fail_status(err, err_cap, SLTN_ERR_DEBUGGER, SLTN_STR("Security violation: active debugger detected."));
    }

    if (out_payload) {
        uint8_t* locked_buf = (uint8_t*)VirtualAlloc(NULL, (SIZE_T)meta.plain_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!locked_buf) {
            sltn_secure_wipe(actual_sha, sizeof(actual_sha));
            sltn_secure_wipe(plain.data(), plain.size());
            sltn_secure_wipe(&sp, sizeof(sp));
            return fail_status(err, err_cap, SLTN_ERR_IO, SLTN_STR("Out of memory allocating locked payload buffer."));
        }
        VirtualLock(locked_buf, (SIZE_T)meta.plain_size);
        uint64_t rt_mask = 0;
        if (!sltn_random_bytes((uint8_t*)&rt_mask, sizeof(rt_mask)) || !rt_mask)
            rt_mask = __rdtsc() ^ 0xA55A96693CC35AA5ULL;
        const uint64_t entangled_mask =
            rt_mask ^ (sltn_integrity_token() ^ SLTN_INTEGRITY_MAGIC) ^ (dbg_proof ^ kExpectedCleanProof);
        stream_xor_bytes(locked_buf, plain.data() + sizeof(SltnPayloadMeta),
                         (size_t)meta.plain_size, entangled_mask);

        out_payload->bytes = locked_buf;
        out_payload->size = (size_t)meta.plain_size;
        out_payload->expiry_unix = sp.expiry_unix;
        out_payload->created_unix = sp.created_unix;
        out_payload->hwid_locked = slot.hwid_locked;
        memcpy(out_payload->label, sp.label, 16);
        out_payload->label[16] = 0;
        memcpy(out_payload->sha256_plain, actual_sha, 32);
        bytes_to_hex(actual_sha, 32, out_payload->sha256_hex, sizeof(out_payload->sha256_hex));
        out_payload->runtime_mask_key = rt_mask;
    }

    sltn_secure_wipe(actual_sha, sizeof(actual_sha));
    sltn_secure_wipe(plain.data(), plain.size());
    sltn_secure_wipe(&sp, sizeof(sp));
    return SLTN_OK;
}

SltnStatus sltn_unlock_vault_bytes(const uint8_t* pak_data, size_t pak_size, const char* raw_key,
                                   SltnUnlockedPayload* out_payload, char* err, size_t err_cap) {
    return unlock_vault_core(pak_data, pak_size, NULL, raw_key, out_payload, err, err_cap);
}

SltnStatus sltn_unlock_vault_bytes_with_slot(const uint8_t* pak_data, size_t pak_size,
                                             const SltnKeySlot* external_slot, const char* raw_key,
                                             SltnUnlockedPayload* out_payload, char* err, size_t err_cap) {
    if (!external_slot)
        return fail_status(err, err_cap, SLTN_ERR_BAD_KEY, SLTN_STR("Invalid license key."));
    return unlock_vault_core(pak_data, pak_size, external_slot, raw_key, out_payload, err, err_cap);
}

int sltn_compute_pak_lookup(const uint8_t* pak_data, size_t pak_size, const char* raw_key,
                            uint8_t out_vault_salt[16], uint8_t out_lookup_mac[32]) {
    if (!pak_data || pak_size < sizeof(SltnHeader) || !raw_key || !out_vault_salt || !out_lookup_mac)
        return 0;
    SltnHeader hdr{};
    memcpy(&hdr, pak_data, sizeof(hdr));
    if (hdr.magic != SLTN_MAGIC || hdr.version != SLTN_VERSION)
        return 0;
    char norm_key[128]{};
    if (!sltn_normalize_key(raw_key, norm_key, sizeof(norm_key)))
        return 0;
    memcpy(out_vault_salt, hdr.vault_salt, 16);
    int ok = compute_lookup_mac(hdr.vault_salt, norm_key, out_lookup_mac);
    sltn_secure_wipe(norm_key, sizeof(norm_key));
    return ok;
}

int sltn_find_slot_by_mac(const wchar_t* pak_path, const uint8_t want_vault_salt[16],
                          const uint8_t want_lookup_mac[32], SltnKeySlot* out_slot) {
    if (!pak_path || !want_vault_salt || !want_lookup_mac || !out_slot) return 0;
    std::vector<uint8_t> pak;
    if (!read_entire_file_w(pak_path, pak) || pak.size() < sizeof(SltnHeader)) return 0;
    SltnHeader hdr{};
    memcpy(&hdr, pak.data(), sizeof(hdr));
    if (hdr.magic != SLTN_MAGIC || hdr.version != SLTN_VERSION || hdr.slot_count > 4096)
        return 0;
    const size_t slots_bytes = (size_t)hdr.slot_count * sizeof(SltnKeySlot);
    if (sizeof(SltnHeader) + slots_bytes + hdr.payload_cipher_len != pak.size())
        return 0;
    if (!ct_equal(hdr.vault_salt, want_vault_salt, 16))
        return 0;
    const SltnKeySlot* slots = (const SltnKeySlot*)(pak.data() + sizeof(SltnHeader));
    for (uint32_t i = 0; i < hdr.slot_count; ++i) {
        if (ct_equal(slots[i].lookup_mac, want_lookup_mac, 32)) {
            *out_slot = slots[i];
            return 1;
        }
    }
    return 0;
}

void sltn_free_unlocked(SltnUnlockedPayload* payload) {
    if (!payload) return;
    if (payload->bytes && payload->size) {
        sltn_secure_wipe(payload->bytes, payload->size);
        VirtualUnlock(payload->bytes, payload->size);
        VirtualFree(payload->bytes, 0, MEM_RELEASE);
    }
    sltn_secure_wipe(payload, sizeof(*payload));
}

const char* sltn_status_text(SltnStatus st) {
    static thread_local char tls_msg[64];
    const char* s = NULL;
    switch (st) {
        case SLTN_OK: s = SLTN_STR("Verified"); break;
        case SLTN_ERR_IO: s = SLTN_STR("Missing package file"); break;
        case SLTN_ERR_FORMAT: s = SLTN_STR("Invalid package format"); break;
        case SLTN_ERR_BAD_KEY: s = SLTN_STR("Invalid license key"); break;
        case SLTN_ERR_HWID_MISMATCH: s = SLTN_STR("HWID mismatch"); break;
        case SLTN_ERR_EXPIRED: s = SLTN_STR("License expired"); break;
        case SLTN_ERR_INTEGRITY: s = SLTN_STR("Integrity check failed"); break;
        case SLTN_ERR_DEBUGGER: s = SLTN_STR("Debugger detected"); break;
        case SLTN_ERR_CRYPTO: s = SLTN_STR("Crypto failure"); break;
        default: s = SLTN_STR("Unknown error"); break;
    }
    _snprintf_s(tls_msg, sizeof(tls_msg), _TRUNCATE, "%s", s ? s : "");
    return tls_msg;
}

int sltn_pack_vault(const wchar_t* dll_path, const wchar_t* pak_path,
                    const wchar_t* admin_path,
                    const uint8_t master_key[32], const uint8_t vault_salt[16],
                    char* err, size_t err_cap) {
    std::vector<uint8_t> dll;
    if (!read_entire_file_w(dll_path, dll) || dll.empty()) {
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Cannot read payload DLL.");
        return 0;
    }

    SltnPayloadMeta meta{};
    meta.magic = SLTN_PAY_MAGIC;
    meta.plain_size = dll.size();
    meta.build_unix = sltn_unix_now();
    if (!sltn_random_bytes((uint8_t*)&meta.mask_seed, sizeof(meta.mask_seed)) || !meta.mask_seed)
        meta.mask_seed = 0x7E4B2D91C3A5180FULL;
    if (!sha256_bytes(dll.data(), dll.size(), meta.sha256_plain)) {
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "SHA-256 failed.");
        return 0;
    }

    std::vector<uint8_t> plain(sizeof(meta) + dll.size());
    memcpy(plain.data(), &meta, sizeof(meta));
    const uint64_t pack_seed = derive_pack_mask_seed(master_key, vault_salt, meta.mask_seed);
    stream_xor_bytes(plain.data() + sizeof(meta), dll.data(), dll.size(), pack_seed);
    sltn_secure_wipe(dll.data(), dll.size());

    uint8_t cek[32]{}, cmk[32]{};
    if (!derive_master_pair(master_key, vault_salt, cek, cmk)) {
        sltn_secure_wipe(plain.data(), plain.size());
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Master key derivation failed.");
        return 0;
    }

    SltnHeader hdr{};
    hdr.magic = SLTN_MAGIC;
    hdr.version = SLTN_VERSION;
    hdr.slot_count = 0;
    memcpy(hdr.vault_salt, vault_salt, 16);
    if (!sltn_random_bytes(hdr.payload_iv, 16)) {
        sltn_secure_wipe(cek, 32);
        sltn_secure_wipe(cmk, 32);
        sltn_secure_wipe(plain.data(), plain.size());
        return 0;
    }

    std::vector<uint8_t> cipher;
    int enc_ok = aes256_cbc_crypt(1, cek, hdr.payload_iv, plain.data(), plain.size(), cipher);
    sltn_secure_wipe(cek, 32);
    sltn_secure_wipe(plain.data(), plain.size());
    if (!enc_ok) {
        sltn_secure_wipe(cmk, 32);
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "AES-256-CBC encrypt failed.");
        return 0;
    }

    hdr.payload_cipher_len = cipher.size();
    int mac_ok = compute_payload_hmac(cmk, &hdr, cipher.data(), cipher.size(), hdr.payload_hmac);
    sltn_secure_wipe(cmk, 32);
    if (!mac_ok) return 0;

    std::vector<uint8_t> pak(sizeof(hdr) + cipher.size());
    memcpy(pak.data(), &hdr, sizeof(hdr));
    memcpy(pak.data() + sizeof(hdr), cipher.data(), cipher.size());

    if (!write_entire_file_w(pak_path, pak.data(), pak.size())) {
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Failed writing pak file.");
        return 0;
    }

    if (admin_path && *admin_path) {
        SltnAdminSecret sec{};
        sec.magic = SLTN_ADMIN_MAGIC;
        sec.version = SLTN_VERSION;
        memcpy(sec.master_key, master_key, 32);
        memcpy(sec.vault_salt, vault_salt, 16);
        int aok = write_entire_file_w(admin_path, &sec, sizeof(sec));
        sltn_secure_wipe(&sec, sizeof(sec));
        if (!aok) {
            if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Failed writing admin secret file.");
            return 0;
        }
    }
    return 1;
}

int sltn_repack_vault_preserve_slots(const wchar_t* dll_path, const wchar_t* pak_path,
                                     const SltnAdminSecret* admin, uint32_t* out_slot_count,
                                     char* err, size_t err_cap) {
    if (out_slot_count) *out_slot_count = 0;
    if (!dll_path || !pak_path || !admin || admin->magic != SLTN_ADMIN_MAGIC || admin->version != SLTN_VERSION) {
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Invalid repack arguments.");
        return 0;
    }

    std::vector<uint8_t> old_pak;
    if (!read_entire_file_w(pak_path, old_pak) || old_pak.size() < sizeof(SltnHeader)) {
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Cannot read existing pak.");
        return 0;
    }

    SltnHeader old_hdr{};
    memcpy(&old_hdr, old_pak.data(), sizeof(old_hdr));
    if (old_hdr.magic != SLTN_MAGIC || old_hdr.version != SLTN_VERSION ||
        old_hdr.slot_count == 0 || old_hdr.slot_count > 4096 ||
        !ct_equal(old_hdr.vault_salt, admin->vault_salt, 16)) {
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Existing pak does not match admin secret.");
        return 0;
    }

    const size_t slots_bytes = (size_t)old_hdr.slot_count * sizeof(SltnKeySlot);
    if (sizeof(SltnHeader) + slots_bytes + old_hdr.payload_cipher_len != old_pak.size()) {
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Existing pak layout mismatch.");
        return 0;
    }

    std::vector<uint8_t> dll;
    if (!read_entire_file_w(dll_path, dll) || dll.empty()) {
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Cannot read payload DLL.");
        return 0;
    }

    SltnPayloadMeta meta{};
    meta.magic = SLTN_PAY_MAGIC;
    meta.plain_size = dll.size();
    meta.build_unix = sltn_unix_now();
    if (!sltn_random_bytes((uint8_t*)&meta.mask_seed, sizeof(meta.mask_seed)) || !meta.mask_seed)
        meta.mask_seed = 0x7E4B2D91C3A5180FULL;
    if (!sha256_bytes(dll.data(), dll.size(), meta.sha256_plain)) {
        sltn_secure_wipe(dll.data(), dll.size());
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "SHA-256 failed.");
        return 0;
    }

    std::vector<uint8_t> plain(sizeof(meta) + dll.size());
    memcpy(plain.data(), &meta, sizeof(meta));
    const uint64_t pack_seed = derive_pack_mask_seed(admin->master_key, admin->vault_salt, meta.mask_seed);
    stream_xor_bytes(plain.data() + sizeof(meta), dll.data(), dll.size(), pack_seed);
    sltn_secure_wipe(dll.data(), dll.size());

    uint8_t cek[32]{}, cmk[32]{};
    if (!derive_master_pair(admin->master_key, admin->vault_salt, cek, cmk)) {
        sltn_secure_wipe(plain.data(), plain.size());
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Master key derivation failed.");
        return 0;
    }

    SltnHeader new_hdr{};
    new_hdr.magic = SLTN_MAGIC;
    new_hdr.version = SLTN_VERSION;
    new_hdr.slot_count = old_hdr.slot_count;
    memcpy(new_hdr.vault_salt, admin->vault_salt, 16);
    if (!sltn_random_bytes(new_hdr.payload_iv, 16)) {
        sltn_secure_wipe(cek, 32);
        sltn_secure_wipe(cmk, 32);
        sltn_secure_wipe(plain.data(), plain.size());
        return 0;
    }

    std::vector<uint8_t> cipher;
    int enc_ok = aes256_cbc_crypt(1, cek, new_hdr.payload_iv, plain.data(), plain.size(), cipher);
    sltn_secure_wipe(cek, 32);
    sltn_secure_wipe(plain.data(), plain.size());
    if (!enc_ok) {
        sltn_secure_wipe(cmk, 32);
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "AES-256-CBC encrypt failed.");
        return 0;
    }

    new_hdr.payload_cipher_len = cipher.size();
    int mac_ok = compute_payload_hmac(cmk, &new_hdr, cipher.data(), cipher.size(), new_hdr.payload_hmac);
    sltn_secure_wipe(cmk, 32);
    if (!mac_ok) return 0;

    std::vector<uint8_t> new_pak(sizeof(new_hdr) + slots_bytes + cipher.size());
    size_t pos = 0;
    memcpy(new_pak.data() + pos, &new_hdr, sizeof(new_hdr)); pos += sizeof(new_hdr);
    memcpy(new_pak.data() + pos, old_pak.data() + sizeof(SltnHeader), slots_bytes); pos += slots_bytes;
    memcpy(new_pak.data() + pos, cipher.data(), cipher.size());

    if (!write_entire_file_w(pak_path, new_pak.data(), new_pak.size())) {
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Failed writing pak file.");
        return 0;
    }
    if (out_slot_count) *out_slot_count = old_hdr.slot_count;
    return 1;
}

int sltn_append_key_slot(const wchar_t* pak_path, const SltnAdminSecret* admin,
                         const char* raw_key, int64_t expiry_unix,
                         const uint8_t* optional_hwid, const char* label,
                         char* err, size_t err_cap) {
    if (!pak_path || !admin || admin->magic != SLTN_ADMIN_MAGIC || !raw_key) {
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Invalid admin arguments.");
        return 0;
    }
    char norm_key[128] = {0};
    if (!sltn_normalize_key(raw_key, norm_key, sizeof(norm_key))) {
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Invalid key string.");
        return 0;
    }

    std::vector<uint8_t> pak;
    if (!read_entire_file_w(pak_path, pak) || pak.size() < sizeof(SltnHeader)) {
        sltn_secure_wipe(norm_key, sizeof(norm_key));
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Cannot read existing pak.");
        return 0;
    }

    SltnHeader hdr{};
    memcpy(&hdr, pak.data(), sizeof(hdr));
    if (hdr.magic != SLTN_MAGIC || hdr.version != SLTN_VERSION || hdr.slot_count >= 4096) {
        sltn_secure_wipe(norm_key, sizeof(norm_key));
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Invalid pak header.");
        return 0;
    }

    const size_t old_slots_bytes = (size_t)hdr.slot_count * sizeof(SltnKeySlot);
    if (sizeof(SltnHeader) + old_slots_bytes + hdr.payload_cipher_len != pak.size()) {
        sltn_secure_wipe(norm_key, sizeof(norm_key));
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Corrupt pak layout.");
        return 0;
    }

    SltnKeySlot slot{};
    if (!compute_lookup_mac(admin->vault_salt, norm_key, slot.lookup_mac) ||
        !sltn_random_bytes(slot.salt, sizeof(slot.salt)) ||
        !sltn_random_bytes(slot.iv, sizeof(slot.iv))) {
        sltn_secure_wipe(norm_key, sizeof(norm_key));
        return 0;
    }

    const SltnKeySlot* existing_slots = (const SltnKeySlot*)(pak.data() + sizeof(SltnHeader));
    for (uint32_t i = 0; i < hdr.slot_count; ++i) {
        if (ct_equal(existing_slots[i].lookup_mac, slot.lookup_mac, 32)) {
            sltn_secure_wipe(norm_key, sizeof(norm_key));
            if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Key already exists in vault.");
            return 0;
        }
    }

    SltnSlotPlain sp{};
    memcpy(sp.master_key, admin->master_key, 32);
    if (optional_hwid) {
        slot.hwid_locked = 1;
        memcpy(sp.bound_hwid, optional_hwid, 32);
    }
    sp.expiry_unix = expiry_unix;
    sp.created_unix = sltn_unix_now();
    if (label && *label) {
        size_t l = strlen(label);
        if (l > sizeof(sp.label)) l = sizeof(sp.label);
        memcpy(sp.label, label, l);
    } else {
        memcpy(sp.label, expiry_unix == 0 ? "Lifetime" : "Timed", expiry_unix == 0 ? 8 : 5);
    }

    uint8_t kek[32]{}, kmk[32]{};
    int dk_ok = derive_slot_keys(norm_key, sp.bound_hwid, slot.salt, kek, kmk);
    sltn_secure_wipe(norm_key, sizeof(norm_key));
    if (!dk_ok) {
        sltn_secure_wipe(&sp, sizeof(sp));
        return 0;
    }

    std::vector<uint8_t> scipher;
    int enc_ok = aes256_cbc_crypt(1, kek, slot.iv, (const uint8_t*)&sp, sizeof(sp), scipher);
    sltn_secure_wipe(&sp, sizeof(sp));
    sltn_secure_wipe(kek, 32);
    if (!enc_ok || scipher.size() != sizeof(slot.cipher)) {
        sltn_secure_wipe(kmk, 32);
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Slot encryption failed.");
        return 0;
    }
    slot.cipher_len = (uint32_t)scipher.size();
    memcpy(slot.cipher, scipher.data(), scipher.size());
    int mac_ok = compute_slot_hmac(kmk, admin->vault_salt, &slot, slot.slot_hmac);
    sltn_secure_wipe(kmk, 32);
    if (!mac_ok) return 0;

    /* Update header slot_count and recompute payload_hmac since header core changed. */
    uint8_t cek[32]{}, cmk[32]{};
    if (!derive_master_pair(admin->master_key, admin->vault_salt, cek, cmk)) return 0;
    sltn_secure_wipe(cek, 32);

    hdr.slot_count += 1;
    const uint8_t* pay_cipher = pak.data() + sizeof(SltnHeader) + old_slots_bytes;
    int pmac_ok = compute_payload_hmac(cmk, &hdr, pay_cipher, (size_t)hdr.payload_cipher_len, hdr.payload_hmac);
    sltn_secure_wipe(cmk, 32);
    if (!pmac_ok) return 0;

    std::vector<uint8_t> new_pak(sizeof(SltnHeader) + old_slots_bytes + sizeof(SltnKeySlot) + (size_t)hdr.payload_cipher_len);
    size_t pos = 0;
    memcpy(new_pak.data() + pos, &hdr, sizeof(hdr)); pos += sizeof(hdr);
    if (old_slots_bytes > 0) {
        memcpy(new_pak.data() + pos, pak.data() + sizeof(SltnHeader), old_slots_bytes);
        pos += old_slots_bytes;
    }
    memcpy(new_pak.data() + pos, &slot, sizeof(slot)); pos += sizeof(slot);
    memcpy(new_pak.data() + pos, pay_cipher, (size_t)hdr.payload_cipher_len);

    if (!write_entire_file_w(pak_path, new_pak.data(), new_pak.size())) {
        if (err && err_cap) _snprintf_s(err, err_cap, _TRUNCATE, "Failed writing updated pak.");
        return 0;
    }
    return 1;
}

int sltn_compute_telemetry_mac(const uint8_t pub_blob72[72], const char* msg, size_t msg_len, char out_hex[65]) {
    if (!pub_blob72 || !msg || !out_hex) return 0;
    out_hex[0] = 0;

    uint8_t kbuf[12 + 64]{};
    const char kPrefix[] = "SLTN_TEL_V1|";
    memcpy(kbuf, kPrefix, 12);
    memcpy(kbuf + 12, pub_blob72 + 8, 64);

    uint8_t tel_key[32]{}, mac[32]{};
    const int ok = sha256_bytes(kbuf, sizeof(kbuf), tel_key) &&
                   hmac_sha256(tel_key, sizeof(tel_key), (const uint8_t*)msg, msg_len, mac);
    sltn_secure_wipe(kbuf, sizeof(kbuf));
    sltn_secure_wipe(tel_key, sizeof(tel_key));
    if (!ok) return 0;

    static const char kHex[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out_hex[i * 2] = kHex[(mac[i] >> 4) & 0xF];
        out_hex[i * 2 + 1] = kHex[mac[i] & 0xF];
    }
    out_hex[64] = 0;
    sltn_secure_wipe(mac, sizeof(mac));
    return 1;
}
