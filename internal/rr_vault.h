#ifndef RR_VAULT_H
#define RR_VAULT_H

#include <stdint.h>
#include <stddef.h>
#include <vector>

#pragma pack(push, 1)
static constexpr uint32_t SLTN_MAGIC       = 0x4E544C53u; /* "SLTN" */
static constexpr uint32_t SLTN_VERSION     = 2u;
static constexpr uint32_t SLTN_PAY_MAGIC   = 0x534C5450u; /* "PTLS" */
static constexpr uint32_t SLTN_ADMIN_MAGIC     = 0x4D444153u; /* "SADM" */
static constexpr uint32_t SLTN_PBKDF2_ITER     = 150000u;
static constexpr uint64_t SLTN_INTEGRITY_MAGIC = 0x7A4E91D3C25F8B0EULL;

struct SltnHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t slot_count;
    uint32_t flags;
    uint8_t  vault_salt[16];
    uint8_t  payload_iv[16];
    uint64_t payload_cipher_len;
    uint8_t  payload_hmac[32];
};

struct SltnKeySlot {
    uint8_t  lookup_mac[32];
    uint8_t  salt[16];
    uint8_t  iv[16];
    uint8_t  hwid_locked;
    uint8_t  reserved[3];
    uint32_t cipher_len;
    uint8_t  cipher[112];
    uint8_t  slot_hmac[32];
};

struct SltnSlotPlain {
    uint8_t  master_key[32];
    uint8_t  bound_hwid[32];
    int64_t  expiry_unix;
    int64_t  created_unix;
    char     label[16];
};

struct SltnPayloadMeta {
    uint32_t magic;
    uint32_t flags;
    uint64_t plain_size;
    uint8_t  sha256_plain[32];
    int64_t  build_unix;
    uint64_t mask_seed;
};

struct SltnAdminSecret {
    uint32_t magic;
    uint32_t version;
    uint8_t  master_key[32];
    uint8_t  vault_salt[16];
};
#pragma pack(pop)

static_assert(sizeof(SltnHeader) == 88, "unexpected SltnHeader size");
static_assert(sizeof(SltnSlotPlain) == 96, "unexpected SltnSlotPlain size");
static_assert(sizeof(SltnKeySlot) == 216, "unexpected SltnKeySlot size");
static_assert(sizeof(SltnPayloadMeta) == 64, "unexpected SltnPayloadMeta size");
static_assert(sizeof(SltnAdminSecret) == 56, "unexpected SltnAdminSecret size");

enum SltnStatus {
    SLTN_OK = 0,
    SLTN_ERR_IO = 1,
    SLTN_ERR_FORMAT = 2,
    SLTN_ERR_BAD_KEY = 3,
    SLTN_ERR_HWID_MISMATCH = 4,
    SLTN_ERR_EXPIRED = 5,
    SLTN_ERR_INTEGRITY = 6,
    SLTN_ERR_DEBUGGER = 7,
    SLTN_ERR_CRYPTO = 8,
};

struct SltnUnlockedPayload {
    uint8_t* bytes;
    size_t   size;
    int64_t  expiry_unix;
    int64_t  created_unix;
    uint8_t  hwid_locked;
    char     label[17];
    uint8_t  sha256_plain[32];
    char     sha256_hex[65];
    uint64_t runtime_mask_key;
};

void sltn_secure_wipe(void* ptr, size_t len);
int64_t sltn_unix_now(void);
int64_t sltn_advance_network_time(int64_t net_unix);
int64_t sltn_effective_unix_now(void);

int sltn_normalize_key(const char* raw_key, char* out_buf, size_t out_cap);
int sltn_compute_hwid(uint8_t out_hash[32], char* out_hex, size_t out_hex_cap);
int sltn_parse_hex32(const char* hex, uint8_t out_bytes[32]);

int sltn_debugger_detected(void);
int sltn_detect_vm(char* out_vendor, size_t out_cap);
const char* sltn_last_tamper_reason(void);
void sltn_set_tamper_reason(const char* reason);
void sltn_hide_current_thread(void);
void sltn_baseline_self_integrity(void);
int sltn_verify_self_integrity(void);
uint64_t sltn_integrity_token(void);
int sltn_inspect_vault(const wchar_t* vault_path, uint32_t* out_version,
                       uint32_t* out_slots, uint64_t* out_cipher_bytes);
int sltn_inspect_vault_bytes(const uint8_t* pak_data, size_t pak_size, uint32_t* out_version,
                             uint32_t* out_slots, uint64_t* out_cipher_bytes);
void sltn_unmask_copy(uint8_t* dst, const uint8_t* masked_src, size_t len, uint64_t mask_key);

/* Persistent HMAC-sealed tamper escalation tracker (V1 -> V2 -> V3).
 * returns tier 0 (clean), 1 (V1 warn), 2 (V2 cooldown), 3 (V3 lockout). */
int sltn_tamper_strike_state(int64_t* out_cooldown_rem_sec);
int sltn_record_tamper_strike(int64_t* out_cooldown_rem_sec);
void sltn_clear_tamper_strikes(void);

struct SltnDeviceTelemetry {
    char hwid[65];
    char prev_hwid[65];
    char anchor[65];
    char hw_fp[65];
    char disk_id[33];
    char dc_id[32];
    char dc_user[48];
    uint32_t spoof_flags; /* bit0: SMBIOS/Reg mismatch, bit1: HWID changed on anchor, bit2: Strike MAC mismatch, bit3: Disk changed on anchor */
    char spoof_reason[96];
    int locked;
};

int sltn_collect_device_telemetry(SltnDeviceTelemetry* out, int query_discord_ipc);

/* Verifies license key against vault_path or in-memory pak bytes, enforces HWID +
 * expiry + HMAC-SHA256, and AES-256-CBC decrypts the payload into locked memory. */
SltnStatus sltn_unlock_vault(const wchar_t* vault_path, const char* raw_key,
                             SltnUnlockedPayload* out_payload, char* err, size_t err_cap);
SltnStatus sltn_unlock_vault_bytes(const uint8_t* pak_data, size_t pak_size, const char* raw_key,
                                   SltnUnlockedPayload* out_payload, char* err, size_t err_cap);
SltnStatus sltn_unlock_vault_bytes_with_slot(const uint8_t* pak_data, size_t pak_size,
                                             const SltnKeySlot* external_slot, const char* raw_key,
                                             SltnUnlockedPayload* out_payload, char* err, size_t err_cap);
int sltn_compute_pak_lookup(const uint8_t* pak_data, size_t pak_size, const char* raw_key,
                            uint8_t out_vault_salt[16], uint8_t out_lookup_mac[32]);
int sltn_find_slot_by_mac(const wchar_t* pak_path, const uint8_t want_vault_salt[16],
                          const uint8_t want_lookup_mac[32], SltnKeySlot* out_slot);

void sltn_free_unlocked(SltnUnlockedPayload* payload);
int sltn_compute_telemetry_mac(const uint8_t pub_blob72[72], const char* msg, size_t msg_len, char out_hex[65]);

const char* sltn_status_text(SltnStatus st);

/* Developer packaging / key generation helpers (used by KeyGen.exe). */
int sltn_random_bytes(uint8_t* out, size_t len);
int sltn_generate_key_string(char* out, size_t cap);

int sltn_pack_vault(const wchar_t* dll_path, const wchar_t* pak_path,
                    const wchar_t* admin_path,
                    const uint8_t master_key[32], const uint8_t vault_salt[16],
                    char* err, size_t err_cap);

int sltn_repack_vault_preserve_slots(const wchar_t* dll_path, const wchar_t* pak_path,
                                     const SltnAdminSecret* admin, uint32_t* out_slot_count,
                                     char* err, size_t err_cap);

int sltn_append_key_slot(const wchar_t* pak_path, const SltnAdminSecret* admin,
                         const char* raw_key, int64_t expiry_unix,
                         const uint8_t* optional_hwid, const char* label,
                         char* err, size_t err_cap);

#endif /* RR_VAULT_H */
