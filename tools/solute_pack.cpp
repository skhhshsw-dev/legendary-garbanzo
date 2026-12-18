#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "internal/rr_vault.h"

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#pragma pack(push, 1)
struct SltnUpdSignFile {
    uint32_t magic;    /* 0x50555453 "STUP" */
    uint32_t version;  /* 1 */
    uint32_t priv_len;
    uint32_t pub_len;
    uint8_t  priv_blob[256];
    uint8_t  pub_blob[128];
};
#pragma pack(pop)

static int read_admin_secret(const wchar_t* path, SltnAdminSecret* out) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD got = 0;
    BOOL ok = ReadFile(f, out, sizeof(*out), &got, NULL);
    CloseHandle(f);
    return ok && got == sizeof(*out) && out->magic == SLTN_ADMIN_MAGIC && out->version == SLTN_VERSION;
}

static void print_usage(void) {
    printf("Usage:\n");
    printf("  KeyGen.exe pack <dll_path> <out_pak> <out_admin_dat> <out_keys_txt>\n");
    printf("  KeyGen.exe addkey <pak_path> <admin_dat> [--days N] [--hours N] [--minutes N] [--hwid 64HEX] [--label TEXT] [--key CUSTOM]\n");
    printf("  KeyGen.exe updkey <out_sign_dat> <out_pubkey_inc>\n");
    printf("  KeyGen.exe ghtoken <token_txt> <out_header_inc>\n");
    printf("  KeyGen.exe discord <discord_txt> <out_header_inc>\n");
    printf("  KeyGen.exe embed <build_dir> <out_inc> <out_rc>\n");
    printf("  KeyGen.exe publish <build_dir> <update_sign_dat> <out_dir> [--single]\n");
}

static void mask_bytes_xor(uint8_t* dst, const uint8_t* src, size_t len, uint64_t mask) {
    for (size_t i = 0; i < len; ++i) {
        dst[i] = (uint8_t)(src[i] ^ ((mask >> ((i & 7u) * 8u)) & 0xFFu) ^ (uint8_t)(i * 0x5Du + 0x13u));
    }
}

static void emit_masked_array_fp(FILE* f, const char* prefix, const uint8_t* data, uint32_t len,
                                 uint32_t min_arr, uint64_t mask) {
    fprintf(f, "static const uint32_t %sLen = %uu;\n", prefix, (unsigned)len);
    fprintf(f, "static const uint64_t %sMask = 0x%016llXULL;\n", prefix, (unsigned long long)mask);
    const uint32_t arr_len = (len > min_arr) ? len : min_arr;
    fprintf(f, "static const uint8_t  %sMasked[%u] = {\n", prefix, (unsigned)arr_len);
    if (len == 0) {
        fprintf(f, "    0x00\n");
    } else {
        for (uint32_t i = 0; i < len; ++i) {
            uint8_t b = (uint8_t)(data[i] ^ ((mask >> ((i & 7u) * 8u)) & 0xFFu) ^ (uint8_t)(i * 0x5Du + 0x13u));
            fprintf(f, "%s0x%02X%s", (i % 12 == 0) ? "    " : "", b, (i + 1 < len) ? ", " : "");
            if ((i % 12) == 11 || i + 1 == len) fprintf(f, "\n");
        }
    }
    fprintf(f, "};\n");
}

static int read_first_config_line_a(const wchar_t* path, char* out, size_t cap) {
    out[0] = 0;
    HANDLE rf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (rf == INVALID_HANDLE_VALUE) return 0;
    char raw[512]{};
    DWORD got = 0;
    int len = 0;
    if (ReadFile(rf, raw, sizeof(raw) - 1, &got, NULL) && got > 0) {
        raw[got] = 0;
        const char* p = raw;
        while (*p) {
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
            if (!*p) break;
            if (*p == '#') { while (*p && *p != '\n') ++p; continue; }
            size_t lp = 0;
            while (*p && *p != '\r' && *p != '\n' && lp + 1 < cap) out[lp++] = *p++;
            while (lp > 0 && (out[lp - 1] == ' ' || out[lp - 1] == '\t')) --lp;
            out[lp] = 0;
            len = (int)lp;
            break;
        }
    }
    sltn_secure_wipe(raw, sizeof(raw));
    CloseHandle(rf);
    return len;
}

static int write_masked_header(const wchar_t* inc_path, const char* comment,
                               const char* prefix, const uint8_t* data, uint32_t len, uint32_t min_arr) {
    uint64_t mask = 0;
    if (!sltn_random_bytes((uint8_t*)&mask, sizeof(mask)) || !mask)
        mask = 0x7A91C35DF24B8E19ULL;

    FILE* f = NULL;
    if (_wfopen_s(&f, inc_path, L"w") != 0 || !f) return 0;
    fprintf(f, "/* %s */\n#pragma once\n#include <stdint.h>\n", comment);
    emit_masked_array_fp(f, prefix, data, len, min_arr, mask);
    fclose(f);
    return 1;
}

static int write_pubkey_inc(const wchar_t* inc_path, const uint8_t* pub, uint32_t pub_len) {
    if (!pub || pub_len == 0 || pub_len > 128) return 0;
    return write_masked_header(inc_path, "Generated ECDSA P-256 public verify key (masked)",
                               "kSltnUpdPub", pub, pub_len, 1);
}

static int cmd_ghtoken(int argc, wchar_t** argv) {
    if (argc < 4) {
        print_usage();
        return 1;
    }
    const wchar_t* tok_path = argv[2];
    const wchar_t* inc_path = argv[3];

    char token[256]{};
    const uint32_t tok_len = (uint32_t)read_first_config_line_a(tok_path, token, sizeof(token));

    const int ok = write_masked_header(inc_path, "Generated read-only GitHub token (masked)",
                                       "kSltnGhTok", reinterpret_cast<const uint8_t*>(token), tok_len, 1);
    sltn_secure_wipe(token, sizeof(token));
    if (!ok) {
        printf("Failed writing gh_token header.\n");
        return 2;
    }
    printf(tok_len ? "Embedded masked private repo read token (%u bytes).\n" : "No GitHub token set (public mode).\n",
           (unsigned)tok_len);
    return 0;
}

static int cmd_discord(int argc, wchar_t** argv) {
    if (argc < 4) {
        print_usage();
        return 1;
    }
    const wchar_t* cfg_path = argv[2];
    const wchar_t* inc_path = argv[3];

    char val[512]{};
    uint32_t val_len = 0;
    HANDLE rf = CreateFileW(cfg_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (rf != INVALID_HANDLE_VALUE) {
        char raw[1024]{};
        DWORD got = 0;
        if (ReadFile(rf, raw, sizeof(raw) - 1, &got, NULL) && got > 0) {
            raw[got] = 0;
            char lines[2][256]{};
            int nlines = 0;
            const char* p = raw;
            while (*p && nlines < 2) {
                while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
                if (!*p) break;
                if (*p == '#') { while (*p && *p != '\n') ++p; continue; }
                size_t lp = 0;
                while (*p && *p != '\r' && *p != '\n' && lp + 1 < sizeof(lines[nlines])) {
                    lines[nlines][lp++] = *p++;
                }
                while (lp > 0 && (lines[nlines][lp - 1] == ' ' || lines[nlines][lp - 1] == '\t')) --lp;
                lines[nlines][lp] = 0;
                if (lp > 0) ++nlines;
            }
            if (nlines == 1) {
                if (_strnicmp(lines[0], "bot:", 4) == 0) {
                    const char* rest = lines[0] + 4;
                    const char* sep = strrchr(rest, ':');
                    if (!sep) sep = strchr(rest, '|');
                    if (sep && sep > rest && sep[1]) {
                        char tok[256]{};
                        size_t tl = (size_t)(sep - rest);
                        if (tl >= sizeof(tok)) tl = sizeof(tok) - 1;
                        memcpy(tok, rest, tl);
                        tok[tl] = 0;
                        _snprintf_s(val, sizeof(val), _TRUNCATE, "bot|%s|%s", sep + 1, tok);
                        sltn_secure_wipe(tok, sizeof(tok));
                    }
                } else {
                    _snprintf_s(val, sizeof(val), _TRUNCATE, "%s", lines[0]);
                }
            } else if (nlines == 2) {
                bool l0_digits = true;
                for (size_t i = 0; lines[0][i]; ++i) {
                    if (lines[0][i] < '0' || lines[0][i] > '9') { l0_digits = false; break; }
                }
                const char* chan = l0_digits ? lines[0] : lines[1];
                const char* tok  = l0_digits ? lines[1] : lines[0];
                if (_strnicmp(tok, "Bot ", 4) == 0) tok += 4;
                _snprintf_s(val, sizeof(val), _TRUNCATE, "bot|%s|%s", chan, tok);
            }
            val_len = (uint32_t)strlen(val);
            sltn_secure_wipe(lines, sizeof(lines));
        }
        sltn_secure_wipe(raw, sizeof(raw));
        CloseHandle(rf);
    }

    const int ok = write_masked_header(inc_path, "Generated Discord tamper alert target (masked)",
                                       "kSltnDiscordUrl", reinterpret_cast<const uint8_t*>(val), val_len, 1);
    sltn_secure_wipe(val, sizeof(val));
    if (!ok) {
        printf("Failed writing discord_hook header.\n");
        return 2;
    }
    printf(val_len ? "Embedded masked Discord alert endpoint (%u bytes).\n" : "No Discord alert endpoint set.\n",
           (unsigned)val_len);
    return 0;
}

static int cmd_updkey(int argc, wchar_t** argv) {
    if (argc < 4) {
        print_usage();
        return 1;
    }
    const wchar_t* sign_path = argv[2];
    const wchar_t* inc_path  = argv[3];

    SltnUpdSignFile existing{};
    HANDLE rf = CreateFileW(sign_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (rf != INVALID_HANDLE_VALUE) {
        DWORD got = 0;
        BOOL ok = ReadFile(rf, &existing, sizeof(existing), &got, NULL);
        CloseHandle(rf);
        if (ok && got == sizeof(existing) && existing.magic == 0x50555453u && existing.version == 1u &&
            existing.pub_len > 0 && existing.pub_len <= sizeof(existing.pub_blob)) {
            if (!write_pubkey_inc(inc_path, existing.pub_blob, existing.pub_len)) {
                sltn_secure_wipe(&existing, sizeof(existing));
                return 2;
            }
            sltn_secure_wipe(&existing, sizeof(existing));
            return 0;
        }
    }
    sltn_secure_wipe(&existing, sizeof(existing));

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0))) {
        printf("Failed opening ECDSA provider.\n");
        return 3;
    }
    int rc = 4;
    if (NT_SUCCESS(BCryptGenerateKeyPair(hAlg, &hKey, 256, 0)) &&
        NT_SUCCESS(BCryptFinalizeKeyPair(hKey, 0))) {
        SltnUpdSignFile sf{};
        sf.magic = 0x50555453u;
        sf.version = 1u;
        ULONG cbPriv = 0, cbPub = 0;
        if (NT_SUCCESS(BCryptExportKey(hKey, NULL, BCRYPT_ECCPRIVATE_BLOB, sf.priv_blob, sizeof(sf.priv_blob), &cbPriv, 0)) &&
            NT_SUCCESS(BCryptExportKey(hKey, NULL, BCRYPT_ECCPUBLIC_BLOB, sf.pub_blob, sizeof(sf.pub_blob), &cbPub, 0)) &&
            cbPriv > 0 && cbPriv <= sizeof(sf.priv_blob) && cbPub > 0 && cbPub <= sizeof(sf.pub_blob)) {
            sf.priv_len = cbPriv;
            sf.pub_len  = cbPub;
            HANDLE wf = CreateFileW(sign_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (wf != INVALID_HANDLE_VALUE) {
                DWORD w = 0;
                BOOL wok = WriteFile(wf, &sf, sizeof(sf), &w, NULL);
                CloseHandle(wf);
                if (wok && w == sizeof(sf) && write_pubkey_inc(inc_path, sf.pub_blob, sf.pub_len)) {
                    rc = 0;
                    printf("Generated persistent ECDSA P-256 update signing keypair.\n");
                }
            }
        }
        sltn_secure_wipe(&sf, sizeof(sf));
    }
    if (hKey) BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return rc;
}

static int sha256_file_hex_size(const wchar_t* path, char out_hex[65], uint64_t* out_size) {
    out_hex[0] = 0;
    *out_size = 0;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    int ok = 0;
    if (NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0))) {
        if (NT_SUCCESS(BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0))) {
            uint8_t buf[65536]{};
            DWORD got = 0;
            uint64_t total = 0;
            ok = 1;
            while (ReadFile(f, buf, sizeof(buf), &got, NULL) && got > 0) {
                total += got;
                if (!NT_SUCCESS(BCryptHashData(hHash, buf, got, 0))) { ok = 0; break; }
            }
            uint8_t digest[32]{};
            if (ok && NT_SUCCESS(BCryptFinishHash(hHash, digest, 32, 0))) {
                static const char kHex[] = "0123456789abcdef";
                for (int i = 0; i < 32; ++i) {
                    out_hex[i * 2]     = kHex[(digest[i] >> 4) & 0xF];
                    out_hex[i * 2 + 1] = kHex[digest[i] & 0xF];
                }
                out_hex[64] = 0;
                *out_size = total;
            } else {
                ok = 0;
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    CloseHandle(f);
    return ok;
}

static int sign_canonical_p256(const SltnUpdSignFile* sf, const char* msg, size_t msg_len, char out_sig_hex[129]) {
    out_sig_hex[0] = 0;
    uint8_t digest[32]{};
    BCRYPT_ALG_HANDLE hHashAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    int hashed = 0;
    if (NT_SUCCESS(BCryptOpenAlgorithmProvider(&hHashAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0))) {
        if (NT_SUCCESS(BCryptCreateHash(hHashAlg, &hHash, NULL, 0, NULL, 0, 0))) {
            if ((!msg_len || NT_SUCCESS(BCryptHashData(hHash, (PUCHAR)msg, (ULONG)msg_len, 0))) &&
                NT_SUCCESS(BCryptFinishHash(hHash, digest, 32, 0))) {
                hashed = 1;
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hHashAlg, 0);
    }
    if (!hashed) return 0;

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    int ok = 0;
    if (NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0))) {
        if (NT_SUCCESS(BCryptImportKeyPair(hAlg, NULL, BCRYPT_ECCPRIVATE_BLOB, &hKey,
                                           (PUCHAR)sf->priv_blob, sf->priv_len, 0))) {
            uint8_t sig[128]{};
            ULONG cbSig = 0;
            if (NT_SUCCESS(BCryptSignHash(hKey, NULL, digest, 32, sig, sizeof(sig), &cbSig, 0)) && cbSig == 64) {
                static const char kHex[] = "0123456789abcdef";
                for (ULONG i = 0; i < 64; ++i) {
                    out_sig_hex[i * 2]     = kHex[(sig[i] >> 4) & 0xF];
                    out_sig_hex[i * 2 + 1] = kHex[sig[i] & 0xF];
                }
                out_sig_hex[128] = 0;
                ok = 1;
            }
            BCryptDestroyKey(hKey);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

static int write_masked_bin_file(const wchar_t* src_path, const wchar_t* dst_path, uint64_t mask) {
    HANDLE rf = CreateFileW(src_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (rf == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(rf, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (128LL * 1024LL * 1024LL)) {
        CloseHandle(rf);
        return 0;
    }
    const size_t total = (size_t)sz.QuadPart;
    uint8_t* buf = (uint8_t*)malloc(total);
    if (!buf) { CloseHandle(rf); return 0; }
    size_t read_tot = 0;
    while (read_tot < total) {
        DWORD got = 0;
        DWORD want = (DWORD)((total - read_tot) > 0x100000 ? 0x100000 : (total - read_tot));
        if (!ReadFile(rf, buf + read_tot, want, &got, NULL) || got == 0) break;
        read_tot += got;
    }
    CloseHandle(rf);
    if (read_tot != total) {
        sltn_secure_wipe(buf, total);
        free(buf);
        return 0;
    }
    mask_bytes_xor(buf, buf, total, mask);
    HANDLE wf = CreateFileW(dst_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (wf == INVALID_HANDLE_VALUE) {
        sltn_secure_wipe(buf, total);
        free(buf);
        return 0;
    }
    size_t wr_tot = 0;
    int ok = 1;
    while (wr_tot < total) {
        DWORD wr = 0;
        DWORD chunk = (DWORD)((total - wr_tot) > 0x100000 ? 0x100000 : (total - wr_tot));
        if (!WriteFile(wf, buf + wr_tot, chunk, &wr, NULL) || wr != chunk) { ok = 0; break; }
        wr_tot += wr;
    }
    CloseHandle(wf);
    sltn_secure_wipe(buf, total);
    free(buf);
    return ok;
}

static int cmd_embed(int argc, wchar_t** argv) {
    if (argc < 5) {
        print_usage();
        return 1;
    }
    const wchar_t* bdir    = argv[2];
    const wchar_t* out_inc = argv[3];
    const wchar_t* out_rc  = argv[4];

    uint64_t mask = 0;
    if (!sltn_random_bytes((uint8_t*)&mask, sizeof(mask)) || !mask)
        mask = 0x6C3A9F4B1E72D805ULL;

    struct { const wchar_t* src; const wchar_t* dst; } items[3] = {
        { L"solute.pak",   L"asset_pak.bin" },
        { L"CoreDrv.sys",  L"asset_drv.bin" },
        { L"LnvMSRIO.sys", L"asset_byo.bin" },
    };
    for (int i = 0; i < 3; ++i) {
        wchar_t sp[MAX_PATH]{}, dp[MAX_PATH]{};
        _snwprintf_s(sp, _countof(sp), _TRUNCATE, L"%s\\%s", bdir, items[i].src);
        _snwprintf_s(dp, _countof(dp), _TRUNCATE, L"%s\\%s", bdir, items[i].dst);
        if (!write_masked_bin_file(sp, dp, mask)) {
            printf("Failed embedding %ls\n", items[i].src);
            return 2;
        }
    }

    wchar_t upd_txt[MAX_PATH]{}, srv_txt[MAX_PATH]{};
    _snwprintf_s(upd_txt, _countof(upd_txt), _TRUNCATE, L"%s\\updates.txt", bdir);
    _snwprintf_s(srv_txt, _countof(srv_txt), _TRUNCATE, L"%s\\server.txt", bdir);
    char def_url[256]{}, def_srv[256]{};
    const uint32_t url_len = (uint32_t)read_first_config_line_a(upd_txt, def_url, sizeof(def_url));
    uint32_t srv_len = (uint32_t)read_first_config_line_a(srv_txt, def_srv, sizeof(def_srv));
    if (srv_len > 0 && (_strnicmp(def_srv, "http://127.0.0.1", 16) == 0 ||
                        _strnicmp(def_srv, "http://localhost", 16) == 0)) {
        sltn_secure_wipe(def_srv, sizeof(def_srv));
        srv_len = 0;
    }

    FILE* rf = NULL;
    if (_wfopen_s(&rf, out_rc, L"w") != 0 || !rf) {
        printf("Failed writing rc file.\n");
        return 3;
    }
    fprintf(rf, "101 256 \"asset_pak.bin\"\n");
    fprintf(rf, "102 256 \"asset_drv.bin\"\n");
    fprintf(rf, "103 256 \"asset_byo.bin\"\n");
    fclose(rf);

    FILE* inc = NULL;
    if (_wfopen_s(&inc, out_inc, L"w") != 0 || !inc) {
        printf("Failed writing embedded_assets.inc.\n");
        return 4;
    }
    fprintf(inc, "/* Embedded encrypted single-exe loader resources */\n#pragma once\n#include <stdint.h>\n");
    fprintf(inc, "#define SLTN_EMBEDDED_ASSETS 1\n");
    fprintf(inc, "#define SLTN_RES_PAK 101\n#define SLTN_RES_DRV 102\n#define SLTN_RES_BYO 103\n");
    fprintf(inc, "static const uint64_t kSltnAssetMask = 0x%016llXULL;\n", (unsigned long long)mask);
    emit_masked_array_fp(inc, "kSltnDefUpdUrl", reinterpret_cast<const uint8_t*>(def_url), url_len, 1, mask);
    emit_masked_array_fp(inc, "kSltnDefSrvUrl", reinterpret_cast<const uint8_t*>(def_srv), srv_len, 1, mask);
    fclose(inc);
    sltn_secure_wipe(def_url, sizeof(def_url));
    sltn_secure_wipe(def_srv, sizeof(def_srv));
    printf("Embedded masked pak/drivers into single-exe loader resources.\n");
    return 0;
}

static int cmd_publish(int argc, wchar_t** argv) {
    if (argc < 5) {
        print_usage();
        return 1;
    }
    const wchar_t* src_dir  = argv[2];
    const wchar_t* sign_dat = argv[3];
    const wchar_t* out_dir  = argv[4];
    const int single_mode = (argc >= 6 && _wcsicmp(argv[5], L"--single") == 0);

    SltnUpdSignFile sf{};
    HANDLE rf = CreateFileW(sign_dat, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (rf == INVALID_HANDLE_VALUE) {
        printf("Failed opening update_sign.dat.\n");
        return 2;
    }
    DWORD got = 0;
    BOOL rok = ReadFile(rf, &sf, sizeof(sf), &got, NULL);
    CloseHandle(rf);
    if (!rok || got != sizeof(sf) || sf.magic != 0x50555453u || sf.version != 1u ||
        sf.priv_len == 0 || sf.priv_len > sizeof(sf.priv_blob)) {
        sltn_secure_wipe(&sf, sizeof(sf));
        printf("Invalid update_sign.dat.\n");
        return 2;
    }

    wchar_t api_dir[MAX_PATH]{}, dl_dir[MAX_PATH]{}, nojekyll_w[MAX_PATH]{}, ver_w[MAX_PATH]{};
    _snwprintf_s(api_dir, _countof(api_dir), _TRUNCATE, L"%s\\api", out_dir);
    _snwprintf_s(dl_dir, _countof(dl_dir), _TRUNCATE, L"%s\\api\\download", out_dir);
    _snwprintf_s(nojekyll_w, _countof(nojekyll_w), _TRUNCATE, L"%s\\.nojekyll", out_dir);
    _snwprintf_s(ver_w, _countof(ver_w), _TRUNCATE, L"%s\\api\\version", out_dir);
    CreateDirectoryW(out_dir, NULL);
    CreateDirectoryW(api_dir, NULL);
    CreateDirectoryW(dl_dir, NULL);

    HANDLE nj = CreateFileW(nojekyll_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (nj != INVALID_HANDLE_VALUE) CloseHandle(nj);

    static const wchar_t* const kWNames[] = {
        L"InternalHost.exe", L"solute.pak", L"CoreDrv.sys", L"DwmMap.exe", L"LnvMSRIO.sys"
    };
    static const char* const kANames[] = {
        "InternalHost.exe", "solute.pak", "CoreDrv.sys", "DwmMap.exe", "LnvMSRIO.sys"
    };

    char canonical[2048] = "v1";
    char files_json[2560] = "[";
    int count = 0;

    const int file_count = single_mode ? 1 : 5;
    if (single_mode) {
        for (int i = 1; i < 5; ++i) {
            wchar_t stale[MAX_PATH]{};
            _snwprintf_s(stale, _countof(stale), _TRUNCATE, L"%s\\%s", dl_dir, kWNames[i]);
            DeleteFileW(stale);
        }
    }

    for (int i = 0; i < file_count; ++i) {
        wchar_t src_file[MAX_PATH]{}, dst_file[MAX_PATH]{};
        _snwprintf_s(src_file, _countof(src_file), _TRUNCATE, L"%s\\%s", src_dir, kWNames[i]);
        _snwprintf_s(dst_file, _countof(dst_file), _TRUNCATE, L"%s\\%s", dl_dir, kWNames[i]);

        char sha_hex[65]{};
        uint64_t fsize = 0;
        if (!sha256_file_hex_size(src_file, sha_hex, &fsize) || fsize == 0) continue;
        if (!CopyFileW(src_file, dst_file, FALSE)) {
            printf("Warning: failed copying %s\n", kANames[i]);
            continue;
        }

        char entry_c[160]{}, entry_j[224]{};
        _snprintf_s(entry_c, sizeof(entry_c), _TRUNCATE, "|%s:%s:%llu",
                    kANames[i], sha_hex, (unsigned long long)fsize);
        _snprintf_s(entry_j, sizeof(entry_j), _TRUNCATE,
                    "%s{\"name\":\"%s\",\"sha256\":\"%s\",\"size\":%llu}",
                    count > 0 ? "," : "", kANames[i], sha_hex, (unsigned long long)fsize);
        strcat_s(canonical, sizeof(canonical), entry_c);
        strcat_s(files_json, sizeof(files_json), entry_j);
        ++count;
    }
    strcat_s(files_json, sizeof(files_json), "]");

    char sig_hex[129]{};
    const int signed_ok = (count > 0) && sign_canonical_p256(&sf, canonical, strlen(canonical), sig_hex);
    sltn_secure_wipe(&sf, sizeof(sf));
    if (!signed_ok) {
        printf("Failed signing release manifest.\n");
        return 3;
    }

    FILE* vf = NULL;
    if (_wfopen_s(&vf, ver_w, L"wb") != 0 || !vf) {
        printf("Failed writing api/version.\n");
        return 4;
    }
    fprintf(vf, "{\"v\":1,\"canonical\":\"%s\",\"sig\":\"%s\",\"files\":%s}",
            canonical, sig_hex, files_json);
    fclose(vf);
    printf("Published %d signed release files to static folder.\n", count);
    return 0;
}

static int find_first_key_in_file(const wchar_t* keys_path, char* out_key, size_t out_cap) {
    out_key[0] = 0;
    FILE* f = NULL;
    if (_wfopen_s(&f, keys_path, L"r") != 0 || !f) return 0;
    char line[256]{};
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == '#') continue;
        const char* p = strstr(line, "SLTN-");
        if (!p) continue;
        size_t i = 0;
        while (p[i] && p[i] != '\r' && p[i] != '\n' && p[i] != ' ' && p[i] != '\t' && i + 1 < out_cap) {
            out_key[i] = p[i];
            ++i;
        }
        out_key[i] = 0;
        if (i >= 16) { found = 1; break; }
        out_key[0] = 0;
    }
    fclose(f);
    return found;
}

static void refresh_keys_file_sha(const wchar_t* keys_path, const char* sha256_hex) {
    FILE* f = NULL;
    if (_wfopen_s(&f, keys_path, L"r") != 0 || !f) return;
    char content[8192]{};
    size_t len = 0;
    char line[256]{};
    int replaced = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!replaced && strncmp(line, "# Payload SHA-256:", 18) == 0) {
            int n = _snprintf_s(content + len, sizeof(content) - len, _TRUNCATE, "# Payload SHA-256: %s\n", sha256_hex);
            if (n > 0) len += (size_t)n;
            replaced = 1;
        } else {
            size_t l = strlen(line);
            if (len + l + 1 < sizeof(content)) {
                memcpy(content + len, line, l);
                len += l;
            }
        }
    }
    fclose(f);
    if (!replaced || !len) return;
    content[len] = 0;
    FILE* wf = NULL;
    if (_wfopen_s(&wf, keys_path, L"w") == 0 && wf) {
        fwrite(content, 1, len, wf);
        fclose(wf);
    }
}

static int cmd_pack(int argc, wchar_t** argv) {
    if (argc < 6) {
        print_usage();
        return 1;
    }
    const wchar_t* dll_path = argv[2];
    const wchar_t* pak_path = argv[3];
    const wchar_t* admin_path = argv[4];
    const wchar_t* keys_path = argv[5];

    char err[256] = {0};
    SltnAdminSecret existing_admin{};
    if (read_admin_secret(admin_path, &existing_admin)) {
        uint32_t preserved_slots = 0;
        if (sltn_repack_vault_preserve_slots(dll_path, pak_path, &existing_admin, &preserved_slots, err, sizeof(err))) {
            char first_key[64]{};
            if (find_first_key_in_file(keys_path, first_key, sizeof(first_key))) {
                SltnUnlockedPayload check{};
                SltnStatus st = sltn_unlock_vault(pak_path, first_key, &check, err, sizeof(err));
                sltn_secure_wipe(first_key, sizeof(first_key));
                if (st == SLTN_OK) {
                    refresh_keys_file_sha(keys_path, check.sha256_hex);
                    sltn_free_unlocked(&check);
                    sltn_secure_wipe(&existing_admin, sizeof(existing_admin));
                    printf("Repacked solute.pak preserving %u existing key slots (keys.txt unchanged).\n",
                           (unsigned)preserved_slots);
                    return 0;
                }
                sltn_free_unlocked(&check);
                sltn_secure_wipe(&existing_admin, sizeof(existing_admin));
                printf("Preserved-key self-test failed: %s\n", err);
                return 6;
            }
            sltn_secure_wipe(&existing_admin, sizeof(existing_admin));
            printf("Repacked solute.pak preserving %u existing key slots.\n", (unsigned)preserved_slots);
            return 0;
        }
        sltn_secure_wipe(&existing_admin, sizeof(existing_admin));
    }

    uint8_t master[32]{}, vault_salt[16]{};
    if (!sltn_random_bytes(master, sizeof(master)) || !sltn_random_bytes(vault_salt, sizeof(vault_salt))) {
        printf("RNG failed.\n");
        return 2;
    }

    if (!sltn_pack_vault(dll_path, pak_path, admin_path, master, vault_salt, err, sizeof(err))) {
        sltn_secure_wipe(master, sizeof(master));
        printf("Pack failed: %s\n", err);
        return 3;
    }

    SltnAdminSecret admin{};
    admin.magic = SLTN_ADMIN_MAGIC;
    admin.version = SLTN_VERSION;
    memcpy(admin.master_key, master, 32);
    memcpy(admin.vault_salt, vault_salt, 16);
    sltn_secure_wipe(master, sizeof(master));

    struct { int64_t secs; const char* label; } initial_keys[4] = {
        { 0,            "Lifetime" },
        { 30LL * 86400, "30 Days" },
        { 7LL * 86400,  "7 Days" },
        { 3600LL,       "1 Hour" },
    };

    const int64_t now = sltn_unix_now();
    char minted[4][64]{};
    for (int i = 0; i < 4; ++i) {
        if (!sltn_generate_key_string(minted[i], sizeof(minted[i]))) {
            sltn_secure_wipe(&admin, sizeof(admin));
            printf("Key generation failed.\n");
            return 4;
        }
        int64_t exp = initial_keys[i].secs > 0 ? (now + initial_keys[i].secs) : 0;
        if (!sltn_append_key_slot(pak_path, &admin, minted[i], exp, NULL, initial_keys[i].label, err, sizeof(err))) {
            sltn_secure_wipe(&admin, sizeof(admin));
            printf("Add slot failed: %s\n", err);
            return 5;
        }
    }
    sltn_secure_wipe(&admin, sizeof(admin));

    /* Verify round-trip AES-256 decryption & SHA-256 match immediately. */
    SltnUnlockedPayload check{};
    SltnStatus st = sltn_unlock_vault(pak_path, minted[0], &check, err, sizeof(err));
    if (st != SLTN_OK) {
        sltn_free_unlocked(&check);
        printf("Self-test failed: %s\n", err);
        return 6;
    }

    FILE* kf = NULL;
    if (_wfopen_s(&kf, keys_path, L"w") == 0 && kf) {
        fprintf(kf, "# solute ions - Valid AES-256 License Keys (unbound)\n");
        fprintf(kf, "# Payload SHA-256: %s\n\n", check.sha256_hex);
        for (int i = 0; i < 4; ++i) {
            fprintf(kf, "%-10s : %s\n", initial_keys[i].label, minted[i]);
        }
        fclose(kf);
    }
    sltn_free_unlocked(&check);

    printf("Packed solute.pak with AES-256-CBC + HMAC-SHA256 (%d keys in keys.txt)\n", 4);
    return 0;
}

static int cmd_addkey(int argc, wchar_t** argv) {
    if (argc < 4) {
        print_usage();
        return 1;
    }
    const wchar_t* pak_path = argv[2];
    const wchar_t* admin_path = argv[3];

    SltnAdminSecret admin{};
    if (!read_admin_secret(admin_path, &admin)) {
        printf("Cannot read valid admin secret.\n");
        return 2;
    }

    int days = 0;
    int hours = 0;
    int minutes = 0;
    int have_hwid = 0;
    uint8_t hwid[32]{};
    char label[17] = {0};
    char custom_key[64] = {0};

    for (int i = 4; i + 1 < argc; i += 2) {
        if (_wcsicmp(argv[i], L"--days") == 0) {
            days = _wtoi(argv[i + 1]);
        } else if (_wcsicmp(argv[i], L"--hours") == 0) {
            hours = _wtoi(argv[i + 1]);
        } else if (_wcsicmp(argv[i], L"--minutes") == 0) {
            minutes = _wtoi(argv[i + 1]);
        } else if (_wcsicmp(argv[i], L"--hwid") == 0) {
            char buf[128] = {0};
            WideCharToMultiByte(CP_UTF8, 0, argv[i + 1], -1, buf, sizeof(buf), NULL, NULL);
            if (!sltn_parse_hex32(buf, hwid)) {
                sltn_secure_wipe(&admin, sizeof(admin));
                printf("Invalid --hwid (expected 64 hex chars).\n");
                return 3;
            }
            have_hwid = 1;
        } else if (_wcsicmp(argv[i], L"--label") == 0) {
            WideCharToMultiByte(CP_UTF8, 0, argv[i + 1], -1, label, sizeof(label), NULL, NULL);
        } else if (_wcsicmp(argv[i], L"--key") == 0) {
            WideCharToMultiByte(CP_UTF8, 0, argv[i + 1], -1, custom_key, sizeof(custom_key), NULL, NULL);
        }
    }

    if (!custom_key[0] && !sltn_generate_key_string(custom_key, sizeof(custom_key))) {
        sltn_secure_wipe(&admin, sizeof(admin));
        return 4;
    }
    const int64_t total_secs = (int64_t)days * 86400LL + (int64_t)hours * 3600LL + (int64_t)minutes * 60LL;
    if (!label[0]) {
        if (days > 0) _snprintf_s(label, sizeof(label), _TRUNCATE, "%d Days", days);
        else if (hours > 0) _snprintf_s(label, sizeof(label), _TRUNCATE, hours == 1 ? "1 Hour" : "%d Hours", hours);
        else if (minutes > 0) _snprintf_s(label, sizeof(label), _TRUNCATE, "%d Mins", minutes);
        else _snprintf_s(label, sizeof(label), _TRUNCATE, "Lifetime");
    }

    int64_t exp = 0;
    if (total_secs != 0) {
        exp = sltn_unix_now() + total_secs;
        if (exp <= 0) exp = 1;
    }
    char err[256] = {0};
    if (!sltn_append_key_slot(pak_path, &admin, custom_key, exp, have_hwid ? hwid : NULL, label, err, sizeof(err))) {
        sltn_secure_wipe(&admin, sizeof(admin));
        printf("Failed adding key: %s\n", err);
        return 5;
    }
    sltn_secure_wipe(&admin, sizeof(admin));
    printf("Added key [%s] (%s): %s\n", label, have_hwid ? "HWID-locked" : "Unbound", custom_key);
    return 0;
}

static int cmd_interactive(void) {
    wchar_t dir[MAX_PATH]{};
    GetModuleFileNameW(NULL, dir, _countof(dir));
    wchar_t* slash = wcsrchr(dir, L'\\');
    if (slash) slash[1] = 0; else dir[0] = 0;

    wchar_t pak_path[MAX_PATH]{}, admin_path[MAX_PATH]{}, keys_path[MAX_PATH]{};
    _snwprintf_s(pak_path, _countof(pak_path), _TRUNCATE, L"%ssolute.pak", dir);
    _snwprintf_s(admin_path, _countof(admin_path), _TRUNCATE, L"%sadmin_secret.dat", dir);
    _snwprintf_s(keys_path, _countof(keys_path), _TRUNCATE, L"%skeys.txt", dir);

    SltnAdminSecret admin{};
    if (!read_admin_secret(admin_path, &admin)) {
        printf("admin_secret.dat not found beside KeyGen.exe.\n");
        print_usage();
        (void)getchar();
        return 1;
    }

    printf("=== solute ions AES-256 Key Generator ===\n");
    printf("Duration in days (0 = Lifetime): ");
    char days_buf[32]{};
    if (!fgets(days_buf, sizeof(days_buf), stdin)) return 1;
    int days = atoi(days_buf);

    printf("Bind to HWID (64 hex chars, leave blank for unbound): ");
    char hwid_buf[128]{};
    if (!fgets(hwid_buf, sizeof(hwid_buf), stdin)) return 1;
    hwid_buf[strcspn(hwid_buf, "\r\n")] = 0;
    uint8_t hwid[32]{};
    int have_hwid = 0;
    if (hwid_buf[0]) {
        if (!sltn_parse_hex32(hwid_buf, hwid)) {
            sltn_secure_wipe(&admin, sizeof(admin));
            printf("Invalid HWID hex.\n");
            (void)getchar();
            return 2;
        }
        have_hwid = 1;
    }

    printf("Tier/user label (optional): ");
    char label[17]{};
    if (!fgets(label, sizeof(label), stdin)) return 1;
    label[strcspn(label, "\r\n")] = 0;
    if (!label[0]) {
        if (days > 0) _snprintf_s(label, sizeof(label), _TRUNCATE, "%d Days", days);
        else _snprintf_s(label, sizeof(label), _TRUNCATE, "Lifetime");
    }

    char key[64]{};
    if (!sltn_generate_key_string(key, sizeof(key))) {
        sltn_secure_wipe(&admin, sizeof(admin));
        return 3;
    }
    const int64_t exp = days > 0 ? (sltn_unix_now() + (int64_t)days * 86400LL) : 0;
    char err[256]{};
    if (!sltn_append_key_slot(pak_path, &admin, key, exp, have_hwid ? hwid : NULL, label, err, sizeof(err))) {
        sltn_secure_wipe(&admin, sizeof(admin));
        printf("Failed: %s\n", err);
        (void)getchar();
        return 4;
    }
    sltn_secure_wipe(&admin, sizeof(admin));

    FILE* kf = NULL;
    if (_wfopen_s(&kf, keys_path, L"a") == 0 && kf) {
        fprintf(kf, "%-10s (%s) : %s\n", label, have_hwid ? "HWID" : "Unbound", key);
        fclose(kf);
    }
    printf("\nGenerated Key: %s\nAppended to solute.pak.\nPress Enter to exit...\n", key);
    (void)getchar();
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    if (argc >= 2 && _wcsicmp(argv[1], L"pack") == 0) return cmd_pack(argc, argv);
    if (argc >= 2 && _wcsicmp(argv[1], L"addkey") == 0) return cmd_addkey(argc, argv);
    if (argc >= 2 && _wcsicmp(argv[1], L"updkey") == 0) return cmd_updkey(argc, argv);
    if (argc >= 2 && _wcsicmp(argv[1], L"ghtoken") == 0) return cmd_ghtoken(argc, argv);
    if (argc >= 2 && _wcsicmp(argv[1], L"discord") == 0) return cmd_discord(argc, argv);
    if (argc >= 2 && _wcsicmp(argv[1], L"embed") == 0) return cmd_embed(argc, argv);
    if (argc >= 2 && _wcsicmp(argv[1], L"publish") == 0) return cmd_publish(argc, argv);
    if (argc == 1) return cmd_interactive();
    print_usage();
    return 1;
}
