/* solute_server.cpp - solutions Admin Server.
 * HTTP on 0.0.0.0:8080 (default). Dashboard with key generation (vault),
 * session management, heartbeat for the guard module, per-key/HWID revoke,
 * server-side kill, and activity log. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <ctype.h>
#include <string>
#include <vector>
#include <set>
#include <deque>

#include "internal/rr_vault.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

/* ---- data structures ---- */

struct SessionInfo {
    std::string id;
    std::string ip;
    std::string user;
    std::string pc;
    std::string hwid;
    std::string label;
    std::string key_tag;
    std::string status;
    std::string game_state;
    std::string loader_ver;
    std::string anchor;
    std::string hw_fp;
    std::string prev_hwid;
    std::string disk_id;
    std::string dc_id;
    std::string dc_user;
    std::string dc_history;
    std::string hwid_history;
    uint32_t spoof_count = 0;
    std::string spoof_reason;
    int players        = 0;
    int64_t first_seen = 0;
    int64_t last_seen  = 0;
    uint32_t hits      = 0;
    uint32_t guard_flags = 0;
    int guard_tier     = 0;
    bool revoked       = false;
    bool kill_ordered  = false;
};

struct LogEntry {
    int64_t ts;
    std::string text;
};

static CRITICAL_SECTION g_lock;
static CRITICAL_SECTION g_vault_lock;
static std::vector<SessionInfo> g_sessions;
static std::set<std::string> g_revoked_hwids;
static std::set<std::string> g_revoked_keys;
static std::set<std::string> g_revoked_anchors;
static std::set<std::string> g_revoked_fps;
static std::set<std::string> g_revoked_dc;
static std::set<std::string> g_revoked_ips;
static std::set<std::string> g_kill_hwids;
static std::set<std::string> g_unbanned_hwids;
static std::set<std::string> g_trusted_dc;
static std::set<std::string> g_trusted_hwids;
static std::set<std::string> g_trusted_anchors;
static std::set<std::string> g_trusted_fps;
static std::set<std::string> g_trusted_keys;
static std::set<std::string> g_trusted_ips;
#include <map>
static std::map<std::string, std::string> g_admin_notes;
static bool g_lockdown = false;
static std::set<std::string> g_admin_tokens;
static std::string g_admin_password;
static std::string g_motd = "Loader v2 Ready";
static std::deque<LogEntry> g_log;
static constexpr size_t kMaxLog = 500;


/* vault state for key generation & update signing */
#pragma pack(push, 1)
struct SltnUpdSignFile {
    uint32_t magic;    /* 0x50555453 */
    uint32_t version;  /* 1 */
    uint32_t priv_len;
    uint32_t pub_len;
    uint8_t  priv_blob[256];
    uint8_t  pub_blob[128];
};
#pragma pack(pop)

static SltnAdminSecret g_admin_secret;
static wchar_t g_vault_path_w[MAX_PATH];
static wchar_t g_srv_dir_w[MAX_PATH];
static bool    g_vault_ready;
static uint8_t g_upd_priv_blob[256];
static DWORD   g_upd_priv_len;
static bool    g_upd_sign_ready;
static std::string g_discord_webhook;
static std::string g_discord_bot_token;
static std::string g_discord_channel_id;
static CRITICAL_SECTION g_dc_q_cs;
struct DiscordQueueItem {
    std::string json;
    bool bot_only;
};
static std::deque<DiscordQueueItem> g_dc_queue;
static HANDLE g_dc_q_event = NULL;
static CRITICAL_SECTION g_ws_cs;
static HINTERNET g_active_bot_ws = NULL;
static volatile LONG g_dc_bot_gen = 0;
static thread_local bool t_suppress_log_discord = false;

static void discord_queue_log_line(int64_t ts, const std::string& text);

/* ---- helpers ---- */

static void log_event(const char* fmt, ...) {
    char buf[512] = {};
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    int64_t now = (int64_t)time(NULL);
    EnterCriticalSection(&g_lock);
    g_log.push_back({now, std::string(buf)});
    if (g_log.size() > kMaxLog) g_log.pop_front();
    LeaveCriticalSection(&g_lock);

    if (!t_suppress_log_discord) {
        discord_queue_log_line(now, buf);
    }

    SYSTEMTIME st{};
    GetLocalTime(&st);
    printf("[%02u:%02u:%02u] %s\n", (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond, buf);
    fflush(stdout);
}

static bool ct_equal_str(const std::string& a, const std::string& b) {
    if (a.size() != b.size() || a.empty()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

static std::string random_hex(size_t bytes_len) {
    static const char kHex[] = "0123456789abcdef";
    std::vector<uint8_t> buf(bytes_len);
    if (!NT_SUCCESS(BCryptGenRandom(NULL, buf.data(), (ULONG)buf.size(), BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        for (size_t i = 0; i < buf.size(); ++i) buf[i] = (uint8_t)(GetTickCount64() ^ (i * 131));
    }
    std::string out;
    out.reserve(bytes_len * 2);
    for (uint8_t v : buf) {
        out.push_back(kHex[(v >> 4) & 0xF]);
        out.push_back(kHex[v & 0xF]);
    }
    return out;
}

static std::string random_password(size_t len) {
    static const char kChars[] = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";
    std::vector<uint8_t> rnd(len);
    if (!NT_SUCCESS(BCryptGenRandom(NULL, rnd.data(), (ULONG)rnd.size(), BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        for (size_t i = 0; i < len; ++i) rnd[i] = (uint8_t)(GetTickCount64() + i * 37);
    }
    std::string out;
    out.reserve(len);
    for (uint8_t v : rnd) out.push_back(kChars[v % (sizeof(kChars) - 1)]);
    return out;
}

static std::string load_or_create_password(const char* cli_pass) {
    if (cli_pass && *cli_pass) return std::string(cli_pass);
    wchar_t path[MAX_PATH] = {};
    GetModuleFileNameW(NULL, path, _countof(path));
    wchar_t* slash = wcsrchr(path, L'\\');
    if (slash) _snwprintf_s(slash + 1, _countof(path) - (size_t)(slash + 1 - path), _TRUNCATE, L"server_pass.txt");
    else _snwprintf_s(path, _countof(path), _TRUNCATE, L"server_pass.txt");
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        char buf[256] = {};
        DWORD got = 0;
        if (ReadFile(f, buf, sizeof(buf) - 1, &got, NULL) && got > 0) {
            buf[got] = 0;
            std::string pw(buf);
            while (!pw.empty() && (pw.back() == '\r' || pw.back() == '\n' || pw.back() == ' ')) pw.pop_back();
            if (!pw.empty()) { CloseHandle(f); return pw; }
        }
        CloseHandle(f);
    }
    std::string gen = random_password(14);
    HANDLE wf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (wf != INVALID_HANDLE_VALUE) {
        DWORD wrote = 0;
        WriteFile(wf, gen.data(), (DWORD)gen.size(), &wrote, NULL);
        CloseHandle(wf);
    }
    return gen;
}

static std::string json_escape(const std::string& s);
static std::string json_get_str(const std::string& body, const char* key);

static void save_revoked_state_locked(void) {
    if (!g_srv_dir_w[0]) return;
    wchar_t path[MAX_PATH]{};
    _snwprintf_s(path, _countof(path), _TRUNCATE, L"%s\\revoked_state.dat", g_srv_dir_w);
    FILE* f = nullptr;
    if (_wfopen_s(&f, path, L"w") != 0 || !f) return;
    for (const auto& h : g_revoked_hwids)   fprintf(f, "H|%s\n", h.c_str());
    for (const auto& k : g_revoked_keys)    fprintf(f, "K|%s\n", k.c_str());
    for (const auto& a : g_revoked_anchors) fprintf(f, "A|%s\n", a.c_str());
    for (const auto& fp : g_revoked_fps)    fprintf(f, "F|%s\n", fp.c_str());
    for (const auto& d : g_revoked_dc)      fprintf(f, "D|%s\n", d.c_str());
    for (const auto& ip : g_revoked_ips)    fprintf(f, "P|%s\n", ip.c_str());
    for (const auto& d : g_trusted_dc)      fprintf(f, "TD|%s\n", d.c_str());
    for (const auto& h : g_trusted_hwids)   fprintf(f, "TH|%s\n", h.c_str());
    for (const auto& a : g_trusted_anchors) fprintf(f, "TA|%s\n", a.c_str());
    for (const auto& p : g_trusted_fps)     fprintf(f, "TF|%s\n", p.c_str());
    for (const auto& k : g_trusted_keys)    fprintf(f, "TK|%s\n", k.c_str());
    for (const auto& ip : g_trusted_ips)    fprintf(f, "TI|%s\n", ip.c_str());
    if (g_lockdown) fprintf(f, "L|1\n");
    fclose(f);
}

static void load_revoked_state(void) {
    if (!g_srv_dir_w[0]) return;
    wchar_t path[MAX_PATH]{};
    _snwprintf_s(path, _countof(path), _TRUNCATE, L"%s\\revoked_state.dat", g_srv_dir_w);
    FILE* f = nullptr;
    if (_wfopen_s(&f, path, L"r") != 0 || !f) return;
    char line[256]{};
    EnterCriticalSection(&g_lock);
    while (fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == '\n')) line[--len] = 0;
        if (len > 3 && line[0] == 'T' && line[2] == '|') {
            if (line[1] == 'D') g_trusted_dc.insert(line + 3);
            else if (line[1] == 'H') g_trusted_hwids.insert(line + 3);
            else if (line[1] == 'A') g_trusted_anchors.insert(line + 3);
            else if (line[1] == 'F') g_trusted_fps.insert(line + 3);
            else if (line[1] == 'K') g_trusted_keys.insert(line + 3);
            else if (line[1] == 'I') g_trusted_ips.insert(line + 3);
        } else if (len > 2 && line[1] == '|') {
            if (line[0] == 'H') g_revoked_hwids.insert(line + 2);
            else if (line[0] == 'K') g_revoked_keys.insert(line + 2);
            else if (line[0] == 'A') g_revoked_anchors.insert(line + 2);
            else if (line[0] == 'F') g_revoked_fps.insert(line + 2);
            else if (line[0] == 'D') g_revoked_dc.insert(line + 2);
            else if (line[0] == 'P') g_revoked_ips.insert(line + 2);
            else if (line[0] == 'L') g_lockdown = (line[2] == '1');
        }
    }
    LeaveCriticalSection(&g_lock);
    fclose(f);
}

static std::string sanitize_discord_channel_id(std::string s) {
    while (!s.empty() && (s.back() == '/' || s.back() == ' ' || s.back() == '>')) s.pop_back();
    size_t sl = s.rfind('/');
    if (sl != std::string::npos) s = s.substr(sl + 1);
    if (s.rfind("<#", 0) == 0) s = s.substr(2);
    std::string digits;
    for (char c : s) if (c >= '0' && c <= '9') digits.push_back(c);
    return digits.empty() ? s : digits;
}

static void save_discord_config_locked(void) {
    if (!g_srv_dir_w[0]) return;
    wchar_t path[MAX_PATH]{};
    _snwprintf_s(path, _countof(path), _TRUNCATE, L"%s\\discord_config.dat", g_srv_dir_w);
    FILE* f = nullptr;
    if (_wfopen_s(&f, path, L"w") != 0 || !f) return;
    fprintf(f, "webhook=%s\nbot_token=%s\nchannel_id=%s\n",
            g_discord_webhook.c_str(), g_discord_bot_token.c_str(), g_discord_channel_id.c_str());
    fclose(f);
}

static void load_discord_config(void) {
    if (!g_srv_dir_w[0]) return;
    wchar_t path[MAX_PATH]{};
    _snwprintf_s(path, _countof(path), _TRUNCATE, L"%s\\discord_config.dat", g_srv_dir_w);
    FILE* f = nullptr;
    if (_wfopen_s(&f, path, L"r") == 0 && f) {
        char line[512]{};
        EnterCriticalSection(&g_lock);
        while (fgets(line, sizeof(line), f)) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == '\n')) line[--len] = 0;
            if (strncmp(line, "webhook=", 8) == 0) g_discord_webhook = line + 8;
            else if (strncmp(line, "bot_token=", 10) == 0) g_discord_bot_token = line + 10;
            else if (strncmp(line, "channel_id=", 11) == 0) g_discord_channel_id = sanitize_discord_channel_id(line + 11);
        }
        LeaveCriticalSection(&g_lock);
        fclose(f);
        return;
    }

    _snwprintf_s(path, _countof(path), _TRUNCATE, L"%s\\discord_webhook.txt", g_srv_dir_w);
    if (_wfopen_s(&f, path, L"r") == 0 && f) {
        char line[512]{};
        std::vector<std::string> lines;
        while (fgets(line, sizeof(line), f)) {
            char* p = line;
            while (*p == ' ' || *p == '\t') ++p;
            size_t len = strlen(p);
            while (len > 0 && (p[len - 1] == '\r' || p[len - 1] == '\n' || p[len - 1] == ' ')) p[--len] = 0;
            if (!*p || *p == '#') continue;
            lines.emplace_back(p);
        }
        fclose(f);
        EnterCriticalSection(&g_lock);
        if (lines.size() == 1) {
            if (_strnicmp(lines[0].c_str(), "bot:", 4) == 0) {
                std::string rest = lines[0].substr(4);
                size_t sep = rest.rfind(':');
                if (sep == std::string::npos) sep = rest.find('|');
                if (sep != std::string::npos && sep > 0 && sep + 1 < rest.size()) {
                    g_discord_bot_token = rest.substr(0, sep);
                    g_discord_channel_id = rest.substr(sep + 1);
                }
            } else {
                g_discord_webhook = lines[0];
            }
        } else if (lines.size() >= 2) {
            bool l0_digits = !lines[0].empty();
            for (char ch : lines[0]) if (ch < '0' || ch > '9') { l0_digits = false; break; }
            g_discord_channel_id = l0_digits ? lines[0] : lines[1];
            g_discord_bot_token  = l0_digits ? lines[1] : lines[0];
            if (_strnicmp(g_discord_bot_token.c_str(), "Bot ", 4) == 0)
                g_discord_bot_token.erase(0, 4);
        }
        LeaveCriticalSection(&g_lock);
    }
}

static bool send_discord_http(const wchar_t* method, const std::string& url, const std::string& auth_hdr,
                              const std::string& payload, DWORD* out_status = nullptr,
                              std::string* out_resp = nullptr, DWORD* out_retry_ms = nullptr) {
    if (out_status) *out_status = 0;
    if (out_resp) out_resp->clear();
    if (out_retry_ms) *out_retry_ms = 0;
    if (url.empty()) return false;
    wchar_t url_w[512]{}, auth_w[512]{};
    MultiByteToWideChar(CP_UTF8, 0, url.c_str(), -1, url_w, _countof(url_w));
    std::string full_hdr = auth_hdr.empty()
        ? "Content-Type: application/json\r\n"
        : ("Authorization: " + auth_hdr + "\r\nContent-Type: application/json\r\n");
    MultiByteToWideChar(CP_UTF8, 0, full_hdr.c_str(), -1, auth_w, _countof(auth_w));

    URL_COMPONENTSW uc{};
    wchar_t host[128]{}, path[384]{};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host; uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = path; uc.dwUrlPathLength = _countof(path);
    if (!WinHttpCrackUrl(url_w, 0, 0, &uc) || !host[0] || !path[0]) return false;

    bool ok = false;
    HINTERNET ses = WinHttpOpen(L"solutions-guard/2.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, NULL, NULL, 0);
    if (ses) {
        WinHttpSetTimeouts(ses, 4000, 4000, 4000, 6000);
        HINTERNET con = WinHttpConnect(ses, host, uc.nPort, 0);
        if (con) {
            DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
            HINTERNET req = WinHttpOpenRequest(con, method, path, NULL, WINHTTP_NO_REFERER,
                                             WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
            if (req) {
                if (WinHttpSendRequest(req, auth_w, (DWORD)-1,
                                       payload.empty() ? WINHTTP_NO_REQUEST_DATA : (LPVOID)payload.data(),
                                       (DWORD)payload.size(), (DWORD)payload.size(), 0) &&
                    WinHttpReceiveResponse(req, NULL)) {
                    DWORD sc = 0, sc_sz = sizeof(sc);
                    WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                        NULL, &sc, &sc_sz, NULL);
                    if (out_status) *out_status = sc;
                    if (sc == 429 && out_retry_ms) {
                        wchar_t ra[64]{};
                        DWORD ra_sz = sizeof(ra);
                        if (WinHttpQueryHeaders(req, WINHTTP_QUERY_RETRY_AFTER, NULL, ra, &ra_sz, NULL)) {
                            double secs = _wtof(ra);
                            *out_retry_ms = (secs > 0.0) ? (DWORD)(secs * 1000.0 + 150.0) : 1500;
                        } else {
                            *out_retry_ms = 1500;
                        }
                    }
                    std::string rbody;
                    DWORD avail = 0;
                    while (WinHttpQueryDataAvailable(req, &avail) && avail > 0) {
                        std::string chunk(avail, '\0');
                        DWORD got = 0;
                        if (!WinHttpReadData(req, &chunk[0], avail, &got) || got == 0) break;
                        chunk.resize(got);
                        if (rbody.size() < 16384) rbody += chunk;
                    }
                    if (out_resp) *out_resp = std::move(rbody);
                    ok = (sc >= 200 && sc < 300);
                }
                WinHttpCloseHandle(req);
            }
            WinHttpCloseHandle(con);
        }
        WinHttpCloseHandle(ses);
    }
    return ok;
}

static bool send_discord_https_post(const std::string& url, const std::string& auth_hdr,
                                    const std::string& payload, DWORD* out_status = nullptr) {
    return send_discord_http(L"POST", url, auth_hdr, payload, out_status, nullptr, nullptr);
}

static void discord_queue_push(std::string json_payload, bool bot_only = false) {
    if (json_payload.empty() || !g_dc_q_event) return;
    EnterCriticalSection(&g_dc_q_cs);
    if (g_dc_queue.size() < 250) {
        g_dc_queue.push_back({ std::move(json_payload), bot_only });
    }
    LeaveCriticalSection(&g_dc_q_cs);
    SetEvent(g_dc_q_event);
}

static void discord_dispatch_one(const DiscordQueueItem& item) {
    std::string wh, tok, ch;
    EnterCriticalSection(&g_lock);
    wh = g_discord_webhook;
    tok = g_discord_bot_token;
    ch = g_discord_channel_id;
    LeaveCriticalSection(&g_lock);

    if (!tok.empty() && !ch.empty()) {
        std::string url = "https://discord.com/api/v10/channels/" + ch + "/messages";
        for (int attempt = 0; attempt < 3; ++attempt) {
            DWORD st = 0, retry_ms = 0;
            if (send_discord_http(L"POST", url, "Bot " + tok, item.json, &st, nullptr, &retry_ms)) break;
            if (st == 429) {
                Sleep(retry_ms ? (retry_ms < 10000 ? retry_ms : 10000) : 1500);
                continue;
            }
            break;
        }
    }
    if (!item.bot_only && !wh.empty()) {
        for (int attempt = 0; attempt < 3; ++attempt) {
            DWORD st = 0, retry_ms = 0;
            if (send_discord_http(L"POST", wh, "", item.json, &st, nullptr, &retry_ms)) break;
            if (st == 429) {
                Sleep(retry_ms ? (retry_ms < 10000 ? retry_ms : 10000) : 1500);
                continue;
            }
            break;
        }
    }
}

static DWORD WINAPI discord_sender_thread(LPVOID) {
    for (;;) {
        WaitForSingleObject(g_dc_q_event, INFINITE);
        for (;;) {
            DiscordQueueItem item{};
            EnterCriticalSection(&g_dc_q_cs);
            if (!g_dc_queue.empty()) {
                item = std::move(g_dc_queue.front());
                g_dc_queue.pop_front();
            }
            LeaveCriticalSection(&g_dc_q_cs);
            if (item.json.empty()) break;
            discord_dispatch_one(item);
            Sleep(350); /* pace bursts cleanly below Discord per-channel rate limits */
        }
    }
    return 0;
}

static void discord_queue_log_line(int64_t ts, const std::string& text) {
    if (text.empty()) return;
    /* Check-ins and heartbeats emit dedicated structured embeds instead */
    if (strncmp(text.c_str(), "checkin ", 8) == 0 || strncmp(text.c_str(), "heartbeat ", 10) == 0)
        return;

    std::string wh, tok, ch;
    EnterCriticalSection(&g_lock);
    wh = g_discord_webhook;
    tok = g_discord_bot_token;
    ch = g_discord_channel_id;
    LeaveCriticalSection(&g_lock);
    if (wh.empty() && (tok.empty() || ch.empty())) return;

    struct tm tmv{};
    localtime_s(&tmv, &ts);
    char tbuf[32]{};
    _snprintf_s(tbuf, sizeof(tbuf), _TRUNCATE, "%02d:%02d:%02d", tmv.tm_hour, tmv.tm_min, tmv.tm_sec);

    int col = 5793266;
    if (text.find("revoked") != std::string::npos || text.find("KILL") != std::string::npos) col = 15158332;
    else if (text.find("unban") != std::string::npos || text.find("unrevok") != std::string::npos ||
             text.find("started") != std::string::npos || text.find("keygen") != std::string::npos) col = 5763719;
    else if (text.find("kicked") != std::string::npos || text.find("cleared") != std::string::npos) col = 16753920;

    std::string j = "{\"username\":\"solutions C2\",\"embeds\":[{\"title\":\"C2 Activity Log\",\"color\":" +
                    std::to_string(col) + ",\"description\":\"`[" + std::string(tbuf) + "]` " +
                    json_escape(text) + "\"}]}";
    discord_queue_push(std::move(j));
}

static void trigger_discord_session_embed(const std::string& title, int color, const std::string& reason,
                                        const std::string& user, const std::string& pc, const std::string& ip,
                                        const std::string& hwid, const std::string& key_tag, const std::string& label,
                                        const std::string& game_state, int players, uint32_t hits,
                                        int tier, uint32_t flags, size_t active_cnt, size_t total_cnt,
                                        const std::string& loader_ver = std::string(), bool bot_only = false,
                                        const std::string& dc_id = std::string(), const std::string& dc_user = std::string(),
                                        const std::string& anchor = std::string(), const std::string& prev_hwid = std::string()) {
    std::string wh, tok, ch;
    EnterCriticalSection(&g_lock);
    wh = g_discord_webhook;
    tok = g_discord_bot_token;
    ch = g_discord_channel_id;
    LeaveCriticalSection(&g_lock);
    if ((bot_only || wh.empty()) && (tok.empty() || ch.empty())) return;

    std::string key_disp = key_tag.empty() ? "-" : key_tag;
    if (!label.empty()) key_disp += " (" + label + ")";

    std::string game_disp = game_state.empty() ? "-" : game_state;
    if (players > 0) game_disp += " (" + std::to_string(players) + " players)";

    std::string dc_disp = "-";
    if (!dc_id.empty()) dc_disp = "<@" + dc_id + "> (`" + (dc_user.empty() ? dc_id : dc_user) + "`)";
    else if (!dc_user.empty()) dc_disp = "`" + dc_user + "`";

    std::string hw_disp = hwid.empty() ? "-" : hwid;
    if (!prev_hwid.empty()) hw_disp += " (prev: " + prev_hwid + ")";
    if (!anchor.empty()) hw_disp += " | anc: " + anchor.substr(0, 12);

    char tbuf[64]{};
    _snprintf_s(tbuf, sizeof(tbuf), _TRUNCATE, "V%d / 0x%X", tier, flags);

    std::string j = "{\"username\":\"solutions C2\",\"embeds\":[{\"title\":\"" + json_escape(title) +
                    "\",\"color\":" + std::to_string(color) + ",\"fields\":["
                    "{\"name\":\"Status / Event\",\"value\":\"`" + json_escape(reason) + "`\",\"inline\":true},"
                    "{\"name\":\"User / PC\",\"value\":\"`" + json_escape(user.empty() ? "?" : user) + "@" +
                    json_escape(pc.empty() ? "?" : pc) + "`\",\"inline\":true},"
                    "{\"name\":\"Discord\",\"value\":\"" + json_escape(dc_disp) + "\",\"inline\":true},"
                    "{\"name\":\"IP\",\"value\":\"`" + json_escape(ip.empty() ? "-" : ip) + "`\",\"inline\":true},"
                    "{\"name\":\"Key (Label)\",\"value\":\"`" + json_escape(key_disp) + "`\",\"inline\":true},"
                    "{\"name\":\"Game State\",\"value\":\"`" + json_escape(game_disp) + "`\",\"inline\":true},"
                    "{\"name\":\"Tier / Flags\",\"value\":\"`" + std::string(tbuf) + "`\",\"inline\":true},"
                    + (!loader_ver.empty() ? ("{\"name\":\"Loader\",\"value\":\"`" + json_escape(loader_ver) + "`\",\"inline\":true},") : "") +
                    "{\"name\":\"HWID / Anchor\",\"value\":\"`" + json_escape(hw_disp) + "`\",\"inline\":false}"
                    "],\"footer\":{\"text\":\"Active Sessions: " + std::to_string(active_cnt) +
                    " / Total: " + std::to_string(total_cnt) + " | Hits: " + std::to_string(hits) + "\"}}]}";
    discord_queue_push(std::move(j), bot_only);
}

static void trigger_discord_alert_async(const std::string& title, int color, const std::string& reason,
                                        const std::string& user, const std::string& pc, const std::string& ip,
                                        const std::string& hwid, const std::string& key_tag, int tier) {
    trigger_discord_session_embed(title, color, reason, user, pc, ip, hwid, key_tag, "", "", 0, 0, tier, 0, 0, 0);
}

static bool load_vault_config(void) {
    wchar_t dir[MAX_PATH] = {};
    GetModuleFileNameW(NULL, dir, _countof(dir));
    wchar_t* sl = wcsrchr(dir, L'\\');
    if (sl) *sl = 0;
    wcsncpy_s(g_srv_dir_w, _countof(g_srv_dir_w), dir, _TRUNCATE);

    wchar_t upd_path[MAX_PATH] = {};
    _snwprintf_s(upd_path, _countof(upd_path), _TRUNCATE, L"%s\\update_sign.dat", dir);
    HANDLE uf = CreateFileW(upd_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (uf != INVALID_HANDLE_VALUE) {
        SltnUpdSignFile sf{};
        DWORD ugot = 0;
        if (ReadFile(uf, &sf, sizeof(sf), &ugot, NULL) && ugot == sizeof(sf) &&
            sf.magic == 0x50555453u && sf.version == 1u &&
            sf.priv_len > 0 && sf.priv_len <= sizeof(g_upd_priv_blob)) {
            memcpy(g_upd_priv_blob, sf.priv_blob, sf.priv_len);
            g_upd_priv_len = sf.priv_len;
            g_upd_sign_ready = true;
        }
        sltn_secure_wipe(&sf, sizeof(sf));
        CloseHandle(uf);
    }

    wchar_t secret_path[MAX_PATH] = {};
    _snwprintf_s(secret_path, _countof(secret_path), _TRUNCATE, L"%s\\admin_secret.dat", dir);
    HANDLE f = CreateFileW(secret_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD got = 0;
    ReadFile(f, &g_admin_secret, sizeof(g_admin_secret), &got, NULL);
    CloseHandle(f);
    if (got < sizeof(SltnAdminSecret)) return false;

    _snwprintf_s(g_vault_path_w, _countof(g_vault_path_w), _TRUNCATE, L"%s\\solute.pak", dir);
    uint32_t ver = 0, slots = 0;
    uint64_t pay_len = 0;
    if (!sltn_inspect_vault(g_vault_path_w, &ver, &slots, &pay_len) || ver != SLTN_VERSION)
        return false;
    return true;
}

static bool sha256_bytes_hex(const uint8_t* data, size_t len, uint8_t out_hash[32], std::string* out_hex) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0))) return false;
    bool ok = false;
    if (NT_SUCCESS(BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0))) {
        if ((!len || NT_SUCCESS(BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0))) &&
            NT_SUCCESS(BCryptFinishHash(hHash, out_hash, 32, 0))) {
            ok = true;
            if (out_hex) {
                static const char kHex[] = "0123456789abcdef";
                out_hex->clear();
                out_hex->reserve(64);
                for (int i = 0; i < 32; ++i) {
                    out_hex->push_back(kHex[(out_hash[i] >> 4) & 0xF]);
                    out_hex->push_back(kHex[out_hash[i] & 0xF]);
                }
            }
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

static std::string ecdsa_sign_hex(const std::string& msg) {
    if (!g_upd_sign_ready || g_upd_priv_len == 0) return {};
    uint8_t digest[32]{};
    if (!sha256_bytes_hex(reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), digest, nullptr))
        return {};
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0)))
        return {};
    std::string sig_hex;
    if (NT_SUCCESS(BCryptImportKeyPair(hAlg, NULL, BCRYPT_ECCPRIVATE_BLOB, &hKey, g_upd_priv_blob, g_upd_priv_len, 0))) {
        uint8_t sig[128]{};
        ULONG cbSig = 0;
        if (NT_SUCCESS(BCryptSignHash(hKey, NULL, digest, 32, sig, sizeof(sig), &cbSig, 0)) && cbSig == 64) {
            static const char kHex[] = "0123456789abcdef";
            sig_hex.reserve(128);
            for (ULONG i = 0; i < cbSig; ++i) {
                sig_hex.push_back(kHex[(sig[i] >> 4) & 0xF]);
                sig_hex.push_back(kHex[sig[i] & 0xF]);
            }
        }
        BCryptDestroyKey(hKey);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return sig_hex;
}

static bool resolve_release_file(const char* name_a, wchar_t out_path[MAX_PATH], const char** out_canon_a) {
    if (!name_a || !*name_a) return false;
    const wchar_t* wname = nullptr;
    const char* cname = nullptr;
    if (_stricmp(name_a, "InternalHost.exe") == 0) { wname = L"InternalHost.exe"; cname = "InternalHost.exe"; }
    else if (_stricmp(name_a, "solute.pak") == 0) { wname = L"solute.pak"; cname = "solute.pak"; }
    else if (_stricmp(name_a, "CoreDrv.sys") == 0) { wname = L"CoreDrv.sys"; cname = "CoreDrv.sys"; }
    else if (_stricmp(name_a, "DwmMap.exe") == 0) { wname = L"DwmMap.exe"; cname = "DwmMap.exe"; }
    else if (_stricmp(name_a, "LnvMSRIO.sys") == 0) { wname = L"LnvMSRIO.sys"; cname = "LnvMSRIO.sys"; }
    if (!wname) return false;

    _snwprintf_s(out_path, MAX_PATH, _TRUNCATE, L"%s\\updates\\%s", g_srv_dir_w, wname);
    DWORD attr = GetFileAttributesW(out_path);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        _snwprintf_s(out_path, MAX_PATH, _TRUNCATE, L"%s\\%s", g_srv_dir_w, wname);
        attr = GetFileAttributesW(out_path);
        if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY))
            return false;
    }
    if (out_canon_a) *out_canon_a = cname;
    return true;
}

static bool read_file_bytes(const wchar_t* path, std::vector<uint8_t>& out) {
    out.clear();
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(f);
        return false;
    }
    out.resize((size_t)sz.QuadPart);
    DWORD tot = 0;
    while (tot < out.size()) {
        DWORD got = 0;
        if (!ReadFile(f, out.data() + tot, (DWORD)(out.size() - tot), &got, NULL) || got == 0) break;
        tot += got;
    }
    CloseHandle(f);
    if (tot != out.size()) { out.clear(); return false; }
    return true;
}

static std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20) out += ' ';
        else out += (char)c;
    }
    return out;
}

static std::string json_get_str(const std::string& body, const char* key) {
    std::string pat = std::string("\"") + key + "\"";
    size_t pos = body.find(pat);
    if (pos == std::string::npos) return {};
    pos = body.find(':', pos + pat.size());
    if (pos == std::string::npos) return {};
    size_t q1 = body.find('"', pos + 1);
    if (q1 == std::string::npos) return {};
    std::string val;
    for (size_t i = q1 + 1; i < body.size(); ++i) {
        if (body[i] == '\\' && i + 1 < body.size()) {
            char n = body[i + 1];
            if (n == 'n') val += '\n';
            else if (n == 'r') val += '\r';
            else if (n == 't') val += '\t';
            else val += n;
            ++i;
        } else if (body[i] == '"') return val;
        else if (val.size() < 1024) val += body[i];
    }
    return {};
}

static size_t json_skip_ws(const std::string& s, size_t i) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
    return i;
}

static size_t json_skip_string(const std::string& s, size_t i) {
    if (i >= s.size() || s[i] != '"') return i;
    ++i;
    while (i < s.size()) {
        if (s[i] == '\\' && i + 1 < s.size()) { i += 2; continue; }
        if (s[i] == '"') return i + 1;
        ++i;
    }
    return s.size();
}

static size_t json_skip_value(const std::string& s, size_t i) {
    i = json_skip_ws(s, i);
    if (i >= s.size()) return i;
    if (s[i] == '"') return json_skip_string(s, i);
    if (s[i] == '{' || s[i] == '[') {
        int depth = 0;
        while (i < s.size()) {
            if (s[i] == '"') { i = json_skip_string(s, i); continue; }
            if (s[i] == '{' || s[i] == '[') ++depth;
            else if (s[i] == '}' || s[i] == ']') { if (--depth == 0) return i + 1; }
            ++i;
        }
        return s.size();
    }
    while (i < s.size() && s[i] != ',' && s[i] != '}' && s[i] != ']' &&
           s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n') ++i;
    return i;
}

static std::string json_unquote(const std::string& raw) {
    if (raw.size() < 2 || raw.front() != '"') return raw;
    std::string out;
    for (size_t i = 1; i + 1 < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 1 < raw.size() - 1) {
            char n = raw[++i];
            if (n == 'n') out += '\n';
            else if (n == 'r') out += '\r';
            else if (n == 't') out += '\t';
            else out += n;
        } else {
            out += raw[i];
        }
    }
    return out;
}

static std::string json_top_value(const std::string& obj, const char* target_key) {
    size_t i = obj.find('{');
    if (i == std::string::npos) return {};
    ++i;
    while (i < obj.size()) {
        i = json_skip_ws(obj, i);
        if (i >= obj.size() || obj[i] == '}') break;
        if (obj[i] == ',') { ++i; continue; }
        if (obj[i] != '"') break;
        size_t ke = json_skip_string(obj, i);
        std::string key = json_unquote(obj.substr(i, ke - i));
        i = json_skip_ws(obj, ke);
        if (i >= obj.size() || obj[i] != ':') break;
        size_t vs = json_skip_ws(obj, i + 1);
        size_t ve = json_skip_value(obj, vs);
        if (key == target_key) return obj.substr(vs, ve - vs);
        i = ve;
    }
    return {};
}

static std::string extract_interaction_option(const std::string& options_arr, const char* opt_name) {
    size_t i = options_arr.find('[');
    if (i == std::string::npos) return {};
    ++i;
    while (i < options_arr.size()) {
        i = json_skip_ws(options_arr, i);
        if (i >= options_arr.size() || options_arr[i] == ']') break;
        if (options_arr[i] == ',') { ++i; continue; }
        if (options_arr[i] != '{') break;
        size_t oe = json_skip_value(options_arr, i);
        std::string elem = options_arr.substr(i, oe - i);
        if (json_unquote(json_top_value(elem, "name")) == opt_name) {
            return json_unquote(json_top_value(elem, "value"));
        }
        i = oe;
    }
    return {};
}

static int64_t json_get_int(const std::string& body, const char* key) {
    std::string pat = std::string("\"") + key + "\"";
    size_t pos = body.find(pat);
    if (pos == std::string::npos) return 0;
    pos = body.find(':', pos + pat.size());
    if (pos == std::string::npos) return 0;
    while (pos + 1 < body.size() && body[pos + 1] == ' ') ++pos;
    return _atoi64(body.c_str() + pos + 1);
}

static bool json_get_bool(const std::string& body, const char* key) {
    std::string pat = std::string("\"") + key + "\"";
    size_t pos = body.find(pat);
    if (pos == std::string::npos) return false;
    pos = body.find(':', pos + pat.size());
    if (pos == std::string::npos) return false;
    while (pos + 1 < body.size() && body[pos + 1] == ' ') ++pos;
    return body.substr(pos + 1, 4) == "true";
}

static std::string extract_cookie(const std::string& raw_hdrs, const char* name) {
    std::string lower = raw_hdrs;
    for (char& c : lower) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    size_t pos = 0;
    while ((pos = lower.find("cookie:", pos)) != std::string::npos) {
        size_t line_end = raw_hdrs.find("\r\n", pos);
        std::string line = (line_end == std::string::npos)
            ? raw_hdrs.substr(pos + 7)
            : raw_hdrs.substr(pos + 7, line_end - (pos + 7));
        std::string pat = std::string(name) + "=";
        size_t cp = line.find(pat);
        if (cp != std::string::npos) {
            size_t vs = cp + pat.size();
            size_t ve = line.find(';', vs);
            std::string val = (ve == std::string::npos) ? line.substr(vs) : line.substr(vs, ve - vs);
            while (!val.empty() && (val.back() == ' ' || val.back() == '\t' || val.back() == '\r' || val.back() == '\n')) val.pop_back();
            return val;
        }
        pos += 7;
    }
    return {};
}

static bool is_authorized(const std::string& raw_hdrs) {
    std::string tok = extract_cookie(raw_hdrs, "sltn_admin");
    if (tok.empty()) return false;
    EnterCriticalSection(&g_lock);
    bool ok = g_admin_tokens.count(tok) > 0;
    LeaveCriticalSection(&g_lock);
    return ok;
}

/* ---- HTML ---- */

static const char* kLoginHtml = R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>solutions - Sign In</title>
<style>
  :root { --bg:#0b0b0e; --card:#131318; --line:#24242d; --red:#be2727; --text:#f1f1f4; --muted:#8e8ea0; }
  * { box-sizing:border-box; font-family:"Segoe UI",system-ui,sans-serif; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; background:var(--bg); color:var(--text); }
  .box { width:380px; background:var(--card); border:1px solid rgba(190,39,39,.4); border-radius:10px; padding:28px; }
  .brand { font-size:24px; font-weight:700; display:inline-block; border-bottom:2px solid var(--red); padding-bottom:4px; margin-bottom:18px; }
  label { display:block; font-size:13px; color:var(--muted); margin-bottom:8px; }
  input { width:100%; padding:11px 12px; border-radius:6px; border:1px solid var(--line); background:#0d0d11; color:var(--text); font-size:14px; outline:none; }
  input:focus { border-color:var(--red); }
  button { width:100%; margin-top:14px; padding:11px; border:none; border-radius:6px; background:var(--red); color:#fff; font-size:14px; font-weight:600; cursor:pointer; }
  button:hover { filter:brightness(1.12); }
  .err { margin-top:12px; font-size:13px; color:#ff6464; min-height:18px; text-align:center; }
</style>
</head>
<body>
<form class="box" onsubmit="return doLogin(event)">
  <div class="brand">solutions</div>
  <label for="pw">Admin Password</label>
  <input id="pw" type="password" placeholder="Enter server password" autofocus required>
  <button type="submit">Sign In</button>
  <div id="err" class="err"></div>
</form>
<script>
async function doLogin(e) {
  e.preventDefault();
  const pw = document.getElementById('pw').value;
  const err = document.getElementById('err');
  err.textContent = '';
  const r = await fetch('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: pw })
  });
  if (r.ok) { location.reload(); }
  else { err.textContent = 'Invalid password'; }
  return false;
}
</script>
</body>
</html>
)HTML";

static const char* kDashboardHtml = R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>solutions - Admin Panel</title>
<style>
  :root { --bg:#0b0b0e; --card:#121216; --line:#23232b; --red:#be2727; --green:#2ecc71; --text:#f1f1f4; --muted:#8e8ea0; --warn:#e67e22; }
  * { box-sizing:border-box; font-family:"Segoe UI",system-ui,sans-serif; }
  body { margin:0; background:var(--bg); color:var(--text); padding:20px 28px; }
  .wrap { max-width:1300px; margin:0 auto; }
  .top { display:flex; align-items:center; justify-content:space-between; border-bottom:1px solid var(--line); padding-bottom:14px; margin-bottom:18px; }
  .brand { font-size:26px; font-weight:700; letter-spacing:.5px; border-bottom:2px solid var(--red); padding-bottom:4px; }
  .stats { display:flex; gap:12px; align-items:center; flex-wrap:wrap; }
  .pill { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:8px 14px; font-size:13px; color:var(--muted); }
  .pill b { color:var(--text); font-size:15px; margin-left:5px; }
  .tabs { display:flex; gap:0; border-bottom:1px solid var(--line); margin-bottom:16px; }
  .tab { padding:10px 20px; cursor:pointer; font-size:14px; font-weight:600; color:var(--muted); border-bottom:2px solid transparent; transition:all .15s; }
  .tab:hover { color:var(--text); }
  .tab.active { color:var(--red); border-color:var(--red); }
  .panel { display:none; }
  .panel.active { display:block; }
  .card { background:var(--card); border:1px solid rgba(190,39,39,.25); border-radius:10px; overflow:hidden; margin-bottom:18px; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th { text-align:left; padding:11px 12px; background:#17171d; color:var(--muted); font-weight:600; border-bottom:1px solid var(--line); }
  td { padding:10px 12px; border-bottom:1px solid var(--line); }
  tr:last-child td { border-bottom:none; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; }
  .badge.ok { background:rgba(46,204,113,.15); color:#6be39c; }
  .badge.warn { background:rgba(230,126,34,.2); color:#f0a04b; }
  .badge.ban { background:rgba(255,60,60,.25); color:#ff5e5e; }
  .badge.dead { background:rgba(140,140,160,.15); color:#8e8ea0; }
  .badge.guard { background:rgba(255,100,100,.2); color:#ff7676; font-size:10px; margin-left:4px; }
  button { background:var(--red); color:#fff; border:none; border-radius:5px; padding:5px 10px; cursor:pointer; font-size:12px; font-weight:600; }
  button.sec { background:#272732; }
  button.grn { background:#1a7a3a; }
  button.kill { background:#8a1a1a; }
  button:hover { filter:brightness(1.15); }
  .empty { padding:30px; text-align:center; color:var(--muted); }
  .toolbar { display:flex; gap:10px; margin-bottom:14px; flex-wrap:wrap; align-items:center; }
  .toolbar input, .toolbar select { padding:8px 10px; border-radius:6px; border:1px solid var(--line); background:#0d0d11; color:var(--text); font-size:13px; outline:none; }
  .toolbar input:focus, .toolbar select:focus { border-color:var(--red); }
  .log-box { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:14px; max-height:400px; overflow-y:auto; font-size:12px; font-family:"Cascadia Code","Consolas",monospace; color:var(--muted); line-height:1.7; }
  .log-line { white-space:pre-wrap; word-break:break-all; }
  code { background:#1a1a22; padding:1px 5px; border-radius:3px; font-size:12px; }
  .key-result { margin-top:12px; padding:14px; background:#0d0d11; border:1px solid var(--green); border-radius:8px; font-family:monospace; font-size:15px; color:var(--green); word-break:break-all; display:none; }
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div class="brand">solutions</div>
    <div class="stats">
      <div class="pill">Active (5m)<b id="c_active">0</b></div>
      <div class="pill">Total<b id="c_total">0</b></div>
      <div class="pill">Revoked<b id="c_revoked">0</b></div>
      <div class="pill">Flagged<b id="c_flagged">0</b></div>
      <button class="sec" onclick="doLogout()">Sign Out</button>
    </div>
  </div>
  <div class="tabs">
    <div class="tab active" onclick="switchTab('sessions')">Sessions</div>
    <div class="tab" onclick="switchTab('keys')">Key Management</div>
    <div class="tab" onclick="switchTab('log')">Activity Log</div>
  </div>

  <!-- Sessions Panel -->
  <div id="p_sessions" class="panel active">
    <div class="toolbar">
      <input id="sess_filter" placeholder="Filter Discord / User / HWID / IP / Key..." oninput="renderRows()" style="width:270px;">
      <button class="sec" onclick="clearDead()">Clear Dead (>5m)</button>
      <button class="sec" onclick="refresh()">Refresh</button>
    </div>
    <div class="card">
      <table>
        <thead>
          <tr>
            <th>User / PC</th>
            <th>Discord</th>
            <th>IP</th>
            <th>Key</th>
            <th>Plan</th>
            <th>Loader</th>
            <th>HWID</th>
            <th>Status</th>
            <th>Game</th>
            <th>Guard</th>
            <th>Last Seen</th>
            <th>Hits</th>
            <th>Control</th>
          </tr>
        </thead>
        <tbody id="rows"><tr><td colspan="13" class="empty">Waiting for check-ins...</td></tr></tbody>
      </table>
    </div>
  </div>

  <!-- Key Management Panel -->
  <div id="p_keys" class="panel">
    <div class="card" style="padding:20px;">
      <h3 style="margin:0 0 14px 0;font-size:16px;">Generate New Key</h3>
      <div class="toolbar">
        <select id="key_plan">
          <option value="1h">1 Hour</option>
          <option value="1d">1 Day</option>
          <option value="7d" selected>7 Days</option>
          <option value="30d">30 Days</option>
          <option value="90d">90 Days</option>
          <option value="365d">1 Year</option>
          <option value="lifetime">Lifetime</option>
        </select>
        <input id="key_label" placeholder="Label (optional)" style="width:160px;">
        <input id="key_hwid" placeholder="Bind HWID (64 hex, optional)" style="width:280px;">
        <button class="grn" onclick="genKey()">Generate Key</button>
      </div>
      <div id="key_result" class="key-result"></div>
      <div id="key_err" style="color:#ff6464;font-size:13px;margin-top:8px;min-height:18px;"></div>
    </div>
    <div class="card" style="padding:20px;">
      <h3 style="margin:0 0 12px 0;font-size:16px;">Loader Announcement (MOTD)</h3>
      <div class="toolbar">
        <input id="motd_input" placeholder="Announcement shown in loader..." style="width:380px;">
        <button class="sec" onclick="saveMotd()">Update Notice</button>
      </div>
    </div>
    <div class="card" style="padding:20px;">
      <h3 style="margin:0 0 12px 0;font-size:16px;">Discord Bot / Webhook Tamper Alerts</h3>
      <div class="toolbar" style="gap:8px;margin-bottom:8px;">
        <input id="dc_webhook" placeholder="Discord Webhook URL (https://discord.com/api/webhooks/...)" style="width:360px;">
      </div>
      <div class="toolbar" style="gap:8px;">
        <input id="dc_bot_token" type="password" placeholder="Discord Bot Token (optional, kept on Server.exe)" style="width:280px;">
        <input id="dc_channel_id" placeholder="Channel ID (e.g. 123456789012345678)" style="width:220px;">
        <button class="grn" onclick="saveDiscord()">Save Discord</button>
        <button class="sec" onclick="testDiscord()">Send Test Alert</button>
      </div>
      <div id="dc_msg" style="color:#9a9aa6;font-size:12px;margin-top:8px;min-height:16px;"></div>
      <div id="dc_inv_wrap" style="margin-top:8px;display:none;">
        <a id="dc_inv_link" href="#" target="_blank" style="display:inline-block;padding:6px 12px;background:#5865F2;color:#fff;border-radius:6px;text-decoration:none;font-size:12px;font-weight:600;">Add Bot to Discord Server</a>
      </div>
    </div>
    <h3 style="margin:18px 0 10px 0;font-size:15px;color:var(--muted);">Revoked Keys</h3>
    <div class="card">
      <table>
        <thead><tr><th>Key Tag</th><th>Action</th></tr></thead>
        <tbody id="revoked_keys"><tr><td colspan="2" class="empty">No revoked keys</td></tr></tbody>
      </table>
    </div>
  </div>

  <!-- Activity Log Panel -->
  <div id="p_log" class="panel">
    <div class="toolbar">
      <button class="sec" onclick="refreshLog()">Refresh Log</button>
    </div>
    <div id="log_box" class="log-box">Loading...</div>
  </div>
</div>

<script>
function esc(s) { return String(s||"").replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function fmtAgo(sec) {
  if (sec < 5) return "just now";
  if (sec < 60) return sec + "s ago";
  if (sec < 3600) return Math.floor(sec/60) + "m ago";
  return Math.floor(sec/3600) + "h ago";
}
function guardBadge(flags, tier) {
  if (!flags && !tier) return '';
  const names = [];
  if (flags & 1) names.push('DBG');
  if (flags & 2) names.push('CRC');
  if (flags & 4) names.push('MOD');
  if (flags & 8) names.push('TIME');
  if (flags & 16) names.push('SRVKILL');
  if (flags & 32) names.push('HWBP');
  const tierNames = ['CLEAN','V1 WARN','V2 DEGRADED','V3 KILLED'];
  let t = tierNames[tier] || '?';
  let cls = tier >= 3 ? 'ban' : tier >= 2 ? 'warn' : tier >= 1 ? 'warn' : 'ok';
  return `<span class="badge ${cls}" title="flags: ${names.join(',')||'none'}">${t}</span>`;
}

function switchTab(name) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.getElementById('p_'+name).classList.add('active');
  document.querySelector(`.tab[onclick*="${name}"]`).classList.add('active');
  if (name === 'log') refreshLog();
  if (name === 'keys') { refreshRevokedKeys(); refreshDiscord(); }
}

async function refreshDiscord() {
  try {
    const r = await fetch('/api/discord');
    const d = await r.json();
    const el = document.getElementById('dc_msg');
    if (d.configured) {
      el.style.color = '#6de897';
      el.textContent = 'Configured: ' + d.summary;
    } else {
      el.style.color = '#9a9aa6';
      el.textContent = 'Not configured yet. Set a Bot Token + Channel ID or Webhook URL.';
    }
    const iw = document.getElementById('dc_inv_wrap'), il = document.getElementById('dc_inv_link');
    if (d.invite_url) { il.href = d.invite_url; iw.style.display = 'block'; }
    else { iw.style.display = 'none'; }
  } catch (e) {}
}

async function saveDiscord() {
  const webhook = document.getElementById('dc_webhook').value.trim();
  const bot_token = document.getElementById('dc_bot_token').value.trim();
  const channel_id = document.getElementById('dc_channel_id').value.trim();
  const r = await api('/api/discord', { webhook, bot_token, channel_id });
  const d = await r.json();
  const el = document.getElementById('dc_msg');
  el.style.color = d.ok ? '#6de897' : '#ff6464';
  el.textContent = d.ok ? ('Saved: ' + (d.summary || 'ok')) : (d.error || 'Save failed');
  const iw = document.getElementById('dc_inv_wrap'), il = document.getElementById('dc_inv_link');
  if (d.invite_url) { il.href = d.invite_url; iw.style.display = 'block'; }
}

async function testDiscord() {
  const el = document.getElementById('dc_msg');
  el.style.color = '#ffaa44';
  el.textContent = 'Sending test alert to Discord...';
  const r = await api('/api/discord_test', {});
  const d = await r.json();
  el.style.color = d.ok ? '#6de897' : '#ff6464';
  el.textContent = d.ok ? 'Test alert delivered cleanly to Discord.' : ('Test alert failed (HTTP ' + (d.status || 0) + '). Check Bot permissions / Channel ID / Webhook URL.');
}

async function doLogout() {
  await fetch('/api/logout', { method:'POST' });
  location.reload();
}

async function api(path, body) {
  return fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
}

async function toggleRevoke(hwid, revoke) {
  await api(revoke ? '/api/revoke' : '/api/unrevoke', { hwid });
  refresh();
}
async function revokeKey(tag) {
  await api('/api/revoke_key', { key_tag: tag });
  refresh(); refreshRevokedKeys();
}
async function unrevokeKey(tag) {
  await api('/api/unrevoke_key', { key_tag: tag });
  refreshRevokedKeys();
}
async function killHwid(hwid) {
  if (!confirm('Send KILL to '+hwid+'? This will corrupt their internal DLL.')) return;
  await api('/api/kill', { hwid });
  refresh();
}
async function kickSession(sid) {
  await api('/api/kick', { id: sid });
  refresh();
}
async function clearDead() {
  await api('/api/clear_dead', {});
  refresh();
}

async function genKey() {
  const plan = document.getElementById('key_plan').value;
  const label = document.getElementById('key_label').value;
  const hwid = document.getElementById('key_hwid').value;
  const res = document.getElementById('key_result');
  const err = document.getElementById('key_err');
  res.style.display = 'none';
  err.textContent = '';
  const r = await api('/api/genkey', { plan, label, hwid });
  const d = await r.json();
  if (d.key) {
    res.textContent = d.key;
    res.style.display = 'block';
  } else {
    err.textContent = d.error || 'Key generation failed';
  }
}
async function saveMotd() {
  const motd = document.getElementById('motd_input').value;
  await api('/api/motd', { motd });
}

async function refreshRevokedKeys() {
  try {
    const r = await fetch('/api/revoked_keys');
    if (r.status === 401) { location.reload(); return; }
    const d = await r.json();
    const tb = document.getElementById('revoked_keys');
    if (!d.keys || !d.keys.length) {
      tb.innerHTML = '<tr><td colspan="2" class="empty">No revoked keys</td></tr>';
      return;
    }
    tb.innerHTML = d.keys.map(k =>
      `<tr><td><code>${esc(k)}</code></td><td><button class="sec" onclick="unrevokeKey('${esc(k)}')">Unrevoke</button></td></tr>`
    ).join('');
  } catch(e) {}
}

async function refreshLog() {
  try {
    const r = await fetch('/api/log');
    if (r.status === 401) { location.reload(); return; }
    const d = await r.json();
    const box = document.getElementById('log_box');
    if (!d.entries || !d.entries.length) {
      box.innerHTML = '<div class="log-line" style="color:var(--muted);">No events yet.</div>';
      return;
    }
    box.innerHTML = d.entries.map(e => {
      const dt = new Date(e.ts * 1000);
      const ts = dt.toLocaleTimeString();
      return `<div class="log-line"><span style="color:var(--red)">[${ts}]</span> ${esc(e.text)}</div>`;
    }).join('');
    box.scrollTop = box.scrollHeight;
  } catch(e) {}
}

let lastSessions = [];
let lastNow = 0;

function renderRows() {
  const q = (document.getElementById('sess_filter')?.value || '').trim().toLowerCase();
  const list = q ? lastSessions.filter(s =>
    [s.user, s.pc, s.dc_user, s.dc_id, s.ip, s.key_tag, s.label, s.hwid, s.anchor, s.hw_fp]
      .some(v => String(v || '').toLowerCase().includes(q))
  ) : lastSessions;
  const now = lastNow || Math.floor(Date.now()/1000);
  const tb = document.getElementById('rows');
  if (!list.length) {
    tb.innerHTML = '<tr><td colspan="13" class="empty">No matching sessions...</td></tr>';
    return;
  }
  tb.innerHTML = list.map(s => {
    const ago = Math.max(0, now - s.last_seen);
    const alive = ago <= 300;
    const cls = s.revoked ? 'badge ban' : s.kill_ordered ? 'badge ban' : alive ? (s.status==='Loaded'||s.status==='Internal Active' ? 'badge ok' : 'badge warn') : 'badge dead';
    const statusText = s.revoked ? 'Revoked' : s.kill_ordered ? 'KILL SENT' : s.status || 'Unknown';
    let btns = '';
    if (s.hwid) {
      btns += s.revoked
        ? `<button class="sec" onclick="toggleRevoke('${esc(s.hwid)}',false)" title="Unban HWID">Unban</button> `
        : `<button onclick="toggleRevoke('${esc(s.hwid)}',true)" title="Revoke HWID + Anchor">Ban</button> `;
      if (!s.kill_ordered && !s.revoked)
        btns += `<button class="kill" onclick="killHwid('${esc(s.hwid)}')" title="Server kill">Kill</button> `;
    }
    if (s.key_tag)
      btns += `<button class="sec" onclick="revokeKey('${esc(s.key_tag)}')" title="Revoke key">Rev Key</button> `;
    btns += `<button class="sec" onclick="kickSession('${esc(s.id)}')" title="Remove session">Kick</button>`;
    const gtxt = s.game_state
      ? (s.game_state === 'In Match' ? `In Match (${s.players||0})` : s.game_state)
      : '-';
    const gcls = s.game_state === 'In Match' ? 'badge ok' : 'badge warn';
    const dcCell = s.dc_id
      ? `<b>@${esc(s.dc_user||'-')}</b><br><code style="font-size:10px">${esc(s.dc_id)}</code>`
      : (s.dc_user ? `<b>@${esc(s.dc_user)}</b>` : '<span style="color:var(--muted)">-</span>');
    const spoofBadge = (s.spoof_count > 0) ? `<br><span class="badge ban" title="${esc(s.spoof_reason||'Spoof')}">SPOOF x${s.spoof_count}</span>` : '';
    return `<tr>
      <td><b>${esc(s.user)}</b> @ ${esc(s.pc)}${spoofBadge}</td>
      <td>${dcCell}</td>
      <td>${esc(s.ip)}</td>
      <td><code>${esc(s.key_tag||'-')}</code></td>
      <td>${esc(s.label||'-')}</td>
      <td><code style="font-size:11px">${esc(s.loader_ver||'-')}</code></td>
      <td><code style="font-size:11px">${esc(s.hwid||'-')}</code></td>
      <td><span class="${cls}">${esc(statusText)}</span></td>
      <td>${s.game_state ? `<span class="${gcls}">${esc(gtxt)}</span>` : '-'}</td>
      <td>${guardBadge(s.guard_flags||0, s.guard_tier||0)}</td>
      <td>${fmtAgo(ago)}</td>
      <td>${s.hits}</td>
      <td style="white-space:nowrap">${btns}</td>
    </tr>`;
  }).join('');
}

async function refresh() {
  try {
    const r = await fetch('/api/sessions');
    if (r.status === 401) { location.reload(); return; }
    const data = await r.json();
    const now = data.now || Math.floor(Date.now()/1000);
    const list = data.sessions || [];
    let active = 0, revoked = 0, flagged = 0;
    list.forEach(s => {
      if ((now - s.last_seen) <= 300 && !s.revoked) active++;
      if (s.revoked) revoked++;
      if (s.guard_tier > 0 || s.spoof_count > 0) flagged++;
    });
    document.getElementById('c_active').textContent = active;
    document.getElementById('c_total').textContent = list.length;
    document.getElementById('c_revoked').textContent = revoked;
    document.getElementById('c_flagged').textContent = flagged;
    lastNow = now;
    lastSessions = list;
    renderRows();
  } catch (e) {}
}
refresh();
setInterval(refresh, 3000);

</script>
</body>
</html>
)HTML";

/* ---- HTTP ---- */

static void send_all(SOCKET s, const char* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int chunk = (int)((len - sent) > 65536 ? 65536 : (len - sent));
        int n = send(s, data + sent, chunk, 0);
        if (n <= 0) break;
        sent += (size_t)n;
    }
}

static void send_http(SOCKET s, int code, const char* ctype, const std::string& body,
                      const std::string& extra_hdr = std::string()) {
    char hdr[1024];
    const char* reason = (code == 200) ? "OK"
                       : (code == 400) ? "Bad Request"
                       : (code == 401) ? "Unauthorized"
                       : "Not Found";
    int n = _snprintf_s(hdr, sizeof(hdr), _TRUNCATE,
                        "HTTP/1.1 %d %s\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Length: %zu\r\n"
                        "Cache-Control: no-store\r\n"
                        "%s"
                        "Connection: close\r\n\r\n",
                        code, reason, ctype, body.size(), extra_hdr.c_str());
    if (n > 0) send_all(s, hdr, (size_t)n);
    if (!body.empty()) send_all(s, body.data(), body.size());
}

static void send_bytes_http(SOCKET s, const char* ctype, const std::vector<uint8_t>& bytes) {
    char hdr[512];
    int n = _snprintf_s(hdr, sizeof(hdr), _TRUNCATE,
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Length: %zu\r\n"
                        "Cache-Control: no-store\r\n"
                        "Connection: close\r\n\r\n",
                        ctype, bytes.size());
    if (n > 0) send_all(s, hdr, (size_t)n);
    if (!bytes.empty()) send_all(s, reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

static std::string handle_version_manifest(void) {
    static const char* const kNames[] = {
        "InternalHost.exe", "solute.pak", "CoreDrv.sys", "DwmMap.exe", "LnvMSRIO.sys"
    };
    std::string canonical = "v1";
    std::string files_json = "[";
    bool first = true;
    for (const char* name : kNames) {
        wchar_t path[MAX_PATH]{};
        const char* cname = nullptr;
        std::vector<uint8_t> bytes;
        if (!resolve_release_file(name, path, &cname) || !read_file_bytes(path, bytes)) continue;
        uint8_t digest[32]{};
        std::string sha_hex;
        if (!sha256_bytes_hex(bytes.data(), bytes.size(), digest, &sha_hex)) continue;
        canonical += "|" + std::string(cname) + ":" + sha_hex + ":" + std::to_string(bytes.size());
        if (!first) files_json += ",";
        first = false;
        files_json += "{\"name\":\"" + std::string(cname) + "\",\"sha256\":\"" + sha_hex +
                      "\",\"size\":" + std::to_string(bytes.size()) + "}";
    }
    files_json += "]";
    const std::string sig = ecdsa_sign_hex(canonical);
    return "{\"v\":1,\"canonical\":\"" + json_escape(canonical) + "\",\"sig\":\"" + sig +
           "\",\"files\":" + files_json + "}";
}

/* ---- API handlers ---- */

static std::string handle_checkin(const std::string& body, const std::string& peer_ip) {
    const std::string user    = json_get_str(body, "user");
    const std::string pc      = json_get_str(body, "pc");
    const std::string hwid    = json_get_str(body, "hwid");
    const std::string anchor  = json_get_str(body, "anchor");
    const std::string hw_fp   = json_get_str(body, "hw_fp");
    const std::string prev_hw = json_get_str(body, "prev_hwid");
    const std::string disk_id = json_get_str(body, "disk_id");
    const std::string dc_id   = json_get_str(body, "dc_id");
    const std::string dc_user = json_get_str(body, "dc_user");
    uint32_t spoof_fl = (uint32_t)json_get_int(body, "spoof");
    std::string sp_rsn  = json_get_str(body, "spoof_reason");
    const std::string pub_ip  = json_get_str(body, "pub_ip");
    const std::string ldr_ver = json_get_str(body, "loader_ver");
    const std::string label   = json_get_str(body, "label");
    const std::string key_tag = json_get_str(body, "key_tag");
    const std::string status  = json_get_str(body, "status");
    const std::string nonce   = json_get_str(body, "nonce");
    const bool client_notified = json_get_bool(body, "client_notified");
    const std::string eff_ip = (!pub_ip.empty() && pub_ip != "-") ? pub_ip : peer_ip;
    const int64_t now = (int64_t)time(NULL);
    const std::string sid = (!hwid.empty() ? hwid : eff_ip) + "|" + key_tag;
    bool allowed = true;
    bool unban_clear = false;
    std::string deny_msg = "Key, PC or Discord revoked";

    EnterCriticalSection(&g_lock);
    bool state_dirty = false;
    auto is_trusted_locked = [&](const std::string& hw, const std::string& anc, const std::string& fp,
                                 const std::string& dcid, const std::string& dcuser, const std::string& kt,
                                 const std::string& ip) -> bool {
        if (!hw.empty() && g_trusted_hwids.count(hw)) return true;
        if (!anc.empty() && g_trusted_anchors.count(anc)) return true;
        if (!fp.empty() && g_trusted_fps.count(fp)) return true;
        if (!dcid.empty() && g_trusted_dc.count(dcid)) return true;
        if (!dcuser.empty() && g_trusted_dc.count(dcuser)) return true;
        if (!kt.empty() && g_trusted_keys.count(kt)) return true;
        if (!ip.empty() && g_trusted_ips.count(ip)) return true;
        return false;
    };
    const bool pre_trusted = is_trusted_locked(hwid, anchor, hw_fp, dc_id, dc_user, key_tag, eff_ip);
    int strike_tier = 0;
    if (!pre_trusted) {
        if (status == "Tamper V1") strike_tier = 1;
        else if (status == "Tamper V2") strike_tier = 2;
        else if ((status == "Tamper V3" || status == "Tamper Detected") && !hwid.empty()) {
            strike_tier = 3;
            if (g_revoked_hwids.insert(hwid).second) state_dirty = true;
            if (!anchor.empty() && g_revoked_anchors.insert(anchor).second) state_dirty = true;
            if (!hw_fp.empty() && g_revoked_fps.insert(hw_fp).second) state_dirty = true;
        }
    }
    /* Cross-session server-side spoof link across Anchor / Hardware-FP / Discord even if client wiped AppData */
    std::string srv_linked_prev, srv_linked_dc_id, srv_linked_dc_user;
    if (!pre_trusted && !hwid.empty() && !g_unbanned_hwids.count(hwid)) {
        for (const auto& ps : g_sessions) {
            if (ps.hwid.empty() || ps.hwid == hwid) continue;
            const bool same_anc = (!anchor.empty() && ps.anchor == anchor);
            const bool same_fp  = (!hw_fp.empty() && ps.hw_fp == hw_fp);
            const bool same_dc  = (!dc_id.empty() && ps.dc_id == dc_id);
            if ((same_anc || same_fp || same_dc) && !g_unbanned_hwids.count(ps.hwid)) {
                srv_linked_prev = ps.hwid;
                if (dc_id.empty() && !ps.dc_id.empty()) { srv_linked_dc_id = ps.dc_id; srv_linked_dc_user = ps.dc_user; }
                if (spoof_fl == 0) {
                    spoof_fl |= 16u;
                    if (sp_rsn.empty()) sp_rsn = same_fp ? "HWID Swap on Same Silicon/Monitor FP" : (same_anc ? "HWID Swap on Same Anchor" : "HWID Swap on Same Discord Account");
                }
                break;
            }
        }
    }
    const std::string eff_prev_hw = !prev_hw.empty() ? prev_hw : srv_linked_prev;
    const std::string eff_in_dc_id = !dc_id.empty() ? dc_id : srv_linked_dc_id;
    const std::string eff_in_dc_user = !dc_user.empty() ? dc_user : srv_linked_dc_user;
    const bool is_trusted = pre_trusted || is_trusted_locked(eff_prev_hw, anchor, hw_fp, eff_in_dc_id, eff_in_dc_user, key_tag, eff_ip);
    if (is_trusted) {
        strike_tier = 0;
        spoof_fl = 0;
        sp_rsn.clear();
    } else {
        if (spoof_fl != 0 || (!eff_prev_hw.empty() && g_revoked_hwids.count(eff_prev_hw))) {
            strike_tier = 3;
            if (!hwid.empty() && g_revoked_hwids.insert(hwid).second) state_dirty = true;
            if (!eff_prev_hw.empty() && g_revoked_hwids.insert(eff_prev_hw).second) state_dirty = true;
            if (!anchor.empty() && g_revoked_anchors.insert(anchor).second) state_dirty = true;
            if (!hw_fp.empty() && g_revoked_fps.insert(hw_fp).second) state_dirty = true;
            if (!eff_in_dc_id.empty() && g_revoked_dc.insert(eff_in_dc_id).second) state_dirty = true;
        }
        if ((!hwid.empty() && g_revoked_hwids.count(hwid)) ||
            (!eff_prev_hw.empty() && g_revoked_hwids.count(eff_prev_hw)) ||
            (!anchor.empty() && g_revoked_anchors.count(anchor)) ||
            (!hw_fp.empty() && g_revoked_fps.count(hw_fp)) ||
            (!eff_in_dc_id.empty() && g_revoked_dc.count(eff_in_dc_id)) ||
            (!eff_ip.empty() && g_revoked_ips.count(eff_ip)) ||
            (!key_tag.empty() && g_revoked_keys.count(key_tag))) {
            allowed = false;
            if (!hwid.empty() && g_revoked_hwids.insert(hwid).second) state_dirty = true;
            if (!anchor.empty() && g_revoked_anchors.insert(anchor).second) state_dirty = true;
            if (!hw_fp.empty() && g_revoked_fps.insert(hw_fp).second) state_dirty = true;
        }
    }
    if (allowed && g_lockdown && !is_trusted) {
        allowed = false;
        deny_msg = "Global server lockdown active";
    }
    if (allowed && !is_trusted) {
        if (!hwid.empty() && g_unbanned_hwids.erase(hwid) > 0) {
            unban_clear = true;
        } else if (status == "Check Lock" && !hwid.empty()) {
            /* Client reports a local V3 lock without an admin unban: sync ban server-side */
            if (g_revoked_hwids.insert(hwid).second) state_dirty = true;
            if (!anchor.empty() && g_revoked_anchors.insert(anchor).second) state_dirty = true;
            if (!hw_fp.empty() && g_revoked_fps.insert(hw_fp).second) state_dirty = true;
            allowed = false;
            strike_tier = 3;
        }
    }
    if (state_dirty) save_revoked_state_locked();
    SessionInfo* found = nullptr;
    for (auto& sess : g_sessions) {
        if (sess.id == sid || (!hwid.empty() && sess.hwid == hwid && (sess.key_tag.empty() || key_tag.empty()))) {
            found = &sess;
            break;
        }
    }
    if (!found) {
        g_sessions.push_back({});
        found = &g_sessions.back();
        found->first_seen = now;
    }
    found->id = sid;
    found->ip = eff_ip;
    if (!user.empty()) found->user = user;
    if (!pc.empty()) found->pc = pc;
    if (!hwid.empty()) {
        found->hwid = hwid;
        if (found->hwid_history.find(hwid) == std::string::npos) {
            if (!found->hwid_history.empty()) found->hwid_history += ", ";
            found->hwid_history += hwid;
        }
    }
    if (!anchor.empty()) found->anchor = anchor;
    if (!hw_fp.empty()) found->hw_fp = hw_fp;
    if (!eff_prev_hw.empty()) found->prev_hwid = eff_prev_hw;
    if (!disk_id.empty()) found->disk_id = disk_id;
    if (!eff_in_dc_id.empty()) {
        found->dc_id = eff_in_dc_id;
        std::string dtag = eff_in_dc_user.empty() ? eff_in_dc_id : (eff_in_dc_user + " (<@" + eff_in_dc_id + ">)");
        if (found->dc_history.find(eff_in_dc_id) == std::string::npos) {
            if (!found->dc_history.empty()) found->dc_history += ", ";
            found->dc_history += dtag;
        }
    }
    if (!eff_in_dc_user.empty()) found->dc_user = eff_in_dc_user;
    if (spoof_fl != 0) {
        found->spoof_count += 1;
        found->spoof_reason = sp_rsn.empty() ? "HWID Spoofer Detected" : sp_rsn;
    }
    if (!label.empty()) found->label = label;
    if (!key_tag.empty()) found->key_tag = key_tag;
    if (!status.empty()) found->status = status;
    if (!ldr_ver.empty()) found->loader_ver = ldr_ver;
    if (unban_clear) {
        found->guard_tier = 0;
        found->guard_flags = 0;
    } else {
        if (strike_tier > found->guard_tier) found->guard_tier = strike_tier;
        if (strike_tier >= 1) found->guard_flags |= 4u;
    }
    found->last_seen = now;
    found->hits += 1;
    found->revoked = !allowed;
    std::string motd_copy = g_motd;
    std::string eff_user = found->user, eff_pc = found->pc, eff_label = found->label, eff_key = found->key_tag, eff_ver = found->loader_ver;
    std::string eff_dc_id = found->dc_id, eff_dc_user = found->dc_user, eff_anc = found->anchor, eff_prev = found->prev_hwid;
    uint32_t eff_hits = found->hits, eff_flags = found->guard_flags;
    int eff_tier = found->guard_tier;
    size_t total_cnt = g_sessions.size(), active_cnt = 0;
    for (const auto& s : g_sessions) {
        if ((now - s.last_seen) <= 30 && !s.revoked && !s.kill_ordered) ++active_cnt;
    }
    LeaveCriticalSection(&g_lock);

    char event_tag[64]{};
    if (is_trusted && (status.rfind("Tamper", 0) == 0 || status.find("Blocked") != std::string::npos))
        _snprintf_s(event_tag, sizeof(event_tag), _TRUNCATE, "Trusted (%s)", status.c_str());
    else if (spoof_fl != 0) _snprintf_s(event_tag, sizeof(event_tag), _TRUNCATE, "SPOOF CAUGHT (%s)", sp_rsn.empty() ? "Spoofer" : sp_rsn.c_str());
    else if (!allowed) _snprintf_s(event_tag, sizeof(event_tag), _TRUNCATE, "REVOKED");
    else if (strike_tier > 0) _snprintf_s(event_tag, sizeof(event_tag), _TRUNCATE, "PUNISHMENT V%d", strike_tier);
    else if (unban_clear) _snprintf_s(event_tag, sizeof(event_tag), _TRUNCATE, "unban-sync");
    else _snprintf_s(event_tag, sizeof(event_tag), _TRUNCATE, "%s", status.empty() ? "ping" : status.c_str());

    log_event("checkin %s@%s dc=%s key=%s hwid=%.16s %s",
              eff_user.empty() ? "?" : eff_user.c_str(),
              eff_pc.empty() ? "?" : eff_pc.c_str(),
              eff_dc_user.empty() ? (eff_dc_id.empty() ? "-" : eff_dc_id.c_str()) : eff_dc_user.c_str(),
              eff_key.empty() ? "-" : eff_key.c_str(),
              hwid.empty() ? "-" : hwid.c_str(),
              event_tag);

    if (!(is_trusted && (status.rfind("Tamper", 0) == 0 || status.find("Blocked") != std::string::npos || status.rfind("Check", 0) == 0))) {
        const bool is_alert = !is_trusted && (spoof_fl != 0 || strike_tier > 0 || status.find("Blocked") != std::string::npos || !allowed);
        int col = 5793266;
        if (is_trusted) col = 5763719;
        else if (spoof_fl != 0 || strike_tier >= 3 || !allowed || status.find("Blocked") != std::string::npos) col = 15158332;
        else if (strike_tier == 2 || status.find("Invalid") != std::string::npos || status.find("Failed") != std::string::npos) col = 15105570;
        else if (strike_tier == 1) col = 16753920;
        else if (status == "Key Verified" || status == "Loaded" || unban_clear) col = 5763719;
        const std::string title = is_alert
            ? ("Loader Security / Tamper Alert - " + std::string(event_tag))
            : ("Loader Check-In - " + std::string(event_tag));
        trigger_discord_session_embed(title, col, event_tag, eff_user, eff_pc, eff_ip, hwid,
                                      eff_key, eff_label, "", 0, eff_hits, eff_tier, eff_flags,
                                      active_cnt, total_cnt, eff_ver, client_notified,
                                      eff_dc_id, eff_dc_user, eff_anc, eff_prev);
    }

    const std::string allow_str = allowed ? "1" : "0";
    const std::string unban_str = (allowed && unban_clear) ? "1" : "0";
    const std::string sig_msg = "checkin|" + allow_str + "|" + unban_str + "|" + nonce + "|" + motd_copy;
    const std::string sig = ecdsa_sign_hex(sig_msg);
    std::string extra = (!nonce.empty() ? (",\"nonce\":\"" + json_escape(nonce) + "\"") : "") +
                        (!sig.empty() ? (",\"sig\":\"" + sig + "\"") : "");
    if (allowed) {
        if (unban_clear)
            return "{\"allow\":true,\"unban_clear\":true,\"motd\":\"" + json_escape(motd_copy) + "\"" + extra + "}";
        return "{\"allow\":true,\"motd\":\"" + json_escape(motd_copy) + "\"" + extra + "}";
    }
    return "{\"allow\":false,\"reason\":\"" + json_escape(deny_msg) + "\",\"motd\":\"" + json_escape(motd_copy) + "\"" + extra + "}";
}

static std::string handle_heartbeat(const std::string& body, const std::string& peer_ip) {
    const std::string user  = json_get_str(body, "user");
    const std::string pc    = json_get_str(body, "pc");
    const std::string hwid  = json_get_str(body, "hwid");
    const std::string anchor_in = json_get_str(body, "anchor");
    const std::string fp_in     = json_get_str(body, "hw_fp");
    const std::string dc_in     = json_get_str(body, "dc_id");
    const std::string key_in    = json_get_str(body, "key_tag");
    const std::string status = json_get_str(body, "status");
    const std::string game_state = json_get_str(body, "game_state");
    const int players = (int)json_get_int(body, "players");
    const uint32_t guard_flags = (uint32_t)json_get_int(body, "guard_flags");
    const int guard_tier = (int)json_get_int(body, "tier");
    const int64_t now = (int64_t)time(NULL);

    bool should_kill = false;

    EnterCriticalSection(&g_lock);
    bool is_trusted = false;
    bool new_ban = false;
    std::string eff_anc = anchor_in, eff_fp = fp_in, eff_dc = dc_in, eff_key = key_in, eff_ip = peer_ip;
    bool sess_revoked = false;
    if (!hwid.empty() && g_trusted_hwids.count(hwid)) is_trusted = true;
    if (!peer_ip.empty() && g_trusted_ips.count(peer_ip)) is_trusted = true;
    if (!anchor_in.empty() && g_trusted_anchors.count(anchor_in)) is_trusted = true;
    if (!fp_in.empty() && g_trusted_fps.count(fp_in)) is_trusted = true;
    if (!dc_in.empty() && g_trusted_dc.count(dc_in)) is_trusted = true;
    if (!key_in.empty() && g_trusted_keys.count(key_in)) is_trusted = true;
    for (const auto& sess : g_sessions) {
        if ((!hwid.empty() && sess.hwid == hwid) || (!anchor_in.empty() && sess.anchor == anchor_in)) {
            if (eff_anc.empty()) eff_anc = sess.anchor;
            if (eff_fp.empty()) eff_fp = sess.hw_fp;
            if (eff_dc.empty()) eff_dc = sess.dc_id;
            if (eff_key.empty()) eff_key = sess.key_tag;
            if (!sess.ip.empty()) eff_ip = sess.ip;
            sess_revoked = sess.revoked || sess.kill_ordered;
            if ((!sess.anchor.empty() && g_trusted_anchors.count(sess.anchor)) ||
                (!sess.hw_fp.empty() && g_trusted_fps.count(sess.hw_fp)) ||
                (!sess.dc_id.empty() && g_trusted_dc.count(sess.dc_id)) ||
                (!sess.dc_user.empty() && g_trusted_dc.count(sess.dc_user)) ||
                (!sess.key_tag.empty() && g_trusted_keys.count(sess.key_tag)) ||
                (!sess.ip.empty() && g_trusted_ips.count(sess.ip))) {
                is_trusted = true;
            }
            break;
        }
    }
    if (!is_trusted) {
        if (guard_tier >= 3 && !hwid.empty()) {
            new_ban = g_revoked_hwids.insert(hwid).second;
            if (new_ban) save_revoked_state_locked();
        }
        if (g_lockdown || sess_revoked ||
            (!hwid.empty() && (g_kill_hwids.count(hwid) || g_revoked_hwids.count(hwid))) ||
            (!eff_anc.empty() && g_revoked_anchors.count(eff_anc)) ||
            (!eff_fp.empty() && g_revoked_fps.count(eff_fp)) ||
            (!eff_dc.empty() && g_revoked_dc.count(eff_dc)) ||
            (!eff_ip.empty() && g_revoked_ips.count(eff_ip)) ||
            (!eff_key.empty() && g_revoked_keys.count(eff_key)))
            should_kill = true;
    }

    /* update matching session */
    std::string matched_key_tag, matched_label, eff_status = status, eff_game = game_state;
    int eff_players = players;
    uint32_t eff_hits = 1;
    bool notify_tamper = false;
    bool notify_state = false;
    size_t total_cnt = 0, active_cnt = 0;
    for (auto& sess : g_sessions) {
        if (!hwid.empty() && sess.hwid == hwid) {
            const std::string prev_status = sess.status;
            const std::string prev_game = sess.game_state;
            const int prev_tier = sess.guard_tier;
            const uint32_t prev_flags = sess.guard_flags;
            const bool prev_kill = sess.kill_ordered;
            if (guard_tier > prev_tier || (guard_flags && guard_flags != prev_flags)) {
                notify_tamper = true;
            }
            matched_key_tag = sess.key_tag;
            matched_label = sess.label;
            sess.guard_flags = guard_flags;
            sess.guard_tier  = guard_tier;
            sess.last_seen   = now;
            sess.hits += 1;
            if (!status.empty()) sess.status = status;
            if (!game_state.empty()) sess.game_state = game_state;
            if (players >= 0) sess.players = players;
            if (should_kill) sess.kill_ordered = true;
            eff_status = sess.status;
            eff_game = sess.game_state;
            eff_players = sess.players;
            eff_hits = sess.hits;
            if (prev_status != sess.status || prev_game != sess.game_state || (!prev_kill && sess.kill_ordered)) {
                notify_state = true;
            }
            break;
        }
    }
    total_cnt = g_sessions.size();
    for (const auto& s : g_sessions) {
        if ((now - s.last_seen) <= 30 && !s.revoked && !s.kill_ordered) ++active_cnt;
    }
    LeaveCriticalSection(&g_lock);

    if (!is_trusted && (guard_flags || guard_tier > 0)) {
        log_event("heartbeat %s@%s hwid=%.16s flags=0x%X tier=%d%s",
                  user.c_str(), pc.c_str(), hwid.c_str(),
                  guard_flags, guard_tier,
                  should_kill ? " -> KILL" : "");
        if (notify_tamper || new_ban) {
            char rbuf[128]{};
            _snprintf_s(rbuf, sizeof(rbuf), _TRUNCATE, "Heartbeat %s (flags=0x%X)",
                        eff_status.empty() ? "Tamper" : eff_status.c_str(), guard_flags);
            const int col = (guard_tier >= 3) ? 15158332 : (guard_tier == 2 ? 15105570 : 16753920);
            trigger_discord_session_embed("In-Game Guard Tamper Alert", col, rbuf, user, pc, peer_ip, hwid,
                                          matched_key_tag, matched_label, eff_game, eff_players, eff_hits,
                                          guard_tier, guard_flags, active_cnt, total_cnt);
        }
    } else if (notify_state) {
        const int col = should_kill ? 15158332 : ((eff_game.find("Match") != std::string::npos) ? 5763719 : 5793266);
        const std::string title = should_kill ? "Session KILL Ordered" : "Live Client State Update";
        const std::string reason = eff_status.empty() ? "Heartbeat" : eff_status;
        trigger_discord_session_embed(title, col, reason, user, pc, peer_ip, hwid,
                                      matched_key_tag, matched_label, eff_game, eff_players, eff_hits,
                                      guard_tier, guard_flags, active_cnt, total_cnt);
    }

    if (should_kill) return "{\"kill\":true}";
    return "{\"kill\":false}";
}

static std::string build_sessions_json(void) {
    const int64_t now = (int64_t)time(NULL);
    std::string out = "{\"now\":" + std::to_string(now) + ",\"sessions\":[";
    EnterCriticalSection(&g_lock);
    for (size_t idx = 0; idx < g_sessions.size(); ++idx) {
        const auto& s = g_sessions[g_sessions.size() - 1 - idx];
        if (idx > 0) out += ",";
        out += "{\"id\":\"" + json_escape(s.id) + "\","
               "\"ip\":\"" + json_escape(s.ip) + "\","
               "\"user\":\"" + json_escape(s.user) + "\","
               "\"pc\":\"" + json_escape(s.pc) + "\","
               "\"hwid\":\"" + json_escape(s.hwid) + "\","
               "\"anchor\":\"" + json_escape(s.anchor) + "\","
               "\"hw_fp\":\"" + json_escape(s.hw_fp) + "\","
               "\"prev_hwid\":\"" + json_escape(s.prev_hwid) + "\","
               "\"dc_id\":\"" + json_escape(s.dc_id) + "\","
               "\"dc_user\":\"" + json_escape(s.dc_user) + "\","
               "\"spoof_count\":" + std::to_string(s.spoof_count) + ","
               "\"spoof_reason\":\"" + json_escape(s.spoof_reason) + "\","
               "\"label\":\"" + json_escape(s.label) + "\","
               "\"key_tag\":\"" + json_escape(s.key_tag) + "\","
               "\"loader_ver\":\"" + json_escape(s.loader_ver) + "\","
               "\"status\":\"" + json_escape(s.status) + "\","
               "\"game_state\":\"" + json_escape(s.game_state) + "\","
               "\"players\":" + std::to_string(s.players) + ","
               "\"first_seen\":" + std::to_string(s.first_seen) + ","
               "\"last_seen\":" + std::to_string(s.last_seen) + ","
               "\"hits\":" + std::to_string(s.hits) + ","
               "\"guard_flags\":" + std::to_string(s.guard_flags) + ","
               "\"guard_tier\":" + std::to_string(s.guard_tier) + ","
               "\"revoked\":" + std::string(s.revoked ? "true" : "false") + ","
               "\"kill_ordered\":" + std::string(s.kill_ordered ? "true" : "false") + "}";
    }
    LeaveCriticalSection(&g_lock);
    out += "]}";
    return out;
}

static std::string build_log_json(void) {
    std::string out = "{\"entries\":[";
    EnterCriticalSection(&g_lock);
    for (size_t i = 0; i < g_log.size(); ++i) {
        if (i > 0) out += ",";
        out += "{\"ts\":" + std::to_string(g_log[i].ts) + ",\"text\":\"" + json_escape(g_log[i].text) + "\"}";
    }
    LeaveCriticalSection(&g_lock);
    out += "]}";
    return out;
}

static std::string build_revoked_keys_json(void) {
    std::string out = "{\"keys\":[";
    EnterCriticalSection(&g_lock);
    bool first = true;
    for (const auto& k : g_revoked_keys) {
        if (!first) out += ",";
        out += "\"" + json_escape(k) + "\"";
        first = false;
    }
    LeaveCriticalSection(&g_lock);
    out += "]}";
    return out;
}

static bool parse_hex_exact(const std::string& hex, uint8_t* out, size_t nbytes) {
    if (hex.size() != nbytes * 2) return false;
    for (size_t i = 0; i < nbytes; ++i) {
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
            if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
            return -1;
        };
        int hi = nib(hex[i * 2]), lo = nib(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static std::string to_hex_upper(const uint8_t* data, size_t len) {
    static const char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0xF]);
        out.push_back(kHex[data[i] & 0xF]);
    }
    return out;
}

static std::string handle_slot_lookup(const std::string& body) {
    if (!g_vault_ready) return "{\"found\":false}";
    const std::string salt_hex = json_get_str(body, "salt");
    const std::string mac_hex  = json_get_str(body, "mac");
    const std::string nonce    = json_get_str(body, "nonce");
    uint8_t want_salt[16]{}, want_mac[32]{};
    if (!parse_hex_exact(salt_hex, want_salt, sizeof(want_salt)) ||
        !parse_hex_exact(mac_hex, want_mac, sizeof(want_mac)))
        return "{\"found\":false}";

    SltnKeySlot slot{};
    EnterCriticalSection(&g_vault_lock);
    const int found = sltn_find_slot_by_mac(g_vault_path_w, want_salt, want_mac, &slot);
    LeaveCriticalSection(&g_vault_lock);
    if (!found) return "{\"found\":false}";

    const std::string slot_hex = to_hex_upper(reinterpret_cast<const uint8_t*>(&slot), sizeof(slot));
    const std::string sig_msg = "slot|" + slot_hex + "|" + nonce;
    const std::string sig = ecdsa_sign_hex(sig_msg);
    if (sig.empty()) return "{\"found\":false}";
    return "{\"found\":true,\"slot\":\"" + slot_hex + "\",\"nonce\":\"" + json_escape(nonce) +
           "\",\"sig\":\"" + sig + "\"}";
}

static std::string handle_genkey(const std::string& body) {
    if (!g_vault_ready)
        return "{\"error\":\"Vault not configured (admin_secret.dat or solute.pak missing)\"}";

    const std::string plan  = json_get_str(body, "plan");
    const std::string label = json_get_str(body, "label");
    const std::string hwid_str = json_get_str(body, "hwid");

    uint8_t hwid_bytes[32]{};
    int have_hwid = 0;
    if (!hwid_str.empty()) {
        if (!sltn_parse_hex32(hwid_str.c_str(), hwid_bytes))
            return "{\"error\":\"Invalid HWID (expected 64 hex chars)\"}";
        have_hwid = 1;
    }

    int64_t expiry = 0;
    if (plan == "lifetime") {
        expiry = 0;
    } else if (plan == "1h") {
        expiry = (int64_t)time(NULL) + 3600;
    } else {
        int days = 7;
        if (plan == "1d") days = 1;
        else if (plan == "7d") days = 7;
        else if (plan == "30d") days = 30;
        else if (plan == "90d") days = 90;
        else if (plan == "365d") days = 365;
        expiry = (int64_t)time(NULL) + (int64_t)days * 86400;
    }

    char key_str[64] = {};
    sltn_generate_key_string(key_str, sizeof(key_str));

    const char* lbl = label.empty() ? plan.c_str() : label.c_str();
    char vault_err[256] = {};
    EnterCriticalSection(&g_vault_lock);
    int rc = sltn_append_key_slot(g_vault_path_w, &g_admin_secret,
                                  key_str, expiry, have_hwid ? hwid_bytes : NULL, lbl,
                                  vault_err, sizeof(vault_err));
    LeaveCriticalSection(&g_vault_lock);
    if (!rc) {
        return "{\"error\":\"Vault write failed: " + json_escape(vault_err[0] ? vault_err : "unknown") + "\"}";
    }

    log_event("keygen plan=%s label=%s hwid=%s key=%.9s...",
              plan.c_str(), lbl, have_hwid ? "locked" : "unbound", key_str);
    return std::string("{\"key\":\"") + json_escape(key_str) + "\"}";
}

/* ---- Discord Bot (Two-way Gateway + Slash & Prefix Commands) ---- */

static bool is_hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return false;
    }
    return true;
}

static std::string bot_lower(std::string s) {
    for (char& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

static std::string format_sessions_for_discord(const std::string& filter = "") {
    const int64_t now = (int64_t)time(NULL);
    std::vector<SessionInfo> snap;
    size_t rev_hwid_cnt = 0, rev_key_cnt = 0;
    std::string motd_copy;
    const std::string flt = bot_lower(filter);

    EnterCriticalSection(&g_lock);
    snap = g_sessions;
    rev_hwid_cnt = g_revoked_hwids.size();
    rev_key_cnt = g_revoked_keys.size();
    motd_copy = g_motd;
    LeaveCriticalSection(&g_lock);

    size_t active = 0, alerts = 0;
    for (const auto& s : snap) {
        if ((now - s.last_seen) <= 30 && !s.revoked && !s.kill_ordered) ++active;
        if (s.guard_tier > 0 || s.guard_flags != 0 || s.spoof_count > 0) ++alerts;
    }

    char hdr[256]{};
    _snprintf_s(hdr, sizeof(hdr), _TRUNCATE,
                "**Active:** `%zu / %zu` | **Banned HWIDs:** `%zu` | **Revoked Keys:** `%zu` | **Alerts:** `%zu`\n**MOTD:** `%s`%s\n",
                active, snap.size(), rev_hwid_cnt, rev_key_cnt, alerts, motd_copy.c_str(),
                flt.empty() ? "" : (" | **Filter:** `" + flt + "`").c_str());
    std::string out = hdr;
    if (snap.empty()) {
        out += "\n_No sessions recorded yet._";
        return out;
    }

    size_t shown = 0;
    for (size_t i = snap.size(); i > 0; --i) {
        const auto& s = snap[i - 1];
        const int64_t age = now - s.last_seen;
        if (flt == "online" && (age > 60 || s.revoked || s.kill_ordered)) continue;
        if (flt == "banned" && !s.revoked && !s.kill_ordered) continue;
        if (flt == "spoofs" && s.spoof_count == 0 && s.prev_hwid.empty()) continue;
        const char* state = s.revoked ? "REVOKED" : (s.kill_ordered ? "KILL" : (age <= 30 ? "LIVE" : (age <= 120 ? "IDLE" : "DEAD")));
        char line[640]{};
        std::string dc_lbl = !s.dc_id.empty()
            ? ("<@" + s.dc_id + ">" + (s.dc_user.empty() ? "" : (" (`" + s.dc_user + "`)")))
            : (s.dc_user.empty() ? "-" : ("`" + s.dc_user + "`"));
        _snprintf_s(line, sizeof(line), _TRUNCATE,
                    "`#%zu [%s]` `%s@%s` | DC %s | IP `%s` | Ver `%s` | Key `%s` (%s) | HWID `%.16s`%s | %s%s%s | Hits `%u` | Guard `V%d/0x%X` (%llds ago)\n",
                    snap.size() - i + 1,
                    state,
                    s.user.empty() ? "?" : s.user.c_str(),
                    s.pc.empty() ? "?" : s.pc.c_str(),
                    dc_lbl.c_str(),
                    s.ip.empty() ? "-" : s.ip.c_str(),
                    s.loader_ver.empty() ? "-" : s.loader_ver.c_str(),
                    s.key_tag.empty() ? "-" : s.key_tag.c_str(),
                    s.label.empty() ? "-" : s.label.c_str(),
                    s.hwid.empty() ? "-" : s.hwid.c_str(),
                    s.spoof_count ? " **[SPOOF]**" : "",
                    s.status.empty() ? "-" : s.status.c_str(),
                    s.game_state.empty() ? "" : (" / " + s.game_state).c_str(),
                    s.players > 0 ? (" (" + std::to_string(s.players) + "p)").c_str() : "",
                    s.hits, s.guard_tier, s.guard_flags, (long long)age);
        if (out.size() + strlen(line) > 3750) {
            out += "\n_... +" + std::to_string(i) + " older sessions omitted_";
            break;
        }
        out += line;
        ++shown;
    }
    if (shown == 0) out += "\n_No matching sessions._";
    return out;
}

static std::string format_log_for_discord(int count) {
    if (count <= 0) count = 20;
    if (count > 50) count = 50;
    std::vector<LogEntry> snap;
    EnterCriticalSection(&g_lock);
    snap.assign(g_log.begin(), g_log.end());
    LeaveCriticalSection(&g_lock);
    if (snap.empty()) return "_Activity log is empty._";

    std::string body;
    size_t start = snap.size() > (size_t)count ? snap.size() - (size_t)count : 0;
    for (size_t i = start; i < snap.size(); ++i) {
        struct tm tmv{};
        localtime_s(&tmv, &snap[i].ts);
        char line[600]{};
        _snprintf_s(line, sizeof(line), _TRUNCATE, "[%02d:%02d:%02d] %s\n",
                    tmv.tm_hour, tmv.tm_min, tmv.tm_sec, snap[i].text.c_str());
        if (body.size() + strlen(line) > 3700) {
            body = body.substr(body.size() - 3200);
        }
        body += line;
    }
    return "```\n" + body + "```";
}

static std::string format_revoked_for_discord(void) {
    std::set<std::string> hwids, keys, kills;
    EnterCriticalSection(&g_lock);
    hwids = g_revoked_hwids;
    keys = g_revoked_keys;
    kills = g_kill_hwids;
    LeaveCriticalSection(&g_lock);

    std::string out = "**Revoked HWIDs (" + std::to_string(hwids.size()) + "):**\n";
    if (hwids.empty()) out += "`(none)`\n";
    else {
        for (const auto& h : hwids) {
            if (out.size() > 1800) { out += "...\n"; break; }
            out += "- `" + h + "`\n";
        }
    }
    out += "\n**Revoked Keys (" + std::to_string(keys.size()) + "):**\n";
    if (keys.empty()) out += "`(none)`\n";
    else {
        for (const auto& k : keys) {
            if (out.size() > 3000) { out += "...\n"; break; }
            out += "- `" + k + "`\n";
        }
    }
    out += "\n**Active Kill List (" + std::to_string(kills.size()) + "):**\n";
    if (kills.empty()) out += "`(none)`";
    else {
        for (const auto& h : kills) {
            if (out.size() > 3800) { out += "..."; break; }
            out += "- `" + h + "`\n";
        }
    }
    return out;
}

static std::string resolve_hwid_arg(std::string arg) {
    if (arg.empty()) return arg;
    if (arg.rfind("<@", 0) == 0) {
        std::string d;
        for (char c : arg) if (c >= '0' && c <= '9') d.push_back(c);
        if (!d.empty()) arg = d;
    } else if (arg.front() == '@') {
        arg.erase(arg.begin());
    }
    std::string q = bot_lower(arg);
    EnterCriticalSection(&g_lock);
    for (size_t i = g_sessions.size(); i > 0; --i) {
        const auto& s = g_sessions[i - 1];
        if (!s.hwid.empty() && (_strnicmp(s.hwid.c_str(), arg.c_str(), arg.size()) == 0 ||
            s.dc_id == arg || bot_lower(s.dc_user) == q || bot_lower(s.user) == q ||
            bot_lower(s.user + "@" + s.pc) == q || s.ip == arg || bot_lower(s.key_tag) == q ||
            (!s.anchor.empty() && _strnicmp(s.anchor.c_str(), arg.c_str(), arg.size()) == 0))) {
            std::string match = s.hwid;
            LeaveCriticalSection(&g_lock);
            return match;
        }
    }
    LeaveCriticalSection(&g_lock);
    if (arg.size() > 16 && arg.find('|') == std::string::npos) arg.resize(16);
    return arg;
}

static std::string make_bot_embed_reply(const std::string& title, int color, const std::string& desc,
                                        bool ephemeral) {
    std::string j = "{";
    if (ephemeral) j += "\"flags\":64,";
    j += "\"embeds\":[{\"title\":\"" + json_escape(title) + "\","
         "\"color\":" + std::to_string(color) + ","
         "\"description\":\"" + json_escape(desc) + "\"}]}";
    return j;
}

static std::string exec_bot_command(const std::string& raw_cmd, const std::string& arg1,
                                    const std::string& arg2, const std::string& arg3,
                                    bool is_slash) {
    const std::string cmd = bot_lower(raw_cmd);

    if (cmd == "help" || cmd == "commands") {
        const std::string help_txt =
            "**C2 Mirroring & Admin Bot Commands**\n"
            "- `/genkey` or `!genkey <1h|1d|7d|30d|90d|365d|lifetime> [label] [hwid64]` - Generate a signed license key\n"
            "- `/sessions [filter]` or `!sessions [online|banned|spoofs]` - Live sessions, Discord users, IPs, keys & spoof state\n"
            "- `/stats` or `!stats` - Live telemetry summary, unique Discord users, bans & lockdown status\n"
            "- `/keys` or `!keys` - Vault slots & revoked keys overview\n"
            "- `/whois <query>` / `/ip <ip>` / `/findkey <key>` - Identity, IP & key lookups\n"
            "- `/discord <query>` - Find Discord ID & handle for any user/HWID/IP/key\n"
            "- `/spoofs` / `/vms` - Spoofers & blocked Virtual Machine / tamper attempts\n"
            "- `/trust [target]` / `/untrust <target>` - Whitelist person so they are never flagged\n"
            "- `/resethwid <key>` / `/note <target> [text]` - Reset key locks or save admin note\n"
            "- `/ban` / `/unban` / `/banip` / `/unbanip` / `/banfp` / `/unbanfp` / `/bandc` / `/unbandc` / `/wipe`\n"
            "- `/wipe <target>` - Ban HWID/Anchor/Discord + immediate remote KILL\n"
            "- `/kill <target>` / `/kick <target>` / `/purge` - Kill client, remove session, or clear dead (>5m)\n"
            "- `/lockdown <on|off|status>` - Emergency global loader lockdown\n"
            "- `/revkey` / `/unrevkey <key_tag>` | `/revoked` | `/motd [text|clear]` | `/version` | `/log [count]`\n\n";
        return make_bot_embed_reply("solutions C2 Bot Help", 5793266, help_txt, is_slash);
    }

    if (cmd == "genkey") {
        std::string plan = bot_lower(arg1);
        if (plan.empty()) plan = "7d";
        if (plan != "1h" && plan != "1d" && plan != "7d" && plan != "30d" &&
            plan != "90d" && plan != "365d" && plan != "lifetime") {
            return make_bot_embed_reply("Keygen Error", 15158332,
                "Invalid plan `" + plan + "`.\nValid plans: `1h`, `1d`, `7d`, `30d`, `90d`, `365d`, `lifetime`\n"
                "Usage: `!genkey <plan> [label] [hwid64]`", is_slash);
        }
        std::string label = arg2;
        std::string hwid = arg3;
        if (hwid.empty() && is_hex64(label)) {
            hwid = label;
            label.clear();
        }
        const std::string req_json = "{\"plan\":\"" + json_escape(plan) + "\","
                                     "\"label\":\"" + json_escape(label) + "\","
                                     "\"hwid\":\"" + json_escape(hwid) + "\"}";
        t_suppress_log_discord = true;
        const std::string res = handle_genkey(req_json);
        t_suppress_log_discord = false;
        const std::string key = json_get_str(res, "key");
        if (key.empty()) {
            const std::string err = json_get_str(res, "error");
            return make_bot_embed_reply("Keygen Failed", 15158332,
                                        err.empty() ? "Unknown error generating key." : err, is_slash);
        }
        const std::string eff_lbl = label.empty() ? plan : label;
        const std::string desc =
            "**License Key Generated**\n"
            "**Key:** `" + key + "`\n"
            "**Plan:** `" + plan + "`\n"
            "**Label:** `" + eff_lbl + "`\n"
            "**HWID:** `" + (hwid.empty() ? std::string("unbound") : hwid) + "`";
        return make_bot_embed_reply("Key Generated (Vault)", 5763719, desc, is_slash);
    }

    if (cmd == "sessions" || cmd == "status") {
        return make_bot_embed_reply("C2 Server Sessions", 5793266, format_sessions_for_discord(arg1), is_slash);
    }

    if (cmd == "stats" || cmd == "info") {
        const int64_t now = (int64_t)time(NULL);
        size_t total = 0, live = 0, spoofs = 0, dc_cnt = 0;
        size_t rev_h = 0, rev_a = 0, rev_f = 0, rev_d = 0, rev_k = 0, kills = 0;
        bool lk = false;
        std::string motd_copy;
        std::set<std::string> uniq_dc;
        EnterCriticalSection(&g_lock);
        total = g_sessions.size();
        for (const auto& s : g_sessions) {
            if ((now - s.last_seen) <= 60 && !s.revoked && !s.kill_ordered) ++live;
            if (s.spoof_count > 0 || !s.prev_hwid.empty()) ++spoofs;
            if (!s.dc_id.empty()) uniq_dc.insert(s.dc_id);
        }
        dc_cnt = uniq_dc.size();
        rev_h = g_revoked_hwids.size(); rev_a = g_revoked_anchors.size();
        rev_f = g_revoked_fps.size();   rev_d = g_revoked_dc.size();
        rev_k = g_revoked_keys.size();  kills = g_kill_hwids.size();
        lk = g_lockdown; motd_copy = g_motd;
        LeaveCriticalSection(&g_lock);
        std::string desc =
            "**Sessions:** `" + std::to_string(live) + " live` / `" + std::to_string(total) + " total`\n"
            "**Unique Discord Accounts:** `" + std::to_string(dc_cnt) + "`\n"
            "**Spoofers Flagged:** `" + std::to_string(spoofs) + "`\n"
            "**Bans:** HWID `" + std::to_string(rev_h) + "` | Anchor `" + std::to_string(rev_a) +
            "` | HW FP `" + std::to_string(rev_f) + "` | Discord `" + std::to_string(rev_d) +
            "` | Keys `" + std::to_string(rev_k) + "` | Kill Queue `" + std::to_string(kills) + "`\n"
            "**Vault:** `" + std::string(g_vault_ready ? "Ready" : "Missing") + "` | **Lockdown:** `" + (lk ? "ENABLED" : "OFF") + "`\n"
            "**MOTD:** `" + (motd_copy.empty() ? std::string("(none)") : motd_copy) + "`";
        return make_bot_embed_reply("solutions C2 Live Stats", lk ? 15158332 : 5763719, desc, is_slash);
    }

    if (cmd == "keys") {
        uint32_t ver = 0, slots = 0; uint64_t cb = 0;
        if (g_vault_ready) sltn_inspect_vault(g_vault_path_w, &ver, &slots, &cb);
        std::set<std::string> seen_tags, rev_k;
        EnterCriticalSection(&g_lock);
        rev_k = g_revoked_keys;
        for (const auto& s : g_sessions) if (!s.key_tag.empty()) seen_tags.insert(s.key_tag);
        LeaveCriticalSection(&g_lock);
        std::string desc =
            "**Vault Pak Version:** `v" + std::to_string(ver) + "` | **Encrypted Slots:** `" + std::to_string(slots) + "`\n"
            "**Active Keys Seen (`" + std::to_string(seen_tags.size()) + "`):** ";
        if (seen_tags.empty()) desc += "`none`";
        else { for (const auto& k : seen_tags) desc += "`" + k + "` "; }
        desc += "\n**Revoked Keys (`" + std::to_string(rev_k.size()) + "`):** ";
        if (rev_k.empty()) desc += "`none`";
        else { for (const auto& k : rev_k) desc += "`" + k + "` "; }
        return make_bot_embed_reply("Vault Keys Overview", 5793266, desc.substr(0, 3900), is_slash);
    }

    if (cmd == "kick") {
        if (arg1.empty()) return make_bot_embed_reply("Kick Error", 15158332, "Usage: `!kick <hwid|discord|user>`", is_slash);
        const std::string hwid = resolve_hwid_arg(arg1);
        size_t removed = 0;
        EnterCriticalSection(&g_lock);
        for (auto it = g_sessions.begin(); it != g_sessions.end(); ) {
            if (it->id == arg1 || (!hwid.empty() && it->hwid == hwid)) {
                it = g_sessions.erase(it);
                ++removed;
            } else ++it;
        }
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("Session Removed", removed ? 5763719 : 16753920,
                                    "Removed `" + std::to_string(removed) + "` session(s) matching `" + arg1 + "`.", is_slash);
    }

    if (cmd == "purge" || cmd == "cleardead") {
        const int64_t now = (int64_t)time(NULL);
        size_t removed = 0;
        EnterCriticalSection(&g_lock);
        for (auto it = g_sessions.begin(); it != g_sessions.end(); ) {
            if ((now - it->last_seen) > 300) {
                it = g_sessions.erase(it);
                ++removed;
            } else ++it;
        }
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("Offline Sessions Purged", 5763719,
                                    "Removed `" + std::to_string(removed) + "` offline session(s) (>5m).", is_slash);
    }

    if (cmd == "version" || cmd == "ver" || cmd == "versions") {
        const std::string man = handle_version_manifest();
        const std::string canon = json_get_str(man, "canonical");
        std::string desc = "**Server Signed Release Manifest:**\n`" + (canon.empty() ? std::string("unavailable") : canon) + "`\n\n**Connected Client Builds:**\n";
        EnterCriticalSection(&g_lock);
        if (g_sessions.empty()) desc += "_No sessions recorded._";
        else {
            size_t shown = 0;
            for (size_t i = g_sessions.size(); i > 0 && shown < 15; --i) {
                const auto& s = g_sessions[i - 1];
                desc += "- `" + (s.user.empty() ? "?" : s.user) + "@" + (s.pc.empty() ? "?" : s.pc) +
                        "` | IP `" + (s.ip.empty() ? "-" : s.ip) + "` | `" +
                        (s.loader_ver.empty() ? "unknown" : s.loader_ver) + "`\n";
                ++shown;
            }
        }
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("Loader Versions & Release Info", 5793266, desc, is_slash);
    }

    if (cmd == "log" || cmd == "logs") {
        int n = arg1.empty() ? 20 : atoi(arg1.c_str());
        return make_bot_embed_reply("C2 Activity Log", 5793266, format_log_for_discord(n), false);
    }

    if (cmd == "revoked" || cmd == "bans") {
        return make_bot_embed_reply("Revoked HWIDs & Keys", 16753920, format_revoked_for_discord(), is_slash);
    }

    if (cmd == "ban" || cmd == "revoke") {
        if (arg1.empty()) return make_bot_embed_reply("Ban Error", 15158332, "Usage: `!ban <hwid>`", is_slash);
        const std::string hwid = resolve_hwid_arg(arg1);
        std::string banned_anc;
        EnterCriticalSection(&g_lock);
        g_revoked_hwids.insert(hwid);
        for (auto& s : g_sessions) {
            if (s.hwid == hwid) {
                s.revoked = true;
                if (!s.anchor.empty()) { g_revoked_anchors.insert(s.anchor); banned_anc = s.anchor; }
                if (!s.hw_fp.empty()) g_revoked_fps.insert(s.hw_fp);
                if (!s.dc_id.empty()) g_revoked_dc.insert(s.dc_id);
            }
        }
        save_revoked_state_locked();
        LeaveCriticalSection(&g_lock);
        t_suppress_log_discord = true;
        log_event("admin revoked HWID %.16s (via Discord)", hwid.c_str());
        t_suppress_log_discord = false;
        return make_bot_embed_reply("HWID + Anchor Revoked", 15158332,
                                    "Banned HWID `" + hwid + "`" +
                                    (banned_anc.empty() ? "." : ("\nLocked Anchor `" + banned_anc.substr(0, 16) + "...`.")), false);
    }

    if (cmd == "unban" || cmd == "unrevoke") {
        if (arg1.empty()) return make_bot_embed_reply("Unban Error", 15158332, "Usage: `!unban <hwid>`", is_slash);
        const std::string hwid = resolve_hwid_arg(arg1);
        std::vector<std::string> cleared_keys;
        EnterCriticalSection(&g_lock);
        g_revoked_hwids.erase(hwid);
        g_kill_hwids.erase(hwid);
        g_unbanned_hwids.insert(hwid);
        for (auto& s : g_sessions) {
            if (s.hwid == hwid || s.prev_hwid == hwid) {
                g_revoked_hwids.erase(s.hwid);
                g_kill_hwids.erase(s.hwid);
                if (!s.hwid.empty()) g_unbanned_hwids.insert(s.hwid);
                if (!s.anchor.empty()) g_revoked_anchors.erase(s.anchor);
                if (!s.hw_fp.empty()) g_revoked_fps.erase(s.hw_fp);
                if (!s.dc_id.empty()) g_revoked_dc.erase(s.dc_id);
                if (!s.key_tag.empty() && g_revoked_keys.erase(s.key_tag) > 0)
                    cleared_keys.push_back(s.key_tag);
                s.revoked = false; s.kill_ordered = false; s.guard_tier = 0; s.guard_flags = 0; s.spoof_count = 0; s.prev_hwid.clear(); s.spoof_reason.clear();
            }
        }
        save_revoked_state_locked();
        LeaveCriticalSection(&g_lock);
        t_suppress_log_discord = true;
        log_event("admin unbanned HWID %.16s (via Discord)", hwid.c_str());
        t_suppress_log_discord = false;
        return make_bot_embed_reply("HWID + Anchor Unbanned", 5763719,
                                    "Unbanned HWID `" + hwid + "`" +
                                    (cleared_keys.empty() ? " (+ Anchor/Discord)." : " and cleared linked key/anchor/Discord."), false);
    }

    if (cmd == "whois" || cmd == "lookup") {
        if (arg1.empty()) return make_bot_embed_reply("Whois Error", 15158332, "Usage: `!whois <hwid|discord|ip|user|key>`", is_slash);
        std::string q = bot_lower(arg1);
        if (q.rfind("<@", 0) == 0) {
            std::string digits;
            for (char c : q) if (c >= '0' && c <= '9') digits.push_back(c);
            if (!digits.empty()) q = digits;
        }
        std::vector<SessionInfo> matches;
        EnterCriticalSection(&g_lock);
        for (const auto& s : g_sessions) {
            if (bot_lower(s.hwid).find(q) != std::string::npos ||
                bot_lower(s.prev_hwid).find(q) != std::string::npos ||
                bot_lower(s.anchor).find(q) != std::string::npos ||
                bot_lower(s.hw_fp).find(q) != std::string::npos ||
                bot_lower(s.disk_id).find(q) != std::string::npos ||
                bot_lower(s.dc_id).find(q) != std::string::npos ||
                bot_lower(s.dc_user).find(q) != std::string::npos ||
                bot_lower(s.ip).find(q) != std::string::npos ||
                bot_lower(s.user).find(q) != std::string::npos ||
                bot_lower(s.pc).find(q) != std::string::npos ||
                bot_lower(s.key_tag).find(q) != std::string::npos) {
                matches.push_back(s);
            }
        }
        LeaveCriticalSection(&g_lock);
        if (matches.empty()) return make_bot_embed_reply("Whois Lookup", 5793266, "No matching sessions found for `" + arg1 + "`.", is_slash);
        std::string desc;
        for (size_t i = matches.size(); i > 0 && (matches.size() - i) < 5; --i) {
            const auto& s = matches[i - 1];
            desc += "**" + (s.user.empty() ? "?" : s.user) + "@" + (s.pc.empty() ? "?" : s.pc) + "** [" +
                    (s.revoked ? "REVOKED" : (s.kill_ordered ? "KILL" : "OK")) + "]\n" +
                    "• **Discord:** " + (!s.dc_id.empty() ? ("<@" + s.dc_id + "> (`" + s.dc_user + "`)") : (s.dc_user.empty() ? "Not detected" : ("`" + s.dc_user + "`"))) + "\n" +
                    (s.dc_history.empty() ? "" : ("• **Discord History:** " + s.dc_history + "\n")) +
                    "• **IP:** `" + (s.ip.empty() ? "-" : s.ip) + "` | **Key:** `" + (s.key_tag.empty() ? "-" : s.key_tag) + "` (`" + s.label + "`)\n" +
                    "• **HWID:** `" + (s.hwid.empty() ? "-" : s.hwid) + "`\n" +
                    (s.prev_hwid.empty() ? "" : ("• **Prev HWID (Spoof Link):** `" + s.prev_hwid + "`\n")) +
                    (s.hwid_history.empty() ? "" : ("• **All HWIDs Seen:** `" + s.hwid_history.substr(0, 120) + "`\n")) +
                    "• **Anchor:** `" + (s.anchor.empty() ? "-" : s.anchor.substr(0, 20)) + "...` | **HW FP:** `" + (s.hw_fp.empty() ? "-" : s.hw_fp.substr(0, 20)) + "...`\n" +
                    "• **Spoofs:** `" + std::to_string(s.spoof_count) + "`" + (s.spoof_reason.empty() ? "" : (" (`" + s.spoof_reason + "`)")) + "\n\n";
        }
        return make_bot_embed_reply("Identity Dossier (/whois)", 5793266, desc.substr(0, 3900), is_slash);
    }

    if (cmd == "discord" || cmd == "dc") {
        if (arg1.empty()) return make_bot_embed_reply("Discord Lookup Error", 15158332, "Usage: `!discord <hwid|user|ip|key|dc_id>`", is_slash);
        std::string q = bot_lower(arg1);
        std::string desc;
        size_t shown = 0;
        EnterCriticalSection(&g_lock);
        for (size_t i = g_sessions.size(); i > 0 && shown < 8; --i) {
            const auto& s = g_sessions[i - 1];
            if (bot_lower(s.hwid).find(q) != std::string::npos ||
                bot_lower(s.prev_hwid).find(q) != std::string::npos ||
                bot_lower(s.anchor).find(q) != std::string::npos ||
                bot_lower(s.hw_fp).find(q) != std::string::npos ||
                bot_lower(s.dc_id).find(q) != std::string::npos ||
                bot_lower(s.dc_user).find(q) != std::string::npos ||
                bot_lower(s.ip).find(q) != std::string::npos ||
                bot_lower(s.user).find(q) != std::string::npos ||
                bot_lower(s.key_tag).find(q) != std::string::npos) {
                desc += "• **" + (s.user.empty() ? "?" : s.user) + "@" + (s.pc.empty() ? "?" : s.pc) + "** -> " +
                        (!s.dc_id.empty() ? ("<@" + s.dc_id + "> (`" + s.dc_user + "` | ID `" + s.dc_id + "`)")
                                          : (s.dc_user.empty() ? "`Discord closed/not detected`" : ("`" + s.dc_user + "`"))) +
                        "\n  HWID: `" + s.hwid + "` | Key: `" + (s.key_tag.empty() ? "-" : s.key_tag) + "`\n";
                ++shown;
            }
        }
        LeaveCriticalSection(&g_lock);
        if (desc.empty()) desc = "No matching records for `" + arg1 + "`.";
        return make_bot_embed_reply("Discord User Attribution (/discord)", 5793266, desc.substr(0, 3900), is_slash);
    }

    if (cmd == "trust") {
        if (arg1.empty()) {
            std::string desc = "**Trusted Discord:** ";
            EnterCriticalSection(&g_lock);
            auto join_set = [](const std::set<std::string>& st, size_t max_chars) -> std::string {
                if (st.empty()) return "None";
                std::string out;
                for (const auto& x : st) {
                    if (!out.empty()) out += ", ";
                    out += "`" + (max_chars && x.size() > max_chars ? x.substr(0, max_chars) + "..." : x) + "`";
                }
                return out;
            };
            desc += join_set(g_trusted_dc, 0) + "\n**Trusted HWIDs:** " + join_set(g_trusted_hwids, 18) +
                    "\n**Trusted Keys:** " + join_set(g_trusted_keys, 0) + "\n**Trusted IPs:** " + join_set(g_trusted_ips, 0);
            LeaveCriticalSection(&g_lock);
            return make_bot_embed_reply("Trusted Whitelist", 5763719, desc.substr(0, 3900), is_slash);
        }
        std::string clean = arg1;
        if (clean.rfind("<@", 0) == 0) {
            std::string d;
            for (char ch : clean) if (ch >= '0' && ch <= '9') d.push_back(ch);
            if (!d.empty()) clean = d;
        } else if (!clean.empty() && clean[0] == '@') {
            clean = clean.substr(1);
        }
        std::string low = bot_lower(clean);
        size_t hit = 0;
        EnterCriticalSection(&g_lock);
        for (auto& s : g_sessions) {
            std::string upc = bot_lower(s.user + "@" + s.pc);
            bool m = (!s.dc_id.empty() && bot_lower(s.dc_id) == low) ||
                     (!s.dc_user.empty() && bot_lower(s.dc_user) == low) ||
                     (!s.hwid.empty() && bot_lower(s.hwid).find(low) == 0) ||
                     (!s.anchor.empty() && bot_lower(s.anchor).find(low) == 0) ||
                     (!s.hw_fp.empty() && bot_lower(s.hw_fp).find(low) == 0) ||
                     (!s.key_tag.empty() && bot_lower(s.key_tag) == low) ||
                     (!s.ip.empty() && bot_lower(s.ip) == low) ||
                     (upc == low) || (!s.user.empty() && bot_lower(s.user) == low);
            if (!m) continue;
            ++hit;
            if (!s.dc_id.empty()) { g_trusted_dc.insert(s.dc_id); g_revoked_dc.erase(s.dc_id); }
            else if (!s.dc_user.empty()) g_trusted_dc.insert(s.dc_user);
            if (!s.hwid.empty()) { g_trusted_hwids.insert(s.hwid); g_revoked_hwids.erase(s.hwid); g_kill_hwids.erase(s.hwid); g_unbanned_hwids.insert(s.hwid); }
            if (!s.anchor.empty()) { g_trusted_anchors.insert(s.anchor); g_revoked_anchors.erase(s.anchor); }
            if (!s.hw_fp.empty()) { g_trusted_fps.insert(s.hw_fp); g_revoked_fps.erase(s.hw_fp); }
            if (!s.key_tag.empty()) { g_trusted_keys.insert(s.key_tag); g_revoked_keys.erase(s.key_tag); }
            if (!s.ip.empty()) g_trusted_ips.insert(s.ip);
            s.revoked = false; s.kill_ordered = false; s.guard_tier = 0; s.guard_flags = 0; s.spoof_count = 0; s.prev_hwid.clear(); s.spoof_reason.clear();
        }
        if (hit == 0 && !clean.empty()) {
            if (low.rfind("sltn-", 0) == 0) g_trusted_keys.insert(clean);
            else if (clean.find('.') != std::string::npos) g_trusted_ips.insert(clean);
            else g_trusted_dc.insert(clean);
        }
        save_revoked_state_locked();
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("User Trusted (No-Flag Whitelist)", 5763719,
            "Whitelisted `" + arg1 + "` (`" + std::to_string(hit) + "` linked sessions). They will no longer be flagged or banned.", is_slash);
    }

    if (cmd == "untrust") {
        if (arg1.empty()) return make_bot_embed_reply("Untrust Error", 15158332, "Usage: `!untrust <discord|hwid|key|ip>`", is_slash);
        std::string clean = arg1;
        if (clean.rfind("<@", 0) == 0) {
            std::string d;
            for (char ch : clean) if (ch >= '0' && ch <= '9') d.push_back(ch);
            if (!d.empty()) clean = d;
        } else if (!clean.empty() && clean[0] == '@') {
            clean = clean.substr(1);
        }
        std::string low = bot_lower(clean);
        size_t rem = 0;
        auto drop_set = [&](std::set<std::string>& st, bool pref) {
            for (auto it = st.begin(); it != st.end(); ) {
                std::string xl = bot_lower(*it);
                if (xl == low || (pref && low.size() >= 6 && xl.find(low) == 0)) { it = st.erase(it); ++rem; }
                else ++it;
            }
        };
        EnterCriticalSection(&g_lock);
        drop_set(g_trusted_dc, false);
        drop_set(g_trusted_hwids, true);
        drop_set(g_trusted_anchors, true);
        drop_set(g_trusted_fps, true);
        drop_set(g_trusted_keys, false);
        drop_set(g_trusted_ips, false);
        save_revoked_state_locked();
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("Removed From Trusted Whitelist", 16753920, "Removed `" + std::to_string(rem) + "` whitelist entries matching `" + arg1 + "`.", is_slash);
    }

    if (cmd == "vms") {
        std::string desc;
        size_t shown = 0;
        EnterCriticalSection(&g_lock);
        for (size_t i = g_sessions.size(); i > 0 && shown < 12; --i) {
            const auto& s = g_sessions[i - 1];
            if (bot_lower(s.status).find("tamper") != std::string::npos || s.guard_tier > 0) {
                desc += "• **" + (s.user.empty() ? "?" : s.user) + "@" + (s.pc.empty() ? "?" : s.pc) + "** | DC: " +
                        (!s.dc_id.empty() ? ("<@" + s.dc_id + ">") : (s.dc_user.empty() ? "-" : s.dc_user)) +
                        " | IP `" + s.ip + "` | `" + s.status + "` | HWID `" + s.hwid.substr(0, 16) + "`\n";
                ++shown;
            }
        }
        LeaveCriticalSection(&g_lock);
        if (desc.empty()) desc = "No Virtual Machine or tamper attempts recorded yet.";
        return make_bot_embed_reply("Blocked VM & Tamper Attempts (/vms)", 15158332, desc.substr(0, 3900), is_slash);
    }

    if (cmd == "ip") {
        if (arg1.empty()) return make_bot_embed_reply("IP Lookup Error", 15158332, "Usage: `!ip <ip_or_prefix>`", is_slash);
        std::string q = bot_lower(arg1), desc;
        size_t shown = 0;
        EnterCriticalSection(&g_lock);
        for (size_t i = g_sessions.size(); i > 0 && shown < 12; --i) {
            const auto& s = g_sessions[i - 1];
            if (bot_lower(s.ip).find(q) != std::string::npos) {
                desc += "• `" + s.ip + "` -> **" + (s.user.empty() ? "?" : s.user) + "@" + (s.pc.empty() ? "?" : s.pc) +
                        "** | DC: " + (!s.dc_id.empty() ? ("<@" + s.dc_id + ">") : (s.dc_user.empty() ? "-" : s.dc_user)) +
                        " | Key `" + (s.key_tag.empty() ? "-" : s.key_tag) + "` [" + (s.revoked ? "REVOKED" : "OK") + "]\n";
                ++shown;
            }
        }
        LeaveCriticalSection(&g_lock);
        if (desc.empty()) desc = "No sessions matched IP `" + arg1 + "`.";
        return make_bot_embed_reply("IP Reverse Lookup", 5793266, desc.substr(0, 3900), is_slash);
    }

    if (cmd == "banip") {
        if (arg1.empty()) return make_bot_embed_reply("Ban IP Error", 15158332, "Usage: `!banip <ip>`", is_slash);
        size_t hits = 0;
        EnterCriticalSection(&g_lock);
        g_revoked_ips.insert(arg1);
        for (auto& s : g_sessions) {
            if (s.ip == arg1) { s.revoked = true; if (!s.hwid.empty()) g_revoked_hwids.insert(s.hwid); ++hits; }
        }
        save_revoked_state_locked();
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("IP Banned", 15158332, "Banned IP `" + arg1 + "` (`" + std::to_string(hits) + "` linked sessions revoked).", is_slash);
    }

    if (cmd == "unbanip") {
        if (arg1.empty()) return make_bot_embed_reply("Unban IP Error", 15158332, "Usage: `!unbanip <ip>`", is_slash);
        EnterCriticalSection(&g_lock);
        g_revoked_ips.erase(arg1);
        for (auto& s : g_sessions) {
            if (s.ip == arg1) { s.revoked = false; if (!s.hwid.empty()) { g_revoked_hwids.erase(s.hwid); g_unbanned_hwids.insert(s.hwid); } }
        }
        save_revoked_state_locked();
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("IP Unbanned", 5763719, "Unbanned IP `" + arg1 + "`.", is_slash);
    }

    if (cmd == "findkey") {
        if (arg1.empty()) return make_bot_embed_reply("Find Key Error", 15158332, "Usage: `!findkey <key_tag>`", is_slash);
        std::string q = bot_lower(arg1), desc;
        EnterCriticalSection(&g_lock);
        bool rev = g_revoked_keys.count(arg1) > 0;
        bool tr = g_trusted_keys.count(arg1) > 0;
        desc += "**Status:** " + std::string(rev ? "**REVOKED**" : (tr ? "**TRUSTED**" : "**ACTIVE**")) + "\n";
        size_t hits = 0;
        for (size_t i = g_sessions.size(); i > 0 && hits < 8; --i) {
            const auto& s = g_sessions[i - 1];
            if (bot_lower(s.key_tag).find(q) != std::string::npos || bot_lower(s.label).find(q) != std::string::npos) {
                desc += "• `" + (s.key_tag.empty() ? "-" : s.key_tag) + "` (`" + (s.label.empty() ? "-" : s.label) + "`) -> **" +
                        (s.user.empty() ? "?" : s.user) + "@" + (s.pc.empty() ? "?" : s.pc) + "** | DC: " +
                        (!s.dc_id.empty() ? ("<@" + s.dc_id + ">") : (s.dc_user.empty() ? "-" : s.dc_user)) + " | IP `" + s.ip + "`\n";
                ++hits;
            }
        }
        LeaveCriticalSection(&g_lock);
        if (hits == 0) desc += "No active sessions recorded for `" + arg1 + "`.";
        return make_bot_embed_reply("Key Inspector: " + arg1, rev ? 15158332 : 5793266, desc.substr(0, 3900), is_slash);
    }

    if (cmd == "resethwid") {
        if (arg1.empty()) return make_bot_embed_reply("Reset HWID Error", 15158332, "Usage: `!resethwid <key_tag>`", is_slash);
        std::string q = bot_lower(arg1);
        size_t cleared = 0;
        EnterCriticalSection(&g_lock);
        for (auto it = g_revoked_keys.begin(); it != g_revoked_keys.end(); ) {
            if (bot_lower(*it).find(q) != std::string::npos) it = g_revoked_keys.erase(it);
            else ++it;
        }
        for (auto& s : g_sessions) {
            if (bot_lower(s.key_tag).find(q) != std::string::npos || bot_lower(s.label).find(q) != std::string::npos) {
                if (!s.hwid.empty()) { g_revoked_hwids.erase(s.hwid); g_kill_hwids.erase(s.hwid); g_unbanned_hwids.insert(s.hwid); }
                if (!s.anchor.empty()) g_revoked_anchors.erase(s.anchor);
                if (!s.hw_fp.empty()) g_revoked_fps.erase(s.hw_fp);
                s.revoked = false; s.kill_ordered = false; s.spoof_count = 0; s.prev_hwid.clear(); s.spoof_reason.clear();
                ++cleared;
            }
        }
        save_revoked_state_locked();
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("HWID & Key Locks Reset", 5763719, "Cleared HWID/spoof locks for `" + arg1 + "` (`" + std::to_string(cleared) + "` session(s)).", is_slash);
    }

    if (cmd == "note") {
        if (arg1.empty()) return make_bot_embed_reply("Note Error", 15158332, "Usage: `!note <target> [text|clear]`", is_slash);
        EnterCriticalSection(&g_lock);
        if (arg2.empty()) {
            std::string existing = g_admin_notes.count(arg1) ? g_admin_notes[arg1] : "";
            LeaveCriticalSection(&g_lock);
            return make_bot_embed_reply("Admin Note: " + arg1, 5793266, existing.empty() ? "No note saved." : ("`" + existing + "`"), is_slash);
        }
        if (bot_lower(arg2) == "clear" || bot_lower(arg2) == "none") {
            g_admin_notes.erase(arg1);
            LeaveCriticalSection(&g_lock);
            return make_bot_embed_reply("Note Cleared", 16753920, "Cleared note for `" + arg1 + "`.", is_slash);
        }
        g_admin_notes[arg1] = arg2 + (arg3.empty() ? "" : (" " + arg3));
        std::string saved = g_admin_notes[arg1];
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("Note Saved", 5763719, "Saved note for `" + arg1 + "`:\n`" + saved + "`", is_slash);
    }

    if (cmd == "banfp") {
        if (arg1.empty()) return make_bot_embed_reply("Error", 15158332, "Usage: `!banfp <hwid_or_hw_fp>`", is_slash);
        std::string q = bot_lower(arg1);
        size_t hit = 0;
        std::string target_fp = arg1;
        EnterCriticalSection(&g_lock);
        for (const auto& s : g_sessions) {
            if (!s.hw_fp.empty() && (bot_lower(s.hwid).find(q) == 0 || bot_lower(s.hw_fp).find(q) == 0 || bot_lower(s.anchor).find(q) == 0)) {
                target_fp = s.hw_fp;
                break;
            }
        }
        g_revoked_fps.insert(target_fp);
        for (auto& s : g_sessions) {
            if (s.hw_fp == target_fp || bot_lower(s.hwid).find(q) == 0) {
                s.revoked = true;
                if (!s.hwid.empty()) g_revoked_hwids.insert(s.hwid);
                if (!s.anchor.empty()) g_revoked_anchors.insert(s.anchor);
                if (!s.dc_id.empty()) g_revoked_dc.insert(s.dc_id);
                ++hit;
            }
        }
        save_revoked_state_locked();
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("Physical Hardware FP Banned", 15158332,
                                    "Banned Hardware FP `" + target_fp.substr(0, 24) + "...` + `" + std::to_string(hit) + "` linked sessions.", is_slash);
    }

    if (cmd == "unbanfp") {
        if (arg1.empty()) return make_bot_embed_reply("Error", 15158332, "Usage: `!unbanfp <hwid_or_hw_fp>`", is_slash);
        std::string q = bot_lower(arg1);
        std::string target_fp = arg1;
        EnterCriticalSection(&g_lock);
        for (const auto& s : g_sessions) {
            if (!s.hw_fp.empty() && (bot_lower(s.hwid).find(q) == 0 || bot_lower(s.hw_fp).find(q) == 0 || bot_lower(s.anchor).find(q) == 0)) {
                target_fp = s.hw_fp;
                break;
            }
        }
        g_revoked_fps.erase(target_fp);
        for (auto& s : g_sessions) {
            if (s.hw_fp == target_fp || bot_lower(s.hwid).find(q) == 0) {
                s.revoked = false; s.spoof_count = 0; s.prev_hwid.clear(); s.spoof_reason.clear();
                if (!s.hwid.empty()) { g_revoked_hwids.erase(s.hwid); g_unbanned_hwids.insert(s.hwid); }
                if (!s.anchor.empty()) g_revoked_anchors.erase(s.anchor);
                if (!s.dc_id.empty()) g_revoked_dc.erase(s.dc_id);
            }
        }
        save_revoked_state_locked();
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("Hardware FP Unbanned", 5763719, "Restored Hardware FP `" + target_fp.substr(0, 24) + "...`.", is_slash);
    }

    if (cmd == "spoofs") {
        std::vector<SessionInfo> list;
        EnterCriticalSection(&g_lock);
        for (const auto& s : g_sessions) if (s.spoof_count > 0 || !s.prev_hwid.empty()) list.push_back(s);
        LeaveCriticalSection(&g_lock);
        if (list.empty()) return make_bot_embed_reply("HWID Spoof Log", 5763719, "No HWID spoof attempts detected yet.", is_slash);
        std::string desc;
        for (size_t i = list.size(); i > 0 && (list.size() - i) < 12; --i) {
            const auto& s = list[i - 1];
            desc += "• **" + (s.user.empty() ? "?" : s.user) + "@" + (s.pc.empty() ? "?" : s.pc) + "** | DC: " +
                    (!s.dc_id.empty() ? ("<@" + s.dc_id + ">") : (s.dc_user.empty() ? "-" : s.dc_user)) +
                    " | IP `" + s.ip + "`\n  Prev `" + (s.prev_hwid.empty() ? "-" : s.prev_hwid) + "` -> New `" + s.hwid + "` (" + s.spoof_reason + ")\n";
        }
        return make_bot_embed_reply("Detected HWID Spoofers", 15158332, desc.substr(0, 3900), is_slash);
    }

    if (cmd == "bandc") {
        if (arg1.empty()) return make_bot_embed_reply("Error", 15158332, "Usage: `!bandc <discord_id_or_user>`", is_slash);
        std::string dc = arg1;
        if (dc.rfind("<@", 0) == 0) {
            std::string d;
            for (char c : dc) if (c >= '0' && c <= '9') d.push_back(c);
            if (!d.empty()) dc = d;
        }
        size_t hit = 0;
        EnterCriticalSection(&g_lock);
        std::string target_id = dc;
        for (const auto& s : g_sessions) {
            if (!s.dc_id.empty() && (_stricmp(s.dc_user.c_str(), dc.c_str()) == 0 || s.dc_id == dc)) { target_id = s.dc_id; break; }
        }
        g_revoked_dc.insert(target_id);
        for (auto& s : g_sessions) {
            if (s.dc_id == target_id || _stricmp(s.dc_user.c_str(), dc.c_str()) == 0) {
                s.revoked = true;
                if (!s.hwid.empty()) g_revoked_hwids.insert(s.hwid);
                if (!s.anchor.empty()) g_revoked_anchors.insert(s.anchor);
                ++hit;
            }
        }
        save_revoked_state_locked();
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("Discord Account Banned", 15158332,
                                    "Banned Discord ID <@" + target_id + "> (`" + target_id + "`). Linked sessions banned: `" + std::to_string(hit) + "`.", is_slash);
    }

    if (cmd == "unbandc") {
        if (arg1.empty()) return make_bot_embed_reply("Error", 15158332, "Usage: `!unbandc <discord_id_or_user>`", is_slash);
        std::string dc = arg1;
        if (dc.rfind("<@", 0) == 0) {
            std::string d;
            for (char c : dc) if (c >= '0' && c <= '9') d.push_back(c);
            if (!d.empty()) dc = d;
        }
        EnterCriticalSection(&g_lock);
        std::string target_id = dc;
        for (const auto& s : g_sessions) {
            if (!s.dc_id.empty() && (_stricmp(s.dc_user.c_str(), dc.c_str()) == 0 || s.dc_id == dc)) { target_id = s.dc_id; break; }
        }
        g_revoked_dc.erase(target_id);
        for (auto& s : g_sessions) {
            if (s.dc_id == target_id || _stricmp(s.dc_user.c_str(), dc.c_str()) == 0) {
                s.revoked = false;
                if (!s.hwid.empty()) { g_revoked_hwids.erase(s.hwid); g_unbanned_hwids.insert(s.hwid); }
                if (!s.anchor.empty()) g_revoked_anchors.erase(s.anchor);
            }
        }
        save_revoked_state_locked();
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("Discord Account Unbanned", 5763719, "Restored Discord ID <@" + target_id + "> (`" + target_id + "`).", is_slash);
    }

    if (cmd == "lockdown") {
        std::string mode = bot_lower(arg1);
        EnterCriticalSection(&g_lock);
        if (mode == "on" || mode == "true" || mode == "1") { g_lockdown = true; save_revoked_state_locked(); }
        else if (mode == "off" || mode == "false" || mode == "0") { g_lockdown = false; save_revoked_state_locked(); }
        bool cur = g_lockdown;
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("Global Lockdown Mode", cur ? 15158332 : 5763719,
                                    std::string("Global loader lockdown is now **") + (cur ? "ENABLED (all check-ins blocked)" : "DISABLED (normal access)") + "**.", is_slash);
    }

    if (cmd == "wipe") {
        if (arg1.empty()) return make_bot_embed_reply("Error", 15158332, "Usage: `!wipe <hwid>`", is_slash);
        const std::string hwid = resolve_hwid_arg(arg1);
        EnterCriticalSection(&g_lock);
        g_revoked_hwids.insert(hwid);
        g_kill_hwids.insert(hwid);
        for (auto& s : g_sessions) {
            if (s.hwid == hwid) {
                s.revoked = true; s.kill_ordered = true;
                if (!s.anchor.empty()) g_revoked_anchors.insert(s.anchor);
                if (!s.hw_fp.empty()) g_revoked_fps.insert(s.hw_fp);
                if (!s.dc_id.empty()) g_revoked_dc.insert(s.dc_id);
            }
        }
        save_revoked_state_locked();
        LeaveCriticalSection(&g_lock);
        return make_bot_embed_reply("Remote Wipe + Ban Queued", 15158332, "Banned HWID/Anchor/Discord & queued instant KILL for `" + hwid + "`.", is_slash);
    }

    if (cmd == "revkey") {
        if (arg1.empty()) return make_bot_embed_reply("Revoke Key Error", 15158332, "Usage: `!revkey <key_tag>`", is_slash);
        EnterCriticalSection(&g_lock);
        g_revoked_keys.insert(arg1);
        for (auto& s : g_sessions) if (s.key_tag == arg1) s.revoked = true;
        save_revoked_state_locked();
        LeaveCriticalSection(&g_lock);
        t_suppress_log_discord = true;
        log_event("admin revoked key %s (via Discord)", arg1.c_str());
        t_suppress_log_discord = false;
        return make_bot_embed_reply("Key Revoked", 15158332, "Revoked key `" + arg1 + "`.", false);
    }

    if (cmd == "unrevkey") {
        if (arg1.empty()) return make_bot_embed_reply("Unrevoke Key Error", 15158332, "Usage: `!unrevkey <key_tag>`", is_slash);
        EnterCriticalSection(&g_lock);
        g_revoked_keys.erase(arg1);
        for (auto& s : g_sessions) {
            if (s.key_tag == arg1 && !g_revoked_hwids.count(s.hwid) && !g_kill_hwids.count(s.hwid)) {
                s.revoked = false; s.kill_ordered = false; s.guard_tier = 0; s.guard_flags = 0;
                if (!s.hwid.empty()) g_unbanned_hwids.insert(s.hwid);
            }
        }
        save_revoked_state_locked();
        LeaveCriticalSection(&g_lock);
        t_suppress_log_discord = true;
        log_event("admin unrevoked key %s (via Discord)", arg1.c_str());
        t_suppress_log_discord = false;
        return make_bot_embed_reply("Key Unrevoked", 5763719, "Unrevoked key `" + arg1 + "`.", false);
    }

    if (cmd == "kill") {
        if (arg1.empty()) return make_bot_embed_reply("Kill Error", 15158332, "Usage: `!kill <hwid>`", is_slash);
        const std::string hwid = resolve_hwid_arg(arg1);
        EnterCriticalSection(&g_lock);
        g_kill_hwids.insert(hwid);
        for (auto& s : g_sessions) if (s.hwid == hwid) s.kill_ordered = true;
        LeaveCriticalSection(&g_lock);
        t_suppress_log_discord = true;
        log_event("admin ordered KILL for HWID %.16s (via Discord)", hwid.c_str());
        t_suppress_log_discord = false;
        return make_bot_embed_reply("KILL Ordered", 15158332, "Queued remote KILL for HWID `" + hwid + "`.", false);
    }

    if (cmd == "motd") {
        if (arg1.empty()) {
            EnterCriticalSection(&g_lock);
            std::string cur = g_motd;
            LeaveCriticalSection(&g_lock);
            return make_bot_embed_reply("Current MOTD", 5793266,
                                        "Current banner: `" + (cur.empty() ? std::string("(none)") : cur) + "`\nUse `/motd <text>` or `/motd clear`.", is_slash);
        }
        const std::string next = (_stricmp(arg1.c_str(), "clear") == 0 || _stricmp(arg1.c_str(), "none") == 0) ? "" : arg1;
        EnterCriticalSection(&g_lock);
        g_motd = next;
        LeaveCriticalSection(&g_lock);
        t_suppress_log_discord = true;
        log_event("admin set motd: %s (via Discord)", next.empty() ? "(cleared)" : next.c_str());
        t_suppress_log_discord = false;
        return make_bot_embed_reply("MOTD Updated", 5763719,
                                    next.empty() ? "Loader MOTD cleared." : ("Loader MOTD set to:\n`" + next + "`"), is_slash);
    }

    return {};
}

static void discord_register_slash_commands(const std::string& app_id, const std::string& token) {
    if (app_id.empty() || token.empty()) return;
    static const char* kSlashPayload =
        "["
        "{\"name\":\"genkey\",\"description\":\"Generate a new Vault license key\",\"options\":["
          "{\"name\":\"plan\",\"description\":\"Duration plan\",\"type\":3,\"required\":true,\"choices\":["
            "{\"name\":\"1 Hour\",\"value\":\"1h\"},"
            "{\"name\":\"1 Day\",\"value\":\"1d\"},"
            "{\"name\":\"7 Days\",\"value\":\"7d\"},"
            "{\"name\":\"30 Days\",\"value\":\"30d\"},"
            "{\"name\":\"90 Days\",\"value\":\"90d\"},"
            "{\"name\":\"365 Days\",\"value\":\"365d\"},"
            "{\"name\":\"Lifetime\",\"value\":\"lifetime\"}"
          "]},"
          "{\"name\":\"label\",\"description\":\"Customer / note label\",\"type\":3,\"required\":false},"
          "{\"name\":\"hwid\",\"description\":\"Optional 64-hex HWID lock\",\"type\":3,\"required\":false}"
        "]},"
        "{\"name\":\"sessions\",\"description\":\"Show live/recent sessions, Discord users & spoofs\",\"options\":["
          "{\"name\":\"filter\",\"description\":\"Filter sessions\",\"type\":3,\"required\":false,\"choices\":["
            "{\"name\":\"All\",\"value\":\"all\"},"
            "{\"name\":\"Online Only\",\"value\":\"online\"},"
            "{\"name\":\"Banned / Killed\",\"value\":\"banned\"},"
            "{\"name\":\"Spoofers Only\",\"value\":\"spoofs\"}"
          "]}"
        "]},"
        "{\"name\":\"stats\",\"description\":\"Show live telemetry summary, Discord users, bans & lockdown\"},"
        "{\"name\":\"keys\",\"description\":\"Show vault key slots, seen keys & revoked keys\"},"
        "{\"name\":\"kick\",\"description\":\"Remove a session by HWID, Discord, user or session ID\",\"options\":["
          "{\"name\":\"target\",\"description\":\"HWID, Discord ID/@user, user@pc, or session ID\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"purge\",\"description\":\"Clear all offline sessions (>5m)\"},"
        "{\"name\":\"version\",\"description\":\"Show current signed release hash and connected loader versions\"},"
        "{\"name\":\"log\",\"description\":\"Show recent C2 activity log entries\",\"options\":["
          "{\"name\":\"count\",\"description\":\"Number of lines (1-50)\",\"type\":4,\"required\":false}"
        "]},"
        "{\"name\":\"revoked\",\"description\":\"Show revoked HWIDs, revoked keys, and kill list\"},"
        "{\"name\":\"ban\",\"description\":\"Ban by HWID, Discord ID/@user, user@pc or IP (+ Anchor/FP)\",\"options\":["
          "{\"name\":\"hwid\",\"description\":\"HWID prefix, Discord ID/@user, user@pc, or IP\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"unban\",\"description\":\"Unban by HWID, Discord ID/@user, user@pc or IP (+ linked key)\",\"options\":["
          "{\"name\":\"hwid\",\"description\":\"HWID prefix, Discord ID/@user, user@pc, or IP\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"revkey\",\"description\":\"Revoke a key tag\",\"options\":["
          "{\"name\":\"key_tag\",\"description\":\"Key tag (e.g. SLTN-XXXX)\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"unrevkey\",\"description\":\"Unrevoke a key tag\",\"options\":["
          "{\"name\":\"key_tag\",\"description\":\"Key tag (e.g. SLTN-XXXX)\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"kill\",\"description\":\"Send remote KILL signal by HWID, Discord ID/@user, or user@pc\",\"options\":["
          "{\"name\":\"hwid\",\"description\":\"HWID prefix, Discord ID/@user, or user@pc\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"motd\",\"description\":\"View, update, or clear loader MOTD notice\",\"options\":["
          "{\"name\":\"text\",\"description\":\"Notice message (or 'clear', omit to view)\",\"type\":3,\"required\":false}"
        "]},"
        "{\"name\":\"whois\",\"description\":\"Lookup user dossier by HWID, Discord, IP, user or key\",\"options\":["
          "{\"name\":\"query\",\"description\":\"HWID, Discord ID/user, IP or key\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"discord\",\"description\":\"Find Discord user attached to an HWID, IP, PC or key\",\"options\":["
          "{\"name\":\"query\",\"description\":\"HWID, IP, PC, username or key\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"banfp\",\"description\":\"Ban underlying Silicon/Monitor FP (blocks new Windows users/spoofs)\",\"options\":["
          "{\"name\":\"hwid\",\"description\":\"HWID or Hardware FP prefix\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"unbanfp\",\"description\":\"Unban underlying Silicon/Monitor FP\",\"options\":["
          "{\"name\":\"hwid\",\"description\":\"HWID or Hardware FP prefix\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"spoofs\",\"description\":\"List all detected HWID spoofing & ban evasion attempts\"},"
        "{\"name\":\"vms\",\"description\":\"List all blocked Virtual Machine & tamper attempts\"},"
        "{\"name\":\"ip\",\"description\":\"Reverse-lookup an IP address across all sessions & Discord accounts\",\"options\":["
          "{\"name\":\"query\",\"description\":\"IP address or prefix\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"banip\",\"description\":\"Ban an IP address and revoke linked sessions\",\"options\":["
          "{\"name\":\"ip\",\"description\":\"IPv4/IPv6 address\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"unbanip\",\"description\":\"Unban an IP address\",\"options\":["
          "{\"name\":\"ip\",\"description\":\"IPv4/IPv6 address\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"findkey\",\"description\":\"Inspect full key status, linked sessions & Discord owner\",\"options\":["
          "{\"name\":\"key_tag\",\"description\":\"Key tag or label query\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"resethwid\",\"description\":\"Reset HWID & spoof locks for a customer license key\",\"options\":["
          "{\"name\":\"key_tag\",\"description\":\"Key tag or label query\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"note\",\"description\":\"Attach, view, or clear an admin note on a target\",\"options\":["
          "{\"name\":\"target\",\"description\":\"Discord ID/@user, HWID, Key, or IP\",\"type\":3,\"required\":true},"
          "{\"name\":\"text\",\"description\":\"Note text (or 'clear', omit to view)\",\"type\":3,\"required\":false}"
        "]},"
        "{\"name\":\"bandc\",\"description\":\"Ban a Discord user across all HWIDs/anchors\",\"options\":["
          "{\"name\":\"user\",\"description\":\"Discord ID or username\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"unbandc\",\"description\":\"Unban a Discord user (+ linked PCs)\",\"options\":["
          "{\"name\":\"user\",\"description\":\"Discord ID or username\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"lockdown\",\"description\":\"Toggle emergency global loader lockdown\",\"options\":["
          "{\"name\":\"mode\",\"description\":\"on, off, or status\",\"type\":3,\"required\":true,\"choices\":[{\"name\":\"ON\",\"value\":\"on\"},{\"name\":\"OFF\",\"value\":\"off\"},{\"name\":\"STATUS\",\"value\":\"status\"}]}"
        "]},"
        "{\"name\":\"trust\",\"description\":\"Whitelist a person so they are never flagged (omit to list)\",\"options\":["
          "{\"name\":\"target\",\"description\":\"Discord @user/ID, HWID, Key, or IP\",\"type\":3,\"required\":false}"
        "]},"
        "{\"name\":\"untrust\",\"description\":\"Remove a person from the trusted whitelist\",\"options\":["
          "{\"name\":\"target\",\"description\":\"Discord @user/ID, HWID, Key, or IP\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"wipe\",\"description\":\"Ban HWID/Anchor/Discord and force instant remote KILL\",\"options\":["
          "{\"name\":\"hwid\",\"description\":\"Target HWID\",\"type\":3,\"required\":true}"
        "]},"
        "{\"name\":\"help\",\"description\":\"Show all C2 Discord bot commands\"}"
        "]";
    std::string url = "https://discord.com/api/v10/applications/" + app_id + "/commands";
    DWORD st = 0;
    std::string resp;
    send_discord_http(L"PUT", url, "Bot " + token, kSlashPayload, &st, &resp, nullptr);
    printf("[discord-bot] registered slash commands (HTTP %lu)\n", (unsigned long)st);
    fflush(stdout);
}

struct DiscordHbCtx {
    HINTERNET hWs;
    DWORD interval_ms;
    LONG gen;
    volatile LONG stop;
    int64_t last_seq;
};

static DWORD WINAPI discord_hb_thread(LPVOID param) {
    DiscordHbCtx* ctx = static_cast<DiscordHbCtx*>(param);
    if (!ctx) return 0;
    DWORD elapsed = ctx->interval_ms; /* send first heartbeat reasonably quickly or on interval */
    while (!ctx->stop) {
        if (InterlockedCompareExchange(&g_dc_bot_gen, 0, 0) != ctx->gen) {
            WinHttpWebSocketClose(ctx->hWs, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, NULL, 0);
            break;
        }
        if (elapsed >= ctx->interval_ms) {
            elapsed = 0;
            std::string seq_str = (ctx->last_seq >= 0) ? std::to_string(ctx->last_seq) : "null";
            std::string hb = "{\"op\":1,\"d\":" + seq_str + "}";
            DWORD err = WinHttpWebSocketSend(ctx->hWs, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
                                             (PVOID)hb.data(), (DWORD)hb.size());
            if (err != NO_ERROR) break;
        }
        Sleep(250);
        elapsed += 250;
    }
    return 0;
}

static void handle_discord_prefix_message(const std::string& d_obj, const std::string& bot_uid,
                                        const std::string& allowed_ch, const std::string& token) {
    const std::string ch_id = json_unquote(json_top_value(d_obj, "channel_id"));
    if (ch_id.empty() || ch_id != allowed_ch) return;
    const std::string author = json_top_value(d_obj, "author");
    if (json_top_value(author, "bot") == "true") return;

    std::string content = json_unquote(json_top_value(d_obj, "content"));
    while (!content.empty() && (content.front() == ' ' || content.front() == '\t')) content.erase(content.begin());
    while (!content.empty() && (content.back() == ' ' || content.back() == '\t' || content.back() == '\r' || content.back() == '\n')) content.pop_back();
    if (content.empty()) return;

    if (!bot_uid.empty()) {
        std::string m1 = "<@" + bot_uid + ">";
        std::string m2 = "<@!" + bot_uid + ">";
        if (content.compare(0, m1.size(), m1) == 0) content = content.substr(m1.size());
        else if (content.compare(0, m2.size(), m2) == 0) content = content.substr(m2.size());
        while (!content.empty() && content.front() == ' ') content.erase(content.begin());
    }
    if (content.empty()) return;
    if (content[0] == '!' || content[0] == '.') content.erase(content.begin());
    else return;

    std::vector<std::string> toks;
    size_t p = 0;
    while (p < content.size()) {
        while (p < content.size() && (content[p] == ' ' || content[p] == '\t')) ++p;
        if (p >= content.size()) break;
        size_t e = p;
        while (e < content.size() && content[e] != ' ' && content[e] != '\t') ++e;
        toks.push_back(content.substr(p, e - p));
        p = e;
    }
    if (toks.empty()) return;

    const std::string cmd = bot_lower(toks[0]);
    std::string a1 = toks.size() > 1 ? toks[1] : "";
    std::string a2 = toks.size() > 2 ? toks[2] : "";
    std::string a3 = toks.size() > 3 ? toks[3] : "";
    if (cmd == "motd" && toks.size() > 1) {
        size_t sp = content.find(' ');
        if (sp != std::string::npos) {
            a1 = content.substr(sp + 1);
            while (!a1.empty() && a1.front() == ' ') a1.erase(a1.begin());
        }
    }

    const std::string reply_json = exec_bot_command(cmd, a1, a2, a3, false);
    if (!reply_json.empty()) {
        std::string url = "https://discord.com/api/v10/channels/" + ch_id + "/messages";
        send_discord_http(L"POST", url, "Bot " + token, reply_json, nullptr, nullptr, nullptr);
    }
}

static void handle_discord_interaction(const std::string& d_obj, const std::string& allowed_ch,
                                       const std::string& token) {
    const std::string iid = json_unquote(json_top_value(d_obj, "id"));
    const std::string itok = json_unquote(json_top_value(d_obj, "token"));
    std::string ch_id = json_unquote(json_top_value(d_obj, "channel_id"));
    if (ch_id.empty()) {
        std::string ch_obj = json_top_value(d_obj, "channel");
        if (!ch_obj.empty()) ch_id = json_unquote(json_top_value(ch_obj, "id"));
    }
    if (iid.empty() || itok.empty()) return;

    std::string reply_json;
    if (!allowed_ch.empty() && ch_id != allowed_ch) {
        reply_json = make_bot_embed_reply("Restricted Channel", 15158332,
                                          "Use C2 bot commands inside <#" + allowed_ch + ">.", true);
    } else {
        const std::string data_obj = json_top_value(d_obj, "data");
        const std::string cmd = json_unquote(json_top_value(data_obj, "name"));
        const std::string opts = json_top_value(data_obj, "options");
        std::string a1, a2, a3;
        if (cmd == "genkey") {
            a1 = extract_interaction_option(opts, "plan");
            a2 = extract_interaction_option(opts, "label");
            a3 = extract_interaction_option(opts, "hwid");
        } else if (cmd == "sessions") {
            a1 = extract_interaction_option(opts, "filter");
        } else if (cmd == "kick") {
            a1 = extract_interaction_option(opts, "target");
        } else if (cmd == "log") {
            a1 = extract_interaction_option(opts, "count");
        } else if (cmd == "ban" || cmd == "unban" || cmd == "kill" || cmd == "wipe" || cmd == "banfp" || cmd == "unbanfp") {
            a1 = extract_interaction_option(opts, "hwid");
        } else if (cmd == "whois" || cmd == "discord") {
            a1 = extract_interaction_option(opts, "query");
        } else if (cmd == "bandc" || cmd == "unbandc") {
            a1 = extract_interaction_option(opts, "user");
        } else if (cmd == "lockdown") {
            a1 = extract_interaction_option(opts, "mode");
        } else if (cmd == "revkey" || cmd == "unrevkey") {
            a1 = extract_interaction_option(opts, "key_tag");
        } else if (cmd == "motd") {
            a1 = extract_interaction_option(opts, "text");
        }
        reply_json = exec_bot_command(cmd, a1, a2, a3, true);
        if (reply_json.empty()) {
            reply_json = make_bot_embed_reply("Unknown Command", 15158332, "Unrecognized slash command.", true);
        }
    }

    const std::string cb_body = "{\"type\":4,\"data\":" + reply_json + "}";
    const std::string url = "https://discord.com/api/v10/interactions/" + iid + "/" + itok + "/callback";
    (void)token;
    send_discord_http(L"POST", url, "", cb_body, nullptr, nullptr, nullptr);
}

static DWORD WINAPI discord_gateway_thread(LPVOID) {
    DWORD intents = 33281; /* GUILDS | GUILD_MESSAGES | MESSAGE_CONTENT */
    for (;;) {
        std::string tok, ch;
        const LONG gen = InterlockedCompareExchange(&g_dc_bot_gen, 0, 0);
        EnterCriticalSection(&g_lock);
        tok = g_discord_bot_token;
        ch = g_discord_channel_id;
        LeaveCriticalSection(&g_lock);

        if (tok.empty() || ch.empty()) {
            Sleep(2000);
            continue;
        }

        HINTERNET hSes = WinHttpOpen(L"solutions-bot/2.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, NULL, NULL, 0);
        HINTERNET hCon = NULL, hReq = NULL, hWs = NULL;
        DWORD close_status = 0;

        if (hSes) {
            WinHttpSetTimeouts(hSes, 8000, 10000, 8000, 0);
            hCon = WinHttpConnect(hSes, L"gateway.discord.gg", INTERNET_DEFAULT_HTTPS_PORT, 0);
        }
        if (hCon) {
            hReq = WinHttpOpenRequest(hCon, L"GET", L"/?v=10&encoding=json", NULL, WINHTTP_NO_REFERER,
                                      WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        }
        if (hReq) {
            WinHttpSetOption(hReq, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0);
            if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, NULL, 0, 0, 0) &&
                WinHttpReceiveResponse(hReq, NULL)) {
                hWs = WinHttpWebSocketCompleteUpgrade(hReq, 0);
            }
            WinHttpCloseHandle(hReq);
            hReq = NULL;
        }

        if (hWs) {
            EnterCriticalSection(&g_ws_cs);
            g_active_bot_ws = hWs;
            LeaveCriticalSection(&g_ws_cs);

            printf("[discord-bot] Gateway connected (intents=%lu)\n", (unsigned long)intents);
            fflush(stdout);

            DiscordHbCtx hb_ctx{ hWs, 41250, gen, 0, -1 };
            HANDLE hHb = NULL;
            std::string bot_uid;
            std::string frame_buf;
            char rx[8192];

            for (;;) {
                if (InterlockedCompareExchange(&g_dc_bot_gen, 0, 0) != gen) break;
                DWORD got = 0;
                WINHTTP_WEB_SOCKET_BUFFER_TYPE btype{};
                DWORD err = WinHttpWebSocketReceive(hWs, rx, sizeof(rx), &got, &btype);
                if (err != NO_ERROR) break;
                if (btype == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) {
                    USHORT cs = 0;
                    DWORD rlen = 0;
                    BYTE rbuf[128]{};
                    if (WinHttpWebSocketQueryCloseStatus(hWs, &cs, rbuf, sizeof(rbuf), &rlen) == NO_ERROR)
                        close_status = cs;
                    break;
                }
                if (got > 0) frame_buf.append(rx, got);
                if (btype == WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE ||
                    btype == WINHTTP_WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE) {
                    if (frame_buf.size() > 512 * 1024) { frame_buf.clear(); break; }
                    continue;
                }

                std::string msg = std::move(frame_buf);
                frame_buf.clear();

                const std::string op_s = json_top_value(msg, "op");
                const int op = op_s.empty() ? -1 : atoi(op_s.c_str());
                const std::string s_val = json_top_value(msg, "s");
                if (!s_val.empty() && s_val != "null") hb_ctx.last_seq = _atoi64(s_val.c_str());

                if (op == 10) {
                    const std::string d_obj = json_top_value(msg, "d");
                    const std::string iv_s = json_top_value(d_obj, "heartbeat_interval");
                    DWORD iv = iv_s.empty() ? 41250 : (DWORD)_atoi64(iv_s.c_str());
                    if (iv < 5000) iv = 5000;
                    hb_ctx.interval_ms = iv;
                    if (!hHb) hHb = CreateThread(NULL, 0, discord_hb_thread, &hb_ctx, 0, NULL);

                    const std::string ident =
                        "{\"op\":2,\"d\":{\"token\":\"" + json_escape(tok) + "\","
                        "\"intents\":" + std::to_string(intents) + ","
                        "\"properties\":{\"os\":\"windows\",\"browser\":\"solutions-c2\",\"device\":\"solutions-c2\"}}}";
                    WinHttpWebSocketSend(hWs, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
                                         (PVOID)ident.data(), (DWORD)ident.size());
                } else if (op == 1) {
                    std::string seq_str = (hb_ctx.last_seq >= 0) ? std::to_string(hb_ctx.last_seq) : "null";
                    std::string hb = "{\"op\":1,\"d\":" + seq_str + "}";
                    WinHttpWebSocketSend(hWs, WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
                                         (PVOID)hb.data(), (DWORD)hb.size());
                } else if (op == 7 || op == 9) {
                    break;
                } else if (op == 0) {
                    const std::string t = json_unquote(json_top_value(msg, "t"));
                    const std::string d_obj = json_top_value(msg, "d");
                    if (t == "READY") {
                        const std::string u_obj = json_top_value(d_obj, "user");
                        const std::string app_obj = json_top_value(d_obj, "application");
                        bot_uid = json_unquote(json_top_value(u_obj, "id"));
                        std::string app_id = json_unquote(json_top_value(app_obj, "id"));
                        if (app_id.empty()) app_id = bot_uid;
                        discord_register_slash_commands(app_id, tok);
                    } else if (t == "MESSAGE_CREATE") {
                        handle_discord_prefix_message(d_obj, bot_uid, ch, tok);
                    } else if (t == "INTERACTION_CREATE") {
                        handle_discord_interaction(d_obj, ch, tok);
                    }
                }
            }

            InterlockedExchange(&hb_ctx.stop, 1);
            if (hHb) {
                WaitForSingleObject(hHb, 1500);
                CloseHandle(hHb);
            }
            EnterCriticalSection(&g_ws_cs);
            g_active_bot_ws = NULL;
            LeaveCriticalSection(&g_ws_cs);
            WinHttpCloseHandle(hWs);
        }
        if (hCon) WinHttpCloseHandle(hCon);
        if (hSes) WinHttpCloseHandle(hSes);

        if (close_status == 4014 && intents != 513) {
            printf("[discord-bot] Gateway closed 4014 (Message Content Intent off) - falling back to intents=513 (Slash + @mention mode)\n");
            fflush(stdout);
            intents = 513;
            Sleep(1000);
            continue;
        }
        if (InterlockedCompareExchange(&g_dc_bot_gen, 0, 0) != gen) {
            intents = 33281;
            continue;
        }
        Sleep(5000);
    }
    return 0;
}

/* ---- request router ---- */

static DWORD WINAPI client_worker(LPVOID param) {
    SOCKET cli = (SOCKET)(uintptr_t)param;
    sockaddr_in peer{};
    int plen = sizeof(peer);
    char ipbuf[64] = "unknown";
    if (getpeername(cli, (sockaddr*)&peer, &plen) == 0)
        inet_ntop(AF_INET, &peer.sin_addr, ipbuf, sizeof(ipbuf));

    DWORD rcv_to = 3000;
    setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, (const char*)&rcv_to, sizeof(rcv_to));

    std::string req;
    req.reserve(4096);
    char buf[2048];
    size_t hdr_end = std::string::npos;
    int content_len = 0;

    while (req.size() < 65536) {
        int n = recv(cli, buf, sizeof(buf), 0);
        if (n <= 0) break;
        req.append(buf, (size_t)n);
        if (hdr_end == std::string::npos) {
            hdr_end = req.find("\r\n\r\n");
            if (hdr_end != std::string::npos) {
                std::string hdrs = req.substr(0, hdr_end);
                for (char& c : hdrs) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
                size_t cl = hdrs.find("content-length:");
                if (cl != std::string::npos) {
                    content_len = atoi(hdrs.c_str() + cl + 15);
                    if (content_len < 0) content_len = 0;
                    if (content_len > 32768) content_len = 32768;
                }
                if ((int)(req.size() - (hdr_end + 4)) >= content_len) break;
            }
        } else {
            if ((int)(req.size() - (hdr_end + 4)) >= content_len) break;
        }
    }

    if (hdr_end == std::string::npos) {
        closesocket(cli);
        return 0;
    }

    size_t sp1 = req.find(' ');
    size_t sp2 = (sp1 != std::string::npos) ? req.find(' ', sp1 + 1) : std::string::npos;
    if (sp1 == std::string::npos || sp2 == std::string::npos) {
        send_http(cli, 400, "text/plain", "Bad Request");
        closesocket(cli);
        return 0;
    }
    const std::string method = req.substr(0, sp1);
    const std::string path   = req.substr(sp1 + 1, sp2 - sp1 - 1);
    const std::string raw_hdrs = req.substr(0, hdr_end);
    const std::string body   = (hdr_end + 4 < req.size()) ? req.substr(hdr_end + 4) : std::string();

    /* --- unauthenticated endpoints --- */
    if (method == "POST" && path == "/api/login") {
        std::string pw = json_get_str(body, "password");
        while (!pw.empty() && (pw.front() == ' ' || pw.front() == '\t')) pw.erase(pw.begin());
        while (!pw.empty() && (pw.back() == ' ' || pw.back() == '\t' || pw.back() == '\r' || pw.back() == '\n')) pw.pop_back();
        const std::string disk_pw = load_or_create_password(nullptr);
        if (ct_equal_str(pw, g_admin_password) || (!disk_pw.empty() && ct_equal_str(pw, disk_pw))) {
            const std::string tok = random_hex(24);
            EnterCriticalSection(&g_lock);
            g_admin_tokens.insert(tok);
            LeaveCriticalSection(&g_lock);
            log_event("admin login from %s", ipbuf);
            send_http(cli, 200, "application/json", "{\"ok\":true}",
                      "Set-Cookie: sltn_admin=" + tok + "; HttpOnly; SameSite=Lax; Path=/\r\n");
        } else {
            log_event("failed login attempt from %s", ipbuf);
            send_http(cli, 401, "application/json", "{\"error\":\"invalid password\"}");
        }
    } else if (method == "POST" && path == "/api/logout") {
        const std::string tok = extract_cookie(raw_hdrs, "sltn_admin");
        if (!tok.empty()) {
            EnterCriticalSection(&g_lock);
            g_admin_tokens.erase(tok);
            LeaveCriticalSection(&g_lock);
        }
        send_http(cli, 200, "application/json", "{\"ok\":true}",
                  "Set-Cookie: sltn_admin=deleted; HttpOnly; SameSite=Strict; Path=/; Max-Age=0\r\n");
    } else if (method == "POST" && path == "/api/checkin") {
        send_http(cli, 200, "application/json", handle_checkin(body, ipbuf));
    } else if (method == "POST" && path == "/api/heartbeat") {
        send_http(cli, 200, "application/json", handle_heartbeat(body, ipbuf));
    } else if (method == "POST" && path == "/api/slot") {
        send_http(cli, 200, "application/json", handle_slot_lookup(body));
    } else if (method == "GET" && path == "/api/version") {
        send_http(cli, 200, "application/json", handle_version_manifest());
    } else if (method == "GET" && (path.rfind("/api/download/", 0) == 0 || path.rfind("/api/download?file=", 0) == 0)) {
        const std::string req_name = (path.rfind("/api/download/", 0) == 0)
            ? path.substr(14)
            : path.substr(19);
        wchar_t fpath[MAX_PATH]{};
        const char* cname = nullptr;
        std::vector<uint8_t> fbytes;
        if (resolve_release_file(req_name.c_str(), fpath, &cname) && read_file_bytes(fpath, fbytes)) {
            send_bytes_http(cli, "application/octet-stream", fbytes);
        } else {
            send_http(cli, 404, "text/plain", "Not Found");
        }
    } else if (method == "GET" && (path == "/" || path == "/index.html")) {
        if (!is_authorized(raw_hdrs))
            send_http(cli, 200, "text/html; charset=utf-8", kLoginHtml);
        else
            send_http(cli, 200, "text/html; charset=utf-8", kDashboardHtml);

    /* --- authenticated endpoints --- */
    } else if (!is_authorized(raw_hdrs)) {
        send_http(cli, 401, "application/json", "{\"error\":\"unauthorized\"}");
    } else if (method == "GET" && path == "/api/sessions") {
        send_http(cli, 200, "application/json", build_sessions_json());
    } else if (method == "GET" && path == "/api/log") {
        send_http(cli, 200, "application/json", build_log_json());
    } else if (method == "GET" && path == "/api/revoked_keys") {
        send_http(cli, 200, "application/json", build_revoked_keys_json());
    } else if (method == "POST" && path == "/api/genkey") {
        send_http(cli, 200, "application/json", handle_genkey(body));
    } else if (method == "POST" && path == "/api/motd") {
        const std::string m = json_get_str(body, "motd");
        EnterCriticalSection(&g_lock);
        g_motd = m;
        LeaveCriticalSection(&g_lock);
        log_event("admin updated loader notice");
        send_http(cli, 200, "application/json", "{\"ok\":true}");
    } else if (method == "POST" && path == "/api/revoke") {
        const std::string hwid = json_get_str(body, "hwid");
        if (!hwid.empty()) {
            EnterCriticalSection(&g_lock);
            g_revoked_hwids.insert(hwid);
            for (auto& s : g_sessions) {
                if (s.hwid == hwid) {
                    s.revoked = true;
                    if (!s.anchor.empty()) g_revoked_anchors.insert(s.anchor);
                    if (!s.hw_fp.empty()) g_revoked_fps.insert(s.hw_fp);
                    if (!s.dc_id.empty()) g_revoked_dc.insert(s.dc_id);
                }
            }
            save_revoked_state_locked();
            LeaveCriticalSection(&g_lock);
            log_event("admin revoked HWID %.16s", hwid.c_str());
        }
        send_http(cli, 200, "application/json", "{\"ok\":true}");
    } else if (method == "POST" && path == "/api/unrevoke") {
        std::string hwid = json_get_str(body, "hwid");
        if (hwid.size() > 16) hwid.resize(16);
        std::vector<std::string> cleared_keys;
        if (!hwid.empty()) {
            EnterCriticalSection(&g_lock);
            g_revoked_hwids.erase(hwid);
            g_kill_hwids.erase(hwid);
            g_unbanned_hwids.insert(hwid);
            for (auto& s : g_sessions) {
                if (s.hwid == hwid || s.prev_hwid == hwid) {
                    g_revoked_hwids.erase(s.hwid);
                    g_kill_hwids.erase(s.hwid);
                    if (!s.hwid.empty()) g_unbanned_hwids.insert(s.hwid);
                    if (!s.anchor.empty()) g_revoked_anchors.erase(s.anchor);
                    if (!s.hw_fp.empty()) g_revoked_fps.erase(s.hw_fp);
                    if (!s.dc_id.empty()) g_revoked_dc.erase(s.dc_id);
                    if (!s.key_tag.empty() && g_revoked_keys.erase(s.key_tag) > 0) {
                        cleared_keys.push_back(s.key_tag);
                    }
                    s.revoked = false;
                    s.kill_ordered = false;
                    s.guard_tier = 0;
                    s.guard_flags = 0;
                    s.spoof_count = 0;
                }
            }
            for (const auto& k : cleared_keys) {
                for (auto& s : g_sessions) {
                    if (s.key_tag == k && !g_revoked_hwids.count(s.hwid) && !g_kill_hwids.count(s.hwid)) {
                        s.revoked = false;
                        s.guard_tier = 0;
                        s.guard_flags = 0;
                        if (!s.hwid.empty()) g_unbanned_hwids.insert(s.hwid);
                    }
                }
            }
            save_revoked_state_locked();
            LeaveCriticalSection(&g_lock);
            log_event("admin unbanned HWID %.16s%s", hwid.c_str(),
                      cleared_keys.empty() ? "" : " (cleared associated key)");
        }
        send_http(cli, 200, "application/json", "{\"ok\":true}");
    } else if (method == "POST" && path == "/api/revoke_key") {
        const std::string key_tag = json_get_str(body, "key_tag");
        if (!key_tag.empty()) {
            EnterCriticalSection(&g_lock);
            g_revoked_keys.insert(key_tag);
            for (auto& s : g_sessions) if (s.key_tag == key_tag) s.revoked = true;
            save_revoked_state_locked();
            LeaveCriticalSection(&g_lock);
            log_event("admin revoked key %s", key_tag.c_str());
        }
        send_http(cli, 200, "application/json", "{\"ok\":true}");
    } else if (method == "POST" && path == "/api/unrevoke_key") {
        const std::string key_tag = json_get_str(body, "key_tag");
        if (!key_tag.empty()) {
            EnterCriticalSection(&g_lock);
            g_revoked_keys.erase(key_tag);
            for (auto& s : g_sessions) {
                if (s.key_tag == key_tag && !g_revoked_hwids.count(s.hwid) && !g_kill_hwids.count(s.hwid)) {
                    s.revoked = false;
                    s.kill_ordered = false;
                    s.guard_tier = 0;
                    s.guard_flags = 0;
                    if (!s.hwid.empty()) g_unbanned_hwids.insert(s.hwid);
                }
            }
            save_revoked_state_locked();
            LeaveCriticalSection(&g_lock);
            log_event("admin unrevoked key %s", key_tag.c_str());
        }
        send_http(cli, 200, "application/json", "{\"ok\":true}");
    } else if (method == "GET" && path == "/api/discord") {
        std::string tok_copy, sum;
        EnterCriticalSection(&g_lock);
        tok_copy = g_discord_bot_token;
        if (!g_discord_bot_token.empty() && !g_discord_channel_id.empty())
            sum += "Bot ch=" + g_discord_channel_id;
        if (!g_discord_webhook.empty()) {
            if (!sum.empty()) sum += " + ";
            sum += "Webhook";
        }
        const bool cfg = !sum.empty();
        LeaveCriticalSection(&g_lock);
        std::string inv;
        if (!tok_copy.empty()) {
            DWORD st = 0; std::string me;
            if (send_discord_http(L"GET", "https://discord.com/api/v10/users/@me", "Bot " + tok_copy, "", &st, &me, nullptr)) {
                std::string bid = json_unquote(json_top_value(me, "id"));
                if (!bid.empty())
                    inv = "https://discord.com/oauth2/authorize?client_id=" + bid + "&permissions=274877975552&scope=bot%20applications.commands";
            }
        }
        send_http(cli, 200, "application/json",
                  std::string("{\"configured\":") + (cfg ? "true" : "false") +
                  ",\"summary\":\"" + json_escape(sum) + "\"" +
                  (!inv.empty() ? (",\"invite_url\":\"" + json_escape(inv) + "\"") : "") + "}");
    } else if (method == "POST" && path == "/api/discord") {
        const std::string wh = json_get_str(body, "webhook");
        std::string tok = json_get_str(body, "bot_token");
        const std::string ch = sanitize_discord_channel_id(json_get_str(body, "channel_id"));
        if (_strnicmp(tok.c_str(), "Bot ", 4) == 0) tok.erase(0, 4);
        EnterCriticalSection(&g_lock);
        if (!wh.empty()) g_discord_webhook = wh;
        else if (tok.empty() && ch.empty()) g_discord_webhook.clear();
        if (!tok.empty()) g_discord_bot_token = tok;
        if (!ch.empty()) g_discord_channel_id = ch;
        save_discord_config_locked();
        std::string tok_copy = g_discord_bot_token;
        std::string sum;
        if (!g_discord_bot_token.empty() && !g_discord_channel_id.empty()) sum += "Bot ch=" + g_discord_channel_id;
        if (!g_discord_webhook.empty()) { if (!sum.empty()) sum += " + "; sum += "Webhook"; }
        LeaveCriticalSection(&g_lock);
        std::string inv;
        if (!tok_copy.empty()) {
            DWORD st = 0; std::string me;
            if (send_discord_http(L"GET", "https://discord.com/api/v10/users/@me", "Bot " + tok_copy, "", &st, &me, nullptr)) {
                std::string bid = json_unquote(json_top_value(me, "id"));
                if (!bid.empty()) {
                    inv = "https://discord.com/oauth2/authorize?client_id=" + bid + "&permissions=274877975552&scope=bot%20applications.commands";
                    printf("[discord-bot] Invite URL: %s\n", inv.c_str());
                    fflush(stdout);
                }
            }
        }
        InterlockedIncrement(&g_dc_bot_gen);
        EnterCriticalSection(&g_ws_cs);
        if (g_active_bot_ws) WinHttpWebSocketClose(g_active_bot_ws, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, NULL, 0);
        LeaveCriticalSection(&g_ws_cs);
        log_event("admin updated Discord alert config (%s)", sum.empty() ? "cleared" : sum.c_str());
        send_http(cli, 200, "application/json",
                  "{\"ok\":true,\"summary\":\"" + json_escape(sum) + "\"" +
                  (!inv.empty() ? (",\"invite_url\":\"" + json_escape(inv) + "\"") : "") + "}");
    } else if (method == "POST" && path == "/api/discord_test") {
        std::string wh, tok, ch;
        EnterCriticalSection(&g_lock);
        wh = g_discord_webhook;
        tok = g_discord_bot_token;
        ch = g_discord_channel_id;
        LeaveCriticalSection(&g_lock);
        DWORD st = 0;
        bool sent = false;
        const std::string j = "{\"username\":\"solutions Guard\",\"embeds\":[{\"title\":\"Test Alert — Connected\",\"color\":5763719,\"description\":\"Discord tamper alerts are active.\"}]}";
        if (!tok.empty() && !ch.empty()) {
            sent = send_discord_https_post("https://discord.com/api/v10/channels/" + ch + "/messages", "Bot " + tok, j, &st) || sent;
        }
        if (!wh.empty()) {
            sent = send_discord_https_post(wh, "", j, &st) || sent;
        }
        send_http(cli, 200, "application/json",
                  std::string("{\"ok\":") + (sent ? "true" : "false") + ",\"status\":" + std::to_string(st) + "}");
    } else if (method == "POST" && path == "/api/kill") {
        const std::string hwid = json_get_str(body, "hwid");
        if (!hwid.empty()) {
            EnterCriticalSection(&g_lock);
            g_kill_hwids.insert(hwid);
            for (auto& s : g_sessions) if (s.hwid == hwid) s.kill_ordered = true;
            LeaveCriticalSection(&g_lock);
            log_event("admin ordered KILL for HWID %.16s", hwid.c_str());
        }
        send_http(cli, 200, "application/json", "{\"ok\":true}");
    } else if (method == "POST" && path == "/api/kick") {
        const std::string sid = json_get_str(body, "id");
        if (!sid.empty()) {
            EnterCriticalSection(&g_lock);
            for (auto it = g_sessions.begin(); it != g_sessions.end(); ++it) {
                if (it->id == sid) { g_sessions.erase(it); break; }
            }
            LeaveCriticalSection(&g_lock);
            log_event("admin kicked session %s", sid.c_str());
        }
        send_http(cli, 200, "application/json", "{\"ok\":true}");
    } else if (method == "POST" && path == "/api/clear_dead") {
        const int64_t now = (int64_t)time(NULL);
        int cleared = 0;
        EnterCriticalSection(&g_lock);
        for (auto it = g_sessions.begin(); it != g_sessions.end(); ) {
            if ((now - it->last_seen) > 300) { it = g_sessions.erase(it); ++cleared; }
            else ++it;
        }
        LeaveCriticalSection(&g_lock);
        log_event("admin cleared %d dead sessions", cleared);
        send_http(cli, 200, "application/json", "{\"ok\":true,\"cleared\":" + std::to_string(cleared) + "}");

    } else {
        send_http(cli, 404, "text/plain", "Not Found");
    }

    closesocket(cli);
    return 0;
}

/* ---- main ---- */

int main(int argc, char** argv) {
    int port = 8080;
    const char* cli_pass = nullptr;
    for (int i = 1; i < argc; ++i) {
        if ((strcmp(argv[i], "--pass") == 0 || strcmp(argv[i], "-p") == 0) && i + 1 < argc) {
            cli_pass = argv[++i];
        } else if ((strcmp(argv[i], "--port") == 0 || strcmp(argv[i], "-port") == 0) && i + 1 < argc) {
            int p = atoi(argv[++i]);
            if (p > 0 && p <= 65535) port = p;
        } else if (argv[i][0] != '-' && atoi(argv[i]) > 0 && atoi(argv[i]) <= 65535 && port == 8080) {
            port = atoi(argv[i]);
        } else if (argv[i][0] != '-' && !cli_pass) {
            cli_pass = argv[i];
        }
    }

    g_admin_password = load_or_create_password(cli_pass);
    InitializeCriticalSection(&g_lock);
    InitializeCriticalSection(&g_vault_lock);
    InitializeCriticalSection(&g_dc_q_cs);
    InitializeCriticalSection(&g_ws_cs);
    g_dc_q_event = CreateEventW(NULL, FALSE, FALSE, NULL);

    g_vault_ready = load_vault_config();
    load_revoked_state();
    load_discord_config();

    HANDLE hDcSend = CreateThread(NULL, 0, discord_sender_thread, NULL, 0, NULL);
    if (hDcSend) CloseHandle(hDcSend);
    HANDLE hDcBot = CreateThread(NULL, 0, discord_gateway_thread, NULL, 0, NULL);
    if (hDcBot) CloseHandle(hDcBot);

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed.\n");
        return 1;
    }

    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (srv == INVALID_SOCKET) {
        fprintf(stderr, "socket failed (%d).\n", WSAGetLastError());
        WSACleanup();
        return 1;
    }

    BOOL opt = TRUE;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons((u_short)port);
    if (bind(srv, (const sockaddr*)&addr, sizeof(addr)) != 0 || listen(srv, SOMAXCONN) != 0) {
        fprintf(stderr, "Failed listening on port %d (%d).\n", port, WSAGetLastError());
        closesocket(srv);
        WSACleanup();
        return 1;
    }

    printf("============================================================\n");
    printf("  solutions - Admin Server listening on 0.0.0.0:%d\n", port);
    printf("  Dashboard  : http://127.0.0.1:%d/\n", port);
    printf("  Password   : %s\n", g_admin_password.c_str());
    printf("  Vault      : %s\n", g_vault_ready ? "loaded" : "NOT AVAILABLE (admin_secret.dat missing)");
    printf("============================================================\n\n");
    fflush(stdout);

    log_event("server started on port %d (vault: %s)", port, g_vault_ready ? "ready" : "unavailable");

    for (;;) {
        SOCKET cli = accept(srv, NULL, NULL);
        if (cli == INVALID_SOCKET) continue;
        HANDLE th = CreateThread(NULL, 0, client_worker, (LPVOID)(uintptr_t)cli, 0, NULL);
        if (th) CloseHandle(th);
        else closesocket(cli);
    }
    return 0;
}
