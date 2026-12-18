/* rr_int_main.cpp - In-process ESP and menu rendered on the game's swap chain.
 *
 * The module hooks IDXGISwapChain::Present through the interface vtable that
 * dxgi.dll publishes, then draws the existing ESP pipeline (game_snapshot ->
 * draw_esp) and the Daydream menu into the title's own back buffer using the
 * title's D3D11 device. No second window, no composition surface.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <d3d11.h>
#include <dxgi.h>
#include <dxgi1_4.h>
#include <wrl/client.h>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string>

#include "imgui.h"
#include "imgui_freetype.h"
#include "imgui_impl_dx11.h"
#include "imgui_impl_win32.h"
#include "ui/amphetaminehaxx/ui.hpp"
#include "menu/settings/font/font.hpp"
#include "ui/menu_bridge.h"
#include "ui/gpu.h"
#include "game/rr_game.h"
#include "game/rr_threads.h"
#include "memory/rr_mem.h"
#include "features/aim/rr_aim.h"
#include "features/esp/rr_draw.h"
#include "features/visibility/rr_los.h"
#include "internal/rr_int_guard.h"
#include "internal/rr_obf.h"

using Microsoft::WRL::ComPtr;

static volatile LONG g_menu_visible;
static volatile LONG g_ready;
static volatile LONG g_hook_installed;
static SRWLOCK g_snapshot_lock = SRWLOCK_INIT;
static constexpr int snapshot_capacity = RR_MAX_PLAYERS;
static RR_PLAYER* g_snapshot_players;
static RR_CAMERA g_snapshot_camera;
static int g_snapshot_count;
static unsigned g_snapshot_generation;
static DWORD g_snapshot_at;
static uint64_t g_snapshot_sequence;

static ID3D11Device* g_device;
static ID3D11DeviceContext* g_context;
static HWND g_window;
static IDXGISwapChain* g_swap;
static UINT g_width = 1920, g_height = 1080;

typedef HRESULT (WINAPI* PRESENT_FN)(IDXGISwapChain*, UINT, UINT);
typedef HRESULT (WINAPI* RESIZE_BUFFERS_FN)(IDXGISwapChain*, UINT, UINT, UINT, DXGI_FORMAT, UINT);
typedef HRESULT (WINAPI* RESIZE_BUFFERS1_FN)(IDXGISwapChain3*, UINT, UINT, UINT, DXGI_FORMAT, UINT, const UINT*, IUnknown* const*);
typedef HRESULT (WINAPI* PRESENT1_FN)(IDXGISwapChain1*, UINT, UINT, const DXGI_PRESENT_PARAMETERS*);
static PRESENT_FN g_present_original;
static RESIZE_BUFFERS_FN g_resize_original;
static RESIZE_BUFFERS1_FN g_resize1_original;
static PRESENT1_FN g_present1_original;
static SRWLOCK g_render_lock = SRWLOCK_INIT;
static HRESULT WINAPI present_hook(IDXGISwapChain* swap, UINT sync, UINT flags);
static HRESULT WINAPI resize_buffers_hook(IDXGISwapChain* swap, UINT count, UINT width, UINT height, DXGI_FORMAT fmt, UINT flags);
static HRESULT WINAPI resize_buffers1_hook(IDXGISwapChain3* swap, UINT count, UINT width, UINT height, DXGI_FORMAT fmt, UINT flags, const UINT* node_mask, IUnknown* const* present_queue);
static HRESULT WINAPI present1_hook(IDXGISwapChain1* swap, UINT sync, UINT flags, const DXGI_PRESENT_PARAMETERS* params);

extern "C" int rr_int_in_guarded(void);
extern "C" void rr_int_trace(const char* text);
static uintptr_t g_self_base;
static DWORD g_self_size;
static volatile LONG g_boot_phase;
static volatile LONG g_crash_logged;
static volatile LONG g_snap_pop_seen;
static PVOID g_veh_handle;
static LPTOP_LEVEL_EXCEPTION_FILTER g_prev_uef;
static void install_crash_diag(void);
static void trace_milestone(const char* text);

struct RtvCacheSlot {
    ID3D11Texture2D* tex;
    UINT width;
    UINT height;
    DXGI_FORMAT format;
    ID3D11RenderTargetView* rtv;
};
static RtvCacheSlot g_rtv_cache[8];
static int g_rtv_cursor;

static void clear_rtv_cache(void);

static void clear_rtv_cache(void) {
    for (int i = 0; i < (int)_countof(g_rtv_cache); ++i) {
        if (g_rtv_cache[i].rtv) g_rtv_cache[i].rtv->Release();
        g_rtv_cache[i] = RtvCacheSlot{};
    }
    g_rtv_cursor = 0;
}

static ID3D11RenderTargetView* get_cached_rtv(ID3D11Texture2D* tex, const D3D11_TEXTURE2D_DESC& desc) {
    for (int i = 0; i < (int)_countof(g_rtv_cache); ++i) {
        if (g_rtv_cache[i].rtv && g_rtv_cache[i].tex == tex &&
            g_rtv_cache[i].width == desc.Width && g_rtv_cache[i].height == desc.Height &&
            g_rtv_cache[i].format == desc.Format) {
            return g_rtv_cache[i].rtv;
        }
    }
    ID3D11RenderTargetView* rtv = NULL;
    if (FAILED(g_device->CreateRenderTargetView(tex, NULL, &rtv)) || !rtv) return NULL;
    int slot = -1;
    for (int i = 0; i < (int)_countof(g_rtv_cache); ++i) {
        if (!g_rtv_cache[i].rtv || g_rtv_cache[i].tex == tex) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        slot = g_rtv_cursor % (int)_countof(g_rtv_cache);
        ++g_rtv_cursor;
    }
    if (g_rtv_cache[slot].rtv) g_rtv_cache[slot].rtv->Release();
    g_rtv_cache[slot].tex = tex;
    g_rtv_cache[slot].width = desc.Width;
    g_rtv_cache[slot].height = desc.Height;
    g_rtv_cache[slot].format = desc.Format;
    g_rtv_cache[slot].rtv = rtv;
    return rtv;
}

/* A flip-model chain hands the screen whichever buffer GetCurrentBackBufferIndex()
 * names, not buffer 0; drawing into 0 while the chain flips to 1 shows the ESP on
 * every other frame. Unity also routes some presents through Present1, which can
 * carry dirty rects that leave the rest of the frame (our ESP) uncopied. */
static volatile LONG g_is_flip;
static int g_buffer_count = 1;
static IDXGISwapChain* g_chain3_owner;
static IDXGISwapChain3* g_chain3;
static unsigned long g_present_n, g_draw_n, g_empty_n, g_buf_fail, g_rtv_fail, g_test_skip;
static int g_last_players;

/* Which part of the render path the present thread is inside. Kept apart from
 * the scene worker's phase so the two threads never overwrite each other. */
static volatile LONG g_rphase;

static bool diag_log_enabled(void) {
    static LONG cached = -1;
    LONG v = InterlockedCompareExchange(&cached, -1, -1);
    if (v < 0) {
        char buf[8] = { 0 };
        v = GetEnvironmentVariableA("RR_LOG", buf, (DWORD)sizeof(buf)) > 0 ? 1 : 0;
        InterlockedExchange(&cached, v);
    }
    return v != 0;
}

/* ---- shared settings (the external client keeps these in menu_host.cpp;
 * the internal build carries its own copy so it does not drag in the menu
 * window, its embedded font resource or its own device). ---- */

static BR_Config g_config;
static INIT_ONCE g_config_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK init_default_config(PINIT_ONCE once, PVOID param, PVOID* ctx) {
    (void)once; (void)param; (void)ctx;
    BR_Config defaults{};
    defaults.magic = BR_MAGIC;
    defaults.version = BR_VERSION;
    defaults.hud_accent_rgb = 0x5b7db5;
    defaults.hud_cursor_rgb = 0x141414;
    defaults.hud_outline_rgb = 0x000000;
    defaults.hud_panel_rgb = 0x2b2b2b;
    defaults.hud_inl_rgb = 0x383838;
    defaults.hud_dark_rgb = 0x1e1e1e;
    defaults.hud_text_rgb = 0xffffff;
    defaults.hud_muted_rgb = 0xafafaf;
#define BR_DEFAULT(field, initial, minimum, maximum) defaults.field = initial;
    BR_SETTINGS(BR_DEFAULT)
#undef BR_DEFAULT
    const unsigned char colors[BR_COLOR_COUNT][3] = {
        {43,124,255}, {255,86,86}, {120,255,140}, {86,255,246},
        {158,158,158}, {255,175,60}, {255,255,255}, {255,255,255},
        {255,255,255}, {255,255,255}, {255,255,255}, {120,255,140},
        {255,176,66}, {139,92,246}, {220,220,220},
        {255,255,255}, {255,255,255}, {177,239,255}, {51,179,255},
        {10,77,184}, {255,86,86}, {90,170,255}, {120,255,140},
        {90,170,255}, {190,110,255}, {255,0,200},
        {255,140,60}, {255,90,90}, {110,155,205}, {152,165,180},
        {255,0,200}, {43,124,255}, {255,255,255}, {255,255,255},
        {255,255,255}, {255,255,255}, {255,255,255},
        {255,0,200}, {255,0,200}, {90,170,255}, {90,200,255},
        {120,255,140}, {90,200,255}, {255,210,90}, {255,72,72},
#ifdef RR_INTERNAL
        {255,0,200}, {43,124,255}, {255,140,60}, {120,255,220},
#endif
        {220,85,85},
        {80,255,130}, {95,215,255}, {255,195,70}, {225,225,235},
    };
    for (int i = 0; i < BR_COLOR_COUNT; ++i)
        for (int k = 0; k < 3; ++k) defaults.color[i].rgb[k] = colors[i][k];
    g_config = defaults;
    return TRUE;
}

BR_Config* br_get(void) {
    InitOnceExecuteOnce(&g_config_once, init_default_config, NULL, NULL);
    return &g_config;
}

int br_config_set(BR_Config* config, const char* key, int value) {
    (void)config; (void)key; (void)value;
    return 0;
}
int br_config_save(void) { return 0; }
int br_config_load(void) { return 0; }

/* The title clips the OS cursor to a 1x1 rect while it has mouse-look. ImGui
 * reads the real cursor, so the menu is unmovable until that clip is lifted;
 * Unity only reapplies it on a lock-state change, so releasing on open and
 * restoring the captured rect on close is enough. */
static RECT g_saved_clip;
static volatile LONG g_clip_saved;

static void release_cursor(void) {
    if (InterlockedExchange(&g_clip_saved, 1) == 0) {
        memset(&g_saved_clip, 0, sizeof(g_saved_clip));
        GetClipCursor(&g_saved_clip);
    }
    ClipCursor(NULL);
    ShowCursor(TRUE);
}

static void restore_cursor(void) {
    /* Nothing was released (the game's own CursorLockModel handled the menu),
     * so there is no saved rect to put back. */
    if (!InterlockedCompareExchange(&g_clip_saved, 0, 0)) return;
    ClipCursor(&g_saved_clip);
    ShowCursor(FALSE);
    LONG cx = (g_saved_clip.left + g_saved_clip.right) / 2;
    LONG cy = (g_saved_clip.top + g_saved_clip.bottom) / 2;
    SetCursorPos(cx, cy);
}

void br_set_menu_visible(int visible) {
    const int was = InterlockedCompareExchange(&g_menu_visible, 0, 0);
    br_get()->menu_open = visible != 0;
    InterlockedExchange(&g_menu_visible, visible != 0);
    amphetaminehaxx::set_visible(visible != 0);
    {
        char mbuf[64];
        snprintf(mbuf, sizeof(mbuf), "ui: menu_visible=%d", visible != 0);
        trace_milestone(mbuf);
    }
    /* The game owns mouse-look through CursorLockModel. Its SideMenu lock is
     * what actually frees the cursor and stops clicks reaching the world; the
     * Win32 clip release stays as a fallback when the model is not resolved
     * yet (lobby, loading, wrong build). */
    const int game_cursor = game_cursor_menu(visible != 0);
    if (visible && !was && !game_cursor) release_cursor();
    else if (!visible && was && !game_cursor) restore_cursor();
}
static volatile LONG g_menu_hotkey = BR_DEFAULT_MENU_KEY;
void br_request_toggle(void) { br_set_menu_visible(!InterlockedCompareExchange(&g_menu_visible, 0, 0)); }
int br_menu_hotkey(void) { return (int)InterlockedCompareExchange(&g_menu_hotkey, 0, 0); }
void br_set_menu_hotkey(int key) {
    if (key >= 6 && key <= 254 && key != VK_END && key != VK_ESCAPE && key != BR_ESP_TOGGLE_KEY)
        InterlockedExchange(&g_menu_hotkey, key);
}
int br_start_menu(void) { br_set_menu_visible(1); return 0; }
void br_stop_menu(void) { br_set_menu_visible(0); }

/* ---- game data thread ---- */

static CRITICAL_SECTION g_log_lock;
static char g_log_path[MAX_PATH];
static char* append_text(char* p, const char* s);

static char* append_digits(char* p, unsigned value, unsigned width) {
    char* end = p + width;
    for (char* digit = end; digit != p; value /= 10) *--digit = (char)('0' + value % 10);
    return end;
}

static char* log_prefix(char* p, const char* channel) {
    SYSTEMTIME now;
    GetLocalTime(&now);
    p = append_text(p, "[diag] [");
    p = append_digits(p, now.wMonth, 2); *p++ = '/';
    p = append_digits(p, now.wDay, 2); *p++ = '/';
    p = append_digits(p, now.wYear, 4); *p++ = ' ';
    p = append_digits(p, now.wHour, 2); *p++ = ':';
    p = append_digits(p, now.wMinute, 2); *p++ = ':';
    p = append_digits(p, now.wSecond, 2);
    p = append_text(p, "] ");
    return append_text(append_text(p, channel), " > ");
}

/* The host runs from Program Files, so a bare relative name lands in a
 * directory the mapped image cannot write to; keep the log under
 * %LOCALAPPDATA% instead. */
static const char* log_path(void) {
    if (!g_log_path[0]) {
        char dir[MAX_PATH];
        DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", dir, (DWORD)sizeof(dir));
        if (n > 0 && n + 24 < sizeof(dir)) {
            strcat_s(dir, sizeof(dir), "\\D3DCache");
            CreateDirectoryA(dir, NULL);
            _snprintf_s(g_log_path, sizeof(g_log_path), _TRUNCATE, "%s\\diag.log", dir);
        }
    }
    return g_log_path[0] ? g_log_path : NULL;
}

static void internal_log(const char* text) {
    if (!diag_log_enabled()) return;
    const char* lp = log_path();
    if (!lp) return;
    EnterCriticalSection(&g_log_lock);
    FILE* f = fopen(lp, "a");
    if (f) {
        char prefix[64];
        *log_prefix(prefix, "overlay") = 0;
        fprintf(f, "%s%s\n", prefix, text);
        fclose(f);
    }
    LeaveCriticalSection(&g_log_lock);
}

static void publish_log_accent(void) {
    if (!diag_log_enabled()) return;
    static unsigned published = ~0u;
    const unsigned accent = br_get()->hud_accent_rgb & 0xFFFFFFu;
    if (accent == published) return;
    char path[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", path, (DWORD)sizeof(path));
    const char suffix[] = "\\D3DCache\\accent.txt";
    if (!n || n >= sizeof(path) - sizeof(suffix)) return;
    memcpy(path + n, suffix, sizeof(suffix));
    FILE* f = fopen(path, "w");
    if (!f) return;
    const bool written = fprintf(f, "%06X\n", accent) > 0;
    if (fclose(f) == 0 && written) published = accent;
}

static void internal_logf(const char* fmt, ...) {
    if (!diag_log_enabled()) return;
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf_s(line, sizeof(line), _TRUNCATE, fmt, ap);
    va_end(ap);
    internal_log(line);
}

extern "C" void game_status(char* out, size_t n);

/* Shared sink for the C modules (chams) so their lines land in the same log. */
extern "C" void rr_int_log(const char* fmt, ...) {
    if (!diag_log_enabled()) return;
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf_s(line, sizeof(line), _TRUNCATE, fmt, ap);
    va_end(ap);
    internal_log(line);
}

static volatile LONG64 g_perf_snap_calls, g_perf_snap_ticks;


static RR_TIMER g_hook_timer;
static RR_TIMER g_game_timer;
static volatile LONG g_game_init_ok;
static RR_PLAYER* g_snap_staging;
static RR_PLAYER* g_snap_published;
static int g_snap_was_active;
static LARGE_INTEGER g_snap_freq;

static char g_cached_session_label[24];
static int64_t g_cached_session_expiry;

static RR_PLAYER* g_snap_alloc_base;

static void WINAPI game_tick_cb(LPVOID param) {
    (void)param;
    static volatile LONG busy;
    if (InterlockedCompareExchange(&busy, 1, 0) != 0) return;

    InterlockedExchange(&g_boot_phase, 6);
    if (InterlockedCompareExchange(&g_game_init_ok, 0, 0))
        rr_guard_set_game_info(game_world_generation() != 0 ? 1 : 0, g_snapshot_count);
    rr_guard_tick();
    const int gtier = rr_guard_tier();
    {
        static LONG prev_gtier;
        if (gtier != InterlockedCompareExchange(&prev_gtier, 0, 0)) {
            InterlockedExchange(&prev_gtier, gtier);
            char gbuf[96];
            snprintf(gbuf, sizeof(gbuf), "guard: tier=%d flags=0x%x", gtier, rr_guard_flags());
            trace_milestone(gbuf);
        }
    }
    if (gtier >= 2) {
        BR_Config* c = br_get();
        c->aa_on = 0;
        c->aa_trigger = 0;
        c->aa_no_recoil = 0;
        c->aa_no_spread = 0;
        c->speed_on = 0;
        c->high_jump_on = 0;
        c->rapid_fire_on = 0;
        c->full_auto = 0;
        c->instant_ads = 0;
        c->instant_reload = 0;
        c->long_range = 0;
        c->spinbot = 0;
        c->cam_fov_on = 0;
        c->cam_freecam = 0;
        c->cam_third_person = 0;
        c->mat_chams = 0;
        c->local_mat_chams = 0;
        c->gun_chams = 0;
        c->cham_on = 0;
        if (InterlockedCompareExchange(&g_menu_visible, 0, 0) != 0)
            br_set_menu_visible(0);
    }
    if (rr_guard_killed() || gtier >= 3) {
        static volatile LONG v3_purged;
        BR_Config* c = br_get();
        c->enabled = 0;
        c->aa_on = 0;
        c->aa_trigger = 0;
        c->hud_watermark = 0;
        c->hud_keybinds = 0;
        c->hud_stats = 0;
        c->show_crosshair = 0;
        c->panic_active = 1;
        if (InterlockedExchange(&v3_purged, 1) == 0) {
            trace_milestone("guard: v3_purged");
            c->menu_open = 0;
            game_silent_aim(0, RR_V3{});
            game_cam_clear();
            game_aim_target(0);
            game_cam_fov(0.0f);
            game_weapon_mods(0, 100, 0, 0);
            RR_RISKY_CFG zero_rk{};
            game_risky_mods(&zero_rk);
            AcquireSRWLockExclusive(&g_snapshot_lock);
            g_snapshot_count = 0;
            ++g_snapshot_sequence;
            if (g_snap_alloc_base)
                SecureZeroMemory(g_snap_alloc_base, sizeof(RR_PLAYER) * snapshot_capacity * 2);
            ReleaseSRWLockExclusive(&g_snapshot_lock);
            SecureZeroMemory(g_cached_session_label, sizeof(g_cached_session_label));
            g_cached_session_expiry = 0;
        }
        InterlockedExchange(&busy, 0);
        return;
    }

    if (!InterlockedCompareExchange(&g_game_init_ok, 0, 0)) {
        static volatile LONG tried_once;
        static volatile LONG wait_once;
        static volatile LONG disc_once;
        if (InterlockedExchange(&tried_once, 1) == 0) trace_milestone("tick: game_init first try");
        const int ok = game_init();
        if (ok) {
            internal_log("game_init ok");
            trace_milestone("tick: game_init ok");
        }
        if (!game_discovery_active()) {
            if (InterlockedExchange(&wait_once, 1) == 0) trace_milestone("tick: game_init waiting");
            char status[256] = { 0 };
            game_status(status, sizeof(status));
            snprintf(br_get()->telem_status, sizeof(br_get()->telem_status), "%s", status);
            InterlockedExchange(&busy, 0);
            if (g_game_timer) rr_timer_set(g_game_timer, 500, 0);
            return;
        }
        if (InterlockedExchange(&disc_once, 1) == 0) trace_milestone("tick: discovery_active");
        InterlockedExchange(&g_game_init_ok, 1);
    }

    if (!g_snap_staging) {
        auto* buf = (RR_PLAYER*)VirtualAlloc(NULL, sizeof(RR_PLAYER) * snapshot_capacity * 2,
                                             MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!buf) {
            InterlockedExchange(&busy, 0);
            if (g_game_timer) rr_timer_set(g_game_timer, 100, 0);
            return;
        }
        g_snap_alloc_base = buf;
        g_snap_staging = buf;
        g_snap_published = buf + snapshot_capacity;
        trace_milestone("tick: snap_alloc ok");
    }

    const ULONGLONG started = GetTickCount64();
    BR_Config* cfg = br_get();
    cfg->cham_on = 0;
    cfg->local_chams = 0;
    const int need_snap = br_needs_snapshot(cfg);
    DWORD delay = 100;
    if (!need_snap) {
        static volatile LONG skip_once;
        if (InterlockedExchange(&skip_once, 1) == 0) {
            char sbuf[128];
            snprintf(sbuf, sizeof(sbuf),
                     "tick: snap skipped (en=%d pk=%d box=%d sk=%d rad=%d gtier=%d fl=0x%x)",
                     cfg->enabled, cfg->panic_active, cfg->show_box, cfg->show_skeleton,
                     cfg->radar_on, gtier, rr_guard_flags());
            trace_milestone(sbuf);
        }
        if (g_snap_was_active) {
            g_snap_was_active = 0;
            AcquireSRWLockExclusive(&g_snapshot_lock);
            g_snapshot_count = 0;
            ++g_snapshot_sequence;
            ReleaseSRWLockExclusive(&g_snapshot_lock);
        }
        InterlockedExchange(&g_ready, game_roster_ready() ? 1 : 2);
    } else {
        static volatile LONG snap_enter_once;
        static volatile LONG snap_first_once;
        static volatile LONG snap_pop_once;
        static volatile LONG snap_post_count;
        static volatile LONG world_gen_once;
        g_snap_was_active = 1;
        const DWORD sample_period_ms = 8;
        LARGE_INTEGER st0, st1;
        QueryPerformanceCounter(&st0);
        const unsigned generation = game_world_generation();
        if (generation && InterlockedExchange(&world_gen_once, 1) == 0)
            trace_milestone("tick: world_gen nonzero");
        InterlockedExchange(&g_ready, game_roster_ready() ? 1 : 2);
        RR_CAMERA camera{};
        if (InterlockedExchange(&snap_enter_once, 1) == 0)
            trace_milestone("tick: snap entering");
        const int count = game_snapshot(g_snap_staging, snapshot_capacity, &camera);
        if (InterlockedExchange(&snap_first_once, 1) == 0)
            trace_milestone("tick: snap first call");
        if (count > 0 && InterlockedExchange(&snap_pop_once, 1) == 0) {
            InterlockedExchange(&g_snap_pop_seen, 1);
            trace_milestone("tick: snap count>0");
        }
        if (InterlockedCompareExchange(&g_snap_pop_seen, 0, 0) != 0) {
            const LONG post_n = InterlockedIncrement(&snap_post_count);
            if (post_n == 2) trace_milestone("tick: snap#2");
            else if (post_n == 10 || post_n == 50 || post_n == 200) {
                LARGE_INTEGER qf{};
                QueryPerformanceFrequency(&qf);
                const LONGLONG scalls = InterlockedCompareExchange64(&g_perf_snap_calls, 0, 0);
                const LONGLONG sticks = InterlockedCompareExchange64(&g_perf_snap_ticks, 0, 0);
                const unsigned long avg_us = (scalls > 0 && qf.QuadPart > 0)
                    ? (unsigned long)((sticks * 1000000LL) / (qf.QuadPart * scalls))
                    : 0ul;
                char pbuf[128];
                snprintf(pbuf, sizeof(pbuf), "tick: snap#%ld snap_avg_us=%lu n=%d", post_n, avg_us, count);
                trace_milestone(pbuf);
            }
        }
        AcquireSRWLockExclusive(&g_snapshot_lock);
        RR_PLAYER* old = g_snap_published;
        g_snap_published = g_snap_staging;
        g_snap_staging = old;
        g_snapshot_players = g_snap_published;
        g_snapshot_camera = camera;
        g_snapshot_count = count;
        g_snapshot_generation = generation;
        g_snapshot_at = GetTickCount();
        ++g_snapshot_sequence;
        {
            const float noise = rr_guard_noise();
            if (noise > 0.01f) {
                const DWORD seed = GetTickCount();
                const float phase = (float)(seed % 6283u) * 0.001f;
                for (int j = 0; j < count; ++j) {
                    uint32_t h = (seed ^ (uint32_t)j) * 2654435761u;
                    float dx = ((float)(int)(h & 0xFFFF) / 32768.0f - 1.0f) * noise + sinf(phase + j) * noise * 0.35f;
                    float dy = ((float)(int)((h >> 16) & 0xFFFF) / 32768.0f - 1.0f) * noise * 0.35f;
                    float dz = ((float)(int)((h * 0x9E3779B9u) & 0xFFFF) / 32768.0f - 1.0f) * noise + cosf(phase + j) * noise * 0.35f;
                    g_snap_published[j].pos.x += dx;
                    g_snap_published[j].pos.y += dy;
                    g_snap_published[j].pos.z += dz;
                    g_snap_published[j].head.x += dx * 0.8f;
                    g_snap_published[j].head.y += dy * 0.8f;
                    g_snap_published[j].head.z += dz * 0.8f;
                    for (int b = 0; b < g_snap_published[j].nbones && b < RR_MAX_BONES; ++b) {
                        g_snap_published[j].bone[b][0] += dx;
                        g_snap_published[j].bone[b][1] += dy;
                        g_snap_published[j].bone[b][2] += dz;
                    }
                    if (gtier >= 2 && !g_snap_published[j].local && !g_snap_published[j].is_loot) {
                        snprintf(g_snap_published[j].name, sizeof(g_snap_published[j].name), "[V2-TAMPER]");
                        g_snap_published[j].health = (int)((h >> 4) % 99u) + 1;
                        g_snap_published[j].relationships ^= RR_REL_CLAN;
                    }
                }
                g_snapshot_camera.fov += sinf(phase * 2.0f) * (gtier >= 2 ? 18.0f : noise * 0.05f);
            }
        }
        ReleaseSRWLockExclusive(&g_snapshot_lock);
        QueryPerformanceCounter(&st1);
        InterlockedIncrement64(&g_perf_snap_calls);
        InterlockedExchangeAdd64(&g_perf_snap_ticks, st1.QuadPart - st0.QuadPart);
        const ULONGLONG elapsed = GetTickCount64() - started;
        delay = elapsed < sample_period_ms ? sample_period_ms - (DWORD)elapsed : 2;
        if (delay < 2) delay = 2;
    }

    InterlockedExchange(&busy, 0);
    if (g_game_timer) rr_timer_set(g_game_timer, delay, 0);
}

/* ---- renderer bootstrap ---- */

/* Matches the bake size rr_draw.cpp draws ESP labels at. The face is compiled
 * into .rdata instead of a .rsrc entry: a manually mapped image does not join
 * the loader list and its PE headers may be gone, which is why the resource
 * path silently fell back to the ugly default bitmap face. */
/* Whole pixels only. A fractional bake (12.72) leaves the glyph raster at one
 * size and every label quad at another, so the GPU resamples the atlas and the
 * strokes read as both jagged and blurred. Baked at the draw size. */
static constexpr float kEspFontPx = 13.0f;

static bool init_render(IDXGISwapChain* swap, const DXGI_SWAP_CHAIN_DESC& desc) {
    ComPtr<ID3D11Device> device;
    if (FAILED(swap->GetDevice(IID_PPV_ARGS(&device))) || !device) {
        internal_log("GetDevice failed");
        return false;
    }
    ComPtr<ID3D11DeviceContext> context;
    device->GetImmediateContext(&context);
    if (!context) return false;

    if (!ImGui::GetCurrentContext()) {
        IMGUI_CHECKVERSION();
        ImGui::CreateContext();
        ImGuiIO& io = ImGui::GetIO();
        io.IniFilename = NULL;
        io.ConfigFlags |= ImGuiConfigFlags_NoMouseCursorChange;
        char cfg_dir[MAX_PATH] = {};
        DWORD ln = GetEnvironmentVariableA("LOCALAPPDATA", cfg_dir, (DWORD)sizeof(cfg_dir));
        if (ln > 0 && ln + 24 < sizeof(cfg_dir)) {
            strcat_s(cfg_dir, sizeof(cfg_dir), "\\Unity\\Settings");
        } else {
            GetModuleFileNameA(NULL, cfg_dir, MAX_PATH);
            char* slash = strrchr(cfg_dir, '\\');
            if (slash) *slash = 0;
            strcat_s(cfg_dir, sizeof(cfg_dir), "\\Settings");
        }
        amphetaminehaxx::initialize(cfg_dir);
        gpu_font(15.f);
        if (menu::esp_clean_font) gpu_set_esp_font(menu::esp_clean_font, (float)br_get()->esp_font_px);
        else if (menu::dist_font) gpu_set_esp_font(menu::dist_font, kEspFontPx);
        amphetaminehaxx::set_visible(false);
    }
    if (g_device != device.Get() || g_window != desc.OutputWindow) {
        clear_rtv_cache();
        if (ImGui::GetIO().BackendRendererUserData) ImGui_ImplDX11_Shutdown();
        if (ImGui::GetIO().BackendPlatformUserData) ImGui_ImplWin32_Shutdown();
        if (!ImGui_ImplWin32_Init(desc.OutputWindow) || !ImGui_ImplDX11_Init(device.Get(), context.Get())) {
            g_swap = NULL;
            internal_log("ImGui backend init failed");
            return false;
        }
        gpu_set_device(device.Get());
        if (g_context) g_context->Release();
        if (g_device) g_device->Release();
        g_context = context.Detach();
        g_device = device.Detach();
        g_window = desc.OutputWindow;
    }
    static bool worker_started;
    if (!worker_started) {
        g_game_timer = rr_timer_start(game_tick_cb, NULL, 10, 0);
        if (!g_game_timer) return false;
        worker_started = true;
        rr_los_start();
    }
    g_is_flip = desc.SwapEffect == DXGI_SWAP_EFFECT_FLIP_DISCARD ||
                desc.SwapEffect == DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
    g_buffer_count = (int)desc.BufferCount;
    static volatile LONG init_count;
    if (InterlockedIncrement(&init_count) > 1) trace_milestone("render: reinit_render");
    g_swap = swap;
    InterlockedExchange(&g_boot_phase, 5);
    install_crash_diag();
    trace_milestone("render: init_render ok");
    internal_logf("renderer bound to swap=%p hwnd=%p", (void*)swap, (void*)g_window);
    return true;
}

static void feed_mouse() {
    ImGuiIO& io = ImGui::GetIO();
    /* ImGui_ImplWin32 only publishes the cursor when the backend window owns
     * focus; drive the position explicitly so the menu tracks the real cursor. */
    static bool was_open = false;
    const bool open_now = InterlockedCompareExchange(&g_menu_visible, 0, 0) != 0;
    if (open_now) {
        if (g_window) {
            POINT p;
            if (GetCursorPos(&p) && ScreenToClient(g_window, &p))
                io.AddMousePosEvent((float)p.x, (float)p.y);
        }
        io.AddMouseButtonEvent(0, (GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0);
        io.AddMouseButtonEvent(1, (GetAsyncKeyState(VK_RBUTTON) & 0x8000) != 0);
        float wheel = 0.0f;
        if (game_mouse_wheel(0, &wheel) && wheel != 0.0f)
            io.AddMouseWheelEvent(0.0f, wheel);
    } else if (was_open) {
        io.AddMouseButtonEvent(0, false);
        io.AddMouseButtonEvent(1, false);
        game_mouse_wheel(1, nullptr);
    }
    was_open = open_now;
}

/* ---- aim assist ---- */

static RR_AIM_STEER g_steer;
static uint64_t g_aim_locked_addr;
static int32_t g_aim_locked_id;
static RR_V3 g_aim_last_pos;
static unsigned long g_aim_last_at, g_aim_last_step, g_aim_switch_cooldown_until;
static volatile LONG g_aim_toggle, g_aim_key_prev;

/* aa_bind_mode: 0 hold, 1 toggle, 2 always. */
static void aim_key_poll(const BR_Config* b) {
    if (b->aa_key <= 0 || b->aa_key > 255 || b->aa_bind_mode != 1) {
        InterlockedExchange(&g_aim_toggle, 0);
        InterlockedExchange(&g_aim_key_prev, 0);
        return;
    }
    const LONG down = (GetAsyncKeyState(b->aa_key) & 0x8000) ? 1 : 0;
    const LONG was = InterlockedExchange(&g_aim_key_prev, down);
    if (down && !was) InterlockedXor(&g_aim_toggle, 1);
}

static int aim_key_held(const BR_Config* b) {
    if (b->aa_key <= 0 || b->aa_key > 255 || b->aa_bind_mode == 2) return 1;
    if (b->aa_bind_mode == 1) return InterlockedCompareExchange(&g_aim_toggle, 0, 0) != 0;
    return (GetAsyncKeyState(b->aa_key) & 0x8000) != 0;
}

/* In-process aim/trigger/jump without SendInput (avoids LLMHF_INJECTED). */

static int32_t g_silent_target;
static unsigned long g_last_trig;

static void clear_silent(void) {
    if (!g_silent_target) return;
    game_aim_target(0);
    game_silent_aim(0, RR_V3{});
    g_silent_target = 0;
}

static int aim_los_clear(RR_V3 start, RR_V3 end) {
    return rr_los_check(start, end) == RR_LOS_CLEAR;
}

static void aim_release(void) {
    clear_silent();
    game_cam_clear();
    rr_aim_set_active(0, 0, RR_V3{}, 0);
    g_aim_locked_addr = 0;
    g_aim_locked_id = 0;
    g_steer = RR_AIM_STEER{};
    g_aim_last_at = 0;
}

static void aim_tick(const RR_PLAYER* players, int count, const RR_CAMERA* cam, DWORD snapshot_at) {
    BR_Config* b = br_get();
    static int was_aa_active;
    if (!b->aa_on && !b->aa_trigger) {
        if (was_aa_active) {
            aim_release();
            was_aa_active = 0;
        }
        return;
    }
    was_aa_active = 1;
    aim_key_poll(b);
    const int menu_open = InterlockedCompareExchange(&g_menu_visible, 0, 0) != 0;
    const bool focused = (GetForegroundWindow() == g_window);
    const unsigned long now = GetTickCount();

    static int last_aa_mode = -1;
    if (last_aa_mode != b->aa_mode) {
        aim_release();
        last_aa_mode = b->aa_mode;
    }
    if (b->aa_mode != 1) clear_silent();

    if (!b->aa_on || menu_open || !focused || !aim_key_held(b) || !cam || !cam->valid || !players || count <= 0) {
        if (!b->aa_on || menu_open || !focused || !aim_key_held(b) || (b->aa_mode != 0 && b->aa_mode != 2))
            aim_release();
    } else {
        const bool silent = (b->aa_mode == 1);
        const bool camera_lock = (b->aa_mode == 2);
        const bool smooth_cam = (b->aa_mode == 0);
        if (!camera_lock && !smooth_cam) game_cam_clear();

        const unsigned elapsed = (g_aim_last_step && now > g_aim_last_step) ? (unsigned)(now - g_aim_last_step) : 8u;
        g_aim_last_step = now;

        const int vw = (int)g_width, vh = (int)g_height;
        const bool sticky = camera_lock || b->aa_sticky != 0;
        const uint64_t lock_addr = sticky ? g_aim_locked_addr : 0;
        const int32_t lock_id = sticky ? g_aim_locked_id : 0;
        BR_Config selection = *b;
        if (selection.aa_fov_px > 300) selection.aa_fov_px = 300;
        int (*clear_fn)(RR_V3, RR_V3) = (b->aa_los_on || silent || camera_lock) ? aim_los_clear : NULL;
        RR_AIM_PICK pick = rr_aim_pick(players, count, cam, vw, vh, &selection, lock_addr, lock_id, clear_fn);
        const int min_switch_delay = b->aa_switch_delay < 120 ? 120 : b->aa_switch_delay;
        if (pick.player && g_aim_locked_addr &&
            (pick.player->addr != g_aim_locked_addr || pick.player->id != g_aim_locked_id)) {
            g_aim_switch_cooldown_until = now + (unsigned long)min_switch_delay;
            aim_release();
            pick.player = NULL;
        }
        if (pick.player && g_aim_switch_cooldown_until && now < g_aim_switch_cooldown_until) {
            pick.player = NULL;
        }
        if (!pick.player) {
            bool locked_down_or_dead = false;
            if (lock_addr) {
                for (int i = 0; i < count; ++i) {
                    if (players[i].addr == lock_addr && players[i].id == lock_id &&
                        (players[i].dead || players[i].knocked)) {
                        locked_down_or_dead = true;
                        break;
                    }
                }
            }
            if (locked_down_or_dead || !camera_lock || !g_aim_last_at || now - g_aim_last_at > 100)
                aim_release();
        } else {
            const RR_PLAYER* p = pick.player;
            const unsigned sample_dt = (snapshot_at && g_aim_last_at && snapshot_at > g_aim_last_at)
                ? (unsigned)(snapshot_at - g_aim_last_at) : elapsed;
            const unsigned age_ms = (snapshot_at && now >= snapshot_at)
                ? (unsigned)(now - snapshot_at) : 0u;
            const int same_target = (p->addr == g_aim_locked_addr && p->id == g_aim_locked_id);

            if (silent) {
                RR_V3 aim = pick.point;
                RR_V3 predicted;
                if (b->aa_predict && (p->vel_ok || (g_aim_last_at && same_target)) &&
                    rr_aim_predict_player(p, pick.point, g_aim_last_pos, sample_dt, age_ms, 0, b->aa_pred_scale, &predicted)) {
                    aim = predicted;
                }
                game_silent_aim(1, aim);
                g_silent_target = p->id;
                rr_aim_set_active(p->addr, p->id, aim, 1);
                g_aim_locked_addr = p->addr;
                g_aim_locked_id = p->id;
                g_aim_last_pos = p->pos;
                g_aim_last_at = snapshot_at ? snapshot_at : now;
            } else {
                RR_V3 aim = pick.point;
                const int eff_smooth = b->aa_smooth < 0 ? 0 : b->aa_smooth;
                if (b->aa_predict && (p->vel_ok || (g_aim_last_at && same_target))) {
                    RR_V3 predicted;
                    if (rr_aim_predict_player(p, pick.point, g_aim_last_pos, sample_dt, age_ms, eff_smooth, b->aa_pred_scale, &predicted)) {
                        aim = predicted;
                    }
                }
                const int eff_jitter = b->aa_humanize_jitter < 2 ? 2 : b->aa_humanize_jitter;
                if (p->dist > 1.0f) {
                    const float jt = (float)(now % 6283u) * 0.001f;
                    const float jamp = (float)eff_jitter * 0.0035f;
                    aim.x += sinf(jt * 3.1f) * jamp;
                    aim.y += cosf(jt * 2.3f) * jamp * 0.6f;
                }
                if (game_cam_track(cam, p->addr, aim, eff_smooth, smooth_cam ? 1 : 0)) {
                    rr_aim_set_active(p->addr, p->id, aim, 1);
                    g_aim_locked_addr = p->addr;
                    g_aim_locked_id = p->id;
                    g_aim_last_pos = p->pos;
                    g_aim_last_at = snapshot_at ? snapshot_at : now;
                }
            }
        }
    }

    if (b->aa_trigger && !menu_open && focused && cam->valid && count > 0 &&
        !(GetAsyncKeyState(VK_LBUTTON) & 0x8000)) {
        const unsigned long base_delay = (unsigned long)(b->aa_trigger_delay < 110 ? 110 : b->aa_trigger_delay);
        const unsigned long delay = base_delay + (now % 37u);
        if (now - g_last_trig >= delay) {
            int (*tclear)(RR_V3, RR_V3) = b->aa_los_on ? aim_los_clear : NULL;
            RR_V3 hit_pt;
            if (rr_aim_trigger_check(players, count, cam, (int)g_width, (int)g_height, b, tclear, &hit_pt)) {
                game_trigger_shot();
                g_last_trig = now;
            }
        }
    }
}

static UINT back_buffer_index(IDXGISwapChain* swap) {
    if (!InterlockedCompareExchange(&g_is_flip, 0, 0)) return 0;
    if (g_chain3_owner != swap) {
        if (g_chain3) g_chain3->Release();
        g_chain3 = NULL;
        swap->QueryInterface(IID_PPV_ARGS(&g_chain3));
        /* Cache the failure too - a legacy chain would retry every frame. */
        g_chain3_owner = swap;
    }
    if (!g_chain3) return 0;
    const UINT index = g_chain3->GetCurrentBackBufferIndex();
    return index < (UINT)g_buffer_count ? index : 0;
}

static void poll_hotkeys_and_mods(void) {
    static bool prev_menu_key, prev_esp_key, prev_fc_key, prev_panic_key, cached_zoom_held, cached_focused;
    static unsigned long last_hk, last_status;
    BR_Config* cfg = br_get();
    const unsigned long now = GetTickCount();
    if (!last_hk || now - last_hk >= 32u) {
        last_hk = now;
        cached_focused = (GetForegroundWindow() == g_window);
        const bool focused = cached_focused;
        const int gtier = rr_guard_watchdog_ok() ? rr_guard_tier() : 3;
        if (gtier >= 2 || rr_guard_killed()) {
            if (InterlockedCompareExchange(&g_menu_visible, 0, 0) != 0) br_set_menu_visible(0);
            if (gtier >= 3 || rr_guard_killed()) cfg->panic_active = 1;
            return;
        }
        const bool menu_down = (GetAsyncKeyState(br_menu_hotkey()) & 0x8000) != 0;
        const bool esp_down = focused && ((GetAsyncKeyState(BR_ESP_TOGGLE_KEY) & 0x8000) != 0);
        const int fc_key = cfg->cam_freecam_key;
        const bool fc_down = (focused && fc_key > 0 && fc_key <= 255 && !cfg->menu_open)
            ? ((GetAsyncKeyState(fc_key) & 0x8000) != 0) : false;
        const int pk_key = cfg->panic_key;
        const bool pk_down = (focused && pk_key > 0 && pk_key <= 255)
            ? ((GetAsyncKeyState(pk_key) & 0x8000) != 0) : false;
        if (menu_down && !prev_menu_key) br_request_toggle();
        if (esp_down && !prev_esp_key) {
            cfg->enabled = !cfg->enabled;
            char hbuf[64];
            snprintf(hbuf, sizeof(hbuf), "hk: esp_toggle en=%d", cfg->enabled);
            trace_milestone(hbuf);
        }
        if (fc_down && !prev_fc_key) cfg->cam_freecam = !cfg->cam_freecam;
        if (pk_down && !prev_panic_key) {
            cfg->panic_active = !cfg->panic_active;
            if (cfg->panic_active) br_set_menu_visible(0);
            char hbuf[64];
            snprintf(hbuf, sizeof(hbuf), "hk: panic_toggle pk=%d", cfg->panic_active);
            trace_milestone(hbuf);
        }
        prev_menu_key = menu_down;
        prev_esp_key = esp_down;
        prev_fc_key = fc_down;
        prev_panic_key = pk_down;
        cached_zoom_held = (focused && cfg->zoom_on && cfg->zoom_key > 0 && cfg->zoom_key <= 255 &&
                            !cfg->menu_open && !cfg->panic_active && (GetAsyncKeyState(cfg->zoom_key) & 0x8000) != 0);
    }

    if (now - last_status >= 1000) {
        last_status = now;
        char status[256] = { 0 };
        game_status(status, sizeof(status));
        snprintf(cfg->telem_status, sizeof(cfg->telem_status), "%s", status);
        cfg->telem_game_pid = (int)GetCurrentProcessId();
        static char last_traced_status[256];
        static LONG status_trace_count;
        if (status[0] && strcmp(status, last_traced_status) != 0 &&
            InterlockedIncrement(&status_trace_count) <= 20) {
            snprintf(last_traced_status, sizeof(last_traced_status), "%s", status);
            char line[300];
            snprintf(line, sizeof(line), "status: %s", status);
            trace_milestone(line);
        }
    }

    float req_fov = cfg->cam_fov_on ? (float)cfg->cam_fov : 0.0f;
    if (cached_zoom_held) {
        req_fov = (float)(cfg->zoom_fov < 10 ? 10 : (cfg->zoom_fov > 80 ? 80 : cfg->zoom_fov));
    }
    static float last_fov = -1.0f;
    static int last_scene_hook = -1;
    static int last_scene_busy = -1;
    const int want_scene = br_needs_scene_hook(cfg);
    const int scene_busy = game_scene_hook_busy();
    const int scene_retry = want_scene && !game_scene_hook_ready();
    if (req_fov != last_fov || want_scene != last_scene_hook || scene_retry ||
        (!want_scene && (scene_busy || last_scene_busy != scene_busy))) {
        last_fov = req_fov;
        last_scene_hook = want_scene;
        last_scene_busy = scene_busy;
        game_cam_fov(req_fov);
    }

    static int last_wm[4] = {-1, -1, -1, -1};
    const int cur_wm[4] = {
        cfg->panic_active ? 0 : cfg->aa_no_recoil,
        cfg->panic_active ? 100 : (cfg->aa_recoil_pct > 85 ? 85 : cfg->aa_recoil_pct),
        cfg->panic_active ? 0 : cfg->aa_no_spread,
        cfg->panic_active ? 0 : cfg->no_cam_shake
    };
    if (memcmp(last_wm, cur_wm, sizeof(cur_wm)) != 0) {
        memcpy(last_wm, cur_wm, sizeof(cur_wm));
        game_weapon_mods(cur_wm[0], cur_wm[1], cur_wm[2], cur_wm[3]);
    }

    const RR_RISKY_CFG rk = cfg->panic_active ? RR_RISKY_CFG{} : RR_RISKY_CFG{
        cfg->speed_on, cfg->speed_pct > 112 ? 112 : cfg->speed_pct, cfg->no_inertia, cfg->inf_stamina,
        cfg->high_jump_on, cfg->high_jump_pct > 110 ? 110 : cfg->high_jump_pct, cfg->low_grav,
        cfg->rapid_fire_on, cfg->rapid_fire_pct > 108 ? 108 : cfg->rapid_fire_pct, cfg->full_auto,
        cfg->instant_ads, 0,
        cfg->instant_reload, cfg->auto_reload, cfg->long_range,
        cfg->weapon_range_pct > 108 ? 108 : cfg->weapon_range_pct,
        cfg->air_control, cfg->feather_fall,
        cfg->no_flash, cfg->no_move_spread, cfg->high_step,
        cfg->step_height > 8 ? 8 : cfg->step_height
    };
    static RR_RISKY_CFG last_rk;
    static bool rk_init;
    if (!rk_init || memcmp(&last_rk, &rk, sizeof(rk)) != 0) {
        rk_init = true;
        last_rk = rk;
        game_risky_mods(&rk);
    }
    if (cfg->auto_bhop && !cfg->menu_open && cached_focused &&
        (GetAsyncKeyState(VK_SPACE) & 0x8000) != 0) {
        static bool was_grounded;
        static DWORD last_bhop;
        const bool grounded = game_local_grounded() != 0;
        const DWORD bnow = GetTickCount();
        if (grounded && !was_grounded && bnow - last_bhop >= 160u) {
            game_trigger_jump();
            last_bhop = bnow;
        }
        was_grounded = grounded;
    }
}

static unsigned compute_cfg_mask(const BR_Config* c, int menu_open) {
    unsigned m = 0;
    if (c->enabled) m |= 1u << 0;
    if (br_esp_players_active(c)) m |= 1u << 1;
    if (br_esp_rigs_active(c)) m |= 1u << 2;
    if (c->hud_watermark) m |= 1u << 3;
    if (c->radar_on) m |= 1u << 4;
    if (c->tung_tung_model) m |= 1u << 5;
    if (c->mat_chams || c->local_mat_chams || c->gun_chams) m |= 1u << 6;
    if (c->aa_on || c->aa_trigger) m |= 1u << 7;
    if (br_needs_scanner(c)) m |= 1u << 8;
    if (menu_open || c->menu_open) m |= 1u << 9;
    return m;
}

static __declspec(noinline) void safe_aim_tick(const RR_PLAYER* players, int count, const RR_CAMERA* cam, DWORD snapshot_at) {
    __try {
        aim_tick(players, count, cam, snapshot_at);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

static __declspec(noinline) void safe_draw_esp(const RR_PLAYER* players, int count, const RR_CAMERA* cam, int vw, int vh) {
    __try {
        draw_esp(players, count, cam, vw, vh);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

static __declspec(noinline) void safe_refresh_render(RR_PLAYER* players, int count, RR_CAMERA* render_camera) {
    __try {
        if (!game_cam_render_state(render_camera))
            game_refresh_render_camera(render_camera);
        game_refresh_render_players(players, count, render_camera);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

static __declspec(noinline) void safe_render_menu(void) {
    __try {
        amphetaminehaxx::render();
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

static void log_frame_perf(unsigned long total_us, unsigned long max_us, unsigned long esp_us, unsigned long dx_us,
                           UINT index, int full_rigs, int partial_rigs,
                           const BR_Config* cfg, int menu_open, const char* tag) {
    if (!diag_log_enabled()) return;
    static LARGE_INTEGER freq;
    if (!freq.QuadPart) QueryPerformanceFrequency(&freq);
    const LONGLONG f = freq.QuadPart ? freq.QuadPart : 1;
    RR_PERF_STATS gp = { 0 };
    game_perf_take(&gp);
    const unsigned long snap_calls = (unsigned long)InterlockedExchange64(&g_perf_snap_calls, 0);
    const unsigned long snap_us = (unsigned long)((InterlockedExchange64(&g_perf_snap_ticks, 0) * 1000000LL) / f);
    const unsigned mask = compute_cfg_mask(cfg, menu_open);
    internal_logf("present #%lu draws=%lu empty=%lu buf_fail=%lu rtv_fail=%lu test=%lu idx=%u buffers=%d ready=%d players=%d full_rigs=%d partial_rigs=%d phase=%d avg_us=%lu max_us=%lu esp_us=%lu dx_us=%lu cam=%lu/%luus(lm=%lu,br=%lu,rest=%lu,max=%lu) push=%lu/%luus snap=%lu/%luus scan=%lu/%luus mask=0x%x%s",
                  g_present_n, g_draw_n, g_empty_n, g_buf_fail, g_rtv_fail, g_test_skip,
                  index, g_buffer_count, (int)InterlockedCompareExchange(&g_ready, 0, 0),
                  g_last_players, full_rigs, partial_rigs, game_phase_get(),
                  total_us, max_us, esp_us, dx_us,
                  gp.cam_calls, gp.cam_us, gp.cam_lm_us, gp.cam_brain_us, gp.cam_rest_us, gp.cam_max_us,
                  gp.push_calls, gp.push_us,
                  snap_calls, snap_us, gp.scan_calls, gp.scan_us,
                  mask, tag ? tag : "");
}

static bool draw_frame(IDXGISwapChain* swap) {
    static DWORD last_snapshot;
    static uint64_t last_sequence;
    static unsigned last_generation;
    static int full_rigs, partial_rigs;
    static LARGE_INTEGER qpc_freq;
    static LONGLONG acc_esp_ticks, acc_dx_ticks, acc_total_ticks, max_total_ticks;
    if (!qpc_freq.QuadPart) QueryPerformanceFrequency(&qpc_freq);
    LARGE_INTEGER t0, t1, t2, t3;
    QueryPerformanceCounter(&t0);
    if (g_present_n == 1) internal_log("first frame on the title's swap chain");

    poll_hotkeys_and_mods();
    BR_Config* cfg = br_get();
    cfg->cham_on = 0;
    cfg->local_chams = 0;
    const int gtier = rr_guard_tier();
    const bool v3_killed = (rr_guard_killed() || gtier >= 3);
    static DWORD v3_banner_since;
    bool v3_show_banner = false;
    if (v3_killed) {
        if (!v3_banner_since) v3_banner_since = GetTickCount() ? GetTickCount() : 1u;
        if (GetTickCount() - v3_banner_since < 5000u) v3_show_banner = true;
        else return false;
    }
    const int menu_open = !v3_killed && (InterlockedCompareExchange(&g_menu_visible, 0, 0) != 0);
    if (!v3_show_banner && !br_needs_overlay(cfg, menu_open)) {
        safe_aim_tick(NULL, 0, NULL, 0);
        QueryPerformanceCounter(&t3);
        const LONGLONG dt = t3.QuadPart - t0.QuadPart;
        acc_total_ticks += dt;
        if (dt > max_total_ticks) max_total_ticks = dt;
        if ((g_present_n % 600) == 0) {
            const LONGLONG freq = qpc_freq.QuadPart ? qpc_freq.QuadPart : 1;
            const unsigned long total_us = (unsigned long)((acc_total_ticks * 1000000LL) / (freq * 600LL));
            const unsigned long max_us = (unsigned long)((max_total_ticks * 1000000LL) / freq);
            const unsigned long esp_us = (unsigned long)((acc_esp_ticks * 1000000LL) / (freq * 600LL));
            const unsigned long dx_us = (unsigned long)((acc_dx_ticks * 1000000LL) / (freq * 600LL));
            acc_esp_ticks = acc_dx_ticks = acc_total_ticks = max_total_ticks = 0;
            log_frame_perf(total_us, max_us, esp_us, dx_us, 0, 0, 0, cfg, menu_open, " idle");
        }
        return false;
    }

    const UINT index = back_buffer_index(swap);
    ComPtr<ID3D11Texture2D> backbuffer;
    if (FAILED(swap->GetBuffer(index, IID_PPV_ARGS(&backbuffer))) || !backbuffer) {
        ++g_buf_fail;
        return false;
    }
    D3D11_TEXTURE2D_DESC buffer_desc;
    backbuffer->GetDesc(&buffer_desc);
    g_width = buffer_desc.Width;
    g_height = buffer_desc.Height;
    ImGui_ImplDX11_NewFrame();
    ImGui_ImplWin32_NewFrame();
    feed_mouse();

    ImGui::NewFrame();
    {
        static int applied_font = -1, applied_px = -1;
        if (cfg->esp_font != applied_font || cfg->esp_font_px != applied_px) {
            ImFont* f = menu::esp_clean_font;
            if (cfg->esp_font == 1) f = menu::nick_fonts[0];
            else if (cfg->esp_font == 2) f = menu::info_fonts[1];
            else if (cfg->esp_font == 3) f = menu::nick_fonts[1];
            else if (cfg->esp_font == 4) f = menu::dist_font;
            if (!f) f = menu::esp_clean_font ? menu::esp_clean_font : menu::dist_font;
            const float px = (float)(cfg->esp_font_px < 10 ? 10 : (cfg->esp_font_px > 20 ? 20 : cfg->esp_font_px));
            if (f) gpu_set_esp_font(f, px);
            applied_font = cfg->esp_font;
            applied_px = cfg->esp_font_px;
        }
    }
    {
        static int prev_en = -1, prev_box = -1, prev_pk = -1, prev_cham = -1, prev_feat = -1;
        const int cham_bits = (cfg->mat_chams ? 2 : 0) | (cfg->vehicle_chams ? 4 : 0) |
                              (cfg->local_mat_chams ? 16 : 0) | (cfg->gun_chams ? 32 : 0) |
                              (cfg->tung_tung_model ? 64 : 0);
        const int feat_bits = (cfg->esp_vis_check ? 1 : 0) | (cfg->aa_on ? 2 : 0) |
                              (cfg->speed_on ? 4 : 0) | (cfg->cam_fov_on ? 8 : 0) |
                              (cfg->cam_third_person ? 16 : 0) | (cfg->cam_freecam ? 32 : 0) |
                              (cfg->world_sun ? 64 : 0) | (cfg->world_fog_off ? 128 : 0) |
                              (cfg->show_tracers ? 256 : 0);
        if (prev_en < 0) {
            prev_en = cfg->enabled; prev_box = cfg->show_box;
            prev_pk = cfg->panic_active; prev_cham = cham_bits; prev_feat = feat_bits;
        } else if (cfg->enabled != prev_en || cfg->show_box != prev_box ||
                   cfg->panic_active != prev_pk || cham_bits != prev_cham || feat_bits != prev_feat) {
            char cbuf[160];
            snprintf(cbuf, sizeof(cbuf), "cfg_pre: en %d->%d box %d->%d pk %d->%d ch %d->%d ft 0x%x->0x%x open=%d",
                     prev_en, cfg->enabled, prev_box, cfg->show_box, prev_pk, cfg->panic_active,
                     prev_cham, cham_bits, prev_feat, feat_bits, menu_open);
            trace_milestone(cbuf);
            prev_en = cfg->enabled; prev_box = cfg->show_box;
            prev_pk = cfg->panic_active; prev_cham = cham_bits; prev_feat = feat_bits;
        }
    }
    safe_render_menu();
    {
        static int post_en = -1, post_box = -1;
        if (post_en < 0) { post_en = cfg->enabled; post_box = cfg->show_box; }
        else if (cfg->enabled != post_en || cfg->show_box != post_box) {
            const ImGuiIO& io = ImGui::GetIO();
            char cbuf[128];
            snprintf(cbuf, sizeof(cbuf), "cfg_ui: en %d->%d box %d->%d open=%d lmb=%d mx=%.0f my=%.0f",
                     post_en, cfg->enabled, post_box, cfg->show_box, menu_open,
                     (GetAsyncKeyState(VK_LBUTTON) & 0x8000) ? 1 : 0, io.MousePos.x, io.MousePos.y);
            trace_milestone(cbuf);
            post_en = cfg->enabled; post_box = cfg->show_box;
        }
    }
    static ULONGLONG next_accent_at;
    const ULONGLONG accent_now = GetTickCount64();
    if (accent_now >= next_accent_at) {
        next_accent_at = accent_now + 1000;
        publish_log_accent();
    }

    {
        /* Keep a render-local copy so drawing never holds the producer lock. */
        static RR_PLAYER* players;
        static RR_CAMERA camera;
        if (!players) {
            players = (RR_PLAYER*)VirtualAlloc(NULL, sizeof(RR_PLAYER) * snapshot_capacity,
                                               MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!players) {
                ImGui::EndFrame();
                return false;
            }
        }
        int count = 0;
        if (br_needs_snapshot(cfg)) {
            if (TryAcquireSRWLockShared(&g_snapshot_lock)) {
                if (g_snapshot_players && last_sequence != g_snapshot_sequence) {
                    last_sequence = g_snapshot_sequence;
                    last_snapshot = g_snapshot_at;
                    last_generation = g_snapshot_generation;
                    g_last_players = g_snapshot_count;
                    if (g_last_players < 0) g_last_players = 0;
                    if ((size_t)g_last_players > snapshot_capacity) g_last_players = (int)snapshot_capacity;
                    camera = g_snapshot_camera;
                    if (g_last_players > 0)
                        memcpy(players, g_snapshot_players, sizeof(RR_PLAYER) * g_last_players);
                    full_rigs = partial_rigs = 0;
                    for (int i = 0; i < g_last_players; ++i) {
                        if (players[i].full_rig) ++full_rigs;
                        else if (players[i].nbones > 0) ++partial_rigs;
                    }
                }
                ReleaseSRWLockShared(&g_snapshot_lock);
            }
            count = last_sequence && last_generation == game_world_generation() &&
                    GetTickCount() - last_snapshot <= 2000u ? g_last_players : 0;
        } else {
            g_last_players = 0;
            full_rigs = partial_rigs = 0;
        }
        static volatile LONG draw_cnt_once, draw_cam_once, draw_ply_once, draw_aim_once, draw_esp_once;
        static volatile LONG draw_vcam_once, draw_vcam_esp_once;
        const bool trace_this_cnt = (count > 0) && (InterlockedExchange(&draw_cnt_once, 1) == 0);
        if (trace_this_cnt) {
            if (g_veh_handle) {
                RemoveVectoredExceptionHandler(g_veh_handle);
                g_veh_handle = NULL;
            }
            install_crash_diag();
            trace_milestone("draw: count>0 enter");
        }
        RR_CAMERA render_camera = camera;
        if (count) {
            safe_refresh_render(players, count, &render_camera);
            if (trace_this_cnt && InterlockedExchange(&draw_cam_once, 1) == 0)
                trace_milestone("draw: cam_refresh ok");
            if (trace_this_cnt && InterlockedExchange(&draw_ply_once, 1) == 0)
                trace_milestone("draw: players_refresh ok");
        }
        const bool trace_vcam = (count > 0 && render_camera.valid) && (InterlockedExchange(&draw_vcam_once, 1) == 0);
        if (trace_vcam) trace_milestone("draw: valid_cam enter");
        InterlockedExchange(&g_rphase, 2);
        safe_aim_tick(players, count, &render_camera, last_snapshot);
        if (trace_this_cnt && InterlockedExchange(&draw_aim_once, 1) == 0)
            trace_milestone("draw: aim ok");
        InterlockedExchange(&g_rphase, 3);
        QueryPerformanceCounter(&t1);
        safe_draw_esp(players, count, &render_camera,
                      (int)g_width, (int)g_height);
        if (trace_this_cnt && InterlockedExchange(&draw_esp_once, 1) == 0)
            trace_milestone("draw: esp ok");
        if (trace_vcam && InterlockedExchange(&draw_vcam_esp_once, 1) == 0)
            trace_milestone("draw: valid_cam esp ok");
        {
            const int gt = rr_guard_watchdog_ok() ? rr_guard_tier() : 3;
            if (gt >= 1) {
                auto* fg = ImGui::GetForegroundDrawList();
                const float sw = (float)g_width;
                const float sh = (float)g_height;
                if (gt >= 3) {
                    const float cw = 440.0f, ch = 84.0f;
                    const float cx = (sw - cw) * 0.5f, cy = 48.0f;
                    fg->AddRectFilled(ImVec2(cx, cy), ImVec2(cx + cw, cy + ch), IM_COL32(28, 8, 10, 235), 8.0f);
                    fg->AddRect(ImVec2(cx, cy), ImVec2(cx + cw, cy + ch), IM_COL32(220, 48, 48, 255), 8.0f, 0, 2.0f);
                    fg->AddText(ImVec2(cx + 22.0f, cy + 16.0f), IM_COL32(255, 78, 78, 255),
                                SLTN_STR("PUNISHMENT V3  -  SESSION TERMINATED"));
                    fg->AddText(ImVec2(cx + 22.0f, cy + 44.0f), IM_COL32(235, 220, 220, 230),
                                SLTN_STR("Analysis / Tamper Confirmed  |  HWID & Key Revoked"));
                } else if (gt == 2) {
                    const float cw = 420.0f, ch = 64.0f;
                    const float cx = (sw - cw) * 0.5f, cy = 42.0f;
                    fg->AddRectFilled(ImVec2(cx, cy), ImVec2(cx + cw, cy + ch), IM_COL32(24, 10, 10, 220), 6.0f);
                    fg->AddRect(ImVec2(cx, cy), ImVec2(cx + cw, cy + ch), IM_COL32(220, 75, 45, 240), 6.0f, 0, 1.5f);
                    fg->AddText(ImVec2(cx + 20.0f, cy + 12.0f), IM_COL32(255, 110, 65, 255),
                                SLTN_STR("PUNISHMENT V2  -  ACTIVE DISRUPTION"));
                    fg->AddText(ImVec2(cx + 20.0f, cy + 36.0f), IM_COL32(230, 220, 220, 220),
                                SLTN_STR("Close IDA / Debuggers immediately or V3 termination follows"));
                    (void)sh;
                } else {
                    fg->AddText(ImVec2(16.0f, 14.0f), IM_COL32(255, 185, 55, 255),
                                SLTN_STR("PUNISHMENT V1 - ANALYSIS TOOL DETECTED"));
                }
            }
        }
        QueryPerformanceCounter(&t2);
        acc_esp_ticks += (t2.QuadPart - t1.QuadPart);
        if (!count) ++g_empty_n;
    }
    static volatile LONG draw_imgui_once, draw_vtx_once, draw_rtv_once, draw_dx11_once, draw_end_once;
    ImGui::Render();
    if (InterlockedCompareExchange(&g_snap_pop_seen, 0, 0) != 0 &&
        InterlockedExchange(&draw_imgui_once, 1) == 0)
        trace_milestone("draw: imgui_render ok");

    InterlockedExchange(&g_rphase, 4);

    bool drew = false;
    QueryPerformanceCounter(&t2);
    ImDrawData* draw_data = ImGui::GetDrawData();
    if (draw_data && draw_data->TotalVtxCount > 0) {
        const bool trace_vtx = (InterlockedExchange(&draw_vtx_once, 1) == 0);
        if (trace_vtx) trace_milestone("draw: vtx>0 enter");
        ID3D11RenderTargetView* target = get_cached_rtv(backbuffer.Get(), buffer_desc);
        if (!target) {
            ++g_rtv_fail;
        } else {
            if (trace_vtx && InterlockedExchange(&draw_rtv_once, 1) == 0)
                trace_milestone("draw: rtv ok");
            InterlockedExchange(&g_rphase, 5);
            g_context->OMSetRenderTargets(1, &target, NULL);
            ImGui_ImplDX11_RenderDrawData(draw_data);
            if (trace_vtx && InterlockedExchange(&draw_dx11_once, 1) == 0)
                trace_milestone("draw: dx11_render ok");
            g_context->OMSetRenderTargets(0, NULL, NULL);
            ++g_draw_n;
            drew = true;
            if (trace_vtx && InterlockedExchange(&draw_end_once, 1) == 0)
                trace_milestone("draw: frame_end ok");
        }
    }
    QueryPerformanceCounter(&t3);
    const LONGLONG dx_dt = t3.QuadPart - t2.QuadPart;
    const LONGLONG frame_dt = t3.QuadPart - t0.QuadPart;
    acc_dx_ticks += dx_dt;
    acc_total_ticks += frame_dt;
    if (frame_dt > max_total_ticks) max_total_ticks = frame_dt;
    InterlockedExchange(&g_rphase, 0);

    if ((g_present_n % 600) == 0) {
        const LONGLONG freq = qpc_freq.QuadPart ? qpc_freq.QuadPart : 1;
        const unsigned long total_us = (unsigned long)((acc_total_ticks * 1000000LL) / (freq * 600LL));
        const unsigned long max_us = (unsigned long)((max_total_ticks * 1000000LL) / freq);
        const unsigned long esp_us = (unsigned long)((acc_esp_ticks * 1000000LL) / (freq * 600LL));
        const unsigned long dx_us = (unsigned long)((acc_dx_ticks * 1000000LL) / (freq * 600LL));
        acc_esp_ticks = acc_dx_ticks = acc_total_ticks = max_total_ticks = 0;
        log_frame_perf(total_us, max_us, esp_us, dx_us, index, full_rigs, partial_rigs, cfg, menu_open, "");
    }
    return drew;
}

static bool on_present(IDXGISwapChain* swap, UINT sync, UINT flags, const char* slot) {
    if (flags & DXGI_PRESENT_TEST) { ++g_test_skip; return false; }
    if (!TryAcquireSRWLockExclusive(&g_render_lock)) return false;
    if (swap != g_swap) {
        clear_rtv_cache();
        DXGI_SWAP_CHAIN_DESC desc = {};
        if (FAILED(swap->GetDesc(&desc)) || !desc.OutputWindow ||
            (g_window && g_window != desc.OutputWindow && IsWindow(g_window)) ||
            !init_render(swap, desc)) {
            ReleaseSRWLockExclusive(&g_render_lock);
            return false;
        }
    }
    ++g_present_n;
    if (g_present_n == 1) trace_milestone("present: #1");
    else if (g_present_n == 10) trace_milestone("present: #10");
    else if (g_present_n == 50) {
        trace_milestone("present: #50");
        if (g_veh_handle) {
            RemoveVectoredExceptionHandler(g_veh_handle);
            g_veh_handle = NULL;
        }
        install_crash_diag();
    } else if (g_present_n == 150) trace_milestone("present: #150");
    else if (g_present_n == 300) trace_milestone("present: #300");
    if (g_present_n <= 8)
        internal_logf("%s #%lu sync=%u flags=0x%x", slot, g_present_n, sync, flags);
    const bool drew = draw_frame(swap);
    ReleaseSRWLockExclusive(&g_render_lock);
    return drew;
}

static void* g_shadow_vtable[64];
static IDXGISwapChain* g_hooked_swap;

static HRESULT WINAPI resize_buffers_hook(IDXGISwapChain* swap, UINT count, UINT width, UINT height,
                                          DXGI_FORMAT fmt, UINT flags) {
    static volatile LONG once;
    if (InterlockedExchange(&once, 1) == 0) trace_milestone("hook: resize_buffers");
    AcquireSRWLockExclusive(&g_render_lock);
    clear_rtv_cache();
    if (g_chain3) { g_chain3->Release(); g_chain3 = NULL; }
    g_chain3_owner = NULL;
    if (count > 0) g_buffer_count = (int)count;
    ReleaseSRWLockExclusive(&g_render_lock);
    return g_resize_original(swap, count, width, height, fmt, flags);
}

static HRESULT WINAPI resize_buffers1_hook(IDXGISwapChain3* swap, UINT count, UINT width, UINT height,
                                           DXGI_FORMAT fmt, UINT flags, const UINT* node_mask,
                                           IUnknown* const* present_queue) {
    static volatile LONG once;
    if (InterlockedExchange(&once, 1) == 0) trace_milestone("hook: resize_buffers1");
    AcquireSRWLockExclusive(&g_render_lock);
    clear_rtv_cache();
    if (g_chain3) { g_chain3->Release(); g_chain3 = NULL; }
    g_chain3_owner = NULL;
    if (count > 0) g_buffer_count = (int)count;
    ReleaseSRWLockExclusive(&g_render_lock);
    if (g_resize1_original)
        return g_resize1_original(swap, count, width, height, fmt, flags, node_mask, present_queue);
    return reinterpret_cast<RESIZE_BUFFERS1_FN>(g_shadow_vtable[39])(
        swap, count, width, height, fmt, flags, node_mask, present_queue);
}

static HRESULT WINAPI present_hook(IDXGISwapChain* swap, UINT sync, UINT flags) {
    InterlockedExchange(&g_boot_phase, 7);
    on_present(swap, sync, flags, "present");
    return g_present_original(swap, sync, flags);
}

static HRESULT WINAPI present1_hook(IDXGISwapChain1* swap, UINT sync, UINT flags, const DXGI_PRESENT_PARAMETERS* params) {
    static volatile LONG once;
    if (InterlockedExchange(&once, 1) == 0) trace_milestone("hook: present1");
    InterlockedExchange(&g_boot_phase, 7);
    const bool drew = on_present(swap, sync, flags, "present1");
    /* Forward original params when idle; drop dirty rects only when overlay
     * quads were drawn outside the game's own update region. */
    return g_present1_original(swap, sync, flags, drew ? NULL : params);
}

typedef struct {
    DWORD pid;
    HWND found;
} GAME_WIN_SEARCH;

static BOOL CALLBACK enum_proc_window(HWND hwnd, LPARAM lparam) {
    auto* s = reinterpret_cast<GAME_WIN_SEARCH*>(lparam);
    if (!IsWindowVisible(hwnd)) return TRUE;
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != s->pid) return TRUE;
    RECT rc{};
    if (!GetClientRect(hwnd, &rc)) return TRUE;
    if ((rc.right - rc.left) >= 320 && (rc.bottom - rc.top) >= 240) {
        s->found = hwnd;
        return FALSE;
    }
    return TRUE;
}

static HWND find_process_main_window(void) {
    GAME_WIN_SEARCH s{ GetCurrentProcessId(), NULL };
    EnumWindows(enum_proc_window, reinterpret_cast<LPARAM>(&s));
    return s.found;
}

static size_t discover_swap_hwnd_offset(IDXGISwapChain* swap, HWND expected_hwnd) {
    const size_t max_off = 0x800;
    const uintptr_t base = reinterpret_cast<uintptr_t>(swap);
    for (size_t off = sizeof(void*) * 2; off + sizeof(HWND) <= max_off; off += sizeof(void*)) {
        HWND val = NULL;
        if (!rr_read(base + off, &val, sizeof(val))) break;
        if (val == expected_hwnd) return off;
    }
    return 0;
}

static bool verify_live_swapchain(uintptr_t cand, HWND game_win) {
    uintptr_t vt = 0;
    uintptr_t get_desc_fn = 0;
    if (!rr_read(cand, &vt, sizeof(vt)) || vt < 0x10000ULL ||
        !rr_read(vt + 12u * sizeof(uintptr_t), &get_desc_fn, sizeof(get_desc_fn)) ||
        get_desc_fn < 0x10000ULL)
        return false;
    DXGI_SWAP_CHAIN_DESC desc{};
    HRESULT hr = E_FAIL;
    __try {
        hr = reinterpret_cast<IDXGISwapChain*>(cand)->GetDesc(&desc);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return SUCCEEDED(hr) && desc.OutputWindow == game_win && desc.BufferCount >= 1;
}

static IDXGISwapChain* find_live_swapchain(void* orig_vt, void* sec_vt, size_t hwnd_off,
                                           HWND game_win, IDXGISwapChain* exclude_probe) {
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    uintptr_t cursor = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    const uintptr_t limit = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);
    const uintptr_t exclude = reinterpret_cast<uintptr_t>(exclude_probe);
    const size_t min_obj = hwnd_off ? (hwnd_off + sizeof(HWND)) : 0x40u;

    while (cursor < limit) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery(reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi))) break;
        const uintptr_t rbase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const size_t rsize = mbi.RegionSize;
        const uintptr_t next = rbase + rsize;
        if (next <= cursor) break;
        cursor = next;

        if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE) continue;
        if (mbi.Protect != PAGE_READWRITE && mbi.Protect != PAGE_EXECUTE_READWRITE) continue;
        if (rsize < min_obj) continue;

        const uintptr_t end = rbase + rsize - min_obj;
        for (uintptr_t addr = rbase; addr <= end; addr += sizeof(void*)) {
            if (addr == exclude) continue;
            const auto* slots = reinterpret_cast<void* const*>(addr);
            if (slots[0] != orig_vt) continue;
            if (sec_vt && slots[1] != sec_vt) continue;
            if (hwnd_off && *reinterpret_cast<HWND const*>(addr + hwnd_off) != game_win) continue;
            if (verify_live_swapchain(addr, game_win))
                return reinterpret_cast<IDXGISwapChain*>(addr);
        }
    }
    return NULL;
}

struct RR_INTERNAL_HINT {
    uint64_t magic;
    uint64_t dxgi_vt_rva;
    uint64_t dxgi_sec_rva;
    uint32_t hwnd_off;
    uint32_t pdata_rva;
    uint32_t pdata_count;
    uint32_t pdata_done;
};
static volatile RR_INTERNAL_HINT g_dxgi_hint = { 0xE17C39A48D52B60FULL, 0, 0, 0, 0, 0, 0 };

#pragma pack(push, 8)
struct RR_SESSION_STAMP {
    uint64_t magic;
    uint64_t nonce;
    uint64_t seal;
    int64_t  expiry_unix;
    char     label[24];
    uint32_t authorized;
    uint32_t reserved;
};
#pragma pack(pop)
static volatile RR_SESSION_STAMP g_session_stamp = { 0x9D4A7C2E1B83F651ULL, 0, 0, 0, {0}, 0, 0 };

static uint64_t rr_session_mix64(uint64_t x) {
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

static uint64_t rr_compute_session_seal(uint64_t nonce, uint64_t base, uint32_t pid,
                                        int64_t expiry, uint32_t pdata_rva, uint32_t pdata_count,
                                        const char* label) {
    uint64_t h = 0x7E3B59C182D4A60FULL ^ rr_session_mix64(nonce ^ 0xA24BAED4963EE407ULL);
    h = rr_session_mix64(h ^ base);
    h = rr_session_mix64(h ^ ((uint64_t)pid * 0x9E3779B97F4A7C15ULL));
    h = rr_session_mix64(h ^ (uint64_t)expiry);
    h = rr_session_mix64(h ^ (((uint64_t)pdata_rva << 32) | (uint64_t)pdata_count));
    if (label) {
        for (int i = 0; i < 24 && label[i]; ++i)
            h = rr_session_mix64(h ^ ((uint64_t)(unsigned char)label[i] << ((i & 7) * 8)));
    }
    return h;
}

const char* br_session_label(void) {
    return g_cached_session_label[0] ? g_cached_session_label : "Active";
}

int64_t br_session_expiry(void) {
    return g_cached_session_expiry;
}

static int64_t current_unix_seconds(void) {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    return (int64_t)((uli.QuadPart - 116444736000000000ULL) / 10000000ULL);
}

static bool verify_session_stamp(HMODULE self, uint64_t* out_seal, uint64_t* out_expected) {
    if (g_session_stamp.magic != 0x9D4A7C2E1B83F651ULL ||
        g_session_stamp.authorized != 1 ||
        g_session_stamp.nonce == 0)
        return false;
    char lbl[24]{};
    for (int i = 0; i < 24; ++i) lbl[i] = g_session_stamp.label[i];
    const int64_t exp = g_session_stamp.expiry_unix;
    if (exp > 0 && current_unix_seconds() > exp) return false;
    const uint64_t expected = rr_compute_session_seal(
        g_session_stamp.nonce,
        reinterpret_cast<uint64_t>(self),
        (uint32_t)GetCurrentProcessId(),
        exp,
        g_dxgi_hint.pdata_rva,
        g_dxgi_hint.pdata_count,
        lbl);
    const uint64_t got = g_session_stamp.seal;
    if (out_seal) *out_seal = got;
    if (out_expected) *out_expected = expected;
    if (got != expected) return false;
    memcpy(g_cached_session_label, lbl, 23);
    g_cached_session_label[23] = 0;
    g_cached_session_expiry = exp;
    volatile char* wipe = reinterpret_cast<volatile char*>(&g_session_stamp);
    for (size_t i = 0; i < sizeof(g_session_stamp); ++i) wipe[i] = 0;
    return true;
}

/* Clone the swap-chain vtable into private storage and replace only the live
 * IDXGISwapChain instance vptr on the heap so dxgi.dll .rdata stays intact. */
static int install_hook(void) {
    HWND game_win = find_process_main_window();
    if (!game_win) return 0;

    void** orig_vt = NULL;
    void* sec_vt = NULL;
    size_t hwnd_off = 0;
    IDXGISwapChain* probe_ptr = NULL;

    if (g_dxgi_hint.magic == 0xE17C39A48D52B60FULL && g_dxgi_hint.dxgi_vt_rva != 0) {
        HMODULE dxgi_mod = GetModuleHandleW(L"dxgi.dll");
        if (dxgi_mod) {
            const uintptr_t dxgi_base = reinterpret_cast<uintptr_t>(dxgi_mod);
            orig_vt = reinterpret_cast<void**>(dxgi_base + g_dxgi_hint.dxgi_vt_rva);
            sec_vt = g_dxgi_hint.dxgi_sec_rva
                ? reinterpret_cast<void*>(dxgi_base + g_dxgi_hint.dxgi_sec_rva)
                : NULL;
            hwnd_off = (size_t)g_dxgi_hint.hwnd_off;
        }
    }

    if (!orig_vt) {
        HWND probe_win = CreateWindowExW(0, L"Static", L"", WS_OVERLAPPED,
                                         0, 0, 8, 8, NULL, NULL, GetModuleHandleW(NULL), NULL);
        if (!probe_win) {
            internal_logf("probe window failed (%lu)", GetLastError());
            return 0;
        }

        DXGI_SWAP_CHAIN_DESC desc;
        memset(&desc, 0, sizeof(desc));
        desc.BufferCount = 1;
        desc.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
        desc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
        desc.OutputWindow = probe_win;
        desc.SampleDesc.Count = 1;
        desc.Windowed = TRUE;
        desc.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

        IDXGISwapChain* probe_swap = NULL;
        ID3D11Device* probe_device = NULL;
        ID3D11DeviceContext* probe_context = NULL;
        D3D_FEATURE_LEVEL level;
        HRESULT hr = D3D11CreateDeviceAndSwapChain(
            NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0, D3D11_SDK_VERSION,
            &desc, &probe_swap, &probe_device, &level, &probe_context);

        probe_ptr = probe_swap;
        if (SUCCEEDED(hr) && probe_swap) {
            orig_vt = *(void***)probe_swap;
            sec_vt = *(void**)((uintptr_t)probe_swap + sizeof(void*));
            hwnd_off = discover_swap_hwnd_offset(probe_swap, probe_win);
        } else {
            internal_logf("probe device failed hr=0x%08lX swap=%p", (unsigned long)hr, (void*)probe_swap);
        }
        if (probe_context) probe_context->Release();
        if (probe_device) probe_device->Release();
        if (probe_swap) probe_swap->Release();
        DestroyWindow(probe_win);
    }

    if (!orig_vt) return 0;

    IDXGISwapChain* target = find_live_swapchain((void*)orig_vt, sec_vt, hwnd_off, game_win, probe_ptr);
    if (!target && hwnd_off)
        target = find_live_swapchain((void*)orig_vt, sec_vt, 0, game_win, probe_ptr);
    if (!target) return 0;

    g_present_original = (PRESENT_FN)orig_vt[8];
    g_resize_original = (RESIZE_BUFFERS_FN)orig_vt[13];
    g_present1_original = (PRESENT1_FN)orig_vt[22];
    memset(g_shadow_vtable, 0, sizeof(g_shadow_vtable));
    if (!rr_read((uint64_t)(uintptr_t)orig_vt, g_shadow_vtable, sizeof(g_shadow_vtable)))
        memcpy(g_shadow_vtable, orig_vt, sizeof(void*) * 48);
    g_resize1_original = (RESIZE_BUFFERS1_FN)g_shadow_vtable[39];
    g_shadow_vtable[8] = (void*)present_hook;
    g_shadow_vtable[13] = (void*)resize_buffers_hook;
    g_shadow_vtable[22] = (void*)present1_hook;
    if (g_resize1_original) g_shadow_vtable[39] = (void*)resize_buffers1_hook;

    g_hooked_swap = target;
    MemoryBarrier();
    InterlockedExchangePointer(reinterpret_cast<PVOID volatile*>(target), g_shadow_vtable);
    InterlockedExchange(&g_boot_phase, 4);
    trace_milestone("hook: install_hook ok");
    return 1;
}

static void boot_log(const char* text);
static LONG g_hook_attempts;

static void WINAPI hook_install_tick(LPVOID param) {
    (void)param;
    static volatile LONG busy;
    if (InterlockedCompareExchange(&busy, 1, 0) != 0) return;

    if (InterlockedCompareExchange(&g_hook_installed, 0, 0)) {
        if (g_hook_timer) rr_timer_set(g_hook_timer, 0xFFFFFFFFu, 0);
        InterlockedExchange(&busy, 0);
        return;
    }

    const LONG attempt = InterlockedIncrement(&g_hook_attempts) - 1;
    if (attempt >= 480) {
        internal_log("Present hook could not be installed");
        if (g_hook_timer) rr_timer_set(g_hook_timer, 0xFFFFFFFFu, 0);
        InterlockedExchange(&busy, 0);
        return;
    }
    if (install_hook()) {
        volatile char* hint_wipe = reinterpret_cast<volatile char*>(&g_dxgi_hint);
        for (size_t i = 0; i < sizeof(g_dxgi_hint); ++i) hint_wipe[i] = 0;
        InterlockedExchange(&g_hook_installed, 1);
        internal_logf("Present hook installed on attempt %ld (swap=%p)",
                      attempt, (void*)g_hooked_swap);
        if (g_hook_timer)
            rr_timer_set(g_hook_timer, 0xFFFFFFFFu, 0);
    }
    InterlockedExchange(&busy, 0);
}

static void install_crash_diag(void);

static DWORD WINAPI bootstrap(LPVOID param) {
    (void)param;
    InterlockedExchange(&g_boot_phase, 3);
    boot_log("bootstrap running");
    char gate[8];
    if (GetEnvironmentVariableA("RR_NO_HOOK", gate, (DWORD)sizeof(gate))) {
        internal_log("hook disabled by RR_NO_HOOK");
        return 0;
    }
    g_hook_timer = rr_timer_start(hook_install_tick, NULL, 100, 250);
    if (!g_hook_timer) internal_log("hook timer creation failed");
    return 0;
}

static void attach_module(HMODULE self, uint64_t seal_got, uint64_t seal_exp) {
    InterlockedExchange(&g_boot_phase, 2);
    timeBeginPeriod(1);
    InitializeCriticalSection(&g_log_lock);
    if (self) DisableThreadLibraryCalls(self);
    install_crash_diag();
    rr_guard_init((void*)self);
    rr_guard_set_session_token(seal_got, seal_exp);
    rr_guard_set_session_expiry(g_cached_session_expiry);
    bootstrap(NULL);
}

extern "C" BOOL __stdcall _CRT_INIT(void* hinst, unsigned long reason, void* reserved);
extern "C" __declspec(dllexport) BOOL rr_mapped_entry(HINSTANCE inst, DWORD reason, LPVOID reserved);

static char* append_text(char* p, const char* s) { while (*s) *p++ = *s++; return p; }
static char* append_hex(char* p, unsigned long long v) {
    *p++ = '0'; *p++ = 'x';
    bool started = false;
    for (int shift = 60; shift >= 0; shift -= 4) {
        const unsigned digit = (unsigned)((v >> shift) & 0xF);
        if (!digit && !started && shift) continue;
        started = true;
        *p++ = (char)(digit < 10 ? '0' + digit : 'a' + (digit - 10));
    }
    return p;
}
static char* append_dec(char* p, unsigned long v) {
    char tmp[12];
    int n = 0;
    do { tmp[n++] = (char)('0' + (v % 10)); v /= 10; } while (v);
    while (n) *p++ = tmp[--n];
    return p;
}

static void boot_log(const char* text) {
    if (!diag_log_enabled()) return;
    char path[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", path, (DWORD)sizeof(path));
    if (!n || n >= sizeof(path)) return;
    char* p = path + n;
    const char* dir = "\\D3DCache";
    if (n + 15 + 11 >= (DWORD)sizeof(path)) return;
    p = append_text(p, dir);
    *p = 0;
    CreateDirectoryA(path, NULL);
    p = append_text(p, "\\entry.log");
    *p = 0;
    HANDLE f = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    char line[256];
    char* end = append_text(log_prefix(line, "entry"), text);
    end = append_text(end, "\r\n");
    DWORD wrote = 0;
    WriteFile(f, line, (DWORD)(end - line), &wrote, NULL);
    CloseHandle(f);
}

static volatile LONG g_trace_lock;

static void write_boot_trace_line(const char* line) {
    if (!diag_log_enabled()) return;
    char path[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", path, (DWORD)sizeof(path));
    if (!n || n + 32 >= (DWORD)sizeof(path)) return;
    char* p = append_text(path + n, "\\D3DCache");
    *p = 0;
    CreateDirectoryA(path, NULL);
    p = append_text(p, "\\boot_trace.log");
    *p = 0;
    while (InterlockedCompareExchange(&g_trace_lock, 1, 0) != 0)
        SwitchToThread();
    HANDLE f = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD wrote = 0;
        WriteFile(f, line, (DWORD)strlen(line), &wrote, NULL);
        CloseHandle(f);
    }
    InterlockedExchange(&g_trace_lock, 0);
}

static void trace_milestone(const char* text) {
    if (!text) return;
    char line[256];
    char* p = append_text(line, text);
    p = append_text(p, " tid=");
    p = append_dec(p, GetCurrentThreadId());
    p = append_text(p, "\r\n");
    *p = 0;
    write_boot_trace_line(line);
}

extern "C" void rr_int_trace(const char* text) {
    trace_milestone(text);
}

static void write_crash_line(const char* line) {
    if (!diag_log_enabled()) return;
    char path[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", path, (DWORD)sizeof(path));
    if (!n || n + 32 >= (DWORD)sizeof(path)) return;
    char* p = append_text(path + n, "\\D3DCache");
    *p = 0;
    CreateDirectoryA(path, NULL);
    p = append_text(p, "\\crash_trace.log");
    *p = 0;
    HANDLE f = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD wrote = 0;
    WriteFile(f, line, (DWORD)strlen(line), &wrote, NULL);
    CloseHandle(f);
}

static char* append_mod_addr(char* p, uintptr_t addr) {
    const uintptr_t base = g_self_base;
    const uintptr_t end = base + (uintptr_t)g_self_size;
    if (base && g_self_size && addr >= base && addr < end) {
        p = append_text(p, "self+");
        return append_hex(p, (unsigned long long)(addr - base));
    }
    HMODULE hm = NULL;
    if (addr >= 0x10000ULL &&
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)addr, &hm) && hm) {
        char modpath[MAX_PATH]{};
        if (GetModuleFileNameA(hm, modpath, MAX_PATH) > 0) {
            const char* name = modpath;
            for (const char* s = modpath; *s; ++s)
                if (*s == '\\' || *s == '/') name = s + 1;
            p = append_text(p, name);
            p = append_text(p, "+");
            return append_hex(p, (unsigned long long)(addr - (uintptr_t)hm));
        }
    }
    return append_hex(p, (unsigned long long)addr);
}

static void log_exception_record(const char* tag, PEXCEPTION_POINTERS ep) {
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord) return;
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    const uintptr_t rip = (uintptr_t)ep->ExceptionRecord->ExceptionAddress;
    const uintptr_t fault = (ep->ExceptionRecord->NumberParameters >= 2)
        ? (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1] : 0;

    char line[768];
    char* p = append_text(line, tag);
    p = append_text(p, "_RAW exc=");
    p = append_hex(p, code);
    p = append_text(p, " bp=");
    p = append_dec(p, (unsigned long)InterlockedCompareExchange(&g_boot_phase, 0, 0));
    p = append_text(p, " gp=");
    p = append_dec(p, (unsigned long)game_phase_get());
    p = append_text(p, " pn=");
    p = append_dec(p, g_present_n);
    p = append_text(p, " rip=");
    p = append_hex(p, (unsigned long long)rip);
    p = append_text(p, " rsp=");
    p = append_hex(p, (unsigned long long)ep->ContextRecord->Rsp);
    p = append_text(p, " fa=");
    p = append_hex(p, (unsigned long long)fault);
    p = append_text(p, " tid=");
    p = append_dec(p, GetCurrentThreadId());
    p = append_text(p, "\r\n");
    *p = 0;
    write_crash_line(line);

    p = append_text(line, tag);
    p = append_text(p, " exc=");
    p = append_hex(p, code);
    p = append_text(p, " bp=");
    p = append_dec(p, (unsigned long)InterlockedCompareExchange(&g_boot_phase, 0, 0));
    p = append_text(p, " gp=");
    p = append_dec(p, (unsigned long)game_phase_get());
    p = append_text(p, " pn=");
    p = append_dec(p, g_present_n);
    p = append_text(p, " at=");
    p = append_mod_addr(p, rip);
    p = append_text(p, " fa=");
    p = append_hex(p, (unsigned long long)fault);
    p = append_text(p, " stk=[");
    const uintptr_t rsp = (uintptr_t)ep->ContextRecord->Rsp;
    int shown = 0;
    if (rsp >= 0x10000ULL) {
        for (int i = 0; i < 48 && shown < 6 && (p - line) < (ptrdiff_t)sizeof(line) - 96; ++i) {
            uintptr_t val = 0;
            if (!rr_read((uint64_t)(rsp + (size_t)i * sizeof(uintptr_t)), &val, sizeof(val)))
                break;
            if (val < 0x7FF000000000ULL && val >= 0x10000ULL) {
                HMODULE hm = NULL;
                const bool in_s = g_self_base && g_self_size && val >= g_self_base && val < g_self_base + g_self_size;
                if (in_s || GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                               (LPCSTR)val, &hm)) {
                    if (shown++) p = append_text(p, ",");
                    p = append_mod_addr(p, val);
                }
            }
        }
    }
    p = append_text(p, "] tid=");
    p = append_dec(p, GetCurrentThreadId());
    p = append_text(p, "\r\n");
    *p = 0;
    write_crash_line(line);
}

static LONG CALLBACK veh_diag(PEXCEPTION_POINTERS ep) {
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord) return EXCEPTION_CONTINUE_SEARCH;
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == 0x406D1388u || code == 0x40010006u ||
        code == 0x4001000Au || code == 0xE0434352u ||
        code == 0x80000003u || code == 0x80000004u)
        return EXCEPTION_CONTINUE_SEARCH;
    if (rr_int_in_guarded()) {
        static volatile LONG guarded_logged;
        static volatile LONG guarded_post_logged;
        if (code >= 0xC0000000u) {
            if (InterlockedCompareExchange(&g_snap_pop_seen, 0, 0) != 0) {
                if (InterlockedIncrement(&guarded_post_logged) <= 16)
                    log_exception_record("VEH_GUARD_POST", ep);
            } else if (InterlockedIncrement(&guarded_logged) <= 24) {
                log_exception_record("VEH_GUARD", ep);
            }
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    const uintptr_t rip = (uintptr_t)ep->ExceptionRecord->ExceptionAddress;
    const bool in_self = g_self_base && g_self_size && rip >= g_self_base && rip < g_self_base + g_self_size;
    if (code == 0xE06D7363u && !in_self)
        return EXCEPTION_CONTINUE_SEARCH;

    const bool fatal_code = (code >= 0xC0000000u) || (code == 0xE06D7363u && in_self);
    if (!fatal_code)
        return EXCEPTION_CONTINUE_SEARCH;
    if (InterlockedIncrement(&g_crash_logged) > 32) return EXCEPTION_CONTINUE_SEARCH;
    log_exception_record(code == 0xE06D7363u ? "VEH_CPP" : "VEH", ep);
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG WINAPI uef_diag(PEXCEPTION_POINTERS ep) {
    if (InterlockedIncrement(&g_crash_logged) <= 12)
        log_exception_record("UEF", ep);
    return g_prev_uef ? g_prev_uef(ep) : EXCEPTION_CONTINUE_SEARCH;
}

static void install_crash_diag(void) {
    if (!diag_log_enabled()) return;
    if (!g_veh_handle)
        g_veh_handle = AddVectoredExceptionHandler(1, veh_diag);
    LPTOP_LEVEL_EXCEPTION_FILTER cur = SetUnhandledExceptionFilter(uef_diag);
    if (cur && cur != uef_diag)
        g_prev_uef = cur;
}

extern "C" __declspec(dllexport) BOOL rr_mapped_entry(HINSTANCE inst, DWORD reason, LPVOID reserved) {
    if (diag_log_enabled()) {
        char line[160];
        char* p = append_text(line, "entry rcx=");
        p = append_hex(p, (unsigned long long)(uintptr_t)inst);
        p = append_text(p, " reason=");
        p = append_dec(p, reason);
        p = append_text(p, " thread=");
        p = append_dec(p, GetCurrentThreadId());
        *p = 0;
        boot_log(line);
    }
    if (reason != DLL_PROCESS_ATTACH) return TRUE;
    trace_milestone("entry: start");
    HMODULE self = (HMODULE)(uintptr_t)(reserved ? reserved : inst);
    if (self) {
        g_self_base = reinterpret_cast<uintptr_t>(self);
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(g_self_base);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 && dos->e_lfanew < 0x1000) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(g_self_base + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE)
                g_self_size = nt->OptionalHeader.SizeOfImage;
        }
    }
    trace_milestone("entry: pdata_skip");
    install_crash_diag();
    trace_milestone("entry: diag_ok");
    InterlockedExchange(&g_boot_phase, 1);
    _CRT_INIT((void*)self, DLL_PROCESS_ATTACH, reserved);
    trace_milestone("entry: crt_ok");
    uint64_t seal_got = 0, seal_exp = 0;
    if (!verify_session_stamp(self, &seal_got, &seal_exp)) {
        boot_log("session stamp rejected");
        trace_milestone("entry: session_rejected");
        return FALSE;
    }
    boot_log("crt init done");
    attach_module(self, seal_got, seal_exp);
    trace_milestone("entry: attach_ok");
    boot_log("worker created");
    return TRUE;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)reserved;
    uint64_t seal_got = 0, seal_exp = 0;
    if (reason == DLL_PROCESS_ATTACH && verify_session_stamp(instance, &seal_got, &seal_exp))
        attach_module(instance, seal_got, seal_exp);
    return TRUE;
}
