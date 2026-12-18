/* rr_game.c - Discover live ROB RUN objects and build render snapshots.
 *
 * The preferred roster comes from the active world dictionary. Bounded
 * instance scans provide a fallback when anchors cannot be resolved. A
 * background worker refreshes the roster and world caches; the sampling path
 * copies published entries under a lock, then reads transforms and rigs.
 *
 * Managed field offsets come from the generated headers. Native transforms,
 * generic wrappers and camera layouts use separately checked assumptions.
 * All cached addresses must be validated after scene or process changes.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#pragma comment(lib, "winmm.lib")
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <math.h>
#include <stdlib.h>
#include <intrin.h>
#include <tlhelp32.h>

#include "memory/rr_mem.h"
#include "rr_unity.h"
#include "memory/rr_chain.h"
#include "ui/menu_bridge.h"
#include "rr_game.h"
#include "rr_threads.h"
#include "game/offsets/robrun_offsets.h"
#include "game/offsets/robrun_sdk_offsets.h"
#include "game/rig/rr_cham_model.h"
#include "game/rig/rr_rig_map.h"
#include "game/rig/rr_pose_gate.h"
#include "game/rig/rr_cham_coherence.h"
#include "features/esp/rr_world_marker_select.h"
#include "features/aim/rr_reload.h"
#include "rr_hiding.h"
#ifdef RR_INTERNAL
#include "features/esp/rr_draw.h"
#include "features/visibility/rr_los.h"
extern void rr_int_trace(const char* text);
#else
#define rr_int_trace(text) ((void)0)
#endif
static const void* rr_dyn_method_info(int id);

/* These fields are read as packed XYZ triples below. A new SDK layout must
 * fail compilation rather than silently keep using a twelve-byte read. */
#if RR_OFF_POS_Y != RR_OFF_POS_X + 4 || RR_OFF_POS_Z != RR_OFF_POS_X + 8 || \
    RR_OFF_INTERACT_POS_Y != RR_OFF_INTERACT_POS_X + 4 || \
    RR_OFF_INTERACT_POS_Z != RR_OFF_INTERACT_POS_X + 8
#error Position fields are no longer contiguous; update the position reader.
#endif

static int rr_cache_path(char* out, size_t cap) {
    DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", out, (DWORD)cap);
    if (!n || n + 20 >= cap) return 0;
    strcat_s(out, cap, "\\D3DCache");
    CreateDirectoryA(out, NULL);
    strcat_s(out, cap, "\\cache.dat");
    return 1;
}

/* Generic-wrapper offsets (measured, not in the metadata):
 *   PrimitiveData<T>.value +0x18, ReferenceData<T>.value +0x18,
 *   EnumItem.Name string +0x10. */
#define RR_OFF_PRIM_VALUE 0x18
#define RR_OFF_REF_VALUE  0x18
#define RR_OFF_DESC_NAME  0x10
#define TR_READ_LEN  (RR_OFF_CTM_ROLL + 4 - RR_OFF_CTM_X)   /* X..Roll = 24 B */
#define XF_THREADS 8
#define BATCH_MAX 64
static void xf_pool_init(void);
#define MAX_HITS 64
static uint32_t g_saved_pid = 0;
static uint64_t g_saved_world = 0;
static uint32_t g_off_game_model = RR_OFF_GAME_MODEL;
static uint32_t g_off_game_battle = RR_OFF_GAME_BATTLE;
static uint32_t g_off_game_start_proc = RR_OFF_GAME_START_PROCESSOR;
static uint32_t g_off_game_updaters = 0x20u;
static uint32_t g_off_start_screen_mgr = RR_OFF_START_SCREEN_MANAGER;
static uint32_t g_off_screen_cur_upd = RR_OFF_SCREEN_CURRENT_UPDATER;
static uint32_t g_off_battle_entities = RR_OFF_BATTLE_ENTITIES;
static uint32_t g_off_battle_world = RR_OFF_BATTLE_WORLD;
static uint32_t g_off_battle_models = RR_OFF_BATTLE_MODELS;
static uint32_t g_off_wem_battle_chars = RR_OFF_WEM_BATTLE_CHARS;
static uint32_t g_off_char_pbm = RR_OFF_CHAR_PBM;
static uint32_t g_off_char_tr = RR_OFF_CHAR_TRANSFORM;
static uint32_t g_off_char_id = RR_OFF_CHAR_ID;
static uint64_t g_k_world;
static uint64_t g_world;
static uint64_t g_battle = 0;
static uint64_t g_battle_model = 0;
static uint64_t g_views_updater = 0;
static volatile LONG64 g_time_model;
static volatile LONG64 g_time_world;
static volatile LONG g_tick_period;
static int g_pose_clock_changed;
static int g_pose_diag_enabled;
static RR_POSE_DIAG g_pose_diag;
void game_pose_diag_enable(void) { memset(&g_pose_diag,0,sizeof(g_pose_diag)); g_pose_diag_enabled=1; }
RR_POSE_DIAG game_pose_diag_results(void) { return g_pose_diag; }
static uint64_t g_aim_updater = 0;
#define MAX_CANDS 16
static uint64_t g_hits[MAX_HITS];
static volatile LONG g_nhits;
static uint64_t g_cands[MAX_CANDS];
static int g_ncands;
static void collect_hits(const char* name);
static void collect_candidates(const char* name);
static void find_heap_regions(void);
static uint64_t resolve_class_sf(uint32_t rva, const char* name);
static uint64_t resolve_class(const char* name);
static uint64_t resolve_class_api(const char* name);
static int  g_batch_state = 0;   /* 0 unknown, 1 batch works, -1 unsupported */

/* Eight scanners saturate every core the title runs on and the game visibly
 * hitches; four is still fast enough for a full sweep and leaves headroom. */
#define SCAN_THREADS 4

static uint64_t g_name_lo = 0x13800000000ULL, g_name_hi = 0x13A00000000ULL;
static uint64_t g_inst_lo = 0x13A00000000ULL, g_inst_hi = 0x13E00000000ULL;

static uint64_t g_module = 0;
static uint64_t g_cam_obj = 0;
static uint64_t g_k_cam = 0;
static uint64_t g_k_char = 0;
static float    g_fov = 60.0f;
static DWORD    g_last_scan = 0;
static uint64_t g_anchor = 0;       /* first character of the last scan    */
static char     g_status[256] = "idle";

typedef struct { float p[4], q[4], s[4]; } MESH_TRS;
typedef struct {
    uint64_t obj, tr, skel;
    unsigned gen;
    RR_V3 hidden_pos;
    RR_V3 hidden_anchor;
    int hidden_in_object;
    uint64_t mesh_h;
    int      mesh_idx[5];
    uint64_t mesh_native[5];
    int      mesh_root;             /* mesh_idx[0] is the movement root, not the head */
    int      mesh_first, mesh_span;
    int      cham_idx[RR_CHAM_BONES];
    uint64_t cham_native[RR_CHAM_BONES];
    int      cham_ready;
    DWORD    mesh_view_at;          /* last fully validated view mapping */
    int32_t  id;
    int      armor, crouch, local;
    int      inveh, vehicle_id;
    float    dist;
    char     role[20];
    char     clan_tag[64];
    char     weapon[20];
    char     veh[20];
    char     name[RR_NAME_MAX];
} ENT_CACHE;
static void cache_cham_rig(ENT_CACHE* e, const ENT_CACHE* previous);

/* Per-character pose cache and its last use time. */
typedef struct {
    uint64_t obj;
    DWORD    t;
    int      ok;
    uint64_t cham_root;
    DWORD    cham_time;
    RR_V3    cham_origin;
    float    cham_skin[RR_CHAM_BONES][12];
    uint64_t mesh_h, mesh_head;
    DWORD    mesh_time;
    int      mesh_valid, mesh_cham_valid, mesh_cham_ready;
    int      mesh_nbones, mesh_full_rig, mesh_group[4];
    float    diag_quat[2][3][4];
    int      diag_quat_count;
    float    diag_rotation_history[3][8][4];
    int      diag_rotation_count;
    float    cham_yaw;
    unsigned cham_hold_since;
    int      cham_hold_pending;
    RR_V3    mesh_origin;
    float    mesh_bone[RR_MAX_BONES][3];
    RR_V3    mesh_feet, mesh_top;
    RR_POSE_GATE arm_gate[2];
    RR_POSE_GATE torso_gate;
    RR_POSE_GATE head_gate;
    MESH_TRS torso_trs[4];
    MESH_TRS head_trs[RR_RIG_L_ARM_0_JNT-RR_RIG_M_HEAD_1_JNT];
    MESH_TRS arm_trs[RR_RIG_R_ARMTWIST_JNT-RR_RIG_L_ARM_0_JNT+1];
    uint64_t health_ptr;
    unsigned health_gen;
    DWORD    health_at;
    int32_t  health_max;
    RR_V3    vel_pos;
    DWORD    vel_at;
    float    vx, vy, vz;
    int      vel_ok;
} MOTION;
#define MOTION_SLOTS 96
static MOTION g_motion[MOTION_SLOTS];

typedef struct {
    int      valid;
    uint64_t mesh_h, parents_addr, pointers_addr;
    int      full_count, first, span;
    DWORD    slots_checked_at;
    int      hierarchy[2048];
    uint64_t slots[2048];
} MOTION_RIG;
static MOTION_RIG* g_motion_rigs;

static MOTION_RIG* motion_rig_for(const MOTION* m) {
    if (!m) return NULL;
    if (!g_motion_rigs) {
        g_motion_rigs = (MOTION_RIG*)VirtualAlloc(NULL, sizeof(MOTION_RIG) * MOTION_SLOTS,
                                                  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!g_motion_rigs) return NULL;
    }
    ptrdiff_t idx = m - g_motion;
    if (idx < 0 || idx >= MOTION_SLOTS) return NULL;
    return &g_motion_rigs[idx];
}

static MOTION* motion_slot(uint64_t obj) {
    int free_i = -1;
    for (int i = 0; i < MOTION_SLOTS; i++) {
        if (g_motion[i].ok && g_motion[i].obj == obj) return &g_motion[i];
        if (!g_motion[i].ok && free_i < 0) free_i = i;
    }
    if (free_i < 0) {
        free_i = 0;
        for (int i = 1; i < MOTION_SLOTS; i++)
            if (g_motion[i].t < g_motion[free_i].t) free_i = i;
    }
    memset(&g_motion[free_i], 0, sizeof(MOTION));
    if (g_motion_rigs) memset(&g_motion_rigs[free_i], 0, sizeof(MOTION_RIG));
    g_motion[free_i].obj = obj;
    return &g_motion[free_i];
}

static ENT_CACHE g_cache[RR_MAX_PLAYERS];   /* published snapshot            */
static ENT_CACHE g_stage[RR_MAX_PLAYERS];   /* scan target                   */
#define RR_MAX_VEHICLES 128
#define RR_VEHICLE_POSE_DEPTH 8
typedef struct {
    uint64_t obj, klass, tr, marker_transform, marker_native, marker_h;
    uint64_t render_trs[RR_VEHICLE_POSE_DEPTH];
    int render_depth;
    uint64_t render_transform, render_native, render_hierarchy;
    int render_index;
    DWORD render_view_at;
    int32_t id; int kind, occupants, occupants_known, marker_idx;
    char name[RR_NAME_MAX];
    char role[20];
} VEH_CACHE;
static VEH_CACHE g_vehicles[RR_MAX_VEHICLES], g_vehicles_stage[RR_MAX_VEHICLES];
static int g_nvehicles;
static uint64_t g_vehicle_world;
static unsigned g_vehicle_generation;
#define RR_MAX_LOOT 192
typedef struct {
    int32_t id;
    int kind, rarity;
    RR_V3 pos;
    char name[RR_NAME_MAX];
    /* Addresses retained from the validated loot chain for later write
     * requests. Zero means unavailable. Revalidate before each write because
     * an object can move or be recycled after the cache is published.
     */
    uint64_t obj;        /* LootNodeModel / RandomLootObjectModel            */
    uint64_t pos_addr;   /* the Vector3 position inside its description      */
    uint64_t flag_addr;  /* the BoolData payload: taken (kind 1) / empty (2) */
    /* Retain the resolved description objects for diagnostics so a dump uses
     * the same chain that produced the displayed entry.
     */
    uint64_t desc;       /* LocationLootNodeDescription / RandomLootObject.. */
    uint64_t loot;       /* LootNodeLootDescription / LootObjectItemDesc..   */
    uint64_t inv;        /* InventoryItemDescription                         */
} LOOT_CACHE;
static LOOT_CACHE g_loot[2][RR_MAX_LOOT];
static int g_nloot[2];
static uint64_t g_loot_world[2];
static DWORD g_loot_stamp[2];
#define RR_MAX_WORLD_MARKERS 256
static LOOT_CACHE g_world_markers[RR_MAX_WORLD_MARKERS];
static int g_nworld_markers;
static uint64_t g_markers_world;
static DWORD g_markers_stamp;
static void cache_world_markers(void);
static int       g_ncache = 0;
static int       g_stage_n = 0;
static CRITICAL_SECTION g_cache_cs;
static int       g_cs_ready = 0;
static volatile LONG64 g_local_tr_cache = 0;
static volatile LONG64 g_local_obj_cache = 0;
static void update_local_cache_locked(void) {
    uint64_t lobj = 0, ltr = 0;
    for (int i = 0; i < g_ncache; ++i) {
        if (g_cache[i].local) { lobj = g_cache[i].obj; ltr = g_cache[i].tr; break; }
    }
    InterlockedExchange64(&g_local_obj_cache, (LONG64)lobj);
    InterlockedExchange64(&g_local_tr_cache, (LONG64)ltr);
}
static volatile LONG g_worker_started = 0;

typedef RR_HIDE_OBJECT HIDE_OBJECT;
static HIDE_OBJECT g_hide_objects[RR_MAX_HIDE_OBJECTS];
static RR_HIDE_SNAPSHOT g_hide_snapshot;
static int g_nhide_objects;
static uint64_t g_hide_world;
static DWORD g_hide_stamp;
static void cache_hide_objects(void);

/* Status. */

static void set_status(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_status, sizeof(g_status), fmt, ap);
    va_end(ap);
}

void game_status(char* out, size_t n) {
    if (!out || !n) return;
    LONG period = InterlockedCompareExchange(&g_tick_period, 0, 0);
    if (period > 0) snprintf(out, n, "%s tick=%ldms", g_status, period);
    else snprintf(out, n, "%s timing=unavailable", g_status);
}
int  game_instance_mode(void) { return 1; }
uint64_t game_world_addr(void) { return g_world; }
int  game_prim_offset(void) { return 0; }
int  game_dict_offset(void) { return 0x10; }
uint64_t game_lens_debug(void) { return g_aim_updater; }

/* Runtime file and diagnostic logging gate. */

static int rr_diag_log_enabled(void) {
#ifdef RR_INTERNAL
    static LONG cached = -1;
    LONG v = InterlockedCompareExchange(&cached, -1, -1);
    if (v < 0) {
        char buf[8] = {0};
        v = GetEnvironmentVariableA("RR_LOG", buf, (DWORD)sizeof(buf)) > 0 ? 1 : 0;
        InterlockedExchange(&cached, v);
    }
    return v != 0;
#else
    return 1;
#endif
}

static void runtime_save(void) {
    /* Do not replace a usable runtime cache with a failed discovery result;
     * otherwise the next launch can inherit invalid anchors and narrowed ranges.
     */
    FILE* f;
    char path[MAX_PATH] = {0};
    if (!rr_diag_log_enabled()) return;
    if (!PL(g_world) || !PL(g_k_world)) return;
    if (!rr_cache_path(path, sizeof(path))) return;

    f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "# cache\n");
    fprintf(f, "class_camera=0x%llX\n", (unsigned long long)g_k_cam);
    fprintf(f, "class_char=0x%llX\n", (unsigned long long)g_k_char);
    fprintf(f, "class_world=0x%llX\n", (unsigned long long)g_k_world);
    fprintf(f, "pid=%u\n", (unsigned)g_rr_pid);
    fprintf(f, "world=0x%llX\n", (unsigned long long)g_world);
    fprintf(f, "camera=0x%llX\n", (unsigned long long)g_cam_obj);
    fprintf(f, "fov_x100=%d\n", (int)(g_fov * 100.0f));
    fprintf(f, "scan_name_lo=0x%llX\n", (unsigned long long)g_name_lo);
    fprintf(f, "scan_name_hi=0x%llX\n", (unsigned long long)g_name_hi);
    fprintf(f, "scan_inst_lo=0x%llX\n", (unsigned long long)g_inst_lo);
    fprintf(f, "scan_inst_hi=0x%llX\n", (unsigned long long)g_inst_hi);
    fclose(f);
}

static void runtime_load(void) {
    FILE* f;
    char path[MAX_PATH] = {0};
    if (!rr_diag_log_enabled()) return;
    if (!rr_cache_path(path, sizeof(path))) return;
    f = fopen(path, "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        char* nl = strpbrk(line, "\r\n");
        if (nl) *nl = 0;
        if (!line[0] || line[0] == '#') continue;
        char* eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        const char* k = line;
        const char* v = eq + 1;
        if (!strcmp(k, "class_camera")) g_k_cam = strtoull(v, NULL, 0);
        else if (!strcmp(k, "class_char")) g_k_char = strtoull(v, NULL, 0);
        else if (!strcmp(k, "class_world")) g_k_world = strtoull(v, NULL, 0);
        else if (!strcmp(k, "pid")) g_saved_pid = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(k, "world")) g_saved_world = strtoull(v, NULL, 0);
        else if (!strcmp(k, "camera")) g_cam_obj = strtoull(v, NULL, 0);
        else if (!strcmp(k, "fov_x100")) { int _i = atoi(v); g_fov = (float)_i / 100.0f; }
        else if (!strcmp(k, "scan_name_lo")) g_name_lo = strtoull(v, NULL, 0);
        else if (!strcmp(k, "scan_name_hi")) g_name_hi = strtoull(v, NULL, 0);
        else if (!strcmp(k, "scan_inst_lo")) g_inst_lo = strtoull(v, NULL, 0);
        else if (!strcmp(k, "scan_inst_hi")) g_inst_hi = strtoull(v, NULL, 0);
    }
    fclose(f);
    if (g_fov < 20.0f || g_fov > 140.0f) g_fov = 60.0f;

    /* If the cached scan found no world, keep candidate classes but discard
     * the failed address-range narrowing so the next scan can search broadly.
     */
    if (!PL(g_k_world) && !PL(g_saved_world)) {
        g_k_world = 0;
        g_saved_world = 0;
        g_saved_pid = 0;
        g_name_lo = g_name_hi = 0;
        g_inst_lo = g_inst_hi = 0;
    }
}

/* Validation. */

static int class_named(uint64_t k, const char* want) {
    if (!PL(k)) return 0;
    char nm[128];
    if (!u_class_name(k, nm, sizeof(nm))) return 0;
    return !_stricmp(nm, want);
}

static int camera_validate(uint64_t c) {
    if (!PL(c) || !class_named(u_klass(c), "BattleCameraModel")) return 0;
    RR_V3 fwd, pos;
    if (!rr_read(c + RR_OFF_CAM_FWD, &fwd, sizeof(fwd))) return 0;
    if (!rr_read(c + RR_OFF_CAM_POS, &pos, sizeof(pos))) return 0;
    float len = sqrtf(fwd.x * fwd.x + fwd.y * fwd.y + fwd.z * fwd.z);
    if (!(len > 0.9f && len < 1.1f)) return 0;
    if (!isfinite(pos.x) || !isfinite(pos.y) || !isfinite(pos.z)) return 0;
    return 1;
}

/* 1 = plausible, 0 = stale/invalid, -1 = local player unavailable. */
static int camera_near_local(uint64_t c) {
    if (!camera_validate(c)) return 0;
    const uint64_t local_tr = (uint64_t)InterlockedCompareExchange64(&g_local_tr_cache, 0, 0);
    float lp[3], cp[3];
    if (!PL(local_tr) || !rr_read(local_tr + RR_OFF_CTM_X, lp, sizeof(lp))) return -1;
    if (!rr_read(c + RR_OFF_CAM_POS, cp, sizeof(cp))) return 0;
    float x = cp[0]-lp[0], y = cp[1]-lp[1], z = cp[2]-lp[2];
    return x*x + y*y + z*z < 180.0f*180.0f;
}

/* Class discovery. */

static int ascii_at(uint64_t ptr, char* out, size_t n) {
    out[0] = 0;
    if (!PL(ptr)) return 0;
    static const size_t tries[] = { 96, 64, 32, 16, 8 };
    char tmp[96];
    int ok = 0;
    for (size_t t = 0; t < sizeof(tries) / sizeof(tries[0]); t++)
        if (rr_read(ptr, tmp, tries[t])) { ok = 1; break; }
    if (!ok) return 0;
    size_t i = 0;
    while (i + 1 < sizeof(tmp) && i + 1 < n && tmp[i]) {
        unsigned char c = (unsigned char)tmp[i];
        if (c < 32 || c > 126) return 0;
        out[i++] = tmp[i];
    }
    out[i] = 0;
    return i > 0;
}

/* UnityPlayer's GOM and native component layout are build-specific. Treat the
 * dump as a hint: bound every walk and verify all managed types and links. */
#define RR_UNITY_GOM_RVA 0x2277BB8u
typedef struct { uint64_t world, battle, camera, battle_model, views, aim_updater; } ENTRY_ROOTS;
static int views_updater_valid(uint64_t updater, uint64_t battle);

static int aim_updater_valid(uint64_t aim, uint64_t battle) {
    return PL(aim) && PL(battle) &&
           rr_u64(aim + RR_OFF_AIM_BATTLE) == battle &&
           class_named(rr_u64(aim), "BattleAimTargetUpdater");
}

static uint64_t find_updater_views(uint64_t updater, uint64_t battle, unsigned depth, unsigned* budget, uint64_t* aim_out) {
    if (!PL(updater) || depth == 0 || !*budget) return 0;
    --*budget;
    if (views_updater_valid(updater, battle)) return updater;
    const uint64_t klass = rr_u64(updater);
    if (class_named(klass, "BattleUpdater")) {
        const uint64_t views = rr_u64(updater + RR_OFF_BATTLE_UPDATER_VIEWS);
        if (aim_out && !*aim_out) {
            const uint64_t aim = rr_u64(updater + RR_OFF_BATTLE_UPDATER_AIM);
            if (aim_updater_valid(aim, battle)) *aim_out = aim;
        }
        return views_updater_valid(views, battle) ? views : 0;
    }
    if (class_named(klass, "BattleScreenUpdater"))
        return find_updater_views(rr_u64(updater + RR_OFF_BATTLE_SCREEN_UPDATER), battle, depth - 1, budget, aim_out);
    unsigned list_offset;
    if (class_named(klass, "BattleScreensUpdater")) list_offset = RR_OFF_BATTLE_SCREENS_LIST;
    else if (class_named(klass, "CompositeUpdater")) list_offset = RR_OFF_COMPOSITE_UPDATERS;
    else {
        if (depth >= 2) {
            for (uint32_t off = 0x10u; off <= 0x48u && *budget; off += 8u) {
                uint64_t child = rr_u64(updater + off);
                if (!PL(child)) continue;
                uint64_t ck = rr_u64(child);
                if (class_named(ck, "BattleScreenUpdater") || class_named(ck, "BattleScreensUpdater") ||
                    class_named(ck, "CompositeUpdater") || class_named(ck, "BattleUpdater") ||
                    class_named(ck, "BattleEntitiesUpdater")) {
                    uint64_t v = find_updater_views(child, battle, depth - 1, budget, aim_out);
                    if (v) return v;
                }
            }
        }
        return 0;
    }
    uint64_t data = 0;
    uint64_t found_views = 0;
    const int count = u_list(rr_u64(updater + list_offset), &data);
    for (int i = 0; i < count && *budget && i < 128; ++i) {
        const uint64_t views = find_updater_views(rr_u64(data + (uint64_t)i * 8), battle, depth - 1, budget, aim_out);
        if (views && !found_views) found_views = views;
        if (found_views && (!aim_out || *aim_out)) return found_views;
    }
    return found_views;
}

static uint64_t find_updater_battle(uint64_t updater, unsigned depth, unsigned* budget) {
    if (!PL(updater) || depth == 0 || !*budget) return 0;
    --*budget;
    const uint64_t klass = rr_u64(updater);
    if (class_named(klass, "BattleEntitiesUpdater")) {
        uint64_t bm = rr_u64(updater + RR_OFF_VIEWS_MODEL);
        if (u_is(bm, "BattleModel")) return bm;
        return 0;
    }
    if (class_named(klass, "BattleUpdater")) {
        uint64_t bm = rr_u64(updater + 0xE0u);
        if (u_is(bm, "BattleModel")) return bm;
        const uint64_t views = rr_u64(updater + RR_OFF_BATTLE_UPDATER_VIEWS);
        if (PL(views)) {
            bm = rr_u64(views + RR_OFF_VIEWS_MODEL);
            if (u_is(bm, "BattleModel")) return bm;
        }
        return 0;
    }
    if (class_named(klass, "BattleScreenUpdater"))
        return find_updater_battle(rr_u64(updater + RR_OFF_BATTLE_SCREEN_UPDATER), depth - 1, budget);
    if (class_named(klass, "BattleScreensUpdater")) {
        uint64_t bm = rr_u64(updater + 0x20u);
        if (u_is(bm, "BattleModel")) return bm;
        uint64_t data = 0;
        const int count = u_list(rr_u64(updater + RR_OFF_BATTLE_SCREENS_LIST), &data);
        for (int i = 0; i < count && *budget && i < 128; ++i) {
            bm = find_updater_battle(rr_u64(data + (uint64_t)i * 8), depth - 1, budget);
            if (bm) return bm;
        }
        return 0;
    }
    if (class_named(klass, "CompositeUpdater")) {
        uint64_t data = 0;
        const int count = u_list(rr_u64(updater + RR_OFF_COMPOSITE_UPDATERS), &data);
        for (int i = 0; i < count && *budget && i < 128; ++i) {
            uint64_t bm = find_updater_battle(rr_u64(data + (uint64_t)i * 8), depth - 1, budget);
            if (bm) return bm;
        }
        return 0;
    }
    if (depth >= 2) {
        for (uint32_t off = 0x10u; off <= 0x48u && *budget; off += 8u) {
            uint64_t child = rr_u64(updater + off);
            if (!PL(child)) continue;
            if (u_is(child, "BattleModel")) return child;
            uint64_t ck = rr_u64(child);
            if (class_named(ck, "BattleScreenUpdater") || class_named(ck, "BattleScreensUpdater") ||
                class_named(ck, "CompositeUpdater") || class_named(ck, "BattleUpdater") ||
                class_named(ck, "BattleEntitiesUpdater")) {
                uint64_t bm = find_updater_battle(child, depth - 1, budget);
                if (bm) return bm;
            }
        }
    }
    return 0;
}

/* Where the scene walk stopped on the last pass: 0 never ran, 1 no UnityEntry,
 * 2 Game missing, 3 not a GameModel, 4 not a BattleModel, 5 not a
 * BattleEntitiesModel, 6 not a WorldEntitiesModel, 7 resolved. */
static volatile LONG g_diag_stage;
static volatile LONG g_diag_roster = -1;
static volatile LONG g_diag_hits;
static volatile LONG g_init_tries;
/* Roster channel verdicts: 0 not run, 1 class mismatch, 2 roster field null,
 * 3 not a Dictionary, 4 dictionary empty, 5 dictionary unreadable, 6 entries
 * unreadable, 7 filled. wf=world dictionary, bf=battle dictionary. */
static volatile LONG g_diag_wf;
static volatile LONG g_diag_bf;

/* Last place a worker or the loader entered, so a crash handler can name the
 * step instead of just a faulting address. Values are only meaningful next to
 * the GAME_PHASE_* list in rr_game.h. */
static volatile LONG g_phase;
void game_phase_set(int phase) { InterlockedExchange(&g_phase, phase); }
int game_phase_get(void) { return (int)InterlockedCompareExchange(&g_phase, 0, 0); }

static uint64_t object_find_component(uint64_t object, const char* class_name) {
    uint64_t array = rr_u64(object + 0x20);
    int count = rr_i32(object + 0x30);
    if (!PL(array) || count < 1 || count > 256) return 0;
    for (int i = 0; i < count; ++i) {
        uint64_t native = rr_u64(array + (uint64_t)i * 0x10 + 8);
        if (!PL(native)) continue;
        uint64_t handle = rr_u64(native + 0x18) & ~7ULL;
        uint64_t managed = PL(handle) ? rr_u64(handle) : 0;
        if (u_is(managed, class_name)) return managed;
        managed = rr_u64(native + 0x28);
        if (u_is(managed, class_name)) return managed;
    }
    return 0;
}

static uint64_t entry_component(uint64_t object) {
    return object_find_component(object, "UnityEntry");
}

/* Walk the GOM for the UnityEntry component and its Game object. The cursor
 * model hangs off Game and exists in a lobby, where the battle validation in
 * entry_roots() fails, so the menu must be able to reach it on its own. */
static int unity_entry_game(uint64_t* entry_out, uint64_t* game_out) {
    static uint64_t s_cached_entry, s_cached_game;
    static DWORD s_last_gom_walk;
    if (entry_out) *entry_out = 0;
    if (game_out) *game_out = 0;
    if (PL(s_cached_entry) && PL(s_cached_game) && u_is(s_cached_game, "Game")) {
        uint64_t gm = rr_u64(s_cached_game + g_off_game_model);
        if (!u_is(gm, "GameModel")) gm = rr_u64(s_cached_game + RR_OFF_GAME_MODEL_LEGACY);
        uint64_t bm = u_is(gm, "GameModel") ? rr_u64(gm + g_off_game_battle) : 0;
        const DWORD now = GetTickCount();
        if (u_is(bm, "BattleModel") || (s_last_gom_walk && (now - s_last_gom_walk) < 500u)) {
            if (entry_out) *entry_out = s_cached_entry;
            if (game_out) *game_out = s_cached_game;
            return 1;
        }
    } else {
        s_cached_entry = 0;
        s_cached_game = 0;
    }
    s_last_gom_walk = GetTickCount();
    uint64_t module = 0; uint32_t size = 0;
    if (!rr_module("UnityPlayer.dll", &module, &size) ||
        size < RR_UNITY_GOM_RVA + 8) return 0;
    uint64_t gom = rr_u64(module + RR_UNITY_GOM_RVA);
    if (!PL(gom)) return 0;
    /* Unity 6000.3+ GameObjectManager keeps active objects in a sentinel
     * core::list at +0x18 (first node at +0x20, stop when node == gom + 0x18). */
    uint64_t node = rr_u64(gom + 0x20);
    uint64_t end = gom + 0x18;
    uint64_t first_entry = 0, first_game = 0;
    for (int n = 0; PL(node) && node != end && n < 16384; ++n) {
        uint64_t object = rr_u64(node + 0x10);
        char name[64];
        if (PL(object) && ascii_at(rr_u64(object + 0x50), name, sizeof(name)) &&
            !strcmp(name, "UnityEntry")) {
            uint64_t entry = entry_component(object);
            uint64_t game = PL(entry) ? rr_u64(entry + RR_OFF_ENTRY_GAME) : 0;
            /* Several scene objects can carry a UnityEntry; prefer one whose
             * GameModel already holds a live BattleModel. */
            if (u_is(game, "Game")) {
                if (!first_game) { first_entry = entry; first_game = game; }
                uint64_t gm = rr_u64(game + g_off_game_model);
                if (!u_is(gm, "GameModel")) gm = rr_u64(game + RR_OFF_GAME_MODEL_LEGACY);
                uint64_t bm = u_is(gm, "GameModel") ? rr_u64(gm + g_off_game_battle) : 0;
                if (u_is(bm, "BattleModel")) {
                    s_cached_entry = entry;
                    s_cached_game = game;
                    if (entry_out) *entry_out = entry;
                    if (game_out) *game_out = game;
                    return 1;
                }
            }
        }
        uint64_t next = rr_u64(node + 8);
        if (next == node) break;
        node = next;
    }
    if (first_game) {
        s_cached_entry = first_entry;
        s_cached_game = first_game;
        if (entry_out) *entry_out = first_entry;
        if (game_out) *game_out = first_game;
        return 1;
    }
    return 0;
}

static uint64_t entry_member_of_class(uint64_t obj, uint32_t hint1, uint32_t hint2,
                                      uint32_t scan_lo, uint32_t scan_hi, const char* want_cls) {
    if (!PL(obj)) return 0;
    uint64_t val = hint1 ? rr_u64(obj + hint1) : 0;
    if (u_is(val, want_cls)) return val;
    if (hint2) {
        val = rr_u64(obj + hint2);
        if (u_is(val, want_cls)) return val;
    }
    for (uint32_t off = scan_lo; off <= scan_hi; off += 8u) {
        if (off == hint1 || off == hint2) continue;
        val = rr_u64(obj + off);
        if (u_is(val, want_cls)) return val;
    }
    return 0;
}

static int entry_roots(ENTRY_ROOTS* roots) {
    memset(roots, 0, sizeof(*roots));
    uint64_t entry = 0, game = 0;
    if (!unity_entry_game(&entry, &game)) return 0;
    InterlockedExchange(&g_diag_stage, 3);
    uint64_t model = entry_member_of_class(game, g_off_game_model, RR_OFF_GAME_MODEL_LEGACY, 0x80u, 0x160u, "GameModel");
    if (!PL(model)) return 0;
    InterlockedExchange(&g_diag_stage, 4);
#ifdef RR_INTERNAL
    {
        static volatile LONG gm_once;
        if (InterlockedExchange(&gm_once, 1) == 0) rr_int_trace("entry: GameModel ok");
    }
#endif
    uint64_t battle_model = entry_member_of_class(model, g_off_game_battle, 0, 0x10u, 0x180u, "BattleModel");
    uint64_t processor = entry_member_of_class(game, g_off_game_start_proc, 0, 0x70u, 0xE0u, "StartGameProcessor");
    uint64_t manager = PL(processor) ? entry_member_of_class(processor, g_off_start_screen_mgr, 0, 0x10u, 0x50u, "ScreenManager") : 0;
    uint64_t cur_updater = PL(manager) ? rr_u64(manager + g_off_screen_cur_upd) : 0;
    if (!PL(battle_model) && PL(cur_updater)) {
        unsigned b_budget = 256;
        battle_model = find_updater_battle(cur_updater, 10, &b_budget);
    }
    uint64_t game_upds = 0;
    int game_ucnt = u_list(rr_u64(game + g_off_game_updaters), &game_upds);
    if (!PL(battle_model) && game_ucnt > 0 && game_ucnt <= 128 && PL(game_upds)) {
        for (int ui = 0; ui < game_ucnt && !PL(battle_model); ++ui) {
            unsigned b_budget = 256;
            battle_model = find_updater_battle(rr_u64(game_upds + (uint64_t)ui * 8), 10, &b_budget);
        }
    }
#ifdef RR_INTERNAL
    if (!PL(battle_model)) {
        static volatile LONG st4_once;
        if (InterlockedExchange(&st4_once, 1) == 0) {
            char d4[160];
            snprintf(d4, sizeof(d4), "entry: st4 g=%llx p=%llx m=%llx u=%llx ul=%d",
                     (unsigned long long)game, (unsigned long long)processor,
                     (unsigned long long)manager, (unsigned long long)cur_updater, game_ucnt);
            rr_int_trace(d4);
        }
    }
    if (!PL(battle_model) && PL(cur_updater)) {
        static char last_ucls[64];
        static volatile LONG ucls_logs;
        char ucls[64] = {0};
        if (u_class_name(rr_u64(cur_updater), ucls, sizeof(ucls)) && ucls[0] &&
            strcmp(ucls, last_ucls) != 0 && InterlockedIncrement(&ucls_logs) <= 8) {
            snprintf(last_ucls, sizeof(last_ucls), "%s", ucls);
            char ubuf[128];
            snprintf(ubuf, sizeof(ubuf), "entry: updater=%s", ucls);
            rr_int_trace(ubuf);
        }
    }
#endif
    if (!PL(battle_model)) return 0;
    InterlockedExchange(&g_diag_stage, 5);
#ifdef RR_INTERNAL
    {
        static volatile LONG bm_once;
        if (InterlockedExchange(&bm_once, 1) == 0) rr_int_trace("entry: BattleModel ok");
    }
#endif
    uint64_t battle = entry_member_of_class(battle_model, g_off_battle_entities, 0, 0x60u, 0x120u, "BattleEntitiesModel");
    if (!PL(battle)) return 0;
    InterlockedExchange(&g_diag_stage, 6);
#ifdef RR_INTERNAL
    {
        static volatile LONG be_once;
        if (InterlockedExchange(&be_once, 1) == 0) rr_int_trace("entry: BattleEntities ok");
    }
#endif
    uint64_t world = entry_member_of_class(battle, g_off_battle_world, 0, 0x40u, 0xB0u, "WorldEntitiesModel");
    if (!PL(world)) return 0;
    InterlockedExchange(&g_diag_stage, 7);
#ifdef RR_INTERNAL
    {
        static volatile LONG roots_once;
        if (InterlockedExchange(&roots_once, 1) == 0) rr_int_trace("entry: roots ok");
    }
#endif
    roots->world = world;
    roots->battle = battle;
    roots->battle_model = battle_model;
    if (PL(cur_updater)) {
        unsigned budget = 1024;
        roots->views = find_updater_views(cur_updater, battle, 10, &budget, &roots->aim_updater);
    }
    if (!PL(roots->views) && game_ucnt > 0 && game_ucnt <= 128 && PL(game_upds)) {
        for (int ui = 0; ui < game_ucnt && !PL(roots->views); ++ui) {
            unsigned budget = 1024;
            roots->views = find_updater_views(rr_u64(game_upds + (uint64_t)ui * 8), battle, 10, &budget, &roots->aim_updater);
        }
    }
    uint64_t camera = rr_u64(battle_model + RR_OFF_BATTLE_CAMERA);
    if (!camera_validate(camera))
        camera = entry_member_of_class(battle_model, 0, 0, 0x300u, 0x3C0u, "BattleCameraModel");
    if (camera_validate(camera)) roots->camera = camera;
    return 1;
}

int game_entry_probe(uint64_t* world, uint64_t* battle, uint64_t* camera) {
    ENTRY_ROOTS roots;
    int ok = entry_roots(&roots);
    if (world) *world = roots.world;
    if (battle) *battle = roots.battle;
    if (camera) *camera = roots.camera;
    return ok;
}

/* ---- runtime IL2CPP method & class resolver ------------------------------
 * Resolves GameAssembly.dll managed methods and static TypeInfo classes live
 * from exported IL2CPP metadata APIs so minor game updates never jump to stale
 * RVAs. Call sites guard for NULL and fail safely without crashing. */
enum {
    DYN_CURSOR_ADD = 0,
    DYN_CURSOR_REMOVE,
    DYN_ROT_SET_ROTATION,
    DYN_BIM_SET_LOOK,
    DYN_BRAIN_PROCESS_ACTIVE,
    DYN_BRAIN_PUSH_STATE,
    DYN_BRAIN_LATE_UPDATE,
    DYN_BRAIN_MANUAL_UPDATE,
    DYN_BRAIN_UPDATER_UPDATE,
    DYN_BRAIN_OUTPUT_CAMERA,
    DYN_CAM_GET_MAIN,
    DYN_SHOT_GET_POS,
    DYN_SHOT_GET_DIR,
    DYN_OBJ_FIND_FIRST,
    DYN_OBJ_EXISTS,
    DYN_OBJ_INSTANTIATE,
    DYN_OBJ_DESTROY,
    DYN_OBJ_SET_NAME,
    DYN_OBJ_GET_NAME,
    DYN_CAM_GET_FOV,
    DYN_CAM_GET_BG,
    DYN_CAM_SET_BG,
    DYN_CAM_GET_CLEAR,
    DYN_CAM_SET_CLEAR,
    DYN_RS_GET_FOG,
    DYN_RS_SET_FOG,
    DYN_RS_GET_SUN,
    DYN_LIGHT_GET_INTENSITY,
    DYN_LIGHT_SET_INTENSITY,
    DYN_COMP_GET_GO,
    DYN_COMP_GET_TR,
    DYN_COMP_GET_CHILD,
    DYN_TR_GET_POS,
    DYN_TR_GET_ROT,
    DYN_TR_SET_POS_ROT,
    DYN_TR_SET_POS,
    DYN_TR_SET_ROT,
    DYN_TR_SET_PARENT,
    DYN_GO_GET_TR,
    DYN_GO_CTOR_NAME,
    DYN_GO_ADD_COMP,
    DYN_GO_GET_CHILDREN,
    DYN_GO_ACTIVE_HIER,
    DYN_BEHAV_GET_EN,
    DYN_BEHAV_SET_EN,
    DYN_REND_GET_SHARED_MAT,
    DYN_REND_GET_SHARED_MATS,
    DYN_REND_SET_SHARED_MAT,
    DYN_REND_SET_SHARED_MATS,
    DYN_REND_GET_FORCE_OFF,
    DYN_REND_SET_FORCE_OFF,
    DYN_REND_GET_EN,
    DYN_REND_SET_EN,
    DYN_REND_GET_SHADOW,
    DYN_REND_SET_SHADOW,
    DYN_REND_SET_ALLOW_OCC,
    DYN_SMR_SET_OFFSCREEN,
    DYN_SMR_GET_MESH,
    DYN_SMR_SET_MESH,
    DYN_ANIM_SET_CULL,
    DYN_SHADER_FIND,
    DYN_MAT_CTOR_SHADER,
    DYN_MAT_GET_SHADER,
    DYN_MAT_HAS_PROP,
    DYN_MAT_SET_TEX,
    DYN_MAT_SET_COLOR,
    DYN_MAT_SET_FLOAT,
    DYN_MAT_SET_INT,
    DYN_MAT_ENABLE_KW,
    DYN_MAT_DISABLE_KW,
    DYN_MAT_SET_TAG,
    DYN_MAT_SET_QUEUE,
    DYN_MESH_CTOR,
    DYN_MESH_SET_VERTS,
    DYN_MESH_SET_NORMS,
    DYN_MESH_SET_UV,
    DYN_MESH_SET_TRIS,
    DYN_MESH_RECALC_BOUNDS,
    DYN_MF_SET_MESH,
    DYN_MF_GET_MESH,
    DYN_MESH_GET_VCOUNT,
    DYN_MESH_GET_READABLE,
    DYN_MESH_GET_SUBCOUNT,
    DYN_MESH_GET_TOPOLOGY,
    DYN_MESH_GET_INDICES,
    DYN_MESH_SET_INDICES,
    DYN_TEX2D_CTOR,
    DYN_TEX2D_WHITE,
    DYN_IMG_LOAD,
    DYN_CAM_GET_ASPECT,
    DYN_CAM_SET_ASPECT,
    DYN_RS_GET_AMBIENT,
    DYN_RS_SET_AMBIENT,
    DYN_COUNT
};

static uintptr_t rr_dyn(int id);
#define DYN_FN(id, type) ((type)(uintptr_t)rr_dyn(id))

/* ---- cursor lock ---------------------------------------------------------
 * Game -> BuiltInModel -> CursorLockModel, driven through the game's own
 * Add/Remove methods so its input path owns the OS cursor state (mouse-look
 * stops, cursor reappears, clicks land on the menu). Methods resolve via
 * IL2CPP metadata at runtime. */
#define RR_OFF_GAME_BUILTIN      0xD0u    /* Game.Game.BuiltInModel            */
#define RR_OFF_BUILTIN_CURSOR    0x18u    /* BuiltInModel.CursorLockModel      */
#define RR_CURSOR_KEY_SIDE_MENU  7        /* CursorLockKey.SideMenu            */
#define RR_CURSOR_MODE_NONE      0        /* CursorLockMode.None               */

typedef void (*CURSOR_ADD_FN)(uint64_t self, uint64_t key, uint64_t mode);
typedef void (*CURSOR_REMOVE_FN)(uint64_t self, uint64_t key);

static volatile LONG g_cursor_locked;

static uint64_t cursor_lock_model(void) {
    uint64_t entry = 0, game = 0;
    if (!unity_entry_game(&entry, &game)) return 0;
    uint64_t builtin = rr_u64(game + RR_OFF_GAME_BUILTIN);
    uint64_t model = PL(builtin) ? rr_u64(builtin + RR_OFF_BUILTIN_CURSOR) : 0;
    return u_is(model, "CursorLockModel") ? model : 0;
}

/* Attach a non-IL2CPP thread only for the duration of a metadata query so
 * OS thread-pool workers never stay registered in Boehm GC past teardown. */
static void* rr_il2cpp_enter(HMODULE game_module, void* domain) {
    typedef void* (*CUR_FN)(void);
    typedef void* (*ATTACH_FN)(void*);
    CUR_FN cur_fn = (CUR_FN)(void*)GetProcAddress(game_module, "il2cpp_thread_current");
    ATTACH_FN attach = (ATTACH_FN)(void*)GetProcAddress(game_module, "il2cpp_thread_attach");
    if (!domain || !attach) return NULL;
    __try {
        if (cur_fn && cur_fn()) return NULL;
        return attach(domain);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return NULL;
    }
}

static void rr_il2cpp_leave(HMODULE game_module, void* attached_thread) {
    if (!attached_thread) return;
    typedef void (*DETACH_FN)(void*);
    DETACH_FN detach = (DETACH_FN)(void*)GetProcAddress(game_module, "il2cpp_thread_detach");
    if (!detach) return;
    __try {
        detach(attached_thread);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

static void* cursor_attach_thread(HMODULE game_module) {
    typedef void* (*DOMAIN_GET_FN)(void);
    DOMAIN_GET_FN domain_get = (DOMAIN_GET_FN)(void*)GetProcAddress(game_module, "il2cpp_domain_get");
    if (!domain_get) return NULL;
    void* domain = domain_get();
    return domain ? rr_il2cpp_enter(game_module, domain) : NULL;
}

int game_cursor_menu(int open) {
    HMODULE game_module = GetModuleHandleA("GameAssembly.dll");
    if (!game_module) return 0;
    /* Never owned the lock: report "no game lock" so the caller falls back to
     * the Win32 clip path instead of assuming the game restored the cursor. */
    if (!open && !InterlockedCompareExchange(&g_cursor_locked, 0, 0)) return 0;
    uint64_t model = cursor_lock_model();
    if (!model) return 0;
    void* attached = cursor_attach_thread(game_module);
    CURSOR_ADD_FN add_fn = open ? DYN_FN(DYN_CURSOR_ADD, CURSOR_ADD_FN) : NULL;
    CURSOR_REMOVE_FN rem_fn = !open ? DYN_FN(DYN_CURSOR_REMOVE, CURSOR_REMOVE_FN) : NULL;
    if ((open && !add_fn) || (!open && !rem_fn)) {
        rr_il2cpp_leave(game_module, attached);
        return 0;
    }
    int ok = 0;
    /* A duplicate Add raises a managed exception; the SEH frame turns that
     * into a failed call instead of unwinding into the render thread. */
    __try {
        if (open) {
            CURSOR_REMOVE_FN rem_pre = DYN_FN(DYN_CURSOR_REMOVE, CURSOR_REMOVE_FN);
            if (rem_pre) rem_pre(model, RR_CURSOR_KEY_SIDE_MENU);
            add_fn(model, RR_CURSOR_KEY_SIDE_MENU, RR_CURSOR_MODE_NONE);
            InterlockedExchange(&g_cursor_locked, 1);
        } else {
            rem_fn(model, RR_CURSOR_KEY_SIDE_MENU);
            InterlockedExchange(&g_cursor_locked, 0);
        }
        ok = 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = 0;
    }
    rr_il2cpp_leave(game_module, attached);
    return ok;
}

static int class_plausible(uint64_t k, const char* want) {
    /* Do not require an image or namespace string: valid global-namespace
     * classes may lack them. Check the class name here and validate discovered
     * instances separately.
     */
    if (!PL(k)) return 0;
    return class_named(k, want);
}

/* Character scan. */

/* Resolve only a live, explicitly referenced hiding object in this world.
 * Managed field offsets are generated from the supplied CppSDK; replication of this
 * state for other players still needs live verification. */
static int hidden_object_find(uint64_t character, HIDE_OBJECT* out) {
    uint64_t world = g_world;
    if (!PL(world) || rr_u64(world) != g_k_world) return 0;
    uint64_t state = rr_u64(character + RR_OFF_CHAR_STATE);
    if (!u_is(state, "BattleCharacterStateModel")) return 0;
    uint64_t hidden = rr_u64(state + RR_OFF_STATE_HIDDEN);
    if (!u_is(hidden, "CharacterHideObjectStateModel")) return 0;
    uint64_t data = rr_u64(hidden + RR_OFF_HIDDEN_ID_DATA);
    if (!u_is(data, "BattleEntityIdData") && !u_is(data, "IntData")) return 0;
    int32_t id = -1;
    if (!rr_read(data + RR_OFF_PRIM_VALUE, &id, sizeof(id)) || id < 0) return 0;
    uint64_t dict = rr_u64(world + RR_OFF_WEM_HIDE_OBJECTS), entries = 0;
    int n = 0, stride = 0;
    if (!u_dict(dict, &n, &entries, &stride) || n > 4096 || stride != 0x18) return 0;
    for (int i = 0; i < n; ++i) {
        uint8_t entry[0x18]; int32_t key,hash; uint64_t obj;
        if (!rr_read(entries + (uint64_t)i * 0x18, entry, sizeof(entry))) return 0;
        memcpy(&key, entry + 8, sizeof(key));
        memcpy(&hash,entry,4);if(hash<0)continue;
        memcpy(&obj, entry + 0x10, sizeof(obj));
        if (key != id || !u_is(obj, "HideObjectModel")) continue;
        return rr_hide_object_read(obj,id,out)&&world==g_world&&rr_u64(world)==g_k_world;
    }
    return 0;
}
static int hidden_object_position(uint64_t character,RR_V3* out) {
    HIDE_OBJECT object;if(!hidden_object_find(character,&object))return 0;
    *out=object.pos;return 1;
}

static volatile LONG g_world_gen;

static unsigned world_gen(void) {
    return (unsigned)InterlockedCompareExchange(&g_world_gen, 0, 0);
}

static void fill_entry_ex(ENT_CACHE* c, uint64_t p, unsigned gen, int strict_role) {
    memset(c, 0, sizeof(*c));
    c->gen = gen;
    c->obj = p;
    c->armor = -1;
    c->crouch = -1;
    c->vehicle_id = -1;
    c->local = PL(rr_u64(p + g_off_char_pbm));

    uint8_t head[0x80];
    if (!rr_read(p, head, sizeof(head))) { c->obj = 0; return; }
    /* Recheck the class pointer before using a cached object. Freed objects
     * can retain readable bytes until the allocator reuses their storage.
     */
    {
        uint64_t klass = 0;
        memcpy(&klass, head, 8);
        if (klass != g_k_char) { c->obj = 0; return; }
    }
    if (g_off_char_id + 4u <= sizeof(head)) memcpy(&c->id, head + g_off_char_id, 4);
    else c->id = rr_i32(p + g_off_char_id);
    if (g_off_char_tr + 8u <= sizeof(head)) memcpy(&c->tr, head + g_off_char_tr, 8);
    else c->tr = rr_u64(p + g_off_char_tr);
    /* SkeletonModel is at +0x138, outside the 0x60-byte header read. */
    c->skel = rr_u64(p + RR_OFF_CHAR_SKELETON);
    if (!c->local || br_get()->show_self || br_local_esp_enabled(br_get())) {
        HIDE_OBJECT hidden;
        if(hidden_object_find(p,&hidden)) {
            c->hidden_in_object=1;c->hidden_pos=hidden.pos;c->hidden_anchor=hidden.anchor;
        }
    }
    if (!PL(c->tr) && !c->hidden_in_object) { c->obj = 0; return; }

    uint64_t data = rr_u64(p + RR_OFF_CHAR_DATA);
    if (PL(data)) {
        uint64_t common = rr_u64(data + RR_OFF_DATA_COMMON);
        uint64_t pub = rr_u64(data + RR_OFF_DATA_PUBLIC);
        if (PL(common)) {
            uint64_t ref = rr_u64(common + RR_OFF_COMMON_ROLE);
            uint64_t desc = PL(ref) ? rr_u64(ref + RR_OFF_REF_VALUE) : 0;
            uint64_t str = PL(desc) ? rr_u64(desc + RR_OFF_DESC_NAME) : 0;
            if (PL(str)) u_string(str, c->role, sizeof(c->role));
            c->role[sizeof(c->role) - 1] = 0;
            /* Strict role check rejects pre-allocated templates in raw heap scans;
             * live roster dictionaries also carry newly spawned or role-pending players. */
            if (strict_role && !c->role[0] && !c->name[0] && !c->local) { c->obj = 0; return; }
            /* The item in hands is replicated for remote characters. */
            ref = rr_u64(common + RR_OFF_COMMON_ITEM_IN_HANDS);
            desc = PL(ref) ? rr_u64(ref + RR_OFF_REF_VALUE) : 0;
            str = PL(desc) ? rr_u64(desc + RR_OFF_DESC_NAME) : 0;
            if (PL(str)) u_string(str, c->weapon, sizeof(c->weapon));
        }
        if (PL(pub)) {
            uint64_t bd = rr_u64(pub + RR_OFF_PUBLIC_ARMOR);
            if (PL(bd)) { uint8_t b = 0; if (rr_read(bd + RR_OFF_PRIM_VALUE, &b, 1)) c->armor = b; }
            uint64_t np = rr_u64(pub + RR_OFF_PUBLIC_NICKNAME);
            if (PL(np)) {
                uint64_t ns = rr_u64(np + RR_OFF_PRIM_VALUE);
                if (PL(ns)) u_string(ns, c->name, sizeof(c->name));
                if (!c->name[0]) u_string(np, c->name, sizeof(c->name));
                c->name[sizeof(c->name) - 1] = 0;
            }
        }
    }
    if (!c->name[0]) {
        uint64_t nm = rr_u64(p + RR_OFF_CHAR_NICKNAME);
        if (PL(nm)) {
            uint64_t nd = rr_u64(nm + 0x10u);
            uint64_t ns = PL(nd) ? rr_u64(nd + RR_OFF_PRIM_VALUE) : 0;
            if (!PL(ns)) ns = rr_u64(nm + RR_OFF_PRIM_VALUE);
            if (PL(ns)) u_string(ns, c->name, sizeof(c->name));
            if (!c->name[0]) u_string(nm, c->name, sizeof(c->name));
            c->name[sizeof(c->name) - 1] = 0;
        }
    }
    uint64_t wm = rr_u64(p + RR_OFF_CHAR_WEAPON);
    if (!c->weapon[0] && PL(wm)) {
        uint64_t eq = rr_u64(wm + RR_OFF_WEAPON_ITEM);
        uint64_t ref = PL(eq) ? rr_u64(eq + RR_OFF_WEAPON_ITEM) : 0;
        uint64_t desc = PL(ref) ? rr_u64(ref + RR_OFF_REF_VALUE) : 0;
        uint64_t str = PL(desc) ? rr_u64(desc + RR_OFF_DESC_NAME) : 0;
        if (PL(str)) u_string(str, c->weapon, sizeof(c->weapon));
        c->weapon[sizeof(c->weapon) - 1] = 0;
    }
    /* seated in a vehicle: InVehicleModel._entityId is -1 when on foot */
    uint64_t iv = rr_u64(p + RR_OFF_CHAR_INVEH);
    if (PL(iv)) {
        uint64_t eid = rr_u64(iv + RR_OFF_INVEH_ID);
        int v = -1;
        if (PL(eid) && !rr_read(eid + 0x18, &v, sizeof(v))) v = -1;
        c->inveh = (v >= 0) ? 1 : 0;
        c->vehicle_id = v;
        if (c->inveh) {
            uint64_t vt = rr_u64(iv + RR_OFF_INVEH_TYPE);
            uint64_t d = PL(vt) ? rr_u64(vt + 0x18) : 0;
            uint64_t s = PL(d) ? rr_u64(d + 0x10) : 0;
            if (PL(s)) u_string(s, c->veh, sizeof(c->veh));
        }
    }
    uint64_t cr = rr_u64(p + RR_OFF_CHAR_CROUCH);
    if (PL(cr)) {
        uint64_t bd = rr_u64(cr + RR_OFF_CROUCH_BOOL);
        if (PL(bd)) { uint8_t b = 0; if (rr_read(bd + RR_OFF_PRIM_VALUE, &b, 1)) c->crouch = b; }
    }
}

typedef struct { uint64_t lo, hi; unsigned gen; } SCAN_CTX;
static volatile LONG g_scan_idx;   /* shared across regions in one pass */

#define RR_MAX_REGIONS 32768
#define RR_MAX_HEAP 512
typedef struct { uint64_t base, size; uint32_t type; } RR_HEAP;
typedef struct { uint64_t world, battle; int nregions; RR_HEAP regions[RR_MAX_REGIONS]; } BATTLE_SCAN;
static volatile LONG g_battle_scan_busy = 0;
static HANDLE g_views_ready_event;
void game_scene_debug(uint64_t* battle, uint64_t* updater, int* scanning) {
    if (battle) *battle=g_battle;
    if (updater) *updater=g_views_updater;
    if (scanning) *scanning=(int)InterlockedCompareExchange(&g_battle_scan_busy,0,0);
}
static char g_dbg[160] = "?";
static RR_HEAP g_regions[RR_MAX_REGIONS];
static int     g_nregions;
static RR_HEAP g_heap[RR_MAX_HEAP];
static int     g_nheap;
/* Publish a new live world and drop the published caches that were built from
 * the old one. A death or a map change frees the scene's native transform
 * arrays, material instances and view objects; the addresses stay mapped and
 * readable, so a stale row validates clean and then feeds freed memory to the
 * renderer. The roster is what has to go - the handle caches below it
 * re-validate themselves on every use, so zeroing them only costs recovery
 * time and leaves the rig pass without a views dictionary after every switch. */
static void world_switch(uint64_t next) {
    const uint64_t was = g_world;
    /* Same identity: nothing resolved against it went stale, and clearing here
     * would blank the roster plus the views dictionary the rig pass needs on
     * every pass that merely finds the world unreadable for a moment. */
    if (next == was) return;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    InterlockedIncrement(&g_world_gen);
    g_ncache = 0;
    update_local_cache_locked();
    g_stage_n = 0;
    g_nvehicles = 0;
    g_nloot[0] = 0;
    g_nloot[1] = 0;
    g_nworld_markers = 0;
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    /* These three belong to the scene that just went away; the views updater
     * and aim updater point into its object graph, and the camera handle is an
     * object that the unload destroys. */
    InterlockedExchange64((volatile LONG64*)&g_views_updater, 0);
    InterlockedExchange64((volatile LONG64*)&g_aim_updater, 0);
    g_cam_obj = 0;
    g_world = next;
    if (next) g_k_world = u_klass(next);
    if (PL(was)) g_saved_world = was;
    g_hide_world = 0;
    g_loot_world[0] = g_loot_world[1] = 0;
    g_markers_world = 0;
    g_vehicle_world = 0;
    ++g_vehicle_generation;
}

static DWORD WINAPI char_scan_thread(LPVOID param) {
    SCAN_CTX* s = (SCAN_CTX*)param;
    uint8_t buf[0x10000];
    unsigned chunks = 0;
    for (uint64_t a = s->lo; a < s->hi; a += sizeof(buf)) {
        size_t n = (size_t)((s->hi - a) < sizeof(buf) ? (s->hi - a) : sizeof(buf));
        /* Eight sweep threads on the shared default pool can starve the title
         * for seconds per pass; a one-tick yield every 4 MB hands the cores
         * back without changing how much ground is covered. */
        if ((++chunks & 63) == 0) Sleep(1);
        if (!rr_read(a, buf, n)) continue;
        for (size_t i = 0; i + 8 <= n; i += 8) {
            uint64_t v;
            memcpy(&v, buf + i, 8);
            if (v != g_k_char) continue;
            uint64_t p = a + i;
            if (!PL(rr_u64(p))) continue;
            LONG idx = InterlockedIncrement(&g_scan_idx) - 1;   /* shared across regions */
            if (idx < RR_MAX_PLAYERS) {
                fill_entry_ex(&g_stage[idx], p, s->gen, 1);
            }
        }
    }
    return 0;
}

static int scan_window(uint64_t lo, uint64_t hi) {
    if (lo >= hi) return 0;
    LONG before = g_scan_idx;          /* the shared counter is the tally */
    const unsigned gen = world_gen();
    if (hi - lo < 0x100000ULL) {
        SCAN_CTX s = { lo, hi, gen };
        char_scan_thread(&s);
        return (int)(g_scan_idx - before);
    }
    SCAN_CTX s[SCAN_THREADS];
    HANDLE th[SCAN_THREADS];
    const uint64_t words = (hi - lo) / 8;
    for (int i = 0; i < SCAN_THREADS; i++) {
        s[i].lo = lo + 8 * (words * (uint64_t)i / SCAN_THREADS);
        s[i].hi = lo + 8 * (words * (uint64_t)(i + 1) / SCAN_THREADS);
        s[i].gen = gen;
        th[i] = rr_thread_start(char_scan_thread, &s[i]);
    }
    /* A job that never started has to run here: the ranges above live on this
     * stack frame and are gone the moment the function returns. Waiting on a
     * NULL handle would fail instantly and leave a pool worker walking freed
     * stack memory. */
    for (int i = 0; i < SCAN_THREADS; i++)
        if (!th[i]) char_scan_thread(&s[i]);
    for (int i = 0; i < SCAN_THREADS; i++)
        if (th[i]) WaitForSingleObject(th[i], INFINITE);
    for (int i = 0; i < SCAN_THREADS; i++)
        if (th[i]) CloseHandle(th[i]);
    return (int)(g_scan_idx - before);
}

static int cache_from_world(void);
static int cache_from_battle(void);
static uint64_t find_world_instance(void);
static DWORD WINAPI battle_scan_worker(LPVOID p);
static void cache_roster_identity(ENT_CACHE* stage, int count);
static void cache_mesh_views(ENT_CACHE* stage, int count);
static int start_battle_scan(void) {
    if (InterlockedCompareExchange(&g_battle_scan_busy, 1, 0) != 0) return 0;
    BATTLE_SCAN* scan = (BATTLE_SCAN*)malloc(sizeof(*scan));
    if (scan) {
        scan->world = g_world; scan->battle = g_battle; scan->nregions = g_nregions;
        memcpy(scan->regions, g_regions, sizeof(RR_HEAP) * (size_t)g_nregions);
        HANDLE thread = rr_thread_start(battle_scan_worker, scan);
        if (thread) { CloseHandle(thread); return 1; }
        free(scan);
    }
    InterlockedExchange(&g_battle_scan_busy, 0);
    return 0;
}
static void cache_vehicles(void);
static void cache_loot(int kind);

/* The heap sweep walks every readable region; running it every retry stalled
 * the title. Two channels of live dictionaries get tried first, so the sweep
 * only runs when both of them are empty or wrong. */
static DWORD g_heap_scan_at;
static int   g_world_invalid_streak;
static int   g_roster_empty_streak;

static int instance_scan(uint64_t lo, uint64_t hi) {
    if (!g_k_char) return 0;
    InterlockedExchange(&g_diag_roster, -1);
    InterlockedExchange(&g_diag_hits, 0);
    InterlockedExchange(&g_diag_wf, 0);
    InterlockedExchange(&g_diag_bf, 0);

    /* Channel 1: WorldEntitiesModel._battleCharacters. */
    int world_live = 0;
    if (PL(g_world) && g_k_world) {
        game_phase_set(GAME_PHASE_ROSTER_WORLD);
        int wc = cache_from_world();
        if (wc > 0) {
            g_world_invalid_streak = 0;
            g_roster_empty_streak = 0;
            InterlockedExchange(&g_diag_roster, wc);
            return wc;
        }
        if (wc == 0) {
            world_live = 1;
            g_world_invalid_streak = 0;
        }
        if (wc == -2) {
            g_world_invalid_streak = 0;
            /* An incomplete read is not proof that the world was destroyed;
             * the previous roster stays published until the next pass. */
            if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
            int count = g_ncache;
            if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
            if (count > 0) { InterlockedExchange(&g_diag_roster, count); return count; }
        } else if (wc == -1) {
            /* Require two consecutive invalid-world reads before clearing g_world
             * so transient streaming hiccups never drop the live ESP. */
            if (++g_world_invalid_streak >= 2) {
                g_world_invalid_streak = 0;
                world_switch(0);
            }
        }
    }

    /* Channel 2: BattleEntitiesModel._models. Independent of the world's
     * roster field, which this build reports empty in some match states. */
    game_phase_set(GAME_PHASE_ROSTER_BATTLE);
    int bc = cache_from_battle();
    if (bc > 0) {
        g_roster_empty_streak = 0;
        InterlockedExchange(&g_diag_roster, bc);
        return bc;
    }

    /* If the live world dictionary is already verified empty (loading screen or
     * empty lobby), clear after 2 consecutive empty ticks without freezing in heap sweep. */
    if (world_live) {
        if (++g_roster_empty_streak >= 2) {
            if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
            g_ncache = 0;
            update_local_cache_locked();
            if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
        }
        return 0;
    }

    /* Channel 3: object scan. It also finds pre-allocated, not-spawned
     * characters, so it is the last resort rather than the first read.
     * Never run a full-heap character sweep while no match world/battle is active;
     * entry_roots() and find_world_instance() discover the match without stalling. */
    if (!PL(g_world) && !PL(g_battle)) return 0;
    const DWORD now = GetTickCount();
    if (g_heap_scan_at && now - g_heap_scan_at < 15000) return 0;
    g_heap_scan_at = now ? now : 1;
    game_phase_set(GAME_PHASE_HEAP_SCAN);
#ifdef RR_INTERNAL
    {
        static volatile LONG ch3_enter_once;
        if (InterlockedExchange(&ch3_enter_once, 1) == 0) rr_int_trace("scan: ch3 enter");
    }
#endif
    /* The tally is shared across region windows; without this reset a long
     * session leaves it past RR_MAX_PLAYERS, so every window reports hits it
     * no longer writes and the compaction below republishes whatever stale
     * rows happen to still sit in g_stage. */
    g_scan_idx = 0;
    const unsigned gen = world_gen();
    int total = 0;
    if (g_nregions > 0) {
        const DWORD ch3_start = GetTickCount();
        for (int i = 0; i < g_nregions; i++) {
            if (g_regions[i].type && g_regions[i].type != 0x20000u) continue;
            if (g_scan_idx >= RR_MAX_PLAYERS || (GetTickCount() - ch3_start) >= 500u) break;
            total += scan_window(g_regions[i].base, g_regions[i].base + g_regions[i].size);
        }
    } else {
        total = scan_window(lo, hi);
    }
#ifdef RR_INTERNAL
    {
        static volatile LONG ch3_exit_once;
        if (InterlockedExchange(&ch3_exit_once, 1) == 0) rr_int_trace("scan: ch3 exit");
    }
#endif

    int limit = (total < RR_MAX_PLAYERS) ? total : RR_MAX_PLAYERS;
    InterlockedExchange(&g_diag_hits, total);
    int n = 0;
    for (int i = 0; i < limit; i++) {
        if (!g_stage[i].obj || g_stage[i].gen != gen) continue;
        if (n != i) g_stage[n] = g_stage[i];
        n++;
    }
    g_stage_n = n;

    cache_roster_identity(g_stage, n);
    cache_mesh_views(g_stage, n);
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    memcpy(g_cache, g_stage, sizeof(ENT_CACHE) * (size_t)n);
    g_ncache = n;
    update_local_cache_locked();
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);

    if (n) g_anchor = g_cache[0].obj;
    return n;
}

static uint64_t find_camera_scan(void);

/* Refresh the roster on a worker thread so long scans do not block
 * position sampling.
 */
static volatile LONG64 g_perf_cam_calls, g_perf_cam_ticks;
static volatile LONG64 g_perf_cam_lm_ticks, g_perf_cam_brain_ticks, g_perf_cam_rest_ticks, g_perf_cam_max_ticks;
static volatile LONG64 g_perf_push_calls, g_perf_push_ticks;
static volatile LONG64 g_perf_scan_calls, g_perf_scan_ticks;

#ifdef RR_INTERNAL
static void perf_record_max(volatile LONG64* slot, LONG64 val) {
    LONG64 cur = InterlockedCompareExchange64(slot, 0, 0);
    while (val > cur) {
        const LONG64 prev = InterlockedCompareExchange64(slot, val, cur);
        if (prev == cur) break;
        cur = prev;
    }
}

void game_perf_take(RR_PERF_STATS* out) {
    if (!out) return;
    static LARGE_INTEGER freq;
    if (!freq.QuadPart) QueryPerformanceFrequency(&freq);
    const LONGLONG f = freq.QuadPart ? freq.QuadPart : 1;
    const LONG64 cc = InterlockedExchange64(&g_perf_cam_calls, 0);
    const LONG64 ct = InterlockedExchange64(&g_perf_cam_ticks, 0);
    const LONG64 cl = InterlockedExchange64(&g_perf_cam_lm_ticks, 0);
    const LONG64 cb = InterlockedExchange64(&g_perf_cam_brain_ticks, 0);
    const LONG64 cr = InterlockedExchange64(&g_perf_cam_rest_ticks, 0);
    const LONG64 cm = InterlockedExchange64(&g_perf_cam_max_ticks, 0);
    const LONG64 pc = InterlockedExchange64(&g_perf_push_calls, 0);
    const LONG64 pt = InterlockedExchange64(&g_perf_push_ticks, 0);
    const LONG64 sc = InterlockedExchange64(&g_perf_scan_calls, 0);
    const LONG64 st = InterlockedExchange64(&g_perf_scan_ticks, 0);
    out->cam_calls = (unsigned long)cc;
    out->cam_us = (unsigned long)((ct * 1000000LL) / f);
    out->cam_lm_us = (unsigned long)((cl * 1000000LL) / f);
    out->cam_brain_us = (unsigned long)((cb * 1000000LL) / f);
    out->cam_rest_us = (unsigned long)((cr * 1000000LL) / f);
    out->cam_max_us = (unsigned long)((cm * 1000000LL) / f);
    out->push_calls = (unsigned long)pc;
    out->push_us = (unsigned long)((pt * 1000000LL) / f);
    out->scan_calls = (unsigned long)sc;
    out->scan_us = (unsigned long)((st * 1000000LL) / f);
}
#endif

#ifdef RR_INTERNAL
static RR_TIMER g_scan_timer;
static struct {
    int inited;
    DWORD last_full, last_camera_scan, last_battle_scan;
    DWORD last_world_scan, last_loot_scan, last_markers_scan;
    DWORD last_hide_scan, last_vehicle_scan, last_entry_scan, last_entry_success;
    int entry_seen;
    DWORD roster_empty_since, last_forced_walk, world_switched_at;
    volatile LONG busy;
} g_scan_st;

static uint64_t cl_brain_gom(void);

static void scan_step(void) {
#ifdef RR_INTERNAL
    {
        static volatile LONG scan_enter_once;
        if (InterlockedExchange(&scan_enter_once, 1) == 0) rr_int_trace("scan: first enter");
    }
#endif
    DWORD now = GetTickCount();
    if (!g_scan_st.inited) {
        g_scan_st.inited = 1;
        g_scan_st.last_full = now;
        g_scan_st.last_camera_scan = now - 5000;
        g_scan_st.last_battle_scan = now - 30000;
        if (PL(g_world) && start_battle_scan()) g_scan_st.last_battle_scan = now;
        g_scan_st.last_world_scan = now;
        g_scan_st.last_loot_scan = now - 2000;
        g_scan_st.last_markers_scan = now - 2000;
        g_scan_st.last_hide_scan = now - 10000;
        g_scan_st.last_entry_scan = now - 8000;
        g_scan_st.world_switched_at = now;
    }

    const BR_Config* wcfg = br_get();
    const int active_scan = br_needs_scanner(wcfg);
    game_phase_set(GAME_PHASE_WORKER_IDLE);
    int full = 0;

    if (!active_scan) {
        if (now - g_scan_st.last_entry_scan >= 1000) {
            ENTRY_ROOTS roots;
            g_scan_st.last_entry_scan = now;
            if (entry_roots(&roots)) {
                g_scan_st.last_entry_success = now;
                g_scan_st.entry_seen = 1;
                if (roots.world != g_world) {
                    world_switch(roots.world);
                    g_scan_st.world_switched_at = now;
                }
                InterlockedExchange64((volatile LONG64*)&g_battle, (LONG64)roots.battle);
                InterlockedExchange64((volatile LONG64*)&g_battle_model, (LONG64)roots.battle_model);
                if (roots.views) InterlockedExchange64((volatile LONG64*)&g_views_updater, (LONG64)roots.views);
                if (roots.aim_updater) InterlockedExchange64((volatile LONG64*)&g_aim_updater, (LONG64)roots.aim_updater);
                if (roots.camera) g_cam_obj = roots.camera;
            }
        }
        set_status("characters=%d camera=local w=%llx st=%ld wf=%ld bf=%ld kc=%d kw=%d reg=%d [%s]",
                   g_ncache, (unsigned long long)g_world, (long)g_diag_stage,
                   (long)g_diag_wf, (long)g_diag_bf,
                   g_k_char != 0, g_k_world != 0, g_nregions, g_dbg);
        return;
    }

    LARGE_INTEGER scan_t0, scan_t1;
    QueryPerformanceCounter(&scan_t0);

    const DWORD since_entry = now - g_scan_st.last_entry_scan;
    const int urgent_entry = (!PL(g_world) || !PL(g_views_updater) || (PL(g_battle) && !PL(g_aim_updater))) &&
                             since_entry >= 500u;
    const int retry_entry = !g_ncache && since_entry >= 1500u;
    if (urgent_entry || retry_entry || since_entry >= 3000u) {
        ENTRY_ROOTS roots;
        g_scan_st.last_entry_scan = now;
        game_phase_set(GAME_PHASE_ENTRY_WALK);
        if (entry_roots(&roots)) {
            g_scan_st.last_entry_success = now;
            g_scan_st.entry_seen = 1;
            if (roots.world != g_world) {
                world_switch(roots.world);
                g_scan_st.world_switched_at = now;
                g_scan_st.last_battle_scan = now - 3500u;
                g_scan_st.last_camera_scan = now - 5000;
                g_heap_scan_at = 0;
            }
            InterlockedExchange64((volatile LONG64*)&g_battle, (LONG64)roots.battle);
            InterlockedExchange64((volatile LONG64*)&g_battle_model, (LONG64)roots.battle_model);
            if (roots.views) InterlockedExchange64((volatile LONG64*)&g_views_updater, (LONG64)roots.views);
            if (roots.aim_updater) InterlockedExchange64((volatile LONG64*)&g_aim_updater, (LONG64)roots.aim_updater);
            if (roots.camera && (camera_validate(roots.camera) || !camera_validate(g_cam_obj))) g_cam_obj = roots.camera;
        }
    }

    if (!g_k_char || !class_named(g_k_char, "BattleCharacterModel")) {
        g_k_char = resolve_class_sf(RR_SF_BATTLECHARACTERMODEL, "BattleCharacterModel");
        if (!g_k_char && (PL(g_world) || PL(g_battle))) {
            if (!g_nregions) find_heap_regions();
            g_k_char = resolve_class("BattleCharacterModel");
        }
        if (g_k_char || !g_nregions || (now - g_scan_st.last_full >= 4000)) full = 1;
    }
    if (!g_k_cam || !class_named(g_k_cam, "BattleCameraModel"))
        g_k_cam = resolve_class_sf(RR_SF_BATTLECAMERAMODEL, "BattleCameraModel");
    if (!g_k_world || !class_named(g_k_world, "WorldEntitiesModel"))
        g_k_world = resolve_class_sf(RR_SF_WORLDENTITIESMODEL, "WorldEntitiesModel");

    uint64_t world_class = 0;
    int world_invalid = !PL(g_world);
    if (!world_invalid && g_k_world)
        world_invalid = !rr_read(g_world, &world_class, sizeof(world_class)) ||
                        world_class != g_k_world;
    if (PL(g_world) && world_invalid && g_k_world) {
        world_switch(0);
        g_scan_st.world_switched_at = now;
        g_heap_scan_at = 0;
        g_scan_st.last_world_scan = now - 2000;
    }

    {
        int roster = 0;
        if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
        roster = g_ncache;
        if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
        if (roster == 0) {
            if (!g_scan_st.roster_empty_since) g_scan_st.roster_empty_since = now ? now : 1;
        } else {
            g_scan_st.roster_empty_since = 0;
        }
        const int entry_recent = g_scan_st.entry_seen && (now - g_scan_st.last_entry_success < 8000);
        if ((PL(g_world) || PL(g_battle)) && !entry_recent && g_scan_st.roster_empty_since &&
            now - g_scan_st.roster_empty_since >= 6000 &&
            (!g_scan_st.last_forced_walk || now - g_scan_st.last_forced_walk >= 30000)) {
            g_scan_st.last_forced_walk = now;
            full = 1;
            g_heap_scan_at = 0;
            g_scan_st.roster_empty_since = 0;
        }
    }

    if (full) {
        g_scan_st.last_full = now;
        game_phase_set(GAME_PHASE_REGION_WALK);
        find_heap_regions();
    }
    instance_scan(0, 0);
    now = GetTickCount();
    if ((br_esp_players_active(wcfg) || wcfg->aa_on) && PL(g_world) && now - g_scan_st.last_hide_scan >= 500) {
        g_scan_st.last_hide_scan = now;
        game_phase_set(GAME_PHASE_HIDE_CACHE);
        cache_hide_objects();
    }
    if (!PL(g_world) && !g_ncache && g_k_world && now - g_scan_st.last_world_scan >= 5000 &&
        (!g_scan_st.entry_seen || now - g_scan_st.last_entry_success >= 12000)) {
        g_scan_st.last_world_scan = now;
        game_phase_set(GAME_PHASE_WORLD_FIND);
#ifdef RR_INTERNAL
        {
            static volatile LONG wf_enter_once;
            if (InterlockedExchange(&wf_enter_once, 1) == 0) rr_int_trace("scan: world_find enter");
        }
#endif
        find_heap_regions();
        uint64_t current = find_world_instance();
#ifdef RR_INTERNAL
        {
            static volatile LONG wf_exit_once;
            if (InterlockedExchange(&wf_exit_once, 1) == 0) rr_int_trace("scan: world_find exit");
        }
#endif
        if (PL(current) && current != g_world) {
            world_switch(current);
            g_scan_st.world_switched_at = now;
            instance_scan(0, 0);
            g_scan_st.last_battle_scan = GetTickCount();
            g_scan_st.last_camera_scan = GetTickCount() - 5000;
        }
    }
    int scan_vehicles = br_get()->show_vehicle_markers;
    if (scan_vehicles && now - g_scan_st.last_vehicle_scan >= 250) {
        g_scan_st.last_vehicle_scan = now;
        game_phase_set(GAME_PHASE_VEHICLES);
        cache_vehicles();
    }
    if ((br_get()->show_loot || br_get()->show_loot_nodes) && now - g_scan_st.last_loot_scan >= 2000) {
        g_scan_st.last_loot_scan = now;
        game_phase_set(GAME_PHASE_LOOT);
        if (br_get()->show_loot) cache_loot(1);
        if (br_get()->show_loot_nodes) cache_loot(2);
    }

    if ((br_get()->show_containers || br_get()->show_doors || br_get()->show_dropped_loot ||
         br_get()->show_dead || br_get()->show_vehicle_loot) && now - g_scan_st.last_markers_scan >= 2000) {
        g_scan_st.last_markers_scan = now;
        game_phase_set(GAME_PHASE_MARKERS);
        cache_world_markers();
    }

    now = GetTickCount();
    if (PL(g_views_updater) && PL(g_battle) && !views_updater_valid(g_views_updater, g_battle)) {
        InterlockedExchange64((volatile LONG64*)&g_views_updater, 0);
        g_scan_st.last_battle_scan = now - 30000;
    }
    if (PL(g_aim_updater) && !aim_updater_valid(g_aim_updater, g_battle))
        InterlockedExchange64((volatile LONG64*)&g_aim_updater, 0);
    const DWORD battle_scan_interval = PL(g_views_updater) ? 15000 : 1500;
    if (PL(g_world) && (now - g_scan_st.world_switched_at >= 500) &&
        (!PL(g_battle) || rr_u64(g_battle + RR_OFF_BATTLE_WORLD) != g_world ||
         !PL(g_views_updater) || !PL(g_aim_updater)) &&
        now - g_scan_st.last_battle_scan >= battle_scan_interval) {
        if (!g_nregions) find_heap_regions();
        if (start_battle_scan()) {
            g_scan_st.last_battle_scan = now;
            game_phase_set(GAME_PHASE_BATTLE_SCAN);
        }
    }

    if (PL(g_views_updater) && PL(g_battle) &&
        views_updater_valid(g_views_updater, g_battle) && rr_u64(g_battle + RR_OFF_BATTLE_WORLD) == g_world) {
        uint64_t model = rr_u64(g_views_updater + RR_OFF_VIEWS_MODEL);
        uint64_t timing = rr_u64(model + 0x38);
        if (u_is(timing, "TimeModel")) {
            InterlockedExchange64(&g_time_model, (LONG64)timing);
            InterlockedExchange64(&g_time_world, (LONG64)g_world);
        }
        uint64_t scene_camera = rr_u64(model + RR_OFF_BATTLE_CAMERA);
        if (camera_validate(scene_camera)) g_cam_obj = scene_camera;
    }
    if (g_ncache) (void)cl_brain_gom();
    int camera_state = camera_near_local(g_cam_obj);
    now = GetTickCount();
    if (g_ncache && camera_state == 0 && now - g_scan_st.last_camera_scan >= 15000 &&
        (!g_scan_st.entry_seen || now - g_scan_st.last_entry_success >= 5000)) {
        g_scan_st.last_camera_scan = now;
        game_phase_set(GAME_PHASE_CAMERA_SCAN);
        find_heap_regions();
        g_cam_obj = find_camera_scan();
        camera_state = camera_near_local(g_cam_obj);
        if (camera_state == 1) runtime_save();
    }
    char msg[224];
    snprintf(msg, sizeof(msg), "characters=%d camera=%s w=%llx st=%ld wf=%ld bf=%ld kc=%d kw=%d reg=%d [%s]",
             g_ncache, camera_state == 1 ? "model" : "local",
             (unsigned long long)g_world, (long)g_diag_stage,
             (long)g_diag_wf, (long)g_diag_bf,
             g_k_char != 0, g_k_world != 0, g_nregions, g_dbg);
    set_status("%s", msg);
#ifdef RR_INTERNAL
    {
        static volatile LONG scan_done_once;
        if (InterlockedExchange(&scan_done_once, 1) == 0) rr_int_trace("scan: first done");
    }
#endif
    QueryPerformanceCounter(&scan_t1);
    InterlockedIncrement64(&g_perf_scan_calls);
    InterlockedExchangeAdd64(&g_perf_scan_ticks, scan_t1.QuadPart - scan_t0.QuadPart);
}

static void WINAPI scan_timer_cb(LPVOID p) {
    (void)p;
    if (InterlockedCompareExchange(&g_scan_st.busy, 1, 0) != 0) return;
    scan_step();
    const BR_Config* wcfg = br_get();
    const int active_scan = br_needs_scanner(wcfg);
    const DWORD refresh_ms = !active_scan ? 1000 : ((!g_ncache || !PL(g_world)) ? 500 : 750);
    InterlockedExchange(&g_scan_st.busy, 0);
    if (g_scan_timer) rr_timer_set(g_scan_timer, refresh_ms, 0);
}
#else
static DWORD WINAPI scan_worker(LPVOID p) {
    (void)p;
    DWORD last_full = GetTickCount();
    DWORD last_camera_scan = GetTickCount() - 5000;
    DWORD last_battle_scan = GetTickCount() - 30000;
    if (PL(g_world) && start_battle_scan()) last_battle_scan = GetTickCount();
    DWORD last_world_scan = GetTickCount() - 8000;
    DWORD last_loot_scan = GetTickCount() - 2000;
    DWORD last_markers_scan = GetTickCount() - 2000;
    DWORD last_hide_scan = GetTickCount() - 10000;
    DWORD last_entry_scan = GetTickCount() - 8000;
    DWORD last_entry_success = 0;
    int entry_seen = 0;
    DWORD roster_empty_since = 0;
    DWORD last_forced_walk = 0;
    DWORD world_switched_at = GetTickCount();
    for (;;) {
        const BR_Config* wcfg = br_get();
        const int active_scan = br_needs_scanner(wcfg);
        const DWORD refresh_ms = !active_scan ? 1000 : ((!g_ncache || !PL(g_world)) ? 500 : 750);
        if (g_views_ready_event) WaitForSingleObject(g_views_ready_event, refresh_ms);
        else Sleep(refresh_ms);
        game_phase_set(GAME_PHASE_WORKER_IDLE);
        DWORD now = GetTickCount();
        int full = 0;

        if (!active_scan) {
            if (now - last_entry_scan >= 2000) {
                ENTRY_ROOTS roots;
                last_entry_scan = now;
                if (entry_roots(&roots)) {
                    last_entry_success = now;
                    entry_seen = 1;
                    if (roots.world != g_world) {
                        world_switch(roots.world);
                        world_switched_at = now;
                    }
                    InterlockedExchange64((volatile LONG64*)&g_battle, (LONG64)roots.battle);
                    InterlockedExchange64((volatile LONG64*)&g_battle_model, (LONG64)roots.battle_model);
                    if (roots.views) InterlockedExchange64((volatile LONG64*)&g_views_updater, (LONG64)roots.views);
                    if (roots.aim_updater) InterlockedExchange64((volatile LONG64*)&g_aim_updater, (LONG64)roots.aim_updater);
                    if (roots.camera) g_cam_obj = roots.camera;
                }
            }
            continue;
        }
        LARGE_INTEGER scan_t0, scan_t1;
        QueryPerformanceCounter(&scan_t0);

        if (!g_ncache || !PL(g_world) || !PL(g_views_updater) || (PL(g_battle) && !PL(g_aim_updater)) || now - last_entry_scan >= 1000) {
            ENTRY_ROOTS roots;
            last_entry_scan = now;
            game_phase_set(GAME_PHASE_ENTRY_WALK);
            if (entry_roots(&roots)) {
                last_entry_success = now;
                entry_seen = 1;
                if (roots.world != g_world) {
                    world_switch(roots.world);
                    world_switched_at = now;
                    last_battle_scan = now;
                    last_camera_scan = now - 5000;
                    g_heap_scan_at = 0;
                }
                InterlockedExchange64((volatile LONG64*)&g_battle, (LONG64)roots.battle);
                InterlockedExchange64((volatile LONG64*)&g_battle_model,(LONG64)roots.battle_model);
                if (roots.views) InterlockedExchange64((volatile LONG64*)&g_views_updater, (LONG64)roots.views);
                if (roots.aim_updater) InterlockedExchange64((volatile LONG64*)&g_aim_updater, (LONG64)roots.aim_updater);
                if (roots.camera) g_cam_obj = roots.camera;
            }
        }

        /* Re-validate classes after a scene change; cheap when static fields hold. */
        if (!g_k_char || !class_named(g_k_char, "BattleCharacterModel")) {
            g_k_char = resolve_class_sf(RR_SF_BATTLECHARACTERMODEL, "BattleCharacterModel");
            if (!g_k_char && (PL(g_world) || PL(g_battle))) {
                if (!g_nregions) find_heap_regions();
                g_k_char = resolve_class("BattleCharacterModel");
            }
            full = 1;
        }
        if (!g_k_cam || !class_named(g_k_cam, "BattleCameraModel"))
            g_k_cam = resolve_class_sf(RR_SF_BATTLECAMERAMODEL, "BattleCameraModel");
        if (!g_k_world || !class_named(g_k_world, "WorldEntitiesModel"))
            g_k_world = resolve_class_sf(RR_SF_WORLDENTITIESMODEL, "WorldEntitiesModel");

        /* World objects are recycled during scene changes. Stop publishing the
         * old roster and locate the new one before reading characters again. */
        uint64_t world_class = 0;
        int world_invalid = !PL(g_world);
        if (!world_invalid && g_k_world)
            world_invalid = !rr_read(g_world, &world_class, sizeof(world_class)) ||
                            world_class != g_k_world;
        if (PL(g_world) && world_invalid && g_k_world) {
            world_switch(0);
            world_switched_at = now;
            g_heap_scan_at = 0;
            last_world_scan = now - 2000;
        }

        /* Only force a heap-region walk when both entry_roots and world are
         * missing or unresponsive — never while loading into a match. */
        {
            int roster = 0;
            if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
            roster = g_ncache;
            if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
            if (roster == 0) {
                if (!roster_empty_since) roster_empty_since = now ? now : 1;
            } else {
                roster_empty_since = 0;
            }
            const int entry_recent = entry_seen && (now - last_entry_success < 8000);
            if (!PL(g_world) && !entry_recent && roster_empty_since && now - roster_empty_since >= 6000 &&
                (!last_forced_walk || now - last_forced_walk >= 30000)) {
                last_forced_walk = now;
                full = 1;
                g_heap_scan_at = 0;
                roster_empty_since = 0;
            }
        }

        if (full) {
            last_full = now;
            game_phase_set(GAME_PHASE_REGION_WALK);
            find_heap_regions();                 /* VAD walk + RW heap regions */
        }
        instance_scan(0, 0);
        now = GetTickCount();
        if ((br_esp_players_active(wcfg) || wcfg->aa_on) && PL(g_world) && now - last_hide_scan >= 500) {
            last_hide_scan = now;
            game_phase_set(GAME_PHASE_HIDE_CACHE);
            cache_hide_objects();
        }
        if (!PL(g_world) && !g_ncache && g_k_world && now - last_world_scan >= 4000 &&
            (!entry_seen || now - last_entry_success >= 12000)) {
            last_world_scan = now;
            game_phase_set(GAME_PHASE_WORLD_FIND);
            find_heap_regions();
            uint64_t current = find_world_instance();
            if (PL(current) && current != g_world) {
                world_switch(current);
                world_switched_at = now;
                instance_scan(0, 0);
                last_battle_scan = GetTickCount();
                last_camera_scan = GetTickCount() - 5000;
            }
        }
        int scan_vehicles = br_get()->show_vehicle_markers || br_get()->vehicle_chams ||
                            br_esp_players_active(br_get()) || br_get()->aa_on || br_get()->aa_trigger;
#ifdef RR_INTERNAL
        scan_vehicles |= br_get()->wire_chams;
#endif
#ifdef RR_PORT_DIAGNOSTICS
        scan_vehicles |= br_get()->show_vehicles;
#endif
        if (scan_vehicles) {
            static DWORD last_vehicle_scan;
            if (now - last_vehicle_scan >= 250) {
                last_vehicle_scan = now;
                game_phase_set(GAME_PHASE_VEHICLES);
                cache_vehicles();
            }
        }
        if ((br_get()->show_loot || br_get()->show_loot_nodes) && now - last_loot_scan >= 2000) {
            last_loot_scan = now;
            game_phase_set(GAME_PHASE_LOOT);
            if (br_get()->show_loot) cache_loot(1);
            if (br_get()->show_loot_nodes) cache_loot(2);
        }

        if ((br_get()->show_containers || br_get()->show_doors || br_get()->show_dropped_loot || br_get()->show_dead || br_get()->show_vehicle_loot) && now - last_markers_scan >= 2000) {
            last_markers_scan = now;
            game_phase_set(GAME_PHASE_MARKERS);
            cache_world_markers();
        }

        /* Resolve the scene's slot table on the background worker, once per
         * world. Validate the world link whenever the cached object is used. */
        now = GetTickCount();
        if (PL(g_views_updater) && PL(g_battle) && !views_updater_valid(g_views_updater, g_battle)) {
            InterlockedExchange64((volatile LONG64*)&g_views_updater, 0);
            last_battle_scan = now - 30000;
        }
        if (PL(g_aim_updater) && !aim_updater_valid(g_aim_updater, g_battle))
            InterlockedExchange64((volatile LONG64*)&g_aim_updater, 0);
        const DWORD battle_scan_interval = PL(g_views_updater) ? 30000 : 4000;
        if (PL(g_world) && (now - world_switched_at >= 3000) &&
            (!PL(g_battle) || rr_u64(g_battle + RR_OFF_BATTLE_WORLD) != g_world ||
             !PL(g_views_updater) || !PL(g_aim_updater)) &&
            now - last_battle_scan >= battle_scan_interval) {
            if (!g_nregions) find_heap_regions();
            if (start_battle_scan()) {
                last_battle_scan = now;
                game_phase_set(GAME_PHASE_BATTLE_SCAN);
            }
        }

        /* The active battle model owns the actual camera; a proximity scan can
         * otherwise select a dormant camera that happens to be nearby. */
        if (PL(g_views_updater) && PL(g_battle) &&
            views_updater_valid(g_views_updater, g_battle) && rr_u64(g_battle + RR_OFF_BATTLE_WORLD) == g_world) {
            uint64_t model = rr_u64(g_views_updater + RR_OFF_VIEWS_MODEL);
            uint64_t timing = rr_u64(model + 0x38);
            if (u_is(timing, "TimeModel")) {
                InterlockedExchange64(&g_time_model, (LONG64)timing);
                InterlockedExchange64(&g_time_world, (LONG64)g_world);
            }
            uint64_t scene_camera = rr_u64(model + RR_OFF_BATTLE_CAMERA);
            if (camera_validate(scene_camera)) g_cam_obj = scene_camera;
        }
        int camera_state = camera_near_local(g_cam_obj);
        now = GetTickCount();
        /* Only scan the local world neighborhood for a camera when entry_roots
         * didn't already provide it, avoiding slow full-process memory sweeps. */
        if (g_ncache && camera_state == 0 && now - last_camera_scan >= 5000 &&
            (!entry_seen || now - last_entry_success >= 5000)) {
            last_camera_scan = now;
            game_phase_set(GAME_PHASE_CAMERA_SCAN);
            find_heap_regions();
            g_cam_obj = find_camera_scan();
            camera_state = camera_near_local(g_cam_obj);
            if (camera_state == 1) runtime_save();
        }
        char msg[96];
        snprintf(msg, sizeof(msg), "characters=%d camera=%s [%s]", g_ncache,
                 camera_state == 1 ? "model" : "local", g_dbg);
        set_status("%s", msg);
        QueryPerformanceCounter(&scan_t1);
        InterlockedIncrement64(&g_perf_scan_calls);
        InterlockedExchangeAdd64(&g_perf_scan_ticks, scan_t1.QuadPart - scan_t0.QuadPart);
    }
    return 0;
}
#endif

/* Camera scan. */

typedef struct { uint64_t lo, hi; volatile LONG found; uint64_t addr; } CAM_CTX;

static DWORD WINAPI cam_scan_thread(LPVOID param) {
    CAM_CTX* c = (CAM_CTX*)param;
    uint8_t buf[0x10000];
    unsigned chunks = 0;
    for (uint64_t a = c->lo; a < c->hi; a += sizeof(buf)) {
        if (InterlockedCompareExchange(&c->found, 0, 0)) return 0;
        if ((++chunks & 63) == 0) Sleep(1);
        size_t n = (size_t)((c->hi - a) < sizeof(buf) ? (c->hi - a) : sizeof(buf));
        if (!rr_read(a, buf, n)) continue;
        for (size_t i = 0; i + 8 <= n; i += 8) {
            uint64_t v;
            memcpy(&v, buf + i, 8);
            if (v != g_k_cam) continue;
            uint64_t p = a + i;
            if (camera_validate(p)) { c->addr = p; InterlockedExchange(&c->found, 1); return 0; }
        }
    }
    return 0;
}

static uint64_t find_camera_scan(void) {
    if (!g_k_cam) return 0;

    /* Use distance from the local player as a camera-selection heuristic to
     * reduce matches on dormant preview cameras.
     */
    float lp[3];
    int have_lp = 0;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    for (int i = 0; i < g_ncache; i++) {
        if (!g_cache[i].local) continue;
        if (rr_read(g_cache[i].tr + RR_OFF_CTM_X, lp, sizeof(lp))) have_lp = 1;
        break;
    }
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    if (!have_lp) return 0;

    uint64_t best = 0;
    float best_d = 1e30f;
    static uint8_t buf[0x10000];
    const DWORD cam_scan_start = GetTickCount();
    /* The live camera usually shares the active world's heap neighborhood.
     * Search it first; fall back to all regions when it is elsewhere. */
    for (int pass = 0; pass < 2; ++pass) {
      if (pass == 1 && PL(g_world)) break; /* stay near world neighborhood on active maps */
      uint64_t radius = 512ULL << 20;
      uint64_t near_lo = g_world > radius ? g_world - radius : 0;
      uint64_t near_hi = g_world + radius;
      for (int r = 0; r < g_nregions; r++) {
        if ((GetTickCount() - cam_scan_start) >= 800u) break;
        if (g_regions[r].size < 0x1000) continue;
        if (g_regions[r].type && g_regions[r].type != 0x20000u) continue;
        uint64_t lo = g_regions[r].base, hi = lo + g_regions[r].size;
        if (pass == 0 && PL(g_world)) {
            if (lo < near_lo) lo = near_lo;
            if (hi > near_hi) hi = near_hi;
            if (lo >= hi) continue;
        } else if (pass == 0) continue;
        for (uint64_t a = lo; a < hi; a += sizeof(buf)) {
            size_t sz = (size_t)((hi - a) < sizeof(buf) ? (hi - a) : sizeof(buf));
            if (!rr_read(a, buf, sz)) continue;
            for (size_t i = 0; i + 8 <= sz; i += 8) {
                uint64_t v;
                memcpy(&v, buf + i, 8);
                if (v != g_k_cam) continue;
                uint64_t c = a + i;
                if (!camera_validate(c)) continue;
                float cp[3];
                if (!rr_read(c + RR_OFF_CAM_POS, cp, sizeof(cp))) continue;
                float d;
                if (have_lp) {
                    float dx = cp[0] - lp[0], dy = cp[1] - lp[1], dz = cp[2] - lp[2];
                    d = sqrtf(dx * dx + dy * dy + dz * dz);
                } else {
                    d = 0.0f;              /* no local entity: first valid wins */
                }
                if (d < best_d) { best_d = d; best = c; }
            }
        }
      }
      if (best && best_d < 30.0f) break;
    }
    if (best_d >= 30.0f) best = 0;
    if (best) snprintf(g_dbg, sizeof(g_dbg), "cam=%llX d=%.1f", (unsigned long long)best, best_d);
    return best;
}

/* World/dictionary. */
/* The authoritative roster is WorldEntitiesModel._battleCharacters (+0x18).
 * Scanning for character objects also finds the pre-allocated "not spawned"
 * set, which reads as markers on people who are not in the world. */

static int dict_looks_valid(uint64_t dict) {
    if (!PL(dict)) return 0;
    uint64_t k = u_klass(dict);
    if (!PL(k)) return 0;
    char nm[64];
    if (!u_class_name(k, nm, sizeof(nm))) return 0;
    return strstr(nm, "Dictionary") != NULL;
}

static int probe_world_class(uint64_t klass) {
    static uint8_t buf[0x10000];
    const DWORD start = GetTickCount();
    for (int r = 0; r < g_nregions; r++) {
        if (r > 0 && (GetTickCount() - start) >= 1000u) break;
        if (g_regions[r].size < 0x1000) continue;
        if (g_regions[r].type && g_regions[r].type != 0x20000u) continue;
        uint64_t lo = g_regions[r].base, hi = lo + g_regions[r].size;
        for (uint64_t a = lo; a < hi; a += sizeof(buf)) {
            size_t sz = (size_t)((hi - a) < sizeof(buf) ? (hi - a) : sizeof(buf));
            if (!rr_read(a, buf, sz)) continue;
            for (size_t i = 0; i + 8 <= sz; i += 8) {
                uint64_t v;
                memcpy(&v, buf + i, 8);
                if (v != klass) continue;
                if (dict_looks_valid(rr_u64(a + i + 0x18))) return 1;
            }
        }
    }
    return 0;
}

static uint64_t resolve_world_class(void) {
    uint64_t api = resolve_class_api("WorldEntitiesModel");
    if (api) return api;
    collect_hits("WorldEntitiesModel");
    if (!g_nhits) return 0;
    collect_candidates("WorldEntitiesModel");
    for (int i = 0; i < g_ncands; i++)
        if (probe_world_class(g_cands[i])) return g_cands[i];
    return 0;
}

/* Scan one address range for a world instance. Split out so the hinted pass
 * below reuses exactly the same validation rather than keeping a second copy. */
static uint64_t world_scan_range(uint64_t lo, uint64_t hi) {
    if (!g_k_world || hi <= lo || g_nregions <= 0) return 0;
    static int world_cursor;
    uint8_t buf[0x10000];
    uint64_t best = 0;
    LONG best_n = -1;
    int best_local = 0;
    int priv_scanned = 0, kw_hits = 0, dict_hits = 0;
    const DWORD started = GetTickCount();
    const int nreg = g_nregions;
    int start_r = world_cursor;
    if (start_r < 0 || start_r >= nreg) start_r = 0;
    int r = start_r;
    for (int step = 0; step < nreg; ++step) {
        r = (start_r + step) % nreg;
        if (step > 0 && (GetTickCount() - started) >= 750u) break;
        if (g_regions[r].size < 0x1000) continue;
        if (g_regions[r].type && g_regions[r].type != 0x20000u) continue;
        ++priv_scanned;
        uint64_t rlo = g_regions[r].base, rhi = rlo + g_regions[r].size;
        if (rhi <= lo || rlo >= hi) continue;
        uint64_t a0 = (rlo > lo ? rlo : lo) & ~(uint64_t)7;
        uint64_t a1 = rhi < hi ? rhi : hi;
        for (uint64_t a = a0; a < a1; a += sizeof(buf)) {
            size_t sz = (size_t)((a1 - a) < sizeof(buf) ? (a1 - a) : sizeof(buf));
            if (!rr_read(a, buf, sz)) continue;
            for (size_t i = 0; i + 8 <= sz; i += 8) {
                uint64_t v;
                memcpy(&v, buf + i, 8);
                if (v != g_k_world) continue;
                ++kw_hits;
                uint64_t w = a + i;
                uint64_t dict = rr_u64(w + g_off_wem_battle_chars);
                if (!dict_looks_valid(dict)) continue;
                ++dict_hits;
                int n = 0, stride = 0, live = 0, has_local = 0;
                uint64_t entries = 0;
                if (!u_dict(dict, &n, &entries, &stride) || n > 4096 || stride != 0x18) continue;
                for (int k = 0; k < n; ++k) {
                    uint64_t obj = rr_u64(entries + (uint64_t)k * stride + 0x10);
                    if (!PL(obj) || rr_u64(obj) != g_k_char) continue;
                    ++live;
                    if (PL(rr_u64(obj + g_off_char_pbm))) has_local = 1;
                }
                if (has_local > best_local || (has_local == best_local && live > best_n)) {
                    best_local = has_local; best_n = live; best = w;
                }
            }
        }
    }
    world_cursor = (r + 1) % nreg;
#ifdef RR_INTERNAL
    {
        static int last_kw = -1, last_dict = -1;
        static LONG last_best_n = -999, wf_logs = 0;
        if ((kw_hits != last_kw || dict_hits != last_dict || best_n != last_best_n) &&
            InterlockedIncrement(&wf_logs) <= 12) {
            last_kw = kw_hits; last_dict = dict_hits; last_best_n = best_n;
            char line[128];
            snprintf(line, sizeof(line), "wf_sum: priv=%d kw=%d dict=%d best_n=%ld loc=%d",
                     priv_scanned, kw_hits, dict_hits, best_n, best_local);
            rr_int_trace(line);
        }
    }
#endif
    return best_local ? best : (best_n > 0 ? best : 0);
}

/* Choose a validated world candidate using its roster size.
 * Search near the previous address first because scene replacements may be
 * allocated nearby; fall back to committed regions if the local search fails.
 * This is a discovery heuristic, not proof that a candidate is active.
 */
static uint64_t find_world_instance(void) {
    if (!g_k_world) return 0;
    /* Only trust the saved address when it came from this same process: after
     * a game restart it is a stale pointer into a dead heap and the window
     * sweep would be wasted work. */
    uint64_t hint = PL(g_world) ? g_world
                                : (g_saved_pid == g_rr_pid ? g_saved_world : 0);
    if (PL(hint)) {
        const uint64_t window = 0x08000000ull;   /* 128 MB either side */
        uint64_t lo = hint > window ? hint - window : 0;
        uint64_t found = world_scan_range(lo, hint + window);
        if (found) return found;
    }
    uint64_t lo = ~(uint64_t)0, hi = 0;
    for (int r = 0; r < g_nregions; r++) {
        if (g_regions[r].size < 0x1000) continue;
        if (g_regions[r].base < lo) lo = g_regions[r].base;
        uint64_t end = g_regions[r].base + g_regions[r].size;
        if (end > hi) hi = end;
    }
    return hi > lo ? world_scan_range(lo, hi) : 0;
}

/* Fill the cache from the roster dictionary. */
/* Battle scene entities. */
/* BattleEntitiesModel is the scene-level container: it holds the entity map at
 * +0x50, a reference to the world entities model at +0x60 and the local player
 * at +0xD0. Reading that map avoids depending on which WorldEntitiesModel
 * instance happens to be current. */
static uint64_t g_k_battle = 0;

static int views_updater_valid(uint64_t updater, uint64_t battle) {
    if (!PL(updater) || !PL(battle) || rr_u64(updater + RR_OFF_VIEWS_BATTLE) != battle ||
        !class_named(rr_u64(updater), "BattleEntitiesUpdater")) return 0;
    uint64_t model=rr_u64(updater+RR_OFF_VIEWS_MODEL);
    if (!PL(model) || !class_named(rr_u64(model), "BattleModel") || rr_u64(model+RR_OFF_BATTLE_ENTITIES)!=battle) return 0;
    return 1;
}

/* Live BattleCharacterEntityView objects, read from the same dictionary the
 * roster walk uses. In-game chams needs the managed view pointers, and Unity's
 * scene queries (Object.FindObjectsByType) are main-thread only: calling them
 * from an injected worker faults inside the scene graph. This is memory reads
 * against the game's own container, so it is safe from any thread. */
int rr_character_views(uint64_t* out, int capacity) {
    if (!out || capacity <= 0) return 0;
    uint64_t updater = g_views_updater, battle = g_battle;
    if (!views_updater_valid(updater, battle) || rr_u64(battle + RR_OFF_BATTLE_WORLD) != g_world)
        return 0;
    uint64_t dict = rr_u64(updater + RR_OFF_VIEWS_CHARACTERS), entries = 0;
    int n = 0, stride = 0;
    if (!u_dict(dict, &n, &entries, &stride) || n > 4096 || stride != 0x18) return 0;
    int count = 0;
    for (int i = 0; i < n && count < capacity; ++i) {
        uint8_t e[0x18]; uint64_t view;
        if (!rr_read(entries + (uint64_t)i * 0x18, e, sizeof(e))) continue;
        memcpy(&view, e + 0x10, 8);
        if (!PL(view) || !class_named(rr_u64(view), "BattleCharacterEntityView")) continue;
        int seen = 0;
        for (int k = 0; k < count; ++k) if (out[k] == view) { seen = 1; break; }
        if (!seen) out[count++] = view;
    }
    return count;
}

typedef struct { uint64_t needle, world, result; int updater; volatile LONG found; DWORD started_at; DWORD budget_ms; } SCENE_SEARCH;
typedef struct { SCENE_SEARCH* shared; uint64_t lo, hi; } SCENE_RANGE;
static DWORD WINAPI scene_search_thread(LPVOID arg) {
    SCENE_RANGE* range=(SCENE_RANGE*)arg; SCENE_SEARCH* q=range->shared;
    uint8_t buf[0x10000];
    for (uint64_t a=range->lo; a<range->hi; a+=sizeof(buf)) {
        if (InterlockedCompareExchange(&q->found,0,0) || q->world!=g_world ||
            (GetTickCount() - q->started_at) >= q->budget_ms) break;
        size_t n=(size_t)((range->hi-a)<sizeof(buf)?range->hi-a:sizeof(buf));
        if (!rr_read(a,buf,n)) continue;
        for (size_t i=0;i+8<=n;i+=8) {
            uint64_t value; memcpy(&value,buf+i,8);
            uint64_t off=q->updater==2?RR_OFF_AIM_BATTLE:
                (q->updater==3?RR_OFF_VIEWS_MODEL:(q->updater?RR_OFF_VIEWS_BATTLE:RR_OFF_BATTLE_WORLD));
            if (value!=q->needle || a+i<off) continue;
            uint64_t obj=a+i-off;
            int valid=q->updater==2 ? (class_named(rr_u64(obj),"BattleAimTargetUpdater") &&
                                      class_named(rr_u64(rr_u64(obj+RR_OFF_AIM_BRAIN)),"CinemachineBrain"))
                : q->updater ? (views_updater_valid(obj,g_battle) && PL(rr_u64(obj+RR_OFF_VIEWS_CHARACTERS)))
                : (class_named(rr_u64(obj),"BattleEntitiesModel") && PL(rr_u64(obj+RR_OFF_BATTLE_SLOTS)));
            if (valid && q->world==g_world && InterlockedCompareExchange(&q->found,1,0)==0) { q->result=obj; return 0; }
        }
    }
    return 0;
}
static uint64_t scene_search(const BATTLE_SCAN* scan, uint64_t needle, int updater) {
    if (!PL(needle)) return 0;
    const DWORD started = GetTickCount();
    const DWORD budget_ms = 2500u;
    for (int pass=0;pass<2;++pass) for (int r=0;r<scan->nregions;++r) {
        if ((GetTickCount() - started) >= budget_ms) return 0;
        if (scan->regions[r].size < 0x1000) continue;
        if (scan->regions[r].type && scan->regions[r].type != 0x20000u) continue;
        uint64_t lo=scan->regions[r].base, hi=lo+scan->regions[r].size;
        uint64_t nearlo=needle>0x40000000ULL?needle-0x40000000ULL:0, nearhi=needle+0x40000000ULL;
        if (pass==0) { if (lo<nearlo) lo=nearlo; if (hi>nearhi) hi=nearhi; }
        else if (lo>=nearlo && hi<=nearhi) continue;
        if (hi<=lo || hi-lo<8) continue;
        SCENE_SEARCH q={0}; q.needle=needle; q.world=scan->world; q.updater=updater; q.started_at=started; q.budget_ms=budget_ms;
        if (hi-lo < 0x100000) {
            SCENE_RANGE one={&q,lo,hi}; scene_search_thread(&one);
            if (q.result) return q.result;
            if (scan->world!=g_world) return 0;
            continue;
        }
        SCENE_RANGE ranges[SCAN_THREADS]; HANDLE threads[SCAN_THREADS]={0};
        uint64_t words=(hi-lo)/8;
        for (int i=0;i<SCAN_THREADS;++i) {
            ranges[i].shared=&q; ranges[i].lo=lo+(words*(uint64_t)i/SCAN_THREADS)*8;
            ranges[i].hi=lo+(words*(uint64_t)(i+1)/SCAN_THREADS)*8;
            threads[i]=rr_thread_start(scene_search_thread,&ranges[i]);
            if (!threads[i]) scene_search_thread(&ranges[i]);
        }
        for (int i=0;i<SCAN_THREADS;++i) if (threads[i]) { WaitForSingleObject(threads[i],INFINITE); CloseHandle(threads[i]); }
        if (q.result) return q.result;
        if (scan->world!=g_world) return 0;
    }
    return 0;
}
static uint64_t find_battle_for_world(const BATTLE_SCAN* scan) { return scene_search(scan,scan->world,0); }
static uint64_t find_views_updater(const BATTLE_SCAN* scan, uint64_t battle) {
    const uint64_t model = g_battle_model;
    if (u_is(model, "BattleModel") && rr_u64(model + RR_OFF_BATTLE_ENTITIES) == battle) {
        const uint64_t views = scene_search(scan, model, 3);
        if (views) return views;
    }
    return scene_search(scan, battle, 1);
}

static DWORD WINAPI battle_scan_worker(LPVOID p) {
    BATTLE_SCAN* scan = (BATTLE_SCAN*)p;
    uint64_t battle = scan->battle;
    if (!PL(battle) || rr_u64(battle + RR_OFF_BATTLE_WORLD) != scan->world)
        battle = find_battle_for_world(scan);
    if (battle && scan->world == g_world) {
        InterlockedExchange64((volatile LONG64*)&g_battle, (LONG64)battle);
        uint64_t updater = g_views_updater;
        if (!views_updater_valid(updater, battle)) updater = find_views_updater(scan, battle);
        if (updater && scan->world == g_world && battle == g_battle) {
            const uint64_t model = rr_u64(updater + RR_OFF_VIEWS_MODEL);
            if (u_is(model, "BattleModel") && rr_u64(model + RR_OFF_BATTLE_ENTITIES) == battle)
                InterlockedExchange64((volatile LONG64*)&g_battle_model, (LONG64)model);
        }
        if (updater && updater != g_views_updater && scan->world == g_world && battle == g_battle) {
            InterlockedExchange64((volatile LONG64*)&g_views_updater, (LONG64)updater);
#ifdef RR_INTERNAL
            if (g_scan_timer) rr_timer_set(g_scan_timer, 1, 0);
#else
            if (g_views_ready_event) SetEvent(g_views_ready_event);
#endif
        }
        uint64_t aim = updater && !PL(g_aim_updater) ? scene_search(scan, battle, 2) : 0;
        if (aim && scan->world == g_world && battle == g_battle)
            InterlockedExchange64((volatile LONG64*)&g_aim_updater, (LONG64)aim);
    }
    free(scan);
    InterlockedExchange(&g_battle_scan_busy, 0);
    return 0;
}

/* Match entity IDs from slot dictionaries (ClientCharacterSlotsModel on BattleEntitiesModel
 * and BattleCharacterSlotsModel on BattleModel) before populating names/clans. */
static void apply_slot_dict(uint64_t dict, int entity_key_is_id, ENT_CACHE* stage, int count) {
    int n = 0, stride = 0;
    uint64_t entries = 0;
    if (!u_dict(dict, &n, &entries, &stride) || stride != 0x18) return;
    if (n > 4096) n = 4096;

    for (int i = 0; i < n; ++i) {
        uint8_t e[0x18];
        if (!rr_read(entries + (uint64_t)i * 0x18, e, sizeof(e))) continue;
        int32_t hash_code = -1;
        memcpy(&hash_code, e, 4);
        if (hash_code < 0) continue;

        uint64_t slot = 0;
        memcpy(&slot, e + 0x10, 8);
        if (!PL(slot)) continue;

        uint64_t data = rr_u64(slot + RR_OFF_SLOT_DATA);
        uint64_t idref = PL(data) ? rr_u64(data + RR_OFF_SLOT_ENTITY_ID) : 0;
        int32_t id = -1;
        if (PL(idref)) rr_read(idref + RR_OFF_PRIM_VALUE, &id, sizeof(id));
        if (id <= 0 && entity_key_is_id) memcpy(&id, e + 0x08, 4);
        if (id <= 0) continue;

        int j;
        for (j = 0; j < count && stage[j].id != id; ++j) {}
        if (j == count) continue;

        if (!stage[j].name[0]) {
            uint64_t nick = rr_u64(slot + RR_OFF_SLOT_NICKNAME);
            if (PL(nick)) {
                u_string(nick, stage[j].name, sizeof(stage[j].name));
                if (!stage[j].name[0]) {
                    uint64_t ns = rr_u64(nick + RR_OFF_PRIM_VALUE);
                    if (PL(ns)) u_string(ns, stage[j].name, sizeof(stage[j].name));
                }
            }
        }
        if (!stage[j].clan_tag[0] && PL(data)) {
            uint64_t clan_ref = rr_u64(data + 0x30); /* BattleCharacterSlotData.ClanTag */
            uint64_t clan_str = PL(clan_ref) ? rr_u64(clan_ref + RR_OFF_REF_VALUE) : 0;
            if (PL(clan_str)) u_string(clan_str, stage[j].clan_tag, sizeof(stage[j].clan_tag));
        }
    }
}

static void cache_roster_identity(ENT_CACHE* stage, int count) {
    if (!stage || count <= 0) return;
    uint64_t battle = g_battle;
    if (PL(battle) && rr_u64(battle + RR_OFF_BATTLE_WORLD) == g_world) {
        uint64_t slots = rr_u64(battle + RR_OFF_BATTLE_SLOTS);
        if (PL(slots)) {
            /* ClientCharacterSlotsModel: +0x18 _slotByEntityId, +0x10 _slotByPublicId */
            apply_slot_dict(rr_u64(slots + 0x18), 1, stage, count);
            apply_slot_dict(rr_u64(slots + RR_OFF_SLOTS_DICTIONARY), 0, stage, count);
        }
    }
    uint64_t bmodel = g_battle_model;
    if (PL(bmodel) && rr_u64(bmodel + RR_OFF_BATTLE_ENTITIES) == battle) {
        uint64_t pslots = rr_u64(bmodel + RR_OFF_BATTLE_PLAYER_SLOTS);
        if (PL(pslots)) {
            /* BattleCharacterSlotsModel: +0x10 _slots, +0x18 ReadOnly.Dictionary (+0x10) */
            apply_slot_dict(rr_u64(pslots + RR_OFF_SLOTS_DICTIONARY), 0, stage, count);
            uint64_t ro = rr_u64(pslots + 0x18);
            if (PL(ro)) apply_slot_dict(rr_u64(ro + 0x10), 0, stage, count);
        }
    }
}

/* Seated labels and bounds both need the rendered pose while the car moves. */
static int needs_mesh_pose(const BR_Config* cfg, int seated) {
    if (br_esp_rigs_active(cfg) || cfg->show_tracers) return 1;
#ifdef RR_INTERNAL
    if (seated && br_esp_players_active(cfg)) return 1;
#else
    (void)seated;
#endif
    return 0;
}

/* Rig discovery counters. One shot per session, written next to the internal
 * log by probe_rig_log() once a roster exists, so a build that maps nothing
 * leaves evidence instead of a silent empty box. */
static int g_rig_seen, g_rig_class, g_rig_anchors, g_rig_root, g_rig_mapped;
static int g_cham_ok, g_cham_fail, g_rig_logged, g_rig_skel, g_rig_tr;

static void probe_rig_log(int count) {
    static int passes;
    if (!rr_diag_log_enabled()) return;
    if (g_rig_logged || count <= 0) return;
    /* Give the dictionary a few passes to settle before judging it; a mapped
     * rig on any pass is the success case and logs immediately. */
    ++passes;
    if (!g_rig_mapped && passes < 8) return;
    g_rig_logged = 1;
    char path[MAX_PATH] = {0};
    DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", path, (DWORD)sizeof(path));
    if (n > 0 && n + 32 < sizeof(path)) strcat_s(path, sizeof(path), "\\D3DCache\\rig-probe.log");
    FILE* f = path[0] ? fopen(path, "w") : NULL;
    if (!f) return;
    fprintf(f, "roster=%d views=%d class_ok=%d anchors_ok=%d root_ok=%d tr_ok=%d mapped=%d cham_ok=%d cham_fail=%d "
               "skel=%d updater=%016llX battle=%016llX world=%016llX\n",
            count, g_rig_seen, g_rig_class, g_rig_anchors, g_rig_root, g_rig_tr, g_rig_mapped,
            g_cham_ok, g_cham_fail, g_rig_skel, (unsigned long long)g_views_updater,
            (unsigned long long)g_battle, (unsigned long long)g_world);
    fclose(f);
}

/* CharacterMovementView (+0x20 on the entity view) owns the character's root
 * Transform (+0x20). A native Transform carries its hierarchy (+0x28) and slot
 * (+0x30), so the whole rig can be located from that one transform; the five
 * head/torso anchors are only a faster seed for the same hierarchy. When those
 * components are missing or re-laid-out, this keeps the rig resolvable. */
static int mesh_from_native_transform(ENT_CACHE* e, uint64_t component) {
    uint64_t native = PL(component) ? rr_u64(component + 0x10) : 0;
    if (!PL(native)) return 0;
    uint8_t fields[12];
    if (!rr_read(native + 0x28, fields, sizeof(fields))) return 0;
    uint64_t h = 0; int idx = -1;
    memcpy(&h, fields, 8); memcpy(&idx, fields + 8, 4);
    if (!PL(h) || idx < 0) return 0;
    int capacity = rr_i32(h + 0x10);
    uint64_t pointers = h ? rr_u64(h + 0x30) : 0;
    if (capacity < 1 || capacity > 2048 || idx >= capacity || !PL(pointers) ||
        rr_u64(pointers + (uint64_t)idx * 8) != native) return 0;
    e->mesh_h = h;
    e->mesh_idx[0] = idx; e->mesh_native[0] = native;
    for (int k = 1; k < 5; ++k) { e->mesh_idx[k] = -1; e->mesh_native[k] = 0; }
    e->mesh_root = 1;
    e->mesh_view_at = GetTickCount();
    return 1;
}

static int mesh_from_root_transform(ENT_CACHE* e, uint64_t view) {
    uint64_t movement = rr_u64(view + 0x20);
    return PL(movement) ? mesh_from_native_transform(e, rr_u64(movement + 0x20)) : 0;
}

/* Link each roster ID to its character view and the four animated transforms
 * explicitly exposed by the head and torso view components. */
static void cache_mesh_views(ENT_CACHE* stage, int count) {
    static ENT_CACHE previous[RR_MAX_PLAYERS];
    if (count > RR_MAX_PLAYERS) count = RR_MAX_PLAYERS;
    int previous_count=0;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    previous_count=g_ncache;
    if (previous_count>RR_MAX_PLAYERS) previous_count=RR_MAX_PLAYERS;
    if (previous_count>0) memcpy(previous,g_cache,(size_t)previous_count*sizeof(previous[0]));
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    uint64_t updater = g_views_updater, battle = g_battle;
    if (!views_updater_valid(updater, battle) || rr_u64(battle + RR_OFF_BATTLE_WORLD) != g_world) goto tr_fallback;
    uint64_t dict = rr_u64(updater + RR_OFF_VIEWS_CHARACTERS), entries = 0;
    int n = 0, stride = 0;
    if (!u_dict(dict, &n, &entries, &stride) || n > 4096 || stride != 0x18) goto tr_fallback;
    for (int i = 0; i < n; ++i) {
        uint8_t e[0x18]; int32_t key; uint64_t view;
        if (!rr_read(entries + (uint64_t)i * 0x18, e, sizeof(e))) continue;
        memcpy(&key, e + 8, 4); memcpy(&view, e + 0x10, 8);
        if (!PL(view)) continue;
        ++g_rig_seen;
        int j; for (j = 0; j < count && stage[j].id != key; ++j) {}
        if (j == count || !class_named(rr_u64(view), "BattleCharacterEntityView")) continue;
        ++g_rig_class;
        uint64_t anim = rr_u64(view + 0x28);
        uint64_t head = PL(anim) ? rr_u64(anim + 0x28) : 0;
        uint64_t torso = PL(anim) ? rr_u64(anim + 0x30) : 0;
        int ok = 0;
        uint64_t hierarchy = 0, natives[5]; int indices[5];
        if (PL(head) && PL(torso)) {
            uint64_t transforms[5] = { rr_u64(head + 0x28), rr_u64(head + 0x20),
                                       rr_u64(torso + 0x30), rr_u64(torso + 0x28), rr_u64(torso + 0x20) };
            ok = 1;
            for (int k = 0; k < 5; ++k) {
                uint64_t native = PL(transforms[k]) ? rr_u64(transforms[k] + 0x10) : 0;
                uint64_t h = PL(native) ? rr_u64(native + 0x28) : 0;
                int idx = PL(native) ? rr_i32(native + 0x30) : -1;
                int capacity=PL(h)?rr_i32(h+0x10):0;
                uint64_t pointers=PL(h)?rr_u64(h+0x30):0;
                if (!PL(h) || (k && h != hierarchy) || capacity<1 || capacity>2048 || idx<0 || idx>=capacity ||
                    !PL(pointers) || rr_u64(pointers+(uint64_t)idx*8)!=native) { ok = 0; break; }
                hierarchy = h; indices[k] = idx; natives[k]=native;
            }
        }
        if (ok) {
            ++g_rig_anchors;
            stage[j].mesh_h = hierarchy; memcpy(stage[j].mesh_idx, indices, sizeof(indices));
            memcpy(stage[j].mesh_native,natives,sizeof(natives));
            stage[j].mesh_view_at = GetTickCount();
        } else if (mesh_from_root_transform(&stage[j], view)) {
            /* The movement transform always exists; the head/torso views are
             * optional components whose layout can change between builds. */
            ++g_rig_root;
            ok = 1;
        }
        if (ok) {
            ++g_rig_mapped;
            const BR_Config* config = br_get();
            if (needs_mesh_pose(config, stage[j].inveh) &&
                (!stage[j].local || config->show_self || br_local_esp_enabled(config) || config->show_tracers)) {
                const ENT_CACHE* old=NULL;
                for (int q=0;q<previous_count;++q)
                    if (previous[q].obj==stage[j].obj && previous[q].mesh_h==stage[j].mesh_h && previous[q].cham_ready) { old=&previous[q]; break; }
                cache_cham_rig(&stage[j],old);
            }
        }
    }
tr_fallback:
    /* Last resort before retention: the character's own Transform component
     * (the one the roster reads position from) is present for every spawned
     * character, so the rig can still resolve when the views dictionary is
     * unavailable for this build or an entry is missing from it. */
    for (int j=0; j<count; ++j) {
        if (stage[j].mesh_h || stage[j].hidden_in_object || !PL(stage[j].tr)) continue;
        if (!mesh_from_native_transform(&stage[j], stage[j].tr)) continue;
        ++g_rig_tr; ++g_rig_mapped;
        const BR_Config* config = br_get();
        if (needs_mesh_pose(config, stage[j].inveh) && (!stage[j].local || config->show_self || br_local_esp_enabled(config) || config->show_tracers)) {
            const ENT_CACHE* old=NULL;
            for (int q=0;q<previous_count;++q)
                if (previous[q].obj==stage[j].obj && previous[q].mesh_h==stage[j].mesh_h && previous[q].cham_ready) { old=&previous[q]; break; }
            cache_cham_rig(&stage[j], old);
        }
    }
retain:
    /* A partial dictionary/rig refresh should not make a rendered character
     * jump back to its 20 Hz network position. Retain only a recent mapping
     * for the same object and verify all native slots before reusing it. */
    for (int j=0; j<count; ++j) {
        if (stage[j].mesh_h && stage[j].cham_ready) continue;
        for (int q=0; q<previous_count; ++q) {
            const ENT_CACHE* old=&previous[q];
            if (old->obj!=stage[j].obj || old->id!=stage[j].id ||
                !old->mesh_view_at || GetTickCount()-old->mesh_view_at>1500 || !PL(old->mesh_h)) continue;
            if (stage[j].mesh_h && (stage[j].mesh_h!=old->mesh_h ||
                stage[j].mesh_native[0]!=old->mesh_native[0])) break;
            int capacity=rr_i32(old->mesh_h+0x10);
            uint64_t slots=rr_u64(old->mesh_h+0x30);
            if (capacity<1 || capacity>2048 || !PL(slots)) break;
            int valid=1, checked=0;
            for (int k=0; k<5; ++k) {
                int idx=old->mesh_idx[k];
                if (idx<0) continue;          /* rig discovered from the root transform */
                if (idx>=capacity || !PL(old->mesh_native[k]) ||
                    rr_u64(slots+(uint64_t)idx*8)!=old->mesh_native[k]) { valid=0; break; }
                ++checked;
            }
            if (checked && !PL(old->mesh_native[0])) valid=0;
            if (!valid) break;
            if (!stage[j].mesh_h) {
                stage[j].mesh_h=old->mesh_h;
                memcpy(stage[j].mesh_idx,old->mesh_idx,sizeof(old->mesh_idx));
                memcpy(stage[j].mesh_native,old->mesh_native,sizeof(old->mesh_native));
                stage[j].mesh_root=old->mesh_root;
                stage[j].mesh_view_at=old->mesh_view_at;
            }
            if (old->cham_ready) {
                /* The five torso anchors cannot validate the other 89 joints.
                 * Recheck the complete palette before retaining a full rig. */
                ENT_CACHE validated=*old;
                validated.cham_ready=0;
                cache_cham_rig(&validated,old);
                if (validated.cham_ready) {
                    memcpy(stage[j].cham_idx,validated.cham_idx,sizeof(validated.cham_idx));
                    memcpy(stage[j].cham_native,validated.cham_native,sizeof(validated.cham_native));
                    stage[j].mesh_first=validated.mesh_first; stage[j].mesh_span=validated.mesh_span;
                    stage[j].cham_ready=1;
                }
            }
            break;
        }
    }
    g_rig_skel=0;
    for (int j=0; j<count; ++j) if (PL(stage[j].skel)) ++g_rig_skel;
    probe_rig_log(count);
}

static int probe_battle_class(uint64_t klass) {
    static uint8_t buf[0x10000];
    const DWORD start = GetTickCount();
    for (int r = 0; r < g_nregions; r++) {
        if (r > 0 && (GetTickCount() - start) >= 1000u) break;
        if (g_regions[r].size < 0x1000) continue;
        if (g_regions[r].type && g_regions[r].type != 0x20000u) continue;
        uint64_t lo = g_regions[r].base, hi = lo + g_regions[r].size;
        for (uint64_t a = lo; a < hi; a += sizeof(buf)) {
            size_t sz = (size_t)((hi - a) < sizeof(buf) ? (hi - a) : sizeof(buf));
            if (!rr_read(a, buf, sz)) continue;
            for (size_t i = 0; i + 8 <= sz; i += 8) {
                uint64_t v;
                memcpy(&v, buf + i, 8);
                if (v != klass) continue;
                uint64_t obj = a + i;
                if (dict_looks_valid(rr_u64(obj + RR_OFF_BATTLE_MODELS))) return 1;
                uint64_t w = rr_u64(obj + RR_OFF_BATTLE_WORLD);
                if (PL(w) && dict_looks_valid(rr_u64(w + RR_OFF_WEM_BATTLE_CHARS))) return 1;
            }
        }
    }
    return 0;
}

static uint64_t resolve_battle_class(void) {
    collect_hits("BattleEntitiesModel");
    if (!g_nhits) return 0;
    collect_candidates("BattleEntitiesModel");
    for (int i = 0; i < g_ncands; i++)
        if (probe_battle_class(g_cands[i])) return g_cands[i];
    return 0;
}

static uint64_t find_battle_instance(void) {
    if (!g_k_battle) return 0;
    uint64_t best = 0;
    LONG best_n = -1;
    static uint8_t buf[0x10000];
    for (int r = 0; r < g_nregions; r++) {
        uint64_t lo = g_regions[r].base, hi = lo + g_regions[r].size;
        if (g_regions[r].size < 0x1000) continue;
        for (uint64_t a = lo; a < hi; a += sizeof(buf)) {
            size_t sz = (size_t)((hi - a) < sizeof(buf) ? (hi - a) : sizeof(buf));
            if (!rr_read(a, buf, sz)) continue;
            for (size_t i = 0; i + 8 <= sz; i += 8) {
                uint64_t v;
                memcpy(&v, buf + i, 8);
                if (v != g_k_battle) continue;
                uint64_t b = a + i;
                uint64_t dict = rr_u64(b + RR_OFF_BATTLE_MODELS);
                if (!dict_looks_valid(dict)) continue;
                LONG n = rr_i32(dict + 0x20);
                if (n > best_n) { best_n = n; best = b; }
            }
        }
    }
    return best;
}

/* Append valid BattleCharacterModel objects from a Dictionary<int, ...> without duplicates. */
static int append_char_dict_to_stage(uint64_t dict, ENT_CACHE* stage, int count, int check_char_class) {
    int n = 0, stride = 0;
    uint64_t entries = 0;
    if (!u_dict(dict, &n, &entries, &stride)) return -1;
    if (n <= 0 || n > 4096 || stride < 0x18) return -1;

    static uint8_t buf[0x18000];
    size_t bytes = (size_t)n * (size_t)stride;
    if (bytes > sizeof(buf)) bytes = sizeof(buf);
    int per = (int)(bytes / (size_t)stride);
    if (per <= 0) return -1;
    if (!rr_read(entries, buf, bytes)) return -2;

    const unsigned gen = world_gen();
    const int initial = count;
    for (int i = 0; i < per && count < RR_MAX_PLAYERS; i++) {
        const uint8_t* row = buf + (size_t)i * (size_t)stride;
        int32_t hash_code = 0;
        memcpy(&hash_code, row, 4);
        if (hash_code < 0) continue;
        uint64_t obj = 0;
        memcpy(&obj, row + 0x10, 8);
        if (!PL(obj)) continue;
        if (check_char_class && rr_u64(obj) != g_k_char) continue;
        int dup = 0;
        for (int k = 0; k < count; ++k) {
            if (stage[k].obj == obj) { dup = 1; break; }
        }
        if (dup) continue;
        ENT_CACHE tmp;
        fill_entry_ex(&tmp, obj, gen, 0);
        if (!tmp.obj) continue;
        stage[count++] = tmp;
    }
    return count - initial;
}

/* Fill from BattleEntitiesModel._models (+0x50). */
static int cache_from_battle(void) {
    const uint64_t battle = g_battle;
    if (!PL(battle) || !PL(g_world) || rr_u64(battle + RR_OFF_BATTLE_WORLD) != g_world) {
        InterlockedExchange(&g_diag_bf, 1);
        return 0;
    }
    uint64_t dict = rr_u64(battle + RR_OFF_BATTLE_MODELS);
    const int count = append_char_dict_to_stage(dict, g_stage, 0, 1);
    if (count == -1) { InterlockedExchange(&g_diag_bf, 2); return 0; }
    if (count == -2) { InterlockedExchange(&g_diag_bf, 3); return 0; }
    InterlockedExchange(&g_diag_bf, count ? 7 : 4);
    if (count <= 0) return 0;

    cache_roster_identity(g_stage, count);
    cache_mesh_views(g_stage, count);
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    memcpy(g_cache, g_stage, sizeof(ENT_CACHE) * (size_t)count);
    g_ncache = count;
    update_local_cache_locked();
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    g_anchor = g_cache[0].obj;
    return count;
}

static int cache_from_world(void) {
    if (!PL(g_world) || !g_k_world) { InterlockedExchange(&g_diag_wf, 1); return -1; }
    uint64_t klass = 0, dict = 0;
    if (!rr_read(g_world, &klass, sizeof(klass))) return -2;
    if (klass != g_k_world) { InterlockedExchange(&g_diag_wf, 1); return -1; }
    if (!rr_read(g_world + g_off_wem_battle_chars, &dict, sizeof(dict))) return -2;
    /* The game can tear down a world without recycling its class word. A
     * successfully read null roster is not a transient read failure. */
    if (!PL(dict)) { InterlockedExchange(&g_diag_wf, 2); return -1; }
    uint64_t dict_class = 0;
    if (!rr_read(dict, &dict_class, sizeof(dict_class))) return -2;
    if (!PL(dict_class)) { InterlockedExchange(&g_diag_wf, 3); return -1; }
    char dict_name[64];
    if (!u_class_name(dict_class, dict_name, sizeof(dict_name))) return -2;
    if (!strstr(dict_name, "Dictionary")) { InterlockedExchange(&g_diag_wf, 3); return -1; }
    int used = 0;
    if (!rr_read(dict + U_DICT_COUNT, &used, sizeof(used)) || used < 0 || used > 4096) return -2;

    int count = 0;
    if (used > 0) {
        const int added = append_char_dict_to_stage(dict, g_stage, 0, 0);
        if (added == -1) { InterlockedExchange(&g_diag_wf, 5); return -2; }
        if (added == -2) { InterlockedExchange(&g_diag_wf, 6); return -2; }
        count = added;
    }

    /* Merge any active BattleEntitiesModel._models entries absent from _battleCharacters. */
    const uint64_t battle = g_battle;
    if (PL(battle) && rr_u64(battle + RR_OFF_BATTLE_WORLD) == g_world) {
        const uint64_t bdict = rr_u64(battle + RR_OFF_BATTLE_MODELS);
        if (PL(bdict)) {
            const int extra = append_char_dict_to_stage(bdict, g_stage, count, 1);
            if (extra > 0) count += extra;
        }
    }

    if (used == 0 && count == 0) {
        InterlockedExchange(&g_diag_wf, 4);
        return 0;
    }
    InterlockedExchange(&g_diag_wf, count ? 7 : 6);
    if (count == 0) return 0;

    cache_roster_identity(g_stage, count);
    cache_mesh_views(g_stage, count);
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    memcpy(g_cache, g_stage, sizeof(ENT_CACHE) * (size_t)count);
    g_ncache = count;
    update_local_cache_locked();
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    if (count) g_anchor = g_cache[0].obj;
    return count;
}

/* Read world collections independently. Each position is validated against its
 * managed type so a stale world cannot turn arbitrary memory into a marker. */
static int read_world_marker_pos(uint64_t obj, unsigned pos_off, int is_loot_model, RR_V3* out) {
    uint64_t pos = rr_u64(obj + pos_off);
    unsigned position_offset = 0;
    if (u_is(pos, "PositionModel")) position_offset = RR_OFF_POS_X;
    else if (u_is(pos, "InteractPositionModel") || u_is(pos, "LerpPositionModel")) position_offset = RR_OFF_INTERACT_POS_X;

    RR_V3 p_val = {0, 0, 0};
    int have_pos = 0;
    if (position_offset && rr_read(pos + position_offset, &p_val, sizeof p_val) &&
        isfinite(p_val.x) && isfinite(p_val.y) && isfinite(p_val.z) &&
        fabsf(p_val.x) <= 500000.0f && fabsf(p_val.y) <= 500000.0f && fabsf(p_val.z) <= 500000.0f) {
        have_pos = 1;
        if (!is_loot_model || fabsf(p_val.x) + fabsf(p_val.y) + fabsf(p_val.z) > 0.05f) {
            *out = p_val;
            return 1;
        }
    }

    if (is_loot_model) {
        uint64_t tr = rr_u64(obj + 0x20u); /* LootModel.<Transform> */
        if (PL(tr)) {
            if (u_is(tr, "CharacterTransformModel")) {
                RR_V3 t_val = {0, 0, 0};
                if (rr_read(tr + 0x10u, &t_val, sizeof t_val) &&
                    isfinite(t_val.x) && isfinite(t_val.y) && isfinite(t_val.z) &&
                    fabsf(t_val.x) <= 500000.0f && fabsf(t_val.y) <= 500000.0f && fabsf(t_val.z) <= 500000.0f) {
                    *out = t_val;
                    return 1;
                }
            } else if (u_is(tr, "TransformModel")) {
                uint64_t px = rr_u64(tr + 0x10u), py = rr_u64(tr + 0x18u), pz = rr_u64(tr + 0x20u);
                float vx = 0.0f, vy = 0.0f, vz = 0.0f;
                if (PL(px) && PL(py) && PL(pz) &&
                    rr_read(px + RR_OFF_PRIM_VALUE, &vx, sizeof vx) &&
                    rr_read(py + RR_OFF_PRIM_VALUE, &vy, sizeof vy) &&
                    rr_read(pz + RR_OFF_PRIM_VALUE, &vz, sizeof vz) &&
                    isfinite(vx) && isfinite(vy) && isfinite(vz) &&
                    fabsf(vx) <= 500000.0f && fabsf(vy) <= 500000.0f && fabsf(vz) <= 500000.0f) {
                    out->x = vx; out->y = vy; out->z = vz;
                    return 1;
                }
            }
        }
    }
    if (have_pos) { *out = p_val; return 1; }
    return 0;
}

static void cache_world_markers(void) {
    static const struct { unsigned dict_off, pos_off; int kind; const char *klass, *name; } sources[] = {
        {RR_OFF_WEM_CONTAINERS, RR_OFF_CONTAINER_POS, 3, "ContainerModel", "Container"},
        {RR_OFF_WEM_DOORS, RR_OFF_DOOR_POS, 4, "DoorModel", "Door"},
        {RR_OFF_WEM_DROPPED_LOOT, RR_OFF_DROPPED_LOOT_POS, 5, "LootModel", "Body Bag"},
        {RR_OFF_WEM_VEHICLE_LOOT, RR_OFF_VEHICLE_LOOT_POS, 6, "VehicleLootModel", "Vehicle loot"}
    };
    LOOT_CACHE staged[RR_MAX_WORLD_MARKERS];
    float distance2[RR_MAX_WORLD_MARKERS]; RR_V3 origin = {0, 0, 0};
    int total = 0; uint64_t world = g_world;
    if (!PL(world) || rr_u64(world) != g_k_world) return;
    uint64_t camera = g_cam_obj;
    int have_origin = camera_validate(camera) && rr_read(camera + RR_OFF_CAM_POS, &origin, sizeof origin) &&
        isfinite(origin.x) && isfinite(origin.y) && isfinite(origin.z);
    BR_Config* cfg = br_get();
    const int src_enabled[4] = {
        cfg->show_containers,
        cfg->show_doors,
        cfg->show_dropped_loot || cfg->show_dead,
        cfg->show_vehicle_loot
    };
    int enabled_count = 0;
    for (int s = 0; s < 4; ++s)
        if (src_enabled[s]) ++enabled_count;
    if (enabled_count <= 0) return;
    const int cat_cap = RR_MAX_WORLD_MARKERS / enabled_count;

    typedef struct { int32_t id; uint64_t obj; } LOOT_INV_REF;
    LOOT_INV_REF loot_invs[256];
    int n_loot_invs = 0;
    if (src_enabled[2]) {
        uint64_t inv_dict = rr_u64(world + 0x160u), inv_entries = 0;
        int inv_n = 0, inv_stride = 0;
        if (u_dict(inv_dict, &inv_n, &inv_entries, &inv_stride) && inv_n > 0 && inv_n <= 4096 && inv_stride == 0x18) {
            for (int i = 0; i < inv_n && n_loot_invs < 256; ++i) {
                uint8_t row[0x18]; int32_t iid = 0; uint64_t iobj = 0;
                if (!rr_read(inv_entries + (uint64_t)i * 0x18, row, sizeof row)) break;
                memcpy(&iid, row + 8, 4); memcpy(&iobj, row + 0x10, 8);
                if (PL(iobj)) {
                    loot_invs[n_loot_invs].id = iid;
                    loot_invs[n_loot_invs].obj = iobj;
                    ++n_loot_invs;
                }
            }
        }
    }

    for (int s = 0; s < 4; ++s) {
        if (!src_enabled[s]) continue;
        uint64_t dict = rr_u64(world + sources[s].dict_off), entries = 0;
        int n = 0, stride = 0;
        if (!u_dict(dict, &n, &entries, &stride) || n < 0 || n > 4096 || stride != 0x18) continue;
        int category_start = total;
        for (int i = 0; i < n; ++i) {
            uint8_t row[0x18]; uint64_t obj; int32_t id;
            if (!rr_read(entries + (uint64_t)i * 0x18, row, sizeof row)) break;
            memcpy(&id, row + 8, 4); memcpy(&obj, row + 0x10, 8);
            if (!u_is(obj, sources[s].klass)) continue;
            RR_V3 v;
            if (!read_world_marker_pos(obj, sources[s].pos_off, sources[s].kind == 5, &v)) continue;
            float dx = v.x - origin.x, dy = v.y - origin.y, dz = v.z - origin.z;
            float score = dx * dx + dy * dy + dz * dz;
            int at = rr_world_marker_reserve(distance2, category_start, &total,
                                             cat_cap, score, have_origin);
            if (at < 0) continue;
            LOOT_CACHE* m = &staged[at]; memset(m, 0, sizeof *m);
            m->id = id; m->kind = sources[s].kind; m->pos = v; m->obj = obj;
            snprintf(m->name, sizeof m->name, "%s", sources[s].name);
            if (sources[s].kind == 4) {
                uint64_t state = rr_u64(obj + RR_OFF_DOOR_STATE);
                uint64_t data = u_is(state, "DoorStateModel") ? rr_u64(state + RR_OFF_DOOR_STATE_DATA) : 0;
                uint64_t value = u_is(data, "ReferenceData`1") ? rr_u64(data + RR_OFF_PRIM_VALUE) : 0;
                char name[24] = {0};
                if (u_is(value, "DoorStateDescription") && u_string(rr_u64(value + 0x10), name, sizeof name))
                    snprintf(m->name, sizeof m->name, "Door: %s", name);
            } else if (sources[s].kind == 5 && n_loot_invs > 0) {
                for (int k = 0; k < n_loot_invs; ++k) {
                    if (loot_invs[k].id != id) continue;
                    uint64_t np = rr_u64(loot_invs[k].obj + 0x18u);
                    if (PL(np)) {
                        uint64_t ns = rr_u64(np + RR_OFF_PRIM_VALUE);
                        char owner[24] = {0};
                        if (u_string(PL(ns) ? ns : np, owner, sizeof owner) && owner[0])
                            snprintf(m->name, sizeof m->name, "Body Bag: %s", owner);
                    }
                    break;
                }
            }
        }
    }
    if (world != g_world || rr_u64(world) != g_k_world) return;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    memcpy(g_world_markers, staged, sizeof(staged[0]) * (size_t)total);
    g_nworld_markers = total; g_markers_world = world; g_markers_stamp = GetTickCount();
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
}

/* World membership defines hiding-object coverage. Cosmetic type delegates
 * and compiler-generated closure names must not exclude boxes or toilets. */
static void cache_hide_objects(void) {
    uint64_t world = g_world;
    static RR_HIDE_SNAPSHOT staged;
    if (!PL(world) || rr_u64(world) != g_k_world) return;
    if(!rr_hide_read(g_battle_model,world,&staged))memset(&staged,0,sizeof(staged));
    if (world != g_world || rr_u64(world) != g_k_world) return;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    g_hide_snapshot=staged;
    memcpy(g_hide_objects,staged.objects,sizeof(staged.objects[0])*(size_t)staged.nobjects);
    g_nhide_objects=staged.nobjects;g_hide_world=world;g_hide_stamp=GetTickCount();
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
}

static uint64_t loot_delegate_value(uint64_t func, int direct_offset, const char* closure) {
    if (!u_is(func,"Func`1")) return 0;
    uint64_t target=rr_u64(func+0x20);
    if (closure && u_is(target,closure)) return rr_u64(target+(uint64_t)direct_offset);
    if (!u_is(target,"<>c__DisplayClass5_0`1")) return 0;
    uint64_t en=rr_u64(target+0x10); int index=rr_i32(target+0x18);
    if (!u_is(en,"Enum`1")) return 0;
    uint64_t list=rr_u64(en+0x10);
    if (!u_is(list,"List`1")) return 0;
    int count=rr_i32(list+0x18); uint64_t array=rr_u64(list+0x10);
    if (!PL(array) || count<0 || count>100000 || index<0 || index>=count ||
        rr_u64(array+0x18)<(uint64_t)count) return 0;
    return rr_u64(array+0x20+(uint64_t)index*8);
}

/* Runs on the discovery worker. A slot is published only after its world,
 * state, description, position and item have all been validated. */
/* Track rejection reasons per loot kind. An invalid chain must remain
 * distinguishable from a successfully read empty/taken flag.
 */
enum {
    LST_SEEN = 0,   /* dictionary entries                                  */
    LST_CLASS,      /* obj is not the expected node class                  */
    LST_DESC,       /* description class wrong, or its key does not match  */
    LST_POS,        /* position unreadable or not finite                   */
    LST_EMPTY,      /* node is already empty/taken - the normal skip        */
    LST_FLAG,       /* the empty/taken flag itself is unreadable            */
    LST_LOOT,       /* loot description class wrong                        */
    LST_INV,        /* item description class wrong                        */
    LST_RARITY,     /* rarity outside 1..6                                 */
    LST_NAME,       /* item name unreadable                                */
    LST_N
};
static int g_loot_stat[2][LST_N];

static void cache_loot(int kind) {
    uint64_t world=g_world;
    int st[LST_N];
    if (!PL(world) || rr_u64(world)!=g_k_world) return;
    LOOT_CACHE staged[RR_MAX_LOOT];
    int total=0;
    uint64_t dict=rr_u64(world+(kind==1?0xA0:0xB0)), entries=0;
    int used=0,n=0,stride=0;
    memset(st,0,sizeof st);
    if (!rr_ok() || (dict && (!PL(dict) || !rr_read(dict+U_DICT_COUNT,&used,4) || used<0 || used>4096))) return;
    if (used && (!u_dict(dict,&n,&entries,&stride) || n!=used || stride!=0x18)) return;
    for (int i=0;i<n && total<RR_MAX_LOOT;++i) {
        uint8_t entry[0x18]; int32_t key; uint64_t obj;
        if (!rr_read(entries+(uint64_t)i*0x18,entry,sizeof(entry))) break;
        st[LST_SEEN]++;
        memcpy(&key,entry+8,4); memcpy(&obj,entry+0x10,8);
        if (!u_is(obj,kind==1?"RandomLootObjectModel":"LootNodeModel")) { st[LST_CLASS]++; continue; }
        uint64_t desc=rr_u64(obj+(kind==1?0x20:0x10)), inventory=0, lootobj=0;
        if (!u_is(desc,kind==1?"RandomLootObjectDescription":"LocationLootNodeDescription") ||
            rr_i32(desc+0x20)!=key) { st[LST_DESC]++; continue; }
        RR_V3 pos;
        uint64_t pos_addr = desc + (kind==1?0x24:0x38);
        if (!rr_read(pos_addr,&pos,sizeof(pos)) ||
            !isfinite(pos.x) || !isfinite(pos.y) || !isfinite(pos.z) ||
            fabsf(pos.x)>500000 || fabsf(pos.y)>500000 || fabsf(pos.z)>500000) { st[LST_POS]++; continue; }
        uint64_t flag_addr = 0;
        if (kind==1) {
            uint64_t state=rr_u64(obj+0x10),ref=rr_u64(obj+0x18); uint8_t taken=255;
            if (!u_is(state,"BoolData") || !rr_read(state+0x18,&taken,1)) { st[LST_FLAG]++; continue; }
            if (taken!=0) { st[LST_EMPTY]++; continue; }
            if (!u_is(ref,"ReferenceData`1")) { st[LST_FLAG]++; continue; }
            flag_addr = state + 0x18;
            uint64_t item=rr_u64(ref+0x18);
            if (!u_is(item,"LootObjectItemDescription")) { st[LST_LOOT]++; continue; }
            lootobj=item;
            inventory=loot_delegate_value(rr_u64(item+0x20),0,NULL);
        } else {
            uint64_t emptyflag=rr_u64(obj+0x30),data=PL(emptyflag)?rr_u64(emptyflag+0x10):0;
            uint8_t value=255;
            if (!u_is(emptyflag,"PrimitiveModel`1") || !u_is(data,"BoolData") ||
                !rr_read(data+0x18,&value,1)) { st[LST_FLAG]++; continue; }
            if (value!=0) { st[LST_EMPTY]++; continue; }
            flag_addr = data + 0x18;
            uint64_t loot=loot_delegate_value(rr_u64(desc+0x30),0x18,"<>c__DisplayClass46_0");
            if (!u_is(loot,"LootNodeLootDescription")) { st[LST_LOOT]++; continue; }
            lootobj=loot;
            inventory=loot_delegate_value(rr_u64(loot+0x30),0x10,"<>c__DisplayClass3_0");
        }
        if (!u_is(inventory,"InventoryItemDescription")) { st[LST_INV]++; continue; }
        int rarity=rr_i32(inventory+0x30);
        if (!rr_ok() || rarity<0 || rarity>6) { st[LST_RARITY]++; continue; }
        LOOT_CACHE *l=&staged[total]; memset(l,0,sizeof(*l));
        if (!u_string(rr_u64(inventory+0x10),l->name,sizeof(l->name))) { st[LST_NAME]++; continue; }
        l->id=key; l->kind=kind; l->rarity=rarity; l->pos=pos;
        l->obj=obj; l->pos_addr=pos_addr; l->flag_addr=flag_addr;
        l->desc=desc; l->loot=lootobj; l->inv=inventory;
        ++total;
    }
    if (world!=g_world || rr_u64(world)!=g_k_world) return;
    int slot=kind-1;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    memcpy(g_loot[slot],staged,sizeof(LOOT_CACHE)*(size_t)total);
    g_nloot[slot]=total; g_loot_world[slot]=world; g_loot_stamp[slot]=GetTickCount();
    memcpy(g_loot_stat[slot],st,sizeof st);
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
}

/* Loot vacuum. */

/* Writes to loot state, from the addresses cache_loot already validated.
 *
 *   mode 0 "move"  - write the local player's position over each loot
 *                    position, so proximity pickup sees the item there
 *   mode 1 "taken" - set the taken (loose loot) / empty (node) flag
 *
 * apply == 0 resolves and counts only: that is how to see what would be
 * touched before anything changes.
 *
 * Every entry is re-validated immediately before its write - the model still
 * has the expected class name, and its flag is still 0 - so a cache entry that
 * aged out is skipped instead of writing through a stale address. Writes are
 * capped per call for the same reason.
 *
 * Not re-entrant: one caller at a time (the diagnostic mode or the overlay's
 * worker), which is why the staging buffer below can be static.
 */
int rr_loot_vacuum(int mode, int apply, RR_V3* local_pos_out,
                   int* out_ok, int* out_skipped) {
    static LOOT_CACHE items[RR_MAX_LOOT];
    RR_V3 local_pos;
    int have_local = 0, ok = 0, skipped = 0;
    enum { MAX_WRITES = 64 };

    if (out_ok) *out_ok = 0;
    if (out_skipped) *out_skipped = 0;
    memset(&local_pos, 0, sizeof(local_pos));
    if (local_pos_out) memset(local_pos_out, 0, sizeof(*local_pos_out));
    if (!g_cs_ready) return 0;

    /* The local player's transform is the destination for mode 0. */
    for (int i = 0; i < g_ncache; ++i) {
        RR_V3 p;

        if (!g_cache[i].local || !PL(g_cache[i].tr)) continue;
        if (!rr_read(g_cache[i].tr + RR_OFF_CTM_X, &p, sizeof(p))) continue;
        if (!isfinite(p.x) || !isfinite(p.y) || !isfinite(p.z)) continue;
        local_pos = p;
        have_local = 1;
        break;
    }
    if (local_pos_out && have_local) memcpy(local_pos_out, &local_pos, sizeof(local_pos));
    if (mode == 0 && !have_local) return 0;

    for (int kind = 0; kind < 2; ++kind) {
        const char* want = kind == 1 ? "RandomLootObjectModel" : "LootNodeModel";
        int n;

        /* Copy under the lock; the writes below are IOCTLs and must not hold it. */
        EnterCriticalSection(&g_cache_cs);
        n = g_nloot[kind];
        if (n > RR_MAX_LOOT) n = RR_MAX_LOOT;
        memcpy(items, g_loot[kind], sizeof(LOOT_CACHE) * (size_t)n);
        LeaveCriticalSection(&g_cache_cs);

        for (int i = 0; i < n; ++i) {
            const LOOT_CACHE* e = &items[i];
            uint8_t flag = 1;

            if (!PL(e->obj) || !PL(e->flag_addr) || !u_is(e->obj, want)) { skipped++; continue; }
            if (!rr_read(e->flag_addr, &flag, 1) || flag != 0) { skipped++; continue; }

            if (!apply) { ok++; continue; }
            if (ok >= MAX_WRITES) { skipped++; continue; }

            if (mode == 1) {
                uint8_t one = 1;
                if (rr_write(e->flag_addr, &one, 1)) ok++; else skipped++;
            } else {
                if (rr_write(e->pos_addr, &local_pos, sizeof(local_pos))) ok++; else skipped++;
            }
        }
    }

    if (out_ok) *out_ok = ok;
    if (out_skipped) *out_skipped = skipped;
    return ok + skipped;
}

/* Clear addresses and caches tied to the previous process before discovery
 * in a new attachment. Heap addresses from the old process are not reusable
 * even if its replacement has the same executable name.
 */
static volatile LONG g_wm_reset;
static RR_V3 g_last_cam_pos, g_last_cam_fwd;
static uint64_t g_last_cam_world;
static int g_have_last_cam;

void game_reattach_reset(void) {
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    g_ncache = 0;
    g_nvehicles = 0;
    g_nloot[0] = g_nloot[1] = 0;
    g_nworld_markers = 0; g_markers_world = 0; g_markers_stamp = 0;
    g_nhide_objects = 0;
    memset(&g_hide_snapshot,0,sizeof(g_hide_snapshot));
    g_hide_world = 0;
    g_hide_stamp = 0;
    g_loot_world[0] = g_loot_world[1] = 0;
    g_loot_stamp[0] = g_loot_stamp[1] = 0;
    g_vehicle_world = 0;
    g_vehicle_generation++;
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    g_world = 0;
    g_cam_obj = 0;
    g_k_world = 0;
    g_k_char = 0;
    g_k_cam = 0;
    g_k_battle = 0;
    g_battle = 0;
    g_battle_model = 0;
    g_views_updater = 0;
    g_aim_updater = 0;
    g_saved_pid = 0;
    g_saved_world = 0;
    g_nregions = 0;
    g_nheap = 0;
    g_have_last_cam = 0;
    g_last_cam_world = 0;
    if (g_motion_rigs) memset(g_motion_rigs, 0, sizeof(MOTION_RIG) * MOTION_SLOTS);
    InterlockedExchange(&g_wm_reset, 1);
}

/* Address of the local player's BattleCharacterModel, 0 when the roster is not
 * published yet. Read-only view of the cache under the same lock the scan
 * worker uses. */
uint64_t rr_local_player(void) {
    uint64_t obj = 0;
    int i;
    if (!g_cs_ready) return 0;
    EnterCriticalSection(&g_cache_cs);
    for (i = 0; i < g_ncache; ++i)
        if (g_cache[i].local) { obj = g_cache[i].obj; break; }
    LeaveCriticalSection(&g_cache_cs);
    return obj;
}

int rr_loot_snapshot(RR_LOOT_ENT* out, int max) {    int total = 0, slot;
    if (!out || max <= 0 || !g_cs_ready) return 0;
    for (slot = 0; slot < 2 && total < max; ++slot) {
        int i, n;
        EnterCriticalSection(&g_cache_cs);
        n = g_nloot[slot];
        if (n > RR_MAX_LOOT) n = RR_MAX_LOOT;
        for (i = 0; i < n && total < max; ++i) {
            const LOOT_CACHE* s = &g_loot[slot][i];
            RR_LOOT_ENT* d = &out[total++];
            memset(d, 0, sizeof(*d));
            d->obj = s->obj; d->desc = s->desc;
            d->loot = s->loot; d->inv = s->inv;
            d->pos_addr = s->pos_addr; d->flag_addr = s->flag_addr;
            d->id = s->id; d->kind = s->kind; d->rarity = s->rarity; d->pos = s->pos;
            strncpy(d->name, s->name, sizeof(d->name) - 1);
        }
        LeaveCriticalSection(&g_cache_cs);
    }
    return total;
}

int rr_loot_refresh(RR_LOOT_DEBUG* dbg) {
    uint64_t dict;
    int used;

    if (dbg) {
        memset(dbg, 0, sizeof(*dbg));
        dbg->world = g_world;
        dbg->entries_nodes = -1;
        dbg->entries_loose = -1;
    }
    if (!PL(g_world)) return 0;

    dict = rr_u64(g_world + 0xB0);            /* nodes */
    if (dbg) dbg->dict_nodes = dict;
    if (PL(dict)) {
        used = -1;
        if (rr_read(dict + U_DICT_COUNT, &used, 4) && dbg) dbg->entries_nodes = used;
    }
    dict = rr_u64(g_world + 0xA0);            /* loose loot */
    if (dbg) dbg->dict_loose = dict;
    if (PL(dict)) {
        used = -1;
        if (rr_read(dict + U_DICT_COUNT, &used, 4) && dbg) dbg->entries_loose = used;
    }

    /* Both kinds, because the caller does not know which one it wants and each
     * one writes only its own slot. */
    cache_loot(1);
    cache_loot(2);

    if (dbg) {
        int s;
        for (s = 0; s < 2; ++s) {
            int seen = g_loot_stat[s][LST_SEEN];
            int emp = g_loot_stat[s][LST_EMPTY];
            int bad = seen - g_nloot[s] - emp;
            if (bad < 0) bad = 0;
            if (s == 0) { dbg->loose_seen = seen; dbg->loose_empty = emp; dbg->loose_bad = bad; }
            else        { dbg->nodes_seen = seen; dbg->nodes_empty = emp; dbg->nodes_bad = bad; }
        }
        dbg->cached = g_nloot[0] + g_nloot[1];
    }
    return g_nloot[0] + g_nloot[1];
}

/* Count a vehicle's seat flags only if every entry can be read and validated.
 * A failed read is unknown, not evidence that the vehicle is empty. */
static int vehicle_seat_count(uint64_t seats, int* occupied) {
    if (!PL(seats) || !class_named(rr_u64(seats), "VehicleSeatsModel")) return 0;
    uint64_t map=rr_u64(seats+RR_OFF_SEATS_DATA);
    if (!PL(map) || !class_named(rr_u64(map), "ReferenceMapData`2")) return 0;
    uint64_t list=rr_u64(map+0x18);
    if (!PL(list) || !class_named(rr_u64(list), "List`1")) return 0;
    int n=-1; uint64_t array=rr_u64(list+0x10), length=0;
    if (!rr_read(list+0x18,&n,4) || n<1 || n>32 || !PL(array) ||
        !rr_read(array+0x18,&length,8) || length<(uint64_t)n || length>256) return 0;
    uint64_t items[32];
    if (!rr_read(array+0x20,items,(size_t)n*sizeof(items[0]))) return 0;
    int count=0;
    for (int i=0;i<n;++i) {
        uint64_t seat=items[i];
        if (!PL(seat) || !class_named(rr_u64(seat),"VehicleSeatData")) return 0;
        uint64_t flag=rr_u64(seat+RR_OFF_SEAT_OCCUPIED);
        uint8_t value=255;
        if (!PL(flag) || !class_named(rr_u64(flag),"BoolData") ||
            !rr_read(flag+0x18,&value,1) || value>1) return 0;
        if (value) {
            uint64_t iddata=rr_u64(seat+RR_OFF_SEAT_ENTITY_ID); int32_t id=-1;
            if (!PL(iddata) || !rr_read(iddata+0x18,&id,4) || id<0) return 0;
            ++count;
        }
    }
    *occupied=count; return 1;
}

static void cache_vehicle_render_root(VEH_CACHE* vehicle, uint64_t transform) {
    if (!u_is(transform, "Transform")) return;
    uint64_t native = rr_u64(transform + 0x10);
    uint64_t hierarchy = PL(native) ? rr_u64(native + 0x28) : 0;
    int index = PL(native) ? rr_i32(native + 0x30) : -1;
    int capacity = PL(hierarchy) ? rr_i32(hierarchy + 0x10) : 0;
    if (capacity <= 0 || capacity > 65536 || index < 0 || index >= capacity) return;
    uint64_t arrays[4];
    if (!rr_read(hierarchy + 0x18, arrays, sizeof(arrays)) || !PL(arrays[0]) ||
        !PL(arrays[1]) || !PL(arrays[3]) || rr_u64(arrays[3] + (uint64_t)index * 8) != native) return;
    int depth = 0;
    while (index >= 0 && index < capacity && depth < RR_VEHICLE_POSE_DEPTH) {
        vehicle->render_trs[depth++] = arrays[0] + (uint64_t)index * sizeof(MESH_TRS);
        if (!rr_read(arrays[1] + (uint64_t)index * sizeof(index), &index, sizeof(index))) return;
    }
    if (index == -1) {
        vehicle->render_depth = depth;
        vehicle->render_transform = transform;
        vehicle->render_native = native;
        vehicle->render_hierarchy = hierarchy;
        vehicle->render_index = rr_i32(native + 0x30);
        vehicle->render_view_at = GetTickCount();
    }
}

/* Match model IDs to the vehicle roots used by the rendered scene. */
static void cache_vehicle_views(VEH_CACHE* vehicles, int count) {
    uint64_t updater=g_views_updater, battle=g_battle;
    if (!views_updater_valid(updater,battle) || rr_u64(battle+RR_OFF_BATTLE_WORLD)!=g_world) return;
    for (int kind=0;kind<2;++kind) {
        uint64_t dict=rr_u64(updater+(kind?RR_OFF_VIEWS_HELICOPTERS:RR_OFF_VIEWS_CARS)), entries=0;
        int n=0,stride=0;
        if (!u_dict(dict,&n,&entries,&stride) || n>4096 || stride!=0x18) continue;
        for (int i=0;i<n;++i) {
            uint8_t entry[0x18]; int32_t id; uint64_t view;
            if (!rr_read(entries+(uint64_t)i*0x18,entry,sizeof(entry))) break;
            memcpy(&id,entry+8,4); memcpy(&view,entry+0x10,8);
            if (!PL(view)) continue;
            int j; for (j=0;j<count;++j) if (vehicles[j].kind==kind && vehicles[j].id==id) break;
            if (j==count || !class_named(rr_u64(view),kind?"HelicopterEntityView":"CarEntityView")) continue;
            if (br_get()->vehicle_chams
#ifdef RR_INTERNAL
                || br_get()->wire_chams
#endif
                )
                cache_vehicle_render_root(&vehicles[j], rr_u64(view + (kind ? 0x30 : 0x28)));
#ifdef RR_PORT_DIAGNOSTICS
            if (!br_get()->show_vehicles) continue;
            uint64_t ve=rr_u64(view+0x20);
            if (!PL(ve) || !class_named(rr_u64(ve),"VehicleEntityView")) continue;
            uint64_t marker=rr_u64(ve+0x58);
            if (!PL(marker) || !class_named(rr_u64(marker),"VehicleMarkerRootView")) continue;
            uint64_t tr=rr_u64(marker+0x20);
            if (!PL(tr) || !class_named(rr_u64(tr),"Transform")) continue;
            uint64_t native=rr_u64(tr+0x10), h=PL(native)?rr_u64(native+0x28):0;
            int idx=PL(native)?rr_i32(native+0x30):-1;
            int capacity=PL(h)?rr_i32(h+0x10):0;
            uint64_t pointers=PL(h)?rr_u64(h+0x30):0;
            if (capacity<1 || capacity>2048 || idx<0 || idx>=capacity || !PL(pointers) ||
                rr_u64(pointers+(uint64_t)idx*8)!=native) continue;
            vehicles[j].marker_transform=tr; vehicles[j].marker_native=native;
            vehicles[j].marker_h=h; vehicles[j].marker_idx=idx;
#endif
        }
    }
}

/* Authoritative world dictionaries contain only currently replicated cars and
 * helicopters. Validate both dictionary key and object ID before publishing. */
static void vehicle_owner_role(uint64_t object, int kind, char* role, size_t capacity) {
    if (!capacity) return;
    role[0] = 0;
    uint64_t model = rr_u64(object + (kind ? RR_OFF_HELI_OWNER_ROLE : RR_OFF_CAR_OWNER_ROLE));
    if (!u_is(model, "PrimitiveModel`1")) return;
    uint64_t data = rr_u64(model + 0x10);
    if (!u_is(data, "ReferenceData`1")) return;
    uint64_t description = rr_u64(data + RR_OFF_REF_VALUE);
    if (!u_is(description, "PlayerRoleDescription")) return;
    if (!u_string(rr_u64(description + RR_OFF_DESC_NAME), role, capacity)) role[0] = 0;
}

static void cache_vehicles(void) {
    uint64_t world = g_world, klass = 0;
    if (!PL(world) || !rr_read(world, &klass, 8) || klass != g_k_world) return;
    int count = 0;
    for (int kind = 0; kind < 2; ++kind) {
        int begin = count, failed = 0;
        uint64_t dict = rr_u64(world + (kind ? RR_OFF_WEM_HELICOPTERS : RR_OFF_WEM_CARS));
        int used = 0;
        if (!rr_ok() || (dict && (!PL(dict) || !rr_read(dict + U_DICT_COUNT, &used, 4) || used < 0 || used > 4096))) failed = 1;
        int n = 0, stride = 0; uint64_t entries = 0;
        if (!failed && used && (!u_dict(dict, &n, &entries, &stride) || stride != 0x18 || n != used)) failed = 1;
        for (int i = 0; !failed && i < n && count < RR_MAX_VEHICLES; ++i) {
            uint8_t entry[0x18], head[(RR_OFF_CAR_ID > RR_OFF_HELI_ID ? RR_OFF_CAR_ID : RR_OFF_HELI_ID) + 4];
            int32_t key, id; uint64_t obj, k;
            if (!rr_read(entries + (uint64_t)i * 0x18, entry, sizeof(entry))) { failed = 1; break; }
            memcpy(&key, entry + 8, 4); memcpy(&obj, entry + 0x10, 8);
            if (!PL(obj) || !rr_read(obj, head, sizeof(head))) continue;
            memcpy(&k, head, 8); memcpy(&id, head + (kind ? RR_OFF_HELI_ID : RR_OFF_CAR_ID), 4);
            if (id != key || !class_named(k, kind ? "HelicopterModel" : "CarModel")) continue;
            uint64_t tr = rr_u64(obj + (kind ? RR_OFF_HELI_TRANSFORM : RR_OFF_CAR_TRANSFORM));
            if (!PL(tr)) continue;
            VEH_CACHE* v = &g_vehicles_stage[count];
            memset(v, 0, sizeof(*v));
            v->obj = obj; v->klass = k; v->tr = tr; v->id = id; v->kind = kind;
            vehicle_owner_role(obj, kind, v->role, sizeof(v->role));
            int want_seats = br_get()->show_vehicle_markers && br_get()->show_vehicle_occupants;
#ifdef RR_PORT_DIAGNOSTICS
            want_seats |= br_get()->show_vehicles;
#endif
            if (want_seats) {
                uint64_t seats=rr_u64(obj+(kind?RR_OFF_HELI_SEATS:RR_OFF_CAR_SEATS));
                v->occupants_known=vehicle_seat_count(seats,&v->occupants);
            }
            uint64_t desc = rr_u64(obj + (kind ? RR_OFF_HELI_DESC : RR_OFF_CAR_DESC));
            uint64_t name = PL(desc) ? rr_u64(desc + 0x10) : 0;
            if (PL(name)) u_string(name, v->name, sizeof(v->name));
            if (!v->name[0]) snprintf(v->name, sizeof(v->name), "%s", kind ? "HELICOPTER" : "CAR");
            ++count;
        }
        if (failed) {
            count = begin;
            if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
            for (int i = 0; g_vehicle_world == world && i < g_nvehicles && count < RR_MAX_VEHICLES; ++i)
                if (g_vehicles[i].kind == kind) {
                    g_vehicles_stage[count] = g_vehicles[i];
                    g_vehicles_stage[count].occupants_known=0;
                    g_vehicles_stage[count++].occupants=0;
                }
            if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
        }
    }
    if (world != g_world) return;
    for (int i = 0; i < count; ++i) g_vehicles_stage[i].render_depth = 0;
    cache_vehicle_views(g_vehicles_stage,count);
    if (world != g_world) return;
    static VEH_CACHE previous_vehicles[RR_MAX_VEHICLES];
    int previous_count=0;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    if (g_vehicle_world == world) {
        previous_count=g_nvehicles;
        if (previous_count>0) memcpy(previous_vehicles,g_vehicles,
                                     (size_t)previous_count*sizeof(previous_vehicles[0]));
    }
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    /* Keep a recently validated render root through an incomplete view-table
     * refresh. The model, transform, hierarchy and native slot must still
     * match; sampling validates the TRS chain again before it is drawn. */
    for (int i=0; i<count; ++i) {
        VEH_CACHE* v=&g_vehicles_stage[i];
        if (v->render_depth) continue;
        for (int j=0; j<previous_count; ++j) {
            const VEH_CACHE* old=&previous_vehicles[j];
            if (old->obj!=v->obj || old->id!=v->id || old->kind!=v->kind ||
                !old->render_depth || !old->render_view_at ||
                GetTickCount()-old->render_view_at>1500) continue;
            uint64_t h=old->render_hierarchy, native=old->render_native;
            int capacity=PL(h)?rr_i32(h+0x10):0;
            uint64_t slots=PL(h)?rr_u64(h+0x30):0;
            if (old->render_index<0 || old->render_index>=capacity || capacity>65536 ||
                !PL(slots) || rr_u64(old->render_transform+0x10)!=native ||
                rr_u64(native+0x28)!=h || rr_i32(native+0x30)!=old->render_index ||
                rr_u64(slots+(uint64_t)old->render_index*8)!=native) break;
            memcpy(v->render_trs,old->render_trs,sizeof(v->render_trs));
            v->render_depth=old->render_depth;
            v->render_transform=old->render_transform; v->render_native=native;
            v->render_hierarchy=h; v->render_index=old->render_index;
            v->render_view_at=old->render_view_at;
            break;
        }
    }
    if (world != g_world) return;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    memcpy(g_vehicles, g_vehicles_stage, sizeof(VEH_CACHE) * (size_t)count);
    g_nvehicles = count;
    g_vehicle_world = world;
    ++g_vehicle_generation;
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
}

#ifdef RR_INTERNAL
/* Unity scene APIs (resolved via IL2CPP at runtime), called only from the Cinemachine callback. */
typedef uint64_t (*SC_GET_OBJ)(void*);
typedef uint64_t (*SC_GET_REF)(uint64_t, void*);
typedef void (*SC_SET_REF)(uint64_t, uint64_t, void*);
typedef RR_V3* (*SC_GET_POS)(RR_V3*, uint64_t, void*);
typedef RR_Q4* (*SC_GET_COLOR)(RR_Q4*, uint64_t, void*);
typedef void (*SC_SET_COLOR)(uint64_t, const RR_Q4*, void*);
typedef int (*SC_GET_INT)(uint64_t, void*);
typedef void (*SC_SET_INT)(uint64_t, int, void*);
typedef float (*SC_GET_FLOAT)(uint64_t, void*);
typedef void (*SC_SET_FLOAT)(uint64_t, float, void*);

static int scene_alive(uint64_t obj) {
    if (!PL(obj)) return 0;
    const uint64_t native = rr_u64(obj + 0x10);
    return PL(native) && PL(rr_u64(native)) && rr_i32(native + 8) != 0;
}

static int scene_alive_verified(uint64_t obj) {
    if (!scene_alive(obj)) return 0;
    typedef unsigned char (*SC_GET_BOOL)(uint64_t, void*);
    const SC_GET_BOOL exists = DYN_FN(DYN_OBJ_EXISTS, SC_GET_BOOL);
    void* mi = (void*)rr_dyn_method_info(DYN_OBJ_EXISTS);
    if (exists && mi) {
        __try { return exists(obj, mi) != 0; }
        __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
    }
    return 1;
}

static RR_Q4 scene_color(const BR_Config* cfg, int slot) {
    return (RR_Q4){cfg->color[slot].rgb[0]/255.0f, cfg->color[slot].rgb[1]/255.0f,
                   cfg->color[slot].rgb[2]/255.0f, 1.0f};
}

static uint64_t exact_scene_type(const char* asm_name, const char* ns, const char* name) {
    typedef void*       (*EX_DOMAIN_GET)(void);
    typedef const void* (*EX_OPEN_ASM)(void*, const char*);
    typedef const void* (*EX_ASM_IMAGE)(const void*);
    typedef const void* (*EX_CLASS_FROM_NAME)(const void*, const char*, const char*);
    typedef uint64_t    (*TYPE_FN)(uint64_t);
    HMODULE ga = (HMODULE)(uintptr_t)g_module;
    if (!ga || !asm_name || !ns || !name) return 0;
    const EX_DOMAIN_GET domain_get = (EX_DOMAIN_GET)(void*)GetProcAddress(ga, "il2cpp_domain_get");
    const EX_OPEN_ASM open_asm = (EX_OPEN_ASM)(void*)GetProcAddress(ga, "il2cpp_domain_assembly_open");
    const EX_ASM_IMAGE asm_image = (EX_ASM_IMAGE)(void*)GetProcAddress(ga, "il2cpp_assembly_get_image");
    const EX_CLASS_FROM_NAME from_name = (EX_CLASS_FROM_NAME)(void*)GetProcAddress(ga, "il2cpp_class_from_name");
    const TYPE_FN class_type = (TYPE_FN)(void*)GetProcAddress(ga, "il2cpp_class_get_type");
    const TYPE_FN type_object = (TYPE_FN)(void*)GetProcAddress(ga, "il2cpp_type_get_object");
    if (!domain_get || !open_asm || !asm_image || !from_name || !class_type || !type_object) return 0;
    void* domain = domain_get();
    if (!domain) return 0;
    uint64_t klass = 0;
    __try {
        const void* ma = open_asm(domain, asm_name);
        const void* img = ma ? asm_image(ma) : NULL;
        if (img) klass = (uint64_t)(uintptr_t)from_name(img, ns, name);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        klass = 0;
    }
    return class_named(klass, name) ? type_object(class_type(klass)) : 0;
}

static uint64_t scene_type(const char* name) {
    typedef uint64_t (*TYPE_FN)(uint64_t);
    HMODULE ga = (HMODULE)(uintptr_t)g_module;
    TYPE_FN class_type = (TYPE_FN)GetProcAddress(ga, "il2cpp_class_get_type");
    TYPE_FN type_object = (TYPE_FN)GetProcAddress(ga, "il2cpp_type_get_object");
    const uint64_t klass = resolve_class_api(name);
    return class_type && type_object && klass ? type_object(class_type(klass)) : 0;
}

static void scene_atmosphere_frame(const BR_Config* cfg) {
    static const unsigned fields[] = {0x84, 0x98, 0x240, 0x258, 0x268, 0x278, 0x288,
                                      0x2CC, 0x2D8, 0x2E0, 0x324};
    static const unsigned sizes[] = {1, 4, 1, 16, 16, 16, 16, 4, 4, 1, 1};
    static unsigned char original[_countof(fields)][16];
    static uint64_t settings, controller, sky_type, world;
    static DWORD attempted;
    const int custom_fog = cfg->world_fog_custom && !cfg->world_fog_off;
    const int active = cfg->world_fog_off || custom_fog || cfg->world_sky_glow;
    if (settings && (!active || world != g_world || !scene_alive(controller) ||
                     rr_u64(controller + 0x20) != settings)) {
        if (scene_alive(settings) && u_is(settings, "SkySettings"))
            for (int i=0; i<_countof(fields); ++i)
                memcpy((void*)(uintptr_t)(settings+fields[i]), original[i], sizes[i]);
        settings = 0;
    }
    if (!active) return;
    if (!settings) {
        const DWORD now = GetTickCount();
        if (world == g_world && now-attempted < 1000) return;
        attempted = now;
        world = g_world;
        if (!sky_type) sky_type = exact_scene_type("SkySystem", "Utils.SkySystem", "SkyController");
        if (!sky_type) sky_type = scene_type("SkyController");
        const SC_GET_REF find_first = DYN_FN(DYN_OBJ_FIND_FIRST, SC_GET_REF);
        void* mi_find = (void*)rr_dyn_method_info(DYN_OBJ_FIND_FIRST);
        if (!sky_type || !find_first || !mi_find) return;
        controller = find_first(sky_type, mi_find);
        const uint64_t candidate = scene_alive(controller) && u_is(controller, "SkyController")
            ? rr_u64(controller + 0x20) : 0;
        if (!scene_alive(candidate) || !u_is(candidate, "SkySettings")) return;
        for (int i=0; i<_countof(fields); ++i)
            if (!rr_read(candidate+fields[i], original[i], sizes[i])) return;
        settings = candidate;
    }

    const unsigned char on = 1, off = 0;
    const float glow = cfg->world_sky_glow * .01f;
    const float density = cfg->world_fog_density * .001f;
    const float distance = (float)cfg->world_fog_distance;
    const RR_Q4 color = scene_color(cfg, BR_COLOR_FOG);
    const void* values[] = {
        cfg->world_sky_glow ? &on : original[0],
        cfg->world_sky_glow ? (const void*)&glow : original[1],
        cfg->world_fog_off ? &off : custom_fog ? &on : original[2],
        custom_fog ? (const void*)&color : original[3],
        custom_fog ? (const void*)&color : original[4],
        custom_fog ? (const void*)&color : original[5],
        custom_fog ? (const void*)&color : original[6],
        custom_fog ? (const void*)&density : original[7],
        custom_fog ? (const void*)&distance : original[8],
        custom_fog ? &off : original[9], custom_fog ? &off : original[10]
    };
    for (int i=0; i<_countof(fields); ++i)
        memcpy((void*)(uintptr_t)(settings+fields[i]), values[i], sizes[i]);
}

static void world_lighting_frame(uint64_t camera, const BR_Config* cfg) {
    static uint64_t light, settings_world, sky_camera, aspect_camera;
    static int sky_flags, fog_original, ambient_saved;
    static float sunlight, orig_ambient = 1.0f, orig_aspect = 0.0f;
    static RR_Q4 sky_color;
    static DWORD last_lighting_tick;
    static uint32_t last_lighting_sig;
    static uint64_t last_lighting_cam, last_lighting_world;
    const uint64_t world = g_world;
    const int sky_on = cfg->world_sky_color || cfg->world_sky_off;
    uint32_t sig = (uint32_t)(
        (cfg->world_sun ? 1u : 0u) |
        (cfg->world_ambient ? 2u : 0u) |
        (cfg->world_fog_off ? 4u : 0u) |
        (cfg->world_fog_custom ? 8u : 0u) |
        (cfg->world_sky_off ? 16u : 0u) |
        (cfg->world_sky_color ? 32u : 0u) |
        (cfg->cam_aspect_on ? 64u : 0u));
    sig ^= ((uint32_t)cfg->world_sun_pct << 7);
    sig ^= ((uint32_t)cfg->world_ambient_pct << 17);
    sig ^= ((uint32_t)cfg->world_sky_glow << 11);
    sig ^= ((uint32_t)cfg->cam_aspect_pct << 21);
    sig ^= ((uint32_t)cfg->world_fog_density << 4);
    sig ^= ((uint32_t)cfg->world_fog_distance << 12);
    const DWORD lnow = GetTickCount();
    if (sig == last_lighting_sig && camera == last_lighting_cam && world == last_lighting_world &&
        (lnow - last_lighting_tick) < 100u) {
        return;
    }
    last_lighting_sig = sig;
    last_lighting_cam = camera;
    last_lighting_world = world;
    last_lighting_tick = lnow;
    const SC_SET_COLOR cam_set_bg = DYN_FN(DYN_CAM_SET_BG, SC_SET_COLOR);
    const SC_SET_INT cam_set_clear = DYN_FN(DYN_CAM_SET_CLEAR, SC_SET_INT);
    const SC_GET_FLOAT cam_get_aspect = DYN_FN(DYN_CAM_GET_ASPECT, SC_GET_FLOAT);
    const SC_SET_FLOAT cam_set_aspect = DYN_FN(DYN_CAM_SET_ASPECT, SC_SET_FLOAT);
    typedef float (*RS_GET_FLOAT)(void*);
    typedef void (*RS_SET_FLOAT)(float, void*);
    const RS_GET_FLOAT rs_get_amb = DYN_FN(DYN_RS_GET_AMBIENT, RS_GET_FLOAT);
    const RS_SET_FLOAT rs_set_amb = DYN_FN(DYN_RS_SET_AMBIENT, RS_SET_FLOAT);
    void* mi_set_bg = (void*)rr_dyn_method_info(DYN_CAM_SET_BG);
    void* mi_set_clear = (void*)rr_dyn_method_info(DYN_CAM_SET_CLEAR);
    void* mi_get_aspect = (void*)rr_dyn_method_info(DYN_CAM_GET_ASPECT);
    void* mi_set_aspect = (void*)rr_dyn_method_info(DYN_CAM_SET_ASPECT);
    void* mi_get_amb = (void*)rr_dyn_method_info(DYN_RS_GET_AMBIENT);
    void* mi_set_amb = (void*)rr_dyn_method_info(DYN_RS_SET_AMBIENT);

    if (sky_camera && (!sky_on || sky_camera != camera || settings_world != world)) {
        if (scene_alive(sky_camera)) {
            if (cam_set_bg && mi_set_bg) cam_set_bg(sky_camera, &sky_color, mi_set_bg);
            if (cam_set_clear && mi_set_clear) cam_set_clear(sky_camera, sky_flags, mi_set_clear);
        }
        sky_camera = 0;
    }
    if (aspect_camera && (!cfg->cam_aspect_on || aspect_camera != camera || settings_world != world)) {
        if (scene_alive(aspect_camera) && cam_set_aspect && mi_set_aspect && orig_aspect > 0.1f)
            cam_set_aspect(aspect_camera, orig_aspect, mi_set_aspect);
        aspect_camera = 0;
        orig_aspect = 0.0f;
    }
    if (settings_world != world) {
        settings_world = world;
        fog_original = 0;
        ambient_saved = 0;
    }
    if (cfg->cam_aspect_on && scene_alive(camera) && cam_get_aspect && mi_get_aspect && cam_set_aspect && mi_set_aspect) {
        if (!aspect_camera) {
            float cur = cam_get_aspect(camera, mi_get_aspect);
            if (isfinite(cur) && cur >= 0.4f && cur <= 5.0f) {
                orig_aspect = cur;
                aspect_camera = camera;
            }
        }
        if (aspect_camera && orig_aspect > 0.1f) {
            const float pct = (float)(cfg->cam_aspect_pct < 60 ? 60 : (cfg->cam_aspect_pct > 160 ? 160 : cfg->cam_aspect_pct)) / 100.0f;
            cam_set_aspect(aspect_camera, orig_aspect * pct, mi_set_aspect);
        }
    }
    if (cfg->world_ambient || ambient_saved) {
        if (rs_get_amb && mi_get_amb && rs_set_amb && mi_set_amb) {
            if (cfg->world_ambient) {
                if (!ambient_saved) {
                    float a = rs_get_amb(mi_get_amb);
                    if (isfinite(a) && a >= 0.0f && a <= 20.0f) {
                        orig_ambient = a;
                        ambient_saved = 1;
                    }
                }
                if (ambient_saved) {
                    const float scale = (float)(cfg->world_ambient_pct < 20 ? 20 : (cfg->world_ambient_pct > 300 ? 300 : cfg->world_ambient_pct)) / 100.0f;
                    rs_set_amb(orig_ambient * scale, mi_set_amb);
                }
            } else if (ambient_saved) {
                rs_set_amb(orig_ambient, mi_set_amb);
                ambient_saved = 0;
            }
        }
    }
    if (cfg->world_sun || light) {
        const SC_GET_OBJ get_sun = DYN_FN(DYN_RS_GET_SUN, SC_GET_OBJ);
        const SC_GET_FLOAT light_get = DYN_FN(DYN_LIGHT_GET_INTENSITY, SC_GET_FLOAT);
        const SC_SET_FLOAT light_set = DYN_FN(DYN_LIGHT_SET_INTENSITY, SC_SET_FLOAT);
        void* mi_get_sun = (void*)rr_dyn_method_info(DYN_RS_GET_SUN);
        void* mi_light_get = (void*)rr_dyn_method_info(DYN_LIGHT_GET_INTENSITY);
        void* mi_light_set = (void*)rr_dyn_method_info(DYN_LIGHT_SET_INTENSITY);
        const uint64_t sun = (get_sun && mi_get_sun) ? get_sun(mi_get_sun) : 0;
        if (light && (sun != light || !cfg->world_sun)) {
            if (scene_alive(light) && light_set && mi_light_set) light_set(light, sunlight, mi_light_set);
            light = 0;
        }
        if (cfg->world_sun && scene_alive(sun)) {
            if (!light && light_get && mi_light_get) {
                sunlight = light_get(sun, mi_light_get);
                if (isfinite(sunlight) && sunlight >= 0 && sunlight < 100) light = sun;
            }
            if (light && light_set && mi_light_set) light_set(light, sunlight*cfg->world_sun_pct/100.0f, mi_light_set);
        }
    }
    scene_atmosphere_frame(cfg);
    if (cfg->world_fog_off || fog_original) {
        typedef unsigned char (*GET_FOG)(void*);
        typedef void (*SET_FOG)(unsigned char, void*);
        const GET_FOG get_fog = DYN_FN(DYN_RS_GET_FOG, GET_FOG);
        const SET_FOG set_fog = DYN_FN(DYN_RS_SET_FOG, SET_FOG);
        void* mi_get_fog = (void*)rr_dyn_method_info(DYN_RS_GET_FOG);
        void* mi_set_fog = (void*)rr_dyn_method_info(DYN_RS_SET_FOG);
        if (get_fog && mi_get_fog && set_fog && mi_set_fog) {
            if (!fog_original) fog_original = 1 + get_fog(mi_get_fog);
            set_fog(cfg->world_fog_off ? 0 : fog_original - 1, mi_set_fog);
            if (!cfg->world_fog_off) fog_original = 0;
        }
    }
    if (sky_on && scene_alive(camera)) {
        const SC_GET_INT cam_get_clear = DYN_FN(DYN_CAM_GET_CLEAR, SC_GET_INT);
        const SC_GET_COLOR cam_get_bg = DYN_FN(DYN_CAM_GET_BG, SC_GET_COLOR);
        void* mi_get_clear = (void*)rr_dyn_method_info(DYN_CAM_GET_CLEAR);
        void* mi_get_bg = (void*)rr_dyn_method_info(DYN_CAM_GET_BG);
        if (!sky_camera && cam_get_clear && mi_get_clear && cam_get_bg && mi_get_bg) {
            sky_flags = cam_get_clear(camera, mi_get_clear);
            cam_get_bg(&sky_color, camera, mi_get_bg);
            sky_camera = camera;
        }
        const RR_Q4 clear = cfg->world_sky_color ? scene_color(cfg, BR_COLOR_SKY) : sky_color;
        if (cam_set_bg && mi_set_bg) cam_set_bg(camera, &clear, mi_set_bg);
        if (cam_set_clear && mi_set_clear) cam_set_clear(camera, 2, mi_set_clear);  /* CameraClearFlags.SolidColor */
    }
}

extern void rr_int_log(const char* fmt, ...);
#endif

static uint64_t cl_brain(void);
static RR_V3 camera_rotate(RR_Q4 q, RR_V3 v) {
    const RR_V3 t = {2*(q.y*v.z-q.z*v.y), 2*(q.z*v.x-q.x*v.z), 2*(q.x*v.y-q.y*v.x)};
    return (RR_V3){v.x+q.w*t.x+q.y*t.z-q.z*t.y,
                   v.y+q.w*t.y+q.z*t.x-q.x*t.z,
                   v.z+q.w*t.z+q.x*t.y-q.y*t.x};
}
static RR_Q4 quat_mul(RR_Q4 a, RR_Q4 b) {
    return (RR_Q4){
        a.w * b.x + a.x * b.w + a.y * b.z - a.z * b.y,
        a.w * b.y - a.x * b.z + a.y * b.w + a.z * b.x,
        a.w * b.z + a.x * b.y - a.y * b.x + a.z * b.w,
        a.w * b.w - a.x * b.x - a.y * b.y - a.z * b.z
    };
}

static int camera_read_brain_state(uint64_t brain, RR_CAMERA* out, int update_lens) {
    if (!out || !PL(brain) || !class_named(rr_u64(brain), "CinemachineBrain")) return 0;
    unsigned char state_buf[0xE8];
    if (!rr_read(brain + RR_OFF_BRAIN_FOV, state_buf, sizeof(state_buf))) return 0;

    float fov = 0.0f;
    RR_V3 raw = { 0 }, cor = { 0 };
    RR_Q4 raw_rot = { 0 }, rot_cor = { 0 };
    memcpy(&fov, state_buf + 0x00, sizeof(fov));
    memcpy(&raw, state_buf + (RR_OFF_BRAIN_RAW_POS - RR_OFF_BRAIN_FOV), sizeof(raw));
    memcpy(&raw_rot, state_buf + (RR_OFF_BRAIN_RAW_ROT - RR_OFF_BRAIN_FOV), sizeof(raw_rot));
    memcpy(&cor, state_buf + (RR_OFF_BRAIN_POS_COR - RR_OFF_BRAIN_FOV), sizeof(cor));
    memcpy(&rot_cor, state_buf + (RR_OFF_BRAIN_ROT_COR - RR_OFF_BRAIN_FOV), sizeof(rot_cor));

    if (!isfinite(raw.x) || !isfinite(raw.y) || !isfinite(raw.z)) return 0;
    if (isfinite(cor.x) && isfinite(cor.y) && isfinite(cor.z) &&
        fabsf(cor.x) < 1000.0f && fabsf(cor.y) < 1000.0f && fabsf(cor.z) < 1000.0f) {
        raw.x += cor.x; raw.y += cor.y; raw.z += cor.z;
    }
    const float cnorm = rot_cor.x*rot_cor.x + rot_cor.y*rot_cor.y +
                        rot_cor.z*rot_cor.z + rot_cor.w*rot_cor.w;
    RR_Q4 final_rot = (cnorm > 0.99f && cnorm < 1.01f) ? quat_mul(raw_rot, rot_cor) : raw_rot;
    const float rnorm = final_rot.x*final_rot.x + final_rot.y*final_rot.y +
                        final_rot.z*final_rot.z + final_rot.w*final_rot.w;
    if (!isfinite(rnorm) || rnorm <= 0.90f || rnorm >= 1.10f) return 0;
    const float inv_rn = 1.0f / sqrtf(rnorm);
    final_rot.x *= inv_rn; final_rot.y *= inv_rn; final_rot.z *= inv_rn; final_rot.w *= inv_rn;

    out->pos = raw;
    out->rot = final_rot;
    out->right = camera_rotate(final_rot, (RR_V3){1.0f, 0.0f, 0.0f});
    out->up    = camera_rotate(final_rot, (RR_V3){0.0f, 1.0f, 0.0f});
    out->fwd   = camera_rotate(final_rot, (RR_V3){0.0f, 0.0f, 1.0f});

    if (update_lens && isfinite(fov) && fov > 10.0f && fov < 170.0f) {
        out->fov = fov;
        float lx = 0.0f, ly = 0.0f, sx = 0.0f, sy = 0.0f;
        int32_t mode_ovr = 0, gate_fit = 0;
        uint8_t phys_from_cam = state_buf[RR_OFF_BRAIN_PHYS_CAM - RR_OFF_BRAIN_FOV];
        memcpy(&mode_ovr, state_buf + (RR_OFF_BRAIN_MODE_OVR - RR_OFF_BRAIN_FOV), sizeof(mode_ovr));
        memcpy(&lx, state_buf + (RR_OFF_BRAIN_LENS_SHIFT - RR_OFF_BRAIN_FOV), sizeof(lx));
        memcpy(&ly, state_buf + (RR_OFF_BRAIN_LENS_SHIFT + 4u - RR_OFF_BRAIN_FOV), sizeof(ly));
        memcpy(&gate_fit, state_buf + (RR_OFF_BRAIN_GATE_FIT - RR_OFF_BRAIN_FOV), sizeof(gate_fit));
        memcpy(&sx, state_buf + (RR_OFF_BRAIN_SENSOR_SIZE - RR_OFF_BRAIN_FOV), sizeof(sx));
        memcpy(&sy, state_buf + (RR_OFF_BRAIN_SENSOR_SIZE + 4u - RR_OFF_BRAIN_FOV), sizeof(sy));
        int phys = (mode_ovr == 3) ? 1 : (mode_ovr == 0 && phys_from_cam != 0) ? 1 : 0;
        if (!phys && mode_ovr == 0) {
            uint64_t out_cam = rr_u64(brain + RR_OFF_BRAIN_OUTPUT_CAM);
            uint64_t native_cam = u_is(out_cam, "Camera") ? rr_u64(out_cam + 0x10) : 0;
            int32_t proj_mode = 0;
            if (PL(native_cam) && rr_read(native_cam + 0x504, &proj_mode, sizeof(proj_mode)) && proj_mode == 2)
                phys = 1;
        }
        if (phys && isfinite(lx) && isfinite(ly) && fabsf(lx) <= 2.0f && fabsf(ly) <= 2.0f) {
            out->physical_cam = 1;
            out->lens_shift_x = lx;
            out->lens_shift_y = ly;
            out->gate_fit = (gate_fit >= 0 && gate_fit <= 4) ? gate_fit : 0;
            if (isfinite(sx) && isfinite(sy) && sx > 1e-4f && sy > 1e-4f) {
                out->sensor_x = sx;
                out->sensor_y = sy;
            }
        } else {
            out->physical_cam = 0;
        }
    }
    return 1;
}

/* Refresh the displayed pose and blended lens right before painting so fast
 * vehicles stay locked to CinemachineBrain's live CameraState. */
int game_refresh_render_camera(RR_CAMERA* cam) {
    uint64_t model = g_cam_obj, world = g_world;
    if (!cam || !cam->valid || cam->model_source != model || !PL(model) || !PL(world)) return 0;

    const uint64_t brain = cl_brain();
    if (brain) {
        RR_CAMERA next = *cam;
        if (camera_read_brain_state(brain, &next, 1)) {
            float dx = next.pos.x - cam->pos.x, dy = next.pos.y - cam->pos.y, dz = next.pos.z - cam->pos.z;
            if (dx*dx + dy*dy + dz*dz <= 250000.0f && model == g_cam_obj && world == g_world) {
                *cam = next;
                return 1;
            }
        }
    }

    uint8_t buf[0x50];
    if (!rr_read(model + RR_OFF_CAM_POS, buf, sizeof(buf))) return 0;
    RR_CAMERA next = *cam;
    memcpy(&next.pos, buf, sizeof(RR_V3));
    memcpy(&next.rot, buf + (RR_OFF_CAM_ROT - RR_OFF_CAM_POS), sizeof(RR_Q4));
    memcpy(&next.fwd, buf + (RR_OFF_CAM_FWD - RR_OFF_CAM_POS), sizeof(RR_V3));
    memcpy(&next.right, buf + (RR_OFF_CAM_RIGHT - RR_OFF_CAM_POS), sizeof(RR_V3));
    memcpy(&next.up, buf + (RR_OFF_CAM_UP - RR_OFF_CAM_POS), sizeof(RR_V3));
    float fl = next.fwd.x*next.fwd.x + next.fwd.y*next.fwd.y + next.fwd.z*next.fwd.z;
    float rl = next.right.x*next.right.x + next.right.y*next.right.y + next.right.z*next.right.z;
    float ul = next.up.x*next.up.x + next.up.y*next.up.y + next.up.z*next.up.z;
    float fr = next.fwd.x*next.right.x + next.fwd.y*next.right.y + next.fwd.z*next.right.z;
    float fu = next.fwd.x*next.up.x + next.fwd.y*next.up.y + next.fwd.z*next.up.z;
    float ru = next.right.x*next.up.x + next.right.y*next.up.y + next.right.z*next.up.z;
    float dx = next.pos.x-cam->pos.x, dy = next.pos.y-cam->pos.y, dz = next.pos.z-cam->pos.z;
    if (!isfinite(next.pos.x) || !isfinite(next.pos.y) || !isfinite(next.pos.z) ||
        !isfinite(fl) || !isfinite(rl) || !isfinite(ul) ||
        fl < .81f || fl > 1.21f || rl < .81f || rl > 1.21f || ul < .81f || ul > 1.21f ||
        fabsf(fr) > .05f || fabsf(fu) > .05f || fabsf(ru) > .05f ||
        dx*dx + dy*dy + dz*dz > 3600.0f ||
        model != g_cam_obj || world != g_world) return 0;
    *cam = next;
    return 1;
}

/* Init. */

/* VAD discovery. */
/* Rebuild the region list from the target process before discovery.
 * Committed regions can be freed or reused during a session, so saved ranges
 * are search hints rather than proof that an address remains readable.
 */


static int list_regions(RR_HEAP* out, int max, uint64_t min_bytes) {
    uint64_t a = 0x10000ULL, hi = 0x7FFFFFFFFFFFULL;
    int n = 0;
    int fail = 0;
    while (a < hi && n < max) {
        RR_REGION r;
        if (!rr_query_region(a, &r)) {
            if (++fail >= 16) break;
            a += 0x10000;
            continue;
        }
        fail = 0;
        if (r.size == 0) break;
        if (r.state == 0x1000 && r.size >= min_bytes && (r.protect & 0x44)) {
            out[n].base = r.base;
            out[n].size = r.size;
            out[n].type = r.type;
            n++;
        }
        uint64_t next = r.base + r.size;
        if (next <= a) break;
        a = next;
    }
    return n;
}

static volatile LONG g_regions_busy;
static RR_HEAP g_regions_stage[RR_MAX_REGIONS];

static volatile DWORD g_last_regions_at;

static void find_heap_regions(void) {
    if (g_nregions > 0) {
        const DWORD rnow = GetTickCount();
        if (g_last_regions_at && (rnow - g_last_regions_at) < 5000u) return;
    }
    if (InterlockedCompareExchange(&g_regions_busy, 1, 0) != 0) {
        while (InterlockedCompareExchange(&g_regions_busy, 0, 0) != 0) Sleep(1);
        return;
    }
    const int staged = list_regions(g_regions_stage, RR_MAX_REGIONS, 1ULL << 12);
    if (staged > 0) {
        g_nregions = 0;
        MemoryBarrier();
        memcpy(g_regions, g_regions_stage, sizeof(RR_HEAP) * (size_t)staged);
        int heap_n = staged < RR_MAX_HEAP ? staged : RR_MAX_HEAP;
        memcpy(g_heap, g_regions_stage, sizeof(RR_HEAP) * (size_t)heap_n);
        g_nheap = heap_n;
        MemoryBarrier();
        g_nregions = staged;
        g_last_regions_at = GetTickCount();
    } else {
        g_nheap = 0;
        g_nregions = 0;
    }
    InterlockedExchange(&g_regions_busy, 0);
}

/* Parallel pattern scan inside one region (metadata strings). */
typedef struct {
    uint64_t lo, hi;
    const uint8_t* pat;
    int plen;
    volatile LONG found;
    uint64_t addr;
} PAT_CTX;

static DWORD WINAPI pat_thread(LPVOID p) {
    PAT_CTX* c = (PAT_CTX*)p;
    uint8_t buf[0x10000 + 128];
    unsigned chunks = 0;
    for (uint64_t a = c->lo; a < c->hi; a += 0x10000) {
        if (InterlockedCompareExchange(&c->found, 0, 0)) return 0;
        if ((++chunks & 63) == 0) Sleep(1);
        size_t n = (size_t)((c->hi - a) < 0x10000 ? (c->hi - a) : 0x10000);
        if (!rr_read(a, buf, n)) continue;
        for (size_t i = 0; i + (size_t)c->plen <= n; i++) {
            if (memcmp(buf + i, c->pat, (size_t)c->plen) != 0) continue;
            c->addr = a + i;
            InterlockedExchange(&c->found, 1);
            return 0;
        }
    }
    return 0;
}

static uint64_t scan_pattern(uint64_t base, uint64_t size, const uint8_t* pat, int plen) {
    if (size < (uint64_t)plen) return 0;
    PAT_CTX c[SCAN_THREADS];
    HANDLE th[SCAN_THREADS];
    uint64_t span = size / SCAN_THREADS;
    if (span < 0x10000) span = 0x10000;
    for (int i = 0; i < SCAN_THREADS; i++) {
        c[i].lo = base + span * (uint64_t)i;
        c[i].hi = (i == SCAN_THREADS - 1) ? base + size : base + span * (uint64_t)(i + 1);
        c[i].pat = pat;
        c[i].plen = plen;
        c[i].found = 0;
        c[i].addr = 0;
        th[i] = rr_thread_start(pat_thread, &c[i]);
    }
    /* A job that never started runs here; these contexts live on this stack
     * frame and a NULL handle in the wait set makes the wait fail instantly. */
    for (int i = 0; i < SCAN_THREADS; i++)
        if (!th[i]) pat_thread(&c[i]);
    for (int i = 0; i < SCAN_THREADS; i++)
        if (th[i] && WaitForSingleObject(th[i], INFINITE) != WAIT_OBJECT_0) pat_thread(&c[i]);
    uint64_t hit = 0;
    for (int i = 0; i < SCAN_THREADS; i++) {
        if (th[i]) CloseHandle(th[i]);
        if (c[i].found) hit = c[i].addr;
    }
    return hit;
}

/* Resolve an Il2CppClass without any cached address: scan the committed
 * regions for the class name string, then look for the class struct that
 * points at it. */
/* Class resolution. */
/* Resolve a class in three stages: collect name strings, collect candidate
 * class structures that reference them, then seek a plausible live instance.
 * These checks reduce false matches in metadata that repeats the same name.
 */

#define MAX_HITS 64
#define MAX_CANDS 16

static uint64_t g_hits[MAX_HITS];
static volatile LONG g_nhits;
static uint64_t g_cands[MAX_CANDS];
static int g_ncands;

typedef struct {
    const RR_HEAP* regions;
    int count;
    int start, stride;
    const uint8_t* pat;
    int plen;
} HIT_JOB;

/* One job per worker over a strided slice of the region list. Spawning and
 * waiting on SCAN_THREADS jobs for every region turned a class lookup into
 * tens of thousands of thread-pool round trips (70 s on a loaded session). */
static DWORD WINAPI hit_job_thread(LPVOID p) {
    HIT_JOB* j = (HIT_JOB*)p;
    uint8_t buf[0x10000 + 128];
    unsigned chunks = 0;
    for (int r = j->start; r < j->count; r += j->stride) {
        if (InterlockedCompareExchange(&g_nhits, 0, 0) >= MAX_HITS) return 0;
        const RR_HEAP* reg = &j->regions[r];
        if (reg->size < (1ULL << 20)) continue;
        for (uint64_t a = reg->base; a < reg->base + reg->size; a += 0x10000) {
            size_t n = (size_t)((reg->base + reg->size - a) < 0x10000
                                    ? (reg->base + reg->size - a) : 0x10000);
            if ((++chunks & 63) == 0) Sleep(1);
            if (!rr_read(a, buf, n)) continue;
            for (size_t i = 0; i + (size_t)j->plen <= n; i++) {
                if (memcmp(buf + i, j->pat, (size_t)j->plen) != 0) continue;
                LONG k = InterlockedIncrement(&g_nhits) - 1;
                if (k < MAX_HITS) g_hits[k] = a + i;
            }
            if (InterlockedCompareExchange(&g_nhits, 0, 0) >= MAX_HITS) return 0;
        }
    }
    return 0;
}

static void collect_hits(const char* name) {
    uint8_t pat[96];
    size_t len = strlen(name);
    if (len >= sizeof(pat)) return;
    memcpy(pat, name, len);
    g_nhits = 0;
    HIT_JOB jobs[SCAN_THREADS];
    HANDLE th[SCAN_THREADS];
    for (int i = 0; i < SCAN_THREADS; i++) {
        jobs[i].regions = g_regions;
        jobs[i].count = g_nregions;
        jobs[i].start = i;
        jobs[i].stride = SCAN_THREADS;
        jobs[i].pat = pat;
        jobs[i].plen = (int)len;
        th[i] = rr_thread_start(hit_job_thread, &jobs[i]);
    }
    for (int i = 0; i < SCAN_THREADS; i++)
        if (!th[i]) hit_job_thread(&jobs[i]);
    for (int i = 0; i < SCAN_THREADS; i++) {
        if (th[i]) {
            WaitForSingleObject(th[i], INFINITE);
            CloseHandle(th[i]);
        }
    }
}

static int is_hit(uint64_t v) {
    LONG n = g_nhits < MAX_HITS ? g_nhits : MAX_HITS;
    for (LONG i = 0; i < n; i++) if (g_hits[i] == v) return 1;
    return 0;
}

static void add_cand(uint64_t k) {
    for (int i = 0; i < g_ncands; i++) if (g_cands[i] == k) return;
    if (g_ncands < MAX_CANDS) g_cands[g_ncands++] = k;
}

/* One pass over the committed regions: any qword matching a name occurrence is
 * a potential Il2CppClass.name pointer. */
static void collect_candidates(const char* name) {
    g_ncands = 0;
    static uint8_t buf[0x10000];
    for (int r = 0; r < g_nregions && g_ncands < MAX_CANDS; r++) {
        uint64_t lo = g_regions[r].base, hi = lo + g_regions[r].size;
        if (g_regions[r].size < 0x1000) continue;
        for (uint64_t a = lo; a < hi; a += sizeof(buf)) {
            size_t sz = (size_t)((hi - a) < sizeof(buf) ? (hi - a) : sizeof(buf));
            if (!rr_read(a, buf, sz)) continue;
            for (size_t i = 0; i + 8 <= sz; i += 8) {
                uint64_t v;
                memcpy(&v, buf + i, 8);
                if (!is_hit(v)) continue;
                uint64_t k = a + i - 0x10;
                if (class_named(k, name)) add_cand(k);
            }
        }
    }
}

/* Accept candidates with a matching class word, a readable transform
 * pointer and finite coordinates. These are plausibility checks.
 */
static int probe_class(uint64_t klass) {
    static uint8_t buf[0x10000];
    const DWORD start = GetTickCount();
    for (int r = 0; r < g_nregions; r++) {
        if (r > 0 && (GetTickCount() - start) >= 1000u) break;
        if (g_regions[r].size < 0x1000) continue;
        if (g_regions[r].type && g_regions[r].type != 0x20000u) continue;
        uint64_t lo = g_regions[r].base, hi = lo + g_regions[r].size;
        for (uint64_t a = lo; a < hi; a += sizeof(buf)) {
            size_t sz = (size_t)((hi - a) < sizeof(buf) ? (hi - a) : sizeof(buf));
            if (!rr_read(a, buf, sz)) continue;
            for (size_t i = 0; i + 8 <= sz; i += 8) {
                uint64_t v;
                memcpy(&v, buf + i, 8);
                if (v != klass) continue;
                uint64_t obj = a + i;
                uint64_t tr = rr_u64(obj + RR_OFF_CHAR_TRANSFORM);
                if (!PL(tr)) continue;
                float f[6];
                if (!rr_read(tr + RR_OFF_CTM_X, f, sizeof(f))) continue;
                if (!isfinite(f[0]) || !isfinite(f[1]) || !isfinite(f[2])) continue;
                if (fabsf(f[0]) > 500000.0f || fabsf(f[1]) > 500000.0f || fabsf(f[2]) > 500000.0f) continue;
                return 1;
            }
        }
    }
    return 0;
}

/* Camera classes cannot be validated with the character probe: their fields are
 * floats, not a transform pointer. Probe with camera_validate instead. */
static int probe_camera_class(uint64_t klass) {
    static uint8_t buf[0x10000];
    const DWORD start = GetTickCount();
    for (int r = 0; r < g_nregions; r++) {
        if (r > 0 && (GetTickCount() - start) >= 1000u) break;
        if (g_regions[r].size < 0x1000) continue;
        if (g_regions[r].type && g_regions[r].type != 0x20000u) continue;
        uint64_t lo = g_regions[r].base, hi = lo + g_regions[r].size;
        for (uint64_t a = lo; a < hi; a += sizeof(buf)) {
            size_t sz = (size_t)((hi - a) < sizeof(buf) ? (hi - a) : sizeof(buf));
            if (!rr_read(a, buf, sz)) continue;
            for (size_t i = 0; i + 8 <= sz; i += 8) {
                uint64_t v;
                memcpy(&v, buf + i, 8);
                if (v != klass) continue;
                if (camera_validate(a + i)) return 1;
            }
        }
    }
    return 0;
}

static uint64_t resolve_camera_class(const char* name) {
    uint64_t api = resolve_class_api(name);
    if (api) return api;
    collect_hits(name);
    if (!g_nhits) return 0;
    collect_candidates(name);
    for (int i = 0; i < g_ncands; i++)
        if (probe_camera_class(g_cands[i])) return g_cands[i];
    return 0;
}

/* Class lookup through GameAssembly's own exported API. The name scan below
 * walks every committed region for the class-name string and then every region
 * again for a pointer to it; on a loaded client that is tens of seconds per
 * call, which is why a fresh injection sat on "BattleCharacterModel class not
 * found" for minutes. The domain/assembly/image calls return the same
 * Il2CppClass* in microseconds. */
typedef void*        (*RR_DOMAIN_GET)(void);
typedef const void* const* (*RR_DOMAIN_GET_ASM)(void*, size_t*);
typedef const void*  (*RR_ASM_IMAGE)(const void*);
typedef size_t       (*RR_IMAGE_CLASS_COUNT)(const void*);
typedef const void*  (*RR_IMAGE_CLASS)(const void*, size_t);
typedef const void*  (*RR_CLASS_FROM_NAME)(const void*, const char*, const char*);

static size_t safe_image_class_count(RR_IMAGE_CLASS_COUNT fn, const void* image) {
    if (!fn || !image) return 0;
    __try {
        return fn(image);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

static uint64_t safe_image_class(RR_IMAGE_CLASS fn, const void* image, size_t idx) {
    if (!fn || !image) return 0;
    __try {
        return (uint64_t)(uintptr_t)fn(image, idx);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

static uint64_t safe_class_from_name(RR_CLASS_FROM_NAME fn, const void* image,
                                     const char* ns, const char* name) {
    if (!fn || !image || !ns || !name) return 0;
    __try {
        return (uint64_t)(uintptr_t)fn(image, ns, name);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

static uint64_t resolve_class_api(const char* name) {
    if (!name || !*name) return 0;
    static struct { char name[64]; uint64_t klass; DWORD at; } rca_cache[32];
    static int rca_count;
    static volatile LONG rca_lock;
    const DWORD now_tick = GetTickCount();
    while (InterlockedCompareExchange(&rca_lock, 1, 0) != 0) SwitchToThread();
    for (int i = 0; i < rca_count; ++i) {
        if (strcmp(rca_cache[i].name, name) == 0) {
            if (rca_cache[i].klass) {
                const uint64_t hit = rca_cache[i].klass;
                InterlockedExchange(&rca_lock, 0);
                return hit;
            }
            if ((now_tick - rca_cache[i].at) < 5000u) {
                InterlockedExchange(&rca_lock, 0);
                return 0;
            }
            break;
        }
    }
    InterlockedExchange(&rca_lock, 0);
    HMODULE ga = g_module ? (HMODULE)(uintptr_t)g_module : GetModuleHandleA("GameAssembly.dll");
    if (!ga) return 0;
    typedef const void* (*OPEN_ASM)(void*, const char*);
    RR_DOMAIN_GET domain_get = (RR_DOMAIN_GET)(void*)GetProcAddress(ga, "il2cpp_domain_get");
    OPEN_ASM open_asm = (OPEN_ASM)(void*)GetProcAddress(ga, "il2cpp_domain_assembly_open");
    RR_DOMAIN_GET_ASM get_asms = (RR_DOMAIN_GET_ASM)(void*)GetProcAddress(ga, "il2cpp_domain_get_assemblies");
    RR_ASM_IMAGE asm_image = (RR_ASM_IMAGE)(void*)GetProcAddress(ga, "il2cpp_assembly_get_image");
    RR_IMAGE_CLASS_COUNT img_count = (RR_IMAGE_CLASS_COUNT)(void*)GetProcAddress(ga, "il2cpp_image_get_class_count");
    RR_IMAGE_CLASS img_class = (RR_IMAGE_CLASS)(void*)GetProcAddress(ga, "il2cpp_image_get_class");
    RR_CLASS_FROM_NAME from_name = (RR_CLASS_FROM_NAME)(void*)GetProcAddress(ga, "il2cpp_class_from_name");
    if (!domain_get || !asm_image || (!img_class && !from_name)) return 0;
    void* domain = domain_get();
    if (!domain) return 0;
    /* Image traversal allocates on first touch; attach only for this call so
     * worker threads detach cleanly before returning to the OS pool. */
    void* attached = rr_il2cpp_enter(ga, domain);
    uint64_t found_cls = 0;

    static const char* const spaces[] = {
        "",
        "UnityEngine",
        "Models.Models.BattleCharacter",
        "Models.Models.WorldEntities",
        "Models.Models.Game",
        "Models.Models.Battle",
        "Models.Models",
        "Models.ReferencesProject.Descriptions.Weapon",
        "Models.References.Weapon",
        "Game.Battle.EntityModel.BattleCharacter.Weapon",
        "Game.Battle.Entities.Player.Camera",
        "Game.Battle",
        "Game",
        "Utils.SoftwareOcclusionCulling",
        "Utils.SkySystem",
        "Cinemachine",
        "Roblox"
    };
    static const char* const priority_asms[] = {
        "Models", "Battle", "Game", "Global", "Cinemachine",
        "UnityEngine.CoreModule", "UnityEngine.AnimationModule",
        "SoftwareOcclusionCulling", "SkySystem"
    };

    /* Fast O(1) namespace lookup first so unrelated assemblies/types are not touched. */
    if (from_name && open_asm) {
        for (size_t i = 0; i < sizeof priority_asms / sizeof priority_asms[0] && !found_cls; ++i) {
            const void* ma = NULL;
            const void* image = NULL;
            __try {
                ma = open_asm(domain, priority_asms[i]);
                image = ma ? asm_image(ma) : NULL;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                image = NULL;
            }
            if (!image) continue;
            for (size_t n = 0; n < sizeof spaces / sizeof spaces[0]; ++n) {
                const uint64_t k = safe_class_from_name(from_name, image, spaces[n], name);
                if (class_named(k, name)) { found_cls = k; break; }
            }
        }
    }

    if (!found_cls && get_asms) {
        size_t count = 0;
        const void* const* asms = NULL;
        __try {
            asms = get_asms(domain, &count);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            asms = NULL;
            count = 0;
        }
        if (asms && count >= 1 && count <= 4096) {
            if (from_name) {
                for (size_t a = 0; a < count && !found_cls; ++a) {
                    if (!asms[a]) continue;
                    const void* image = NULL;
                    __try { image = asm_image(asms[a]); } __except (EXCEPTION_EXECUTE_HANDLER) { image = NULL; }
                    if (!image) continue;
                    for (size_t n = 0; n < sizeof spaces / sizeof spaces[0]; ++n) {
                        const uint64_t k = safe_class_from_name(from_name, image, spaces[n], name);
                        if (class_named(k, name)) { found_cls = k; break; }
                    }
                }
            }
            if (!found_cls && img_count && img_class && (PL(g_world) || PL(g_battle))) {
                typedef const char* (*IMAGE_NAME_FN)(const void*);
                const IMAGE_NAME_FN img_name_fn = (IMAGE_NAME_FN)(void*)GetProcAddress(ga, "il2cpp_image_get_name");
                for (size_t a = 0; a < count && !found_cls; ++a) {
                    if (!asms[a]) continue;
                    const void* image = NULL;
                    __try { image = asm_image(asms[a]); } __except (EXCEPTION_EXECUTE_HANDLER) { image = NULL; }
                    if (!image) continue;
                    if (img_name_fn) {
                        const char* iname = NULL;
                        __try { iname = img_name_fn(image); } __except (EXCEPTION_EXECUTE_HANDLER) { iname = NULL; }
                        if (iname && (!_strnicmp(iname, "mscorlib", 8) || !_strnicmp(iname, "System", 6) ||
                                      !_strnicmp(iname, "UnityEngine", 11) || !_strnicmp(iname, "Unity.", 6) ||
                                      !_strnicmp(iname, "Mono.", 5) || !_strnicmp(iname, "Sentry", 6) ||
                                      !_strnicmp(iname, "Epic", 4) || !_strnicmp(iname, "Newtonsoft", 10) ||
                                      !_strnicmp(iname, "Microsoft", 9) || !_strnicmp(iname, "netstandard", 11)))
                            continue;
                    }
                    const size_t classes = safe_image_class_count(img_count, image);
                    if (classes > 200000) continue;
                    for (size_t c = 0; c < classes; ++c) {
                        const uint64_t k = safe_image_class(img_class, image, c);
                        if (class_named(k, name)) { found_cls = k; break; }
                    }
                }
            }
        }
    }
    rr_il2cpp_leave(ga, attached);
    while (InterlockedCompareExchange(&rca_lock, 1, 0) != 0) SwitchToThread();
    int slot = -1;
    for (int i = 0; i < rca_count; ++i) {
        if (strcmp(rca_cache[i].name, name) == 0) { slot = i; break; }
    }
    if (slot < 0 && rca_count < (int)_countof(rca_cache)) {
        slot = rca_count++;
        strncpy(rca_cache[slot].name, name, sizeof(rca_cache[slot].name) - 1);
        rca_cache[slot].name[sizeof(rca_cache[slot].name) - 1] = 0;
    }
    if (slot >= 0) {
        rca_cache[slot].klass = found_cls;
        rca_cache[slot].at = now_tick;
    }
    InterlockedExchange(&rca_lock, 0);
    return found_cls;
}

static uint64_t rr_dyn_find_class(const char* asm_name, const char* ns, const char* name) {
    HMODULE ga = g_module ? (HMODULE)(uintptr_t)g_module : GetModuleHandleA("GameAssembly.dll");
    if (!ga || !name) return 0;
    if (!ns) return resolve_class_api(name);
    typedef const void* (*OPEN_ASM)(void*, const char*);
    const RR_DOMAIN_GET domain_get = (RR_DOMAIN_GET)(void*)GetProcAddress(ga, "il2cpp_domain_get");
    const OPEN_ASM open_asm = (OPEN_ASM)(void*)GetProcAddress(ga, "il2cpp_domain_assembly_open");
    const RR_DOMAIN_GET_ASM get_asms = (RR_DOMAIN_GET_ASM)(void*)GetProcAddress(ga, "il2cpp_domain_get_assemblies");
    const RR_ASM_IMAGE asm_image = (RR_ASM_IMAGE)(void*)GetProcAddress(ga, "il2cpp_assembly_get_image");
    const RR_CLASS_FROM_NAME from_name = (RR_CLASS_FROM_NAME)(void*)GetProcAddress(ga, "il2cpp_class_from_name");
    if (!domain_get || !asm_image || !from_name) return 0;
    void* domain = domain_get();
    if (!domain) return 0;
    void* attached = rr_il2cpp_enter(ga, domain);
    uint64_t found = 0;
    __try {
        if (asm_name && *asm_name && open_asm) {
            const void* ma = open_asm(domain, asm_name);
            const void* img = ma ? asm_image(ma) : NULL;
            if (img) found = (uint64_t)(uintptr_t)from_name(img, ns, name);
        }
        if (!found && get_asms) {
            size_t count = 0;
            const void* const* asms = get_asms(domain, &count);
            if (asms && count >= 1 && count <= 4096) {
                for (size_t a = 0; a < count && !found; ++a) {
                    if (!asms[a]) continue;
                    const void* img = asm_image(asms[a]);
                    if (img) found = (uint64_t)(uintptr_t)from_name(img, ns, name);
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { found = 0; }
    rr_il2cpp_leave(ga, attached);
    return PL(found) ? found : 0;
}

static uint32_t rr_ga_image_size(HMODULE ga) {
    const uint64_t base = (uint64_t)(uintptr_t)ga;
    const uint32_t pe = (uint32_t)rr_i32(base + 0x3Cu);
    if (pe < 0x40u || pe > 0x1000u) return 0;
    const uint32_t sz = (uint32_t)rr_i32(base + pe + 0x50u);
    return sz >= 0x10000u ? sz : 0;
}

static uintptr_t rr_il2cpp_method(const char* asm_name, const char* ns, const char* cls_name,
                                  const char* method_name, int argc, const char* p0_class) {
    HMODULE ga = g_module ? (HMODULE)(uintptr_t)g_module : GetModuleHandleA("GameAssembly.dll");
    if (!ga || !cls_name || !method_name) return 0;
    const uint32_t mod_size = rr_ga_image_size(ga);
    const uint64_t klass = rr_dyn_find_class(asm_name, ns, cls_name);
    if (!klass || !mod_size) return 0;

    typedef const void* (*CLS_METH_NAME)(const void*, const char*, int);
    typedef const void* (*CLS_METHODS)(const void*, void**);
    typedef const char* (*METH_NAME)(const void*);
    typedef uint32_t    (*METH_ARGC)(const void*);
    typedef const void* (*METH_PARAM)(const void*, uint32_t);
    typedef const void* (*CLS_FROM_TYPE)(const void*);
    typedef uint8_t     (*METH_IS_GEN)(const void*);
    const CLS_METH_NAME get_m = (CLS_METH_NAME)(void*)GetProcAddress(ga, "il2cpp_class_get_method_from_name");
    const CLS_METHODS get_ms = (CLS_METHODS)(void*)GetProcAddress(ga, "il2cpp_class_get_methods");
    const METH_NAME m_name = (METH_NAME)(void*)GetProcAddress(ga, "il2cpp_method_get_name");
    const METH_ARGC m_argc = (METH_ARGC)(void*)GetProcAddress(ga, "il2cpp_method_get_param_count");
    const METH_PARAM m_param = (METH_PARAM)(void*)GetProcAddress(ga, "il2cpp_method_get_param");
    const CLS_FROM_TYPE cls_from_type = (CLS_FROM_TYPE)(void*)GetProcAddress(ga, "il2cpp_class_from_il2cpp_type");
    const METH_IS_GEN m_is_gen = (METH_IS_GEN)(void*)GetProcAddress(ga, "il2cpp_method_is_generic");

    uintptr_t fn = 0;
    __try {
        if (!p0_class && get_m) {
            const void* m = get_m((const void*)(uintptr_t)klass, method_name, argc);
            if (m && (!m_is_gen || !m_is_gen(m))) {
                fn = *(const uintptr_t*)m;
            }
        }
        if (!fn && get_ms && m_name && m_argc) {
            void* iter = NULL;
            const void* m = NULL;
            while ((m = get_ms((const void*)(uintptr_t)klass, &iter)) != NULL) {
                if (m_is_gen && m_is_gen(m)) continue;
                const char* mn = m_name(m);
                if (!mn || strcmp(mn, method_name) != 0) continue;
                if (argc >= 0 && (int)m_argc(m) != argc) continue;
                if (p0_class) {
                    if (argc < 1 || !m_param || !cls_from_type) continue;
                    const void* pt = m_param(m, 0);
                    const uint64_t pk = pt ? (uint64_t)(uintptr_t)cls_from_type(pt) : 0;
                    if (!class_named(pk, p0_class)) continue;
                }
                fn = *(const uintptr_t*)m;
                if (fn) break;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        fn = 0;
    }
    const uintptr_t base = (uintptr_t)ga;
    if (fn < base || fn >= base + mod_size) return 0;
    return fn;
}

typedef struct {
    const char* asm_name;
    const char* ns;
    const char* cls;
    const char* method;
    int         argc;
    const char* p0;
} RR_DYN_SPEC;

static const RR_DYN_SPEC g_dyn_specs[DYN_COUNT] = {
    [DYN_CURSOR_ADD]          = { NULL, "Core", "CursorLockModel", "Add", 2, NULL },
    [DYN_CURSOR_REMOVE]       = { NULL, "Core", "CursorLockModel", "Remove", 1, NULL },
    [DYN_ROT_SET_ROTATION]    = { NULL, "Game.Battle.EntityModel.Player", "PlayerRotationInputModel", "SetRotation", 3, NULL },
    [DYN_BIM_SET_LOOK]        = { NULL, "Models.Prediction.BattleInput", "BattleInputModel", "set_LookDirection", 1, NULL },
    [DYN_BRAIN_PROCESS_ACTIVE]= { NULL, "Cinemachine", "CinemachineBrain", "ProcessActiveCamera", 1, NULL },
    [DYN_BRAIN_PUSH_STATE]    = { NULL, "Cinemachine", "CinemachineBrain", "PushStateToUnityCamera", 1, NULL },
    [DYN_BRAIN_LATE_UPDATE]   = { NULL, "Cinemachine", "CinemachineBrain", "LateUpdate", 0, NULL },
    [DYN_BRAIN_MANUAL_UPDATE] = { NULL, "Cinemachine", "CinemachineBrain", "ManualUpdate", 0, NULL },
    [DYN_BRAIN_UPDATER_UPDATE]= { NULL, "Game.Battle.UiUpdater", "CameraBrainUpdater", "Update", 0, NULL },
    [DYN_BRAIN_OUTPUT_CAMERA] = { NULL, "Cinemachine", "CinemachineBrain", "get_OutputCamera", 0, NULL },
    [DYN_CAM_GET_MAIN]        = { "UnityEngine.CoreModule", "UnityEngine", "Camera", "get_main", 0, NULL },
    [DYN_SHOT_GET_POS]        = { NULL, "Models.Models.ShotArgs", "ShotArgsModel", "get_Position", 0, NULL },
    [DYN_SHOT_GET_DIR]        = { NULL, "Models.Models.ShotArgs", "ShotArgsModel", "get_Direction", 0, NULL },
    [DYN_OBJ_FIND_FIRST]      = { "UnityEngine.CoreModule", "UnityEngine", "Object", "FindFirstObjectByType", 1, "Type" },
    [DYN_OBJ_EXISTS]          = { "UnityEngine.CoreModule", "UnityEngine", "Object", "op_Implicit", 1, NULL },
    [DYN_OBJ_INSTANTIATE]     = { "UnityEngine.CoreModule", "UnityEngine", "Object", "Instantiate", 1, "Object" },
    [DYN_OBJ_DESTROY]         = { "UnityEngine.CoreModule", "UnityEngine", "Object", "Destroy", 1, NULL },
    [DYN_OBJ_SET_NAME]        = { "UnityEngine.CoreModule", "UnityEngine", "Object", "set_name", 1, NULL },
    [DYN_OBJ_GET_NAME]        = { "UnityEngine.CoreModule", "UnityEngine", "Object", "get_name", 0, NULL },
    [DYN_CAM_GET_FOV]         = { "UnityEngine.CoreModule", "UnityEngine", "Camera", "get_fieldOfView", 0, NULL },
    [DYN_CAM_GET_BG]          = { "UnityEngine.CoreModule", "UnityEngine", "Camera", "get_backgroundColor", 0, NULL },
    [DYN_CAM_SET_BG]          = { "UnityEngine.CoreModule", "UnityEngine", "Camera", "set_backgroundColor", 1, NULL },
    [DYN_CAM_GET_CLEAR]       = { "UnityEngine.CoreModule", "UnityEngine", "Camera", "get_clearFlags", 0, NULL },
    [DYN_CAM_SET_CLEAR]       = { "UnityEngine.CoreModule", "UnityEngine", "Camera", "set_clearFlags", 1, NULL },
    [DYN_RS_GET_FOG]          = { "UnityEngine.CoreModule", "UnityEngine", "RenderSettings", "get_fog", 0, NULL },
    [DYN_RS_SET_FOG]          = { "UnityEngine.CoreModule", "UnityEngine", "RenderSettings", "set_fog", 1, NULL },
    [DYN_RS_GET_SUN]          = { "UnityEngine.CoreModule", "UnityEngine", "RenderSettings", "get_sun", 0, NULL },
    [DYN_LIGHT_GET_INTENSITY] = { "UnityEngine.CoreModule", "UnityEngine", "Light", "get_intensity", 0, NULL },
    [DYN_LIGHT_SET_INTENSITY] = { "UnityEngine.CoreModule", "UnityEngine", "Light", "set_intensity", 1, NULL },
    [DYN_COMP_GET_GO]         = { "UnityEngine.CoreModule", "UnityEngine", "Component", "get_gameObject", 0, NULL },
    [DYN_COMP_GET_TR]         = { "UnityEngine.CoreModule", "UnityEngine", "Component", "get_transform", 0, NULL },
    [DYN_COMP_GET_CHILD]      = { "UnityEngine.CoreModule", "UnityEngine", "Component", "GetComponentInChildren", 2, "Type" },
    [DYN_TR_GET_POS]          = { "UnityEngine.CoreModule", "UnityEngine", "Transform", "get_position", 0, NULL },
    [DYN_TR_GET_ROT]          = { "UnityEngine.CoreModule", "UnityEngine", "Transform", "get_rotation", 0, NULL },
    [DYN_TR_SET_POS_ROT]      = { "UnityEngine.CoreModule", "UnityEngine", "Transform", "SetPositionAndRotation", 2, NULL },
    [DYN_TR_SET_POS]          = { "UnityEngine.CoreModule", "UnityEngine", "Transform", "set_position", 1, NULL },
    [DYN_TR_SET_ROT]          = { "UnityEngine.CoreModule", "UnityEngine", "Transform", "set_rotation", 1, NULL },
    [DYN_TR_SET_PARENT]       = { "UnityEngine.CoreModule", "UnityEngine", "Transform", "SetParent", 2, NULL },
    [DYN_GO_GET_TR]           = { "UnityEngine.CoreModule", "UnityEngine", "GameObject", "get_transform", 0, NULL },
    [DYN_GO_CTOR_NAME]        = { "UnityEngine.CoreModule", "UnityEngine", "GameObject", ".ctor", 1, "String" },
    [DYN_GO_ADD_COMP]         = { "UnityEngine.CoreModule", "UnityEngine", "GameObject", "AddComponent", 1, "Type" },
    [DYN_GO_GET_CHILDREN]     = { "UnityEngine.CoreModule", "UnityEngine", "GameObject", "GetComponentsInChildren", 2, "Type" },
    [DYN_GO_ACTIVE_HIER]      = { "UnityEngine.CoreModule", "UnityEngine", "GameObject", "get_activeInHierarchy", 0, NULL },
    [DYN_BEHAV_GET_EN]        = { "UnityEngine.CoreModule", "UnityEngine", "Behaviour", "get_enabled", 0, NULL },
    [DYN_BEHAV_SET_EN]        = { "UnityEngine.CoreModule", "UnityEngine", "Behaviour", "set_enabled", 1, NULL },
    [DYN_REND_GET_SHARED_MAT] = { "UnityEngine.CoreModule", "UnityEngine", "Renderer", "get_sharedMaterial", 0, NULL },
    [DYN_REND_GET_SHARED_MATS]= { "UnityEngine.CoreModule", "UnityEngine", "Renderer", "get_sharedMaterials", 0, NULL },
    [DYN_REND_SET_SHARED_MAT] = { "UnityEngine.CoreModule", "UnityEngine", "Renderer", "set_sharedMaterial", 1, NULL },
    [DYN_REND_SET_SHARED_MATS]= { "UnityEngine.CoreModule", "UnityEngine", "Renderer", "set_sharedMaterials", 1, NULL },
    [DYN_REND_GET_FORCE_OFF]  = { "UnityEngine.CoreModule", "UnityEngine", "Renderer", "get_forceRenderingOff", 0, NULL },
    [DYN_REND_SET_FORCE_OFF]  = { "UnityEngine.CoreModule", "UnityEngine", "Renderer", "set_forceRenderingOff", 1, NULL },
    [DYN_REND_GET_EN]         = { "UnityEngine.CoreModule", "UnityEngine", "Renderer", "get_enabled", 0, NULL },
    [DYN_REND_SET_EN]         = { "UnityEngine.CoreModule", "UnityEngine", "Renderer", "set_enabled", 1, NULL },
    [DYN_REND_GET_SHADOW]     = { "UnityEngine.CoreModule", "UnityEngine", "Renderer", "get_shadowCastingMode", 0, NULL },
    [DYN_REND_SET_SHADOW]     = { "UnityEngine.CoreModule", "UnityEngine", "Renderer", "set_shadowCastingMode", 1, NULL },
    [DYN_REND_SET_ALLOW_OCC]  = { "UnityEngine.CoreModule", "UnityEngine", "Renderer", "set_allowOcclusionWhenDynamic", 1, NULL },
    [DYN_SMR_SET_OFFSCREEN]   = { "UnityEngine.CoreModule", "UnityEngine", "SkinnedMeshRenderer", "set_updateWhenOffscreen", 1, NULL },
    [DYN_SMR_GET_MESH]        = { "UnityEngine.CoreModule", "UnityEngine", "SkinnedMeshRenderer", "get_sharedMesh", 0, NULL },
    [DYN_SMR_SET_MESH]        = { "UnityEngine.CoreModule", "UnityEngine", "SkinnedMeshRenderer", "set_sharedMesh", 1, NULL },
    [DYN_ANIM_SET_CULL]       = { "UnityEngine.AnimationModule", "UnityEngine", "Animator", "set_cullingMode", 1, NULL },
    [DYN_SHADER_FIND]         = { "UnityEngine.CoreModule", "UnityEngine", "Shader", "Find", 1, NULL },
    [DYN_MAT_CTOR_SHADER]     = { "UnityEngine.CoreModule", "UnityEngine", "Material", ".ctor", 1, "Shader" },
    [DYN_MAT_GET_SHADER]      = { "UnityEngine.CoreModule", "UnityEngine", "Material", "get_shader", 0, NULL },
    [DYN_MAT_HAS_PROP]        = { "UnityEngine.CoreModule", "UnityEngine", "Material", "HasProperty", 1, "String" },
    [DYN_MAT_SET_TEX]         = { "UnityEngine.CoreModule", "UnityEngine", "Material", "SetTexture", 2, "String" },
    [DYN_MAT_SET_COLOR]       = { "UnityEngine.CoreModule", "UnityEngine", "Material", "SetColor", 2, "String" },
    [DYN_MAT_SET_FLOAT]       = { "UnityEngine.CoreModule", "UnityEngine", "Material", "SetFloat", 2, "String" },
    [DYN_MAT_SET_INT]         = { "UnityEngine.CoreModule", "UnityEngine", "Material", "SetInt", 2, "String" },
    [DYN_MAT_ENABLE_KW]       = { "UnityEngine.CoreModule", "UnityEngine", "Material", "EnableKeyword", 1, "String" },
    [DYN_MAT_DISABLE_KW]      = { "UnityEngine.CoreModule", "UnityEngine", "Material", "DisableKeyword", 1, "String" },
    [DYN_MAT_SET_TAG]         = { "UnityEngine.CoreModule", "UnityEngine", "Material", "SetOverrideTag", 2, "String" },
    [DYN_MAT_SET_QUEUE]       = { "UnityEngine.CoreModule", "UnityEngine", "Material", "set_renderQueue", 1, NULL },
    [DYN_MESH_CTOR]           = { "UnityEngine.CoreModule", "UnityEngine", "Mesh", ".ctor", 0, NULL },
    [DYN_MESH_SET_VERTS]      = { "UnityEngine.CoreModule", "UnityEngine", "Mesh", "set_vertices", 1, NULL },
    [DYN_MESH_SET_NORMS]      = { "UnityEngine.CoreModule", "UnityEngine", "Mesh", "set_normals", 1, NULL },
    [DYN_MESH_SET_UV]         = { "UnityEngine.CoreModule", "UnityEngine", "Mesh", "set_uv", 1, NULL },
    [DYN_MESH_SET_TRIS]       = { "UnityEngine.CoreModule", "UnityEngine", "Mesh", "set_triangles", 1, NULL },
    [DYN_MESH_RECALC_BOUNDS]  = { "UnityEngine.CoreModule", "UnityEngine", "Mesh", "RecalculateBounds", 0, NULL },
    [DYN_MF_SET_MESH]         = { "UnityEngine.CoreModule", "UnityEngine", "MeshFilter", "set_sharedMesh", 1, NULL },
    [DYN_MF_GET_MESH]         = { "UnityEngine.CoreModule", "UnityEngine", "MeshFilter", "get_sharedMesh", 0, NULL },
    [DYN_MESH_GET_VCOUNT]     = { "UnityEngine.CoreModule", "UnityEngine", "Mesh", "get_vertexCount", 0, NULL },
    [DYN_MESH_GET_READABLE]   = { "UnityEngine.CoreModule", "UnityEngine", "Mesh", "get_isReadable", 0, NULL },
    [DYN_MESH_GET_SUBCOUNT]   = { "UnityEngine.CoreModule", "UnityEngine", "Mesh", "get_subMeshCount", 0, NULL },
    [DYN_MESH_GET_TOPOLOGY]   = { "UnityEngine.CoreModule", "UnityEngine", "Mesh", "GetTopology", 1, NULL },
    [DYN_MESH_GET_INDICES]    = { "UnityEngine.CoreModule", "UnityEngine", "Mesh", "GetIndices", 1, NULL },
    [DYN_MESH_SET_INDICES]    = { "UnityEngine.CoreModule", "UnityEngine", "Mesh", "SetIndices", 3, NULL },
    [DYN_TEX2D_CTOR]          = { "UnityEngine.CoreModule", "UnityEngine", "Texture2D", ".ctor", 2, NULL },
    [DYN_TEX2D_WHITE]         = { "UnityEngine.CoreModule", "UnityEngine", "Texture2D", "get_whiteTexture", 0, NULL },
    [DYN_IMG_LOAD]            = { "UnityEngine.ImageConversionModule", "UnityEngine", "ImageConversion", "LoadImage", 2, NULL },
    [DYN_CAM_GET_ASPECT]      = { "UnityEngine.CoreModule", "UnityEngine", "Camera", "get_aspect", 0, NULL },
    [DYN_CAM_SET_ASPECT]      = { "UnityEngine.CoreModule", "UnityEngine", "Camera", "set_aspect", 1, NULL },
    [DYN_RS_GET_AMBIENT]      = { "UnityEngine.CoreModule", "UnityEngine", "RenderSettings", "get_ambientIntensity", 0, NULL },
    [DYN_RS_SET_AMBIENT]      = { "UnityEngine.CoreModule", "UnityEngine", "RenderSettings", "set_ambientIntensity", 1, NULL },
};

static volatile LONG64 g_dyn_ptrs[DYN_COUNT];
static volatile LONG64 g_dyn_method_infos[DYN_COUNT];
static volatile DWORD  g_dyn_miss_at[DYN_COUNT];

static uintptr_t rr_dyn(int id) {
    if (id < 0 || id >= DYN_COUNT) return 0;
    const uintptr_t cached = (uintptr_t)InterlockedCompareExchange64(&g_dyn_ptrs[id], 0, 0);
    if (cached) return cached;
    const DWORD now = GetTickCount();
    const DWORD last = g_dyn_miss_at[id];
    if (last && (now - last) < 1000u) return 0;
    const RR_DYN_SPEC* sp = &g_dyn_specs[id];
    uintptr_t fn = 0;
    const void* info = NULL;
    HMODULE ga = g_module ? (HMODULE)(uintptr_t)g_module : GetModuleHandleA("GameAssembly.dll");
    const uint32_t mod_size = ga ? rr_ga_image_size(ga) : 0;
    const uint64_t klass = (ga && mod_size && sp->cls && sp->method)
        ? rr_dyn_find_class(sp->asm_name, sp->ns, sp->cls) : 0;
    if (klass) {
        typedef const void* (*CLS_METH_NAME)(const void*, const char*, int);
        typedef const void* (*CLS_METHODS)(const void*, void**);
        typedef const char* (*METH_NAME)(const void*);
        typedef uint32_t    (*METH_ARGC)(const void*);
        typedef const void* (*METH_PARAM)(const void*, uint32_t);
        typedef const void* (*CLS_FROM_TYPE)(const void*);
        typedef uint8_t     (*METH_IS_GEN)(const void*);
        const CLS_METH_NAME get_m = (CLS_METH_NAME)(void*)GetProcAddress(ga, "il2cpp_class_get_method_from_name");
        const CLS_METHODS get_ms = (CLS_METHODS)(void*)GetProcAddress(ga, "il2cpp_class_get_methods");
        const METH_NAME m_name = (METH_NAME)(void*)GetProcAddress(ga, "il2cpp_method_get_name");
        const METH_ARGC m_argc = (METH_ARGC)(void*)GetProcAddress(ga, "il2cpp_method_get_param_count");
        const METH_PARAM m_param = (METH_PARAM)(void*)GetProcAddress(ga, "il2cpp_method_get_param");
        const CLS_FROM_TYPE cls_from_type = (CLS_FROM_TYPE)(void*)GetProcAddress(ga, "il2cpp_class_from_il2cpp_type");
        const METH_IS_GEN m_is_gen = (METH_IS_GEN)(void*)GetProcAddress(ga, "il2cpp_method_is_generic");
        __try {
            if (!sp->p0 && get_m) {
                const void* m = get_m((const void*)(uintptr_t)klass, sp->method, sp->argc);
                if (m && (!m_is_gen || !m_is_gen(m))) {
                    info = m;
                    fn = *(const uintptr_t*)m;
                }
            }
            if (!fn && get_ms && m_name && m_argc) {
                void* iter = NULL;
                const void* m = NULL;
                while ((m = get_ms((const void*)(uintptr_t)klass, &iter)) != NULL) {
                    if (m_is_gen && m_is_gen(m)) continue;
                    const char* mn = m_name(m);
                    if (!mn || strcmp(mn, sp->method) != 0) continue;
                    if (sp->argc >= 0 && (int)m_argc(m) != sp->argc) continue;
                    if (sp->p0) {
                        if (sp->argc < 1 || !m_param || !cls_from_type) continue;
                        const void* pt = m_param(m, 0);
                        const uint64_t pk = pt ? (uint64_t)(uintptr_t)cls_from_type(pt) : 0;
                        if (!class_named(pk, sp->p0)) continue;
                    }
                    info = m;
                    fn = *(const uintptr_t*)m;
                    if (fn) break;
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            fn = 0;
            info = NULL;
        }
        const uintptr_t base = (uintptr_t)ga;
        if (fn < base || fn >= base + mod_size) { fn = 0; info = NULL; }
    }
    if (fn) {
        if (info) InterlockedExchange64(&g_dyn_method_infos[id], (LONG64)(uintptr_t)info);
        InterlockedExchange64(&g_dyn_ptrs[id], (LONG64)fn);
        return fn;
    }
    g_dyn_miss_at[id] = now ? now : 1u;
    return 0;
}

static const void* rr_dyn_method_info(int id) {
    if (id < 0 || id >= DYN_COUNT) return NULL;
    if (!rr_dyn(id)) return NULL;
    return (const void*)(uintptr_t)InterlockedCompareExchange64(&g_dyn_method_infos[id], 0, 0);
}

static uint64_t rr_dyn_static_class(uint64_t* cache, DWORD* miss_at, uint32_t hint_rva, const char* name) {
    if (*cache && class_named(*cache, name)) return *cache;
    *cache = 0;
    if (hint_rva && g_module) {
        const uint64_t k = rr_u64(g_module + hint_rva);
        if (class_named(k, name)) {
            *cache = k;
            return k;
        }
    }
    const DWORD now = GetTickCount();
    if (*miss_at && (now - *miss_at) < 1000u) return 0;
    const uint64_t k = resolve_class_api(name);
    if (class_named(k, name)) {
        *cache = k;
        return k;
    }
    *miss_at = now ? now : 1u;
    return 0;
}

static uint64_t resolve_class_sf(uint32_t rva, const char* name) {
    if (!name || !*name) return 0;
    if (rva && g_module) {
        uint64_t k = rr_u64(g_module + rva);
        if (class_named(k, name)) {
            snprintf(g_dbg, sizeof(g_dbg), "sf=%llX", (unsigned long long)k);
            return k;
        }
    }
    static struct { const char* name; volatile LONG64 klass; volatile LONG miss_at; } sf_cache[8];
    int slot = -1;
    for (int i = 0; i < (int)(sizeof sf_cache / sizeof sf_cache[0]); ++i) {
        const char* cur = (const char*)InterlockedCompareExchangePointer((PVOID volatile*)&sf_cache[i].name, NULL, NULL);
        if (cur && strcmp(cur, name) == 0) { slot = i; break; }
        if (!cur && slot < 0) slot = i;
    }
    if (slot >= 0) {
        const uint64_t ck = (uint64_t)InterlockedCompareExchange64(&sf_cache[slot].klass, 0, 0);
        if (ck && class_named(ck, name)) {
            snprintf(g_dbg, sizeof(g_dbg), "api=%llX", (unsigned long long)ck);
            return ck;
        }
        const DWORD now = GetTickCount();
        const DWORD prev_miss = (DWORD)InterlockedCompareExchange(&sf_cache[slot].miss_at, 0, 0);
        if (prev_miss && (now - prev_miss) < 1000u) return 0;
    }
    const uint64_t api = resolve_class_api(name);
    if (class_named(api, name)) {
        if (slot >= 0) {
            InterlockedExchange64(&sf_cache[slot].klass, (LONG64)api);
            InterlockedExchange(&sf_cache[slot].miss_at, 0);
            InterlockedCompareExchangePointer((PVOID volatile*)&sf_cache[slot].name, (PVOID)name, NULL);
        }
        snprintf(g_dbg, sizeof(g_dbg), "api=%llX", (unsigned long long)api);
        return api;
    }
    if (slot >= 0) {
        const DWORD now = GetTickCount();
        InterlockedExchange64(&sf_cache[slot].klass, 0);
        InterlockedExchange(&sf_cache[slot].miss_at, (LONG)(now ? now : 1u));
        InterlockedCompareExchangePointer((PVOID volatile*)&sf_cache[slot].name, (PVOID)name, NULL);
    }
    return 0;
}

static uint64_t resolve_class(const char* name) {
    uint64_t api = resolve_class_api(name);
    if (api) {
        snprintf(g_dbg, sizeof(g_dbg), "api=%llX", (unsigned long long)api);
        return api;
    }
    collect_hits(name);
    snprintf(g_dbg, sizeof(g_dbg), "hits=%ld", (long)(g_nhits < MAX_HITS ? g_nhits : MAX_HITS));
    if (!g_nhits) return 0;
    collect_candidates(name);
    snprintf(g_dbg, sizeof(g_dbg), "hits=%ld cands=%d",
             (long)(g_nhits < MAX_HITS ? g_nhits : MAX_HITS), g_ncands);
    for (int i = 0; i < g_ncands; i++) {
        if (probe_class(g_cands[i])) {
            snprintf(g_dbg, sizeof(g_dbg), "hits=%ld cands=%d accepted=%llX",
                     (long)(g_nhits < MAX_HITS ? g_nhits : MAX_HITS), g_ncands,
                     (unsigned long long)g_cands[i]);
            return g_cands[i];
        }
    }
    return 0;
}

/* Transform pool. */
typedef struct {
    const ENT_CACHE* src;
    const uint16_t*  idx;
    int              count;
    int              need;
    float           (*dst)[6];
    uint8_t*         ok;
    volatile LONG    next;
    volatile LONG    done;
    volatile LONG    run;
} XF_JOB;

static XF_JOB   g_xf;
static HANDLE   g_xf_sem;
static HANDLE   g_xf_done;
static int      g_xf_started;

static DWORD WINAPI xf_thread(LPVOID p) {
    (void)p;
    for (;;) {
        WaitForSingleObject(g_xf_sem, INFINITE);
        if (!InterlockedCompareExchange(&g_xf.run, 0, 0)) return 0;
        for (;;) {
            LONG k = InterlockedIncrement(&g_xf.next) - 1;
            if (k >= g_xf.count) break;
            int i = g_xf.idx ? g_xf.idx[k] : (int)k;
            if (i >= RR_MAX_PLAYERS) continue;
            g_xf.ok[i] = rr_read(g_xf.src[i].tr + RR_OFF_CTM_X, g_xf.dst[i], TR_READ_LEN) ? 1 : 0;
        }
        if (InterlockedIncrement(&g_xf.done) == g_xf.need) SetEvent(g_xf_done);
    }
    return 0;
}

static void xf_pool_start_fallback(void) {
    if (g_xf_started) return;
    g_xf_sem = CreateSemaphore(NULL, 0, XF_THREADS * 4, NULL);
    g_xf_done = CreateEvent(NULL, FALSE, FALSE, NULL);
    if (!g_xf_sem || !g_xf_done) return;
    for (int i = 0; i < XF_THREADS; i++)
        rr_thread_start(xf_thread, NULL);
    g_xf_started = 1;
}

static void xf_pool_init(void) {
#ifndef RR_INTERNAL
    xf_pool_start_fallback();
#endif
}

static int xf_read_idx(const ENT_CACHE* src, const uint16_t* idx, int count,
                       float (*dst)[6], uint8_t* ok) {
    if (count <= 0) return 0;

    /* Prefer the batch IOCTL when supported. Retry it periodically after a
     * failure so a transient transport error does not permanently select the
     * thread-pool fallback.
     */
    static unsigned batch_retries;
    if (g_batch_state < 0 && (++batch_retries % 128u) == 0u) g_batch_state = 0;
    if (g_batch_state >= 0 && count <= BATCH_MAX) {
        static RR_RD_REQ reqs[BATCH_MAX];
        for (int k = 0; k < count; k++) {
            int i = idx[k];
            reqs[k].addr = src[i].tr + RR_OFF_CTM_X;
            reqs[k].size = TR_READ_LEN;
            reqs[k].dst = dst[i];
        }
        int r = rr_read_batch(reqs, count);
        if (r == -1) {
            g_batch_state = -1;
            xf_pool_start_fallback();
        } else {
            int good = 0;
            for (int k = 0; k < count; k++) {
                int i = idx[k];
                const float* f = dst[i];
                ok[i] = (f[0] != 0.0f || f[1] != 0.0f || f[2] != 0.0f ||
                         f[3] != 0.0f || f[4] != 0.0f || f[5] != 0.0f) ? 1 : 0;
                good += ok[i];
            }
            return good;
        }
    }

    if (!g_xf_started || count <= 3) {
        for (int k = 0; k < count; k++) {
            int i = idx[k];
            ok[i] = rr_read(src[i].tr + RR_OFF_CTM_X, dst[i], TR_READ_LEN) ? 1 : 0;
        }
        return count;
    }

    g_xf.src = src;
    g_xf.idx = idx;
    g_xf.count = count;
    g_xf.dst = dst;
    g_xf.ok = ok;
    g_xf.next = 0;
    g_xf.done = 0;
    int workers = count < XF_THREADS ? count : XF_THREADS;
    g_xf.need = workers;
    InterlockedExchange(&g_xf.run, 1);
    ReleaseSemaphore(g_xf_sem, workers, NULL);
    WaitForSingleObject(g_xf_done, 50);
    return count;
}

static int xf_read(const ENT_CACHE* src, int n, float (*dst)[6], uint8_t* ok) {
    static uint16_t all[RR_MAX_PLAYERS];
    int c = n < RR_MAX_PLAYERS ? n : RR_MAX_PLAYERS;
    for (int i = 0; i < c; i++) all[i] = (uint16_t)i;
    return xf_read_idx(src, all, c, dst, ok);
}

/* Skeleton. */
typedef struct { uint64_t cfg; int count, stride, loff, length, group[4]; int ok; } SKELCFG;
static SKELCFG g_skelcfg;

static int skel_config(uint64_t cfg) {
    if (g_skelcfg.ok && g_skelcfg.cfg == cfg) return 1;
    memset(&g_skelcfg, 0, sizeof(g_skelcfg));
    int count = rr_i32(cfg + 0x10);
    int stride = rr_i32(cfg + 0x14);
    int loff = rr_i32(cfg + 0x18);
    int length = rr_i32(cfg + 0x20);
    int group[4] = { rr_i32(cfg + 0x48), rr_i32(cfg + 0x44), rr_i32(cfg + 0x40), rr_i32(cfg + 0x38) };
    if (count < 2 || count > RR_MAX_BONES || stride < 9 || stride > 16 || loff < 0 || loff + 3 >= stride || length < 0 || length >= stride) return 0;
    for (int i = 0; i < 4; ++i) if (group[i] < 0 || group[i] >= count) return 0;
    g_skelcfg.cfg = cfg;
    g_skelcfg.count = count;
    g_skelcfg.stride = stride;
    g_skelcfg.loff = loff;
    g_skelcfg.length = length;
    memcpy(g_skelcfg.group, group, sizeof(group));
    g_skelcfg.ok = 1;
    return 1;
}

static int build_bones(uint64_t skel, float yaw, float px, float py, float pz,
                       float out[RR_MAX_BONES][3]) {
    if (!PL(skel)) return 0;
    uint64_t cfg = rr_u64(skel + 0x10);
    uint64_t arr = rr_u64(skel + 0x18);
    if (!PL(cfg) || !PL(arr)) return 0;
    if (!skel_config(cfg)) return 0;
    int count = g_skelcfg.count, stride = g_skelcfg.stride, loff = g_skelcfg.loff;

    float bd[RR_MAX_BONES * 16];
    int need = count * stride;
    int32_t array_length = 0;
    if (!rr_read(arr + 0x18, &array_length, sizeof array_length) || array_length < need) return 0;
    if (!rr_read(arr + 0x20, bd, (size_t)need * 4)) return 0;

    float q[4] = { 0, 0, 0, 1 };
    float p[3] = { 0, 0, 0 };
    float s = sinf(yaw), c = cosf(yaw);
    for (int i = 0; i < count; i++) {
        const float* b = bd + (size_t)i * (size_t)stride;
        float lx = b[loff+0], ly = b[loff+1], lz = b[loff+2], lw = b[loff+3];
        float len = b[g_skelcfg.length];
        float qlen = lx*lx + ly*ly + lz*lz + lw*lw;
        if (!isfinite(qlen) || qlen < 0.25f || qlen > 2.25f || !isfinite(len) || len < 0 || len > 3.0f) return 0;
        float ax=q[0], ay=q[1], az=q[2], aw=q[3];
        q[0] = aw*lx + ax*lw + ay*lz - az*ly;
        q[1] = aw*ly - ax*lz + ay*lw + az*lx;
        q[2] = aw*lz + ax*ly - ay*lx + az*lw;
        q[3] = aw*lw - ax*lx - ay*ly - az*lz;

        float vx = 0, vy = 0, vz = len;
        float cx = q[1]*vz - q[2]*vy;
        float cy = q[2]*vx - q[0]*vz;
        float cz = q[0]*vy - q[1]*vx;
        float dx = vx + 2*(q[3]*cx + q[1]*cz - q[2]*cy);
        float dy = vy + 2*(q[3]*cy + q[2]*cx - q[0]*cz);
        float dz = vz + 2*(q[3]*cz + q[0]*cy - q[1]*cx);
        if (i > 0) { p[0] += dx; p[1] += dy; p[2] += dz; }

        float wx = p[0], wy = p[2], wz = p[1];
        out[i][0] = px + wx * c + wz * s;
        out[i][1] = py + wy;
        out[i][2] = pz - wx * s + wz * c;
        if (!isfinite(out[i][0]) || !isfinite(out[i][1]) || !isfinite(out[i][2]) ||
            fabsf(out[i][0] - px) > 4 || fabsf(out[i][1] - py) > 4 || fabsf(out[i][2] - pz) > 4) return 0;
    }
    return count;
}

/* Unity 6 native TransformAccess: a 48-byte local TRS array and a parent
 * index array. Both are read in two bounded snapshots per character. */
static int mesh_point(const MESH_TRS* trs, const int* parents, int count, int index, RR_V3* out) {
    if (index < 0 || index >= count) return 0;
    RR_V3 v = { trs[index].p[0], trs[index].p[1], trs[index].p[2] };
    int parent = parents[index], steps = 0;
    while (parent >= 0 && parent < count && steps++ < 128) {
        const MESH_TRS* m = &trs[parent];
        float x=v.x*m->s[0], y=v.y*m->s[1], z=v.z*m->s[2];
        float qx=m->q[0], qy=m->q[1], qz=m->q[2], qw=m->q[3];
        float tx=2*(qy*z-qz*y), ty=2*(qz*x-qx*z), tz=2*(qx*y-qy*x);
        v.x=m->p[0]+x+qw*tx+(qy*tz-qz*ty);
        v.y=m->p[1]+y+qw*ty+(qz*tx-qx*tz);
        v.z=m->p[2]+z+qw*tz+(qx*ty-qy*tx);
        parent = parents[parent];
    }
    if (parent != -1 || !isfinite(v.x) || !isfinite(v.y) || !isfinite(v.z)) return 0;
    *out = v; return 1;
}

#ifdef RR_INTERNAL
static int render_anchor_point(uint64_t native, uint64_t hierarchy, RR_V3* point) {
    if (!PL(native) || !PL(hierarchy)) return 0;
    MESH_TRS chain[48];
    int links[_countof(chain)], count = 0;
    int ok = 0;
    __try {
        if (*(const uint64_t*)(uintptr_t)(native + 0x28) == hierarchy) {
            const int slots = *(const int32_t*)(uintptr_t)(hierarchy + 0x10);
            int index = *(const int32_t*)(uintptr_t)(native + 0x30);
            const uint64_t transforms = *(const uint64_t*)(uintptr_t)(hierarchy + 0x18);
            const uint64_t parents = *(const uint64_t*)(uintptr_t)(hierarchy + 0x20);
            const uint64_t pointers = *(const uint64_t*)(uintptr_t)(hierarchy + 0x30);
            if (slots >= 1 && slots <= 2048 && index >= 0 && index < slots &&
                PL(transforms) && PL(parents) && PL(pointers) &&
                *(const uint64_t*)(uintptr_t)(pointers + (uint64_t)index * 8) == native) {
                const MESH_TRS* trs_arr = (const MESH_TRS*)(uintptr_t)transforms;
                const int32_t* par_arr = (const int32_t*)(uintptr_t)parents;
                while (index >= 0 && index < slots && count < _countof(chain)) {
                    chain[count] = trs_arr[index];
                    index = par_arr[index];
                    links[count] = count + 1;
                    ++count;
                }
                ok = (index == -1 && count > 0);
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = 0;
    }
    if (!ok) return 0;
    links[count - 1] = -1;
    return mesh_point(chain, links, count, 0, point);
}

void game_refresh_render_players(RR_PLAYER* players, int count, const RR_CAMERA* cam) {
    if (!cam->valid) return;
    const BR_Config* cfg = br_get();
    if (!br_esp_players_active(cfg) && !br_esp_rigs_active(cfg) &&
        !cfg->show_vehicle_markers && !cfg->vehicle_chams
#ifdef RR_INTERNAL
        && !cfg->wire_chams
#endif
        ) return;
    const float fl = sqrtf(cam->fwd.x*cam->fwd.x + cam->fwd.y*cam->fwd.y + cam->fwd.z*cam->fwd.z);
    const float fx = fl > 1e-6f ? cam->fwd.x / fl : cam->fwd.x;
    const float fy = fl > 1e-6f ? cam->fwd.y / fl : cam->fwd.y;
    const float fz = fl > 1e-6f ? cam->fwd.z / fl : cam->fwd.z;
    const float rl = sqrtf(cam->right.x*cam->right.x + cam->right.y*cam->right.y + cam->right.z*cam->right.z);
    const float rx = rl > 1e-6f ? cam->right.x / rl : cam->right.x;
    const float ry = rl > 1e-6f ? cam->right.y / rl : cam->right.y;
    const float rz = rl > 1e-6f ? cam->right.z / rl : cam->right.z;
    const float tan_y = tanf(cam->fov * 3.14159265f / 360.0f);
    const float tan_x_lim = (isfinite(tan_y) && tan_y > 0.05f ? tan_y : 1.0f) * 2.4f + 0.5f;
    const DWORD now = timeGetTime();
    for (int i=0; i<count; ++i) {
        RR_PLAYER* p = &players[i];
        if (!p->valid || p->is_loot || p->hidden_in_object) continue;
        if (!p->is_vehicle &&
            ((p->local && !cfg->show_self && !br_local_esp_enabled(cfg)) ||
             (!p->local && !(cfg->mat_chams && cfg->show_name) && cfg->max_distance && p->dist > cfg->max_distance/100.0f + 15.0f))) continue;
        if (p->is_vehicle && !cfg->show_vehicle_markers && !cfg->vehicle_chams
#ifdef RR_INTERNAL
            && !cfg->wire_chams
#endif
            ) continue;
        if (!p->local && !p->inveh && !p->is_vehicle) {
            const float dx_c = p->pos.x - cam->pos.x;
            const float dy_c = p->pos.y - cam->pos.y;
            const float dz_c = p->pos.z - cam->pos.z;
            const float depth = dx_c*fx + dy_c*fy + dz_c*fz;
            if (depth < -6.0f) continue;
            if (depth > 4.0f && rl > 1e-6f) {
                const float side = fabsf(dx_c*rx + dy_c*ry + dz_c*rz);
                if (side > depth * tan_x_lim + 5.0f) continue;
            }
        }
        float dx = 0.0f, dy = 0.0f, dz = 0.0f;
        int moved = 0, live_ok = 0;
        const float max_delta2 = (p->inveh || p->is_vehicle) ? 2500.0f : 25.0f;
        float vdx = 0.0f, vdy = 0.0f, vdz = 0.0f, vdelta = 0.0f;
        int veh_moved = 0;
        if (p->inveh && PL(p->render_veh_tr)) {
            RR_V3 veh_pos;
            if (rr_read(p->render_veh_tr + RR_OFF_CTM_X, &veh_pos, sizeof veh_pos) &&
                isfinite(veh_pos.x) && isfinite(veh_pos.y) && isfinite(veh_pos.z) &&
                fabsf(veh_pos.x) <= 500000.0f && fabsf(veh_pos.y) <= 500000.0f && fabsf(veh_pos.z) <= 500000.0f) {
                live_ok = 1;
                vdx = veh_pos.x - p->render_veh_origin.x;
                vdy = veh_pos.y - p->render_veh_origin.y;
                vdz = veh_pos.z - p->render_veh_origin.z;
                vdelta = vdx*vdx + vdy*vdy + vdz*vdz;
                p->render_veh_origin = veh_pos;
                if (vdelta > .0001f && vdelta < max_delta2) veh_moved = 1;
            }
        }
        if (p->full_rig && p->nbones == RR_CHAM_BONES && !p->is_vehicle) {
            RR_V3 anchor;
            if (render_anchor_point(p->render_anchor, p->render_hierarchy, &anchor)) {
                live_ok = 1;
                const float* pelvis = p->bone[RR_RIG_M_SPINE_1_JNT];
                const float adx = anchor.x - pelvis[0];
                const float ady = anchor.y - pelvis[1];
                const float adz = anchor.z - pelvis[2];
                const float delta = adx*adx + ady*ady + adz*adz;
                if (delta > .0001f && delta < max_delta2 && (!veh_moved || delta > .0025f)) {
                    dx = adx; dy = ady; dz = adz;
                    moved = 1;
                }
            }
        }
        if (!moved && veh_moved) {
            dx = vdx; dy = vdy; dz = vdz;
            moved = 1;
        }
        if (!moved && PL(p->render_tr)) {
            RR_V3 live_pos;
            if (rr_read(p->render_tr + RR_OFF_CTM_X, &live_pos, sizeof live_pos) &&
                isfinite(live_pos.x) && isfinite(live_pos.y) && isfinite(live_pos.z) &&
                fabsf(live_pos.x) <= 500000.0f && fabsf(live_pos.y) <= 500000.0f && fabsf(live_pos.z) <= 500000.0f) {
                live_ok = 1;
                const float tdx = live_pos.x - p->render_tr_origin.x;
                const float tdy = live_pos.y - p->render_tr_origin.y;
                const float tdz = live_pos.z - p->render_tr_origin.z;
                const float delta = tdx*tdx + tdy*tdy + tdz*tdz;
                if (delta > .0001f && delta < max_delta2) {
                    dx = tdx; dy = tdy; dz = tdz;
                    p->render_tr_origin = live_pos;
                    moved = 1;
                }
            }
        }
        if (live_ok) p->sample_at = now;
        if (moved) {
            p->pos.x+=dx; p->pos.y+=dy; p->pos.z+=dz;
            p->head.x+=dx; p->head.y+=dy; p->head.z+=dz;
            if (p->is_vehicle && p->vehicle_cham_valid) {
                p->vehicle_pose[3] += dx;
                p->vehicle_pose[7] += dy;
                p->vehicle_pose[11] += dz;
            }
            for (int j=0; j<p->nbones; ++j) {
                p->bone[j][0]+=dx; p->bone[j][1]+=dy; p->bone[j][2]+=dz;
                if (p->cham_valid) {
                    p->cham_skin[j][3]+=dx; p->cham_skin[j][7]+=dy; p->cham_skin[j][11]+=dz;
                }
            }
        }
        if (!p->local) {
            const float rx_c = p->pos.x - cam->pos.x;
            const float ry_c = p->pos.y - cam->pos.y;
            const float rz_c = p->pos.z - cam->pos.z;
            const float nd = sqrtf(rx_c*rx_c + ry_c*ry_c + rz_c*rz_c);
            if (isfinite(nd)) p->dist = nd;
        }
    }
}
#endif

static int read_mesh_array(uint64_t address, void* dst, size_t size) {
    for (size_t off=0;off<size;) {
        size_t part=size-off; if (part>0x10000) part=0x10000;
        if (!rr_read(address+off,(uint8_t*)dst+off,part)) return 0;
        off+=part;
    }
    return 1;
}

static void diag_native_names(FILE* f, uint64_t native) {
    for (unsigned off=0;off<0x100;off+=8) {
        uint64_t p=rr_u64(native+off); char name[128];
        if (!PL(p)) continue;
        if (ascii_at(rr_u64(p+0x50),name,sizeof(name)))
            fprintf(f,"  offset=%X possible_gameobject_name=%s\n",off,name);
        if (ascii_at(p,name,sizeof(name)) && (strstr(name,"jnt") || strstr(name,"arm")))
            fprintf(f,"  offset=%X possible_name=%s\n",off,name);
    }
}

static void diag_validate_bone_names(const int* map, const uint64_t* slots) {
    if (!g_pose_diag_enabled) return;
    for (int b=0;b<RR_CHAM_BONES;++b) {
        if(map[b]<0)continue;
        uint64_t native=slots[map[b]], object=PL(native)?rr_u64(native+0x20):0;
        char name[128];
        if (!PL(object) || !ascii_at(rr_u64(object+0x50),name,sizeof(name))) continue;
        ++g_pose_diag.named_joints;
        if (strcmp(name,rr_cham_bones[b].name)) {
            ++g_pose_diag.mismatched_joints; ++g_pose_diag.mismatch_by_bone[b];
            if (rr_diag_log_enabled()) {
                char mp[MAX_PATH] = {0};
                DWORD mn = GetEnvironmentVariableA("LOCALAPPDATA", mp, (DWORD)sizeof(mp));
                if (mn > 0 && mn + 36 < sizeof(mp)) {
                    strcat_s(mp, sizeof(mp), "\\D3DCache\\rig-name-mismatches.log");
                    FILE* f = fopen(mp, "a");
                    if (f) { fprintf(f, "bone=%d expected=%s actual=%s\n", b, rr_cham_bones[b].name, name); fclose(f); }
                }
            }
        }
    }
}

/* Bound the hot-path reads to the mapped joints and their ancestors. */
static void cache_mesh_span(ENT_CACHE* e, const int* parents, int count) {
    int first = count, last = -1, any = 0;
    for (int i = 0; i < 5 + RR_CHAM_BONES; ++i) {
        int index = i < 5 ? e->mesh_idx[i] : e->cham_idx[i - 5];
        if (index < 0 || index >= count) continue;
        int lo = index, hi = index, cur = index, depth = 0;
        while (cur >= 0 && cur < count && depth++ < 128) {
            if (cur < lo) lo = cur;
            if (cur > hi) hi = cur;
            cur = parents[cur];
        }
        if (cur == -1) {
            if (lo < first) first = lo;
            if (hi > last) last = hi;
            any = 1;
        } else if (i < 5 || rr_rig_required_joint(i - 5)) {
            return;
        }
    }
    if (!any || last < first) return;
    e->mesh_first = first;
    e->mesh_span = last - first + 1;
}

/* Bind the complete renderer palette by exact native joint names within the
 * anchored spine subtree. Facial joints and attachment placeholders cannot
 * safely be disambiguated from similar rest translations alone. */
static int native_joint_belongs(uint64_t native, uint64_t hierarchy, int index) {
    uint8_t fields[12]; uint64_t owner; int slot;
    if (!PL(native) || !rr_read(native+0x28,fields,sizeof(fields))) return 0;
    memcpy(&owner,fields,8); memcpy(&slot,fields+8,4);
    return owner==hierarchy && slot==index;
}

/* One-shot record of why a palette failed, written next to the internal log so
 * a session that maps nothing leaves evidence instead of silence. */
static void log_rig_mapping_failure(const ENT_CACHE* e, const int* map,
                                    const uint64_t* slots, int count, int root) {
    static uint64_t recorded;
    if (!rr_diag_log_enabled()) return;
    uint64_t key = PL(e->mesh_native[0]) ? e->mesh_native[0] : e->mesh_h;
    if (!key || recorded == key) return;
    recorded = key;
    char path[MAX_PATH] = {0};
    DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", path, (DWORD)sizeof(path));
    if (n > 0 && n + 32 < sizeof(path)) strcat_s(path, sizeof(path), "\\D3DCache\\rig-mapping.log");
    FILE* f = path[0] ? fopen(path, "a") : NULL;
    if (!f) return;
    fprintf(f, "rig %016llX root=%d joints=%d\n", (unsigned long long)key, root, count);
    for (int b = 0; b < RR_CHAM_BONES; ++b)
        if (map[b] < 0)
            fprintf(f, "  missing %2d %s required=%d\n", b, rr_cham_bones[b].name,
                    rr_rig_required_joint(b));
    int shown = 0;
    for (int i = 0; i < count && shown < 32; ++i) {
        uint64_t object = PL(slots[i]) ? rr_u64(slots[i] + 0x20) : 0;
        char name[64];
        if (PL(object) && ascii_at(rr_u64(object + 0x50), name, sizeof(name))) {
            fprintf(f, "  seen[%d] %s\n", i, name);
            ++shown;
        }
    }
    diag_native_names(f, e->mesh_native[0]);
    fclose(f);
}

static void cache_cham_rig(ENT_CACHE* e, const ENT_CACHE* previous) {
    uint64_t h=e->mesh_h, matrices=rr_u64(h+0x18), parent_addr=rr_u64(h+0x20), pointer_addr=rr_u64(h+0x30);
    int count=rr_i32(h+0x10);
    if (count<1 || count>2048 || !PL(matrices) || !PL(parent_addr) || !PL(pointer_addr)) return;
    int parents[2048], map[RR_CHAM_BONES]; uint64_t slots[2048];
    if (!read_mesh_array(pointer_addr,slots,(size_t)count*sizeof(slots[0])) ||
        !read_mesh_array(parent_addr,parents,(size_t)count*sizeof(parents[0]))) return;
    /* The spine root is the view's own joint, not a guessed parent index: an
     * intermediate helper between spine_1 and spine_2 used to break the whole
     * palette on the direct-parent check. Scan the anchored subtree above it.
     * A rig found from the movement transform has no spine index, so its own
     * root slot stands in as the subtree origin. */
    int spine=e->mesh_idx[4];
    if (spine<0 || spine>=count) spine=e->mesh_idx[0];
    if (spine<0 || spine>=count) { ++g_cham_fail; return; }
    /* Candidate subtree origins, tightest first. A rig found from the movement
     * transform treats its own slot as the character root, but that component
     * may point above the armature, and one hierarchy can hold several
     * characters. The scan therefore starts at the closest slot and widens one
     * ancestor at a time until a palette validates; the anchored path keeps
     * its single walk to the top, which is what the spine anchor implies. */
    int roots[10], root_count=0;
    for (int r=spine; root_count<10; ) {
        roots[root_count++]=r;
        if (!e->mesh_root) {
            for (int depth=0;depth<128;++depth) {
                int parent=parents[r];
                if (parent<0 || parent>=count || parent==r) break;
                r=parent;
            }
        }
        if (!e->mesh_root) break;
        int parent=parents[r];
        if (parent<0 || parent>=count || parent==r) break;
        r=parent;
    }
    if (previous && previous->cham_ready && previous->mesh_native[0]==e->mesh_native[0]) {
        int valid=1;
        for (int b=0;b<RR_CHAM_BONES;++b) {
            int idx=previous->cham_idx[b];
            if(idx<0) { if(rr_rig_required_joint(b)) valid=0; continue; }
            if (idx>=count || !PL(previous->cham_native[b]) || slots[idx]!=previous->cham_native[b] ||
                !native_joint_belongs(slots[idx],h,idx)) { valid=0; break; }
        }
        if (valid && rr_rig_mapping_valid(previous->cham_idx,parents,count)) {
            memcpy(e->cham_idx,previous->cham_idx,sizeof(e->cham_idx));
            memcpy(e->cham_native,previous->cham_native,sizeof(e->cham_native));
            cache_mesh_span(e, parents, count);
            e->cham_ready=1;
            ++g_cham_ok;
            return;
        }
    }
    int root=roots[root_count-1];
    for (int ci=0; ci<root_count; ++ci) {
        root=roots[ci];
        for (int b=0;b<RR_CHAM_BONES;++b) map[b]=-1;
        /* Seed the five view joints but keep them only if their native name agrees;
         * the name scan below then fills the rest of the body. */
        for (int b=0;b<5;++b) {
            int idx=e->mesh_idx[4-b];
            if (idx<0 || idx>=count || !PL(slots[idx]) || !native_joint_belongs(slots[idx],h,idx)) continue;
            uint64_t object=rr_u64(slots[idx]+0x20);
            char name[128];
            if (!PL(object) || !ascii_at(rr_u64(object+0x50),name,sizeof(name))) continue;
            if (!strcmp(name,rr_cham_bones[b].name)) map[b]=idx;
        }
        int ambiguous=0;
        for (int i=0;i<count && !ambiguous;++i) {
            if (!PL(slots[i]) || !rr_rig_descendant(parents,count,i,root) || !native_joint_belongs(slots[i],h,i)) continue;
            uint64_t object=rr_u64(slots[i]+0x20);
            char name[128];
            if (!PL(object) || !ascii_at(rr_u64(object+0x50),name,sizeof(name))) continue;
            for (int b=0;b<RR_CHAM_BONES;++b) {
                if (strcmp(name,rr_cham_bones[b].name)) continue;
                if(map[b]==-2)break;
                if (map[b]>=0 && map[b]!=i) {
                    if (g_pose_diag_enabled) { ++g_pose_diag.mapping_ambiguous; ++g_pose_diag.ambiguous_by_bone[b]; }
                    if(rr_rig_required_joint(b)) { ambiguous=1; break; }
                    map[b]=-2;break;
                }
                map[b]=i;
                if (g_pose_diag_enabled) ++g_pose_diag.mapping_joints;
                break;
            }
        }
        if (ambiguous) continue;
        for(int b=0;b<RR_CHAM_BONES;++b)if(map[b]<0)map[b]=-1;
        rr_rig_prune_optional(map,parents,count);
        if (!rr_rig_mapping_valid(map,parents,count)) continue;
        diag_validate_bone_names(map,slots);
        for (int b=0;b<RR_CHAM_BONES;++b) { e->cham_idx[b]=map[b]; e->cham_native[b]=map[b]>=0?slots[map[b]]:0; }
        cache_mesh_span(e, parents, count);
        e->cham_ready=1;
        ++g_cham_ok;
        return;
    }
    ++g_cham_fail;
    log_rig_mapping_failure(e,map,slots,count,root);
}

static void cham_matrix_multiply(const float a[12], const float b[12], float out[12]) {
    for (int r=0;r<3;++r) {
        for (int c=0;c<3;++c)
            out[r*4+c]=a[r*4]*b[c]+a[r*4+1]*b[4+c]+a[r*4+2]*b[8+c];
        out[r*4+3]=a[r*4]*b[3]+a[r*4+1]*b[7]+a[r*4+2]*b[11]+a[r*4+3];
    }
}

static int cham_local_matrix(const MESH_TRS* t, float m[12]) {
    float x=t->q[0],y=t->q[1],z=t->q[2],w=t->q[3], sx=t->s[0],sy=t->s[1],sz=t->s[2];
    float norm=x*x+y*y+z*z+w*w;
    if (!isfinite(norm) || norm<0.25f || norm>2.25f || !isfinite(sx) || !isfinite(sy) || !isfinite(sz) ||
        !isfinite(t->p[0]) || !isfinite(t->p[1]) || !isfinite(t->p[2])) return 0;
    m[0]=(1-2*(y*y+z*z))*sx; m[1]=2*(x*y-z*w)*sy; m[2]=2*(x*z+y*w)*sz; m[3]=t->p[0];
    m[4]=2*(x*y+z*w)*sx; m[5]=(1-2*(x*x+z*z))*sy; m[6]=2*(y*z-x*w)*sz; m[7]=t->p[1];
    m[8]=2*(x*z-y*w)*sx; m[9]=2*(y*z+x*w)*sy; m[10]=(1-2*(x*x+y*y))*sz; m[11]=t->p[2];
    return 1;
}

static int vehicle_cham_matrix(const MESH_TRS* chain, int depth, float matrix[12]) {
    if (depth < 1 || depth > RR_VEHICLE_POSE_DEPTH) return 0;
    for (int i = depth - 1; i >= 0; --i) {
        MESH_TRS trs = chain[i];
        float norm = 0.0f;
        for (int axis = 0; axis < 4; ++axis) norm += trs.q[axis] * trs.q[axis];
        if (!(norm >= 0.9f && norm <= 1.1f)) return 0;
        float inverse_norm = 1.0f / sqrtf(norm);
        for (int axis = 0; axis < 4; ++axis) trs.q[axis] *= inverse_norm;
        float local[12];
        if (!cham_local_matrix(&trs, local)) return 0;
        if (i == depth - 1) memcpy(matrix, local, sizeof(local));
        else {
            float combined[12];
            cham_matrix_multiply(matrix, local, combined);
            memcpy(matrix, combined, sizeof(combined));
        }
    }
    return fabsf(matrix[3]) <= 500000.0f && fabsf(matrix[7]) <= 500000.0f &&
           fabsf(matrix[11]) <= 500000.0f;
}

typedef struct { int valid; float matrix[12]; } VEH_CHAM_POSE;
typedef struct {
    uint64_t world, object, links[RR_VEHICLE_POSE_DEPTH];
    int id, depth;
    DWORD valid_at;
} VEH_CHAM_KEY;

static void read_vehicle_pose_batch(RR_RD_REQ* requests, int count) {
    if (g_batch_state >= 0 && rr_read_batch(requests, count) >= 0) {
        g_batch_state = 1;
        return;
    }
    if (g_batch_state == 0) g_batch_state = -1;
    for (int i = 0; i < count; ++i) {
        MESH_TRS* trs = requests[i].dst;
        if (!rr_read(requests[i].addr, trs, sizeof(*trs))) trs->q[3] = NAN;
    }
}

static const VEH_CHAM_POSE* sample_vehicle_poses(const VEH_CACHE* vehicles, int count,
                                                 unsigned generation, DWORD now) {
    static VEH_CHAM_POSE poses[RR_MAX_VEHICLES];
    static MESH_TRS chains[RR_MAX_VEHICLES][RR_VEHICLE_POSE_DEPTH];
    static VEH_CHAM_KEY keys[RR_MAX_VEHICLES];
    static unsigned last_generation;
    static DWORD last_sample;
    if (!g_pose_clock_changed && last_generation == generation &&
        now - last_sample < (g_batch_state < 0 ? 16u : 12u)) return poses;
    last_generation = generation;
    last_sample = now;

    RR_RD_REQ requests[BATCH_MAX];
    int requested = 0;
    for (int i = 0; i < count; ++i) {
        for (int link = 0; link < vehicles[i].render_depth; ++link) {
            MESH_TRS* trs = &chains[i][link];
            trs->q[3] = NAN;
            requests[requested++] = (RR_RD_REQ){ vehicles[i].render_trs[link], sizeof(*trs), trs };
            if (requested == BATCH_MAX) {
                read_vehicle_pose_batch(requests, requested);
                requested = 0;
            }
        }
    }
    if (requested) read_vehicle_pose_batch(requests, requested);
    for (int i = 0; i < count; ++i) {
        const VEH_CACHE* vehicle = &vehicles[i];
        VEH_CHAM_KEY* key = &keys[i];
        int same_pose = key->world == g_world && key->object == vehicle->obj && key->id == vehicle->id &&
            key->depth == vehicle->render_depth && vehicle->render_depth > 0 &&
            memcmp(key->links, vehicle->render_trs, vehicle->render_depth * sizeof(key->links[0])) == 0;
        float matrix[12];
        if (vehicle_cham_matrix(chains[i], vehicle->render_depth, matrix)) {
            DWORD elapsed = now - key->valid_at;
            if (same_pose && poses[i].valid && elapsed > 0 && elapsed < 100) {
                float dx=matrix[3]-poses[i].matrix[3], dy=matrix[7]-poses[i].matrix[7];
                float dz=matrix[11]-poses[i].matrix[11];
                if (dx*dx+dy*dy+dz*dz < 4.0f) {
                    float blend=(float)elapsed/((float)elapsed+3.0f);
                    for (int c=0;c<12;++c)
                        matrix[c]=poses[i].matrix[c]+(matrix[c]-poses[i].matrix[c])*blend;
                }
            }
            memcpy(poses[i].matrix, matrix, sizeof(matrix));
            poses[i].valid = 1;
            key->world = g_world;
            key->object = vehicle->obj;
            key->id = vehicle->id;
            key->depth = vehicle->render_depth;
            memcpy(key->links, vehicle->render_trs, key->depth * sizeof(key->links[0]));
            key->valid_at = now;
        } else if (!same_pose || now - key->valid_at > 80) {
            poses[i].valid = 0;
        }
    }
    return poses;
}

static int cham_world_matrix(int index, int count, const MESH_TRS* trs, const int* parents,
                             float world[][12], uint8_t* ready) {
    int path[128], length=0, i=index;
    while (i>=0 && i<count && !ready[i]) {
        if (length>=128) return 0;
        for (int k=0;k<length;++k) if (path[k]==i) return 0;
        path[length++]=i; i=parents[i];
    }
    if (i!=-1 && (i<0 || i>=count)) return 0;
    while (length) {
        int node=path[--length], parent=parents[node]; float local[12];
        if (!cham_local_matrix(&trs[node],local)) return 0;
        if (parent<0) memcpy(world[node],local,sizeof(local));
        else { if (!ready[parent]) return 0; cham_matrix_multiply(world[parent],local,world[node]); }
        ready[node]=1;
    }
    return 1;
}

static int build_cham_skin(const ENT_CACHE* e, RR_PLAYER* p, const MESH_TRS* trs,
                            const int* parents, const uint64_t* slots, int first, int count,
                            float (*world)[12], uint8_t* ready) {
    if (!e->cham_ready || count <= 0 || count > 2048) return 0;
    const BR_Config* cfg = br_get();
    const int need_skin = cfg->aa_on || cfg->aa_trigger
#ifndef RR_INTERNAL
                        || cfg->cham_on || cfg->local_chams
#endif
                        ;
    memset(ready, 0, (size_t)count);
    for (int b=0;b<RR_CHAM_BONES;++b) {
        for(int k=0;k<3;++k)p->bone[b][k]=NAN;
        if (need_skin) for(int k=0;k<12;++k)p->cham_skin[b][k]=NAN;
        if (!need_skin && !rr_rig_skeleton_joint(b) && b != RR_RIG_M_HEAD_2_JNT &&
            b != RR_RIG_WEAPONE1_JNT && !rr_rig_required_joint(b)) continue;
        int idx=e->cham_idx[b]-first;
        if (idx<0 || idx>=count || !PL(e->cham_native[b]) || slots[idx]!=e->cham_native[b] ||
            !cham_world_matrix(idx,count,trs,parents,world,ready)) {
            if(rr_rig_required_joint(b))return 0;continue;
        }
        float dx=world[idx][3]-p->pos.x, dy=world[idx][7]-p->pos.y, dz=world[idx][11]-p->pos.z;
        if (!isfinite(dx) || !isfinite(dy) || !isfinite(dz) || dx*dx+dy*dy+dz*dz>36.0f) {
            if(rr_rig_required_joint(b))return 0;continue;
        }
        if (need_skin) {
            float skin[12]; int valid=1;
            cham_matrix_multiply(world[idx],rr_cham_bones[b].bind,skin);
            for (int component=0;component<12;++component)
                if (!isfinite(skin[component])) valid=0;
            if(!valid){if(rr_rig_required_joint(b))return 0;continue;}
            memcpy(p->cham_skin[b],skin,sizeof(skin));
        }
        p->bone[b][0]=world[idx][3];
        p->bone[b][1]=world[idx][7];
        p->bone[b][2]=world[idx][11];
    }
#ifdef RR_INTERNAL
    p->render_anchor = e->cham_native[RR_RIG_M_SPINE_1_JNT];
    p->render_hierarchy = e->mesh_h;
#endif
    p->nbones=RR_CHAM_BONES; p->full_rig=1;
    p->bone_group[0]=RR_RIG_M_HEAD_1_JNT; p->bone_group[1]=RR_RIG_M_NECK_JNT;
    p->bone_group[2]=RR_RIG_M_SPINE_3_JNT; p->bone_group[3]=RR_RIG_M_SPINE_1_JNT;
    p->cham_valid=need_skin ? 1 : 0; return 1;
}

static void reuse_cham_pose(const ENT_CACHE* e, const MOTION* m, RR_PLAYER* p,
                            RR_V3 origin, DWORD now) {
    if (!m->mesh_cham_valid || now - m->cham_time >= 100 ||
        (e->mesh_h && (m->mesh_h != e->mesh_h || m->mesh_head != e->mesh_native[0])) ||
        (e->cham_ready && m->cham_root != e->cham_native[0])) return;
    float dx = origin.x - m->cham_origin.x;
    float dy = origin.y - m->cham_origin.y;
    float dz = origin.z - m->cham_origin.z;
    if (dx*dx + dy*dy + dz*dz >= 0.25f) return;
#ifdef RR_INTERNAL
    p->render_anchor = e->cham_native[RR_RIG_M_SPINE_1_JNT];
    p->render_hierarchy = e->mesh_h;
#endif
    memcpy(p->cham_skin, m->cham_skin, sizeof(p->cham_skin));
    p->cham_sample_at = m->cham_time;
    p->cham_rig = m->cham_root;
    p->cham_valid = 1;
}

/* A single failed mesh read must not jump the box and skeleton back to the
 * replicated transform while the previous rendered pose is still valid. The
 * mapping-ready flag is deliberately not part of the match: a palette that is
 * being re-validated this pass has not invalidated the native joints. */
static int reuse_mesh_pose(const ENT_CACHE* e, const MOTION* m, RR_PLAYER* p,
                           RR_V3 origin, DWORD now) {
    if (!m->mesh_valid || m->mesh_nbones<1 || m->mesh_nbones>RR_MAX_BONES ||
        now - m->mesh_time >= 150 || !PL(e->mesh_h) ||
        m->mesh_h != e->mesh_h || m->mesh_head != e->mesh_native[0] ||
        (e->cham_ready && m->cham_root != e->cham_native[0])) return 0;
    float dx = origin.x - m->mesh_origin.x, dy = origin.y - m->mesh_origin.y;
    float dz = origin.z - m->mesh_origin.z;
    const float max_reuse2 = p->inveh ? 144.0f : 4.0f;
    if (dx*dx + dy*dy + dz*dz >= max_reuse2) return 0;
    memcpy(p->bone, m->mesh_bone, sizeof(m->mesh_bone));
    p->nbones=m->mesh_nbones; p->mesh_bones=1; p->full_rig=m->mesh_full_rig;
    memcpy(p->bone_group,m->mesh_group,sizeof(p->bone_group));
    if (p->full_rig) { p->pos=m->mesh_feet; p->head=m->mesh_top; }
#ifdef RR_INTERNAL
    /* Keep the previous articulation for a short gap, but carry it with
       the measured model movement so the rig does not freeze then jump. */
    for (int bone = 0; bone < p->nbones; ++bone) {
        p->bone[bone][0] += dx;
        p->bone[bone][1] += dy;
        p->bone[bone][2] += dz;
    }
    if (p->full_rig) {
        p->render_anchor = e->cham_native[RR_RIG_M_SPINE_1_JNT];
        p->render_hierarchy = e->mesh_h;
        p->pos.x += dx; p->pos.y += dy; p->pos.z += dz;
        p->head.x += dx; p->head.y += dy; p->head.z += dz;
    }
#endif
    return 1;
}

static float diag_quat_similarity(const float a[4],const float b[4]) {
    float dot=0, aa=0, bb=0;
    for (int i=0;i<4;++i) { dot+=a[i]*b[i]; aa+=a[i]*a[i]; bb+=b[i]*b[i]; }
    if (!isfinite(dot) || aa<0.25f || bb<0.25f) return 0;
    return fabsf(dot)/sqrtf(aa*bb);
}

/* Diagnostic only: compare local bone rotations, before bind matrices or
 * smoothing. Also compare two immediate reads of the same native slots. */
static void diagnose_local_rotations(const ENT_CACHE* e, MOTION* motion,
                                     const MESH_TRS* trs, int first, int count,
                                     uint64_t matrices) {
    if (!g_pose_diag_enabled || !motion || !e->cham_ready) return;
    const int bone[3]={RR_RIG_M_NECK_JNT,RR_RIG_L_ARM_1_JNT,RR_RIG_R_ARM_1_JNT};
    float q[3][4]; RR_RD_REQ reads[3]; MESH_TRS again[3];
    for (int i=0;i<3;++i) {
        int index=e->cham_idx[bone[i]]-first;
        if (index<0 || index>=count) return;
        memcpy(q[i],trs[index].q,sizeof(q[i]));
        reads[i]=(RR_RD_REQ){matrices+(uint64_t)e->cham_idx[bone[i]]*sizeof(MESH_TRS),sizeof(MESH_TRS),&again[i]};
    }
    ++g_pose_diag.quat_samples;
    const float rest_arm[4]={.0322450772f,-.0249513127f,.499164045f,.865547776f};
    int both_rest=diag_quat_similarity(q[1],rest_arm)>.9990f && diag_quat_similarity(q[2],rest_arm)>.9990f;
    if (both_rest) ++g_pose_diag.both_arms_rest;
    if (motion->diag_quat_count>=2 &&
        diag_quat_similarity(motion->diag_quat[0][1],rest_arm)>.9990f &&
        diag_quat_similarity(motion->diag_quat[0][2],rest_arm)>.9990f &&
        !both_rest && diag_quat_similarity(q[1],motion->diag_quat[1][1])>.9962f &&
        diag_quat_similarity(q[2],motion->diag_quat[1][2])>.9962f)
        ++g_pose_diag.rest_reversions;
    if (motion->diag_quat_count>=2) for (int i=0;i<3;++i) {
        if (diag_quat_similarity(q[i],motion->diag_quat[0][i]) < .9763f &&
            diag_quat_similarity(q[i],motion->diag_quat[1][i]) > .9962f) {
            if (i==0) ++g_pose_diag.neck_reversals;
            else if (i==1) ++g_pose_diag.left_reversals;
            else ++g_pose_diag.right_reversals;
        }
    }
    for (int axis=0;axis<3;++axis) {
        int available=motion->diag_rotation_count;
        for (int length=1;length<=6 && length<available;++length) {
            if (diag_quat_similarity(q[axis],motion->diag_rotation_history[axis][length])<.9962f) continue;
            int apart=1;
            for (int j=0;j<length;++j)
                if (diag_quat_similarity(q[axis],motion->diag_rotation_history[axis][j])>=.9763f) { apart=0; break; }
            if (apart) { ++g_pose_diag.rotation_run_return[length-1]; break; }
        }
        for (int j=7;j>0;--j)
            memcpy(motion->diag_rotation_history[axis][j],motion->diag_rotation_history[axis][j-1],sizeof(q[axis]));
        memcpy(motion->diag_rotation_history[axis][0],q[axis],sizeof(q[axis]));
    }
    if (motion->diag_rotation_count<8) ++motion->diag_rotation_count;
    memcpy(motion->diag_quat[1],motion->diag_quat[0],sizeof(motion->diag_quat[0]));
    memcpy(motion->diag_quat[0],q,sizeof(q));
    if (motion->diag_quat_count<2) ++motion->diag_quat_count;
    if ((g_pose_diag.quat_samples & 7u)==0 && rr_read_batch(reads,3)==3) {
        ++g_pose_diag.pair_samples;
        for (int i=0;i<3;++i) if (diag_quat_similarity(q[i],again[i].q)<.9763f) {
            ++g_pose_diag.pair_changes; break;
        }
    }
}


static void filter_arm_branches(const ENT_CACHE* e,MOTION* motion,MESH_TRS* trs,int first,int count,
                                DWORD now) {
    if(!motion || !e->cham_ready)return;
    int reset=!motion->mesh_valid || motion->mesh_h!=e->mesh_h || motion->mesh_head!=e->mesh_native[0] ||
              motion->cham_root!=e->cham_native[0] || now-motion->mesh_time>=100;
    const int chain_parents[4]={-1,0,1,2};
    MESH_TRS torso[4];float torso_q[4][4];int valid_torso=1;
    for(int b=0;b<4;++b) {
        int index=e->cham_idx[b]-first;
        if(index<0 || index>=count){valid_torso=0;break;}
        torso[b]=trs[index];memcpy(torso_q[b],torso[b].q,sizeof(torso_q[b]));
    }
    RR_V3 torso_tip;
    if(valid_torso && mesh_point(torso,chain_parents,4,3,&torso_tip)) {
        int hold=rr_pose_gate_hold(&motion->torso_gate,torso_q,4,&torso_tip.x,now,reset);
        for(int b=0;b<4;++b) {
            if(hold)trs[e->cham_idx[b]-first]=motion->torso_trs[b];
            else motion->torso_trs[b]=torso[b];
        }
    }
    /* Head rotation is outside the spine/neck chain. Hold its facial subtree
       with it, so the face never mixes a transient head with accepted bones. */
    int head_index=e->cham_idx[RR_RIG_M_HEAD_1_JNT]-first;
    if(head_index>=0 && head_index<count) {
        float head_q[4][4]={0};memcpy(head_q[0],trs[head_index].q,sizeof(head_q[0]));
        int hold=rr_pose_gate_hold(&motion->head_gate,head_q,1,trs[head_index].p,now,reset);
        for(int b=RR_RIG_M_HEAD_1_JNT;b<RR_RIG_L_ARM_0_JNT;++b) {
            int index=e->cham_idx[b]-first,saved=b-RR_RIG_M_HEAD_1_JNT;
            if(index<0 || index>=count)continue;
            if(hold)trs[index]=motion->head_trs[saved];
            else motion->head_trs[saved]=trs[index];
        }
    }
    const int starts[2]={RR_RIG_L_ARM_0_JNT,RR_RIG_R_ARM_0_JNT};
    const int ends[2]={RR_RIG_L_ARMTWIST_JNT,RR_RIG_R_ARMTWIST_JNT};
    for(int side=0;side<2;++side) {
        float q[4][4];MESH_TRS branch[4];int valid=1;
        for(int j=0;j<4;++j) {
            int index=e->cham_idx[starts[side]+j]-first;
            if(index<0 || index>=count) {valid=0;break;}
            memcpy(q[j],trs[index].q,sizeof(q[j]));
            branch[j]=trs[index];
        }
        if(!valid)continue;
        RR_V3 tip;
        if(!mesh_point(branch,chain_parents,4,3,&tip))continue;
        int hold=rr_pose_gate_hold(&motion->arm_gate[side],q,4,&tip.x,now,reset);
        for(int b=starts[side];b<=ends[side];++b) {
            int index=e->cham_idx[b]-first, saved=b-RR_RIG_L_ARM_0_JNT;
            if(index<0 || index>=count)continue;
            if(hold) trs[index]=motion->arm_trs[saved];
            else motion->arm_trs[saved]=trs[index];
        }
        if(hold && g_pose_diag_enabled)++g_pose_diag.arm_branch_holds[side];
    }
}

typedef struct {
    MESH_TRS trs[2048];
    int hierarchy[2048];
    uint64_t slots[2048];
    float world[2048][12];
    uint8_t ready[2048];
} MESH_BONE_SCRATCH;
static PVOID g_mesh_scratch_cache;

static int build_mesh_bones_impl(const ENT_CACHE* e, RR_PLAYER* p, DWORD now,
                                 MESH_BONE_SCRATCH* sc) {
    MESH_TRS* trs = sc->trs;
    int* hierarchy = sc->hierarchy;
    uint64_t* slots = sc->slots;
    static int mesh_batch_state;
    if (!PL(e->mesh_h)) return 0;
    const BR_Config* config = br_get();
    int use_cache=needs_mesh_pose(config, p->inveh);
#ifndef RR_INTERNAL
    use_cache = use_cache && !p->local;
#endif
    MOTION* motion=use_cache ? motion_slot(e->obj) : NULL;
    RR_V3 origin=p->pos;
    if (!p->local && motion && motion->mesh_valid && motion->mesh_h==e->mesh_h &&
        motion->mesh_head==e->mesh_native[0] && motion->mesh_cham_ready==e->cham_ready &&
        (!e->cham_ready || motion->cham_root==e->cham_native[0]) &&
        motion->mesh_nbones>0 && motion->mesh_nbones<=RR_MAX_BONES &&
        now == motion->mesh_time
#ifdef RR_INTERNAL
        && !p->inveh
#endif
        ) {
        float dx=origin.x-motion->mesh_origin.x, dy=origin.y-motion->mesh_origin.y, dz=origin.z-motion->mesh_origin.z;
        if (dx*dx+dy*dy+dz*dz<0.25f) {
            memcpy(p->bone, motion->mesh_bone, sizeof(motion->mesh_bone));
            p->nbones=motion->mesh_nbones; p->mesh_bones=1; p->full_rig=motion->mesh_full_rig;
            memcpy(p->bone_group,motion->mesh_group,sizeof(p->bone_group));
            if (p->full_rig) { p->pos=motion->mesh_feet; p->head=motion->mesh_top; }
            reuse_cham_pose(e, motion, p, origin, now);
            return 1;
        }
    }
    if (motion && (motion->mesh_h!=e->mesh_h || motion->mesh_head!=e->mesh_native[0])) {
        motion->mesh_valid=0;
        motion->mesh_cham_valid=0;
        motion->diag_quat_count=0;
        motion->diag_rotation_count=0;
        motion->cham_hold_pending=0;
    }
    if (motion && e->cham_ready && motion->cham_root!=e->cham_native[0]) {
        motion->mesh_cham_valid=0;
        motion->diag_quat_count=0;
        motion->diag_rotation_count=0;
        motion->cham_hold_pending=0;
    }
    /* +0x10 is the allocated array size; +0x38 is a free-list index and can
     * be smaller than a valid index or -1. Verify each slot's native pointer. */
    uint8_t header[0x28]; int count=0; uint64_t matrices=0,parents=0,pointers=0;
    if (!rr_read(e->mesh_h+0x10,header,sizeof(header))) return 0;
    memcpy(&count,header,4); memcpy(&matrices,header+8,8);
    memcpy(&parents,header+0x10,8); memcpy(&pointers,header+0x20,8);
    if (count <= 0 || count > 2048 || !PL(matrices) || !PL(parents) || !PL(pointers)) return 0;
    const int full_count = count;
    int first = e->mesh_span > 0 ? e->mesh_first : 0;
    if (e->mesh_span > 0) {
        if (first < 0 || first >= count || e->mesh_span > count - first) return 0;
        count = e->mesh_span;
    }
    RR_V3 pt[5];
    MOTION_RIG* rig = (!p->local && motion) ? motion_rig_for(motion) : NULL;
    const int rig_cached = rig && rig->valid && rig->mesh_h == e->mesh_h &&
        rig->full_count == full_count && rig->first == first && rig->span == count &&
        rig->parents_addr == parents && rig->pointers_addr == pointers &&
        (now - rig->slots_checked_at < 1500u);
    if (rig_cached) {
        if (!read_mesh_array(matrices + (uint64_t)first * sizeof(trs[0]), trs, (size_t)count * sizeof(trs[0])))
            return 0;
        memcpy(hierarchy, rig->hierarchy, (size_t)count * sizeof(hierarchy[0]));
        memcpy(slots, rig->slots, (size_t)count * sizeof(slots[0]));
    } else {
        RR_RD_REQ reads[] = {
            {matrices + (uint64_t)first * sizeof(trs[0]), count * sizeof(trs[0]), trs},
            {parents + (uint64_t)first * sizeof(hierarchy[0]), count * sizeof(hierarchy[0]), hierarchy},
            {pointers + (uint64_t)first * sizeof(slots[0]), count * sizeof(slots[0]), slots},
        };
        int copied = -1;
        if (mesh_batch_state >= 0 && reads[0].size + reads[1].size + reads[2].size <= 0xF000) {
            copied = rr_read_batch(reads, (int)_countof(reads));
            if (copied >= 0 && copied != _countof(reads)) return 0;
            if (copied >= 0) mesh_batch_state = 1;
            else if (!mesh_batch_state) mesh_batch_state = -1;
        }
        if (copied < 0) for (size_t i = 0; i < _countof(reads); ++i) {
            if (!read_mesh_array(reads[i].addr, reads[i].dst, reads[i].size)) return 0;
        }
        for (int i = 0; i < count; ++i) {
            int parent = hierarchy[i];
            if (parent != -1) hierarchy[i] = parent >= first && parent < first + count ? parent - first : -2;
        }
        if (rig) {
            rig->mesh_h = e->mesh_h;
            rig->parents_addr = parents;
            rig->pointers_addr = pointers;
            rig->full_count = full_count;
            rig->first = first;
            rig->span = count;
            rig->slots_checked_at = now;
            memcpy(rig->hierarchy, hierarchy, (size_t)count * sizeof(hierarchy[0]));
            memcpy(rig->slots, slots, (size_t)count * sizeof(slots[0]));
            rig->valid = 1;
        }
    }
    diagnose_local_rotations(e,motion,trs,first,count,matrices);
#ifdef RR_CAPTURE_LOCAL
    RR_CAPTURE_LOCAL(e,trs,first,count,now);
#endif
    filter_arm_branches(e,p->local ? NULL : motion,trs,first,count,now);
    /* A root-only entry (mesh_from_root_transform) has no head/torso anchors;
     * the palette scan still seeds from the root slot, so the cham rig can be
     * built without them. The 7-bone chain is the only thing that truly needs
     * all five, and it is the fallback for a rig with no palette. */
    int anchors = 0;
    for (int i = 0; i < 5; ++i) {
        if (e->mesh_idx[i] < 0) continue;
        int index = e->mesh_idx[i] - first;
        if (index < 0 || index >= count || !PL(e->mesh_native[i]) || slots[index] != e->mesh_native[i]) {
            if (rig && rig_cached) rig->valid = 0;
            return 0;
        }
        if (!mesh_point(trs, hierarchy, count, index, &pt[i])) return 0;
        const float tol_xz = p->inveh ? 12.0f : 2.0f;
        const float tol_y = p->inveh ? 6.0f : 3.0f;
        if (fabsf(pt[i].x-p->pos.x)>tol_xz || fabsf(pt[i].y-p->pos.y)>tol_y || fabsf(pt[i].z-p->pos.z)>tol_xz) return 0;
        ++anchors;
    }
    RR_V3 chain[7];
    if (anchors == 5) {
        chain[0]=pt[4]; chain[1]=pt[4]; chain[2]=pt[3]; chain[3]=pt[2];
        chain[4]=pt[1]; chain[5]=pt[0]; chain[6]=pt[0];
        chain[1].y += p->crouch == 1 ? 0.48f : 0.88f; /* pelvis estimate */
        chain[6].y += 0.10f; /* top of head estimate */
    }
    if (build_cham_skin(e,p,trs,hierarchy,slots,first,count,sc->world,sc->ready)) {
        /* full_rig + cham_valid are set inside */
    } else if (anchors == 5) {
        if (rig && rig_cached) rig->valid = 0;
        memcpy(p->bone, chain, sizeof chain);
        p->nbones=7;
        p->full_rig=0;
        p->bone_group[0]=5; p->bone_group[1]=4; p->bone_group[2]=3; p->bone_group[3]=1;
    } else {
        /* No palette and no anchors: let the skel path have the player back
         * rather than stamping a mesh_bones flag over an empty pose. */
        return 0;
    }
    p->mesh_bones=1;
    if (p->cham_valid) p->cham_sample_at=now;
    int top_bone=isfinite(p->bone[RR_RIG_M_HEAD_2_JNT][0]) ? RR_RIG_M_HEAD_2_JNT : RR_RIG_M_HEAD_1_JNT;
    RR_V3 top=p->full_rig ? (RR_V3){p->bone[top_bone][0],p->bone[top_bone][1],p->bone[top_bone][2]}
                          : (anchors == 5 ? chain[6] : p->head);
    const RR_V3 feet = anchors == 5 ? pt[4] : p->pos;
    if (motion) {
        if (p->cham_valid) {
            float hx=origin.x-motion->cham_origin.x, hy=origin.y-motion->cham_origin.y, hz=origin.z-motion->cham_origin.z;
            if (hx*hx+hy*hy+hz*hz>.0225f) motion->cham_hold_pending=0;
            if (g_pose_diag_enabled && !p->local) {
                if (p->inveh) {
                    ++g_pose_diag.seated_samples;
                    if (hx*hx+hy*hy+hz*hz>.0225f) ++g_pose_diag.seated_root_bypass;
                } else ++g_pose_diag.standing_samples;
            }
            if (g_pose_diag_enabled && motion->mesh_cham_valid && motion->mesh_valid && motion->mesh_h==e->mesh_h &&
                motion->mesh_head==e->mesh_native[0] && motion->cham_root==e->cham_native[0] &&
                hx*hx+hy*hy+hz*hz<=.0225f && now-motion->cham_time<100) {
                const int bones[3]={RR_RIG_M_HEAD_1_JNT,RR_RIG_L_ARM_1_JNT,RR_RIG_R_ARM_1_JNT}; int mask=0;
                for (int b=0;b<3;++b) {
                    float sum=0;
                    for(int row=0;row<3;++row) for(int col=0;col<3;++col) {
                        int idx=row*4+col; float v=p->cham_skin[bones[b]][idx]-motion->cham_skin[bones[b]][idx];sum+=v*v;
                    }
                    if (sum>.16f) mask|=1<<b;
                }
                ++g_pose_diag.change_mask[mask];
            }
            if (!p->local &&
#ifdef RR_INTERNAL
                !p->inveh &&
#endif
                motion->mesh_cham_valid && motion->mesh_valid && motion->mesh_h==e->mesh_h &&
                motion->mesh_head==e->mesh_native[0] && motion->cham_root==e->cham_native[0] &&
                hx*hx+hy*hy+hz*hz<=.0225f &&
                rr_cham_coherence_hold(motion->cham_skin,p->cham_skin,motion->cham_yaw,p->rot_yaw,
                                       now,now-motion->cham_time,&motion->cham_hold_since,&motion->cham_hold_pending)) {
                if (g_pose_diag_enabled) { ++g_pose_diag.held_spikes; if (p->inveh) ++g_pose_diag.seated_holds; }
                p->cham_valid=0; p->nbones=0; p->full_rig=0; p->mesh_bones=0;
                return 0;
            }
            p->cham_sample_at = now;
            motion->cham_root = e->cham_native[0];
            motion->cham_time = now;
            motion->cham_origin = origin;
            motion->cham_yaw = p->rot_yaw;
            motion->mesh_cham_valid = 1;
            memcpy(motion->cham_skin,p->cham_skin,sizeof(motion->cham_skin));
        }
        if (!p->full_rig && motion->mesh_valid && motion->mesh_full_rig &&
            now-motion->mesh_time < 150) return 1;
        motion->mesh_h=e->mesh_h; motion->mesh_head=e->mesh_native[0];
        motion->mesh_time=now; motion->mesh_origin=origin; motion->mesh_cham_ready=e->cham_ready;
        motion->mesh_nbones=p->nbones; motion->mesh_full_rig=p->full_rig;
        memcpy(motion->mesh_group,p->bone_group,sizeof(motion->mesh_group));
        motion->mesh_feet=feet; motion->mesh_top=top;
        memcpy(motion->mesh_bone,p->bone,sizeof(motion->mesh_bone));
        motion->mesh_valid=1;
    }
    if (p->full_rig) { p->pos=feet; p->head=top; }
    return 1;
}

static int build_mesh_bones(const ENT_CACHE* e, RR_PLAYER* p, DWORD now) {
    MESH_BONE_SCRATCH* sc = (MESH_BONE_SCRATCH*)InterlockedExchangePointer(&g_mesh_scratch_cache, NULL);
    if (!sc) sc = (MESH_BONE_SCRATCH*)HeapAlloc(GetProcessHeap(), 0, sizeof(MESH_BONE_SCRATCH));
    if (!sc) return 0;
    const int rc = build_mesh_bones_impl(e, p, now, sc);
    if (InterlockedCompareExchangePointer(&g_mesh_scratch_cache, sc, NULL) != NULL)
        HeapFree(GetProcessHeap(), 0, sc);
    return rc;
}

#ifdef RR_PORT_DIAGNOSTICS
static int vehicle_marker_position(const VEH_CACHE* v, const RR_V3* model, RR_V3* out) {
    if (!PL(v->marker_transform) || !PL(v->marker_native) || !PL(v->marker_h) ||
        rr_u64(v->marker_transform+0x10)!=v->marker_native) return 0;
    uint8_t native_fields[12], header[0x28]; uint64_t h=0, matrices=0,parents=0,pointers=0;
    int capacity=0,idx=-1;
    if (!rr_read(v->marker_native+0x28,native_fields,sizeof(native_fields))) return 0;
    memcpy(&h,native_fields,8); memcpy(&idx,native_fields+8,4);
    if (h!=v->marker_h || !rr_read(h+0x10,header,sizeof(header))) return 0;
    memcpy(&capacity,header,4); memcpy(&matrices,header+8,8);
    memcpy(&parents,header+0x10,8); memcpy(&pointers,header+0x20,8);
    if (capacity<1 || capacity>2048 || idx!=v->marker_idx || idx<0 || idx>=capacity ||
        !PL(matrices) || !PL(parents) || !PL(pointers) || rr_u64(pointers+(uint64_t)idx*8)!=v->marker_native) return 0;
    MESH_TRS trs[2048]; int hierarchy[2048]; RR_V3 pos;
    if (!read_mesh_array(matrices,trs,(size_t)capacity*sizeof(trs[0])) ||
        !read_mesh_array(parents,hierarchy,(size_t)capacity*sizeof(hierarchy[0])) ||
        !mesh_point(trs,hierarchy,capacity,idx,&pos)) return 0;
    float x=pos.x-model->x,y=pos.y-model->y,z=pos.z-model->z;
    if (x*x+y*y+z*z>225.0f) return 0;
    *out=pos; return 1;
}

/* Camera. */
#endif
static int read_camera_from_local(RR_CAMERA* cam) {
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    int count = g_ncache;
    static ENT_CACHE loc[RR_MAX_PLAYERS];
    memcpy(loc, g_cache, sizeof(ENT_CACHE) * (size_t)count);
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    for (int i = 0; i < count; i++) {
        if (!loc[i].local) continue;
        float pos[3] = { 0, 0, 0 }, look[3] = { 0, 0, 0 };
        if (!rr_read(loc[i].tr + RR_OFF_CTM_X, pos, sizeof(pos))) return 0;
        uint64_t lm = rr_u64(loc[i].obj + RR_OFF_LOOK_MODEL);
        if (!PL(lm)) return 0;
        if (!rr_read(lm + 0x10, look, sizeof(look))) return 0;
        float len = sqrtf(look[0]*look[0] + look[1]*look[1] + look[2]*look[2]);
        if (len < 0.5f) return 0;
        look[0] /= len; look[1] /= len; look[2] /= len;
        /* Eye position, no lateral offset: the 2.5 m third-person pull-back made
         * the projection drift as the look direction changed. */
        cam->pos.x = pos[0];
        cam->pos.y = pos[1] + 1.60f;
        cam->pos.z = pos[2];
        cam->fwd.x = look[0]; cam->fwd.y = look[1]; cam->fwd.z = look[2];
        {
            float rx = cam->fwd.z, ry = 0.0f, rz = -cam->fwd.x;
            float rl = sqrtf(rx*rx + rz*rz);
            if (rl < 1e-4f) { rx = 1.0f; ry = 0.0f; rz = 0.0f; rl = 1.0f; }
            rx /= rl; rz /= rl;
            cam->right.x = rx; cam->right.y = ry; cam->right.z = rz;
            cam->up.x = cam->fwd.y * rz - cam->fwd.z * ry;
            cam->up.y = cam->fwd.z * rx - cam->fwd.x * rz;
            cam->up.z = cam->fwd.x * ry - cam->fwd.y * rx;
        }
        cam->rot.w = 1.0f;
        cam->fov = g_fov;
        cam->valid = 1;
        return 1;
    }
    return 0;
}

static int read_camera(RR_CAMERA* cam) {
    memset(cam, 0, sizeof(*cam));
    const BR_Config* cfg = br_get();
    /* Accept validated BattleCameraModel when near local OR when local transform is
     * transiently unavailable (-1) OR when third-person / freecam / vehicle view extends range. */
    const int near_state = camera_near_local(g_cam_obj);
#ifdef RR_INTERNAL
    const int extended_camera = cfg->cam_freecam || cfg->cam_third_person;
#else
    const int extended_camera = 0;
#endif
    const int allow_cam = (near_state != 0 && camera_validate(g_cam_obj)) ||
                          (extended_camera && camera_validate(g_cam_obj));
    if (allow_cam) {
        uint8_t buf[0x50];
        if (rr_read(g_cam_obj + RR_OFF_CAM_POS, buf, sizeof(buf))) {
            memcpy(&cam->pos, buf + 0x00, sizeof(RR_V3));
            memcpy(&cam->rot, buf + (RR_OFF_CAM_ROT - RR_OFF_CAM_POS), sizeof(RR_Q4));
            memcpy(&cam->fwd, buf + (RR_OFF_CAM_FWD - RR_OFF_CAM_POS), sizeof(RR_V3));
            memcpy(&cam->right, buf + (RR_OFF_CAM_RIGHT - RR_OFF_CAM_POS), sizeof(RR_V3));
            memcpy(&cam->up, buf + (RR_OFF_CAM_UP - RR_OFF_CAM_POS), sizeof(RR_V3));
            cam->fov = g_fov;
            /* CinemachineBrain.CurrentCameraState holds the live CarCamera pose,
             * blended FOV, LensShift, GateFit, and SensorSize (unlike BattleCameraModel
             * which updates earlier in Update()). */
            const uint64_t brain = cl_brain();
            if (brain) {
                RR_CAMERA brain_cam = *cam;
                if (camera_read_brain_state(brain, &brain_cam, 1)) {
                    float dx = brain_cam.pos.x - cam->pos.x;
                    float dy = brain_cam.pos.y - cam->pos.y;
                    float dz = brain_cam.pos.z - cam->pos.z;
                    if (dx*dx + dy*dy + dz*dz < 3600.0f) {
                        *cam = brain_cam;
                    }
                }
            }
            cam->valid = 1;
            cam->model_source = g_cam_obj;
            return 1;
        }
    }
    return read_camera_from_local(cam);
}

int game_aim_target(int32_t character_id) {
    if (!PL(g_battle_model)) return 0;
    const uint64_t aim = rr_u64(g_battle_model + RR_OFF_BATTLE_AIM);
    if (!PL(aim) || !class_named(rr_u64(aim), "AimTargetModel")) return 0;
    const int32_t id = character_id > 0 ? character_id : 0;
    /* AimTargetModel.Type: 0 Undefined, 3 BattleCharacter. */
    const int32_t type = id ? 3 : 0;
    int ok = rr_write(aim + RR_OFF_AIM_CHARACTER_ID, &id, sizeof id);
    ok &= rr_write(aim + RR_OFF_AIM_TARGET_TYPE, &type, sizeof type);
    return ok;
}

/* Silent aim: ShotArgsSystem builds the shot ray from the local
 * BattleCharacterModel.LookDirection (LookDirectionModel._value at 0x10) with
 * the camera as origin. ShotInterpolationModel lerps the previous direction
 * toward the current one across the tick, so a moving target keeps a one-tick
 * lead on whatever only _value carries. AimTargetModel stays reticle-only.
 *
 * The look tick rewrites _value from the mouse every frame, which is why a
 * single write per frame loses on the frame the shot is actually built. The
 * writer therefore pins all three copies the shot path can read, polls _value
 * at 4 kHz and re-states the direction the moment the game overwrites it, so
 * the mouse direction is exposed for well under a millisecond per frame. */
#define RR_OFF_CHAR_LOOK      0x70u   /* BattleCharacterModel.LookDirection */
#define RR_OFF_CHAR_LASTLOOK  0x88u   /* BattleCharacterModel.LastLookDirection */
#define RR_OFF_CHAR_SHOTINT   0x108u  /* BattleCharacterModel.ShotInterpolationModel */
#define RR_OFF_LOOK_VALUE     0x10u   /* LookDirectionModel._value */
#define RR_OFF_SHOT_LOOKDIR   0x1Cu   /* ShotInterpolationModel._lookDirection */
#define RR_OFF_LAST_DIR       0x18u   /* LastLookDirectionModel.Direction */
#define RR_SA_POLL_HZ         4000

static volatile LONG  g_sa_on;
static volatile LONG  g_spinbot_on;
static volatile float g_sa_pt[3];   /* silent aim target */
static volatile LONG  g_sa_thread;
static volatile LONG  g_sa_bim_dirty;
static uint64_t       g_sa_bim_last;
static DWORD          g_sa_bim_last_world;

typedef struct {
    uint64_t local, look, repl_look, look_in, shotint, lastlook;
    DWORD    at;
} SA_CHAIN;

static SA_CHAIN g_sa_chain;
static RR_V3    g_sa_eye;
static DWORD    g_sa_eye_at;
static uint64_t cl_rot_model(void);

static uint64_t sa_local(void) {
    const uint64_t local = (uint64_t)InterlockedCompareExchange64(&g_local_obj_cache, 0, 0);
    return PL(local) ? local : 0;
}

/* Pointers only move on respawn, so the chain is re-read four times a second;
 * a local that vanished forces an immediate rebuild. Missing pieces are left
 * zero and each writer skips what it needs. */
static int sa_chain(SA_CHAIN* c) {
    const uint64_t local = sa_local();
    if (!local) return 0;
    const DWORD now = timeGetTime();
    const DWORD ttl = (c->look && c->repl_look && c->look_in) ? 250u : 50u;
    if (local == c->local && now - c->at <= ttl) return 1;
    c->local = local;
    c->at = now;
    c->look = c->repl_look = c->look_in = c->shotint = c->lastlook = 0;

    const uint64_t look = rr_u64(local + RR_OFF_CHAR_LOOK);
    if (u_is(look, "LookDirectionModel")) {
        c->look = look;
        const uint64_t rl = rr_u64(local + RR_OFF_CHAR_REPL_LOOK);
        const uint64_t li = rr_u64(local + RR_OFF_CHAR_LOOK_INPUT);
        const uint64_t si = rr_u64(local + RR_OFF_CHAR_SHOTINT);
        const uint64_t ll = rr_u64(local + RR_OFF_CHAR_LASTLOOK);
        if (u_is(rl, "ReplicatedLookDirectionModel")) c->repl_look = rl;
        if (u_is(li, "LookDirectionInputModel")) c->look_in = li;
        if (u_is(si, "ShotInterpolationModel")) c->shotint = si;
        if (u_is(ll, "LastLookDirectionModel")) c->lastlook = ll;
    }

    return 1;
}

static uint64_t sa_battle_input_model(void) {
    const uint64_t bm = g_battle_model;
    if (!PL(bm)) return 0;
    const uint64_t bim = rr_u64(bm + RR_OFF_BATTLE_INPUT_MODEL);
    return u_is(bim, "BattleInputModel") ? bim : 0;
}

void game_trigger_shot(void) {
    const uint64_t bim = sa_battle_input_model();
    if (!PL(bim)) return;
    const uint8_t one = 1;
    rr_write(bim + RR_OFF_BIM_IS_SHOT, &one, 1);
}

void game_trigger_jump(void) {
    const uint64_t bim = sa_battle_input_model();
    if (!PL(bim)) return;
    const uint8_t one = 1;
    rr_write(bim + RR_OFF_BIM_IS_JUMP, &one, 1);
}

static void sa_restore_bim(void) {
    if (!InterlockedExchange(&g_sa_bim_dirty, 0)) return;
    const uint64_t bim = sa_battle_input_model();
    const uint64_t rot = cl_rot_model();
    if (!bim || !rot) return;
    float angles[2] = {0.0f, 0.0f};
    if (!rr_read(rot + RR_OFF_ROTIN_YAW, angles, sizeof angles) ||
        !isfinite(angles[0]) || !isfinite(angles[1])) return;
    const uint8_t chg = 1;
    rr_write(bim + RR_OFF_BIM_LOOK_DIR, angles, sizeof angles);
    rr_write(bim + RR_OFF_BIM_LOOK_CHANGED, &chg, sizeof chg);
}

/* Death cam, spectate and the frames right after a respawn all fail the
 * ownership test; the camera position from the last 250 ms is still the
 * shooter's, so the shot keeps lining up instead of dropping out. */
static int sa_eye(RR_V3* eye) {
    RR_V3 pos;
    if (camera_near_local(g_cam_obj) == 1 && rr_read(g_cam_obj + RR_OFF_CAM_POS, &pos, sizeof pos)) {
        g_sa_eye = pos;
        g_sa_eye_at = timeGetTime();
        *eye = pos;
        return 1;
    }
    if (timeGetTime() - g_sa_eye_at > 250) return 0;
    *eye = g_sa_eye;
    return 1;
}

static int silent_write(SA_CHAIN* c) {
    const uint64_t bim = sa_battle_input_model();
    uint8_t is_shot = 0, is_first = 0;
    const int lmb = (GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0;
    if (bim) {
        rr_read(bim + RR_OFF_BIM_IS_SHOT, &is_shot, 1);
        rr_read(bim + RR_OFF_BIM_FIRST_SHOT_QUEUE, &is_first, 1);
    }
    if (!lmb && !is_shot && !is_first) {
        sa_restore_bim();
        return 0;
    }

    RR_V3 eye;
    if (!sa_eye(&eye)) return 0;
    const float dx = g_sa_pt[0] - eye.x, dy = g_sa_pt[1] - eye.y, dz = g_sa_pt[2] - eye.z;
    const float len = sqrtf(dx*dx + dy*dy + dz*dz);
    if (!(len > 0.5f) || !isfinite(len)) return 0;
    const float vx = dx / len, vy = dy / len, vz = dz / len;

    /* Enforce a <= 12 deg micro-cone from live camera forward so wide/rage
     * snaps never replicate to the server. */
    RR_V3 cam_fwd;
    if (PL(g_cam_obj) && rr_read(g_cam_obj + RR_OFF_CAM_FWD, &cam_fwd, sizeof(cam_fwd))) {
        const float fl = sqrtf(cam_fwd.x * cam_fwd.x + cam_fwd.y * cam_fwd.y + cam_fwd.z * cam_fwd.z);
        if (fl > 0.5f && isfinite(fl)) {
            const float dot = (cam_fwd.x * vx + cam_fwd.y * vy + cam_fwd.z * vz) / fl;
            if (dot < 0.978f) {
                sa_restore_bim();
                return 0;
            }
        }
    }

    /* Organic per-window angular variance prevents identical sub-pixel snaps. */
    const uint32_t win = (uint32_t)(GetTickCount64() / 90ULL);
    const uint32_t h1 = (win * 2654435761u) ^ 0x9E3779B9u;
    const uint32_t h2 = (h1 * 2246822519u) ^ 0x85EBCA6Bu;
    const float jyaw = (((float)(h1 & 0xFFFFu) / 32768.0f) - 1.0f) * 0.0012f;
    const float jpitch = (((float)(h2 & 0xFFFFu) / 32768.0f) - 1.0f) * 0.0012f;
    const float base_yaw = atan2f(vx, vz) + jyaw;
    const float base_pitch = asinf(fmaxf(-1.0f, fminf(1.0f, -vy))) + jpitch;
    const float cp = cosf(base_pitch), sp = sinf(base_pitch);
    const float v[3] = { sinf(base_yaw) * cp, -sp, cosf(base_yaw) * cp };
    const float angles[2] = { base_yaw, base_pitch };

    float cur_bim[2] = {0.0f, 0.0f};
    int bim_needs = 0;
    if (bim) {
        if (!rr_read(bim + RR_OFF_BIM_LOOK_DIR, cur_bim, sizeof cur_bim) ||
            fabsf(cur_bim[0] - angles[0]) > 1e-4f || fabsf(cur_bim[1] - angles[1]) > 1e-4f)
            bim_needs = 1;
    }

    float cur[3];
    const int look_match = rr_read(c->look + RR_OFF_LOOK_VALUE, cur, sizeof cur) &&
        cur[0]*v[0] + cur[1]*v[1] + cur[2]*v[2] > 0.9999f;
    if (look_match && !bim_needs) return 1;

    int ok = 1;
    if (!look_match) {
        ok = rr_write(c->look + RR_OFF_LOOK_VALUE, v, sizeof v);
        rr_write(c->look + RR_OFF_LOOK_YAW, &angles[0], 4);
        rr_write(c->look + RR_OFF_LOOK_PITCH, &angles[1], 4);
        if (c->repl_look) {
            const uint64_t rdir = rr_u64(c->repl_look + 0x10);
            if (PL(rdir)) rr_write(rdir + RR_OFF_PRIM_VALUE, v, sizeof v);
        }
        if (c->shotint) rr_write(c->shotint + RR_OFF_SHOT_LOOKDIR, v, sizeof v);
        if (c->lastlook) rr_write(c->lastlook + RR_OFF_LAST_DIR, v, sizeof v);
    }
    if (c->look_in) {
        const uint8_t one = 1;
        rr_write(c->look_in + RR_OFF_LOOKIN_X, angles, sizeof angles);
        rr_write(c->look_in + RR_OFF_LOOKIN_CONTAINS, &one, sizeof one);
    }
    if (bim && bim_needs) {
        const uint8_t chg = 1;
        rr_write(bim + RR_OFF_BIM_LOOK_DIR, angles, sizeof angles);
        rr_write(bim + RR_OFF_BIM_LOOK_CHANGED, &chg, sizeof chg);
        g_sa_bim_last = bim;
        g_sa_bim_last_world = (DWORD)(g_world & 0xFFFFFFFFu);
        InterlockedExchange(&g_sa_bim_dirty, 1);
    }
    return ok;
}

static int sa_any(void) {
    return InterlockedCompareExchange(&g_sa_on, 0, 0) != 0 ||
           InterlockedCompareExchange(&g_spinbot_on, 0, 0) != 0;
}

static int spinbot_moving(uint64_t local) {
    static DWORD last_check = 0;
    static DWORD last_move_at = 0;
    static RR_V3 prev_pos = {0, 0, 0};
    static int have_prev = 0;
    static uint64_t prev_local = 0;

    const DWORD now = GetTickCount();
    if (now - last_check < 25u && last_check != 0)
        return (now - last_move_at) <= 120u;
    last_check = now;

    int moving = 0;
    HWND fg = GetForegroundWindow();
    DWORD fg_pid = 0;
    if (fg) GetWindowThreadProcessId(fg, &fg_pid);
    if (fg_pid == GetCurrentProcessId()) {
        if ((GetAsyncKeyState('W') & 0x8000) || (GetAsyncKeyState('A') & 0x8000) ||
            (GetAsyncKeyState('S') & 0x8000) || (GetAsyncKeyState('D') & 0x8000)) {
            moving = 1;
        }
    }

    if (!moving && PL(local)) {
        const uint64_t tr = rr_u64(local + RR_OFF_CHAR_TRANSFORM);
        RR_V3 p = {0, 0, 0};
        if (PL(tr) && rr_read(tr + RR_OFF_CTM_X, &p, sizeof p)) {
            if (have_prev && prev_local == local) {
                float dx = p.x - prev_pos.x, dz = p.z - prev_pos.z;
                if (dx * dx + dz * dz > 0.0004f) moving = 1;
            }
            prev_pos = p;
            prev_local = local;
            have_prev = 1;
        }
    } else if (!PL(local)) {
        have_prev = 0;
        prev_local = 0;
    }

    if (moving) last_move_at = now;
    return (now - last_move_at) <= 120u;
}

static void spinbot_write(SA_CHAIN* c) {
    const int firing = (GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0;
    if (firing || !spinbot_moving(c ? c->local : 0)) {
        sa_restore_bim();
        return;
    }
    const uint64_t bim = sa_battle_input_model();
    const uint64_t ms = GetTickCount64();
    const float t = (float)(ms % 60000u) * 0.001f;
    const int mode = br_get()->spinbot_mode;
    /* Bounded anti-aim patterns (weave / jitter / slow orbit), never extreme pitch. */
    float yaw = fmodf(t * 3.8f, 6.2831853f);
    if (yaw > 3.14159265f) yaw -= 6.2831853f;
    float pitch = 0.14f * sinf(t * 2.7f);
    if (mode == 1) {
        const float sign = ((ms / 95u) & 1u) ? 0.55f : -0.55f;
        yaw = fmodf(t * 2.4f + sign, 6.2831853f);
        if (yaw > 3.14159265f) yaw -= 6.2831853f;
        pitch = 0.08f * (((ms / 130u) & 1u) ? 1.0f : -1.0f);
    } else if (mode == 2) {
        yaw = fmodf(t * 3.4f, 6.2831853f);
        if (yaw > 3.14159265f) yaw -= 6.2831853f;
        pitch = 0.04f * cosf(t * 1.9f);
    }
    const float angles[2] = { yaw, pitch };
    const float cp = cosf(angles[1]), sp = sinf(angles[1]);
    const float v[3] = { sinf(yaw) * cp, -sp, cosf(yaw) * cp };
    if (c->look) {
        rr_write(c->look + RR_OFF_LOOK_VALUE, v, sizeof v);
        rr_write(c->look + RR_OFF_LOOK_YAW, &angles[0], 4);
        rr_write(c->look + RR_OFF_LOOK_PITCH, &angles[1], 4);
    }
    if (c->repl_look) {
        const uint64_t rdir = rr_u64(c->repl_look + 0x10);
        if (PL(rdir)) rr_write(rdir + RR_OFF_PRIM_VALUE, v, sizeof v);
    }
    if (c->lastlook) rr_write(c->lastlook + RR_OFF_LAST_DIR, v, sizeof v);
    if (c->look_in) {
        const uint8_t one = 1;
        rr_write(c->look_in + RR_OFF_LOOKIN_X, angles, sizeof angles);
        rr_write(c->look_in + RR_OFF_LOOKIN_CONTAINS, &one, sizeof one);
    }
    if (bim) {
        const uint8_t chg = 1;
        rr_write(bim + RR_OFF_BIM_LOOK_DIR, angles, sizeof angles);
        rr_write(bim + RR_OFF_BIM_LOOK_CHANGED, &chg, sizeof chg);
        g_sa_bim_last = bim;
        g_sa_bim_last_world = (DWORD)(g_world & 0xFFFFFFFFu);
        InterlockedExchange(&g_sa_bim_dirty, 1);
    }
}

static DWORD WINAPI silent_worker(LPVOID p) {
    (void)p;
    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
    const LONGLONG slot = freq.QuadPart / RR_SA_POLL_HZ;
    for (;;) {
        if (!sa_any()) {
            sa_restore_bim();
            Sleep(10);
            continue;
        }
        LARGE_INTEGER start;
        QueryPerformanceCounter(&start);
        SA_CHAIN* c = &g_sa_chain;
        __try {
            if (sa_chain(c)) {
                if (InterlockedCompareExchange(&g_sa_on, 0, 0)) {
                    if (!silent_write(c) && InterlockedCompareExchange(&g_spinbot_on, 0, 0))
                        spinbot_write(c);
                } else if (InterlockedCompareExchange(&g_spinbot_on, 0, 0)) {
                    spinbot_write(c);
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
        for (;;) {
            LARGE_INTEGER now;
            QueryPerformanceCounter(&now);
            if (now.QuadPart - start.QuadPart >= slot) break;
            Sleep(0);   /* yields the rest of the slot, never spins hot */
        }
    }
    return 0;
}

static void silent_start(void) {
    if (InterlockedCompareExchange(&g_sa_thread, 1, 0) != 0) return;
    HANDLE th = rr_thread_start(silent_worker, NULL);
    if (th) CloseHandle(th);
    else InterlockedExchange(&g_sa_thread, 0);
}

void game_silent_aim(int on, RR_V3 target) {
    if (!on) {
        InterlockedExchange(&g_sa_on, 0);
        return;
    }
    g_sa_pt[0] = target.x;
    g_sa_pt[1] = target.y;
    g_sa_pt[2] = target.z;
    InterlockedExchange(&g_sa_on, 1);
    silent_start();
}

/* ---- camera lock / camera FOV ---- */
/* The lock turns the view through the model the rig reads:
 * BattleAimTargetUpdater._playerRotationInput (0x38) -> PlayerRotationInputModel
 * _yaw (0x10) / _pitch (0x14). That is a plain two-float input model, so the
 * writer reads the pair and the live camera once per tick and writes back the
 * model's own value plus the angular error. Units (degrees or radians) and per
 * axis sign are read once on engage by comparing the model with the camera
 * forward; there is no learning loop, no sensitivity mute and no sign flipping
 * after that. Smoothing is a first-order approach on the error; 0 is instant.
 * The 0xB0 Cinemachine CameraState stays out of this path: it is the brain's
 * per-frame output and an outside write there is overwritten before render. */
/* Each tick costs one batched read (camera block + rotation pair) and one
 * 8-byte yaw/pitch store. */
#define RR_CL_POLL_HZ 250
#define RR_CL_RAD2DEG 57.2957795f
#define RR_CL_TAU_S 0.14f          /* base slew time constant, seconds */
/* The aiming pass feeds the point once per snapshot. Older than this means the
 * feed stopped (menu, focus loss, no target) and the writer must hold still
 * instead of dragging the camera at the last known spot. */
#define RR_CL_POINT_MAX_MS 150u

static volatile LONG  g_cl_on;
static volatile LONG  g_cl_thread;
static volatile LONG  g_cl_engaged;
static volatile float g_cl_pt[3];
static volatile DWORD g_cl_pt_at;      /* timeGetTime() when the point was fed */
static volatile float g_cl_fov;        /* 0 leaves the game's own FOV alone */
static volatile float g_cl_smooth = 1.0f;

/* Model units per camera degree and the sign of each axis, read once per
 * rotation model by comparing it against the live camera. A rotation input
 * model stores angles in degrees or radians, and a model can mirror one axis;
 * both are answered at engage, and every later write is a direct correction
 * of the model's own value against the camera's error. No learning loop, no
 * sign flipping, no sensitivity muting: if the write does not turn the view
 * the model is not the one the game reads, and no amount of tuning fixes it. */
static float g_cl_yaw_unit = 1.0f, g_cl_pitch_unit = 1.0f;
static float g_cl_yaw_sign = 1.0f, g_cl_pitch_sign = 1.0f;
static float g_cl_pt_s[3];             /* 15 ms low-passed aim point */
static int   g_cl_pt_s_valid;
static uint64_t g_cl_rot;

static float cl_wrap180(float d) {
    d = fmodf(d + 180.0f, 360.0f);
    if (d < 0.0f) d += 360.0f;
    return d - 180.0f;
}

static volatile LONG64 g_gom_brain_cache = 0;
static volatile LONG64 g_gom_brain_world = 0;

static uint64_t cl_brain_gom(void) {
    static DWORD last_try = 0;
    const uint64_t world = g_world;
    const uint64_t cached = (uint64_t)g_gom_brain_cache;
    if (PL(cached) && (uint64_t)g_gom_brain_world == world && class_named(rr_u64(cached), "CinemachineBrain"))
        return cached;
    const DWORD now = timeGetTime();
    if (now - last_try < 10000 && (uint64_t)g_gom_brain_world == world) return 0;
    last_try = now;
    InterlockedExchange64(&g_gom_brain_world, (LONG64)world);
    InterlockedExchange64(&g_gom_brain_cache, 0);

    uint64_t module = 0; uint32_t size = 0;
    if (!rr_module("UnityPlayer.dll", &module, &size) || size < RR_UNITY_GOM_RVA + 8) return 0;
    const uint64_t gom = rr_u64(module + RR_UNITY_GOM_RVA);
    if (!PL(gom)) return 0;
    uint64_t node = rr_u64(gom + 0x20);
    const uint64_t end = gom + 0x18;
    for (int n = 0; PL(node) && node != end && n < 8192; ++n) {
        const uint64_t object = rr_u64(node + 0x10);
        char name[64];
        if (PL(object) && ascii_at(rr_u64(object + 0x50), name, sizeof(name)) &&
            (!strcmp(name, "Main Camera") || !strcmp(name, "MainCamera") ||
             !strcmp(name, "BattleCamera") || !strcmp(name, "BattleScreen"))) {
            const uint64_t brain = object_find_component(object, "CinemachineBrain");
            if (brain) { InterlockedExchange64(&g_gom_brain_cache, (LONG64)brain); return brain; }
            const uint64_t view = object_find_component(object, "BattleScreenView");
            if (view) {
                const uint64_t vb = rr_u64(view + 0xA8);
                if (PL(vb) && class_named(rr_u64(vb), "CinemachineBrain")) {
                    InterlockedExchange64(&g_gom_brain_cache, (LONG64)vb);
                    return vb;
                }
            }
        }
        const uint64_t next = rr_u64(node + 8);
        if (next == node) break;
        node = next;
    }
    return 0;
}

static uint64_t cl_brain(void) {
    static volatile LONG64 s_brain_ptr, s_brain_klass, s_brain_world, s_brain_checked;
    const uint64_t world = g_world;
    const DWORD now = GetTickCount();
    const uint64_t fast = (uint64_t)InterlockedCompareExchange64(&s_brain_ptr, 0, 0);
    const uint64_t fast_k = (uint64_t)InterlockedCompareExchange64(&s_brain_klass, 0, 0);
    if (PL(fast) && fast_k && (uint64_t)InterlockedCompareExchange64(&s_brain_world, 0, 0) == world &&
        (now - (DWORD)InterlockedCompareExchange64(&s_brain_checked, 0, 0)) < 500u &&
        rr_u64(fast) == fast_k) {
        return fast;
    }
    uint64_t found = 0;
    const uint64_t aim = g_aim_updater;
    if (aim_updater_valid(aim, g_battle) &&
        rr_u64(g_battle + RR_OFF_BATTLE_WORLD) == world) {
        const uint64_t brain = rr_u64(aim + RR_OFF_AIM_BRAIN);
        if (PL(brain) && class_named(rr_u64(brain), "CinemachineBrain")) found = brain;
    }
    if (!found) {
        const uint64_t cached = (uint64_t)g_gom_brain_cache;
        if (PL(cached) && (uint64_t)g_gom_brain_world == world && class_named(rr_u64(cached), "CinemachineBrain"))
            found = cached;
    }
    if (found) {
        const uint64_t k = rr_u64(found);
        InterlockedExchange64(&s_brain_world, (LONG64)world);
        InterlockedExchange64(&s_brain_klass, (LONG64)k);
        InterlockedExchange64(&s_brain_checked, (LONG64)now);
        InterlockedExchange64(&s_brain_ptr, (LONG64)found);
    } else {
        InterlockedExchange64(&s_brain_ptr, 0);
    }
    return found;
}

#ifdef RR_INTERNAL
typedef void (*RR_PUSH_CAMERA)(uint64_t, void*, void*);
typedef uint64_t (*RR_OUTPUT_CAMERA)(uint64_t, void*);
typedef float (*RR_GET_CAMERA_FOV)(uint64_t, void*);

static SRWLOCK g_camera_state_lock = SRWLOCK_INIT;
static RR_V3 g_camera_target;
static DWORD g_camera_target_at;
static uint64_t g_camera_target_model;
static uint64_t g_camera_target_id, g_camera_target_world;
static int g_camera_smooth, g_camera_assist;
static RR_CAMERA g_output_camera;
static DWORD g_output_camera_at;
static uint64_t g_output_camera_world;

static RR_Q4 camera_look(float yaw, float pitch) {
    const float cy = cosf(yaw * 0.5f), sy = sinf(yaw * 0.5f);
    const float cp = cosf(pitch * 0.5f), sp = sinf(pitch * 0.5f);
    return (RR_Q4){cy*sp, sy*cp, -sy*sp, cy*cp};
}

static RR_Q4 quat_normalize(RR_Q4 q) {
    const float len = sqrtf(q.x*q.x + q.y*q.y + q.z*q.z + q.w*q.w);
    if (!(len > 1e-5f)) return (RR_Q4){0.0f, 0.0f, 0.0f, 1.0f};
    const float inv = 1.0f / len;
    return (RR_Q4){q.x*inv, q.y*inv, q.z*inv, q.w*inv};
}

static float quat_angle(RR_Q4 a, RR_Q4 b) {
    a = quat_normalize(a);
    b = quat_normalize(b);
    float dot = fabsf(a.x*b.x + a.y*b.y + a.z*b.z + a.w*b.w);
    if (dot > 1.0f) dot = 1.0f;
    return 2.0f * acosf(dot);
}

static RR_Q4 camera_blend(RR_Q4 from, RR_Q4 to, int smooth, float dt_ms, int assist, float strength) {
    if (smooth <= 0) return to;
    if (strength <= 0.0f) return quat_normalize(from);
    const float norm = sqrtf(from.x*from.x + from.y*from.y + from.z*from.z + from.w*from.w);
    if (!(norm > 0.5f && norm < 1.5f)) return to;
    from = (RR_Q4){from.x/norm, from.y/norm, from.z/norm, from.w/norm};
    to = quat_normalize(to);
    float dot = from.x*to.x + from.y*to.y + from.z*to.z + from.w*to.w;
    if (dot < 0.0f) {
        to = (RR_Q4){-to.x,-to.y,-to.z,-to.w};
        dot = -dot;
    }
    const float clamped_dt = dt_ms < 0.5f ? 0.5f : (dt_ms > 50.0f ? 50.0f : dt_ms);
    const float tau = (smooth <= 0 && !assist) ? 2.0f
                    : (assist ? (6.0f + 4.5f * (float)smooth) : (4.0f + 3.0f * (float)smooth));
    float mix = (1.0f - expf(-clamped_dt / tau)) * strength;
    if (mix <= 1e-4f) return from;
    if (mix >= 0.9999f) return to;
    float a = 1.0f - mix, b = mix;
    if (dot < 0.9995f) {
        const float angle = acosf(dot), inverse = 1.0f / sinf(angle);
        a = sinf(a*angle) * inverse;
        b = sinf(b*angle) * inverse;
    }
    RR_Q4 q = {a*from.x+b*to.x, a*from.y+b*to.y, a*from.z+b*to.z, a*from.w+b*to.w};
    return quat_normalize(q);
}

static int install_camera_push(void);
static void capture_muzzle(uint64_t world);
static void local_model_frame(int enabled);
static void mat_chams_frame(void);
static int lm_has_active_state(void);
static int mc_has_active_records(void);

int game_scene_hook_busy(void) {
    return mc_has_active_records() || lm_has_active_state();
}


static void camera_apply_look(RR_Q4 rotation, uint64_t world) {
    const uint64_t battle = g_battle, model = g_battle_model;
    if (!PL(battle) || rr_u64(battle + RR_OFF_BATTLE_WORLD) != world ||
        !u_is(model, "BattleModel") || rr_u64(model + RR_OFF_BATTLE_ENTITIES) != battle) return;
    const uint64_t input = rr_u64(model + RR_OFF_BATTLE_ROTATION);
    if (!u_is(input, "PlayerRotationInputModel")) return;

    const RR_V3 forward = camera_rotate(rotation, (RR_V3){0,0,1});
    const float yaw = atan2f(forward.x, forward.z);
    const float pitch = -atan2f(forward.y, hypotf(forward.x, forward.z));
    if (!isfinite(yaw) || !isfinite(pitch)) return;
    typedef void (*SET_ROTATION)(uint64_t, float, float, float, void*);
    typedef void (*SET_LOOK)(uint64_t, uint64_t, void*);
    const SET_ROTATION set_rot = DYN_FN(DYN_ROT_SET_ROTATION, SET_ROTATION);
    void* mi_rot = (void*)rr_dyn_method_info(DYN_ROT_SET_ROTATION);
    if (set_rot && mi_rot) set_rot(input, yaw, pitch, 0.0f, mi_rot);
    const uint64_t battle_input = rr_u64(model + 0x50);
    if (u_is(battle_input, "BattleInputModel")) {
        const SET_LOOK set_look = DYN_FN(DYN_BIM_SET_LOOK, SET_LOOK);
        void* mi_look = (void*)rr_dyn_method_info(DYN_BIM_SET_LOOK);
        if (set_look && mi_look) {
            const float angles[2] = {yaw, pitch};
            uint64_t packed;
            memcpy(&packed, angles, sizeof packed);  /* System.Numerics.Vector2 by value */
            set_look(battle_input, packed, mi_look);
        }
    }
}

static void cam_perf_record(LONGLONG cam_dt, LONGLONG push_dt, LONGLONG lm_dt, LONGLONG br_dt) {
    const LONGLONG net_dt = cam_dt > push_dt ? cam_dt - push_dt : 0;
    LONGLONG rest_dt = net_dt - lm_dt - br_dt;
    if (rest_dt < 0) rest_dt = 0;
    InterlockedIncrement64(&g_perf_push_calls);
    InterlockedExchangeAdd64(&g_perf_push_ticks, push_dt);
    InterlockedIncrement64(&g_perf_cam_calls);
    InterlockedExchangeAdd64(&g_perf_cam_ticks, net_dt);
    InterlockedExchangeAdd64(&g_perf_cam_lm_ticks, lm_dt);
    InterlockedExchangeAdd64(&g_perf_cam_brain_ticks, br_dt);
    InterlockedExchangeAdd64(&g_perf_cam_rest_ticks, rest_dt);
    perf_record_max(&g_perf_cam_max_ticks, net_dt);
}

typedef void (*RR_LATE_UPDATE)(uint64_t, void*);
static RR_LATE_UPDATE g_orig_late_update;
static RR_LATE_UPDATE g_orig_manual_update;
static RR_LATE_UPDATE g_orig_updater_update;

static void camera_apply_frame(uint64_t brain, LARGE_INTEGER cam_t0, LONGLONG lm_dt, int run_world_fx) {
    const BR_Config* cfg = br_get();
    static int lighting_dirty;
    const int want_lighting = cfg->world_sun || cfg->world_ambient || cfg->world_fog_off || cfg->world_fog_custom ||
                              cfg->world_sky_off || cfg->world_sky_color || cfg->world_sky_glow || cfg->cam_aspect_on;
    const int need_cam_pose = br_needs_snapshot(cfg) || cfg->cam_freecam || cfg->cam_third_person ||
                              cfg->zoom_on || cfg->cam_fov_on || g_cl_fov >= 10.0f ||
                              want_lighting || lighting_dirty || g_camera_target_id != 0;
    const uint64_t world = g_world, model = g_cam_obj;
    LONGLONG br_dt = 0, push_dt = 0;
    LARGE_INTEGER cam_t1, p_t0, p_t1, sub_t0, sub_t1;

    if (!need_cam_pose || !PL(brain) || !PL(world)) {
        QueryPerformanceCounter(&cam_t1);
        cam_perf_record(cam_t1.QuadPart - cam_t0.QuadPart, 0, lm_dt, 0);
        return;
    }

    QueryPerformanceCounter(&sub_t0);
    const uint64_t active_brain = cl_brain();
    QueryPerformanceCounter(&sub_t1);
    br_dt = sub_t1.QuadPart - sub_t0.QuadPart;
    if (active_brain && active_brain != brain) {
        QueryPerformanceCounter(&cam_t1);
        cam_perf_record(cam_t1.QuadPart - cam_t0.QuadPart, 0, lm_dt, br_dt);
        return;
    }

    unsigned char adjusted[0xE8];
    if (!rr_read(brain + RR_OFF_BRAIN_FOV, adjusted, sizeof adjusted)) {
        QueryPerformanceCounter(&cam_t1);
        cam_perf_record(cam_t1.QuadPart - cam_t0.QuadPart, 0, lm_dt, br_dt);
        return;
    }

    float fov;
    RR_V3 pos, correction;
    RR_Q4 rotation;
    memcpy(&fov, adjusted, sizeof fov);
    memcpy(&pos, adjusted + 0x4C, sizeof pos);
    memcpy(&correction, adjusted + 0x78, sizeof correction);
    memcpy(&rotation, adjusted + 0x58, sizeof rotation);
    pos.x += correction.x; pos.y += correction.y; pos.z += correction.z;

    RR_V3 model_pos;
    const int pose_matches = PL(model) && rr_read(model + RR_OFF_CAM_POS, &model_pos, sizeof model_pos) &&
        hypotf(hypotf(pos.x-model_pos.x, pos.y-model_pos.y), pos.z-model_pos.z) < 8.0f;

    const DWORD now = GetTickCount();
    AcquireSRWLockShared(&g_camera_state_lock);
    const float requested_fov = g_cl_fov;
    const uint64_t target_id = g_camera_target_id;
    const RR_V3 target = g_camera_target;
    const int smooth = g_camera_smooth;
    const int assist = g_camera_assist;
    const int locked = target_id && g_camera_target_model == model && g_camera_target_world == world &&
                       now - g_camera_target_at <= 100;
    ReleaseSRWLockShared(&g_camera_state_lock);

    unsigned blend_hint;
    memcpy(&blend_hint, adjusted + 0x94, sizeof blend_hint);
    int changed = 0, aimed = 0;
    if (requested_fov >= 10.0f && !(blend_hint & 0x40u)) {
        memcpy(adjusted, &requested_fov, sizeof requested_fov);
        changed = 1;
    }
    static uint64_t previous_brain, previous_world, previous_model, previous_target;
    static DWORD previous_at;
    static LONGLONG previous_qpc;
    static LARGE_INTEGER cam_qpc_freq;
    static RR_Q4 previous_rotation;
    if (!cam_qpc_freq.QuadPart) QueryPerformanceFrequency(&cam_qpc_freq);
    float dt_ms = 8.0f;
    if (previous_qpc && cam_qpc_freq.QuadPart > 0)
        dt_ms = (float)(((double)(cam_t0.QuadPart - previous_qpc) * 1000.0) / (double)cam_qpc_freq.QuadPart);
    previous_qpc = cam_t0.QuadPart;
    if (locked && pose_matches && !(blend_hint & 3u)) {
        const float dx = target.x-pos.x, dy = target.y-pos.y, dz = target.z-pos.z;
        const float horizontal = hypotf(dx, dz);
        if (isfinite(horizontal) && isfinite(dy) && horizontal > 0.01f) {
            const RR_Q4 goal = camera_look(atan2f(dx, dz), -atan2f(dy, horizontal));
            const DWORD elapsed = now - previous_at;
            const int continuous = target_id == previous_target && brain == previous_brain &&
                                   model == previous_model && world == previous_world && elapsed <= 100;
            float pull_strength = 1.0f;
            if (continuous && assist && smooth > 0) {
                const float err_before = quat_angle(previous_rotation, goal);
                const float err_after = quat_angle(rotation, goal);
                const float user_move = quat_angle(previous_rotation, rotation);
                const float away = err_after - err_before;
                if (user_move > 0.012f && away > 0.008f) {
                    const float fade = (away - 0.008f) / 0.015f;
                    pull_strength = fade >= 1.0f ? 0.0f : (1.0f - fade);
                }
            }
            if (pull_strength > 0.0f) {
                const float ang_err = quat_angle(rotation, goal);
                if (continuous && ang_err < 0.0012f) {
                    /* Deadzone tiny micro-jitter inside target head while keeping correction steady. */
                    const RR_Q4 rotation_correction = {0,0,0,1};
                    blend_hint &= ~2u;
                    memcpy(adjusted + 0x94, &blend_hint, sizeof blend_hint);
                    memcpy(adjusted + 0x84, &rotation_correction, sizeof rotation_correction);
                    const float dutch = 0.0f;
                    memcpy(adjusted + 0x10, &dutch, sizeof dutch);
                    changed = 1;
                } else {
                    const int eff_smooth = smooth < 0 ? 0 : smooth;
                    rotation = camera_blend(rotation, goal, eff_smooth, continuous ? dt_ms : 8.0f, assist, pull_strength);
                    const RR_Q4 rotation_correction = {0,0,0,1};
                    blend_hint &= ~2u;
                    memcpy(adjusted + 0x94, &blend_hint, sizeof blend_hint);
                    memcpy(adjusted + 0x58, &rotation, sizeof rotation);
                    memcpy(adjusted + 0x84, &rotation_correction, sizeof rotation_correction);
                    const float dutch = 0.0f;
                    memcpy(adjusted + 0x10, &dutch, sizeof dutch);
                    changed = 1;
                    aimed = 1;
                }
            }
        }
    }
    previous_target = (locked && pose_matches && !(blend_hint & 3u)) ? target_id : 0;
    previous_model = model;
    previous_world = world;
    previous_brain = brain;
    previous_at = now;
    previous_rotation = rotation;
    if (aimed) {
        __try { camera_apply_look(rotation, world); }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }

    RR_Q4 rot_corr;
    memcpy(&rot_corr, adjusted + 0x84, sizeof rot_corr);
    const float cnorm = rot_corr.x * rot_corr.x + rot_corr.y * rot_corr.y +
                        rot_corr.z * rot_corr.z + rot_corr.w * rot_corr.w;
    RR_Q4 view_rot = (cnorm > 0.99f && cnorm < 1.01f) ? quat_mul(rotation, rot_corr) : rotation;
    view_rot = quat_normalize(view_rot);

    static uint64_t freecam_world;
    static int freecam_active;
    static LONGLONG freecam_qpc;
    static RR_V3 freecam_pos;
    if (!cfg->cam_freecam || freecam_world != world) {
        freecam_active = 0;
        freecam_world = world;
    }
    if (cfg->cam_freecam) {
        if (!freecam_active) {
            freecam_pos = pos;
            freecam_qpc = cam_t0.QuadPart;
            freecam_active = 1;
        } else {
            double fc_dt = 0.0;
            if (freecam_qpc && cam_qpc_freq.QuadPart > 0)
                fc_dt = (double)(cam_t0.QuadPart - freecam_qpc) / (double)cam_qpc_freq.QuadPart;
            if (fc_dt >= 0.001) {
                if (fc_dt > 0.050) fc_dt = 0.050;
                freecam_qpc = cam_t0.QuadPart;
                if (!cfg->menu_open) {
                    const float base_speed = (float)(cfg->cam_freecam_speed < 20 ? 20 : cfg->cam_freecam_speed) * 0.1f;
                    const float speed = ((GetAsyncKeyState(VK_SHIFT) & 0x8000) ? base_speed * 2.5f : base_speed) * (float)fc_dt;
                    const RR_V3 fwd = camera_rotate(view_rot, (RR_V3){0, 0, 1});
                    const RR_V3 right = camera_rotate(view_rot, (RR_V3){1, 0, 0});
                    float mx = 0.0f, my = 0.0f, mz = 0.0f;
                    if (GetAsyncKeyState('W') & 0x8000) { mx += fwd.x; my += fwd.y; mz += fwd.z; }
                    if (GetAsyncKeyState('S') & 0x8000) { mx -= fwd.x; my -= fwd.y; mz -= fwd.z; }
                    if (GetAsyncKeyState('D') & 0x8000) { mx += right.x; my += right.y; mz += right.z; }
                    if (GetAsyncKeyState('A') & 0x8000) { mx -= right.x; my -= right.y; mz -= right.z; }
                    if (GetAsyncKeyState(VK_SPACE) & 0x8000) my += 1.0f;
                    if (GetAsyncKeyState(VK_CONTROL) & 0x8000) my -= 1.0f;
                    const float mlen = sqrtf(mx * mx + my * my + mz * mz);
                    if (mlen > 1e-4f) {
                        const float inv = speed / mlen;
                        freecam_pos.x += mx * inv;
                        freecam_pos.y += my * inv;
                        freecam_pos.z += mz * inv;
                    }
                }
            }
        }
        const RR_V3 zero_corr = {0.0f, 0.0f, 0.0f};
        blend_hint &= ~1u;
        memcpy(adjusted + 0x94, &blend_hint, sizeof blend_hint);
        memcpy(adjusted + 0x4C, &freecam_pos, sizeof freecam_pos);
        memcpy(adjusted + 0x78, &zero_corr, sizeof zero_corr);
        rr_write(brain + RR_OFF_BRAIN_FOV + 0x4C, &freecam_pos, sizeof freecam_pos);
        rr_write(brain + RR_OFF_BRAIN_FOV + 0x78, &zero_corr, sizeof zero_corr);
        rr_write(brain + RR_OFF_BRAIN_FOV + 0x94, &blend_hint, sizeof blend_hint);
        changed = 1;
    } else if (cfg->cam_third_person) {
        const RR_V3 fwd = camera_rotate(view_rot, (RR_V3){0, 0, 1});
        const RR_V3 right = camera_rotate(view_rot, (RR_V3){1, 0, 0});
        const float dist = (float)(cfg->cam_third_dist < 10 ? 10 : cfg->cam_third_dist) * 0.1f;
        RR_V3 tp_pos = {
            pos.x - fwd.x * dist + right.x * 0.35f,
            pos.y - fwd.y * dist + right.y * 0.35f + 0.30f,
            pos.z - fwd.z * dist + right.z * 0.35f
        };
        const RR_V3 zero_corr = {0.0f, 0.0f, 0.0f};
        blend_hint &= ~1u;
        memcpy(adjusted + 0x94, &blend_hint, sizeof blend_hint);
        memcpy(adjusted + 0x4C, &tp_pos, sizeof tp_pos);
        memcpy(adjusted + 0x78, &zero_corr, sizeof zero_corr);
        rr_write(brain + RR_OFF_BRAIN_FOV + 0x4C, &tp_pos, sizeof tp_pos);
        rr_write(brain + RR_OFF_BRAIN_FOV + 0x78, &zero_corr, sizeof zero_corr);
        rr_write(brain + RR_OFF_BRAIN_FOV + 0x94, &blend_hint, sizeof blend_hint);
        changed = 1;
    }
    RR_V3 out_pos = pos;
    if (cfg->cam_freecam || cfg->cam_third_person) out_pos = *(const RR_V3*)(adjusted + 0x4C);

    if (changed) {
        RR_PUSH_CAMERA push = DYN_FN(DYN_BRAIN_PUSH_STATE, RR_PUSH_CAMERA);
        void* push_method = (void*)rr_dyn_method_info(DYN_BRAIN_PUSH_STATE);
        if (push) {
            QueryPerformanceCounter(&p_t0);
            __try { push(brain, adjusted, push_method); }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
            QueryPerformanceCounter(&p_t1);
            push_dt = p_t1.QuadPart - p_t0.QuadPart;
        }
    }

    uint64_t camera = 0;
    if ((run_world_fx && (want_lighting || lighting_dirty)) || cfg->cam_freecam || cfg->cam_third_person) {
        RR_OUTPUT_CAMERA output = DYN_FN(DYN_BRAIN_OUTPUT_CAMERA, RR_OUTPUT_CAMERA);
        void* mi_output = (void*)rr_dyn_method_info(DYN_BRAIN_OUTPUT_CAMERA);
        if (output && mi_output) {
            __try { camera = output(brain, mi_output); }
            __except (EXCEPTION_EXECUTE_HANDLER) { camera = 0; }
        }
        if (!u_is(camera, "Camera")) {
            typedef uint64_t (*CAM_MAIN_FN)(void*);
            const CAM_MAIN_FN cam_main = DYN_FN(DYN_CAM_GET_MAIN, CAM_MAIN_FN);
            void* mi_main = (void*)rr_dyn_method_info(DYN_CAM_GET_MAIN);
            if (cam_main && mi_main) {
                __try { camera = cam_main(mi_main); }
                __except (EXCEPTION_EXECUTE_HANDLER) { camera = 0; }
            }
        }
    }
    if ((cfg->cam_freecam || cfg->cam_third_person) && u_is(camera, "Camera")) {
        typedef uint64_t (*COMP_GET_TR)(uint64_t, void*);
        typedef void (*TR_SET_POS_ROT)(uint64_t, const RR_V3*, const RR_Q4*, void*);
        typedef void (*TR_SET_POS)(uint64_t, const RR_V3*, void*);
        typedef void (*TR_SET_ROT)(uint64_t, const RR_Q4*, void*);
        const COMP_GET_TR get_tr = DYN_FN(DYN_COMP_GET_TR, COMP_GET_TR);
        void* mi_get_tr = (void*)rr_dyn_method_info(DYN_COMP_GET_TR);
        const TR_SET_POS_ROT set_pr = DYN_FN(DYN_TR_SET_POS_ROT, TR_SET_POS_ROT);
        void* mi_set_pr = (void*)rr_dyn_method_info(DYN_TR_SET_POS_ROT);
        if (get_tr && mi_get_tr) {
            __try {
                uint64_t ctr = get_tr(camera, mi_get_tr);
                if (PL(ctr)) {
                    if (set_pr && mi_set_pr) {
                        set_pr(ctr, &out_pos, &view_rot, mi_set_pr);
                    } else {
                        const TR_SET_POS set_pos = DYN_FN(DYN_TR_SET_POS, TR_SET_POS);
                        void* mi_set_pos = (void*)rr_dyn_method_info(DYN_TR_SET_POS);
                        const TR_SET_ROT set_rot = DYN_FN(DYN_TR_SET_ROT, TR_SET_ROT);
                        void* mi_set_rot = (void*)rr_dyn_method_info(DYN_TR_SET_ROT);
                        if (set_pos && mi_set_pos) set_pos(ctr, &out_pos, mi_set_pos);
                        if (set_rot && mi_set_rot) set_rot(ctr, &view_rot, mi_set_rot);
                    }
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {}
        }
    }
    if (run_world_fx && (want_lighting || lighting_dirty)) {
        if (u_is(camera, "Camera") && PL(rr_u64(camera + 0x10))) {
            __try { world_lighting_frame(camera, cfg); }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
            lighting_dirty = want_lighting;
        }
    }
    if (run_world_fx && (cfg->show_tracers || cfg->show_hitmarker || cfg->tracer_impact_ring)) {
        __try { capture_muzzle(world); }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }

    float out_fov = fov;
    memcpy(&out_fov, adjusted, sizeof out_fov);
    if ((run_world_fx || cfg->cam_freecam || cfg->cam_third_person) &&
        out_fov >= 1.0f && out_fov < 179.0f && model == g_cam_obj && world == g_world) {
        const RR_Q4 final_rot = view_rot;
        const float rnorm = final_rot.x * final_rot.x + final_rot.y * final_rot.y +
                            final_rot.z * final_rot.z + final_rot.w * final_rot.w;
        if (rnorm > 0.99f && rnorm < 1.01f &&
            isfinite(out_pos.x) && isfinite(out_pos.y) && isfinite(out_pos.z)) {
            RR_CAMERA rendered = {0};
            rendered.fov = out_fov;
            rendered.model_source = model;
            rendered.pos = out_pos;
            rendered.rot = final_rot;
            rendered.right = camera_rotate(final_rot, (RR_V3){1,0,0});
            rendered.up = camera_rotate(final_rot, (RR_V3){0,1,0});
            rendered.fwd = camera_rotate(final_rot, (RR_V3){0,0,1});
            rendered.valid = 1;
            AcquireSRWLockExclusive(&g_camera_state_lock);
            g_output_camera = rendered;
            g_output_camera_at = now;
            g_output_camera_world = world;
            ReleaseSRWLockExclusive(&g_camera_state_lock);
        }
    }
    QueryPerformanceCounter(&cam_t1);
    cam_perf_record(cam_t1.QuadPart - cam_t0.QuadPart, push_dt, lm_dt, br_dt);
}

static void ensure_camera_updater_hook(void);

static void camera_late_update(uint64_t brain, void* method) {
    LARGE_INTEGER cam_t0, sub_t0, sub_t1;
    QueryPerformanceCounter(&cam_t0);
    const RR_LATE_UPDATE orig_late = g_orig_late_update;
    if (orig_late) orig_late(brain, method);

    static volatile LONG late_once;
    if (InterlockedExchange(&late_once, 1) == 0) rr_int_trace("cam_hook: late_enter");
    const BR_Config* cfg = br_get();
    if (cfg->cam_freecam || cfg->cam_third_person || cfg->cam_fov_on || cfg->zoom_on || g_cl_fov >= 10.0f)
        ensure_camera_updater_hook();
    static int lm_was_on, mc_was_on;
    const int want_mc = cfg->mat_chams || cfg->local_mat_chams || cfg->gun_chams ||
                        cfg->vehicle_chams || cfg->wire_chams || cfg->local_wire_chams;
    LONGLONG lm_dt = 0;

    if (cfg->tung_tung_model || lm_was_on || want_mc || mc_was_on) {
        QueryPerformanceCounter(&sub_t0);
        if (cfg->tung_tung_model || lm_was_on) {
            __try { local_model_frame(cfg->tung_tung_model); }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
            lm_was_on = cfg->tung_tung_model != 0;
        }
        if (want_mc || mc_was_on) {
            __try { mat_chams_frame(); }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
            mc_was_on = want_mc;
        }
        QueryPerformanceCounter(&sub_t1);
        lm_dt = sub_t1.QuadPart - sub_t0.QuadPart;
    }

    camera_apply_frame(brain, cam_t0, lm_dt, 1);
}

static void camera_manual_update(uint64_t brain, void* method) {
    LARGE_INTEGER cam_t0;
    QueryPerformanceCounter(&cam_t0);
    const RR_LATE_UPDATE orig_man = g_orig_manual_update;
    if (orig_man) orig_man(brain, method);

    static volatile LONG manual_once;
    if (InterlockedExchange(&manual_once, 1) == 0) rr_int_trace("cam_hook: manual_enter");

    camera_apply_frame(brain, cam_t0, 0, 0);
}

static void camera_updater_update(uint64_t updater, void* method) {
    LARGE_INTEGER cam_t0;
    QueryPerformanceCounter(&cam_t0);
    const RR_LATE_UPDATE orig_upd = g_orig_updater_update;
    if (orig_upd) orig_upd(updater, method);

    static volatile LONG upd_once;
    if (InterlockedExchange(&upd_once, 1) == 0) rr_int_trace("cam_hook: updater_enter");

    if (!PL(updater)) return;
    const uint64_t brain = rr_u64(updater + 0x10);
    if (!PL(brain)) return;
    camera_apply_frame(brain, cam_t0, 0, 0);
}

/* Hook CinemachineBrain.LateUpdate, CinemachineBrain.ManualUpdate and
 * CameraBrainUpdater.Update via writable IL2CPP MethodInfo/vtable slots
 * (zero .text patches). */
static volatile LONG g_cam_push_installed;
static void* g_cam_push_slot;
static void* g_cam_push_vp_slot;
static void* g_cam_manual_slot;
static void* g_cam_manual_vp_slot;
static void* g_cam_upd_mi_slot;
static void* g_cam_upd_vp_slot;
static void* g_cam_upd_vt_slots[8];
static int   g_cam_upd_vt_count;

int game_scene_hook_ready(void) {
    return InterlockedCompareExchange(&g_cam_push_installed, 0, 0) != 0 &&
           g_cam_upd_mi_slot != NULL && g_cam_manual_slot != NULL;
}

static int slot_is_writable(void* slot) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!slot || VirtualQuery(slot, &mbi, sizeof mbi) != sizeof mbi || mbi.State != MEM_COMMIT)
        return 0;
    return (mbi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

static int patch_mi_pair(void* mi, uintptr_t hook, RR_LATE_UPDATE* orig_out, void** mi_slot_out, void** vp_slot_out) {
    if (!mi || !slot_is_writable(mi)) return 0;
    uintptr_t* words = (uintptr_t*)mi;
    const uintptr_t orig = words[0];
    if (!orig) return 0;
    if (orig != hook) {
        *orig_out = (RR_LATE_UPDATE)orig;
        InterlockedExchangePointer((PVOID volatile*)&words[0], (PVOID)hook);
        if (slot_is_writable(&words[1]) && words[1] == orig) {
            *vp_slot_out = (void*)&words[1];
            InterlockedExchangePointer((PVOID volatile*)&words[1], (PVOID)hook);
        }
    }
    *mi_slot_out = mi;
    return 1;
}

static void restore_mi_pair(void** mi_slot, void** vp_slot, RR_LATE_UPDATE orig, uintptr_t hook) {
    if (mi_slot && *mi_slot && orig && *(const uintptr_t*)(*mi_slot) == hook)
        InterlockedExchangePointer((PVOID volatile*)(*mi_slot), (PVOID)(uintptr_t)orig);
    if (vp_slot && *vp_slot && orig && *(const uintptr_t*)(*vp_slot) == hook)
        InterlockedExchangePointer((PVOID volatile*)(*vp_slot), (PVOID)(uintptr_t)orig);
    if (mi_slot) *mi_slot = NULL;
    if (vp_slot) *vp_slot = NULL;
}

static void ensure_camera_updater_hook(void) {
    if (g_cam_upd_mi_slot && g_cam_manual_slot) return;
    static DWORD last_try;
    const DWORD now = GetTickCount();
    if (last_try && (now - last_try) < 500u) return;
    last_try = now;

    if (!g_cam_manual_slot) {
        const RR_LATE_UPDATE man_fn = DYN_FN(DYN_BRAIN_MANUAL_UPDATE, RR_LATE_UPDATE);
        void* man_mi = (void*)rr_dyn_method_info(DYN_BRAIN_MANUAL_UPDATE);
        if (man_fn && man_mi) {
            patch_mi_pair(man_mi, (uintptr_t)camera_manual_update, &g_orig_manual_update, &g_cam_manual_slot, &g_cam_manual_vp_slot);
        }
    }

    if (!g_cam_upd_mi_slot) {
        const RR_LATE_UPDATE upd_fn = DYN_FN(DYN_BRAIN_UPDATER_UPDATE, RR_LATE_UPDATE);
        void* upd_mi = (void*)rr_dyn_method_info(DYN_BRAIN_UPDATER_UPDATE);
        if (upd_fn && upd_mi && slot_is_writable(upd_mi)) {
            const uintptr_t orig_upd = *(const uintptr_t*)upd_mi;
            if (orig_upd && orig_upd != (uintptr_t)camera_updater_update &&
                patch_mi_pair(upd_mi, (uintptr_t)camera_updater_update, &g_orig_updater_update, &g_cam_upd_mi_slot, &g_cam_upd_vp_slot)) {
                const uint64_t uk = rr_dyn_find_class(NULL, "Game.Battle.UiUpdater", "CameraBrainUpdater");
                if (uk) {
                    g_cam_upd_vt_count = 0;
                    for (unsigned off = 0x80u; off <= 0xC00u && g_cam_upd_vt_count < 8; off += 8u) {
                        uintptr_t* pair = (uintptr_t*)(uintptr_t)(uk + off);
                        if (slot_is_writable(pair) && pair[0] == orig_upd && PL((uint64_t)pair[1])) {
                            g_cam_upd_vt_slots[g_cam_upd_vt_count++] = (void*)pair;
                            InterlockedExchangePointer((PVOID volatile*)pair, (PVOID)(uintptr_t)camera_updater_update);
                        }
                    }
                }
                rr_int_log("camera > updater metadata hook installed (vt=%d)", g_cam_upd_vt_count);
            }
        }
    }
}

static int install_camera_push(void) {
    if (InterlockedCompareExchange(&g_cam_push_installed, 0, 0)) {
        ensure_camera_updater_hook();
        return 1;
    }
    void* method_info = (void*)rr_dyn_method_info(DYN_BRAIN_LATE_UPDATE);
    if (!method_info) { rr_int_trace("cam_hook: fail no_mi"); return 0; }
    if (!slot_is_writable(method_info))
        { rr_int_trace("cam_hook: fail ro"); return 0; }
    if (!patch_mi_pair(method_info, (uintptr_t)camera_late_update, &g_orig_late_update, &g_cam_push_slot, &g_cam_push_vp_slot)) {
        rr_int_trace("cam_hook: fail no_orig");
        return 0;
    }

    const BR_Config* cfg = br_get();
    if (cfg->cam_freecam || cfg->cam_third_person || cfg->cam_fov_on || cfg->zoom_on || g_cl_fov >= 10.0f)
        ensure_camera_updater_hook();

    InterlockedExchange(&g_cam_push_installed, 1);
    rr_int_log("camera > scene metadata hook installed (MethodInfo %p, manual=%p, updater vt=%d)",
               method_info, g_cam_manual_slot, g_cam_upd_vt_count);
    rr_int_trace("cam_hook: ok");
    return 1;
}

static void uninstall_camera_push(void) {
    if (!InterlockedCompareExchange(&g_cam_push_installed, 0, 0)) return;
    restore_mi_pair(&g_cam_push_slot, &g_cam_push_vp_slot, g_orig_late_update, (uintptr_t)camera_late_update);
    restore_mi_pair(&g_cam_manual_slot, &g_cam_manual_vp_slot, g_orig_manual_update, (uintptr_t)camera_manual_update);
    restore_mi_pair(&g_cam_upd_mi_slot, &g_cam_upd_vp_slot, g_orig_updater_update, (uintptr_t)camera_updater_update);
    for (int i = 0; i < g_cam_upd_vt_count; ++i) {
        void* slot = g_cam_upd_vt_slots[i];
        if (slot && g_orig_updater_update && *(const uintptr_t*)slot == (uintptr_t)camera_updater_update) {
            InterlockedExchangePointer((PVOID volatile*)slot, (PVOID)(uintptr_t)g_orig_updater_update);
        }
    }
    g_cam_upd_vt_count = 0;
    InterlockedExchange(&g_cam_push_installed, 0);
}

int game_cam_track(const RR_CAMERA* cam, uint64_t target_id, RR_V3 target, int smooth, int assist) {
    if (!cam->valid || !cam->model_source || cam->model_source != g_cam_obj ||
        !isfinite(target.x) || !isfinite(target.y) || !isfinite(target.z) || !install_camera_push()) return 0;
    const DWORD now = GetTickCount();
    AcquireSRWLockExclusive(&g_camera_state_lock);
    if (g_camera_target_id == target_id && g_camera_target_world == g_world &&
        (now - g_camera_target_at) <= 120u) {
        const float dx = target.x - g_camera_target.x;
        const float dy = target.y - g_camera_target.y;
        const float dz = target.z - g_camera_target.z;
        const float d2 = dx * dx + dy * dy + dz * dz;
        if (d2 < 0.04f) {
            const float alpha = d2 < 0.0025f ? 0.55f : 0.82f;
            g_camera_target.x += dx * alpha;
            g_camera_target.y += dy * alpha;
            g_camera_target.z += dz * alpha;
        } else {
            g_camera_target = target;
        }
    } else {
        g_camera_target = target;
    }
    g_camera_target_id = target_id;
    g_camera_target_world = g_world;
    g_camera_smooth = smooth > 20 ? 20 : smooth;
    g_camera_assist = assist ? 1 : 0;
    g_camera_target_model = cam->model_source;
    g_camera_target_at = now;
    ReleaseSRWLockExclusive(&g_camera_state_lock);
    return 1;
}

int game_mouse_wheel(int reset, float* delta_out) {
    if (delta_out) *delta_out = 0.0f;
    static uint32_t last_step;
    static int has_step;
    if (reset) {
        has_step = 0;
        last_step = 0;
        return 0;
    }

    static uint64_t mouse_klass, is_klass;
    static DWORD last_resolve;
    HMODULE ga = g_module ? (HMODULE)(uintptr_t)g_module : GetModuleHandleA("GameAssembly.dll");
    if (!ga) return 0;

    typedef void* (*GET_STATICS)(const void*);
    static GET_STATICS get_statics;
    if (!get_statics)
        get_statics = (GET_STATICS)(void*)GetProcAddress(ga, "il2cpp_class_get_static_field_data");
    if (!get_statics) return 0;

    if (!mouse_klass || !is_klass) {
        const DWORD now = GetTickCount();
        if (now - last_resolve < 500u) return 0;
        last_resolve = now;
        if (!mouse_klass) mouse_klass = rr_dyn_find_class("Unity.InputSystem", "UnityEngine.InputSystem", "Mouse");
        if (!is_klass) is_klass = rr_dyn_find_class("Unity.InputSystem", "UnityEngine.InputSystem", "InputSystem");
        if (!mouse_klass || !is_klass) return 0;
    }

    uint64_t mouse_statics = 0, is_statics = 0;
    __try {
        mouse_statics = (uint64_t)(uintptr_t)get_statics((const void*)(uintptr_t)mouse_klass);
        is_statics = (uint64_t)(uintptr_t)get_statics((const void*)(uintptr_t)is_klass);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
    if (!PL(mouse_statics) || !PL(is_statics)) return 0;

    uint64_t mouse = rr_u64(mouse_statics + 0x0u);
    if (!PL(mouse)) mouse = rr_u64(mouse_statics + 0x8u);
    if (!PL(mouse)) return 0;

    int32_t dev_idx = -1;
    uint32_t step = 0;
    if (!rr_read(mouse + 0xECu, &dev_idx, sizeof dev_idx) || dev_idx < 0 || dev_idx > 256) return 0;
    if (!rr_read(mouse + 0x138u, &step, sizeof step)) return 0;

    if (!has_step) {
        last_step = step;
        has_step = 1;
        return 0;
    }
    if (step == last_step) return 0;
    last_step = step;

    const uint64_t scroll_ctrl = rr_u64(mouse + 0x1C0u);
    uint32_t scroll_off = 0, size_per_buf = 0;
    if (!PL(scroll_ctrl) || !rr_read(scroll_ctrl + 0x14u, &scroll_off, sizeof scroll_off))
        return 0;

    const uint64_t mgr = rr_u64(is_statics + 0x10u);
    if (!PL(mgr)) return 0;
    if (!rr_read(mgr + 0xD0u, &size_per_buf, sizeof size_per_buf) ||
        size_per_buf < 8u || scroll_off + 8u > size_per_buf) {
        return 0;
    }
    const uint64_t db_base = mgr + 0xD0u + 0x28u;
    const uint64_t mapping = rr_u64(db_base + 0x0u);
    int32_t dev_cnt = 0;
    if (!PL(mapping) || !rr_read(db_base + 0x8u, &dev_cnt, sizeof dev_cnt) || dev_idx >= dev_cnt)
        return 0;

    const uint64_t front = rr_u64(mapping + (uint64_t)dev_idx * 16u);
    if (!PL(front)) return 0;

    float scroll[2] = {0.0f, 0.0f};
    if (!rr_read(front + scroll_off, scroll, sizeof scroll)) return 0;
    if (!isfinite(scroll[1]) || fabsf(scroll[1]) < 1e-4f) return 0;

    float delta = fabsf(scroll[1]) >= 24.0f ? (scroll[1] / 120.0f) : scroll[1];
    if (delta > 12.0f) delta = 12.0f;
    if (delta < -12.0f) delta = -12.0f;
    if (delta_out) *delta_out = delta;
    return 1;
}

void game_cam_clear(void) {
    if (!g_camera_target_id && !g_camera_target_model) return;
    AcquireSRWLockExclusive(&g_camera_state_lock);
    g_camera_target_model = 0;
    g_camera_target_id = 0;
    g_camera_target_at = 0;
    ReleaseSRWLockExclusive(&g_camera_state_lock);
}

int game_cam_render_state(RR_CAMERA* cam) {
    const BR_Config* cfg = br_get();
    if (!cfg || (!cfg->cam_freecam && !cfg->cam_third_person)) return 0;
    int applied = 0;
    AcquireSRWLockShared(&g_camera_state_lock);
    if (g_output_camera.model_source && g_output_camera.model_source == cam->model_source &&
        g_output_camera_world == g_world && GetTickCount() - g_output_camera_at <= 150) {
        if (g_output_camera.valid) {
            const int phys = cam->physical_cam;
            const float lx = cam->lens_shift_x, ly = cam->lens_shift_y;
            const float sx = cam->sensor_x, sy = cam->sensor_y;
            const int gf = cam->gate_fit;
            *cam = g_output_camera;
            cam->physical_cam = phys;
            cam->lens_shift_x = lx;
            cam->lens_shift_y = ly;
            cam->sensor_x = sx;
            cam->sensor_y = sy;
            cam->gate_fit = gf;
            applied = 1;
        }
    }
    ReleaseSRWLockShared(&g_camera_state_lock);
    return applied;
}
#endif

static uint64_t cl_rot_model(void) {
    const uint64_t aim = g_aim_updater;
    if (PL(aim) && class_named(rr_u64(aim), "BattleAimTargetUpdater")) {
        const uint64_t rot = rr_u64(aim + RR_OFF_AIM_ROT_INPUT);
        if (PL(rot) && class_named(rr_u64(rot), "PlayerRotationInputModel")) return rot;
    }
    const uint64_t bm = g_battle_model;
    if (PL(bm)) {
        const uint64_t rot = rr_u64(bm + RR_OFF_BATTLE_ROTATION);
        if (PL(rot) && class_named(rr_u64(rot), "PlayerRotationInputModel")) return rot;
    }
    return 0;
}

/* The active virtual camera owns the lens the brain samples. Its pointer sits
 * on the brain as an IL2CPP interface reference, which is the object pointer.
 * Original per-vcam FOV values are saved on first overwrite and restored when
 * the FOV changer turns off. */
typedef struct { uint64_t addr, world; float orig; } CL_FOV_SLOT;
static CL_FOV_SLOT g_cl_fov_slots[64];
static int g_cl_fov_nslots = 0;

static void cl_pin_fov_addr(uint64_t addr, uint64_t world, float degrees) {
    if (!PL(addr)) return;
    float cur = 0.0f;
    if (!rr_read(addr, &cur, sizeof cur) || !isfinite(cur) || cur <= 1.0f || cur >= 180.0f) return;
    int found = 0;
    for (int i = 0; i < g_cl_fov_nslots; ++i) {
        if (g_cl_fov_slots[i].addr == addr) { found = 1; break; }
    }
    if (!found && g_cl_fov_nslots < (int)(sizeof(g_cl_fov_slots) / sizeof(g_cl_fov_slots[0]))) {
        g_cl_fov_slots[g_cl_fov_nslots].addr = addr;
        g_cl_fov_slots[g_cl_fov_nslots].world = world;
        g_cl_fov_slots[g_cl_fov_nslots].orig = cur;
        ++g_cl_fov_nslots;
    }
    if (fabsf(cur - degrees) > 0.01f) rr_write(addr, &degrees, sizeof degrees);
}

static void cl_pin_vcam_tree(uint64_t vcam, uint64_t world, float degrees, int depth) {
    if (!PL(vcam) || depth <= 0) return;
    const uint64_t klass = rr_u64(vcam);
    if (class_named(klass, "CinemachineVirtualCamera")) {
        cl_pin_fov_addr(vcam + RR_OFF_VCAM_LENS, world, degrees);
        uint64_t pipe = 0;
        const int ncomp = u_array(rr_u64(vcam + RR_OFF_VCAM_PIPELINE), &pipe);
        for (int i = 0; i < ncomp && i < 16; ++i) {
            const uint64_t comp = rr_u64(pipe + (uint64_t)i * 8);
            if (u_is(comp, "CinemachineAimingCameraFollow"))
                cl_pin_fov_addr(comp + RR_OFF_AIMFOLLOW_FOV, world, degrees);
        }
        return;
    }
    if (class_named(klass, "CinemachineFreeLook")) {
        cl_pin_fov_addr(vcam + 0xBCu, world, degrees);
        return;
    }
    const int is_zoom = class_named(klass, "ZoomCamera");
    if (is_zoom || class_named(klass, "MixingCamera")) {
        uint64_t data = 0;
        const int count = u_list(rr_u64(vcam + RR_OFF_MIXING_CAMERAS), &data);
        for (int i = 0; i < count && i < 32; ++i)
            cl_pin_vcam_tree(rr_u64(data + (uint64_t)i * 8), world, degrees, depth - 1);
        if (is_zoom) {
            cl_pin_vcam_tree(rr_u64(vcam + RR_OFF_ZOOM_IN_CAM), world, degrees, depth - 1);
            cl_pin_vcam_tree(rr_u64(vcam + RR_OFF_ZOOM_OUT_CAM), world, degrees, depth - 1);
        }
    }
}

static void cl_apply_fov_pin(float degrees) {
    const uint64_t world = g_world;
    if (g_cl_fov_nslots > 0 && g_cl_fov_slots[0].world != world) g_cl_fov_nslots = 0;

    if (degrees < 20.0f) {
        for (int i = 0; i < g_cl_fov_nslots; ++i) {
            if (PL(world) && g_cl_fov_slots[i].world == world && PL(g_cl_fov_slots[i].addr))
                rr_write(g_cl_fov_slots[i].addr, &g_cl_fov_slots[i].orig, sizeof g_cl_fov_slots[i].orig);
        }
        g_cl_fov_nslots = 0;
        return;
    }

    const uint64_t brain = cl_brain();
    if (!PL(brain)) return;
    const uint64_t vcam = rr_u64(brain + RR_OFF_BRAIN_ACTIVE_VCAM);
    cl_pin_vcam_tree(vcam, world, degrees, 4);
    rr_write(brain + RR_OFF_BRAIN_FOV, &degrees, sizeof degrees);
}

static int cl_cam_vec(uint32_t off, RR_V3* out) {
    const uint64_t cam = g_cam_obj;
    if (!PL(cam) || !rr_read(cam + off, out, sizeof *out)) return 0;
    return isfinite(out->x) && isfinite(out->y) && isfinite(out->z);
}

/* Engage: read the model's units and axis signs against the live camera once.
 * Everything after this is a straight error term in degrees. */
static int cl_engage(void) {
    const uint64_t rot = cl_rot_model();
    if (!rot) return 0;
    float yaw = 0.0f, pitch = 0.0f;
    RR_V3 fwd;
    if (!rr_read(rot + RR_OFF_ROTIN_YAW, &yaw, sizeof yaw) ||
        !rr_read(rot + RR_OFF_ROTIN_PITCH, &pitch, sizeof pitch) ||
        !isfinite(yaw) || !isfinite(pitch) || !cl_cam_vec(RR_OFF_CAM_FWD, &fwd)) return 0;
    const float cam_yaw = atan2f(fwd.x, fwd.z) * RR_CL_RAD2DEG;
    const float cam_pitch = asinf(fmaxf(-1.0f, fminf(1.0f, fwd.y))) * RR_CL_RAD2DEG;
    const float d_deg = fabsf(cl_wrap180(yaw - cam_yaw));
    const float d_rad = fabsf(cl_wrap180(yaw * RR_CL_RAD2DEG - cam_yaw));
    g_cl_yaw_unit = d_deg <= d_rad ? 1.0f : 1.0f / RR_CL_RAD2DEG;
    g_cl_pitch_unit = g_cl_yaw_unit;
    const float m_yaw = yaw * g_cl_yaw_unit, m_pitch = pitch * g_cl_pitch_unit;
    g_cl_yaw_sign = fabsf(cl_wrap180(m_yaw - cam_yaw)) <= fabsf(cl_wrap180(-m_yaw - cam_yaw))
                    ? 1.0f : -1.0f;
    g_cl_pitch_sign = fabsf(m_pitch - cam_pitch) <= fabsf(-m_pitch - cam_pitch) ? 1.0f : -1.0f;
    g_cl_pt_s_valid = 0;
    g_cl_rot = rot;
    return 1;
}

/* One batched read: camera eye, camera forward and the rotation pair. Field-
 * sized on purpose - a single 0x50-byte block read can run past the camera
 * object into the next page and die. */
static int cl_read_tick(uint64_t rot, RR_V3* eye, RR_V3* fwd, float* m_yaw, float* m_pitch) {
    float pair[2];
    const uint64_t cam = g_cam_obj;
    if (!PL(cam) || !PL(rot)) return 0;
    RR_RD_REQ req[3] = {
        { cam + RR_OFF_CAM_POS, (uint32_t)sizeof *eye, eye },
        { cam + RR_OFF_CAM_FWD, (uint32_t)sizeof *fwd, fwd },
        { rot + RR_OFF_ROTIN_YAW, (uint32_t)sizeof pair, pair },
    };
    if (rr_read_batch(req, 3) != 3) return 0;
    memcpy(m_yaw, &pair[0], sizeof *m_yaw);
    memcpy(m_pitch, &pair[1], sizeof *m_pitch);
    const float fl = fwd->x*fwd->x + fwd->y*fwd->y + fwd->z*fwd->z;
    return isfinite(eye->x) && isfinite(eye->y) && isfinite(eye->z) &&
           isfinite(fl) && fl > 0.81f && fl < 1.21f &&
           isfinite(*m_yaw) && isfinite(*m_pitch);
}

static DWORD WINAPI cam_lock_worker(LPVOID p) {
    (void)p;
    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
    const LONGLONG slot = freq.QuadPart / RR_CL_POLL_HZ;
    uint64_t rot = 0;
    unsigned tick = 0;
    for (;;) {
        const int on = InterlockedCompareExchange(&g_cl_on, 0, 0) != 0;
        const float fov = g_cl_fov;
        if (!on) {
            /* FOV alone does not need the fast window. */
            __try { cl_apply_fov_pin(fov); } __except (EXCEPTION_EXECUTE_HANDLER) {}
            Sleep(fov >= 20.0f ? 4 : 100);
            continue;
        }
        LARGE_INTEGER start;
        QueryPerformanceCounter(&start);
        __try {
            if (!InterlockedCompareExchange(&g_cl_engaged, 0, 0)) {
                if (!cl_engage()) { Sleep(2); continue; }
                InterlockedExchange(&g_cl_engaged, 1);
                tick = 0;
            }
            /* Respawns and scene swaps move the model; re-resolve at ~16 Hz. */
            if ((tick++ & 63u) == 0u) {
                rot = cl_rot_model();
                if (!rot || rot != g_cl_rot) { InterlockedExchange(&g_cl_engaged, 0); continue; }
            }
            RR_V3 eye, fwd;
            float m_yaw = 0.0f, m_pitch = 0.0f;
            const int live = rot && cl_read_tick(rot, &eye, &fwd, &m_yaw, &m_pitch);
            if (live) {
                const float dt = 1.0f / (float)RR_CL_POLL_HZ;
                const DWORD now = timeGetTime();
                const DWORD pt_at = g_cl_pt_at;
                /* A point nothing refreshed is a ghost: menu, focus loss or a
                 * dropped target stop the feed and the lock must hold still. */
                if (pt_at && now - pt_at <= RR_CL_POINT_MAX_MS) {
                    const float px = g_cl_pt[0], py = g_cl_pt[1], pz = g_cl_pt[2];
                    if (g_cl_pt_s_valid) {
                        const float jx = px - g_cl_pt_s[0], jy = py - g_cl_pt_s[1], jz = pz - g_cl_pt_s[2];
                        if (jx*jx + jy*jy + jz*jz > 2.25f) g_cl_pt_s_valid = 0;
                    }
                    if (!g_cl_pt_s_valid) {
                        g_cl_pt_s[0] = px; g_cl_pt_s[1] = py; g_cl_pt_s[2] = pz;
                        g_cl_pt_s_valid = 1;
                    } else {
                        const float blend = fminf(1.0f, dt / 0.015f);
                        g_cl_pt_s[0] += (px - g_cl_pt_s[0]) * blend;
                        g_cl_pt_s[1] += (py - g_cl_pt_s[1]) * blend;
                        g_cl_pt_s[2] += (pz - g_cl_pt_s[2]) * blend;
                    }
                    const float dx = g_cl_pt_s[0] - eye.x;
                    const float dy = g_cl_pt_s[1] - eye.y;
                    const float dz = g_cl_pt_s[2] - eye.z;
                    const float rlen = sqrtf(dx*dx + dy*dy + dz*dz);
                    if (rlen > 0.05f) {
                        const float cam_yaw = atan2f(fwd.x, fwd.z) * RR_CL_RAD2DEG;
                        const float cam_pitch = asinf(fmaxf(-1.0f, fminf(1.0f, fwd.y))) * RR_CL_RAD2DEG;
                        const float des_yaw = atan2f(dx, dz) * RR_CL_RAD2DEG;
                        const float des_pitch = asinf(fmaxf(-1.0f, fminf(1.0f, dy / rlen))) * RR_CL_RAD2DEG;
                        const float err_yaw = cl_wrap180(des_yaw - cam_yaw);
                        const float err_pitch = des_pitch - cam_pitch;
                        float step_yaw = err_yaw, step_pitch = err_pitch;
                        if (g_cl_smooth > 0.0f) {
                            const float eff_smooth = g_cl_smooth < 0.25f ? 0.25f : g_cl_smooth;
                            const float alpha = fminf(0.45f, dt / (RR_CL_TAU_S + 0.045f * eff_smooth));
                            step_yaw = err_yaw * alpha;
                            step_pitch = err_pitch * alpha;
                            if (step_yaw > 2.2f) step_yaw = 2.2f;
                            else if (step_yaw < -2.2f) step_yaw = -2.2f;
                            if (step_pitch > 1.8f) step_pitch = 1.8f;
                            else if (step_pitch < -1.8f) step_pitch = -1.8f;
                        }
                        if (fabsf(step_yaw) > 0.01f || fabsf(step_pitch) > 0.01f) {
                            const float limit = 89.0f * g_cl_pitch_unit;
                            float yaw_out = m_yaw + g_cl_yaw_sign * step_yaw * g_cl_yaw_unit;
                            float pitch_out = m_pitch + g_cl_pitch_sign * step_pitch * g_cl_pitch_unit;
                            if (pitch_out > limit) pitch_out = limit;
                            else if (pitch_out < -limit) pitch_out = -limit;
                            if (isfinite(yaw_out) && isfinite(pitch_out)) {
                                rr_write(rot + RR_OFF_ROTIN_YAW, &yaw_out, sizeof yaw_out);
                                rr_write(rot + RR_OFF_ROTIN_PITCH, &pitch_out, sizeof pitch_out);
                            }
                        }
                    }
                }
            }
            cl_apply_fov_pin(fov);
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
        for (;;) {
            LARGE_INTEGER now;
            QueryPerformanceCounter(&now);
            if (now.QuadPart - start.QuadPart >= slot) break;
            Sleep(1);
        }
    }
    return 0;
}

static void cam_lock_start(void) {
    if (InterlockedCompareExchange(&g_cl_thread, 1, 0) != 0) return;
    HANDLE th = rr_thread_start(cam_lock_worker, NULL);
    if (th) CloseHandle(th);
    else InterlockedExchange(&g_cl_thread, 0);
}

void game_cam_lock(int on, RR_V3 target, float smooth) {
    if (!on) {
        InterlockedExchange(&g_cl_on, 0);
        InterlockedExchange(&g_cl_engaged, 0);
        g_cl_pt_s_valid = 0;
        g_cl_pt_at = 0;
        return;
    }
    if (!isfinite(target.x) || !isfinite(target.y) || !isfinite(target.z)) return;
    g_cl_pt[0] = target.x;
    g_cl_pt[1] = target.y;
    g_cl_pt[2] = target.z;
    /* Publish the feed time last: the worker treats an old stamp as a dead
     * target and stops steering, so anything that stops calling this cannot
     * drag the view at a ghost. */
    g_cl_pt_at = timeGetTime();
    /* 0 means instant: no slew, no smoothing, absolute write per tick. */
    g_cl_smooth = (isfinite(smooth) && smooth > 0.0f) ? smooth : 0.0f;
    InterlockedExchange(&g_cl_on, 1);
    cam_lock_start();
}

void game_cam_fov(float degrees) {
#ifdef RR_INTERNAL
    const float requested = (isfinite(degrees) && degrees >= 10.0f) ? fminf(degrees, 160.0f) : 0.0f;
    static int attempted, logged_fail;
    static DWORD last_try;
    const BR_Config* cfg = br_get();
    const int want_upd = (requested >= 10.0f || cfg->cam_freecam || cfg->cam_third_person ||
                          cfg->cam_fov_on || cfg->zoom_on);
    if ((requested > 0.0f || br_needs_scene_hook(cfg)) &&
        (g_module || GetModuleHandleA("GameAssembly.dll"))) {
        if (attempted <= 0 || (want_upd && (!g_cam_upd_mi_slot || !g_cam_manual_slot))) {
            const DWORD now = GetTickCount();
            if (!last_try || (now - last_try) >= 500u) {
                last_try = now;
                if (install_camera_push()) {
                    attempted = 1;
                } else if (!logged_fail) {
                    logged_fail = 1;
                    rr_int_log("camera > scene hook pending: PushStateToUnityCamera call site not resolved yet");
                }
            }
        }
    } else if (requested <= 0.0f && !br_needs_scene_hook(cfg) &&
               !game_scene_hook_busy() &&
               !InterlockedCompareExchange(&g_cl_on, 0, 0) &&
               (GetTickCount() - g_camera_target_at >= 200u || g_camera_target_id == 0)) {
        uninstall_camera_push();
        attempted = 0;
    }
    if (g_cl_fov != requested) {
        AcquireSRWLockExclusive(&g_camera_state_lock);
        g_cl_fov = requested;
        ReleaseSRWLockExclusive(&g_camera_state_lock);
    }
#else
    g_cl_fov = (isfinite(degrees) && degrees >= 20.0f) ? fminf(degrees, 150.0f) : 0.0f;
    if (g_cl_fov >= 20.0f) cam_lock_start();
#endif
}

/* ---- weapon modifiers: no recoil / no spread ---- */
/* SpriteRecoilModelUpdater.Update (0xB2EAB0) computes the recoil delta from
 * SpriteRecoilViewDescription (0x18..0x24 scalars + 0x38 List<Vector2> Offsets)
 * and applies it directly via PlayerRotationInputModel.SetRotation.
 * WeaponSpreadArgsSystem.Tick (0x437EFE0) reads WeaponDescription.get_Spread()
 * (WeaponSpread -> 6x WeaponStateSpread {Min, Max} + ShotInc) every tick and
 * writes WeaponSpreadArgsModel.Spread before ShotArgsSystem.Tick shoots. */
#define RR_SF_GAMEMODELS            0x81D13A0u
#define RR_SF_WEAPONSPREAD_DESCS    0x823BBF8u
#define RR_OFF_REFS_WEAPONS         0xAD0u
#define RR_OFF_REFS_SHOT_PATTERNS   0xAE0u
#define RR_OFF_REFS_WEAPON_SPREAD   0xAF0u
#define RR_OFF_WSD_VALUE            0x20u
#define RR_OFF_WS_SHOT_INC          0x40u
#define RR_OFF_BATTLE_PLAYER        0xD0u
#define RR_OFF_PE_CLIENT            0x18u
#define RR_OFF_PCM_RECOIL           0x2A8u
#define RR_OFF_PCM_FAKE_SPREAD      0x2B0u
#define RR_OFF_RECOIL_OFFSET        0x10u
#define RR_OFF_PRIV_SPREAD_ARGS     0x220u
#define RR_OFF_PRIV_SPREAD_PRIM     0x228u
#define RR_OFF_UPDATER_CONTENT      0x68u
#define RR_OFF_CONTENT_WEAPONS      0x1A0u
#define RR_OFF_AIM_WEAPONS          0x50u
#define RR_OFF_VD_LIST              0x18u
#define RR_OFF_WVD_FIRE             0x178u
#define RR_OFF_FIRE_SPRITE_RECOIL   0x18u
#define RR_OFF_FIRE_CAM_RECOIL      0x20u
#define RR_OFF_FIRE_SPREAD_VIEW     0x28u
#define RR_WM_MAX_DESCS             256
#define RR_WM_MAX_OFFSETS           128
#define RR_WS_MAX_DESCS             128
#define RR_WSP_MAX_PATTERNS         128
#define RR_WM_POLL_HZ               500

typedef struct {
    uint64_t sr, cam, sp_view, off_items;
    int      noff;
    float    sr_orig[4];                    /* BoundY, ThresholdY, CumulativeRandomScale, BulletRandomScale */
    float    cam_orig[3];                   /* CameraRollKickAmplitude, Dispersion, FovKickAmplitude */
    float    spv_orig[9];                   /* WeaponSpreadViewDescription 0x18..0x38 */
    float    off_orig[RR_WM_MAX_OFFSETS][2];/* SpriteRecoilViewDescription.Offsets Vector2[] */
} WM_RECOIL_DESC;

typedef struct {
    uint64_t ws;
    uint64_t states[6];
    float    state_orig[6][2];              /* Min, Max */
    float    shot_inc_orig;
} WM_SPREAD_DESC;

typedef struct {
    uint64_t pat;
    float    orig[4];                       /* MandatoryYaw, MandatoryPitch, RandomYaw, RandomPitch */
} WM_PATTERN_DESC;

static WM_RECOIL_DESC g_wm_descs[RR_WM_MAX_DESCS];
static int            g_wm_ndesc;
static WM_SPREAD_DESC g_ws_descs[RR_WS_MAX_DESCS];
static int            g_ws_ndesc;
static WM_PATTERN_DESC g_wsp_descs[RR_WSP_MAX_PATTERNS];
static int            g_wsp_ndesc;
static uint64_t       g_wm_world;
static uint64_t       g_wm_wvd;
static float          g_wm_applied_recoil = 1.0f;
static int            g_wm_applied_spread_view = 0;
static int            g_wm_applied_cam_shake = 0;
static int            g_ws_applied_spread = 0;
static volatile LONG  g_wm_no_recoil;
static volatile LONG  g_wm_recoil_pct = 100;
static volatile LONG  g_wm_no_spread;
static volatile LONG  g_wm_no_cam_shake;
static volatile LONG  g_wm_thread;

static volatile LONG  g_rk_speed_on;
static volatile LONG  g_rk_speed_pct = 150;
static volatile LONG  g_rk_no_inertia;
static volatile LONG  g_rk_inf_stamina;
static volatile LONG  g_rk_high_jump_on;
static volatile LONG  g_rk_high_jump_pct = 140;
static volatile LONG  g_rk_low_grav;
static volatile LONG  g_rk_rapid_fire_on;
static volatile LONG  g_rk_rapid_fire_pct = 160;
static volatile LONG  g_rk_full_auto;
static volatile LONG  g_rk_instant_ads;
static volatile LONG  g_rk_instant_reload;
static volatile LONG  g_rk_auto_reload;
static volatile LONG  g_rk_long_range;
static volatile LONG  g_rk_range_pct = 200;
static volatile LONG  g_rk_air_control;
static volatile LONG  g_rk_feather_fall;
static volatile LONG  g_rk_no_flash;
static volatile LONG  g_rk_no_move_spread;
static volatile LONG  g_rk_high_step;
static volatile LONG  g_rk_step_height = 15;

#define RR_WMOD_MAX_DESCS 128
typedef struct {
    uint64_t wd;
    int64_t  cooldown;
    int64_t  aim_in;
    int64_t  aim_out;
    int64_t  take_in;
    int64_t  reload_pre;
    int64_t  reload_cast;
    int64_t  min_reload;
    float    range;
    float    sqr_range;
    uint8_t  is_auto;
} WM_WEAP_DESC;

static WM_WEAP_DESC g_wmod_descs[RR_WMOD_MAX_DESCS];
static int          g_wmod_ndesc;
static uint64_t     g_wmod_world;
static int          g_wmod_applied_rf;
static int          g_wmod_applied_rf_pct;
static int          g_wmod_applied_fa;
static int          g_wmod_applied_ads;
static int          g_wmod_applied_rel;
static int          g_wmod_applied_rng;
static int          g_wmod_applied_rng_pct;

static struct {
    uint64_t world, local;
    uint64_t cfg, phys, stam_cfg;
    uint64_t sprint_prim, inertia_prim;
    uint64_t stam_amt_prim, stam_dec_prim;
    uint64_t fire_end_prim;
    uint64_t aim_end_prim, aim_state_prim, aim_cd_prim, aim_target_prim, aim_cur_prim;
    uint64_t blind_eff_prim, blind_ts_prim;
    uint64_t reload_state_prim, reload_end_prim, reload_intent_prim;
    uint64_t equip_ammo_dict, selected_qslot_prim;
    DWORD    last_auto_reload_at;
    float    orig_cheat_mod;
    float    orig_jump_y;
    float    orig_air_accel;
    float    orig_air_vel;
    float    orig_move_spread;
    float    orig_rise_grav;
    float    orig_fall_grav;
    float    orig_max_fall;
    float    orig_step_height;
    int32_t  orig_stam_waste;
    int32_t  orig_stam_rec;
    int64_t  orig_stam_delay;
    int32_t  orig_stam_max;
    uint8_t  orig_stuck_fall;
    uint64_t speed_objs[4];
    float    orig_speeds[4][10];
    int      have_speeds[4];
    float    orig_vel_chg[4];
    int      have_vel_chg;
    int      have_cfg, have_phys, have_stam, have_stuck_fall, have_air, have_max_fall, have_move_spread, have_step_height;
    int      applied_speed, applied_speed_pct;
    int      applied_inertia, applied_jump, applied_jump_pct;
    int      applied_grav, applied_stam, applied_air, applied_feather, applied_move_spread, applied_step;
} g_rk_mv;

static void wm_apply_descs(float recoil_scale, int no_spread, int no_cam_shake, int verify_descs) {
    const uint64_t world = g_world;
    if (InterlockedExchange(&g_wm_reset, 0)) {
        g_wm_ndesc = 0;
        g_ws_ndesc = 0;
        g_wm_world = 0;
        g_wm_wvd = 0;
        g_wm_applied_recoil = 1.0f;
        g_wm_applied_spread_view = 0;
        g_wm_applied_cam_shake = 0;
        g_ws_applied_spread = 0;
    }
    if (world != g_wm_world) {
        g_wm_ndesc = 0;
        g_wm_wvd = 0;
        g_wm_world = world;
        g_wm_applied_recoil = 1.0f;
        g_wm_applied_spread_view = 0;
        g_wm_applied_cam_shake = 0;
    }
    if (!PL(world)) return;
    uint64_t wvd = 0;
    if (PL(g_views_updater)) {
        const uint64_t content = rr_u64(g_views_updater + RR_OFF_UPDATER_CONTENT);
        wvd = u_is(content, "BattleScreenContent") ? rr_u64(content + RR_OFF_CONTENT_WEAPONS) : 0;
    }
    if (!PL(wvd) && PL(g_aim_updater)) {
        const uint64_t aw = rr_u64(g_aim_updater + RR_OFF_AIM_WEAPONS);
        if (u_is(aw, "WeaponViewDescriptions")) wvd = aw;
    }
    if (!PL(wvd)) return;
    if (wvd != g_wm_wvd) {
        g_wm_ndesc = 0;
        g_wm_wvd = wvd;
        g_wm_applied_recoil = 1.0f;
        g_wm_applied_spread_view = 0;
        g_wm_applied_cam_shake = 0;
    }
    int added = 0;
    if ((g_wm_ndesc == 0 || verify_descs) && (recoil_scale < 0.999f || no_spread || no_cam_shake) &&
        g_wm_ndesc < RR_WM_MAX_DESCS) {
        const uint64_t list = u_is(wvd, "WeaponViewDescriptions") ? rr_u64(wvd + RR_OFF_VD_LIST) : 0;
        const uint64_t items = u_is(list, "List`1") ? rr_u64(list + 0x10) : 0;
        const int count = PL(items) ? rr_i32(list + 0x18) : 0;
        if (count > 0 && count <= 512) {
            const int lim = count < RR_WM_MAX_DESCS ? count : RR_WM_MAX_DESCS;
            for (int i = 0; i < lim && g_wm_ndesc < RR_WM_MAX_DESCS; ++i) {
                const uint64_t desc = rr_u64(items + 0x20 + (uint64_t)i * 8);
                if (!u_is(desc, "WeaponViewDescription")) continue;
                const uint64_t fire = rr_u64(desc + RR_OFF_WVD_FIRE);
                if (!u_is(fire, "WeaponFireViewDescription")) continue;
                const uint64_t sr = rr_u64(fire + RR_OFF_FIRE_SPRITE_RECOIL);
                const uint64_t cam = rr_u64(fire + RR_OFF_FIRE_CAM_RECOIL);
                const uint64_t spv = rr_u64(fire + RR_OFF_FIRE_SPREAD_VIEW);
                int seen = 0;
                for (int j = 0; j < g_wm_ndesc; ++j) {
                    if ((sr && g_wm_descs[j].sr == sr) || (cam && g_wm_descs[j].cam == cam) ||
                        (spv && g_wm_descs[j].sp_view == spv)) {
                        seen = 1;
                        break;
                    }
                }
                if (seen) continue;
                WM_RECOIL_DESC row = {0};
                if (u_is(sr, "SpriteRecoilViewDescription") && rr_read(sr + 0x18, row.sr_orig, sizeof(row.sr_orig))) {
                    row.sr = sr;
                    const uint64_t olist = rr_u64(sr + 0x38);
                    const uint64_t oitems = u_is(olist, "List`1") ? rr_u64(olist + 0x10) : 0;
                    const int ocount = PL(oitems) ? rr_i32(olist + 0x18) : 0;
                    if (ocount > 0) {
                        const int n = ocount < RR_WM_MAX_OFFSETS ? ocount : RR_WM_MAX_OFFSETS;
                        if (rr_read(oitems + 0x20, row.off_orig, (size_t)n * 8)) {
                            row.off_items = oitems;
                            row.noff = n;
                        }
                    }
                }
                if (u_is(cam, "WeaponShotCameraViewDescription") &&
                    rr_read(cam + 0x18, &row.cam_orig[0], 8) &&
                    rr_read(cam + 0x28, &row.cam_orig[2], 4))
                    row.cam = cam;
                if (u_is(spv, "WeaponSpreadViewDescription") &&
                    rr_read(spv + 0x18, row.spv_orig, sizeof(row.spv_orig)))
                    row.sp_view = spv;
                if (row.sr || row.cam || row.sp_view) {
                    g_wm_descs[g_wm_ndesc++] = row;
                    added = 1;
                }
            }
        }
    }
    if (g_wm_ndesc <= 0) return;

    const float cam_scale = no_cam_shake ? 0.0f : recoil_scale;
    const int need_recoil = added || fabsf(recoil_scale - g_wm_applied_recoil) >= 0.005f ||
                            no_cam_shake != g_wm_applied_cam_shake ||
                            (verify_descs && (recoil_scale < 0.999f || no_cam_shake));
    if (need_recoil) {
        for (int i = 0; i < g_wm_ndesc; ++i) {
            const WM_RECOIL_DESC* d = &g_wm_descs[i];
            if (d->sr) {
                const float v[4] = {
                    d->sr_orig[0] * recoil_scale, d->sr_orig[1] * recoil_scale,
                    d->sr_orig[2] * recoil_scale, d->sr_orig[3] * recoil_scale
                };
                float cur[4] = {0};
                if (!rr_read(d->sr + 0x18, cur, sizeof(cur)) ||
                    fabsf(cur[0] - v[0]) > 1e-4f || fabsf(cur[1] - v[1]) > 1e-4f ||
                    fabsf(cur[2] - v[2]) > 1e-4f || fabsf(cur[3] - v[3]) > 1e-4f)
                    rr_write(d->sr + 0x18, v, sizeof(v));
                if (d->off_items && d->noff > 0) {
                    float cur_off[RR_WM_MAX_OFFSETS][2];
                    int off_dirty = !rr_read(d->off_items + 0x20, cur_off, (size_t)d->noff * 8);
                    float scaled[RR_WM_MAX_OFFSETS][2];
                    for (int k = 0; k < d->noff; ++k) {
                        scaled[k][0] = d->off_orig[k][0] * recoil_scale;
                        scaled[k][1] = d->off_orig[k][1] * recoil_scale;
                        if (!off_dirty && (fabsf(cur_off[k][0] - scaled[k][0]) > 1e-4f ||
                                           fabsf(cur_off[k][1] - scaled[k][1]) > 1e-4f))
                            off_dirty = 1;
                    }
                    if (off_dirty)
                        rr_write(d->off_items + 0x20, scaled, (size_t)d->noff * 8);
                }
            }
            if (d->cam) {
                const float roll[2] = { d->cam_orig[0] * cam_scale, d->cam_orig[1] * cam_scale };
                const float fovk = d->cam_orig[2] * cam_scale;
                float cur_roll[2] = {0}, cur_fov = 0;
                if (!rr_read(d->cam + 0x18, cur_roll, sizeof(cur_roll)) ||
                    fabsf(cur_roll[0] - roll[0]) > 1e-4f || fabsf(cur_roll[1] - roll[1]) > 1e-4f)
                    rr_write(d->cam + 0x18, roll, sizeof(roll));
                if (!rr_read(d->cam + 0x28, &cur_fov, sizeof(cur_fov)) ||
                    fabsf(cur_fov - fovk) > 1e-4f)
                    rr_write(d->cam + 0x28, &fovk, sizeof(fovk));
            }
        }
        g_wm_applied_recoil = recoil_scale;
        g_wm_applied_cam_shake = no_cam_shake;
    }

    if (added || no_spread != g_wm_applied_spread_view || (verify_descs && no_spread)) {
        const float sp_scale = no_spread ? 0.0f : 1.0f;
        for (int i = 0; i < g_wm_ndesc; ++i) {
            const WM_RECOIL_DESC* d = &g_wm_descs[i];
            if (!d->sp_view) continue;
            float spv[9], cur[9];
            int dirty = !rr_read(d->sp_view + 0x18, cur, sizeof(cur));
            for (int k = 0; k < 9; ++k) {
                spv[k] = d->spv_orig[k] * sp_scale;
                if (!dirty && fabsf(cur[k] - spv[k]) > 1e-4f) dirty = 1;
            }
            if (dirty) rr_write(d->sp_view + 0x18, spv, sizeof(spv));
        }
        g_wm_applied_spread_view = no_spread;
    }
}

static uint64_t find_gamemodels_refs(void) {
    static uint64_t k_cache;
    static DWORD miss_at;
    const uint64_t k_gm = rr_dyn_static_class(&k_cache, &miss_at, RR_SF_GAMEMODELS, "GameModels");
    const uint64_t sf_gm = k_gm ? rr_u64(k_gm + U_CLASS_STATIC) : 0;
    const uint64_t refs = PL(sf_gm) ? rr_u64(sf_gm + 0x0) : 0;
    return u_is(refs, "References") ? refs : 0;
}

static void ws_record_spread(uint64_t ws) {
    if (!u_is(ws, "WeaponSpread") || g_ws_ndesc >= RR_WS_MAX_DESCS) return;
    for (int i = 0; i < g_ws_ndesc; ++i) if (g_ws_descs[i].ws == ws) return;
    WM_SPREAD_DESC row = {0};
    row.ws = ws;
    if (!rr_read(ws + RR_OFF_WS_SHOT_INC, &row.shot_inc_orig, 4)) return;
    for (int s = 0; s < 6; ++s) {
        const uint64_t st = rr_u64(ws + 0x10u + (uint64_t)s * 8u);
        if (u_is(st, "WeaponStateSpread") && rr_read(st + 0x10, row.state_orig[s], 8))
            row.states[s] = st;
    }
    g_ws_descs[g_ws_ndesc++] = row;
}

static void ws_record_pattern_desc(uint64_t wspd) {
    if (!u_is(wspd, "WeaponShotPatternDescription")) return;
    uint64_t arr = 0;
    const int n = u_array(rr_u64(wspd + 0x20), &arr);
    for (int i = 0; i < n && i < 16 && g_wsp_ndesc < RR_WSP_MAX_PATTERNS; ++i) {
        const uint64_t pat = rr_u64(arr + (uint64_t)i * 8);
        if (!u_is(pat, "WeaponShotPattern")) continue;
        int seen = 0;
        for (int j = 0; j < g_wsp_ndesc; ++j) if (g_wsp_descs[j].pat == pat) { seen = 1; break; }
        if (seen) continue;
        WM_PATTERN_DESC row = {0};
        row.pat = pat;
        if (rr_read(pat + 0x10, row.orig, sizeof(row.orig)))
            g_wsp_descs[g_wsp_ndesc++] = row;
    }
}

static void ws_collect_descs(int full_scan) {
    if (full_scan || (g_ws_ndesc == 0 && g_wsp_ndesc == 0)) {
        const uint64_t refs = find_gamemodels_refs();
        uint64_t en = PL(refs) ? rr_u64(refs + RR_OFF_REFS_WEAPON_SPREAD) : 0;
        if (!PL(en)) {
            static uint64_t k_ws_cache;
            static DWORD ws_miss_at;
            const uint64_t k_ws = rr_dyn_static_class(&k_ws_cache, &ws_miss_at, RR_SF_WEAPONSPREAD_DESCS, "WeaponSpreadDescriptions");
            const uint64_t sf_ws = k_ws ? rr_u64(k_ws + U_CLASS_STATIC) : 0;
            if (PL(sf_ws)) en = rr_u64(sf_ws + 0x0);
        }
        uint64_t data = 0;
        const int count = PL(en) ? u_list(rr_u64(en + 0x10), &data) : 0;
        for (int i = 0; i < count && i < 256; ++i) {
            const uint64_t wsd = rr_u64(data + (uint64_t)i * 8);
            if (u_is(wsd, "WeaponSpreadDescription"))
                ws_record_spread(rr_u64(wsd + RR_OFF_WSD_VALUE));
        }

        if (PL(refs)) {
            const uint64_t pen = rr_u64(refs + RR_OFF_REFS_SHOT_PATTERNS);
            uint64_t pdata = 0;
            const int pcount = PL(pen) ? u_list(rr_u64(pen + 0x10), &pdata) : 0;
            for (int i = 0; i < pcount && i < 256; ++i)
                ws_record_pattern_desc(rr_u64(pdata + (uint64_t)i * 8));
        }
    }

    /* Fallback via active weapon's WeaponDescription closures (<>c__DisplayClass4_0). */
    const uint64_t local = sa_local();
    const uint64_t wm = PL(local) ? rr_u64(local + RR_OFF_CHAR_WEAPON) : 0;
    const uint64_t eq = PL(wm) ? rr_u64(wm + RR_OFF_WEAPON_ITEM) : 0;
    const uint64_t ref = PL(eq) ? rr_u64(eq + RR_OFF_WEAPON_ITEM) : 0;
    const uint64_t wdesc = PL(ref) ? rr_u64(ref + RR_OFF_REF_VALUE) : 0;
    if (u_is(wdesc, "WeaponDescription")) {
        const uint64_t func = rr_u64(wdesc + 0x70);
        const uint64_t target = u_is(func, "Func`1") ? rr_u64(func + 0x20) : 0;
        if (PL(target)) {
            const uint64_t wsd = rr_u64(target + 0x10);
            if (u_is(wsd, "WeaponSpreadDescription"))
                ws_record_spread(rr_u64(wsd + RR_OFF_WSD_VALUE));
            ws_record_pattern_desc(rr_u64(target + 0x20));
            ws_record_pattern_desc(rr_u64(target + 0x28));
        }
    }
}

static void ws_apply_descs(int no_spread, int verify_descs) {
    if (no_spread && (g_ws_ndesc == 0 || verify_descs)) ws_collect_descs(verify_descs && g_ws_ndesc == 0);
    if (g_ws_ndesc <= 0 && g_wsp_ndesc <= 0) return;
    const float sp_scale = no_spread ? 0.25f : 1.0f;
    if (no_spread != g_ws_applied_spread || (no_spread && verify_descs)) {
        for (int i = 0; i < g_ws_ndesc; ++i) {
            const WM_SPREAD_DESC* d = &g_ws_descs[i];
            const float inc = d->shot_inc_orig * sp_scale;
            float cur_inc = 0.0f;
            if (!rr_read(d->ws + RR_OFF_WS_SHOT_INC, &cur_inc, 4) || fabsf(cur_inc - inc) > 1e-5f)
                rr_write(d->ws + RR_OFF_WS_SHOT_INC, &inc, 4);
            for (int s = 0; s < 6; ++s) {
                if (!d->states[s]) continue;
                float mm[2] = { d->state_orig[s][0] * sp_scale, d->state_orig[s][1] * sp_scale };
                float cur[2] = {0.0f, 0.0f};
                if (!rr_read(d->states[s] + 0x10, cur, 8) ||
                    fabsf(cur[0] - mm[0]) > 1e-5f || fabsf(cur[1] - mm[1]) > 1e-5f)
                    rr_write(d->states[s] + 0x10, mm, sizeof(mm));
            }
        }
        for (int i = 0; i < g_wsp_ndesc; ++i) {
            const WM_PATTERN_DESC* d = &g_wsp_descs[i];
            float p[4] = {
                d->orig[0] * sp_scale, d->orig[1] * sp_scale,
                d->orig[2] * sp_scale, d->orig[3] * sp_scale
            };
            float cur[4] = {0};
            if (!rr_read(d->pat + 0x10, cur, sizeof(cur)) ||
                fabsf(cur[0] - p[0]) > 1e-5f || fabsf(cur[1] - p[1]) > 1e-5f ||
                fabsf(cur[2] - p[2]) > 1e-5f || fabsf(cur[3] - p[3]) > 1e-5f)
                rr_write(d->pat + 0x10, p, sizeof(p));
        }
        g_ws_applied_spread = no_spread;
    }
}

static void wm_tick(int no_recoil, int recoil_pct, int no_spread, int no_cam_shake, int verify_descs) {
    float recoil_scale = 1.0f;
    if (no_recoil) {
        int pct = recoil_pct < 0 ? 0 : (recoil_pct > 85 ? 85 : recoil_pct);
        recoil_scale = (float)(100 - pct) / 100.0f;
    }
    wm_apply_descs(recoil_scale, no_spread, no_cam_shake, verify_descs);
    ws_apply_descs(no_spread, verify_descs);

    if (!no_recoil || recoil_pct <= 0) return;
    const uint64_t battle = g_battle;
    if (!PL(battle)) return;
    const uint64_t pe = rr_u64(battle + RR_OFF_BATTLE_PLAYER);
    const uint64_t pcm = PL(pe) ? rr_u64(pe + RR_OFF_PE_CLIENT) : 0;
    if (u_is(pcm, "PlayerClientModel")) {
        const uint64_t rm = rr_u64(pcm + RR_OFF_PCM_RECOIL);
        float cur[2];
        if (u_is(rm, "RecoilModel") && rr_read(rm + RR_OFF_RECOIL_OFFSET, cur, sizeof(cur)) &&
            (fabsf(cur[0]) > 1e-4f || fabsf(cur[1]) > 1e-4f)) {
            const float scaled[2] = { cur[0] * recoil_scale, cur[1] * recoil_scale };
            rr_write(rm + RR_OFF_RECOIL_OFFSET, scaled, sizeof(scaled));
        }
    }
}

static int rk_any_active(void) {
    return InterlockedCompareExchange(&g_rk_speed_on, 0, 0) ||
           InterlockedCompareExchange(&g_rk_no_inertia, 0, 0) ||
           InterlockedCompareExchange(&g_rk_inf_stamina, 0, 0) ||
           InterlockedCompareExchange(&g_rk_high_jump_on, 0, 0) ||
           InterlockedCompareExchange(&g_rk_low_grav, 0, 0) ||
           InterlockedCompareExchange(&g_rk_rapid_fire_on, 0, 0) ||
           InterlockedCompareExchange(&g_rk_full_auto, 0, 0) ||
           InterlockedCompareExchange(&g_rk_instant_ads, 0, 0) ||
           InterlockedCompareExchange(&g_rk_instant_reload, 0, 0) ||
           InterlockedCompareExchange(&g_rk_auto_reload, 0, 0) ||
           InterlockedCompareExchange(&g_rk_long_range, 0, 0) ||
           InterlockedCompareExchange(&g_rk_air_control, 0, 0) ||
           InterlockedCompareExchange(&g_rk_feather_fall, 0, 0) ||
           InterlockedCompareExchange(&g_rk_no_flash, 0, 0) ||
           InterlockedCompareExchange(&g_rk_no_move_spread, 0, 0) ||
           InterlockedCompareExchange(&g_rk_high_step, 0, 0);
}

static void wmod_record(uint64_t wd) {
    if (!u_is(wd, "WeaponDescription") || g_wmod_ndesc >= RR_WMOD_MAX_DESCS) return;
    for (int i = 0; i < g_wmod_ndesc; ++i) if (g_wmod_descs[i].wd == wd) return;
    WM_WEAP_DESC row = {0};
    row.wd = wd;
    if (!rr_read(wd + RR_OFF_WDESC_COOLDOWN, &row.cooldown, 8)) return;
    rr_read(wd + RR_OFF_WDESC_RANGE, &row.range, 4);
    rr_read(wd + RR_OFF_WDESC_SQR_RANGE, &row.sqr_range, 4);
    rr_read(wd + RR_OFF_WDESC_RELOAD_PRE, &row.reload_pre, 8);
    rr_read(wd + RR_OFF_WDESC_RELOAD_CAST, &row.reload_cast, 8);
    rr_read(wd + RR_OFF_WDESC_MIN_RELOAD, &row.min_reload, 8);
    rr_read(wd + RR_OFF_WDESC_AIM_IN, &row.aim_in, 8);
    rr_read(wd + RR_OFF_WDESC_AIM_OUT, &row.aim_out, 8);
    rr_read(wd + RR_OFF_WDESC_TAKE_IN, &row.take_in, 8);
    rr_read(wd + RR_OFF_WDESC_IS_AUTO, &row.is_auto, 1);
    g_wmod_descs[g_wmod_ndesc++] = row;
}

static uint64_t rk_local_wdesc(uint64_t local) {
    const uint64_t wm = PL(local) ? rr_u64(local + RR_OFF_CHAR_WEAPON) : 0;
    const uint64_t eq = PL(wm) ? rr_u64(wm + RR_OFF_WEAPON_ITEM) : 0;
    const uint64_t ref = PL(eq) ? rr_u64(eq + RR_OFF_WEAPON_ITEM) : 0;
    const uint64_t wdesc = PL(ref) ? rr_u64(ref + RR_OFF_REF_VALUE) : 0;
    return u_is(wdesc, "WeaponDescription") ? wdesc : 0;
}

static void wmod_collect(int full_scan) {
    if (full_scan || g_wmod_ndesc == 0) {
        const uint64_t refs = find_gamemodels_refs();
        uint64_t en = PL(refs) ? rr_u64(refs + RR_OFF_REFS_WEAPONS) : 0;
        if (!PL(en)) {
            static uint64_t k_wd_cache;
            static DWORD wd_miss_at;
            const uint64_t k_wd = rr_dyn_static_class(&k_wd_cache, &wd_miss_at, RR_RVA_WEAPON_DESCS, "WeaponDescriptions");
            const uint64_t sf_wd = k_wd ? rr_u64(k_wd + U_CLASS_STATIC) : 0;
            if (PL(sf_wd)) en = rr_u64(sf_wd + 0x0);
        }
        uint64_t data = 0;
        const int count = PL(en) ? u_list(rr_u64(en + 0x10), &data) : 0;
        for (int i = 0; i < count && i < 256; ++i)
            wmod_record(rr_u64(data + (uint64_t)i * 8));
    }

    const uint64_t wdesc = rk_local_wdesc(sa_local());
    if (wdesc) wmod_record(wdesc);
}

static void wmod_apply(int rf, int rf_pct, int fa, int ads, int rel, int rng, int rng_pct, int verify_descs) {
    const uint64_t world = g_world;
    if (world != g_wmod_world) {
        g_wmod_ndesc = 0;
        g_wmod_world = world;
        g_wmod_applied_rf = 0;
        g_wmod_applied_rf_pct = 0;
        g_wmod_applied_fa = 0;
        g_wmod_applied_ads = 0;
        g_wmod_applied_rel = 0;
        g_wmod_applied_rng = 0;
        g_wmod_applied_rng_pct = 0;
    }
    if (!PL(world)) return;
    if ((rf || fa || ads || rel || rng) && (g_wmod_ndesc == 0 || verify_descs)) wmod_collect(g_wmod_ndesc == 0);
    if (g_wmod_ndesc <= 0) return;

    const int rf_dirty = (rf != g_wmod_applied_rf) || (rf && rf_pct != g_wmod_applied_rf_pct);
    const int fa_dirty = (fa != g_wmod_applied_fa);
    const int ads_dirty = (ads != g_wmod_applied_ads);
    const int rel_dirty = (rel != g_wmod_applied_rel);
    const int rpct = rng_pct < 100 ? 100 : (rng_pct > 108 ? 108 : rng_pct);
    const int rng_dirty = (rng != g_wmod_applied_rng) || (rng && rpct != g_wmod_applied_rng_pct);
    if (!rf_dirty && !fa_dirty && !ads_dirty && !rel_dirty && !rng_dirty &&
        !(verify_descs && (rf || fa || ads || rel || rng))) return;

    const int pct = rf_pct < 100 ? 100 : (rf_pct > 108 ? 108 : rf_pct);
    const float rscale = rng ? ((float)rpct / 100.0f) : 1.0f;
    for (int i = 0; i < g_wmod_ndesc; ++i) {
        const WM_WEAP_DESC* d = &g_wmod_descs[i];
        if (rf_dirty || (verify_descs && rf)) {
            int64_t target_cd = d->cooldown;
            if (rf && target_cd > 55) {
                target_cd = (d->cooldown * 100LL) / (int64_t)pct;
                if (target_cd < 55) target_cd = 55;
            }
            int64_t cur_cd = 0;
            if (!rr_read(d->wd + RR_OFF_WDESC_COOLDOWN, &cur_cd, 8) || cur_cd != target_cd)
                rr_write(d->wd + RR_OFF_WDESC_COOLDOWN, &target_cd, 8);
        }
        if (fa_dirty || (verify_descs && fa)) {
            const uint8_t target_auto = fa ? 1 : d->is_auto;
            uint8_t cur_auto = 0;
            if (!rr_read(d->wd + RR_OFF_WDESC_IS_AUTO, &cur_auto, 1) || cur_auto != target_auto)
                rr_write(d->wd + RR_OFF_WDESC_IS_AUTO, &target_auto, 1);
        }
        if (ads_dirty || (verify_descs && ads)) {
            const int64_t s_in = (d->aim_in * 85LL) / 100LL;
            const int64_t s_out = (d->aim_out * 85LL) / 100LL;
            const int64_t s_take = (d->take_in * 85LL) / 100LL;
            const int64_t t_in = ads ? (d->aim_in > 90 ? (s_in > 90 ? s_in : 90) : d->aim_in) : d->aim_in;
            const int64_t t_out = ads ? (d->aim_out > 90 ? (s_out > 90 ? s_out : 90) : d->aim_out) : d->aim_out;
            const int64_t t_take = ads ? (d->take_in > 90 ? (s_take > 90 ? s_take : 90) : d->take_in) : d->take_in;
            int64_t cur_in = 0, cur_out = 0, cur_take = 0;
            if (!rr_read(d->wd + RR_OFF_WDESC_AIM_IN, &cur_in, 8) || cur_in != t_in)
                rr_write(d->wd + RR_OFF_WDESC_AIM_IN, &t_in, 8);
            if (!rr_read(d->wd + RR_OFF_WDESC_AIM_OUT, &cur_out, 8) || cur_out != t_out)
                rr_write(d->wd + RR_OFF_WDESC_AIM_OUT, &t_out, 8);
            if (!rr_read(d->wd + RR_OFF_WDESC_TAKE_IN, &cur_take, 8) || cur_take != t_take)
                rr_write(d->wd + RR_OFF_WDESC_TAKE_IN, &t_take, 8);
        }
        if (rel_dirty || (verify_descs && rel)) {
            const int64_t t_pre = rr_reload_duration(d->reload_pre, rel);
            const int64_t t_cast = rr_reload_duration(d->reload_cast, rel);
            const int64_t t_min = rr_reload_duration(d->min_reload, rel);
            int64_t cur_pre = 0, cur_cast = 0, cur_min = 0;
            if (!rr_read(d->wd + RR_OFF_WDESC_RELOAD_PRE, &cur_pre, 8) || cur_pre != t_pre)
                rr_write(d->wd + RR_OFF_WDESC_RELOAD_PRE, &t_pre, 8);
            if (!rr_read(d->wd + RR_OFF_WDESC_RELOAD_CAST, &cur_cast, 8) || cur_cast != t_cast)
                rr_write(d->wd + RR_OFF_WDESC_RELOAD_CAST, &t_cast, 8);
            if (!rr_read(d->wd + RR_OFF_WDESC_MIN_RELOAD, &cur_min, 8) || cur_min != t_min)
                rr_write(d->wd + RR_OFF_WDESC_MIN_RELOAD, &t_min, 8);
        }
        if ((rng_dirty || (verify_descs && rng)) && isfinite(d->range) && d->range > 0.1f) {
            const float t_rng = d->range * rscale;
            const float t_sqr = rng ? (t_rng * t_rng) : d->sqr_range;
            float c_rng = 0.0f, c_sqr = 0.0f;
            if (!rr_read(d->wd + RR_OFF_WDESC_RANGE, &c_rng, 4) || fabsf(c_rng - t_rng) > 1e-2f)
                rr_write(d->wd + RR_OFF_WDESC_RANGE, &t_rng, 4);
            if (!rr_read(d->wd + RR_OFF_WDESC_SQR_RANGE, &c_sqr, 4) || fabsf(c_sqr - t_sqr) > 1e-1f)
                rr_write(d->wd + RR_OFF_WDESC_SQR_RANGE, &t_sqr, 4);
        }
    }
    g_wmod_applied_rf = rf;
    g_wmod_applied_rf_pct = pct;
    g_wmod_applied_fa = fa;
    g_wmod_applied_ads = ads;
    g_wmod_applied_rel = rel;
    g_wmod_applied_rng = rng;
    g_wmod_applied_rng_pct = rpct;
}

static uint64_t prim_bool_data(uint64_t model) {
    if (!u_is(model, "PrimitiveModel`1")) return 0;
    const uint64_t d = rr_u64(model + 0x10);
    return PL(d) ? d : 0;
}

static void rk_pin_bool(uint64_t prim, uint8_t target) {
    uint8_t cur = 0;
    if (!PL(prim)) return;
    if (!rr_read(prim + RR_OFF_PRIM_VALUE, &cur, 1) || cur != target)
        rr_write(prim + RR_OFF_PRIM_VALUE, &target, 1);
}

static int rk_battle_now(uint64_t world, int64_t* out_player, int64_t* out_sim) {
    uint64_t model = (uint64_t)InterlockedCompareExchange64(&g_time_model, 0, 0);
    const uint64_t tworld = (uint64_t)InterlockedCompareExchange64(&g_time_world, 0, 0);
    if (!PL(model) || tworld != world) {
        const uint64_t bm = g_battle_model;
        if (!PL(bm)) return 0;
        model = rr_u64(bm + RR_OFF_BATTLE_TIME);
        if (!u_is(model, "TimeModel")) return 0;
    }
    const uint64_t pnow = rr_u64(model + RR_OFF_TIME_PLAYER_NOW);
    const uint64_t snow = rr_u64(model + RR_OFF_TIME_SIM_NOW);
    int64_t pv = 0, sv = 0;
    if (!PL(pnow) || !rr_read(pnow + RR_OFF_SETNOW_TIME, &pv, 8)) return 0;
    if (PL(snow)) rr_read(snow + RR_OFF_SETNOW_TIME, &sv, 8);
    if (out_player) *out_player = pv;
    if (out_sim) *out_sim = sv > 0 ? sv : pv;
    return 1;
}

static void rk_resolve_local(uint64_t local) {
    g_rk_mv.local = local;
    g_rk_mv.sprint_prim = 0;
    g_rk_mv.inertia_prim = 0;
    g_rk_mv.stam_amt_prim = 0;
    g_rk_mv.stam_dec_prim = 0;
    g_rk_mv.fire_end_prim = 0;
    g_rk_mv.aim_end_prim = 0;
    g_rk_mv.aim_state_prim = 0;
    g_rk_mv.aim_cd_prim = 0;
    g_rk_mv.aim_target_prim = 0;
    g_rk_mv.aim_cur_prim = 0;
    g_rk_mv.blind_eff_prim = 0;
    g_rk_mv.blind_ts_prim = 0;
    g_rk_mv.reload_state_prim = 0;
    g_rk_mv.reload_end_prim = 0;
    g_rk_mv.reload_intent_prim = 0;
    g_rk_mv.equip_ammo_dict = 0;
    g_rk_mv.selected_qslot_prim = 0;
    if (!PL(local)) return;

    const uint64_t fm = rr_u64(local + RR_OFF_CHAR_FIRE);
    if (u_is(fm, "FireModel")) {
        const uint64_t fe = rr_u64(fm + RR_OFF_FIRE_SHOT_END_TS);
        if (PL(fe)) g_rk_mv.fire_end_prim = fe;
    }

    const uint64_t wr = rr_u64(local + RR_OFF_CHAR_WEAPON_RELOAD);
    if (u_is(wr, "WeaponReloadModel")) {
        const uint64_t rs = rr_u64(wr + RR_OFF_WRELOAD_STATE);
        const uint64_t re = rr_u64(wr + RR_OFF_WRELOAD_END_TS);
        if (PL(rs)) g_rk_mv.reload_state_prim = rs;
        if (PL(re)) g_rk_mv.reload_end_prim = re;
    }

    const uint64_t priv = rr_u64(local + RR_OFF_CHAR_PRIVATE);
    if (!u_is(priv, "BattleCharacterPrivateModel")) return;

    {
        const uint64_t ea = rr_u64(priv + RR_OFF_PRIV_EQUIP_AMMO);
        const uint64_t ea_dict = PL(ea) ? rr_u64(ea + 0x10u) : 0;
        if (PL(ea_dict)) g_rk_mv.equip_ammo_dict = ea_dict;
        const uint64_t sqs = rr_u64(priv + RR_OFF_PRIV_SELECTED_SLOT);
        const uint64_t sqs_val = u_is(sqs, "SelectedQuickSlotModel") ? rr_u64(sqs + RR_OFF_QSLOT_VAL) : 0;
        if (PL(sqs_val)) g_rk_mv.selected_qslot_prim = sqs_val;
        const uint64_t ri = rr_u64(priv + RR_OFF_PRIV_RELOAD_INTENT);
        const uint64_t ri_val = u_is(ri, "IntentionModel") ? rr_u64(ri + 0x10u) : 0;
        if (PL(ri_val)) g_rk_mv.reload_intent_prim = ri_val;
    }

    g_rk_mv.sprint_prim = prim_bool_data(rr_u64(priv + RR_OFF_PRIV_CHEAT_SPRINT));
    g_rk_mv.inertia_prim = prim_bool_data(rr_u64(priv + RR_OFF_PRIV_NO_INERTIA));
    g_rk_mv.aim_target_prim = prim_bool_data(rr_u64(priv + RR_OFF_PRIV_TARGET_AIMING));

    const uint64_t blind = rr_u64(priv + RR_OFF_PRIV_BLINDED);
    if (u_is(blind, "BlindedStateModel")) {
        const uint64_t be_m = rr_u64(blind + 0x10u);
        const uint64_t be_d = u_is(be_m, "PrimitiveModel`1") ? rr_u64(be_m + 0x10u) : 0;
        const uint64_t bt_d = rr_u64(blind + 0x18u);
        if (PL(be_d)) g_rk_mv.blind_eff_prim = be_d;
        if (PL(bt_d)) g_rk_mv.blind_ts_prim = bt_d;
    }

    const uint64_t aim_m = rr_u64(priv + RR_OFF_PRIV_AIMING);
    if (u_is(aim_m, "AimingModel")) {
        const uint64_t ad = rr_u64(aim_m + RR_OFF_AIMING_MODEL_DATA);
        if (PL(ad)) g_rk_mv.aim_cur_prim = ad;
    }

    const uint64_t asm_m = rr_u64(priv + RR_OFF_PRIV_AIM_STATE);
    if (u_is(asm_m, "AimStateModel")) {
        const uint64_t ae = rr_u64(asm_m + RR_OFF_AIMSTATE_END_TS);
        const uint64_t as = rr_u64(asm_m + RR_OFF_AIMSTATE_STATE);
        const uint64_t ac = rr_u64(asm_m + RR_OFF_AIMSTATE_COOLDOWN_END_TS);
        if (PL(ae)) g_rk_mv.aim_end_prim = ae;
        if (PL(as)) g_rk_mv.aim_state_prim = as;
        if (PL(ac)) g_rk_mv.aim_cd_prim = ac;
    }

    const uint64_t stam = rr_u64(priv + RR_OFF_PRIV_STAMINA);
    if (u_is(stam, "BattleCharacterStaminaModel")) {
        const uint64_t sa = rr_u64(stam + RR_OFF_STAM_CHANGE_AMT);
        const uint64_t sd = rr_u64(stam + RR_OFF_STAM_DECREASE_DIR);
        if (PL(sa)) g_rk_mv.stam_amt_prim = sa;
        if (PL(sd)) g_rk_mv.stam_dec_prim = sd;
        const uint64_t scfg = rr_u64(stam + RR_OFF_STAM_CFG);
        if (scfg && scfg != g_rk_mv.stam_cfg && u_is(scfg, "BattleCharacterStaminaConfig")) {
            int32_t w = 0, r = 0, mx = 0; int64_t d = 0;
            if (rr_read(scfg + RR_OFF_STAM_CFG_WASTE, &w, 4) &&
                rr_read(scfg + RR_OFF_STAM_CFG_REC_SPEED, &r, 4) &&
                rr_read(scfg + RR_OFF_STAM_CFG_REC_DELAY, &d, 8)) {
                rr_read(scfg + RR_OFF_STAM_CFG_MAX, &mx, 4);
                g_rk_mv.stam_cfg = scfg;
                g_rk_mv.orig_stam_waste = w;
                g_rk_mv.orig_stam_rec = r;
                g_rk_mv.orig_stam_delay = d;
                g_rk_mv.orig_stam_max = mx > 0 ? mx : 100;
                g_rk_mv.have_stam = 1;
            }
        }
    }
}

static void rk_mv_apply(int speed_on, int speed_pct, int no_inertia, int inf_stam,
                        int jump_on, int jump_pct, int low_grav, int air_ctrl, int feather,
                        int no_move_spread, int high_step, int step_height) {
    const uint64_t world = g_world;
    if (world != g_rk_mv.world) {
        memset(&g_rk_mv, 0, sizeof(g_rk_mv));
        g_rk_mv.world = world;
    }
    if (!PL(world)) return;

    const int any = speed_on || no_inertia || inf_stam || jump_on || low_grav || air_ctrl || feather || no_move_spread || high_step;
    const uint64_t local = sa_local();
    const uint64_t cfg = PL(local) ? rr_u64(local + RR_OFF_CHAR_CONFIG) : 0;

    if (cfg && cfg != g_rk_mv.cfg && any) {
        float jm = 0.0f, cm = 1.0f;
        if (u_is(cfg, "BattleCharacterConfig") &&
            rr_read(cfg + RR_OFF_CFG_JUMP_Y, &jm, 4) &&
            rr_read(cfg + RR_OFF_CFG_CHEAT_SPRINT_MOD, &cm, 4)) {
            float aa = 0.0f, av = 0.0f, ms = 0.0f;
            g_rk_mv.cfg = cfg;
            g_rk_mv.orig_jump_y = jm;
            g_rk_mv.orig_cheat_mod = (isfinite(cm) && cm > 0.1f) ? cm : 1.5f;
            g_rk_mv.have_cfg = 1;
            if (rr_read(cfg + RR_OFF_CFG_AIR_ACCEL, &aa, 4) &&
                rr_read(cfg + RR_OFF_CFG_AIR_MAX_VEL, &av, 4) &&
                isfinite(aa) && isfinite(av)) {
                g_rk_mv.orig_air_accel = aa;
                g_rk_mv.orig_air_vel = av;
                g_rk_mv.have_air = 1;
            }
            if (rr_read(cfg + RR_OFF_CFG_MOVE_SPREAD, &ms, 4) && isfinite(ms)) {
                g_rk_mv.orig_move_spread = ms;
                g_rk_mv.have_move_spread = 1;
            }
            const uint64_t phys = rr_u64(cfg + RR_OFF_CFG_PHYSICS);
            float rg = 0.0f, fg = 0.0f, mf = 0.0f, sh = 0.0f;
            if (u_is(phys, "PhysicsCharacterConfig") &&
                rr_read(phys + RR_OFF_PHYS_RISE_GRAV, &rg, 4) &&
                rr_read(phys + RR_OFF_PHYS_FALL_GRAV, &fg, 4)) {
                uint8_t sf = 0;
                g_rk_mv.phys = phys;
                g_rk_mv.orig_rise_grav = rg;
                g_rk_mv.orig_fall_grav = fg;
                g_rk_mv.have_phys = 1;
                if (rr_read(phys + RR_OFF_PHYS_MAX_FALL, &mf, 4) && isfinite(mf) && mf > 0.5f) {
                    g_rk_mv.orig_max_fall = mf;
                    g_rk_mv.have_max_fall = 1;
                }
                if (rr_read(phys + RR_OFF_PHYS_STEP_HEIGHT, &sh, 4) && isfinite(sh) && sh > 0.01f) {
                    g_rk_mv.orig_step_height = sh;
                    g_rk_mv.have_step_height = 1;
                }
                if (rr_read(phys + RR_OFF_PHYS_STUCK_FALL_MAX, &sf, 1)) {
                    g_rk_mv.orig_stuck_fall = sf;
                    g_rk_mv.have_stuck_fall = 1;
                }
                if (rr_read(phys + 0x84u, g_rk_mv.orig_vel_chg, sizeof(g_rk_mv.orig_vel_chg))) {
                    g_rk_mv.have_vel_chg = 1;
                }
            }
            const unsigned speed_offs[4] = { 0x90u, 0x98u, 0xA0u, 0xA8u };
            for (int si = 0; si < 4; ++si) {
                const uint64_t cs = rr_u64(cfg + speed_offs[si]);
                if (u_is(cs, "CharacterSpeed") &&
                    rr_read(cs + 0x10u, g_rk_mv.orig_speeds[si], sizeof(g_rk_mv.orig_speeds[si]))) {
                    g_rk_mv.speed_objs[si] = cs;
                    g_rk_mv.have_speeds[si] = 1;
                }
            }
        }
    }

    if (any && local != g_rk_mv.local) {
        rk_resolve_local(local);
    }

    if (g_rk_mv.have_cfg && PL(g_rk_mv.cfg)) {
        if (speed_on || g_rk_mv.applied_speed) {
            const int safe_sp = speed_pct < 100 ? 100 : (speed_pct > 112 ? 112 : speed_pct);
            const float sscale = speed_on ? ((float)safe_sp / 100.0f) : 1.0f;
            for (int si = 0; si < 4; ++si) {
                if (!g_rk_mv.have_speeds[si] || !PL(g_rk_mv.speed_objs[si])) continue;
                float target_vals[10], cur_vals[10];
                for (int k = 0; k < 10; ++k) target_vals[k] = g_rk_mv.orig_speeds[si][k] * sscale;
                if (!rr_read(g_rk_mv.speed_objs[si] + 0x10u, cur_vals, sizeof(cur_vals)) ||
                    memcmp(cur_vals, target_vals, sizeof(cur_vals)) != 0) {
                    rr_write(g_rk_mv.speed_objs[si] + 0x10u, target_vals, sizeof(target_vals));
                }
            }
            g_rk_mv.applied_speed = speed_on;
            g_rk_mv.applied_speed_pct = safe_sp;
        }
        if (jump_on || g_rk_mv.applied_jump) {
            const int safe_jp = jump_pct < 100 ? 100 : (jump_pct > 110 ? 110 : jump_pct);
            const float target_jy = jump_on ? (g_rk_mv.orig_jump_y * ((float)safe_jp / 100.0f)) : g_rk_mv.orig_jump_y;
            float cur_jy = 0.0f;
            if (!rr_read(g_rk_mv.cfg + RR_OFF_CFG_JUMP_Y, &cur_jy, 4) || fabsf(cur_jy - target_jy) > 1e-3f)
                rr_write(g_rk_mv.cfg + RR_OFF_CFG_JUMP_Y, &target_jy, 4);
            g_rk_mv.applied_jump = jump_on;
            g_rk_mv.applied_jump_pct = safe_jp;
        }
        if (g_rk_mv.have_air && (air_ctrl || g_rk_mv.applied_air)) {
            const float ta = air_ctrl ? fminf(fmaxf(g_rk_mv.orig_air_accel * 1.25f, 14.0f), 17.0f) : g_rk_mv.orig_air_accel;
            const float tv = air_ctrl ? fminf(fmaxf(g_rk_mv.orig_air_vel * 1.12f, 7.5f), 8.5f) : g_rk_mv.orig_air_vel;
            float ca = 0.0f, cv = 0.0f;
            if (!rr_read(g_rk_mv.cfg + RR_OFF_CFG_AIR_ACCEL, &ca, 4) || fabsf(ca - ta) > 1e-2f)
                rr_write(g_rk_mv.cfg + RR_OFF_CFG_AIR_ACCEL, &ta, 4);
            if (!rr_read(g_rk_mv.cfg + RR_OFF_CFG_AIR_MAX_VEL, &cv, 4) || fabsf(cv - tv) > 1e-2f)
                rr_write(g_rk_mv.cfg + RR_OFF_CFG_AIR_MAX_VEL, &tv, 4);
            g_rk_mv.applied_air = air_ctrl;
        }
        if (g_rk_mv.have_move_spread && (no_move_spread || g_rk_mv.applied_move_spread)) {
            const float tms = no_move_spread ? fmaxf(g_rk_mv.orig_move_spread * 1.35f, 3.0f) : g_rk_mv.orig_move_spread;
            float cms = 0.0f;
            if (!rr_read(g_rk_mv.cfg + RR_OFF_CFG_MOVE_SPREAD, &cms, 4) || fabsf(cms - tms) > 0.05f)
                rr_write(g_rk_mv.cfg + RR_OFF_CFG_MOVE_SPREAD, &tms, 4);
            g_rk_mv.applied_move_spread = no_move_spread;
        }
    }

    if (g_rk_mv.have_phys && g_rk_mv.have_vel_chg && PL(g_rk_mv.phys) && (no_inertia || g_rk_mv.applied_inertia)) {
        const float vscale = no_inertia ? 1.75f : 1.0f;
        float tvc[4], cvc[4];
        for (int k = 0; k < 4; ++k) tvc[k] = g_rk_mv.orig_vel_chg[k] * vscale;
        if (!rr_read(g_rk_mv.phys + 0x84u, cvc, sizeof(cvc)) || memcmp(cvc, tvc, sizeof(cvc)) != 0)
            rr_write(g_rk_mv.phys + 0x84u, tvc, sizeof(tvc));
        g_rk_mv.applied_inertia = no_inertia;
    }

    if (g_rk_mv.have_phys && PL(g_rk_mv.phys) && (low_grav || g_rk_mv.applied_grav)) {
        const float gs = low_grav ? 0.92f : 1.0f;
        const float tr = g_rk_mv.orig_rise_grav * gs;
        const float tf = g_rk_mv.orig_fall_grav * gs;
        float cr = 0.0f, cf = 0.0f;
        if (!rr_read(g_rk_mv.phys + RR_OFF_PHYS_RISE_GRAV, &cr, 4) || fabsf(cr - tr) > 1e-3f)
            rr_write(g_rk_mv.phys + RR_OFF_PHYS_RISE_GRAV, &tr, 4);
        if (!rr_read(g_rk_mv.phys + RR_OFF_PHYS_FALL_GRAV, &cf, 4) || fabsf(cf - tf) > 1e-3f)
            rr_write(g_rk_mv.phys + RR_OFF_PHYS_FALL_GRAV, &tf, 4);
        g_rk_mv.applied_grav = low_grav;
    }
    if (g_rk_mv.have_phys && g_rk_mv.have_max_fall && PL(g_rk_mv.phys) && (feather || g_rk_mv.applied_feather)) {
        const float tmf = feather ? fminf(g_rk_mv.orig_max_fall, 7.5f) : g_rk_mv.orig_max_fall;
        float cmf = 0.0f;
        if (!rr_read(g_rk_mv.phys + RR_OFF_PHYS_MAX_FALL, &cmf, 4) || fabsf(cmf - tmf) > 1e-2f)
            rr_write(g_rk_mv.phys + RR_OFF_PHYS_MAX_FALL, &tmf, 4);
        g_rk_mv.applied_feather = feather;
    }
    if (g_rk_mv.have_phys && g_rk_mv.have_step_height && PL(g_rk_mv.phys) && (high_step || g_rk_mv.applied_step)) {
        const float req_sh = (float)(step_height < 5 ? 5 : (step_height > 8 ? 8 : step_height)) * 0.1f;
        const float tsh = high_step ? fmaxf(g_rk_mv.orig_step_height, req_sh) : g_rk_mv.orig_step_height;
        float csh = 0.0f;
        if (!rr_read(g_rk_mv.phys + RR_OFF_PHYS_STEP_HEIGHT, &csh, 4) || fabsf(csh - tsh) > 1e-2f)
            rr_write(g_rk_mv.phys + RR_OFF_PHYS_STEP_HEIGHT, &tsh, 4);
        g_rk_mv.applied_step = high_step;
    }

    if (g_rk_mv.have_stam && PL(g_rk_mv.stam_cfg) && (inf_stam || g_rk_mv.applied_stam)) {
        const int32_t tw = inf_stam ? ((g_rk_mv.orig_stam_waste * 3) / 4) : g_rk_mv.orig_stam_waste;
        const int32_t tr = inf_stam ? ((g_rk_mv.orig_stam_rec * 4) / 3) : g_rk_mv.orig_stam_rec;
        const int64_t td = inf_stam ? ((g_rk_mv.orig_stam_delay * 3) / 4) : g_rk_mv.orig_stam_delay;
        int32_t cw = -1, cr = -1; int64_t cd = -1;
        if (!rr_read(g_rk_mv.stam_cfg + RR_OFF_STAM_CFG_WASTE, &cw, 4) || cw != tw)
            rr_write(g_rk_mv.stam_cfg + RR_OFF_STAM_CFG_WASTE, &tw, 4);
        if (!rr_read(g_rk_mv.stam_cfg + RR_OFF_STAM_CFG_REC_SPEED, &cr, 4) || cr != tr)
            rr_write(g_rk_mv.stam_cfg + RR_OFF_STAM_CFG_REC_SPEED, &tr, 4);
        if (!rr_read(g_rk_mv.stam_cfg + RR_OFF_STAM_CFG_REC_DELAY, &cd, 8) || cd != td)
            rr_write(g_rk_mv.stam_cfg + RR_OFF_STAM_CFG_REC_DELAY, &td, 8);
        g_rk_mv.applied_stam = inf_stam;
    }
}

/* High-frequency reconciliation guard: runs every ~2 ms while any risky mod
 * is active so server snapshots do not reset flags or lock weapon/ADS timers. */
static int rk_current_mag_ammo(uint64_t local) {
    if (!PL(g_rk_mv.selected_qslot_prim) || !PL(g_rk_mv.equip_ammo_dict)) return -1;
    const uint64_t wdesc = rk_local_wdesc(local);
    if (!wdesc) return -1;
    int32_t max_mag = 0;
    if (!rr_read(wdesc + RR_OFF_WDESC_MAGAZINE, &max_mag, 4) || max_mag <= 0) return -1;

    const uint64_t qslot = rr_u64(g_rk_mv.selected_qslot_prim + RR_OFF_PRIM_VALUE);
    if (!PL(qslot)) return -1;
    uint8_t is_weapon = 0;
    if (!rr_read(qslot + RR_OFF_QSLOT_IS_WEAPON, &is_weapon, 1) || !is_weapon) return -1;

    const uint64_t wslot = rr_u64(qslot + RR_OFF_QSLOT_WEAPON_SLOT);
    const uint64_t aslot = PL(wslot) ? rr_u64(wslot + RR_OFF_ESLOT_AMMO_SLOT) : 0;
    if (!PL(aslot)) return -1;

    uint64_t entries = 0;
    int n = 0, stride = 0;
    if (!u_dict(g_rk_mv.equip_ammo_dict, &n, &entries, &stride) || stride != 0x18 || n <= 0 || n > 64)
        return -1;

    for (int i = 0; i < n; ++i) {
        uint8_t row[0x18];
        if (!rr_read(entries + (uint64_t)i * 0x18u, row, sizeof(row))) break;
        int32_t hc = 0;
        uint64_t key = 0, val = 0;
        memcpy(&hc, row + 0x00, 4);
        memcpy(&key, row + 0x08, 8);
        memcpy(&val, row + 0x10, 8);
        if (hc >= 0 && key == aslot && PL(val)) {
            const uint64_t adata = rr_u64(val + RR_OFF_AMMO_DATA);
            int32_t amount = -1;
            if (PL(adata) && rr_read(adata + RR_OFF_PRIM_VALUE, &amount, 4))
                return amount;
            break;
        }
    }
    return -1;
}

static void rk_pin_live(int arel, int nfl) {
    const uint64_t world = g_world;
    if (!PL(world)) return;
    if (world != g_rk_mv.world) {
        memset(&g_rk_mv, 0, sizeof(g_rk_mv));
        g_rk_mv.world = world;
    }

    const uint64_t local = sa_local();
    if (local != g_rk_mv.local ||
        (arel && (!g_rk_mv.reload_state_prim || !g_rk_mv.reload_end_prim ||
                  !g_rk_mv.selected_qslot_prim || !g_rk_mv.equip_ammo_dict)) ||
        (nfl && (!g_rk_mv.blind_eff_prim || !g_rk_mv.blind_ts_prim))) {
        rk_resolve_local(local);
    }

    if (nfl) {
        if (PL(g_rk_mv.blind_eff_prim)) {
            uint64_t cur = 0;
            if (rr_read(g_rk_mv.blind_eff_prim + RR_OFF_PRIM_VALUE, &cur, 8) && cur != 0) {
                const uint64_t zero = 0;
                rr_write(g_rk_mv.blind_eff_prim + RR_OFF_PRIM_VALUE, &zero, 8);
            }
        }
        if (PL(g_rk_mv.blind_ts_prim)) {
            int64_t cur_ts = 0;
            if (rr_read(g_rk_mv.blind_ts_prim + RR_OFF_PRIM_VALUE, &cur_ts, 8) && cur_ts != 0) {
                const int64_t zero = 0;
                rr_write(g_rk_mv.blind_ts_prim + RR_OFF_PRIM_VALUE, &zero, 8);
            }
        }
    }

    if (arel && PL(local) && (PL(g_rk_mv.reload_state_prim) || PL(g_rk_mv.reload_end_prim))) {
        int64_t player_now = 0, sim_now = 0;
        if (rk_battle_now(world, &player_now, &sim_now) && player_now > 0) {
            uint64_t rstate = 0;
            int64_t rend = 0;
            if (PL(g_rk_mv.reload_state_prim))
                rr_read(g_rk_mv.reload_state_prim + RR_OFF_PRIM_VALUE, &rstate, 8);
            if (PL(g_rk_mv.reload_end_prim))
                rr_read(g_rk_mv.reload_end_prim + RR_OFF_PRIM_VALUE, &rend, 8);

            if (rstate == 0 && rend <= player_now) {
                uint8_t is_dead = 0;
                uint64_t dead_model = rr_u64(local + RR_OFF_CHAR_ISDEAD);
                uint64_t dead_data = PL(dead_model) ? rr_u64(dead_model + 0x10u) : 0;
                if (!PL(dead_data) || !rr_read(dead_data + RR_OFF_PRIM_VALUE, &is_dead, 1) || !is_dead) {
                    const int mag = rk_current_mag_ammo(local);
                    if (mag == 0) {
                        const DWORD tnow = GetTickCount();
                        if (tnow - g_rk_mv.last_auto_reload_at >= 350u) {
                            const uint64_t bim = sa_battle_input_model();
                            const uint8_t zero = 0, one = 1;
                            if (PL(bim)) {
                                rr_write(bim + RR_OFF_BIM_STOP_RELOAD, &zero, 1);
                                rr_write(bim + RR_OFF_BIM_IS_RELOAD, &one, 1);
                            }
                            if (PL(g_rk_mv.reload_intent_prim)) {
                                rk_pin_bool(g_rk_mv.reload_intent_prim, 1);
                            }
                            g_rk_mv.last_auto_reload_at = tnow;
                        }
                    }
                }
            }
        }
    }
}

#ifdef RR_INTERNAL
static RR_TIMER g_wm_timer;
static volatile LONG g_wm_busy;
static DWORD g_wm_last_verify;

static void WINAPI weapon_mod_timer_cb(LPVOID p) {
    (void)p;
    if (InterlockedCompareExchange(&g_wm_busy, 1, 0) != 0) return;
    DWORD delay = 150;
    const int nr = InterlockedCompareExchange(&g_wm_no_recoil, 0, 0);
    const int pct = InterlockedCompareExchange(&g_wm_recoil_pct, 0, 0);
    const int ns = InterlockedCompareExchange(&g_wm_no_spread, 0, 0);
    const int ncs = InterlockedCompareExchange(&g_wm_no_cam_shake, 0, 0);
    const int spd = InterlockedCompareExchange(&g_rk_speed_on, 0, 0);
    const int spct = InterlockedCompareExchange(&g_rk_speed_pct, 0, 0);
    const int nin = InterlockedCompareExchange(&g_rk_no_inertia, 0, 0);
    const int ist = InterlockedCompareExchange(&g_rk_inf_stamina, 0, 0);
    const int hjp = InterlockedCompareExchange(&g_rk_high_jump_on, 0, 0);
    const int jpct = InterlockedCompareExchange(&g_rk_high_jump_pct, 0, 0);
    const int lgr = InterlockedCompareExchange(&g_rk_low_grav, 0, 0);
    const int rf = InterlockedCompareExchange(&g_rk_rapid_fire_on, 0, 0);
    const int rfpct = InterlockedCompareExchange(&g_rk_rapid_fire_pct, 0, 0);
    const int fa = InterlockedCompareExchange(&g_rk_full_auto, 0, 0);
    const int iads = InterlockedCompareExchange(&g_rk_instant_ads, 0, 0);
    const int irel = InterlockedCompareExchange(&g_rk_instant_reload, 0, 0);
    const int arel = InterlockedCompareExchange(&g_rk_auto_reload, 0, 0);
    const int lrng = InterlockedCompareExchange(&g_rk_long_range, 0, 0);
    const int rpct = InterlockedCompareExchange(&g_rk_range_pct, 0, 0);
    const int airc = InterlockedCompareExchange(&g_rk_air_control, 0, 0);
    const int ffall = InterlockedCompareExchange(&g_rk_feather_fall, 0, 0);
    const int nfl = InterlockedCompareExchange(&g_rk_no_flash, 0, 0);
    const int nms = InterlockedCompareExchange(&g_rk_no_move_spread, 0, 0);
    const int hst = InterlockedCompareExchange(&g_rk_high_step, 0, 0);
    const int shv = InterlockedCompareExchange(&g_rk_step_height, 0, 0);

    if (!nr && !ns && !ncs && !spd && !nin && !ist && !hjp && !lgr && !rf && !fa && !iads && !irel && !arel && !lrng && !airc && !ffall && !nfl && !nms && !hst) {
        __try {
            if (fabsf(g_wm_applied_recoil - 1.0f) >= 0.005f || g_wm_applied_spread_view || g_wm_applied_cam_shake)
                wm_apply_descs(1.0f, 0, 0, 0);
            if (g_ws_applied_spread)
                ws_apply_descs(0, 0);
            if (g_wmod_applied_rf || g_wmod_applied_fa || g_wmod_applied_ads || g_wmod_applied_rel || g_wmod_applied_rng)
                wmod_apply(0, 100, 0, 0, 0, 0, 100, 0);
            if (g_rk_mv.applied_speed || g_rk_mv.applied_inertia || g_rk_mv.applied_jump ||
                g_rk_mv.applied_grav || g_rk_mv.applied_stam || g_rk_mv.applied_air || g_rk_mv.applied_feather ||
                g_rk_mv.applied_move_spread || g_rk_mv.applied_step)
                rk_mv_apply(0, 100, 0, 0, 0, 100, 0, 0, 0, 0, 0, 15);
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
    } else {
        const DWORD now = GetTickCount();
        const int verify = (now - g_wm_last_verify >= 500u);
        if (verify) g_wm_last_verify = now;
        __try {
            if (nr || ns || ncs) wm_tick(nr, pct, ns, ncs, verify);
            else {
                if (fabsf(g_wm_applied_recoil - 1.0f) >= 0.005f || g_wm_applied_spread_view || g_wm_applied_cam_shake)
                    wm_apply_descs(1.0f, 0, 0, 0);
                if (g_ws_applied_spread)
                    ws_apply_descs(0, 0);
            }
            wmod_apply(rf, rfpct, fa, iads, irel, lrng, rpct, verify);
            const int mv_any = spd || nin || ist || hjp || lgr || airc || ffall || nms || hst;
            if (verify || (mv_any && sa_local() != g_rk_mv.local) ||
                spd != g_rk_mv.applied_speed || spct != g_rk_mv.applied_speed_pct ||
                nin != g_rk_mv.applied_inertia || hjp != g_rk_mv.applied_jump ||
                jpct != g_rk_mv.applied_jump_pct || lgr != g_rk_mv.applied_grav ||
                ist != g_rk_mv.applied_stam || airc != g_rk_mv.applied_air ||
                ffall != g_rk_mv.applied_feather || nms != g_rk_mv.applied_move_spread ||
                hst != g_rk_mv.applied_step) {
                rk_mv_apply(spd, spct, nin, ist, hjp, jpct, lgr, airc, ffall, nms, hst, shv);
            }
            if (arel || nfl) {
                rk_pin_live(arel, nfl);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
        delay = (arel || nfl) ? 16 : 30;
    }

    InterlockedExchange(&g_wm_busy, 0);
    if (g_wm_timer) rr_timer_set(g_wm_timer, delay, 0);
}

static void wm_ensure_worker(void) {
    if (InterlockedCompareExchange(&g_wm_thread, 1, 0) == 0) {
        g_wm_timer = rr_timer_start(weapon_mod_timer_cb, NULL, 4, 0);
        if (!g_wm_timer) InterlockedExchange(&g_wm_thread, 0);
    }
}
#else
static DWORD WINAPI weapon_mod_worker(LPVOID p) {
    (void)p;
    DWORD last_verify = 0;
    for (;;) {
        const int nr = InterlockedCompareExchange(&g_wm_no_recoil, 0, 0);
        const int pct = InterlockedCompareExchange(&g_wm_recoil_pct, 0, 0);
        const int ns = InterlockedCompareExchange(&g_wm_no_spread, 0, 0);
        const int ncs = InterlockedCompareExchange(&g_wm_no_cam_shake, 0, 0);
        const int spd = InterlockedCompareExchange(&g_rk_speed_on, 0, 0);
        const int spct = InterlockedCompareExchange(&g_rk_speed_pct, 0, 0);
        const int nin = InterlockedCompareExchange(&g_rk_no_inertia, 0, 0);
        const int ist = InterlockedCompareExchange(&g_rk_inf_stamina, 0, 0);
        const int hjp = InterlockedCompareExchange(&g_rk_high_jump_on, 0, 0);
        const int jpct = InterlockedCompareExchange(&g_rk_high_jump_pct, 0, 0);
        const int lgr = InterlockedCompareExchange(&g_rk_low_grav, 0, 0);
        const int rf = InterlockedCompareExchange(&g_rk_rapid_fire_on, 0, 0);
        const int rfpct = InterlockedCompareExchange(&g_rk_rapid_fire_pct, 0, 0);
        const int fa = InterlockedCompareExchange(&g_rk_full_auto, 0, 0);
        const int iads = InterlockedCompareExchange(&g_rk_instant_ads, 0, 0);
        const int irel = InterlockedCompareExchange(&g_rk_instant_reload, 0, 0);
        const int arel = InterlockedCompareExchange(&g_rk_auto_reload, 0, 0);
        const int lrng = InterlockedCompareExchange(&g_rk_long_range, 0, 0);
        const int rpct = InterlockedCompareExchange(&g_rk_range_pct, 0, 0);
        const int airc = InterlockedCompareExchange(&g_rk_air_control, 0, 0);
        const int ffall = InterlockedCompareExchange(&g_rk_feather_fall, 0, 0);
        const int nfl = InterlockedCompareExchange(&g_rk_no_flash, 0, 0);
        const int nms = InterlockedCompareExchange(&g_rk_no_move_spread, 0, 0);
        const int hst = InterlockedCompareExchange(&g_rk_high_step, 0, 0);
        const int shv = InterlockedCompareExchange(&g_rk_step_height, 0, 0);

        if (!nr && !ns && !ncs && !spd && !nin && !ist && !hjp && !lgr && !rf && !fa && !iads && !irel && !arel && !lrng && !airc && !ffall && !nfl && !nms && !hst) {
            if (fabsf(g_wm_applied_recoil - 1.0f) >= 0.005f || g_wm_applied_spread_view || g_wm_applied_cam_shake)
                wm_apply_descs(1.0f, 0, 0, 0);
            if (g_ws_applied_spread)
                ws_apply_descs(0, 0);
            if (g_wmod_applied_rf || g_wmod_applied_fa || g_wmod_applied_ads || g_wmod_applied_rel || g_wmod_applied_rng)
                wmod_apply(0, 100, 0, 0, 0, 0, 100, 0);
            if (g_rk_mv.applied_speed || g_rk_mv.applied_inertia || g_rk_mv.applied_jump ||
                g_rk_mv.applied_grav || g_rk_mv.applied_stam || g_rk_mv.applied_air || g_rk_mv.applied_feather ||
                g_rk_mv.applied_move_spread || g_rk_mv.applied_step)
                rk_mv_apply(0, 100, 0, 0, 0, 100, 0, 0, 0, 0, 0, 15);
            Sleep(150);
            continue;
        }
        const DWORD now = GetTickCount();
        const int verify = (now - last_verify >= 500u);
        if (verify) last_verify = now;

        if (nr || ns || ncs) wm_tick(nr, pct, ns, ncs, verify);
        else {
            if (fabsf(g_wm_applied_recoil - 1.0f) >= 0.005f || g_wm_applied_spread_view || g_wm_applied_cam_shake)
                wm_apply_descs(1.0f, 0, 0, 0);
            if (g_ws_applied_spread)
                ws_apply_descs(0, 0);
        }
        wmod_apply(rf, rfpct, fa, iads, irel, lrng, rpct, verify);
        const int mv_any = spd || nin || ist || hjp || lgr || airc || ffall || nms || hst;
        if (verify || (mv_any && sa_local() != g_rk_mv.local) ||
            spd != g_rk_mv.applied_speed || spct != g_rk_mv.applied_speed_pct ||
            nin != g_rk_mv.applied_inertia || hjp != g_rk_mv.applied_jump ||
            jpct != g_rk_mv.applied_jump_pct || lgr != g_rk_mv.applied_grav ||
            ist != g_rk_mv.applied_stam || airc != g_rk_mv.applied_air ||
            ffall != g_rk_mv.applied_feather || nms != g_rk_mv.applied_move_spread ||
            hst != g_rk_mv.applied_step) {
            rk_mv_apply(spd, spct, nin, ist, hjp, jpct, lgr, airc, ffall, nms, hst, shv);
        }
        if (arel || nfl) {
            rk_pin_live(arel, nfl);
        }
        Sleep((nr || ns || ncs || arel || nfl) ? 16 : 30);
    }
    return 0;
}

static void wm_ensure_worker(void) {
    if (InterlockedCompareExchange(&g_wm_thread, 1, 0) == 0) {
        HANDLE th = rr_thread_start(weapon_mod_worker, NULL);
        if (th) CloseHandle(th);
        else InterlockedExchange(&g_wm_thread, 0);
    }
}
#endif

void game_weapon_mods(int no_recoil, int recoil_pct, int no_spread, int no_cam_shake) {
    InterlockedExchange(&g_wm_no_recoil, no_recoil != 0);
    InterlockedExchange(&g_wm_recoil_pct, recoil_pct < 0 ? 0 : (recoil_pct > 85 ? 85 : recoil_pct));
    InterlockedExchange(&g_wm_no_spread, no_spread != 0);
    InterlockedExchange(&g_wm_no_cam_shake, no_cam_shake != 0);
    if (no_recoil || no_spread || no_cam_shake) wm_ensure_worker();
}

int game_local_grounded(void) {
    const uint64_t local = sa_local();
    const uint64_t priv = PL(local) ? rr_u64(local + RR_OFF_CHAR_PRIVATE) : 0;
    if (!u_is(priv, "BattleCharacterPrivateModel")) return 0;
    const uint64_t cc = rr_u64(priv + RR_OFF_PRIV_CC);
    const uint64_t gr = u_is(cc, "CharacterControllerModel") ? rr_u64(cc + RR_OFF_CC_GROUND) : 0;
    uint8_t found = 0;
    return u_is(gr, "CharacterControllerGroundModel") && rr_read(gr + RR_OFF_GROUND_FOUND, &found, 1) && found != 0;
}

void game_risky_mods(const RR_RISKY_CFG* cfg) {
    if (!cfg) return;
    InterlockedExchange(&g_rk_speed_on, cfg->speed_on != 0);
    InterlockedExchange(&g_rk_speed_pct, cfg->speed_pct < 100 ? 100 : (cfg->speed_pct > 112 ? 112 : cfg->speed_pct));
    InterlockedExchange(&g_rk_no_inertia, cfg->no_inertia != 0);
    InterlockedExchange(&g_rk_inf_stamina, cfg->inf_stamina != 0);
    InterlockedExchange(&g_rk_high_jump_on, cfg->high_jump_on != 0);
    InterlockedExchange(&g_rk_high_jump_pct, cfg->high_jump_pct < 100 ? 100 : (cfg->high_jump_pct > 110 ? 110 : cfg->high_jump_pct));
    InterlockedExchange(&g_rk_low_grav, cfg->low_grav != 0);
    InterlockedExchange(&g_rk_rapid_fire_on, cfg->rapid_fire_on != 0);
    InterlockedExchange(&g_rk_rapid_fire_pct, cfg->rapid_fire_pct < 100 ? 100 : (cfg->rapid_fire_pct > 108 ? 108 : cfg->rapid_fire_pct));
    InterlockedExchange(&g_rk_full_auto, cfg->full_auto != 0);
    InterlockedExchange(&g_rk_instant_ads, cfg->instant_ads != 0);
    InterlockedExchange(&g_rk_instant_reload, cfg->instant_reload != 0);
    InterlockedExchange(&g_rk_auto_reload, cfg->auto_reload != 0);
    InterlockedExchange(&g_rk_long_range, cfg->long_range != 0);
    InterlockedExchange(&g_rk_range_pct, cfg->range_pct < 100 ? 100 : (cfg->range_pct > 108 ? 108 : cfg->range_pct));
    InterlockedExchange(&g_rk_air_control, cfg->air_control != 0);
    InterlockedExchange(&g_rk_feather_fall, cfg->feather_fall != 0);
    InterlockedExchange(&g_rk_no_flash, cfg->no_flash != 0);
    InterlockedExchange(&g_rk_no_move_spread, cfg->no_move_spread != 0);
    InterlockedExchange(&g_rk_high_step, cfg->high_step != 0);
    InterlockedExchange(&g_rk_step_height, cfg->step_height < 5 ? 5 : (cfg->step_height > 8 ? 8 : cfg->step_height));
    InterlockedExchange(&g_spinbot_on, 0);
    if (rk_any_active()) wm_ensure_worker();
}


/* Init. */
/* Diagnostic-only bootstrap: identify the character class from the live
 * UnityEntry roster instead of doing a full class discovery scan. */
int game_pose_diag_init(uint64_t world_hint) {
    ENTRY_ROOTS roots;
    if (!entry_roots(&roots)) {
        memset(&roots,0,sizeof(roots));
        if (!u_is(world_hint,"WorldEntitiesModel")) return 0;
        roots.world=world_hint;
    }
    uint64_t entries=0; int n=0, stride=0;
    uint64_t dict=rr_u64(roots.world + RR_OFF_WEM_BATTLE_CHARS);
    if (!u_dict(dict,&n,&entries,&stride) || stride!=0x18 || n<1 || n>4096) return 0;
    for (int i=0;i<n;++i) {
        uint64_t obj=rr_u64(entries+(uint64_t)i*stride+0x10);
        if (u_is(obj,"BattleCharacterModel")) { g_k_char=u_klass(obj); break; }
    }
    if (!g_k_char) return 0;
    g_world=roots.world; g_k_world=u_klass(roots.world); g_battle=roots.battle;g_battle_model=roots.battle_model;
    g_views_updater=roots.views;
    if (roots.aim_updater) g_aim_updater=roots.aim_updater;
    g_cam_obj=roots.camera; g_k_cam=roots.camera?u_klass(roots.camera):0;
    if (!g_cs_ready) { InitializeCriticalSection(&g_cache_cs); g_cs_ready=1; }
    xf_pool_init();
    find_heap_regions();
    instance_scan(g_inst_lo,g_inst_hi);
    if (InterlockedCompareExchange(&g_worker_started,1,0)==0) {
#ifdef RR_INTERNAL
        g_scan_timer = rr_timer_start(scan_timer_cb, NULL, 10, 0);
        if (!g_scan_timer) InterlockedExchange(&g_worker_started, 0);
#else
        HANDLE worker=rr_thread_start(scan_worker,NULL);
        if (worker) CloseHandle(worker); else InterlockedExchange(&g_worker_started,0);
#endif
    }
    return 1;
}
int game_init(void) {
    uint32_t size = 0;
    game_phase_set(GAME_PHASE_INIT_MODULE);
    if (!rr_module("GameAssembly.dll", &g_module, &size)) {
        set_status("GameAssembly.dll not found");
        game_phase_set(GAME_PHASE_IDLE);
        return 0;
    }
    game_phase_set(GAME_PHASE_INIT_RUNTIME);
    runtime_load();
    chain_load("robrun_chain.txt");

    if (!g_cs_ready) { InitializeCriticalSection(&g_cache_cs); g_cs_ready = 1; }
    xf_pool_init();

    /* Dynamic discovery: try static-field TypeInfo pointers and GOM entry walk
     * first (instant, no heap sweep); only fall back to region scans after
     * repeated misses or once inside a live battle scene. */
    game_phase_set(GAME_PHASE_INIT_CLASSES);
#ifdef RR_INTERNAL
    {
        static volatile LONG live_off_once;
        if (InterlockedExchange(&live_off_once, 1) == 0) {
            HMODULE ga = g_module ? (HMODULE)(uintptr_t)g_module : GetModuleHandleA("GameAssembly.dll");
            typedef void* (*GET_FIELD_FN)(void*, const char*);
            typedef size_t (*FIELD_OFF_FN)(void*);
            GET_FIELD_FN gf = ga ? (GET_FIELD_FN)(void*)GetProcAddress(ga, "il2cpp_class_get_field_from_name") : NULL;
            FIELD_OFF_FN go = ga ? (FIELD_OFF_FN)(void*)GetProcAddress(ga, "il2cpp_field_get_offset") : NULL;
            const RR_DOMAIN_GET dget = ga ? (RR_DOMAIN_GET)(void*)GetProcAddress(ga, "il2cpp_domain_get") : NULL;
            void* dom = dget ? dget() : NULL;
            void* att = (ga && dom) ? rr_il2cpp_enter(ga, dom) : NULL;
            uint32_t ogm = 0, obm = 0, obe = 0, obw = 0, obmod = 0, owbc = 0, opbm = 0, otr = 0, oid = 0;
            uint32_t osp = 0, oul = 0, osm = 0, ocu = 0;
            if (gf && go) {
                uint64_t kg = rr_dyn_find_class(NULL, "Game", "Game");
                uint64_t kgm = rr_dyn_find_class(NULL, "Game", "GameModel");
                uint64_t ksp = rr_dyn_find_class(NULL, "Game", "StartGameProcessor");
                uint64_t ksm = rr_dyn_find_class(NULL, "Game", "ScreenManager");
                uint64_t kbm = rr_dyn_find_class(NULL, "Game.Battle", "BattleModel");
                uint64_t kbe = rr_dyn_find_class(NULL, "Game.Battle", "BattleEntitiesModel");
                uint64_t kwm = resolve_class_sf(RR_SF_WORLDENTITIESMODEL, "WorldEntitiesModel");
                if (!kwm) kwm = resolve_class_api("WorldEntitiesModel");
                uint64_t kch = resolve_class_sf(RR_SF_BATTLECHARACTERMODEL, "BattleCharacterModel");
                if (!kch) kch = resolve_class_api("BattleCharacterModel");
                __try {
                    void* f;
                    if (kg && (f = gf((void*)(uintptr_t)kg, "<GameModel>k__BackingField"))) ogm = (uint32_t)go(f);
                    if (kg && (f = gf((void*)(uintptr_t)kg, "_startGameProcessor"))) osp = (uint32_t)go(f);
                    if (kg && (f = gf((void*)(uintptr_t)kg, "_updaters"))) oul = (uint32_t)go(f);
                    if (ksp && (f = gf((void*)(uintptr_t)ksp, "_screenManager"))) osm = (uint32_t)go(f);
                    if (ksm && (f = gf((void*)(uintptr_t)ksm, "_currentUpdater"))) ocu = (uint32_t)go(f);
                    if (kgm && (f = gf((void*)(uintptr_t)kgm, "_battleModel"))) obm = (uint32_t)go(f);
                    if (kbm && (f = gf((void*)(uintptr_t)kbm, "<BattleEntitiesModel>k__BackingField"))) obe = (uint32_t)go(f);
                    if (kbe && (f = gf((void*)(uintptr_t)kbe, "_worldEntitiesModel"))) obw = (uint32_t)go(f);
                    if (kbe && (f = gf((void*)(uintptr_t)kbe, "_models"))) obmod = (uint32_t)go(f);
                    if (kwm && (f = gf((void*)(uintptr_t)kwm, "_battleCharacters"))) owbc = (uint32_t)go(f);
                    if (kch && (f = gf((void*)(uintptr_t)kch, "<PlayerBattleModel>k__BackingField"))) opbm = (uint32_t)go(f);
                    if (!opbm && kch && (f = gf((void*)(uintptr_t)kch, "PlayerBattleModel"))) opbm = (uint32_t)go(f);
                    if (kch && (f = gf((void*)(uintptr_t)kch, "<Transform>k__BackingField"))) otr = (uint32_t)go(f);
                    if (!otr && kch && (f = gf((void*)(uintptr_t)kch, "Transform"))) otr = (uint32_t)go(f);
                    if (kch && (f = gf((void*)(uintptr_t)kch, "<Id>k__BackingField"))) oid = (uint32_t)go(f);
                    if (!oid && kch && (f = gf((void*)(uintptr_t)kch, "Id"))) oid = (uint32_t)go(f);
                } __except (EXCEPTION_EXECUTE_HANDLER) {}
            }
            if (att) rr_il2cpp_leave(ga, att);
            if (ogm) g_off_game_model = ogm;
            if (osp) g_off_game_start_proc = osp;
            if (oul) g_off_game_updaters = oul;
            if (osm) g_off_start_screen_mgr = osm;
            if (ocu) g_off_screen_cur_upd = ocu;
            if (obm) g_off_game_battle = obm;
            if (obe) g_off_battle_entities = obe;
            if (obw) g_off_battle_world = obw;
            if (obmod) g_off_battle_models = obmod;
            if (owbc) g_off_wem_battle_chars = owbc;
            if (opbm) g_off_char_pbm = opbm;
            if (otr) g_off_char_tr = otr;
            if (oid) g_off_char_id = oid;
            char obuf[224];
            snprintf(obuf, sizeof(obuf), "live_off: gm=0x%x bm=0x%x be=0x%x bw=0x%x mod=0x%x bc=0x%x sp=0x%x ul=0x%x sm=0x%x cu=0x%x pbm=0x%x",
                     ogm, obm, obe, obw, obmod, owbc, osp, oul, osm, ocu, opbm);
            rr_int_trace(obuf);
        }
    }
#endif
    const LONG tries = InterlockedIncrement(&g_init_tries);
    if (!g_k_char || !class_named(g_k_char, "BattleCharacterModel"))
        g_k_char = resolve_class_sf(RR_SF_BATTLECHARACTERMODEL, "BattleCharacterModel");
    if (!g_k_cam || !class_named(g_k_cam, "BattleCameraModel"))
        g_k_cam = resolve_class_sf(RR_SF_BATTLECAMERAMODEL, "BattleCameraModel");
    if (!g_k_world || !class_named(g_k_world, "WorldEntitiesModel"))
        g_k_world = resolve_class_sf(RR_SF_WORLDENTITIESMODEL, "WorldEntitiesModel");

    game_phase_set(GAME_PHASE_INIT_ENTRY);
    ENTRY_ROOTS roots;
    if (entry_roots(&roots)) {
        g_world = roots.world;
        g_k_world = u_klass(roots.world);
        g_battle = roots.battle;
        g_battle_model = roots.battle_model;
        g_views_updater = roots.views;
        if (roots.aim_updater) g_aim_updater = roots.aim_updater;
        if (roots.camera) g_cam_obj = roots.camera;
    }

    if (!g_k_char && (PL(g_world) || PL(g_battle))) {
        find_heap_regions();
        g_k_char = resolve_class("BattleCharacterModel");
    } else if (!g_nregions && (PL(g_world) || PL(g_battle))) {
        find_heap_regions();
    }

    if (!g_k_char) {
        /* Keep the retry worker alive even without the class: it resolves it
         * again on its own, so recovery never waits for a menu re-init. */
        set_status("BattleCharacterModel waiting [%s]", g_dbg);
        if (InterlockedCompareExchange(&g_worker_started, 1, 0) == 0) {
#ifdef RR_INTERNAL
            g_scan_timer = rr_timer_start(scan_timer_cb, NULL, 10, 0);
            if (!g_scan_timer) InterlockedExchange(&g_worker_started, 0);
#else
            if (!g_views_ready_event) g_views_ready_event = CreateEventW(NULL, FALSE, FALSE, NULL);
            HANDLE worker = rr_thread_start(scan_worker, NULL);
            if (worker) CloseHandle(worker);
            else InterlockedExchange(&g_worker_started, 0);
#endif
        }
        game_phase_set(GAME_PHASE_IDLE);
        return 0;
    }
    if (!g_k_cam) g_k_cam = resolve_camera_class("BattleCameraModel");
    if (!g_k_world) g_k_world = resolve_world_class();

    /* A heap-wide sweep stalls the title for tens of seconds, which reads as a
     * freeze right after injection. With a live world the roster is cheap, so
     * only fall back to sweeping after the scene walk has failed repeatedly. */
    int n = 0;
    if (PL(g_world) || PL(g_battle)) {
        if (g_k_world && !PL(g_world) && g_saved_pid == g_rr_pid &&
            PL(g_saved_world) && rr_u64(g_saved_world) == g_k_world)
            g_world = g_saved_world;
        if (!PL(g_world) && g_k_world) g_world = find_world_instance();
        game_phase_set(GAME_PHASE_INIT_SCAN);
        n = instance_scan(g_inst_lo, g_inst_hi);
        g_last_scan = GetTickCount();
    }
    if (n > 0 && (!g_cam_obj || !camera_validate(g_cam_obj))) {
        game_phase_set(GAME_PHASE_CAMERA_SCAN);
        g_cam_obj = find_camera_scan();
    }
    runtime_save();

    if (InterlockedCompareExchange(&g_worker_started, 1, 0) == 0) {
#ifdef RR_INTERNAL
        g_scan_timer = rr_timer_start(scan_timer_cb, NULL, 10, 0);
        if (!g_scan_timer) InterlockedExchange(&g_worker_started, 0);
#else
        if (!g_views_ready_event) g_views_ready_event = CreateEventW(NULL, FALSE, FALSE, NULL);
        HANDLE worker = rr_thread_start(scan_worker, NULL);
        if (worker) CloseHandle(worker);
        else InterlockedExchange(&g_worker_started, 0);
#endif
    }
    /* Most diagnostic fields first: the menu column clips the tail. */
    set_status("ros=%ld wf=%ld bf=%ld st=%ld hits=%ld scan=%d w=%llx k=%llx reg=%d cam=%s",
               (long)g_diag_roster, (long)g_diag_wf, (long)g_diag_bf, (long)g_diag_stage,
               (long)g_diag_hits, n, (unsigned long long)g_world,
               (unsigned long long)g_k_world, g_nregions,
               camera_near_local(g_cam_obj) == 1 ? "model" : "local");
    game_phase_set(GAME_PHASE_IDLE);
    return n > 0;
}

int game_discovery_active(void) { return InterlockedCompareExchange(&g_worker_started, 0, 0) != 0; }
unsigned game_world_generation(void) { return world_gen(); }

/* True once the scene worker holds a live world with at least one roster
 * entry. The init retry sleeps on this instead of a fixed interval, so a
 * join is picked up within half a second of the roster appearing. */
int game_roster_ready(void) {
    if (!PL(g_world) && !PL(g_battle)) return 0;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    const int n = g_ncache;
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    return n > 0;
}

#ifdef RR_PORT_DIAGNOSTICS
int game_is_aiming(void) {
    uint64_t local = 0, world = g_world;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    for (int i = 0; i < g_ncache; ++i) if (g_cache[i].local) { local = g_cache[i].obj; break; }
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    if (!PL(world) || !PL(local) || rr_u64(world) != g_k_world || rr_u64(local) != g_k_char) return 0;
    uint64_t priv = rr_u64(local + 0x10);
    if (!PL(priv) || !class_named(rr_u64(priv), "BattleCharacterPrivateModel")) return 0;
    uint64_t aiming = rr_u64(priv + 0x1F0);
    if (!PL(aiming) || !class_named(rr_u64(aiming), "AimingModel")) return 0;
    uint64_t data = rr_u64(aiming + 0x10);
    if (!PL(data) || !class_named(rr_u64(data), "BoolData")) return 0;
    uint8_t value = 0;
    return rr_read(data + 0x18, &value, 1) && value == 1 && world == g_world;
}

int game_shot_event(void) {
    static RR_THREAD_LOCAL uint64_t cached_world, cached_local, cached_event;
    static RR_THREAD_LOCAL DWORD validated_at;
    uint64_t local=0, world=g_world;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    for (int i=0;i<g_ncache;++i) if (g_cache[i].local) { local=g_cache[i].obj; break; }
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    if (!PL(world) || !PL(local)) { cached_event=0; return -1; }
    DWORD now=GetTickCount();
    if (!PL(cached_event) || cached_world!=world || cached_local!=local || now-validated_at>=100) {
        cached_event=0;
        if (rr_u64(world)!=g_k_world || rr_u64(local)!=g_k_char) return -1;
        uint64_t priv=rr_u64(local+0x10);
        if (!PL(priv) || !class_named(rr_u64(priv),"BattleCharacterPrivateModel")) return -1;
        uint64_t event=rr_u64(priv+0x18);
        if (!PL(event) || !class_named(rr_u64(event),"EventModel") || world!=g_world) return -1;
        cached_world=world; cached_local=local; cached_event=event; validated_at=now;
    }
    uint8_t invoked=0;
    if (!rr_read(cached_event+0x10,&invoked,1) || invoked>1 || world!=g_world) { cached_event=0; return -1; }
    return invoked ? 1 : 0;
}


#endif
/* This is an inference, not replicated hidden state. Keep it bounded and
 * world-scoped so a disconnect cannot create a permanent ghost. */
typedef struct {
    int used, id, near_object, seen;
    int object_id, voice_candidate;
    uint64_t identity;
    DWORD last_seen, last_near_check, last_near;
    RR_V3 object_pos;
    RR_V3 object_anchor;
    unsigned relationships;
    char name[RR_NAME_MAX], role[20], weapon[20];
} HIDE_GUESS;
static HIDE_GUESS g_hide_guesses[RR_MAX_PLAYERS];
static uint64_t g_guess_world;

static int update_hide_guesses(RR_PLAYER* out, int count, int max, uint64_t world,
                               const HIDE_OBJECT* objects, int nobjects, DWORD now) {
    if (!world || g_guess_world != world) {
        memset(g_hide_guesses, 0, sizeof(g_hide_guesses));
        g_guess_world = world;
    }
    if (!world) return count;
    int have_local = 0;
    for (int i = 0; i < count; ++i) if (out[i].valid && out[i].local == RR_LOCAL_CONFIRMED) have_local = 1;
    if (!have_local) return count;
    for (int j = 0; j < RR_MAX_PLAYERS; ++j) g_hide_guesses[j].seen = 0;
    for (int i = 0; i < count; ++i) {
        RR_PLAYER* p = &out[i];
        if (!p->valid || p->local || p->is_loot || p->is_vehicle || p->id <= 0) continue;
        HIDE_GUESS* slot = NULL; HIDE_GUESS* free_slot = NULL;
        for (int j = 0; j < RR_MAX_PLAYERS; ++j) {
            HIDE_GUESS* g = &g_hide_guesses[j];
            if (g->used && g->id == p->id) { slot = g; break; }
            if (!free_slot && (!g->used || now - g->last_seen > 60000)) free_slot = g;
        }
        if (!slot) { if (!free_slot) continue; slot = free_slot; memset(slot, 0, sizeof(*slot)); slot->used = 1; slot->id = p->id; }
        slot->seen = 1; slot->last_seen = now; slot->relationships = p->relationships;
        snprintf(slot->name, sizeof(slot->name), "%s", p->name);
        snprintf(slot->role, sizeof(slot->role), "%s", p->role);
        snprintf(slot->weapon, sizeof(slot->weapon), "%s", p->weapon);
        if (p->hidden_in_object || p->inveh) { slot->near_object = 0; continue; }
        if (!slot->last_near_check || now - slot->last_near_check >= 200) {
            slot->last_near_check = now; slot->near_object = 0; float closest = 4.0f;
            for (int j = 0; j < nobjects; ++j) {
                RR_V3 interaction=objects[j].has_interaction?objects[j].anchor:objects[j].pos;
                float dx = p->pos.x - interaction.x, dz = p->pos.z - interaction.z;
                float dy = fabsf(p->pos.y - objects[j].pos.y), d2 = dx*dx + dz*dz;
                if (dy <= 2.5f && d2 <= closest) {
                    closest = d2; slot->near_object = 1; slot->object_pos = objects[j].pos;
                    slot->object_id=objects[j].id;slot->object_anchor=objects[j].anchor;
                }
            }
            if (slot->near_object) slot->last_near = now;
        }
    }
    for (int j = 0; j < RR_MAX_PLAYERS; ++j) {
        HIDE_GUESS* g = &g_hide_guesses[j];
        if (!g->used || g->seen) continue;
        DWORD age = now - g->last_seen;
        if (age > 60000) { memset(g, 0, sizeof(*g)); continue; }
        if (age < 700 || !g->near_object || g->last_seen - g->last_near > 1000 || count >= max) continue;
        int still_present=0;
        for(int o=0;o<nobjects;++o)if(objects[o].id==g->object_id){still_present=1;break;}
        if(!still_present)continue;
        RR_PLAYER* p = &out[count++]; memset(p, 0, sizeof(*p));
        p->health = -1;
        p->valid = 1; p->id = g->id; p->relationships = g->relationships;
        p->hidden_in_object = 2; p->pos=g->object_pos;p->head=g->object_anchor;
        snprintf(p->name, sizeof(p->name), "%s", g->name);
        snprintf(p->role, sizeof(p->role), "%s", g->role);
        snprintf(p->weapon, sizeof(p->weapon), "%s", g->weapon);
    }
    return count;
}

/* Slot membership survives streamed-out character models. Account identity
 * prevents a recycled slot from inheriting the previous player's guess. */
static int apply_hide_signals(RR_PLAYER* out,int count,int max,uint64_t world,
                              const RR_HIDE_SLOT* slots,int nslots,int slots_known,
                              const HIDE_OBJECT* objects,int nobjects) {
    if(g_guess_world!=world){memset(g_hide_guesses,0,sizeof(g_hide_guesses));g_guess_world=world;}
    if(!slots_known)return count;
    int local_id=-1;
    for(int i=0;i<count;++i)if(out[i].valid&&out[i].local==RR_LOCAL_CONFIRMED)local_id=out[i].id;
    for(int j=0;j<RR_MAX_PLAYERS;++j) {
        HIDE_GUESS* g=&g_hide_guesses[j];if(!g->used)continue;
        const RR_HIDE_SLOT* slot=NULL;
        for(int s=0;s<nslots;++s)if(slots[s].id==g->id){slot=&slots[s];break;}
        if(!slot||(g->identity&&slot->identity&&g->identity!=slot->identity)) {memset(g,0,sizeof(*g));continue;}
        if(slot->identity)g->identity=slot->identity;
        /* A default -1 alone has not been validated as an absence signal.
           Only clear a voice candidate after observing its positive->-1. */
        if(g->voice_candidate&&slot->voice_known&&slot->voice_hide_id==-1) {
            g->near_object=0;g->voice_candidate=0;
        }
    }
    if(local_id<0)return count;
    for(int s=0;s<nslots;++s) {
        const RR_HIDE_SLOT* slot=&slots[s];
        if(slot->id==local_id||!slot->voice_known||slot->voice_hide_id<0)continue;
        const HIDE_OBJECT* object=NULL;
        for(int o=0;o<nobjects;++o)if(objects[o].id==slot->voice_hide_id){object=&objects[o];break;}
        if(!object)continue;
        int confirmed=object->occupant_known&&object->occupant==slot->id;
        if(object->occupant_known&&object->occupant>=0&&!confirmed)continue;
        RR_PLAYER* p=NULL;
        for(int i=0;i<count;++i)if(out[i].valid&&!out[i].is_vehicle&&!out[i].is_loot&&out[i].id==slot->id){p=&out[i];break;}
        HIDE_GUESS* history=NULL;
        for(int j=0;j<RR_MAX_PLAYERS;++j)if(g_hide_guesses[j].used&&g_hide_guesses[j].id==slot->id){history=&g_hide_guesses[j];break;}
        if(p&&(p->hidden_in_object==1||!confirmed)) {
            if(p->hidden_in_object==2&&history){history->voice_candidate=1;history->identity=slot->identity;}
            continue;
        }
        if(!p) {
            if(count>=max)continue;
            p=&out[count++];memset(p,0,sizeof(*p));p->id=slot->id;p->health=-1;p->armor=-1;p->crouch=-1;
            if(history) {
                p->relationships=history->relationships;
                snprintf(p->role,sizeof(p->role),"%s",history->role);
                snprintf(p->weapon,sizeof(p->weapon),"%s",history->weapon);
            }
            snprintf(p->name,sizeof(p->name),"%s",slot->name);
        }
        p->valid=1;p->hidden_in_object=confirmed?1:2;p->pos=object->pos;p->head=object->anchor;
        p->cham_valid=0;p->nbones=0;p->mesh_bones=0;p->full_rig=0;
        if(history){history->voice_candidate=1;history->identity=slot->identity;}
    }
    return count;
}

/* Party membership for the local player, refreshed about once a second.
 * Parties keeps entity id -> PartyModel in one dictionary, so the local entry
 * identifies the squad and every other key pointing at the same PartyModel is
 * a teammate. Both lookups are class-checked; a failed walk leaves the list
 * empty and the team check simply does not filter. */
#define RR_PARTY_MAX 16

typedef struct {
    uint64_t world;
    int32_t  local;
    DWORD    at;
    int      n;
    int32_t  ids[RR_PARTY_MAX];
} PARTY_CACHE;

static PARTY_CACHE g_party;

static void party_refresh(uint64_t world, int32_t local_id) {
    const DWORD now = GetTickCount();
    if (world == g_party.world && local_id == g_party.local &&
        now - g_party.at < 1000) return;
    g_party.world = world;
    g_party.local = local_id;
    g_party.at = now;
    g_party.n = 0;
    if (!PL(world) || !local_id) return;

    const uint64_t veh = rr_u64(world + RR_OFF_WORLD_VEHICLES);
    if (!u_is(veh, "VehiclesWorldModel")) return;
    const uint64_t parties = rr_u64(veh + RR_OFF_VWORLD_PARTIES);
    if (!u_is(parties, "Parties")) return;
    const uint64_t dict = rr_u64(parties + RR_OFF_PARTIES_BY_ENTITY);
    int n = 0, stride = 0;
    uint64_t entries = 0;
    if (!u_dict(dict, &n, &entries, &stride) || n > 4096 || stride != 0x18) return;

    uint64_t mine = 0;
    for (int i = 0; i < n && !mine; ++i) {
        uint8_t e[0x18];
        int32_t key;
        uint64_t pm;
        if (!rr_read(entries + (uint64_t)i * 0x18, e, sizeof e)) continue;
        memcpy(&key, e + 8, sizeof key);
        memcpy(&pm, e + 0x10, sizeof pm);
        if (key == local_id && u_is(pm, "PartyModel")) mine = pm;
    }
    if (!mine) return;
    for (int i = 0; i < n && g_party.n < RR_PARTY_MAX; ++i) {
        uint8_t e[0x18];
        int32_t key;
        uint64_t pm;
        if (!rr_read(entries + (uint64_t)i * 0x18, e, sizeof e)) continue;
        memcpy(&key, e + 8, sizeof key);
        memcpy(&pm, e + 0x10, sizeof pm);
        if (key != local_id && pm == mine) g_party.ids[g_party.n++] = key;
    }
}

static int party_has(int32_t id) {
    for (int i = 0; i < g_party.n; ++i)
        if (g_party.ids[i] == id) return 1;
    return 0;
}

static int64_t read_sim_now(uint64_t world) {
    int64_t sim_now = 0;
    uint64_t tm = (uint64_t)InterlockedCompareExchange64(&g_time_model, 0, 0);
    uint64_t tw = (uint64_t)InterlockedCompareExchange64(&g_time_world, 0, 0);
    if (!(tw && tw == world && u_is(tm, "TimeModel")) &&
        PL(g_battle_model) && PL(g_battle) && rr_u64(g_battle + RR_OFF_BATTLE_WORLD) == world) {
        uint64_t btm = rr_u64(g_battle_model + RR_OFF_BATTLE_TIME);
        if (u_is(btm, "TimeModel")) tm = btm;
    }
    if (u_is(tm, "TimeModel")) {
        uint64_t sim_prim = rr_u64(tm + RR_OFF_TIME_SIM_NOW);
        if (PL(sim_prim)) rr_read(sim_prim + RR_OFF_SETNOW_TIME, &sim_now, sizeof sim_now);
    }
    return sim_now;
}

static void read_char_life_state(uint64_t char_obj, uint64_t common_data, int64_t sim_now,
                                 int* out_dead, int* out_knocked) {
    int dead = 0, knocked = 0;
    if (!PL(char_obj)) {
        if (out_dead) *out_dead = 0;
        if (out_knocked) *out_knocked = 0;
        return;
    }
    uint8_t is_dead = 0;
    uint64_t dead_prim = PL(common_data) ? rr_u64(common_data + RR_OFF_COMMON_IS_DEAD) : 0;
    if (u_is(dead_prim, "BoolData") && rr_read(dead_prim + RR_OFF_PRIM_VALUE, &is_dead, 1) && is_dead == 1) {
        dead = 1;
    } else {
        uint64_t dead_model = rr_u64(char_obj + RR_OFF_CHAR_ISDEAD);
        uint64_t dead_data = PL(dead_model) ? rr_u64(dead_model + 0x10u) : 0;
        if (u_is(dead_data, "BoolData") && rr_read(dead_data + RR_OFF_PRIM_VALUE, &is_dead, 1) && is_dead == 1)
            dead = 1;
    }
    if (!dead) {
        uint64_t ko = rr_u64(char_obj + RR_OFF_CHAR_KNOCKOUT);
        int has_ko = u_is(ko, "KnockoutModel");
        uint64_t phase_ref = has_ko
            ? rr_u64(ko + RR_OFF_KNOCKOUT_PHASE)
            : (PL(common_data) ? rr_u64(common_data + RR_OFF_COMMON_KNOCKOUT_PHASE) : 0);
        uint64_t ko_end_ref = has_ko
            ? rr_u64(ko + RR_OFF_KNOCKOUT_END_TS)
            : (PL(common_data) ? rr_u64(common_data + RR_OFF_COMMON_KNOCKOUT_END_TS) : 0);
        int64_t ko_end = 0;
        int have_ko_end = PL(ko_end_ref) && rr_read(ko_end_ref + RR_OFF_PRIM_VALUE, &ko_end, sizeof ko_end);
        int revive_delay = 0;
        int have_phase_name = 0;
        uint64_t phase_desc = PL(phase_ref) ? rr_u64(phase_ref + RR_OFF_REF_VALUE) : 0;
        if (PL(phase_ref) && !PL(phase_desc)) {
            revive_delay = 1;
        } else if (PL(phase_desc)) {
            char phase_name[32] = {0};
            if (u_string(rr_u64(phase_desc + RR_OFF_DESC_NAME), phase_name, sizeof phase_name) && phase_name[0]) {
                have_phase_name = 1;
                for (char* s = phase_name; *s; ++s)
                    if (*s >= 'A' && *s <= 'Z') *s += 'a' - 'A';
                if (strstr(phase_name, "delay") || strstr(phase_name, "revive") ||
                    strstr(phase_name, "none") || strstr(phase_name, "idle") ||
                    strstr(phase_name, "alive") || strstr(phase_name, "cool") ||
                    strstr(phase_name, "immun") || strstr(phase_name, "end"))
                    revive_delay = 1;
                else if (strstr(phase_name, "knock") || strstr(phase_name, "down"))
                    knocked = 1;
            }
        }
        if (!knocked && !have_phase_name && !revive_delay && have_ko_end && sim_now > 0 &&
            ko_end > sim_now && ko_end - sim_now < 300000) {
            knocked = 1;
        }
    }
    if (out_dead) *out_dead = dead;
    if (out_knocked) *out_knocked = knocked;
}

static int snapshot_read(RR_PLAYER* out, int max, RR_CAMERA* cam) {
    if (!out || max <= 0) return 0;
    BR_Config* cfg = br_get();

    /* Published snapshot: copied under the lock so the scan worker can swap in
     * a new roster without the read thread ever seeing a half-written entry. */
    static ENT_CACHE snap[RR_MAX_PLAYERS];
    static VEH_CACHE vsnap[RR_MAX_VEHICLES];
    static LOOT_CACHE lsnap[2 * RR_MAX_LOOT + RR_MAX_WORLD_MARKERS];
    static HIDE_OBJECT hide_snap[RR_MAX_HIDE_OBJECTS];
    static RR_HIDE_SLOT hide_slots[RR_MAX_PLAYERS];
    int nl = 0;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    int n = g_ncache < max ? g_ncache : max;
    if (n > 0) memcpy(snap, g_cache, sizeof(ENT_CACHE) * (size_t)n);
    /* The roster is published by the scan worker, which is also the thread that
     * notices a world swap. Between those two moments the cached rows still
     * point into the unloaded scene, so the generation - not the class pointer -
     * decides whether a row may be read at all. */
    const unsigned roster_gen = world_gen();
    int fresh = 0;
    for (int i = 0; i < n; ++i) {
        if (snap[i].gen != roster_gen) continue;
        if (fresh != i) snap[fresh] = snap[i];
        ++fresh;
    }
    n = fresh;
    uint64_t vehicle_world = g_world;
    unsigned vehicle_generation = g_vehicle_generation;
    int want_vehicles = cfg->show_vehicle_markers;
#ifdef RR_INTERNAL
    want_vehicles |= br_esp_players_active(cfg) || cfg->vehicle_chams || cfg->wire_chams || cfg->aa_on || cfg->aa_trigger;
#else
    want_vehicles |= cfg->vehicle_chams;
#endif
#ifdef RR_PORT_DIAGNOSTICS
    want_vehicles |= cfg->show_vehicles;
#endif
    int nv = want_vehicles && g_vehicle_world == vehicle_world ? g_nvehicles : 0;
    if (nv > 0) memcpy(vsnap, g_vehicles, sizeof(VEH_CACHE) * (size_t)nv);
    uint64_t loot_world = g_world;
    DWORD now = GetTickCount();
    int hide_fresh=g_hide_world==g_world&&now-g_hide_stamp<1500;
    int nhide = hide_fresh ? g_nhide_objects : 0;
    if (nhide > 0) memcpy(hide_snap, g_hide_objects, sizeof(hide_snap[0]) * (size_t)nhide);
    int hide_slots_known=hide_fresh&&g_hide_snapshot.slots_known;
    int nhide_slots=hide_slots_known?g_hide_snapshot.nslots:0;
    if(nhide_slots>0)memcpy(hide_slots,g_hide_snapshot.slots,sizeof(hide_slots[0])*(size_t)nhide_slots);
    const int loot_enabled[] = { cfg->show_loot, cfg->show_loot_nodes };
    for (int slot = 0; slot < 2; ++slot) {
        if (!loot_enabled[slot] || g_loot_world[slot] != loot_world || now - g_loot_stamp[slot] >= 5000) continue;
        int count = g_nloot[slot];
        memcpy(lsnap + nl, g_loot[slot], sizeof(LOOT_CACHE) * (size_t)count);
        nl += count;
    }
    if (g_markers_world == loot_world && now - g_markers_stamp < 5000) {
        memcpy(lsnap + nl, g_world_markers, sizeof(LOOT_CACHE) * (size_t)g_nworld_markers);
        nl += g_nworld_markers;
    }
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);

    RR_CAMERA camv;
    memset(&camv, 0, sizeof(camv));

    DWORD tnow = GetTickCount();
    DWORD pose_now = timeGetTime();

    const ENT_CACHE* local = NULL;
    for (int i = 0; i < n; ++i) {
        if (snap[i].local) { local = &snap[i]; break; }
    }
    int local_is_police = local && strcmp(local->role, "cop") == 0;
    const char* local_clan = local ? local->clan_tag : "";
    party_refresh(vehicle_world, local ? local->id : 0);

    const float max_dist_pad = cfg->max_distance > 0 ? ((float)cfg->max_distance / 100.0f + 15.0f) : 0.0f;
    const float max_dist2 = max_dist_pad * max_dist_pad;
    int64_t sim_now = read_sim_now(vehicle_world);
    int written = 0;
    for (int i = 0; i < n && written < max; i++) {
        float f[6] = {0};
        if (snap[i].hidden_in_object) {
            f[0] = snap[i].hidden_pos.x; f[1] = snap[i].hidden_pos.y; f[2] = snap[i].hidden_pos.z;
        } else if (!rr_read(snap[i].tr + RR_OFF_CTM_X, f, TR_READ_LEN)) continue;
        if (!isfinite(f[0]) || !isfinite(f[1]) || !isfinite(f[2])) continue;
        if (fabsf(f[0]) > 500000.0f || fabsf(f[1]) > 500000.0f || fabsf(f[2]) > 500000.0f) continue;

        /* velocity from the previous sample, smoothed; resets on teleports */
        MOTION* m = motion_slot(snap[i].obj);
        m->t = tnow;
        m->ok = 1;
        RR_V3 sampled_pos = { f[0], f[1], f[2] };

        RR_PLAYER* p = &out[written];
        memset(p, 0, sizeof(*p));
        p->addr = snap[i].obj;
        p->id = snap[i].id;
#ifdef RR_INTERNAL
        if (!snap[i].hidden_in_object && PL(snap[i].tr)) {
            p->render_tr = snap[i].tr;
            p->render_tr_origin = sampled_pos;
        }
#endif
        if (snap[i].cham_ready) p->cham_rig = snap[i].cham_native[0];
        int skip_heavy = 0;
        if (!snap[i].local && max_dist2 > 0.0f && g_have_last_cam && g_last_cam_world == vehicle_world) {
            float cdx = f[0] - g_last_cam_pos.x, cdy = f[1] - g_last_cam_pos.y, cdz = f[2] - g_last_cam_pos.z;
            if (cdx * cdx + cdy * cdy + cdz * cdz > max_dist2) skip_heavy = 1;
        }
        uint64_t char_data = rr_u64(snap[i].obj + RR_OFF_CHAR_DATA);
        uint64_t common_data = PL(char_data) ? rr_u64(char_data + RR_OFF_DATA_COMMON) : 0;
        read_char_life_state(snap[i].obj, common_data, sim_now, &p->dead, &p->knocked);
        p->health = -1;
        if (cfg->show_health && !skip_heavy) {
            int32_t value = -1;
            if (m->health_ptr && m->health_gen == roster_gen && tnow - m->health_at < 750 &&
                rr_read(m->health_ptr + RR_OFF_PRIM_VALUE, &value, sizeof value) &&
                value >= 0 && value <= 10000) {
                p->health = value;
                if (m->health_max > 0) p->max_health = m->health_max;
            } else {
                m->health_ptr = 0;
                m->health_max = 0;
                uint64_t data = char_data;
                uint64_t private_data = PL(data) ? rr_u64(data + RR_OFF_DATA_PRIVATE) : 0;
                if (u_is(private_data, "BattleCharacterPrivateData")) {
                    uint64_t health = rr_u64(private_data + RR_OFF_PRIVATE_HEALTH);
                    if (u_is(health, "IntData") && rr_read(health + RR_OFF_PRIM_VALUE, &value, sizeof value) &&
                        value >= 0 && value <= 10000) {
                        p->health = value;
                        /* Il2CppDumper's BattleCharacterPrivateModel.Health field.
                         * Only use its maximum if the model owns this exact IntData. */
                        const unsigned private_health_model = 0x1B0u;
                        uint64_t private_model = rr_u64(snap[i].obj + RR_OFF_CHAR_PRIVATE);
                        uint64_t health_model = u_is(private_model, "BattleCharacterPrivateModel")
                            ? rr_u64(private_model + private_health_model) : 0;
                        int32_t maximum = 0;
                        if (u_is(health_model, "HealthModel") &&
                            rr_u64(health_model + RR_OFF_HEALTH_VALUE) == health &&
                            rr_read(health_model + RR_OFF_HEALTH_MAX, &maximum, sizeof maximum) &&
                            maximum > 0 && maximum <= 10000) {
                            p->max_health = maximum;
                            m->health_max = maximum;
                        }
                        m->health_ptr = health;
                        m->health_gen = roster_gen;
                        m->health_at = tnow;
                    }
                }
            }
        }
        p->armor = snap[i].armor;
        p->crouch = snap[i].crouch;
        p->local = snap[i].local;
        p->hidden_in_object = snap[i].hidden_in_object;
        if (!p->local) {
            if (local_clan[0] && strcmp(local_clan, snap[i].clan_tag) == 0)
                p->relationships |= RR_REL_CLAN;
            if (local_is_police && strcmp(snap[i].role, "cop") == 0)
                p->relationships |= RR_REL_POLICE;
            if (party_has(snap[i].id))
                p->relationships |= RR_REL_PARTY;
        }
        p->inveh = snap[i].inveh;
        p->vehicle_id = snap[i].vehicle_id;
#ifdef RR_INTERNAL
        if (p->inveh && p->vehicle_id >= 0) {
            for (int vk = 0; vk < nv; ++vk) {
                if (vsnap[vk].id == p->vehicle_id && PL(vsnap[vk].tr)) {
                    RR_V3 vpos;
                    if (rr_read(vsnap[vk].tr + RR_OFF_CTM_X, &vpos, sizeof vpos) &&
                        isfinite(vpos.x) && isfinite(vpos.y) && isfinite(vpos.z) &&
                        fabsf(vpos.x) <= 500000.0f && fabsf(vpos.y) <= 500000.0f && fabsf(vpos.z) <= 500000.0f) {
                        p->render_veh_tr = vsnap[vk].tr;
                        p->render_veh_origin = vpos;
                    }
                    break;
                }
            }
        }
#endif
        snprintf(p->veh, sizeof(p->veh), "%s", snap[i].veh);
        snprintf(p->role, sizeof(p->role), "%s", snap[i].role);
        snprintf(p->weapon, sizeof(p->weapon), "%s", snap[i].weapon);
        snprintf(p->name, sizeof(p->name), "%s", snap[i].name);
        p->pos.x = f[0]; p->pos.y = f[1]; p->pos.z = f[2];
        p->rot_yaw = f[4];
        p->head = p->pos;
        p->head.y += (p->dead || p->knocked) ? 0.55f : ((snap[i].crouch == 1) ? 1.05f : 1.75f);
        if(p->hidden_in_object)p->head=snap[i].hidden_anchor;

        const int want_rigs = br_esp_rigs_active(cfg);
        const int want_pose = needs_mesh_pose(cfg, p->inveh);
        int want_fallback_bones = want_rigs;
        int want_seated_mesh = want_rigs;
#ifdef RR_INTERNAL
        want_fallback_bones |= p->inveh && br_esp_players_active(cfg);
        want_seated_mesh |= p->inveh && br_esp_players_active(cfg);
#endif
        int rig_visible = 1;
        if (!snap[i].local && !snap[i].inveh && !cfg->aa_on && g_have_last_cam && g_last_cam_world == vehicle_world) {
            const float dx_c = f[0] - g_last_cam_pos.x, dy_c = f[1] - g_last_cam_pos.y, dz_c = f[2] - g_last_cam_pos.z;
            const float fl = sqrtf(g_last_cam_fwd.x * g_last_cam_fwd.x + g_last_cam_fwd.y * g_last_cam_fwd.y + g_last_cam_fwd.z * g_last_cam_fwd.z);
            if (fl > 1e-4f) {
                const float depth = (dx_c * g_last_cam_fwd.x + dy_c * g_last_cam_fwd.y + dz_c * g_last_cam_fwd.z) / fl;
                if (depth < -6.0f) rig_visible = 0;
            }
        }
        int mesh_ok=0;
        if (!skip_heavy && rig_visible && !p->hidden_in_object && (want_rigs || (p->local && cfg->show_tracers)) && snap[i].mesh_h &&
            (!p->inveh || want_seated_mesh)) {
            /* A malformed or recycled rig must not suppress every ESP marker. */
            if (g_pose_diag_enabled && !p->local) ++g_pose_diag.attempts;
            __try { mesh_ok=build_mesh_bones(&snap[i],p,pose_now); }
            __except (EXCEPTION_EXECUTE_HANDLER) { mesh_ok=0; p->cham_valid=0; }
            if (g_pose_diag_enabled && !p->local) { if (mesh_ok) ++g_pose_diag.success; else ++g_pose_diag.failed; }
        }
        else if (g_pose_diag_enabled && !p->local && !p->hidden_in_object && !snap[i].mesh_h) ++g_pose_diag.missing_rig;
        if ((!mesh_ok || !p->full_rig) && !p->hidden_in_object &&
#ifndef RR_INTERNAL
            !p->local &&
#endif
            want_pose) {
            if (reuse_mesh_pose(&snap[i], m, p, sampled_pos, pose_now)) {
                mesh_ok = 1;
                if (g_pose_diag_enabled) ++g_pose_diag.reused_mesh;
            }
        }
        if (mesh_ok && !p->full_rig) {
            /* Anchor markers to the resolved rig for standing and seated players.
             * This keeps the head marker aligned with the displayed body instead of a
             * fixed-height estimate. build_mesh_bones() validates the pose before use.
             * The head slot is the crown, not the head joint: M_head_1 sits at eye
             * height, so the palette anchor is half the step toward M_head_2. Using
             * the eyelid index here put the box top across the eyes. */
            p->pos.x=p->bone[0][0]; p->pos.y=p->bone[0][1]; p->pos.z=p->bone[0][2];
            const float* h1 = p->bone[RR_RIG_M_HEAD_1_JNT];
            p->head.x=h1[0]; p->head.y=h1[1]; p->head.z=h1[2];
            const float* h2 = p->bone[RR_RIG_M_HEAD_2_JNT];
            if (p->nbones > RR_RIG_M_HEAD_2_JNT && isfinite(h2[0]) && isfinite(h2[1]) && isfinite(h2[2])) {
                const float dx = h2[0]-h1[0], dy = h2[1]-h1[1], dz = h2[2]-h1[2];
                /* A crown that far off the head joint is a bad read, not a tall hat. */
                if (dx*dx + dy*dy + dz*dz < 0.09f) {
                    p->head.x += 0.5f*dx; p->head.y += 0.5f*dy; p->head.z += 0.5f*dz;
                }
            }
        }
        if (!mesh_ok) {
            p->nbones = p->mesh_bones = p->full_rig = 0;
            if (!skip_heavy && !p->hidden_in_object && want_fallback_bones && snap[i].skel) {
                const int nb = build_bones(snap[i].skel, f[4], p->pos.x, p->pos.y, p->pos.z, p->bone);
                p->nbones = (nb > 0 && nb <= RR_MAX_BONES) ? nb : 0;
                if (p->nbones) memcpy(p->bone_group, g_skelcfg.group, sizeof(p->bone_group));
            }
        }
        /* Retain the last rendered pose through a brief read gap. The skeleton
         * and the box read this pose, so the hold has to follow the ESP
         * toggles, not just chams: a skeleton-only setup dropped the smoothed
         * pose every time a mesh read hiccuped. */
        if (!p->hidden_in_object && want_pose &&
            !p->local && !p->cham_valid) {
            reuse_cham_pose(&snap[i], m, p, sampled_pos, pose_now);
            if (g_pose_diag_enabled && p->cham_valid) ++g_pose_diag.reused_cham;
        }
        p->sample_at = pose_now;
        if (!p->local && !p->hidden_in_object && !p->dead && !p->knocked) {
            if (!m->vel_ok) {
                m->vel_pos = p->pos;
                m->vel_at = pose_now;
                m->vx = m->vy = m->vz = 0.0f;
                m->vel_ok = 1;
            } else {
                DWORD vdt = pose_now - m->vel_at;
                if (vdt >= 24u && vdt <= 280u) {
                    float inv = 1000.0f / (float)vdt;
                    float nvx = (p->pos.x - m->vel_pos.x) * inv;
                    float nvy = (p->pos.y - m->vel_pos.y) * inv;
                    float nvz = (p->pos.z - m->vel_pos.z) * inv;
                    float spd = hypotf(nvx, nvz);
                    const float max_spd = p->inveh ? 65.0f : 14.0f;
                    const float alpha = p->inveh ? 0.22f : 0.30f;
                    if (!isfinite(spd) || !isfinite(nvy) || spd > max_spd || fabsf(nvy) > 15.0f) {
                        m->vx = m->vy = m->vz = 0.0f;
                    } else if (spd < 0.35f && fabsf(nvy) < 0.35f) {
                        m->vx *= 0.5f; m->vy *= 0.5f; m->vz *= 0.5f;
                    } else if (nvx * m->vx + nvz * m->vz < 0.0f && spd > 2.5f) {
                        m->vx += (nvx - m->vx) * 0.55f;
                        m->vy += (nvy - m->vy) * 0.35f;
                        m->vz += (nvz - m->vz) * 0.55f;
                    } else {
                        m->vx += (nvx - m->vx) * alpha;
                        m->vy += (nvy - m->vy) * 0.20f;
                        m->vz += (nvz - m->vz) * alpha;
                    }
                    m->vel_pos = p->pos;
                    m->vel_at = pose_now;
                } else if (vdt > 280u) {
                    m->vel_pos = p->pos;
                    m->vel_at = pose_now;
                    m->vx = m->vy = m->vz = 0.0f;
                }
            }
            p->vx = m->vx;
            p->vy = m->vy;
            p->vz = m->vz;
            p->vel_ok = 1;
        }
        p->valid = 1;
        written++;
    }

    if (br_esp_players_active(cfg) || cfg->aa_on) {
        written=apply_hide_signals(out,written,max,vehicle_world,hide_slots,nhide_slots,hide_slots_known,hide_snap,nhide);
        written = update_hide_guesses(out, written, max, vehicle_world, hide_snap, nhide, tnow);
        /* New inference slots are created by update_hide_guesses; associate their
           current account before they can survive a disconnect or slot reuse. */
        written=apply_hide_signals(out,written,max,vehicle_world,hide_slots,nhide_slots,hide_slots_known,hide_snap,nhide);
        for(int i=0;i<written;++i)if(out[i].hidden_in_object) {
            float dx=out[i].pos.x-camv.pos.x,dy=out[i].pos.y-camv.pos.y,dz=out[i].pos.z-camv.pos.z;
            out[i].dist=sqrtf(dx*dx+dy*dy+dz*dz);
        }
    }

    const VEH_CHAM_POSE* poses = (cfg->vehicle_chams
#ifdef RR_INTERNAL
                                  || (cfg->wire_chams && cfg->show_vehicle_markers)
#endif
                                  ) && nv > 0 && vehicle_world == g_world
        ? sample_vehicle_poses(vsnap, nv, vehicle_generation, GetTickCount()) : NULL;
    static RR_V3 veh_pos_cache[RR_MAX_VEHICLES];
    static unsigned char veh_pos_ok[RR_MAX_VEHICLES];
    static uint64_t veh_pos_world;
    static unsigned veh_pos_gen;
    static DWORD veh_pos_at;
    if (!poses && cfg->show_vehicle_markers && nv > 0 && vehicle_world == g_world) {
        const DWORD vnow = GetTickCount();
        if (veh_pos_world != vehicle_world || veh_pos_gen != vehicle_generation || vnow - veh_pos_at >= 16u) {
            veh_pos_world = vehicle_world;
            veh_pos_gen = vehicle_generation;
            veh_pos_at = vnow;
            memset(veh_pos_ok, 0, (size_t)nv);
            uint8_t heads[BATCH_MAX][0x18];
            RR_V3 pbuf[BATCH_MAX];
            RR_RD_REQ req[BATCH_MAX];
            for (int base = 0; base < nv; base += BATCH_MAX) {
                int chunk = nv - base;
                if (chunk > BATCH_MAX) chunk = BATCH_MAX;
                for (int k = 0; k < chunk; ++k) {
                    memset(heads[k], 0, sizeof(heads[k]));
                    req[k] = (RR_RD_REQ){ vsnap[base + k].obj, sizeof(heads[k]), heads[k] };
                }
                rr_read_batch(req, chunk);
                int preq = 0;
                int pidx[BATCH_MAX];
                for (int k = 0; k < chunk; ++k) {
                    const VEH_CACHE* v = &vsnap[base + k];
                    uint64_t klass = 0; int32_t vid = 0;
                    memcpy(&klass, heads[k], 8); memcpy(&vid, heads[k] + 0x10, 4);
                    if (klass == v->klass && vid == v->id && PL(v->tr)) {
                        pidx[preq] = base + k;
                        req[preq] = (RR_RD_REQ){ v->tr + 0x38, sizeof(RR_V3), &pbuf[preq] };
                        ++preq;
                    }
                }
                if (preq > 0) rr_read_batch(req, preq);
                for (int k = 0; k < preq; ++k) {
                    RR_V3 vp = pbuf[k];
                    if (isfinite(vp.x) && isfinite(vp.y) && isfinite(vp.z) &&
                        fabsf(vp.x) <= 500000 && fabsf(vp.y) <= 500000 && fabsf(vp.z) <= 500000) {
                        veh_pos_cache[pidx[k]] = vp;
                        veh_pos_ok[pidx[k]] = 1;
                    }
                }
            }
        }
    }
    for (int i = 0; i < nv && written < max && vehicle_world == g_world; ++i) {
        const VEH_CACHE* vehicle = &vsnap[i];
        RR_V3 pos;
        int cham_ok = poses && poses[i].valid;
        if (cham_ok) pos = (RR_V3){poses[i].matrix[3], poses[i].matrix[7], poses[i].matrix[11]};
        int marker_ok = 0;
#ifdef RR_PORT_DIAGNOSTICS
        if (!cham_ok && cfg->show_vehicles) {
            uint8_t head[0x18]; uint64_t klass; int32_t id;
            if (!rr_read(vehicle->obj, head, sizeof(head))) continue;
            memcpy(&klass, head, 8); memcpy(&id, head + 0x10, 4);
            if (klass != vehicle->klass || id != vehicle->id) continue;
            if (!rr_read(vehicle->tr + 0x38, &pos, sizeof(pos)) ||
                !(fabsf(pos.x) <= 500000 && fabsf(pos.y) <= 500000 && fabsf(pos.z) <= 500000)) continue;
            RR_V3 rendered;
            marker_ok = vehicle_marker_position(vehicle, &pos, &rendered);
            if (marker_ok) pos = rendered;
        } else
#endif
        if (!cham_ok && cfg->show_vehicle_markers) {
            if (!veh_pos_ok[i]) continue;
            pos = veh_pos_cache[i];
        } else if (!cham_ok) continue;
        RR_PLAYER* p = &out[written++];
        memset(p, 0, sizeof(*p));
        p->valid = 1; p->is_vehicle = vehicle->kind + 1; p->id = vehicle->id; p->addr = vehicle->obj;
        p->pos = p->head = pos;
#ifdef RR_INTERNAL
        if (PL(vehicle->tr)) {
            p->render_tr = vehicle->tr;
            p->render_tr_origin = pos;
        }
#endif
        p->occupants=vehicle->occupants; p->occupants_known=vehicle->occupants_known; p->vehicle_rendered=marker_ok;
        p->vehicle_cham_valid = cham_ok;
        if (cham_ok) memcpy(p->vehicle_pose, poses[i].matrix, sizeof(p->vehicle_pose));
        snprintf(p->name, sizeof(p->name), "%s", vehicle->name);
        snprintf(p->role, sizeof(p->role), "%s", vehicle->role);
    }

#ifdef RR_PORT_DIAGNOSTICS
    /* Occupancy is partial: only characters present in the current roster can
     * be counted. An absent count does not imply the vehicle is empty. */
    for (int i = 0; i < written; ++i) if (out[i].is_vehicle && !out[i].occupants_known)
        for (int j = 0; j < written; ++j)
            if (!out[j].is_vehicle && !out[j].is_loot && out[j].inveh && out[j].vehicle_id == out[i].id)
                ++out[i].occupants;

#endif
    if (loot_world == g_world) for (int i = 0; i < nl && written < max; ++i) {
        const LOOT_CACHE* loot = &lsnap[i];
        RR_PLAYER* p = &out[written++];
        memset(p, 0, sizeof(*p));
        p->valid = 1;
        p->is_loot = loot->kind;
        p->loot_rarity = loot->rarity;
        p->id = loot->id;
        p->pos = p->head = loot->pos;
        snprintf(p->name, sizeof(p->name), "%s", loot->name);
    }
    /* Sample the camera after entity reads so turning the view does not wait
     * behind the whole player/skeleton update. */
    static RR_CAMERA last_good_cam;
    static uint64_t last_good_cam_world;
    static DWORD last_good_cam_at;
    int cam_ok = read_camera(&camv);
    if (cam_ok) {
        last_good_cam = camv;
        last_good_cam_world = vehicle_world;
        last_good_cam_at = tnow;
        g_last_cam_pos = camv.pos;
        g_last_cam_fwd = camv.fwd;
        g_last_cam_world = vehicle_world;
        g_have_last_cam = 1;
        for (int i = 0; i < written; ++i) {
            float dx = out[i].pos.x - camv.pos.x, dy = out[i].pos.y - camv.pos.y, dz = out[i].pos.z - camv.pos.z;
            out[i].dist = sqrtf(dx * dx + dy * dy + dz * dz);
        }
    } else if (last_good_cam.valid && last_good_cam_world == vehicle_world &&
               PL(vehicle_world) && (tnow - last_good_cam_at) <= 1200u) {
        camv = last_good_cam;
        for (int i = 0; i < written; ++i) {
            float dx = out[i].pos.x - camv.pos.x, dy = out[i].pos.y - camv.pos.y, dz = out[i].pos.z - camv.pos.z;
            out[i].dist = sqrtf(dx * dx + dy * dy + dz * dz);
        }
    }
    if (cam) *cam = camv;

    int have_local = 0;
    for (int i = 0; i < written; i++) if (out[i].local) have_local = 1;
    if (!have_local) {
        int best = -1; float best_d = 1e30f;
        for (int i = 0; i < written; i++)
            if (!out[i].is_vehicle && !out[i].is_loot && out[i].dist > 0.0f && out[i].dist < best_d) { best_d = out[i].dist; best = i; }
        if (best >= 0 && best_d < 10.0f) out[best].local = RR_LOCAL_ESTIMATED;
    }
    return written;
}

/* Shot tracers.
 *
 * The local character keeps its current ray in ShotArgsModel (0xF8) and the
 * resolved contacts in ShotResultModel (0x100). Results land a few ticks after
 * the shot, so a new TargetTickIndex is what ports one batch: the args origin
 * plus every ContactPosition in the result array. A batch with no contact is a
 * miss and falls back to a fixed ray along the stored direction.
 *
 * ShotResult is a value type (InstanceSize 0x54, header 0x10), so array stride
 * is 0x44 and ContactPosition sits at +0x18 unboxed. Capture runs with
 * the snapshot sampler; the render thread copies completed segments.
 */
#define RR_OFF_CHAR_SHOTARGS  0xF8u   /* BattleCharacterModel.ShotArgsModel    */
#define RR_OFF_CHAR_SHOTRES   0x100u  /* BattleCharacterModel.ShotResultModel  */
#define RR_OFF_ARGS_POS       0x10u   /* IPrimitiveData<Vector3> _position     */
#define RR_OFF_ARGS_DIR       0x18u   /* IPrimitiveData<Vector3> _direction    */
#define RR_OFF_RES_ARRAY      0x10u   /* ShotResult[]                          */
#define RR_OFF_RES_HAS        0x18u   /* bool HasResult                        */
#define RR_OFF_RES_TICK       0x20u   /* long TargetTickIndex                  */
#define RR_OFF_RES_COUNT      0x28u   /* int Count                             */
#define RR_SHOTRES_STRIDE     0x44u
#define RR_SHOTRES_HAS        0x00u
#define RR_SHOTRES_CONTACT    0x18u   /* Vector3 ContactPosition               */
#define RR_SHOTRES_DIRECTION  0x30u   /* Vector3 ShotDirection                 */
#define RR_SHOT_SEGMENTS      8       /* widest result set the client draws    */
#define RR_SHOT_FALLBACK_M    150.0f
#define RR_TRACER_CAP         128

static struct { uint64_t local, world; int64_t tick; int initialized; } g_tr_seen;
static SRWLOCK g_tr_lock = SRWLOCK_INIT;
static RR_TRACER g_tr_ring[RR_TRACER_CAP];
static DWORD     g_tr_born[RR_TRACER_CAP];
static int       g_tr_head;

/* NaN fails every comparison and inf fails the range, so one test covers both. */
static int tr_plausible(const RR_V3* v) {
    return fabsf(v->x) < 1e6f && fabsf(v->y) < 1e6f && fabsf(v->z) < 1e6f;
}

/* Vector3Data is 0x10 bytes wider than IntData/BoolData in this dump while the
 * generic base hides its instance layout, so both candidate value slots are
 * probed. The look direction is unit length, which tells the right slot apart;
 * the position only has to be finite and non-zero. */
#ifndef RR_INTERNAL
static int tr_read_vec(uint64_t prim, RR_V3* out, int unit) {
    static const uint32_t kOffset[] = { RR_OFF_PRIM_VALUE, 0x20u };
    for (int i = 0; i < 2; ++i) {
        RR_V3 v;
        if (!rr_read(prim + kOffset[i], &v, sizeof v) || !tr_plausible(&v)) continue;
        if (unit) {
            const float len2 = v.x * v.x + v.y * v.y + v.z * v.z;
            if (len2 < 0.25f || len2 > 2.25f) continue;
        } else if (v.x == 0.0f && v.y == 0.0f && v.z == 0.0f) {
            continue;
        }
        *out = v;
        return 1;
    }
    return 0;
}
#else
static int tr_read_args(uint64_t args, RR_V3* origin, RR_V3* direction) {
    typedef RR_V3* (*GET_VECTOR)(RR_V3*, uint64_t, void*);
    const GET_VECTOR get_pos = DYN_FN(DYN_SHOT_GET_POS, GET_VECTOR);
    const GET_VECTOR get_dir = DYN_FN(DYN_SHOT_GET_DIR, GET_VECTOR);
    if (!get_pos || !get_dir) return 0;
    __try {
        get_pos(origin, args, NULL);
        get_dir(direction, args, NULL);
        return tr_plausible(origin) && tr_plausible(direction);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}
#endif

#ifdef RR_INTERNAL
static SRWLOCK g_muzzle_lock = SRWLOCK_INIT;
static struct { uint64_t world, local; DWORD at; RR_V3 point; } g_muzzle;
static struct { uint64_t world, local; DWORD at; RR_V3 point; } g_rig_muzzle;

static int tr_weapon_height(const RR_V3* point, const RR_V3* feet) {
    const float dx = point->x-feet->x, dz = point->z-feet->z;
    const float height = point->y-feet->y;
    return tr_plausible(point) && height > .34f && height < 2.7f && dx*dx + dz*dz < 6.25f;
}

static void tracer_rig_muzzle(const RR_PLAYER* players, int count, uint64_t world) {
    g_rig_muzzle.at = 0;
    for (int i=0; i<count; ++i) {
        const RR_PLAYER* p = &players[i];
        if (p->local != RR_LOCAL_CONFIRMED || !p->full_rig || !p->valid) continue;
        const int joints[] = {RR_RIG_WEAPONE1_JNT, RR_RIG_R_ARM_3_JNT};
        for (int j=0; j<_countof(joints); ++j) {
            const float* bone = p->bone[joints[j]];
            const RR_V3 point = {bone[0], bone[1], bone[2]};
            if (!tr_weapon_height(&point, &p->pos)) continue;
            g_rig_muzzle.world = world;
            g_rig_muzzle.local = p->addr;
            g_rig_muzzle.point = point;
            g_rig_muzzle.at = GetTickCount();
            return;
        }
        return;
    }
}


static uint64_t local_character_view(uint64_t local) {
    const uint64_t updater = g_views_updater, battle = g_battle;
    if (!views_updater_valid(updater, battle) || rr_u64(battle + RR_OFF_BATTLE_WORLD) != g_world) return 0;
    uint64_t entries = 0;
    int n = 0, stride = 0;
    if (!u_dict(rr_u64(updater + RR_OFF_VIEWS_CHARACTERS), &n, &entries, &stride) ||
        n > 4096 || stride != 0x18) return 0;

    const int id = rr_i32(local + RR_OFF_CHAR_ID);
    for (int i=0; i<n; ++i) {
        const uint64_t entry = entries + (uint64_t)i*0x18;
        if (rr_i32(entry) < 0) continue;
        if (rr_i32(entry + 8) != id) continue;
        const uint64_t view = rr_u64(entry + 0x10);
        if (!u_is(view, "BattleCharacterEntityView") || !scene_alive_verified(view)) continue;
        return view;
    }
    return 0;
}

#include "rig/rr_local_model.inc"
#include "rig/rr_mat_chams.inc"

static void capture_muzzle(uint64_t world) {
    typedef uint64_t (*GET_CHILD)(uint64_t, uint64_t, unsigned char, void*);
    static uint64_t last_local, view, weapon_type;
    static DWORD view_at;
    const uint64_t local = sa_local();
    if (!local) return;
    const DWORD now = GetTickCount();
    if (local != last_local || !scene_alive(view) || now-view_at >= 250) {
        view = local_character_view(local);
        view_at = now;
        last_local = local;
    }
    if (!scene_alive(view)) return;
    if (!weapon_type) weapon_type = exact_scene_type("Battle", "Game.Battle.EntityModel.BattleCharacter.Weapon", "CharacterWeaponView");
    if (!weapon_type) weapon_type = scene_type("CharacterWeaponView");
    if (!weapon_type) return;
    const uint64_t position = rr_u64(local + RR_OFF_CHAR_TRANSFORM);
    RR_V3 feet;
    if (!rr_read(position + RR_OFF_CTM_X, &feet, sizeof feet)) return;
    const GET_CHILD get_child = DYN_FN(DYN_COMP_GET_CHILD, GET_CHILD);
    const SC_GET_POS tr_pos = DYN_FN(DYN_TR_GET_POS, SC_GET_POS);
    void* mi_get_child = (void*)rr_dyn_method_info(DYN_COMP_GET_CHILD);
    void* mi_tr_pos = (void*)rr_dyn_method_info(DYN_TR_GET_POS);
    if (!get_child || !mi_get_child || !tr_pos || !mi_tr_pos) return;
    const unsigned roots[] = {0x48, 0x88, 0x90};
    for (int i=0; i<_countof(roots); ++i) {
        const uint64_t root = rr_u64(view + roots[i]);
        if (!u_is(root, "Transform") || !scene_alive(root)) continue;
        const uint64_t weapon = get_child(root, weapon_type, 0, mi_get_child);
        const uint64_t muzzle = u_is(weapon, "CharacterWeaponView") ? rr_u64(weapon + 0x30) : 0;
        if (!u_is(muzzle, "Transform") || !scene_alive(muzzle)) continue;
        RR_V3 point;
        tr_pos(&point, muzzle, mi_tr_pos);
        if (!tr_weapon_height(&point, &feet)) continue;
        AcquireSRWLockExclusive(&g_muzzle_lock);
        g_muzzle.world = world;
        g_muzzle.local = local;
        g_muzzle.at = now;
        g_muzzle.point = point;
        ReleaseSRWLockExclusive(&g_muzzle_lock);
        return;
    }
}
#endif

static void tracer_push(const RR_V3* a, const RR_V3* b, int hit) {
    g_tr_ring[g_tr_head].a = *a;
    g_tr_ring[g_tr_head].b = *b;
    g_tr_ring[g_tr_head].hit = hit;
    g_tr_ring[g_tr_head].age_ms = 0;
    g_tr_born[g_tr_head] = timeGetTime();
    g_tr_head = (g_tr_head + 1) % RR_TRACER_CAP;
}

void game_update_tracers(int enabled) {
    static int was_enabled;
    if (!enabled && !was_enabled) return;
    was_enabled = enabled;
    const uint64_t local = sa_local();
    const uint64_t world = g_world;
    AcquireSRWLockExclusive(&g_tr_lock);
    if (!enabled || local != g_tr_seen.local || world != g_tr_seen.world) {
        memset(g_tr_born, 0, sizeof g_tr_born);
        g_tr_head = 0;
        g_tr_seen.local = local;
        g_tr_seen.world = world;
        g_tr_seen.initialized = 0;
    }
    const uint64_t res = enabled && local ? rr_u64(local + RR_OFF_CHAR_SHOTRES) : 0;
    if (!u_is(res, "ShotResultModel")) goto done;
    unsigned char has = 0;
    int64_t tick = 0;
    if (!rr_read(res + RR_OFF_RES_HAS, &has, 1) ||
        !rr_read(res + RR_OFF_RES_TICK, &tick, sizeof tick)) goto done;
    if (!g_tr_seen.initialized) {
        g_tr_seen.initialized = 1;
        g_tr_seen.tick = has ? tick : -1;
        goto done;
    }
    if (!has || tick == g_tr_seen.tick) goto done;

    const uint64_t args = rr_u64(local + RR_OFF_CHAR_SHOTARGS);
    if (!u_is(args, "ShotArgsModel")) goto done;
    RR_V3 origin, aim;
#ifdef RR_INTERNAL
    if (!tr_read_args(args, &origin, &aim)) goto done;
#else
    const uint64_t pos = rr_u64(args + RR_OFF_ARGS_POS);
    const uint64_t dir = rr_u64(args + RR_OFF_ARGS_DIR);
    if (!PL(pos) || !tr_read_vec(pos, &origin, 0)) goto done;
    if (!PL(dir) || !tr_read_vec(dir, &aim, 1)) goto done;
#endif

    const uint64_t arr = rr_u64(res + RR_OFF_RES_ARRAY);
    uint64_t data = 0;
    int len = PL(arr) ? u_array(arr, &data) : 0;
    int count = 0;
    if (!rr_read(res + RR_OFF_RES_COUNT, &count, sizeof count) || count < 0) count = 0;
    if (count > len) count = len;
    if (count > RR_SHOT_SEGMENTS) count = RR_SHOT_SEGMENTS;

    RR_V3 endpoints[RR_SHOT_SEGMENTS];
    int hits[RR_SHOT_SEGMENTS];
    int segs = 0;
    for (int i = 0; i < count; ++i) {
        const uint64_t ri = data + (uint64_t)i * RR_SHOTRES_STRIDE;
        unsigned char contact = 0;
        RR_V3 end;
        if (!rr_read(ri + RR_SHOTRES_HAS, &contact, 1) || contact > 1) continue;
        if (contact) {
            if (!rr_read(ri + RR_SHOTRES_CONTACT, &end, sizeof end)) continue;
        } else {
            RR_V3 dir;
            if (!rr_read(ri + RR_SHOTRES_DIRECTION, &dir, sizeof dir)) continue;
            const float norm = dir.x*dir.x + dir.y*dir.y + dir.z*dir.z;
            if (!(norm > 0.25f && norm < 2.25f)) continue;
            end = (RR_V3){origin.x + dir.x*RR_SHOT_FALLBACK_M, origin.y + dir.y*RR_SHOT_FALLBACK_M,
                          origin.z + dir.z*RR_SHOT_FALLBACK_M};
        }
        if (tr_plausible(&end)) {
            endpoints[segs] = end;
            hits[segs++] = contact;
        }
    }
    if (!segs) {
        RR_V3 end = { origin.x + aim.x * RR_SHOT_FALLBACK_M,
                      origin.y + aim.y * RR_SHOT_FALLBACK_M,
                      origin.z + aim.z * RR_SHOT_FALLBACK_M };
        const float norm = aim.x*aim.x + aim.y*aim.y + aim.z*aim.z;
        if (norm > 0.25f && norm < 2.25f && tr_plausible(&end)) {
            endpoints[segs] = end;
            hits[segs++] = 0;
        }
    }
    int64_t latest_tick;
    if (world == g_world && rr_read(res + RR_OFF_RES_TICK, &latest_tick, sizeof latest_tick) &&
        latest_tick == tick && segs) {
#ifdef RR_INTERNAL
        int have_muzzle = 0;
        const DWORD now = GetTickCount();
        if (TryAcquireSRWLockShared(&g_muzzle_lock)) {
            if (g_muzzle.world == world && g_muzzle.local == local && now-g_muzzle.at <= 60) {
                origin = g_muzzle.point;
                have_muzzle = 1;
            }
            ReleaseSRWLockShared(&g_muzzle_lock);
        }
        if (!have_muzzle && g_rig_muzzle.at && g_rig_muzzle.world == world &&
            g_rig_muzzle.local == local && now-g_rig_muzzle.at <= 60) {
            origin = g_rig_muzzle.point;
            const float len = hypotf(hypotf(aim.x, aim.z), aim.y);
            if (len > .5f && len < 1.5f) {
                origin.x += aim.x/len*.15f;
                origin.y += aim.y/len*.15f;
                origin.z += aim.z/len*.15f;
            }
            have_muzzle = 1;
        }
        if (!have_muzzle) goto done;
#endif
        g_tr_seen.tick = tick;
        for (int i = 0; i < segs; ++i) tracer_push(&origin, &endpoints[i], hits[i]);
    }
done:
    ReleaseSRWLockExclusive(&g_tr_lock);
}

int game_tracers(RR_TRACER* out, int max, uint32_t life_ms) {
    if (!out || max <= 0) return 0;
    if (!life_ms) life_ms = 600;
    if (!TryAcquireSRWLockShared(&g_tr_lock)) return 0;
    const DWORD now = timeGetTime();
    int n = 0;
    /* Newest first. The ring is chronological, so the first expired slot also
       ends the walk; unused slots carry birth 0 and expire immediately. */
    for (int k = 1; k <= RR_TRACER_CAP && n < max; ++k) {
        const int i = (g_tr_head - k + RR_TRACER_CAP) % RR_TRACER_CAP;
        const uint32_t age = (uint32_t)(now - g_tr_born[i]);
        if (!g_tr_born[i] || age >= life_ms) break;
        out[n] = g_tr_ring[i];
        out[n].age_ms = age;
        ++n;
    }
    ReleaseSRWLockShared(&g_tr_lock);
    return n;
}

typedef struct {
    uint64_t world, model;
    int period;
    int64_t server, simulated, player;
} FRAME_CLOCK;
static int read_frame_clock(FRAME_CLOCK* clock) {
    memset(clock, 0, sizeof(*clock));
    uint64_t world = (uint64_t)InterlockedCompareExchange64(&g_time_world, 0, 0);
    uint64_t model = (uint64_t)InterlockedCompareExchange64(&g_time_model, 0, 0);
    if (!world || world != g_world || !u_is(model, "TimeModel")) return 0;
    unsigned char fields[0x68];
    if (!rr_read(model + 0x10, fields, sizeof(fields))) return 0;
    uint64_t simulated, player;
    memcpy(&clock->period, fields, 4);
    memcpy(&simulated, fields + 0x50, 8);
    memcpy(&player, fields + 0x58, 8);
    memcpy(&clock->server, fields + 0x60, 8);
    if (clock->period < 1 || clock->period > 1000 ||
        !u_is(simulated, "SetNow") || !u_is(player, "SetNow") ||
        !rr_read(simulated + 0x10, &clock->simulated, 8) ||
        !rr_read(player + 0x10, &clock->player, 8) || world != g_world) return 0;
    clock->world = world;
    clock->model = model;
    InterlockedExchange(&g_tick_period, clock->period);
    return 1;
}

static int frame_clock_changed(const FRAME_CLOCK* a, const FRAME_CLOCK* b) {
    return a->world != b->world || a->model != b->model || a->period != b->period ||
           a->server != b->server || a->simulated != b->simulated || a->player != b->player;
}

int game_snapshot(RR_PLAYER* out, int max, RR_CAMERA* cam) {
    static DWORD last_clock_poll;
#ifdef RR_INTERNAL
    static volatile LONG gs_enter_once, gs_read_once, gs_exit_once;
    if (InterlockedExchange(&gs_enter_once, 1) == 0) rr_int_trace("snap: fn enter");
#endif
    const BR_Config* cfg = br_get();
    DWORD now = timeGetTime();
    if (!last_clock_poll || now - last_clock_poll >= 1000u) {
        FRAME_CLOCK fc;
        last_clock_poll = now;
        if (!read_frame_clock(&fc)) InterlockedExchange(&g_tick_period, 0);
    }
    g_pose_clock_changed = 0;
    int count = snapshot_read(out, max, cam);
#ifdef RR_INTERNAL
    if (InterlockedExchange(&gs_read_once, 1) == 0) rr_int_trace("snap: fn snapshot_read ok");
    if (cfg->show_tracers || cfg->show_hitmarker || cfg->tracer_impact_ring) tracer_rig_muzzle(out, count, g_world);
#endif
    game_update_tracers(cfg->show_tracers || cfg->show_hitmarker || cfg->tracer_impact_ring);
#ifdef RR_INTERNAL
    if (InterlockedExchange(&gs_exit_once, 1) == 0) rr_int_trace("snap: fn exit");
#endif
    return count;
}

/* Project. */

/* Match Unity Camera::UpdateGateFit + PhysicalProperties projection so
 * Cinemachine LensShift and ultrawide GateFit match the rendered frame. */
static int cam_projection(const RR_CAMERA* cam, int w, int h,
                          float* tan_half_y, float* shift_x, float* shift_y) {
    float t = tanf(cam->fov * 3.14159265f / 360.0f);
    if (!isfinite(t) || fabsf(t) < 1e-6f) return 0;
    float sx = 0.0f, sy = 0.0f;
    if (cam->physical_cam) {
        sx = cam->lens_shift_x;
        sy = cam->lens_shift_y;
        if (cam->sensor_x > 1e-4f && cam->sensor_y > 1e-4f && w > 0 && h > 0 && cam->gate_fit != 0) {
            float film_aspect = cam->sensor_x / cam->sensor_y;
            float aspect = (float)w / (float)h;
            float ratio = aspect / film_aspect;
            if ((cam->gate_fit == 3 && ratio > 1.0f) ||
                (cam->gate_fit == 4 && ratio < 1.0f) ||
                cam->gate_fit == 2) {
                sy *= ratio;
                t /= ratio;
            } else {
                sx /= ratio;
            }
        }
    }
    if (!isfinite(t) || fabsf(t) < 1e-6f || !isfinite(sx) || !isfinite(sy)) return 0;
    *tan_half_y = t;
    *shift_x = sx;
    *shift_y = sy;
    return 1;
}

int game_w2s(const RR_CAMERA* cam, const RR_V3* world, int w, int h,
             float* sx, float* sy) {
    if (!cam || !cam->valid || !world) return 0;

    float fx = cam->fwd.x, fy = cam->fwd.y, fz = cam->fwd.z;
    float fl = sqrtf(fx * fx + fy * fy + fz * fz);
    if (fl < 1e-6f) return 0;
    fx /= fl; fy /= fl; fz /= fl;

    /* Prefer the camera's own basis (+0x48 right, +0x54 up): deriving it from
     * world up ignores camera roll and skews markers when the view tilts. */
    float rx = cam->right.x, ry = cam->right.y, rz = cam->right.z;
    float rl = sqrtf(rx * rx + ry * ry + rz * rz);
    float vx = cam->up.x, vy = cam->up.y, vz = cam->up.z;
    float vl = sqrtf(vx * vx + vy * vy + vz * vz);
    if (rl < 0.5f || rl > 1.5f || vl < 0.5f || vl > 1.5f) {
        const float ux = 0.0f, uy = 1.0f, uz = 0.0f;
        rx = uy * fz - uz * fy;
        ry = uz * fx - ux * fz;
        rz = ux * fy - uy * fx;
        rl = sqrtf(rx * rx + ry * ry + rz * rz);
        if (rl < 1e-4f) { rx = 1.0f; ry = 0.0f; rz = 0.0f; rl = 1.0f; }
        vx = fy * rz - fz * ry;
        vy = fz * rx - fx * rz;
        vz = fx * ry - fy * rx;
        vl = sqrtf(vx * vx + vy * vy + vz * vz);
        if (vl < 1e-4f) vl = 1.0f;
    }
    rx /= rl; ry /= rl; rz /= rl;
    vx /= vl; vy /= vl; vz /= vl;

    float dx = world->x - cam->pos.x;
    float dy = world->y - cam->pos.y;
    float dz = world->z - cam->pos.z;
    float cx = dx * rx + dy * ry + dz * rz;
    float cy = dx * vx + dy * vy + dz * vz;
    float cz = dx * fx + dy * fy + dz * fz;

    if (cz <= 0.05f) return 0;

    float aspect = (h > 0) ? (float)w / (float)h : 1.7778f;
    float tan_half = 0.0f, shift_x = 0.0f, shift_y = 0.0f;
    if (!cam_projection(cam, w, h, &tan_half, &shift_x, &shift_y)) return 0;
    float ndc_x = (cx / cz) / (tan_half * aspect) - 2.0f * shift_x;
    float ndc_y = (cy / cz) / tan_half - 2.0f * shift_y;

    if (sx) *sx = (ndc_x * 0.5f + 0.5f) * (float)w;
    if (sy) *sy = (0.5f - ndc_y * 0.5f) * (float)h;
    return (ndc_x > -1.2f && ndc_x < 1.2f && ndc_y > -1.2f && ndc_y < 1.2f) ? 1 : 0;
}

/* Normalize the camera and compute the lens once per mesh projection
 * batch instead of repeating square roots and tanf for every vertex.
 */
void game_w2s_many(const RR_CAMERA* cam, const RR_V3* world, int count, int w, int h, float* xy) {
    if (!world || !xy || count<=0) return;
    for (int i=0;i<count;++i) xy[i*2]=xy[i*2+1]=NAN;
    if (!cam || !cam->valid || w<=0 || h<=0) return;
    float fx=cam->fwd.x,fy=cam->fwd.y,fz=cam->fwd.z;
    float fl=sqrtf(fx*fx+fy*fy+fz*fz); if (fl<1e-6f || !isfinite(fl)) return;
    fx/=fl;fy/=fl;fz/=fl;
    float rx=cam->right.x,ry=cam->right.y,rz=cam->right.z,rl=sqrtf(rx*rx+ry*ry+rz*rz);
    float ux=cam->up.x,uy=cam->up.y,uz=cam->up.z,ul=sqrtf(ux*ux+uy*uy+uz*uz);
    if (rl<0.5f || rl>1.5f || ul<0.5f || ul>1.5f) {
        rx=fz;ry=0;rz=-fx;rl=sqrtf(rx*rx+rz*rz);
        if (rl<1e-4f) { rx=1;ry=rz=0;rl=1; }
        ux=fy*rz-fz*ry;uy=fz*rx-fx*rz;uz=fx*ry-fy*rx;
        ul=sqrtf(ux*ux+uy*uy+uz*uz);if(ul<1e-4f)ul=1;
    }
    rx/=rl;ry/=rl;rz/=rl;ux/=ul;uy/=ul;uz/=ul;
    float t = 0.0f, shift_x = 0.0f, shift_y = 0.0f;
    if (!cam_projection(cam, w, h, &t, &shift_x, &shift_y)) return;
    float px=(float)h*0.5f/t,py=px;
    float ox=(float)w*(0.5f-shift_x), oy=(float)h*(0.5f+shift_y);
    for (int i=0;i<count;++i) {
        float dx=world[i].x-cam->pos.x,dy=world[i].y-cam->pos.y,dz=world[i].z-cam->pos.z;
        float depth=dx*fx+dy*fy+dz*fz;
        if (!isfinite(depth) || depth<=0.05f) continue;
        float x=(dx*rx+dy*ry+dz*rz)/depth, y=(dx*ux+dy*uy+dz*uz)/depth;
        if (isfinite(x) && isfinite(y)) { xy[2*i]=ox+x*px; xy[2*i+1]=oy-y*py; }
    }
}





















































