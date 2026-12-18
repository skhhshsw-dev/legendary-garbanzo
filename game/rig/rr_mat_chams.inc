/* Native Unity material chams for enemies, local body, held weapons, and vehicles.
 * Runs on Unity's camera thread via camera_late_update so all IL2CPP/Renderer calls stay thread-safe. */

typedef void (*MC_SET_INT)(uint64_t, uint64_t, int, void*);
typedef void (*MC_SET_FLOAT)(uint64_t, uint64_t, float, void*);
typedef void (*MC_SET_COLOR)(uint64_t, uint64_t, const RR_Q4*, void*);
typedef void (*MC_SET_TEX)(uint64_t, uint64_t, uint64_t, void*);
typedef void (*MC_ENABLE_KW)(uint64_t, uint64_t, void*);
typedef void (*MC_SET_TAG)(uint64_t, uint64_t, uint64_t, void*);
typedef unsigned char (*MC_HAS_PROP)(uint64_t, uint64_t, void*);
typedef unsigned char (*MC_GET_BOOL)(uint64_t, void*);
typedef void (*MC_SET_BOOL)(uint64_t, unsigned char, void*);
typedef uint64_t (*MC_GET_CHILDREN)(uint64_t, uint64_t, unsigned char, void*);

typedef uint64_t (*MC_INSTANTIATE)(uint64_t, void*);
typedef uint64_t (*MC_GET_INDICES)(uint64_t, int, void*);
typedef void (*MC_SET_INDICES)(uint64_t, uint64_t, int, int, void*);
typedef int (*MC_GET_SUBMESH_INT)(uint64_t, int, void*);

enum {
    MC_ROLE_ENEMY   = 1,
    MC_ROLE_LOCAL   = 2,
    MC_ROLE_GUN     = 3,
    MC_ROLE_VEHICLE = 4,
    MC_ROLE_KNOCKED = 5,
    MC_ROLE_DEAD    = 6,
};

typedef struct {
    uint64_t  renderer;
    uint64_t  applied_mat;
    uint64_t  applied_wire_mesh;
    uintptr_t renderer_h;
    uintptr_t orig_mats_h;
    uintptr_t mesh_comp_h;
    uintptr_t orig_mesh_h;
    uint64_t  view;
    int       role;
    int       mesh_is_skinned;
    int       orig_enabled;
    int       orig_shadow;
    DWORD     verified_at;
} MC_RECORD;

#define MC_MAX_RECORDS 8192
#define MC_HASH_SIZE 16384
#define MC_HASH_MASK (MC_HASH_SIZE - 1)
#define MC_MAX_OCCLUDEES 1024
#define MC_MAX_SEEN_VIEWS 1024
#define MC_SEEN_HASH_SIZE 2048
#define MC_SEEN_HASH_MASK (MC_SEEN_HASH_SIZE - 1)
#define MC_VIEW_TTL_MS 20000u
#define MC_MAX_WIRE_MESHES 1536
#define MC_MAX_UNREADABLE 1024
typedef struct {
    uint64_t view;
    int      role;
    uint64_t mat;
    int      xray;
    int      wire;
    uint8_t  occ_done;
    DWORD    at;
} MC_SEEN_VIEW;

typedef struct {
    uint64_t  orig_ptr;
    uint64_t  wire_ptr;
    uintptr_t orig_h;
    uintptr_t wire_h;
} MC_WIRE_ENTRY;

static MC_RECORD     mc_records[MC_MAX_RECORDS];
static int           mc_record_count;
static uint64_t      mc_rend_keys[MC_HASH_SIZE];
static int           mc_rend_vals[MC_HASH_SIZE];
static int           mc_rend_tombstones;
static MC_SEEN_VIEW  mc_seen_views[MC_MAX_SEEN_VIEWS];
static int           mc_seen_count;
static uint64_t      mc_seen_keys[MC_SEEN_HASH_SIZE];
static int           mc_seen_vals[MC_SEEN_HASH_SIZE];
static int           mc_seen_tombstones;
static MC_WIRE_ENTRY mc_wire_meshes[MC_MAX_WIRE_MESHES];
static int           mc_wire_mesh_count;
static uint64_t      mc_unreadable_meshes[MC_MAX_UNREADABLE];
static int           mc_unreadable_count;
static uintptr_t     mc_mat_h[7];
static uint32_t      mc_mat_sig[7];
static uint32_t      mc_mat_state[7];
static int           mc_mat_kind[7];
static uintptr_t     mc_wtex_mat_h[7];
static uint32_t      mc_wtex_mat_sig[7];
static uint32_t      mc_wtex_mat_state[7];
static int           mc_wtex_mat_kind[7];
static uintptr_t     mc_arr_h[7][17];
static uint64_t      mc_arr_mat[7][17];
static uintptr_t     mc_wire_tex_h;
static unsigned      mc_generation;
static uintptr_t     mc_occludees[MC_MAX_OCCLUDEES];
static int           mc_occludee_count;
static uint64_t      g_mc_gun_last_view;
static uint64_t      g_mc_gun_last_wv;
static uint64_t      g_mc_gun_last_mat;
static int           g_mc_gun_last_xray;
static DWORD         g_mc_gun_last_at;

static uint32_t mc_ptr_hash(uint64_t p) {
    uint64_t x = p * 0x9E3779B97F4A7C15ULL;
    x ^= x >> 32;
    return (uint32_t)(x ^ (x >> 17));
}

static void mc_hash_rebuild(void) {
    memset(mc_rend_keys, 0, sizeof(mc_rend_keys));
    mc_rend_tombstones = 0;
    for (int i = 0; i < mc_record_count; ++i) {
        const uint64_t k = mc_records[i].renderer;
        if (k <= 1ULL) continue;
        uint32_t slot = mc_ptr_hash(k) & MC_HASH_MASK;
        while (mc_rend_keys[slot] > 1ULL) slot = (slot + 1u) & MC_HASH_MASK;
        mc_rend_keys[slot] = k;
        mc_rend_vals[slot] = i;
    }
}

static void mc_hash_set(uint64_t r, int idx) {
    if (r <= 1ULL) return;
    if (mc_rend_tombstones > 2048) mc_hash_rebuild();
    uint32_t slot = mc_ptr_hash(r) & MC_HASH_MASK;
    uint32_t first_tomb = UINT32_MAX;
    for (;;) {
        const uint64_t k = mc_rend_keys[slot];
        if (k == 0) {
            const uint32_t dst = (first_tomb != UINT32_MAX) ? first_tomb : slot;
            if (mc_rend_keys[dst] == 1ULL && mc_rend_tombstones > 0) --mc_rend_tombstones;
            mc_rend_keys[dst] = r;
            mc_rend_vals[dst] = idx;
            return;
        }
        if (k == r) {
            mc_rend_vals[slot] = idx;
            return;
        }
        if (k == 1ULL && first_tomb == UINT32_MAX) first_tomb = slot;
        slot = (slot + 1u) & MC_HASH_MASK;
    }
}

static void mc_hash_del(uint64_t r) {
    if (r <= 1ULL) return;
    uint32_t slot = mc_ptr_hash(r) & MC_HASH_MASK;
    for (;;) {
        const uint64_t k = mc_rend_keys[slot];
        if (k == 0) return;
        if (k == r) {
            mc_rend_keys[slot] = 1ULL;
            ++mc_rend_tombstones;
            return;
        }
        slot = (slot + 1u) & MC_HASH_MASK;
    }
}

static void mc_seen_rebuild(void) {
    memset(mc_seen_keys, 0, sizeof(mc_seen_keys));
    mc_seen_tombstones = 0;
    for (int i = 0; i < mc_seen_count; ++i) {
        const uint64_t k = mc_seen_views[i].view;
        if (k <= 1ULL) continue;
        uint32_t slot = mc_ptr_hash(k) & MC_SEEN_HASH_MASK;
        while (mc_seen_keys[slot] > 1ULL) slot = (slot + 1u) & MC_SEEN_HASH_MASK;
        mc_seen_keys[slot] = k;
        mc_seen_vals[slot] = i;
    }
}

static int mc_seen_find(uint64_t view) {
    if (view <= 1ULL) return -1;
    uint32_t slot = mc_ptr_hash(view) & MC_SEEN_HASH_MASK;
    for (int probe = 0; probe < MC_SEEN_HASH_SIZE; ++probe) {
        const uint64_t k = mc_seen_keys[slot];
        if (k == 0) return -1;
        if (k == view) return mc_seen_vals[slot];
        slot = (slot + 1u) & MC_SEEN_HASH_MASK;
    }
    return -1;
}

static void mc_seen_set(uint64_t view, int idx) {
    if (view <= 1ULL) return;
    if (mc_seen_tombstones > 256) mc_seen_rebuild();
    uint32_t slot = mc_ptr_hash(view) & MC_SEEN_HASH_MASK;
    uint32_t first_tomb = UINT32_MAX;
    for (;;) {
        const uint64_t k = mc_seen_keys[slot];
        if (k == 0) {
            const uint32_t dst = (first_tomb != UINT32_MAX) ? first_tomb : slot;
            if (mc_seen_keys[dst] == 1ULL && mc_seen_tombstones > 0) --mc_seen_tombstones;
            mc_seen_keys[dst] = view;
            mc_seen_vals[dst] = idx;
            return;
        }
        if (k == view) {
            mc_seen_vals[slot] = idx;
            return;
        }
        if (k == 1ULL && first_tomb == UINT32_MAX) first_tomb = slot;
        slot = (slot + 1u) & MC_SEEN_HASH_MASK;
    }
}

static void mc_views_clear_all(void) {
    mc_seen_count = 0;
    memset(mc_seen_keys, 0, sizeof(mc_seen_keys));
    mc_seen_tombstones = 0;
    g_mc_gun_last_view = 0;
    g_mc_gun_last_wv = 0;
    g_mc_gun_last_mat = 0;
    g_mc_gun_last_xray = 0;
    g_mc_gun_last_at = 0;
}

static void mc_view_forget(uint64_t view) {
    const int idx = mc_seen_find(view);
    if (idx < 0) return;
    uint32_t slot = mc_ptr_hash(view) & MC_SEEN_HASH_MASK;
    while (mc_seen_keys[slot] != 0) {
        if (mc_seen_keys[slot] == view) {
            mc_seen_keys[slot] = 1ULL;
            ++mc_seen_tombstones;
            break;
        }
        slot = (slot + 1u) & MC_SEEN_HASH_MASK;
    }
    const int last = --mc_seen_count;
    if (idx != last) {
        mc_seen_views[idx] = mc_seen_views[last];
        mc_seen_set(mc_seen_views[idx].view, idx);
    }
}

static int mc_view_seen_recent(uint64_t view, int role, uint64_t mat, int xray, int wire, DWORD now) {
    const int i = mc_seen_find(view);
    if (i < 0) return 0;
    return mc_seen_views[i].role == role &&
           mc_seen_views[i].mat == mat &&
           mc_seen_views[i].xray == xray &&
           mc_seen_views[i].wire == wire &&
           (now - mc_seen_views[i].at) < MC_VIEW_TTL_MS;
}

static int mc_view_occ_done(uint64_t view) {
    const int i = mc_seen_find(view);
    return (i >= 0) ? (mc_seen_views[i].occ_done != 0) : 0;
}

static void mc_view_mark_seen(uint64_t view, int role, uint64_t mat, int xray, int wire, int occ_done, DWORD now) {
    /* Stagger expiry up to ~6s backward so views never expire together in one spike. */
    const DWORD stagger = (DWORD)(((view >> 4) & 0xFFu) * 23u);
    const DWORD stamped = (now > stagger) ? (now - stagger) : now;
    int i = mc_seen_find(view);
    if (i >= 0) {
        mc_seen_views[i].role = role;
        mc_seen_views[i].mat = mat;
        mc_seen_views[i].xray = xray;
        mc_seen_views[i].wire = wire;
        if (occ_done) mc_seen_views[i].occ_done = 1;
        mc_seen_views[i].at = stamped;
        return;
    }
    if (mc_seen_count < MC_MAX_SEEN_VIEWS) {
        i = mc_seen_count++;
        mc_seen_views[i].view = view;
        mc_seen_views[i].role = role;
        mc_seen_views[i].mat = mat;
        mc_seen_views[i].xray = xray;
        mc_seen_views[i].wire = wire;
        mc_seen_views[i].occ_done = occ_done ? 1 : 0;
        mc_seen_views[i].at = stamped;
        mc_seen_set(view, i);
    }
}

static int mc_is_enemy_role(int role) {
    return role == MC_ROLE_ENEMY || role == MC_ROLE_KNOCKED || role == MC_ROLE_DEAD;
}

static int mc_ensure_api(void) {
    if (lm_new_object && lm_new_array && lm_string && lm_hold && lm_target && lm_free) return 1;
    HMODULE assembly = (HMODULE)(uintptr_t)g_module;
    if (!assembly) return 0;
    lm_new_object = (LM_NEW_OBJECT)GetProcAddress(assembly, "il2cpp_object_new");
    lm_new_array = (LM_NEW_ARRAY)GetProcAddress(assembly, "il2cpp_array_new");
    lm_string = (LM_STRING)GetProcAddress(assembly, "il2cpp_string_new");
    lm_hold = (LM_HOLD)GetProcAddress(assembly, "il2cpp_gchandle_new");
    lm_target = (LM_TARGET)GetProcAddress(assembly, "il2cpp_gchandle_get_target");
    lm_free = (LM_FREE)GetProcAddress(assembly, "il2cpp_gchandle_free");
    return lm_new_object && lm_new_array && lm_string && lm_hold && lm_target && lm_free;
}

static uint64_t mc_comp_go(SC_GET_REF comp_go, uint64_t comp, void* mi_comp_go) {
    if (!comp_go || !mi_comp_go || !scene_alive_verified(comp)) return 0;
    const uint64_t go = comp_go(comp, mi_comp_go);
    return scene_alive(go) ? go : 0;
}

static uint64_t mc_renderer_type(void) {
    static uintptr_t h;
    return lm_pinned_type(&h, "Renderer");
}

static uint64_t mc_mesh_filter_type(void) {
    static uintptr_t h;
    return lm_pinned_type(&h, "MeshFilter");
}

static uint64_t mc_pinned_exact_type(uintptr_t* cache_h, const char* asm_name, const char* ns, const char* name) {
    if (*cache_h && lm_target) {
        const uint64_t obj = lm_target(*cache_h);
        if (PL(obj)) return obj;
        if (lm_free) lm_free(*cache_h);
        *cache_h = 0;
    }
    HMODULE assembly = (HMODULE)(uintptr_t)g_module;
    typedef uint64_t (*TYPE_FN)(uint64_t);
    const TYPE_FN class_type = assembly ? (TYPE_FN)GetProcAddress(assembly, "il2cpp_class_get_type") : NULL;
    const TYPE_FN type_object = assembly ? (TYPE_FN)GetProcAddress(assembly, "il2cpp_type_get_object") : NULL;
    const uint64_t klass = lm_class(asm_name, ns, name);
    const uint64_t t = (klass && class_type && type_object) ? type_object(class_type(klass)) : 0;
    if (t && lm_hold) *cache_h = lm_hold(t, 0);
    return t;
}

static uint64_t mc_weapon_view_type(void) {
    static uintptr_t h;
    return mc_pinned_exact_type(&h, "Battle", "Game.Battle.EntityModel.BattleCharacter.Weapon", "CharacterWeaponView");
}

static uint64_t mc_occludee_type(void) {
    static uintptr_t h;
    return mc_pinned_exact_type(&h, "SoftwareOcclusionCulling", "Utils.SoftwareOcclusionCulling", "SoftwareOcclusionDynamicOccludee");
}

static uint64_t mc_material_class(void) {
    static uint64_t k;
    if (!k) k = lm_class("UnityEngine.CoreModule", "UnityEngine", "Material");
    return k;
}

static const char* mc_str_keys[64];
static uintptr_t mc_str_handles[64];
static int mc_str_count;

static uint64_t mc_cstr(const char* s) {
    if (!s || !*s) return 0;
    for (int i = 0; i < mc_str_count; ++i) {
        if (mc_str_keys[i] == s || !strcmp(mc_str_keys[i], s)) {
            const uint64_t obj = mc_str_handles[i] ? lm_target(mc_str_handles[i]) : 0;
            if (PL(obj)) return obj;
            const uint64_t fresh = lm_string ? lm_string(s) : 0;
            if (PL(fresh) && lm_hold) {
                if (mc_str_handles[i] && lm_free) lm_free(mc_str_handles[i]);
                mc_str_handles[i] = lm_hold(fresh, 0);
                return fresh;
            }
            return 0;
        }
    }
    const uint64_t fresh = lm_string ? lm_string(s) : 0;
    if (!PL(fresh)) return 0;
    if (mc_str_count < (int)_countof(mc_str_keys) && lm_hold) {
        const uintptr_t h = lm_hold(fresh, 0);
        if (h) {
            mc_str_keys[mc_str_count] = s;
            mc_str_handles[mc_str_count] = h;
            ++mc_str_count;
        }
    }
    return fresh;
}

static uint64_t mc_white_texture(void) {
    const SC_GET_OBJ get_white = DYN_FN(DYN_TEX2D_WHITE, SC_GET_OBJ);
    void* mi = (void*)rr_dyn_method_info(DYN_TEX2D_WHITE);
    return (get_white && mi) ? get_white(mi) : 0;
}

static int mc_ci_contains(const char* hay, const char* needle) {
    if (!hay || !*hay || !needle || !*needle) return 0;
    const size_t nlen = strlen(needle);
    for (const char* p = hay; *p; ++p) {
        size_t k = 0;
        while (k < nlen && p[k]) {
            unsigned char ca = (unsigned char)p[k];
            unsigned char cb = (unsigned char)needle[k];
            if (ca >= 'A' && ca <= 'Z') ca += 'a' - 'A';
            if (cb >= 'A' && cb <= 'Z') cb += 'a' - 'A';
            if (ca != cb) break;
            ++k;
        }
        if (k == nlen) return 1;
    }
    return 0;
}

static int mc_object_name(uint64_t obj, char* out, size_t cap) {
    if (!out || !cap) return 0;
    out[0] = 0;
    if (!scene_alive(obj)) return 0;
    const SC_GET_REF get_name = DYN_FN(DYN_OBJ_GET_NAME, SC_GET_REF);
    void* mi = (void*)rr_dyn_method_info(DYN_OBJ_GET_NAME);
    if (!get_name || !mi) return 0;
    const uint64_t s = get_name(obj, mi);
    return PL(s) && u_string(s, out, cap) > 0;
}

static int mc_go_active(uint64_t go) {
    if (!scene_alive(go)) return 0;
    const MC_GET_BOOL active_hier = DYN_FN(DYN_GO_ACTIVE_HIER, MC_GET_BOOL);
    void* mi = (void*)rr_dyn_method_info(DYN_GO_ACTIVE_HIER);
    return (active_hier && mi) ? (active_hier(go, mi) != 0) : 1;
}

static uint64_t mc_probe_shader(const char* name, int require_ztest_prop) {
    const SC_GET_REF find_sh = DYN_FN(DYN_SHADER_FIND, SC_GET_REF);
    void* mi_find = (void*)rr_dyn_method_info(DYN_SHADER_FIND);
    const uint64_t s_name = mc_cstr(name);
    if (!find_sh || !mi_find || !s_name) return 0;
    const uint64_t sh = find_sh(s_name, mi_find);
    if (!scene_alive(sh)) return 0;
    if (!require_ztest_prop) return sh;
    const uint64_t klass = mc_material_class();
    const SC_SET_REF mat_ctor = DYN_FN(DYN_MAT_CTOR_SHADER, SC_SET_REF);
    void* mi_ctor = (void*)rr_dyn_method_info(DYN_MAT_CTOR_SHADER);
    const MC_HAS_PROP has_prop = DYN_FN(DYN_MAT_HAS_PROP, MC_HAS_PROP);
    void* mi_has = (void*)rr_dyn_method_info(DYN_MAT_HAS_PROP);
    const uint64_t s_ztest = mc_cstr("_ZTest");
    if (!klass || !mat_ctor || !mi_ctor || !has_prop || !mi_has || !s_ztest) return sh;
    const uint64_t probe = lm_new_object(klass);
    if (!probe) return 0;
    mat_ctor(probe, sh, mi_ctor);
    if (!scene_alive(probe)) return 0;
    return has_prop(probe, s_ztest, mi_has) ? sh : 0;
}

static uint64_t mc_shader(int ztest_always, int want_textured, int want_lit, int* kind_out) {
    static uintptr_t h_colored, h_gui, h_urp, h_lit;
    static int tested_colored, tested_gui, tested_urp, tested_lit;
    static int logged;

    if (want_lit && !ztest_always && !want_textured) {
        uint64_t lit = h_lit ? lm_target(h_lit) : 0;
        if (!scene_alive(lit) && !tested_lit) {
            tested_lit = 1;
            lit = mc_probe_shader("Universal Render Pipeline/Lit", 0);
            if (scene_alive(lit)) h_lit = lm_hold(lit, 0);
        }
        if (scene_alive(lit)) {
            *kind_out = 4;
            return lit;
        }
    }

    if (!want_textured) {
        uint64_t colored = h_colored ? lm_target(h_colored) : 0;
        if (!scene_alive(colored) && !tested_colored) {
            tested_colored = 1;
            colored = mc_probe_shader("Hidden/Internal-Colored", 1);
            if (scene_alive(colored)) h_colored = lm_hold(colored, 0);
        }
        if (scene_alive(colored)) {
            if (!logged) {
                logged = 1;
                rr_int_log("chams > shader=Hidden/Internal-Colored (ZTest prop ok)");
            }
            *kind_out = 1;
            return colored;
        }
    }

    if (ztest_always || want_textured) {
        uint64_t gui = h_gui ? lm_target(h_gui) : 0;
        if (!scene_alive(gui) && !tested_gui) {
            tested_gui = 1;
            gui = mc_probe_shader("GUI/Text Shader", 0);
            if (scene_alive(gui)) h_gui = lm_hold(gui, 0);
        }
        if (scene_alive(gui) && (ztest_always || want_textured)) {
            if (!logged && !want_textured) {
                logged = 1;
                rr_int_log("chams > xray fallback shader=GUI/Text Shader");
            }
            *kind_out = 3;
            return gui;
        }
    }

    uint64_t urp = h_urp ? lm_target(h_urp) : 0;
    if (!scene_alive(urp) && !tested_urp) {
        tested_urp = 1;
        urp = mc_probe_shader("Universal Render Pipeline/Unlit", 0);
        if (scene_alive(urp)) h_urp = lm_hold(urp, 0);
    }
    if (!logged && scene_alive(urp) && !want_textured) {
        logged = 1;
        rr_int_log("chams > shader=URP/Unlit (xray=%d)", ztest_always);
    }
    *kind_out = scene_alive(urp) ? 2 : 0;
    return scene_alive(urp) ? urp : 0;
}

typedef struct {
    float r, g, b, a;
    float er, eg, eb;
    float metallic;
    float smoothness;
    int   additive;
    int   opaque_solid;
    int   want_lit;
    uint32_t color_sig;
    uint32_t state_sig;
} MC_MAT_VAL;

static uint32_t mc_pack_u8_hdr(float r, float g, float b, float a) {
    unsigned ri = (unsigned)(r < 0.0f ? 0 : (r > 5.0f ? 255 : (r * 51.0f + 0.5f)));
    unsigned gi = (unsigned)(g < 0.0f ? 0 : (g > 5.0f ? 255 : (g * 51.0f + 0.5f)));
    unsigned bi = (unsigned)(b < 0.0f ? 0 : (b > 5.0f ? 255 : (b * 51.0f + 0.5f)));
    unsigned ai = (unsigned)(a < 0.0f ? 0 : (a > 1.0f ? 255 : (a * 255.0f + 0.5f)));
    return (ai << 24) | (ri << 16) | (gi << 8) | bi;
}

static void mc_hsv_to_rgb(float h, float s, float v, float* r, float* g, float* b) {
    h = h - floorf(h);
    const float h6 = h * 6.0f;
    const int sector = (int)h6;
    const float f = h6 - (float)sector;
    const float p = v * (1.0f - s);
    const float q = v * (1.0f - s * f);
    const float t = v * (1.0f - s * (1.0f - f));
    switch (sector % 6) {
        case 0: *r = v; *g = t; *b = p; break;
        case 1: *r = q; *g = v; *b = p; break;
        case 2: *r = p; *g = v; *b = t; break;
        case 3: *r = p; *g = q; *b = v; break;
        case 4: *r = t; *g = p; *b = v; break;
        default: *r = v; *g = p; *b = q; break;
    }
}

static void mc_rgb_to_hsv(float r, float g, float b, float* h, float* s, float* v) {
    const float mx = r > g ? (r > b ? r : b) : (g > b ? g : b);
    const float mn = r < g ? (r < b ? r : b) : (g < b ? g : b);
    const float d = mx - mn;
    *v = mx;
    *s = (mx > 1e-4f) ? (d / mx) : 0.0f;
    if (d < 1e-4f) { *h = 0.0f; return; }
    if (mx == r) *h = (g - b) / d + (g < b ? 6.0f : 0.0f);
    else if (mx == g) *h = (b - r) / d + 2.0f;
    else *h = (r - g) / d + 4.0f;
    *h /= 6.0f;
}

static uint32_t mc_slot_rgba(int slot, int opacity_pct) {
    const BR_Config* b = br_get();
    int a = opacity_pct < 0 ? 0 : (opacity_pct > 100 ? 255 : (opacity_pct * 255 / 100));
    if (slot < 0 || slot >= BR_COLOR_COUNT) return ((uint32_t)a << 24) | 0x00EEF3FAu;
    const unsigned char* c = b->color[slot].rgb;
    return ((uint32_t)a << 24) | ((uint32_t)c[0] << 16) | ((uint32_t)c[1] << 8) | (uint32_t)c[2];
}

static MC_MAT_VAL mc_eval_style(int style, int slot, int use_tint, int opacity_pct, int speed_pct, DWORD now_ms) {
    MC_MAT_VAL out;
    memset(&out, 0, sizeof(out));
    const uint32_t base = mc_slot_rgba(use_tint ? slot : -1, opacity_pct);
    float r = ((base >> 16) & 0xFFu) / 255.0f;
    float g = ((base >>  8) & 0xFFu) / 255.0f;
    float b = (base & 0xFFu) / 255.0f;
    float a = (base >> 24) / 255.0f;
    const float spd = (float)(speed_pct < 25 ? 25 : (speed_pct > 300 ? 300 : speed_pct)) * 0.01f;
    /* 33ms (~30Hz) quantization updates only the material uniform without geometry work. */
    const float t = (float)((now_ms / 33u) * 33u) * 0.001f * spd;
    float hdr = 1.0f;

    switch (style) {
        case BR_CHAM_ICE:
            r = r * 0.50f + 0.80f * 0.50f;
            g = g * 0.50f + 0.96f * 0.50f;
            b = b * 0.50f + 1.00f * 0.50f;
            hdr = 1.35f;
            break;
        case BR_CHAM_PLASMA: {
            const float w = 0.5f + 0.5f * sinf(t * 2.8f);
            const float smooth = w * w * (3.0f - 2.0f * w);
            r = r * (0.45f + 0.55f * (1.0f - smooth)) + 0.72f * smooth * 0.45f;
            g = g * (0.55f + 0.45f * (1.0f - smooth)) + 0.35f * smooth * 0.45f;
            b = b * (0.55f + 0.45f * (1.0f - smooth)) + 1.00f * smooth * 0.45f;
            hdr = 0.85f + 2.65f * smooth;
            out.er = r * hdr * smooth; out.eg = g * hdr * smooth; out.eb = b * hdr * smooth;
            break;
        }
        case BR_CHAM_EMBER: {
            const float w = 0.5f + 0.5f * sinf(t * 3.1f);
            const float s = w * w * (3.0f - 2.0f * w);
            r = r * 0.45f + 1.00f * 0.55f;
            g = g * 0.45f + (0.28f + 0.42f * s) * 0.55f;
            b = b * 0.45f + (0.06f + 0.14f * s) * 0.55f;
            hdr = 0.55f + 3.05f * s;
            out.er = r * hdr * s; out.eg = g * hdr * s; out.eb = b * hdr * s;
            break;
        }
        case BR_CHAM_OBSIDIAN:
            r = 0.04f * 0.60f + r * 0.40f;
            g = 0.04f * 0.60f + g * 0.40f;
            b = 0.06f * 0.60f + b * 0.40f;
            hdr = 0.72f;
            break;
        case BR_CHAM_ABYSS:
            r = 0.14f * 0.55f + r * 0.45f;
            g = 0.05f * 0.55f + g * 0.45f;
            b = 0.29f * 0.55f + b * 0.45f;
            hdr = 0.82f;
            break;
        case BR_CHAM_PULSE: {
            const float w = 0.5f + 0.5f * sinf(t * 3.6f);
            const float s = w * w * (3.0f - 2.0f * w);
            r = r + (1.0f - r) * (0.25f * s);
            g = g + (1.0f - g) * (0.25f * s);
            b = b + (1.0f - b) * (0.25f * s);
            hdr = 0.55f + 2.75f * s;
            a = a * (0.45f + 0.55f * s);
            break;
        }
        case BR_CHAM_INVISIBLE:
            a *= 0.24f;
            hdr = 1.25f;
            out.additive = 1;
            break;
        case BR_CHAM_MARBLE:
            r = r * 0.45f + 0.96f * 0.55f;
            g = g * 0.45f + 0.97f * 0.55f;
            b = b * 0.45f + 1.00f * 0.55f;
            hdr = 1.15f;
            break;
        case BR_CHAM_WIREFRAME:
            r = r * 0.85f + 0.15f;
            g = g * 0.85f + 0.15f;
            b = b * 0.85f + 0.15f;
            hdr = 1.60f;
            break;
        case BR_CHAM_GLOW:
            r = r * 0.76f + 0.24f;
            g = g * 0.76f + 0.24f;
            b = b * 0.76f + 0.24f;
            hdr = 3.25f;
            out.additive = 1;
            out.er = r * 3.0f; out.eg = g * 3.0f; out.eb = b * 3.0f;
            break;
        case BR_CHAM_GLOW_MORPH: {
            /* Smoothly lingers between solid dark non-glowing matte (0) and HDR radiant glow (1). */
            const float u = 0.5f - 0.5f * cosf(t * 2.4f);
            const float glow = u * u * (3.0f - 2.0f * u);
            const float core = glow * 0.36f;
            r = r * (1.0f - core) + core;
            g = g * (1.0f - core) + core;
            b = b * (1.0f - core) + core;
            hdr = 0.38f + glow * 3.82f; /* 0.38x non-glowing matte <-> 4.20x HDR bloom glow */
            out.er = r * hdr * glow; out.eg = g * hdr * glow; out.eb = b * hdr * glow;
            if (a < 0.78f && glow < 0.3f) a = a + (0.78f - a) * (1.0f - glow * 3.33f);
            break;
        }
        case BR_CHAM_NEON_PULSE: {
            const float u = 0.5f - 0.5f * cosf(t * 3.2f);
            const float glow = u * u * (3.0f - 2.0f * u);
            out.additive = 1;
            r = r * 0.78f + 0.22f * glow;
            g = g * 0.78f + 0.22f * glow;
            b = b * 0.78f + 0.22f * glow;
            hdr = 0.45f + 4.05f * glow;
            a = a * (0.28f + 0.72f * glow);
            out.er = r * hdr; out.eg = g * hdr; out.eb = b * hdr;
            break;
        }
        case BR_CHAM_RAINBOW: {
            const float hue = t * 0.32f;
            const float wave = 0.5f + 0.5f * sinf(t * 2.8f);
            mc_hsv_to_rgb(hue, 0.88f, 1.0f, &r, &g, &b);
            hdr = 1.65f + 2.15f * wave;
            out.additive = 1;
            out.er = r * hdr; out.eg = g * hdr; out.eb = b * hdr;
            break;
        }
        case BR_CHAM_CHROMATIC: {
            float bh = 0.0f, bs = 0.0f, bv = 0.0f;
            mc_rgb_to_hsv(r, g, b, &bh, &bs, &bv);
            if (bs < 0.35f) bs = 0.85f;
            const float u = 0.5f - 0.5f * cosf(t * 2.1f);
            const float glow = u * u * (3.0f - 2.0f * u);
            float cr = 0.0f, cg = 0.0f, cb = 0.0f;
            mc_hsv_to_rgb(bh + 0.48f, bs, 0.92f, &cr, &cg, &cb);
            r = cr * (1.0f - glow) + r * glow;
            g = cg * (1.0f - glow) + g * glow;
            b = cb * (1.0f - glow) + b * glow;
            hdr = 0.44f + 3.56f * glow; /* non-glowing complementary shade <-> glowing primary */
            out.er = r * hdr * glow; out.eg = g * hdr * glow; out.eb = b * hdr * glow;
            break;
        }
        case BR_CHAM_METALLIC:
            out.want_lit = 1;
            out.metallic = 0.92f;
            out.smoothness = 0.88f;
            r = r * 0.65f + 0.30f;
            g = g * 0.65f + 0.32f;
            b = b * 0.65f + 0.36f;
            hdr = 1.05f;
            break;
        default:
            break;
    }

    out.r = r * hdr;
    out.g = g * hdr;
    out.b = b * hdr;
    out.a = a < 0.0f ? 0.0f : (a > 1.0f ? 1.0f : a);
    out.opaque_solid = (!out.additive && out.a >= 0.99f) ? 1 : 0;
    out.state_sig = (uint32_t)((out.additive ? 1 : 0) | (out.opaque_solid ? 2 : 0) | (out.want_lit ? 4 : 0));
    out.color_sig = mc_pack_u8_hdr(out.r, out.g, out.b, out.a) ^
                    ((uint32_t)(hdr * 100.0f) * 2654435761u) ^
                    out.state_sig;
    return out;
}

static uint32_t mc_crc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b)
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
    }
    return crc ^ 0xFFFFFFFFu;
}

static void mc_put_be32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* 13x13 solid-white RGBA PNG sentinel (unique prime size) for D3D11 hardware wireframe chams. */
static uint64_t mc_wire_lattice_texture(void) {
    if (mc_wire_tex_h) {
        const uint64_t existing = lm_target(mc_wire_tex_h);
        if (scene_alive(existing)) return existing;
        lm_free(mc_wire_tex_h);
        mc_wire_tex_h = 0;
    }
    typedef void (*TEXTURE_CTOR)(uint64_t, int, int, void*);
    typedef unsigned char (*LOAD_IMAGE)(uint64_t, uint64_t, void*);
    const uint64_t tex_klass = lm_class("UnityEngine.CoreModule", "UnityEngine", "Texture2D");
    const uint64_t byte_klass = lm_class("mscorlib", "System", "Byte");
    const TEXTURE_CTOR tex_ctor = DYN_FN(DYN_TEX2D_CTOR, TEXTURE_CTOR);
    void* mi_ctor = (void*)rr_dyn_method_info(DYN_TEX2D_CTOR);
    const LOAD_IMAGE load_img = DYN_FN(DYN_IMG_LOAD, LOAD_IMAGE);
    void* mi_load = (void*)rr_dyn_method_info(DYN_IMG_LOAD);
    if (!tex_klass || !byte_klass || !tex_ctor || !mi_ctor || !load_img || !mi_load) return 0;

    uint8_t png[757];
    static const uint8_t sig_ihdr[29] = {
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 'I', 'H', 'D', 'R',
        0x00, 0x00, 0x00, 13,   0x00, 0x00, 0x00, 13,
        8, 6, 0, 0, 0
    };
    memcpy(png, sig_ihdr, sizeof sig_ihdr);
    mc_put_be32(png + 29, mc_crc32(png + 12, 17));

    const size_t idat_off = 33;
    const size_t raw_len = 13u * (1u + 13u * 4u); /* 689 */
    const size_t idat_payload_len = 2u + 5u + raw_len + 4u; /* 700 */
    mc_put_be32(png + idat_off, (uint32_t)idat_payload_len);
    png[idat_off + 4] = 'I'; png[idat_off + 5] = 'D';
    png[idat_off + 6] = 'A'; png[idat_off + 7] = 'T';
    uint8_t* z = png + idat_off + 8;
    z[0] = 0x78; z[1] = 0x01;
    z[2] = 0x01;
    z[3] = (uint8_t)(raw_len & 0xFFu); z[4] = (uint8_t)(raw_len >> 8);
    z[5] = (uint8_t)(~raw_len & 0xFFu); z[6] = (uint8_t)((~raw_len >> 8) & 0xFFu);

    uint8_t* raw = z + 7;
    uint32_t s1 = 1u, s2 = 0u;
    size_t p = 0;
    for (int y = 0; y < 13; ++y) {
        raw[p] = 0;
        s1 = (s1 + raw[p]) % 65521u;
        s2 = (s2 + s1) % 65521u;
        ++p;
        for (int x = 0; x < 13; ++x) {
            static const uint8_t rgba[4] = { 255, 255, 255, 255 };
            for (int c = 0; c < 4; ++c) {
                raw[p] = rgba[c];
                s1 = (s1 + rgba[c]) % 65521u;
                s2 = (s2 + s1) % 65521u;
                ++p;
            }
        }
    }
    mc_put_be32(z + 7 + raw_len, (s2 << 16) | s1);
    mc_put_be32(png + idat_off + 8 + idat_payload_len, mc_crc32(png + idat_off + 4, 4u + idat_payload_len));

    const size_t iend_off = idat_off + 8 + idat_payload_len + 4;
    static const uint8_t iend[12] = { 0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82 };
    memcpy(png + iend_off, iend, sizeof iend);

    const uint64_t tex = lm_new_object(tex_klass);
    const uint64_t byte_arr = lm_new_array(byte_klass, sizeof png);
    if (!tex || !byte_arr) return 0;
    memcpy((void*)(uintptr_t)(byte_arr + 0x20), png, sizeof png);
    const uintptr_t th = lm_hold(tex, 0);
    if (!th) return 0;
    tex_ctor(tex, 13, 13, mi_ctor);
    if (!scene_alive(tex) || !load_img(tex, byte_arr, mi_load)) {
        lm_free(th);
        return 0;
    }
    mc_wire_tex_h = th;
    return tex;
}

static uint64_t mc_get_material_slot(uintptr_t* mat_h, uint32_t* mat_sig, uint32_t* mat_state,
                                     int* mat_kind, const MC_MAT_VAL* val,
                                     int ztest_always, int wire, int want_tex) {
    int sh_kind = 0;
    const uint64_t sh = mc_shader(ztest_always, want_tex, val->want_lit, &sh_kind);
    if (!sh) return 0;

    const uint32_t mode_sig = (uint32_t)((ztest_always ? 1u : 0u) | (wire ? 2u : 0u) |
                                         (want_tex ? 4u : 0u) | (val->state_sig << 3));
    const uint32_t sig = val->color_sig ^ (mode_sig * 16777619u);
    uint64_t mat = *mat_h ? lm_target(*mat_h) : 0;
    int freshly_created = 0;
    if (scene_alive(mat) && *mat_kind != sh_kind) {
        lm_free(*mat_h);
        *mat_h = 0;
        mat = 0;
    }
    if (!scene_alive(mat)) {
        if (*mat_h) { lm_free(*mat_h); *mat_h = 0; }
        const uint64_t klass = mc_material_class();
        const SC_SET_REF mat_ctor = DYN_FN(DYN_MAT_CTOR_SHADER, SC_SET_REF);
        void* mi_ctor = (void*)rr_dyn_method_info(DYN_MAT_CTOR_SHADER);
        if (!klass || !mat_ctor || !mi_ctor) return 0;
        mat = lm_new_object(klass);
        if (!mat) return 0;
        const uintptr_t h = lm_hold(mat, 0);
        if (!h) return 0;
        mat_ctor(mat, sh, mi_ctor);
        if (!scene_alive(mat)) { lm_free(h); return 0; }
        *mat_h = h;
        *mat_sig = ~sig;
        *mat_state = ~mode_sig;
        *mat_kind = sh_kind;
        freshly_created = 1;
    }
    if (*mat_sig != sig || *mat_state != mode_sig) {
        const int state_changed = freshly_created || (*mat_state != mode_sig);
        *mat_sig = sig;
        *mat_state = mode_sig;
        const int opaque_mode = val->opaque_solid && !ztest_always && !want_tex && !val->additive;
        const int transparent = !opaque_mode;
        const RR_Q4 rgba = { val->r, val->g, val->b, val->a };
        const MC_SET_COLOR set_color = DYN_FN(DYN_MAT_SET_COLOR, MC_SET_COLOR);
        void* mi_color = (void*)rr_dyn_method_info(DYN_MAT_SET_COLOR);
        if (set_color && mi_color) {
            const uint64_t s_col = mc_cstr("_Color");
            const uint64_t s_base = mc_cstr("_BaseColor");
            if (s_col) set_color(mat, s_col, &rgba, mi_color);
            if (sh_kind != 3 && s_base) set_color(mat, s_base, &rgba, mi_color);
            if (sh_kind == 4) {
                const uint64_t s_em = mc_cstr("_EmissionColor");
                const RR_Q4 em = { val->er, val->eg, val->eb, 1.0f };
                if (s_em) set_color(mat, s_em, &em, mi_color);
            }
        }
        if (state_changed) {
            const MC_SET_FLOAT set_float = DYN_FN(DYN_MAT_SET_FLOAT, MC_SET_FLOAT);
            void* mi_float = (void*)rr_dyn_method_info(DYN_MAT_SET_FLOAT);
            const MC_SET_INT set_int = DYN_FN(DYN_MAT_SET_INT, MC_SET_INT);
            void* mi_int = (void*)rr_dyn_method_info(DYN_MAT_SET_INT);
            const MC_ENABLE_KW enable_kw = DYN_FN(DYN_MAT_ENABLE_KW, MC_ENABLE_KW);
            void* mi_kw = (void*)rr_dyn_method_info(DYN_MAT_ENABLE_KW);
            const MC_ENABLE_KW disable_kw = DYN_FN(DYN_MAT_DISABLE_KW, MC_ENABLE_KW);
            void* mi_dkw = (void*)rr_dyn_method_info(DYN_MAT_DISABLE_KW);
            const MC_SET_TAG set_tag = DYN_FN(DYN_MAT_SET_TAG, MC_SET_TAG);
            void* mi_tag = (void*)rr_dyn_method_info(DYN_MAT_SET_TAG);
            const MC_SET_TEX set_tex = DYN_FN(DYN_MAT_SET_TEX, MC_SET_TEX);
            void* mi_tex = (void*)rr_dyn_method_info(DYN_MAT_SET_TEX);
            const SC_SET_INT set_queue = DYN_FN(DYN_MAT_SET_QUEUE, SC_SET_INT);
            void* mi_queue = (void*)rr_dyn_method_info(DYN_MAT_SET_QUEUE);
            const float zt = ztest_always ? 8.0f : 4.0f;
            const float zw = transparent ? 0.0f : 1.0f;
            const float sb = opaque_mode ? 1.0f : 5.0f;
            const float db = opaque_mode ? 0.0f : (val->additive ? 1.0f : 10.0f);
            const int cull_mode = wire ? 0 : 2; /* Cull Off reveals back-face wireframe cage */
            if (set_tex && mi_tex) {
                const uint64_t tex = want_tex ? mc_wire_lattice_texture()
                                              : ((sh_kind == 3 || sh_kind == 4) ? mc_white_texture() : 0);
                if (scene_alive(tex)) {
                    const uint64_t s_mt = mc_cstr("_MainTex");
                    const uint64_t s_bm = mc_cstr("_BaseMap");
                    if (s_mt) set_tex(mat, s_mt, tex, mi_tex);
                    if ((sh_kind == 2 || sh_kind == 4) && s_bm) set_tex(mat, s_bm, tex, mi_tex);
                }
            }
            if (set_float && mi_float) {
                const uint64_t s_sb = mc_cstr("_SrcBlend"), s_db = mc_cstr("_DstBlend");
                const uint64_t s_zt = mc_cstr("_ZTest"), s_zw = mc_cstr("_ZWrite"), s_cu = mc_cstr("_Cull");
                const uint64_t s_gz = mc_cstr("unity_GUIZTestMode");
                if (s_sb) set_float(mat, s_sb, sb, mi_float);
                if (s_db) set_float(mat, s_db, db, mi_float);
                if (s_zt) set_float(mat, s_zt, zt, mi_float);
                if (s_gz) set_float(mat, s_gz, zt, mi_float);
                if (s_zw) set_float(mat, s_zw, zw, mi_float);
                if (s_cu) set_float(mat, s_cu, (float)cull_mode, mi_float);
                if (sh_kind == 2 || sh_kind == 4) {
                    const uint64_t s_sf = mc_cstr("_Surface"), s_bl = mc_cstr("_Blend"), s_ac = mc_cstr("_AlphaClip");
                    if (s_sf) set_float(mat, s_sf, transparent ? 1.0f : 0.0f, mi_float);
                    if (s_bl) set_float(mat, s_bl, val->additive ? 2.0f : 0.0f, mi_float);
                    if (s_ac) set_float(mat, s_ac, 0.0f, mi_float);
                }
                if (sh_kind == 4) {
                    const uint64_t s_met = mc_cstr("_Metallic"), s_sm = mc_cstr("_Smoothness");
                    if (s_met) set_float(mat, s_met, val->metallic, mi_float);
                    if (s_sm) set_float(mat, s_sm, val->smoothness, mi_float);
                }
            }
            if (set_int && mi_int) {
                const uint64_t s_sb = mc_cstr("_SrcBlend"), s_db = mc_cstr("_DstBlend");
                const uint64_t s_zt = mc_cstr("_ZTest"), s_zw = mc_cstr("_ZWrite"), s_cu = mc_cstr("_Cull");
                const uint64_t s_gz = mc_cstr("unity_GUIZTestMode");
                if (s_sb) set_int(mat, s_sb, (int)sb, mi_int);
                if (s_db) set_int(mat, s_db, (int)db, mi_int);
                if (s_zt) set_int(mat, s_zt, ztest_always ? 8 : 4, mi_int);
                if (s_gz) set_int(mat, s_gz, ztest_always ? 8 : 4, mi_int);
                if (s_zw) set_int(mat, s_zw, transparent ? 0 : 1, mi_int);
                if (s_cu) set_int(mat, s_cu, cull_mode, mi_int);
            }
            if (sh_kind == 2 || sh_kind == 4) {
                const uint64_t s_tr = mc_cstr("_SURFACE_TYPE_TRANSPARENT");
                if (s_tr) {
                    if (transparent && enable_kw && mi_kw) enable_kw(mat, s_tr, mi_kw);
                    else if (!transparent && disable_kw && mi_dkw) disable_kw(mat, s_tr, mi_dkw);
                }
                if (sh_kind == 4) {
                    const uint64_t s_emkw = mc_cstr("_EMISSION");
                    const int has_em = (val->er + val->eg + val->eb) > 0.01f;
                    if (s_emkw) {
                        if (has_em && enable_kw && mi_kw) enable_kw(mat, s_emkw, mi_kw);
                        else if (!has_em && disable_kw && mi_dkw) disable_kw(mat, s_emkw, mi_dkw);
                    }
                }
            }
            if (set_tag && mi_tag) {
                const uint64_t s_rt = mc_cstr("RenderType");
                const uint64_t s_rv = mc_cstr(transparent ? "Transparent" : "Opaque");
                if (s_rt && s_rv) set_tag(mat, s_rt, s_rv, mi_tag);
            }
            if (set_queue && mi_queue)
                set_queue(mat, ztest_always ? 4000 : (transparent ? 3000 : 2000), mi_queue);
        }
    }
    return mat;
}

static uint64_t mc_get_material(int role, const MC_MAT_VAL* val, int ztest_always, int wire) {
    if (role < 1 || role > 6 || !val) return 0;
    return mc_get_material_slot(&mc_mat_h[role], &mc_mat_sig[role], &mc_mat_state[role],
                                &mc_mat_kind[role], val, ztest_always, wire, 0);
}

static uint64_t mc_get_wire_tex_material(int role, const MC_MAT_VAL* val, int ztest_always) {
    (void)role;
    (void)val;
    (void)ztest_always;
    return 0;
}

static void mc_restore_occludees(void) {
    const MC_SET_BOOL set_enabled = DYN_FN(DYN_BEHAV_SET_EN, MC_SET_BOOL);
    void* mi_en = (void*)rr_dyn_method_info(DYN_BEHAV_SET_EN);
    for (int i = mc_occludee_count - 1; i >= 0; --i) {
        const uint64_t occ = lm_target(mc_occludees[i]);
        if (scene_alive(occ) && set_enabled && mi_en)
            set_enabled(occ, 1, mi_en);
        lm_free(mc_occludees[i]);
    }
    mc_occludee_count = 0;
}

static void mc_disable_occlusion_under(uint64_t go) {
    if (!scene_alive(go)) return;
    const MC_GET_CHILDREN get_children = DYN_FN(DYN_GO_GET_CHILDREN, MC_GET_CHILDREN);
    void* mi_ch = (void*)rr_dyn_method_info(DYN_GO_GET_CHILDREN);
    const MC_GET_BOOL get_en = DYN_FN(DYN_BEHAV_GET_EN, MC_GET_BOOL);
    void* mi_get_en = (void*)rr_dyn_method_info(DYN_BEHAV_GET_EN);
    const MC_SET_BOOL set_en = DYN_FN(DYN_BEHAV_SET_EN, MC_SET_BOOL);
    void* mi_set_en = (void*)rr_dyn_method_info(DYN_BEHAV_SET_EN);
    if (!get_children || !mi_ch || !get_en || !mi_get_en || !set_en || !mi_set_en) return;

    /* Only disable software occlusion; keep Animator.cullingMode intact so
     * offscreen players do not burn CPU bone evaluation across the whole map. */
    const uint64_t occ_type = mc_occludee_type();
    if (occ_type) {
        const uint64_t arr = get_children(go, occ_type, 0, mi_ch);
        uint64_t data = 0;
        const int n = u_array(arr, &data);
        for (int i = 0; i < n && i < 32; ++i) {
            const uint64_t occ = rr_u64(data + (uint64_t)i * 8);
            if (!scene_alive(occ) || !get_en(occ, mi_get_en)) continue;
            set_en(occ, 0, mi_set_en);
            if (mc_occludee_count < MC_MAX_OCCLUDEES) {
                const uintptr_t h = lm_hold(occ, 0);
                if (h) mc_occludees[mc_occludee_count++] = h;
            }
        }
    }
}

static void mc_set_shared_mesh(uint64_t mesh_comp, int is_skinned, uint64_t mesh) {
    if (!scene_alive_verified(mesh_comp) || !scene_alive(mesh)) return;
    if (is_skinned) {
        const SC_SET_REF fn = DYN_FN(DYN_SMR_SET_MESH, SC_SET_REF);
        void* mi = (void*)rr_dyn_method_info(DYN_SMR_SET_MESH);
        if (fn && mi) fn(mesh_comp, mesh, mi);
    } else {
        const SC_SET_REF fn = DYN_FN(DYN_MF_SET_MESH, SC_SET_REF);
        void* mi = (void*)rr_dyn_method_info(DYN_MF_SET_MESH);
        if (fn && mi) fn(mesh_comp, mesh, mi);
    }
}

static uint64_t mc_get_shared_mesh(uint64_t mesh_comp, int is_skinned) {
    if (!scene_alive_verified(mesh_comp)) return 0;
    if (is_skinned) {
        const SC_GET_REF fn = DYN_FN(DYN_SMR_GET_MESH, SC_GET_REF);
        void* mi = (void*)rr_dyn_method_info(DYN_SMR_GET_MESH);
        return (fn && mi) ? fn(mesh_comp, mi) : 0;
    }
    const SC_GET_REF fn = DYN_FN(DYN_MF_GET_MESH, SC_GET_REF);
    void* mi = (void*)rr_dyn_method_info(DYN_MF_GET_MESH);
    return (fn && mi) ? fn(mesh_comp, mi) : 0;
}

static uint64_t mc_resolve_mesh_comp(uint64_t renderer, int* is_skinned) {
    static uint64_t k_skinned;
    const uint64_t k = rr_u64(renderer);
    if (!k_skinned && class_named(k, "SkinnedMeshRenderer")) k_skinned = k;
    if (k && k == k_skinned) {
        *is_skinned = 1;
        return renderer;
    }
    *is_skinned = 0;
    const SC_GET_REF comp_go = DYN_FN(DYN_COMP_GET_GO, SC_GET_REF);
    void* mi_go = (void*)rr_dyn_method_info(DYN_COMP_GET_GO);
    const uint64_t mf_type = mc_mesh_filter_type();
    const MC_GET_CHILDREN get_ch = DYN_FN(DYN_GO_GET_CHILDREN, MC_GET_CHILDREN);
    void* mi_ch = (void*)rr_dyn_method_info(DYN_GO_GET_CHILDREN);
    if (!comp_go || !mi_go || !mf_type || !get_ch || !mi_ch) return 0;
    const uint64_t rgo = comp_go(renderer, mi_go);
    if (!scene_alive(rgo)) return 0;
    const uint64_t arr = get_ch(rgo, mf_type, 1, mi_ch);
    uint64_t data = 0;
    const int n = u_array(arr, &data);
    for (int i = 0; i < n && i < 8; ++i) {
        const uint64_t mf = rr_u64(data + (uint64_t)i * 8);
        if (scene_alive(mf) && comp_go(mf, mi_go) == rgo) return mf;
    }
    return 0;
}

static void mc_mark_unreadable(uint64_t orig_mesh) {
    if (mc_unreadable_count < MC_MAX_UNREADABLE)
        mc_unreadable_meshes[mc_unreadable_count++] = orig_mesh;
}

static uint64_t mc_get_wire_mesh(uint64_t orig_mesh) {
    if (!scene_alive(orig_mesh)) return 0;
    for (int i = 0; i < mc_wire_mesh_count; ++i) {
        if (mc_wire_meshes[i].orig_ptr == orig_mesh) {
            const uint64_t w = lm_target(mc_wire_meshes[i].wire_h);
            if (scene_alive(w)) return w;
            lm_free(mc_wire_meshes[i].orig_h);
            lm_free(mc_wire_meshes[i].wire_h);
            mc_wire_meshes[i] = mc_wire_meshes[--mc_wire_mesh_count];
            break;
        }
    }
    for (int i = 0; i < mc_unreadable_count; ++i) {
        if (mc_unreadable_meshes[i] == orig_mesh) return 0;
    }

    const MC_GET_BOOL get_readable = DYN_FN(DYN_MESH_GET_READABLE, MC_GET_BOOL);
    void* mi_read = (void*)rr_dyn_method_info(DYN_MESH_GET_READABLE);
    const MC_INSTANTIATE inst = DYN_FN(DYN_OBJ_INSTANTIATE, MC_INSTANTIATE);
    void* mi_inst = (void*)rr_dyn_method_info(DYN_OBJ_INSTANTIATE);
    const SC_GET_INT get_sub = DYN_FN(DYN_MESH_GET_SUBCOUNT, SC_GET_INT);
    void* mi_sub = (void*)rr_dyn_method_info(DYN_MESH_GET_SUBCOUNT);
    const MC_GET_SUBMESH_INT get_topo = DYN_FN(DYN_MESH_GET_TOPOLOGY, MC_GET_SUBMESH_INT);
    void* mi_topo = (void*)rr_dyn_method_info(DYN_MESH_GET_TOPOLOGY);
    const MC_GET_INDICES get_idx = DYN_FN(DYN_MESH_GET_INDICES, MC_GET_INDICES);
    void* mi_gi = (void*)rr_dyn_method_info(DYN_MESH_GET_INDICES);
    const MC_SET_INDICES set_idx = DYN_FN(DYN_MESH_SET_INDICES, MC_SET_INDICES);
    void* mi_si = (void*)rr_dyn_method_info(DYN_MESH_SET_INDICES);
    const uint64_t k_int32 = lm_class("mscorlib", "System", "Int32");
    if (!get_readable || !mi_read || !inst || !mi_inst || !get_sub || !mi_sub ||
        !get_topo || !mi_topo || !get_idx || !mi_gi || !set_idx || !mi_si || !k_int32)
        return 0;

    uint64_t wire_mesh = 0;
    int converted = 0;
    __try {
        if (!get_readable(orig_mesh, mi_read)) {
            mc_mark_unreadable(orig_mesh);
            return 0;
        }
        wire_mesh = inst(orig_mesh, mi_inst);
        if (!scene_alive(wire_mesh)) return 0;
        int sub_count = get_sub(wire_mesh, mi_sub);
        if (sub_count < 1) sub_count = 0;
        if (sub_count > 32) sub_count = 32;
        for (int s = 0; s < sub_count; ++s) {
            if (get_topo(wire_mesh, s, mi_topo) != 0) continue; /* MeshTopology.Triangles == 0 */
            const uint64_t tri_arr = get_idx(wire_mesh, s, mi_gi);
            uint64_t tri_ptr = 0;
            const int n_idx = u_array(tri_arr, &tri_ptr);
            const int n_tris = n_idx / 3;
            if (n_tris <= 0 || n_tris > 150000 || !PL(tri_ptr)) continue;
            const uint64_t line_arr = lm_new_array(k_int32, (size_t)n_tris * 6u);
            if (!line_arr) continue;
            const int32_t* src = (const int32_t*)(uintptr_t)tri_ptr;
            int32_t* dst = (int32_t*)(uintptr_t)(line_arr + 0x20u);
            for (int t = 0; t < n_tris; ++t) {
                const int32_t a = src[t * 3 + 0];
                const int32_t b = src[t * 3 + 1];
                const int32_t c = src[t * 3 + 2];
                dst[t * 6 + 0] = a; dst[t * 6 + 1] = b;
                dst[t * 6 + 2] = b; dst[t * 6 + 3] = c;
                dst[t * 6 + 4] = c; dst[t * 6 + 5] = a;
            }
            set_idx(wire_mesh, line_arr, 3 /* MeshTopology.Lines */, s, mi_si);
            ++converted;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        converted = 0;
    }

    if (!converted) {
        const LM_OBJECT_CALL destroy_obj = DYN_FN(DYN_OBJ_DESTROY, LM_OBJECT_CALL);
        void* mi_dest = (void*)rr_dyn_method_info(DYN_OBJ_DESTROY);
        if (scene_alive(wire_mesh) && destroy_obj && mi_dest) destroy_obj(wire_mesh, mi_dest);
        mc_mark_unreadable(orig_mesh);
        return 0;
    }

    if (mc_wire_mesh_count >= MC_MAX_WIRE_MESHES) {
        const LM_OBJECT_CALL destroy_obj = DYN_FN(DYN_OBJ_DESTROY, LM_OBJECT_CALL);
        void* mi_dest = (void*)rr_dyn_method_info(DYN_OBJ_DESTROY);
        const uint64_t old_w = lm_target(mc_wire_meshes[0].wire_h);
        if (scene_alive(old_w) && destroy_obj && mi_dest) destroy_obj(old_w, mi_dest);
        lm_free(mc_wire_meshes[0].orig_h);
        lm_free(mc_wire_meshes[0].wire_h);
        mc_wire_meshes[0] = mc_wire_meshes[--mc_wire_mesh_count];
    }
    const uintptr_t oh = lm_hold(orig_mesh, 0);
    const uintptr_t wh = lm_hold(wire_mesh, 0);
    if (!oh || !wh) {
        if (oh) lm_free(oh);
        if (wh) lm_free(wh);
        return 0;
    }
    mc_wire_meshes[mc_wire_mesh_count].orig_ptr = orig_mesh;
    mc_wire_meshes[mc_wire_mesh_count].wire_ptr = wire_mesh;
    mc_wire_meshes[mc_wire_mesh_count].orig_h = oh;
    mc_wire_meshes[mc_wire_mesh_count].wire_h = wh;
    ++mc_wire_mesh_count;
    return wire_mesh;
}

static void mc_restore_slot_mesh(MC_RECORD* rec) {
    if (rec->applied_wire_mesh) {
        const uint64_t mc = rec->mesh_comp_h ? lm_target(rec->mesh_comp_h) : 0;
        const uint64_t om = rec->orig_mesh_h ? lm_target(rec->orig_mesh_h) : 0;
        if (mc && om) {
            __try { mc_set_shared_mesh(mc, rec->mesh_is_skinned, om); }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
        }
        rec->applied_wire_mesh = 0;
    }
    if (rec->mesh_comp_h) { lm_free(rec->mesh_comp_h); rec->mesh_comp_h = 0; }
    if (rec->orig_mesh_h) { lm_free(rec->orig_mesh_h); rec->orig_mesh_h = 0; }
}

static void mc_free_role_arrs(int role) {
    if (role < 1 || role > 6) return;
    for (int n = 1; n <= 16; ++n) {
        if (mc_arr_h[role][n]) {
            lm_free(mc_arr_h[role][n]);
            mc_arr_h[role][n] = 0;
        }
        mc_arr_mat[role][n] = 0;
    }
}

static uint64_t mc_get_mat_array(int role, uint64_t use_mat, int n) {
    if (role < 1 || role > 6 || n <= 0 || n > 16 || !scene_alive(use_mat)) return 0;
    if (mc_arr_h[role][n] && mc_arr_mat[role][n] == use_mat) {
        const uint64_t cached = lm_target(mc_arr_h[role][n]);
        if (PL(cached)) return cached;
        lm_free(mc_arr_h[role][n]);
        mc_arr_h[role][n] = 0;
    }
    if (mc_arr_h[role][n]) {
        lm_free(mc_arr_h[role][n]);
        mc_arr_h[role][n] = 0;
    }
    const uint64_t k_mat = mc_material_class();
    if (!k_mat) return 0;
    const uint64_t arr = lm_new_array(k_mat, (size_t)n);
    if (!arr) return 0;
    for (int k = 0; k < n; ++k)
        *(uint64_t*)(uintptr_t)(arr + 0x20 + (uint64_t)k * 8) = use_mat;
    const uintptr_t h = lm_hold(arr, 0);
    if (h) {
        mc_arr_h[role][n] = h;
        mc_arr_mat[role][n] = use_mat;
    }
    return arr;
}

static void mc_remove_record(int idx) {
    if (idx < 0 || idx >= mc_record_count) return;
    mc_hash_del(mc_records[idx].renderer);
    if (mc_records[idx].mesh_comp_h) lm_free(mc_records[idx].mesh_comp_h);
    if (mc_records[idx].orig_mesh_h) lm_free(mc_records[idx].orig_mesh_h);
    if (mc_records[idx].renderer_h) lm_free(mc_records[idx].renderer_h);
    if (mc_records[idx].orig_mats_h) lm_free(mc_records[idx].orig_mats_h);
    const int last = --mc_record_count;
    if (idx != last) {
        mc_records[idx] = mc_records[last];
        mc_hash_set(mc_records[idx].renderer, idx);
    }
}

static void mc_restore_slot(int idx) {
    MC_RECORD* rec = &mc_records[idx];
    const uint64_t renderer = rec->renderer_h ? lm_target(rec->renderer_h) : 0;
    const uint64_t orig = rec->orig_mats_h ? lm_target(rec->orig_mats_h) : 0;
    const SC_SET_REF set_mats = DYN_FN(DYN_REND_SET_SHARED_MATS, SC_SET_REF);
    void* mi_mats = (void*)rr_dyn_method_info(DYN_REND_SET_SHARED_MATS);
    const MC_SET_BOOL set_allow_occ = DYN_FN(DYN_REND_SET_ALLOW_OCC, MC_SET_BOOL);
    void* mi_occ = (void*)rr_dyn_method_info(DYN_REND_SET_ALLOW_OCC);
    const MC_SET_BOOL set_en = DYN_FN(DYN_REND_SET_EN, MC_SET_BOOL);
    void* mi_en = (void*)rr_dyn_method_info(DYN_REND_SET_EN);
    const SC_SET_INT set_shadow = DYN_FN(DYN_REND_SET_SHADOW, SC_SET_INT);
    void* mi_sh = (void*)rr_dyn_method_info(DYN_REND_SET_SHADOW);
    mc_restore_slot_mesh(rec);
    if (scene_alive_verified(renderer)) {
        __try {
            if (PL(orig) && set_mats && mi_mats) set_mats(renderer, orig, mi_mats);
            if (set_allow_occ && mi_occ) set_allow_occ(renderer, 1, mi_occ);
            if (set_en && mi_en && rec->orig_enabled >= 0) set_en(renderer, (unsigned char)rec->orig_enabled, mi_en);
            if (set_shadow && mi_sh && rec->orig_shadow >= 0) set_shadow(renderer, rec->orig_shadow, mi_sh);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }
    mc_remove_record(idx);
}

static void mc_clear_role(int role) {
    for (int i = mc_record_count - 1; i >= 0; --i) {
        if (!role || mc_records[i].role == role)
            mc_restore_slot(i);
    }
    if (role == MC_ROLE_GUN || !role) {
        g_mc_gun_last_view = 0;
        g_mc_gun_last_wv = 0;
        g_mc_gun_last_mat = 0;
        g_mc_gun_last_xray = 0;
        g_mc_gun_last_at = 0;
    }
    if (!role) {
        for (int r = 1; r <= 6; ++r) {
            if (mc_mat_h[r]) { lm_free(mc_mat_h[r]); mc_mat_h[r] = 0; }
            mc_mat_sig[r] = 0;
            mc_mat_state[r] = 0;
            mc_mat_kind[r] = 0;
            if (mc_wtex_mat_h[r]) { lm_free(mc_wtex_mat_h[r]); mc_wtex_mat_h[r] = 0; }
            mc_wtex_mat_sig[r] = 0;
            mc_wtex_mat_state[r] = 0;
            mc_wtex_mat_kind[r] = 0;
            mc_free_role_arrs(r);
        }
        mc_restore_occludees();
    } else if (role >= 1 && role <= 6) {
        if (mc_mat_h[role]) {
            lm_free(mc_mat_h[role]);
            mc_mat_h[role] = 0;
            mc_mat_sig[role] = 0;
            mc_mat_state[role] = 0;
            mc_mat_kind[role] = 0;
        }
        if (mc_wtex_mat_h[role]) {
            lm_free(mc_wtex_mat_h[role]);
            mc_wtex_mat_h[role] = 0;
            mc_wtex_mat_sig[role] = 0;
            mc_wtex_mat_state[role] = 0;
            mc_wtex_mat_kind[role] = 0;
        }
        mc_free_role_arrs(role);
    }
}

static void mc_clear_view_enemy(uint64_t view) {
    mc_view_forget(view);
    for (int i = mc_record_count - 1; i >= 0; --i) {
        if (mc_records[i].view == view && mc_is_enemy_role(mc_records[i].role))
            mc_restore_slot(i);
    }
}

static int mc_find_renderer(uint64_t renderer) {
    if (renderer <= 1ULL || mc_record_count == 0) return -1;
    uint32_t slot = mc_ptr_hash(renderer) & MC_HASH_MASK;
    for (int probe = 0; probe < MC_HASH_SIZE; ++probe) {
        const uint64_t k = mc_rend_keys[slot];
        if (k == 0) return -1;
        if (k == renderer) return mc_rend_vals[slot];
        slot = (slot + 1u) & MC_HASH_MASK;
    }
    return -1;
}

static void mc_enforce_renderer_initial(uint64_t renderer, int role, int xray) {
    if (!xray || (!mc_is_enemy_role(role) && role != MC_ROLE_VEHICLE) || !scene_alive(renderer)) return;
    const MC_SET_BOOL set_force_off = DYN_FN(DYN_REND_SET_FORCE_OFF, MC_SET_BOOL);
    void* mi_fo = (void*)rr_dyn_method_info(DYN_REND_SET_FORCE_OFF);
    const MC_SET_BOOL set_allow_occ = DYN_FN(DYN_REND_SET_ALLOW_OCC, MC_SET_BOOL);
    void* mi_ao = (void*)rr_dyn_method_info(DYN_REND_SET_ALLOW_OCC);
    const MC_GET_BOOL get_en = DYN_FN(DYN_REND_GET_EN, MC_GET_BOOL);
    void* mi_ge = (void*)rr_dyn_method_info(DYN_REND_GET_EN);
    const MC_SET_BOOL set_en = DYN_FN(DYN_REND_SET_EN, MC_SET_BOOL);
    void* mi_se = (void*)rr_dyn_method_info(DYN_REND_SET_EN);
    const SC_GET_INT get_shadow = DYN_FN(DYN_REND_GET_SHADOW, SC_GET_INT);
    void* mi_gs = (void*)rr_dyn_method_info(DYN_REND_GET_SHADOW);
    const SC_SET_INT set_shadow = DYN_FN(DYN_REND_SET_SHADOW, SC_SET_INT);
    void* mi_ss = (void*)rr_dyn_method_info(DYN_REND_SET_SHADOW);
    /* Do NOT force SkinnedMeshRenderer.updateWhenOffscreen = true; on-screen
     * occluded players remain inside the camera frustum, whereas offscreen
     * skinning forces full vertex transformation across every enemy behind you. */
    if (set_force_off && mi_fo) set_force_off(renderer, 0, mi_fo);
    if (set_allow_occ && mi_ao) set_allow_occ(renderer, 0, mi_ao);
    if (get_en && mi_ge && set_en && mi_se && !get_en(renderer, mi_ge)) set_en(renderer, 1, mi_se);
    if (get_shadow && mi_gs && set_shadow && mi_ss && get_shadow(renderer, mi_gs) == 3) set_shadow(renderer, 1, mi_ss);
}

static void mc_keepalive_renderer(uint64_t renderer, int role, int xray) {
    if (!xray || (!mc_is_enemy_role(role) && role != MC_ROLE_VEHICLE) || !scene_alive(renderer)) return;
    const MC_GET_BOOL get_fo = DYN_FN(DYN_REND_GET_FORCE_OFF, MC_GET_BOOL);
    void* mi_gfo = (void*)rr_dyn_method_info(DYN_REND_GET_FORCE_OFF);
    if (get_fo && mi_gfo && get_fo(renderer, mi_gfo)) {
        const MC_SET_BOOL set_fo = DYN_FN(DYN_REND_SET_FORCE_OFF, MC_SET_BOOL);
        void* mi_sfo = (void*)rr_dyn_method_info(DYN_REND_SET_FORCE_OFF);
        const MC_SET_BOOL set_ao = DYN_FN(DYN_REND_SET_ALLOW_OCC, MC_SET_BOOL);
        void* mi_sao = (void*)rr_dyn_method_info(DYN_REND_SET_ALLOW_OCC);
        if (set_fo && mi_sfo) set_fo(renderer, 0, mi_sfo);
        if (set_ao && mi_sao) set_ao(renderer, 0, mi_sao);
    }
    const MC_GET_BOOL get_en = DYN_FN(DYN_REND_GET_EN, MC_GET_BOOL);
    void* mi_ge = (void*)rr_dyn_method_info(DYN_REND_GET_EN);
    if (get_en && mi_ge && !get_en(renderer, mi_ge)) {
        const MC_SET_BOOL set_en = DYN_FN(DYN_REND_SET_EN, MC_SET_BOOL);
        void* mi_se = (void*)rr_dyn_method_info(DYN_REND_SET_EN);
        if (set_en && mi_se) set_en(renderer, 1, mi_se);
    }
    const SC_GET_INT get_sh = DYN_FN(DYN_REND_GET_SHADOW, SC_GET_INT);
    void* mi_gs = (void*)rr_dyn_method_info(DYN_REND_GET_SHADOW);
    if (get_sh && mi_gs && get_sh(renderer, mi_gs) == 3) {
        const SC_SET_INT set_sh = DYN_FN(DYN_REND_SET_SHADOW, SC_SET_INT);
        void* mi_ss = (void*)rr_dyn_method_info(DYN_REND_SET_SHADOW);
        if (set_sh && mi_ss) set_sh(renderer, 1, mi_ss);
    }
}

static void mc_apply_renderer(uint64_t renderer, uint64_t view, int role, uint64_t mat,
                              uint64_t wire_tex_mat, int wire, int xray, DWORD now) {
    const SC_GET_REF get_mats = DYN_FN(DYN_REND_GET_SHARED_MATS, SC_GET_REF);
    void* mi_get_mats = (void*)rr_dyn_method_info(DYN_REND_GET_SHARED_MATS);
    const SC_SET_REF set_mats = DYN_FN(DYN_REND_SET_SHARED_MATS, SC_SET_REF);
    void* mi_set_mats = (void*)rr_dyn_method_info(DYN_REND_SET_SHARED_MATS);
    const MC_GET_BOOL get_en = DYN_FN(DYN_REND_GET_EN, MC_GET_BOOL);
    void* mi_ge = (void*)rr_dyn_method_info(DYN_REND_GET_EN);
    const SC_GET_INT get_shadow = DYN_FN(DYN_REND_GET_SHADOW, SC_GET_INT);
    void* mi_gs = (void*)rr_dyn_method_info(DYN_REND_GET_SHADOW);
    if (!get_mats || !mi_get_mats || !set_mats || !mi_set_mats || !scene_alive(renderer) || !scene_alive(mat)) return;
    int idx = mc_find_renderer(renderer);
    uint64_t orig_mats = 0;
    uint64_t use_mat = mat;
    if (idx < 0) {
        if (mc_record_count >= MC_MAX_RECORDS) {
            if (role == MC_ROLE_GUN || role == MC_ROLE_LOCAL) {
                int evict = -1;
                for (int i = 0; i < mc_record_count; ++i) {
                    if (mc_records[i].role != MC_ROLE_GUN && mc_records[i].role != MC_ROLE_LOCAL) {
                        evict = i;
                        break;
                    }
                }
                if (evict >= 0) mc_restore_slot(evict);
            }
            if (mc_record_count >= MC_MAX_RECORDS) return;
        }
        orig_mats = get_mats(renderer, mi_get_mats);
        uint64_t dummy = 0;
        int n = u_array(orig_mats, &dummy);
        if (n <= 0 || n > 16) n = 1;
        const uintptr_t rh = lm_hold(renderer, 0);
        const uintptr_t oh = PL(orig_mats) ? lm_hold(orig_mats, 0) : 0;
        if (!rh) return;
        MC_RECORD* rec = &mc_records[mc_record_count];
        memset(rec, 0, sizeof(*rec));
        rec->renderer = renderer;
        rec->renderer_h = rh;
        rec->orig_mats_h = oh;
        rec->view = view;
        rec->role = role;
        rec->orig_enabled = (get_en && mi_ge) ? (int)get_en(renderer, mi_ge) : -1;
        rec->orig_shadow = (get_shadow && mi_gs) ? get_shadow(renderer, mi_gs) : -1;
        rec->verified_at = now;
        if (wire && scene_alive(wire_tex_mat)) {
            use_mat = wire_tex_mat;
        } else if (wire) {
            int is_sk = 0;
            const uint64_t mcomp = mc_resolve_mesh_comp(renderer, &is_sk);
            const uint64_t om = mcomp ? mc_get_shared_mesh(mcomp, is_sk) : 0;
            const uint64_t wm = om ? mc_get_wire_mesh(om) : 0;
            if (wm && mcomp && om) {
                const uintptr_t mch = lm_hold(mcomp, 0);
                const uintptr_t omh = lm_hold(om, 0);
                if (mch && omh) {
                    rec->mesh_comp_h = mch;
                    rec->orig_mesh_h = omh;
                    rec->mesh_is_skinned = is_sk;
                    rec->applied_wire_mesh = wm;
                    mc_set_shared_mesh(mcomp, is_sk, wm);
                } else {
                    if (mch) lm_free(mch);
                    if (omh) lm_free(omh);
                }
            }
        }
        const uint64_t arr = mc_get_mat_array(role, use_mat, n);
        if (!arr) {
            mc_restore_slot_mesh(rec);
            lm_free(rh);
            if (oh) lm_free(oh);
            return;
        }
        rec->applied_mat = use_mat;
        const int new_idx = mc_record_count++;
        mc_hash_set(renderer, new_idx);
        set_mats(renderer, arr, mi_set_mats);
        mc_enforce_renderer_initial(renderer, role, xray);
    } else {
        MC_RECORD* rec = &mc_records[idx];
        rec->view = view;
        rec->role = role;
        const int want_wtex = wire && scene_alive(wire_tex_mat);
        if (rec->applied_wire_mesh && (!wire || want_wtex)) {
            mc_restore_slot_mesh(rec);
        }
        const int wire_mismatch = want_wtex ? (rec->applied_mat != wire_tex_mat)
                                            : (wire ? (!rec->applied_wire_mesh) : (rec->applied_wire_mesh != 0));
        if (wire && !want_wtex && !rec->applied_wire_mesh) {
            int is_sk = 0;
            const uint64_t mcomp = mc_resolve_mesh_comp(renderer, &is_sk);
            const uint64_t om = mcomp ? mc_get_shared_mesh(mcomp, is_sk) : 0;
            const uint64_t wm = om ? mc_get_wire_mesh(om) : 0;
            if (wm && mcomp && om) {
                const uintptr_t mch = lm_hold(mcomp, 0);
                const uintptr_t omh = lm_hold(om, 0);
                if (mch && omh) {
                    rec->mesh_comp_h = mch;
                    rec->orig_mesh_h = omh;
                    rec->mesh_is_skinned = is_sk;
                    rec->applied_wire_mesh = wm;
                    mc_set_shared_mesh(mcomp, is_sk, wm);
                } else {
                    if (mch) lm_free(mch);
                    if (omh) lm_free(omh);
                }
            }
        }
        if (want_wtex)
            use_mat = wire_tex_mat;
        const DWORD verify_ttl = (role == MC_ROLE_GUN || role == MC_ROLE_LOCAL) ? 250u : 4000u;
        if (rec->applied_mat == use_mat && !wire_mismatch && (now - rec->verified_at) < verify_ttl) {
            if (wire && rec->applied_wire_mesh && rec->mesh_comp_h) {
                const uint64_t mc = lm_target(rec->mesh_comp_h);
                if (mc && mc_get_shared_mesh(mc, rec->mesh_is_skinned) != rec->applied_wire_mesh)
                    mc_set_shared_mesh(mc, rec->mesh_is_skinned, rec->applied_wire_mesh);
            }
            return;
        }
        rec->verified_at = now;
        if (wire && rec->applied_wire_mesh && rec->mesh_comp_h) {
            const uint64_t mc = lm_target(rec->mesh_comp_h);
            if (mc && mc_get_shared_mesh(mc, rec->mesh_is_skinned) != rec->applied_wire_mesh)
                mc_set_shared_mesh(mc, rec->mesh_is_skinned, rec->applied_wire_mesh);
        }
        const SC_GET_REF get_mat = DYN_FN(DYN_REND_GET_SHARED_MAT, SC_GET_REF);
        void* mi_get_mat = (void*)rr_dyn_method_info(DYN_REND_GET_SHARED_MAT);
        if (rec->applied_mat == use_mat && get_mat && mi_get_mat &&
            get_mat(renderer, mi_get_mat) == use_mat) {
            mc_keepalive_renderer(renderer, role, xray);
            return;
        }
        const uint64_t cur = get_mats(renderer, mi_get_mats);
        uint64_t data = 0;
        int n = u_array(cur, &data);
        int needs_set = (n <= 0);
        if (!needs_set && PL(data)) {
            for (int k = 0; k < n && k < 16; ++k) {
                if (rr_u64(data + (uint64_t)k * 8) != use_mat) { needs_set = 1; break; }
            }
        }
        if (needs_set) {
            if (n <= 0 || n > 16) n = 1;
            const uint64_t arr = mc_get_mat_array(role, use_mat, n);
            if (!arr) return;
            set_mats(renderer, arr, mi_set_mats);
        }
        rec->applied_mat = use_mat;
        mc_enforce_renderer_initial(renderer, role, xray);
    }
}

static int mc_is_geometry_renderer(uint64_t renderer) {
    static uint64_t k_mesh, k_skinned;
    const uint64_t k = rr_u64(renderer);
    if (!PL(k)) return 0;
    if (k == k_mesh || k == k_skinned) return 1;
    if (!k_mesh && class_named(k, "MeshRenderer")) {
        k_mesh = k;
        return 1;
    }
    if (!k_skinned && class_named(k, "SkinnedMeshRenderer")) {
        k_skinned = k;
        return 1;
    }
    return 0;
}

static int mc_name_is_vehicle_proxy(const char* name) {
    static const char* const bad[] = {
        "shadow", "collider", "trigger", "bound", "hitbox", "proxy", "occlud",
        "decal", "soak", "vfx", "smoke", "skid", "spark", "dust", "flame",
        "exhaust", "cone", "beam", "flare", "marker", "target", "gizmo",
        "debug", "volume", "impostor", "culled", "lod1", "lod2", "lod3",
        "cube", "quad", "plane", "box"
    };
    if (!name || !*name) return 0;
    for (size_t i = 0; i < _countof(bad); ++i) {
        if (mc_ci_contains(name, bad[i])) return 1;
    }
    return 0;
}

static int mc_vehicle_renderer_valid(uint64_t r, SC_GET_REF comp_go, void* mi_comp_go, int require_enabled) {
    if (!scene_alive(r)) return 0;
    if (mc_find_renderer(r) >= 0) return 1;
    if (!mc_is_geometry_renderer(r)) return 0;
    const MC_GET_BOOL get_en = DYN_FN(DYN_REND_GET_EN, MC_GET_BOOL);
    void* mi_ge = (void*)rr_dyn_method_info(DYN_REND_GET_EN);
    if (require_enabled && get_en && mi_ge && !get_en(r, mi_ge)) return 0;
    const SC_GET_INT get_shadow = DYN_FN(DYN_REND_GET_SHADOW, SC_GET_INT);
    void* mi_gs = (void*)rr_dyn_method_info(DYN_REND_GET_SHADOW);
    if (get_shadow && mi_gs && get_shadow(r, mi_gs) == 3) return 0; /* ShadowCastingMode.ShadowsOnly */

    if (comp_go && mi_comp_go) {
        const uint64_t rgo = comp_go(r, mi_comp_go);
        if (!mc_go_active(rgo)) return 0;
        char go_name[96] = {0};
        if (mc_object_name(rgo, go_name, sizeof go_name) && mc_name_is_vehicle_proxy(go_name))
            return 0;

        const uint64_t mf_type = mc_mesh_filter_type();
        const MC_GET_CHILDREN get_children = DYN_FN(DYN_GO_GET_CHILDREN, MC_GET_CHILDREN);
        void* mi_ch = (void*)rr_dyn_method_info(DYN_GO_GET_CHILDREN);
        const SC_GET_REF get_mesh = DYN_FN(DYN_MF_GET_MESH, SC_GET_REF);
        void* mi_gm = (void*)rr_dyn_method_info(DYN_MF_GET_MESH);
        const SC_GET_INT get_vcount = DYN_FN(DYN_MESH_GET_VCOUNT, SC_GET_INT);
        void* mi_vc = (void*)rr_dyn_method_info(DYN_MESH_GET_VCOUNT);
        if (mf_type && get_children && mi_ch && get_mesh && mi_gm) {
            const uint64_t mf_arr = get_children(rgo, mf_type, 0, mi_ch);
            uint64_t mf_data = 0;
            const int mfn = u_array(mf_arr, &mf_data);
            if (mfn > 0 && PL(mf_data)) {
                const uint64_t mf = rr_u64(mf_data);
                const uint64_t mesh = scene_alive(mf) ? get_mesh(mf, mi_gm) : 0;
                if (scene_alive(mesh)) {
                    char mesh_name[96] = {0};
                    if (mc_object_name(mesh, mesh_name, sizeof mesh_name) && mc_name_is_vehicle_proxy(mesh_name))
                        return 0;
                    if (get_vcount && mi_vc) {
                        const int vc = get_vcount(mesh, mi_vc);
                        if (vc > 0 && vc <= 24 && mc_find_renderer(r) < 0 &&
                            mc_ci_contains(go_name, "hull") == 0) {
                            /* Unity primitive Cube has 24 vertices and Quad has 4 vertices. */
                            if (vc == 4 || vc == 8 || vc == 24) return 0;
                        }
                    }
                }
            }
        }
    }
    return 1;
}

static int mc_apply_rvv_renderers(uint64_t rvv, uint64_t view, int role, uint64_t mat,
                                   uint64_t wire_tex_mat, int wire, int skip_role, int xray, DWORD now) {
    if (!u_is(rvv, "RendersVisibleView") || !scene_alive(rvv)) return 0;
    const uint64_t arr = rr_u64(rvv + 0x20u); /* RendersVisibleView._renderers */
    uint64_t data = 0;
    const int n = u_array(arr, &data);
    if (n <= 0 || !PL(data)) return 0;
    int applied = 0;
    for (int i = 0; i < n && i < 128; ++i) {
        const uint64_t r = rr_u64(data + (uint64_t)i * 8);
        if (!scene_alive(r) || !mc_is_geometry_renderer(r)) continue;
        if (skip_role) {
            int existing = mc_find_renderer(r);
            if (existing >= 0 && mc_records[existing].role == skip_role) continue;
        }
        mc_apply_renderer(r, view, role, mat, wire_tex_mat, wire, xray, now);
        ++applied;
    }
    return applied;
}

static void mc_apply_under_gameobject(uint64_t go, uint64_t view, int role, uint64_t mat,
                                      uint64_t wire_tex_mat, int wire,
                                      int skip_role, int xray, int include_inactive,
                                      int vehicle_filter, SC_GET_REF comp_go, void* mi_comp_go, DWORD now) {
    const uint64_t rtype = mc_renderer_type();
    const MC_GET_CHILDREN get_children = DYN_FN(DYN_GO_GET_CHILDREN, MC_GET_CHILDREN);
    void* mi_ch = (void*)rr_dyn_method_info(DYN_GO_GET_CHILDREN);
    if (!rtype || !get_children || !mi_ch || !scene_alive(go)) return;
    const uint64_t arr = get_children(go, rtype, include_inactive ? 1 : 0, mi_ch);
    uint64_t data = 0;
    const int n = u_array(arr, &data);
    for (int i = 0; i < n && i < 128; ++i) {
        const uint64_t r = rr_u64(data + (uint64_t)i * 8);
        if (!scene_alive(r) || !mc_is_geometry_renderer(r)) continue;
        if (vehicle_filter && !mc_vehicle_renderer_valid(r, comp_go, mi_comp_go, 1)) continue;
        if (skip_role) {
            int existing = mc_find_renderer(r);
            if (existing >= 0 && mc_records[existing].role == skip_role) continue;
        }
        mc_apply_renderer(r, view, role, mat, wire_tex_mat, wire, xray, now);
    }
}

static int mc_list_items(uint64_t list, uint64_t* out_data, int max_count) {
    if (!PL(list) || !out_data || max_count <= 0) return 0;
    const uint64_t items = rr_u64(list + 0x10u);
    int size = rr_i32(list + 0x18u);
    if (!PL(items) || size <= 0) return 0;
    uint64_t data = 0;
    const int cap = u_array(items, &data);
    if (cap <= 0 || !PL(data)) return 0;
    if (size > cap) size = cap;
    if (size > max_count) size = max_count;
    *out_data = data;
    return size;
}

static void mc_apply_gun(uint64_t local_view, uint64_t mat, uint64_t wire_tex_mat,
                         int wire, int xray, DWORD now) {
    const SC_GET_REF comp_go = DYN_FN(DYN_COMP_GET_GO, SC_GET_REF);
    void* mi_comp_go = (void*)rr_dyn_method_info(DYN_COMP_GET_GO);
    const MC_GET_CHILDREN get_children = DYN_FN(DYN_GO_GET_CHILDREN, MC_GET_CHILDREN);
    void* mi_ch = (void*)rr_dyn_method_info(DYN_GO_GET_CHILDREN);
    if (!comp_go || !mi_comp_go || !scene_alive(local_view) || !scene_alive(mat)) return;

    static const unsigned parent_offs[] = { 0x88u, 0x90u, 0x48u }; /* PlayerWeaponParent, SetWeaponParent, WeaponParent */
    const uint64_t wtype = mc_weapon_view_type();
    int hit = 0;
    uint64_t active_wv = 0;
    for (int p = 0; p < (int)_countof(parent_offs); ++p) {
        const uint64_t parent_tr = rr_u64(local_view + parent_offs[p]);
        if (!scene_alive(parent_tr)) continue;
        const uint64_t pgo = comp_go(parent_tr, mi_comp_go);
        if (!scene_alive(pgo)) continue;
        int parent_hit = 0;
        if (wtype && get_children && mi_ch) {
            const uint64_t warr = get_children(pgo, wtype, 0, mi_ch);
            uint64_t wdata = 0;
            const int wn = u_array(warr, &wdata);
            for (int w = 0; w < wn && w < 8; ++w) {
                const uint64_t wv = rr_u64(wdata + (uint64_t)w * 8);
                if (!scene_alive(wv)) continue;
                active_wv = wv;
                const uint64_t wrvv = rr_u64(wv + 0x58u); /* CharacterWeaponView.<RendersVisibleView>k__BackingField */
                if (mc_apply_rvv_renderers(wrvv, local_view, MC_ROLE_GUN, mat, wire_tex_mat, wire, 0, xray, now) > 0) {
                    hit = 1;
                    parent_hit = 1;
                }
                const uint64_t wgo = comp_go(wv, mi_comp_go);
                if (scene_alive(wgo)) {
                    mc_apply_under_gameobject(wgo, local_view, MC_ROLE_GUN, mat, wire_tex_mat, wire,
                                              0, xray, 0, 0, comp_go, mi_comp_go, now);
                    hit = 1;
                    parent_hit = 1;
                }
            }
        }
        if (!parent_hit && p != 0) {
            mc_apply_under_gameobject(pgo, local_view, MC_ROLE_GUN, mat, wire_tex_mat, wire,
                                      0, xray, 0, 0, comp_go, mi_comp_go, now);
        }
    }
    if (hit && active_wv) {
        g_mc_gun_last_view = local_view;
        g_mc_gun_last_wv = active_wv;
        g_mc_gun_last_mat = mat;
        g_mc_gun_last_xray = xray;
        g_mc_gun_last_at = now;
    }
}

static int mc_apply_renderer_list(uint64_t list, uint64_t view, uint64_t vehicle_mat,
                                  uint64_t wire_tex_mat, int wire, int xray,
                                  SC_GET_REF comp_go, void* mi_comp_go, DWORD now) {
    uint64_t data = 0;
    const int n = mc_list_items(list, &data, 128);
    int applied = 0;
    for (int i = 0; i < n; ++i) {
        const uint64_t r = rr_u64(data + (uint64_t)i * 8);
        if (!mc_vehicle_renderer_valid(r, comp_go, mi_comp_go, 0)) continue;
        mc_apply_renderer(r, view, MC_ROLE_VEHICLE, vehicle_mat, wire_tex_mat, wire, xray, now);
        ++applied;
    }
    return applied;
}

static int mc_apply_vehicle_dict(uint64_t dict, const char* cls_name, uint64_t vehicle_mat,
                                 uint64_t wire_tex_mat, int wire, int xray,
                                 SC_GET_REF comp_go, void* mi_comp_go, DWORD now,
                                 int* cursor, int max_new, LONGLONG qpc_deadline) {
    uint64_t entries = 0;
    int n = 0, stride = 0;
    if (!comp_go || !mi_comp_go) return 0;
    if (!u_dict(dict, &n, &entries, &stride) || stride != 0x18 || n <= 0 || n > 4096) {
        if (cursor) *cursor = 0;
        return 0;
    }
    const int is_car = (strcmp(cls_name, "CarEntityView") == 0);
    int start = (cursor && *cursor >= 0 && *cursor < n) ? *cursor : 0;
    int processed_new = 0;
    int pending = 0;
    for (int step = 0; step < n; ++step) {
        const int i = (start + step) % n;
        const uint64_t row = entries + (uint64_t)i * 0x18;
        if (rr_i32(row) < 0) continue;
        const uint64_t view = rr_u64(row + 0x10);
        if (!u_is(view, cls_name) || !scene_alive(view)) continue;
        if (mc_view_seen_recent(view, MC_ROLE_VEHICLE, vehicle_mat, xray, wire, now)) continue;
        if (processed_new >= max_new) {
            if (cursor) *cursor = i;
            pending = 1;
            break;
        }
        if (qpc_deadline > 0 && processed_new > 0) {
            LARGE_INTEGER cur_t;
            QueryPerformanceCounter(&cur_t);
            if (cur_t.QuadPart >= qpc_deadline) {
                if (cursor) *cursor = i;
                pending = 1;
                break;
            }
        }
        const uint64_t go = comp_go(view, mi_comp_go);
        if (!scene_alive(go)) continue;
        int occ_done = mc_view_occ_done(view);
        if (xray && !occ_done) {
            mc_disable_occlusion_under(go);
            occ_done = 1;
        }

        int applied = 0;
        if (is_car) {
            const uint64_t cmv = rr_u64(view + 0xB8u); /* CarEntityView.<CarMaterialView>k__BackingField */
            if (scene_alive(cmv) && class_named(rr_u64(cmv), "CarMaterialView")) {
                uint64_t groups_data = 0;
                const int ngroups = mc_list_items(rr_u64(cmv + 0x20u), &groups_data, 32); /* RendererGroups */
                for (int g = 0; g < ngroups; ++g) {
                    const uint64_t group = rr_u64(groups_data + (uint64_t)g * 8);
                    if (!PL(group)) continue;
                    applied += mc_apply_renderer_list(rr_u64(group + 0x18u), view, vehicle_mat,
                                                      wire_tex_mat, wire, xray, comp_go, mi_comp_go, now); /* RenderersSolid */
                }
            }
            /* Shade wheels (_flWheel.._brWheel) when active. */
            static const unsigned wheel_offs[] = { 0x30u, 0x38u, 0x40u, 0x48u };
            for (int w = 0; w < 4; ++w) {
                const uint64_t wt = rr_u64(view + wheel_offs[w]);
                if (!scene_alive(wt)) continue;
                const uint64_t wgo = comp_go(wt, mi_comp_go);
                if (mc_go_active(wgo))
                    mc_apply_under_gameobject(wgo, view, MC_ROLE_VEHICLE, vehicle_mat,
                                              wire_tex_mat, wire, 0, xray, 0, 1, comp_go, mi_comp_go, now);
            }
        } else {
            const uint64_t hmv = rr_u64(view + 0x60u); /* HelicopterEntityView.<HelicopterMaterialView>k__BackingField */
            if (scene_alive(hmv) && class_named(rr_u64(hmv), "HelicopterMaterialView")) {
                applied += mc_apply_renderer_list(rr_u64(hmv + 0x20u), view, vehicle_mat,
                                                  wire_tex_mat, wire, xray, comp_go, mi_comp_go, now); /* Renderers */
            }
        }

        if (applied == 0 && mc_go_active(go))
            mc_apply_under_gameobject(go, view, MC_ROLE_VEHICLE, vehicle_mat,
                                      wire_tex_mat, wire, 0, xray, 0, 1, comp_go, mi_comp_go, now);
        mc_view_mark_seen(view, MC_ROLE_VEHICLE, vehicle_mat, xray, wire, occ_done, now);
        ++processed_new;
    }
    if (!pending && cursor) *cursor = 0;
    return pending;
}

typedef struct {
    int32_t id;
    uint8_t dead;
    uint8_t knocked;
} MC_CHAR_STATE;

static int mc_collect_char_states(MC_CHAR_STATE* out, int max_count) {
    if (!PL(g_battle) || !out || max_count <= 0) return 0;
    uint64_t dict = rr_u64(g_battle + RR_OFF_BATTLE_MODELS);
    uint64_t entries = 0;
    int n = 0, stride = 0;
    if (!u_dict(dict, &n, &entries, &stride) || stride < 0x18 || n <= 0) return 0;
    if (n > 4096) n = 4096;
    const int64_t sim_now = read_sim_now(g_world);
    int count = 0;
    for (int i = 0; i < n && count < max_count; ++i) {
        uint64_t row = entries + (uint64_t)i * (uint64_t)stride;
        if (rr_i32(row) < 0) continue;
        int32_t cid = rr_i32(row + 8);
        uint64_t obj = rr_u64(row + 0x10);
        if (!PL(obj) || rr_u64(obj) != g_k_char) continue;
        uint64_t char_data = rr_u64(obj + RR_OFF_CHAR_DATA);
        uint64_t common_data = PL(char_data) ? rr_u64(char_data + RR_OFF_DATA_COMMON) : 0;
        int dead = 0, knocked = 0;
        read_char_life_state(obj, common_data, sim_now, &dead, &knocked);
        out[count].id = cid;
        out[count].dead = (uint8_t)dead;
        out[count].knocked = (uint8_t)knocked;
        ++count;
    }
    return count;
}

static void mc_forget_all(void) {
    for (int i = mc_record_count - 1; i >= 0; --i) {
        if (mc_records[i].mesh_comp_h) lm_free(mc_records[i].mesh_comp_h);
        if (mc_records[i].orig_mesh_h) lm_free(mc_records[i].orig_mesh_h);
        if (mc_records[i].renderer_h) lm_free(mc_records[i].renderer_h);
        if (mc_records[i].orig_mats_h) lm_free(mc_records[i].orig_mats_h);
    }
    mc_record_count = 0;
    memset(mc_rend_keys, 0, sizeof(mc_rend_keys));
    mc_rend_tombstones = 0;
    for (int i = mc_wire_mesh_count - 1; i >= 0; --i) {
        if (mc_wire_meshes[i].orig_h) lm_free(mc_wire_meshes[i].orig_h);
        if (mc_wire_meshes[i].wire_h) lm_free(mc_wire_meshes[i].wire_h);
    }
    mc_wire_mesh_count = 0;
    mc_unreadable_count = 0;
    if (mc_wire_tex_h) { lm_free(mc_wire_tex_h); mc_wire_tex_h = 0; }
    for (int r = 1; r <= 6; ++r) {
        if (mc_mat_h[r]) { lm_free(mc_mat_h[r]); mc_mat_h[r] = 0; }
        mc_mat_sig[r] = 0;
        mc_mat_state[r] = 0;
        mc_mat_kind[r] = 0;
        if (mc_wtex_mat_h[r]) { lm_free(mc_wtex_mat_h[r]); mc_wtex_mat_h[r] = 0; }
        mc_wtex_mat_sig[r] = 0;
        mc_wtex_mat_state[r] = 0;
        mc_wtex_mat_kind[r] = 0;
        mc_free_role_arrs(r);
    }
    for (int i = mc_occludee_count - 1; i >= 0; --i) {
        if (mc_occludees[i]) lm_free(mc_occludees[i]);
    }
    mc_occludee_count = 0;
    mc_views_clear_all();
}

static int mc_has_active_records(void) {
    return mc_record_count > 0 || mc_occludee_count > 0 || mc_seen_count > 0;
}

static void mat_chams_frame(void) {
    static DWORD last_sweep, gen_changed_at;
    static int prev_want_mask;
    static int prev_xray;
    static int prev_wire_mask;
    static int sweep_pending;
    static int enemy_cursor, car_cursor, heli_cursor;
    static LARGE_INTEGER qpc_freq;
    static volatile LONG mc_enter_once, mc_sweep_once, mc_occ_once, mc_apply_once, mc_done_once;
    if (!qpc_freq.QuadPart) QueryPerformanceFrequency(&qpc_freq);

    BR_Config* cfg = br_get();
    const int want_enemy = cfg->mat_chams != 0 || cfg->wire_chams != 0;
    const int want_local = cfg->local_mat_chams != 0 || cfg->local_wire_chams != 0;
    const int want_gun = cfg->gun_chams != 0;
    const int want_vehicle = cfg->vehicle_chams != 0;
    const int wire_enemy = cfg->wire_chams != 0 || (cfg->cham_style == BR_CHAM_WIREFRAME);
    const int wire_local = cfg->local_wire_chams != 0 || (cfg->local_chams_style == BR_CHAM_WIREFRAME);
    const int wire_gun = (cfg->gun_chams_style == BR_CHAM_WIREFRAME);
    const int wire_vehicle = cfg->wire_chams != 0 || (cfg->vehicle_chams_style == BR_CHAM_WIREFRAME);
    const int wire_mask = (wire_enemy ? 1 : 0) | (wire_local ? 2 : 0) | (wire_vehicle ? 4 : 0) | (wire_gun ? 8 : 0);
    if ((want_enemy || want_local || want_gun || want_vehicle) &&
        InterlockedExchange(&mc_enter_once, 1) == 0) {
        rr_int_trace("mc: enter");
    }
    const int xray = cfg->cham_vis_check == 0;
    const int want_occ_bypass = xray && (want_enemy || want_vehicle);
    const int want_mask = (want_enemy ? 1 : 0) | (want_local ? 2 : 0) |
                          (want_gun ? 4 : 0) | (want_vehicle ? 8 : 0) |
                          (want_occ_bypass ? 16 : 0) |
                          (cfg->show_dead ? 32 : 0) | (cfg->show_knocked ? 64 : 0);

    const DWORD now = GetTickCount();
    const unsigned gen = world_gen();
    if (gen != mc_generation) {
        mc_forget_all();
        mc_generation = gen;
        gen_changed_at = now ? now : 1u;
        prev_want_mask = 0;
        prev_wire_mask = 0;
        last_sweep = 0;
        sweep_pending = 0;
        enemy_cursor = car_cursor = heli_cursor = 0;
    }
    if (!want_enemy) {
        mc_clear_role(MC_ROLE_ENEMY);
        mc_clear_role(MC_ROLE_KNOCKED);
        mc_clear_role(MC_ROLE_DEAD);
    } else {
        if (!cfg->show_knocked) mc_clear_role(MC_ROLE_KNOCKED);
        if (!cfg->show_dead) mc_clear_role(MC_ROLE_DEAD);
    }
    if (!want_local) mc_clear_role(MC_ROLE_LOCAL);
    if (!want_gun) mc_clear_role(MC_ROLE_GUN);
    if (!want_vehicle) mc_clear_role(MC_ROLE_VEHICLE);
    if (!want_occ_bypass || (prev_xray && !xray)) mc_restore_occludees();
    prev_xray = xray;

    if (!want_mask) {
        prev_want_mask = 0;
        mc_views_clear_all();
        sweep_pending = 0;
        cfg->telem_native_chams = 0;
        return;
    }
    const uint64_t world = g_world;
    const uint64_t battle = g_battle;
    const uint64_t updater = g_views_updater;
    if (!PL(world) || !PL(battle) || rr_u64(battle + RR_OFF_BATTLE_WORLD) != world ||
        (gen_changed_at && (now - gen_changed_at) < 750u) || !mc_ensure_api()) {
        cfg->telem_native_chams = mc_record_count;
        return;
    }
    const SC_GET_REF comp_go = DYN_FN(DYN_COMP_GET_GO, SC_GET_REF);
    void* mi_comp_go = (void*)rr_dyn_method_info(DYN_COMP_GET_GO);

    /* Lightweight round-robin keep-alive (4 renderers/frame) to prevent wall-occlusion
     * resets without calling heavy Unity getters/setters across every renderer each tick. */
    if (xray && (want_enemy || want_vehicle) && mc_record_count > 0) {
        static int keep_cursor;
        int checked = 0;
        const int budget = mc_record_count < 4 ? mc_record_count : 4;
        for (int step = 0; step < mc_record_count && checked < budget; ++step) {
            if (keep_cursor >= mc_record_count) keep_cursor = 0;
            const int idx = keep_cursor++;
            const int role = mc_records[idx].role;
            if (!mc_is_enemy_role(role) && role != MC_ROLE_VEHICLE) continue;
            const uint64_t r = lm_target(mc_records[idx].renderer_h);
            mc_keepalive_renderer(r, role, xray);
            ++checked;
        }
    }

    const int enemy_style = cfg->cham_style;
    const int local_style = cfg->local_chams_style;
    const int veh_style = cfg->vehicle_chams_style;
    const int gun_style = cfg->gun_chams_style;
    const int anim_speed = cfg->cham_anim_speed;
    const int enemy_slot = (cfg->wire_chams && !cfg->mat_chams) ? BR_COLOR_OVERLAY_CHAM : BR_COLOR_CHAM;
    const int local_slot = (cfg->local_wire_chams && !cfg->local_mat_chams) ? BR_COLOR_LOCAL_CHAM : BR_COLOR_LOCAL_NATIVE_CHAM;
    const int enemy_op = (cfg->wire_chams && cfg->cham_opacity <= 0) ? 85 : cfg->cham_opacity;
    const int local_op = (cfg->local_wire_chams && cfg->local_chams_opacity <= 0) ? 85 : cfg->local_chams_opacity;
    const int veh_op = (wire_vehicle && cfg->vehicle_chams_opacity <= 0) ? 85 : cfg->vehicle_chams_opacity;

    const MC_MAT_VAL gun_val = mc_eval_style(gun_style, BR_COLOR_GUN_CHAM, 1, cfg->gun_chams_opacity, anim_speed, now);
    const uint64_t gun_mat = want_gun
        ? mc_get_material(MC_ROLE_GUN, &gun_val, cfg->gun_chams_xray, wire_gun)
        : 0;
    const uint64_t gun_wtex = (want_gun && wire_gun)
        ? mc_get_wire_tex_material(MC_ROLE_GUN, &gun_val, cfg->gun_chams_xray)
        : 0;

    const MC_MAT_VAL local_val = mc_eval_style(local_style, local_slot, cfg->local_chams_tint, local_op, anim_speed, now);
    const uint64_t local_mat = want_local
        ? mc_get_material(MC_ROLE_LOCAL, &local_val, 0, wire_local)
        : 0;
    const uint64_t local_wtex = (want_local && wire_local)
        ? mc_get_wire_tex_material(MC_ROLE_LOCAL, &local_val, 0)
        : 0;

    const MC_MAT_VAL enemy_val = mc_eval_style(enemy_style, enemy_slot, cfg->cham_tint, enemy_op, anim_speed, now);
    const uint64_t enemy_mat = want_enemy
        ? mc_get_material(MC_ROLE_ENEMY, &enemy_val, xray, wire_enemy)
        : 0;
    const uint64_t enemy_wtex = (want_enemy && wire_enemy)
        ? mc_get_wire_tex_material(MC_ROLE_ENEMY, &enemy_val, xray)
        : 0;

    const MC_MAT_VAL knocked_val = mc_eval_style(enemy_style, BR_COLOR_DOWN, 1, enemy_op, anim_speed, now);
    const uint64_t knocked_mat = (want_enemy && cfg->show_knocked)
        ? mc_get_material(MC_ROLE_KNOCKED, &knocked_val, xray, wire_enemy)
        : 0;
    const uint64_t knocked_wtex = (want_enemy && cfg->show_knocked && wire_enemy)
        ? mc_get_wire_tex_material(MC_ROLE_KNOCKED, &knocked_val, xray)
        : 0;

    const MC_MAT_VAL dead_val = mc_eval_style(enemy_style, BR_COLOR_DEAD, 1, enemy_op, anim_speed, now);
    const uint64_t dead_mat = (want_enemy && cfg->show_dead)
        ? mc_get_material(MC_ROLE_DEAD, &dead_val, xray, wire_enemy)
        : 0;
    const uint64_t dead_wtex = (want_enemy && cfg->show_dead && wire_enemy)
        ? mc_get_wire_tex_material(MC_ROLE_DEAD, &dead_val, xray)
        : 0;

    const MC_MAT_VAL vehicle_val = mc_eval_style(veh_style, BR_COLOR_VEHICLE_CHAM, 1, veh_op, anim_speed, now);
    const uint64_t vehicle_mat = want_vehicle
        ? mc_get_material(MC_ROLE_VEHICLE, &vehicle_val, xray, wire_vehicle)
        : 0;
    const uint64_t vehicle_wtex = (want_vehicle && wire_vehicle)
        ? mc_get_wire_tex_material(MC_ROLE_VEHICLE, &vehicle_val, xray)
        : 0;

    static DWORD last_gun_sweep;
    const int wire_changed = (wire_mask != prev_wire_mask);
    const DWORD sweep_interval = sweep_pending ? 16u : 600u;
    const int gun_tick = want_gun && gun_mat && ((now - last_gun_sweep) >= 150u || (want_mask & ~prev_want_mask) != 0 || wire_changed);
    const int full_tick = wire_changed || ((want_mask & ~prev_want_mask) != 0) || ((now - last_sweep) >= sweep_interval);
    if (!full_tick && !gun_tick) {
        cfg->telem_native_chams = mc_record_count;
        return;
    }
    if (!full_tick && gun_tick) {
        last_gun_sweep = now;
        for (int i = mc_record_count - 1; i >= 0; --i) {
            if (mc_records[i].role != MC_ROLE_GUN) continue;
            const uint64_t r = lm_target(mc_records[i].renderer_h);
            if (!scene_alive(r)) mc_remove_record(i);
        }
        const uint64_t local = rr_local_player();
        const uint64_t local_view = local ? local_character_view(local) : 0;
        if (scene_alive(local_view))
            mc_apply_gun(local_view, gun_mat, gun_wtex, wire_gun, cfg->gun_chams_xray, now);
        cfg->telem_native_chams = mc_record_count;
        return;
    }
    if (want_mask != prev_want_mask || wire_changed) {
        mc_views_clear_all();
        enemy_cursor = car_cursor = heli_cursor = 0;
    }
    prev_want_mask = want_mask;
    prev_wire_mask = wire_mask;
    last_sweep = now;
    sweep_pending = 0;
    if (want_gun) last_gun_sweep = now;
    if (InterlockedExchange(&mc_sweep_once, 1) == 0) rr_int_trace("mc: sweep_start");

    LARGE_INTEGER sweep_t0;
    QueryPerformanceCounter(&sweep_t0);
    const LONGLONG qpc_deadline = sweep_t0.QuadPart + (qpc_freq.QuadPart / 1100LL); /* ~0.9ms cap per frame */

    /* Prune dead/unloaded renderers cleanly in O(1) swap-remove. */
    for (int i = mc_record_count - 1; i >= 0; --i) {
        const uint64_t r = lm_target(mc_records[i].renderer_h);
        if (!scene_alive(r)) mc_remove_record(i);
    }
    for (int i = mc_occludee_count - 1; i >= 0; --i) {
        const uint64_t occ = lm_target(mc_occludees[i]);
        if (!scene_alive(occ)) {
            lm_free(mc_occludees[i]);
            mc_occludees[i] = mc_occludees[--mc_occludee_count];
        }
    }

    const uint64_t local = (want_gun || want_local || want_enemy || want_occ_bypass) ? rr_local_player() : 0;
    const uint64_t local_view = local ? local_character_view(local) : 0;

    /* Apply gun chams first so local body chams skip gun renderers cleanly. */
    if (want_gun && gun_mat && scene_alive(local_view))
        mc_apply_gun(local_view, gun_mat, gun_wtex, wire_gun, cfg->gun_chams_xray, now);

    if (want_local && local_mat && scene_alive(local_view) && comp_go && mi_comp_go) {
        const uint64_t rvv = rr_u64(local_view + 0xB0u); /* RendersVisibleView */
        if (mc_apply_rvv_renderers(rvv, local_view, MC_ROLE_LOCAL, local_mat, local_wtex, wire_local,
                                   want_gun ? MC_ROLE_GUN : 0, 0, now) == 0) {
            const uint64_t target = (u_is(rvv, "RendersVisibleView") && scene_alive(rvv)) ? rvv : local_view;
            const uint64_t go = mc_comp_go(comp_go, target, mi_comp_go);
            if (go)
                mc_apply_under_gameobject(go, local_view, MC_ROLE_LOCAL, local_mat, local_wtex, wire_local,
                                          want_gun ? MC_ROLE_GUN : 0, 0, 0, 0, comp_go, mi_comp_go, now);
        }
    }

    if (comp_go && mi_comp_go && rr_u64(battle + RR_OFF_BATTLE_WORLD) == world &&
        views_updater_valid(updater, battle)) {
        if (want_enemy && enemy_mat) {
            MC_CHAR_STATE char_states[RR_MAX_PLAYERS];
            const int nstates = mc_collect_char_states(char_states, RR_MAX_PLAYERS);
            uint64_t entries = 0;
            int n = 0, stride = 0;
            if (u_dict(rr_u64(updater + RR_OFF_VIEWS_CHARACTERS), &n, &entries, &stride) &&
                stride == 0x18 && n > 0 && n <= 4096) {
                const int start = (enemy_cursor >= 0 && enemy_cursor < n) ? enemy_cursor : 0;
                int applied_new = 0;
                int enemy_pending = 0;
                for (int step = 0; step < n; ++step) {
                    const int i = (start + step) % n;
                    const uint64_t row = entries + (uint64_t)i * 0x18;
                    if (rr_i32(row) < 0) continue;
                    const int32_t cid = rr_i32(row + 8);
                    const uint64_t view = rr_u64(row + 0x10);
                    if (!view || view == local_view || !u_is(view, "BattleCharacterEntityView") || !scene_alive(view)) continue;
                    int is_dead = 0, is_knocked = 0;
                    for (int s = 0; s < nstates; ++s) {
                        if (char_states[s].id == cid) {
                            is_dead = char_states[s].dead;
                            is_knocked = char_states[s].knocked;
                            break;
                        }
                    }
                    const int skip_enemy = (is_dead && !cfg->show_dead) || (is_knocked && !cfg->show_knocked);
                    if (skip_enemy) {
                        mc_clear_view_enemy(view);
                        continue;
                    }
                    const int use_role = is_dead ? MC_ROLE_DEAD : (is_knocked ? MC_ROLE_KNOCKED : MC_ROLE_ENEMY);
                    const uint64_t use_mat = is_dead ? dead_mat : (is_knocked ? knocked_mat : enemy_mat);
                    const uint64_t use_wtex = wire_enemy ? (is_dead ? dead_wtex : (is_knocked ? knocked_wtex : enemy_wtex)) : 0;
                    if (mc_view_seen_recent(view, use_role, use_mat, xray, wire_enemy, now))
                        continue;
                    if (applied_new >= 8) {
                        enemy_cursor = i;
                        enemy_pending = 1;
                        break;
                    }
                    if (applied_new > 0) {
                        LARGE_INTEGER cur_t;
                        QueryPerformanceCounter(&cur_t);
                        if (cur_t.QuadPart >= qpc_deadline) {
                            enemy_cursor = i;
                            enemy_pending = 1;
                            break;
                        }
                    }
                    if (!scene_alive_verified(view)) continue;
                    int occ_done = mc_view_occ_done(view);
                    if (xray && !occ_done) {
                        const uint64_t view_go = mc_comp_go(comp_go, view, mi_comp_go);
                        if (view_go) {
                            mc_disable_occlusion_under(view_go);
                            occ_done = 1;
                        }
                    }
                    if (InterlockedExchange(&mc_occ_once, 1) == 0) rr_int_trace("mc: occ_ok");
                    if (use_mat) {
                        const uint64_t rvv = rr_u64(view + 0xB0u);
                        if (mc_apply_rvv_renderers(rvv, view, use_role, use_mat, use_wtex, wire_enemy, 0, xray, now) == 0) {
                            const uint64_t target = (u_is(rvv, "RendersVisibleView") && scene_alive(rvv)) ? rvv : view;
                            const uint64_t go = mc_comp_go(comp_go, target, mi_comp_go);
                            if (go)
                                mc_apply_under_gameobject(go, view, use_role, use_mat, use_wtex, wire_enemy,
                                                          0, xray, 0, 0, comp_go, mi_comp_go, now);
                        }
                        if (InterlockedExchange(&mc_apply_once, 1) == 0) rr_int_trace("mc: apply_ok");
                    }
                    mc_view_mark_seen(view, use_role, use_mat, xray, wire_enemy, occ_done, now);
                    ++applied_new;
                }
                if (!enemy_pending) enemy_cursor = 0;
                else sweep_pending = 1;
            }
        }
        if (want_vehicle && vehicle_mat) {
            if (mc_apply_vehicle_dict(rr_u64(updater + RR_OFF_VIEWS_CARS), "CarEntityView",
                                      vehicle_mat, vehicle_wtex, wire_vehicle, xray, comp_go, mi_comp_go,
                                      now, &car_cursor, 4, qpc_deadline)) {
                sweep_pending = 1;
            }
            if (mc_apply_vehicle_dict(rr_u64(updater + RR_OFF_VIEWS_HELICOPTERS), "HelicopterEntityView",
                                      vehicle_mat, vehicle_wtex, wire_vehicle, xray, comp_go, mi_comp_go,
                                      now, &heli_cursor, 2, qpc_deadline)) {
                sweep_pending = 1;
            }
        }
    }

    cfg->telem_native_chams = mc_record_count;
    if (InterlockedExchange(&mc_done_once, 1) == 0) rr_int_trace("mc: sweep_done");
}
