#include "rr_tung_tung_data.inc"

/* Runs on Unity's camera thread. Only the confirmed local view is edited. */
typedef uint64_t (*LM_NEW_OBJECT)(uint64_t);
typedef uint64_t (*LM_NEW_ARRAY)(uint64_t, size_t);
typedef uint64_t (*LM_STRING)(const char*);
typedef uintptr_t (*LM_HOLD)(uint64_t, unsigned char);
typedef uint64_t (*LM_TARGET)(uintptr_t);
typedef void (*LM_FREE)(uintptr_t);
typedef void (*LM_OBJECT_CALL)(uint64_t, void*);
typedef void (*LM_BOOL)(uint64_t, unsigned char, void*);

static LM_NEW_OBJECT lm_new_object;
static LM_NEW_ARRAY lm_new_array;
static LM_STRING lm_string;
static LM_HOLD lm_hold;
static LM_TARGET lm_target;
static LM_FREE lm_free;

static uintptr_t lm_object, lm_mesh, lm_texture, lm_material;
static uint64_t lm_view;
static unsigned lm_generation;
static uintptr_t lm_hidden[128];
static int lm_hidden_count;
static const char* lm_stage;

static void lm_trace(const char* step) {
    lm_stage = step;
    char dir[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", dir, (DWORD)sizeof(dir));
    if (!n || n + 32 >= sizeof(dir)) return;
    strcat_s(dir, sizeof(dir), "\\D3DCache");
    CreateDirectoryA(dir, NULL);
    strcat_s(dir, sizeof(dir), "\\tung_model.log");
    FILE* f = fopen(dir, "a");
    if (f) {
        fprintf(f, "%s\n", step ? step : "");
        fflush(f);
        fclose(f);
    }
}

static void lm_trace_reset(void) {
    char dir[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", dir, (DWORD)sizeof(dir));
    if (!n || n + 32 >= sizeof(dir)) return;
    strcat_s(dir, sizeof(dir), "\\D3DCache\\tung_model.log");
    FILE* f = fopen(dir, "w");
    if (f) fclose(f);
}

static uint64_t lm_class(const char* assembly_name, const char* namespc, const char* name) {
    HMODULE assembly = (HMODULE)(uintptr_t)g_module;
    typedef const void* (*OPEN_ASSEMBLY)(void*, const char*);
    typedef void (*RT_INIT)(uint64_t);
    const RR_DOMAIN_GET domain_get = (RR_DOMAIN_GET)GetProcAddress(assembly, "il2cpp_domain_get");
    const OPEN_ASSEMBLY open_assembly = (OPEN_ASSEMBLY)GetProcAddress(assembly, "il2cpp_domain_assembly_open");
    const RR_ASM_IMAGE image_of = (RR_ASM_IMAGE)GetProcAddress(assembly, "il2cpp_assembly_get_image");
    const RR_CLASS_FROM_NAME lookup = (RR_CLASS_FROM_NAME)GetProcAddress(assembly, "il2cpp_class_from_name");
    const RT_INIT rt_init = (RT_INIT)GetProcAddress(assembly, "il2cpp_runtime_class_init");
    uint64_t klass = 0;
    if (domain_get && open_assembly && image_of && lookup) {
        void* domain = domain_get();
        const void* managed_assembly = domain ? open_assembly(domain, assembly_name) : NULL;
        const void* image = managed_assembly ? image_of(managed_assembly) : NULL;
        klass = image ? (uint64_t)(uintptr_t)lookup(image, namespc, name) : 0;
    }
    if (!klass) klass = resolve_class_api(name);
    if (klass && rt_init) rt_init(klass);
    return klass;
}

static uint64_t lm_type(const char* name) {
    HMODULE assembly = (HMODULE)(uintptr_t)g_module;
    typedef uint64_t (*TYPE_FN)(uint64_t);
    const TYPE_FN class_type = (TYPE_FN)GetProcAddress(assembly, "il2cpp_class_get_type");
    const TYPE_FN type_object = (TYPE_FN)GetProcAddress(assembly, "il2cpp_type_get_object");
    const uint64_t klass = lm_class("UnityEngine.CoreModule", "UnityEngine", name);
    return klass && class_type && type_object ? type_object(class_type(klass)) : 0;
}

static uint64_t lm_pinned_type(uintptr_t* cache_handle, const char* name) {
    if (*cache_handle && lm_target) {
        const uint64_t obj = lm_target(*cache_handle);
        if (PL(obj)) return obj;
        if (lm_free) lm_free(*cache_handle);
        *cache_handle = 0;
    }
    const uint64_t t = lm_type(name);
    if (t && lm_hold) *cache_handle = lm_hold(t, 0);
    return t;
}

static int lm_body_renderers(uint64_t view, uint64_t* data) {
    static uintptr_t type_h;
    const uint64_t type = lm_pinned_type(&type_h, "SkinnedMeshRenderer");
    const SC_GET_REF comp_go = DYN_FN(DYN_COMP_GET_GO, SC_GET_REF);
    void* mi_go = (void*)rr_dyn_method_info(DYN_COMP_GET_GO);
    typedef uint64_t (*GET_CHILDREN)(uint64_t, uint64_t, unsigned char, void*);
    const GET_CHILDREN get_children = DYN_FN(DYN_GO_GET_CHILDREN, GET_CHILDREN);
    void* mi_children = (void*)rr_dyn_method_info(DYN_GO_GET_CHILDREN);
    const uint64_t root = (comp_go && mi_go) ? comp_go(view, mi_go) : 0;
    if (!type || !get_children || !mi_children || !scene_alive(root)) return 0;
    const uint64_t children = get_children(root, type, 1, mi_children);
    const int count = u_array(children, data);
    return count <= 512 ? count : 0;
}

static uint64_t lm_body_shader(uint64_t view, uint64_t texture_property) {
    uint64_t data = 0;
    uint64_t fallback = 0;
    const int count = lm_body_renderers(view, &data);
    typedef unsigned char (*HAS_PROPERTY)(uint64_t, uint64_t, void*);
    const SC_GET_REF get_mat = DYN_FN(DYN_REND_GET_SHARED_MAT, SC_GET_REF);
    void* mi_mat = (void*)rr_dyn_method_info(DYN_REND_GET_SHARED_MAT);
    const SC_GET_REF get_shader = DYN_FN(DYN_MAT_GET_SHADER, SC_GET_REF);
    void* mi_shader = (void*)rr_dyn_method_info(DYN_MAT_GET_SHADER);
    const HAS_PROPERTY has_prop = DYN_FN(DYN_MAT_HAS_PROP, HAS_PROPERTY);
    void* mi_has = (void*)rr_dyn_method_info(DYN_MAT_HAS_PROP);
    if (!get_mat || !mi_mat || !get_shader || !mi_shader) return 0;
    for (int i = 0; i < count; ++i) {
        const uint64_t renderer = rr_u64(data + (uint64_t)i * 8);
        if (!scene_alive(renderer)) continue;
        const uint64_t material = get_mat(renderer, mi_mat);
        if (!scene_alive(material)) continue;
        const uint64_t shader = get_shader(material, mi_shader);
        if (!scene_alive(shader)) continue;
        if (has_prop && mi_has && texture_property && has_prop(material, texture_property, mi_has)) return shader;
        if (!fallback) fallback = shader;
    }
    return fallback;
}

static void lm_destroy(uintptr_t* handle) {
    if (!*handle) return;
    const uint64_t object = lm_target(*handle);
    const LM_OBJECT_CALL destroy_fn = DYN_FN(DYN_OBJ_DESTROY, LM_OBJECT_CALL);
    void* mi_destroy = (void*)rr_dyn_method_info(DYN_OBJ_DESTROY);
    if (scene_alive(object) && destroy_fn && mi_destroy) destroy_fn(object, mi_destroy);
    lm_free(*handle);
    *handle = 0;
}

static void lm_reset(void) {
    const LM_BOOL set_force_off = DYN_FN(DYN_REND_SET_FORCE_OFF, LM_BOOL);
    void* mi_force_off = (void*)rr_dyn_method_info(DYN_REND_SET_FORCE_OFF);
    for (int i = 0; i < lm_hidden_count; ++i) {
        const uint64_t renderer = lm_target(lm_hidden[i]);
        if (scene_alive(renderer) && set_force_off && mi_force_off) set_force_off(renderer, 0, mi_force_off);
        lm_free(lm_hidden[i]);
    }
    lm_hidden_count = 0;
    lm_destroy(&lm_object);
    lm_destroy(&lm_mesh);
    lm_destroy(&lm_material);
    lm_destroy(&lm_texture);
    lm_view = 0;
}

static uint64_t lm_array(const char* element, const unsigned char* bytes, size_t size, size_t stride) {
    const int system = !strcmp(element, "Int32") || !strcmp(element, "Byte");
    lm_stage = element;
    const uint64_t klass = system ? lm_class("mscorlib", "System", element)
                                  : lm_class("UnityEngine.CoreModule", "UnityEngine", element);
    if (!klass) return 0;
    const uint64_t array = lm_new_array(klass, size / stride);
    if (array) memcpy((void*)(uintptr_t)(array + 0x20), bytes, size);
    return array;
}

static int lm_mesh_data(uint64_t mesh) {
    const SC_SET_REF set_verts = DYN_FN(DYN_MESH_SET_VERTS, SC_SET_REF);
    void* mi_verts = (void*)rr_dyn_method_info(DYN_MESH_SET_VERTS);
    const SC_SET_REF set_norms = DYN_FN(DYN_MESH_SET_NORMS, SC_SET_REF);
    void* mi_norms = (void*)rr_dyn_method_info(DYN_MESH_SET_NORMS);
    const SC_SET_REF set_uv = DYN_FN(DYN_MESH_SET_UV, SC_SET_REF);
    void* mi_uv = (void*)rr_dyn_method_info(DYN_MESH_SET_UV);
    const SC_SET_REF set_tris = DYN_FN(DYN_MESH_SET_TRIS, SC_SET_REF);
    void* mi_tris = (void*)rr_dyn_method_info(DYN_MESH_SET_TRIS);
    const LM_OBJECT_CALL recalc = DYN_FN(DYN_MESH_RECALC_BOUNDS, LM_OBJECT_CALL);
    void* mi_recalc = (void*)rr_dyn_method_info(DYN_MESH_RECALC_BOUNDS);
    if (!set_verts || !mi_verts || !set_norms || !mi_norms || !set_uv || !mi_uv ||
        !set_tris || !mi_tris || !recalc || !mi_recalc) return 0;
    const uint64_t vertices = lm_array("Vector3", model_positions, sizeof model_positions, 12);
    if (!vertices) return 0;
    set_verts(mesh, vertices, mi_verts);
    const uint64_t normals = lm_array("Vector3", model_normals, sizeof model_normals, 12);
    if (!normals) return 0;
    set_norms(mesh, normals, mi_norms);
    const uint64_t uv = lm_array("Vector2", model_uv, sizeof model_uv, 8);
    if (!uv) return 0;
    set_uv(mesh, uv, mi_uv);
    const uint64_t triangles = lm_array("Int32", model_triangles, sizeof model_triangles, 4);
    if (!triangles) return 0;
    set_tris(mesh, triangles, mi_tris);
    recalc(mesh, mi_recalc);
    return 1;
}

static int lm_create(uint64_t view) {
    lm_trace_reset();
    lm_trace("IL2CPP exports");
    HMODULE assembly = (HMODULE)(uintptr_t)g_module;
    lm_new_object = (LM_NEW_OBJECT)GetProcAddress(assembly, "il2cpp_object_new");
    lm_new_array = (LM_NEW_ARRAY)GetProcAddress(assembly, "il2cpp_array_new");
    lm_string = (LM_STRING)GetProcAddress(assembly, "il2cpp_string_new");
    lm_hold = (LM_HOLD)GetProcAddress(assembly, "il2cpp_gchandle_new");
    lm_target = (LM_TARGET)GetProcAddress(assembly, "il2cpp_gchandle_get_target");
    lm_free = (LM_FREE)GetProcAddress(assembly, "il2cpp_gchandle_free");
    if (!lm_new_object || !lm_new_array || !lm_string || !lm_hold || !lm_target || !lm_free) return 0;

    lm_trace("Unity classes and local transform");
    const uint64_t mesh_class = lm_class("UnityEngine.CoreModule", "UnityEngine", "Mesh");
    const uint64_t texture_class = lm_class("UnityEngine.CoreModule", "UnityEngine", "Texture2D");
    const uint64_t material_class = lm_class("UnityEngine.CoreModule", "UnityEngine", "Material");
    const uint64_t object_class = lm_class("UnityEngine.CoreModule", "UnityEngine", "GameObject");
    (void)lm_class("UnityEngine.ImageConversionModule", "UnityEngine", "ImageConversion");
    static uintptr_t filter_type_h, renderer_type_h;
    const uint64_t filter_type = lm_pinned_type(&filter_type_h, "MeshFilter");
    const uint64_t renderer_type = lm_pinned_type(&renderer_type_h, "MeshRenderer");
    const SC_GET_REF comp_tr = DYN_FN(DYN_COMP_GET_TR, SC_GET_REF);
    void* mi_comp_tr = (void*)rr_dyn_method_info(DYN_COMP_GET_TR);
    const uint64_t parent = (comp_tr && mi_comp_tr) ? comp_tr(view, mi_comp_tr) : 0;
    if (!mesh_class || !material_class || !object_class ||
        !filter_type || !renderer_type || !scene_alive(parent)) return 0;

    lm_trace("mesh construction");
    const LM_OBJECT_CALL mesh_ctor = DYN_FN(DYN_MESH_CTOR, LM_OBJECT_CALL);
    void* mi_mesh_ctor = (void*)rr_dyn_method_info(DYN_MESH_CTOR);
    const uint64_t mesh = (mesh_ctor && mi_mesh_ctor) ? lm_new_object(mesh_class) : 0;
    if (!mesh || !(lm_mesh = lm_hold(mesh, 0))) return 0;
    mesh_ctor(mesh, mi_mesh_ctor);
    if (!scene_alive(mesh) || !lm_mesh_data(mesh)) return 0;

    lm_trace("texture construction");
    const uint64_t texture = texture_class ? lm_new_object(texture_class) : 0;
    int textured = 0;
    typedef void (*TEXTURE_CTOR)(uint64_t, int, int, void*);
    typedef unsigned char (*LOAD_IMAGE)(uint64_t, uint64_t, void*);
    const TEXTURE_CTOR tex_ctor = DYN_FN(DYN_TEX2D_CTOR, TEXTURE_CTOR);
    void* mi_tex_ctor = (void*)rr_dyn_method_info(DYN_TEX2D_CTOR);
    const LOAD_IMAGE load_img = DYN_FN(DYN_IMG_LOAD, LOAD_IMAGE);
    void* mi_load_img = (void*)rr_dyn_method_info(DYN_IMG_LOAD);
    if (texture && tex_ctor && mi_tex_ctor && load_img && mi_load_img && (lm_texture = lm_hold(texture, 0))) {
        tex_ctor(texture, 2, 2, mi_tex_ctor);
        const uint64_t png = lm_array("Byte", model_png, sizeof model_png, 1);
        lm_trace("texture LoadImage");
        textured = png && scene_alive(texture) && load_img(texture, png, mi_load_img);
    }
    if (!textured) {
        lm_destroy(&lm_texture);
        rr_int_log("model > Tung Tung texture unavailable, using plain material");
    }

    lm_trace("shader lookup");
    const SC_GET_REF shader_find = DYN_FN(DYN_SHADER_FIND, SC_GET_REF);
    void* mi_shader_find = (void*)rr_dyn_method_info(DYN_SHADER_FIND);
    const uint64_t s_unlit = lm_string("Universal Render Pipeline/Unlit");
    const uint64_t s_lit = lm_string("Universal Render Pipeline/Lit");
    const uint64_t s_bmap = lm_string("_BaseMap");
    uint64_t shader = (shader_find && mi_shader_find && s_unlit) ? shader_find(s_unlit, mi_shader_find) : 0;
    if (!scene_alive(shader) && shader_find && mi_shader_find && s_lit)
        shader = shader_find(s_lit, mi_shader_find);
    if (!scene_alive(shader))
        shader = lm_body_shader(view, s_bmap);
    if (!scene_alive(shader)) return 0;

    lm_trace("material construction");
    const SC_SET_REF mat_ctor = DYN_FN(DYN_MAT_CTOR_SHADER, SC_SET_REF);
    void* mi_mat_ctor = (void*)rr_dyn_method_info(DYN_MAT_CTOR_SHADER);
    const uint64_t material = (mat_ctor && mi_mat_ctor) ? lm_new_object(material_class) : 0;
    if (!material || !(lm_material = lm_hold(material, 0))) return 0;
    mat_ctor(material, shader, mi_mat_ctor);
    if (!scene_alive(material)) return 0;
    typedef void (*SET_TEXTURE)(uint64_t, uint64_t, uint64_t, void*);
    if (textured) {
        typedef unsigned char (*HAS_PROPERTY)(uint64_t, uint64_t, void*);
        const HAS_PROPERTY has_prop = DYN_FN(DYN_MAT_HAS_PROP, HAS_PROPERTY);
        void* mi_has_prop = (void*)rr_dyn_method_info(DYN_MAT_HAS_PROP);
        const SET_TEXTURE set_tex = DYN_FN(DYN_MAT_SET_TEX, SET_TEXTURE);
        void* mi_set_tex = (void*)rr_dyn_method_info(DYN_MAT_SET_TEX);
        if (has_prop && mi_has_prop && set_tex && mi_set_tex) {
            const char* properties[] = {"_BaseMap", "_MainTex"};
            for (int i = 0; i < _countof(properties); ++i) {
                const uint64_t property = lm_string(properties[i]);
                if (property && has_prop(material, property, mi_has_prop))
                    set_tex(material, property, texture, mi_set_tex);
            }
        }
    }

    lm_trace("GameObject construction");
    const SC_SET_REF go_ctor = DYN_FN(DYN_GO_CTOR_NAME, SC_SET_REF);
    void* mi_go_ctor = (void*)rr_dyn_method_info(DYN_GO_CTOR_NAME);
    const SC_SET_REF obj_set_name = DYN_FN(DYN_OBJ_SET_NAME, SC_SET_REF);
    void* mi_set_name = (void*)rr_dyn_method_info(DYN_OBJ_SET_NAME);
    const uint64_t go_name = lm_string("Tung Tung Tung Sahur");
    const uint64_t object = (go_ctor && mi_go_ctor && go_name) ? lm_new_object(object_class) : 0;
    if (!object || !(lm_object = lm_hold(object, 0))) return 0;
    go_ctor(object, go_name, mi_go_ctor);
    if (obj_set_name && mi_set_name && go_name) obj_set_name(object, go_name, mi_set_name);
    if (!scene_alive(object)) return 0;

    lm_trace("MeshFilter and MeshRenderer");
    typedef uint64_t (*ADD_COMPONENT)(uint64_t, uint64_t, void*);
    const ADD_COMPONENT add_comp = DYN_FN(DYN_GO_ADD_COMP, ADD_COMPONENT);
    void* mi_add_comp = (void*)rr_dyn_method_info(DYN_GO_ADD_COMP);
    const SC_GET_REF go_tr = DYN_FN(DYN_GO_GET_TR, SC_GET_REF);
    void* mi_go_tr = (void*)rr_dyn_method_info(DYN_GO_GET_TR);
    const SC_SET_REF mf_set_mesh = DYN_FN(DYN_MF_SET_MESH, SC_SET_REF);
    void* mi_mf_mesh = (void*)rr_dyn_method_info(DYN_MF_SET_MESH);
    const SC_SET_REF rend_set_mat = DYN_FN(DYN_REND_SET_SHARED_MAT, SC_SET_REF);
    void* mi_rend_mat = (void*)rr_dyn_method_info(DYN_REND_SET_SHARED_MAT);
    typedef void (*SET_PARENT)(uint64_t, uint64_t, unsigned char, void*);
    const SET_PARENT set_parent = DYN_FN(DYN_TR_SET_PARENT, SET_PARENT);
    void* mi_set_parent = (void*)rr_dyn_method_info(DYN_TR_SET_PARENT);
    if (!add_comp || !mi_add_comp || !go_tr || !mi_go_tr || !mf_set_mesh || !mi_mf_mesh ||
        !rend_set_mat || !mi_rend_mat || !set_parent || !mi_set_parent) return 0;
    const uint64_t filter = add_comp(object, filter_type, mi_add_comp);
    const uint64_t renderer = add_comp(object, renderer_type, mi_add_comp);
    const uint64_t transform = go_tr(object, mi_go_tr);
    if (!scene_alive(filter) || !scene_alive(renderer) || !scene_alive(transform)) return 0;
    mf_set_mesh(filter, mesh, mi_mf_mesh);
    rend_set_mat(renderer, material, mi_rend_mat);
    set_parent(transform, parent, 0, mi_set_parent);
    lm_trace("attached ok");
    return 1;
}

static int lm_has_active_state(void) {
    return lm_object != 0 || lm_hidden_count > 0 || lm_view != 0;
}

static void local_model_frame(int enabled) {
    static DWORD last_check, last_renderer_sweep;
    static uint64_t failed_view;
    if (!enabled && !lm_object && !lm_hidden_count && !lm_view) return;
    const DWORD now = GetTickCount();
    const unsigned generation = world_gen();
    if (!enabled) {
        lm_reset();
        failed_view = 0;
        last_check = 0;
        lm_generation = generation;
        return;
    }
    const DWORD interval = (lm_object && lm_view && lm_hidden_count > 0) ? 1500u : 250u;
    if (now - last_check < interval) return;
    last_check = now;
    if (generation != lm_generation) {
        lm_reset();
        failed_view = 0;
        lm_generation = generation;
    }
    const uint64_t local = PL(g_world) ? rr_local_player() : 0;
    uint64_t view = (lm_object && lm_view && scene_alive(lm_view)) ? lm_view : 0;
    if (!view || now - last_renderer_sweep >= 1500u) {
        const uint64_t fresh_view = local ? local_character_view(local) : 0;
        if (fresh_view) view = fresh_view;
        else if (!local) view = 0;
    }
    if (view != lm_view) lm_reset();
    if (!scene_alive(view) || view == failed_view) return;
    if (!lm_object) {
        int created = 0;
        __try {
            created = lm_create(view);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            created = 0;
        }
        if (!created) {
            lm_reset();
            failed_view = view;
            lm_trace("create failed");
            rr_int_log("model > Tung Tung setup failed at %s", lm_stage);
            return;
        }
        lm_view = view;
        last_renderer_sweep = 0;
        rr_int_log("model > Tung Tung attached to local player");
    }

    if (last_renderer_sweep && now - last_renderer_sweep < 1500u) return;
    last_renderer_sweep = now ? now : 1;
    uint64_t data = 0;
    const int count = lm_body_renderers(view, &data);
    typedef unsigned char (*GET_BOOL)(uint64_t, void*);
    const GET_BOOL get_force_off = DYN_FN(DYN_REND_GET_FORCE_OFF, GET_BOOL);
    void* mi_get_force = (void*)rr_dyn_method_info(DYN_REND_GET_FORCE_OFF);
    const LM_BOOL set_force_off = DYN_FN(DYN_REND_SET_FORCE_OFF, LM_BOOL);
    void* mi_set_force = (void*)rr_dyn_method_info(DYN_REND_SET_FORCE_OFF);
    if (!get_force_off || !mi_get_force || !set_force_off || !mi_set_force) return;
    for (int i = 0; i < count && lm_hidden_count < _countof(lm_hidden); ++i) {
        const uint64_t renderer = rr_u64(data + (uint64_t)i * 8);
        if (!scene_alive(renderer) || get_force_off(renderer, mi_get_force)) continue;
        int tracked = 0;
        for (int j = 0; j < lm_hidden_count; ++j) {
            if (lm_target(lm_hidden[j]) == renderer) { tracked = 1; break; }
        }
        if (!tracked) {
            const uintptr_t handle = lm_hold(renderer, 0);
            if (!handle) continue;
            lm_hidden[lm_hidden_count++] = handle;
        }
        set_force_off(renderer, 1, mi_set_force);
    }
    lm_trace("renderers hidden ok");
}
