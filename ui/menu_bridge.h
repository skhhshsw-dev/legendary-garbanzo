/* menu_bridge.h - Shared integer settings, limits, colors and menu telemetry.
 * BR_SETTINGS is the schema used for declarations, defaults and validation.
 */
#ifndef MENU_BRIDGE_H
#define MENU_BRIDGE_H

#ifdef __cplusplus
extern "C" {
#endif

#define BR_MAGIC 0x57444D31u
#ifdef RR_INTERNAL
#define BR_VERSION 27u
#else
#define BR_VERSION 26u
#endif
#define BR_DEFAULT_MENU_KEY 0x2D  /* VK_INSERT */
#define BR_ESP_TOGGLE_KEY 0x24    /* VK_HOME */
#define BR_MAX_DISTANCE_METRES 5000
enum {
    BR_COLOR_BOX = 0, BR_COLOR_DOWN = 5, BR_COLOR_NAME, BR_COLOR_WEAPON,
    BR_COLOR_DISTANCE, BR_COLOR_ARMOR, BR_COLOR_FOV = 14,
    BR_COLOR_SKELETON, BR_COLOR_HP_HIGH = 17, BR_COLOR_HP_MID,
    BR_COLOR_HP_LOW, BR_COLOR_CRIMINAL, BR_COLOR_POLICE, BR_COLOR_CIVILIAN,
    BR_COLOR_FOV_FILL, BR_COLOR_FOV_GRADIENT, BR_COLOR_CHAM,
    BR_COLOR_TRACER, BR_COLOR_OOF, BR_COLOR_SKY, BR_COLOR_FOG,
    BR_COLOR_LOCAL_CHAM, BR_COLOR_LOCAL_BOX, BR_COLOR_LOCAL_SKELETON,
    BR_COLOR_LOCAL_NAME, BR_COLOR_LOCAL_WEAPON, BR_COLOR_LOCAL_DISTANCE, BR_COLOR_LOCAL_ARMOR,
    BR_COLOR_TARGET, BR_COLOR_SNAP, BR_COLOR_HEAD_DOT, BR_COLOR_ARMOR_BAR,
    BR_COLOR_CROSSHAIR, BR_COLOR_VEHICLE, BR_COLOR_LOOT, BR_COLOR_HITMARKER,
#ifdef RR_INTERNAL
    BR_COLOR_OVERLAY_CHAM, BR_COLOR_LOCAL_NATIVE_CHAM, BR_COLOR_VEHICLE_CHAM, BR_COLOR_GUN_CHAM,
#endif
    BR_COLOR_DEAD,
    BR_COLOR_VISIBLE,
    BR_COLOR_VELOCITY,
    BR_COLOR_VIEWRAY,
    BR_COLOR_KEYBINDS,
    BR_COLOR_COUNT
};

/* Chams fill materials, in menu order. rr_draw.c shades per vertex from the
 * projected hull; the enum is shared so the combo index and the shader agree. */
#define BR_CHAM_FLAT 0
#define BR_CHAM_ICE 1
#define BR_CHAM_PLASMA 2
#define BR_CHAM_EMBER 3
#define BR_CHAM_OBSIDIAN 4
#define BR_CHAM_ABYSS 5
#define BR_CHAM_PULSE 6
#define BR_CHAM_INVISIBLE 7
#define BR_CHAM_MARBLE 8
#define BR_CHAM_WIREFRAME 9
#define BR_CHAM_GLOW 10
#define BR_CHAM_GLOW_MORPH 11
#define BR_CHAM_NEON_PULSE 12
#define BR_CHAM_RAINBOW 13
#define BR_CHAM_CHROMATIC 14
#define BR_CHAM_METALLIC 15
#define BR_CHAM_STYLE_COUNT 16

#ifdef RR_INTERNAL
#define BR_INTERNAL_SETTINGS(X) \
    X(local_mat_chams, 0, 0, 1) \
    X(wire_chams, 0, 0, 1) \
    X(local_wire_chams, 0, 0, 1) \
    X(tung_tung_model, 0, 0, 1) \
    X(cham_vis_check, 0, 0, 1) \
    X(vehicle_chams_style, BR_CHAM_FLAT, 0, BR_CHAM_STYLE_COUNT - 1) \
    X(vehicle_chams_opacity, 60, 0, 100) \
    X(cam_third_person, 0, 0, 1) \
    X(cam_third_dist, 30, 10, 80) \
    X(cam_freecam, 0, 0, 1) \
    X(cam_freecam_key, 0, 0, 255) \
    X(cam_freecam_speed, 120, 20, 400) \
    X(gun_chams, 0, 0, 1) \
    X(gun_chams_xray, 0, 0, 1) \
    X(gun_chams_opacity, 85, 10, 100) \
    X(gun_chams_style, BR_CHAM_FLAT, 0, BR_CHAM_STYLE_COUNT - 1) \
    X(cham_anim_speed, 100, 25, 300)
#else
#define BR_INTERNAL_SETTINGS(X)
#endif

/* Shared schema for Amphetaminehaxx, defaults and on-disk settings.
 * Each entry is a field, default, minimum and maximum. */
#define BR_SETTINGS(X) \
    X(enabled, 1, 0, 1) \
    X(show_box, 1, 0, 1) \
    X(show_skeleton, 1, 0, 1) \
    X(show_name, 1, 0, 1) \
    X(show_team, 1, 0, 1) \
    X(show_armor, 1, 0, 1) \
    X(show_knocked, 1, 0, 1) \
    X(show_dead, 1, 0, 1) \
    X(show_distance, 1, 0, 1) \
    X(show_weapon, 1, 0, 1) \
    X(show_self, 0, 0, 1) \
    X(show_clan, 1, 0, 1) \
    X(show_police, 1, 0, 1) \
    X(cham_on, 0, 0, 1) \
    X(cham_tint, 1, 0, 1) \
    X(cham_opacity, 65, 0, 100) \
    X(cham_style, BR_CHAM_FLAT, 0, BR_CHAM_STYLE_COUNT - 1) \
    X(cham_outline, 1, 0, 1) \
    X(mat_chams, 0, 0, 1) \
    X(max_distance, 100000, 0, BR_MAX_DISTANCE_METRES * 100) \
    X(hud_watermark, 1, 0, 1) \
    X(hud_cursor, 0, 0, 1) \
    X(discord_overlay, 1, 0, 1) \
    X(line_w, 1, 1, 4) \
    X(radar_on, 1, 0, 1) \
    X(radar_range, 150, 25, 500) \
    X(aa_on, 0, 0, 1) \
    X(aa_mode, 0, 0, 2) \
    X(aa_show_fov, 1, 0, 1) \
    X(aa_fov_fill, 0, 0, 1) \
    X(aa_fov_gradient, 0, 0, 1) \
    X(aa_fov_opacity, 18, 0, 100) \
    X(aa_fov_spin, 0, 0, 1) \
    X(aa_fov_spin_speed, 90, 15, 360) \
    X(aa_fov_px, 120, 30, 300) \
    X(aa_key, 0, 0, 255) \
    X(aa_bind_mode, 2, 0, 2) \
    X(aa_smooth, 7, 0, 20) \
    X(aa_aim_cal, 100, 10, 2000) \
    X(aa_dist, 0, 0, 1000) \
    X(aa_target_clan, 0, 0, 1) \
    X(aa_target_police, 0, 0, 1) \
    X(aa_team_check, 1, 0, 1) \
    X(aa_bone, 0, 0, 9) \
    X(aa_los_on, 1, 0, 1) \
    X(aa_closest_first, 0, 0, 1) \
    X(aa_sticky, 0, 0, 1) \
    X(cam_fov_on, 0, 0, 1) \
    X(cam_fov, 90, 30, 150) \
    X(show_loot, 0, 0, 1) \
    X(show_loot_nodes, 0, 0, 1) \
    X(loot_tier_none, 1, 0, 1) \
    X(loot_tier_common, 1, 0, 1) \
    X(loot_tier_uncommon, 1, 0, 1) \
    X(loot_tier_rare, 1, 0, 1) \
    X(loot_tier_epic, 1, 0, 1) \
    X(loot_tier_legendary, 1, 0, 1) \
    X(loot_tier_exotic, 1, 0, 1) \
    X(vehicle_chams, 0, 0, 1) \
    X(show_containers, 0, 0, 1) \
    X(show_doors, 0, 0, 1) \
    X(show_dropped_loot, 0, 0, 1) \
    X(show_vehicle_loot, 0, 0, 1) \
    X(radar_world, 0, 0, 1) \
    X(show_health, 0, 0, 1) \
    X(health_gradient, 1, 0, 1) \
    X(show_vehicle_markers, 0, 0, 1) \
    X(show_vehicle_occupants, 0, 0, 1) \
    X(skeleton_width, 1, 1, 4) \
    X(show_tracers, 0, 0, 1) \
    X(tracer_ms, 900, 100, 4000) \
    X(tracer_width, 15, 5, 40) \
    X(tracer_glow, 10, 0, 20) \
    X(oof_on, 0, 0, 1) \
    X(oof_size, 7, 3, 25) \
    X(oof_radius, 30, 30, 500) \
    X(oof_style, 0, 0, 2) \
    X(world_sun, 0, 0, 1) \
    X(world_sun_pct, 250, 100, 800) \
    X(world_fog_off, 0, 0, 1) \
    X(world_fog_custom, 0, 0, 1) \
    X(world_fog_density, 25, 1, 200) \
    X(world_fog_distance, 30, 0, 1000) \
    X(world_sky_off, 0, 0, 1) \
    X(world_sky_color, 0, 0, 1) \
    X(world_sky_glow, 0, 0, 300) \
    X(world_rain, 0, 0, 100) \
    X(local_box, 0, 0, 1) \
    X(local_skeleton, 0, 0, 1) \
    X(local_name, 0, 0, 1) \
    X(local_weapon, 0, 0, 1) \
    X(local_distance, 0, 0, 1) \
    X(local_armor, 0, 0, 1) \
    X(local_chams, 0, 0, 1) \
    X(local_chams_tint, 1, 0, 1) \
    X(local_chams_style, BR_CHAM_FLAT, 0, BR_CHAM_STYLE_COUNT - 1) \
    X(local_chams_opacity, 60, 0, 100) \
    X(box_style, 0, 0, 3) \
    X(box_glow, 0, 0, 1) \
    X(team_box_color, 0, 0, 1) \
    X(show_box_fill, 0, 0, 1) \
    X(box_fill_opacity, 18, 5, 60) \
    X(show_head_dot, 0, 0, 1) \
    X(show_snaplines, 0, 0, 1) \
    X(snapline_origin, 0, 0, 2) \
    X(show_hp_text, 0, 0, 1) \
    X(show_armor_bar, 0, 0, 1) \
    X(skeleton_outline, 1, 0, 1) \
    X(skeleton_joints, 0, 0, 1) \
    X(skeleton_style, BR_CHAM_FLAT, 0, BR_CHAM_STYLE_COUNT - 1) \
    X(skeleton_anim_speed, 100, 25, 300) \
    X(aa_no_recoil, 0, 0, 1) \
    X(aa_recoil_pct, 75, 0, 85) \
    X(aa_no_spread, 0, 0, 1) \
    X(aa_predict, 1, 0, 1) \
    X(aa_target_highlight, 1, 0, 1) \
    X(aa_draw_target_line, 0, 0, 1) \
    X(aa_trigger, 0, 0, 1) \
    X(aa_trigger_delay, 130, 110, 400) \
    X(aa_trigger_head_only, 0, 0, 1) \
    X(speed_on, 0, 0, 1) \
    X(speed_pct, 108, 100, 112) \
    X(no_inertia, 0, 0, 1) \
    X(inf_stamina, 0, 0, 1) \
    X(high_jump_on, 0, 0, 1) \
    X(high_jump_pct, 106, 100, 110) \
    X(low_grav, 0, 0, 1) \
    X(rapid_fire_on, 0, 0, 1) \
    X(rapid_fire_pct, 106, 100, 108) \
    X(full_auto, 0, 0, 1) \
    X(instant_ads, 0, 0, 1) \
    X(spinbot, 0, 0, 0) \
    X(show_crosshair, 0, 0, 1) \
    X(crosshair_style, 0, 0, 4) \
    X(crosshair_size, 8, 2, 24) \
    X(crosshair_gap, 3, 0, 12) \
    X(show_hitmarker, 0, 0, 1) \
    X(aa_target_hud, 0, 0, 1) \
    X(danger_alert, 0, 0, 1) \
    X(instant_reload, 0, 0, 1) \
    X(auto_reload, 0, 0, 1) \
    X(long_range, 0, 0, 1) \
    X(weapon_range_pct, 106, 100, 108) \
    X(air_control, 0, 0, 1) \
    X(feather_fall, 0, 0, 1) \
    X(zoom_on, 0, 0, 1) \
    X(zoom_key, 0, 0, 255) \
    X(zoom_fov, 35, 10, 80) \
    X(hud_compass, 0, 0, 1) \
    X(no_cam_shake, 0, 0, 1) \
    X(no_flash, 0, 0, 1) \
    X(no_move_spread, 0, 0, 1) \
    X(high_step, 0, 0, 1) \
    X(step_height, 7, 5, 8) \
    X(auto_bhop, 0, 0, 1) \
    X(esp_font, 0, 0, 4) \
    X(esp_font_px, 13, 10, 20) \
    X(esp_vis_check, 0, 0, 1) \
    X(show_velocity, 0, 0, 1) \
    X(show_view_rays, 0, 0, 1) \
    X(show_flags, 0, 0, 1) \
    X(hud_keybinds, 0, 0, 1) \
    X(hud_stats, 0, 0, 1) \
    X(radar_size, 180, 110, 320) \
    X(radar_fov_cone, 1, 0, 1) \
    X(radar_names, 0, 0, 1) \
    X(world_max_distance, 300, 25, 1500) \
    X(show_loot_distance, 1, 0, 1) \
    X(show_world_snaplines, 0, 0, 1) \
    X(aa_pred_scale, 100, 50, 150) \
    X(aa_switch_delay, 150, 120, 500) \
    X(aa_skip_hidden, 1, 0, 1) \
    X(aa_humanize_jitter, 2, 2, 10) \
    X(crosshair_outline, 1, 0, 1) \
    X(hitmarker_sound, 0, 0, 1) \
    X(tracer_impact_ring, 0, 0, 1) \
    X(spinbot_mode, 0, 0, 2) \
    X(cam_aspect_on, 0, 0, 1) \
    X(cam_aspect_pct, 100, 60, 160) \
    X(world_ambient, 0, 0, 1) \
    X(world_ambient_pct, 120, 20, 300) \
    X(panic_key, 0, 0, 255) \
    X(panic_active, 0, 0, 1) \
    BR_INTERNAL_SETTINGS(X)

typedef struct BR_Config {
    unsigned int magic, version;
#define BR_DECLARE(field, initial, minimum, maximum) int field;
    BR_SETTINGS(BR_DECLARE)
#undef BR_DECLARE
    struct { unsigned char rgb[3]; } color[BR_COLOR_COUNT];
    unsigned int hud_accent_rgb, hud_cursor_rgb;
    /* Theme colors the Amphetaminehaxx menu publishes for the overlay watermark and
     * keybind chrome; not persisted, refreshed by the menu thread. */
    unsigned int hud_outline_rgb, hud_panel_rgb, hud_inl_rgb, hud_dark_rgb,
                 hud_text_rgb, hud_muted_rgb;

    int menu_open;
    int telem_targets;
    int telem_game_pid;
    int telem_cham_n;
    int telem_native_chams;
    int telem_los_state; /* 0 off, 1 loading/stale, 2 ready */
    /* Last game-side status line, mirrored into the menu so an unresolved
     * world reads as "scanning" instead of a dead cheat. */
    char telem_status[224];

#ifdef RR_PORT_DIAGNOSTICS
    int show_vehicles;
#endif
} BR_Config;

static inline int br_local_esp_enabled(const BR_Config* config) {
    return config->local_box || config->local_skeleton || config->local_name ||
           config->local_weapon || config->local_distance || config->local_armor
#ifndef RR_INTERNAL
           || config->local_chams
#endif
           ;
}

static inline int br_esp_players_active(const BR_Config* c) {
    if (c->panic_active) return 0;
    const int esp_elems = c->show_box || c->show_box_fill || c->show_skeleton ||
           c->show_name || c->show_team || c->show_armor || c->show_armor_bar ||
           c->show_distance || c->show_weapon || c->show_health || c->show_hp_text ||
           c->show_knocked || c->show_dead || c->show_velocity || c->show_view_rays || c->show_flags ||
#ifndef RR_INTERNAL
           c->cham_on ||
#endif
           c->oof_on || c->show_head_dot || c->show_snaplines ||
           c->show_self || br_local_esp_enabled(c);
    return (c->enabled && esp_elems) ||
#ifdef RR_INTERNAL
           ((c->mat_chams || c->wire_chams) && c->show_name)
#else
           0
#endif
           ;
}

static inline int br_esp_rigs_active(const BR_Config* c) {
    return c->aa_on || c->aa_trigger ||
           (c->enabled && (c->show_skeleton || c->show_box || c->show_box_fill ||
            c->show_head_dot || c->local_skeleton || c->local_box || c->show_self
#ifndef RR_INTERNAL
            || c->cham_on || c->local_chams
#endif
            ));
}

static inline int br_needs_snapshot(const BR_Config* c) {
    if (c->panic_active) return 0;
    return br_esp_players_active(c) || c->aa_on || c->aa_trigger ||
           c->show_tracers || c->show_hitmarker || c->tracer_impact_ring || c->aa_target_hud ||
           c->danger_alert || c->hud_compass || c->hud_stats ||
           (c->enabled && (c->radar_on || c->show_vehicle_markers || c->vehicle_chams ||
#ifdef RR_INTERNAL
            c->wire_chams ||
#endif
            c->show_loot || c->show_loot_nodes || c->show_containers ||
            c->show_doors || c->show_dropped_loot || c->show_vehicle_loot));
}

static inline int br_needs_overlay(const BR_Config* c, int menu_open) {
    if (c->panic_active) return menu_open || c->menu_open;
    return menu_open || c->menu_open || br_needs_snapshot(c) ||
           c->hud_watermark || c->hud_keybinds || c->hud_stats ||
           c->show_crosshair || c->aa_show_fov || c->aa_fov_fill || c->aa_fov_gradient;
}

static inline int br_needs_scene_hook(const BR_Config* c) {
    if (c->panic_active) return 0;
    int need = c->show_tracers || c->show_hitmarker || c->tracer_impact_ring || c->cam_fov_on || c->zoom_on ||
               c->cam_aspect_on || c->world_sun || c->world_ambient || c->world_fog_off ||
               c->world_fog_custom || c->world_sky_off || c->world_sky_color || c->world_sky_glow ||
               c->mat_chams;
#ifdef RR_INTERNAL
    need |= c->cam_third_person || c->cam_freecam || c->local_mat_chams ||
            c->wire_chams || c->local_wire_chams ||
            c->gun_chams || c->tung_tung_model || c->vehicle_chams;
#endif
    return need;
}

static inline int br_needs_scanner(const BR_Config* c) {
    if (c->panic_active) return 0;
    return br_needs_snapshot(c) ||
           br_needs_scene_hook(c) ||
           c->aa_no_recoil || c->aa_no_spread || c->no_cam_shake ||
           c->speed_on || c->no_inertia || c->inf_stamina || c->high_jump_on ||
           c->low_grav || c->rapid_fire_on || c->full_auto || c->instant_ads ||
           c->spinbot || c->instant_reload || c->auto_reload || c->long_range || c->air_control ||
           c->feather_fall || c->no_flash || c->no_move_spread || c->high_step ||
           c->auto_bhop;
}

/* Unrecognized values use the same no-rarity bucket as the loot renderer. */
static int br_loot_rarity_visible(const BR_Config* config, int rarity) {
    switch (rarity) {
        case 1: return config->loot_tier_common;
        case 2: return config->loot_tier_uncommon;
        case 3: return config->loot_tier_rare;
        case 4: return config->loot_tier_epic;
        case 5: return config->loot_tier_legendary;
        case 6: return config->loot_tier_exotic;
        default: return config->loot_tier_none;
    }
}

BR_Config* br_get(void);
int br_config_set(BR_Config* config, const char* key, int value);
int br_config_save(void);
int br_config_load(void);

int br_start_menu(void);
void br_stop_menu(void);
void br_set_menu_visible(int visible);
void br_request_toggle(void);
int br_menu_hotkey(void);
void br_set_menu_hotkey(int key);
void br_set_overlay_hwnd(void* hwnd);
const char* br_session_label(void);
int64_t br_session_expiry(void);

#ifdef __cplusplus
}
#endif
#endif
