#include "ui/tab/draw-esp/draw-esp.hpp"
#include "rr_controls.hpp"
#include "rr_visual_presets.hpp"
#include "game/rr_game.h"
#include <cstdio>

namespace ui {
static const std::initializer_list<const char*> kChamStyles = {
    "Flat","Ice","Plasma","Ember","Obsidian","Abyss","Pulse","Ghost",
    "Marble","Wireframe","Glow","Glow Morph","Neon Pulse","Rainbow Glow",
    "Chromatic","Metallic"
};

static bool cham_style_animated(int style) {
    return style == BR_CHAM_PLASMA || style == BR_CHAM_EMBER || style == BR_CHAM_PULSE ||
           style == BR_CHAM_GLOW_MORPH || style == BR_CHAM_NEON_PULSE ||
           style == BR_CHAM_RAINBOW || style == BR_CHAM_CHROMATIC;
}

static ImU32 preview_color(Canvas& c, const BR_Config& b, int slot) {
    const auto& rgb = b.color[slot].rgb;
    return c.C(rgb[0], rgb[1], rgb[2]);
}

static void draw_visual_preview(Canvas& c, const BR_Config& b) {
    static int health = 72;
    c.BeginGroup("2D Layout Preview");
    c.Slider("Sample HP", health, 0, 100, " HP");
    const float x = c.x + 8.0f, y = c.y;
    const float bx = x + 126.0f, by = y + 28.0f, bw = 62.0f, bh = 110.0f;
    c.Rect(x, y, x + 314.0f, y + 188.0f, c.C(12, 15, 21));
    const ImU32 box = preview_color(c, b, BR_COLOR_BOX);
    if (b.show_box_fill && b.show_box) {
        const auto& rgb = b.color[BR_COLOR_BOX].rgb;
        c.Rect(bx, by, bx + bw, by + bh, c.C(rgb[0], rgb[1], rgb[2], b.box_fill_opacity * 255 / 100));
    }
    if (b.show_box) {
        if (b.box_style == 1) {
            for (int corner = 0; corner < 4; ++corner) {
                const float px = bx + (corner & 1 ? bw : 0.0f);
                const float py = by + (corner & 2 ? bh : 0.0f);
                c.draw->AddLine({px, py}, {px + (corner & 1 ? -16.0f : 16.0f), py}, box, (float)b.line_w);
                c.draw->AddLine({px, py}, {px, py + (corner & 2 ? -22.0f : 22.0f)}, box, (float)b.line_w);
            }
        } else {
            c.draw->AddRect({bx, by}, {bx + bw, by + bh}, box, b.box_style == 3 ? 6.0f : 0.0f, 0, (float)b.line_w);
        }
    }
    if (b.show_skeleton) {
        const ImU32 skeleton = preview_color(c, b, BR_COLOR_SKELETON);
        const float cx = bx + bw * 0.5f;
        c.draw->AddCircle({cx, by + 15.0f}, 8.0f, skeleton);
        c.draw->AddLine({cx, by + 23}, {cx, by + 67}, skeleton, (float)b.skeleton_width);
        c.draw->AddLine({cx - 20, by + 48}, {cx, by + 30}, skeleton, (float)b.skeleton_width);
        c.draw->AddLine({cx, by + 30}, {cx + 20, by + 48}, skeleton, (float)b.skeleton_width);
        c.draw->AddLine({cx - 16, by + 103}, {cx, by + 67}, skeleton, (float)b.skeleton_width);
        c.draw->AddLine({cx, by + 67}, {cx + 16, by + 103}, skeleton, (float)b.skeleton_width);
    }
    const int hp_slot = health > 60 ? BR_COLOR_HP_HIGH : health > 30 ? BR_COLOR_HP_MID : BR_COLOR_HP_LOW;
    const ImU32 hp_color = preview_color(c, b, hp_slot);
    const float filled = bh * (float)health / 100.0f;
    if (b.show_health) {
        c.Rect(bx - 7, by - 1, bx - 2, by + bh + 1, c.C(5, 7, 10));
        if (filled > 0) {
            const auto& rgb = b.color[hp_slot].rgb;
            const ImU32 bottom = b.health_gradient ? c.C(rgb[0]*3/4, rgb[1]*3/4, rgb[2]*3/4) : hp_color;
            c.draw->AddRectFilledMultiColor({bx - 6, by + bh - filled}, {bx - 3, by + bh}, hp_color, hp_color, bottom, bottom);
        }
    }
    if (b.show_hp_text) {
        char text[24];
        std::snprintf(text, sizeof(text), "%d HP", health);
        c.Text(bx - ImGui::CalcTextSize(text).x - (b.show_health ? 11 : 5), by, text, hp_color);
    }
    if (b.show_name) c.Text(bx + bw * 0.5f - ImGui::CalcTextSize("Sample Player").x * 0.5f, by - 18, "Sample Player", preview_color(c, b, BR_COLOR_NAME));
    if (b.show_armor_bar) c.Rect(bx + bw + 4, by, bx + bw + 7, by + bh, preview_color(c, b, BR_COLOR_ARMOR_BAR));
    if (b.show_distance) c.Text(bx + 15, by + bh + 5, "42 m", preview_color(c, b, BR_COLOR_DISTANCE));
    if (b.show_weapon) c.Text(bx + 18, by + bh + 21, "DP9", preview_color(c, b, BR_COLOR_WEAPON));
    c.y += 194.0f;
    c.Label("Sample layout; no game connection required.");
    c.EndGroup();
}

void DrawEsp(Canvas& c, UiState& state) {
    auto& b = *br_get();
    using amphetaminehaxx::check;
    using amphetaminehaxx::color;
    using amphetaminehaxx::multi;
    (void)state;
    c.BeginColumn(false);
    c.BeginGroup("Players");
    check(c,"Enabled",b.enabled);
    check(c,"Box",b.show_box,BR_COLOR_BOX);
    if (b.show_box) {
        c.Dropdown("Box Style",b.box_style,{"Full","Corner","3D","Rounded"});
        if (b.show_box_fill) c.Slider("Fill Opacity",b.box_fill_opacity,5,60,"%");
    }
    check(c,"Visibility Check",b.esp_vis_check,BR_COLOR_VISIBLE);
    check(c,"Health Bar",b.show_health);
    if (b.show_health) check(c,"Health Gradient",b.health_gradient);
    if (b.show_health || b.show_hp_text) {
        c.Label("High HP"); color(c,"High HP",BR_COLOR_HP_HIGH);
        c.Label("Medium HP"); color(c,"Medium HP",BR_COLOR_HP_MID);
        c.Label("Low HP"); color(c,"Low HP",BR_COLOR_HP_LOW);
    }
    check(c,"Armor Bar",b.show_armor_bar,BR_COLOR_ARMOR_BAR);
    check(c,"Skeleton",b.show_skeleton,BR_COLOR_SKELETON);
    if (b.show_skeleton || b.local_skeleton) {
        c.Slider("Skeleton Width",b.skeleton_width,1,4," px");
        c.Dropdown("Skeleton Style",b.skeleton_style,kChamStyles);
        if (cham_style_animated(b.skeleton_style))
            c.Slider("Skeleton Speed",b.skeleton_anim_speed,25,300,"%");
    }
    multi(c,"Player Info",
          {"Name","Weapon","Distance","HP Text","Armor Tag","Team","Clan","Police","Knocked","Dead"},
          {&b.show_name,&b.show_weapon,&b.show_distance,&b.show_hp_text,&b.show_armor,&b.show_team,&b.show_clan,&b.show_police,&b.show_knocked,&b.show_dead});
    multi(c,"Style Options",
          {"Fill Box","Box Glow","Team Color","Skeleton Outline"},
          {&b.show_box_fill,&b.box_glow,&b.team_box_color,&b.skeleton_outline});
    c.Dropdown("Font",b.esp_font,{"Segoe UI","Tahoma","Verdana","Verdana Bold","Pixel"});
    c.Slider("Font Size",b.esp_font_px,10,20," px");
    c.Slider("Box Stroke",b.line_w,1,4," px");
    int distance=b.max_distance/100;
    c.Slider("Max Distance",distance,0,BR_MAX_DISTANCE_METRES," m");
    b.max_distance=distance*100;
    c.EndGroup();
    c.BeginColumn(true);
    c.BeginGroup("Teams");
    c.Label("Criminal"); color(c,"Criminal",BR_COLOR_CRIMINAL);
    c.Label("Police"); color(c,"Police",BR_COLOR_POLICE);
    c.Label("Civilian"); color(c,"Civilian",BR_COLOR_CIVILIAN);
    c.EndGroup();
    c.BeginGroup("Markers & Arrows");
    check(c,"Snaplines",b.show_snaplines,BR_COLOR_SNAP);
    if (b.show_snaplines) c.Dropdown("Origin",b.snapline_origin,{"Bottom","Center","Top"});
    check(c,"Head Dot",b.show_head_dot,BR_COLOR_HEAD_DOT);
    check(c,"Status Flags",b.show_flags);
    check(c,"Movement Direction",b.show_velocity,BR_COLOR_VELOCITY);
    check(c,"View Direction",b.show_view_rays,BR_COLOR_VIEWRAY);
    check(c,"Offscreen Arrows",b.oof_on,BR_COLOR_OOF);
    if (b.oof_on) {
        c.Dropdown("Arrow Style",b.oof_style,{"Arrow","Chevron","Triangle"});
        c.Slider("Arrow Size",b.oof_size,3,25," px");
        c.Slider("Arrow Radius",b.oof_radius,30,500," px");
    }
    c.EndGroup();
    c.BeginGroup("Radar");
    check(c,"Enabled",b.radar_on);
    if (b.radar_on) {
        check(c,"Player Names",b.radar_names);
        check(c,"FOV Cone",b.radar_fov_cone);
        c.Slider("Range",b.radar_range,25,500," m");
        c.Slider("Size",b.radar_size,110,320," px");
    }
    c.EndGroup();
    c.BeginGroup("Display Presets");
    static int preset = 0, palette = 0;
    c.Dropdown("Layout",preset,{"Clean","Detailed","Minimal"});
    bool apply = false;
    c.Button("Apply Layout",apply);
    if (apply) amphetaminehaxx::apply_visual_preset(b,preset);
    c.Dropdown("Health Palette",palette,{"Green / Yellow / Red","Blue / Yellow / Orange","White / Yellow / Pink"});
    apply = false;
    c.Button("Apply Health Palette",apply);
    if (apply) amphetaminehaxx::apply_health_palette(b,palette);
    c.Label("Save a profile to keep these choices.");
    c.EndGroup();
    draw_visual_preview(c,b);
}

void DrawWorld(Canvas& c, UiState& state) {
    auto& b = *br_get();
    using amphetaminehaxx::check;
    using amphetaminehaxx::multi;
    (void)state;
    c.BeginColumn(false);
    c.BeginGroup("World");
    check(c,"Vehicles",b.show_vehicle_markers,BR_COLOR_VEHICLE);
    if (b.show_vehicle_markers) check(c,"Occupants",b.show_vehicle_occupants);
    check(c,"Loot",b.show_loot,BR_COLOR_LOOT);
    check(c,"Loot Nodes",b.show_loot_nodes);
    check(c,"Vehicle Loot",b.show_vehicle_loot);
    check(c,"Containers",b.show_containers);
    check(c,"Doors",b.show_doors);
    check(c,"Body Bags / Drops",b.show_dropped_loot);
    check(c,"Show on Radar",b.radar_world);
    check(c,"Distance Labels",b.show_loot_distance);
    check(c,"Rare Loot Snaplines",b.show_world_snaplines);
    c.Slider("Max Distance",b.world_max_distance,25,1500," m");
    c.EndGroup();
    c.BeginColumn(true);
    c.BeginGroup("Loot");
    multi(c,"Loot Tiers",
          {"Unrated","Common","Uncommon","Rare","Epic","Legendary","Exotic"},
          {&b.loot_tier_none,&b.loot_tier_common,&b.loot_tier_uncommon,&b.loot_tier_rare,&b.loot_tier_epic,&b.loot_tier_legendary,&b.loot_tier_exotic});
    c.EndGroup();
}

void DrawChams(Canvas& c, UiState& state) {
    auto& b = *br_get();
    using amphetaminehaxx::check;
    (void)state;
    c.BeginColumn(false);
    c.BeginGroup("Enemies & Vehicles");
#ifdef RR_INTERNAL
    check(c,"Material",b.mat_chams,BR_COLOR_CHAM);
    check(c,"Wire Mesh",b.wire_chams,BR_COLOR_OVERLAY_CHAM);
    check(c,"Visibility Check",b.cham_vis_check);
    if (b.mat_chams || b.wire_chams) {
        check(c,"Tint",b.cham_tint);
        c.Dropdown("Style",b.cham_style,kChamStyles);
        c.Slider("Opacity",b.cham_opacity,0,100,"%");
    }
    check(c,"Vehicles",b.vehicle_chams,BR_COLOR_VEHICLE_CHAM);
    if (b.vehicle_chams) {
        c.Dropdown("Vehicle Style",b.vehicle_chams_style,kChamStyles);
        c.Slider("Vehicle Opacity",b.vehicle_chams_opacity,0,100,"%");
    }
    if ((b.mat_chams && cham_style_animated(b.cham_style)) ||
        (b.local_mat_chams && cham_style_animated(b.local_chams_style)) ||
        (b.vehicle_chams && cham_style_animated(b.vehicle_chams_style)) ||
        (b.gun_chams && cham_style_animated(b.gun_chams_style))) {
        c.Slider("Anim Speed",b.cham_anim_speed,25,300,"%");
    }
#else
    check(c,"Chams",b.cham_on,BR_COLOR_CHAM);
    check(c,"Outline",b.cham_outline);
    check(c,"Tint",b.cham_tint);
    c.Dropdown("Style",b.cham_style,kChamStyles);
    c.Slider("Opacity",b.cham_opacity,0,100,"%");
#endif
    c.EndGroup();
    c.BeginColumn(true);
#ifdef RR_INTERNAL
    c.BeginGroup("Local Player");
    check(c,"Material",b.local_mat_chams,BR_COLOR_LOCAL_NATIVE_CHAM);
    check(c,"Wire Mesh",b.local_wire_chams,BR_COLOR_LOCAL_CHAM);
    if (b.local_mat_chams || b.local_wire_chams) {
        check(c,"Tint",b.local_chams_tint);
        c.Dropdown("Style",b.local_chams_style,kChamStyles);
        c.Slider("Opacity",b.local_chams_opacity,0,100,"%");
    }
    check(c,"Weapon",b.gun_chams,BR_COLOR_GUN_CHAM);
    if (b.gun_chams) {
        check(c,"Weapon X-Ray",b.gun_chams_xray);
        c.Dropdown("Weapon Style",b.gun_chams_style,kChamStyles);
        c.Slider("Weapon Opacity",b.gun_chams_opacity,10,100,"%");
    }
    c.EndGroup();
#endif
}
}
