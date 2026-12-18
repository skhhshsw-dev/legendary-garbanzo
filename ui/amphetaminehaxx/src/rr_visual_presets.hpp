#pragma once
#include "ui/menu_bridge.h"

namespace amphetaminehaxx {
/* Presets change display fields only; filters, keybinds and gameplay settings
 * retain their current values. Existing profile serialization covers them. */
inline bool apply_visual_preset(BR_Config& b, int preset) {
    if (preset < 0 || preset > 2) return false;
    const bool detailed = preset == 1;
    const bool minimal = preset == 2;
    b.show_box = !minimal;
    b.box_style = 1;
    b.show_box_fill = detailed;
    b.box_fill_opacity = 12;
    b.box_glow = 0;
    b.line_w = 1;
    b.show_name = 1;
    b.show_team = detailed;
    b.show_weapon = detailed;
    b.show_distance = 1;
    b.show_health = !minimal;
    b.show_hp_text = detailed;
    b.health_gradient = 1;
    b.show_armor = detailed;
    b.show_armor_bar = !minimal;
    b.show_skeleton = detailed;
    b.skeleton_width = 1;
    b.skeleton_outline = 1;
    b.show_head_dot = 0;
    b.show_snaplines = 0;
    b.show_flags = detailed;
    b.show_velocity = 0;
    b.show_view_rays = 0;
    b.radar_names = detailed;
    b.radar_fov_cone = 1;
    return true;
}

inline bool apply_health_palette(BR_Config& b, int palette) {
    static const unsigned char colors[3][3][3] = {
        {{82,224,128}, {246,194,68}, {242,78,86}},
        {{64,174,255}, {255,204,76}, {255,128,64}},
        {{245,245,245}, {255,215,0}, {255,60,160}}
    };
    if (palette < 0 || palette > 2) return false;
    const int slots[] = {BR_COLOR_HP_HIGH, BR_COLOR_HP_MID, BR_COLOR_HP_LOW};
    for (int i = 0; i < 3; ++i)
        for (int channel = 0; channel < 3; ++channel)
            b.color[slots[i]].rgb[channel] = colors[palette][i][channel];
    return true;
}
}
