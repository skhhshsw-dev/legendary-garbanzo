#pragma once
#include "ui/state/theme/theme.hpp"
#include "ui/types/ui-layer-alpha/ui-layer-alpha.hpp"
#include "imgui.h"

namespace ui
{
    struct UiTheme
    {
        UiLayerAlpha layer_alpha{};
        ImVec4 background_color{241.0f / 255.0f, 245.0f / 255.0f, 251.0f / 255.0f, 250.0f / 255.0f};
        ImVec4 group_color{255.0f / 255.0f, 255.0f / 255.0f, 255.0f / 255.0f, 252.0f / 255.0f};
        ImVec4 border_color{210.0f / 255.0f, 220.0f / 255.0f, 234.0f / 255.0f, 255.0f / 255.0f};
        ImVec4 text_color{24.0f / 255.0f, 34.0f / 255.0f, 52.0f / 255.0f, 1.0f};
        ImVec4 control_color{244.0f / 255.0f, 247.0f / 255.0f, 252.0f / 255.0f, 1.0f};
        ImVec4 track_color{220.0f / 255.0f, 228.0f / 255.0f, 240.0f / 255.0f, 1.0f};
        ImVec4 checkbox_outline_color{188.0f / 255.0f, 200.0f / 255.0f, 218.0f / 255.0f, 1.0f};
        ImVec4 checkbox_off_color{204.0f / 255.0f, 214.0f / 255.0f, 228.0f / 255.0f, 1.0f};
        ImVec4 checkbox_on_color{37.0f / 255.0f, 99.0f / 255.0f, 235.0f / 255.0f, 1.0f};
        ImVec4 checkbox_on_shade_color{29.0f / 255.0f, 78.0f / 255.0f, 216.0f / 255.0f, 1.0f};
        ImVec4 checkbox_text_color{24.0f / 255.0f, 34.0f / 255.0f, 52.0f / 255.0f, 1.0f};
        ImVec4 slider_border_color{196.0f / 255.0f, 208.0f / 255.0f, 226.0f / 255.0f, 1.0f};
        ImVec4 slider_track_bottom_color{214.0f / 255.0f, 222.0f / 255.0f, 236.0f / 255.0f, 1.0f};
        ImVec4 slider_fill_shade_color{29.0f / 255.0f, 78.0f / 255.0f, 216.0f / 255.0f, 1.0f};
        ImVec4 slider_label_color{51.0f / 255.0f, 65.0f / 255.0f, 88.0f / 255.0f, 1.0f};
        ImVec4 slider_value_color{96.0f / 255.0f, 112.0f / 255.0f, 138.0f / 255.0f, 1.0f};
        ImVec4 slider_button_text_color{82.0f / 255.0f, 98.0f / 255.0f, 124.0f / 255.0f, 1.0f};
        ImVec4 control_border_color{194.0f / 255.0f, 206.0f / 255.0f, 224.0f / 255.0f, 1.0f};
        ImVec4 control_text_color{30.0f / 255.0f, 41.0f / 255.0f, 59.0f / 255.0f, 1.0f};
        ImVec4 control_arrow_color{100.0f / 255.0f, 116.0f / 255.0f, 139.0f / 255.0f, 1.0f};
        ImVec4 button_text_color{24.0f / 255.0f, 34.0f / 255.0f, 52.0f / 255.0f, 1.0f};
        ImVec4 group_black_line_color{247.0f / 255.0f, 249.0f / 255.0f, 253.0f / 255.0f, 1.0f}; /* card header fill */
        ImVec4 tab_text_color{30.0f / 255.0f, 41.0f / 255.0f, 59.0f / 255.0f, 1.0f};
        ImVec4 tab_idle_line_color{82.0f / 255.0f, 98.0f / 255.0f, 124.0f / 255.0f, 1.0f}; /* idle tab text */
        ImVec4 tab_idle_line_bottom_color{216.0f / 255.0f, 226.0f / 255.0f, 240.0f / 255.0f, 1.0f}; /* hover pill */
        ImVec4 tab_line_shadow_color{224.0f / 255.0f, 234.0f / 255.0f, 252.0f / 255.0f, 1.0f}; /* active pill */
        ImVec4 tab_line_black_color{214.0f / 255.0f, 222.0f / 255.0f, 236.0f / 255.0f, 1.0f};
        ImVec4 outer_shadow_color{0.0f, 0.0f, 0.0f, 80.0f / 255.0f};
        ImVec4 outer_outer_line_color{202.0f / 255.0f, 212.0f / 255.0f, 228.0f / 255.0f, 250.0f / 255.0f};
        ImVec4 outer_between_color{248.0f / 255.0f, 250.0f / 255.0f, 253.0f / 255.0f, 250.0f / 255.0f}; /* top header */
        ImVec4 outer_inner_line_color{216.0f / 255.0f, 224.0f / 255.0f, 238.0f / 255.0f, 250.0f / 255.0f}; /* divider */
        ImVec4 outer_face_color{241.0f / 255.0f, 245.0f / 255.0f, 251.0f / 255.0f, 250.0f / 255.0f}; /* shell bg */
        ImVec4 panel_outer_line_color{212.0f / 255.0f, 221.0f / 255.0f, 236.0f / 255.0f, 245.0f / 255.0f};
        ImVec4 panel_between_color{229.0f / 255.0f, 236.0f / 255.0f, 246.0f / 255.0f, 250.0f / 255.0f}; /* sidebar bg */
        ImVec4 panel_inner_line_color{214.0f / 255.0f, 222.0f / 255.0f, 236.0f / 255.0f, 240.0f / 255.0f};
        ImVec4 panel_inside_color{241.0f / 255.0f, 245.0f / 255.0f, 251.0f / 255.0f, 246.0f / 255.0f}; /* content area */
    };
}
