#include "ui/state/theme/theme.hpp"
#include "ui/types/ui-theme/ui-theme.hpp"
#include "imgui.h"

namespace ui
{
    ImVec2 InnerSize(706.0f, 590.0f);
    float GroupWidth = 340.0f;
    UiTheme theme{};

    void ApplyTheme(int mode)
    {
        if (mode == 0)
        {
            theme = UiTheme{};
            return;
        }
        auto rgba = [](float r, float g, float b, float a = 255.0f) {
            return ImVec4(r / 255.0f, g / 255.0f, b / 255.0f, a / 255.0f);
        };
        if (mode == 1) /* Mid Slate */
        {
            theme.outer_face_color = rgba(52, 60, 80, 248);
            theme.outer_between_color = rgba(62, 71, 94, 250);
            theme.outer_outer_line_color = rgba(102, 116, 150, 245);
            theme.outer_inner_line_color = rgba(84, 96, 126, 235);
            theme.panel_between_color = rgba(44, 51, 69, 250);
            theme.panel_inside_color = rgba(52, 60, 80, 244);
            theme.panel_outer_line_color = rgba(92, 106, 138, 240);
            theme.background_color = theme.outer_face_color;
            theme.group_color = rgba(64, 73, 97, 246);
            theme.group_black_line_color = rgba(72, 82, 108, 248);
            theme.border_color = rgba(104, 118, 152, 240);
            theme.text_color = rgba(246, 248, 253);
            theme.control_color = rgba(78, 89, 116);
            theme.control_border_color = rgba(114, 129, 166);
            theme.control_text_color = rgba(242, 246, 252);
            theme.control_arrow_color = rgba(206, 216, 234);
            theme.track_color = rgba(88, 100, 130);
            theme.slider_track_bottom_color = theme.track_color;
            theme.checkbox_off_color = rgba(88, 100, 130);
            theme.checkbox_outline_color = rgba(124, 140, 178);
            theme.checkbox_text_color = rgba(244, 247, 252);
            theme.slider_label_color = rgba(226, 232, 244);
            theme.slider_value_color = rgba(192, 204, 226);
            theme.slider_button_text_color = rgba(212, 222, 238);
            theme.button_text_color = rgba(244, 247, 252);
            theme.tab_text_color = rgba(248, 250, 254);
            theme.tab_idle_line_color = rgba(182, 194, 218);
            theme.tab_idle_line_bottom_color = rgba(62, 71, 94);
            theme.tab_line_shadow_color = rgba(78, 92, 126);
        }
        else /* Solute Dark (Evicted) */
        {
            theme.outer_face_color = rgba(9, 9, 9, 234);
            theme.outer_between_color = rgba(12, 12, 14, 238);
            theme.outer_outer_line_color = rgba(34, 34, 40, 230);
            theme.outer_inner_line_color = rgba(26, 26, 30, 220);
            theme.panel_between_color = rgba(15, 15, 17, 242);
            theme.panel_inside_color = rgba(11, 11, 13, 232);
            theme.panel_outer_line_color = rgba(32, 32, 38, 230);
            theme.background_color = theme.outer_face_color;
            theme.group_color = rgba(18, 18, 21, 236);
            theme.group_black_line_color = rgba(24, 24, 28, 242);
            theme.border_color = rgba(34, 34, 40, 225);
            theme.text_color = rgba(242, 242, 246);
            theme.control_color = rgba(24, 24, 28);
            theme.control_border_color = rgba(46, 46, 54);
            theme.control_text_color = rgba(230, 230, 236);
            theme.control_arrow_color = rgba(176, 176, 186);
            theme.track_color = rgba(34, 34, 40);
            theme.slider_track_bottom_color = theme.track_color;
            theme.checkbox_off_color = rgba(32, 32, 38);
            theme.checkbox_outline_color = rgba(58, 58, 68);
            theme.checkbox_text_color = rgba(238, 238, 244);
            theme.slider_label_color = rgba(214, 214, 222);
            theme.slider_value_color = rgba(168, 168, 178);
            theme.slider_button_text_color = rgba(196, 196, 206);
            theme.button_text_color = rgba(238, 238, 244);
            theme.tab_text_color = rgba(250, 250, 254);
            theme.tab_idle_line_color = rgba(146, 146, 158);
            theme.tab_idle_line_bottom_color = rgba(26, 26, 30);
            theme.tab_line_shadow_color = rgba(34, 20, 22);
        }
    }
}
