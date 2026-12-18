#include "ui/frame/draw-window-layers/draw-window-layers.hpp"
#include "ui/color/pack-color/pack-color.hpp"
#include "ui/state/theme/theme.hpp"
#include "ui/types/ui-theme/ui-theme.hpp"
#include "imgui.h"

namespace ui
{
    void DrawWindowLayers(ImDrawList* draw, ImVec2 min, ImVec2 max, const UiTheme& theme, float alpha)
    {
        draw->AddRectFilled(min, max, PackColor(theme.outer_face_color, alpha), 10.0f);
        /* Left Evicted navigation sidebar */
        draw->AddRectFilled(ImVec2(min.x + 1.0f, min.y + 1.0f), ImVec2(min.x + 160.0f, max.y - 1.0f),
            PackColor(theme.panel_between_color, alpha), 10.0f, ImDrawFlags_RoundCornersLeft);
        draw->AddLine(ImVec2(min.x + 160.0f, min.y + 1.0f), ImVec2(min.x + 160.0f, max.y - 1.0f),
            PackColor(theme.outer_inner_line_color, alpha));
        /* Clean top bar line */
        draw->AddRectFilled(ImVec2(min.x + 160.0f, min.y + 1.0f), ImVec2(max.x - 1.0f, min.y + 48.0f),
            PackColor(theme.outer_between_color, alpha), 10.0f, ImDrawFlags_RoundCornersTopRight);
        draw->AddLine(ImVec2(min.x + 160.0f, min.y + 48.0f), ImVec2(max.x - 1.0f, min.y + 48.0f),
            PackColor(theme.outer_inner_line_color, alpha));
        draw->AddRect(min, max, PackColor(theme.outer_outer_line_color, alpha), 10.0f, 0, 1.0f);
    }
}
