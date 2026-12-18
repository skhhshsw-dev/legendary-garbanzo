#include "ui/frame/draw-group-layers/draw-group-layers.hpp"
#include "ui/frame/group-pack/group-pack.hpp"
#include "ui/state/theme/theme.hpp"
#include "ui/types/ui-theme/ui-theme.hpp"
#include "imgui.h"

namespace ui
{
    void DrawGroupLayers(ImDrawList* draw, ImVec2 min, ImVec2 max, float title_x, float title_width, const UiTheme& theme, float alpha)
    {
        (void)title_x;
        (void)title_width;
        const ImU32 face = GroupPack(theme.group_color, alpha);
        const ImU32 edge = GroupPack(theme.border_color, alpha);
        const ImU32 head = GroupPack(theme.group_black_line_color, alpha);
        draw->AddRectFilled(min, max, face, 8.0f);
        if (max.y - min.y > 26.0f)
        {
            draw->AddRectFilled(min, ImVec2(max.x, min.y + 24.0f), head, 8.0f, ImDrawFlags_RoundCornersTop);
            draw->AddLine(ImVec2(min.x + 1.0f, min.y + 24.0f), ImVec2(max.x - 1.0f, min.y + 24.0f), edge);
        }
        draw->AddRect(min, max, edge, 8.0f, 0, 1.0f);
    }
}
