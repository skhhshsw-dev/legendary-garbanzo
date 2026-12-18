#include "ui/types/canvas/canvas.hpp"
#include "ui/frame/draw-group-layers/draw-group-layers.hpp"
#include "ui/state/theme/theme.hpp"
#include <algorithm>
#include <cmath>
#include <cfloat>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>
#include "imgui.h"

namespace ui
{
    void Canvas::EndGroup()
    {
        const float end_y = y + 8.0f * scale_y;
        const float group_width = GroupWidth * scale_x;
        const float title_x = std::round(group_x + 12.0f * scale_x);
        const float title_y = std::round(group_y + 5.0f * scale_y);
        draw->ChannelsSetCurrent(0);
        DrawGroupLayers(draw, ImVec2(std::round(group_x), std::round(group_y)), ImVec2(std::round(group_x + group_width), std::round(end_y)), title_x, std::round(title_width), theme, alpha);
        draw->ChannelsSetCurrent(1);
        draw->AddRectFilled(ImVec2(std::round(group_x + 7.0f), std::round(group_y + 6.0f)), ImVec2(std::round(group_x + 9.5f), std::round(group_y + 18.0f)), Accent(), 1.5f);
        Text(title_x + 3.0f, title_y, group_title.c_str(), IM_COL32(static_cast<int>(text_color.x * 255), static_cast<int>(text_color.y * 255), static_cast<int>(text_color.z * 255), static_cast<int>(text_color.w * 255 * alpha)), false);
        content_bottom = std::max(content_bottom, end_y);
        y += 14.0f * scale_y;
        ImGui::PopID();
    }
}
