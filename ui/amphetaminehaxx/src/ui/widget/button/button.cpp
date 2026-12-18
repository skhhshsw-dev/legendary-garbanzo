#include "ui/types/canvas/canvas.hpp"
#include "ui/color/pack-color/pack-color.hpp"
#include "ui/state/theme/theme.hpp"
#include <algorithm>
#include <unordered_map>
#include "imgui.h"
#include "imgui_internal.h"

namespace ui
{
    void Canvas::Button(const char* label, bool& pressed)
    {
        const float bx = x + 8.0f;
        const float by = y;
        const float bw = 314.0f;
        const float bh = 27.0f;
        if (Click(bx, by, bw, bh, label))
            pressed = true;
        const bool hovered = ImGui::IsItemHovered();
        const bool held = ImGui::IsItemActive();

        const ImGuiID bid = ImGui::GetID(label ? label : "btn") ^ (static_cast<ImGuiID>(bx) * 19u);
        static std::unordered_map<ImGuiID, float> hover_anims;
        auto it = hover_anims.find(bid);
        if (it == hover_anims.end()) it = hover_anims.emplace(bid, 0.0f).first;
        it->second = ImLerp(it->second, (hovered || held) ? 1.0f : 0.0f, std::clamp(ImGui::GetIO().DeltaTime * 16.0f, 0.01f, 1.0f));
        const float h = it->second;

        const ImVec4 fill_c = ImLerp(control_color, track_color, h);
        const ImU32 fill = held ? Accent(75) : PackColor(fill_c, alpha);
        const float ar = static_cast<float>((Accent() >> IM_COL32_R_SHIFT) & 0xFF) / 255.0f;
        const float ag = static_cast<float>((Accent() >> IM_COL32_G_SHIFT) & 0xFF) / 255.0f;
        const float ab = static_cast<float>((Accent() >> IM_COL32_B_SHIFT) & 0xFF) / 255.0f;
        const ImU32 border = PackColor(ImLerp(control_border_color, ImVec4(ar, ag, ab, 1.0f), h), alpha);
        draw->AddRectFilled(ImVec2(bx, by), ImVec2(bx + bw, by + bh), fill, 5.0f);
        draw->AddRect(ImVec2(bx, by), ImVec2(bx + bw, by + bh), border, 5.0f);
        const ImVec2 size = ImGui::CalcTextSize(label);
        Text(bx + (bw - size.x) * 0.5f, by + (bh - size.y) * 0.5f, label, PackColor(button_text_color, alpha), false);
        y += 30.0f;
    }
}
