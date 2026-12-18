#include "ui/types/canvas/canvas.hpp"
#include "ui/color/pack-color/pack-color.hpp"
#include "ui/state/theme/theme.hpp"
#include <algorithm>
#include <cmath>
#include <unordered_map>
#include "imgui.h"
#include "imgui_internal.h"

namespace ui
{
    struct CheckAnim { float t; float hov; };

    void Canvas::Check(const char* label, bool& value, bool compact)
    {
        const float sx = x + 8.0f;
        const float sy = y;
        const float tw = label ? ImGui::CalcTextSize(label).x : 0.0f;
        const float hitw = compact ? 120.0f : std::min(284.0f, 40.0f + tw);
        if (Click(sx, sy - 2.0f, hitw, 18.0f, label ? label : "small", &value))
            value = !value;
        const bool hovered = ImGui::IsItemHovered();

        const ImGuiID anim_id = ImGui::GetID(label ? label : "small") ^ (static_cast<ImGuiID>(sx) * 31u);
        static std::unordered_map<ImGuiID, CheckAnim> anims;
        auto it = anims.find(anim_id);
        if (it == anims.end()) it = anims.emplace(anim_id, CheckAnim{ value ? 1.0f : 0.0f, 0.0f }).first;
        const float dt = std::clamp(ImGui::GetIO().DeltaTime * 16.0f, 0.01f, 1.0f);
        it->second.t = ImLerp(it->second.t, value ? 1.0f : 0.0f, dt);
        it->second.hov = ImLerp(it->second.hov, hovered ? 1.0f : 0.0f, dt);
        const float t = it->second.t;
        const float hov = it->second.hov;

        const float ar = static_cast<float>((Accent() >> IM_COL32_R_SHIFT) & 0xFF) / 255.0f;
        const float ag = static_cast<float>((Accent() >> IM_COL32_G_SHIFT) & 0xFF) / 255.0f;
        const float ab = static_cast<float>((Accent() >> IM_COL32_B_SHIFT) & 0xFF) / 255.0f;
        const ImVec4 off_c = ImLerp(checkbox_off_color, checkbox_outline_color, hov * 0.7f);
        const ImVec4 trk_c = ImLerp(off_c, ImVec4(ar, ag, ab, 1.0f), t);
        const ImU32 track_col = PackColor(trk_c, alpha);
        const ImU32 border = PackColor(ImLerp(checkbox_outline_color, ImVec4(ar, ag, ab, 1.0f), std::max(t, hov * 0.6f)), alpha);

        const int a255 = static_cast<int>(alpha * 255.0f);
        draw->AddRectFilled(ImVec2(sx, sy), ImVec2(sx + 26.0f, sy + 14.0f), track_col, 7.0f);
        if (t < 0.98f)
            draw->AddRect(ImVec2(sx, sy), ImVec2(sx + 26.0f, sy + 14.0f), border, 7.0f);
        const float kx = sx + 7.0f + 12.0f * t;
        draw->AddCircleFilled(ImVec2(kx, sy + 7.0f), 5.0f + hov * 0.4f, IM_COL32(255, 255, 255, a255));
        if (label && !compact)
        {
            const ImVec4 txt_c = ImLerp(slider_value_color, checkbox_text_color, std::max(t, hov * 0.6f));
            Text(std::round(sx + 34.0f), std::round(sy - 0.5f), label, PackColor(txt_c, alpha), false);
        }
        if (!(compact && !label))
            y += 21.0f;
    }
}
