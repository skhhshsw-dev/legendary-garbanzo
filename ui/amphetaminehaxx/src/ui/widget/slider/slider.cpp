#include "ui/types/canvas/canvas.hpp"
#include "ui/color/pack-color/pack-color.hpp"
#include "ui/state/theme/theme.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <unordered_map>
#include "imgui.h"
#include "imgui_internal.h"

namespace ui
{
    struct SliderAnim { float ratio; float hov; };

    void Canvas::Slider(const char* label, int& value, int min, int max, const char* suffix)
    {
        value = std::clamp(value, min, max);
        char val_buf[64];
        std::snprintf(val_buf, sizeof(val_buf), "%d%s", value, suffix ? suffix : "");
        const bool has_label = label && std::strlen(label) > 1;
        if (has_label)
        {
            Text(x + 8.0f, y - 1.0f, label, PackColor(slider_label_color, alpha), false);
            const float vw = ImGui::CalcTextSize(val_buf).x;
            Text(x + 322.0f - vw, y - 1.0f, val_buf, PackColor(slider_value_color, alpha), false);
            y += 16.0f;
        }
        const float sx = x + 28.0f;
        const float sy = y + 3.0f;
        const float width = 274.0f;
        const int a255 = static_cast<int>(alpha * 255.0f);

        ImGui::PushID(label ? label : "slider");
        const bool minus = Click(x + 8.0f, sy - 5.0f, 16.0f, 16.0f, "minus");
        const bool m_hov = ImGui::IsItemHovered();
        const bool plus = Click(x + 306.0f, sy - 5.0f, 16.0f, 16.0f, "plus");
        const bool p_hov = ImGui::IsItemHovered();
        if (minus && value > min) --value;
        if (plus && value < max) ++value;

        Click(sx - 2.0f, sy - 5.0f, width + 4.0f, 16.0f, "slider-track");
        const bool track_hov = ImGui::IsItemHovered();
        const bool track_act = ImGui::IsItemActive();
        if (track_act && max > min)
            value = min + static_cast<int>((max - min) * std::clamp((ImGui::GetIO().MousePos.x - sx) / width, 0.0f, 1.0f) + 0.5f);

        const float target_ratio = (max == min) ? 0.0f : static_cast<float>(value - min) / static_cast<float>(max - min);
        const ImGuiID sid = ImGui::GetID(label ? label : "slider") ^ (static_cast<ImGuiID>(x) * 17u);
        static std::unordered_map<ImGuiID, SliderAnim> sanims;
        auto it = sanims.find(sid);
        if (it == sanims.end()) it = sanims.emplace(sid, SliderAnim{ target_ratio, 0.0f }).first;
        const float dt = std::clamp(ImGui::GetIO().DeltaTime * 20.0f, 0.01f, 1.0f);
        it->second.ratio = ImLerp(it->second.ratio, target_ratio, dt);
        it->second.hov = ImLerp(it->second.hov, (track_hov || track_act) ? 1.0f : 0.0f, dt);

        const float pos = width * it->second.ratio;
        const float rad = 5.0f + 1.5f * it->second.hov;
        Text(x + 12.0f, sy - 5.0f, "-", m_hov ? Accent() : PackColor(slider_button_text_color, alpha), false);
        Text(x + 310.0f, sy - 5.0f, "+", p_hov ? Accent() : PackColor(slider_button_text_color, alpha), false);

        draw->AddRectFilled(ImVec2(sx, sy), ImVec2(sx + width, sy + 5.0f), PackColor(track_color, alpha), 2.5f);
        if (pos > 1.0f)
            draw->AddRectFilled(ImVec2(sx, sy), ImVec2(sx + pos, sy + 5.0f), Accent(), 2.5f);
        draw->AddCircleFilled(ImVec2(sx + pos, sy + 2.5f), rad, IM_COL32(255, 255, 255, a255));
        draw->AddCircle(ImVec2(sx + pos, sy + 2.5f), rad, Accent(), 0, 1.5f);
        y += 18.0f;
        ImGui::PopID();
    }
}
