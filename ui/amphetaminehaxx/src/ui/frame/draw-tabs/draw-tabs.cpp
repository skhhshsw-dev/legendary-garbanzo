#include "ui/frame/draw-tabs/draw-tabs.hpp"
#include "ui/color/pack-color/pack-color.hpp"
#include "ui/state/theme/theme.hpp"
#include "ui/types/canvas/canvas.hpp"
#include "ui/types/tab/tab.hpp"
#include "ui/types/ui-state/ui-state.hpp"
#include "menu/settings/font/font.hpp"
#include <algorithm>
#include "imgui.h"
#include "imgui_internal.h"

namespace ui
{
    void DrawTabs(Canvas& c, UiState& s)
    {
        static const char* icons[] = {
            "I", "M", "L", "P", "R", "O", "S",
#if !defined(RR_INTERNAL) && !defined(RR_EXTERNAL)
            "R"
#endif
        };
        static const char* names[] = {
            "Players", "World", "Chams", "Aimbot", "Movement", "Combat", "Config",
#if !defined(RR_INTERNAL) && !defined(RR_EXTERNAL)
            "Diagnostics"
#endif
        };
        const float x = s.window_pos.x + 8.0f;
        const float y0 = s.window_pos.y + 56.0f;
        const int n = static_cast<int>(sizeof(names) / sizeof(names[0]));
        const float row_w = 144.0f;
        const float row_h = 36.0f;
        const float row_gap = 4.0f;
        const float dt = std::clamp(ImGui::GetIO().DeltaTime * 15.0f, 0.01f, 1.0f);

        static float hov_anim[8] = {};
        static float grad_sweep = 1.0f;
        const int active_idx = std::clamp(static_cast<int>(s.tab), 0, n - 1);
        const float target_ind_y = (row_h + row_gap) * active_idx;
        if (s.tab_indicator_y < 0.0f) s.tab_indicator_y = target_ind_y;
        s.tab_indicator_y = ImLerp(s.tab_indicator_y, target_ind_y, dt);
        grad_sweep = ImLerp(grad_sweep, 1.0f, dt * 0.85f);

        /* Sliding active tab gradient & accent bar (smooth Evicted movement). */
        const float ay = y0 + s.tab_indicator_y;
        const float sweep_w = std::max(8.0f, row_w * grad_sweep);
        const ImU32 grad_l = c.Accent(static_cast<int>(54.0f * (c.alpha / 1.0f)));
        const ImU32 grad_r = c.Accent(0);
        c.draw->AddRectFilledMultiColor(ImVec2(x, ay), ImVec2(x + sweep_w, ay + row_h),
            grad_l, grad_r, grad_r, grad_l);
        c.draw->AddRectFilled(ImVec2(x + 2.0f, ay + 7.0f), ImVec2(x + 5.0f, ay + row_h - 7.0f), c.Accent(), 2.0f);

        for (int i = 0; i < n; ++i)
        {
            const float ty = y0 + (row_h + row_gap) * i;
            const Tab tab = static_cast<Tab>(i);

            ImGui::SetCursorScreenPos(ImVec2(x, ty));
            ImGui::PushID(i);
            ImGui::InvisibleButton("tab", ImVec2(row_w, row_h));
            const bool hovered = ImGui::IsItemHovered();
            if (ImGui::IsItemClicked())
            {
                if (s.tab != tab)
                {
                    s.content_scroll = 0.0f;
                    s.target_scroll = 0.0f;
                    s.content_height = 0.0f;
                    s.tab_anim = 0.0f;
                    grad_sweep = 0.15f;
                    s.prev_tab = s.tab;
                }
                s.tab = tab;
            }
            ImGui::PopID();

            const bool selected = (s.tab == tab);
            hov_anim[i] = ImLerp(hov_anim[i], (hovered || selected) ? 1.0f : 0.0f, dt);

            if (!selected && hov_anim[i] > 0.02f)
            {
                c.draw->AddRectFilled(ImVec2(x, ty), ImVec2(x + row_w, ty + row_h),
                    PackColor(tab_idle_line_bottom_color, c.alpha * hov_anim[i] * 0.85f), 6.0f);
            }

            const ImVec4 idle_v = tab_idle_line_color;
            const ImVec4 targ_v = selected ? tab_text_color : text_color;
            const ImU32 tcol = PackColor(ImLerp(idle_v, targ_v, hov_anim[i]), c.alpha);
            const float nudge = selected ? 3.0f : (hov_anim[i] * 3.0f);
            if (menu::ico_font) {
                c.draw->AddText(menu::ico_font, 18.0f, ImVec2(x + 14.0f + nudge, ty + (row_h - 18.0f) * 0.5f),
                    selected ? c.Accent() : tcol, icons[i]);
            }
            const ImVec2 tsz = ImGui::CalcTextSize(names[i]);
            c.draw->AddText(ImVec2(x + 40.0f + nudge, ty + (row_h - tsz.y) * 0.5f), tcol, names[i]);
        }
    }
}
