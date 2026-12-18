#include "ui/frame/draw-brand/draw-brand.hpp"
#include "ui/color/pack-color/pack-color.hpp"
#include "ui/state/theme/theme.hpp"
#include "ui/types/canvas/canvas.hpp"
#include "ui/types/ui-state/ui-state.hpp"
#include "menu/settings/font/font.hpp"
#include "ui/menu_bridge.h"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include "imgui.h"
#include "imgui_internal.h"

namespace ui
{
    void DrawBrand(Canvas& c, UiState& s)
    {
        const float x = s.window_pos.x;
        const float y = s.window_pos.y;
        const float height = std::min(650.0f, ImGui::GetIO().DisplaySize.y - 8.0f);
        const auto* cfg = br_get();
        const int a255 = static_cast<int>(c.alpha * 255.0f);

        // Sidebar brand header ("solutions" in white + rotating emblem + accent underline sweep)
        const ImU32 white_col = IM_COL32(255, 255, 255, a255);
        const float spin_t = std::clamp(s.startup_anim < 1.0f ? s.startup_anim : s.open_anim, 0.0f, 1.0f);
        const float spin_ease = 1.0f - std::pow(1.0f - spin_t, 3.0f);
        const float logo_angle = (1.0f - spin_ease) * s.logo_spin_total;
        const float logo_scale = 0.55f + 0.45f * spin_ease;

        const ImVec2 logo_pos(x + 12.0f, y + 12.0f);
        ImVec2 logo_sz(22.0f, 26.0f);
        if (menu::ico_grande) {
            logo_sz = menu::ico_grande->CalcTextSizeA(28.0f, FLT_MAX, 0.0f, "U");
        }
        const ImVec2 logo_center(logo_pos.x + logo_sz.x * 0.5f, logo_pos.y + logo_sz.y * 0.5f);
        if (spin_t < 0.995f) {
            const float glow_a = (1.0f - spin_t) * c.alpha;
            const float ring_r = 15.0f + (1.0f - spin_ease) * 8.0f;
            const float arc_base = logo_angle * 1.35f;
            c.draw->PathClear();
            c.draw->PathArcTo(logo_center, ring_r, arc_base, arc_base + 4.1f, 24);
            c.draw->PathStroke(c.Accent(static_cast<int>(210.0f * glow_a)), 0, 2.0f);
        }
        const int logo_vtx_start = c.draw->VtxBuffer.Size;
        if (menu::ico_grande) {
            c.draw->AddText(menu::ico_grande, 28.0f, logo_pos, white_col, "U");
        } else {
            c.draw->AddRectFilled(ImVec2(x + 14.0f, y + 14.0f), ImVec2(x + 30.0f, y + 30.0f), white_col, 4.0f);
        }
        if (std::fabs(logo_angle) > 0.001f || std::fabs(logo_scale - 1.0f) > 0.001f) {
            const float cs = std::cos(logo_angle) * logo_scale;
            const float sn = std::sin(logo_angle) * logo_scale;
            for (int i = logo_vtx_start; i < c.draw->VtxBuffer.Size; ++i) {
                ImVec2& p = c.draw->VtxBuffer[i].pos;
                const float dx = p.x - logo_center.x;
                const float dy = p.y - logo_center.y;
                p.x = logo_center.x + dx * cs - dy * sn;
                p.y = logo_center.y + dx * sn + dy * cs;
            }
        }
        const float title_shift = (1.0f - spin_ease) * -8.0f;
        const ImU32 title_col = IM_COL32(255, 255, 255, static_cast<int>(a255 * std::clamp(spin_ease * 1.15f, 0.0f, 1.0f)));
        if (s.brand_font) {
            c.draw->AddText(s.brand_font, 22.0f, ImVec2(x + 44.0f + title_shift, y + 13.0f), title_col, "solutions");
        } else {
            c.draw->AddText(ImVec2(x + 44.0f + title_shift, y + 14.0f), title_col, "solutions");
        }
        const float line_w = 102.0f * spin_ease;
        if (line_w > 1.0f)
            c.draw->AddRectFilled(ImVec2(x + 44.0f, y + 38.0f), ImVec2(x + 44.0f + line_w, y + 39.0f), c.Accent(220), 4.0f);

        // Active section title in top bar
        static const char* page_titles[] = {
            "solutions  //  Players",
            "solutions  //  World",
            "solutions  //  Chams",
            "solutions  //  Aimbot",
            "solutions  //  Movement",
            "solutions  //  Combat",
            "solutions  //  Config",
            "solutions  //  Diagnostics"
        };
        const int idx = std::clamp(static_cast<int>(s.tab), 0, 7);
        c.draw->AddText(ImVec2(x + 174.0f, y + 16.0f), PackColor(text_color, c.alpha), page_titles[idx]);

        // Quick theme toggle pill in header
        const char* theme_names[] = { "Light", "Slate", "Dark" };
        const int tm = std::clamp(s.theme_mode, 0, 2);
        char theme_label[32];
        std::snprintf(theme_label, sizeof(theme_label), "Theme: %s", theme_names[tm]);
        const float tx = x + 732.0f;
        const float ty = y + 10.0f;
        ImGui::SetCursorScreenPos(ImVec2(tx, ty));
        ImGui::PushID("hdr_theme");
        ImGui::InvisibleButton("t", ImVec2(98.0f, 22.0f));
        const bool t_hov = ImGui::IsItemHovered();
        const bool t_clk = ImGui::IsItemClicked();
        ImGui::PopID();
        if (t_clk)
        {
            s.theme_mode = (s.theme_mode + 1) % 3;
            ApplyTheme(s.theme_mode);
        }
        c.draw->AddRectFilled(ImVec2(tx, ty), ImVec2(tx + 98.0f, ty + 22.0f),
            t_hov ? PackColor(track_color, c.alpha) : PackColor(control_color, c.alpha), 6.0f);
        c.draw->AddRect(ImVec2(tx, ty), ImVec2(tx + 98.0f, ty + 22.0f),
            t_hov ? c.Accent() : PackColor(control_border_color, c.alpha), 6.0f);
        const ImVec2 tsz = ImGui::CalcTextSize(theme_label);
        c.draw->AddText(ImVec2(tx + (98.0f - tsz.x) * 0.5f, ty + 4.0f), PackColor(control_text_color, c.alpha), theme_label);

        // Close button ('x')
        const float cx = x + 840.0f;
        const float cy = y + 10.0f;
        ImGui::SetCursorScreenPos(ImVec2(cx, cy));
        ImGui::PushID("hdr_close");
        ImGui::InvisibleButton("x", ImVec2(24.0f, 22.0f));
        const bool hovered = ImGui::IsItemHovered();
        const bool clicked = ImGui::IsItemClicked();
        ImGui::PopID();
        c.draw->AddRectFilled(ImVec2(cx, cy), ImVec2(cx + 24.0f, cy + 22.0f),
            hovered ? IM_COL32(220, 62, 74, a255) : PackColor(control_color, c.alpha), 6.0f);
        if (!hovered)
            c.draw->AddRect(ImVec2(cx, cy), ImVec2(cx + 24.0f, cy + 22.0f), PackColor(control_border_color, c.alpha), 6.0f);
        const ImU32 xcol = hovered ? IM_COL32(255, 255, 255, a255) : PackColor(control_text_color, c.alpha);
        c.draw->AddLine(ImVec2(cx + 8.0f, cy + 7.0f), ImVec2(cx + 16.0f, cy + 15.0f), xcol, 1.4f);
        c.draw->AddLine(ImVec2(cx + 16.0f, cy + 7.0f), ImVec2(cx + 8.0f, cy + 15.0f), xcol, 1.4f);
        if (clicked) br_request_toggle();

        // Bottom sidebar license/status badge (Evicted DX9 circular badge)
        const bool active = cfg && cfg->telem_game_pid != 0;
        const float cx_b = x + 32.0f;
        const float cy_b = y + height - 30.0f;
        c.draw->AddCircleFilled(ImVec2(cx_b, cy_b), 16.0f, IM_COL32(10, 9, 10, a255), 24);
        c.draw->AddCircle(ImVec2(cx_b, cy_b), 17.5f, c.Accent(200), 24, 2.0f);
        if (spin_t < 0.995f) {
            c.draw->PathClear();
            c.draw->PathArcTo(ImVec2(cx_b, cy_b), 17.5f, -logo_angle, -logo_angle + 2.4f, 20);
            c.draw->PathStroke(IM_COL32(255, 255, 255, static_cast<int>(a255 * (1.0f - spin_t))), 0, 2.2f);
        }
        c.draw->AddText(ImVec2(cx_b - 4.0f, cy_b - 7.0f), PackColor(text_color, c.alpha), "S");
        char badge_txt[64];
        std::snprintf(badge_txt, sizeof(badge_txt), "solutions\n%s", br_session_label());
        c.draw->AddText(ImVec2(x + 56.0f, cy_b - 14.0f), PackColor(text_color, c.alpha), badge_txt);
        const ImU32 dot_col = active ? IM_COL32(34, 197, 94, a255) : IM_COL32(245, 158, 11, a255);
        c.draw->AddCircleFilled(ImVec2(x + 146.0f, cy_b), 3.5f, dot_col);
    }
}
