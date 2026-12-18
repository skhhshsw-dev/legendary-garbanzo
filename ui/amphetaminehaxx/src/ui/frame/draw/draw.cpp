#include "ui/frame/draw/draw.hpp"
#include "ui/color/pack-color/pack-color.hpp"
#include "ui/frame/draw-brand/draw-brand.hpp"
#include "ui/frame/draw-panel-layers/draw-panel-layers.hpp"
#include "ui/frame/draw-tabs/draw-tabs.hpp"
#include "ui/frame/draw-window-layers/draw-window-layers.hpp"
#include "ui/state/theme/theme.hpp"
#include "ui/tab/draw-aim/draw-aim.hpp"
#include "ui/tab/draw-esp/draw-esp.hpp"
#include "ui/tab/draw-exploits/draw-exploits.hpp"
#include "ui/tab/draw-style/draw-style.hpp"
#if !defined(RR_INTERNAL) && !defined(RR_EXTERNAL)
#include "ui/tab/draw-debug/draw-debug.hpp"
#endif
#include "ui/types/canvas/canvas.hpp"
#include "ui/types/ui-state/ui-state.hpp"
#include <algorithm>
#include <cmath>
#include <cfloat>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>
#include "imgui.h"
#include "imgui_internal.h"
#include "ui/amphetaminehaxx/ui.hpp"

namespace ui
{
    void Draw(UiState& state, bool open)
    {
        static bool theme_init = false;
        if (!theme_init) {
            ApplyTheme(state.theme_mode);
            theme_init = true;
        }
        ImGuiIO& io = ImGui::GetIO();
        ImGuiStyle& style = ImGui::GetStyle();
        style.AntiAliasedLines = true;
        style.AntiAliasedLinesUseTex = true;
        style.AntiAliasedFill = true;
        style.CurveTessellationTol = 0.5f;
        style.CircleTessellationMaxError = 0.2f;
        style.Colors[ImGuiCol_Text] = text_color;
        style.Colors[ImGuiCol_WindowBg] = background_color;
        static float alpha = 0.0f;
        static bool prev_open = false;
        static bool first_boot = true;
        const float raw_dt = io.DeltaTime > 0.0f ? io.DeltaTime : (1.0f / 60.0f);
        const float dt = std::clamp(raw_dt * 14.0f, 0.01f, 1.0f);
        if (open && !prev_open) {
            state.open_anim = 0.0f;
            if (first_boot) {
                state.startup_anim = 0.0f;
                state.logo_spin_total = 12.5663706f; /* 2 full spins on initial startup */
                first_boot = false;
            } else {
                state.startup_anim = 1.0f;
                state.logo_spin_total = 6.2831853f;  /* 1 crisp spin on reopen */
            }
        }
        prev_open = open;
        state.menu_open = open;
        alpha = ImLerp(alpha, open ? 255.0f : 0.0f, dt);
        if (!open && alpha < 1.0f) { alpha = 0.0f; state.open_anim = 0.0f; return; }
        if (open && alpha < 1.0f) alpha = 1.0f;
        state.open_anim = std::clamp(state.open_anim + raw_dt * (open ? 3.8f : 4.5f), 0.0f, 1.0f);
        if (state.startup_anim < 1.0f)
            state.startup_anim = std::clamp(state.startup_anim + raw_dt * 1.25f, 0.0f, 1.0f);
        state.tab_anim = ImLerp(state.tab_anim, 1.0f, std::clamp(raw_dt * 12.0f, 0.01f, 1.0f));
        if (state.tab_anim > 0.999f) state.tab_anim = 1.0f;
        if (amphetaminehaxx::drag_moves_window) state.window_pos = amphetaminehaxx::menu_pos;
        ImGui::SetNextWindowPos(ImVec2(0, 0), ImGuiCond_Always);
        ImGui::SetNextWindowSize(io.DisplaySize, ImGuiCond_Always);
        ImGui::SetNextWindowBgAlpha(0.0f);
        ImGui::Begin("ui_canvas", nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_NoNav | ImGuiWindowFlags_NoBackground);
        ImGui::SetWindowFontScale(1.0f);
        ImGui::PushStyleColor(ImGuiCol_FrameBg, PackColor(control_color, alpha / 255.0f));
        ImGui::PushStyleColor(ImGuiCol_FrameBgHovered, PackColor(control_color, alpha / 255.0f));
        ImGui::PushStyleColor(ImGuiCol_FrameBgActive, PackColor(control_color, alpha / 255.0f));
        ImGui::PushStyleColor(ImGuiCol_CheckMark, IM_COL32(0, 0, 0, 0));
        ImGui::PushStyleColor(ImGuiCol_SliderGrab, IM_COL32(0, 0, 0, 0));
        ImGui::PushStyleColor(ImGuiCol_SliderGrabActive, IM_COL32(0, 0, 0, 0));
        ImGui::PushStyleColor(ImGuiCol_Button, IM_COL32(0, 0, 0, 0));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, IM_COL32(0, 0, 0, 0));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, IM_COL32(0, 0, 0, 0));
        ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(0, 0));
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
        ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 4.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
        ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 8.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_PopupRounding, 6.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 1.0f);
        ImGui::GetWindowDrawList()->Flags |= (ImDrawListFlags_AntiAliasedLines | ImDrawListFlags_AntiAliasedFill);
        ImDrawList* draw = ImGui::GetWindowDrawList();
        Canvas c{ draw, state, alpha / 255.0f, 0, 0, 0, 0, 0.0f, state.window_pos, 1.0f, 1.0f, {} };
        const float win_w = 880.0f;
        const float height = std::min(650.f, io.DisplaySize.y - 8.f);
        InnerSize.y = height - 60.f;
        if (!amphetaminehaxx::drag_moves_window) {
            state.window_pos.x = std::clamp(state.window_pos.x, 0.f, std::max(0.f, io.DisplaySize.x - win_w));
            state.window_pos.y = std::clamp(state.window_pos.y, 8.f, std::max(8.f, io.DisplaySize.y - height));
        }
        c.state_pos = state.window_pos;
        float x = state.window_pos.x;
        float y = state.window_pos.y;
        ImGui::SetCursorScreenPos(ImVec2(x + 160.0f, y));
        ImGui::InvisibleButton("move_window", ImVec2(560.0f, 48.0f));
        if (!amphetaminehaxx::drag_moves_window && ImGui::IsItemActivated())
        {
            state.dragging = true;
            state.drag_offset = ImVec2(io.MousePos.x - x, io.MousePos.y - y);
        }
        if (!ImGui::IsMouseDown(ImGuiMouseButton_Left))
            state.dragging = false;
        if (state.dragging)
        {
            state.window_pos.x = std::clamp(io.MousePos.x - state.drag_offset.x, 0.0f, std::max(0.0f, io.DisplaySize.x - win_w));
            state.window_pos.y = std::clamp(io.MousePos.y - state.drag_offset.y, 0.0f, std::max(0.0f, io.DisplaySize.y - height));
            x = state.window_pos.x;
            y = state.window_pos.y;
            c.state_pos = state.window_pos;
        }
        const int menu_vtx_start = draw->VtxBuffer.Size;
        const int menu_cmd_start = draw->CmdBuffer.Size;
        DrawWindowLayers(draw, ImVec2(x, y), ImVec2(x + win_w, y + height), theme, alpha / 255.0f);
        DrawBrand(c, state);
        const float cx = x + 166.0f, cy = y + 52.0f;
        DrawPanelLayers(draw, ImVec2(cx, cy), ImVec2(cx + InnerSize.x, cy + InnerSize.y), theme, alpha / 255.0f);
        DrawTabs(c, state);
        const ImVec2 content_min(cx + 2.0f, cy + 4.0f);
        const ImVec2 content_max(cx + InnerSize.x - 2.0f, cy + InnerSize.y - 4.0f);
        const ImVec2 mouse = io.MousePos;
        static bool scroll_dragging = false;
        static float scroll_drag_offset = 0.0f;
        if (mouse.x >= content_min.x && mouse.x <= content_max.x && mouse.y >= content_min.y && mouse.y <= content_max.y)
            state.target_scroll -= io.MouseWheel * 32.f;
        const float max_scroll = std::max(0.f, state.content_height - (content_max.y-y) + 8.f);
        state.target_scroll = std::clamp(state.target_scroll, 0.f, max_scroll);
        if (max_scroll <= 0.f || !ImGui::IsMouseDown(ImGuiMouseButton_Left))
            scroll_dragging = false;
        const float track_height = std::max(1.f, content_max.y - content_min.y);
        const float thumb = std::max(20.f, track_height*track_height/(track_height+max_scroll));
        const bool on_track = max_scroll > 0.f &&
                              mouse.x >= content_max.x - 10.f && mouse.x <= content_max.x + 2.f &&
                              mouse.y >= content_min.y && mouse.y <= content_max.y;
        if (max_scroll > 0.f) {
            const float cur_scroll = std::clamp(state.content_scroll, 0.f, max_scroll);
            const float top = content_min.y + (track_height - thumb) * cur_scroll / max_scroll;
            if (!state.dragging && on_track && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
                scroll_dragging = true;
                scroll_drag_offset = (mouse.y >= top && mouse.y <= top + thumb) ? (mouse.y - top) : (thumb * 0.5f);
            }
            if (scroll_dragging) {
                const float travel = std::max(1.0f, track_height - thumb);
                const float new_top = std::clamp(mouse.y - scroll_drag_offset, content_min.y, content_min.y + travel);
                state.target_scroll = ((new_top - content_min.y) / travel) * max_scroll;
                state.content_scroll = state.target_scroll;
            }
        }
        state.content_scroll = ImLerp(state.content_scroll, std::clamp(state.target_scroll, 0.f, max_scroll),
                                      std::clamp(io.DeltaTime * 18.0f, 0.01f, 1.0f));
        state.content_scroll = std::clamp(state.content_scroll, 0.f, max_scroll);
        c.alpha = (alpha / 255.0f) * state.tab_anim;
        ImGui::PushClipRect(ImVec2(cx + 1.0f, cy + 4.0f), ImVec2(cx + InnerSize.x - 1.0f, cy + InnerSize.y - 2.0f), true);
        draw->ChannelsSplit(2);
        draw->ChannelsSetCurrent(1);
        if (state.tab == Tab::Esp)
            DrawEsp(c, state);
        else if (state.tab == Tab::World)
            DrawWorld(c, state);
        else if (state.tab == Tab::Chams)
            DrawChams(c, state);
        else if (state.tab == Tab::Aim)
            DrawAim(c, state);
        else if (state.tab == Tab::Movement)
            DrawMovement(c, state);
        else if (state.tab == Tab::Combat)
            DrawCombat(c, state);
        else if (state.tab == Tab::Style)
            DrawStyle(c, state);
#if !defined(RR_INTERNAL) && !defined(RR_EXTERNAL)
        else if (state.tab == Tab::Debug)
            DrawDebug(c, state);
#endif
        draw->ChannelsMerge();
        ImGui::PopClipRect();
        state.content_height = c.content_bottom > 0 ? c.content_bottom-y+state.content_scroll : 0.f;
        if (max_scroll > 0.f) {
            const float top = content_min.y + (track_height - thumb) * state.content_scroll / max_scroll;
            const bool hot = scroll_dragging || on_track;
            draw->AddRectFilled({content_max.x - (hot ? 5.f : 3.f), top},
                                {content_max.x - 1.f, top + thumb},
                                c.Accent(hot ? 235 : 175));
        }
        const float pop_t = std::clamp(state.open_anim, 0.0f, 1.0f);
        const float pop_ease = 1.0f - std::pow(1.0f - pop_t, 3.0f);
        const float pop_scale = open ? (0.90f + 0.10f * pop_ease) : (0.94f + 0.06f * (alpha / 255.0f));
        const float slide_y = open ? ((1.0f - pop_ease) * 18.0f) : ((1.0f - alpha / 255.0f) * 10.0f);
        if (std::fabs(pop_scale - 1.0f) > 0.0005f || std::fabs(slide_y) > 0.05f) {
            const float cx_win = x + win_w * 0.5f;
            const float cy_win = y + height * 0.5f;
            for (int i = menu_vtx_start; i < draw->VtxBuffer.Size; ++i) {
                ImVec2& p = draw->VtxBuffer[i].pos;
                p.x = cx_win + (p.x - cx_win) * pop_scale;
                p.y = cy_win + (p.y - cy_win) * pop_scale + slide_y;
            }
            for (int i = menu_cmd_start; i < draw->CmdBuffer.Size; ++i) {
                ImVec4& r = draw->CmdBuffer[i].ClipRect;
                r.x = std::clamp(cx_win + (r.x - cx_win) * pop_scale, 0.0f, io.DisplaySize.x);
                r.y = std::clamp(cy_win + (r.y - cy_win) * pop_scale + slide_y, 0.0f, io.DisplaySize.y);
                r.z = std::clamp(cx_win + (r.z - cx_win) * pop_scale, r.x, io.DisplaySize.x);
                r.w = std::clamp(cy_win + (r.w - cy_win) * pop_scale + slide_y, r.y, io.DisplaySize.y);
            }
        }
        ImGui::PopStyleVar(7);
        ImGui::PopStyleColor(9);
        ImGui::End();
    }
}
