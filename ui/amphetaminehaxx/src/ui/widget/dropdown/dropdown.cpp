#include "ui/types/canvas/canvas.hpp"
#include "ui/color/pack-color/pack-color.hpp"
#include "ui/state/theme/theme.hpp"
#include "ui/text/draw-text-shadow/draw-text-shadow.hpp"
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
    void Canvas::Dropdown(const char* label, int& value, const std::vector<const char*>& items, bool multi, unsigned int* selection_mask)
    {
        if (items.empty()) {
            Label(label);
            Label("No options available");
            return;
        }
        const bool has_label = label && std::strlen(label) > 1;
        const float bx = x + 8.0f;
        const float bw = 314.0f;
        const float bh = 25.0f;
        float by = y;
        y += 29.0f;
        if (has_label)
        {
            Text(bx, by - 1.0f, label, PackColor(slider_label_color, alpha), false);
            by += 16.0f;
            y += 16.0f;
        }
        if (!multi)
            value = std::clamp(value, 0, static_cast<int>(items.size()) - 1);
        ImGui::SetCursorScreenPos(ImVec2(bx, by));
        ImGui::PushID(label);
        ImGui::PushID(&value);
        ImGui::InvisibleButton("combo", ImVec2(bw, bh));
        const bool hovered = ImGui::IsItemHovered();
        const bool open = ImGui::IsItemClicked();
        ImGui::PopID();
        ImGui::PopID();
        const int a255 = static_cast<int>(alpha * 255.0f);
        draw->AddRectFilled(ImVec2(bx, by), ImVec2(bx + bw, by + bh), PackColor(control_color, alpha), 5.0f);
        draw->AddRect(ImVec2(bx, by), ImVec2(bx + bw, by + bh), hovered ? Accent() : PackColor(control_border_color, alpha), 5.0f);
        std::string display;
        if (multi && selection_mask)
        {
            for (int i = 0; i < static_cast<int>(items.size()) && i < 32; ++i)
            {
                if ((*selection_mask & (1u << i)) == 0)
                    continue;
                if (!display.empty())
                    display += ", ";
                display += items[i];
            }
            if (display.empty())
                display = "off";
            if (ImGui::CalcTextSize(display.c_str()).x > 275.0f)
            {
                while (!display.empty() && ImGui::CalcTextSize((display + "...").c_str()).x > 275.0f)
                    display.pop_back();
                display += "...";
            }
        }
        else
            display = items[value];
        Text(bx + 10.0f, by + 4.0f, display.c_str(), PackColor(control_text_color, alpha), false);
        const float arrow_x = bx + bw - 14.0f;
        const float arrow_mid_y = by + 11.0f;
        draw->AddTriangleFilled(ImVec2(arrow_x, arrow_mid_y - 2.0f), ImVec2(arrow_x + 6.0f, arrow_mid_y - 2.0f), ImVec2(arrow_x + 3.0f, arrow_mid_y + 2.5f), PackColor(control_arrow_color, alpha));
        ImGui::PushID(label);
        ImGui::PushID(&value);
        if (open)
            ImGui::OpenPopup("list");
        if (ImGui::IsPopupOpen("list"))
        {
            ImGui::SetNextWindowPos(ImVec2(bx, by + bh + 2.0f), ImGuiCond_Always);
            ImGui::SetNextWindowSize(ImVec2(bw, 0), ImGuiCond_Appearing);
            ImGui::SetNextWindowSizeConstraints(ImVec2(bw, 0), ImVec2(bw, ImGui::GetIO().DisplaySize.y * 0.65f));
        }
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(4, 4));
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 2));
        ImGui::PushStyleVar(ImGuiStyleVar_WindowMinSize, ImVec2(bw, 0));
        ImGui::PushStyleVar(ImGuiStyleVar_ScrollbarSize, 6.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 5.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 4.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 1.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowTitleAlign, ImVec2(0, 0));
        ImGui::PushStyleColor(ImGuiCol_PopupBg, PackColor(group_color, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_Border, PackColor(border_color, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_ScrollbarBg, PackColor(control_color, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_ScrollbarGrab, PackColor(track_color, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_Header, IM_COL32(0, 0, 0, 0));
        ImGui::PushStyleColor(ImGuiCol_HeaderHovered, IM_COL32(0, 0, 0, 0));
        ImGui::PushStyleColor(ImGuiCol_HeaderActive, IM_COL32(0, 0, 0, 0));
        ImGui::SetNextWindowSizeConstraints(ImVec2(bw, 0), ImVec2(bw, ImGui::GetIO().DisplaySize.y * 0.65f));
        if (ImGui::BeginPopup("list", ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoSavedSettings))
        {
            ImDrawList* popup_draw = ImGui::GetWindowDrawList();
            for (int i = 0; i < static_cast<int>(items.size()) && (!multi || i < 32); ++i)
            {
                const ImVec2 item_pos = ImGui::GetCursorScreenPos();
                ImGui::PushID(i);
                ImGui::InvisibleButton("row", ImVec2(bw - 8.0f, 20.0f));
                const bool item_hov = ImGui::IsItemHovered();
                const bool selected = multi && selection_mask ? ((*selection_mask & (1u << i)) != 0) : value == i;
                const bool clicked = ImGui::IsItemClicked();
                ImGui::PopID();
                if (selected || item_hov)
                    popup_draw->AddRectFilled(item_pos, ImVec2(item_pos.x + bw - 8.0f, item_pos.y + 20.0f),
                        selected ? Accent(38) : PackColor(track_color, 0.85f), 4.0f);
                popup_draw->AddText(ImVec2(item_pos.x + 8.0f, item_pos.y + 3.0f),
                    selected ? Accent() : item_hov ? PackColor(text_color, 1.0f) : PackColor(slider_label_color, 1.0f), items[i]);
                if (clicked)
                {
                    if (multi && selection_mask)
                        *selection_mask ^= 1u << i;
                    else
                    {
                        value = i;
                        ImGui::CloseCurrentPopup();
                    }
                }
            }
            ImGui::EndPopup();
        }
        ImGui::PopStyleColor(7);
        ImGui::PopStyleVar(8);
        ImGui::PopID();
        ImGui::PopID();
    }
}
