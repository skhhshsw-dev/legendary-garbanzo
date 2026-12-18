#pragma once
#include "ui/types/tab/tab.hpp"
#include "imgui.h"

namespace ui
{
    struct UiState
    {
        ImFont* brand_font = nullptr;
        Tab tab = Tab::Esp;
        bool menu_open = false;
        bool aim_key_capture = false;
        bool trigger_key_capture = false;
        bool fly_key_capture = false;
        int fade_speed = 18;
        int aim_key = 0;
        int trigger_key = 0;
        float accent[3] = { 0.745f, 0.151f, 0.151f };
        int theme_mode = 2; /* 0 = light, 1 = slate, 2 = solute dark */
        ImVec2 window_pos = ImVec2(100.0f, 100.0f);
        float content_scroll = 0.0f;
        float target_scroll = 0.0f;
        float content_height = 0.0f;
        float tab_anim = 1.0f;
        float open_anim = 0.0f;
        float startup_anim = 0.0f;
        float logo_spin_total = 6.2831853f;
        float tab_indicator_y = -1.0f;
        Tab prev_tab = Tab::Esp;
        ImVec2 drag_offset = ImVec2(0.0f, 0.0f);
        bool dragging = false;
    };
}
