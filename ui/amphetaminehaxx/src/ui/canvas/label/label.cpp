#include "ui/types/canvas/canvas.hpp"
#include "ui/color/pack-color/pack-color.hpp"
#include "ui/state/theme/theme.hpp"
#include "imgui.h"

namespace ui
{
    void Canvas::Label(const char* text)
    {
        if (text)
            Text(x + 8.0f, y - 2.0f, text, PackColor(slider_label_color, alpha), false);
        y += 17.0f;
    }
}
