#include "ui/types/canvas/canvas.hpp"
#include "ui/state/theme/theme.hpp"
#include <algorithm>
#include <cmath>
#include <cfloat>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

namespace ui
{
    void Canvas::BeginColumn(bool right)
    {
        const float slide_y = (1.0f - state.tab_anim) * 12.0f;
        x = state_pos.x + (right ? 526.0f : ContentLeft);
        y = state_pos.y + ContentTop + slide_y - state.content_scroll;
    }
}
