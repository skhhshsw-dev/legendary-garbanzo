#include "ui/tab/draw-style/draw-style.hpp"
#include "rr_controls.hpp"
#include "game/rr_game.h"

namespace ui {
void DrawStyle(Canvas& c, UiState& state) {
    auto& b = *br_get();
    using amphetaminehaxx::check;
    using amphetaminehaxx::color;
    c.BeginColumn(false);
    c.BeginGroup("General");
    check(c,"Watermark",b.hud_watermark);
    check(c,"Panic Mode",b.panic_active);
    amphetaminehaxx::key(c,"Panic Key",b.panic_key);
    amphetaminehaxx::theme_controls(c,state);
    c.EndGroup();
    c.BeginGroup("Overlay HUD");
    check(c,"Compass",b.hud_compass);
    check(c,"Active Features",b.hud_keybinds,BR_COLOR_KEYBINDS);
    check(c,"Player Statistics",b.hud_stats);
    c.EndGroup();
    c.BeginColumn(true);
    c.BeginGroup("Profiles");
    amphetaminehaxx::profiles(c);
    c.EndGroup();
}
}
