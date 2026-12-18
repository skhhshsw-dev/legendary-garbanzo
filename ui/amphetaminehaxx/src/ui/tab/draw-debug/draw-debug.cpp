#include "ui/tab/draw-debug/draw-debug.hpp"
#include "rr_controls.hpp"
#include "game/rr_game.h"
#include "diagnostics/rr_dumper.h"
#include <cstdio>

namespace ui {
void DrawDebug(Canvas& c, UiState& state) {
    auto& b = *br_get();
    using amphetaminehaxx::check;
    using amphetaminehaxx::color;
    (void)state;
    c.BeginColumn(false);
    c.BeginGroup("Game Status");
    c.Label(b.telem_game_pid ? "Game Active" : "Waiting for Game");
    const char* const collision[]={"Visibility Off","Visibility Loading","Visibility Ready"};
    if (b.telem_los_state >= 0 && b.telem_los_state < 3) c.Label(collision[b.telem_los_state]);
    c.Label(b.telem_status);
    c.EndGroup();
    c.BeginColumn(true);
    c.BeginGroup("Offset Dumper");
    char dump_stat[160];
    rr_dumper_status(dump_stat, sizeof(dump_stat));
    bool busy = rr_dumper_busy() != 0;
    c.Label(busy ? "State: Running" : "State: Idle");
    c.Label(dump_stat);
    bool dump_all = false;
    c.Button(busy ? "Dumping..." : "Dump Offsets", dump_all);
    if (dump_all && !busy) {
        rr_dumper_start(0);
    }
    bool dump_live = false;
    c.Button("Dump Pointers", dump_live);
    if (dump_live && !busy) {
        rr_dumper_start(1);
    }
    c.EndGroup();
}
}
