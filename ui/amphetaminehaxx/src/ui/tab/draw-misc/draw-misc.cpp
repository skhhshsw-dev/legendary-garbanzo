#include "ui/tab/draw-misc/draw-misc.hpp"
#include "rr_controls.hpp"
#include "game/rr_game.h"

namespace ui {
void DrawMisc(Canvas& c, UiState& state) {
    auto& b = *br_get();
    using amphetaminehaxx::check;
    using amphetaminehaxx::color;
    (void)state;
    c.BeginColumn(false);
    c.BeginGroup("World");
    check(c,"Loot",b.show_loot);
    check(c,"Containers",b.show_containers);
    check(c,"Doors",b.show_doors);
    check(c,"Body Bags / Drops",b.show_dropped_loot);
    check(c,"Vehicles",b.show_vehicle_markers);
    check(c,"Occupants",b.show_vehicle_occupants);
#ifndef RR_INTERNAL
    check(c,"Vehicle Chams",b.vehicle_chams);
#endif
    c.EndGroup();
    c.BeginColumn(true);
    c.BeginGroup("Loot Tiers");
    check(c,"Common",b.loot_tier_common);
    check(c,"Uncommon",b.loot_tier_uncommon);
    check(c,"Rare",b.loot_tier_rare);
    check(c,"Epic",b.loot_tier_epic);
    check(c,"Legendary",b.loot_tier_legendary);
    check(c,"Exotic",b.loot_tier_exotic);
    c.EndGroup();
}
}
