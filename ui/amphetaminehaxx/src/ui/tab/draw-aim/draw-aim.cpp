#include "ui/tab/draw-aim/draw-aim.hpp"
#include "rr_controls.hpp"
#include "game/rr_game.h"

namespace ui {
void DrawAim(Canvas& c, UiState& state) {
    auto& b = *br_get();
    using amphetaminehaxx::check;
    using amphetaminehaxx::multi;
    (void)state;
    c.BeginColumn(false);
    c.BeginGroup("Aimbot");
    check(c,"Enabled",b.aa_on);
    c.Dropdown("Mode",b.aa_mode,{"Mouse","Silent","Camlock"});
    amphetaminehaxx::key(c,"Aim Key",b.aa_key);
    c.Dropdown("Activation",b.aa_bind_mode,{"Hold","Toggle","Always"});
    c.Dropdown("Target Bone",b.aa_bone,{"Head","Neck","Chest","Pelvis","Closest","Arms","Legs","Face","Hands","Feet"});
    c.Slider("Max Distance",b.aa_dist,0,1000," m");
    c.Slider("Smoothing",b.aa_smooth,0,20);
    c.Slider("Sensitivity",b.aa_aim_cal,10,2000,"%");
    multi(c,"Filters",
          {"Prediction","Visibility Check","Skip Party","Target Clan","Target Police"},
          {&b.aa_predict,&b.aa_los_on,&b.aa_team_check,&b.aa_target_clan,&b.aa_target_police});
    if (b.aa_predict) c.Slider("Lead Scale",b.aa_pred_scale,50,150,"%");
    c.EndGroup();
    c.BeginColumn(true);
    c.BeginGroup("Weapon & Trigger");
    check(c,"No Recoil",b.aa_no_recoil);
    if (b.aa_no_recoil) c.Slider("Recoil Control",b.aa_recoil_pct,0,85,"%");
    check(c,"No Spread",b.aa_no_spread);
    check(c,"Triggerbot",b.aa_trigger);
    if (b.aa_trigger) {
        check(c,"Head Only",b.aa_trigger_head_only);
        c.Slider("Delay",b.aa_trigger_delay,110,400," ms");
    }
    c.EndGroup();
    c.BeginGroup("Visuals");
    check(c,"Highlight Target",b.aa_target_highlight,BR_COLOR_TARGET);
    check(c,"Hitmarker",b.show_hitmarker,BR_COLOR_HITMARKER);
    if (b.show_hitmarker) check(c,"Hit Sound",b.hitmarker_sound);
    check(c,"Crosshair",b.show_crosshair,BR_COLOR_CROSSHAIR);
    if (b.show_crosshair) {
        c.Dropdown("Crosshair Style",b.crosshair_style,{"Cross","Dot","T","Circle + Dot","Chevron"});
        c.Slider("Crosshair Size",b.crosshair_size,2,24," px");
        c.Slider("Crosshair Gap",b.crosshair_gap,0,12," px");
        check(c,"Crosshair Outline",b.crosshair_outline);
    }
    check(c,"FOV Circle",b.aa_show_fov,BR_COLOR_FOV);
    check(c,"FOV Fill",b.aa_fov_fill,BR_COLOR_FOV_FILL);
    check(c,"FOV Gradient",b.aa_fov_gradient,BR_COLOR_FOV_GRADIENT);
    if (b.aa_fov_gradient) {
        check(c,"Rotate Gradient",b.aa_fov_spin);
        if (b.aa_fov_spin) c.Slider("Rotation Speed",b.aa_fov_spin_speed,15,360," deg/s");
    }
    if (b.aa_show_fov || b.aa_fov_fill || b.aa_fov_gradient) {
        c.Slider("FOV Radius",b.aa_fov_px,30,300," px");
        c.Slider("FOV Opacity",b.aa_fov_opacity,0,100,"%");
    }
    c.EndGroup();
}
}
