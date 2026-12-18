/* rr_draw.c - Render ROB RUN snapshots with the gpu.cpp drawing interface.
 *
 * The frame includes player labels, boxes, radar, world markers, vehicle hulls
 * and a skinned reference body. Full-rig poses are filtered in world space
 * before projection. When a rig is unavailable, estimated body points keep
 * basic markers visible. rr_game.c supplies snapshots; this module draws them.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <ctype.h>

#include "ui/gpu.h"
#include "ui/menu_bridge.h"
#include "game/rr_game.h"
#include "rr_draw.h"
#include "features/aim/rr_aim.h"
#include "game/rig/rr_cham_model.h"
#include "game/rig/rr_cham_hull.h"
#include "game/rig/rr_rig_map.h"
#include "game/rig/rr_body_joints.h"
#include "game/rig/rr_vehicle_cham_model.h"
#ifdef RR_INTERNAL
#include "features/visibility/rr_los.h"
#endif


static RGBA slot_color(int i) {
    BR_Config* b = br_get();
    if (i < 0 || i >= BR_COLOR_COUNT) return RRGB(255, 255, 255);
    const unsigned char* c = b->color[i].rgb;
    return RARGB(255, c[0], c[1], c[2]);
}

/* Held-item icons. Description names carry an item prefix: weapon families
 * ("dp9_m1", "kl545_m3"), and held gear ("afak_1", "frag_grenade_2", ...).
 * The art is baked from the game's own sprite bundles by
 * tools/make_weapon_icons.py into one RGBA atlas. Unknown items draw nothing
 * rather than a wrong gun. */
#include "internal/rr_weapon_icons.h"
#define WI_H RR_WI_H

static int held_icon_kind(const char* name) {
    if (!name || !name[0]) return -1;
    /* Generated table is ordered longest prefix first. */
    for (size_t i = 0; i < RR_WI_PREFIX_COUNT; ++i) {
        const char* prefix = rr_weapon_icon_prefix[i].prefix;
        if (_strnicmp(name, prefix, strlen(prefix)) == 0) return rr_weapon_icon_prefix[i].icon;
    }
    return -1;
}

static float draw_weapon_icon(int icon, float cx, float top, RGBA c) {
    return r_weapon_icon(icon, cx, top, c);
}

static RGBA fade_color(RGBA c, float opacity) {
    if (!(opacity > 0.0f)) return 0;
    if (opacity > 1.0f) opacity = 1.0f;
    return (c & 0x00FFFFFFu) | ((uint32_t)(opacity * 255.0f + 0.5f) << 24);
}

/* Filled aim-assist ring. Gradient mode runs the two picker colors across the
 * diameter; spin rotates that axis a full 360 degrees at the slider's deg/s. */
static void draw_fov_fill(const BR_Config* b, int vw, int vh) {
    if (!b->aa_fov_fill && !b->aa_fov_gradient) return;
    const float opacity = (float)b->aa_fov_opacity / 100.0f;
    if (!(opacity > 0.0f)) return;
    int r = b->aa_fov_px;
    if (r < 10) r = 10;
    if (r > 1200) r = 1200;
    const float cx = (float)vw * 0.5f, cy = (float)vh * 0.5f;
    const RGBA inner = fade_color(slot_color(BR_COLOR_FOV_FILL), opacity);
    if (!b->aa_fov_gradient) {
        r_fill_ellipse(cx, cy, (float)r, (float)r, inner);
        return;
    }
    const RGBA outer = fade_color(slot_color(BR_COLOR_FOV_GRADIENT), opacity);
    float angle = 0.0f;
    if (b->aa_fov_spin) {
        const double degrees = (double)GetTickCount64() * 0.001 * (double)b->aa_fov_spin_speed;
        angle = (float)fmod(degrees * 3.14159265358979323846 / 180.0, 6.28318530717958647692);
    }
    r_fill_ellipse_gradient(cx, cy, (float)r, (float)r, inner, outer, angle);
}

static void draw_fov_circle(const BR_Config* b, int vw, int vh) {
    if (!b->aa_show_fov && !b->aa_fov_fill && !b->aa_fov_gradient) return;
    draw_fov_fill(b, vw, vh);
    if (!b->aa_show_fov) return;
    int r = b->aa_fov_px;
    if (r < 10) r = 10;
    if (r > 1200) r = 1200;
    r_ellipse((float)vw * 0.5f, (float)vh * 0.5f, (float)r, (float)r,
              slot_color(BR_COLOR_FOV), 1.5f);
}

/* Map replicated role names to configured team colors for cops, robbers and civilians. */
static RGBA role_color(const char* role) {
    if (strstr(role, "cop") || strstr(role, "police")) return slot_color(BR_COLOR_POLICE);
    if (strstr(role, "robber") || strstr(role, "criminal")) return slot_color(BR_COLOR_CRIMINAL);
    if (strstr(role, "hubber") || strstr(role, "civilian") || strstr(role, "citizen")) return slot_color(BR_COLOR_CIVILIAN);
    return 0;
}

static RGBA player_color(const RR_PLAYER* p) {
    if (p->dead) return slot_color(BR_COLOR_DEAD);
    if (p->knocked) return slot_color(BR_COLOR_DOWN);
    RGBA color = role_color(p->role);
    if (color) return color;
    if (p->relationships & RR_REL_CLAN) return RRGB(218, 153, 255);
    if (p->relationships & RR_REL_POLICE) return slot_color(BR_COLOR_POLICE);
    return slot_color(BR_COLOR_BOX);
}

static void box_stroke(float x, float y, float w, float h, float stroke, RGBA color) {
    r_fill(x, y, w, stroke, color);
    r_fill(x, y + h - stroke, w, stroke, color);
    r_fill(x, y + stroke, stroke, h - 2.0f * stroke, color);
    r_fill(x + w - stroke, y + stroke, stroke, h - 2.0f * stroke, color);
}

static void corner_box(float x, float y, float w, float h, float stroke, RGBA color, RGBA outline) {
    float cl = fmaxf(5.0f, floorf(w * 0.26f));
    float ch = fmaxf(5.0f, floorf(h * 0.22f));
    if (cl > w * 0.45f) cl = w * 0.45f;
    if (ch > h * 0.45f) ch = h * 0.45f;
    /* Outer dark outline */
    r_fill(x - 1, y - 1, cl + 2, stroke + 2, outline);
    r_fill(x - 1, y - 1, stroke + 2, ch + 2, outline);
    r_fill(x + w - cl - 1, y - 1, cl + 2, stroke + 2, outline);
    r_fill(x + w - stroke - 1, y - 1, stroke + 2, ch + 2, outline);
    r_fill(x - 1, y + h - stroke - 1, cl + 2, stroke + 2, outline);
    r_fill(x - 1, y + h - ch - 1, stroke + 2, ch + 2, outline);
    r_fill(x + w - cl - 1, y + h - stroke - 1, cl + 2, stroke + 2, outline);
    r_fill(x + w - stroke - 1, y + h - ch - 1, stroke + 2, ch + 2, outline);
    /* Crisp foreground corners */
    r_fill(x, y, cl, stroke, color);
    r_fill(x, y, stroke, ch, color);
    r_fill(x + w - cl, y, cl, stroke, color);
    r_fill(x + w - stroke, y, stroke, ch, color);
    r_fill(x, y + h - stroke, cl, stroke, color);
    r_fill(x, y + h - ch, stroke, ch, color);
    r_fill(x + w - cl, y + h - stroke, cl, stroke, color);
    r_fill(x + w - stroke, y + h - ch, stroke, ch, color);
}

static int draw_box_3d(const RR_PLAYER* p, const RR_CAMERA* cam, int vw, int vh,
                       RGBA color, RGBA outline, float stroke, int glow) {
    const float hw = 0.32f, hd = 0.24f;
    const float y0 = p->pos.y - 0.03f;
    const float min_h = (p->crouch == 1) ? 1.12f : 1.76f;
    const float y1 = fmaxf(p->head.y + 0.14f, p->pos.y + min_h);
    const float cy = cosf(p->rot_yaw), sy = sinf(p->rot_yaw);
    static const float signs[8][3] = {
        {-1, 0, -1}, { 1, 0, -1}, { 1, 0,  1}, {-1, 0,  1},
        {-1, 1, -1}, { 1, 1, -1}, { 1, 1,  1}, {-1, 1,  1},
    };
    RR_V3 corners[8];
    float xy[16];
    for (int i = 0; i < 8; ++i) {
        const float lx = signs[i][0] * hw;
        const float lz = signs[i][2] * hd;
        corners[i].x = p->pos.x + lx * cy + lz * sy;
        corners[i].y = signs[i][1] > 0.5f ? y1 : y0;
        corners[i].z = p->pos.z - lx * sy + lz * cy;
    }
    game_w2s_many(cam, corners, 8, vw, vh, xy);
    for (int i = 0; i < 8; ++i) {
        if (!isfinite(xy[i * 2]) || !isfinite(xy[i * 2 + 1]) ||
            fabsf(xy[i * 2]) > vw * 3.0f || fabsf(xy[i * 2 + 1]) > vh * 3.0f)
            return 0;
    }
    static const unsigned char edges[12][2] = {
        {0,1},{1,2},{2,3},{3,0},
        {4,5},{5,6},{6,7},{7,4},
        {0,4},{1,5},{2,6},{3,7}
    };
    if (glow) {
        const RGBA gcol = fade_color(color, 0.22f);
        for (int i = 0; i < 12; ++i)
            r_line_c(xy[edges[i][0] * 2], xy[edges[i][0] * 2 + 1],
                     xy[edges[i][1] * 2], xy[edges[i][1] * 2 + 1], gcol, stroke + 4.0f);
    }
    for (int i = 0; i < 12; ++i)
        r_line_c(xy[edges[i][0] * 2], xy[edges[i][0] * 2 + 1],
                 xy[edges[i][1] * 2], xy[edges[i][1] * 2 + 1], outline, stroke + 1.8f);
    for (int i = 0; i < 12; ++i)
        r_line_c(xy[edges[i][0] * 2], xy[edges[i][0] * 2 + 1],
                 xy[edges[i][1] * 2], xy[edges[i][1] * 2 + 1], color, stroke);
    return 1;
}

static void draw_health_display(float bx, float by, float bh, int health, int max_health,
                                int show_bar, int show_text, int gradient) {
    if (health < 0 || max_health <= 0 || !(bh > 0.0f) ||
        !isfinite(bx) || !isfinite(by) || !isfinite(bh)) return;
    float frac = (float)health / (float)max_health;
    if (frac > 1.0f) frac = 1.0f;
    const int color_slot = frac > 0.6f ? BR_COLOR_HP_HIGH
                         : frac > 0.3f ? BR_COLOR_HP_MID
                                       : BR_COLOR_HP_LOW;
    const RGBA fill_col = slot_color(color_slot);
    const int bar_visible = show_bar && bh >= 6.0f;
    const float bar_x = bx - 6.0f;
    const float bar_w = 3.0f;
    const float fill_h = floorf(bh * frac + 0.5f);
    const float fill_y = by + (bh - fill_h);
    if (bar_visible) {
        r_fill(bar_x - 1.0f, by - 1.0f, bar_w + 2.0f, bh + 2.0f, RARGB(215, 8, 10, 14));
        if (fill_h > 0.0f) {
            if (gradient) {
                const RGBA bot_col = RARGB(RA(fill_col),
                    ((fill_col >> 16) & 255u) * 3u / 4u,
                    ((fill_col >> 8) & 255u) * 3u / 4u,
                    (fill_col & 255u) * 3u / 4u);
                r_fill_rect_gradient(bar_x, fill_y, bar_w, fill_h, fill_col, bot_col);
            } else {
                r_fill(bar_x, fill_y, bar_w, fill_h, fill_col);
            }
            if (bh >= 28.0f)
                r_fill(bar_x, by + bh * 0.5f, bar_w, 1.0f, RARGB(120, 0, 0, 0));
        }
    }
    if (show_text) {
        char hpbuf[24];
        snprintf(hpbuf, sizeof(hpbuf), "%d HP", health);
        /* Keep empty-bar labels inside the box rather than below its feet. */
        const float text_y = bar_visible ? fmaxf(by, fminf(fill_y - 2.0f, by + bh - 12.0f)) : by;
        r_esp_text((bar_visible ? bar_x : bx) - 3.0f, text_y, hpbuf, fill_col, RT_RIGHT | RT_OUTLINE);
    }
}
static void draw_armor_bar(float bx, float by, float bw, float bh, int armor) {
    if (armor != 1 || bh < 6.0f) return;
    float bar_x = bx + bw + 3.0f;
    float bar_w = 2.5f;
    r_fill(bar_x - 1.0f, by - 1.0f, bar_w + 2.0f, bh + 2.0f, RARGB(210, 8, 10, 14));
    r_fill(bar_x, by, bar_w, bh, slot_color(BR_COLOR_ARMOR_BAR));
}

static const char* team_caption(const char* role, int* color) {
    if (strstr(role, "robber") || strstr(role, "criminal")) {
        *color = BR_COLOR_CRIMINAL;
        return "CRIMINAL";
    }
    if (strstr(role, "cop") || strstr(role, "police")) {
        *color = BR_COLOR_POLICE;
        return "POLICE";
    }
    if (strstr(role, "hubber") || strstr(role, "civilian") || strstr(role, "citizen")) {
        *color = BR_COLOR_CIVILIAN;
        return "CIVILIAN";
    }
    return NULL;
}

typedef struct {
    uint64_t object, rig;
    int32_t id;
    uint32_t sampled_at;
    uint32_t last_used;
    int crouch, dead, knocked, inveh, full_rig;
    RR_V3 root;
    RR_V3 diag_delta, diag_bone;
    int diag_have_delta, diag_have_bone;
    RR_V3 diag_shape[3], diag_shape_older[3];
    int diag_shape_count;
    RR_V3 anchors[RR_MAX_BONES + 2]; /* feet, head, then skeleton points */
    float skin[RR_CHAM_BONES][12];
} CHAM_VISUAL_POSE;
static int g_cham_diag_enabled;
static RR_CHAM_DIAG g_cham_diag;
void cham_diag_enable(void) { memset(&g_cham_diag,0,sizeof(g_cham_diag)); g_cham_diag_enabled=1; }
RR_CHAM_DIAG cham_diag_results(void) { return g_cham_diag; }

/* The two pose tables below are ~2.9 MB together. A manually mapped image pays
 * for its whole SizeOfImage in the target: the loader allocates it and the
 * kernel side writes it before one instruction runs, so big zeroed tables
 * belong on the heap, not in .bss. */
static void* draw_table(size_t bytes) {
    return VirtualAlloc(NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static const CHAM_VISUAL_POSE* cham_visual_pose(const RR_PLAYER* p) {
    static CHAM_VISUAL_POSE* poses;
    static CHAM_VISUAL_POSE empty;
    static uint32_t serial;
    if (!poses) {
        poses = (CHAM_VISUAL_POSE*)draw_table(sizeof(CHAM_VISUAL_POSE) * RR_MAX_PLAYERS);
        if (!poses) return &empty;
    }
    ++serial;
    CHAM_VISUAL_POSE* previous = &poses[0];
    for (int i = 0; i < RR_MAX_PLAYERS; ++i) {
        CHAM_VISUAL_POSE* candidate = &poses[i];
        if (candidate->object == p->addr && candidate->id == p->id && candidate->rig == p->cham_rig) {
            previous = candidate;
            break;
        }
        if (serial - candidate->last_used > serial - previous->last_used) previous = candidate;
    }
    previous->last_used = serial;
    int same = previous->object == p->addr && previous->id == p->id && previous->rig == p->cham_rig &&
               previous->crouch == p->crouch && previous->dead == p->dead && previous->knocked == p->knocked &&
               previous->inveh == p->inveh && previous->full_rig == p->full_rig;
    uint32_t elapsed = p->cham_sample_at - previous->sampled_at;
    if (same && elapsed == 0) {
        if (g_cham_diag_enabled) ++g_cham_diag.repeated;
        return previous;
    }

    const float* first_bone = p->cham_skin[0];
    /* A skin matrix includes the inverse bind transform. Its translation
       moves as the torso rotates, even when the character root is stationary. */
    RR_V3 root = p->mesh_bones ? p->pos :
        (RR_V3){first_bone[3], first_bone[7], first_bone[11]};
    float dx = root.x - previous->root.x;
    float dy = root.y - previous->root.y;
    float dz = root.z - previous->root.z;
    int reset = !same || elapsed >= 100 || dx*dx + dy*dy + dz*dz > 0.64f;
    if (g_cham_diag_enabled) {
        ++g_cham_diag.fresh;
        int identity = previous->object == p->addr && previous->id == p->id && previous->rig == p->cham_rig;
        if (!identity) ++g_cham_diag.initial;
        else {
            if (!same) ++g_cham_diag.state;
            if (elapsed >= 100) ++g_cham_diag.gap;
            if (dx*dx+dy*dy+dz*dz > 0.64f) ++g_cham_diag.jump;
            if (elapsed > g_cham_diag.max_gap_ms) g_cham_diag.max_gap_ms=elapsed;
            float jump=sqrtf(dx*dx+dy*dy+dz*dz);
            if (jump > g_cham_diag.max_jump_m) g_cham_diag.max_jump_m=jump;
            RR_V3 bone={p->cham_skin[RR_RIG_M_HEAD_1_JNT][3]-root.x,p->cham_skin[RR_RIG_M_HEAD_1_JNT][7]-root.y,p->cham_skin[RR_RIG_M_HEAD_1_JNT][11]-root.z};
            if (same && elapsed>0 && elapsed<100) {
                if (jump>.01f) {
                    ++g_cham_diag.moving_samples;
                    float prev_len=sqrtf(previous->diag_delta.x*previous->diag_delta.x + previous->diag_delta.y*previous->diag_delta.y + previous->diag_delta.z*previous->diag_delta.z);
                    float dot=dx*previous->diag_delta.x+dy*previous->diag_delta.y+dz*previous->diag_delta.z;
                    if (previous->diag_have_delta && prev_len>.01f && dot<-.5f*jump*prev_len) ++g_cham_diag.reversals;
                }
                if (previous->diag_have_bone) {
                    float bx=bone.x-previous->diag_bone.x, by=bone.y-previous->diag_bone.y, bz=bone.z-previous->diag_bone.z;
                    float delta=sqrtf(bx*bx+by*by+bz*bz);
                    if (delta>.15f) ++g_cham_diag.bone_jumps;
                    if (delta>g_cham_diag.max_bone_delta_m) g_cham_diag.max_bone_delta_m=delta;
                }
                const int indices[3]={RR_RIG_M_HEAD_1_JNT,RR_RIG_L_ARM_2_JNT,RR_RIG_R_ARM_2_JNT};
                for (int q=0;q<3;++q) {
                    const float* mat=p->cham_skin[indices[q]];
                    RR_V3 now_shape={mat[3]-root.x,mat[7]-root.y,mat[11]-root.z};
                    RR_V3 last=previous->diag_shape[q], older=previous->diag_shape_older[q];
                    float dx1=now_shape.x-last.x,dy1=now_shape.y-last.y,dz1=now_shape.z-last.z;
                    float dx2=now_shape.x-older.x,dy2=now_shape.y-older.y,dz2=now_shape.z-older.z;
                    if (previous->diag_shape_count>=2 && dx1*dx1+dy1*dy1+dz1*dz1>.0225f && dx2*dx2+dy2*dy2+dz2*dz2<.0064f) {
                        if (q==0) ++g_cham_diag.head_spikes;
                        else if (q==1) ++g_cham_diag.left_spikes;
                        else ++g_cham_diag.right_spikes;
                    }
                    previous->diag_shape_older[q]=last;
                    previous->diag_shape[q]=now_shape;
                }
                if (previous->diag_shape_count<2) ++previous->diag_shape_count;
            } else {
                previous->diag_shape_count=0;
            }
            previous->diag_delta=(RR_V3){dx,dy,dz}; previous->diag_have_delta=same && elapsed>0 && elapsed<100;
            previous->diag_bone=bone; previous->diag_have_bone=1;
        }
        if (!identity) { previous->diag_have_delta=0; previous->diag_have_bone=0; previous->diag_shape_count=0; }
    }
    /* Keep the filtered rig close to the current pose while damping small
     * animation jitter. A long filter makes moving targets visibly trail. */
    float blend = (float)elapsed / ((float)elapsed + 3.0f);
    if (reset) {
        memcpy(previous->skin, p->cham_skin, sizeof(previous->skin));
    } else {
        /* Carry the entire pose with the live root immediately. Filter only
         * the remaining bone motion so the body stays with the runner. */
        for (int bone = 0; bone < RR_CHAM_BONES; ++bone) {
            float* smoothed = previous->skin[bone];
            const float* live = p->cham_skin[bone];
            if(!isfinite(live[0]) || !isfinite(smoothed[0])) {
                memcpy(smoothed,live,sizeof(previous->skin[bone]));continue;
            }
            /* Keep the root and torso responsive; damp arm/hand jitter and
             * damp the legs separately while seated in a moving vehicle. */
            float bone_blend=blend;
            if (bone>=RR_RIG_L_ARM_0_JNT && bone<=RR_RIG_R_ARMTWIST_JNT)
                bone_blend=(float)elapsed/((float)elapsed+20.0f);
            else if (p->inveh && bone>=RR_RIG_L_LEG_1_JNT && bone<=RR_RIG_R_FOOT_2_JNT)
                bone_blend=(float)elapsed/((float)elapsed+14.0f);
            smoothed[3] += dx;
            smoothed[7] += dy;
            smoothed[11] += dz;
            for (int component = 0; component < 12; ++component)
                smoothed[component] += (live[component] - smoothed[component]) * bone_blend;
        }
    }
    /* Project markers from the same filtered world pose as the mesh. Keep
       camera motion immediate by applying this before screen projection. */
    for (int i = 0; i < RR_MAX_BONES + 2; ++i) {
        if (p->full_rig && i>=2) {
            int bone=i-2;
            if(!isfinite(p->bone[bone][0]) || !isfinite(p->bone[bone][1]) || !isfinite(p->bone[bone][2])) {
                previous->anchors[i]=(RR_V3){NAN,NAN,NAN};continue;
            }
            const float* m=previous->skin[bone];
            const float* a=rr_cham_bones[bone].anchor;
            previous->anchors[i]=(RR_V3){
                m[0]*a[0]+m[1]*a[1]+m[2]*a[2]+m[3],
                m[4]*a[0]+m[5]*a[1]+m[6]*a[2]+m[7],
                m[8]*a[0]+m[9]*a[1]+m[10]*a[2]+m[11]};
            continue;
        }
        RR_V3 live;
        if (i == 0) live = p->pos;
        else if (i == 1) live = p->head;
        else memcpy(&live, p->bone[i - 2], sizeof(live));
        RR_V3* anchor = &previous->anchors[i];
        if (reset) *anchor = live;
        else {
            anchor->x += dx + (live.x - anchor->x - dx) * blend;
            anchor->y += dy + (live.y - anchor->y - dy) * blend;
            anchor->z += dz + (live.z - anchor->z - dz) * blend;
        }
    }
    previous->object = p->addr;
    previous->id = p->id;
    previous->rig = p->cham_rig;
    previous->sampled_at = p->cham_sample_at;
    previous->crouch = p->crouch;
    previous->dead = p->dead;
    previous->knocked = p->knocked;
    previous->inveh = p->inveh;
    previous->full_rig = p->full_rig;
    previous->root = root;
    return previous;
}
void cham_diag_sample(const RR_PLAYER* player) {
    if (player && player->valid && !player->local && !player->is_vehicle && !player->is_loot &&
        player->cham_valid && player->cham_rig && player->cham_sample_at) (void)cham_visual_pose(player);
}

typedef struct {
    uint64_t object;
    int32_t id;
    uint32_t used, frame;
    int have;
    int pose_kind;
    RR_V3 point[RR_MAX_BONES + 2]; /* newest sample                      */
    RR_V3 out[RR_MAX_BONES + 2];   /* pose advanced to this present        */
} ESP_RENDER_POSE;
static ESP_RENDER_POSE* g_render_pose;
static uint32_t g_render_serial;

/* Interpolate measured world positions before projecting with the current camera. */
static const RR_V3* cham_render_anchors(const RR_PLAYER* p) {
    if (!g_render_pose) {
        g_render_pose = (ESP_RENDER_POSE*)draw_table(sizeof(ESP_RENDER_POSE) * RR_MAX_PLAYERS);
        if (!g_render_pose) return NULL;
    }
    ESP_RENDER_POSE* pick = &g_render_pose[0];
    for (int i = 0; i < RR_MAX_PLAYERS; ++i) {
        ESP_RENDER_POSE* candidate = &g_render_pose[i];
        if (candidate->have && candidate->object == p->addr && candidate->id == p->id) {
            pick = candidate;
            break;
        }
        if (g_render_serial - candidate->used > g_render_serial - pick->used) pick = candidate;
    }
    pick->used = g_render_serial;
    if (pick->have && pick->frame == g_render_serial &&
        pick->object == p->addr && pick->id == p->id) return pick->out;

    const int identical = pick->have && pick->object == p->addr && pick->id == p->id;
    (void)identical;
    RR_V3 measured[RR_MAX_BONES + 2];
    {
        measured[0] = p->pos;
        measured[1] = p->head;
        memcpy(&measured[2], p->bone, sizeof p->bone);
        if (!p->local && p->vel_ok && p->sample_at) {
            DWORD age = timeGetTime() - p->sample_at;
            if (age > 2u && age <= 45u) {
                const float max_lead_s = p->inveh ? 0.016f : 0.012f;
                const float max_lead_d = p->inveh ? 1.00f : 0.25f;
                float lead_s = fminf(max_lead_s, (float)age * 0.001f);
                if (age > 25u) lead_s *= (float)(45u - age) * (1.0f / 20.0f);
                float dx = p->vx * lead_s;
                float dy = p->vy * lead_s;
                float dz = p->vz * lead_s;
                float len2 = dx * dx + dy * dy + dz * dz;
                if (len2 > max_lead_d * max_lead_d) {
                    float inv = max_lead_d / sqrtf(len2);
                    dx *= inv; dy *= inv; dz *= inv;
                }
                if (isfinite(dx) && isfinite(dy) && isfinite(dz) && (dx != 0.0f || dy != 0.0f || dz != 0.0f)) {
                    measured[0].x += dx; measured[0].y += dy; measured[0].z += dz;
                    measured[1].x += dx; measured[1].y += dy; measured[1].z += dz;
                    int nb = (p->nbones > 0 && p->nbones <= RR_MAX_BONES) ? p->nbones : 0;
                    for (int bi = 0; bi < nb; ++bi) {
                        if (isfinite(measured[2 + bi].x)) {
                            measured[2 + bi].x += dx;
                            measured[2 + bi].y += dy;
                            measured[2 + bi].z += dz;
                        }
                    }
                }
            }
        }
    }
    const int pose_kind = (p->full_rig ? 1 : 0) | (p->inveh ? 2 : 0) | (p->hidden_in_object ? 4 : 0);
    /* Present the newest sample directly without multi-frame smoothing lag. */
    memcpy(pick->point, measured, sizeof measured);
    pick->pose_kind = pose_kind;
    pick->have = 1;
    pick->object = p->addr;
    pick->id = p->id;
    pick->frame = g_render_serial;
    memcpy(pick->out, pick->point, sizeof pick->out);
    return pick->out;
}

typedef struct { float left, top, right, bottom; int count; } SCREEN_BOUNDS;
typedef struct {
    uint64_t obj;
    int32_t  id;
    uint32_t serial;
    SCREEN_BOUNDS bounds;
} CHAM_BOUNDS_ENTRY;
static CHAM_BOUNDS_ENTRY g_cham_bounds_cache[RR_MAX_PLAYERS];
static int g_cham_bounds_cursor;

static void cache_cham_bounds(uint64_t obj, int32_t id, uint32_t serial,
                              float min_x, float min_y, float max_x, float max_y) {
    if (!obj) return;
    CHAM_BOUNDS_ENTRY* slot = &g_cham_bounds_cache[g_cham_bounds_cursor++ % RR_MAX_PLAYERS];
    slot->obj = obj;
    slot->id = id;
    slot->serial = serial;
    slot->bounds.left = min_x;
    slot->bounds.top = min_y;
    slot->bounds.right = max_x;
    slot->bounds.bottom = max_y;
    slot->bounds.count = 4;
}

static int lookup_cham_bounds(uint64_t obj, int32_t id, uint32_t serial, SCREEN_BOUNDS* out) {
    if (!obj || !out) return 0;
    for (int i = 0; i < RR_MAX_PLAYERS; ++i) {
        const CHAM_BOUNDS_ENTRY* e = &g_cham_bounds_cache[i];
        if (e->serial == serial && e->obj == obj && e->id == id && e->bounds.count >= 3) {
            *out = e->bounds;
            return 1;
        }
    }
    return 0;
}

static void include_point(SCREEN_BOUNDS* bounds, float x, float y, float pad) {
    if (!isfinite(x) || !isfinite(y)) return;
    if (!bounds->count) {
        *bounds = (SCREEN_BOUNDS){x-pad, y-pad, x+pad, y+pad, 1};
    } else {
        bounds->left = fminf(bounds->left, x-pad);
        bounds->top = fminf(bounds->top, y-pad);
        bounds->right = fmaxf(bounds->right, x+pad);
        bounds->bottom = fmaxf(bounds->bottom, y+pad);
        ++bounds->count;
    }
}

/* Skinned palette for the exported body mesh: the live pose palette with each
 * bone's translation moved to the joint position this frame actually draws at,
 * so the mesh stays welded to the interpolated skeleton instead of lagging a
 * frame behind it. Bones without a finite palette or anchor are dropped, and
 * every vertex weighted to them drops with them. */
static void cham_prepare_skin(const RR_PLAYER* sampled, const RR_PLAYER* displayed,
                              float skin[RR_CHAM_BONES][12], unsigned char usable[RR_CHAM_BONES]) {
    memcpy(skin, sampled->cham_skin, sizeof(float) * 12 * RR_CHAM_BONES);
    for (int bone = 0; bone < RR_CHAM_BONES; ++bone) {
        const float* anchor = rr_cham_bones[bone].anchor;
        for (int axis = 0; axis < 3; ++axis) {
            float* row = &skin[bone][axis * 4];
            row[3] = displayed->bone[bone][axis] -
                     (row[0]*anchor[0] + row[1]*anchor[1] + row[2]*anchor[2]);
        }
        usable[bone] = rr_rig_is_body_joint(bone) &&
                       isfinite(skin[bone][3]) && isfinite(skin[bone][7]) && isfinite(skin[bone][11]);
    }
}

static SCREEN_BOUNDS body_mesh_bounds(const RR_PLAYER* sampled, const RR_PLAYER* displayed,
                                      const RR_CAMERA* cam, int vw, int vh) {
    SCREEN_BOUNDS bounds = {0};
    if (!sampled->full_rig || !sampled->cham_valid || sampled->nbones != RR_CHAM_BONES)
        return bounds;

    float skin[RR_CHAM_BONES][12];
    unsigned char usable[RR_CHAM_BONES];
    cham_prepare_skin(sampled, displayed, skin, usable);

    static RR_V3 vertices[RR_CHAM_VERTICES];
    static float projected[RR_CHAM_VERTICES * 2];
    int count = 0;
    for (int i = 0; i < RR_CHAM_VERTICES; ++i) {
        const RR_CHAM_VERTEX* vertex = &rr_cham_vertices[i];
        RR_V3 world = {0};
        float total = 0;
        for (int j = 0; j < 4; ++j) {
            const int bone = vertex->bone[j];
            const float weight = vertex->weight[j];
            if (weight <= 0.0001f || bone >= RR_CHAM_BONES || !usable[bone]) continue;
            const float* m = skin[bone];
            world.x += weight * (m[0]*vertex->p[0] + m[1]*vertex->p[1] + m[2]*vertex->p[2] + m[3]);
            world.y += weight * (m[4]*vertex->p[0] + m[5]*vertex->p[1] + m[6]*vertex->p[2] + m[7]);
            world.z += weight * (m[8]*vertex->p[0] + m[9]*vertex->p[1] + m[10]*vertex->p[2] + m[11]);
            total += weight;
        }
        if (total < 0.99f || total > 1.01f) continue;
        const float dx = world.x - displayed->pos.x, dy = world.y - displayed->pos.y;
        const float dz = world.z - displayed->pos.z;
        if (dx*dx + dy*dy + dz*dz <= 36.0f) vertices[count++] = world;
    }
    /* A partial palette should use the joint estimate, not a cropped mesh. */
    if (count < RR_CHAM_VERTICES * 9 / 10) return bounds;
    game_w2s_many(cam, vertices, count, vw, vh, projected);
    for (int i = 0; i < count; ++i)
        include_point(&bounds, projected[i*2], projected[i*2+1], 0);
    return bounds;
}

/* Chams: the decimated body mesh (game/rig/rr_cham_hull.h), skinned by the
 * same palette the box uses and filled with one flat tint. The triangles go
 * into the shared ESP draw list, which is 16-bit indexed, so the pass draws
 * nearest-first within a vertex budget instead of letting a full lobby wrap
 * the index buffer. Farther bodies keep their box and labels. */
/* Chams materials (BR_CHAM_* in menu_bridge.h). The hull carries no texture, so
 * each look is a function of the projected stroke, its offset from the body
 * centre and the clock. The menu colour stays the base tint; the material only
 * pushes it around, which keeps the swatch meaningful. */
typedef struct { float cx, cy, half_w, half_h, seconds; } CHAM_SHADE;

static RGBA cham_mix(RGBA a, RGBA b, float weight) {
    if (!(weight > 0.0f)) return a;
    if (weight > 1.0f) weight = 1.0f;
    const float keep = 1.0f - weight;
    const unsigned ar = (a >> 16) & 0xFFu, ag = (a >> 8) & 0xFFu, ab = a & 0xFFu, aa = a >> 24;
    const unsigned br = (b >> 16) & 0xFFu, bg = (b >> 8) & 0xFFu, bb = b & 0xFFu, ba = b >> 24;
    const unsigned r = (unsigned)((float)ar * keep + (float)br * weight + 0.5f);
    const unsigned g = (unsigned)((float)ag * keep + (float)bg * weight + 0.5f);
    const unsigned bl = (unsigned)((float)ab * keep + (float)bb * weight + 0.5f);
    const unsigned al = (unsigned)((float)aa * keep + (float)ba * weight + 0.5f);
    return (r << 16) | (g << 8) | bl | (al << 24);
}

static RGBA cham_alpha(RGBA c, float factor) {
    int alpha = (int)((float)(c >> 24) * factor + 0.5f);
    if (alpha < 0) alpha = 0;
    if (alpha > 255) alpha = 255;
    return (c & 0x00FFFFFFu) | ((uint32_t)alpha << 24);
}

static RGBA cham_shade(int style, RGBA base, float x, float y, const CHAM_SHADE* s) {
    /* u: 0 at the top of the silhouette, 1 at the feet. radial: 0 at the body
     * centre line, 1 at the silhouette. */
    const float u = (y - (s->cy - s->half_h)) / (2.0f * s->half_h);
    const float dx = (x - s->cx) / s->half_w;
    const float dy = (y - s->cy) / s->half_h;
    const float radial = fminf(1.0f, sqrtf(dx*dx + dy*dy));
    const float t = s->seconds;
    switch (style) {
        case BR_CHAM_ICE: {
            /* Frost collects at the head and thins toward the feet. */
            const RGBA frost = RRGB(205, 246, 255);
            RGBA c = cham_mix(base, frost, 0.30f + 0.45f * (1.0f - u));
            return cham_alpha(c, 0.85f + 0.15f * (1.0f - u));
        }
        case BR_CHAM_PLASMA: {
            const float wave = 0.5f + 0.5f * sinf(t * 2.6f + x * 0.02f + y * 0.015f);
            return cham_mix(base, cham_mix(base, RRGB(255, 255, 255), 0.65f), wave);
        }
        case BR_CHAM_EMBER: {
            /* Heat at the chest, charcoal at the feet, breathing. */
            const RGBA flame = cham_mix(RRGB(90, 18, 8), RRGB(255, 150, 40), 1.0f - u);
            RGBA c = cham_mix(flame, base, 0.30f);
            return cham_alpha(c, 0.80f + 0.20f * (0.5f + 0.5f * sinf(t * 3.1f + u * 3.0f)));
        }
        case BR_CHAM_OBSIDIAN:
            /* Near-black glass with a glossy rim. */
            return cham_alpha(cham_mix(RRGB(10, 10, 14), base, 0.30f), 0.40f + 0.60f * radial);
        case BR_CHAM_ABYSS:
            /* Deep water: the body sinks into the dark toward the feet. */
            return cham_alpha(cham_mix(RRGB(6, 12, 30), base, 0.35f), 0.40f + 0.60f * (1.0f - u));
        case BR_CHAM_PULSE:
            return cham_alpha(base, 0.40f + 0.60f * (0.5f + 0.5f * sinf(t * 5.0f)));
        case BR_CHAM_INVISIBLE:
            /* Only the silhouette holds colour; the interior reads through. */
            return cham_alpha(cham_mix(base, RRGB(235, 250, 255), 0.35f),
                              0.08f + 0.62f * radial * radial);
        case BR_CHAM_MARBLE: {
            const float vein = 0.5f + 0.5f * sinf(dx * 3.0f + dy * 6.0f +
                                                  2.2f * sinf(dy * 1.8f + t * 0.4f));
            const float smooth = vein * vein * (3.0f - 2.0f * vein);
            return cham_mix(cham_mix(base, RRGB(8, 8, 10), 0.65f),
                            cham_mix(base, RRGB(255, 255, 255), 0.55f), smooth);
        }
        case BR_CHAM_WIREFRAME:
            return cham_mix(base, RRGB(255, 255, 255), 0.25f);
        default:
            return base;
    }
}

#ifdef RR_INTERNAL
void rr_cham_texture(unsigned char* pixels, int style, uint32_t color, float seconds) {
    const CHAM_SHADE shade = {0, 0, 20, 40, seconds};
    for (int y=0; y<RR_CHAM_TEXTURE_SIZE; ++y) {
        for (int x=0; x<RR_CHAM_TEXTURE_SIZE; ++x) {
            const float px = 40.0f * x / (RR_CHAM_TEXTURE_SIZE-1) - 20.0f;
            const float py = 40.0f - 80.0f * y / (RR_CHAM_TEXTURE_SIZE-1);
            const uint32_t c = cham_shade(style, color | 0xFF000000u, px, py, &shade);
            const int i = (y*RR_CHAM_TEXTURE_SIZE+x)*4;
            pixels[i] = (unsigned char)(c >> 16);
            pixels[i+1] = (unsigned char)(c >> 8);
            pixels[i+2] = (unsigned char)c;
            pixels[i+3] = (unsigned char)((c >> 24) * (color >> 24) / 255u);
        }
    }
}
#endif

#define CHAM_VERTEX_BUDGET 40000
static int draw_cham_body(const RR_PLAYER* sampled, const RR_PLAYER* displayed,
                          const RR_CAMERA* cam, int vw, int vh, RGBA colour, int style) {
    if (!sampled->full_rig || !sampled->cham_valid || sampled->nbones != RR_CHAM_BONES)
        return 0;
    float skin[RR_CHAM_BONES][12];
    unsigned char usable[RR_CHAM_BONES];
    cham_prepare_skin(sampled, displayed, skin, usable);

    static RR_V3 world[RR_CHAM_HULL_VERTICES];
    static unsigned char mapped[RR_CHAM_HULL_VERTICES];
    static float xy[RR_CHAM_HULL_VERTICES * 2];
    int any = 0;
    for (int i = 0; i < RR_CHAM_HULL_VERTICES; ++i) {
        const RR_CHAM_VERTEX* vertex = &rr_cham_hull_vertices[i];
        RR_V3 point = {0};
        float total = 0;
        for (int j = 0; j < 4; ++j) {
            const int bone = vertex->bone[j];
            const float weight = vertex->weight[j];
            if (weight <= 0.0001f || bone >= RR_CHAM_BONES || !usable[bone]) continue;
            const float* m = skin[bone];
            point.x += weight * (m[0]*vertex->p[0] + m[1]*vertex->p[1] + m[2]*vertex->p[2] + m[3]);
            point.y += weight * (m[4]*vertex->p[0] + m[5]*vertex->p[1] + m[6]*vertex->p[2] + m[7]);
            point.z += weight * (m[8]*vertex->p[0] + m[9]*vertex->p[1] + m[10]*vertex->p[2] + m[11]);
            total += weight;
        }
        /* A vertex that lost a bone keeps its slot but is masked below; the
         * index table stays untouched. A corrupt palette is bounded by the
         * same 6 m radius the box uses. */
        int ok = total > 0.99f && total < 1.01f;
        if (ok) {
            const float dx = point.x - displayed->pos.x, dy = point.y - displayed->pos.y;
            const float dz = point.z - displayed->pos.z;
            ok = dx*dx + dy*dy + dz*dz <= 36.0f;
        }
        mapped[i] = (unsigned char)ok;
        if (ok) any = 1;
        world[i] = ok ? point : displayed->pos;
    }
    if (!any) return 0;
    game_w2s_many(cam, world, RR_CHAM_HULL_VERTICES, vw, vh, xy);
    float min_x = 1e30f, max_x = -1e30f, min_y = 1e30f, max_y = -1e30f;
    for (int i = 0; i < RR_CHAM_HULL_VERTICES; ++i) {
        if (!mapped[i]) { xy[i*2] = NAN; xy[i*2+1] = NAN; continue; }
        if (!isfinite(xy[i*2]) || !isfinite(xy[i*2+1])) { mapped[i] = 0; xy[i*2] = NAN; xy[i*2+1] = NAN; continue; }
        min_x = fminf(min_x, xy[i*2]); max_x = fmaxf(max_x, xy[i*2]);
        min_y = fminf(min_y, xy[i*2+1]); max_y = fmaxf(max_y, xy[i*2+1]);
    }
    if (!(max_x > min_x) || !(max_y > min_y)) return 0;
    cache_cham_bounds(sampled->addr, sampled->id, g_render_serial, min_x, min_y, max_x, max_y);
    CHAM_SHADE shade;
    shade.cx = (min_x + max_x) * 0.5f;
    shade.cy = (min_y + max_y) * 0.5f;
    shade.half_w = fmaxf(1.0f, (max_x - min_x) * 0.5f);
    shade.half_h = fmaxf(1.0f, (max_y - min_y) * 0.5f);
    shade.seconds = (float)(GetTickCount64() % 600000u) * 0.001f;
    static RGBA shaded[RR_CHAM_HULL_VERTICES];
    for (int i = 0; i < RR_CHAM_HULL_VERTICES; ++i)
        shaded[i] = mapped[i] ? cham_shade(style, colour, xy[i*2], xy[i*2+1], &shade) : colour;
    static unsigned short front[RR_CHAM_HULL_TRIANGLES * 3];
    int front_count = 0;
    for (int i = 0; i < RR_CHAM_HULL_TRIANGLES * 3; i += 3) {
        const unsigned short a = rr_cham_hull_triangles[i];
        const unsigned short b = rr_cham_hull_triangles[i + 1];
        const unsigned short c = rr_cham_hull_triangles[i + 2];
        if (!mapped[a] || !mapped[b] || !mapped[c]) continue;
        const float cross = (xy[b * 2] - xy[a * 2]) * (xy[c * 2 + 1] - xy[a * 2 + 1]) -
                            (xy[b * 2 + 1] - xy[a * 2 + 1]) * (xy[c * 2] - xy[a * 2]);
        if (!(cross > 0.0f)) continue;
        front[front_count * 3 + 0] = a;
        front[front_count * 3 + 1] = b;
        front[front_count * 3 + 2] = c;
        ++front_count;
    }
    if (!front_count) return 0;
    if (style == BR_CHAM_WIREFRAME) {
        const RGBA wcol = cham_mix(colour, RRGB(255, 255, 255), 0.20f);
        const int step = front_count > 180 ? ((front_count + 179) / 180) : 1;
        for (int t = 0; t < front_count; t += step) {
            const unsigned short a = front[t * 3 + 0];
            const unsigned short b = front[t * 3 + 1];
            const unsigned short c = front[t * 3 + 2];
            const float ax = xy[a * 2], ay = xy[a * 2 + 1];
            const float bx = xy[b * 2], by = xy[b * 2 + 1];
            const float cx = xy[c * 2], cy = xy[c * 2 + 1];
            if (!isfinite(ax) || !isfinite(ay) || !isfinite(bx) || !isfinite(by) || !isfinite(cx) || !isfinite(cy)) continue;
            if (fabsf(ax) > 8192.0f || fabsf(ay) > 8192.0f || fabsf(bx) > 8192.0f || fabsf(by) > 8192.0f ||
                fabsf(cx) > 8192.0f || fabsf(cy) > 8192.0f) continue;
            if (fabsf((bx - ax) * (cy - ay) - (cx - ax) * (by - ay)) < 6.0f) continue;
            r_line_c(ax, ay, bx, by, wcol, 1.0f);
            r_line_c(bx, by, cx, cy, wcol, 1.0f);
            r_line_c(cx, cy, ax, ay, wcol, 1.0f);
        }
        return 1;
    }
    return r_fill_triangles_shaded(xy, shaded, RR_CHAM_HULL_VERTICES, front,
                                   front_count, colour);
}

/* Nearest-first cham quota: the per-frame vertex budget divided by one body. */
typedef struct { float dist; int index; } CHAM_ORDER;
static int cham_order_cmp(const void* a, const void* b) {
    const float da = ((const CHAM_ORDER*)a)->dist, db = ((const CHAM_ORDER*)b)->dist;
    return (da > db) - (da < db);
}

static float joint_radius(int bone) {
    if (bone <= RR_RIG_M_SPINE_3_JNT) return 0.135f;
    if (bone <= RR_RIG_M_HEAD_2_JNT) return 0.105f;
    if (bone < RR_RIG_L_ARM_0_JNT) return 0.020f;
    if (bone >= RR_RIG_L_LEG_1_JNT) return 0.085f;
    if ((bone >= RR_RIG_L_INDEX_1_JNT && bone <= RR_RIG_L_THUMB_3_JNT) ||
        (bone >= RR_RIG_R_INDEX_1_JNT && bone <= RR_RIG_R_THUMB_3_JNT)) return 0.030f;
    return 0.070f;
}

static SCREEN_BOUNDS rig_bounds(const RR_PLAYER* p, const RR_CAMERA* cam, int vw, int vh, float* out_xy) {
    SCREEN_BOUNDS bounds = {0};
    if (p->nbones < 3 || p->nbones > RR_CHAM_BONES || p->hidden_in_object) return bounds;
    const float forward_length = sqrtf(cam->fwd.x*cam->fwd.x + cam->fwd.y*cam->fwd.y + cam->fwd.z*cam->fwd.z);
    const float lens = tanf(cam->fov * 3.14159265f / 360.0f);
    if (!(forward_length > 1e-6f) || !(lens > 1e-6f) || !isfinite(forward_length) || !isfinite(lens))
        return bounds;
    const float pixels_per_depth = 0.5f * vh * forward_length / lens;
    RR_V3 joints[RR_CHAM_BONES];
    float points[RR_CHAM_BONES*2];
    memcpy(joints, p->bone, sizeof(joints[0]) * p->nbones);
    game_w2s_many(cam, joints, p->nbones, vw, vh, points);
    if (out_xy) memcpy(out_xy, points, sizeof(float) * 2 * (size_t)p->nbones);
    if (!p->full_rig) {
        float x, y;
        if (game_w2s(cam, &p->pos, vw, vh, &x, &y)) include_point(&bounds, x, y, 0.0f);
        if (game_w2s(cam, &p->head, vw, vh, &x, &y)) include_point(&bounds, x, y, 0.0f);
    }
    for (int bone = 0; bone < p->nbones; ++bone) {
        if (p->full_rig && !rr_rig_is_body_joint(bone)) continue;
        const RR_V3* joint = &joints[bone];
        const float depth = (joint->x-cam->pos.x)*cam->fwd.x +
                            (joint->y-cam->pos.y)*cam->fwd.y +
                            (joint->z-cam->pos.z)*cam->fwd.z;
        if (!(depth > 0.05f * forward_length)) continue;
        /* A bone lies inside the body. Expand it by its part's radius in world units. */
        const float radius = p->full_rig ? joint_radius(bone) : 0.22f;
        const float pad = fminf(0.2f * vh, radius * pixels_per_depth / depth);
        include_point(&bounds, points[2*bone], points[2*bone+1], pad);
    }
    return bounds;
}

/* Render a bone chain as one continuous polyline strip, breaking only on non-finite projections. */
static void draw_skeleton_chain(const float* xy, int max_bones, const int* bones, int n, RGBA col, float w) {
    float pts[16];
    int run = 0;
    for (int i = 0; i < n; ++i) {
        const int b = bones[i];
        if (b < 0 || b >= max_bones) {
            if (run >= 2) r_polyline(pts, run, col, w);
            run = 0;
            continue;
        }
        const float x = xy[b * 2], y = xy[b * 2 + 1];
        if (isfinite(x) && isfinite(y) && fabsf(x) < 16384.0f && fabsf(y) < 16384.0f) {
            if (run < 8) {
                pts[run * 2] = x;
                pts[run * 2 + 1] = y;
                ++run;
            }
        } else {
            if (run >= 2) r_polyline(pts, run, col, w);
            run = 0;
        }
    }
    if (run >= 2) r_polyline(pts, run, col, w);
}

static RGBA sk_hsv_argb(float h, float s, float v, unsigned alpha) {
    h = h - floorf(h);
    const float h6 = h * 6.0f;
    const int sector = (int)h6;
    const float f = h6 - (float)sector;
    const float p = v * (1.0f - s), q = v * (1.0f - s * f), t = v * (1.0f - s * (1.0f - f));
    float r = v, g = t, b = p;
    switch (sector % 6) {
        case 0: r = v; g = t; b = p; break;
        case 1: r = q; g = v; b = p; break;
        case 2: r = p; g = v; b = t; break;
        case 3: r = p; g = q; b = v; break;
        case 4: r = t; g = p; b = v; break;
        default: r = v; g = p; b = q; break;
    }
    return ((alpha & 0xFFu) << 24) |
           ((unsigned)(r * 255.0f + 0.5f) << 16) |
           ((unsigned)(g * 255.0f + 0.5f) << 8) |
           (unsigned)(b * 255.0f + 0.5f);
}

static void sk_rgb_to_hsv(RGBA col, float* h, float* s, float* v) {
    const float r = ((col >> 16) & 0xFFu) / 255.0f;
    const float g = ((col >> 8) & 0xFFu) / 255.0f;
    const float b = (col & 0xFFu) / 255.0f;
    const float mx = r > g ? (r > b ? r : b) : (g > b ? g : b);
    const float mn = r < g ? (r < b ? r : b) : (g < b ? g : b);
    const float d = mx - mn;
    *v = mx;
    *s = (mx > 1e-4f) ? (d / mx) : 0.0f;
    if (d < 1e-4f) { *h = 0.0f; return; }
    if (mx == r) *h = (g - b) / d + (g < b ? 6.0f : 0.0f);
    else if (mx == g) *h = (b - r) / d + 2.0f;
    else *h = (r - g) / d + 4.0f;
    *h /= 6.0f;
}

static void skeleton_eval_style(int style, RGBA base, int speed_pct, float seconds,
                                RGBA* out_col, RGBA* out_halo, float* out_glow) {
    const float spd = (float)(speed_pct < 25 ? 25 : (speed_pct > 300 ? 300 : speed_pct)) * 0.01f;
    const float t = seconds * spd;
    RGBA col = base;
    RGBA halo = base;
    float glow = 0.0f;
    switch (style) {
        case BR_CHAM_ICE:
            col = cham_mix(base, RRGB(205, 246, 255), 0.52f);
            halo = col;
            glow = 0.30f;
            break;
        case BR_CHAM_PLASMA: {
            const float w = 0.5f + 0.5f * sinf(t * 2.8f);
            const float s = w * w * (3.0f - 2.0f * w);
            col = cham_mix(cham_mix(base, RRGB(48, 22, 92), 0.45f), cham_mix(base, RRGB(184, 242, 255), 0.55f), s);
            halo = cham_mix(base, RRGB(130, 220, 255), 0.50f);
            glow = 0.12f + 0.85f * s;
            break;
        }
        case BR_CHAM_EMBER: {
            const float w = 0.5f + 0.5f * sinf(t * 3.1f);
            const float s = w * w * (3.0f - 2.0f * w);
            col = cham_mix(cham_mix(base, RRGB(70, 14, 8), 0.55f), RRGB(255, 165, 65), 0.72f * s);
            halo = RRGB(255, 110, 30);
            glow = s * 0.95f;
            break;
        }
        case BR_CHAM_OBSIDIAN:
            col = cham_mix(RRGB(10, 10, 14), base, 0.40f);
            break;
        case BR_CHAM_ABYSS:
            col = cham_mix(RRGB(36, 14, 74), base, 0.45f);
            break;
        case BR_CHAM_PULSE: {
            const float w = 0.5f + 0.5f * sinf(t * 3.6f);
            const float s = w * w * (3.0f - 2.0f * w);
            col = cham_alpha(cham_mix(base, RRGB(255, 255, 255), 0.28f * s), 0.45f + 0.55f * s);
            glow = 0.08f + 0.78f * s;
            break;
        }
        case BR_CHAM_INVISIBLE:
            col = cham_alpha(cham_mix(base, RRGB(235, 250, 255), 0.35f), 0.32f);
            halo = col;
            glow = 0.45f;
            break;
        case BR_CHAM_MARBLE:
            col = cham_mix(base, RRGB(246, 248, 255), 0.55f);
            break;
        case BR_CHAM_WIREFRAME:
            col = cham_mix(base, RRGB(255, 255, 255), 0.30f);
            glow = 0.22f;
            break;
        case BR_CHAM_GLOW:
            col = cham_mix(base, RRGB(255, 255, 255), 0.38f);
            halo = base;
            glow = 0.95f;
            break;
        case BR_CHAM_GLOW_MORPH: {
            const float u = 0.5f - 0.5f * cosf(t * 2.4f);
            const float g = u * u * (3.0f - 2.0f * u);
            const RGBA matte = cham_mix(RRGB(18, 20, 26), base, 0.58f);
            const RGBA bright = cham_mix(base, RRGB(255, 255, 255), 0.42f);
            col = cham_mix(matte, bright, g);
            halo = base;
            glow = g;
            break;
        }
        case BR_CHAM_NEON_PULSE: {
            const float u = 0.5f - 0.5f * cosf(t * 3.2f);
            const float g = u * u * (3.0f - 2.0f * u);
            col = cham_alpha(cham_mix(base, RRGB(255, 255, 255), 0.40f * g), 0.42f + 0.58f * g);
            halo = base;
            glow = 0.18f + 0.82f * g;
            break;
        }
        case BR_CHAM_RAINBOW: {
            const float wave = 0.5f + 0.5f * sinf(t * 2.8f);
            const RGBA rb = sk_hsv_argb(t * 0.32f, 0.86f, 1.0f, base >> 24);
            col = cham_mix(rb, RRGB(255, 255, 255), 0.22f * wave);
            halo = rb;
            glow = 0.55f + 0.40f * wave;
            break;
        }
        case BR_CHAM_CHROMATIC: {
            float bh = 0.0f, bs = 0.0f, bv = 0.0f;
            sk_rgb_to_hsv(base, &bh, &bs, &bv);
            if (bs < 0.35f) bs = 0.85f;
            const float u = 0.5f - 0.5f * cosf(t * 2.1f);
            const float g = u * u * (3.0f - 2.0f * u);
            const RGBA comp = sk_hsv_argb(bh + 0.48f, bs, 0.52f, base >> 24);
            const RGBA neon = cham_mix(base, RRGB(255, 255, 255), 0.30f);
            col = cham_mix(comp, neon, g);
            halo = base;
            glow = g;
            break;
        }
        case BR_CHAM_METALLIC:
            col = cham_mix(base, RRGB(215, 224, 238), 0.46f);
            halo = RRGB(220, 230, 245);
            glow = 0.14f;
            break;
        default:
            break;
    }
    *out_col = col;
    *out_halo = halo;
    *out_glow = glow;
}

/* Draw unified anatomical skeleton chains with no joint points or head circle. */
static void draw_full_skeleton(const RR_PLAYER* p, const RR_CAMERA* cam, int vw, int vh,
                               RGBA col, RGBA halo_col, float glow,
                               float width, int outline, float scale,
                               const float* pre_xy) {
    if (!p || !cam || p->nbones < RR_CHAM_BONES) return;
    float xy[RR_CHAM_BONES*2];
    if (pre_xy) {
        RR_V3 head_c = p->head;
        memcpy(xy, pre_xy, sizeof(xy));
        rr_aim_head_center(p, &head_c);
        game_w2s_many(cam, &head_c, 1, vw, vh, &xy[RR_RIG_M_HEAD_1_JNT * 2]);
    } else {
        RR_V3 world[RR_CHAM_BONES];
        memcpy(world, p->bone, sizeof(world));
        rr_aim_head_center(p, &world[RR_RIG_M_HEAD_1_JNT]);
        game_w2s_many(cam, world, RR_CHAM_BONES, vw, vh, xy);
    }
    static const int spine[] = {
        RR_RIG_M_SPINE_1_JNT, RR_RIG_M_SPINE_2_JNT, RR_RIG_M_SPINE_3_JNT,
        RR_RIG_M_NECK_JNT, RR_RIG_M_HEAD_1_JNT
    };
    static const int arm_l[] = {
        RR_RIG_M_NECK_JNT, RR_RIG_L_ARM_0_JNT, RR_RIG_L_ARM_1_JNT,
        RR_RIG_L_ARM_2_JNT, RR_RIG_L_ARM_3_JNT
    };
    static const int arm_r[] = {
        RR_RIG_M_NECK_JNT, RR_RIG_R_ARM_0_JNT, RR_RIG_R_ARM_1_JNT,
        RR_RIG_R_ARM_2_JNT, RR_RIG_R_ARM_3_JNT
    };
    static const int leg_l[] = {
        RR_RIG_M_SPINE_1_JNT, RR_RIG_L_LEG_1_JNT, RR_RIG_L_LEG_2_JNT,
        RR_RIG_L_LEG_3_JNT, RR_RIG_L_FOOT_1_JNT
    };
    static const int leg_r[] = {
        RR_RIG_M_SPINE_1_JNT, RR_RIG_R_LEG_1_JNT, RR_RIG_R_LEG_2_JNT,
        RR_RIG_R_LEG_3_JNT, RR_RIG_R_FOOT_1_JNT
    };
    const float eff_w = fmaxf(1.0f, width * (0.65f + 0.35f * scale));
    if (glow > 0.04f && scale >= 0.45f) {
        const RGBA gcol = fade_color(halo_col, 0.30f * glow);
        const float gw = eff_w + 2.6f + 4.0f * glow;
        draw_skeleton_chain(xy, RR_CHAM_BONES, spine, (int)_countof(spine), gcol, gw);
        draw_skeleton_chain(xy, RR_CHAM_BONES, arm_l, (int)_countof(arm_l), gcol, gw);
        draw_skeleton_chain(xy, RR_CHAM_BONES, arm_r, (int)_countof(arm_r), gcol, gw);
        draw_skeleton_chain(xy, RR_CHAM_BONES, leg_l, (int)_countof(leg_l), gcol, gw);
        draw_skeleton_chain(xy, RR_CHAM_BONES, leg_r, (int)_countof(leg_r), gcol, gw);
    }
    if (outline && scale >= 0.60f) {
        const RGBA ocol = RARGB(205, 0, 0, 0);
        const float ow = eff_w + 1.8f;
        draw_skeleton_chain(xy, RR_CHAM_BONES, spine, (int)_countof(spine), ocol, ow);
        draw_skeleton_chain(xy, RR_CHAM_BONES, arm_l, (int)_countof(arm_l), ocol, ow);
        draw_skeleton_chain(xy, RR_CHAM_BONES, arm_r, (int)_countof(arm_r), ocol, ow);
        draw_skeleton_chain(xy, RR_CHAM_BONES, leg_l, (int)_countof(leg_l), ocol, ow);
        draw_skeleton_chain(xy, RR_CHAM_BONES, leg_r, (int)_countof(leg_r), ocol, ow);
    }
    draw_skeleton_chain(xy, RR_CHAM_BONES, spine, (int)_countof(spine), col, eff_w);
    draw_skeleton_chain(xy, RR_CHAM_BONES, arm_l, (int)_countof(arm_l), col, eff_w);
    draw_skeleton_chain(xy, RR_CHAM_BONES, arm_r, (int)_countof(arm_r), col, eff_w);
    draw_skeleton_chain(xy, RR_CHAM_BONES, leg_l, (int)_countof(leg_l), col, eff_w);
    draw_skeleton_chain(xy, RR_CHAM_BONES, leg_r, (int)_countof(leg_r), col, eff_w);
}

static void draw_fallback_skeleton(const RR_PLAYER* p, const RR_CAMERA* cam, int vw, int vh,
                                   RGBA col, RGBA halo_col, float glow,
                                   float width, int outline, float scale) {
    if (!p || !cam || p->nbones < 7) return;
    RR_V3 pts[7];
    float xy[14];
    for (int i = 0; i < 7; ++i)
        pts[i] = (RR_V3){p->bone[i][0], p->bone[i][1], p->bone[i][2]};
    game_w2s_many(cam, pts, 7, vw, vh, xy);
    const float eff_w = fmaxf(1.0f, width * (0.65f + 0.35f * scale));
    static const int chain_idx[] = { 0, 1, 2, 3, 4, 5 };
    if (glow > 0.04f && scale >= 0.45f)
        draw_skeleton_chain(xy, 7, chain_idx, (int)_countof(chain_idx), fade_color(halo_col, 0.30f * glow), eff_w + 2.6f + 4.0f * glow);
    if (outline)
        draw_skeleton_chain(xy, 7, chain_idx, (int)_countof(chain_idx), RARGB(205, 0, 0, 0), eff_w + 1.8f);
    draw_skeleton_chain(xy, 7, chain_idx, (int)_countof(chain_idx), col, eff_w);
}

/* Build short labels without variadic formatting in the draw loop. */
static void fmt_num(char* out, size_t n, unsigned v, const char* suffix) {
    char tmp[16];
    int k = 0;
    size_t o = 0;
    if (!n) return;
    do { tmp[k++] = (char)('0' + (v % 10u)); v /= 10u; } while (v && k < 15);
    while (k > 0 && o + 1 < n) out[o++] = tmp[--k];
    while (suffix && *suffix && o + 1 < n) out[o++] = *suffix++;
    out[o] = 0;
}
static void fmt_copy(char* out, size_t n, const char* a, const char* b) {
    size_t o = 0;
    if (!n) return;
    if (a) while (*a && o + 1 < n) out[o++] = *a++;
    if (b) while (*b && o + 1 < n) out[o++] = *b++;
    /* A byte limit must not leave half of a UTF-8 character in a label. */
    size_t lead = o;
    while (lead > 0 && ((unsigned char)out[lead - 1] & 0xC0u) == 0x80u) --lead;
    if (lead > 0) {
        --lead;
        const unsigned char c = (unsigned char)out[lead];
        const size_t bytes = c >= 0xF0u && c <= 0xF4u ? 4u
                           : c >= 0xE0u && c <= 0xEFu ? 3u
                           : c >= 0xC2u && c <= 0xDFu ? 2u : 1u;
        if (o - lead < bytes) o = lead;
    }
    out[o] = 0;
}

static void draw_radar(const RR_PLAYER* arr, int n, const RR_CAMERA* cam,
                       int vw, int vh, const BR_Config* b) {
    const RR_PLAYER* local = NULL;
    for (int i = 0; i < n; ++i) {
        if (arr[i].valid && arr[i].local == RR_LOCAL_CONFIRMED) {
            local = &arr[i];
            break;
        }
    }
    /* Match the centre of ROB RUN's top-left minimap at 1920x1080; scale the
     * HUD coordinates with height so the overlay follows the game client. */
    float width = fminf((float)b->radar_size * ((float)vh / 1080.0f), (float)vw * .28f);
    float height = fminf(((float)b->radar_size * (180.0f / 210.0f)) * ((float)vh / 1080.0f), (float)vw * .25f);
    if (!local || width < 70.0f || height < 70.0f || b->radar_range <= 0) return;
    float fx = cam->fwd.x, fz = cam->fwd.z;
    float length = hypotf(fx, fz);
    if (!(length > 0.01f) || !isfinite(length)) {
        fx = sinf(local->rot_yaw);
        fz = cosf(local->rot_yaw);
    } else {
        fx /= length;
        fz /= length;
    }
    float cx = (float)vh * (148.0f / 1080.0f);
    float cy = (float)vh * (130.0f / 1080.0f);
    float left = cx - width * .5f, top = cy - height * .5f;
    float plot_x = width * .5f - 6.0f, plot_y = height * .5f - 6.0f;
    float range = (float)b->radar_range;
    /* The transparent centre leaves the game's map and icons visible. */
    r_rect(left, top, width, height, RARGB(180, 230, 224, 245), 1.0f);
    if (b->radar_fov_cone) {
        const float half_fov = (cam->fov > 10.0f && cam->fov < 170.0f ? cam->fov : 90.0f) * 0.5f * 0.0174532925f;
        const float cone_len_y = plot_y * 0.65f;
        const float cone_dx = tanf(half_fov) * cone_len_y;
        const float clamped_dx = cone_dx > plot_x * 0.95f ? plot_x * 0.95f : cone_dx;
        const RGBA cone_col = fade_color(slot_color(BR_COLOR_FOV), 0.35f);
        r_line_c(cx, cy, cx - clamped_dx, cy - cone_len_y, cone_col, 1.0f);
        r_line_c(cx, cy, cx + clamped_dx, cy - cone_len_y, cone_col, 1.0f);
    }

    for (int i = 0; i < n; ++i) {
        const RR_PLAYER* p = &arr[i];
        if (!p->valid) continue;
        if (p->is_vehicle || p->is_loot) {
            if (!b->radar_world) continue;
            if (p->is_vehicle && !b->show_vehicle_markers) continue;
            if (p->is_loot) {
                if (p->is_loot == 1 && (!b->show_loot || !br_loot_rarity_visible(b, p->loot_rarity))) continue;
                if (p->is_loot == 2 && (!b->show_loot_nodes || !br_loot_rarity_visible(b, p->loot_rarity))) continue;
                if (p->is_loot == 3 && !b->show_containers) continue;
                if (p->is_loot == 4 && !b->show_doors) continue;
                if (p->is_loot == 5 && !b->show_dropped_loot && !b->show_dead) continue;
                if (p->is_loot == 6 && !b->show_vehicle_loot) continue;
            }
            float dx = p->pos.x - local->pos.x, dz = p->pos.z - local->pos.z;
            float lateral = dx * fz - dz * fx, forward = dx * fx + dz * fz;
            if (!(fabsf(lateral) <= range && fabsf(forward) <= range)) continue;
            float x = cx + lateral * (plot_x / range), y = cy - forward * (plot_y / range);
            RGBA wc = p->is_vehicle ? slot_color(BR_COLOR_VEHICLE) : slot_color(BR_COLOR_LOOT);
            r_fill(x - 1.5f, y - 1.5f, 3.0f, 3.0f, fade_color(wc, 0.85f));
            continue;
        }
        if (p->local) continue;
        if (p->dead && !b->show_dead) continue;
        if (p->knocked && !b->show_knocked) continue;
        if (!rr_relationship_allowed(p->relationships, b->show_clan, b->show_police)) continue;
        float dx = p->pos.x - local->pos.x, dz = p->pos.z - local->pos.z;
        float lateral=dx*fz-dz*fx, forward=dx*fx+dz*fz;
        if (!(fabsf(lateral)<=range && fabsf(forward)<=range)) continue;
        float x = cx + lateral*(plot_x/range), y = cy - forward*(plot_y/range);
        RGBA color = player_color(p);
        if (p->dead || p->knocked) r_ellipse(x, y, 3.0f, 3.0f, color, 1.0f);
        else {
            r_fill_ellipse(x, y, 4.5f, 4.5f, RRGB(16, 11, 25));
            r_fill_ellipse(x, y, 3.1f, 3.1f, color);
            if (b->radar_names && p->name[0]) {
                char short_name[12];
                fmt_copy(short_name, sizeof(short_name), p->name, 0);
                r_esp_text(x, y + 5.0f, short_name, color, RT_CENTER | RT_OUTLINE);
            }
        }
    }
}

/* Use the camera basis so arrows keep pointing toward players behind the view. */
static void draw_oof(const RR_PLAYER* arr, int n, const RR_CAMERA* cam,
                     int vw, int vh, const BR_Config* b) {
    if (!arr || !cam || !cam->valid || n <= 0) return;
    const RGBA col = slot_color(BR_COLOR_OOF);
    if (!col) return;
    const float size = fminf(fmaxf((float)b->oof_size, 3.0f), 25.0f);
    const float cx = vw * 0.5f, cy = vh * 0.5f;
    const float radius = fminf(fmaxf((float)b->oof_radius, 30.0f), 500.0f);
    const int style = b->oof_style < 0 || b->oof_style > 2 ? 0 : b->oof_style;
    static const float points[3][7][2] = {
        {{1,0},{-.30f,.76f},{-.64f,.76f},{-1,.4256f},{-1,-.4256f},{-.64f,-.76f},{-.30f,-.76f}},
        {{1,0},{-1,.76f},{-.4f,0},{-1,-.76f}},
        {{1,0},{-1,.76f},{-1,-.76f}}
    };
    static const int counts[] = {7, 4, 3};
    static const unsigned short indices[] = {0,1,2,0,2,3,0,3,4,0,4,5,0,5,6};
    const int vertices = counts[style];
    if (cx <= 30.0f || cy <= 30.0f) return;

    for (int i = 0; i < n; ++i) {
        const RR_PLAYER* p = &arr[i];
        if (!p->valid || p->local || p->is_vehicle || p->is_loot || p->dead || p->knocked) continue;
        if (!rr_relationship_allowed(p->relationships, b->show_clan, b->show_police)) continue;
        if (b->max_distance > 0 && p->dist > (float)b->max_distance / 100.0f) continue;
        float sx, sy;
        if (game_w2s(cam, &p->head, vw, vh, &sx, &sy) &&
            sx >= 0.0f && sx < (float)vw && sy >= 0.0f && sy < (float)vh) continue;

        const float rx = p->head.x - cam->pos.x;
        const float ry = p->head.y - cam->pos.y;
        const float rz = p->head.z - cam->pos.z;
        float dx = rx * cam->right.x + ry * cam->right.y + rz * cam->right.z;
        float dy = -(rx * cam->up.x + ry * cam->up.y + rz * cam->up.z);
        float len = sqrtf(dx*dx + dy*dy);
        if (!isfinite(len) || len < 1e-4f) { dx = 0.0f; dy = -1.0f; len = 1.0f; }
        dx /= len; dy /= len;

        const float ex = fminf(fmaxf(cx + dx * radius, 30.0f), (float)vw - 30.0f);
        const float ey = fminf(fmaxf(cy + dy * radius, 30.0f), (float)vh - 30.0f);
        const float px = -dy, py = dx;
        float xy[16];
        for (int layer = 3; layer >= 0; --layer) {
            const float scale = size + 2.0f * layer;
            for (int k = 0; k < vertices; ++k) {
                const float x = points[style][k][0], y = points[style][k][1];
                xy[2*k] = ex + (x*dx + y*px)*scale;
                xy[2*k+1] = ey + (x*dy + y*py)*scale;
            }
            const RGBA tint = layer ? fade_color(col, (float)(4-layer)*0.07f) : col;
            r_fill_triangles(xy, vertices, indices, vertices - 2, tint);
        }
        xy[2*vertices] = xy[0];
        xy[2*vertices+1] = xy[1];
        r_polyline(xy, vertices + 1, RARGB(220,0,0,0), 1.0f);
    }
}

/* An ESP box can come from three sources on any given frame: the skinned mesh
 * bounds, the articulated rig bounds, or the projected feet/head pair. The
 * source drops out for single frames when a rig or mesh sample is missed, and
 * rr_game.c re-anchors a character's pos/head to the resolved rig on the
 * frames that pose validates, so a seated or distant box changes size and
 * flips back and forth between two rects. Each rect is low-passed per player,
 * and a source change is held until the same source reports twice, so one
 * dropped sample cannot resize the box. Real discontinuities (respawn, stance
 * change, teleport, long gap) reset instead of blending.
 *
 * Internal keeps the hook too: in-process reads are fast but a pose can still
 * drop for a frame while the game rebuilds a rig, and an unstable source made
 * the box snap between the mesh rect and the feet/head estimate. */
typedef struct {
    uint64_t obj;
    int32_t  id;
    uint32_t used;
    DWORD    at;
    float    x, y, w, h;
    int      state, src, pending_src, pending_n, pending_state, pending_state_n, valid;
} ESP_BOX;
static ESP_BOX g_esp_boxes[RR_MAX_PLAYERS];

static int g_esp_boxes_used;

static ESP_BOX* esp_box_slot(uint64_t obj, int32_t id) {
    static uint32_t serial;
    ++serial;
    ESP_BOX* pick = &g_esp_boxes[0];
    const int limit = g_esp_boxes_used < RR_MAX_PLAYERS ? g_esp_boxes_used : RR_MAX_PLAYERS;
    for (int i = 0; i < limit; ++i) {
        ESP_BOX* c = &g_esp_boxes[i];
        if (c->valid && c->obj == obj && c->id == id) { c->used = serial; return c; }
        if (!pick->valid || (c->valid && c->used < pick->used)) pick = c;
    }
    if (pick->valid && g_esp_boxes_used < RR_MAX_PLAYERS)
        pick = &g_esp_boxes[g_esp_boxes_used++];
    else if (!g_esp_boxes_used)
        g_esp_boxes_used = 1;
    memset(pick, 0, sizeof(*pick));
    pick->obj = obj;
    pick->id = id;
    pick->valid = 1;
    pick->used = serial;
    return pick;
}

static void esp_box_stabilize(uint64_t obj, int32_t id, int state, int src, float dist,
                              float* bx, float* by, float* bw, float* bh) {
    ESP_BOX* c = esp_box_slot(obj, id);
    const DWORD now = GetTickCount();
    const DWORD dt = now - c->at;
    const float nx = *bx, ny = *by, nw = *bw, nh = *bh;
    const float jx = (nx + nw * 0.5f) - (c->x + c->w * 0.5f);
    const float jy = (ny + nh * 0.5f) - (c->y + c->h * 0.5f);

    /* A joint swinging out of the bounds can double the width, and a crouch
     * flag read as unknown flips the head estimate; both are pose noise, not
     * teleports. Only a hard discontinuity rebuilds the filter. */
    if (!c->at || dt > 120 || ((state ^ c->state) & 2) ||
        nw < c->w * 0.33f || nw > c->w * 3.0f || nh < c->h * 0.33f || nh > c->h * 3.0f ||
        jx * jx + jy * jy > 180.0f * 180.0f) {
        c->at = now;
        c->state = state;
        c->src = src;
        c->pending_src = src;
        c->pending_n = 0;
        c->pending_state = state;
        c->pending_state_n = 0;
        c->x = nx; c->y = ny; c->w = nw; c->h = nh;
        return;
    } else if (src != c->src) {
        if (src != c->pending_src) {
            c->pending_src = src;
            c->pending_n = 0;
        }
        if (++c->pending_n < 1) {
            /* Keep live center tracking so the box never trails, holding only size. */
            float cx = nx + nw * 0.5f, cy = ny + nh * 0.5f;
            *bx = cx - c->w * 0.5f; *by = cy - c->h * 0.5f; *bw = c->w; *bh = c->h;
            c->x = *bx; c->y = *by;
            c->at = now;
            return;
        }
        c->src = src;
        c->pending_n = 0;
    } else {
        c->pending_src = src;
        c->pending_n = 0;
    }
    if (state != c->state) {
        if (state != c->pending_state) {
            c->pending_state = state;
            c->pending_state_n = 0;
        }
        if (++c->pending_state_n < 2) {
            float cx = nx + nw * 0.5f, cy = ny + nh * 0.5f;
            *bx = cx - c->w * 0.5f; *by = cy - c->h * 0.5f; *bw = c->w; *bh = c->h;
            c->x = *bx; c->y = *by;
            c->at = now;
            return;
        }
        c->state = state;
        c->pending_state_n = 0;
    } else {
        c->pending_state = state;
        c->pending_state_n = 0;
    }

    /* The rect is built from the live pose every sample, so smoothing it only
     * made the box trail a running player - which reads as the ESP predicting
     * the movement. The source and state holds above absorb one-frame
     * dropouts; the rect itself is published as measured. */
    (void)dist;
    c->at = now;
    c->x = nx; c->y = ny; c->w = nw; c->h = nh;
    *bx = nx; *by = ny; *bw = nw; *bh = nh;
}

static RGBA loot_rarity_color(int rarity, const BR_Config* b) {
    (void)b;
    switch (rarity) {
        case 1: return RRGB(215, 220, 230);  /* common */
        case 2: return RRGB(115, 235, 130);  /* uncommon */
        case 3: return RRGB(90, 175, 255);   /* rare */
        case 4: return RRGB(185, 105, 255);  /* epic */
        case 5: return RRGB(255, 190, 60);   /* legendary */
        case 6: return RRGB(255, 75, 165);   /* exotic */
        default: return slot_color(BR_COLOR_LOOT);
    }
}

#ifdef RR_INTERNAL
typedef struct {
    uint64_t obj;
    int32_t  id;
    unsigned world_gen;
    DWORD    at;
    RR_V3    cam_pos, ply_pos;
    int      result;
    uint32_t serial;
} DRAW_VIS_CACHE;
static DRAW_VIS_CACHE g_draw_vis_cache[RR_MAX_PLAYERS];

static int draw_player_vis_cached(const RR_V3* start, const RR_PLAYER* p, DWORD now, uint32_t serial) {
    if (!start || !p || !p->addr) return RR_LOS_UNKNOWN;
    const unsigned wg = game_world_generation();
    DRAW_VIS_CACHE* pick = &g_draw_vis_cache[0];
    for (int i = 0; i < RR_MAX_PLAYERS; ++i) {
        DRAW_VIS_CACHE* c = &g_draw_vis_cache[i];
        if (c->obj == p->addr && c->id == p->id && c->world_gen == wg) {
            const float cdx = start->x - c->cam_pos.x, cdy = start->y - c->cam_pos.y, cdz = start->z - c->cam_pos.z;
            const float pdx = p->pos.x - c->ply_pos.x, pdy = p->pos.y - c->ply_pos.y, pdz = p->pos.z - c->ply_pos.z;
            if (c->serial == serial ||
                (now - c->at < 45u &&
                 cdx*cdx + cdy*cdy + cdz*cdz < 6.25f &&
                 pdx*pdx + pdy*pdy + pdz*pdz < 2.25f)) {
                c->serial = serial;
                return c->result;
            }
            pick = c;
            break;
        }
        if (serial - c->serial > serial - pick->serial) pick = c;
    }
    const int res = rr_los_player_visible(*start, p);
    pick->obj = p->addr;
    pick->id = p->id;
    pick->world_gen = wg;
    pick->at = now;
    pick->cam_pos = *start;
    pick->ply_pos = p->pos;
    pick->result = res;
    pick->serial = serial;
    return res;
}
#endif

static void draw_world_items(const RR_PLAYER* arr, int n, const RR_CAMERA* cam,
                             int vw, int vh, const BR_Config* b) {
    if (!arr || !cam || !cam->valid || n <= 0) return;
    const int want_loot = b->show_loot || b->show_loot_nodes || b->show_containers ||
                          b->show_doors || b->show_dropped_loot || b->show_vehicle_loot;
    if (!b->show_vehicle_markers && !want_loot) return;
    const float max_dist = b->world_max_distance > 0 ? (float)b->world_max_distance : (b->max_distance > 0 ? (float)b->max_distance / 100.0f : 350.0f);
    for (int i = 0; i < n; ++i) {
        const RR_PLAYER* p = &arr[i];
        if (!p->valid || (!p->is_vehicle && !p->is_loot)) continue;
        if (p->dist > max_dist) continue;
        const float fdepth = (p->pos.x - cam->pos.x) * cam->fwd.x +
                             (p->pos.y - cam->pos.y) * cam->fwd.y +
                             (p->pos.z - cam->pos.z) * cam->fwd.z;
        if (fdepth <= 0.1f) continue;
        float sx, sy;
        if (!game_w2s(cam, &p->pos, vw, vh, &sx, &sy) ||
            sx < -40.0f || sx > (float)vw + 40.0f || sy < -40.0f || sy > (float)vh + 40.0f)
            continue;
        if (p->is_vehicle) {
            if (!b->show_vehicle_markers) continue;
            const RGBA vc = slot_color(BR_COLOR_VEHICLE);
            r_fill(sx - 4.0f, sy - 4.0f, 8.0f, 8.0f, RARGB(210, 0, 0, 0));
            r_fill(sx - 3.0f, sy - 3.0f, 6.0f, 6.0f, vc);
            char vbuf[72];
            const char* vname = p->name[0] ? p->name : (p->is_vehicle == 2 ? "HELI" : "VEHICLE");
            if (b->show_vehicle_occupants && p->occupants > 0)
                snprintf(vbuf, sizeof(vbuf), b->show_loot_distance ? "%s (%d) [%um]" : "%s (%d)", vname, p->occupants, (unsigned)(p->dist + 0.5f));
            else
                snprintf(vbuf, sizeof(vbuf), b->show_loot_distance ? "%s [%um]" : "%s", vname, (unsigned)(p->dist + 0.5f));
            r_esp_text(sx, sy + 6.0f, vbuf, vc, RT_CENTER | RT_OUTLINE);
            continue;
        }
        if (p->is_loot == 1 && (!b->show_loot || !br_loot_rarity_visible(b, p->loot_rarity))) continue;
        if (p->is_loot == 2 && (!b->show_loot_nodes || !br_loot_rarity_visible(b, p->loot_rarity))) continue;
        if (p->is_loot == 3 && !b->show_containers) continue;
        if (p->is_loot == 4 && !b->show_doors) continue;
        if (p->is_loot == 5 && !b->show_dropped_loot && !b->show_dead) continue;
        if (p->is_loot == 6 && !b->show_vehicle_loot) continue;
        const RGBA lc = (p->is_loot == 3 || p->is_loot == 4)
            ? slot_color(BR_COLOR_LOOT)
            : loot_rarity_color(p->loot_rarity, b);
        if (b->show_world_snaplines && p->loot_rarity >= 4) {
            r_line_c((float)vw * 0.5f, (float)vh, sx, sy, fade_color(lc, 0.55f), 1.0f);
        }
        r_fill(sx - 2.5f, sy - 2.5f, 5.0f, 5.0f, RARGB(210, 0, 0, 0));
        r_fill(sx - 1.5f, sy - 1.5f, 3.0f, 3.0f, lc);
        if (p->name[0]) {
            char lbuf[64];
            if (b->show_loot_distance)
                snprintf(lbuf, sizeof(lbuf), "%s %um", p->name, (unsigned)(p->dist + 0.5f));
            else
                snprintf(lbuf, sizeof(lbuf), "%s", p->name);
            r_esp_text(sx, sy + 4.0f, lbuf, lc, RT_CENTER | RT_OUTLINE);
        }
    }
}

static int clip_and_project_segment(const RR_CAMERA* cam, RR_V3 a, RR_V3 b, int vw, int vh,
                                    float* ax, float* ay, float* bx, float* by) {
    const float fl = sqrtf(cam->fwd.x * cam->fwd.x + cam->fwd.y * cam->fwd.y + cam->fwd.z * cam->fwd.z);
    if (fl < 1e-6f) return 0;
    const float fx = cam->fwd.x / fl, fy = cam->fwd.y / fl, fz = cam->fwd.z / fl;
    const float da = (a.x - cam->pos.x) * fx + (a.y - cam->pos.y) * fy + (a.z - cam->pos.z) * fz;
    const float db = (b.x - cam->pos.x) * fx + (b.y - cam->pos.y) * fy + (b.z - cam->pos.z) * fz;
    const float near_d = 0.08f;
    if (da <= near_d && db <= near_d) return 0;
    if (da < near_d && db > near_d) {
        const float t = (near_d - da) / (db - da);
        a.x += (b.x - a.x) * t;
        a.y += (b.y - a.y) * t;
        a.z += (b.z - a.z) * t;
    } else if (db < near_d && da > near_d) {
        const float t = (near_d - db) / (da - db);
        b.x += (a.x - b.x) * t;
        b.y += (a.y - b.y) * t;
        b.z += (a.z - b.z) * t;
    }
    RR_V3 pts[2] = { a, b };
    float xy[4];
    game_w2s_many(cam, pts, 2, vw, vh, xy);
    if (!isfinite(xy[0]) || !isfinite(xy[1]) || !isfinite(xy[2]) || !isfinite(xy[3])) return 0;
    *ax = xy[0]; *ay = xy[1]; *bx = xy[2]; *by = xy[3];
    return 1;
}

static volatile LONG g_hit_beep_busy;
static DWORD WINAPI hit_beep_proc(LPVOID p) {
    (void)p;
    Beep(1850, 24);
    InterlockedExchange(&g_hit_beep_busy, 0);
    return 0;
}

static void draw_tracers_and_hits(const RR_CAMERA* cam, int vw, int vh, const BR_Config* b) {
    if ((!b->show_tracers && !b->show_hitmarker && !b->tracer_impact_ring) || !cam || !cam->valid) return;
    RR_TRACER tr[64];
    const uint32_t life = (uint32_t)(b->tracer_ms < 100 ? 100 : b->tracer_ms);
    const int n = game_tracers(tr, 64, life > 300 ? life : 300);
    if (n <= 0) return;

    const RGBA tc = slot_color(BR_COLOR_TRACER);
    const RGBA hc = slot_color(BR_COLOR_HITMARKER);
    const float w = (float)(b->tracer_width < 5 ? 5 : b->tracer_width) * 0.1f;
    const float glow = (float)(b->tracer_glow < 0 ? 0 : b->tracer_glow) * 0.1f;
    uint32_t newest_hit_age = 0xFFFFFFFFu;
    static DWORD last_beep_at;

    for (int i = 0; i < n; ++i) {
        if (tr[i].hit && tr[i].age_ms < newest_hit_age) newest_hit_age = tr[i].age_ms;
        if (b->show_tracers && tr[i].age_ms < life) {
            float ax, ay, bx, by;
            if (clip_and_project_segment(cam, tr[i].a, tr[i].b, vw, vh, &ax, &ay, &bx, &by)) {
                const float alpha = 1.0f - (float)tr[i].age_ms / (float)life;
                if (glow > 0.05f)
                    r_line_c(ax, ay, bx, by, fade_color(tc, alpha * 0.28f), w + glow * 2.0f);
                r_line_c(ax, ay, bx, by, fade_color(tc, alpha), w);
            }
        }
        if ((b->show_hitmarker || b->tracer_impact_ring) && tr[i].hit && tr[i].age_ms < 750u) {
            float hx, hy;
            if (game_w2s(cam, &tr[i].b, vw, vh, &hx, &hy)) {
                const float frac = (float)tr[i].age_ms / 750.0f;
                const float alpha = 1.0f - frac;
                if (b->show_hitmarker) {
                    const float sz = 4.5f;
                    r_line_c(hx - sz, hy - sz, hx + sz, hy + sz, fade_color(hc, alpha), 1.6f);
                    r_line_c(hx - sz, hy + sz, hx + sz, hy - sz, fade_color(hc, alpha), 1.6f);
                }
                if (b->tracer_impact_ring) {
                    const float rad = 3.0f + frac * 14.0f;
                    r_ellipse(hx, hy, rad, rad, fade_color(tc, alpha * 0.85f), 1.3f);
                }
            }
        }
    }
    if (b->hitmarker_sound && newest_hit_age < 55u) {
        const DWORD now = GetTickCount();
        if (now - last_beep_at >= 65u && InterlockedCompareExchange(&g_hit_beep_busy, 1, 0) == 0) {
            last_beep_at = now;
            if (!QueueUserWorkItem(hit_beep_proc, NULL, WT_EXECUTEDEFAULT))
                InterlockedExchange(&g_hit_beep_busy, 0);
        }
    }
    if (b->show_hitmarker && newest_hit_age < 260u) {
        const float cx = (float)vw * 0.5f, cy = (float)vh * 0.5f;
        const float alpha = 1.0f - (float)newest_hit_age / 260.0f;
        const float g = 4.0f, s = 9.0f;
        const RGBA c = fade_color(hc, alpha);
        const RGBA o = fade_color(RARGB(220, 0, 0, 0), alpha);
        r_line_c(cx - s, cy - s, cx - g, cy - g, o, 3.0f);
        r_line_c(cx + g, cy - g, cx + s, cy - s, o, 3.0f);
        r_line_c(cx - s, cy + s, cx - g, cy + g, o, 3.0f);
        r_line_c(cx + g, cy + g, cx + s, cy + s, o, 3.0f);
        r_line_c(cx - s, cy - s, cx - g, cy - g, c, 1.5f);
        r_line_c(cx + g, cy - g, cx + s, cy - s, c, 1.5f);
        r_line_c(cx - s, cy + s, cx - g, cy + g, c, 1.5f);
        r_line_c(cx + g, cy + g, cx + s, cy + s, c, 1.5f);
    }
}

static void draw_crosshair(int vw, int vh, const BR_Config* b) {
    if (!b->show_crosshair) return;
    const float cx = floorf((float)vw * 0.5f);
    const float cy = floorf((float)vh * 0.5f);
    const RGBA c = slot_color(BR_COLOR_CROSSHAIR);
    const RGBA o = RARGB(220, 0, 0, 0);
    const int style = b->crosshair_style;
    const int outline = b->crosshair_outline != 0;
    const float sz = (float)(b->crosshair_size < 2 ? 2 : b->crosshair_size);
    const float gp = (float)(b->crosshair_gap < 0 ? 0 : b->crosshair_gap);
    if (style == 1) {
        if (outline) r_fill(cx - 2.5f, cy - 2.5f, 5.0f, 5.0f, o);
        r_fill(cx - 1.5f, cy - 1.5f, 3.0f, 3.0f, c);
        return;
    }
    if (style == 3) {
        if (outline) r_ellipse(cx, cy, sz, sz, o, 3.0f);
        r_ellipse(cx, cy, sz, sz, c, 1.4f);
        r_fill(cx - 1.0f, cy - 1.0f, 2.0f, 2.0f, c);
        return;
    }
    if (style == 4) {
        if (outline) {
            r_line_c(cx - sz, cy + sz * 0.7f, cx, cy - sz * 0.35f, o, 3.2f);
            r_line_c(cx, cy - sz * 0.35f, cx + sz, cy + sz * 0.7f, o, 3.2f);
        }
        r_line_c(cx - sz, cy + sz * 0.7f, cx, cy - sz * 0.35f, c, 1.6f);
        r_line_c(cx, cy - sz * 0.35f, cx + sz, cy + sz * 0.7f, c, 1.6f);
        return;
    }
    if (outline) {
        r_fill(cx - gp - sz - 1.0f, cy - 1.5f, sz + 2.0f, 3.0f, o);
        r_fill(cx + gp - 1.0f, cy - 1.5f, sz + 2.0f, 3.0f, o);
        r_fill(cx - 1.5f, cy + gp - 1.0f, 3.0f, sz + 2.0f, o);
        if (style == 0) r_fill(cx - 1.5f, cy - gp - sz - 1.0f, 3.0f, sz + 2.0f, o);
    }
    r_fill(cx - gp - sz, cy - 0.5f, sz, 1.5f, c);
    r_fill(cx + gp, cy - 0.5f, sz, 1.5f, c);
    r_fill(cx - 0.5f, cy + gp, 1.5f, sz, c);
    if (style == 0) r_fill(cx - 0.5f, cy - gp - sz, 1.5f, sz, c);
}

static const RR_VEHICLE_MESH* find_vehicle_mesh(const char* name) {
    if (name && name[0]) {
        for (size_t i = 0; i < _countof(rr_vehicle_meshes); ++i) {
            if (_stricmp(name, rr_vehicle_meshes[i].name) == 0) return &rr_vehicle_meshes[i];
        }
        for (size_t i = 0; i < _countof(rr_vehicle_meshes); ++i) {
            if (strstr(name, rr_vehicle_meshes[i].name)) return &rr_vehicle_meshes[i];
        }
    }
    return &rr_vehicle_meshes[0];
}

static void draw_vehicle_cham(const RR_PLAYER* p, const RR_CAMERA* cam, int vw, int vh,
                              RGBA colour, int style) {
    if (!p->vehicle_cham_valid) return;
    const RR_VEHICLE_MESH* mesh = find_vehicle_mesh(p->name);
    if (!mesh || mesh->vertices <= 0 || mesh->vertices > RR_VEHICLE_MESH_MAX_VERTICES || mesh->faces <= 0)
        return;
    const float* m = p->vehicle_pose;
    RR_V3 world[RR_VEHICLE_MESH_MAX_VERTICES];
    float xy[RR_VEHICLE_MESH_MAX_VERTICES * 2];
    for (int i = 0; i < mesh->vertices; ++i) {
        const float vx = (float)mesh->positions[i * 3 + 0] * 0.001f;
        const float vy = (float)mesh->positions[i * 3 + 1] * 0.001f;
        const float vz = (float)mesh->positions[i * 3 + 2] * 0.001f;
        world[i].x = m[0] * vx + m[1] * vy + m[2] * vz + m[3];
        world[i].y = m[4] * vx + m[5] * vy + m[6] * vz + m[7];
        world[i].z = m[8] * vx + m[9] * vy + m[10] * vz + m[11];
    }
    game_w2s_many(cam, world, mesh->vertices, vw, vh, xy);
    float min_x = 1e30f, max_x = -1e30f, min_y = 1e30f, max_y = -1e30f;
    int valid = 0;
    for (int i = 0; i < mesh->vertices; ++i) {
        if (!isfinite(xy[i * 2]) || !isfinite(xy[i * 2 + 1])) { xy[i * 2] = xy[i * 2 + 1] = NAN; continue; }
        min_x = fminf(min_x, xy[i * 2]); max_x = fmaxf(max_x, xy[i * 2]);
        min_y = fminf(min_y, xy[i * 2 + 1]); max_y = fmaxf(max_y, xy[i * 2 + 1]);
        ++valid;
    }
    if (valid < 3 || max_x < 0.0f || min_x > (float)vw || max_y < 0.0f || min_y > (float)vh) return;
    if (style == BR_CHAM_WIREFRAME) {
        const RGBA wcol = cham_mix(colour, RRGB(255, 255, 255), 0.20f);
        const int step = mesh->faces > 240 ? ((mesh->faces + 239) / 240) : 1;
        for (int t = 0; t < mesh->faces; t += step) {
            const unsigned short a = mesh->triangles[t * 3 + 0];
            const unsigned short b = mesh->triangles[t * 3 + 1];
            const unsigned short c = mesh->triangles[t * 3 + 2];
            if (a >= (unsigned short)mesh->vertices || b >= (unsigned short)mesh->vertices || c >= (unsigned short)mesh->vertices)
                continue;
            const float ax = xy[a * 2], ay = xy[a * 2 + 1];
            const float bx = xy[b * 2], by = xy[b * 2 + 1];
            const float cx = xy[c * 2], cy = xy[c * 2 + 1];
            if (!isfinite(ax) || !isfinite(ay) || !isfinite(bx) || !isfinite(by) || !isfinite(cx) || !isfinite(cy)) continue;
            if (fabsf(ax) > 8192.0f || fabsf(ay) > 8192.0f || fabsf(bx) > 8192.0f || fabsf(by) > 8192.0f ||
                fabsf(cx) > 8192.0f || fabsf(cy) > 8192.0f) continue;
            if (fabsf((bx - ax) * (cy - ay) - (cx - ax) * (by - ay)) < 6.0f) continue;
            r_line_c(ax, ay, bx, by, wcol, 1.0f);
            r_line_c(bx, by, cx, cy, wcol, 1.0f);
            r_line_c(cx, cy, ax, ay, wcol, 1.0f);
        }
        return;
    }
    CHAM_SHADE shade;
    shade.cx = (min_x + max_x) * 0.5f;
    shade.cy = (min_y + max_y) * 0.5f;
    shade.half_w = fmaxf(1.0f, (max_x - min_x) * 0.5f);
    shade.half_h = fmaxf(1.0f, (max_y - min_y) * 0.5f);
    shade.seconds = (float)(GetTickCount64() % 600000u) * 0.001f;
    RGBA shaded[RR_VEHICLE_MESH_MAX_VERTICES];
    for (int i = 0; i < mesh->vertices; ++i)
        shaded[i] = isfinite(xy[i * 2]) ? cham_shade(style, colour, xy[i * 2], xy[i * 2 + 1], &shade) : colour;
    r_fill_triangles_shaded(xy, shaded, mesh->vertices, mesh->triangles, mesh->faces, colour);
}

static void draw_compass_hud(const RR_PLAYER* arr, int n, const RR_CAMERA* cam, int vw, const BR_Config* b) {
    if (!b->hud_compass || !cam || !cam->valid) return;
    float deg = atan2f(cam->fwd.x, cam->fwd.z) * 57.2957795f;
    if (deg < 0.0f) deg += 360.0f;
    static const char* dirs[8] = { "N", "NE", "E", "SE", "S", "SW", "W", "NW" };
    const int di = ((int)((deg + 22.5f) / 45.0f)) & 7;
    int enemies = 0;
    float nearest = 9999.0f;
    for (int i = 0; i < n; ++i) {
        const RR_PLAYER* p = &arr[i];
        if (!p->valid || p->local || p->dead || p->knocked || p->is_loot || p->is_vehicle) continue;
        if (!rr_relationship_allowed(p->relationships, b->show_clan, b->show_police)) continue;
        ++enemies;
        if (p->dist < nearest) nearest = p->dist;
    }
    char bar[96];
    if (enemies > 0)
        snprintf(bar, sizeof(bar), "%s (%03d)  |  ENEMIES: %d  |  NEAREST: %um",
                 dirs[di], (int)(deg + 0.5f) % 360, enemies, (unsigned)(nearest + 0.5f));
    else
        snprintf(bar, sizeof(bar), "%s (%03d)  |  CLEAR", dirs[di], (int)(deg + 0.5f) % 360);
    r_esp_text((float)vw * 0.5f, 12.0f, bar, RRGB(235, 240, 250), RT_CENTER | RT_OUTLINE);
}

static void draw_target_and_danger_hud(const RR_PLAYER* arr, int n, const RR_CAMERA* cam,
                                       int vw, int vh, const BR_Config* b,
                                       int have_aim, uint64_t aim_addr, int32_t aim_id) {
    if (b->aa_target_hud && have_aim && arr && n > 0) {
        const RR_PLAYER* t = NULL;
        for (int i = 0; i < n; ++i) {
            if (arr[i].valid && !arr[i].local && !arr[i].is_loot && !arr[i].is_vehicle &&
                arr[i].addr == aim_addr && arr[i].id == aim_id) {
                t = &arr[i];
                break;
            }
        }
        if (t) {
            char line[96];
            const char* name = t->name[0] ? t->name : "TARGET";
            if (t->health >= 0)
                snprintf(line, sizeof(line), "%s  |  %d HP  |  %um", name, t->health, (unsigned)(t->dist + 0.5f));
            else
                snprintf(line, sizeof(line), "%s  |  %um", name, (unsigned)(t->dist + 0.5f));
            r_esp_text((float)vw * 0.5f, (float)vh * 0.5f + 24.0f, line, slot_color(BR_COLOR_TARGET), RT_CENTER | RT_OUTLINE);
        }
    }
    if (b->danger_alert && arr && cam && cam->valid && n > 0) {
        const RR_PLAYER* local = NULL;
        for (int i = 0; i < n; ++i) {
            if (arr[i].valid && arr[i].local == RR_LOCAL_CONFIRMED) { local = &arr[i]; break; }
        }
        const RR_V3 self_pos = local ? local->head : cam->pos;
        const RR_PLAYER* threat = NULL;
        float best_dist = 150.0f;
        for (int i = 0; i < n; ++i) {
            const RR_PLAYER* p = &arr[i];
            if (!p->valid || p->local || p->dead || p->knocked || p->is_loot || p->is_vehicle) continue;
            if (!rr_relationship_allowed(p->relationships, b->show_clan, b->show_police)) continue;
            if (p->dist > best_dist || p->dist < 1.0f) continue;
            const float dx = self_pos.x - p->head.x;
            const float dz = self_pos.z - p->head.z;
            const float hlen = hypotf(dx, dz);
            if (hlen < 0.5f) continue;
            const float fx = sinf(p->rot_yaw), fz = cosf(p->rot_yaw);
            const float dot = (dx * fx + dz * fz) / hlen;
            if (dot < 0.965f) continue; /* ~15 degree cone */
#ifdef RR_INTERNAL
            if (draw_player_vis_cached(&self_pos, p, GetTickCount(), g_render_serial) != RR_LOS_CLEAR) continue;
#endif
            best_dist = p->dist;
            threat = p;
        }
        if (threat) {
            char warn[96];
            snprintf(warn, sizeof(warn), "! AIMED AT BY %s (%um) !",
                     threat->name[0] ? threat->name : "ENEMY", (unsigned)(threat->dist + 0.5f));
            r_esp_text((float)vw * 0.5f, 34.0f, warn, RRGB(255, 72, 72), RT_CENTER | RT_OUTLINE);
        }
    }
}

static void draw_keybinds_and_stats_hud(const RR_PLAYER* arr, int n, const RR_CAMERA* cam,
                                        int vw, int vh, const BR_Config* b) {
    if (b->hud_keybinds) {
        struct { const char* name; int active; } items[] = {
            { "AIMBOT", b->aa_on && b->aa_mode == 0 },
            { "SILENT AIM", b->aa_on && b->aa_mode == 1 },
            { "CAMLOCK", b->aa_on && b->aa_mode == 2 },
            { "TRIGGERBOT", b->aa_trigger },
            { "NO RECOIL", b->aa_no_recoil },
            { "NO SPREAD", b->aa_no_spread },
            { "SPEED", b->speed_on },
            { "HIGH JUMP", b->high_jump_on },
            { "BHOP", b->auto_bhop },
            { "RAPID FIRE", b->rapid_fire_on },
            { "SPINBOT", b->spinbot },
#ifdef RR_INTERNAL
            { "FREECAM", b->cam_freecam },
            { "THIRD PERSON", b->cam_third_person },
#endif
            { "ZOOM", b->zoom_on },
        };
        const float x = 16.0f;
        float y = (float)vh * 0.36f;
        int any = 0;
        for (size_t i = 0; i < _countof(items); ++i) if (items[i].active) ++any;
        if (any > 0) {
            const RGBA kc = slot_color(BR_COLOR_KEYBINDS);
            r_esp_text(x, y, "KEYBINDS", kc, RT_OUTLINE);
            y += 16.0f;
            for (size_t i = 0; i < _countof(items); ++i) {
                if (!items[i].active) continue;
                y += r_esp_text(x, y, items[i].name, fade_color(kc, 0.92f), RT_OUTLINE) + 2.0f;
            }
        }
    }
    if (b->hud_stats && arr && n >= 0) {
        int total_players = 0, vis_players = 0;
        for (int i = 0; i < n; ++i) {
            const RR_PLAYER* p = &arr[i];
            if (!p->valid || p->local || p->dead || p->is_loot || p->is_vehicle) continue;
            ++total_players;
#ifdef RR_INTERNAL
            if (cam && cam->valid && draw_player_vis_cached(&cam->pos, p, GetTickCount(), g_render_serial) == RR_LOS_CLEAR) ++vis_players;
#endif
        }
        char sbuf[80];
        snprintf(sbuf, sizeof(sbuf), "ALIVE: %d  |  VISIBLE: %d", total_players, vis_players);
        r_esp_text((float)vw * 0.5f, b->hud_compass ? 30.0f : 12.0f, sbuf, RRGB(230, 235, 245), RT_CENTER | RT_OUTLINE);
    }
}

void draw_esp(const RR_PLAYER* arr, int n, const RR_CAMERA* cam, int vw, int vh) {
    BR_Config* b = br_get();
    b->telem_cham_n=0;
    if (b->panic_active) { b->telem_targets = 0; return; }
    /* The screen-space FOV circle does not depend on a player, a camera or the
     * ESP master toggle; drawing it behind the enabled gate kept the overlay
     * looking dead in the lobby and with ESP off. */
    RR_CAMERA zero_cam = {0};
    if (!cam) cam = &zero_cam;
    if (vw < 16 || vh < 16) return;
    if (!arr || !cam->valid || n < 0) n = 0;
    if (n > RR_MAX_PLAYERS) n = RR_MAX_PLAYERS;
    draw_fov_circle(b, vw, vh);
    uint64_t aim_addr = 0; int32_t aim_id = 0; RR_V3 aim_pt = {0};
    const int have_aim = b->aa_on ? rr_aim_get_active(&aim_addr, &aim_id, &aim_pt) : 0;
    if (!b->enabled && !(b->mat_chams && b->show_name)) {
        draw_tracers_and_hits(cam, vw, vh, b);
        draw_crosshair(vw, vh, b);
        draw_compass_hud(arr, n, cam, vw, b);
        draw_keybinds_and_stats_hud(arr, n, cam, vw, vh, b);
        draw_target_and_danger_hud(arr, n, cam, vw, vh, b, have_aim, aim_addr, aim_id);
        if (have_aim && b->aa_draw_target_line && cam->valid) {
            float tx, ty;
            if (game_w2s(cam, &aim_pt, vw, vh, &tx, &ty)) {
                r_line_c((float)vw * 0.5f, (float)vh * 0.5f, tx, ty, slot_color(BR_COLOR_TARGET), 1.25f);
                r_fill_ellipse(tx, ty, 3.0f, 3.0f, slot_color(BR_COLOR_TARGET));
            }
        }
        return;
    }
    const int full_esp = b->enabled != 0;
    if (!cam->valid) {
        draw_crosshair(vw, vh, b);
        b->telem_targets = 0;
        return;
    }

    float line_w = (float)(b->line_w < 1 ? 1 : (b->line_w > 4 ? 4 : b->line_w));
    ++g_render_serial;
    float cam_fx = cam->fwd.x, cam_fy = cam->fwd.y, cam_fz = cam->fwd.z;
    const float cam_fl = sqrtf(cam_fx*cam_fx + cam_fy*cam_fy + cam_fz*cam_fz);
    if (cam_fl > 1e-6f) { cam_fx /= cam_fl; cam_fy /= cam_fl; cam_fz /= cam_fl; }

#ifndef RR_INTERNAL
    if (full_esp && ((b->cham_on && b->cham_opacity > 0) ||
        (b->local_chams && b->local_chams_opacity > 0))) {
        CHAM_ORDER order[RR_MAX_PLAYERS];
        int count = 0;
        for (int i = 0; i < n; ++i) {
            if (!arr[i].valid || arr[i].is_loot || arr[i].is_vehicle) continue;
            if (arr[i].local) {
                if (!b->local_chams || b->local_chams_opacity <= 0) continue;
            } else {
                if (!b->cham_on || b->cham_opacity <= 0) continue;
                if (arr[i].dead && !b->show_dead) continue;
                if (arr[i].knocked && !b->show_knocked) continue;
            }
            if (!arr[i].local && b->max_distance > 0 && arr[i].dist > (float)b->max_distance / 100.0f) continue;
            if (!arr[i].local && cam_fl > 1e-6f) {
                const float fdepth = (arr[i].pos.x - cam->pos.x) * cam_fx +
                                     (arr[i].pos.y - cam->pos.y) * cam_fy +
                                     (arr[i].pos.z - cam->pos.z) * cam_fz;
                if (fdepth < -2.0f) continue;
            }
            order[count].dist = arr[i].dist;
            order[count].index = i;
            ++count;
        }
        qsort(order, (size_t)count, sizeof(order[0]), cham_order_cmp);
        const int quota = CHAM_VERTEX_BUDGET / RR_CHAM_HULL_VERTICES;
        if (count > quota) count = quota;
        for (int i = 0; i < count; ++i) {
            const int idx = order[i].index;
            const RR_PLAYER* cp = &arr[idx];
            if (cp->hidden_in_object) continue;
            if (!cp->local && !rr_relationship_allowed(cp->relationships, b->show_clan, b->show_police)) continue;
            RR_PLAYER cvis;
            const RR_V3* canc = cham_render_anchors(cp);
            if (canc) {
                cvis = *cp;
                cvis.pos = canc[0];
                cvis.head = canc[1];
                memcpy(cvis.bone, &canc[2], sizeof(cvis.bone));
                cp = &cvis;
            }
            int percent = cp->local ? b->local_chams_opacity : b->cham_opacity;
            if (percent < 0) percent = 0;
            if (percent > 100) percent = 100;
            const int tinted = cp->local ? b->local_chams_tint : b->cham_tint;
            const int cslot = cp->local ? BR_COLOR_LOCAL_CHAM : BR_COLOR_CHAM;
            const RGBA base = (!cp->local && cp->dead)
                ? slot_color(BR_COLOR_DEAD)
                : (!cp->local && cp->knocked)
                    ? slot_color(BR_COLOR_DOWN)
                    : (tinted ? slot_color(cslot) : RRGB(255,255,255));
            const RGBA tint = (base & 0x00FFFFFFu) | ((uint32_t)(percent * 255 / 100) << 24);
            if (draw_cham_body(&arr[idx], cp, cam, vw, vh, tint, cp->local ? b->local_chams_style : b->cham_style))
                ++b->telem_cham_n;
        }
        gpu_chams_flush(b->cham_outline ? 1 : 0, RARGB(220, 0, 0, 0));
    }

    if (full_esp && b->vehicle_chams && cam && cam->valid) {
        const float max_vdist = b->max_distance > 0 ? (float)b->max_distance / 100.0f : 400.0f;
        const RGBA vbase = slot_color(BR_COLOR_VEHICLE);
        const RGBA vtint = (vbase & 0x00FFFFFFu) | ((uint32_t)(60 * 255 / 100) << 24);
        for (int i = 0; i < n; ++i) {
            if (!arr[i].valid || !arr[i].is_vehicle || !arr[i].vehicle_cham_valid) continue;
            if (arr[i].dist > max_vdist) continue;
            draw_vehicle_cham(&arr[i], cam, vw, vh, vtint, BR_CHAM_FLAT);
        }
    }
#endif

    int drawn = 0;
    const int want_local = full_esp && (b->show_self || b->local_box || b->local_skeleton || b->local_name ||
                           b->local_weapon || b->local_distance || b->local_armor);
    gpu_labels_begin();
    if (full_esp) draw_world_items(arr, n, cam, vw, vh, b);
    for (int i = 0; i < n; i++) {
        /* Apply the player drawing budget while walking the mixed snapshot. */
        if (drawn >= RR_MAX_PLAYERS) continue;
        const RR_PLAYER* p = &arr[i];
        if (!p->valid || p->is_loot || p->is_vehicle) continue;
        if (p->local && !want_local) continue;
        if (!p->local && p->dead && !b->show_dead) continue;
        if (!p->local && p->knocked && !b->show_knocked) continue;
        if (!p->local && !rr_relationship_allowed(p->relationships, b->show_clan, b->show_police)) continue;
        const int is_local = p->local != 0;
        const int draw_name = is_local ? b->local_name : b->show_name;
        const int cham_name_keep = (!is_local && b->mat_chams && b->show_name);
        /* Menu settings are stored in centimetres; positions use metres. */
        const int in_max_dist = is_local || b->max_distance <= 0 || p->dist <= (float)b->max_distance / 100.0f;
        if (!in_max_dist && !cham_name_keep) continue;
        if (cam->valid && cam_fl > 1e-6f) {
            const float fdepth = (p->pos.x - cam->pos.x)*cam_fx +
                                 (p->pos.y - cam->pos.y)*cam_fy +
                                 (p->pos.z - cam->pos.z)*cam_fz;
            if (fdepth < -3.0f) continue;
        }
        const int draw_full_player = full_esp && in_max_dist;
        const int draw_box = draw_full_player && (is_local ? (b->local_box || b->show_self) : b->show_box);
        const int draw_skeleton = draw_full_player && (is_local ? b->local_skeleton : b->show_skeleton);
        const int draw_weapon = draw_full_player && (is_local ? b->local_weapon : b->show_weapon);
        const int draw_distance = draw_full_player && (is_local ? b->local_distance : b->show_distance);
        const int draw_armor = draw_full_player && (is_local ? b->local_armor : b->show_armor);
        const int is_aim_target = !is_local && have_aim && p->addr == aim_addr && p->id == aim_id;
        int is_visible = 0;
#ifdef RR_INTERNAL
        if (!is_local && (b->esp_vis_check || b->show_flags) && cam->valid) {
            is_visible = draw_player_vis_cached(&cam->pos, p, GetTickCount(), g_render_serial) == RR_LOS_CLEAR;
        }
#endif

        RR_PLAYER visual;
        if (!p->local && p->vel_ok && p->sample_at) {
            const RR_V3* anchors = cham_render_anchors(p);
            if (anchors) {
                visual = *p;
                visual.pos = anchors[0];
                visual.head = anchors[1];
                memcpy(visual.bone, &anchors[2], sizeof(visual.bone));
                p = &visual;
            }
        }

        float fx = NAN, fy = NAN, hx = NAN, hy = NAN;
        /* A seated body without a rig is estimated at torso height above the
         * replicated transform, which sits on the seat: a 1.45 m head estimate
         * reached over the roof and the widened box framed the whole car. The
         * resolved rig wins whenever it exists. */
        const int seated_estimate = p->inveh && !p->mesh_bones;
        RR_V3 top = p->head;
        if (seated_estimate) { top.x = p->pos.x; top.y = p->pos.y + 1.15f; top.z = p->pos.z; }
        int feet_ok = game_w2s(cam, &p->pos, vw, vh, &fx, &fy);
        int head_ok = game_w2s(cam, &top, vw, vh, &hx, &hy);
        if (!feet_ok && !head_ok &&
            isfinite(fx) && isfinite(fy) && isfinite(hx) && isfinite(hy) &&
            ((fx < -280.0f && hx < -280.0f) || (fx > (float)vw + 280.0f && hx > (float)vw + 280.0f) ||
             (fy < -280.0f && hy < -280.0f) || (fy > (float)vh + 280.0f && hy > (float)vh + 280.0f)))
            continue;
        SCREEN_BOUNDS bounds = {0};
        float rig_xy[RR_CHAM_BONES * 2];
        int have_rig_xy = 0;
        int source = 0;
#ifndef RR_INTERNAL
        if (b->cham_on && !p->hidden_in_object) {
            if (!lookup_cham_bounds(p->addr, p->id, g_render_serial, &bounds))
                bounds = body_mesh_bounds(&arr[i], p, cam, vw, vh);
        }
#endif
        if (bounds.count < 3 && !p->hidden_in_object) {
            bounds = rig_bounds(p, cam, vw, vh, (p->full_rig && p->nbones == RR_CHAM_BONES) ? rig_xy : NULL);
            if (bounds.count >= 3) {
                source = 2;    /* articulated rig */
                have_rig_xy = p->full_rig && p->nbones == RR_CHAM_BONES;
            }
        }
        float bx, by, bw, bh;
        if (bounds.count >= 3 && bounds.right > bounds.left && bounds.bottom > bounds.top) {
            if (bounds.right < 0 || bounds.left > vw || bounds.bottom < 0 || bounds.top > vh) continue;
            /* A joint just in front of the camera can project far off screen. */
            bx = floorf(fmaxf(bounds.left, -(float)vw)) - 2.0f;
            by = floorf(fmaxf(bounds.top, -(float)vh)) - 2.0f;
            bw = fmaxf(4.0f, ceilf(fminf(bounds.right, 2.0f*vw)) + 2.0f - bx);
            bh = fmaxf(4.0f, ceilf(fminf(bounds.bottom, 2.0f*vh)) + 2.0f - by);
        } else {
            source = 3;                            /* projected feet/head */
            const int f_valid = feet_ok && isfinite(fx) && isfinite(fy);
            const int h_valid = head_ok && isfinite(hx) && isfinite(hy);
            if (!f_valid && !h_valid) continue;
            const float est_h = fmaxf(10.0f, fminf(260.0f, 180.0f / fmaxf(p->dist, 1.0f)));
            if (!h_valid) { hx = fx; hy = fy - est_h; }
            if (!f_valid) { fx = hx; fy = hy + est_h; }
            bh = fmaxf(4.0f, fabsf(fy - hy));
            if (p->inveh) bh = fminf(bh, (float)vh * 0.92f);
            bw = bh * (seated_estimate ? 0.62f : 0.52f) + fabsf(hx - fx);
            bx = floorf((fx + hx - bw) * 0.5f) - 1.0f;
            by = floorf(fminf(hy, fy)) - 2.0f;
            bw = fmaxf(4.0f, roundf(bw) + 2.0f);
            bh = roundf(bh) + 4.0f;
            if (bx + bw < -200 || bx > vw + 200 || by + bh < -200 || by > vh + 200) continue;
        }
        /* Rig bounds pad each joint by its body radius, so the frame reads
         * taller than its player: it starts above the crown and hangs past the
         * boots. The projected head and feet are the body's own vertical
         * extent, so the Y side snaps to them while the joints stay
         * authoritative across X, where arms and gear reach wider than the two
         * anchors. Mesh bounds already trace the body and are left alone. */
        if (source != 0 && head_ok && feet_ok &&
            isfinite(hy) && isfinite(fy) && fabsf(fy - hy) > 8.0f) {
            const float top = fminf(hy, fy) - 1.0f;
            const float bottom = fmaxf(hy, fy) + 2.0f;
            if (p->inveh && source == 2) {
                const float merged_top = fminf(by, top);
                const float merged_bot = fmaxf(by + bh, bottom);
                by = merged_top;
                bh = fmaxf(4.0f, merged_bot - merged_top);
            } else {
                by = top;
                bh = fmaxf(4.0f, bottom - top);
            }
        }
        esp_box_stabilize(p->addr, p->id,
                          (p->crouch > 0) | (p->inveh << 1) | (p->dead << 2) |
                          (p->knocked << 3) | ((p->hidden_in_object != 0) << 4),
                          source, p->dist, &bx, &by, &bw, &bh);
        float center = bx + bw * 0.5f;
        const float scale = gpu_esp_distance(p->dist);
        const float player_line = fmaxf(1.0f, roundf(line_w * scale));

        RGBA col = player_color(p);
        if (p->dead || p->knocked) {
            /* dead/knocked: dim, but still visible */
            int a = 255 * 60 / 100;
            col = (col & 0x00FFFFFFu) | ((uint32_t)a << 24);
        }

        RGBA box_col = is_local
            ? slot_color(BR_COLOR_LOCAL_BOX)
            : (b->aa_target_highlight && is_aim_target)
                ? slot_color(BR_COLOR_TARGET)
                : (b->esp_vis_check && is_visible)
                    ? slot_color(BR_COLOR_VISIBLE)
                    : b->team_box_color
                        ? col
                        : slot_color(p->dead ? BR_COLOR_DEAD : (p->knocked ? BR_COLOR_DOWN : BR_COLOR_BOX));
        if (draw_box) {
            float stroke = fminf(player_line, floorf(fminf(bw, bh) * 0.5f));
            const float rad = fminf(6.0f, fminf(bw, bh) * 0.18f);
            const int glow = b->box_glow && bh >= 16.0f && bw >= 8.0f;
            if (b->show_box_fill && b->box_style != 2) {
                float fill_op = (float)(b->box_fill_opacity < 5 ? 5 : (b->box_fill_opacity > 60 ? 60 : b->box_fill_opacity)) / 100.0f;
                if (b->box_style == 3)
                    r_fill_round_rect(bx, by, bw, bh, rad, fade_color(box_col, fill_op));
                else
                    r_fill_rect_gradient(bx, by, bw, bh, fade_color(box_col, fill_op * 0.35f), fade_color(box_col, fill_op));
            }
            if (b->box_style == 2 && !p->hidden_in_object &&
                draw_box_3d(p, cam, vw, vh, box_col, RARGB(215, 0, 0, 0), stroke, glow)) {
                /* 3D wireframe box rendered */
            } else if (b->box_style == 3) {
                if (glow)
                    r_round_rect(bx - 1.5f, by - 1.5f, bw + 3.0f, bh + 3.0f, rad + 1.0f, fade_color(box_col, 0.25f), stroke + 3.5f);
                r_round_rect(bx, by, bw, bh, rad, RARGB(215, 0, 0, 0), stroke + 2.0f);
                r_round_rect(bx, by, bw, bh, rad, box_col, stroke);
            } else if (b->box_style == 1 || b->box_style == 2) {
                if (glow)
                    box_stroke(bx - 2.0f, by - 2.0f, bw + 4.0f, bh + 4.0f, stroke + 3.0f, fade_color(box_col, 0.20f));
                corner_box(bx, by, bw, bh, stroke, box_col, RARGB(215, 0, 0, 0));
            } else {
                if (glow)
                    box_stroke(bx - 2.0f, by - 2.0f, bw + 4.0f, bh + 4.0f, stroke + 3.0f, fade_color(box_col, 0.22f));
                box_stroke(bx - 1, by - 1, bw + 2, bh + 2, stroke + 2, RARGB(215, 0, 0, 0));
                box_stroke(bx, by, bw, bh, stroke, box_col);
            }
        }
        if (draw_full_player && !is_local && b->show_snaplines) {
            float sy_origin = b->snapline_origin == 1 ? (float)vh * 0.5f
                            : b->snapline_origin == 2 ? 0.0f
                                                      : (float)vh;
            RGBA snap_col = (b->aa_target_highlight && is_aim_target)
                ? slot_color(BR_COLOR_TARGET)
                : slot_color(BR_COLOR_SNAP);
            r_line_c((float)vw * 0.5f, sy_origin, center, by + bh, fade_color(snap_col, 0.72f), 1.0f);
        }
        if (draw_full_player && b->show_head_dot && !p->hidden_in_object && head_ok && isfinite(hx) && isfinite(hy)) {
            float hr = fmaxf(2.0f, fminf(5.5f, 3.2f * scale));
            RGBA hcol = (b->aa_target_highlight && is_aim_target)
                ? slot_color(BR_COLOR_TARGET)
                : slot_color(BR_COLOR_HEAD_DOT);
            r_fill_ellipse(hx, hy, hr + 1.0f, hr + 1.0f, RARGB(210, 0, 0, 0));
            r_fill_ellipse(hx, hy, hr, hr, hcol);
        }
        if (draw_full_player && (b->show_health || b->show_hp_text))
            draw_health_display(bx, by, bh, p->health, p->max_health,
                                b->show_health, b->show_hp_text, b->health_gradient);
        if (draw_full_player && b->show_armor_bar)
            draw_armor_bar(bx, by, bw, bh, p->armor);
        if (draw_skeleton && (!p->inveh || p->mesh_bones) && !p->hidden_in_object) {
            RGBA sk_base = is_local
                ? slot_color(BR_COLOR_LOCAL_SKELETON)
                : (b->aa_target_highlight && is_aim_target)
                    ? slot_color(BR_COLOR_TARGET)
                    : (b->esp_vis_check && is_visible)
                        ? slot_color(BR_COLOR_VISIBLE)
                        : slot_color(BR_COLOR_SKELETON);
            RGBA sk_col = sk_base, sk_halo = sk_base;
            float sk_glow = 0.0f;
            if (b->skeleton_style != BR_CHAM_FLAT) {
                const float sec = (float)GetTickCount() * 0.001f;
                skeleton_eval_style(b->skeleton_style, sk_base, b->skeleton_anim_speed, sec, &sk_col, &sk_halo, &sk_glow);
            }
            float sk_w = fmaxf(1.0f, (float)b->skeleton_width);
            if (p->full_rig && p->nbones == RR_CHAM_BONES)
                draw_full_skeleton(p, cam, vw, vh, sk_col, sk_halo, sk_glow, sk_w, b->skeleton_outline, scale,
                                   have_rig_xy ? rig_xy : NULL);
            else if (p->nbones >= 7)
                draw_fallback_skeleton(p, cam, vw, vh, sk_col, sk_halo, sk_glow, sk_w, b->skeleton_outline, scale);
        }

        /* Exactly two pixels between stacked label rows. r_esp_text reports the
         * row height it drew, so every row measures the same gap. */
        const float label_gap = 2.0f;
        const int centered = RT_CENTER | RT_OUTLINE;
        float above = by - 2.0f;
        if (draw_name) {
            char label[RR_NAME_MAX];
            if (p->local) fmt_copy(label, sizeof(label), "YOU", 0);
            else if (p->name[0]) fmt_copy(label, sizeof(label), p->name, 0);
            else if (p->id) { label[0] = '#'; fmt_num(label + 1, sizeof(label) - 1, (unsigned)p->id, 0); }
            else fmt_copy(label, sizeof(label), "Player", 0);
            if (label[0]) {
                above -= r_esp_text(center, above, label, slot_color(is_local ? BR_COLOR_LOCAL_NAME : BR_COLOR_NAME), centered | RT_BOTTOM) + label_gap;
            }
        }
        if (draw_full_player && !is_local && b->show_team) {
            int team_color;
            const char* team = team_caption(p->role, &team_color);
            if (team) {
                above -= r_esp_text(center, above, team, slot_color(team_color), centered | RT_BOTTOM) + label_gap;
            }
        }
        if (draw_full_player && !is_local && p->hidden_in_object)
            above -= r_esp_text(center, above, p->hidden_in_object == 2 ? "POSSIBLY HIDING" : "HIDING",
                                col, centered | RT_BOTTOM) + label_gap;

        if (draw_armor && p->armor == 1)
            r_esp_text(bx + bw + (b->show_armor_bar ? 8.0f : 5.0f), by - 2.0f, "ARMOR",
                       slot_color(is_local ? BR_COLOR_LOCAL_ARMOR : BR_COLOR_ARMOR), RT_OUTLINE);
        if (draw_full_player && !is_local && b->show_velocity && p->vel_ok &&
            hypotf(p->vx, p->vz) > 0.6f && cam->valid) {
            RR_V3 tip = { p->pos.x + p->vx * 0.65f, p->pos.y + 0.9f + p->vy * 0.45f, p->pos.z + p->vz * 0.65f };
            RR_V3 base = { p->pos.x, p->pos.y + 0.9f, p->pos.z };
            float ax, ay, tx, ty;
            if (clip_and_project_segment(cam, base, tip, vw, vh, &ax, &ay, &tx, &ty)) {
                const RGBA vc = slot_color(BR_COLOR_VELOCITY);
                r_line_c(ax, ay, tx, ty, vc, 1.5f);
                r_fill_ellipse(tx, ty, 3.0f, 3.0f, vc);
            }
        }
        if (draw_full_player && !is_local && b->show_view_rays && !p->dead && !p->knocked && !p->hidden_in_object && cam->valid) {
            const float fx = sinf(p->rot_yaw), fz = cosf(p->rot_yaw);
            RR_V3 tip = { p->head.x + fx * 2.4f, p->head.y, p->head.z + fz * 2.4f };
            float ax, ay, tx, ty;
            if (clip_and_project_segment(cam, p->head, tip, vw, vh, &ax, &ay, &tx, &ty)) {
                const RGBA rc = slot_color(BR_COLOR_VIEWRAY);
                r_line_c(ax, ay, tx, ty, fade_color(rc, 0.85f), 1.3f);
            }
        }
        if (draw_full_player && !is_local && b->show_flags) {
            float fy_flag = by + (draw_armor && p->armor == 1 ? 12.0f : -2.0f);
            const float fx_flag = bx + bw + (b->show_armor_bar ? 8.0f : 5.0f);
            if (is_visible) {
                r_esp_text(fx_flag, fy_flag, "VIS", slot_color(BR_COLOR_VISIBLE), RT_OUTLINE);
                fy_flag += 11.0f;
            }
            if (p->crouch == 1) {
                r_esp_text(fx_flag, fy_flag, "CROUCH", RRGB(215, 220, 230), RT_OUTLINE);
                fy_flag += 11.0f;
            }
            if (p->inveh) {
                r_esp_text(fx_flag, fy_flag, "VEH", slot_color(BR_COLOR_VEHICLE), RT_OUTLINE);
            }
        }

        /* Below the box, top to bottom: distance, vehicle seat, weapon name,
         * then the weapon silhouette. The weapon and seat state used to climb
         * the stack upward with the name, which put the gun above the distance
         * and made the block grow away from the body. */
        float below = by + bh + 4.0f;
        if (draw_distance) {
            char buf[32];
            fmt_num(buf, sizeof(buf), (unsigned)(p->dist + 0.5f), " m");
            below += r_esp_text(center, below, buf, slot_color(is_local ? BR_COLOR_LOCAL_DISTANCE : BR_COLOR_DISTANCE), centered) + label_gap;
        }
        if (draw_full_player && !is_local && p->inveh) {
            char vehicle[32];
            const char* kind = p->veh[0] ? p->veh : "vehicle";
            static const char prefix[] = "Inside ";
            size_t k = 0;
            while (k < sizeof(prefix) - 1) vehicle[k] = prefix[k], ++k;
            vehicle[k++] = (char)toupper((unsigned char)kind[0]);
            for (const char* s = kind + 1; *s && k < sizeof(vehicle) - 1; ++s)
                vehicle[k++] = *s;
            vehicle[k] = 0;
            below += r_esp_text(center, below, vehicle, col, centered) + label_gap;
        }
        if (draw_weapon && p->weapon[0]) {
            char weapon[24];
            size_t k = 0;
            for (const char* s = p->weapon; *s && *s != '_' && k < sizeof(weapon) - 1; ++s)
                weapon[k++] = (char)toupper((unsigned char)*s);
            weapon[k] = 0;
            if (k) {
                below += r_esp_text(center, below, weapon, slot_color(is_local ? BR_COLOR_LOCAL_WEAPON : BR_COLOR_WEAPON), centered) + label_gap;
                const int icon = held_icon_kind(p->weapon);
                if (icon >= 0) {
                    /* Item art keeps the game's colours; weapon art is white
                     * so the ESP weapon colour tints it. Advance by the art's
                     * own height so short weapons sit right under the label. */
                    const float drawn =
                        draw_weapon_icon(icon, center, below,
                                         icon >= RR_WI_FIRST_ITEM ? RRGB(255, 255, 255)
                                                                  : slot_color(is_local ? BR_COLOR_LOCAL_WEAPON : BR_COLOR_WEAPON));
                    below += (drawn > 0.0f ? drawn : (float)WI_H) + label_gap;
                }
            }
        }
        if (draw_full_player && !is_local && p->dead)
            r_esp_text(center, by + bh * 0.5f, "DEAD", slot_color(BR_COLOR_DEAD), centered);
        else if (draw_full_player && !is_local && p->knocked)
            r_esp_text(center, by + bh * 0.5f, "KNOCKED", slot_color(BR_COLOR_DOWN), centered);
        drawn++;
    }

    /* Aim-assist FOV circle, tracers, hitmarkers, crosshair & HUD alerts. */
    if (full_esp && b->oof_on) draw_oof(arr, n, cam, vw, vh, b);
    draw_tracers_and_hits(cam, vw, vh, b);
    draw_crosshair(vw, vh, b);
    draw_compass_hud(arr, n, cam, vw, b);
    draw_keybinds_and_stats_hud(arr, n, cam, vw, vh, b);
    draw_target_and_danger_hud(arr, n, cam, vw, vh, b, have_aim, aim_addr, aim_id);
    if (have_aim && b->aa_draw_target_line) {
        float tx, ty;
        if (game_w2s(cam, &aim_pt, vw, vh, &tx, &ty)) {
            r_line_c((float)vw * 0.5f, (float)vh * 0.5f, tx, ty, slot_color(BR_COLOR_TARGET), 1.25f);
            r_fill_ellipse(tx, ty, 3.0f, 3.0f, slot_color(BR_COLOR_TARGET));
        }
    }
    if (full_esp && b->radar_on && n > 0) draw_radar(arr, n, cam, vw, vh, b);
    gpu_labels_flush();

    b->telem_targets = drawn;
}












