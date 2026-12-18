/* rr_aim.c - Select target points and convert projected errors to mouse counts.
 * Selection uses snapshot data; the caller decides whether to send input.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "rr_aim.h"
#include "game/rig/rr_cham_anchors.h"
#include "game/rig/rr_body_joints.h"
#include "ui/menu_bridge.h"
#include <math.h>

RR_AIM_PICK rr_aim_pick(const RR_PLAYER* players, int count, const RR_CAMERA* camera,
                       int width, int height, const BR_Config* config,
                       uint64_t locked_addr, int32_t locked_id, int (*clear)(RR_V3, RR_V3)) {
    RR_AIM_PICK best = {0};
    float best_priority = INFINITY, best_d2 = INFINITY;
    float cx = width * 0.5f, cy = height * 0.5f;
    float radius = (float)(config->aa_fov_px > 0 ? config->aa_fov_px : 150);
    float limit = radius * radius;
    /* A held lock searches a 3x ring instead of the acquisition circle: other
     * players crossing the reticle can no longer steal the target, but a target
     * that already left the screen still drops the lock instead of swinging the
     * view after them. */
    if (locked_addr) { float ring = radius * 3.0f; limit = ring * ring; }
    int group = config->aa_bone;
    for (int i = 0; i < count; ++i) {
        const RR_PLAYER* p = &players[i];
        if (locked_addr && (p->addr != locked_addr || p->id != locked_id)) continue;
        if (!p->addr || !p->valid || p->dead || p->knocked || p->is_vehicle || p->is_loot || p->local ||
            (config->aa_skip_hidden && p->hidden_in_object)) continue;
        if (!rr_relationship_allowed(p->relationships, config->aa_target_clan, config->aa_target_police)) continue;
        if (config->aa_team_check && (p->relationships & RR_REL_PARTY)) continue;
        if (!isfinite(p->dist) || (config->aa_dist > 0 && p->dist > (float)config->aa_dist)) continue;

        float sx, sy;
        RR_V3 point;
        if (!rr_aim_point(p, group, camera, width, height, &point) ||
            !game_w2s(camera, &point, width, height, &sx, &sy)) continue;
        float dx = sx - cx, dy = sy - cy;
        float d2 = dx*dx + dy*dy;
        if (!isfinite(d2) || d2 > limit) continue;
        /* Keep acquisition outside the FOV cheap. If the nearest member is
         * blocked, search the same area for another visible joint. */
        if (clear && !clear(camera->pos,point)) {
            if (!rr_aim_visible_point(p,group,camera,width,height,&point,clear) ||
                !game_w2s(camera,&point,width,height,&sx,&sy)) continue;
            dx=sx-cx; dy=sy-cy; d2=dx*dx+dy*dy;
            if (!isfinite(d2) || d2>limit) continue;
        }
        float priority = config->aa_closest_first ? p->dist : d2;
        if (priority < best_priority || (priority == best_priority && d2 < best_d2)) {
            best = (RR_AIM_PICK){p, point, dx, dy};
            best_priority = priority;
            best_d2 = d2;
        }
        if (locked_addr) break;
    }
    return best;
}

static float aim_response_ms(int smooth) {
    /* The slider runs 0-20; 0 means instant snap, 1-20 scales crisply. */
    const float clamped = fmaxf(0.0f, fminf(20.0f, (float)smooth));
    return clamped <= 0.0f ? 0.0f : (5.0f + 4.5f * clamped);
}

int rr_aim_motion_point(RR_V3 point, RR_V3 position, RR_V3 previous,
                        unsigned sample_ms, unsigned age_ms, int smooth, RR_V3* out) {
    if (sample_ms < 4 || sample_ms > 160 || age_ms > 160) return 0;
    float vx = (position.x - previous.x) * 1000.0f / (float)sample_ms;
    float vy = (position.y - previous.y) * 1000.0f / (float)sample_ms;
    float vz = (position.z - previous.z) * 1000.0f / (float)sample_ms;
    float speed = hypotf(vx, vz);
    if (!isfinite(speed) || !isfinite(vy) || speed < 0.25f || speed > 70.0f || fabsf(vy) > 18.0f) return 0;

    float seconds = fminf(0.18f, (aim_response_ms(smooth) * 0.45f + (float)age_ms + 10.0f) * 0.001f);
    seconds = fminf(seconds, 4.5f / speed);
    *out = (RR_V3){ point.x + vx * seconds, point.y + vy * seconds * 0.75f, point.z + vz * seconds };
    return 1;
}

int rr_aim_predict_player(const RR_PLAYER* player, RR_V3 point, RR_V3 previous,
                          unsigned sample_ms, unsigned age_ms, int smooth, int pred_scale, RR_V3* out) {
    if (!player || !out) return 0;
    float vx = 0.0f, vy = 0.0f, vz = 0.0f;
    if (player->vel_ok && isfinite(player->vx) && isfinite(player->vy) && isfinite(player->vz)) {
        vx = player->vx;
        vy = player->vy;
        vz = player->vz;
    } else if (sample_ms >= 4 && sample_ms <= 160) {
        const float inv = 1000.0f / (float)sample_ms;
        vx = (player->pos.x - previous.x) * inv;
        vy = (player->pos.y - previous.y) * inv;
        vz = (player->pos.z - previous.z) * inv;
    } else {
        return 0;
    }

    const float max_spd = player->inveh ? 70.0f : 15.0f;
    const float speed = hypotf(vx, vz);
    if (!isfinite(speed) || !isfinite(vy) || (speed < 0.25f && fabsf(vy) < 0.35f) ||
        speed > max_spd || fabsf(vy) > 18.0f)
        return 0;

    (void)age_ms;
    const float scale = (float)(pred_scale < 50 ? 50 : (pred_scale > 150 ? 150 : pred_scale)) * 0.01f;
    const float flight_s = (player->dist > 2.0f && isfinite(player->dist)) ? (player->dist / 390.0f) : 0.0f;
    float seconds = ((aim_response_ms(smooth) * 0.35f + 6.0f) * 0.001f + flight_s) * scale;
    const float max_t = player->inveh ? 0.38f : 0.24f;
    const float max_d = player->inveh ? 14.0f : 3.5f;
    if (seconds > max_t) seconds = max_t;
    const float spd3 = sqrtf(vx * vx + vy * vy + vz * vz);
    if (spd3 * seconds > max_d) seconds = max_d / spd3;
    *out = (RR_V3){
        point.x + vx * seconds,
        point.y + vy * seconds * (player->inveh ? 0.40f : 0.65f),
        point.z + vz * seconds
    };
    return 1;
}

static int aim_axis(float error, float gain, float limit, float* carry) {
    if (fabsf(error) < 0.35f) {
        *carry = 0.0f;
        return 0;
    }
    if (error * *carry < 0.0f) *carry = 0.0f;
    float step = fmaxf(-limit, fminf(limit, error * gain + *carry));
    int counts = (int)step;
    *carry = step - counts;
    return counts;
}

void rr_aim_step(RR_AIM_STEER* state, float dx, float dy, float fov, int height,
                 int smooth, int cal, unsigned elapsed_ms, int firing, int* mx, int* my) {
    *mx = *my = 0;
    if (!isfinite(dx) || !isfinite(dy) || !(fov > 10.0f && fov < 170.0f) || height < 16) {
        *state = (RR_AIM_STEER){0};
        return;
    }
    /* Project to the equivalent error at 1080p / 60 degrees. The same
     * angular error should produce the same correction at a different zoom. */
    float scale = (1080.0f / height) * (tanf(fov * 3.14159265f / 360.0f) / 0.57735027f);
    /* Convert the normalized pixel error to mouse counts using cal. This
     * ratio depends on the game sensitivity; --aimtest measures it for the current
     * setup. A value of 100 assumes one count per reference pixel.
     */
    if (!(cal > 0)) cal = 100;
    float calib = (float)cal / 100.0f;
    scale *= calib;
    /* Scale the per-step limit with calibration so it represents a similar
     * angular correction at different sensitivities.
     */
    float limit = smooth <= 0 ? fmaxf(256.0f, 768.0f * calib) : fmaxf(14.0f, 48.0f * calib);
    float dt = (float)(elapsed_ms > 40 ? 40 : (elapsed_ms < 1 ? 1 : elapsed_ms));
    float response = aim_response_ms(smooth);
    float gain = (response <= 0.0f) ? 1.0f : (1.0f - expf(-dt / response));
    float vertical_gain = (response <= 0.0f) ? 1.0f : (firing ? 1.0f - expf(-dt / (response * 0.75f)) : gain);
    *mx = aim_axis(dx * scale, gain, limit, &state->carry_x);
    *my = aim_axis(dy * scale, vertical_gain, limit, &state->carry_y);
}

int rr_aim_bone_in_group(int group, int bone) {    if (bone<0 || bone>=RR_CHAM_BONES) return 0;
    switch (group) {
    case RR_AIM_HEAD: return bone>=RR_RIG_M_HEAD_1_JNT && bone<=RR_RIG_M_TONGUE_3_JNT;
    case RR_AIM_NECK: return bone==RR_RIG_M_NECK_JNT || bone==RR_RIG_L_ARM_0_JNT || bone==RR_RIG_R_ARM_0_JNT;
    case RR_AIM_CHEST: return bone==RR_RIG_M_SPINE_2_JNT || bone==RR_RIG_M_SPINE_3_JNT;
    case RR_AIM_PELVIS: return bone==RR_RIG_M_SPINE_1_JNT || bone==RR_RIG_L_LEG_1_JNT || bone==RR_RIG_R_LEG_1_JNT;
    case RR_AIM_ARMS: return (bone>=RR_RIG_L_ARM_0_JNT && bone<=RR_RIG_L_ARM_3_JNT) ||
                            (bone>=RR_RIG_R_ARM_0_JNT && bone<=RR_RIG_R_ARM_3_JNT) ||
                            bone==RR_RIG_L_ARMTWIST_JNT || bone==RR_RIG_R_ARMTWIST_JNT;
    case RR_AIM_LEGS: return (bone>=RR_RIG_L_LEG_1_JNT && bone<=RR_RIG_L_LEG_3_JNT) ||
                            (bone>=RR_RIG_R_LEG_1_JNT && bone<=RR_RIG_R_LEG_3_JNT);
    case RR_AIM_FACE: return bone>=RR_RIG_L_EYELIDUP_JNT && bone<=RR_RIG_M_TONGUE_3_JNT;
    case RR_AIM_HANDS: return (bone>=RR_RIG_L_ARM_3_JNT && bone<=RR_RIG_L_THUMB_3_JNT) ||
                             (bone>=RR_RIG_R_ARM_3_JNT && bone<=RR_RIG_R_THUMB_3_JNT);
    case RR_AIM_FEET: return (bone>=RR_RIG_L_LEG_3_JNT && bone<=RR_RIG_L_FOOT_2_JNT) ||
                            (bone>=RR_RIG_R_LEG_3_JNT && bone<=RR_RIG_R_FOOT_2_JNT);
    case RR_AIM_CLOSEST: return rr_rig_is_body_joint(bone);
    default: return 0;
    }
}

int rr_aim_head_center(const RR_PLAYER* p, RR_V3* out) {
    const float* base = p->bone[RR_RIG_M_HEAD_1_JNT];
    const float* crown = p->bone[RR_RIG_M_HEAD_2_JNT];
    if (!isfinite(base[0]) || !isfinite(base[1]) || !isfinite(base[2])) return 0;
    *out = (RR_V3){base[0], base[1], base[2]};
    const float dx = crown[0] - base[0], dy = crown[1] - base[1], dz = crown[2] - base[2];
    if (dx*dx + dy*dy + dz*dz < 0.09f) {
        out->x += 0.5f * dx;
        out->y += 0.5f * dy;
        out->z += 0.5f * dz;
    }
    return 1;
}

static int full_rig_point(const RR_PLAYER* p, int group, const RR_CAMERA* cam,
                          int width, int height, RR_V3* out, int (*clear)(RR_V3, RR_V3)) {
    if (!cam || !cam->valid || width<1 || height<1 || p->nbones!=RR_CHAM_BONES) return 0;
    if (group == RR_AIM_HEAD && rr_aim_head_center(p, out)) {
        float hx = out->x - p->pos.x, hy = out->y - p->pos.y, hz = out->z - p->pos.z, px, py;
        if (hx*hx + hy*hy + hz*hz <= 36.0f &&
            game_w2s(cam, out, width, height, &px, &py) &&
            (!clear || clear(cam->pos, *out)))
            return 1;
    }
    if (group == RR_AIM_NECK || group == RR_AIM_CHEST || group == RR_AIM_PELVIS) {
        const int pri = group == RR_AIM_NECK ? RR_RIG_M_NECK_JNT
                      : (group == RR_AIM_CHEST ? RR_RIG_M_SPINE_3_JNT : RR_RIG_M_SPINE_1_JNT);
        RR_V3 pt = { p->bone[pri][0], p->bone[pri][1], p->bone[pri][2] };
        float dx = pt.x - p->pos.x, dy = pt.y - p->pos.y, dz = pt.z - p->pos.z, px, py;
        if (isfinite(dx) && isfinite(dy) && isfinite(dz) && dx*dx + dy*dy + dz*dz <= 36.0f &&
            game_w2s(cam, &pt, width, height, &px, &py) && (!clear || clear(cam->pos, pt))) {
            *out = pt;
            return 1;
        }
    }
    int found=0; float best=INFINITY;
    for (int bone=0;bone<RR_CHAM_BONES;++bone) {
        if (!rr_aim_bone_in_group(group,bone)) continue;
        RR_V3 point={p->bone[bone][0],p->bone[bone][1],p->bone[bone][2]};
        float dx=point.x-p->pos.x,dy=point.y-p->pos.y,dz=point.z-p->pos.z,x,y;
        if (!isfinite(dx) || !isfinite(dy) || !isfinite(dz) || dx*dx+dy*dy+dz*dz>36.0f ||
            !game_w2s(cam,&point,width,height,&x,&y) || !isfinite(x) || !isfinite(y)) continue;
        float sx=x-width*.5f,sy=y-height*.5f,score=sx*sx+sy*sy;
        if (score>=best || !isfinite(score) || (clear && !clear(cam->pos,point))) continue;
        *out=point; best=score; found=1;
    }
    return found;
}

static int mesh_anchor(const RR_PLAYER* p, int index, RR_V3* out) {
    if (!p->cham_valid || index<0 || index>=12) return 0;
    const RR_CHAM_ANCHOR* a=&rr_cham_anchors[index];
    const float* m=p->cham_skin[a->bone];
    out->x=m[0]*a->p[0]+m[1]*a->p[1]+m[2]*a->p[2]+m[3];
    out->y=m[4]*a->p[0]+m[5]*a->p[1]+m[6]*a->p[2]+m[7];
    out->z=m[8]*a->p[0]+m[9]*a->p[1]+m[10]*a->p[2]+m[11];
    float dx=out->x-p->pos.x,dy=out->y-p->pos.y,dz=out->z-p->pos.z;
    return isfinite(dx) && isfinite(dy) && isfinite(dz) && dx*dx+dy*dy+dz*dz<36.0f;
}

static RR_V3 group_point(const RR_PLAYER* p, int group) {
    RR_V3 joint;
    if (mesh_anchor(p,group,&joint)) return joint;
    int idx = p->bone_group[group];
    if (p->nbones > 0 && p->nbones <= RR_MAX_BONES && idx >= 0 && idx < p->nbones) {
        RR_V3 v = { p->bone[idx][0], p->bone[idx][1], p->bone[idx][2] };
        return v;
    }
    /* When the game has not created the skeleton, estimate from the character
     * origin. Seated vehicle origins sit on the seat, below standing height. */
    static const float standing[4] = { 1.65f, 1.48f, 1.20f, 0.88f };
    static const float crouched[4] = { 1.00f, 0.90f, 0.72f, 0.48f };
    static const float seated[4]   = { 1.15f, 0.98f, 0.80f, 0.50f };
    RR_V3 v = p->pos;
    v.y += p->inveh ? seated[group] : (p->crouch == 1 ? crouched[group] : standing[group]);
    return v;
}

static int limb_point(const RR_PLAYER* p, int group, const RR_CAMERA* cam, int width, int height,
                      RR_V3* out, int (*clear)(RR_V3, RR_V3)) {
    int start=group==5?4:8,found=0; float best=0;
    for (int side=0;side<2;++side) {
        RR_V3 a,b; float x,y;
        if (!mesh_anchor(p,start+side*2,&a) || !mesh_anchor(p,start+side*2+1,&b)) continue;
        RR_V3 mid={(a.x+b.x)*0.5f,(a.y+b.y)*0.5f,(a.z+b.z)*0.5f};
        if (!game_w2s(cam,&mid,width,height,&x,&y)) continue;
        float dx=x-width*0.5f,dy=y-height*0.5f,dist=dx*dx+dy*dy;
        if ((!found || dist<best) && (!clear || clear(cam->pos,mid))) {
            *out=mid;best=dist;found=1;
        }
    }
    return found;
}

static int rr_aim_group_clear(const RR_PLAYER* p, int group, const RR_CAMERA* cam,
                                int width, int height, RR_V3* out, int (*clear)(RR_V3, RR_V3)) {
    if (p->full_rig) return full_rig_point(p, group, cam, width, height, out, clear);
    *out = group_point(p, group);
    if (!clear || clear(cam->pos, *out)) return 1;
    if (group == RR_AIM_HEAD) {
        if (isfinite(p->head.x) && isfinite(p->head.y) && isfinite(p->head.z) && clear(cam->pos, p->head)) {
            *out = p->head;
            return 1;
        }
        if (p->inveh) {
            RR_V3 sh = { p->pos.x, p->pos.y + 1.15f, p->pos.z };
            if (clear(cam->pos, sh)) { *out = sh; return 1; }
        }
    }
    return 0;
}

int rr_aim_visible_point(const RR_PLAYER* p, int group, const RR_CAMERA* cam,
                         int width, int height, RR_V3* out, int (*clear)(RR_V3, RR_V3)) {
    if (!p || !out || (clear && !cam)) return 0;
    if (group < 0 || group >= RR_AIM_GROUP_COUNT) group = RR_AIM_HEAD;
    if (group>=RR_AIM_FACE) return p->full_rig ? full_rig_point(p,group,cam,width,height,out,clear) : 0;
    if (group>=5) return p->full_rig ? full_rig_point(p,group,cam,width,height,out,clear) : limb_point(p,group,cam,width,height,out,clear);
    if (group != 4) {
        if (rr_aim_group_clear(p, group, cam, width, height, out, clear)) return 1;
        if (clear && (group == RR_AIM_HEAD || group == RR_AIM_NECK || group == RR_AIM_CHEST)) {
            static const int fallback[] = { RR_AIM_NECK, RR_AIM_CHEST, RR_AIM_PELVIS };
            for (int f = 0; f < 3; ++f) {
                if (fallback[f] != group && rr_aim_group_clear(p, fallback[f], cam, width, height, out, clear))
                    return 1;
            }
        }
        return 0;
    }
    if (p->full_rig) return full_rig_point(p, group, cam, width, height, out, clear);
    int found = 0; float best = 0;
    for (int i = 0; i < 6; ++i) {
        RR_V3 point; float x, y;
        if (i<4) point=group_point(p,i);
        else if (!limb_point(p,i+1,cam,width,height,&point,clear)) continue;
        if (!game_w2s(cam, &point, width, height, &x, &y)) continue;
        float dx = x - width * 0.5f, dy = y - height * 0.5f;
        float d = dx*dx + dy*dy;
        if ((!found || d < best) && (i >= 4 || !clear || clear(cam->pos,point))) {
            *out = point; best = d; found = 1;
        }
    }
    return found;
}

int rr_aim_point(const RR_PLAYER* p, int group, const RR_CAMERA* cam,
                 int width, int height, RR_V3* out) {
    return rr_aim_visible_point(p,group,cam,width,height,out,0);
}

static SRWLOCK  g_active_lock = SRWLOCK_INIT;
static uint64_t g_active_addr;
static int32_t  g_active_id;
static RR_V3    g_active_point;
static int      g_active_valid;

void rr_aim_set_active(uint64_t addr, int32_t id, RR_V3 point, int valid) {
    AcquireSRWLockExclusive(&g_active_lock);
    g_active_addr = addr;
    g_active_id = id;
    g_active_point = point;
    g_active_valid = valid && addr != 0;
    ReleaseSRWLockExclusive(&g_active_lock);
}

int rr_aim_get_active(uint64_t* addr, int32_t* id, RR_V3* point) {
    AcquireSRWLockShared(&g_active_lock);
    const int valid = g_active_valid;
    if (valid) {
        if (addr) *addr = g_active_addr;
        if (id) *id = g_active_id;
        if (point) *point = g_active_point;
    }
    ReleaseSRWLockShared(&g_active_lock);
    return valid;
}

int rr_aim_trigger_check(const RR_PLAYER* players, int count, const RR_CAMERA* camera,
                         int width, int height, const BR_Config* config,
                         int (*clear)(RR_V3, RR_V3), RR_V3* out_point) {
    if (!players || !camera || !camera->valid || !config || width < 16 || height < 16) return 0;
    const float cx = width * 0.5f, cy = height * 0.5f;
    float best_dist = INFINITY;
    int hit = 0;
    for (int i = 0; i < count; ++i) {
        const RR_PLAYER* p = &players[i];
        if (!p->addr || !p->valid || p->dead || p->knocked || p->is_vehicle || p->is_loot || p->local || p->hidden_in_object)
            continue;
        if (!rr_relationship_allowed(p->relationships, config->aa_target_clan, config->aa_target_police))
            continue;
        if (config->aa_team_check && (p->relationships & RR_REL_PARTY)) continue;
        if (!isfinite(p->dist) || (config->aa_dist > 0 && p->dist > (float)config->aa_dist)) continue;
        if (p->dist >= best_dist) continue;

        RR_V3 head = p->head;
        if (p->full_rig) {
            RR_V3 hc;
            if (rr_aim_head_center(p, &hc)) head = hc;
        }
        float hx, hy, fx, fy;
        if (!game_w2s(camera, &head, width, height, &hx, &hy)) continue;
        if (config->aa_trigger_head_only) {
            const float r = fmaxf(4.0f, fminf(20.0f, 320.0f / fmaxf(p->dist, 4.0f)));
            const float dx = hx - cx, dy = hy - cy;
            if (dx * dx + dy * dy > r * r) continue;
            if (clear && !clear(camera->pos, head)) continue;
            best_dist = p->dist;
            if (out_point) *out_point = head;
            hit = 1;
        } else {
            if (!game_w2s(camera, &p->pos, width, height, &fx, &fy)) continue;
            const float bh = fmaxf(8.0f, fabsf(fy - hy));
            const float bw = bh * (p->inveh ? 0.52f : 0.42f) + fabsf(hx - fx);
            const float bx = (fx + hx - bw) * 0.5f;
            const float by = fminf(hy, fy) - 2.0f;
            if (cx < bx || cx > bx + bw || cy < by || cy > by + bh + 2.0f) continue;
            RR_V3 pt = head;
            if (clear && !clear(camera->pos, pt)) {
                if (!rr_aim_visible_point(p, RR_AIM_CLOSEST, camera, width, height, &pt, clear)) continue;
            }
            best_dist = p->dist;
            if (out_point) *out_point = pt;
            hit = 1;
        }
    }
    return hit;
}
