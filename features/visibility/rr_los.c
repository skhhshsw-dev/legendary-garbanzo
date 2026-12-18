/* rr_los.c - Background line-of-sight snapshot management.
 * Capture static and moving geometry, publish it under an SRW lock, and return
 * UNKNOWN while captures are unavailable, stale or tied to a different world.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <math.h>
#include <stdlib.h>
#include "rr_los.h"
#include "rr_los_capture.h"
#include "memory/rr_mem.h"
#include "game/rr_unity.h"
#include "game/rr_threads.h"
#include "ui/menu_bridge.h"

#define LOS_STATIC_VALID_MS  10000u
#define LOS_STATIC_RETRY_MS  1000u
#define LOS_STATIC_REFRESH_MS 5000u
#define LOS_RUNTIME_VALID_MS  1500u
#define LOS_RUNTIME_RETRY_MS  250u
#define LOS_RUNTIME_REFRESH_MS 100u

static SRWLOCK g_lock=SRWLOCK_INIT;
static RR_LOS_CAPTURE* g_static;
static RR_LOS_RUNTIME* g_runtime;
static uint64_t g_world_id,g_data_id;
static DWORD g_static_time,g_runtime_time;
static volatile LONG g_running;
static HANDLE g_thread;
static DWORD g_last_static,g_last_runtime;
#ifdef RR_INTERNAL
static RR_TIMER g_los_timer;
static volatile LONG g_los_busy;
#endif

static void clear_locked(void) {
    rr_los_capture_free(g_static);rr_los_runtime_free(g_runtime);
    g_static=NULL;g_runtime=NULL;g_world_id=g_data_id=0;g_static_time=g_runtime_time=0;
}

static int source(uint64_t* world_out,uint64_t* data_out) {
    uint64_t world=game_world_addr(),battle=0,current_battle=0;
    game_scene_debug(&battle,NULL,NULL);
    if(!PL(world)||!u_is(battle,"BattleEntitiesModel")||rr_u64(battle+0x60)!=world)return 0;
    uint64_t scene=rr_u64(battle+0x10); /* BattleEntitiesModel._physicsSceneModel */
    if(!u_is(scene,"PhysicsSceneModel"))return 0;
    uint64_t data=rr_u64(scene+0x10);
    if(!u_is(data,"PhysicsData"))return 0;
    game_scene_debug(&current_battle,NULL,NULL);
    if(world!=game_world_addr()||battle!=current_battle)return 0;
    *world_out=world;*data_out=data;return 1;
}

static int los_needed(const BR_Config* cfg) {
    int needed=((cfg->aa_on || cfg->aa_trigger) && cfg->aa_los_on) || cfg->danger_alert;
#ifdef RR_INTERNAL
    needed |= cfg->cham_vis_check && (cfg->mat_chams || cfg->vehicle_chams);
#endif
    return needed;
}

static void los_poll_step(void) {
    BR_Config* cfg=br_get();
    if(!los_needed(cfg)) { InterlockedExchange((volatile LONG*)&cfg->telem_los_state,0);return; }
    uint64_t world=0,data=0;
    if(!source(&world,&data)) { InterlockedExchange((volatile LONG*)&cfg->telem_los_state,1);return; }
    uint64_t current_tree=rr_u64(data+0x18);
    int current_root=PL(current_tree)?rr_i32(current_tree+0x18):-1;

    RR_LOS_CAPTURE* retired=NULL;
    RR_LOS_TERRAIN_BUF* tcache[64];
    int tcache_count=0;

    AcquireSRWLockExclusive(&g_lock);
    if(world!=g_world_id||data!=g_data_id) {
        clear_locked();g_world_id=world;g_data_id=data;g_last_static=g_last_runtime=0;
    }
    if(g_static && (g_static->tree_identity!=current_tree || g_static->geometry.root!=current_root)) {
        retired=g_static;g_static=NULL;g_static_time=0;g_last_static=0;
    }
    int has_static=g_static!=NULL,has_runtime=g_runtime!=NULL;
    if(g_runtime && g_runtime->static_shapes.terrains) {
        for(int i=0;i<g_runtime->static_shapes.terrain_count && tcache_count<64;++i) {
            RR_LOS_TERRAIN_BUF* b=g_runtime->static_shapes.terrains[i].buf;
            if(b){rr_los_terrain_buf_retain(b);tcache[tcache_count++]=b;}
        }
    }
    ReleaseSRWLockExclusive(&g_lock);
    rr_los_capture_free(retired);

    DWORD now=GetTickCount();
    if((!has_static && (!g_last_static || now-g_last_static>=LOS_STATIC_RETRY_MS)) ||
       (has_static && now-g_last_static>=LOS_STATIC_REFRESH_MS)) {
        g_last_static=now;
        RR_LOS_CAPTURE* candidate=rr_los_capture_static(data);
        uint64_t w2=0,d2=0;
        if(candidate && source(&w2,&d2) && world==w2 && data==d2) {
            AcquireSRWLockExclusive(&g_lock);
            if(g_world_id==world && g_data_id==data) {
                RR_LOS_CAPTURE* old=g_static;g_static=candidate;candidate=old;g_static_time=GetTickCount();
            }
            ReleaseSRWLockExclusive(&g_lock);
        }
        rr_los_capture_free(candidate);
    }

    now=GetTickCount();
    if((!has_runtime && (!g_last_runtime || now-g_last_runtime>=LOS_RUNTIME_RETRY_MS)) ||
       (has_runtime && now-g_last_runtime>=LOS_RUNTIME_REFRESH_MS)) {
        g_last_runtime=now;
        RR_LOS_RUNTIME* candidate=rr_los_capture_runtime(data,tcache,tcache_count);
        uint64_t w2=0,d2=0;
        if(candidate && source(&w2,&d2) && world==w2 && data==d2) {
            AcquireSRWLockExclusive(&g_lock);
            if(g_world_id==world && g_data_id==data) {
                RR_LOS_RUNTIME* old=g_runtime;g_runtime=candidate;candidate=old;g_runtime_time=GetTickCount();
            }
            ReleaseSRWLockExclusive(&g_lock);
        }
        rr_los_runtime_free(candidate);
    }

    for(int i=0;i<tcache_count;++i)rr_los_terrain_buf_release(tcache[i]);

    AcquireSRWLockShared(&g_lock);
    now=GetTickCount();
    int ready=g_static && g_runtime && g_world_id==world &&
              now-g_static_time<LOS_STATIC_VALID_MS && now-g_runtime_time<LOS_RUNTIME_VALID_MS;
    ReleaseSRWLockShared(&g_lock);
    InterlockedExchange((volatile LONG*)&cfg->telem_los_state,ready?2:1);
}

#ifdef RR_INTERNAL
static void WINAPI los_timer_tick(LPVOID unused) {
    (void)unused;
    if(!InterlockedCompareExchange(&g_running,0,0))return;
    if(InterlockedCompareExchange(&g_los_busy,1,0)!=0)return;
    los_poll_step();
    InterlockedExchange(&g_los_busy,0);
}

int rr_los_start(void) {
    if(InterlockedCompareExchange(&g_running,1,0)!=0)return 1;
    g_los_timer=rr_timer_start(los_timer_tick,NULL,40,40);
    if(!g_los_timer){InterlockedExchange(&g_running,0);return 0;}
    return 1;
}
void rr_los_stop(void) {
    InterlockedExchange(&g_running,0);
    if(g_los_timer){rr_timer_stop(g_los_timer);g_los_timer=NULL;}
    AcquireSRWLockExclusive(&g_lock);clear_locked();ReleaseSRWLockExclusive(&g_lock);
}
#else
static DWORD WINAPI los_worker(LPVOID unused) {
    (void)unused;
    while(InterlockedCompareExchange(&g_running,0,0)) {
        los_poll_step();
        Sleep(40);
    }
    AcquireSRWLockExclusive(&g_lock);clear_locked();ReleaseSRWLockExclusive(&g_lock);
    return 0;
}
int rr_los_start(void) {
    if(InterlockedCompareExchange(&g_running,1,0)!=0)return 1;
    g_thread=rr_thread_start(los_worker,NULL);
    if(!g_thread){InterlockedExchange(&g_running,0);return 0;}
    return 1;
}
void rr_los_stop(void) {
    InterlockedExchange(&g_running,0);
    if(g_thread){WaitForSingleObject(g_thread,5000);CloseHandle(g_thread);g_thread=NULL;}
}
#endif

static int trace_locked(RR_V3 start,RR_V3 end) {
    int a=rr_los_static_trace(&g_static->geometry,start,end);
    int b=(a==RR_LOS_BLOCKED)?RR_LOS_BLOCKED:rr_los_runtime_trace(g_runtime,start,end);
    if(b==RR_LOS_BLOCKED)return RR_LOS_BLOCKED;
    return (a==RR_LOS_CLEAR && b==RR_LOS_CLEAR)?RR_LOS_CLEAR:RR_LOS_UNKNOWN;
}

int rr_los_check(RR_V3 start,RR_V3 end) {
    int result=RR_LOS_UNKNOWN;
    AcquireSRWLockShared(&g_lock);
    DWORD now=GetTickCount();uint64_t world=game_world_addr();
    if(world && world==g_world_id && g_static && g_runtime &&
       now-g_static_time<LOS_STATIC_VALID_MS && now-g_runtime_time<LOS_RUNTIME_VALID_MS) {
        result=trace_locked(start,end);
    }
    ReleaseSRWLockShared(&g_lock);
    return result;
}

int rr_los_check_any(RR_V3 start,const RR_V3* ends,int end_count) {
    if(!ends||end_count<=0)return RR_LOS_UNKNOWN;
    int result=RR_LOS_UNKNOWN,saw_blocked=0,saw_unknown=0;
    AcquireSRWLockShared(&g_lock);
    DWORD now=GetTickCount();uint64_t world=game_world_addr();
    if(world && world==g_world_id && g_static && g_runtime &&
       now-g_static_time<LOS_STATIC_VALID_MS && now-g_runtime_time<LOS_RUNTIME_VALID_MS) {
        for(int i=0;i<end_count;++i) {
            int r=trace_locked(start,ends[i]);
            if(r==RR_LOS_CLEAR){result=RR_LOS_CLEAR;break;}
            if(r==RR_LOS_BLOCKED)saw_blocked=1;
            else saw_unknown=1;
        }
        if(result!=RR_LOS_CLEAR)result=saw_unknown?RR_LOS_UNKNOWN:(saw_blocked?RR_LOS_BLOCKED:RR_LOS_UNKNOWN);
    }
    ReleaseSRWLockShared(&g_lock);
    return result;
}

static void add_pt(RR_V3* pts,int* count,int cap,const RR_PLAYER* p,RR_V3 pt) {
    if(*count>=cap)return;
    if(!isfinite(pt.x)||!isfinite(pt.y)||!isfinite(pt.z))return;
    float dx=pt.x-p->pos.x,dy=pt.y-p->pos.y,dz=pt.z-p->pos.z;
    if(dx*dx+dy*dy+dz*dz>36.0f)return;
    for(int i=0;i<*count;++i) {
        float ex=pt.x-pts[i].x,ey=pt.y-pts[i].y,ez=pt.z-pts[i].z;
        if(ex*ex+ey*ey+ez*ez<0.0025f)return;
    }
    pts[(*count)++]=pt;
}

static void add_bone(RR_V3* pts,int* count,int cap,const RR_PLAYER* p,int idx) {
    if(idx>=0 && idx<p->nbones && idx<RR_MAX_BONES) {
        RR_V3 pt={p->bone[idx][0],p->bone[idx][1],p->bone[idx][2]};
        add_pt(pts,count,cap,p,pt);
    }
}

int rr_los_player_visible(RR_V3 start,const RR_PLAYER* player) {
    if(!player)return RR_LOS_UNKNOWN;
    RR_V3 pts[8];
    int n=0;
    add_pt(pts,&n,8,player,player->head);
    if(player->inveh && !player->mesh_bones) {
        add_pt(pts,&n,8,player,(RR_V3){player->pos.x,player->pos.y+1.15f,player->pos.z});
        add_pt(pts,&n,8,player,(RR_V3){player->pos.x,player->pos.y+0.90f,player->pos.z});
    }
    if(player->full_rig && player->nbones==RR_CHAM_BONES) {
        add_bone(pts,&n,8,player,RR_RIG_M_HEAD_2_JNT);
        add_bone(pts,&n,8,player,RR_RIG_M_NECK_JNT);
        add_bone(pts,&n,8,player,RR_RIG_M_SPINE_3_JNT);
        add_bone(pts,&n,8,player,RR_RIG_L_ARM_1_JNT);
        add_bone(pts,&n,8,player,RR_RIG_R_ARM_1_JNT);
        add_bone(pts,&n,8,player,RR_RIG_M_SPINE_1_JNT);
    } else if(player->nbones>0) {
        add_bone(pts,&n,8,player,player->bone_group[1]);
        add_bone(pts,&n,8,player,player->bone_group[2]);
        add_bone(pts,&n,8,player,player->bone_group[3]);
    }
    if(n<4) {
        const float ch=(player->inveh?0.95f:(player->crouch==1?0.72f:1.20f));
        const float pv=(player->inveh?0.65f:(player->crouch==1?0.48f:0.88f));
        add_pt(pts,&n,8,player,(RR_V3){player->pos.x,player->pos.y+ch,player->pos.z});
        add_pt(pts,&n,8,player,(RR_V3){player->pos.x,player->pos.y+pv,player->pos.z});
    }
    return rr_los_check_any(start,pts,n);
}
