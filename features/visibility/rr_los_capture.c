/* rr_los_capture.c - Copy bounded static physics data into reader-owned memory.
 * Recheck source identities after reading to reject scene changes mid-capture.
 */
#include "rr_los_capture.h"
#include "memory/rr_mem.h"
#include "game/rr_unity.h"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <string.h>

#define LIMIT_NODES 1048576u
#define LIMIT_SHAPES 1048576u
#define LIMIT_HULLS 65536u

static int read_chunked(uint64_t at,void* out,size_t size) {
    if(!PL(at)||!out||!size)return 0;
    for(size_t offset=0;offset<size;) {
        size_t n=size-offset;if(n>0x10000)n=0x10000;
        if(!rr_read(at+offset,(char*)out+offset,n))return 0;
        offset+=n;
    }
    return 1;
}
static int class_has(uint64_t obj,const char* expected) {
    char name[96];return PL(obj) && u_class_name(rr_u64(obj),name,sizeof(name)) && strstr(name,expected)!=NULL;
}
/* Capture a managed array with bounded capacity. */
static void* read_array(uint64_t array,size_t stride,unsigned limit,int* count) {
    uint64_t n=0;*count=0;
    if(!PL(array)||!rr_read(array+U_ARR_LEN,&n,8)||n>limit||n>SIZE_MAX/stride)return NULL;
    if(n==0)return calloc(1,1);
    void* p=malloc((size_t)n*stride);if(!p)return NULL;
    if(!read_chunked(array+U_ARR_DATA,p,(size_t)n*stride)){free(p);return NULL;}
    *count=(int)n;return p;
}
static void* read_list_nodes(uint64_t list,size_t stride,unsigned limit,int* count,uint64_t* array_identity) {
    if(!class_has(list,"PhysicsLinkedListData"))return NULL;
    uint64_t array=rr_u64(list+0x10); if(array_identity)*array_identity=array;
    return read_array(array,stride,limit,count);
}
void rr_los_capture_free(RR_LOS_CAPTURE* c) {
    if(!c)return;
    RR_LOS_STATIC* s=&c->geometry;
    if(s->hull_data)for(int i=0;i<s->hull_data_count;++i)free(s->hull_data[i].planes);
    free(s->hull_data);free(s->hulls);free(s->capsules);free(s->triangles);free(s->boxes);free(s->bodies);free(s->nodes);free(c);
}
RR_LOS_CAPTURE* rr_los_capture_static(uint64_t data) {
    if(!class_has(data,"PhysicsData"))return NULL;
    uint64_t tree=rr_u64(data+0x18),shapes=rr_u64(data+0x20),bodies=rr_u64(data+0x28);
    if(!class_has(tree,"BVHTreeData") || !class_has(shapes,"PhysicsStaticShapesData"))return NULL;
    RR_LOS_CAPTURE* c=(RR_LOS_CAPTURE*)calloc(1,sizeof(*c));if(!c)return NULL;
    RR_LOS_STATIC* s=&c->geometry;c->physics_data=data;c->tree_identity=tree;
    uint64_t tree_array=rr_u64(tree+0x10),shape_list[5],shape_array[5]={0},body_array=0;
    s->root=rr_i32(tree+0x18);
    s->nodes=(RR_LOS_NODE*)read_array(tree_array,sizeof(*s->nodes),LIMIT_NODES,&s->node_count);
    s->bodies=(RR_LOS_BODY*)read_list_nodes(bodies,sizeof(*s->bodies),LIMIT_SHAPES,&s->body_count,&body_array);
    for(int i=0;i<5;++i)shape_list[i]=rr_u64(shapes+0x10+(uint64_t)i*8);
    s->boxes=(RR_LOS_BOX*)read_list_nodes(shape_list[0],sizeof(*s->boxes),LIMIT_SHAPES,&s->box_count,&shape_array[0]);
    s->triangles=(RR_LOS_TRI*)read_list_nodes(shape_list[1],sizeof(*s->triangles),LIMIT_SHAPES,&s->triangle_count,&shape_array[1]);
    s->capsules=(RR_LOS_CAPSULE*)read_list_nodes(shape_list[2],sizeof(*s->capsules),LIMIT_SHAPES,&s->capsule_count,&shape_array[2]);
    s->hulls=(RR_LOS_HULL*)read_list_nodes(shape_list[3],sizeof(*s->hulls),LIMIT_SHAPES,&s->hull_count,&shape_array[3]);
    int count=0;unsigned char* raw=(unsigned char*)read_list_nodes(shape_list[4],96,LIMIT_HULLS,&count,&shape_array[4]);
    if(!s->nodes||!s->bodies||!s->boxes||!s->triangles||!s->capsules||!s->hulls||!raw||
       s->root < -1||s->root>=s->node_count){free(raw);rr_los_capture_free(c);return NULL;}
    s->hull_data=(RR_LOS_HULL_DATA*)calloc(count?(size_t)count:1,sizeof(*s->hull_data));s->hull_data_count=count;
    if(!s->hull_data){free(raw);rr_los_capture_free(c);return NULL;}
    for(int i=0;i<count;++i) {
        const unsigned char* h=raw+(size_t)i*96;uint64_t planes=0;int n=0,faces=0;
        memcpy(&faces,h+8,4);memcpy(&planes,h+0x40,8);memcpy(&n,h+0x48,4);
        if(!PL(planes)||n<4||n>1024||faces!=n)continue;
        RR_LOS_PLANE* p=(RR_LOS_PLANE*)malloc((size_t)n*sizeof(*p));if(!p)continue;
        if(!read_chunked(planes,p,(size_t)n*sizeof(*p))){free(p);continue;}
        s->hull_data[i].planes=p;s->hull_data[i].count=n;
    }
    free(raw);
    /* Reject a scene or backing array that changed during capture. */
    if(rr_u64(data+0x18)!=tree || rr_u64(data+0x20)!=shapes || rr_u64(data+0x28)!=bodies ||
       rr_u64(tree+0x10)!=tree_array || rr_i32(tree+0x18)!=s->root || rr_u64(bodies+0x10)!=body_array) {
        rr_los_capture_free(c);return NULL;
    }
    for(int i=0;i<5;++i) if(rr_u64(shapes+0x10+(uint64_t)i*8)!=shape_list[i]||rr_u64(shape_list[i]+0x10)!=shape_array[i]) {
        rr_los_capture_free(c);return NULL;
    }
    return c;
}

typedef char runtime_body_size[sizeof(RR_LOS_RUNTIME_BODY)==204?1:-1];
typedef char runtime_item_size[sizeof(RR_LOS_GRID_ITEM)==40?1:-1];
typedef char runtime_sphere_size[sizeof(RR_LOS_RUNTIME_SPHERE)==32?1:-1];
typedef char runtime_box_size[sizeof(RR_LOS_RUNTIME_BOX)==28?1:-1];
typedef char runtime_rbox_size[sizeof(RR_LOS_RUNTIME_ROUNDED_BOX)==32?1:-1];
typedef char runtime_tri_size[sizeof(RR_LOS_RUNTIME_TRI)==76?1:-1];
typedef char runtime_capsule_size[sizeof(RR_LOS_RUNTIME_CAPSULE)==24?1:-1];
typedef char runtime_hull_size[sizeof(RR_LOS_RUNTIME_HULL)==20?1:-1];
typedef char runtime_compound_size[sizeof(RR_LOS_COMPOUND)==32?1:-1];
typedef char runtime_compound_item_size[sizeof(RR_LOS_COMPOUND_ITEM)==8?1:-1];
typedef char runtime_local_size[sizeof(RR_LOS_LOCAL_TRANSFORM)==28?1:-1];

void rr_los_terrain_buf_retain(RR_LOS_TERRAIN_BUF* buf) {
    if(buf)InterlockedIncrement(&buf->refs);
}
void rr_los_terrain_buf_release(RR_LOS_TERRAIN_BUF* buf) {
    if(buf && InterlockedDecrement(&buf->refs)==0) {
        free(buf->heights);free(buf->surfaces);free(buf);
    }
}

static void shapeset_free(RR_LOS_SHAPESET* ss) {
    if(!ss)return;
    if(ss->hull_data)for(int i=0;i<ss->hull_data_count;++i)free(ss->hull_data[i].planes);
    if(ss->terrains)for(int i=0;i<ss->terrain_count;++i)rr_los_terrain_buf_release(ss->terrains[i].buf);
    free(ss->spheres);free(ss->sphere_local_ids);
    free(ss->boxes);free(ss->box_local_ids);
    free(ss->rboxes);free(ss->rbox_local_ids);
    free(ss->triangles);
    free(ss->capsules);free(ss->capsule_local_ids);
    free(ss->hulls);free(ss->hull_local_ids);
    free(ss->hull_data);free(ss->terrains);
    free(ss->compounds);free(ss->compound_items);free(ss->locals);
    memset(ss,0,sizeof(*ss));
}

void rr_los_runtime_free(RR_LOS_RUNTIME* r) {
    if(!r)return;
    shapeset_free(&r->static_shapes);
    shapeset_free(&r->dynamic_shapes);
    free(r->static_nodes);free(r->static_bodies);
    free(r->dynamic_items);free(r->dynamic_active);free(r->dynamic_bodies);
    free(r);
}

typedef struct {
    uint64_t obj,field[11],arr[11],loc[11];
} SHAPESET_IDS;

static int read_shape_linked(uint64_t shapes,int slot,uint64_t off,size_t stride,unsigned limit,
                             void** nodes,int* count,int** local_ids,int* local_count,SHAPESET_IDS* ids) {
    uint64_t list=rr_u64(shapes+off);ids->field[slot]=list;
    if(!PL(list))return 1;
    if(!class_has(list,"PhysicsShapeLinkedListData"))return 0;
    uint64_t na=rr_u64(list+0x10),la=rr_u64(list+0x18);
    ids->arr[slot]=na;ids->loc[slot]=la;
    *nodes=read_array(na,stride,limit,count);
    if(!*nodes)return 0;
    if(!PL(la))return *count==0;
    *local_ids=(int*)read_array(la,sizeof(int),limit,local_count);
    return *local_ids!=NULL && *local_count>=*count;
}

static int read_plain_linked(uint64_t shapes,int slot,uint64_t off,size_t stride,unsigned limit,
                             void** nodes,int* count,SHAPESET_IDS* ids) {
    uint64_t list=rr_u64(shapes+off);ids->field[slot]=list;
    if(!PL(list))return 1;
    uint64_t na=0;
    *nodes=read_list_nodes(list,stride,limit,count,&na);
    ids->arr[slot]=na;
    return *nodes!=NULL;
}

static int verify_shapeset_ids(const SHAPESET_IDS* ids) {
    static const uint64_t offs[11]={0x18,0x20,0x28,0x30,0x38,0x40,0x48,0x50,0x58,0x60,0x68};
    static const int shape_slots[5]={0,1,2,4,5};
    for(int i=0;i<11;++i) {
        if(rr_u64(ids->obj+offs[i])!=ids->field[i])return 0;
        if(PL(ids->field[i]) && rr_u64(ids->field[i]+0x10)!=ids->arr[i])return 0;
    }
    for(int k=0;k<5;++k) {
        int slot=shape_slots[k];
        if(PL(ids->field[slot]) && rr_u64(ids->field[slot]+0x18)!=ids->loc[slot])return 0;
    }
    return 1;
}

static void mark_hull_shape(const RR_LOS_SHAPESET* ss,int hull_id,uint8_t* hull_needed) {
    if(hull_id>=0 && hull_id<ss->hull_count) {
        int hid=ss->hulls[hull_id].hull_id;
        if(hid>=0 && hid<ss->hull_data_count)hull_needed[hid]=1;
    }
}

static void mark_body_deps(const RR_LOS_SHAPESET* ss,const RR_LOS_RUNTIME_BODY* b,
                           uint8_t* hull_needed,uint8_t* terrain_needed) {
    if(!b->enabled || ((b->type&30)==4) || (b->type&32) || (b->type&128))return;
    if(b->shape==6) {
        mark_hull_shape(ss,b->id,hull_needed);
    } else if(b->shape==7) {
        if(terrain_needed && b->id>=0 && b->id<ss->terrain_count)terrain_needed[b->id]=1;
    } else if(b->shape==8 && b->id>=0 && b->id<ss->compound_count) {
        const RR_LOS_COMPOUND* comp=&ss->compounds[b->id];
        if(comp->items_count>0 && comp->items_count<=4096 && comp->items_start>=0 &&
           (int64_t)comp->items_start+comp->items_count<=ss->compound_item_count) {
            for(int k=0;k<comp->items_count;++k) {
                const RR_LOS_COMPOUND_ITEM* it=&ss->compound_items[comp->items_start+k];
                if(it->shape==6)mark_hull_shape(ss,it->id,hull_needed);
            }
        }
    }
}

static RR_LOS_TERRAIN_BUF* find_cached_terrain(RR_LOS_TERRAIN_BUF* const* cache,int cache_count,
                                               uint64_t heights_arr,uint64_t surf_arr,int nx,int nz) {
    if(!cache||cache_count<=0||!PL(heights_arr))return NULL;
    for(int i=0;i<cache_count;++i) {
        RR_LOS_TERRAIN_BUF* b=cache[i];
        if(!b || b->src_heights!=heights_arr || b->src_surfaces!=surf_arr || b->nx!=nx || b->nz!=nz)continue;
        uint64_t hlen=0;
        if(!rr_read(heights_arr+U_ARR_LEN,&hlen,8) || hlen!=(uint64_t)nx*(uint64_t)nz)return NULL;
        rr_los_terrain_buf_retain(b);
        return b;
    }
    return NULL;
}

static int capture_shapeset(uint64_t shapes,RR_LOS_SHAPESET* ss,SHAPESET_IDS* ids,
                            const RR_LOS_NODE* nodes,int node_count,
                            const RR_LOS_RUNTIME_BODY* bodies,int body_count,
                            const RR_LOS_GRID_ITEM* items,const uint8_t* item_active,int item_count,
                            RR_LOS_TERRAIN_BUF* const* terrain_cache,int terrain_cache_count,
                            int allow_terrains) {
    memset(ids,0,sizeof(*ids));ids->obj=shapes;
    if(!class_has(shapes,"PhysicsShapesData"))return 0;
    if(!read_shape_linked(shapes,0,0x18,sizeof(*ss->spheres),LIMIT_SHAPES,(void**)&ss->spheres,&ss->sphere_count,&ss->sphere_local_ids,&ss->sphere_local_count,ids))return 0;
    if(!read_shape_linked(shapes,1,0x20,sizeof(*ss->boxes),LIMIT_SHAPES,(void**)&ss->boxes,&ss->box_count,&ss->box_local_ids,&ss->box_local_count,ids))return 0;
    if(!read_shape_linked(shapes,2,0x28,sizeof(*ss->rboxes),LIMIT_SHAPES,(void**)&ss->rboxes,&ss->rbox_count,&ss->rbox_local_ids,&ss->rbox_local_count,ids))return 0;
    if(!read_plain_linked(shapes,3,0x30,sizeof(*ss->triangles),LIMIT_SHAPES,(void**)&ss->triangles,&ss->triangle_count,ids))return 0;
    if(!read_shape_linked(shapes,4,0x38,sizeof(*ss->capsules),LIMIT_SHAPES,(void**)&ss->capsules,&ss->capsule_count,&ss->capsule_local_ids,&ss->capsule_local_count,ids))return 0;
    if(!read_shape_linked(shapes,5,0x40,sizeof(*ss->hulls),LIMIT_SHAPES,(void**)&ss->hulls,&ss->hull_count,&ss->hull_local_ids,&ss->hull_local_count,ids))return 0;

    unsigned char* rawterrain=NULL;int terrain_count=0;
    if(!read_plain_linked(shapes,6,0x48,96,65536u,(void**)&rawterrain,&terrain_count,ids))return 0;
    if(!read_plain_linked(shapes,7,0x50,sizeof(*ss->compounds),LIMIT_SHAPES,(void**)&ss->compounds,&ss->compound_count,ids)){free(rawterrain);return 0;}
    unsigned char* rawhull=NULL;int hulldata_count=0;
    if(!read_plain_linked(shapes,8,0x58,96,LIMIT_HULLS,(void**)&rawhull,&hulldata_count,ids)){free(rawterrain);return 0;}
    if(!read_plain_linked(shapes,9,0x60,sizeof(*ss->locals),LIMIT_SHAPES,(void**)&ss->locals,&ss->local_count,ids)){free(rawterrain);free(rawhull);return 0;}
    if(!read_plain_linked(shapes,10,0x68,sizeof(*ss->compound_items),LIMIT_SHAPES,(void**)&ss->compound_items,&ss->compound_item_count,ids)){free(rawterrain);free(rawhull);return 0;}

    ss->hull_data=(RR_LOS_HULL_DATA*)calloc(hulldata_count?(size_t)hulldata_count:1,sizeof(*ss->hull_data));
    ss->hull_data_count=hulldata_count;
    if(!ss->hull_data){free(rawterrain);free(rawhull);return 0;}
    if(allow_terrains && terrain_count>0) {
        ss->terrains=(RR_LOS_TERRAIN*)calloc((size_t)terrain_count,sizeof(*ss->terrains));
        if(!ss->terrains){free(rawterrain);free(rawhull);return 0;}
        ss->terrain_count=terrain_count;
    }

    uint8_t* hull_needed=(uint8_t*)calloc(hulldata_count?(size_t)hulldata_count:1,1);
    uint8_t* terrain_needed=(allow_terrains && terrain_count>0)?(uint8_t*)calloc((size_t)terrain_count,1):NULL;
    if(!hull_needed || (allow_terrains && terrain_count>0 && !terrain_needed)) {
        free(hull_needed);free(terrain_needed);free(rawterrain);free(rawhull);return 0;
    }

    if(nodes && bodies) {
        for(int i=0;i<node_count;++i) {
            const RR_LOS_NODE* node=&nodes[i];
            if(node->left>=0||node->right>=0||node->body<0||node->body>=body_count)continue;
            const RR_LOS_RUNTIME_BODY* b=&bodies[node->body];
            if(b->fields[1]==i)mark_body_deps(ss,b,hull_needed,terrain_needed);
        }
    } else if(items && item_active && bodies) {
        for(int i=0;i<item_count;++i) {
            if(!item_active[i])continue;
            const RR_LOS_GRID_ITEM* item=&items[i];
            if(item->body<0||item->body>=body_count)continue;
            const RR_LOS_RUNTIME_BODY* b=&bodies[item->body];
            if(b->fields[1]==i)mark_body_deps(ss,b,hull_needed,NULL);
        }
    }

    for(int i=0;i<hulldata_count;++i) {
        if(!hull_needed[i])continue;
        const unsigned char* h=rawhull+(size_t)i*96;uint64_t planes=0;int n=0,faces=0;
        memcpy(&faces,h+8,4);memcpy(&planes,h+0x40,8);memcpy(&n,h+0x48,4);
        if(!PL(planes)||n<4||n>1024||faces!=n)continue;
        RR_LOS_PLANE* p=(RR_LOS_PLANE*)malloc((size_t)n*sizeof(*p));if(!p)continue;
        if(!read_chunked(planes,p,(size_t)n*sizeof(*p))){free(p);continue;}
        ss->hull_data[i].planes=p;ss->hull_data[i].count=n;
    }

    if(allow_terrains && terrain_count>0 && rawterrain) {
        for(int i=0;i<terrain_count;++i) {
            if(!terrain_needed[i])continue;
            const unsigned char* p=rawterrain+(size_t)i*96;RR_LOS_TERRAIN* t=&ss->terrains[i];
            uint64_t heights_arr=0,surf_arr=0,rt_surf_arr=0;
            memcpy(&t->size_x,p,4);memcpy(&t->size_z,p+4,4);memcpy(&t->nx,p+8,4);memcpy(&t->nz,p+12,4);
            memcpy(&heights_arr,p+0x18,8);memcpy(&surf_arr,p+0x28,8);
            memcpy(t->offset_min,p+0x40,12);memcpy(t->offset_max,p+0x4c,12);
            memcpy(&rt_surf_arr,p+0x58,8);
            if(t->nx<2||t->nz<2||t->nx>8192||t->nz>8192||(uint64_t)t->nx*t->nz>16777216u)continue;
            uint64_t use_surf=PL(rt_surf_arr)?rt_surf_arr:surf_arr;
            t->buf=find_cached_terrain(terrain_cache,terrain_cache_count,heights_arr,use_surf,t->nx,t->nz);
            if(t->buf)continue;
            int hcount=0;
            float* hdata=(float*)read_array(heights_arr,sizeof(float),16777216u,&hcount);
            if(!hdata || hcount!=t->nx*t->nz){free(hdata);continue;}
            RR_LOS_TERRAIN_BUF* nb=(RR_LOS_TERRAIN_BUF*)calloc(1,sizeof(*nb));
            if(!nb){free(hdata);continue;}
            nb->refs=1;nb->src_heights=heights_arr;nb->src_surfaces=use_surf;
            nb->nx=t->nx;nb->nz=t->nz;nb->heights=hdata;
            if(PL(use_surf)) {
                int sc=0;
                uint8_t* sdata=(uint8_t*)read_array(use_surf,1,16777216u,&sc);
                if(sdata && (sc==t->nx*t->nz || sc==(t->nx-1)*(t->nz-1))) {
                    nb->surfaces=sdata;nb->surf_count=sc;
                } else free(sdata);
            }
            t->buf=nb;
        }
    }

    free(hull_needed);free(terrain_needed);free(rawterrain);free(rawhull);
    return 1;
}

RR_LOS_RUNTIME* rr_los_capture_runtime(uint64_t data,RR_LOS_TERRAIN_BUF* const* terrain_cache,int terrain_cache_count) {
    if(!class_has(data,"PhysicsData"))return NULL;
    uint64_t tree=rr_u64(data+0x38),shapes=rr_u64(data+0x40),bodies=rr_u64(data+0x48);
    uint64_t grid=rr_u64(data+0x58),dynshapes=rr_u64(data+0x60),dynbodies=rr_u64(data+0x68);
    if(!class_has(tree,"BVHTreeData")||!class_has(shapes,"PhysicsShapesData")||
       !class_has(grid,"PhysicsRegularGridData")||!class_has(dynshapes,"PhysicsShapesData"))return NULL;
    RR_LOS_RUNTIME* r=(RR_LOS_RUNTIME*)calloc(1,sizeof(*r));if(!r)return NULL;
    uint64_t tree_array=rr_u64(tree+0x10),ba=0,da=0,ia=0;
    r->static_root=rr_i32(tree+0x18);
    r->static_nodes=(RR_LOS_NODE*)read_array(tree_array,sizeof(*r->static_nodes),LIMIT_NODES,&r->static_node_count);
    r->static_bodies=(RR_LOS_RUNTIME_BODY*)read_list_nodes(bodies,sizeof(*r->static_bodies),LIMIT_SHAPES,&r->static_body_count,&ba);
    r->dynamic_bodies=(RR_LOS_RUNTIME_BODY*)read_list_nodes(dynbodies,sizeof(*r->dynamic_bodies),LIMIT_SHAPES,&r->dynamic_body_count,&da);
    uint64_t items=rr_u64(grid+0x38);
    r->dynamic_items=(RR_LOS_GRID_ITEM*)read_list_nodes(items,sizeof(*r->dynamic_items),LIMIT_SHAPES,&r->dynamic_item_count,&ia);
    uint64_t itemlinks=PL(items)?rr_u64(items+0x18):0, next_array=PL(itemlinks)?rr_u64(itemlinks+0x20):0;
    int root=PL(itemlinks)?rr_i32(itemlinks+0x10):-1, active_count=PL(itemlinks)?rr_i32(itemlinks+0x28):-1, next_count=0;
    int* next=(int*)read_array(next_array,sizeof(int),LIMIT_SHAPES,&next_count);
    if(!r->static_nodes||!r->static_bodies||!r->dynamic_bodies||!class_has(itemlinks,"PhysicsLinkedListLinksData")||
       !r->dynamic_items||!next||active_count<0||active_count>r->dynamic_item_count||next_count<r->dynamic_item_count||
       r->static_root < -1||r->static_root>=r->static_node_count) { free(next);goto fail; }
    r->dynamic_active=(uint8_t*)calloc(r->dynamic_item_count?r->dynamic_item_count:1,1);
    if(!r->dynamic_active){free(next);goto fail;}
    int cursor=root,walked=0;
    while(cursor>=0 && cursor<r->dynamic_item_count && !r->dynamic_active[cursor] && walked<=active_count) {
        r->dynamic_active[cursor]=1;++walked;cursor=next[cursor];
    }
    free(next);
    if(cursor!=-1 || walked!=active_count)goto fail;

    SHAPESET_IDS static_ids,dyn_ids;
    if(!capture_shapeset(shapes,&r->static_shapes,&static_ids,
                         r->static_nodes,r->static_node_count,
                         r->static_bodies,r->static_body_count,
                         NULL,NULL,0,terrain_cache,terrain_cache_count,1))goto fail;
    if(!capture_shapeset(dynshapes,&r->dynamic_shapes,&dyn_ids,
                         NULL,0,r->dynamic_bodies,r->dynamic_body_count,
                         r->dynamic_items,r->dynamic_active,r->dynamic_item_count,
                         NULL,0,0))goto fail;

    if(rr_u64(data+0x38)!=tree||rr_u64(data+0x40)!=shapes||rr_u64(data+0x48)!=bodies||
       rr_u64(data+0x58)!=grid||rr_u64(data+0x60)!=dynshapes||rr_u64(data+0x68)!=dynbodies||
       rr_u64(tree+0x10)!=tree_array||rr_i32(tree+0x18)!=r->static_root||
       rr_u64(bodies+0x10)!=ba||rr_u64(dynbodies+0x10)!=da||
       rr_u64(grid+0x38)!=items||rr_u64(items+0x10)!=ia||rr_u64(items+0x18)!=itemlinks||
       rr_u64(itemlinks+0x20)!=next_array||rr_i32(itemlinks+0x10)!=root||rr_i32(itemlinks+0x28)!=active_count||
       !verify_shapeset_ids(&static_ids)||!verify_shapeset_ids(&dyn_ids))goto fail;
    return r;
fail: rr_los_runtime_free(r);return NULL;
}
