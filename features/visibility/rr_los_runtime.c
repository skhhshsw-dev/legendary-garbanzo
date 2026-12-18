/* rr_los_runtime.c - Trace captured runtime static & dynamic physics shapes.
 * Supports all runtime shape primitives, compound vehicles, glass filtering,
 * and exact heightfield terrain triangles.
 */
#include "rr_los_capture.h"
#include <math.h>
#include <string.h>

static int compose_pose(const RR_LOS_SHAPESET* ss,const float bpos[3],const float brot[4],
                        const int* local_ids,int local_count,int shape_id,
                        float out_pos[3],float out_rot[4]) {
    if(!isfinite(bpos[0])||!isfinite(bpos[1])||!isfinite(bpos[2]))return 0;
    float x=brot[0],y=brot[1],z=brot[2],w=brot[3];
    float norm=x*x+y*y+z*z+w*w;
    if(!isfinite(norm)||norm<0.25f||norm>2.25f)return 0;
    norm=1.0f/sqrtf(norm);x*=norm;y*=norm;z*=norm;w*=norm;
    out_pos[0]=bpos[0];out_pos[1]=bpos[1];out_pos[2]=bpos[2];
    out_rot[0]=x;out_rot[1]=y;out_rot[2]=z;out_rot[3]=w;
    if(!local_ids||shape_id<0||shape_id>=local_count)return 1;
    int local=local_ids[shape_id];
    if(local<0)return 1;
    if(local>=ss->local_count)return 0;
    const RR_LOS_LOCAL_TRANSFORM* t=&ss->locals[local];
    float px=t->pos[0],py=t->pos[1],pz=t->pos[2];
    if(!isfinite(px)||!isfinite(py)||!isfinite(pz))return 0;
    float tx=2*(y*pz-z*py),ty=2*(z*px-x*pz),tz=2*(x*py-y*px);
    out_pos[0]+=px+w*tx+(y*tz-z*ty);
    out_pos[1]+=py+w*ty+(z*tx-x*tz);
    out_pos[2]+=pz+w*tz+(x*ty-y*tx);
    float a=t->rot[0],bq=t->rot[1],c=t->rot[2],d=t->rot[3];
    float rx=w*a+x*d+y*c-z*bq,ry=w*bq-x*c+y*d+z*a,rz=w*c+x*bq-y*a+z*d,rw=w*d-x*a-y*bq-z*c;
    float rn=rx*rx+ry*ry+rz*rz+rw*rw;
    if(!isfinite(rn)||rn<0.25f||rn>2.25f)return 0;
    rn=1.0f/sqrtf(rn);
    out_rot[0]=rx*rn;out_rot[1]=ry*rn;out_rot[2]=rz*rn;out_rot[3]=rw*rn;
    return 1;
}

static int body_ignored(const RR_LOS_RUNTIME_BODY* b) {
    /* IgnorePlayers (4), IgnoreQueries (32), and DisabledShots (128). */
    return !b->enabled || ((b->type&30)==4) || (b->type&32) || (b->type&128);
}

static int trace_primitive_in_set(const RR_LOS_SHAPESET* ss,const float bpos[3],const float brot[4],
                                  uint8_t shape,int id,RR_V3 start,RR_V3 end,int ignore_start_inside) {
    if(shape==0)return RR_LOS_CLEAR;
    if(shape==1) {
        if(id<0||id>=ss->sphere_count)return RR_LOS_UNKNOWN;
        const RR_LOS_RUNTIME_SPHERE* s=&ss->spheres[id];
        if(rr_los_shape_ignored(s->surface,s->hit))return RR_LOS_CLEAR;
        RR_LOS_SPHERE sp;memset(&sp,0,sizeof(sp));
        float rot[4];
        if(!compose_pose(ss,bpos,brot,ss->sphere_local_ids,ss->sphere_local_count,id,sp.center,rot))return RR_LOS_UNKNOWN;
        sp.radius=s->radius;sp.surface=s->surface;sp.hit=s->hit;
        return rr_los_sphere_segment(start,end,&sp,ignore_start_inside);
    }
    if(shape==2) {
        if(id<0||id>=ss->box_count)return RR_LOS_UNKNOWN;
        const RR_LOS_RUNTIME_BOX* b=&ss->boxes[id];
        if(rr_los_shape_ignored(b->surface,b->hit))return RR_LOS_CLEAR;
        RR_LOS_BOX box;memset(&box,0,sizeof(box));
        if(!compose_pose(ss,bpos,brot,ss->box_local_ids,ss->box_local_count,id,box.pos,box.rot))return RR_LOS_UNKNOWN;
        box.width=b->width;box.height=b->height;box.length=b->length;
        box.surface=b->surface;box.hit=b->hit;
        return rr_los_box_segment_ex(start,end,&box,ignore_start_inside);
    }
    if(shape==3) {
        if(id<0||id>=ss->rbox_count)return RR_LOS_UNKNOWN;
        const RR_LOS_RUNTIME_ROUNDED_BOX* rb=&ss->rboxes[id];
        if(rr_los_shape_ignored(rb->surface,rb->hit))return RR_LOS_CLEAR;
        RR_LOS_BOX box;memset(&box,0,sizeof(box));
        if(!compose_pose(ss,bpos,brot,ss->rbox_local_ids,ss->rbox_local_count,id,box.pos,box.rot))return RR_LOS_UNKNOWN;
        box.width=rb->width;box.height=rb->height;box.length=rb->length;
        box.surface=rb->surface;box.hit=rb->hit;
        return rr_los_box_segment_ex(start,end,&box,ignore_start_inside);
    }
    if(shape==4) {
        if(id<0||id>=ss->triangle_count)return RR_LOS_UNKNOWN;
        const RR_LOS_RUNTIME_TRI* tr=&ss->triangles[id];
        if(rr_los_shape_ignored(tr->surface,tr->hit))return RR_LOS_CLEAR;
        if(tr->aabb_min[0]<=tr->aabb_max[0] && tr->aabb_min[1]<=tr->aabb_max[1] && tr->aabb_min[2]<=tr->aabb_max[2]) {
            int ov=rr_los_aabb_segment(start,end,tr->aabb_min,tr->aabb_max);
            if(ov==RR_LOS_CLEAR)return RR_LOS_CLEAR;
        }
        RR_LOS_TRI tri;memcpy(&tri,tr,sizeof(tri));
        return rr_los_triangle_segment(start,end,&tri);
    }
    if(shape==5) {
        if(id<0||id>=ss->capsule_count)return RR_LOS_UNKNOWN;
        const RR_LOS_RUNTIME_CAPSULE* c=&ss->capsules[id];
        if(rr_los_shape_ignored(c->surface,c->hit))return RR_LOS_CLEAR;
        RR_LOS_CAPSULE cap;memset(&cap,0,sizeof(cap));
        if(!compose_pose(ss,bpos,brot,ss->capsule_local_ids,ss->capsule_local_count,id,cap.pos,cap.rot))return RR_LOS_UNKNOWN;
        float x=cap.rot[0],y=cap.rot[1],z=cap.rot[2],w=cap.rot[3];
        cap.up[0]=2.0f*(x*y-w*z);
        cap.up[1]=1.0f-2.0f*(x*x+z*z);
        cap.up[2]=2.0f*(y*z+w*x);
        cap.length=c->length;cap.radius=c->radius;cap.surface=c->surface;cap.hit=c->hit;
        return rr_los_capsule_segment_ex(start,end,&cap,ignore_start_inside);
    }
    if(shape==6) {
        if(id<0||id>=ss->hull_count)return RR_LOS_UNKNOWN;
        const RR_LOS_RUNTIME_HULL* rh=&ss->hulls[id];
        if(rr_los_shape_ignored(rh->surface,rh->hit))return RR_LOS_CLEAR;
        if(rh->hull_id<0||rh->hull_id>=ss->hull_data_count)return RR_LOS_UNKNOWN;
        RR_LOS_HULL h;memset(&h,0,sizeof(h));
        if(!compose_pose(ss,bpos,brot,ss->hull_local_ids,ss->hull_local_count,id,h.pos,h.rot))return RR_LOS_UNKNOWN;
        h.hull=rh->hull_id;h.surface=rh->surface;h.hit=rh->hit;
        return rr_los_hull_segment_ex(start,end,&h,&ss->hull_data[rh->hull_id],ignore_start_inside);
    }
    return RR_LOS_UNKNOWN;
}

static int trace_body_shapes(const RR_LOS_SHAPESET* ss,const RR_LOS_RUNTIME_BODY* b,
                             RR_V3 start,RR_V3 end,int ignore_start_inside) {
    if(b->shape!=8)return trace_primitive_in_set(ss,b->pos,b->rot,b->shape,b->id,start,end,ignore_start_inside);
    if(b->id<0||b->id>=ss->compound_count)return RR_LOS_UNKNOWN;
    const RR_LOS_COMPOUND* comp=&ss->compounds[b->id];
    if(comp->items_count==0)return RR_LOS_CLEAR;
    if(comp->items_count<0||comp->items_count>4096||comp->items_start<0||
       (int64_t)comp->items_start+comp->items_count>ss->compound_item_count)return RR_LOS_UNKNOWN;
    if(comp->size[0]>0.01f && comp->size[1]>0.01f && comp->size[2]>0.01f &&
       isfinite(comp->center[0]) && isfinite(comp->center[1]) && isfinite(comp->center[2])) {
        float x=b->rot[0],y=b->rot[1],z=b->rot[2],w=b->rot[3];
        float norm=x*x+y*y+z*z+w*w;
        if(isfinite(norm) && norm>=0.25f && norm<=2.25f) {
            norm=1.0f/sqrtf(norm);x*=norm;y*=norm;z*=norm;w*=norm;
            float cx=comp->center[0],cy=comp->center[1],cz=comp->center[2];
            float tx=2*(y*cz-z*cy),ty=2*(z*cx-x*cz),tz=2*(x*cy-y*cx);
            RR_LOS_BOX bounds;memset(&bounds,0,sizeof(bounds));
            bounds.pos[0]=b->pos[0]+cx+w*tx+(y*tz-z*ty);
            bounds.pos[1]=b->pos[1]+cy+w*ty+(z*tx-x*tz);
            bounds.pos[2]=b->pos[2]+cz+w*tz+(x*ty-y*tx);
            bounds.rot[0]=x;bounds.rot[1]=y;bounds.rot[2]=z;bounds.rot[3]=w;
            bounds.width=comp->size[0]+0.15f;bounds.height=comp->size[1]+0.15f;bounds.length=comp->size[2]+0.15f;
            if(rr_los_box_segment_ex(start,end,&bounds,0)==RR_LOS_CLEAR)return RR_LOS_CLEAR;
        }
    }
    int uncertain=0;
    for(int k=0;k<comp->items_count;++k) {
        const RR_LOS_COMPOUND_ITEM* it=&ss->compound_items[comp->items_start+k];
        if(it->shape==7||it->shape==8){uncertain=1;continue;}
        int hit=trace_primitive_in_set(ss,b->pos,b->rot,it->shape,it->id,start,end,ignore_start_inside);
        if(hit==RR_LOS_BLOCKED)return RR_LOS_BLOCKED;
        if(hit==RR_LOS_UNKNOWN)uncertain=1;
    }
    return uncertain?RR_LOS_UNKNOWN:RR_LOS_CLEAR;
}

static int terrain_cell_hit(const RR_LOS_TERRAIN_BUF* buf,float ox,float oy,float oz,
                            float sx,float sz,int nx,int nz,int ix,int iz,RR_V3 a,RR_V3 z,
                            float min_ray_y) {
    if(buf->surfaces) {
        uint8_t s=0;
        if(buf->surf_count==(nx-1)*(nz-1))s=buf->surfaces[(size_t)iz*(nx-1)+ix];
        else if(buf->surf_count==nx*nz)s=buf->surfaces[(size_t)iz*nx+ix];
        if(rr_los_shape_ignored(s,0))return RR_LOS_CLEAR;
    }
    const float* h=buf->heights;
    float h00=h[(size_t)iz*nx+ix],h10=h[(size_t)iz*nx+ix+1];
    float h01=h[(size_t)(iz+1)*nx+ix],h11=h[(size_t)(iz+1)*nx+ix+1];
    if(!isfinite(h00)||!isfinite(h10)||!isfinite(h01)||!isfinite(h11))return RR_LOS_UNKNOWN;
    float maxh=h00;
    if(h10>maxh)maxh=h10;if(h01>maxh)maxh=h01;if(h11>maxh)maxh=h11;
    if(min_ray_y>oy+maxh+0.05f)return RR_LOS_CLEAR;
    float x0=ox+ix*sx,x1=ox+(ix+1)*sx,z0=oz+iz*sz,z1=oz+(iz+1)*sz;
    RR_LOS_TRI t0={{x0,oy+h00,z0},{x1,oy+h11,z1},{x1,oy+h10,z0},0,{0},0,0,0};
    RR_LOS_TRI t1={{x0,oy+h00,z0},{x0,oy+h01,z1},{x1,oy+h11,z1},0,{0},0,0,0};
    int r0=rr_los_triangle_segment(a,z,&t0);
    if(r0!=RR_LOS_CLEAR)return r0;
    return rr_los_triangle_segment(a,z,&t1);
}

static int terrain_trace(const RR_LOS_NODE* node,const RR_LOS_RUNTIME_BODY* b,
                         const RR_LOS_TERRAIN* t,RR_V3 a,RR_V3 z) {
    if(!t||!t->buf||!t->buf->heights||t->nx<2||t->nz<2||
       !isfinite(t->size_x)||!isfinite(t->size_z)||t->size_x<=0||t->size_z<=0)return RR_LOS_UNKNOWN;
    float ox=b->pos[0]+t->offset_min[0],oy=b->pos[1],oz=b->pos[2]+t->offset_min[2];
    if(!isfinite(ox)||!isfinite(oy)||!isfinite(oz)||fabsf(node->min[0]-ox)>2.0f||fabsf(node->min[2]-oz)>2.0f||
       fabsf(node->max[0]-(ox+t->size_x))>2.0f||fabsf(node->max[2]-(oz+t->size_z))>2.0f)return RR_LOS_UNKNOWN;
    float dx=z.x-a.x,dz=z.z-a.z,dy=z.y-a.y,enter=0,exit=1;
    float base[2]={a.x,a.z},dir[2]={dx,dz},lo[2]={ox,oz},hi[2]={ox+t->size_x,oz+t->size_z};
    for(int k=0;k<2;++k) {
        if(fabsf(dir[k])<1e-8f){if(base[k]<lo[k]||base[k]>hi[k])return RR_LOS_CLEAR;continue;}
        float u=(lo[k]-base[k])/dir[k],v=(hi[k]-base[k])/dir[k];if(u>v){float q=u;u=v;v=q;}
        if(u>enter)enter=u;if(v<exit)exit=v;if(enter>exit)return RR_LOS_CLEAR;
    }
    if(enter<0)enter=0;if(exit>1)exit=1;if(enter>exit)return RR_LOS_CLEAR;
    float sx=t->size_x/(t->nx-1),sz=t->size_z/(t->nz-1);
    float px=a.x+enter*dx,pz=a.z+enter*dz;
    int ix=(int)floorf((px-ox)/sx),iz=(int)floorf((pz-oz)/sz);
    if(ix<0)ix=0;if(iz<0)iz=0;if(ix>=t->nx-1)ix=t->nx-2;if(iz>=t->nz-1)iz=t->nz-2;
    int stepx=fabsf(dx)<1e-8f?0:(dx>0?1:-1),stepz=fabsf(dz)<1e-8f?0:(dz>0?1:-1);
    if(!stepx && !stepz) {
        float y0=a.y+enter*dy,y1=a.y+exit*dy;
        return terrain_cell_hit(t->buf,ox,oy,oz,sx,sz,t->nx,t->nz,ix,iz,a,z,fminf(y0,y1));
    }
    float cur=enter;
    int max_steps=t->nx+t->nz+16;
    for(int steps=0;steps<max_steps && cur<=exit+1e-6f;++steps) {
        if(ix<0||ix>=t->nx-1||iz<0||iz>=t->nz-1)return cur>=exit-1e-5f?RR_LOS_CLEAR:RR_LOS_UNKNOWN;
        float tx=1e30f,tz=1e30f,next=exit;
        if(stepx){float edge=ox+(stepx>0?ix+1:ix)*sx,tt=(edge-a.x)/dx;if(tt>=cur-1e-6f){tx=tt;if(tt<next)next=tt;}}
        if(stepz){float edge=oz+(stepz>0?iz+1:iz)*sz,tt=(edge-a.z)/dz;if(tt>=cur-1e-6f){tz=tt;if(tt<next)next=tt;}}
        float y0=a.y+cur*dy,y1=a.y+next*dy;
        if(!isfinite(y0)||!isfinite(y1))return RR_LOS_UNKNOWN;
        int chit=terrain_cell_hit(t->buf,ox,oy,oz,sx,sz,t->nx,t->nz,ix,iz,a,z,fminf(y0,y1));
        if(chit!=RR_LOS_CLEAR)return chit;
        if(next>=exit-1e-6f)return RR_LOS_CLEAR;
        int advance_x=(stepx && tx<=next+1e-5f),advance_z=(stepz && tz<=next+1e-5f);
        if(!advance_x&&!advance_z)return RR_LOS_UNKNOWN;
        if(advance_x)ix+=stepx;if(advance_z)iz+=stepz;cur=next;
    }
    return RR_LOS_UNKNOWN;
}

int rr_los_runtime_trace(const RR_LOS_RUNTIME* r,RR_V3 start,RR_V3 end) {
    if(!r||!r->static_nodes||!r->static_bodies||!r->dynamic_items||!r->dynamic_active||!r->dynamic_bodies||
       r->static_root < -1||r->static_root>=r->static_node_count)return RR_LOS_UNKNOWN;
    if(!isfinite(start.x)||!isfinite(start.y)||!isfinite(start.z)||
       !isfinite(end.x)||!isfinite(end.y)||!isfinite(end.z))return RR_LOS_UNKNOWN;
    int stack[256],n=0,visited=0,uncertain=0;
    if(r->static_root>=0)stack[n++]=r->static_root;
    while(n) {
        int index=stack[--n];if(index<0||index>=r->static_node_count||++visited>r->static_node_count)return RR_LOS_UNKNOWN;
        const RR_LOS_NODE* node=&r->static_nodes[index];int overlap=rr_los_aabb_segment(start,end,node->min,node->max);
        if(overlap==RR_LOS_UNKNOWN)return RR_LOS_UNKNOWN;
        if(overlap==RR_LOS_CLEAR)continue;
        if(node->left<0 && node->right<0) {
            if(node->body<0||node->body>=r->static_body_count){uncertain=1;continue;}
            const RR_LOS_RUNTIME_BODY* b=&r->static_bodies[node->body];
            if(b->fields[1]!=index){uncertain=1;continue;} /* SpatialStructId at 0x0c */
            if(body_ignored(b))continue;
            int hit=RR_LOS_UNKNOWN;
            if(b->shape==7) {
                if(b->id>=0 && b->id<r->static_shapes.terrain_count)
                    hit=terrain_trace(node,b,&r->static_shapes.terrains[b->id],start,end);
            } else {
                hit=trace_body_shapes(&r->static_shapes,b,start,end,0);
            }
            if(hit==RR_LOS_BLOCKED)return RR_LOS_BLOCKED;
            if(hit==RR_LOS_UNKNOWN)uncertain=1;
        } else {
            if(node->left<0||node->right<0||n>253)return RR_LOS_UNKNOWN;
            stack[n++]=node->left;stack[n++]=node->right;
        }
    }
    for(int i=0;i<r->dynamic_item_count;++i) {
        const RR_LOS_GRID_ITEM* item=&r->dynamic_items[i];if(!r->dynamic_active[i])continue;
        int overlap=rr_los_aabb_segment(start,end,item->min,item->max);
        if(overlap==RR_LOS_UNKNOWN)return RR_LOS_UNKNOWN;
        if(overlap==RR_LOS_CLEAR)continue;
        if(item->body<0||item->body>=r->dynamic_body_count){uncertain=1;continue;}
        const RR_LOS_RUNTIME_BODY* b=&r->dynamic_bodies[item->body];
        if(b->fields[1]!=i){uncertain=1;continue;}
        if(body_ignored(b))continue;
        /* Dynamic bodies include vehicles and moving objects; do not block if start is enclosed inside one. */
        int hit=(b->shape==7)?RR_LOS_CLEAR:trace_body_shapes(&r->dynamic_shapes,b,start,end,1);
        if(hit==RR_LOS_BLOCKED)return RR_LOS_BLOCKED;
        if(hit==RR_LOS_UNKNOWN)uncertain=1;
    }
    return uncertain?RR_LOS_UNKNOWN:RR_LOS_CLEAR;
}
