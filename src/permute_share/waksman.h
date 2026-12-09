#pragma once
// [Rebuttal, Nov 2026] PermuteShare, added during the rebuttal: Waksman
// permutation network for arbitrary n, used by the oblivious switching network.
#include "ps_common.h"
#include <array>
#include <queue>

namespace ps {
// Pullback convention: out[i]=in[p[i]]. Topology depends only on n.
struct Waksman {
    struct Switch {uint32_t x,y,u,v;uint8_t swap;};
    uint32_t inputs,wires;std::vector<Switch> gates;std::vector<uint32_t> outputs;
    explicit Waksman(uint32_t n,const std::vector<uint32_t>* p=nullptr):inputs(n),wires(n){
        require(n>0,"empty network");std::vector<uint32_t> in(n),identity(n);std::iota(in.begin(),in.end(),0);identity=in;
        if(p){require(p->size()==n,"permutation length");auto v=*p;std::sort(v.begin(),v.end());require(v==identity,"not a permutation");}
        outputs=build(in,p?*p:identity);
    }
    std::array<uint32_t,2> gate(uint32_t a,uint32_t b,uint8_t sw){uint32_t u=wires++,v=wires++;gates.push_back({a,b,u,v,sw});return {u,v};}
    std::vector<uint32_t> build(const std::vector<uint32_t>& in,const std::vector<uint32_t>& p){
        uint32_t n=in.size();if(n==1)return in;
        uint32_t top=(n+1)/2,bot=n/2,last=(n-1)/2;
        std::vector<std::array<int,2>> adj(n,{-1,-1});
        auto edge=[&](uint32_t a,uint32_t b,int type){adj[a][type]=b;adj[b][type]=a;};
        for(uint32_t i=0;i<n/2;++i)edge(2*i,2*i+1,0);
        for(uint32_t i=0;i<last;++i)edge(p[2*i],p[2*i+1],1);
        std::vector<int8_t> color(n,-1);
        auto paint=[&](uint32_t seed,int value){
            if(color[seed]!=-1){require(color[seed]==value,"routing pin conflict");return;}
            std::queue<uint32_t> q;q.push(seed);color[seed]=value;
            while(!q.empty()){auto u=q.front();q.pop();for(int v:adj[u])if(v>=0){
                if(color[v]<0){color[v]=color[u]^1;q.push(v);}else require(color[v]!=color[u],"routing odd cycle");
            }}
        };
        if(n%2){paint(n-1,0);paint(p[n-1],0);}else{paint(p[n-2],0);paint(p[n-1],1);}
        for(uint32_t i=0;i<n;++i)if(color[i]<0)paint(i,0);
        std::vector<uint32_t> ti(top),bi(bot),tp(top),bp(bot);
        for(uint32_t i=0;i<bot;++i){auto uv=gate(in[2*i],in[2*i+1],color[2*i]);ti[i]=uv[0];bi[i]=uv[1];}
        if(n%2)ti.back()=in.back();
        for(uint32_t i=0;i<n;++i){if(color[p[i]]==0)tp[i/2]=p[i]/2;else bp[i/2]=p[i]/2;}
        auto to=build(ti,tp),bo=build(bi,bp);std::vector<uint32_t> result(n);
        for(uint32_t i=0;i<last;++i){auto uv=gate(to[i],bo[i],color[p[2*i]]);result[2*i]=uv[0];result[2*i+1]=uv[1];}
        if(n%2)result.back()=to.back();else{result[n-2]=to.back();result[n-1]=bo.back();}
        return result;
    }
    std::vector<uint32_t> plain_labels()const{
        std::vector<uint32_t> v(wires);std::iota(v.begin(),v.begin()+inputs,0);
        for(const auto& g:gates){v[g.u]=v[g.swap?g.y:g.x];v[g.v]=v[g.swap?g.x:g.y];}
        std::vector<uint32_t> out(inputs);for(size_t i=0;i<inputs;++i)out[i]=v[outputs[i]];return out;
    }
};
}
