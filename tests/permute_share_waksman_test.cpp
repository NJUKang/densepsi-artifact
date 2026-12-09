// [Rebuttal, Nov 2026] Test added during the rebuttal: exhaustive and random
// Waksman routing, and masked evaluation of the network.
#include "waksman.h"
int main(){
    ps::Rng rng;size_t cases=0;
    for(unsigned n=1;n<=8;++n){std::vector<uint32_t> p(n);std::iota(p.begin(),p.end(),0);do{
        ps::Waksman net(n,&p);ps::require(net.plain_labels()==p,"exhaustive route");++cases;
    }while(std::next_permutation(p.begin(),p.end()));}
    for(unsigned n:{3,7,13,29,1024,4096,49152})for(unsigned r=0;r<10;++r){auto p=rng.permutation(n);ps::Waksman net(n,&p);
        ps::require(net.plain_labels()==p,"random route");if(n==49152)ps::require(net.gates.size()==720897,"switch count");++cases;
        auto masks=rng.fields(net.wires);std::vector<uint64_t> v(net.wires,0);
        for(auto g:net.gates){v[g.u]=ps::add(v[g.swap?g.y:g.x],ps::sub(masks[g.swap?g.y:g.x],masks[g.u]));v[g.v]=ps::add(v[g.swap?g.x:g.y],ps::sub(masks[g.swap?g.x:g.y],masks[g.v]));}
        for(unsigned i=0;i<n;++i)ps::require(ps::add(v[net.outputs[i]],masks[net.outputs[i]])==masks[p[i]],"masked network");
    }
    std::cout<<"WAKSMAN_TEST passed="<<cases<<" arbitrary_n=49152 switches=720897\n";
}
