#pragma once
// [Rebuttal, Nov 2026] Circuit privacy for DensePSI / DensePSI+ responses,
// added during the rebuttal. With REBUTTAL_CP=1 the server floods its response
// with noise whose width is derived from a public worst-case bound on the
// response noise (cp::Plan), so the flooding never depends on secret data.
#include "permute_share/flood.h"
#include <cstdlib>

namespace cp {
using ps::Big;
struct Plan {
    size_t D;uint64_t t;std::vector<uint64_t> q;Big P,B,BR,Q;
    unsigned width=0;bool intermediate_ok=true;
    Big rounding()const{return Big(t)*(D+1);}
    Big modulus(size_t l)const{Big x=1;for(size_t j=0;j<l;++j)x*=q[j];return x;}
    Big ks(size_t l)const{Big s=0;for(size_t j=0;j<l;++j)s+=q[j]-1;return ps::ceil_div(Big(t)*D*21*s,P)+rounding();}
    Big step(const Big& b,size_t l)const{return ps::ceil_div(b,q[l-1])+rounding();}
    void check(const Big& b,size_t l){intermediate_ok&=2*b<modulus(l);}
    bool fits()const{return intermediate_ok&&2*(B+BR+Big(t)*(Big(1)<<(width-1)))<Q;}
    Plan(const seal::SEALContext& ctx,size_t rows,size_t cols,size_t h,bool packed){
#ifdef SEAL_USE_GAUSSIAN_NOISE
        throw std::runtime_error("public bound requires SEAL CBD sampler");
#endif
        ps::require(h&&(h&(h-1))==0,"only power-of-two weights audited");
        ps::require(ctx.parameters_set(),"invalid HE parameters");
        D=ctx.key_context_data()->parms().poly_modulus_degree();t=ctx.key_context_data()->parms().plain_modulus().value();
        for(auto m:ctx.key_context_data()->parms().coeff_modulus())q.push_back(m.value());P=q.back();
        size_t l=q.size()-1;Big selector=Big(21)*t+t/2;
        for(size_t w=1;w<h;w*=2){ps::require(l>1,"selector chain too short");Big b=Big(D)*selector*selector+ks(l);check(b,l);selector=step(b,l--);check(selector,l);}
        Big first=selector*D*(t/2)*cols;check(first,l);
        Big product=Big(D)*first*selector+ks(l);check(product,l);ps::require(l>1,"contraction chain too short");
        B=step(product,l--)*rows;if(packed)B*=Big(D)*(t/2);check(B,l);
        BR=Big(t)*21*(2*D+1);Q=modulus(l);
        Big E=ps::ceil_div(B+t/2+BR,Big(t));width=ps::ceil_log2(E)+40+ps::ceil_log2(Big(D))+2;
        std::cout<<"CP_PLAN D="<<D<<" t="<<t<<" h="<<h<<" packed="<<packed<<" rows="<<rows<<" cols="<<cols
            <<" effective_bound_log2="<<ps::log2big(B)<<" qout_bits="<<ps::ceil_log2(Q)<<" noise_width="<<width
            <<" intermediate_ok="<<intermediate_ok<<" fits="<<fits()<<" statistical_target=40 slack=2\n";
        std::cout<<"CP_BOUND_EXACT phase="<<B<<" rerandomization="<<BR<<" modulus="<<Q<<"\n";
    }
};
inline double flood(seal::Ciphertext& ct,const seal::SEALContext& ctx,const seal::PublicKey& pk,const Plan& plan){
    ps::require(plan.fits(),"public circuit-privacy bound does not fit");auto begin=ps::Clock::now();
    auto cd=ctx.get_context_data(ct.parms_id());auto& mods=cd->parms().coeff_modulus();size_t D=plan.D;
    Big actual_Q=1;for(auto m:mods)actual_Q*=m.value();ps::require(actual_Q==plan.Q,"unexpected output modulus level");
    seal::Ciphertext zero;seal::util::encrypt_zero_asymmetric(pk,ctx,ct.parms_id(),true,zero);zero.correction_factor()=ct.correction_factor();
    size_t stride=(plan.width+7)/8;std::vector<unsigned char> bytes(D*stride);ps::require(RAND_bytes(bytes.data(),bytes.size())==1,"flood RNG");
    Big mask=(Big(1)<<plan.width)-1,half=Big(1)<<(plan.width-1);std::vector<Big> noise(D);
    for(size_t i=0;i<D;++i){Big v=0;for(size_t k=0;k<stride;++k)v=(v<<8)+bytes[i*stride+k];noise[i]=((v&mask)-half)*plan.t;}
    std::vector<uint64_t> r(D);
    for(size_t j=0;j<mods.size();++j){auto q=mods[j].value();for(size_t i=0;i<D;++i){Big v=noise[i]%q;if(v<0)v+=q;r[i]=v.convert_to<uint64_t>();}
        seal::util::ntt_negacyclic_harvey(r.data(),cd->small_ntt_tables()[j]);for(size_t i=0;i<D;++i){uint64_t v=zero.data(0)[j*D+i]+r[i];zero.data(0)[j*D+i]=v>=q?v-q:v;}}
    seal::Evaluator(ctx).add_inplace(ct,zero);return ps::ms(begin);
}
}
