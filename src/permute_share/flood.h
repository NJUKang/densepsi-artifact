#pragma once
// [Rebuttal, Nov 2026] PermuteShare, added during the rebuttal: public noise
// bounds for every SparsePSI response stage (BoundPlan), response flooding,
// and the scaled seeded fingerprint encryption.
#include "ps_common.h"
#include <seal/seal.h>
#include <seal/util/rlwe.h>
#include <seal/util/ntt.h>
#include <seal/util/rns.h>
#include <boost/multiprecision/cpp_int.hpp>
#include <cmath>
#include <sstream>

namespace ps {
using Big=boost::multiprecision::cpp_int;
inline Big ceil_div(const Big& a,const Big& b){return (a+b-1)/b;}
inline unsigned ceil_log2(const Big& a){require(a>0,"log bound");return a==1?0:boost::multiprecision::msb(Big(a-1))+1;}
inline double log2big(const Big& a){return std::log2(a.convert_to<long double>());}
struct BoundPlan {
    size_t d,rows,cols;std::vector<uint64_t> q;Big t,p,Qout;
    Big fresh,selector,contraction,lookup,aggregation,rerandomization;
    unsigned first_width,final_width;uint64_t fp_factor,output_factor;
    // Bounds concern the centered integer lift of c0+c1*s, including the message.
    Big rounding()const{return t*(d+1);}
    Big ks(size_t levels)const{Big sum=0;for(size_t j=0;j<levels;++j)sum+=q[j]-1;
        return ceil_div(t*d*21*sum,p)+rounding();}
    Big modswitch(const Big& b,size_t levels)const{return ceil_div(b,q.at(levels-1))+rounding();}
    Big modulus(size_t levels)const{Big v=1;for(size_t i=0;i<levels;++i)v*=q[i];return v;}
    void check_stage(const char* name,const Big& b,size_t levels)const{
        std::cout<<"BOUND stage="<<name<<" log2_effective_bound="<<log2big(b)<<" q_bits="<<ceil_log2(modulus(levels))<<"\n";
        require(2*b<modulus(levels),"public intermediate bound exceeds centered modulus");
    }
    unsigned width(const Big& b)const{
        // Four responses, d coefficients each. Includes zero-encryption noise
        // and the canonical plaintext representative. Two extra bits of slack.
        Big error=ceil_div(b+t/2+rerandomization,t);
        return ceil_log2(error)+40+ceil_log2(Big(4)*d)+2;
    }
    bool fits(const Big& b,unsigned w)const{return 2*(b+rerandomization+t*(Big(1)<<(w-1)))<Qout;}
    BoundPlan(const seal::SEALContext& ctx,size_t r,size_t c):d(ctx.key_context_data()->parms().poly_modulus_degree()),rows(r),cols(c),t(prime){
#ifdef SEAL_USE_GAUSSIAN_NOISE
        throw std::runtime_error("This bound requires SEAL's centered binomial sampler (support [-21,21])");
#endif
        require(d==16384,"audit fixed degree");require(ctx.parameters_set(),"SEAL tc128 validation");
        require(ctx.key_context_data()->parms().plain_modulus().value()==prime,"plaintext modulus mismatch");
        for(auto m:ctx.key_context_data()->parms().coeff_modulus())q.push_back(m.value());p=q.back();
        size_t level=q.size()-1;require(level>=3,"modulus levels");
        fresh=21*t+t/2;check_stage("fresh_symmetric",fresh,level);
        Big first_product=Big(d)*fresh*fresh+ks(level);check_stage("selector_before_switch",first_product,level);
        selector=modswitch(first_product,level);check_stage("selector",selector,level-1);
        contraction=selector*d*(t/2)*cols;check_stage("first_contraction",contraction,level-1);
        Big second_product=Big(d)*contraction*selector+ks(level-1);check_stage("second_product",second_product,level-1);
        Big result=modswitch(second_product,level-1)*rows;
        Big desired=modswitch(modswitch(fresh,level),level-1);
        lookup=result+desired+t/2;check_stage("additive_response",lookup,level-2);
        Big factor=fresh+t/2;
        Big prod01=modswitch(Big(d)*factor*factor+ks(level),level);
        Big factor2=modswitch(factor,level);
        Big prod012=modswitch(Big(d)*prod01*factor2+ks(level-1),level-1);
        aggregation=prod012*d*(t/2);check_stage("masked_aggregate",aggregation,level-2);
        rerandomization=t*21*(2*d+1);Qout=modulus(level-2);
        first_width=width(lookup);final_width=width(aggregation);
        seal::Modulus tm(prime);uint64_t invlast=0,invnext=0;
        require(seal::util::try_invert_uint_mod(q[level-1],tm,invlast),"q inverse");
        require(seal::util::try_invert_uint_mod(q[level-2],tm,invnext),"q inverse");
        fp_factor=invlast;output_factor=mul(mul(invlast,invlast),invnext);
        std::cout<<"FLOOD_PLAN first_width="<<first_width<<" final_width="<<final_width
                 <<" first_fits="<<fits(lookup,first_width)<<" final_fits="<<fits(aggregation,final_width)
                 <<" response_count=4 statistical_target=40 slack_bits=2 fp_factor="<<fp_factor<<" output_factor="<<output_factor<<"\n";
        std::cout<<"BOUND_EXACT lookup="<<lookup<<" aggregate="<<aggregation<<" rerandomization="<<rerandomization<<" qout="<<Qout<<"\n";
    }
};
// A seeded symmetric query with a public BGV correction factor set at encryption.
// It encrypts the original message, not a post-encryption scalar multiplication.
inline seal::Ciphertext encrypt_scaled_seeded(const seal::Plaintext& message,uint64_t cf,const seal::SEALContext& ctx,const seal::SecretKey& sk){
    seal::Plaintext p=message;for(size_t i=0;i<p.coeff_count();++i)p[i]=mul(p[i],cf);
    seal::Evaluator ev(ctx);ev.transform_to_ntt_inplace(p,ctx.first_parms_id());
    seal::Ciphertext ct;seal::util::encrypt_zero_symmetric(sk,ctx,ctx.first_parms_id(),true,true,ct);
    const auto& cd=*ctx.first_context_data();size_t d=cd.parms().poly_modulus_degree();
    for(size_t j=0;j<cd.parms().coeff_modulus().size();++j){auto q=cd.parms().coeff_modulus()[j].value();
        for(size_t i=0;i<d;++i){auto k=j*d+i;uint64_t x=ct.data(0)[k]+p[k];ct.data(0)[k]=x>=q?x-q:x;}}
    ct.correction_factor()=cf;return ct;
}
inline double flood(seal::Ciphertext& ct,const seal::SEALContext& ctx,const seal::PublicKey& pk,unsigned width){
    auto start=Clock::now();auto cd=ctx.get_context_data(ct.parms_id());auto& mods=cd->parms().coeff_modulus();
    size_t d=cd->parms().poly_modulus_degree(),stride=(width+7)/8;
    require(width>0&&width<=512,"flood width");
    seal::Ciphertext zero;seal::util::encrypt_zero_asymmetric(pk,ctx,ct.parms_id(),true,zero);
    zero.correction_factor()=ct.correction_factor();
    std::vector<unsigned char> bytes(d*stride);require(RAND_bytes(bytes.data(),bytes.size())==1,"flood RNG");
    Big mask=(Big(1)<<width)-1,half=Big(1)<<(width-1);std::vector<Big> noise(d);
    for(size_t i=0;i<d;++i){Big v=0;for(size_t k=0;k<stride;++k)v=(v<<8)+bytes[i*stride+k];noise[i]=((v&mask)-half)*prime;}
    std::vector<uint64_t> r(d);
    for(size_t j=0;j<mods.size();++j){uint64_t q=mods[j].value();for(size_t i=0;i<d;++i){Big v=noise[i]%q;if(v<0)v+=q;r[i]=v.convert_to<uint64_t>();}
        seal::util::ntt_negacyclic_harvey(r.data(),cd->small_ntt_tables()[j]);auto dest=zero.data(0)+j*d;
        for(size_t i=0;i<d;++i){uint64_t v=dest[i]+r[i];dest[i]=v>=q?v-q:v;}}
    seal::Evaluator(ctx).add_inplace(ct,zero);return ms(start);
}
inline Big effective_norm(const seal::Ciphertext& ct,const seal::SEALContext& ctx,const seal::SecretKey& sk){
    require(ct.size()==2&&ct.is_ntt_form(),"norm ciphertext");auto cd=ctx.get_context_data(ct.parms_id());size_t d=cd->parms().poly_modulus_degree(),l=cd->parms().coeff_modulus().size();
    std::vector<uint64_t> v(d*l);Big Q=1;
    for(size_t j=0;j<l;++j){uint64_t q=cd->parms().coeff_modulus()[j].value();Q*=q;
        for(size_t i=0;i<d;++i){auto k=j*d+i;v[k]=(uint64_t(__uint128_t(ct.data(1)[k])*sk.data()[k]%q)+ct.data(0)[k])%q;}
        seal::util::inverse_ntt_negacyclic_harvey(v.data()+j*d,cd->small_ntt_tables()[j]);}
    cd->rns_tool()->base_q()->compose_array(v.data(),d,seal::MemoryManager::GetPool());Big max=0;
    for(size_t i=0;i<d;++i){Big x=0;for(size_t j=l;j-->0;)x=(x<<64)+v[i*l+j];if(x>Q/2)x=Q-x;if(x>max)max=x;}return max;
}
}
