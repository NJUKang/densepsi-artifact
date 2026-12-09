#pragma once
// [Rebuttal, Nov 2026] Debug-only HE noise audit added during the rebuttal.
// Active only when AUDIT_DIR is set: reports the noise budget of each SparsePSI
// response stage and trial-floods it. The provided scripts never set AUDIT_DIR,
// and SparsePSI_PermuteShare refuses to run with it.
#include <bit>
#include <sstream>
#include <cstdlib>
#include <seal/seal.h>
#include <seal/util/ntt.h>
#include <boost/multiprecision/cpp_int.hpp>
#include <openssl/rand.h>
#include <chrono>
#include <fstream>
#include <random>
#include <iostream>
#include <numeric>

inline double audit_ms(std::chrono::steady_clock::time_point t){
    return std::chrono::duration<double,std::milli>(std::chrono::steady_clock::now()-t).count();
}
inline size_t audit_bytes(const seal::Ciphertext& ct){
    std::stringstream s;return ct.save(s,seal::compr_mode_type::none);
}
inline void audit_flood(seal::Ciphertext& ct,const seal::SEALContext& ctx,
                        const seal::PublicKey& pk,unsigned width){
    using boost::multiprecision::cpp_int;
    auto cd=ctx.get_context_data(ct.parms_id());auto& mods=cd->parms().coeff_modulus();
    size_t d=cd->parms().poly_modulus_degree(),stride=(width+7)/8;
    seal::Encryptor enc(ctx,pk);seal::Ciphertext zero;enc.encrypt_zero(ct.parms_id(),zero);
    zero.correction_factor()=ct.correction_factor();
    std::vector<unsigned char> buf(d*stride);if(RAND_bytes(buf.data(),buf.size())!=1)throw std::runtime_error("RNG");
    std::vector<cpp_int> a(d);cpp_int mask=(cpp_int(1)<<width)-1,half=cpp_int(1)<<(width-1);
    for(size_t i=0;i<d;++i){cpp_int v=0;for(size_t k=0;k<stride;++k)v=(v<<8)+buf[i*stride+k];a[i]=((v&mask)-half)*cd->parms().plain_modulus().value();}
    std::vector<uint64_t> r(d);
    for(size_t j=0;j<mods.size();++j){uint64_t q=mods[j].value();for(size_t i=0;i<d;++i){cpp_int v=a[i]%q;if(v<0)v+=q;r[i]=v.convert_to<uint64_t>();}
        seal::util::ntt_negacyclic_harvey(r.data(),cd->small_ntt_tables()[j]);auto dest=zero.data(0)+j*d;
        for(size_t i=0;i<d;++i){auto v=dest[i]+r[i];dest[i]=v>=q?v-q:v;}
    }
    seal::Evaluator(ctx).add_inplace(ct,zero);
}
inline std::vector<uint64_t> audit_decode(const seal::Ciphertext& ct,const seal::SEALContext& ctx,const seal::SecretKey& sk){
    seal::Plaintext p;seal::Decryptor(ctx,sk).decrypt(ct,p);std::vector<uint64_t> a;seal::BatchEncoder(ctx).decode(p,a);return a;
}
inline void audit_report(const std::string& label,const seal::Ciphertext& ct,const seal::SEALContext& ctx,
                         const seal::SecretKey& sk,const seal::PublicKey& pk,bool try_flood){
    auto cd=ctx.get_context_data(ct.parms_id());unsigned d=cd->parms().poly_modulus_degree();
    int q=cd->total_coeff_modulus_bit_count(),t=cd->parms().plain_modulus().bit_count();
    int budget=seal::Decryptor(ctx,sk).invariant_noise_budget(ct);
    std::cout<<"NOISE_AUDIT label="<<label<<" D="<<d<<" logq="<<q<<" budget="<<budget<<" bytes="<<audit_bytes(ct);
    // Conditional engineering trial: observed noise size is NOT a bound over valid inputs.
    int shift=40+std::bit_width(4*d-1u)+4;
    int width=q-budget-t+shift;
    std::cout<<" growth_target="<<shift<<" sample_width="<<width;
    if(!try_flood){std::cout<<" flood=not_requested\n";return;}
    if(width>=q-t-3 || width<1){std::cout<<" flood=insufficient_headroom\n";return;}
    auto wanted=audit_decode(ct,ctx,sk);seal::Ciphertext test=ct;auto start=std::chrono::steady_clock::now();
    audit_flood(test,ctx,pk,width);double ms=audit_ms(start);
    auto got=audit_decode(test,ctx,sk);if(got!=wanted)throw std::runtime_error("flooding changed decoded plaintext");
    std::cout<<" flood=pass post_budget="<<seal::Decryptor(ctx,sk).invariant_noise_budget(test)
             <<" flood_ms="<<ms<<" exact_slots="<<got.size()<<"\n";
}
inline void audit_lookup_stages(const seal::Ciphertext& final,const seal::SEALContext& ctx,
                                const seal::SecretKey& sk,const seal::PublicKey& pk){
    const char* dir=std::getenv("AUDIT_DIR");if(!dir)return;
    static unsigned seq=0;std::ifstream f(std::string(dir)+"/pre-"+std::to_string(seq++)+".ct",std::ios::binary);
    seal::Ciphertext z;z.load(ctx,f);
    audit_report("original_multiplicative_response",final,ctx,sk,pk,true);
    audit_report("lookup_difference",z,ctx,sk,pk,false);
    auto d=ctx.key_context_data()->parms().poly_modulus_degree();
    auto t=ctx.key_context_data()->parms().plain_modulus().value();
    std::mt19937_64 rng(93483+seq);std::uniform_int_distribution<uint64_t> uniform(0,t-1);
    std::vector<uint64_t> s(d);for(auto& x:s)x=uniform(rng);
    seal::Plaintext plain;seal::BatchEncoder(ctx).encode(s,plain);seal::Ciphertext u=z;
    seal::Evaluator(ctx).add_plain_inplace(u,plain);
    auto dz=audit_decode(z,ctx,sk),du=audit_decode(u,ctx,sk);
    for(size_t i=0;i<d;++i)if(du[i]!=(dz[i]+s[i])%t)throw std::runtime_error("additive response mismatch");
    audit_report("permute_share_first_response",u,ctx,sk,pk,true);
}
