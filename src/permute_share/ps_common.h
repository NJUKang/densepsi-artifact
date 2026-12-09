#pragma once
// [Rebuttal, Nov 2026] PermuteShare (SparsePSI output phase), added during the
// rebuttal: shared field arithmetic modulo the 57-bit prime and a CSPRNG.
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <numeric>
#include <stdexcept>
#include <vector>
#include <openssl/rand.h>

namespace ps {
constexpr uint64_t prime=(uint64_t(1)<<57)-(uint64_t(1)<<18)+1;
using Clock=std::chrono::steady_clock;
inline double ms(Clock::time_point t){return std::chrono::duration<double,std::milli>(Clock::now()-t).count();}
inline uint64_t add(uint64_t x,uint64_t y){auto z=x+y;return z>=prime?z-prime:z;}
inline uint64_t sub(uint64_t x,uint64_t y){return x>=y?x-y:prime-(y-x);}
inline uint64_t mul(uint64_t x,uint64_t y){return uint64_t(__uint128_t(x)*y%prime);}
inline void require(bool test,const char* message){if(!test)throw std::runtime_error(message);}
struct Rng {
    uint64_t data[4096];size_t pos=4096;
    uint64_t word(){if(pos==4096){require(RAND_bytes(reinterpret_cast<unsigned char*>(data),sizeof(data))==1,"RAND_bytes");pos=0;}return data[pos++];}
    uint64_t below(uint64_t b){require(b!=0,"RNG bound");uint64_t x,cut=-b%b;do{x=word();}while(x<cut);return x%b;}
    std::vector<uint64_t> fields(size_t n){std::vector<uint64_t> v(n);for(auto& x:v)x=below(prime);return v;}
    std::vector<uint32_t> permutation(size_t n){std::vector<uint32_t> v(n);std::iota(v.begin(),v.end(),0);for(size_t i=n;i>1;--i)std::swap(v[i-1],v[below(i)]);return v;}
};
}
