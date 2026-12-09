#pragma once
// [Rebuttal, Nov 2026] PermuteShare, added during the rebuttal: two-party
// oblivious switching network (OSN) over the Waksman network, using ABY's
// IKNP OT extension. The client holds the permutation, the server the masks.
#include "waksman.h"
#include <ENCRYPTO_utils/socket.h>
#include <ENCRYPTO_utils/rcvthread.h>
#include <ENCRYPTO_utils/sndthread.h>
#include <ENCRYPTO_utils/crypto/crypto.h>
#include <ENCRYPTO_utils/cbitvector.h>
#include <ot/iknp-ot-ext-snd.h>
#include <ot/iknp-ot-ext-rec.h>
#include <ot/xormasking.h>
#include <thread>

namespace ps {
struct OsnResult {
    std::vector<uint64_t> a,c,v;std::vector<uint32_t> pi0;
    double wall_ms=0,base_ms=0,extension_ms=0,local_ms=0;
    uint64_t sent=0,received=0,base_sent=0,base_received=0;
    size_t switches=0;
};
inline OsnResult osn(bool server,const std::string& host,uint16_t port,uint32_t n,unsigned threads=4){
    auto start=Clock::now();OsnResult result;Rng rng;
    if(!server)result.pi0=rng.permutation(n);
    Waksman net(n,server?nullptr:&result.pi0);result.switches=net.gates.size();
    auto count=net.gates.size();CBitVector x0(count*128),x1(count*128),choices(count),received(count*128);
    std::vector<uint64_t> mask;
    if(server){
        mask=rng.fields(net.wires);result.a.assign(mask.begin(),mask.begin()+n);result.c.resize(n);
        for(size_t i=0;i<n;++i)result.c[i]=mask[net.outputs[i]];
        for(size_t i=0;i<count;++i){auto g=net.gates[i];uint64_t a0[2]={sub(mask[g.x],mask[g.u]),sub(mask[g.y],mask[g.v])};
            uint64_t a1[2]={sub(mask[g.y],mask[g.u]),sub(mask[g.x],mask[g.v])};
            std::memcpy(x0.GetArr()+16*i,a0,16);std::memcpy(x1.GetArr()+16*i,a1,16);}
    }else for(size_t i=0;i<count;++i)choices.SetBitNoMask(i,net.gates[i].swap);
    result.local_ms=ms(start);
    std::unique_ptr<CSocket> sock;
    if(server){CSocket listener;require(listener.Socket()&&listener.Bind(host,port)&&listener.Listen(),"OSN listen");sock=listener.Accept();}
    else{bool connected=false;for(unsigned attempt=0;attempt<1000&&!connected;++attempt){
        sock=std::make_unique<CSocket>();require(sock->Socket(),"OSN socket");connected=sock->Connect(host,port);
        if(!connected)std::this_thread::sleep_for(std::chrono::milliseconds(10));}
        require(connected,"OSN connect");}
    require(bool(sock),"OSN connection");
    CLock recvlock,sendlock;RcvThread rt(sock.get(),&recvlock);SndThread st(sock.get(),&sendlock);
    require(rt.Start()&&st.Start(),"OT helper threads");crypto crypt(128);XORMasking masking(128);
    auto base_start=Clock::now();
    if(server){
        // Debug verification reveals OT inputs; keep verify_ot=false.
        IKNPOTExtSnd sender(&crypt,&rt,&st,4096,false,false);sender.ComputeBaseOTs(P_FIELD);
        result.base_ms=ms(base_start);result.base_sent=sock->getSndCnt();result.base_received=sock->getRcvCnt();
        CBitVector* values[2]={&x0,&x1};auto ext=Clock::now();
        require(sender.send(count,128,2,values,Snd_OT,Rec_OT,threads,&masking),"OT send");result.extension_ms=ms(ext);
    }else{
        IKNPOTExtRec receiver(&crypt,&rt,&st,4096,false,false);receiver.ComputeBaseOTs(P_FIELD);
        result.base_ms=ms(base_start);result.base_sent=sock->getSndCnt();result.base_received=sock->getRcvCnt();
        auto ext=Clock::now();require(receiver.receive(count,128,2,&choices,&received,Snd_OT,Rec_OT,threads,&masking),"OT receive");result.extension_ms=ms(ext);
        auto local=Clock::now();std::vector<uint64_t> value(net.wires,0);
        for(size_t i=0;i<count;++i){auto g=net.gates[i];uint64_t msg[2];std::memcpy(msg,received.GetArr()+16*i,16);
            require(msg[0]<prime&&msg[1]<prime,"OT field encoding");value[g.u]=add(value[g.swap?g.y:g.x],msg[0]);value[g.v]=add(value[g.swap?g.x:g.y],msg[1]);}
        result.v.resize(n);for(size_t i=0;i<n;++i)result.v[i]=value[net.outputs[i]];result.local_ms+=ms(local);
    }
    st.stop();st.Wait();rt.Wait();result.sent=sock->getSndCnt();result.received=sock->getRcvCnt();result.wall_ms=ms(start);
    return result;
}
}
