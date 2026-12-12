// SparsePSI driver: Cuckoo-based compression (Section 5) with the
// oblivious-alignment output phase.
//
// The oblivious-alignment output phase uses a fresh oblivious switching network
// (OSN) with IKNP OT, additive masking of the lookup, and response flooding
// sized from public noise bounds. The two parties run as separate
// processes; the SparsePSI lookup functions come from psi_common.h. No
// plaintext shares or keys are exported.
//
// Command line (the same flags as DensePSI where they apply):
//   SparsePSI -S|-C -A ADDR -P PORT -s NX -c NY [-n INTERSECTION] [-j THREADS]
//             [--source-bitlen LOG2_N] [--sparse-public-seed-file PATH]
// The HE connection uses PORT and the OSN uses PORT+1. NX and NY must be
// powers of two with 2^18 <= NX <= 2^28 and 2^10 <= NY <= 2^12. The validated
// parameters are fixed: epsilon = 0.2, D = b = 16384, k = 2, h = 2; the
// options -e, -p, -h, and -w are accepted only with these values.
#include "psi_common.h"
#include <bit>
#include "osn.h"
#include <netinet/tcp.h>
#include <map>

struct Wire {
    int fd;bool server;uint64_t sent=0,received=0;
    std::map<std::string,uint64_t> payload;
    void send(const void* p,size_t n){ps::require(send_all(fd,p,n)==ssize_t(n),"send");sent+=n;}
    void receive(void* p,size_t n){ps::require(recv_all(fd,p,n)==ssize_t(n),"receive");received+=n;}
    void barrier(){char x=1;if(server){receive(&x,1);send(&x,1);}else{send(&x,1);receive(&x,1);}}
    void send_blob(std::string_view s,const std::string& name){uint64_t n=s.size();send(&n,8);send(s.data(),n);payload[name]+=n;}
    std::string blob(const std::string& name){uint64_t n=0;receive(&n,8);ps::require(n<(uint64_t(1)<<32),"oversized blob");std::string s(n,'\0');receive(s.data(),n);payload[name]+=n;return s;}
    template<class T>void send_vec(const std::vector<T>& v,const std::string& name){send_blob(std::string_view((const char*)v.data(),v.size()*sizeof(T)),name);}
    template<class T>std::vector<T> vec(const std::string& name,size_t n){auto s=blob(name);ps::require(s.size()==n*sizeof(T),"vector size");std::vector<T> v(n);std::memcpy(v.data(),s.data(),s.size());return v;}
    // SEAL objects use the build's default compression (PSI_SEAL_COMPRESSION),
    // as in DensePSI and DensePSI+.
    void send_ct(const seal::Ciphertext& ct,const std::string& name){std::stringstream s;ct.save(s);send_blob(s.str(),name);}
    seal::Ciphertext ct(const seal::SEALContext& context,const std::string& name){std::stringstream s(blob(name));seal::Ciphertext c;c.load(context,s);return c;}
};

namespace {
size_t exact_log2(size_t value,const char* what){
    ps::require(value>0&&(value&(value-1))==0,(std::string(what)+" must be a power of two").c_str());
    return size_t(std::countr_zero(value));
}
void require_fixed(const char* name,double value,double expected){
    ps::require(value==expected,(std::string(name)+" is fixed to the validated value "+std::to_string(expected)).c_str());
}
} // namespace

int main(int argc,char** argv)try{
    bool server=false,client_role=false;std::string address="127.0.0.1",seed_file;
    uint16_t port=9998;size_t NX=0,NYarg=0,I=103;int threads=32;uint32_t source_bitlen=64;
    static option options[]={
        {"server",no_argument,nullptr,'S'},{"client",no_argument,nullptr,'C'},
        {"address",required_argument,nullptr,'A'},{"port",required_argument,nullptr,'P'},
        {"server-neles",required_argument,nullptr,'s'},{"client-neles",required_argument,nullptr,'c'},
        {"intersection",required_argument,nullptr,'n'},{"threads",required_argument,nullptr,'j'},
        {"epsilon",required_argument,nullptr,'e'},{"poly-degree",required_argument,nullptr,'p'},
        {"nhashfuns",required_argument,nullptr,'h'},{"hamming-weight",required_argument,nullptr,'w'},
        {"source-bitlen",required_argument,nullptr,1001},
        {"sparse-public-seed-file",required_argument,nullptr,1002},{nullptr,0,nullptr,0}};
    for(int opt;(opt=getopt_long(argc,argv,"SCA:P:s:c:n:j:e:p:h:w:",options,nullptr))!=-1;){
        switch(opt){
            case 'S':server=true;break;
            case 'C':client_role=true;break;
            case 'A':address=optarg;break;
            case 'P':port=uint16_t(std::stoul(optarg));break;
            case 's':NX=std::stoul(optarg);break;
            case 'c':NYarg=std::stoul(optarg);break;
            case 'n':I=std::stoul(optarg);break;
            case 'j':threads=std::stoi(optarg);break;
            case 'e':require_fixed("epsilon",std::stod(optarg),0.2);break;
            case 'p':require_fixed("poly-degree",std::stod(optarg),16384);break;
            case 'h':require_fixed("nhashfuns",std::stod(optarg),2);break;
            case 'w':require_fixed("hamming-weight",std::stod(optarg),2);break;
            case 1001:source_bitlen=uint32_t(std::stoul(optarg));break;
            case 1002:seed_file=optarg;break;
            default:
                std::cerr<<"usage: SparsePSI -S|-C -A ADDR -P PORT -s NX -c NY [-n INTERSECTION] [-j THREADS]\n"
                           "                 [--source-bitlen LOG2_N] [--sparse-public-seed-file PATH]\n";
                return 2;
        }
    }
    ps::require(server!=client_role,"choose exactly one of -S and -C");
    ps::require(NX>0&&NYarg>0,"-s and -c are required");
    size_t x=exact_log2(NX,"-s"),y=exact_log2(NYarg,"-c");
    ps::require(x>=18&&x<=28&&y>=10&&y<=12&&I<=NYarg,"supported profile: 2^18 <= NX <= 2^28, 2^10 <= NY <= 2^12, intersection <= NY");
    ps::require(threads>0,"-j must be positive");
    ps::require(source_bitlen>x&&source_bitlen<=64,"--source-bitlen must exceed log2(NX) and be at most 64");
    ps::require(!std::getenv("AUDIT_DIR"),"debug share/ciphertext exports must be disabled");
    omp_set_num_threads(threads);std::cout<<std::unitbuf<<std::setprecision(10);
    auto params=create_psi_params({.inbitlen=x+1,.addrbitlen=14,.outbitlen=x-12,.nhashfuns=2,
        .server_neles=size_t(1)<<x,.client_neles=size_t(1)<<y,.epsilon=0.2,.hamming_weight=2,.poly_modulus_degree=16384});
    const size_t D=16384,n=3*D,NY=params.client_neles;
    ps::BoundPlan plan(params.context,params.row_size,params.col_size);
    ps::require(plan.fits(plan.lookup,plan.first_width)&&plan.fits(plan.aggregation,plan.final_width),"public 40-bit flooding bound does not fit this modulus chain");
    // Synthetic input creation and context construction are outside protocol timing.
    auto data=generate_random_longlong(server?0:params.server_neles-I,
        server?params.server_neles:params.server_neles-I+NY,source_bitlen);
    const char* host=address.c_str();
    int fd;
    std::cout<<"PS_READY role="<<(server?"server":"client")<<"\n";
    if(server){int listener=create_server_socket(host,port);fd=accept(listener,nullptr,nullptr);close(listener);}
    else fd=create_client_socket(host,port);
    ps::require(fd>=0,"HE connection");int one=1;setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof(one));
    Wire wire{fd,server};wire.barrier();wire.sent=wire.received=0;
    auto offline_start=ps::Clock::now();ps::Rng rng;
    sparse_public_seed seed{};seal::PublicKey pk;std::unique_ptr<client_ctx> client;server_ctx srv;
    double table_ms=0,key_ms=0,permutation_ms=0,lookup_ms=0,flood_ms=0,aggregate_ms=0,route_ms=0,query_ms=0;
    if(server){
        sparse_csprng srng;
        if(!seed_file.empty()&&std::filesystem::exists(seed_file))seed=load_sparse_public_seed_file(seed_file);
        else{seed=generate_sparse_public_seed(srng);if(!seed_file.empty())write_sparse_public_seed_file(seed_file,serialize_sparse_public_seed(seed));}
        auto seed_wire=serialize_sparse_public_seed(seed);wire.send_blob(std::string_view((char*)seed_wire.data(),seed_wire.size()),"seed");
    }else{
        auto seed_wire=wire.blob("seed");std::vector<uint8_t> seed_bytes(seed_wire.begin(),seed_wire.end());
        seed=deserialize_sparse_public_seed(seed_bytes);
        // With --sparse-public-seed-file the client checks the received seed
        // against an existing file, or saves it for a later replay.
        if(!seed_file.empty()){
            if(std::filesystem::exists(seed_file))
                ps::require(read_sparse_public_seed_file(seed_file)==seed_bytes,"received public seed differs from --sparse-public-seed-file");
            else write_sparse_public_seed_file(seed_file,seed_bytes);
        }
        auto begin=ps::Clock::now();seal::KeyGenerator kg(params.context);auto serial_pk=kg.create_public_key();
        std::stringstream pkbytes;serial_pk.save(pkbytes);pk.load(params.context,pkbytes);
        client=std::make_unique<client_ctx>(client_ctx{.secret_key=kg.secret_key(),.public_key=pk,.relin_keys=kg.create_relin_keys()});
        key_ms=ps::ms(begin);wire.send_blob(pkbytes.str(),"public_key");
    }
    auto prep=ps::Clock::now();
    install_sparse_downstream_permutations(params.hs,generate_sparse_downstream_permutations(
        uint32_t(1)<<params.outbitlen,D/2,seed.downstream_permutation_seed));
    permutation_ms=ps::ms(prep);
    if(server){
        auto begin=ps::Clock::now();auto compression=universe_compress(data,(uint32_t(1)<<params.inbitlen)-1,seed);
        srv=prepare_server(params,compression.hashes,compression.fingerprints);table_ms=ps::ms(begin);
        std::vector<uint64_t>().swap(data);std::vector<uint16_t>().swap(params.hs.downstream_permutations);params.hs.permutation_bucket_count=0;
        std::stringstream pkbytes(wire.blob("public_key"));pk.load(params.context,pkbytes);
    }
    std::cout<<"PREPARED role="<<(server?"server":"client")<<" key_ms="<<key_ms<<" table_ms="<<table_ms<<" permutation_ms="<<permutation_ms<<"\n";
    wire.barrier();auto osn=ps::osn(server,host,port+1,n);
    wire.barrier();double offline_ms=ps::ms(offline_start);
    uint64_t offline_sent=wire.sent+osn.sent,offline_received=wire.received+osn.received;
    wire.sent=wire.received=0;auto online_start=ps::Clock::now();
    psi_analysis analysis={0};seal::Evaluator evaluator(params.context);seal::BatchEncoder encoder(params.context);
    std::vector<int> budgets;size_t matches=0;
    if(server){
        auto sigma=wire.vec<uint16_t>("sigma",n);std::vector<std::string> queries;
        for(int e=0;e<3;++e)queries.push_back(wire.blob("query"));
        auto s=rng.fields(n);std::vector<seal::Ciphertext> response;
        for(int e=0;e<3;++e){
            std::vector<uint64_t> block(s.begin()+e*D,s.begin()+(e+1)*D);std::stringstream query(queries[e]);
            auto begin=ps::Clock::now();auto res=server_compute_psi(srv,params,query,analysis,e==0,&block);lookup_ms+=ps::ms(begin);
            seal::Ciphertext ct;ct.load(params.context,res.stream);
            ps::require(ct.correction_factor()==plan.output_factor,"lookup output factor");
            flood_ms+=ps::flood(ct,params.context,pk,plan.first_width);response.push_back(std::move(ct));
            std::cout<<"LOOKUP_DONE execution="<<e<<" total_lookup_ms="<<lookup_ms<<" total_flood_ms="<<flood_ms<<"\n";
        }
        for(auto& ct:response)wire.send_ct(ct,"masked_lookup");
        std::vector<uint64_t> w(n);for(size_t i=0;i<n;++i){ps::require(sigma[i]<n,"sigma range");w[i]=ps::sub(s[sigma[i]],osn.a[i]);}wire.send_vec(w,"w");
        std::vector<seal::Ciphertext> z;for(int j=0;j<3;++j)z.push_back(wire.ct(params.context,"alpha"));
        auto begin=ps::Clock::now();seal::Plaintext pt;
        for(int j=0;j<3;++j){std::vector<uint64_t> block(D,0);std::copy_n(osn.c.begin()+j*NY,NY,block.begin());encoder.encode(block,pt);evaluator.sub_plain_inplace(z[j],pt);}
        seal::Ciphertext product;evaluator.multiply(z[0],z[1],product);evaluator.relinearize_inplace(product,srv.relin_keys);evaluator.mod_switch_to_next_inplace(product);
        evaluator.mod_switch_to_inplace(z[2],product.parms_id());evaluator.multiply_inplace(product,z[2]);evaluator.relinearize_inplace(product,srv.relin_keys);evaluator.mod_switch_to_next_inplace(product);
        std::vector<uint64_t> rho(D,0);for(size_t i=0;i<NY;++i)rho[i]=rng.below(ps::prime-1)+1;encoder.encode(rho,pt);evaluator.multiply_plain_inplace(product,pt);
        aggregate_ms=ps::ms(begin);flood_ms+=ps::flood(product,params.context,pk,plan.final_width);wire.send_ct(product,"output");
        uint8_t okay=0;wire.receive(&okay,1);ps::require(okay==1,"client correctness failed");matches=I;
    }else{
        auto begin=ps::Clock::now();auto candidates=construct_query_candidates(data,(uint32_t(1)<<params.inbitlen)-1,seed);
        ps::require(candidates.size()==3*NY,"candidate count");for(size_t i=0;i<candidates.size();++i)candidates[i].index=i;
        auto routing=route_sparse_query_candidates(params.hs,candidates,3);
        std::vector<uint32_t> pi(n,UINT32_MAX);std::vector<bool> used(n,false);
        for(size_t e=0;e<3;++e)for(size_t bin=0;bin<D;++bin){auto& entry=routing.execution_tables[e][bin];if(entry.value!=DUMMY){auto id=entry.data.index;ps::require(id<3*NY,"candidate id");auto dst=(id%3)*NY+id/3;ps::require(pi[dst]==UINT32_MAX,"duplicate candidate");pi[dst]=e*D+bin;used[e*D+bin]=true;}}
        size_t next=0;for(size_t i=0;i<3*NY;++i)ps::require(pi[i]!=UINT32_MAX,"missing candidate");
        for(size_t i=3*NY;i<n;++i){while(used[next])++next;pi[i]=next++;}
        std::vector<uint32_t> inv(n);for(size_t i=0;i<n;++i)inv[osn.pi0[i]]=i;
        std::vector<uint16_t> sigma(n);for(size_t i=0;i<n;++i)sigma[i]=pi[inv[i]];
        route_ms=ps::ms(begin);wire.send_vec(sigma,"sigma");
        begin=ps::Clock::now();for(int e=0;e<3;++e){auto req=client_make_request(*client,params,analysis,{}, {},routing.execution_tables[e],e==0,plan.fp_factor);wire.send_blob(req.stream.str(),"query");}query_ms=ps::ms(begin);
        seal::Decryptor decryptor(params.context,client->secret_key);seal::Plaintext pt;std::vector<uint64_t> u(n),block;
        for(int e=0;e<3;++e){auto ct=wire.ct(params.context,"masked_lookup");budgets.push_back(decryptor.invariant_noise_budget(ct));ps::require(budgets.back()>0,"flooded lookup noise exhausted");decryptor.decrypt(ct,pt);encoder.decode(pt,block);std::copy_n(block.begin(),D,u.begin()+e*D);}
        auto w=wire.vec<uint64_t>("w",n);seal::Encryptor encryptor(params.context,client->secret_key);
        for(size_t j=0;j<3;++j){block.assign(D,0);for(size_t i=0;i<NY;++i){auto k=j*NY+i;block[i]=ps::sub(ps::sub(u[pi[k]],w[osn.pi0[k]]),osn.v[k]);}
            encoder.encode(block,pt);std::stringstream bytes;encryptor.encrypt_symmetric(pt).save(bytes);wire.send_blob(bytes.str(),"alpha");}
        auto ct=wire.ct(params.context,"output");budgets.push_back(decryptor.invariant_noise_budget(ct));ps::require(budgets.back()>0,"aggregate noise exhausted");decryptor.decrypt(ct,pt);encoder.decode(pt,block);
        size_t errors=0;for(size_t i=0;i<NY;++i){bool match=block[i]==0;matches+=match;errors+=match!=(i<I);}uint8_t okay=errors==0;wire.send(&okay,1);ps::require(okay,"membership output mismatch");
    }
    double online_ms=ps::ms(online_start);
    if(!server)std::cout<<"intersection_count = "<<matches<<"/"<<I<<"\n";
    std::cout<<"PS_METRICS role="<<(server?"server":"client")<<" nx_exp="<<x<<" ny_exp="<<y<<" matches="<<matches
        <<" offline_ms="<<offline_ms<<" online_ms="<<online_ms<<" total_ms="<<offline_ms+online_ms
        <<" offline_sent="<<offline_sent<<" offline_received="<<offline_received<<" online_sent="<<wire.sent<<" online_received="<<wire.received
        <<" osn_ms="<<osn.wall_ms<<" osn_base_ms="<<osn.base_ms<<" osn_extension_ms="<<osn.extension_ms
        <<" osn_sent="<<osn.sent<<" osn_received="<<osn.received<<" base_sent="<<osn.base_sent<<" base_received="<<osn.base_received
        <<" key_ms="<<key_ms<<" table_ms="<<table_ms<<" permutation_ms="<<permutation_ms<<" lookup_ms="<<lookup_ms<<" flood_ms="<<flood_ms
        <<" aggregate_ms="<<aggregate_ms<<" route_ms="<<route_ms<<" query_ms="<<query_ms<<" relin_bytes="<<analysis.req_relin_size<<"\n";
    for(auto& [name,bytes]:wire.payload)std::cout<<"PAYLOAD name="<<name<<" bytes="<<bytes<<"\n";
    if(!server){std::cout<<"FINAL_NOISE_BUDGETS";for(auto b:budgets)std::cout<<" "<<b;std::cout<<"\n";}
    close(fd);return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<"\n";return 1;}
