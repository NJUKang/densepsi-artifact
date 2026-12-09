// [Rebuttal, Nov 2026] Test added during the rebuttal: measured noise of the
// lookup and aggregation ciphertexts stays within the public bounds before
// and after flooding, and flooding preserves every slot.
// Test-only one-process harness: secret-key norms never influence flood widths.
#define main sparse_reference_main
#include "main.cpp"
#undef main

int main()try{
    omp_set_num_threads(4);ps::Rng rng;
    for(bool balanced:{false,true}){
        if(balanced)setenv("PS_REBALANCED","1",1);else unsetenv("PS_REBALANCED");
        auto params=create_psi_params({.inbitlen=19,.addrbitlen=14,.outbitlen=6,.nhashfuns=2,
            .server_neles=1<<18,.client_neles=1<<10,.epsilon=0.2,.hamming_weight=2,.poly_modulus_degree=16384});
        auto& ctx=params.context;ps::BoundPlan bound(ctx,8,8);auto client=prepare_client(params);
        seal::Evaluator ev(ctx);seal::BatchEncoder enc(ctx);seal::Decryptor dec(ctx,client.secret_key);seal::Encryptor encryptor(ctx,client.secret_key);
        server_ctx server;server.table.resize(16384);for(auto& row:server.table)row=rng.fields(64);
        std::vector<cuckoo_hash_entry> assigned(16384);std::vector<uint64_t> expected(16384),mask=rng.fields(16384);
        for(size_t i=0;i<16384;++i){uint32_t index=i%64;uint64_t desired=ps::add(server.table[i][index],i%2);
            assigned[i]={index,{.fingerprint=desired,.index=uint32_t(i)}};
            expected[i]=ps::add(ps::sub(server.table[i][index],desired),mask[i]);}
        psi_analysis analysis={0};auto request=client_make_request(client,params,analysis,{}, {},assigned,true,bound.fp_factor);
        auto response=server_compute_psi(server,params,request.stream,analysis,true,&mask);seal::Ciphertext lookup;lookup.load(ctx,response.stream);
        auto pre=ps::effective_norm(lookup,ctx,client.secret_key);ps::require(pre<=bound.lookup,"lookup deterministic norm bound");
        auto assert_slots=[&](const seal::Ciphertext& ct,const std::vector<uint64_t>& want){seal::Plaintext pt;std::vector<uint64_t> got;dec.decrypt(ct,pt);enc.decode(pt,got);ps::require(got==want,"all-slot decryption");};
        assert_slots(lookup,expected);std::vector<uint64_t> original_c1(lookup.data(1),lookup.data(1)+lookup.poly_modulus_degree()*lookup.coeff_modulus_size());
        ps::flood(lookup,ctx,client.public_key,bound.first_width);assert_slots(lookup,expected);
        ps::require(!std::equal(original_c1.begin(),original_c1.end(),lookup.data(1)),"c1 was not rerandomized");
        ps::require(ps::effective_norm(lookup,ctx,client.secret_key)<=bound.lookup+bound.rerandomization+ps::prime*(ps::Big(1)<<(bound.first_width-1)),"flooded lookup bound");
        std::vector<seal::Ciphertext> z;std::vector<uint64_t> product(16384,1);seal::Plaintext pt;
        for(size_t j=0;j<3;++j){auto share=rng.fields(16384),alpha=rng.fields(16384);
            for(size_t i=0;i<16384;++i){uint64_t difference=i%4==j?0:rng.below(ps::prime-1)+1;product[i]=ps::mul(product[i],difference);alpha[i]=ps::add(difference,share[i]);}
            enc.encode(alpha,pt);seal::Ciphertext ct;encryptor.encrypt_symmetric(pt,ct);enc.encode(share,pt);ev.sub_plain_inplace(ct,pt);z.push_back(std::move(ct));}
        seal::Ciphertext aggregate;ev.multiply(z[0],z[1],aggregate);ev.relinearize_inplace(aggregate,server.relin_keys);ev.mod_switch_to_next_inplace(aggregate);
        ev.mod_switch_to_inplace(z[2],aggregate.parms_id());ev.multiply_inplace(aggregate,z[2]);ev.relinearize_inplace(aggregate,server.relin_keys);ev.mod_switch_to_next_inplace(aggregate);
        auto rho=rng.fields(16384);for(size_t i=0;i<16384;++i){if(rho[i]==0)rho[i]=1;product[i]=ps::mul(product[i],rho[i]);}
        enc.encode(rho,pt);ev.multiply_plain_inplace(aggregate,pt);assert_slots(aggregate,product);
        auto aggpre=ps::effective_norm(aggregate,ctx,client.secret_key);ps::require(aggpre<=bound.aggregation,"aggregate deterministic norm bound");
        ps::flood(aggregate,ctx,client.public_key,bound.final_width);assert_slots(aggregate,product);
        ps::require(ps::effective_norm(aggregate,ctx,client.secret_key)<=bound.aggregation+bound.rerandomization+ps::prime*(ps::Big(1)<<(bound.final_width-1)),"flooded aggregate bound");
        std::cout<<"HE_BOUND_TEST balanced="<<balanced<<" slots=16384 lookup_log2_norm="<<ps::log2big(pre)<<" aggregate_log2_norm="<<ps::log2big(aggpre)
            <<" lookup_post_budget="<<dec.invariant_noise_budget(lookup)<<" aggregate_post_budget="<<dec.invariant_noise_budget(aggregate)<<" PASS\n";
    }
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<"\n";return 1;}
