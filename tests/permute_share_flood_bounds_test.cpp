// [Rebuttal, Nov 2026] Test added during the rebuttal: public flooding bounds
// for both SparsePSI modulus chains, and scaled seeded encryption round trips.
#include "flood.h"
int main(){
    for(int variant=0;variant<2;++variant){seal::EncryptionParameters p(seal::scheme_type::bgv);p.set_poly_modulus_degree(16384);
        auto bits=variant?std::vector<int>{60,46,53,53,53,53,60,60}:std::vector<int>{60,53,53,53,53,53,53,60};
        p.set_coeff_modulus(seal::CoeffModulus::Create(16384,bits));p.set_plain_modulus(ps::prime);seal::SEALContext ctx(p,true,seal::sec_level_type::tc128);
        std::cout<<"PROFILE rebalanced="<<variant<<" tc128="<<ctx.parameters_set()<<"\n";
        for(auto q:p.coeff_modulus())std::cout<<"PRIME "<<q.value()<<"\n";
        for(size_t row:{8,16,32,128,256}){std::cout<<"SHAPE rows="<<row<<" cols="<<row<<"\n";ps::BoundPlan bound(ctx,row,row);}
        seal::KeyGenerator kg(ctx);seal::PublicKey pk;kg.create_public_key(pk);seal::BatchEncoder encoder(ctx);seal::Evaluator ev(ctx);ps::Rng rng;
        auto values=rng.fields(16384);seal::Plaintext plain;encoder.encode(values,plain);ps::BoundPlan bound(ctx,256,256);
        auto ct=ps::encrypt_scaled_seeded(plain,bound.fp_factor,ctx,kg.secret_key());std::stringstream wire;auto bytes=ct.save(wire,seal::compr_mode_type::none);seal::Ciphertext read;read.load(ctx,wire);
        ps::require(ps::effective_norm(read,ctx,kg.secret_key())<=bound.fresh,"fresh norm bound");
        seal::Decryptor(ctx,kg.secret_key()).decrypt(read,plain);std::vector<uint64_t> decoded;encoder.decode(plain,decoded);ps::require(decoded==values,"scaled seeded roundtrip");
        std::cout<<"SCALED_SEEDED exact_slots="<<decoded.size()<<" bytes="<<bytes<<"\n";
    }
}
