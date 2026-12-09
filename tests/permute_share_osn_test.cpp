// [Rebuttal, Nov 2026] Test added during the rebuttal: one OSN party; run by
// scripts/check_extensions.py, which checks the two parties' shares.
#include "osn.h"
#include <fstream>
int main(int argc,char** argv){
    ps::require(argc==5,"test-osn server|client n port output");bool server=std::string(argv[1])=="server";
    auto result=ps::osn(server,"127.0.0.1",std::stoi(argv[3]),std::stoul(argv[2]));
    // Test-only share export to independently validate the two-process OSN.
    // The production PSI executable does not export shares.
    std::ofstream f(argv[4],std::ios::binary);
    if(server){f.write((char*)result.a.data(),result.a.size()*8);f.write((char*)result.c.data(),result.c.size()*8);}
    else{f.write((char*)result.pi0.data(),result.pi0.size()*4);f.write((char*)result.v.data(),result.v.size()*8);}
    std::cout<<"OSN switches="<<result.switches<<" wall_ms="<<result.wall_ms<<" base_ms="<<result.base_ms<<" extension_ms="<<result.extension_ms
             <<" sent="<<result.sent<<" received="<<result.received<<"\n";
}
