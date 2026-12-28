#include <stdio.h>
#include <stdint.h>
int main(void){
  uint32_t d32=0x80000001u; int64_t sd=-5; uint64_t d64=0x8000000000000001ull;
  uint32_t o32; uint64_t o64; int div=0;
  const char* ops32[]={"slw(LSH)","srw(RSH)","sraw(ARSH)"};
  for(unsigned s=0;s<=70;s++){
    uint32_t a=s;
    // LSH32
    asm("slw %0,%1,%2":"=r"(o32):"r"(d32),"r"(a));
    uint32_t i=(uint32_t)d32<<(s&31);
    if(o32!=i){printf("LSH32 s=%u hw=%08x interp=%08x DIVERGE\n",s,o32,i);div++;}
    // RSH32
    asm("srw %0,%1,%2":"=r"(o32):"r"(d32),"r"(a));
    i=(uint32_t)d32>>(s&31);
    if(o32!=i){printf("RSH32 s=%u hw=%08x interp=%08x DIVERGE\n",s,o32,i);div++;}
    // ARSH32
    asm("sraw %0,%1,%2":"=r"(o32):"r"(d32),"r"(a));
    i=(uint32_t)((int32_t)d32>>(s&31));
    if(o32!=i){printf("ARSH32 s=%u hw=%08x interp=%08x DIVERGE\n",s,o32,i);div++;}
    // LSH64
    asm("sld %0,%1,%2":"=r"(o64):"r"(d64),"r"(a));
    uint64_t i64=d64<<(s&63);
    if(o64!=i64){printf("LSH64 s=%u DIVERGE hw=%016llx interp=%016llx\n",s,(unsigned long long)o64,(unsigned long long)i64);div++;}
    // RSH64
    asm("srd %0,%1,%2":"=r"(o64):"r"(d64),"r"(a));
    i64=d64>>(s&63);
    if(o64!=i64){printf("RSH64 s=%u DIVERGE\n",s);div++;}
    // ARSH64
    int64_t os;
    asm("srad %0,%1,%2":"=r"(os):"r"(sd),"r"(a));
    int64_t i64s=sd>>(s&63);
    if(os!=i64s){printf("ARSH64 s=%u DIVERGE hw=%lld interp=%lld\n",s,(long long)os,(long long)i64s);div++;}
  }
  printf("total divergences: %d\n",div);
  // spotlight
  asm("slw %0,%1,%2":"=r"(o32):"r"((uint32_t)1),"r"((uint32_t)32));
  printf("slw(1,32)=%u  BPF-interp(1<<(32&31))=%u\n",o32,1u<<(32&31));
  return 0;
}