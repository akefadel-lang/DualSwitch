#include "dp_fast_verify_batch.h"
#include "dp_sha256_core.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void put_u64_le(uint8_t *dst, uint64_t v) { for (int i=0;i<8;i++) dst[i]=(uint8_t)(v>>(8*i)); }
static void build_pulse_msg(uint8_t out[DP_PULSE_MESSAGE_LEN], const char domain[6], const uint8_t commitment[32], uint64_t pulse_id) {
    memcpy(out, domain, 6); memcpy(out+6, commitment, 32); put_u64_le(out+38, pulse_id);
}
static void build_packet(uint64_t nonce, const dp_hmac_key_t *ka, const dp_hmac_key_t *kb, uint8_t out[DP_PACKET_LEN]) {
    uint8_t c[32], a[DP_PULSE_MESSAGE_LEN], b[DP_PULSE_MESSAGE_LEN];
    put_u64_le(out, nonce); put_u64_le(out+8, 1700000000000ULL+nonce);
    out[16]=DP_VERSION; out[17]=DP_ALGO_SUITE; memset(out+18,0x42,DP_CIPHERTEXT_FIELD_LEN);
    dp_sha256(out,18+DP_CIPHERTEXT_FIELD_LEN,c); build_pulse_msg(a,DP_DOMAIN_A,c,0); build_pulse_msg(b,DP_DOMAIN_B,c,1);
    if (dp_hmac_sha256_scalar(ka,a,sizeof(a),out+18+DP_CIPHERTEXT_FIELD_LEN)!=0) abort();
    if (dp_hmac_sha256_scalar(kb,b,sizeof(b),out+18+DP_CIPHERTEXT_FIELD_LEN+32)!=0) abort();
}
static double now_sec(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec+t.tv_nsec/1e9; }
int main(int argc,char**argv){
    size_t iters=argc>1?(size_t)strtoull(argv[1],0,10):500000;
    uint8_t kab[24]="sequential-bench-key-a-1", kbb[24]="sequential-bench-key-b-2";
    dp_hmac_key_t ka,kb; dp_hmac_key_init(&ka,kab,24); dp_hmac_key_init(&kb,kbb,24);
    _Alignas(64) uint8_t pkts[32][DP_PACKET_LEN]; const uint8_t *ptrs[32]; uint64_t nonces[32];
    for(int i=0;i<32;i++){build_packet((uint64_t)i+1,&ka,&kb,pkts[i]);ptrs[i]=pkts[i];}
    dp_fast_verifier_batch_t v; if(dp_fast_verifier_batch_init(&v,kab,24,kbb,24)!=0) return 2;
    uint32_t mask=0; for(int i=0;i<1000;i++) mask^=dp_fast_verify_batch32_mask(&v,ptrs,DP_PACKET_LEN,nonces);
    double t0=now_sec(); uint32_t acc=0;
    for(size_t i=0;i<iters;i++) acc ^= dp_fast_verify_batch32_mask(&v,ptrs,DP_PACKET_LEN,nonces);
    double dt=now_sec()-t0; double ops=(double)iters*32.0/dt;
    printf("iters=%zu seconds=%.6f ops/s=%.0f Mops/s=%.6f wire_gbps=%.6f check=%08x warm=%08x\n",iters,dt,ops,ops/1e6,ops*338*8/1e9,acc,mask);
    dp_fast_verifier_batch_free(&v); return nonces[0]==1?0:3;
}
