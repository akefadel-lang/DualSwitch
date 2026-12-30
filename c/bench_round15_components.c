#define _GNU_SOURCE
#include "dp_block240.h"
#include "dp_avx512_transpose.h"
#include "dp_gcm_mb.h"
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_sec(void){struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return (double)t.tv_sec + (double)t.tv_nsec*1e-9;}
static uint64_t get_u64_le_local(const uint8_t *p){uint64_t v=0; for(int i=7;i>=0;--i)v=(v<<8)|p[i]; return v;}
static void make_config(dp_b240_session_config_t *c){memset(c,0,sizeof(*c)); c->sender_id=1;c->receiver_id=2;c->session_id=3;c->aad_flags=0x3344; c->nonce_prefix[0]=0xa1;c->nonce_prefix[1]=0xb2;c->nonce_prefix[2]=0xc3;c->nonce_prefix[3]=0xd4; for(int i=0;i<32;i++){c->encryption_key[i]=(uint8_t)i;c->hmac_key_a[i]=(uint8_t)(0x20+i);c->hmac_key_b[i]=(uint8_t)(0x40+i);} }
static void bind(dp_b240_packed_batch32_t *b,uint8_t *out[32],const uint8_t *in[32]){dp_b240_packed_batch32_bind(b,out,in);} 

int main(int argc,char **argv){
 size_t iters=argc>1?(size_t)strtoull(argv[1],0,10):200000u;
 dp_b240_session_config_t cfg; dp_b240_builder_t tx; dp_b240_receiver_t rx;
 dp_b240_packed_batch32_t batch; uint8_t *packet_out[32]; const uint8_t *packet_in[32];
 uint8_t payload[32][DP_B240_PAYLOAD_LEN]; const uint8_t *payloads[32]; uint8_t plain[32][DP_B240_PAYLOAD_LEN];
 uint64_t seq[32],ts[32],nonces_out[32]; volatile uint64_t sink=0;
 make_config(&cfg); dp_gcm_mb16_set_opt_in(1); dp_avx512bw_shuffle_transpose_set_opt_in(1);
 if(dp_b240_builder_init(&tx,&cfg)||dp_b240_receiver_init(&rx,&cfg)) return 2;
 if(dp_b240_builder_set_gcm_backend(&tx,DP_B240_GCM_VAES_MB16)||dp_b240_receiver_set_gcm_backend(&rx,DP_B240_GCM_VAES_MB16)||dp_b240_receiver_set_prefilter_backend(&rx,DP_B240_PREFILTER_BATCH32)) return 3;
 if(dp_avx512bw_shuffle_transpose_enabled()) dp_b240_builder_set_signature_backend(&tx,DP_B240_SIGNATURE_FUSED_AVX512_STATE);
 bind(&batch,packet_out,packet_in);
 for(int l=0;l<32;l++){seq[l]=(uint64_t)l+1;ts[l]=1700000000000ull+(uint64_t)l;payloads[l]=payload[l];for(size_t i=0;i<DP_B240_PAYLOAD_LEN;i++)payload[l][i]=(uint8_t)(l*7+i);} 
 if(dp_b240_builder_build_batch32(&tx,seq,ts,payloads,packet_out)) return 4;

 double t0,t1; uint32_t m32=0;
 t0=now_sec(); for(size_t i=0;i<iters;i++){m32 ^= dp_fast_verify_batch32_mask(&rx.prefilter,packet_in,DP_PACKET_LEN,nonces_out);} t1=now_sec();
 printf("prefilter_pointer ns_batch=%.3f gbps=%.3f sink=%u\n",(t1-t0)*1e9/iters,(double)iters*32*DP_PACKET_LEN*8/(t1-t0)/1e9,m32);
 m32=0;t0=now_sec(); for(size_t i=0;i<iters;i++){m32 ^= dp_fast_verify_packed32_mask(&rx.prefilter,batch.wire[0],DP_PACKET_LEN,DP_PACKET_LEN,nonces_out);} t1=now_sec();
 printf("prefilter_packed  ns_batch=%.3f gbps=%.3f sink=%u\n",(t1-t0)*1e9/iters,(double)iters*32*DP_PACKET_LEN*8/(t1-t0)/1e9,m32);

 uint8_t nonce[16][12],aad[16][56]; const uint8_t *noncep[16],*aadp[16],*ctp[16],*tagp[16]; uint8_t *ptp[16];
 for(int l=0;l<16;l++){uint64_t s=get_u64_le_local(batch.wire[l]); dp_b240_build_gcm_nonce(cfg.nonce_prefix,s,nonce[l]); dp_b240_build_aad(&cfg,s,get_u64_le_local(batch.wire[l]+8),aad[l]); noncep[l]=nonce[l];aadp[l]=aad[l];ctp[l]=batch.wire[l]+18;tagp[l]=batch.wire[l]+18+DP_B240_PAYLOAD_LEN;ptp[l]=plain[l];}
 uint16_t mm=0;t0=now_sec(); for(size_t i=0;i<iters;i++){mm ^= dp_gcm_mb16_decrypt_block240_prevalidated(&rx.gcm_mb,noncep,aadp,ctp,tagp,ptp);} t1=now_sec();
 printf("gcm_generic_prebuilt ns_batch16=%.3f payload_gbps=%.3f wire_gbps=%.3f sink=%u\n",(t1-t0)*1e9/iters,(double)iters*16*DP_B240_PAYLOAD_LEN*8/(t1-t0)/1e9,(double)iters*16*DP_PACKET_LEN*8/(t1-t0)/1e9,mm);
 mm=0;t0=now_sec(); for(size_t i=0;i<iters;i++){for(int l=0;l<16;l++){uint64_t s=get_u64_le_local(batch.wire[l]);dp_b240_build_gcm_nonce(cfg.nonce_prefix,s,nonce[l]);dp_b240_build_aad(&cfg,s,get_u64_le_local(batch.wire[l]+8),aad[l]);noncep[l]=nonce[l];aadp[l]=aad[l];ctp[l]=batch.wire[l]+18;tagp[l]=batch.wire[l]+18+DP_B240_PAYLOAD_LEN;ptp[l]=plain[l];}mm ^= dp_gcm_mb16_decrypt_block240_prevalidated(&rx.gcm_mb,noncep,aadp,ctp,tagp,ptp);} t1=now_sec();
 printf("gcm_generic_staged   ns_batch16=%.3f payload_gbps=%.3f wire_gbps=%.3f sink=%u\n",(t1-t0)*1e9/iters,(double)iters*16*DP_B240_PAYLOAD_LEN*8/(t1-t0)/1e9,(double)iters*16*DP_PACKET_LEN*8/(t1-t0)/1e9,mm);
 mm=0;t0=now_sec(); for(size_t i=0;i<iters;i++){mm ^= dp_gcm_mb16_decrypt_block240_packed_trusted(&rx.gcm_mb,cfg.nonce_prefix,rx.aad_template,batch.wire[0],DP_PACKET_LEN,18,18+DP_B240_PAYLOAD_LEN,plain[0],DP_B240_PAYLOAD_LEN);} t1=now_sec();
 printf("gcm_packed           ns_batch16=%.3f payload_gbps=%.3f wire_gbps=%.3f sink=%u\n",(t1-t0)*1e9/iters,(double)iters*16*DP_B240_PAYLOAD_LEN*8/(t1-t0)/1e9,(double)iters*16*DP_PACKET_LEN*8/(t1-t0)/1e9,mm);

 dp_replay_window_t rw; if(dp_replay_window_init(&rw,DP_REPLAY_WINDOW_DEFAULT_SIZE)) return 5; uint64_t acc,rep,err; uint64_t rseq[32];
 t0=now_sec(); for(size_t i=0;i<iters;i++){uint64_t base=(uint64_t)i*32u+1u;for(int l=0;l<32;l++)rseq[l]=base+(uint64_t)l;dp_replay_window_commit_batch_owned(&rw,rseq,32,UINT32_MAX,&acc,&rep,&err);sink^=acc;} t1=now_sec();
 printf("replay_batch32       ns_batch=%.3f wire_gbps=%.3f sink=%llu\n",(t1-t0)*1e9/iters,(double)iters*32*DP_PACKET_LEN*8/(t1-t0)/1e9,(unsigned long long)sink);
 dp_replay_window_free(&rw); dp_b240_receiver_free(&rx); dp_b240_builder_free(&tx); return 0;
}
