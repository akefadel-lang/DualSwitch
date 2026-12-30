#!/usr/bin/env python3
from __future__ import annotations
import argparse, ast, hashlib, subprocess, sys
from pathlib import Path

REQUIRED=(
 'tools/check_release_sources_round42.py','c/test_round42_replay_forward.c',
 'c/test_round42_block240_replay.c','c/bench_replay_round42.c',
 'CHANGES_ROUND42_FI.md','RESULTS_ROUND42_FI.md','SECURITY_ROUND42_FI.md')
LOCKED={
 'c/dp_block240.c':'b049267afdf2a7ff4a08799c6ba32e4e4c6986f123a9219ff9bcae2d22a7770c',
 'c/dp_block240.h':'d917e240014f75d83368ff3703c5b9a01f426ff07330286fdb69a2067b0ed8aa',
 'c/dp_fast_verify_batch.c':'c57fd6e99a05402ba35dd4d271f16af737fb04904ad3350df95409958fdbfa8a',
 'c/dp_sha256_avx512.c':'b0a2fd94cc8e5d5484bf7497c6efc5522d8c16b23e03b1ebe516f3a34b4cf2ff',
 'c/dp_hmac_multibuf.c':'d8fbd55bd472a658a1c2ed32056b6c98090c465a7c0288f807badf63246ed6e7',
 'c/dp_gcm_mb.c':'54a0018696f3d37d018ad9e9de608024809e584800c639b7c5d50494f916cf09',
 'c/test_round40_cross_batch_pipeline.c':'d15b646f7e409ecf2ec11244ce92a3b2ddeb75f6f35e9a6fbe6ca2281c3d4337',
 'c/test_round40_worker_lifecycle.c':'9b670de590962e0097978844d82365df9d70a4f0db6c1e871aac4c26754bcef1',
 'c/bench_round40_cross_batch_ab.c':'fe793dc7f8448eee5a807511fcc805f1cb57ee34e07c32bba05ee8c4f5fee03f'}

def sha(path:Path)->str:
 h=hashlib.sha256()
 with path.open('rb') as f:
  for b in iter(lambda:f.read(1<<20),b''): h.update(b)
 return h.hexdigest()

def main()->int:
 ap=argparse.ArgumentParser(); ap.add_argument('root',nargs='?',default=Path(__file__).resolve().parents[1]); root=Path(ap.parse_args().root).resolve(); errors=[]
 base=subprocess.run([sys.executable,str(root/'tools/check_release_sources_round37.py'),str(root)],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 if base.returncode: errors.append('Round37 source gate failed: '+(base.stderr.strip() or base.stdout.strip()))
 for rel in REQUIRED:
  if not (root/rel).is_file(): errors.append('missing required Round42 source: '+rel)
 for rel,expected in LOCKED.items():
  p=root/rel
  if not p.is_file(): errors.append('missing locked Round40 source: '+rel)
  elif sha(p)!=expected: errors.append('locked Round40 source hash mismatch: '+rel)
 try: ast.parse((root/'tools/check_release_sources_round42.py').read_text())
 except Exception as exc: errors.append('checker syntax failure: '+str(exc))
 mk=(root/'c/Makefile').read_text()
 for token in ('round42-source-test','round42-test','round42-bench','test_round42_replay_forward','test_round42_block240_replay','bench_replay_round42'):
  if token not in mk: errors.append('Makefile missing: '+token)
 replay=(root/'c/dp_replay_window.c').read_text()
 for token in ('Round 42 hardened exact lane-forward path','sequence > window->highest','direct_forward_lanes','record_batch_metrics'):
  if token not in replay: errors.append('replay token missing: '+token)
 header=(root/'c/dp_replay_window.h').read_text()
 for token in ('fast_consecutive_batch_commits','fast_forward_batch_commits','hybrid_batch_commits','per-lane reference semantics'):
  if token not in header: errors.append('header token missing: '+token)
 if errors:
  print('ROUND42 RELEASE SOURCE CHECK: FAIL',file=sys.stderr)
  for e in errors: print('- '+e,file=sys.stderr)
  return 1
 print('ROUND42 RELEASE SOURCE CHECK: PASS (Round40 crypto/timing locked + exact replay hardening)'); return 0
if __name__=='__main__': raise SystemExit(main())
