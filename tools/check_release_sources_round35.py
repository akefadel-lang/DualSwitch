#!/usr/bin/env python3
from __future__ import annotations
import argparse, ast, subprocess, sys
from pathlib import Path
REQUIRED=(
 'c/bench_gateway_scale_round35.c','tools/run_round35_gateway_scale.py',
 'tools/check_release_sources_round35.py','CHANGES_ROUND35_FI.md',
 'RESULTS_ROUND35_FI.md','SECURITY_ROUND35_FI.md','ROUND35_NEXT_STEP_FI.md')
def main()->int:
 ap=argparse.ArgumentParser(); ap.add_argument('root',nargs='?',default=Path(__file__).resolve().parents[1]); a=ap.parse_args(); root=Path(a.root).resolve(); errors=[]
 base=subprocess.run([sys.executable,str(root/'tools/check_release_sources_round34.py'),str(root)],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 if base.returncode: errors.append('Round34 source gate failed: '+(base.stderr.strip() or base.stdout.strip()))
 for rel in REQUIRED:
  if not (root/rel).is_file(): errors.append('missing required source: '+rel)
 for rel in ('tools/run_round35_gateway_scale.py','tools/check_release_sources_round35.py'):
  p=root/rel
  if p.is_file():
   try: ast.parse(p.read_text(),filename=str(p))
   except Exception as exc: errors.append(f'Python syntax/read failure: {rel}: {exc}')
 mk=(root/'c/Makefile').read_text() if (root/'c/Makefile').is_file() else ''
 for token in ('bench_gateway_scale_round35','round35-source-test','round35-test','round35-bench'):
  if token not in mk: errors.append('Makefile missing Round35 token: '+token)
 worker=(root/'c/dp_worker_runtime.c').read_text() if (root/'c/dp_worker_runtime.c').is_file() else ''
 bench=(root/'c/bench_gateway_scale_round35.c').read_text() if (root/'c/bench_gateway_scale_round35.c').is_file() else ''
 for token in ('dp_b240_receive_packed32_owned_count','packet_count == DP_B240_BATCH_WIDTH'):
  if token not in worker: errors.append('Round35 exact-32 worker fast path missing token: '+token)
 for token in ('dp_cpu_gateway_close_ingress(gateway)','active_start_ns','last_job_end_ns','active_concurrency'):
  if token not in bench: errors.append('Round35 finite-run measurement missing token: '+token)
 if errors:
  print('ROUND35 RELEASE SOURCE CHECK: FAIL',file=sys.stderr)
  for e in errors: print('- '+e,file=sys.stderr)
  return 1
 print('ROUND35 RELEASE SOURCE CHECK: PASS (Round34 base + finite-run scale gate)'); return 0
if __name__=='__main__': raise SystemExit(main())
