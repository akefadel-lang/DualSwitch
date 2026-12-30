#!/usr/bin/env python3
from __future__ import annotations
import argparse, ast, subprocess, sys
from pathlib import Path
REQUIRED=('tools/run_round36_domain_scale.py','tools/check_release_sources_round36.py','c/test_worker_drain_exit_round36.c','CHANGES_ROUND36_DRAIN_FIX_FI.md','RESULTS_ROUND36_DRAIN_FIX_FI.md','SECURITY_ROUND36_DRAIN_FIX_FI.md','CHANGES_ROUND36_FI.md','RESULTS_ROUND36_FI.md','SECURITY_ROUND36_FI.md','ROUND36_NEXT_STEP_FI.md')
def main()->int:
 ap=argparse.ArgumentParser(); ap.add_argument('root',nargs='?',default=Path(__file__).resolve().parents[1]); a=ap.parse_args(); root=Path(a.root).resolve(); errors=[]
 base=subprocess.run([sys.executable,str(root/'tools/check_release_sources_round35.py'),str(root)],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 if base.returncode: errors.append('Round35 source gate failed: '+(base.stderr.strip() or base.stdout.strip()))
 for rel in REQUIRED:
  if not (root/rel).is_file(): errors.append('missing required source: '+rel)
 for rel in ('tools/run_round36_domain_scale.py','tools/check_release_sources_round36.py'):
  p=root/rel
  if p.is_file():
   try: ast.parse(p.read_text(),filename=str(p))
   except Exception as exc: errors.append(f'Python syntax/read failure: {rel}: {exc}')
 mk=(root/'c/Makefile').read_text() if (root/'c/Makefile').is_file() else ''
 for token in ('round36-source-test','round36-test','round36-bench','round36-numa-bench','test_worker_drain_exit_round36'):
  if token not in mk: errors.append('Makefile missing Round36 token: '+token)
 runner=(root/'tools/run_round36_domain_scale.py').read_text() if (root/'tools/run_round36_domain_scale.py').is_file() else ''
 runtime=(root/'c/dp_worker_runtime.c').read_text() if (root/'c/dp_worker_runtime.c').is_file() else ''
 drain_test=(root/'c/test_worker_drain_exit_round36.c').read_text() if (root/'c/test_worker_drain_exit_round36.c').is_file() else ''
 for token in ('Park without consuming CPU','pthread_cond_wait(&pool->start_cond'):
  if token not in runtime: errors.append('Round36 drain-exit runtime missing token: '+token)
 for token in ('idle_spins == first.idle_spins','replay_fast_batch_commits','dp_worker_pool_wait_drained'):
  if token not in drain_test: errors.append('Round36 drain-exit regression missing token: '+token)
 bench=(root/'c/bench_gateway_scale_round35.c').read_text() if (root/'c/bench_gateway_scale_round35.c').is_file() else ''
 for token in ('node_id is not None','DP_SCALE_CPU_ORDER','DP_SCALE_NUMA_NODES','hardware_numa_worker_validation','--require-hardware-numa'):
  if token not in runner: errors.append('Round36 NUMA planner missing token: '+token)
 for token in ('DP_SCALE_CPU_ORDER','DP_SCALE_NUMA_NODES','DP_SCALE_REQUIRE_NUMA','numa_policy_ok_workers'):
  if token not in bench: errors.append('Round36 benchmark NUMA proof missing token: '+token)
 if errors:
  print('ROUND36 RELEASE SOURCE CHECK: FAIL',file=sys.stderr)
  for e in errors: print('- '+e,file=sys.stderr)
  return 1
 print('ROUND36 RELEASE SOURCE CHECK: PASS (Round35 base + 16-56 domain gate + drain-park lifecycle)'); return 0
if __name__=='__main__': raise SystemExit(main())
