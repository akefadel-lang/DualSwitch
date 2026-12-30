#!/usr/bin/env python3
from __future__ import annotations
import argparse, ast, subprocess, sys
from pathlib import Path
REQUIRED=(
 'tools/check_release_sources_round37.py','c/test_round37_native_evp_mixed.c',
 'c/bench_round37_hmac_stages.c','CHANGES_ROUND37_FI.md','RESULTS_ROUND37_FI.md',
 'SECURITY_ROUND37_FI.md','ROUND37_NEXT_STEP_FI.md')
def main()->int:
 ap=argparse.ArgumentParser(); ap.add_argument('root',nargs='?',default=Path(__file__).resolve().parents[1]); a=ap.parse_args(); root=Path(a.root).resolve(); errors=[]
 base=subprocess.run([sys.executable,str(root/'tools/check_release_sources_round36.py'),str(root)],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 if base.returncode: errors.append('Round36 source gate failed: '+(base.stderr.strip() or base.stdout.strip()))
 for rel in REQUIRED:
  if not (root/rel).is_file(): errors.append('missing required source: '+rel)
 try: ast.parse((root/'tools/check_release_sources_round37.py').read_text())
 except Exception as exc: errors.append('Round37 checker syntax/read failure: '+str(exc))
 mk=(root/'c/Makefile').read_text() if (root/'c/Makefile').is_file() else ''
 for token in ('round37-source-test','round37-test','round37-bench','test_round37_native_evp_mixed','bench_round37_hmac_stages'):
  if token not in mk: errors.append('Makefile missing Round37 token: '+token)
 block=(root/'c/dp_block240.c').read_text() if (root/'c/dp_block240.c').is_file() else ''
 for token in ('packed count-only contract is stricter','packed32 AVX-512 verifier intentionally assumes'):
  if token not in block: errors.append('Round37 fallback fix missing token: '+token)
 if errors:
  print('ROUND37 RELEASE SOURCE CHECK: FAIL',file=sys.stderr)
  for e in errors: print('- '+e,file=sys.stderr)
  return 1
 print('ROUND37 RELEASE SOURCE CHECK: PASS (Round36 base + native mixed-lane correctness + stage timing)'); return 0
if __name__=='__main__': raise SystemExit(main())
