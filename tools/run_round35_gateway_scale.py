#!/usr/bin/env python3
from __future__ import annotations
import argparse, json, math, os, statistics, subprocess, sys, time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
PREFIX='ROUND35_GATEWAY_JSON '
def parse_workers(text:str)->list[int]:
    vals=[]
    for item in text.split(','):
        item=item.strip()
        if not item: continue
        v=int(item)
        if v<=0: raise argparse.ArgumentTypeError('workers must be positive')
        if v not in vals: vals.append(v)
    if not vals: raise argparse.ArgumentTypeError('workers required')
    return vals
def pnr(vals:list[float],q:float)->float:
    s=sorted(vals); return s[max(1,math.ceil(q*len(s)))-1]
def cv(vals:list[float])->float:
    m=statistics.fmean(vals); return statistics.pstdev(vals)/m if m else 0.0
def run_once(binary:Path,cdir:Path,w:int,b:int,prefetch:int,domain_size:int,timeout:int,extra_env:dict[str,str]|None=None)->dict[str,Any]:
    env=os.environ.copy(); env['DP_ENABLE_VAES_MB16']='1'; env['DP_ENABLE_AVX512BW_SHUFFLE']='1'
    if extra_env: env.update(extra_env)
    cp=subprocess.run([str(binary),str(w),str(b),str(prefetch),str(domain_size)],cwd=cdir,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=False)
    if cp.returncode:
        raise RuntimeError(f'run failed workers={w} rc={cp.returncode}\n{cp.stdout}\n{cp.stderr}')
    line=next((x[len(PREFIX):] for x in cp.stdout.splitlines() if x.startswith(PREFIX)),None)
    if line is None: raise RuntimeError(f'missing JSON workers={w}\n{cp.stdout}')
    rec=json.loads(line); expected=w*b*32
    checks={'workers':rec.get('workers')==w,'packets':rec.get('packets')==expected,'accepted':rec.get('accepted')==expected,'rejected':rec.get('rejected')==0,'span':rec.get('active_span_ns',0)>0,'overflow':rec.get('overflow_pending')==0,'selftest':rec.get('startup_self_test_workers')==w}
    bad=[k for k,v in checks.items() if not v]
    if bad: raise RuntimeError(f'invariant failure workers={w}: {bad}: {rec}')
    rec['worker_lines']=[x for x in cp.stdout.splitlines() if x.startswith('ROUND35_WORKER ')]
    rec['domain_lines']=[x for x in cp.stdout.splitlines() if x.startswith('ROUND35_DOMAIN ')]
    return rec
def summarize(rows:list[dict[str,Any]])->dict[str,Any]:
    wire=[float(r['wire_gbps']) for r in rows]
    fairness=[float(r['worker_gbps_cv']) for r in rows]
    finish=[float(r['finish_skew_ratio']) for r in rows]
    runratio=[float(r['worker_run_ratio']) for r in rows]
    spans=[float(r['active_span_ns']) for r in rows]
    cpu=[float(r['thread_cpu_cores']) for r in rows]
    s={'runs':len(rows),'wire_gbps_p20':pnr(wire,.2),'wire_gbps_median':statistics.median(wire),'wire_gbps_max':max(wire),'wire_gbps_cv':cv(wire),'worker_gbps_cv_median':statistics.median(fairness),'finish_skew_ratio_median':statistics.median(finish),'worker_run_ratio_median':statistics.median(runratio),'thread_cpu_cores_median':statistics.median(cpu),'active_span_ms_median':statistics.median(spans)/1e6,'resolved_backends':{'batch16_workers':rows[0]['batch16_workers'],'batch32_workers':rows[0]['batch32_workers'],'openssl_evp_workers':rows[0]['openssl_evp_workers'],'vaes_mb16_workers':rows[0]['vaes_mb16_workers']}}
    s['stable']=s['wire_gbps_cv']<=.08 and s['worker_gbps_cv_median']<=.12 and s['finish_skew_ratio_median']<=.20 and s['active_span_ms_median']>=100
    s['host_scheduler_limited']=s['worker_run_ratio_median']<.85 or s['finish_skew_ratio_median']>.25
    return s
def host_info()->dict[str,Any]:
    info={'logical_cpus':os.cpu_count(),'python':sys.version.split()[0]}
    for name,cmd in [('lscpu',['lscpu']),('affinity',['taskset','-pc',str(os.getpid())])]:
        try:
            cp=subprocess.run(cmd,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
            info[name]=cp.stdout.strip().splitlines()
        except Exception as exc: info[name+'_error']=str(exc)
    return info
def main()->int:
    ap=argparse.ArgumentParser(); root_default=Path(__file__).resolve().parents[1]
    ap.add_argument('--root',type=Path,default=root_default); ap.add_argument('--binary',type=Path)
    ap.add_argument('--workers',type=parse_workers,default=parse_workers('1,2,4,6,8,12,16'))
    ap.add_argument('--batches',type=int,default=4096); ap.add_argument('--prefetch',type=int,default=1); ap.add_argument('--domain-size',type=int,default=0)
    ap.add_argument('--repeats',type=int,default=5); ap.add_argument('--warmups',type=int,default=1); ap.add_argument('--timeout',type=int,default=180); ap.add_argument('--settle-ms',type=int,default=100); ap.add_argument('--output',type=Path)
    a=ap.parse_args(); root=a.root.resolve(); cdir=root/'c'; binary=(a.binary or cdir/'bench_gateway_scale_round35').resolve()
    if not binary.is_file(): ap.error(f'binary missing: {binary}')
    output=a.output or root/'validation/round35/gateway_scale.json'; output=output if output.is_absolute() else root/output; output.parent.mkdir(parents=True,exist_ok=True)
    data={'schema':'doublepulse.round35.gateway-scale.v1','generated_at_utc':datetime.now(timezone.utc).isoformat(),'classification':{'path':'full_gateway_static_batch32','finite_run_shutdown':'ingress_closed_immediately_after_preloaded_release','calculated_worker_multiplication':False},'parameters':vars(a)|{'root':str(root),'binary':str(binary),'output':str(output)},'host':host_info(),'points':[]}
    rows={w:[] for w in a.workers}
    for w in a.workers:
        for i in range(a.warmups):
            print(f'warmup workers={w} {i+1}/{a.warmups}',flush=True); run_once(binary,cdir,w,a.batches,a.prefetch,a.domain_size,a.timeout)
    for rep in range(a.repeats):
        order=a.workers[rep%len(a.workers):]+a.workers[:rep%len(a.workers)]
        for w in order:
            print(f'run workers={w} repeat={len(rows[w])+1}/{a.repeats}',flush=True)
            rows[w].append(run_once(binary,cdir,w,a.batches,a.prefetch,a.domain_size,a.timeout))
            if a.settle_ms: time.sleep(a.settle_ms/1000)
    print('workers p20 median max CV fairnessCV finishSkew runRatio status')
    for w in a.workers:
        summary=summarize(rows[w]); data['points'].append({'workers':w,'summary':summary,'runs':rows[w]})
        status='stable' if summary['stable'] else ('host-limited' if summary['host_scheduler_limited'] else 'unstable')
        print(f"{w:7d} {summary['wire_gbps_p20']:6.2f} {summary['wire_gbps_median']:6.2f} {summary['wire_gbps_max']:6.2f} {summary['wire_gbps_cv']:.3f} {summary['worker_gbps_cv_median']:.3f} {summary['finish_skew_ratio_median']:.3f} {summary['worker_run_ratio_median']:.3f} {status}")
    output.write_text(json.dumps(data,indent=2,sort_keys=True,default=str)+'\n'); print(f'wrote {output}')
    return 0
if __name__=='__main__':
    try: raise SystemExit(main())
    except (RuntimeError,subprocess.TimeoutExpired) as exc:
        print(f'ROUND35 GATE: FAIL: {exc}',file=sys.stderr); raise SystemExit(1)
