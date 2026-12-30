#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
case "${1:-}" in
  -h|--help) echo 'sh kaynnista.sh [pika|1min|5min|10min] [pakettia/s yhteensä] [työpareja]'; exit 0 ;;
esac
if [ "$(uname -s)" != Linux ] || ! command -v python3 >/dev/null || ! command -v make >/dev/null || ! command -v cc >/dev/null; then
    echo 'Tarvitaan Linux x86-64, Python 3, make, GCC ja OpenSSL 3:n kehityspaketti.' >&2
    exit 1
fi
exec python3 -I -B -u - "$@" <<'PY'
import os, sys, tempfile, time, subprocess as sp, shutil, select, signal, re
from pathlib import Path
from contextlib import ExitStack

durations = {'pika': 5, '1min': 60, '5min': 300, '10min': 600}
args = sys.argv[1:]
mode = args[0] if args else 'pika'
if len(args)>3 or mode not in durations or any(not re.fullmatch('[0-9]{1,7}', a) for a in args[1:]):
    sys.exit('Käyttö: sh kaynnista.sh [pika|1min|5min|10min] [pakettia/s yhteensä] [työpareja]')
seconds = durations[mode]
rate = int(args[1]) if len(args)>1 else (2000 if mode=='pika' else 240000)
n = int(args[2]) if len(args)>2 else 2
if not (1<=n<=6 and n<=rate<=600000 and rate%n==0):
    sys.exit('Valitse 1–6 paria ja positiivinen, pareille tasan jakautuva nopeus enintään 600000 pkt/s.')
root = next((p for p in (Path.cwd(),Path('DualSwitch_Round66_UDP'),Path('DualSwitch_Round57'))
             if (p/'c/udp_fixed.h').is_file() and (p/'tests/udp_round64.py').is_file()),None)
if root is None:
    sys.exit('Pura koko ZIP ensin. Käynnistimen pitää olla projektin juuressa tai sen yläkansiossa.')
root=root.resolve()
sys.path.insert(0,str(root/'tests'))
from udp_round64 import ports
from udp_round61 import key
def stop(p):
    if p.poll() is None: p.kill()
    p.wait()
def interrupt(*args):
    raise KeyboardInterrupt
signal.signal(signal.SIGTERM,interrupt)
signal.signal(signal.SIGHUP,interrupt)
def run():
    with tempfile.TemporaryDirectory(prefix='dualswitch-',dir='/tmp') as tmp, ExitStack() as stack:
        build=Path(tmp)/'c'
        shutil.copytree(root/'c',build,ignore=shutil.ignore_patterns('*.o','*.a','udp_bridge_handshake_round56'))
        exe=build/'udp_bridge_handshake_round56'
        print('Käännetään Round 66 erillisessä Linux-hakemistossa…')
        sp.run(['make','-s','-j4',exe.name],cwd=build,check=True)
        logs=Path('tulokset')
        logs.mkdir(exist_ok=True)
        f=stack.enter_context(tempfile.NamedTemporaryFile(mode='w',encoding='utf8',dir=logs,
            prefix=time.strftime('%Y%m%d-%H%M%S-')+mode+'-',suffix='.log',delete=False))
        def log(s):
            print(s,flush=True)
            print(s,file=f,flush=True)
        port=ports(n)
        log(f'Round 66 | 127.0.0.1 | UDP {port}–{port+n-1} | DTLS 1.2 | fixed 1 | {seconds} s | {n} paria | {rate} pkt/s')
        log('Loki: '+str(f.name))
        common=['--psk-file',key(tmp,'psk',32*n),'--port',str(port),'--workers',str(n),
                '--fixed','1','--batch','32','--handshake-ms','5000']
        def start(role,extra):
            p=sp.Popen([str(exe),role,*common,*extra],stdout=sp.PIPE,text=True)
            stack.callback(stop,p)
            return p
        rx=start('server',['--bind','127.0.0.1','--duration-ms',str(seconds*1000+3000),'--stats','1','--latency','1'])
        if not select.select([rx.stdout],[],[],5)[0] or not rx.stdout.readline().startswith('bound=127.0.0.1:'):
            log('Vastaanotin ei käynnistynyt.')
            return 1
        tx=start('client',['--host','127.0.0.1','--rate-pps',str(rate//n),'--packets',str(seconds*rate//n),
                           '--duration-ms',str(seconds*1000+2000)])
        starttime=time.monotonic()
        while tx.poll() is None:
            try: tx.wait(timeout=min(15,seconds))
            except sp.TimeoutExpired:
                elapsed=int(time.monotonic()-starttime)
                log(f'Aikaa käynnistyksestä {elapsed} s, tavoite {seconds} s + kättely ja lopetus.')
                if elapsed>seconds+12 or rx.poll() is not None: raise RuntimeError('Ajo keskeytyi tai aikaraja ylittyi.')
        def collect(p):
            out=p.communicate(timeout=10)[0]
            log(out.strip())
            return dict(re.findall(r'(\w+)=([\d.]+)',out))
        a,b=collect(tx),collect(rx)
        if tx.returncode or rx.returncode:
            log('VIRHE: kättely, pakettikiintiö tai vastaanotto epäonnistui.')
            return 1
        sent,ok=int(a['sent']),int(b['accepted'])
        elapsed=float(a['elapsed_s'])
        log(f"Lähetetty {sent}, hyväksytty {ok}, erotus {sent-ok}, sokettipudotukset {b['socket_drops']}.")
        log(f"Toteutunut lähetys {sent/elapsed:.0f} pkt/s, hyväksytty {ok*338*8/elapsed/1e6:.2f} Mbit/s, p99 {b.get('p99_us','?')} µs.")
        clean=(sent==ok==seconds*rate and all(b.get(k)=='0' for k in ('malformed','rejected','socket_drops','pending_bytes')) and int(b['sockets_measured'])==n)
        log('PASS – kaikki paketit hyväksyttiin.' if clean else 'TARKISTA – ajossa hävikkiä, hylkäyksiä tai puutteelliset laskurit.')
        return 0 if clean else 2
try:
    sys.exit(run())
except KeyboardInterrupt:
    sys.exit(130)
except (OSError,sp.SubprocessError,RuntimeError,KeyError) as e:
    sys.exit('Ajo epäonnistui: '+str(e))
PY
