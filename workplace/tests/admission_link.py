"""VM-only witness: one fixed-operation pipe, only on a synthetic P0WORK disk."""
import json
from pathlib import Path
import subprocess
import time


def main():
    port = Path('/dev/virtio-ports/net.p0.test-admission')
    for _ in range(300):
        if port.exists() and Path('/run/workplace/principals').is_dir():
            break
        time.sleep(.1)
    if not Path('/work/ssh/disposable_ca').is_file():
        raise SystemExit('test CA missing')
    with port.open('r+b',buffering=0) as channel:
        channel.write(b'WP1\n')
        data=b''
        probes=set()
        # Keep the original command budget separate from bounded RTC observations.
        commands=0
        clocks=0
        native_budget=128 if Path(__file__).with_name('wp-matrix-signing').is_file() else 0
        # The integrated run executes the seven PLANKA probes after search,
        # including the final membership denial. Do not spend SSH slots on them.
        paired_budget={'board-test':7,'search-test':5} if native_budget else {}
        reader=Path(__file__).with_name('wp-device-reader')
        recovery=reader.is_file()
        for _ in range(34+native_budget+sum(paired_budget.values())+int(recovery)):
            while b'\n' not in data:
                chunk=channel.read(4096)
                if not chunk or len(data)+len(chunk)>65536:
                    return
                data+=chunk
            message, data=data.split(b'\n',1)
            op, args=json.loads(message)
            if op=='observe-clock' and not args and clocks<8:
                clocks+=1
                channel.write(json.dumps(int(time.time())).encode()+b'\n')
                continue
            if op=='device-read' and recovery:
                import runpy
                recovery=False
                if args['name']!='research': return
                run,cid=runpy.run_path(str(reader.with_name('wp-board-probe')))['target'](args)
                result=run(['exec','-i',cid,'python3','-IB','-c',reader.read_text()],json.dumps(args['payload']).encode())
                expected=args['payload']['expected']['digest'].encode()+b'\n'
                ok=result.returncode==0 and result.stdout==expected
                channel.write(json.dumps({'verified':ok}).encode()+b'\n')
                continue
            if op=='native-test' and native_budget:
                import runpy
                native_budget-=1
                try:
                    native=runpy.run_path(str(Path(__file__).with_name('wp-board-probe')))['native']
                    response=native(args)
                except Exception as exc:
                    response={'failure':type(exc).__name__}
                view=memoryview(json.dumps(response).encode()+b'\n')
                while view:
                    n=channel.write(view)
                    if not n: return
                    view=view[n:]
                continue
            if op in paired_budget:
                if not paired_budget[op]: return
                paired_budget[op]-=1
            else:
                commands+=1
                if commands>26: return
            if op in ('limits-test','prepare-interruption','verify-interruption') and op not in probes:
                import runpy
                probes.add(op)
                try:
                    probe=runpy.run_path(str(Path(__file__).with_name('wp-limits-probe')))
                    if op=='limits-test': response=probe['exercise'](args['account'])
                    else: response=probe['interrupted'](args['account'],args['lane'],op=='prepare-interruption')
                except Exception as exc:
                    import traceback
                    response={'failure':type(exc).__name__,'line':traceback.extract_tb(exc.__traceback__)[-1].lineno}
                channel.write(json.dumps(response).encode()+b'\n')
                continue
            if op in ('board-test','search-test') and not reader.exists() and Path(__file__).with_name('wp-board-probe').is_file():
                import runpy
                try:
                    execute=runpy.run_path(str(Path(__file__).with_name('wp-board-probe')))['execute']
                    response=execute(args,search=op=='search-test')
                except Exception as exc:
                    response={'failure':type(exc).__name__}
                channel.write(json.dumps(response).encode()+b'\n')
                continue
            if op=='workload':
                child=subprocess.run(['/usr/local/lib/workplace/workload.py'],input=json.dumps(args).encode(),
                                     stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=85)
                import re
                reason=re.fullmatch(rb'workload delivery refused: ([A-Za-z]{1,40})\s*',child.stderr)
                response={'delivered':True} if child.returncode==0 else {'denied':reason[1].decode() if reason else 'unknown'}
                channel.write(json.dumps(response).encode()+b'\n')
                continue
            if op in ('model-test','model-clear'):
                # Only synthetic markers, minted locally. No caller-supplied session material.
                delivery={'issuer':args['issuer'],'subject':args['sub']}
                if op=='model-test':
                    import secrets
                    delivery.update(provider='amazon-bedrock',region='us-east-1',expires=int(time.time())+600,
                                    bearer='ABSK'+secrets.token_hex(24))
                else:
                    delivery.update(revoke='amazon-bedrock')
                result=subprocess.run(['/usr/local/lib/workplace/provider.py'],input=json.dumps(delivery).encode(),
                                      stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
                channel.write(json.dumps({'delivered':result.returncode==0}).encode()+b'\n')
                continue
            if op not in ('begin','complete','suspend'):
                return
            child=subprocess.run(['/usr/local/lib/workplace/enroll.py',op],input=json.dumps(args).encode(),
                                 stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
            if child.returncode:
                import re
                reason=re.search(rb'admission failed: ([A-Za-z]{1,40})\s*$',child.stderr)
                channel.write(json.dumps({'denied':reason[1].decode() if reason else 'unknown'}).encode()+b'\n')
            else:
                channel.write(child.stdout)


if __name__=='__main__':
    main()
