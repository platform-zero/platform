"""Wall-clock disposable Services soak. No simulated-time admission or write actions."""
import hashlib
import os
import shutil
import time

from inventory import require,encode,fingerprint
import history

DURATION=72*3600


def run(session,inv,output,boot,disk):
    session.ack(b'SOAK-72H\n')
    first=last=start=None
    previous=None
    alerts=gaps=repeats=peak=longest=0
    path=output/'service-soak.jsonl'
    trace=hashlib.sha256()
    with path.open('xb') as log:
        for index in range(4400):
            if index:
                time.sleep(max(0,start+60*index-time.monotonic()))
            # Retain the entire unallocated portion of this 160-GiB site
            # plus the 18-GiB scratch margin from the launch admission.
            site=disk.lstat()
            require(site.st_size==160*1024**3 and site.st_dev==output.stat().st_dev)
            require(shutil.disk_usage(output).free>=18*1024**3+max(0,site.st_size-site.st_blocks*512))
            session.ack(b'SOAK-SAMPLE\n')
            prefix,used,body=session.line(time.monotonic()+50).split(b' ',2)
            require(prefix==b'SOAK' and used.isdigit() and 0<int(used)<=history.BUDGET)
            data=history.validate(inv,history.decode(body))
            now=time.monotonic()
            require(data['boot']==boot and -5<=time.time()-data['utc']<=120)
            if not index:
                first=data['tick'];start=now
            else:
                require(data['tick']>=last)
                distance=(data['tick']-last)/1e9
                longest=max(longest,distance)
                gaps+=int(distance>90)
                repeats+=int(last==data['tick'])
            last=data['tick']
            peak=max(peak,int(used))
            faults=history.findings(data)
            if previous!=faults:
                if faults:
                    alerts+=1
                previous=faults
            record=dict(index=index,elapsedMs=int((now-start)*1000),guestTick=last,
                        sample=fingerprint(data),usedBytes=int(used),durationMs=data['durationMs'],
                        freeBytes=data['freeBytes'],findings=faults)
            raw=encode(record)
            trace.update(raw)
            log.write(raw);log.flush();os.fsync(log.fileno())
            if now-start>=DURATION and last-first>=DURATION*10**9:
                session.ack(b'SOAK-END\n')
                return dict(traceSha256=trace.hexdigest(),samples=index+1,elapsedMs=record['elapsedMs'],guestElapsedNs=last-first,
                            gaps=gaps,repeatedSamples=repeats,alerts=alerts,peakBytes=peak,
                            longestIntervalSeconds=longest,scope='services-only')
    raise RuntimeError('incomplete observation duration')
