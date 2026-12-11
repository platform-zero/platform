"""Test-only observer. Never add a torrent or peer to the receiver via the API."""
import base64, hashlib, json, os, runpy, secrets, sys, time
from pathlib import Path

cred=Path(os.environ['CREDENTIALS_DIRECTORY']); actor=runpy.run_path(str(cred/'p0-qbt-actor'))
bridge=runpy.run_path(str(cred/'p0-qbt-bridge')); SITE=actor['SITE']; RX=actor['RX'];TX=actor['TX'];NET=actor['NET']
need=actor['need']; pod=actor['pod']; rows=actor['rows']; until=actor['until']; sha=lambda b:hashlib.sha256(b).hexdigest()

def run(p):
    # Only the native diagnostic uses subject/leaf for a projected identity attestation.
    # Local independently checks no physical NIC, the on-disk policy, site ID, image and grants.
    ops=actor['Local']('first-use',(SITE/'site-id').read_text().strip(),sha((SITE/'commission.policy').read_bytes()),None,None)
    def ip(container,network):
        return actor['private_ip'](pod('inspect','--type','container','--format','{{(index .NetworkSettings.Networks "p0v3-vm-net-'+network+'").IPAddress}}','p0v3-vm-'+container))
    bridges=[bridge['guest'](4430,(ip('caddy','identity-web'),443)),bridge['guest'](29930,(ip('mail','identity-mail'),2993))]
    original=secrets.token_bytes(actor['SIZE']); torrent,h=actor['metadata'](original); digest=sha(original)
    ops.login(RX);need(not ops.get(RX,'torrents/info') and ops.directory()['entries']==[])
    cid=ops.create(original)
    try:
        ops.login(TX); pair=ops.inspect(digest,True)
        need(pair['net']['internal'] and set(pair['net']['containers'])=={cid,pair['target']['Id']} and
             pair['target']['Image']==pair['peer']['Image']==ops.image and not pair['peer']['HostConfig']['PortBindings'] and
             set(pair['peer']['NetworkSettings']['Networks'])=={NET})
        for target in (TX,RX):
            prefs=ops.get(target,'app/preferences');need(all(prefs[k] is False for k in ('dht','pex','lsd','upnp')))
        ops.add(TX,torrent);until(lambda:any(r['progress']==1 for r in rows(ops,TX,h)))
        addr=actor['private_ip'](pair['peer']['NetworkSettings']['Networks'][NET]['IPAddress'])+':6881'
        (p/'qbt-source').write_text(json.dumps(dict(torrent=base64.b64encode(torrent).decode(),infoHash=h,peer=addr,sha256=digest)))
        for f in sorted(p.iterdir()): print('ITEM',f.name,base64.b64encode(f.read_bytes()).decode())
        print('READY',flush=True)
        deadline=time.monotonic()+420
        while time.monotonic()<deadline:
            data=rows(ops,RX,h)
            if len(data)==1 and data[0]['progress']==1 and max(data[0]['downloaded'],data[0]['downloaded_session'])>=len(original): break
            time.sleep(.5)
        else: raise RuntimeError('transfer timeout')
        raw=base64.b64decode(ops.file(RX)['data'],validate=True);need(sha(raw)==digest and len(raw)==len(original))
    finally: ops.remove(cid)
    need(ops.absence(cid)==dict(name=1,cid=1,units=[],scratch=[]))
    print('QBT-BYTES',h,len(raw),sha(raw),flush=True)
    time.sleep(180)  # keep TLS forwarding available for the independent gateway-only read

if __name__=='__main__':
    try:run(Path(sys.argv[1]))
    except Exception as exc:
        import traceback
        frame=traceback.extract_tb(exc.__traceback__); print('FAILED line',frame[-1].lineno,flush=True)
        print('TRACE',type(exc).__name__,','.join(f.name+':'+str(f.lineno) for f in frame),flush=True);sys.exit(1)
