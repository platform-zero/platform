"""Disposable first-device setup only. Never reset an existing Matrix identity."""
import json
import os
import re

import aiohttp
import olm


def require(ok):
    if not ok:
        raise PermissionError('first device signing refused')


def canonical(obj):
    # Only validated strings, lists of strings and string maps are signed here.
    return json.dumps({k:v for k,v in obj.items() if k not in ('signatures','unsigned')},
                      sort_keys=True,ensure_ascii=False,separators=(',',':'))


def checked_device(response,user,device,identity):
    require(not response.get('failures'))
    by_id=response['device_keys'][user]
    require(set(by_id)=={device})
    obj=by_id[device]
    require(set(obj)<={'keys','user_id','device_id','algorithms','signatures','unsigned'})
    require(obj['user_id']==user and obj['device_id']==device)
    require(obj['keys']=={kind+':'+device:key for kind,key in identity.items()})
    require(set(obj['algorithms'])=={'m.olm.v1.curve25519-aes-sha2','m.megolm.v1.aes-sha2'})
    olm.ed25519_verify(identity['ed25519'],canonical(obj),obj['signatures'][user]['ed25519:'+device])
    return {k:v for k,v in obj.items() if k!='unsigned'}


def signed(obj,user,key_id,signer):
    return {**obj,'signatures':{user:{'ed25519:'+key_id:signer.sign(canonical(obj))}}}


async def enroll(post,account,user,device,private):
    query={'device_keys':{user:[]}}
    first=await post('keys/query',query)
    obj=checked_device(first,user,device,account.identity_keys)
    for field in ('master_keys','self_signing_keys','user_signing_keys'):
        require(user not in first.get(field,{}))
    require(set(obj['signatures'][user])=={'ed25519:'+device})
    # The synthetic account and its commissioning material share the same
    # disposable lifetime. The controller retains seeds outside the SDK store.
    seeds=[olm.PkSigning.generate_seed() for _ in range(3)]
    master,self_key,user_key=map(olm.PkSigning,seeds)
    def public(key,usage):
        return {'user_id':user,'usage':[usage],'keys':{'ed25519:'+key.public_key:key.public_key}}
    keys={'master_key':signed(public(master,'master'),user,device,account),
          'self_signing_key':signed(public(self_key,'self_signing'),user,master.public_key,master),
          'user_signing_key':signed(public(user_key,'user_signing'),user,master.public_key,master)}
    private.mkdir(mode=0o700,exist_ok=False)
    with (private/'setup').open('xb') as out:
        os.fchmod(out.fileno(),0o600)
        out.write(b''.join(seeds));out.flush();os.fsync(out.fileno())
    # An uncertain upload or UI authentication challenge stops setup. Never retry.
    require(await post('keys/device_signing/upload',keys)=={})
    receipt=await post('keys/signatures/upload',{user:{device:signed(obj,user,self_key.public_key,self_key)}})
    require(receipt.get('failures')=={})
    after=await post('keys/query',query)
    current=checked_device(after,user,device,account.identity_keys)
    require(canonical(current)==canonical(obj))
    for kind in ('master_key','self_signing_key'):
        row=after[kind+'s'][user]
        require(canonical(row)==canonical(keys[kind]))
    olm.ed25519_verify(master.public_key,canonical(after['self_signing_keys'][user]),
        after['self_signing_keys'][user]['signatures'][user]['ed25519:'+master.public_key])
    olm.ed25519_verify(self_key.public_key,canonical(current),current['signatures'][user]['ed25519:'+self_key.public_key])
    return {'signed':True}


async def commission(site,actor,ctx,*,lane=False,linked_guard=False):
    if linked_guard and not lane:raise ValueError('linked lane required')
    from pathlib import Path
    from messaging import Device
    require(actor['origin']=='https://matrix.p0.home.arpa' and actor['username']=='@chatbob:matrix.p0.home.arpa')
    require(site.parent==Path('/run' if lane else '/dev/shm') and re.fullmatch('p0-pw-[a-z0-9_-]+',site.name))
    if lane:
        require(any(line.split()[4]=='/run' and ' - tmpfs ' in line
                    for line in Path('/proc/self/mountinfo').read_text().splitlines()))
        require(not site.is_symlink() and site.stat().st_uid==os.getuid() and not site.stat().st_mode & 0o077)
    store=Path.home()/'.local/share/p0/matrix' if lane else site/'device'
    async with Device(store,actor['origin'],actor['username'],actor['device'],actor['token'],actor['key'],ssl=ctx) as d:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=None if linked_guard else 20),trust_env=False) as session:
            async def post(path,body):
                async with session.post(actor['origin']+'/_matrix/client/v3/'+path,json=body,ssl=ctx,
                        allow_redirects=False,headers={'Authorization':'Bearer '+actor['token']}) as response:
                    require(response.status==200 and response.content_type=='application/json')
                    data=bytearray()
                    async for chunk in response.content.iter_chunked(8192):
                        data.extend(chunk);require(len(data)<=131072)
                    return json.loads(data)
            return await enroll(post,d.client.olm.account,actor['username'],actor['device'],site/'first-device')
