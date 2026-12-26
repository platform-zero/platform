"""One Matrix device per persistent private state directory. No plaintext send fallback."""
import asyncio
import base64
from contextlib import contextmanager
from contextvars import ContextVar
import fcntl
import itertools
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit
from uuid import uuid4

import nio


_linked=ContextVar('matrix_parent',default=False)


@contextmanager
def linked_parent(channel):
    """Only the staged helper launches this one-shot interpreter. No CLI or grant flag."""
    import threading
    challenge=os.urandom(32)
    channel.sendall(challenge)
    if channel.recv(33)!=challenge:raise RuntimeError('Matrix observer not attached')
    done=threading.Event()
    def monitor():
        try:channel.recv(1)
        finally:
            if not done.is_set():os._exit(125)
    reader=threading.Thread(target=monitor,daemon=True);reader.start()
    token=_linked.set(True)
    try:yield
    finally:
        _linked.reset(token);done.set()
        import socket
        channel.shutdown(socket.SHUT_RDWR);reader.join()


class PendingKey(nio.EncryptionError):
    pass


class LinkedClient(nio.AsyncClient):
    async def send(self,method,path,data=None,headers=None,trace_context=None,timeout=None):
        # nio adds 15 seconds to the server's long-poll interval. Keep the
        # server query unchanged but do not use it as a transport deadline.
        return await super().send(method,path,data,headers,trace_context,timeout=0)


class Device:
    linked=False

    def __init__(self, directory, origin, user, device, access, pickle_key, *, ssl=None, initialize=False):
        uri = urlsplit(origin)
        if (uri.scheme != 'https' or not uri.hostname or uri.username is not None or uri.path
                or uri.query or uri.fragment or not re.fullmatch(r'@[a-z0-9._=-]+:[A-Za-z0-9.-]+',user)
                or not re.fullmatch(r'[a-zA-Z0-9_-]{4,64}',device) or len(pickle_key)<32 or ssl is False):
            raise ValueError('invalid Matrix device binding')
        self.path=Path(directory)
        self.binding={'origin':origin,'user':user,'device':device}
        self.initialize=initialize
        self.token=access
        self.linked=_linked.get()
        config=nio.AsyncClientConfig(encryption_enabled=True,pickle_key=pickle_key,
                                     max_limit_exceeded=0,max_timeouts=0,request_timeout=0 if self.linked else 20)
        client=LinkedClient if self.linked else nio.AsyncClient
        self.client=client(origin,user,device,str(self.path),ssl=ssl,config=config)

    async def __aenter__(self):
        if self.initialize:
            self.path.mkdir(mode=0o700,parents=True,exist_ok=False)
        if self.path.is_symlink() or self.path.stat().st_mode & 0o077 or self.path.stat().st_uid != os.getuid():
            raise ValueError('private device storage required')
        self.lock=(self.path/'lock').open('a')
        try:
            fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            record=self.path/'binding.json'
            c=self.client
            c.access_token=self.token
            who=await c.whoami()
            if not isinstance(who,nio.WhoamiResponse) or (who.user_id,who.device_id)!=(self.binding['user'],self.binding['device']):
                raise PermissionError('Matrix user or device mismatch')
            database=self.path/f'{who.user_id}_{who.device_id}.db'
            if self.initialize:
                if set(self.path.iterdir())!={self.path/'lock'}:
                    raise RuntimeError('refusing unbound state')
            else:
                if (record.is_symlink() or not record.is_file() or database.is_symlink()
                        or not database.is_file() or not database.stat().st_size):
                    raise RuntimeError('device recovery required')
                saved=json.loads(record.read_bytes())
                if saved.get('binding')!=self.binding:
                    raise RuntimeError('device binding mismatch')
            c.restore_login(who.user_id,who.device_id,self.token)
            state={'binding':self.binding,'identity':c.olm.account.identity_keys}
            if self.initialize:
                with record.open('x') as out:
                    json.dump(state,out)
            elif saved!=state:
                raise RuntimeError('device identity changed; recovery required')
            if c.should_upload_keys:
                if not isinstance(await c.keys_upload(),nio.KeysUploadResponse):
                    raise RuntimeError('key upload failed')
            await self.sync()
            return self
        except BaseException:
            await self.__aexit__(None,None,None)
            raise

    async def __aexit__(self,*exc):
        try:
            await self.client.close()
            if self.client.store:
                self.client.store.database.close()
        finally:
            self.lock.close()

    async def sync(self, wait=0):
        result=await self.client.sync(timeout=wait)
        if not isinstance(result,nio.SyncResponse):
            raise RuntimeError('Matrix sync failed')
        return result

    async def accept(self,room,inviter):
        # An invite acknowledgement can precede this device's sync stream. Only
        # poll for the expected room. Never repeat a join or accept a different inviter.
        for attempt in itertools.count() if self.linked else range(6):
            invitation=self.client.invited_rooms.get(room)
            if invitation is not None:
                if invitation.inviter is None:
                    raise ValueError('missing invitation sender')
                if invitation.inviter!=inviter:
                    raise PermissionError('not invited by expected sender')
                break
            if self.linked or attempt<5:
                await asyncio.sleep(.25)
                await self.sync(2000)
        else:
            raise TimeoutError('invitation not observed')
        joined=await self.client.join(room)
        if not isinstance(joined,nio.JoinResponse) or joined.room_id!=room:
            raise RuntimeError('join not confirmed')
        for _ in itertools.count() if self.linked else range(5):
            await self.sync(2000)
            if room in self.client.rooms and self.client.rooms[room].encrypted:
                return
        raise TimeoutError('encrypted room state not observed')

    async def verify_peer(self,room,peer):
        c=self.client
        if room not in c.rooms or not c.rooms[room].encrypted:
            # A restored device can decrypt a particular event while the initial sync
            # lacks usable joined state. Request only this room's state, not another
            # invitation, join, acknowledgement or message. Never infer encryption.
            state=await asyncio.wait_for(c.sync(full_state=True,
                sync_filter={'room':{'rooms':[room],'timeline':{'limit':0}}}),None if self.linked else 25)
            if not isinstance(state,nio.SyncResponse) or room not in state.rooms.join:
                raise PermissionError('joined state unavailable')
            if room not in c.rooms or not c.rooms[room].encrypted:
                raise PermissionError('encrypted room required')
        members=await c.joined_members(room)
        if not isinstance(members,nio.JoinedMembersResponse) or peer['user'] not in c.rooms[room].users:
            raise PermissionError('peer not in room')
        if c.should_query_keys and not isinstance(await c.keys_query(),nio.KeysQueryResponse):
            raise RuntimeError('cannot refresh device keys')
        candidate=c.device_store[peer['user']][peer['id']]
        if candidate.ed25519!=peer['signing'] or candidate.curve25519!=peer['curve'] or candidate.deleted:
            raise PermissionError('independent device verification failed')
        c.verify_device(candidate)

    async def send(self,room,text,*,reply_to=None):
        c=self.client
        if room not in c.rooms or not c.rooms[room].encrypted or not text.strip():
            raise PermissionError('encrypted room and message required')
        body={'msgtype':'m.text','body':text}
        if reply_to:
            body['m.relates_to']={'m.in_reply_to':{'event_id':reply_to}}
        return await self.publish(room,'m.room.message',body)

    async def publish(self,room,kind,body):
        # Devices must have been explicitly verified by this actor before key sharing.
        if room not in self.client.rooms or not self.client.rooms[room].encrypted:
            raise PermissionError('encrypted room required')
        response=await self.client.room_send(room,kind,body,tx_id=str(uuid4()),ignore_unverified_devices=False)
        if not isinstance(response,nio.RoomSendResponse):
            raise RuntimeError('send unconfirmed; inspect timeline before acting')
        return response.event_id

    async def attach(self,room,filename,encoded):
        if (room not in self.client.rooms or not self.client.rooms[room].encrypted or
                not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}',filename)):
            raise PermissionError('encrypted room and plain filename required')
        data=base64.b64decode(encoded,validate=True)
        if not 1<=len(data)<=512*1024:
            raise ValueError('attachment size')
        from nio.crypto.attachments import encrypt_attachment
        ciphertext,info=encrypt_attachment(data)
        sent=False
        def source(limited,timed_out):
            nonlocal sent
            if sent or limited or timed_out:
                raise RuntimeError('no repeat uploads')
            sent=True
            return iter([ciphertext])
        async with asyncio.timeout(None if self.linked else 35):
            upload,_=await self.client.upload(source,filesize=len(ciphertext))
        if not isinstance(upload,nio.UploadResponse):
            raise RuntimeError('attachment upload not confirmed')
        server=self.binding['user'].split(':',1)[1]
        if not re.fullmatch('mxc://'+re.escape(server)+r'/[a-zA-Z0-9_-]+',upload.content_uri):
            raise PermissionError('unexpected media repository')
        return await self.publish(room,'m.room.message',{'msgtype':'m.file','body':filename,
            'file':dict(info,url=upload.content_uri),'info':{'mimetype':'application/octet-stream','size':len(data)}})

    def cursor(self,room,peer,since):
        if not isinstance(since,str) or not re.fullmatch(r'[!-~]{1,4096}',since):
            raise ValueError('invalid Matrix position')
        return {**self.binding,'room':room,'peer':peer['user'],'curve':peer['curve'],'since':since}

    async def poll(self,room,peer,cursor):
        # A checkpoint is returned to the caller only with a complete batch. No automatic
        # acknowledgement, read receipt, invitation acceptance or action on incoming text.
        if not isinstance(cursor,dict) or cursor!=self.cursor(room,peer,cursor.get('since')):
            raise ValueError('unrelated subscription')
        result=await self.client.sync(since=cursor['since'],timeout=5000,
            sync_filter={'room':{'rooms':[room],'timeline':{'limit':32}}})
        if not isinstance(result,nio.SyncResponse) or room in result.rooms.leave:
            raise PermissionError('subscription unavailable')
        joined=result.rooms.join.get(room)
        events=[]
        if joined:
            if joined.timeline.limited or len(joined.timeline.events)>32:
                raise RuntimeError('timeline gap; recover from history before advancing')
            for item in joined.timeline.events:
                if item.sender!=peer['user']: continue
                if isinstance(item,nio.MegolmEvent): item=self.client.decrypt_event(item)
                if isinstance(item,nio.RoomMessageText):
                    text=self.checked_text(item,item.event_id,peer)
                    events.append({'event':item.event_id,'text':text})
        return {'cursor':self.cursor(room,peer,result.next_batch),'events':events}

    @staticmethod
    def checked_text(message,event_id,peer):
        if (not isinstance(message,nio.RoomMessageText) or not message.decrypted
                or message.sender!=peer['user'] or message.sender_key!=peer['curve']
                or message.event_id!=event_id):
            raise PermissionError('wrong event, device or unencrypted message')
        return message.body

    async def read(self,room,event_id,peer):
        event=await self.client.room_get_event(room,event_id)
        if not isinstance(event,nio.RoomGetEventResponse):
            raise PermissionError('event unavailable')
        message=event.event
        if isinstance(message,nio.MegolmEvent):
            if self.linked:
                if (message.room_id!=room or message.event_id!=event_id or message.sender!=peer['user']
                        or message.sender_key!=peer['curve'] or not message.session_id):
                    raise PermissionError('unexpected Matrix envelope')
                if not self.client.olm.inbound_group_store.get(room,message.sender_key,message.session_id):
                    raise PendingKey('waiting for device sync')
            message=self.client.decrypt_event(message)
        return self.checked_text(message,event_id,peer)


async def command(directory,grant,action,fields,*,ssl=None):
    """No implicit registration. Device keys and trusted peer pins come from the grant."""
    async with Device(directory,grant['origin'],grant['username'],grant['device'],grant['token'],
                      grant['key'],ssl=ssl,initialize=action=='init') as device:
        if action=='init':
            return {'ready':True,'identity':device.client.olm.account.identity_keys}
        room=fields['room']
        if not re.fullmatch(r'![^/\s?#]{1,254}',room):
            raise ValueError('invalid room')
        peer=grant['peer']
        if action=='join':
            await device.accept(room,peer['user'])
            return {'joined':True}
        if action not in ('read','reply','send','attach','react','subscribe','poll'):
            raise ValueError('unknown Matrix action')
        await device.verify_peer(room,peer)
        if action=='subscribe':
            return {'cursor':device.cursor(room,peer,device.client.next_batch)}
        if action=='poll':
            return await device.poll(room,peer,fields['cursor'])
        if action in ('read','reply','react'):
            event=fields['event']
            if not re.fullmatch(r'\$[^/\s?#]{1,254}',event):
                raise ValueError('invalid event')
            for attempt in itertools.count() if device.linked else range(8):
                try:
                    inbound=await device.read(room,event,peer)
                    break
                except (PermissionError,nio.EncryptionError) as exc:
                    # Only missing device keys can converge. A mismatched
                    # sender, device or event is never a reason to poll.
                    if device.linked:
                        if not isinstance(exc,PendingKey):raise
                    elif attempt==7: raise
                    await device.sync(1500)
            if action=='read': return {'text':inbound}
            if inbound!=fields['expected']:
                raise PermissionError('reply target mismatch')
        if action=='attach':
            return {'event':await device.attach(room,fields['filename'],fields['base64'])}
        if action=='react':
            # Matrix reactions are metadata visible to the server, including in E2EE rooms.
            if fields.get('visibleMetadata') is not True or fields.get('key') not in ('👍','✅','👀'):
                raise PermissionError('explicit visible reaction required')
            relation={'rel_type':'m.annotation','event_id':event,'key':fields['key']}
            return {'event':await device.publish(room,'m.reaction',{'m.relates_to':relation})}
        return {'event':await device.send(room,fields['text'],reply_to=event if action=='reply' else None)}
