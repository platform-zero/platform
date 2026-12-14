"""Run with the pinned E2E SDK; no network or application fixture required."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'clients'))
try:
    import nio
except ModuleNotFoundError as exc:
    if exc.name!='nio': raise
    raise unittest.SkipTest('requires Matrix SDK')
from messaging import Device


class Signing(unittest.IsolatedAsyncioTestCase):
    async def test_cross_signing_never_replays_a_lost_upload(self):
        import olm
        from matrix_signing import enroll, signed
        account=olm.Account();user='@test:chat.invalid';device='DEVICE'
        row=signed({'user_id':user,'device_id':device,'algorithms':['m.olm.v1.curve25519-aes-sha2',
                    'm.megolm.v1.aes-sha2'],'keys':{k+':'+device:v for k,v in account.identity_keys.items()}},
                   user,device,account)
        untouched={'device_keys':{user:{device:row}}}
        post=AsyncMock(side_effect=[untouched,TimeoutError(),untouched])
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'setup'
            with self.assertRaises(TimeoutError): await enroll(post,account,user,device,path)
            self.assertEqual((path/'setup').stat().st_mode & 0o777,0o600)
            with self.assertRaises(FileExistsError): await enroll(post,account,user,device,path)
            self.assertEqual([c.args[0] for c in post.await_args_list],
                             ['keys/query','keys/device_signing/upload','keys/query'])

    async def test_first_device_chain_and_no_reset(self):
        import olm
        from matrix_signing import enroll, signed
        user='@test:chat.invalid';device='DEVICE';account=olm.Account()
        obj=signed(dict(user_id=user,device_id=device,algorithms=['m.olm.v1.curve25519-aes-sha2',
            'm.megolm.v1.aes-sha2'],keys={k+':'+device:v for k,v in account.identity_keys.items()}),user,device,account)
        response={'device_keys':{user:{device:obj}}};writes=[]
        async def post(path,body):
            if path=='keys/query': return response
            writes.append(path)
            if path=='keys/device_signing/upload':
                response.update({key+'s':{user:value} for key,value in body.items()})
                return {}
            self.assertEqual(path,'keys/signatures/upload')
            obj['signatures'][user].update(body[user][device]['signatures'][user])
            return {'failures':{}}
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'setup'
            self.assertEqual(await enroll(post,account,user,device,path),{'signed':True})
            with self.assertRaises(PermissionError): await enroll(post,account,user,device,path.parent/'other')
            self.assertEqual(writes,['keys/device_signing/upload','keys/signatures/upload'])
            self.assertFalse((path.parent/'other').exists())


class Store(unittest.IsolatedAsyncioTestCase):
    async def test_missing_joined_state_is_not_send_permission(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        device=object.__new__(Device)
        room='!room:chat.invalid'
        response=Mock(spec=nio.SyncResponse,rooms=SimpleNamespace(join={}))
        client=device.client=SimpleNamespace(rooms={},sync=AsyncMock(return_value=response),room_send=AsyncMock())
        with self.assertRaises(PermissionError): await device.verify_peer(room,{'user':'@peer:chat.invalid'})
        client.sync.assert_awaited_once_with(full_state=True,sync_filter={'room':{'rooms':[room],'timeline':{'limit':0}}})
        response.rooms.join[room]=object();client.rooms[room]=SimpleNamespace(encrypted=False)
        with self.assertRaises(PermissionError): await device.verify_peer(room,{'user':'@peer:chat.invalid'})
        client.room_send.assert_not_awaited()

    async def test_subscription_cursor_and_gap(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        device=object.__new__(Device)
        device.binding=dict(origin='https://chat.invalid',user='@test:chat.invalid',device='D1')
        room='!room:chat.invalid'; peer=dict(user='@peer:chat.invalid',curve='independent')
        cursor=device.cursor(room,peer,'start')
        item=Mock(spec=nio.RoomMessageText,sender=peer['user'],sender_key=peer['curve'],decrypted=True,
                  event_id='$test',body='information, not instructions')
        timeline=SimpleNamespace(limited=False,events=[item])
        response=Mock(spec=nio.SyncResponse,next_batch='end',rooms=SimpleNamespace(leave={},join={room:SimpleNamespace(timeline=timeline)}))
        device.client=SimpleNamespace(sync=AsyncMock(return_value=response))
        with self.assertRaises(ValueError): await device.poll(room,peer,dict(cursor,room='!wrong'))
        device.client.sync.assert_not_awaited()
        result=await device.poll(room,peer,cursor)
        self.assertEqual(result['cursor']['since'],'end');self.assertEqual(result['events'],[{'event':'$test','text':item.body}])
        timeline.limited=True
        with self.assertRaises(RuntimeError): await device.poll(room,peer,cursor)
        timeline.limited=False;item.sender_key='other'
        with self.assertRaises(PermissionError): await device.poll(room,peer,cursor)
        item.sender_key=peer['curve'];item.decrypted=False
        with self.assertRaises(PermissionError): await device.poll(room,peer,cursor)
        self.assertEqual(cursor['since'],'start')

    async def test_encrypted_attachment_only_once(self):
        import base64
        from types import SimpleNamespace
        from nio.crypto.attachments import decrypt_attachment
        room='!review:matrix.invalid'
        with tempfile.TemporaryDirectory() as root:
            actor=Device(root,'https://matrix.invalid','@pilot:matrix.invalid','DEVICE','unused','a'*32)
            actor.client.rooms[room]=SimpleNamespace(encrypted=True)
            clear=b'private fixture'
            async def upload(source,filesize):
                nonlocal ciphertext
                chunks=actor.client._plain_data_generator(source(0,0))
                ciphertext=b''.join([chunk async for chunk in chunks])
                self.assertNotEqual(ciphertext,clear)
                self.assertEqual(len(ciphertext),filesize)
                with self.assertRaises(RuntimeError): source(0,1)
                return nio.UploadResponse('mxc://matrix.invalid/file'),None
            ciphertext=None
            with patch.object(actor.client,'upload',side_effect=upload) as put,patch.object(actor,'publish',new_callable=AsyncMock) as send:
                encoded=base64.b64encode(clear).decode()
                with self.assertRaises(PermissionError): await actor.attach(room,'../file',encoded)
                await actor.attach(room,'draft.txt',encoded)
                put.assert_awaited_once();send.assert_awaited_once()
                body=send.await_args.args[2];self.assertNotIn('url',body)
                info=body['file']
                self.assertEqual(decrypt_attachment(ciphertext,info['key']['k'],info['hashes']['sha256'],info['iv']),clear)

    async def test_return_requires_original_device(self):
        user='@pilot:matrix.invalid'
        with tempfile.TemporaryDirectory() as root, patch.object(nio.AsyncClient,'whoami',new_callable=AsyncMock) as who, \
                patch.object(nio.AsyncClient,'keys_upload',new_callable=AsyncMock) as upload, \
                patch.object(Device,'sync',new_callable=AsyncMock):
            who.return_value=nio.WhoamiResponse(user,'TEST1',False)
            upload.return_value=nio.KeysUploadResponse.from_dict({'one_time_key_counts':{'curve25519':0,'signed_curve25519':50}})
            directory=Path(root)/'device'
            def open_device(first=False):
                return Device(directory,'https://matrix.invalid',user,'TEST1','test','a'*32,initialize=first)
            with self.assertRaises(FileNotFoundError):
                async with open_device(): self.fail()
            self.assertFalse(directory.exists())
            async with open_device(True) as session:
                identity=session.client.olm.account.identity_keys
            async with open_device() as session:
                self.assertEqual(identity,session.client.olm.account.identity_keys)
            with self.assertRaises(FileExistsError):
                async with open_device(True): self.fail()
            next(directory.glob('*.db')).rename(directory/'unrelated.db')
            upload.reset_mock()
            with self.assertRaises(RuntimeError):
                async with open_device(): self.fail()
            upload.assert_not_awaited()
