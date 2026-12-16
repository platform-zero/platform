"""Runs inside the returning research lane, via stdin; no write API or key exchange."""
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys

import olm


def verify(root, payload):
    info, event = payload['expected'], payload['event']
    device, peer = info['device'], info['peer']
    assert re.fullmatch('[0-9A-F]{16}', device)
    me = '@chatbob:matrix.p0.home.arpa'
    origin = 'https://matrix.p0.home.arpa'
    binding = json.loads((root/'binding.json').read_bytes())
    assert binding['binding'] == dict(origin=origin, user=me, device=device)
    assert event['type']=='m.room.encrypted' and event['sender']==peer['user']=='@chatalice:matrix.p0.home.arpa'
    content = event['content']
    assert content['algorithm']=='m.megolm.v1.aes-sha2' and content['sender_key']==peer['curve']
    assert content['device_id']==peer['id'] and event['room_id']==info['room']
    path = root/f'{me}_{device}.db'
    assert path.is_file() and not path.is_symlink() and not Path(str(path)+'-wal').exists()
    db = sqlite3.connect(path.as_uri()+'?mode=ro&immutable=1',uri=True)
    try:
        assert db.execute('PRAGMA integrity_check').fetchall()==[('ok',)]
        account, = db.execute('SELECT id,account FROM accounts WHERE user_id=? AND device_id=?',(me,device)).fetchall()
        session, = db.execute('SELECT session,fp_key,sender_key FROM megolminboundsessions '
                              'WHERE account_id=? AND room_id=? AND session_id=?',
                              (account[0],info['room'],content['session_id'])).fetchall()
    finally:
        db.close()
    assert session[1:]==(peer['signing'],peer['curve'])
    assert olm.Account.from_pickle(account[1],info['password']).identity_keys==binding['identity']
    crypto = olm.InboundGroupSession.from_pickle(session[0],info['password'])
    assert crypto.id==content['session_id']
    text, _ = crypto.decrypt(content['ciphertext'])
    inner = json.loads(text)
    assert inner['room_id']==info['room'] and inner['type']=='m.room.message' and inner['content']['msgtype']=='m.text'
    digest = hashlib.sha256(inner['content']['body'].encode()).hexdigest()
    assert digest==info['digest']
    return digest


if __name__=='__main__':
    print(verify(Path.home()/'.local/share/p0/matrix',json.load(sys.stdin)))
