"""Synthetic camera, microphone and speaker readback at the stock emulator's device boundary."""
from contextlib import contextmanager
import hashlib
import math
import os
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
import zlib


def blue_png(path):
    def chunk(kind, data):
        return struct.pack('>I',len(data))+kind+data+struct.pack('>I',zlib.crc32(kind+data))
    header=struct.pack('>IIBBBBB',320,240,8,2,0,0,0)
    rows=(b'\0'+b'\x00\x00\xff'*320)*240
    path.write_bytes(b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',header)+chunk(b'IDAT',zlib.compress(rows))+chunk(b'IEND',b''))


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try: proc.wait(timeout=4)
        except sp.TimeoutExpired: proc.kill();proc.wait()


def certificates(p):
    # Unrelated to site TLS or app sessions. This CA only authenticates a disposable
    # emulator control socket. Never install it on the device or export these keys.
    def ssl(*args):
        sp.run(['openssl',*args],cwd=p,stdout=sp.DEVNULL,stderr=sp.DEVNULL,check=True)
    ssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Disposable emulator control CA',
        '-addext','basicConstraints=critical,CA:TRUE','-keyout','ca.key','-out','ca.crt')
    for role in ('server','client'):
        ssl('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN='+('localhost' if role=='server' else 'fixture'),
            '-keyout',role+'.key','-out',role+'.csr')
        (p/'extensions').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage='+role+'Auth\n'+('subjectAltName=DNS:localhost,IP:127.0.0.1\n' if role=='server' else ''))
        ssl('x509','-req','-in',role+'.csr','-CA','ca.crt','-CAkey','ca.key','-CAcreateserial','-days','1','-extfile','extensions','-out',role+'.crt')
    (p/'ca.key').unlink()


def energy(data,rate):
    samples=struct.unpack('<'+'h'*(len(data)//2),data)
    total=sum(x*x for x in samples)
    if not total:return 0.,0.
    w=2*math.pi*440/rate
    real=sum(x*math.cos(w*i) for i,x in enumerate(samples));imag=sum(x*math.sin(w*i) for i,x in enumerate(samples))
    return math.sqrt(total/len(samples))/32768,2*(real**2+imag**2)/(len(samples)*total)


def audio_schema(path):
    # Debian's grpc_tools rejects proto3 optional fields in the unrelated
    # camera controls. Project only the three unmodified audio declarations
    # and their original wire package from the independently pinned SDK.
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!='9a4b0f704b0d4cdda652f89fbd50bb3d54da3d46ec8efe6e8b2a2a135ef10e69':
        raise ValueError('unexpected emulator controller schema')
    text=raw.decode('utf-8')
    lines=text.splitlines()
    header=[next(line for line in lines if line.startswith(prefix)) for prefix in
            ('syntax =','package ','import "google/protobuf/empty.proto"','service EmulatorController {')]
    methods=[next(line for line in lines if line.startswith('    rpc '+name+'('))
             for name in ('streamAudio','injectAudio','getMicrophoneState')]
    messages=text[text.index('\nmessage AudioFormat {'):text.index('\nmessage SmsMessage {')]
    return '\n'.join([*header,*methods,'}',messages])


@contextmanager
def buses(site):
    """Generate bindings from this SDK's controller.proto. Connect after the AVD starts."""
    import grpc
    import progress
    import grpc_tools
    from grpc_tools import protoc
    from google.protobuf.empty_pb2 import Empty
    sdk=Path(os.environ['ANDROID_HOME']); proto=sdk/'emulator/lib/emulator_controller.proto'
    with tempfile.TemporaryDirectory(dir=site) as tmp:
        p=Path(tmp);certificates(p);photo=p/'blue.png';blue_png(photo)
        schema=p/proto.name
        schema.write_text(audio_schema(proto))
        if protoc.main(['protoc','-I'+tmp,'-I'+str(Path(grpc_tools.__file__).resolve().parent/'_proto'),'--python_out='+tmp,'--grpc_python_out='+tmp,str(schema)]):raise RuntimeError('SDK emulator audio bindings unavailable')
        sys.path.insert(0,tmp)
        try:
            import emulator_controller_pb2 as P
            from emulator_controller_pb2_grpc import EmulatorControllerStub
        finally:sys.path.remove(tmp)
        creds=grpc.ssl_channel_credentials((p/'ca.crt').read_bytes(),(p/'client.key').read_bytes(),(p/'client.crt').read_bytes())
        @contextmanager
        def audio():
            done=threading.Event()
            with grpc.secure_channel('127.0.0.1:8554',creds) as channel:
                grpc.channel_ready_future(channel).result(timeout=progress.bound(12));stub=EmulatorControllerStub(channel)
                if stub.getMicrophoneState(Empty(),timeout=progress.bound(4)).realAudioEnabled:raise RuntimeError('physical microphone enabled')
                freq=48000;fmt=P.AudioFormat(samplingRate=freq,format=P.AudioFormat.AUD_FMT_S16,channels=P.AudioFormat.Mono,mode=P.AudioFormat.MODE_REAL_TIME)
                tone=b''.join(struct.pack('<h',round(8000*math.sin(2*math.pi*880*i/freq))) for i in range(2400))
                def feed():
                    while not done.is_set():
                        yield P.AudioPacket(format=fmt,audio=tone)
                        done.wait(.05)
                mic=stub.injectAudio.future(feed(),timeout=progress.bound(300))
                def sample():
                    if mic.done():raise RuntimeError('emulated microphone stopped: '+mic.code().name)
                    rate=16000; target=rate # half a second of mono s16le
                    stream=stub.streamAudio(P.AudioFormat(samplingRate=rate,format=P.AudioFormat.AUD_FMT_S16,channels=P.AudioFormat.Mono),timeout=progress.bound(5))
                    try:
                        data=bytearray()
                        for pkt in stream:
                            data.extend(pkt.audio)
                            if len(data)>=target:return energy(data[:target],rate)
                        return 0.,0.
                    finally:stream.cancel()
                try:yield sample
                finally:done.set();mic.cancel()
        yield {'RTC_CAMERA':str(photo),'RTC_CONTROL_CERTS':tmp},audio
