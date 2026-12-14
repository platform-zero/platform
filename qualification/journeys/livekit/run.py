#!/usr/bin/env python3
"""Run a two-member Element Call on the private-LAN LiveKit VM. Run inside private-lan.sh."""
import argparse
from pathlib import Path
import subprocess as sp
import sys
import wave
import struct
import math

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/'journey_core'))
from disposable_vm import fixture
from scoped import suite_for, web


def sources(site):
    for name,tone,yuv in [('alice',440,(81,90,240)),('bob',880,(41,240,110))]:
        with wave.open(str(site/(name+'.wav')),'wb') as out:
            out.setparams((1,2,48000,0,'NONE','not compressed'))
            out.writeframes(b''.join(struct.pack('<h',int(7200*math.sin(i*2*math.pi*tone/48000))) for i in range(48000)))
        with (site/(name+'.y4m')).open('wb') as out:
            out.write(b'YUV4MPEG2 W320 H240 F15:1 Ip A1:1 C420jpeg\n')
            for i in range(30):
                out.write(b'FRAME\n'+bytes([yuv[0]+(i%4)*3])*76800+bytes([yuv[1]])*19200+bytes([yuv[2]])*19200)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('scratch',type=Path);p.add_argument('--direct',action='store_true');p.add_argument('--apk',type=Path,help='run the stock Element X pair on its own fresh site instead of the two-browser run');a=p.parse_args()
    if sp.check_output(['ip','-o','link','show','dev','rtcpeer'],text=True).split(':')[1].strip() != 'rtcpeer':raise SystemExit('need isolated client LAN')
    if a.apk:
        from phone import run as phone_run
        from android import preflight
        apk=a.apk.resolve(strict=True);preflight(apk)
    scratch=a.scratch.resolve(strict=True)
    mode='direct' if a.direct else 'sso'
    with fixture(a.image.resolve(strict=True),scratch,suite_for(HERE,mode)) as env:
        sources(Path(env['PW_SITE']))
        if a.apk: phone_run(env,scratch,apk)
        else: web(HERE,env,mode)
