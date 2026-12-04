"""Measure sender-red pixels on the phone display. Do not write screenshots to disk."""
import struct


def red_fraction(device):
    frame=device.cmd('exec-out','screencap')
    if len(frame)<16: raise ValueError('short screencap')
    w,h,fmt=struct.unpack_from('<III',frame)
    if fmt not in (1,2) or not (200<=w<=4096 and 200<=h<=4096): raise ValueError('unexpected phone display format')
    header=len(frame)-4*w*h
    if header not in (12,16): raise ValueError('unexpected screencap length')
    # Sample the central 80%, excluding the status/navigation bars. A red icon alone is insufficient.
    red=total=0
    for y in range(h//10,h*9//10,12):
        for x in range(w//10,w*9//10,12):
            i=header+4*(y*w+x);r,g,b=frame[i:i+3]; red+=int(r>175 and g<75 and b<75);total+=1
    return red/total
