"""Bounded headless playback of an explicitly selected short MP4, with real decode."""
import http.client
import io
import json
import re
import time
from uuid import UUID, uuid4

TICKS=10_000_000
LIMIT=32*1024*1024


def client_header(device,token):
    if not re.fullmatch('[a-f0-9]{32}',device) or not re.fullmatch('[A-Za-z0-9._~-]{16,512}',token):
        raise ValueError('invalid media device or access token')
    return f'MediaBrowser Client="P0 Media", Device="Workplace", DeviceId="{device}", Version="1.0", Token="{token}"'


def decode(data,start,seconds):
    import av
    with av.open(io.BytesIO(data),format='mp4',options={'enable_drefs':'0','use_absolute_path':'0'}) as film:
        video=film.streams.video[0]
        if video.width*video.height>1920*1080 or not film.duration or start+seconds>=film.duration/av.time_base:
            raise ValueError('unsupported clip or interval')
        def sample(frame):
            if frame.width*frame.height>1920*1080:
                raise ValueError('unsupported dimensions')
            return list(bytes(frame.reformat(width=1,height=1,format='rgb24').planes[0])[:3])
        first=next(film.decode(video))
        initial=sample(first)
        film.seek(start*av.time_base)
        count=0
        began=time.monotonic()
        for frame in film.decode(video):
            at=frame.time
            if at is None or at<start: continue
            if at>start+seconds+1 or time.monotonic()-began>seconds+15:
                raise ValueError('invalid playback timing')
            time.sleep(max(0,began+(at-start)-time.monotonic()))
            count+=1
            if at>=start+seconds and count>=2:
                return dict(initial=initial,rgb=sample(frame),frames=count,positionTicks=round(at*TICKS))
    raise ValueError('incomplete playback')


def play(url,context,headers,item,start,seconds):
    item=UUID(item).hex
    if not 0<=start<=86400 or not 1<=seconds<=10:
        raise ValueError('invalid playback interval')
    def call(path,body=None):
        conn=http.client.HTTPSConnection(url.hostname,url.port,timeout=20,context=context)
        try:
            if body is None:
                conn.request('GET',path,headers={**headers,'Accept':'video/mp4'})
                response=conn.getresponse()
                if response.status!=200 or response.headers.get_content_type()!='video/mp4':
                    raise ValueError('not an MP4')
                data=response.read(LIMIT+1)
                if len(data)>LIMIT: raise ValueError('clip too large')
                return data
            conn.request('POST',path,body=json.dumps(body).encode(),headers=headers)
            if conn.getresponse().status!=204: raise RuntimeError('playback not acknowledged')
        finally:
            conn.close()
    data=call('/Videos/'+item+'/stream?static=true')
    session=dict(ItemId=item,MediaSourceId=item,PlaySessionId=uuid4().hex,PlayMethod='DirectPlay')
    call('/Sessions/Playing',dict(session,PositionTicks=0,CanSeek=True))
    result=decode(data,start,seconds)
    stopped=dict(session,PositionTicks=result['positionTicks'])
    call('/Sessions/Playing/Progress',dict(stopped,EventName='timeupdate',IsPaused=False))
    call('/Sessions/Playing/Stopped',stopped)
    return {'result':result}
