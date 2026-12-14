import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'clients'))
import media
try:
    import av
except ImportError:
    av=None


class Media(unittest.TestCase):
    def test_authorization_binds_session_to_device(self):
        device=uuid4().hex; token=uuid4().hex
        header=media.client_header(device,token)
        self.assertIn(f'DeviceId="{device}"',header)
        self.assertTrue(header.endswith(f', Token="{token}"'))
        for invalid in ('',token+'"',token+',',token+'\r\n'):
            with self.assertRaises(ValueError): media.client_header(device,invalid)

    @unittest.skipUnless(av,'requires Debian python3-av')
    def test_real_mp4(self):
        raw=io.BytesIO()
        with av.open(raw,'w',format='mp4') as film:
            stream=film.add_stream('mpeg4',rate=10)
            stream.width=64
            stream.height=48
            for i in range(40):
                frame=av.VideoFrame(64,48,'rgb24')
                rgb=b'\xff\x00\x00' if i<10 else b'\x00\x00\xff'
                frame.planes[0].update(rgb*64*48)
                for packet in stream.encode(frame): film.mux(packet)
            for packet in stream.encode(): film.mux(packet)
        result=media.decode(raw.getvalue(),1,1)
        self.assertGreater(result['initial'][0],190)
        self.assertGreater(result['rgb'][2],190)
        self.assertEqual(result['positionTicks'],2*media.TICKS)
        self.assertGreaterEqual(result['frames'],10)

    @patch('http.client.HTTPSConnection')
    def test_ambiguous_stop_not_repeated(self,connect):
        from unittest.mock import Mock
        video=Mock(status=200)
        video.headers.get_content_type.return_value='video/mp4'
        video.read.return_value=b'fixture'
        conn=connect.return_value
        conn.getresponse.side_effect=[video,Mock(status=204),Mock(status=204),TimeoutError()]
        with patch.object(media,'decode',return_value={'positionTicks':25000000}),self.assertRaises(TimeoutError):
            media.play(urlsplit('https://media.invalid'),None,{},str(uuid4()),0,2)
        self.assertEqual([c.args[1] for c in conn.request.call_args_list[1:]],
                         ['/Sessions/Playing','/Sessions/Playing/Progress','/Sessions/Playing/Stopped'])
