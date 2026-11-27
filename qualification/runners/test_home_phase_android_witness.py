#!/usr/bin/python3
"""Pure false/foreign UI and MediaSession observations; core alone runs tests."""
import importlib.util
from pathlib import Path
import unittest
spec=importlib.util.spec_from_file_location('home_phase_android_witness',
    Path(__file__).with_name('home_phase_android_witness.py'))
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)

ORIGINAL={'ownerId':'original-owner','itemId':'original-audio','itemName':'Platform Zero private tone'}
DUMP='''ownerPid=301 ownerUid=10123 userId=0 package=org.jellyfin.mobile active=true
  metadata: android.media.metadata.MEDIA_ID=original-audio, android.media.metadata.TITLE=Platform Zero private tone}
  state=PlaybackState {state=3, position=700, buffered position=0, speed=1.0, updated=123}
'''
def session(device='device-original',item='original-audio',position=7000000,checkin='t1'):
    return {'UserId':'original-owner','Client':'Jellyfin Android','IsActive':True,
        'NowPlayingItem':{'Id':item},'Id':'session-original','DeviceId':device,
        'PlayState':{'PositionTicks':position},'LastPlaybackCheckIn':checkin}

class AndroidWitnessFaults(unittest.TestCase):
    def test_original_media_session_and_server_advance(self):
        app=w.jellyfin_media_session(DUMP,'org.jellyfin.mobile',ORIGINAL)
        self.assertEqual(app['itemId'],'original-audio')
        first=w.jellyfin_session([session()],ORIGINAL)
        second=w.jellyfin_session([session(position=16000000,checkin='t2')],ORIGINAL,first)
        self.assertGreater(second['positionTicks'],first['positionTicks'])
    def test_foreign_media_id_or_package_refused(self):
        for dump in (DUMP.replace('original-audio','foreign-audio'),
                     DUMP.replace('package=org.jellyfin.mobile','package=org.other.app'),
                     DUMP.replace('state=3','state=2'),DUMP+DUMP):
            with self.subTest(dump=dump),self.assertRaises(w.a.Refused):
                w.jellyfin_media_session(dump,'org.jellyfin.mobile',ORIGINAL)
    def test_spoofed_or_stale_server_session_refused(self):
        first=w.jellyfin_session([session()],ORIGINAL)
        for rows in ([session(item='foreign')],[session(),session()],
                     [session(device='foreign',position=8000000,checkin='t2')],
                     [session(position=8000000,checkin='t1')],
                     [session(position=7000000,checkin='t2')]):
            with self.subTest(rows=rows),self.assertRaises(w.a.Refused):
                w.jellyfin_session(rows,ORIGINAL,first)
    def setUp(self):
        self.notification={'originalRecorderEvent':'2026-11-17T00:01:02+00:00',
            'originalNotificationId':'a12_case_source',
            'originalNotificationMessage':
                'Original recorder event 2026-11-17T00:01:02+00:00 notification a12_case_source'}
    def test_original_notification_visible(self):
        result=w.visible_original_notification([{'package':'io.homeassistant.companion.android.minimal',
            'text':self.notification['originalNotificationMessage']}],
            self.notification)
        self.assertEqual(result['originalNotificationId'],'a12_case_source')
    def test_false_or_foreign_notification_refused(self):
        package='io.homeassistant.companion.android.minimal'
        for nodes in ([{'package':package,'text':'Original recorder event 2026-11-17T00:01:02+00:00 notification a12_case_other'}],
            [{'package':package,'text':'Original recorder event 2026-11-17T00:01:02+00:00'}],
            [{'package':package,'text':'Original recorder event 2026-11-17T00:01:03+00:00 notification a12_case_source'}],
            [{'package':'org.other.app','text':self.notification['originalNotificationMessage']}],
            [{'package':package,'text':self.notification['originalNotificationMessage']},
             {'package':package,'text':'irrelevant'}]*4097):
            with self.subTest(nodes=len(nodes)),self.assertRaises(w.a.Refused):
                w.visible_original_notification(nodes,self.notification)

if __name__=='__main__':unittest.main()
