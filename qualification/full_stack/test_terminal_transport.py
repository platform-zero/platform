import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest

from terminal_transport import remove_nics, RESTRICTED, RTC


class Removal(unittest.TestCase):
    def exchange(self, rtc, behavior):
        errors, requested = [], []
        with tempfile.TemporaryDirectory(dir='/dev/shm') as private, socket.socket(socket.AF_UNIX) as endpoint:
            qmp = Path(private)/'qmp'
            endpoint.bind(str(qmp)); endpoint.listen(); endpoint.settimeout(2)
            def serve():
                try:
                    with endpoint.accept()[0] as conn, conn.makefile('rwb') as f:
                        def send(record):
                            f.write(json.dumps(record).encode()+b'\n'); f.flush()
                        send({'QMP':{}})
                        request = json.loads(f.readline())
                        requested.append(request)
                        send({'return':{},'id':request['id']})
                        ok = behavior in ('early','late','real-backend')
                        def deleted(path, **fields):
                            send({'event':'DEVICE_DELETED','data':{'path':path,**fields}})
                        for _ in range(2 if rtc else 1):
                            request = json.loads(f.readline()); requested.append(request)
                            name = request['arguments']['id']; path = '/machine/peripheral/'+name
                            if behavior == 'early': deleted(path, device=name)
                            if behavior == 'foreign': deleted(path, device='not-a-client-nic')
                            if behavior == 'foreign-child': deleted('/machine/peripheral/not-a-client-nic/virtio-backend')
                            if behavior in ('real-backend','child-only','duplicate-child'): deleted(path+'/virtio-backend')
                            if behavior == 'duplicate-child': deleted(path+'/virtio-backend')
                            if behavior == 'refused': send({'event':'DEVICE_UNPLUG_GUEST_ERROR','data':{'device':name}})
                            send({'return':{},'id':request['id']})
                            if behavior in ('late','real-backend'): deleted(path,device=name)
                        if ok:
                            for _ in range(2 if rtc else 1):
                                request = json.loads(f.readline()); requested.append(request)
                                send({'return':{},'id':request['id']})
                except (ConnectionError, BrokenPipeError): pass
                except Exception as exc: errors.append(type(exc).__name__)
            t = threading.Thread(target=serve, daemon=True); t.start()
            try:
                if behavior in ('early','late','real-backend'):
                    self.assertEqual(remove_nics(qmp,rtc=rtc,timeout=2), (RESTRICTED,RTC) if rtc else (RESTRICTED,))
                else:
                    with self.assertRaises((TimeoutError,RuntimeError,ValueError)):
                        remove_nics(qmp,rtc=rtc,timeout=2)
            finally:
                t.join(3)
            self.assertFalse(t.is_alive()); self.assertFalse(errors)
            self.assertEqual(requested[0]['execute'], 'qmp_capabilities')
            count = 2 if rtc else 1
            self.assertTrue(all(r['execute']=='device_del' for r in requested[1:1+count]))
            expected = (['p0web','rtclan'] if rtc else ['p0web']) if behavior in ('early','late','real-backend') else []
            self.assertEqual([(r['execute'],r['arguments']['id']) for r in requested[1+count:]],
                             [('netdev_del', name) for name in expected])

    def test_event_can_precede_or_follow_command_ack(self):
        for rtc in (True,False):
            for timing in ('early','late','real-backend'):
                with self.subTest(rtc=rtc,timing=timing): self.exchange(rtc,timing)

    def test_ack_alone_guest_error_and_foreign_event_do_not_pass(self):
        for behavior in ('no-event','refused','foreign','foreign-child','child-only','duplicate-child'):
            with self.subTest(behavior=behavior): self.exchange(False,behavior)

    def test_refuses_non_socket(self):
        with tempfile.TemporaryDirectory(dir='/dev/shm') as p:
            p=Path(p)/'qmp'; p.touch()
            with self.assertRaises(ValueError): remove_nics(p,rtc=True)
