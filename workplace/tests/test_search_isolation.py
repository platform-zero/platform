"""Start the actual connector but send no upstream query or destination."""
import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
from search_isolation import connector,launch,isolated


class Isolation(unittest.TestCase):
    def test_connector_without_traffic(self):
        launch([str(Path(__file__).resolve())])

    def test_integrated_without_traffic(self):
        launch([str(Path(__file__).resolve()),'--local'],integrated=True)


if __name__=='__main__':
    if sys.argv[-2:-1]==['--isolated-search']:
        local=sys.argv[1]=='--local'
        with tempfile.TemporaryDirectory(prefix='p0-pw-',dir='/dev/shm') as path:
            left,right=socket.socketpair()
            with left,right,socket.socket() as server:
                assert isolated(local) and not isolated(not local)
                fields=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
                assert int(fields['CapEff'],16)==0 and int(fields['NoNewPrivs'])==1
                server.bind(('127.0.0.1',0)); server.listen()
                with socket.create_connection(server.getsockname(),timeout=3): pass
                with connector(int(sys.argv[-1]),integrated=local)(left,Path(path)):
                    counts=json.loads((Path(path)/'search-counts.json').read_bytes())
                    assert not any(counts.values())
    else: unittest.main()
