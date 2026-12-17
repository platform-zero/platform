from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
from audit_soak import series,encode


class SyntheticTrace(unittest.TestCase):
    def test_framing_and_duration_controls_only(self):
        rows=[encode(dict(index=i,elapsedMs=i*60000,guestTick=1+i*60*10**9,sample=f'{i:064x}',
                          usedBytes=8192,durationMs=510,freeBytes=10**10,
                          findings={'p0v3-vm-grafana':'missing'} if 5<=i<8 else {})) for i in range(4321)]
        raw=b''.join(rows)
        totals,stats=series(raw)
        self.assertEqual(totals['alerts'],1)
        self.assertEqual(stats['p95Ms'],510)
        self.assertFalse(stats['releaseCredit'])
        doubled=raw.replace(b'\n',b'\n\n')
        self.assertEqual(series(doubled,double_lf=True)[0],totals)
        for bad in (doubled,raw[:-1],b''.join(rows[:-1]),rows[1]+b''.join(rows[1:]),
                    raw.replace(b'"elapsedMs":60000,',b'"elapsedMs":100000,',1)):
            with self.assertRaises(ValueError):series(bad)
