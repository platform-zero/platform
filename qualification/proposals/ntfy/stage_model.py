"""Build only the synthetic wire boundary for the outer no-product control."""
import os
from pathlib import Path
import shutil
import sys
from test_original import Control,n


def main(dest):
    assert os.getuid()==0 and dest.is_absolute() and not dest.exists();dest.mkdir(mode=0o700);c=Control();c.setUp()
    try:
        c.o.install();seal,rows=c.o.verify();assert not rows
        handoff=c.o.run/'control-service';c.o.take_publisher(handoff);n.save(dest/'install-service',n.read(handoff));handoff.unlink();n.save(dest/'seal',n.raw(seal))
        (dest/'source').mkdir(mode=0o700)
        for k in ('auth','cache'):
            p=dest/'source'/(k+'.db');shutil.copyfile(c.o.volume/p.name,p);p.chmod(0o600)
        for person in n.PEOPLE:n.save(dest/person,n.read(c.o.home/(person+'-token')))
    finally:c.doCleanups()


if __name__=='__main__':main(Path(sys.argv[1]))
