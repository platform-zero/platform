"""Run only inside the networkless Android setup client, before app credentials."""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from android_device import device
from android_template import TARGET,pins

if __name__=='__main__':
    home=Path(os.environ['PW_SITE'])
    def mark(stage):
        (home/'stage').write_text(stage)
    mark('template-env')
    anchors=pins(home)
    if (len(sys.argv)!=1 or os.getuid()==0 or not anchors.get('edge') or
            {p.name for p in Path('/sys/class/net').iterdir()}!={'lo'} or any(TARGET.iterdir())):
        raise PermissionError('unexpected template environment')
    mark('template-setup')
    with device(os.environ,TARGET,None,'jellyfin',boot_timeout=300,provision=tuple(anchors),mark=mark):
        pass
    mark('template-seal')
    with (TARGET/'ready').open('x') as receipt:
        json.dump(anchors,receipt,sort_keys=True)
