"""Full SSO build request. Registration alone must not change release membership."""
import json
from pathlib import Path


def selection():
    def unique(items):
        result = dict(items)
        if len(result) != len(items):
            raise ValueError('duplicate release key')
        return result

    path = Path(__file__).resolve().parents[2]/'release/p0-canonical-full.json'
    release = json.loads(path.read_bytes(), object_pairs_hook=unique)
    return dict(schemaVersion=2, authMode='sso', fullStack=True, fragments=release['fragments'])


if __name__ == '__main__':
    print(json.dumps(selection(), sort_keys=True))
