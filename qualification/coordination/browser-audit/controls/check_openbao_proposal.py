"""Check the OpenBao WEB proposal on temporary copies of public source only."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

CONTROLS = Path(__file__).resolve().parent
RUNNERS = CONTROLS.parents[2] / 'runners'
PATCH = CONTROLS.parent / 'proposals/openbao.patch'


def main():
    with tempfile.TemporaryDirectory(prefix='openbao-offline-') as tmp:
        root = Path(tmp)
        runners = root / 'qualification/runners'
        runners.mkdir(parents=True)
        for name in ('keykeeper_bao.py', 'test_keykeeper_bao.py', 'portable_site.py', 'd05_identity_common.py'):
            shutil.copyfile(RUNNERS / name, runners / name)
        shutil.copyfile(CONTROLS / 'openbao_ui.py', runners / 'openbao_ui.py')
        for flags in (['--check'], []):
            subprocess.run(['git', 'apply', *flags, str(PATCH)], cwd=root, check=True)
        # Isolated interpreter: use only the copied reader and synthetic fixtures.
        subprocess.run([sys.executable, '-IB', '-c',
                        "import sys, unittest; sys.path.insert(0, '.'); unittest.main(module=None)",
                        '-v', 'openbao_ui', 'test_keykeeper_bao.BaoTest.'
                        'test_ui_record_never_opens_create_or_edit_in_restore_and_requires_native_reveal'],
                       cwd=runners, check=True)


if __name__ == '__main__':
    main()
