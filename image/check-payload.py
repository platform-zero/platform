#!/usr/bin/python3
"""Match the complete compiler unit and OCI directories before installing anything."""
from pathlib import Path
import re
import sys


def check(bundle):
    def names(filename, pattern):
        path = bundle/filename
        if path.is_symlink() or not path.is_file():
            raise ValueError('unsafe inventory: '+filename)
        result = set()
        for row in path.read_bytes().decode('ascii').splitlines(keepends=True):
            match = re.fullmatch(pattern + '\n', row)
            if not match or match[1] in result:
                raise ValueError('invalid or duplicate entry in '+filename)
            result.add(match[1])
        return result

    def exact(directory, expected):
        path = bundle/directory
        if path.is_symlink() or not path.is_dir():
            raise ValueError('unsafe directory: '+directory)
        files = set(path.iterdir())
        if ({p.name for p in files} != expected or
                any(p.is_symlink() or not p.is_file() or p.stat().st_nlink != 1 for p in files)):
            raise ValueError('unexpected, missing or linked payload in '+directory)

    images = names('images.tsv', r'([a-z][a-z0-9-]{0,39}\.oci)\t[a-f0-9]{64}')
    exact('images', images)
    services = names('services.list', r'([a-zA-Z0-9][a-zA-Z0-9_.-]*)\.service')
    containers = {name+'.container' for name in services}
    networks = set()
    if (bundle/'units').is_symlink():
        raise ValueError('linked unit directory')
    for name in containers:
        unit = bundle/'units'/name
        if unit.is_symlink() or not unit.is_file():
            raise ValueError('missing or linked container: '+name)
        for line in unit.read_text().splitlines():
            if line.startswith('Network=') and line != 'Network=none':
                network = line.removeprefix('Network=').partition(':')[0]
                if not re.fullmatch(r'p0v3-vm-net-[a-z][a-z0-9-]{0,39}\.network', network):
                    raise ValueError('invalid network: '+name)
                networks.add(network)
    exact('units', containers | networks)


if __name__ == '__main__':
    check(Path(sys.argv[1]))
