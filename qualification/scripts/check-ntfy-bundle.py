#!/usr/bin/python3
"""Review a canonical compile-only NTFY1 bundle. No guest image, site or admission."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

SUITE = Path(__file__).resolve().parents[1]
ROUTE_PIN = '32cd51e69a020ad0698feb5fa3b14a85eca462154122d15789130f711313a838'
HOSTS = ('ntfy.p0.home.arpa', 'ntfy-native.p0.home.arpa')
PINS = {
    'images.tsv': '583fb21912cdd21c611c9bae7ccfa1be5f80b411fffb1dff46b7e3019c367a48',
    'initializers.tsv': '9f9d917ac1074ae94f420f7685400809ca1ca5413372db5b83fce49c28594b00',
    'services.list': '8b272b45a8d70490bddd7ddb6c55f14b0df72f087a95591b215978ee28609bc5',
    'site-policy.list': '75e9b11987d8f5ed97204478aab91243c1de8b2afe0c8c292cec0f50b9b8674d',
    'site-ntfy-templates/caddy.json': '90d6c10791a3438cc359131d8aea00e41ff11819f37fc7fc6ec2e3907e1b81dc',
    'site-ntfy-templates/identity-realm.json': '57f199ebd1f6f354cb474dbdebfae5c9b680e8d023f82cb4364264f79903fa61',
    'site-ntfy-templates/identity-runtime.env': '1d0863ca320fc26ab548ed881c4cee5919a71d474a7ecf45013cec1e7ae54f85',
    'site-ntfy-templates/mail-seed.json': '9bb4c69e1d773d3efc0563b7d26a6de0359ae5105267de50e44b3762616dba0c',
    'site-ntfy-templates/mail-users.json': '7f8be13e191304c93bf44b298c30edb7aa9d5fb476343aab84f1120b3e0e1cc2',
    'site-ntfy-templates/ntfy-config.yml': '90ed4cf1d92672637e570c23edcdaff54ad035d57e8dcd25801895c9036659d7',
}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def pair(caddy):
    routes = caddy['apps']['http']['servers']['srv0']['routes']
    selected = []
    for host in HOSTS:
        matches = [r for r in routes if any(host in m.get('host', ()) for m in r.get('match', ()))]
        need(len(matches) == 1 and matches[0]['match'] == [{'host': [host]}], 'wrong ntfy host projection')
        selected.append(matches[0])
    return json.dumps(selected, sort_keys=True, separators=(',', ':')).encode('utf-8')


def check(bundle):
    need(bundle.is_dir() and bundle.resolve() == bundle, 'expected a canonical compiler bundle directory')
    data = {}
    for name, pin in PINS.items():
        p = bundle / name
        need(p.resolve() == p and p.is_file() and 0 < p.stat().st_size <= 512_000, 'missing compiled file: '+name)
        raw = p.read_bytes()
        need(hashlib.sha256(raw).hexdigest() == pin, 'changed compiled file: '+name)
        data[name] = raw
    alt = bundle/'site-ntfy-templates'
    need({str(p.relative_to(bundle)) for p in alt.iterdir()} == {n for n in PINS if n.startswith(alt.name+'/')},
         'unexpected ntfy template closure')
    projected = pair(json.loads(data['site-ntfy-templates/caddy.json']))
    need(hashlib.sha256(projected).hexdigest() == ROUTE_PIN, 'changed ntfy route pair')
    script = "const fs=require('node:fs');require(process.argv[1]).routes(fs.readFileSync(0,'utf8'),process.argv[2]);"
    subprocess.run(['node','-e',script,SUITE/'runners/guest_ntfy_routes.cjs',ROUTE_PIN], input=projected,
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    return hashlib.sha256(''.join(f'{PINS[n]}  {n}\n' for n in sorted(PINS)).encode()).hexdigest()


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: check-ntfy-bundle.py COMPILED_BUNDLE')
    try:
        digest = check(Path(sys.argv[1]).absolute())
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        raise SystemExit('NTFY1 compile-only review refused; no admission') from None
    print(f'NTFY1 compiled closure SHA-256 {digest}; two-route projection {ROUTE_PIN}; no admission')
