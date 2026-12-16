#!/usr/bin/python3 -IB
"""Offline negative controls for a real compiler export. No boot or installer override."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import sys
import tempfile

IMAGE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(IMAGE/'domain'))
import install
import owner_package
import owner_release

check_sql = runpy.run_path(str(IMAGE/'check-databases.py'))['check']


def refused(check, path):
    try:
        check(path)
    except (KeyError, ValueError, OSError):
        return
    raise AssertionError('changed projection accepted')


def verify(base, export, tmp):
    owner_release.check_bundle(export)
    bundle = tmp/'bundle'
    shutil.copytree(base, bundle, ignore=lambda root, _: ['images'] if Path(root)==base else [])
    assert not owner_package.present(bundle)
    # Refuse all cross-graph substitutions before adding the first member.
    for name in owner_package.SHARED:
        member = bundle/name
        saved = member.read_bytes()
        member.write_bytes(saved+b'\n')
        refused(lambda b: owner_package.attach(b, export), bundle)
        assert not owner_package.present(bundle)
        member.write_bytes(saved)
    owner_package.attach(bundle, export)
    assert owner_package.present(bundle)
    refused(lambda b: owner_package.attach(b, export), bundle)
    profile = bundle/'site-operator-sso-templates'
    assert owner_release.check_bundle(bundle)==profile
    check_sql(bundle)
    manifest = bundle/'site-operator-sso.json'
    original = manifest.read_bytes()
    # Manifest membership isn't the admission decision. Exercise the real hook
    # only for an unadmitted projection; never create a fake lock or image.
    # Omitted archives keep this synthetic package outside any real lock.
    pin = owner_package.bundle_digest(bundle)
    assert pin != hashlib.sha256(original).hexdigest()
    try:
        install.install(bundle, tmp/'unbuilt', tmp/'helpers')
    except ValueError as exc:
        assert 'has not been admitted' in str(exc)
    else:
        raise AssertionError('unreviewed projection installed')
    assert not (tmp/'unbuilt').exists() and not (tmp/'helpers').exists()
    refused(lambda b: install.check_image(b, manifest), bundle)
    for name in ('initializers.tsv','images.tsv','release-inputs/mail-bootstrap.py',
                 'units/p0v3-vm-jellyfin-media-init.container','site-full-sso-templates/identity-realm.json'):
        member = bundle/name
        saved = member.read_bytes()
        member.write_bytes(saved+b'\n')
        assert owner_package.bundle_digest(bundle)!=pin
        member.write_bytes(saved)
    images = bundle/'images'
    images.mkdir()
    adapter = images/'sogo-session.oci'
    adapter.write_bytes(b'synthetic-a')
    first = owner_package.bundle_digest(bundle)
    adapter.write_bytes(b'synthetic-b')
    assert len({first, pin, owner_package.bundle_digest(bundle)})==3
    adapter.unlink()
    adapter.symlink_to(manifest)
    refused(owner_package.bundle_digest, bundle)
    adapter.unlink()
    images.rmdir()
    unexpected = bundle/'site-operator-other'
    unexpected.touch()
    refused(owner_package.present, bundle)
    unexpected.unlink()
    assert owner_package.bundle_digest(bundle)==pin
    # Rehash each corrupted file: the independent contract, not stale hashes,
    # must reject these. Everything here is a temporary copy.
    def alter(name, changed):
        member=profile/name
        before=member.read_bytes()
        assert before!=changed
        member.write_bytes(changed)
        document=json.loads(original)
        document['templates'][name]=hashlib.sha256(changed).hexdigest()
        manifest.write_text(json.dumps(document,separators=(',',':'))+'\n')
        refused(owner_release.check_bundle, bundle)
        if name=='corpus-db-setup.sql':
            refused(check_sql, bundle)
        member.write_bytes(before)
        manifest.write_bytes(original)
    for name in ('mas.yaml','wikijs-members.json','corpus-db-setup.sql','searxng-settings.yml',
                 'homeassistant-configuration.yaml','sogo.conf','jupyterhub-notelab.env','donetick-actor-enroll.env',
                 'donetick-circle-lead-signup.json','jellyfin-full-case-profile','erp-site-bootstrap.env',
                 'planka-oidc-subjects.json','seafile-oidc.json','mastodon-oidc-subjects.json'):
        alter(name, (bundle/'site-templates'/name).read_bytes())
    # No semantic rule above singles out this unmodified template. Even a
    # self-consistent change to the underlying authentication policy must fail.
    hba='postgres-hba.conf'
    alter(hba,(profile/hba).read_bytes()+b'\n# unexpected change\n')
    realm=json.loads((profile/'identity-realm.json').read_bytes())
    realm['users'][0]['groups'].append('/admins')
    alter('identity-realm.json',json.dumps(realm).encode())
    mail=json.loads((profile/'mail-seed.json').read_bytes())
    accounts,=[m['arguments']['create'] for m in mail if m['method']=='x:Account/set']
    for key,grant in [('mailbox','emailSend'),('sender','emailReceive'),('groupoperator','impersonate')]:
        rights=accounts[key]['permissions']['enabledPermissions']
        rights[grant]=True
        alter('mail-seed.json',json.dumps(mail).encode())
        del rights[grant]
    # The opposite direction must be refused too: a valid owner directory
    # does not authorize an empty lab corpus, even under another overlay name.
    sql='corpus-db-setup.sql'
    lab=bundle/'site-full-sso-templates'/sql
    assert not lab.exists()
    shutil.copyfile(profile/sql,lab)
    refused(check_sql,bundle)
    lab.unlink()
    inventory=bundle/'site-render.tsv'
    rows=inventory.read_bytes()
    inventory.write_bytes(rows.replace(b'0400',b'0440',1))
    refused(owner_release.check_bundle,bundle)
    inventory.write_bytes(rows)
    bindings=bundle/'inputs.tsv'
    rows=bindings.read_bytes()
    changed=rows.replace(b'\tjellyfin,jellyfin-media-init\tsite-render',b'\tjellyfin\tsite-render',1)
    assert rows!=changed
    bindings.write_bytes(changed)
    refused(owner_release.check_bundle,bundle)
    bindings.write_bytes(rows)
    member=profile/'mas.yaml'
    saved=tmp/'saved'
    member.rename(saved)
    for link in (member.hardlink_to,member.symlink_to):
        link(saved)
        refused(owner_release.check_bundle,bundle)
        member.unlink()
    saved.rename(member)
    assert owner_release.check_bundle(bundle)==profile
    check_sql(bundle)
    print('PASS: owner projection, SQL separation, changed bindings, grants, recipients and links')


if __name__=='__main__':
    if os.geteuid()==0 or not sys.flags.isolated or sys.flags.optimize:
        raise SystemExit('use non-root isolated Python with assertions')
    os.umask(0o077)
    base,export=(Path(s).resolve(strict=True) for s in sys.argv[1:])
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
        verify(base,export,Path(tmp))
