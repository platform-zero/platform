#!/usr/bin/env python3
"""Create a nonsecret first-boot commissioning record. Never takes a password, token, key or script."""
import argparse
import base64
import os
from pathlib import Path
import re
import stat


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--owner-login', required=True)
    p.add_argument('--owner-email', required=True)
    p.add_argument('--planka-notice', type=Path, required=True, help='operator-provided UTF-8 plain text; no HTML or control characters')
    p.add_argument('--accept-qbittorrent-notice', action='store_true', help='explicit site operator decision; not Planka user acceptance')
    p.add_argument('--private-owner-mail', action='store_true', help='fresh site: provision LOGIN@p0.invalid for native verification delivery only')
    rosters = p.add_mutually_exclusive_group()
    rosters.add_argument('--qbittorrent-private-peer', action='store_true', help='fresh disposable peer opt-in only; does not accept the legal notice')
    rosters.add_argument('--erp-roster', nargs=1, metavar='RESTRICTED', help='fresh disposable ERP Desk visitor; requires private verification delivery')
    rosters.add_argument('--grafana-roster', nargs=2, metavar=('MAINTAINER','VIEWER'), help='fresh Grafana roster with private verification mail')
    rosters.add_argument('--hub-roster', action='store_true', help='fresh disposable Hub: private mail, two fixed slots and one unallocated person')
    rosters.add_argument('--element-roster', nargs=3, metavar=('MEMBER_A','MEMBER_B','NONMEMBER'), help='fresh Element chat: three Matrix accounts; the third must not be admitted to the room')
    rosters.add_argument('--mas-roster', nargs=3, metavar=('MEMBER_A','MEMBER_B','NONMEMBER'), help='fresh chat site: two MAS members and one upstream-only identity; private verification delivery required')
    rosters.add_argument('--prometheus-roster', action='store_true', help='fresh private verification mail for the original owner and one ungrouped metrics visitor')
    rosters.add_argument('--sogo-private-drafts', action='store_true', help='fresh site: two ordinary SOGo users with separate private draft mailboxes, no send grant')
    rosters.add_argument('--forgejo-roster', action='store_true', help='fresh disposable site only: three ordinary Forgejo accounts without repository grants or mail')
    rosters.add_argument('--ntfy-roster', nargs=2, metavar=('SUBSCRIBER','VISITOR'), help='fresh private ntfy reader: two nonstaff issuer logins; requires local mail')
    rosters.add_argument('--seafile-roster', nargs=2, metavar=('READER','OUTSIDER'), help='fresh site: two distinct nonstaff Seafile users without file grants; requires private mail and a capable release')
    rosters.add_argument('--wiki-roster', nargs=3, metavar=('MEMBER_A','MEMBER_B','NONMEMBER'), help='fresh site: two regular members and one identity without wiki access; requires private mail')
    rosters.add_argument('--alertmanager-excluded', metavar='LOGIN', help='fresh private-mail site: one groupless identity, no Alertmanager grant')
    p.add_argument('--smbios', action='store_true', help='emit one QEMU -smbios argument instead of raw record; contains nonsecret owner details')
    p.add_argument('output', type=Path, help='new file in a trusted local directory')
    a = p.parse_args()
    if not re.fullmatch('[a-z][a-z0-9]{2,23}', a.owner_login) or a.owner_login in {
            'admin','administrator','root','guest','system','default','support','rssobserver','true','false','null','yes','off'}:
        p.error('choose a non-reserved login of 3..24 lowercase letters/digits, starting with a letter')
    if len(a.owner_email) > 128 or not re.fullmatch(r'[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*@[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)+', a.owner_email):
        p.error('invalid private-site owner email')
    with os.fdopen(os.open(a.planka_notice, os.O_NOFOLLOW|os.O_RDONLY|os.O_NONBLOCK), 'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            p.error('notice must be a regular file')
        terms = f.read(49153)
    if not terms.strip() or len(terms) > 49152 or re.search(rb'[\x00-\x09\x0b-\x1f\x7f<>]', terms):
        p.error('supply bounded nonempty plain-text notice without HTML')
    terms.decode('utf-8', errors='strict')
    legal = 'accept-notice' if a.accept_qbittorrent_notice else 'not-accepted'
    if a.private_owner_mail and (a.owner_email != a.owner_login + '@p0.invalid' or a.owner_login == 'p0verify'):
        p.error('private owner mail requires LOGIN@p0.invalid and a distinct sender')
    version = 'V2' if a.private_owner_mail else 'V1'
    mail = 'owner-mail=private-delivery\n' if a.private_owner_mail else ''
    if a.wiki_roster or a.seafile_roster or a.ntfy_roster or a.mas_roster or a.element_roster or a.grafana_roster or a.erp_roster or a.alertmanager_excluded is not None:
        if a.erp_roster:
            kind, version, roles, people = 'erp', 'ERP1', ('restricted',), a.erp_roster
            if a.owner_login != 'labowner' or re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)', terms):
                p.error('ERP1 requires labowner and unmixed commissioning fields')
        elif a.grafana_roster:
            kind, version, roles, people = 'grafana', 'GRAFANA1', ('maintainer','viewer'), a.grafana_roster
            if re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z][A-Za-z0-9-]*=)', terms):
                p.error('mixed Grafana policy fields')
        elif a.alertmanager_excluded is not None:
            kind, version, roles, people = 'alertmanager', 'ALERTMANAGER1', ('excluded',), [a.alertmanager_excluded]
            if re.search(rb'^(?:P0-COMMISSION-|[a-z]+-(?:roster|member-a|member-b|nonmember|reader|outsider|excluded)=)',terms,re.M):
                p.error('mixed profile in notice')
        elif a.ntfy_roster:
            kind, version, roles, people = 'ntfy','NTFY1',('subscriber','visitor'),a.ntfy_roster
        elif a.mas_roster or a.element_roster:
            kind, version = ('mas','MAS1') if a.mas_roster else ('element','ELEMENT1')
            roles, people = ('member-a','member-b','nonmember'), a.mas_roster or a.element_roster
            if re.search(rb'(?m)^(?:P0-COMMISSION-|[a-z][a-z0-9-]*=)', terms):
                p.error('mixed Matrix policy fields')
        elif a.wiki_roster:
            kind, version, roles, people = 'wiki','V3',('member-a','member-b','nonmember'),a.wiki_roster
        else:
            kind, version, roles, people = 'seafile','V4',('reader','outsider'),a.seafile_roster
        if not a.private_owner_mail or len(set(people + [a.owner_login])) != len(roles) + 1 or any(
                not re.fullmatch('[a-z][a-z0-9]{2,23}', u) or u in {'admin','administrator','root','guest','system','default','support','rssobserver','true','false','null','yes','off','p0verify'} for u in people):
            p.error(f'{kind} roster requires distinct non-reserved logins and private mail')
        mail += ''.join(f'{kind}-{role}={user}\n' for role,user in zip(roles, people))
    if a.prometheus_roster:
        if not a.private_owner_mail or a.owner_login != 'labowner':
            p.error('Prometheus roster requires labowner and private verification mail')
        if re.search(rb'(?m)^(?:P0-COMMISSION-|[a-z][a-z0-9-]*=)', terms):
            p.error('Prometheus notice cannot contain commissioning fields')
        version = 'PROMETHEUS-V1'
    if a.sogo_private_drafts:
        if a.private_owner_mail or a.owner_login in {'groupwriter','groupvisitor'} or a.owner_email in {'groupwriter@p0.home.arpa','groupvisitor@p0.home.arpa'}:
            p.error('SOGo draft people must be separate from the site owner and delivery readers')
        if re.search(rb'(?m)^(?:P0-COMMISSION-|[a-z][a-z0-9-]*=)', terms):
            p.error('SOGo notice cannot contain commissioning fields')
        version, mail = 'SOGO1', 'sogo=private-drafts\n'
    if a.forgejo_roster:
        if a.private_owner_mail or a.owner_login in {'fjowner','fjcollab','fjvisitor'}:
            p.error('Forgejo standalone roster requires a distinct site login and no mailbox')
        if re.match(rb'(?:[A-Za-z0-9-]+=|P0-COMMISSION-)', terms):
            p.error('mixed or unknown Forgejo profile fields before notice')
        version = 'FORGEJO1'
        mail = 'forgejo-roster=owner-collaborator-nonmember\n'
    if a.hub_roster:
        if not a.private_owner_mail or a.owner_login in {'alice','bob','outsider'}:
            p.error('Hub roster requires private mail and three people distinct from the owner')
        if re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z][A-Za-z0-9-]*=)', terms):
            p.error('mixed or unknown Hub policy fields')
        version = 'HUB1'
        mail += 'hub-roster=disposable-fixed-two-plus-unallocated\n'
    if a.qbittorrent_private_peer:
        if not a.private_owner_mail or a.owner_login != 'labowner' or re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z][A-Za-z0-9-]*=)', terms):
            p.error('private peer requires the disposable owner, verification delivery and an unmixed profile')
        version = 'QBITTORRENT1'
        mail += 'qbt-fixture=temporary-private-original-v1\n'
        if not terms.endswith(b'\n'):
            terms += b'\n'
    record = f'P0-COMMISSION-{version}\nowner-login={a.owner_login}\nowner-email={a.owner_email}\nqbittorrent={legal}\n{mail}'.encode('ascii') + terms
    if len(record) > 49152:
        p.error('record too large')
    if a.smbios:
        record = b'type=11,value=io.systemd.credential.binary:p0-commission-v1=' + base64.b64encode(record)
        if len(record) >= 65500:
            p.error('SMBIOS record too large')
    # Link a completed temporary inode; neither errors nor races may replace an existing file.
    import tempfile
    with tempfile.NamedTemporaryFile(dir=a.output.parent, prefix='.commission-', delete=False) as f:
        tmp = f.name
        try:
            f.write(record); f.flush(); os.fsync(f.fileno()); os.link(tmp, a.output)
        finally:
            os.unlink(tmp)


if __name__ == '__main__':
    main()
