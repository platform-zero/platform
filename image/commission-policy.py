#!/usr/bin/env python3
"""Create a nonsecret first-boot commissioning record. Never takes a password, token, key or script."""
import argparse
import base64
import os
from pathlib import Path
import re
import stat
import qbt_notice


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--owner-login', required=True)
    p.add_argument('--owner-email', required=True)
    p.add_argument('--planka-notice', type=Path, required=True, help='operator-provided UTF-8 plain text; no HTML or control characters')
    decision = p.add_mutually_exclusive_group()
    decision.add_argument('--accept-qbittorrent-notice', action='store_true', help='accept for this site; defaults to the operator’s saved qBittorrent decision')
    decision.add_argument('--decline-qbittorrent-notice', action='store_true', help='do not apply a standing acceptance to this site')
    p.add_argument('--private-owner-mail', action='store_true', help='fresh site: provision LOGIN@p0.invalid for native verification delivery only')
    rosters = p.add_mutually_exclusive_group()
    rosters.add_argument('--operator-only-sso', action='store_true', help='dedicated owner-only profile; requires an admitted image, private mail and an explicit qBittorrent notice decision')
    rosters.add_argument('--full-stack-sso', action='store_true', help='fixed private disposable SSO qualification roster; no peers or site reset')
    rosters.add_argument('--full-stack-sso-mail', action='store_true', help='fixed shared SSO profile with separate draft and local-delivery accounts; no peers or relay')
    rosters.add_argument('--full-stack-sso-cases', action='store_true', help='disjoint Matrix case actors and a nonstaff Grafana exclusion, with separate local mail and no peers')
    rosters.add_argument('--full-stack-sso-media', action='store_true', help='fixed shared SSO with disjoint Jellyfin libraries and no peers')
    rosters.add_argument('--full-stack-sso-transfer', action='store_true', help='fixed shared SSO site with a terminal NIC-free qBittorrent case and no peers')
    rosters.add_argument('--full-stack-sso-home', action='store_true', help='fixed shared SSO site with separate Home Assistant Web and phone members and no peers')
    rosters.add_argument('--full-stack-sso-chore', action='store_true', help='fixed shared SSO site with a separate DoneTick circle lead and no peers')
    rosters.add_argument('--full-stack-sso-desk', action='store_true', help='fixed shared SSO site with a separate Customer writer and no peers')
    rosters.add_argument('--full-stack-sso-board', action='store_true', help='shared SSO site with a board project lead, independent operator cases and no peers')
    rosters.add_argument('--full-stack-sso-operators', action='store_true', help='shared SSO site with independent operator cases and no peers')
    rosters.add_argument('--full-stack-sso-importer', action='store_true', help='shared SSO site with independent finance importer accounts and no peers')
    rosters.add_argument('--full-stack-sso-social', action='store_true', help='fixed shared site with disjoint Mastodon browser and phone actors, separate local mail and no peers')
    rosters.add_argument('--full-stack-sso-files', action='store_true', help='fixed shared-site profile with separate Files, Office and SeaDroid actors')
    rosters.add_argument('--qbittorrent-private-peer', action='store_true', help='fresh disposable peer opt-in only; does not accept the legal notice')
    rosters.add_argument('--erp-native-roster', nargs=1, metavar='RESTRICTED', help='fresh direct ERP Desk visitor, without issuer or mail')
    rosters.add_argument('--erp-roster', nargs=1, metavar='RESTRICTED', help='fresh disposable ERP Desk visitor; requires private verification delivery')
    rosters.add_argument('--grafana-sso-roster', nargs=2, metavar=('EDITOR','VIEWER'), help='Grafana OIDC role mapping without native passwords')
    rosters.add_argument('--grafana-native-roster', nargs=2, metavar=('MAINTAINER','VIEWER'), help='native Grafana users only, without issuer or mail')
    rosters.add_argument('--grafana-roster', nargs=2, metavar=('MAINTAINER','VIEWER'), help='fresh Grafana roster with private verification mail')
    rosters.add_argument('--hub-native-roster', action='store_true', help='fresh issuer-free Hub with two fixed slots and one unallocated account')
    rosters.add_argument('--hub-sso-roster', action='store_true', help='fresh subject-bound Hub roster with private verification mail')
    rosters.add_argument('--hub-roster', action='store_true', help='fresh disposable Hub: private mail, two fixed slots and one unallocated person')
    rosters.add_argument('--workplace-roster',action='store_true',help='fixed disposable Worklane native client site only')
    rosters.add_argument('--lane-review-roster',action='store_true',help='disposable paired Element and Forgejo reference review only')
    rosters.add_argument('--element-roster', nargs=3, metavar=('MEMBER_A','MEMBER_B','NONMEMBER'), help='fresh Element chat: three Matrix accounts; the third must not be admitted to the room')
    rosters.add_argument('--mas-roster', nargs=3, metavar=('MEMBER_A','MEMBER_B','NONMEMBER'), help='fresh chat site: two MAS members and one upstream-only identity; private verification delivery required')
    rosters.add_argument('--prometheus-roster', action='store_true', help='fresh private verification mail for the original owner and one ungrouped metrics visitor')
    rosters.add_argument('--sogo-local-delivery', action='store_true', help='fresh disposable mail site: one local sender, one recipient and an excluded mailbox')
    rosters.add_argument('--sogo-sso-drafts', action='store_true', help='fresh issuer-bound SOGo users with draft-only mailboxes')
    rosters.add_argument('--sogo-sso-delivery', action='store_true', help='fresh issuer-bound SOGo local-delivery users')
    rosters.add_argument('--sogo-private-drafts', action='store_true', help='fresh site: two ordinary SOGo users with separate private draft mailboxes, no send grant')
    rosters.add_argument('--board-sso-roster', action='store_true', help='fresh private board members and one unbound issuer actor')
    rosters.add_argument('--social-sso-roster', action='store_true', help='fresh Mastodon OIDC members and an excluded subject')
    rosters.add_argument('--media-sso-roster', action='store_true', help='fresh Jellyfin OIDC media and excluded identities')
    rosters.add_argument('--home-sso-roster', action='store_true', help='fresh private HA site: a subject-bound resident and an excluded issuer account')
    rosters.add_argument('--forgejo-sso-roster', action='store_true', help='three ordinary Forgejo OIDC members and an excluded issuer user with private verification mail')
    rosters.add_argument('--forgejo-roster', action='store_true', help='fresh disposable site only: three ordinary Forgejo accounts without repository grants or mail')
    rosters.add_argument('--ntfy-roster', nargs=2, metavar=('SUBSCRIBER','VISITOR'), help='fresh private ntfy reader: two nonstaff issuer logins; requires local mail')
    rosters.add_argument('--seafile-roster', nargs=2, metavar=('READER','OUTSIDER'), help='fresh site: two distinct nonstaff Seafile users without file grants; requires private mail and a capable release')
    rosters.add_argument('--wiki-native-roster', action='store_true', help='fresh issuer-free Wiki.js handbook actors')
    rosters.add_argument('--wiki-roster', nargs=3, metavar=('MEMBER_A','MEMBER_B','NONMEMBER'), help='fresh site: two regular members and one identity without wiki access; requires private mail')
    rosters.add_argument('--donetick-native-roster', nargs=2, metavar=('ASSIGNEE','VISITOR'), help='fresh generated direct DoneTick image: native accounts only, no issuer or mail')
    rosters.add_argument('--donetick-roster', nargs=2, metavar=('ASSIGNEE','VISITOR'), help='fresh DoneTick site: two independent members, each starting in a separate circle')
    rosters.add_argument('--finance-sso-roster', nargs=3, metavar=('MEMBER','PEER','EXCLUDED'), help='generated finance SSO: two admitted members and one ungrouped issuer account with verification mail')
    rosters.add_argument('--finance-native-roster', nargs=2, metavar=('MEMBER','PEER'), help='direct finance: two ordinary ledger members without issuer or mail')
    rosters.add_argument('--finance-peer', metavar='LOGIN', help='fresh finance site: independent ledger user with private verification mail')
    rosters.add_argument('--search-roster', nargs=2, metavar=('READER','EXCLUDED'), help='fresh scoped search site: an agents member and an ungrouped user, with private verification mail')
    rosters.add_argument('--alertmanager-excluded', metavar='LOGIN', help='fresh private-mail site: one groupless identity, no Alertmanager grant')
    p.add_argument('--disposable-openbao', choices=('human','parity'),
                   help='private SSO fixture only; never initializes, unseals or grants access to Bao')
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
    if a.operator_only_sso:
        if not a.private_owner_mail or not 4 <= len(a.owner_login) <= 20 or a.owner_login in {'groupoperator','labowner'} or a.disposable_openbao:
            p.error('owner-only SSO requires a distinct private owner and no disposable profile')
        if not (a.accept_qbittorrent_notice or a.decline_qbittorrent_notice):
            p.error('owner-only SSO requires an explicit qBittorrent notice decision')
        if len(terms)>2048 or terms.strip()==b'Disposable browser test site.' or b'\xef\xbf\xbd' in terms:
            p.error('use an original operator notice of at most 2048 bytes')
        if re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)', terms):
            p.error('mixed owner policy fields')
    if a.full_stack_sso or a.full_stack_sso_mail or a.full_stack_sso_cases or a.full_stack_sso_files or a.full_stack_sso_social or a.full_stack_sso_importer or a.full_stack_sso_operators or a.full_stack_sso_board or a.full_stack_sso_desk or a.full_stack_sso_chore or a.full_stack_sso_home or a.full_stack_sso_transfer or a.full_stack_sso_media:
        if (a.owner_login != 'labowner' or not a.private_owner_mail or terms != b'Disposable browser test site.\n'
                or a.decline_qbittorrent_notice or a.accept_qbittorrent_notice or not qbt_notice.saved('5.3.1')):
            p.error('full-stack SSO requires labowner, private verification mail, the exact disposable notice and the saved 5.3.1 decision')
        accepted = True
    else:
        accepted = a.accept_qbittorrent_notice or (not a.decline_qbittorrent_notice and qbt_notice.saved())
    legal = 'accept-notice' if accepted else 'not-accepted'
    if a.private_owner_mail and (a.owner_email != a.owner_login + '@p0.invalid' or a.owner_login == 'p0verify'):
        p.error('private owner mail requires LOGIN@p0.invalid and a distinct sender')
    version = 'OWNER1' if a.operator_only_sso else 'V2' if a.private_owner_mail else 'V1'
    mail = 'owner-mail=private-delivery\n' if a.private_owner_mail else ''
    if a.wiki_roster or a.seafile_roster or a.ntfy_roster or a.mas_roster or a.element_roster or a.grafana_sso_roster or a.grafana_roster or a.grafana_native_roster or a.erp_roster or a.erp_native_roster or a.search_roster or a.alertmanager_excluded is not None or a.finance_peer is not None or a.finance_native_roster or a.finance_sso_roster or a.donetick_roster or a.donetick_native_roster:
        if a.erp_roster or a.erp_native_roster:
            if a.erp_native_roster and a.private_owner_mail:
                p.error('native ERP commissioning does not provision mail')
            kind, version, roles, people = 'erp', ('ERPNATIVE1' if a.erp_native_roster else 'ERP1'), ('restricted',), a.erp_roster or a.erp_native_roster
            if a.owner_login != 'labowner' or re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)', terms):
                p.error('ERP1 requires labowner and unmixed commissioning fields')
        elif a.grafana_roster or a.grafana_native_roster or a.grafana_sso_roster:
            if a.grafana_native_roster and a.private_owner_mail:
                p.error('native Grafana does not provision mail')
            kind, version, roles, people = 'grafana', ('GRAFANANATIVE1' if a.grafana_native_roster else 'GRAFANASSO1' if a.grafana_sso_roster else 'GRAFANA1'), ('maintainer','viewer'), a.grafana_roster or a.grafana_native_roster or a.grafana_sso_roster
            if re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z][A-Za-z0-9-]*=)', terms):
                p.error('mixed Grafana policy fields')
        elif a.donetick_roster or a.donetick_native_roster:
            kind, version, roles, people = 'chore', ('CHORENATIVE1' if a.donetick_native_roster else 'CHORE1'), ('assignee','visitor'), a.donetick_roster or a.donetick_native_roster
            if a.donetick_native_roster and a.private_owner_mail:
                p.error('native DoneTick commissioning does not provision mail')
            if any(not re.fullmatch('[a-z][a-z0-9]{3,19}', u) for u in [a.owner_login, *people]) or re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)', terms):
                p.error('CHORE1 requires DoneTick usernames of 4..20 characters and unmixed fields')
        elif a.finance_peer is not None or a.finance_native_roster or a.finance_sso_roster:
            if a.finance_native_roster and (a.private_owner_mail or a.owner_email in {u+'@p0.invalid' for u in a.finance_native_roster}):
                p.error('native finance members must be separate from the commissioning owner and mail')
            kind = 'finance'
            version, roles, people = ('FINANCENATIVE1', ('member','peer'), a.finance_native_roster) if a.finance_native_roster else ('FINANCE1', ('peer',), [a.finance_peer])
            if a.finance_sso_roster:
                version, roles, people = 'FINANCESSO1', ('member','peer','excluded'), a.finance_sso_roster
            if re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)', terms):
                p.error('mixed finance commissioning fields')
        elif a.search_roster:
            kind, version, roles, people = 'search', 'SEARCH1', ('reader','excluded'), a.search_roster
            if re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)', terms):
                p.error('mixed search commissioning fields')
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
            kind, version, roles, people = 'seafile', ('V4' if a.private_owner_mail else 'SEAFILENATIVE1'), ('reader','outsider'), a.seafile_roster
            if not a.private_owner_mail and (a.owner_email != a.owner_login + '@p0.invalid' or re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)', terms)):
                p.error('native Files roster requires a disposable owner address and unmixed fields')
        if (not a.private_owner_mail and not a.donetick_native_roster and not a.erp_native_roster and not a.finance_native_roster and not a.grafana_native_roster and version != 'SEAFILENATIVE1') or len(set(people + [a.owner_login])) != len(roles) + 1 or any(
                not re.fullmatch('[a-z][a-z0-9]{2,23}', u) or u in {'admin','administrator','root','guest','system','default','support','rssobserver','true','false','null','yes','off','p0verify'} for u in people):
            p.error(f'{kind} roster requires distinct non-reserved logins and private mail')
        mail += ''.join(f'{kind}-{role}={user}\n' for role,user in zip(roles, people))
    if a.prometheus_roster:
        if not a.private_owner_mail or a.owner_login != 'labowner':
            p.error('Prometheus roster requires labowner and private verification mail')
        if re.search(rb'(?m)^(?:P0-COMMISSION-|[a-z][a-z0-9-]*=)', terms):
            p.error('Prometheus notice cannot contain commissioning fields')
        version = 'PROMETHEUS-V1'
    if a.sogo_sso_drafts or a.sogo_sso_delivery:
        reserved = {'sogovisitor','sogoexcluded','sogoreader','groupwriter','groupvisitor','alice','bob','outsider'}
        if not a.private_owner_mail or a.owner_login in reserved or re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)', terms):
            p.error('SOGo SSO requires separate private mail and an unmixed roster')
        version = 'SOGOSSO1'
        mail += 'sogo=local-delivery-oidc\n' if a.sogo_sso_delivery else 'sogo=private-drafts-oidc\n'
    if a.sogo_private_drafts:
        if a.private_owner_mail or a.owner_login in {'groupwriter','groupvisitor'} or a.owner_email in {'groupwriter@p0.home.arpa','groupvisitor@p0.home.arpa'}:
            p.error('SOGo draft people must be separate from the site owner and delivery readers')
        if re.search(rb'(?m)^(?:P0-COMMISSION-|[a-z][a-z0-9-]*=)', terms):
            p.error('SOGo notice cannot contain commissioning fields')
        version, mail = 'SOGO1', 'sogo=private-drafts\n'
    if a.sogo_local_delivery:
        people = {'alice', 'bob', 'outsider'}
        if a.private_owner_mail or a.owner_login in people or a.owner_email in {u+'@p0.home.arpa' for u in people} or re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)', terms):
            p.error('local delivery requires distinct disposable people, no owner mailbox, and unmixed commissioning fields')
        version, mail = 'LOCALMAIL1', 'sogo=local-delivery\n'
    if a.wiki_native_roster:
        if a.private_owner_mail or a.owner_login in {'handbookalice','handbookbob','handbookvisitor'}: p.error('invalid native wiki roster')
        version, mail = 'WIKINATIVE1', 'wiki-native-roster=two-members-plus-visitor\n'
    if a.board_sso_roster:
        if not a.private_owner_mail or a.owner_login in {'boardeditor','boardviewer','boardoutsider','boardexcluded'} or terms.strip() != b'Disposable browser test site.':
            p.error('board SSO is scoped to a distinct owner and the exact disposable notice')
        version = 'PLANKASSO1'
        mail += 'board-sso-roster=three-members-plus-excluded\n'
    if a.social_sso_roster:
        if not a.private_owner_mail or a.owner_login in {'labreader','labvisitor','socialexcluded'} or re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)', terms):
            p.error('social SSO requires private mail, a distinct owner and unmixed fields')
        version = 'SOCIALSSO1'
        mail += 'social-sso-roster=two-members-plus-excluded\n'
    if a.media_sso_roster:
        if not a.private_owner_mail or a.owner_login in {'mediaviewer','mediavisitor','mediaexcluded'} or re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)', terms):
            p.error('media SSO requires private mail, a distinct owner and unmixed fields')
        version = 'MEDIASSO1'
        mail += 'media-sso-roster=two-members-plus-excluded\n'
    if a.home_sso_roster:
        if not a.private_owner_mail or a.owner_login in {'homeresident','homeexcluded'} or re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)', terms):
            p.error('HA SSO requires private mail, a distinct owner and unmixed fields')
        version = 'HOMESSO1'
        mail += 'home-sso-roster=resident-and-excluded\n'
    if a.forgejo_sso_roster:
        if not a.private_owner_mail or a.owner_login in {'fjowner','fjcollab','fjvisitor','fjexcluded'} or re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)',terms):
            p.error('Forgejo SSO requires private verification mail and a separate commissioning owner')
        version = 'FORGEJOSSO1'
        mail += 'forgejo-sso-roster=three-members-plus-excluded\n'
    if a.forgejo_roster:
        if a.private_owner_mail or a.owner_login in {'fjowner','fjcollab','fjvisitor'}:
            p.error('Forgejo standalone roster requires a distinct site login and no mailbox')
        if re.match(rb'(?:[A-Za-z0-9-]+=|P0-COMMISSION-)', terms):
            p.error('mixed or unknown Forgejo profile fields before notice')
        version = 'FORGEJO1'
        mail = 'forgejo-roster=owner-collaborator-nonmember\n'
    if a.hub_native_roster:
        if a.private_owner_mail or a.owner_login in {'alice','bob','outsider'} or re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z][A-Za-z0-9-]*=)', terms):
            p.error('Hub native roster requires an unrelated operator and no issuer mailbox')
        version = 'HUBNATIVE1'
        mail = 'hub-roster=disposable-fixed-two-plus-unallocated\n'
    if a.hub_roster or a.hub_sso_roster:
        if not a.private_owner_mail or a.owner_login in {'alice','bob','outsider'}:
            p.error('Hub roster requires private mail and three people distinct from the owner')
        if re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z][A-Za-z0-9-]*=)', terms):
            p.error('mixed or unknown Hub policy fields')
        version = 'HUBSSO1' if a.hub_sso_roster else 'HUB1'
        mail += 'hub-roster=disposable-fixed-two-plus-unallocated\n'
    if a.qbittorrent_private_peer:
        if not a.private_owner_mail or a.owner_login != 'labowner' or re.search(rb'(?m)^(?:P0-COMMISSION-|[A-Za-z][A-Za-z0-9-]*=)', terms):
            p.error('private peer requires the disposable owner, verification delivery and an unmixed profile')
        version = 'QBITTORRENT1'
        mail += 'qbt-fixture=temporary-private-original-v1\n'
        if not terms.endswith(b'\n'):
            terms += b'\n'
    if a.full_stack_sso:
        version = 'FULLSSO1'
        mail += 'full-stack=private-sso-drafts-no-peers-v1\n'
    if a.full_stack_sso_mail:
        version = 'FULLSSO2'
        mail += 'full-stack=private-sso-disjoint-local-mail-no-peers-v2\n'
    if a.full_stack_sso_cases:
        version = 'FULLSSO3'
        mail += 'full-stack=private-sso-case-actors-local-mail-no-peers-v3\n'
    if a.full_stack_sso_files:
        version = 'FULLSSO4'
        mail += 'full-stack=private-sso-files-case-actors-local-mail-no-peers-v4\n'
    if a.full_stack_sso_social:
        version = 'FULLSSO5'
        mail += 'full-stack=private-sso-social-case-actors-local-mail-no-peers-v5\n'
    if a.full_stack_sso_importer:
        version = 'FULLSSO6'
        mail += 'full-stack=private-sso-importer-case-actors-local-mail-no-peers-v6\n'
    if a.full_stack_sso_operators:
        version = 'FULLSSO7'
        mail += 'full-stack=private-sso-operator-case-actors-local-mail-no-peers-v7\n'
    if a.full_stack_sso_board:
        version = 'FULLSSO8'
        mail += 'full-stack=private-sso-board-project-lead-local-mail-no-peers-v8\n'
    if a.full_stack_sso_desk:
        version = 'FULLSSO9'
        mail += 'full-stack=private-sso-desk-customer-writer-local-mail-no-peers-v9\n'
    if a.full_stack_sso_chore:
        version = 'FULLSSO10'
        mail += 'full-stack=private-sso-chore-circle-lead-local-mail-no-peers-v10\n'
    if a.full_stack_sso_home:
        version = 'FULLSSO11'
        mail += 'full-stack=private-sso-home-case-actors-local-mail-no-peers-v11\n'
    if a.full_stack_sso_transfer:
        version = 'FULLSSO12'
        mail += 'full-stack=private-sso-terminal-transfer-local-mail-no-peers-v12\n'
    if a.full_stack_sso_media:
        version = 'FULLSSO13'
        mail += 'full-stack=private-sso-media-case-actors-local-mail-no-peers-v13\n'
    if a.lane_review_roster or a.workplace_roster:
        if (version!='V2' or a.owner_login!='labowner' or not a.decline_qbittorrent_notice
                or terms!=b'Disposable browser test site.\n'):
            p.error('lane review requires the fixed disposable owner, private mail, notice and explicit decline')
        version='WORKPLACE1' if a.workplace_roster else 'LANEREVIEW1'
        mail+='workplace=native-clients-v1\n' if a.workplace_roster else 'lane-review=element-forgejo-v1\n'
    if a.disposable_openbao:
        if (version not in ('V2','FULLSSO13') or a.owner_login != 'labowner' or not a.private_owner_mail
                or terms != b'Disposable browser test site.\n' or (version == 'V2' and accepted)):
            p.error('Bao needs private disposable mail and notice, no other roster or peer; use --decline-qbittorrent-notice for small')
        version += '-BAO-' + a.disposable_openbao.upper() + '1'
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
