#!/usr/bin/python3
"""Inspect a prospective deployment image and qualification receipt without mutating anything.

Structural gate only. The operator must independently review the observer evidence,
production commissioning profile, explicit ingress approval, and off-LAN verification.
"""
import argparse
import json
from pathlib import Path
import re
import sys
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'qualification/full_stack'))
from catalog import required_cases
from domain_mux import LOCAL, PUBLIC, required_hosts
from pair import QUALIFICATION_SITES, pair_binding, services_record, sha256


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def host_set(value, allowed):
    require(isinstance(value,list) and all(isinstance(host,str) and host in allowed for host in value),
            'missing or foreign TLS transport evidence')
    require(value==sorted(set(value)), 'duplicate or noncanonical TLS transport evidence')
    return set(value)


def check(receipt, pin):
    # The deployment gate always requires the public-domain transport.
    check_pair(receipt, pin, public_domain=True)


def check_pair(receipt, pin, *, public_domain):
    fields = {'schema','status','imageSha256','authMode','tier','sites','requiredSites','runnerSha256','pairPlanSha256'}
    fields.update({'offLan'} if public_domain else {'executor','androidSha256','vcpus','commissioningSeconds','siteStorage'})
    require(re.fullmatch('[a-f0-9]{64}',pin), 'independent image SHA-256 required')
    # Match only the success shape emitted by full_stack/pair.py. In particular,
    # changing a status must not hide a failed phase or diagnostic transport.
    require(isinstance(receipt,dict) and
            receipt.keys()==fields and
            type(receipt['schema']) is int and receipt['schema']==(3 if public_domain else 4) and
            type(receipt['requiredSites']) is int and receipt['requiredSites']==QUALIFICATION_SITES and
            receipt.get('status')=='passed' and
            receipt.get('imageSha256')==pin and receipt.get('authMode')=='sso' and
            receipt.get('tier')==('datamancy-sso-same-link' if public_domain else 'full-stack') and
            (not public_domain or receipt.get('offLan') is False),
            'not a passed real-domain SSO series on the reviewed pin' if public_domain else 'not a passed private SSO series')
    sites=receipt.get('sites')
    require(isinstance(sites,list) and len(sites)==QUALIFICATION_SITES,
            f'expected {QUALIFICATION_SITES} consecutive fresh sites, not pooled evidence')
    wanted=required_cases(True)
    binding=pair_binding(wanted,public_domain,pin,receipt.get('androidSha256'))
    require(all(type(receipt[k]) is type(v) and receipt[k]==v for k,v in binding.items()), 'runner or pair plan changed')
    require(len(wanted)==32 and wanted[-1]==('qbittorrent','web'), 'unexpected reviewed case inventory')
    seen=set()
    site_fields={'number','siteId','lifecycle','cases'}
    if not public_domain:site_fields.add('events')
    for number,site in enumerate(sites,1):
        require(isinstance(site,dict) and site.keys()==site_fields and
                type(site['number']) is int and site['number']==number and
                site.get('lifecycle')=='clean',
                'site is not serial and cleanly stopped')
        value=site.get('siteId')
        require(isinstance(value,str) and bool(re.fullmatch('[a-f0-9-]{36}',value)), 'missing site identity')
        identity=uuid.UUID(value)
        require(identity.version==4 and str(identity)==value and identity not in seen, 'site is not freshly commissioned')
        seen.add(identity)
        if not public_domain:
            require(site['events']==services_record(value,binding['runnerSha256']), 'missing or foreign Services evidence')
        rows=site.get('cases')
        require(isinstance(rows,list) and len(rows)==len(wanted), 'site lacks the complete case inventory')
        for row,case in zip(rows,wanted,strict=True):
            require(isinstance(row,dict) and (row.get('journey'),row.get('client'))==case and row.get('status')=='observed',
                    'site has an unobserved or misordered case')
            if not public_domain:
                require(row.keys()=={'journey','client','status'}, 'unexpected private case evidence')
                continue
            terminal=case==('qbittorrent','web')
            transport={'terminalPrivate'} if terminal else {'publicTlsHosts','privateTlsHosts'}
            require(row.keys()=={'journey','client','status'} | transport, 'unexpected case evidence')
            if terminal:
                require(row['terminalPrivate'] is True,
                        'terminal NIC-free evidence missing')
            else:
                public=host_set(row.get('publicTlsHosts'),PUBLIC)
                local=host_set(row.get('privateTlsHosts'),LOCAL)
                require(required_hosts(case)<=public|local,'missing expected application or issuer transport')


def unique_keys(pairs):
    result={}
    for key,value in pairs:
        require(key not in result,'duplicate field')
        result[key]=value
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image',type=Path)
    parser.add_argument('receipt',type=Path)
    parser.add_argument('--sha256',required=True,help='independently recorded image SHA-256')
    args=parser.parse_args()
    try:
        with args.receipt.open('rb') as handle:
            data=handle.read(131073)
        require(len(data)<=131072,'qualification receipt too large')
        check(json.loads(data,object_pairs_hook=unique_keys),args.sha256)
        require(sha256(args.image)==args.sha256,'image bytes differ from the reviewed pin')
    except (OSError,ValueError):
        parser.exit(1,'Pre-cutover qualification evidence refused.\n')
    print(f'Image checksum and {QUALIFICATION_SITES} consecutive 32/32 case inventories verified; no production or off-LAN access asserted.')


if __name__=='__main__':main()
