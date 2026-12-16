"""Compose compiled SSO roster *templates* before materializing site secrets.

Never merge grants on colliding users. A changed shared realm/client/account is
an incompatibility unless the complete replacement from every writer is equal.
"""
import json
from pathlib import Path


class Conflict(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Conflict(reason)


def unique(rows, key):
    result = {}
    for row in rows:
        value = row[key]
        need(value not in result, 'duplicate ' + key)
        result[value] = row
    return result


def insert(target, key, value, *, shared=False):
    if key in target:
        need(shared and target[key] == value, 'overlapping fixture definition')
    else:
        target[key] = value


def obj(text):
    def pairs(items):
        out = {}
        for k, v in items:
            insert(out, k, v)
        return out
    return json.loads(text, object_pairs_hook=pairs)


def realm(base, variants):
    users = unique(base['users'], 'id')
    groups = unique(base['groups'], 'name')
    clients = unique(base['clients'], 'clientId')
    replacements = {}
    for variant in variants:
        need({k:v for k,v in base.items() if k not in ('users','groups','clients')} ==
             {k:v for k,v in variant.items() if k not in ('users','groups','clients')},
             'incompatible realm-wide security policy')
        for key, field, dest in [('users','id',users), ('groups','name',groups)]:
            current = unique(variant[key], field)
            original = unique(base[key], field)
            need(all(current.get(k) == v for k,v in original.items()), 'changed base ' + key)
            for k in current.keys() - original.keys():
                # Identical group declarations are OK. Users must be dedicated.
                insert(dest, k, current[k], shared=key == 'groups')
        cs = unique(variant['clients'], 'clientId')
        need(cs.keys() == clients.keys(), 'changed selected relying parties')
        for k, entry in cs.items():
            if entry != clients[k]:
                insert(replacements, k, entry, shared=True)
    for field in ('username','email'):
        unique(users.values(), field)
    return dict(base, users=sorted(users.values(),key=lambda u:u['id']),
                clients=list((clients | replacements).values()), groups=sorted(groups.values(),key=lambda g:g['name']))


def mail(base, variants):
    """Keep native verification/draft/delivery rights on their original accounts."""
    method = 'x:Account/set'
    def split(seed):
        nonaccounts, accounts = [], {}
        for step in seed:
            if step['method'] != method:
                need(not accounts, 'non-account step after provisioning')
                nonaccounts.append(step)
            else:
                need(set(step) == {'method','arguments'} and set(step['arguments']) == {'create'},
                     'account update is not a fixture')
                for k,v in step['arguments']['create'].items():
                    insert(accounts, k, v)
        return nonaccounts, accounts
    prefix, original = split(base)
    accounts = original.copy()
    for variant in variants:
        common, entries = split(variant)
        need(common == prefix, 'incompatible mail routing or transport policy')
        need(all(entries.get(k) == v for k,v in original.items()), 'changed shared mail rights')
        for k in sorted(entries.keys() - original.keys()):
            insert(accounts, k, entries[k])
    unique(accounts.values(), 'name')
    return prefix + [{'method':method, 'arguments':{'create':accounts}}]


SHARED = {'identity-realm.json','identity-runtime.env','mail-seed.json','mail-users.json'}


def compose(bundle, profiles, *, workplace=False):
    """Return recipe texts. Caller selects explicit profiles; never discover by glob."""
    bundle = Path(bundle)
    def templates(path):
        need(path.is_dir() and not path.is_symlink(), 'missing compiled fixture directory')
        files = {}
        for p in sorted(path.iterdir()):
            need(not p.is_symlink() and p.is_file(), 'unexpected fixture input')
            files[p.name] = p.read_text()
        return files
    base = templates(bundle/'site-mail-templates')
    need(set(base) == SHARED, 'unexpected shared inputs')
    need(len(profiles) == len(set(profiles)), 'repeated roster')
    selected = []
    extras = {}
    for profile in profiles:
        need(profile and profile.isascii() and all(c.islower() or c == '-' for c in profile), 'invalid roster name')
        variant = templates(bundle/f'site-{profile}-templates')
        need(SHARED <= variant.keys(), 'missing shared fixture inputs')
        need(variant['identity-runtime.env'] == base['identity-runtime.env'], 'different issuer runtime')
        for k in sorted(variant.keys() - SHARED):
            default = bundle/'site-templates'/k
            need(default.is_file() and not default.is_symlink(), 'undeclared application input')
            if variant[k] != default.read_text():
                insert(extras,k,variant[k],shared=True)
        selected.append(variant)
    def docs(k):
        return obj(base[k]), [obj(v[k]) for v in selected]
    passwords, more = docs('mail-users.json')
    keys = passwords.copy()
    for mapping in more:
        need(all(mapping.get(k) == v for k,v in passwords.items()), 'shared mailbox credentials changed')
        for k in sorted(mapping.keys() - passwords.keys()):
            insert(keys, k, mapping[k])
    seed = mail(*docs('mail-seed.json'))
    need(keys.keys() == seed[-1]['arguments']['create'].keys(), 'mail seed and credential roster differ')
    need(len(set(keys.values())) == len(keys), 'fixture mailbox credential reuse')
    issuer, variants = docs('identity-realm.json')
    if workplace:
        # Only the search recipe may introduce these three relying parties.
        search=variants[profiles.index('search')]
        known=unique(issuer['clients'],'clientId')
        extras_by_id={k:v for k,v in unique(search['clients'],'clientId').items() if k not in known}
        need(extras_by_id.keys()=={'p0-search-native','p0-search-research','p0-search-parked'}, 'wrong search clients')
        for variant in [issuer,*variants]:
            if variant is search: continue
            need(unique(variant['clients'],'clientId').keys()==known.keys(), 'unexpected client producer')
            variant['clients'].extend(extras_by_id.values())
    merged = {'identity-realm.json':realm(issuer,variants),'mail-users.json':keys,'mail-seed.json':seed}
    return {**extras, **{k:json.dumps(v, separators=(',',':'),sort_keys=True) for k,v in merged.items()},
            'identity-runtime.env':base['identity-runtime.env']}
