"""One read-only, installed-site database witness. Never run first-use assertions here."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from database_probe import office, postgres, valkey, witness

# Installed deployments with separate runtime and one-shot migration roles.
SPLIT_ROLES = {
    'firefly': ('firefly_runtime','firefly_migration','public'),
    'forgejo': ('forgejo','forgejo_migrate','public'),
    'keycloak': ('keycloak','keycloak_migrate','public'),
    'mastodon': ('mastodon_runtime','mastodon_migration','public'),
    'planka': ('planka','planka_migrate','public'),
    'wikijs': ('wikijs','wikijs_migrate','wiki'),
}


def split_role(name):
    # Catalog metadata only. No customer rows, credentials or session SQL.
    runtime,migration,schema=SPLIT_ROLES[name]
    owner='postgres' if name=='forgejo' else migration
    return postgres(name,f"""SELECT current_database()='{name}' AND NOT pg_is_in_recovery()
        AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on'
        AND current_setting('synchronous_commit')='on'
        AND pg_get_userbyid(db.datdba)='{owner}' AND r.rolcanlogin AND NOT m.rolcanlogin
        AND NOT EXISTS (SELECT FROM pg_roles WHERE oid IN (r.oid,m.oid)
            AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
        AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member IN (r.oid,m.oid))
        AND has_database_privilege(r.oid,db.oid,'CONNECT')
        AND NOT has_database_privilege(r.oid,db.oid,'CREATE,TEMP')
        AND has_schema_privilege(r.oid,ns.oid,'USAGE') AND NOT has_schema_privilege(r.oid,ns.oid,'CREATE')
        AND EXISTS (SELECT FROM pg_class c WHERE c.relnamespace=ns.oid AND c.relkind='r'
            AND c.relpersistence='p' AND c.relowner=m.oid AND has_table_privilege(r.oid,c.oid,'SELECT'))
        AND NOT EXISTS (SELECT FROM pg_stat_activity a LEFT JOIN pg_stat_ssl s USING(pid)
            WHERE a.usesysid=m.oid OR (a.usesysid=r.oid AND (a.datid IS DISTINCT FROM db.oid OR s.ssl IS NOT TRUE)))
        FROM pg_roles r,pg_roles m,pg_database db,pg_namespace ns
        WHERE r.rolname='{runtime}' AND m.rolname='{migration}' AND db.datname='{name}' AND ns.nspname='{schema}'""")


def check(name, volumes):
    if name in SPLIT_ROLES:
        return split_role(name)
    if name=='memcached':
        from cache_read import isolated
        return bool(isolated())
    if name=='office-isolation':
        return office(volumes,returning=True)
    if name=='valkey':
        return valkey(volumes)
    if name in ('crowdsec','donetick','grafana','jupyterhub','recorder','rss'):
        return witness(name,volumes)
    # The corpus count and the empty Office ledger describe a fresh site only.
    raise ValueError('no installed-site witness')


if __name__=='__main__':
    name, = sys.argv[1:]
    if not check(name,Path('/var/lib/p0/volumes')):
        sys.exit(1)
    print('verified')
