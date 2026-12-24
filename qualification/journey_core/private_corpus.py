"""Private search admission. Never index, follow a result or use the upstream link."""
import hashlib
from pathlib import Path
import re
import subprocess

import cache_read
from cache_read import NETWORK
from gateway_grants import ACTORS, CORPUS, FIXTURES, SITE

# Pin the reviewed settings after replacing only the per-site 32-byte secret.
# No default engines, autocomplete, external image proxy or configurable query.
TEMPLATE = '0e935d68a619de303ad6743d4d8bc1149fb230a587ba48331671f01e0b9f7f92'
ENGINE = 'p0v3-vm-searxng'
NETWORKS = {NETWORK+'corpus-pg', NETWORK+'search-data'}
IMAGES = Path('/usr/share/p0/images.tsv')


def settings(raw):
    normalized,n = re.subn(rb"(?m)^  secret_key: '[0-9a-f]{64}'$",
                           b"  secret_key: '{{p0:hex:searxng-secret}}'",raw)
    if n!=1 or hashlib.sha256(normalized).hexdigest()!=TEMPLATE:
        raise PermissionError('not the isolated corpus configuration')
    return hashlib.sha256(raw).hexdigest()


# Verify synthetic scope independently of the UI. Only booleans leave psql.
# The operator-only profile (empty or populated with user documents) is NOT
# this fixture. Do not add canaries to an operational corpus or read its URLs.
WITNESS = b"""BEGIN READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog;
WITH expected(title,url,content) AS (VALUES
 ('Otter habitat','https://example.invalid/fixture/otter','Synthetic river otter conservation and wetland habitat'),
 ('Otter astronomy','https://example.invalid/fixture/stars','Synthetic otter constellation observation'),
 ('Alpine botany','https://example.invalid/fixture/alpine','Synthetic alpine flower survey')
 UNION ALL SELECT 'Quasar note ' || lpad(i::text,2,'0'),
 'https://example.invalid/fixture/quasar-' || lpad(i::text,2,'0'), 'Synthetic quasar spectrum number ' || i
 FROM generate_series(0,11) AS i)
SELECT (SELECT count(*) FROM public.documents)=15 AND NOT EXISTS (
 SELECT * FROM expected EXCEPT SELECT title,url,content FROM public.documents)
 AND has_table_privilege('corpus','public.documents','SELECT')
 AND NOT has_table_privilege('corpus','public.documents','INSERT,UPDATE,DELETE,TRUNCATE');
ROLLBACK;
"""


def verify(*,fixture=False):
    def field(key):
        return subprocess.check_output(['/usr/libexec/p0/site-commission','value',SITE,key],
                                       timeout=10,stderr=subprocess.DEVNULL,text=True)
    if (field('search-roster')!='enrolled' or
            (field('search-reader'),field('search-excluded'))!=(FIXTURES if fixture else ACTORS)[CORPUS]):
        raise PermissionError('dedicated corpus actors not commissioned')
    raw = (SITE/'inputs/searxng-settings.yml').read_bytes()
    digest = settings(raw)
    cid = cache_read.private_container(IMAGES,'searxng.oci',ENGINE,NETWORKS)
    mounted = cache_read.query('exec',cid,'/usr/local/searxng/.venv/bin/python','-IB','-c',
                    "import hashlib; print(hashlib.sha256(open('/run/secrets/settings.yml','rb').read()).hexdigest())")
    if mounted!=(digest+'\n').encode():
        raise PermissionError('search settings changed')
    result = subprocess.run(['podman','exec','-i','--user','999','p0v3-vm-postgres','psql','-XqAtw',
                             '-v','ON_ERROR_STOP=1','-U','postgres','-d','corpus'],
                            input=WITNESS,capture_output=True,timeout=12,check=True)
    if result.stdout!=b't\n':
        raise PermissionError('synthetic corpus or read-only role changed')
    return cid,digest
