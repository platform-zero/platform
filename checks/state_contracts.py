"""Logical contents not inferable from mounts. Selectors are resolved against the guest plan.

One line per state family; use separate entries for different recovery semantics on the same store.
A = authoritative, U = unreviewed (preserve), R = reconstructible, D = disposable.
"""

# owner -> (store selector, classification, contents, independent return question)
APPLICATIONS = {
    'caddy': [
        ('caddy-data', 'A', 'local CA, leaf keys and certificate history', 'Compare the pinned CA fingerprint and validate a fresh TLS handshake'),
        ('caddy-config', 'U', 'persisted proxy configuration', 'Compare approved routes and deny private paths')],
    'crowdsec': [
        ('crowdsec-bootstrap', 'U', 'guard enrollment handoff', 'Check original enrollment without registering again'),
        ('crowdsec-config', 'U', 'local agent configuration', 'Verify original agent and approved policies'),
        ('crowdsec-data', 'U', 'guard working data', 'Match the original agent to retained decisions'),
        ('crowdsec-logs', 'U', 'synthetic acquisition logs', 'Check for replay of already consumed input'),
        ('db', 'A', 'machines, bouncers and decision history', 'Check a known removal and expiry without reseeding')],
    'donetick': [
        ('donetick-data', 'U', 'local actor enrollment and application files', 'Compare actor binding with original account'),
        ('db', 'A', 'members, task history, recurrence and assignment', 'Compare completion ID and next occurrence; exclude duplicate completion')],
    'element': [('client', 'A', 'client device keys, encrypted room store and recovery material', 'Decrypt a pre-cut event without a new device')],
    'erpnext': [
        ('mariadb/p0_erp', 'A', 'Desk users, permissions and business documents', 'Read the original document as its author and deny an unrelated account'),
        ('erp-config', 'U', 'bench configuration', 'Compare configuration with the original tenant'),
        ('erp-logs', 'U', 'worker and installation logs', 'Check for unresolved migration and job failures'),
        ('erp-sites', 'A', 'tenant files, site secrets and MariaDB cutover record', 'Verify original site binding and decrypt an existing protected field'),
        ('valkey', 'A', 'worker queues, retries and scheduled operations', 'Reconcile queued IDs against completed work before resuming workers'),
        ('valkey', 'U', 'cache and session keys', 'Check expiration and invalidation independently from pending jobs')],
    'firefly-iii': [
        ('db', 'A', 'accounts, balances, transactions and API authorization', 'Check one original transaction, amount and account owner'),
        ('firefly-storage', 'A', 'financial attachments and application storage', 'Read an original attachment from its transaction'),
        ('firefly-cache', 'U', 'bootstrap configuration cache', 'Compare effective configuration with retained inputs'),
        ('firefly-importer-storage', 'A', 'import job JSON, staging and pending job effects', 'Reconcile import and ledger without submitting it again')],
    'forgejo': [
        ('db', 'A', 'users, issues, permissions and token grants', 'Read the original issue and deny a removed member'),
        ('forgejo-bootstrap', 'A', 'owner and people handoff', 'Verify original native account IDs and owner access'),
        ('forgejo', 'A', 'Git objects, refs, attachments and host identity', 'Fetch original commit and compare the pinned host identity')],
    'grafana': [
        ('grafana', 'U', 'local dashboard service files and plugins', 'Check original panel dependencies before rendering'),
        ('db', 'A', 'dashboards, users, permissions and access tokens', 'Compare saved dashboard UID, data source access and viewer denial')],
    'homeassistant': [
        ('db', 'A', 'Recorder events and transitions', 'Read the original ordered transition IDs, not merely current state'),
        ('homeassistant-config', 'A', 'entity registry, automation, auth and refresh tokens', 'Compare stable entity IDs and resident privileges')],
    'jellyfin': [
        ('jellyfin-config', 'A', 'data/jellyfin.db, library, users and playback position', 'Read original resume point through the original user'),
        ('jellyfin-media', 'A', 'source media', 'Compare original bytes independently of cached artwork'),
        ('jellyfin-cache', 'U', 'image and transcode cache candidates', 'Demonstrate regeneration on an isolated clone before reclassifying')],
    'jupyter-notebook': [('home', 'A', 'notebooks, outputs, IPython history and signature DB', 'Compare saved output and trust without executing cells')],
    'jupyterhub': [
        ('db', 'A', 'Hub identities, grants, tokens and server mappings', 'Match the subject to the original server and deny an unallocated spawn'),
        ('hub', 'U', 'controller state and server allocations', 'Compare active server to home and original account'),
        ('homes', 'A', 'per-user notebook files, checkpoints and history', 'Compare saved output and same-name file isolation across users')],
    'keycloak': [
        ('db', 'A', 'realm signing material, subjects, credentials, MFA and role mappings', 'Compare issuer, subject and second factor without re-enrollment'),
        ('db', 'A', 'durable sessions, offline grants and revocations', 'Previously revoked refresh must still fail')],
    'keycloak-auth-gateway': [
        ('valkey', 'U', 'gateway session records and expiry', 'Reject a revoked or expired session cookie'),
        ('client', 'D', 'browser session cookie', 'Require fresh authentication after cookie loss')],
    'kopia': [
        ('kopia-repository', 'A', 'encrypted snapshots, manifests, packs and indexes', 'Restore original bytes without access to the source staging tree'),
        ('external', 'A', 'operator repository password', 'Open the existing repository using independent custody'),
        ('site:kopia-staging', 'U', 'manual task source and output staging', 'Check for unique source data and unfinished operations before cleanup')],
    'livekit': [('memory', 'D', 'active rooms, call transport and short-lived join context', 'Establish a new authorized call; reject expired grants')],
    'mailserver': [
        ('mail-store', 'A', 'mailboxes, identities, message blobs and attachments', 'Compare original message ID, flags and attachment digest via IMAP'),
        ('mail-store', 'A', 'pending deliveries and retry state', 'Reconcile queue with destination; exclude duplicate delivery')],
    'mariadb': [('mariadb', 'A', 'InnoDB data, grants, system schema and recovery logs', 'Check committed and aborted rows plus tenant isolation')],
    'mastodon': [
        ('db', 'A', 'accounts, posts, OAuth grants and visibility rules', 'Read an original private mention and deny a nonrecipient'),
        ('mastodon-bootstrap', 'A', 'native user and publisher token handoffs where enabled', 'Compare original accounts without creating new grants'),
        ('mastodon-uploads', 'A', 'original uploaded media', 'Compare uncached attachment digest'),
        ('mastodon-redis-bridge-journal', 'A', 'bridge operation journal', 'Reconcile interrupted writes against Valkey before retry'),
        ('valkey', 'A', 'Sidekiq work, retry and scheduled sets', 'Compare pending job identities, order and completed effects'),
        ('valkey', 'U', 'feeds and cache keys', 'Compare visibility after isolated rebuild; never flush shared store')],
    'mastodon-rss-publisher': [
        ('db', 'A', 'publisher custody fingerprint, baseline, seen items and pending delivery keys', 'Compare pending IDs without resend or enabling publication'),
        ('mastodon-rss-state', 'U', 'local publisher state', 'Compare local cursor with database and native token binding')],
    'matrix-authentication-service': [('db', 'A', 'subject links, device sessions, token families and revocations', 'Verify original subject and reject revoked device refresh')],
    'memcached': [('memory', 'D', 'volatile cache entries', 'Exercise consumers against an empty cache and reject stale authorization')],
    'node-exporter': [('memory', 'D', 'current scrape samples', 'Collect a new sample from the intended instance')],
    'onlyoffice': [('onlyoffice-office', 'U', 'editing sessions, conversion state and pending save callbacks', 'Reconcile last saved version with source document and exclude callback replay')],
    'openbao': [
        ('bao-data', 'A', 'encrypted storage, seal metadata, secret versions, policies and leases', 'Verify sealed return then read original version under independent custody'),
        ('external', 'A', 'unseal quorum and operator access material', 'Confirm independent quorum without recording shares or token values')],
    'opensearch': [
        ('opensearch-config', 'U', 'node and security bootstrap configuration', 'Check retained security configuration and node trust'),
        ('opensearch-data', 'A', 'cluster identity, index mappings, shards and documents', 'Compare original index UUID, known hit and unauthorized denial')],
    'planka': [
        ('db', 'A', 'boards, membership, moves and comments', 'Compare card position and original author; deny former member'),
        ('uploads', 'A', 'attachment bytes', 'Download original attachment and verify digest')],
    'postgres': [('postgres', 'A', 'cluster identity, roles, catalogs, WAL and physical database files', 'Compare original cluster and grants; check commit and rollback witnesses')],
    'prometheus': [('prometheus', 'A', 'TSDB blocks, WAL and historic samples within retention', 'Read a pre-cut timestamp and value before checking new scrapes')],
    'qbittorrent': [
        ('qbittorrent-config', 'A', 'torrent identity, tags, credentials and resume metadata', 'Check original tags, progress and stopped state without peers'),
        ('qbittorrent-downloads', 'A', 'partial and completed downloads', 'Check retained piece hashes before connecting to peers')],
    'seafile': [
        ('db', 'A', 'account and group metadata', 'Match original user and group IDs'),
        ('mariadb/seafile_db', 'A', 'library and repository metadata', 'Match original library and commit IDs to retained blocks'),
        ('mariadb/seahub_db', 'A', 'sharing, account links and web metadata', 'Verify revoked reader remains denied'),
        ('seafile-rpc', 'D', 'live RPC sockets only, not the directory', 'Check fresh server connectivity without reinitializing storage'),
        ('seafile-state', 'A', 'library blocks, commits and file objects', 'Compare uncached download digest under original reader'),
        ('valkey', 'U', 'application cache and session namespace', 'Verify revocations after cache miss without discarding unrelated keys')],
    'searxng': [('corpus', 'U', 'local search corpus and fixture files', 'Compare known permitted hit and excluded results for this profile')],
    'sogo': [
        ('db', 'A', 'groupware preferences, calendars and address books', 'Read the original entry with its access controls'),
        ('sogo-home', 'U', 'groupware service home and defaults', 'Compare effective groupware account settings'),
        ('mail-store', 'A', 'IMAP draft, flags and MIME payload', 'Compare original live draft UID and attachment digest')],
    'synapse': [
        ('db', 'A', 'room events, device lists, membership and access tokens', 'Compare event ID, room and sender; reject removed member'),
        ('synapse', 'A', 'homeserver.signing.key', 'Compare original signing public key and pre-cut event signature'),
        ('synapse', 'A', 'media and server file state', 'Download original media by its existing content URI')],
    'valkey': [('valkey', 'A', 'shared append-only log, manifest and acknowledged writes', 'Check ordered records and ACL isolation without an empty-store fallback')],
    'wikijs': [
        ('wikijs-data', 'U', 'local wiki files and search data', 'Compare attachments and search with retained revisions'),
        ('db', 'A', 'pages, revisions, authors and ACLs', 'Compare revision chain and restricted-page denial')],
}
