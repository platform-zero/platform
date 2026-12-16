"""Read-only OWNER1 witnesses before the first login, never lab fallbacks.

Used by the private observer after verifying the original commissioning claim.
No published feeds, bearer tokens, credential-bearing responses, or user data
need to cross the guest boundary.
"""
import hashlib
import json
import re
import uuid


# JupyterHub.init_users() persists allowed_users at startup. This single
# local row is required even before an OAuth login or a server request.
HUB_SQL = """SELECT count(*)=1 AND count(*) FILTER (
        WHERE name='p0-notebook-owner' AND NOT admin AND last_activity IS NULL)=1
    AND NOT EXISTS (SELECT FROM public.spawners WHERE server_id IS NOT NULL)
    FROM public.users"""


# The disabled feed mirror is part of the appliance, not a roster of human
# members. Bind to the full published input, not an rss_* prefix or a count.
CATALOG = '0939d1becbd7b1b3435b5af43f023c69cb28268a5ded4a24fefde44988bd7692'


def valid_owner(subject):
    try:
        return isinstance(subject, str) and str(uuid.UUID(subject, version=4)) == subject
    except ValueError:
        return False


def notebooks(postgres, subject, settings):
    who = 'p0-notebook-owner'
    oidc = settings['hubOidc']
    return (valid_owner(subject) and oidc['profile'] == 'operator-one-notebook-v1'
            and oidc['subjects'] == {who: subject} and settings['passwords'] == {}
            and set(settings['servers']) == {who} and postgres('jupyterhub', HUB_SQL))


def social_sql(subject, catalog):
    if not valid_owner(subject) or hashlib.sha256(catalog).hexdigest() != CATALOG:
        raise ValueError('unexpected owner or feed catalog')
    accounts = [row['account'] for row in json.loads(catalog)]
    if (len(accounts) != 47 or len(set(accounts)) != 47 or 'rss_observer' in accounts or
            not all(re.fullmatch('rss_[a-z0-9_]{1,23}', name) for name in accounts)):
        raise ValueError('unexpected feed accounts')
    feeds = ','.join(f"'{name}'" for name in accounts)
    # Mastodon's bot? is a Ruby predicate, not a database column. The
    # bootstrap explicitly sets bot=true (Service) only on catalog accounts.
    # Unset local actor types are nullable; reject Application and Group too.
    return f"""WITH local_users AS (
        SELECT u.id, a.username, a.actor_type, a.locked, a.discoverable, a.indexable
        FROM users u JOIN accounts a ON u.account_id=a.id WHERE a.domain IS NULL
    ), feeds AS (
        SELECT * FROM local_users WHERE username IN ({feeds})
        AND actor_type='Service' AND locked AND NOT discoverable AND NOT indexable
    )
    SELECT (SELECT count(*)=49 FROM users)
        AND (SELECT count(*)=49 AND count(DISTINCT username)=49 FROM local_users)
        AND (SELECT count(*)=47 FROM feeds)
        AND (SELECT count(*)=1 FROM local_users WHERE username='rss_observer'
             AND (actor_type IS NULL OR actor_type='Person'))
        AND (SELECT count(*)=1 FROM identities)
        AND (SELECT count(*)=1 FROM local_users u JOIN identities i ON i.user_id=u.id
             WHERE u.username='p0operator' AND (u.actor_type IS NULL OR u.actor_type='Person')
             AND u.locked AND NOT u.discoverable
             AND NOT u.indexable AND i.provider='openid_connect' AND i.uid='{subject}')
        AND NOT EXISTS (SELECT FROM statuses)"""


def prelogin(postgres, site):
    stage = 'owner-subject'
    try:
        raw = (site/'site-render/slots/site-owner-sub').read_bytes()
        if len(raw) != 32:
            return stage
        subject = str(uuid.UUID(bytes=raw[:16], version=4))
        stage = 'owner-hub'
        settings = json.loads((site/'inputs/jupyterhub-hub-settings.json').read_bytes())
        if not notebooks(postgres, subject, settings):
            return stage
        stage = 'owner-social'
        catalog = (site/'inputs/rss-accounts.json').read_bytes()
        if not postgres('mastodon', social_sql(subject, catalog)):
            return stage
    except Exception:
        # SQL and input contents stay in the guest, even on a malformed site.
        return stage
    return None
