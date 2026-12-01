"""Pure parser of the original, scoped Grafana commissioning policy. No grants or I/O."""
import re

HEADER = ('P0-COMMISSION-GRAFANA1\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
          'qbittorrent=not-accepted\nowner-mail=private-delivery\n')
ROLES = ('maintainer', 'viewer')
RESERVED = frozenset(('labowner', 'admin', 'administrator', 'root', 'guest', 'system', 'default', 'support',
                      'rssobserver', 'true', 'false', 'null', 'yes', 'off', 'p0verify'))
FIELDS = re.compile(r'grafana-maintainer=([a-z][a-z0-9]{2,23})\ngrafana-viewer=([a-z][a-z0-9]{2,23})\n')


def actors(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= 49152:
        raise ValueError('Grafana policy size refused')
    text = raw.decode('utf-8')
    match = FIELDS.match(text, len(HEADER)) if text.startswith(HEADER) else None
    if match is None or match[1] == match[2] or RESERVED.intersection(match.groups()):
        raise ValueError('Grafana policy roster refused')
    terms = text[match.end():]
    if (not terms.strip() or not terms.endswith('\n') or re.search(r'(?m)^(?:P0-COMMISSION-|[A-Za-z0-9-]+=)', terms)
            or not all(c == '\n' or c.isprintable() and c not in '<>' for c in text)):
        raise ValueError('Grafana policy terms refused')
    return dict(zip(ROLES, match.groups()))
