"""Fixed routes for native API clients. Inputs never select an arbitrary URL or method."""
import argparse
import re
from urllib.parse import quote, urlencode
from uuid import UUID

import documents


def identifier(value):
    if not re.fullmatch('[1-9][0-9]{0,31}', value):
        raise argparse.ArgumentTypeError('expected numeric resource ID')
    return value


def segment(value):
    if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9._-]{0,127}', value):
        raise argparse.ArgumentTypeError('expected one resource name')
    return value


def uuid(value):
    return str(UUID(value))


# Each command specifies the service, verb, template, validated URL fields and optional query.
READS = {
    'forgejo': {
        'whoami': ('/api/v1/user', {}),
        'repository': ('/api/v1/repos/{owner}/{repo}', {'owner':segment,'repo':segment}),
        'issues': ('/api/v1/repos/{owner}/{repo}/issues', {'owner':segment,'repo':segment}),
        'issue': ('/api/v1/repos/{owner}/{repo}/issues/{number}', {'owner':segment,'repo':segment,'number':identifier}),
        'comments': ('/api/v1/repos/{owner}/{repo}/issues/{number}/comments', {'owner':segment,'repo':segment,'number':identifier}),
        'pulls': ('/api/v1/repos/{owner}/{repo}/pulls', {'owner':segment,'repo':segment}),
    },
    'matrix': {
        'whoami': ('/_matrix/client/v3/account/whoami', {}),
        'rooms': ('/_matrix/client/v3/joined_rooms', {}),
    },
    'seafile': {
        'libraries': ('/api2/repos/', {}),
        'files': ('/api2/repos/{library}/dir/', {'library':uuid}),
    },
    'mastodon': {
        'whoami': ('/api/v1/accounts/verify_credentials', {}),
        'notifications': ('/api/v1/notifications', {}),
    },
    'homeassistant': {
        'state': ('/api/states/{entity}', {'entity':segment}),
    },
    'jellyfin': {
        'whoami': ('/Users/Me', {}),
        'search': ('/Items', {'SearchTerm':str}),
        'videos': ('/Items', {'SearchTerm':str}),
    },
    'jupyterhub': {
        'whoami': ('/hub/api/user', {}),
    },
    'grafana': {
        'search': ('/api/search', {'query':str}),
        'dashboard': ('/api/dashboards/uid/{uid}', {'uid':segment}),
    },
    'firefly-iii': {
        'accounts': ('/api/v1/accounts', {}),
        'transactions': ('/api/v1/transactions', {}),
    },
    'donetick': {
        'tasks': ('/eapi/v1/chore', {}),
        'list': ('/api/v1/chores/', {}),
        'show': ('/api/v1/chores/{id}', {'id':identifier}),
    },
    'wikijs': {
        'search': ('/_api/sites/{site}/pages/search', {'site':uuid,'query':str}),
        'page': ('/_api/sites/{site}/pages/{page}', {'site':uuid,'page':uuid}),
    },
    'planka': {
        'whoami': ('/api/users/me', {}),
        'list': ('/api/lists/{id}/cards', {'id':identifier}),
        'show': ('/api/cards/{id}', {'id':identifier}),
        'comments': ('/api/cards/{id}/comments', {'id':identifier}),
    },
}


PAYLOADS = {
    ('donetick','daily'):(documents.daily,{'member':identifier}),
    ('wikijs','draft'):(documents.wiki,{'site':uuid}),
    ('wikijs','publish'):(documents.wiki,{'site':uuid}),
    ('grafana','create'):(documents.dashboard,{'folder':lambda value:value if value=='@root' else segment(value)}),
    ('grafana','query'):(documents.promql,{'datasource':segment}),
    ('firefly-iii','expense'):(documents.expense,{'account':identifier}),
    ('mastodon','direct'):(documents.mention,{}),
}


def commands(parser):
    services = parser.add_subparsers(dest='service', required=True)
    for service, reads in READS.items():
        actions = services.add_parser(service).add_subparsers(dest='action', required=True)
        for name, (_, params) in reads.items():
            command = actions.add_parser(name)
            for field, validate in params.items():
                command.add_argument(field, type=validate)
        for (app,name),(_,params) in PAYLOADS.items():
            if app==service:
                command=actions.add_parser(name,help='read one JSON payload from stdin')
                for field,validate in params.items():
                    command.add_argument(field,type=validate)
        if service=='donetick':
            complete=actions.add_parser('complete',help='external API only; requires upstream entitlement and chores:execute')
            complete.add_argument('id',type=identifier)
            direct=actions.add_parser('do',help='ordinary assigned chore via an explicit application session')
            direct.add_argument('id',type=identifier)
        if service=='jellyfin':
            play=actions.add_parser('play',help='decode a short authorized MP4 and record progress')
            play.add_argument('item',type=uuid)
            play.add_argument('start',type=int)
            play.add_argument('seconds',type=int)
        if service=='jupyterhub':
            actions.add_parser('execute',help='execute one explicitly supplied Python cell {code} and save a new notebook')
        if service=='homeassistant':
            switch=actions.add_parser('virtual',help='set an explicitly granted input_boolean helper')
            switch.add_argument('entity',type=segment)
            switch.add_argument('state',choices=['on','off'])
        if service=='seafile':
            draft=actions.add_parser('draft',help='read {text} from stdin; new .txt file only')
            draft.add_argument('library',type=uuid)
            draft.add_argument('filename',type=segment)
        if service=='matrix':
            for action in ('init','join','read','reply','send','attach','react','subscribe','poll'):
                actions.add_parser(action,help='encrypted device operation; read fields from stdin except init')
        if service=='forgejo':
            head=actions.add_parser('head')
            for field in ('owner','repo'): head.add_argument(field,type=segment)
            answer=actions.add_parser('comment')
            for field,validate in reads['issue'][1].items():
                answer.add_argument(field,type=validate)
            answer.add_argument('text')
        if service=='planka':
            move = actions.add_parser('move')
            move.add_argument('id',type=identifier)
            move.add_argument('destination',type=identifier)
            move.add_argument('--position',required=True,type=int)
            comment = actions.add_parser('comment')
            comment.add_argument('id',type=identifier)
            comment.add_argument('text')
    search=services.add_parser('searxng')
    search.set_defaults(action='search')
    search.add_argument('term')
    mail=services.add_parser('stalwart').add_subparsers(dest='action',required=True)
    mail.add_parser('inbox').add_argument('--message-id',help='verify a local submission receipt without marking it read')
    mail.add_parser('send',help='read {recipient,subject,text} JSON from stdin; one local recipient')
    services.add_parser('sogo').add_argument('action',choices=['calendars','contacts','event','contact'])


def operation(args, payload=None):
    if (args.service,args.action) in PAYLOADS:
        return PAYLOADS[args.service,args.action][0](args,payload)
    if args.service == 'searxng':
        return 'GET', '/search?' + urlencode({'q':args.term,'format':'json'}), None
    if args.action in READS[args.service]:
        template, fields = READS[args.service][args.action]
        values = {key:getattr(args,key) for key in fields}
        route = template.format(**{key:quote(value,safe='') for key,value in values.items()})
        query = {key:value for key,value in values.items() if '{'+key+'}' not in template}
        if args.service=='jellyfin' and args.action=='videos':
            query.update(Recursive='true',MediaTypes='Video',Limit='100')
        return 'GET', route + ('?'+urlencode(query) if query else ''), None
    if args.service=='donetick' and args.action=='do':
        return 'POST','/api/v1/chores/'+args.id+'/do',{}
    if args.service=='donetick' and args.action=='complete':
        # The server derives the actor. Never override completedBy or fall back to another endpoint.
        return 'POST','/eapi/v1/chore/'+args.id+'/complete',None
    if args.service=='homeassistant' and args.action=='virtual':
        if not re.fullmatch(r'input_boolean\.[a-z0-9_]+',args.entity):
            raise ValueError('not a virtual helper')
        return 'POST','/api/services/input_boolean/turn_'+args.state,{'entity_id':args.entity}
    if args.service=='forgejo' and args.action=='comment' and args.text.strip():
        return 'POST', READS['forgejo']['comments'][0].format(**vars(args)), {'body':args.text}
    if args.service=='planka' and args.action=='comment':
        return 'POST', '/api/cards/'+args.id+'/comments', {'text':args.text}
    if args.service=='planka' and args.action=='move' and args.position > 0:
        return 'PATCH', '/api/cards/'+args.id, {'listId':args.destination,'position':args.position}
    raise ValueError('unsupported operation')


def auth(service, token):
    if service=='planka':
        return {'X-API-Key':token}
    if service=='donetick':
        return {'secretkey':token}
    if service=='jellyfin':
        return {'X-Emby-Token':token}
    if service=='seafile':
        return {'Authorization':'Token '+token}
    if service=='jupyterhub':
        return {'Authorization':'token '+token}
    if service=='forgejo':
        return {'Authorization':'token '+token}
    return {'Authorization':'Bearer '+token}
