"""Write contracts for document-like payloads. No arbitrary transport options or upsert."""
from datetime import datetime
from decimal import Decimal
import re


def require(condition):
    if not condition:
        raise ValueError('invalid operation payload')


def text(value,limit=1024):
    require(isinstance(value,str) and 0<len(value.strip())<=len(value)<=limit and '\0' not in value)
    return value


def daily(args,body):
    require(isinstance(body,dict) and set(body)=={'title','due'})
    title=text(body['title'],150);due=text(body['due'],20)
    require('\n' not in title and '\r' not in title and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ',due))
    datetime.fromisoformat(due)
    member=int(args.member);require(0<member<2**53)
    return 'POST','/api/v1/chores/',dict(name=title,nextDueDate=due,frequencyType='daily',frequency=1,
        isRolling=False,isActive=True,notification=False,assignedTo=member,assignees=[{'userId':member}],
        assignStrategy='keep_last_assigned')


def wiki(args,body):
    require(isinstance(body,dict) and set(body)=={'path','title','content'})
    require(re.fullmatch(r'[a-z0-9_-]+(?:/[a-z0-9_-]+)*',text(body['path'],1024)))
    text(body['title'],255)
    text(body['content'],512*1024)
    # Wiki.js 3 stores editor source and rendered HTML separately. Never accept caller HTML
    # or embed external images. The server still runs its own rendering post-processors.
    from markdown_it import MarkdownIt
    rendered=MarkdownIt('commonmark',{'html':False}).disable('image').render(body['content'])
    require(0<len(rendered.encode())<=1024*1024)
    state='published' if args.action=='publish' else 'draft'
    return 'POST',f'/_api/sites/{args.site}/pages',{**body,'editor':'markdown','render':rendered,'publishState':state}


def dashboard(args,body):
    require(isinstance(body,dict) and isinstance(body.get('panels'),list) and body['panels'])
    require(set(body)<= {'title','description','tags','timezone','schemaVersion','panels','time','templating','refresh','annotations'})
    text(body.get('title'),255)
    # Let the server allocate the uid. Do not replace an existing dashboard or import credentials.
    placement={} if args.folder=='@root' else {'folderUid':args.folder}
    return 'POST','/api/dashboards/db',{'dashboard':body,'overwrite':False,**placement}


def promql(args,body):
    require(isinstance(body,dict) and set(body)=={'from','to','expression'})
    start,end=body['from'],body['to']
    require(type(start) is int and type(end) is int and 0<=start<end and end-start<=86400000)
    query={'refId':'A','datasource':{'type':'prometheus','uid':args.datasource},
           'expr':text(body['expression'],8192),'instant':False,'range':True,'maxDataPoints':1000}
    return 'POST','/api/ds/query',{'from':str(start),'to':str(end),'queries':[query]}


def expense(args,body):
    require(isinstance(body,dict) and set(body)=={'date','description','amount','destination','currency'})
    date=datetime.fromisoformat(text(body['date'],40))
    require(date.utcoffset() is not None)
    amount=text(body['amount'],24)
    require(re.fullmatch(r'(?:0|[1-9]\d*)(?:\.\d{1,8})?',amount) and Decimal(amount)>0)
    require(re.fullmatch('[A-Z]{3}',text(body['currency'],3)))
    entry={'source_id':args.account,'destination_name':text(body['destination'],255),'amount':amount,
           'date':date.isoformat(),'description':text(body['description'],255),'type':'withdrawal',
           'currency_code':body['currency']}
    return 'POST','/api/v1/transactions',{'error_if_duplicate_hash':True,'transactions':[entry]}


def mention(args,body):
    require(isinstance(body,dict) and set(body)=={'recipient','text'})
    # One local addressee, never a public post or remote mention.
    name=text(body['recipient'],64)
    require(re.fullmatch('[a-zA-Z0-9_]+',name))
    message=text(body['text'],420)
    require('@' not in message)
    return 'POST','/api/v1/statuses',{'status':f'@{name} {message}','visibility':'direct'}
