"""Create private, attendee-free DAV items. No invitations, updates or deletes."""
from base64 import b64encode
from datetime import datetime, timedelta
import re
from uuid import uuid4


def account(user, token):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9@._+-]{0,254}', user):
        raise ValueError('invalid DAV account')
    return 'Basic '+b64encode((user+':'+token).encode()).decode('ascii')


def create(action, fields, user):
    import vobject
    if not isinstance(fields,dict) or not all(isinstance(v,str) and v.strip() and v.isprintable()
                                             and len(v)<=128 for v in fields.values()):
        raise ValueError('invalid item')
    uid=str(uuid4())
    if action=='event' and set(fields)=={'title','start','end'}:
        start,end=(datetime.strptime(fields[k],'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=vobject.icalendar.utc)
                   for k in ('start','end'))
        if not timedelta(0)<end-start<=timedelta(days=1):
            raise ValueError('invalid interval')
        obj=vobject.iCalendar()
        item=obj.add('vevent')
        item.add('summary').value=fields['title']
        item.add('dtstart').value=start
        item.add('dtend').value=end
        item.add('dtstamp').value=datetime.now(vobject.icalendar.utc).replace(microsecond=0)
        item.add('class').value='PRIVATE'
        kind,ext,mime='Calendar','ics','text/calendar'
    elif action=='contact' and set(fields)=={'given','family','email'}:
        if not re.fullmatch(r'[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+',fields['email']):
            raise ValueError('invalid address')
        obj=item=vobject.vCard()
        item.add('fn').value=fields['given']+' '+fields['family']
        item.add('n').value=vobject.vcard.Name(given=fields['given'],family=fields['family'])
        item.add('email').value=fields['email']
        kind,ext,mime='Contacts','vcf','text/vcard'
    else:
        raise ValueError('unexpected item fields')
    item.add('uid').value=uid
    path=f'/SOGo/dav/{user}/{kind}/personal/{uid}.{ext}'
    return path,{'If-None-Match':'*','Content-Type':mime+'; charset=utf-8','Accept':'*/*'},obj.serialize().encode()
