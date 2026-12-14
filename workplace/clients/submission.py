"""Authenticated local delivery over implicit TLS. No automatic retries or external relay."""
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import make_msgid, formatdate
import imaplib
import re
import smtplib


def inbox(host, port, username, token, context, message_id=None):
    if not re.fullmatch(r'[A-Za-z0-9@._+-]{1,255}', username):
        raise ValueError('invalid mailbox')
    if message_id is not None and not re.fullmatch(r'<[0-9.]{1,100}@[a-zA-Z0-9.-]{1,128}>',message_id):
        raise ValueError('expected a local submission receipt')
    with imaplib.IMAP4_SSL(host, port or 993, ssl_context=context, timeout=20) as conn:
        conn.login(username, token)
        status, data = conn.status('INBOX', '(MESSAGES UNSEEN)')
        if status != 'OK' or len(data)!=1:
            raise ValueError('mailbox unavailable')
        counts = {k.decode().lower():int(n) for k,n in re.findall(rb'(MESSAGES|UNSEEN) ([0-9]+)',data[0])}
        if set(counts) != {'messages','unseen'}:
            raise ValueError('invalid mailbox response')
        if message_id is not None:
            if conn.select('INBOX',readonly=True)[0]!='OK': raise ValueError('inbox not readable')
            # Search the ID value without RFC 5322 delimiters: indexed stores
            # may normalize them. Only the full literal header below is proof.
            status,rows=conn.uid('SEARCH',None,'HEADER','Message-ID','"'+message_id[1:-1]+'"')
            if status!='OK' or len(rows)!=1 or not re.fullmatch(rb'(?:[1-9]\d{0,9})?',rows[0]):
                raise ValueError('ambiguous submission receipt')
            # A new message can be visible to EXAMINE before the header index.
            # For a small mailbox only, cross-check an empty index against all
            # UIDs, never by downloading bodies or changing message flags.
            indexed=bool(rows[0])
            if not indexed and 0<counts['messages']<=16:
                status,rows=conn.uid('SEARCH',None,'ALL')
                if (status!='OK' or len(rows)!=1 or not re.fullmatch(rb'[1-9]\d{0,9}(?: [1-9]\d{0,9}){0,15}',rows[0])
                        or len(set(rows[0].split()))!=counts['messages'] or len(rows[0].split())!=counts['messages']):
                    raise ValueError('inconsistent mailbox snapshot')
            matches=0
            for uid in rows[0].split():
                status,header=conn.uid('FETCH',uid,'(BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])')
                payload,=[row[1] for row in header if isinstance(row,tuple)]
                if status!='OK' or not re.fullmatch(rb'(?i:message-id):[ \t]*[^\r\n]{1,998}\r\n\r\n',payload):
                    raise ValueError('invalid message header')
                if payload.split(b':',1)[1].strip()==message_id.encode(): matches+=1
            if matches>1 or (indexed and matches!=1): raise ValueError('wrong or ambiguous message header')
            counts['matched']=matches==1
        return {'result':counts}


def submit(host, port, username, token, context, recipient, subject, text):
    for mailbox in (username,recipient):
        if not re.fullmatch(r'[a-zA-Z0-9_+-]+(?:\.[a-zA-Z0-9_+-]+)*@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+',mailbox):
            raise ValueError('invalid mail address')
    domain=username.split('@')[1]
    if domain.lower()!=recipient.split('@')[1].lower() or not subject.strip() or not text.strip():
        raise ValueError('local recipient and nonempty content required')
    message=EmailMessage(policy=SMTP)
    message['From']=username
    message['To']=recipient
    message['Subject']=subject
    message['Message-ID']=make_msgid(domain=domain)
    message['Date']=formatdate(localtime=False,usegmt=True)
    message.set_content(text)
    with smtplib.SMTP_SSL(host,port or 465,context=context,timeout=20) as smtp:
        smtp.login(username,token)
        if smtp.send_message(message,from_addr=username,to_addrs=[recipient]):
            raise RuntimeError('message not accepted')
    return {'result':{'messageId':str(message['Message-ID']),'accepted':True}}
