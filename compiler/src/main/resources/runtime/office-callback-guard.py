"""Authenticate and constrain the native Seafile ONLYOFFICE callback before it can fetch/write."""
if not __debug__:
    raise SystemExit('Optimized Office callback guard refused before imports or effects')
import base64
import hashlib
import hmac
import json
import logging
import re
import os
import time
from contextlib import closing
from urllib.parse import unquote, urlsplit


def unique_object(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('Duplicate JSON field')
        result[key]=value
    return result


def validate_callback(header,body,secret,now):
    if len(body)>1048576 or not isinstance(secret,str) or len(secret)<32:raise ValueError('Invalid callback envelope')
    payload=json.loads(body,object_pairs_hook=unique_object)
    if not isinstance(payload,dict):raise ValueError('Invalid callback body')
    # CE 10 adds a purpose-bound body token even with outbox.inBody=false.
    # Prefer that native envelope; never treat an editor configuration JWT as a callback.
    token=payload.get('token')
    if token is None:
        if not header.startswith('Bearer '):raise ValueError('Missing callback authentication')
        token=header[7:]
    if not isinstance(token,str) or len(token)>150000:raise ValueError('Invalid callback authentication')
    parts=token.split('.')
    if len(parts)!=3 or any(not re.fullmatch('[A-Za-z0-9_-]+',part) for part in parts):raise ValueError('Invalid token encoding')
    def decode(value):
        decoded=base64.urlsafe_b64decode(value+'='*((-len(value))%4))
        if base64.urlsafe_b64encode(decoded).decode().rstrip('=')!=value:raise ValueError('Noncanonical token encoding')
        return decoded
    algorithm=json.loads(decode(parts[0]),object_pairs_hook=unique_object)
    if not isinstance(algorithm,dict) or algorithm.get('alg')!='HS256' or set(algorithm)-{'alg','typ'}:raise ValueError('Unsupported signature')
    if not hmac.compare_digest(decode(parts[2]),hmac.new(secret.encode(),('.'.join(parts[:2])).encode(),hashlib.sha256).digest()):raise ValueError('Invalid signature')
    claims=json.loads(decode(parts[1]),object_pairs_hook=unique_object)
    if not isinstance(claims,dict):raise ValueError('Invalid token claims')
    expiry,issued=claims.get('exp'),claims.get('iat')
    if type(expiry) is not int or type(issued) is not int or issued>now+30 or expiry<=now or expiry-issued not in range(1,361):raise ValueError('Invalid token lifetime')
    if claims.get('operation')!='callback':raise ValueError('Wrong JWT purpose')
    canonical={key:value for key,value in payload.items() if key!='token'}
    signed=claims.get('payload') if 'payload' in claims else {key:value for key,value in claims.items() if key not in ('iat','exp','operation')}
    encode=lambda value:json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)
    if encode(signed)!=encode(canonical):raise ValueError('Callback body not bound to signature')
    if type(payload.get('status')) is not int or payload['status'] not in (1,2,3,4,6,7):raise ValueError('Unsupported callback status')
    if not isinstance(payload.get('key'),str) or not re.fullmatch('[A-Za-z0-9_.=-]{1,128}',payload['key']):raise ValueError('Invalid document key')
    for field in ('url','changesurl'):
        if field in payload:
            value=payload[field]
            if not isinstance(value,str) or any(ord(c)<33 or ord(c)==127 for c in value) or '\\' in value:
                raise ValueError('Invalid callback download URL')
            url=urlsplit(value);decoded=unquote(url.path,errors='strict');segments=decoded.split('/')
            if (url.scheme!='https' or url.netloc!='office:8443' or url.fragment or
                not url.path.startswith('/cache/files/') or '%' in decoded or '\\' in decoded or
                any(ord(c)<32 or ord(c)==127 for c in decoded) or any(x in ('.','..') for x in segments)):
                raise ValueError('Unapproved callback download origin')
    if payload['status'] in (2,6) and 'url' not in payload:raise ValueError('Missing callback document')
    # JWTs may be reissued with different iat/exp or equivalent JSON formatting.
    # Replay authority is the authenticated operation, never the bearer serialization.
    return 'office-callback-v2:'+hashlib.sha256(encode(canonical).encode()).hexdigest(),max(1,int(expiry-now))


class CallbackLedger:
    def connect(self):
        import pymysql
        return pymysql.connect(host='mariadb', port=3306, database='seahub_db', user='seafile_runtime',
                               password=os.environ['SEAFILE_MYSQL_DB_PASSWORD'], autocommit=False,
                               ssl_ca='/run/secrets/mariadb-ca.pem', ssl_verify_cert=True, ssl_verify_identity=True,
                               connect_timeout=3, read_timeout=5, write_timeout=5)

    @staticmethod
    def check(key):
        if not isinstance(key, str) or not re.fullmatch('office-callback-v2:[a-f0-9]{64}', key):
            raise ValueError('Foreign Office callback operation')

    def observe_readonly(self, key):
        self.check(key)
        with closing(self.connect()) as db, db.cursor() as cur:
            cur.execute('START TRANSACTION READ ONLY')
            cur.execute("SELECT COUNT(*) FROM p0_office_callbacks WHERE state='done'")
            completed = cur.fetchone()[0]
            cur.execute('SELECT state FROM p0_office_callbacks WHERE operation_key=%s', (key,))
            state = cur.fetchone()
            if type(completed) is not int or completed > 100000 or state is not None and state[0] not in ('pending', 'done'):
                raise ValueError('Unbounded or foreign Office callback ledger state')
            return {'schemaVersion': 1, 'completedCount': completed, 'operationKey': key,
                    'state': None if state is None else state[0],
                    'replayAdmission': 'deny' if state is not None else 'new-only'}

    def reserve(self, key, expires):
        self.check(key)
        from pymysql.err import IntegrityError
        with closing(self.connect()) as db, db.cursor() as cur:
            try:
                cur.execute("INSERT INTO p0_office_callbacks(operation_key,expires,state) VALUES (%s,%s,'pending')", (key, expires))
            except IntegrityError as error:
                if error.args[0] != 1062:  # Only a duplicate primary key can be a previous request.
                    raise
            else:
                db.commit()  # Must return before the middleware can perform the native save.
                return 'new'
            cur.execute('SELECT state FROM p0_office_callbacks WHERE operation_key=%s', (key,))
            state, = cur.fetchone()
            if state not in ('pending', 'done'):
                raise ValueError('Invalid callback reservation')
            return state

    def complete(self, key):
        self.check(key)
        with closing(self.connect()) as db, db.cursor() as cur:
            changed = cur.execute("UPDATE p0_office_callbacks SET state='done' WHERE operation_key=%s AND state='pending'", (key,))
            if changed != 1:
                raise ValueError('Callback reservation missing or already completed')
            db.commit()


class OfficeNativeDiagnostic(logging.Handler):
    """Report only fixed categories for native callback refusals, never the log record."""
    categories = (
        ('[OnlyOffice] Invalid callback url:', 'download-origin'),
        ('[OnlyOffice] Failed to get file content:', 'download-transport'),
        ('[OnlyOffice] No response from file content url.', 'download-status'),
        ('[OnlyOffice] No fileserver access token.', 'fileserver-access'),
        ('[OnlyOffice] Failed to update file:', 'fileserver-transport'),
        ('[OnlyOffice] Failed to verify callback JWT:', 'native-signature'),
        ('[OnlyOffice] Callback JWT has no document key.', 'native-key'),
        ('[OnlyOffice] Callback request has no JWT.', 'native-signature'),
        ('[OnlyOffice] Callback JWT payload is not an object.', 'native-signature'),
        ('status 2: can not get doc_info', 'native-key'),
        ('status 6: can not get doc_info', 'native-key'),
        ('status 3: OnlyOffice reported an error', 'converter-save-error'),
        ('status 7: OnlyOffice reported an error', 'converter-save-error'),
        ('update_url:', 'fileserver-update-status'),
    )

    def emit(self, record):
        # Upstream includes signed URLs and token-bearing errors in these messages.
        # Do not format, forward, or fall back to logging any part of a record.
        if record.name != 'onlyoffice' or not isinstance(record.msg, str):
            return
        for prefix, category in self.categories:
            if record.msg.startswith(prefix):
                import sys
                try:
                    print('office-native-' + category, file=sys.stderr, flush=True)
                except OSError:
                    pass
                break


class OfficeCallbackGuard:
    def __init__(self,get_response):self.get_response=get_response
    def __call__(self,request):
        if request.path!='/onlyoffice/editor-callback/':return self.get_response(request)
        from django.conf import settings
        from django.http import JsonResponse
        if request.method!='POST':return JsonResponse({'error':1},status=405)
        try:key,ttl=validate_callback(request.headers.get('Authorization',''),request.body,settings.ONLYOFFICE_JWT_SECRET,time.time())
        except (ValueError,TypeError,KeyError,UnicodeError):return JsonResponse({'error':1},status=403)
        try:
            ledger=CallbackLedger();state=ledger.reserve(key,int(time.time())+ttl)
            if state=='done':return JsonResponse({'error':0})
            if state!='new':return JsonResponse({'error':1},status=409)
        except Exception:return JsonResponse({'error':1},status=503)
        # Keep an uncertain result pending. Do not replay a potentially committed native save.
        response=self.get_response(request)
        try:
            result=json.loads(response.content,object_pairs_hook=unique_object)
            if response.status_code==200 and isinstance(result,dict) and set(result)=={'error'} and type(result['error']) is int and result['error']==0:
                ledger.complete(key)
            elif response.status_code==200:
                # Do not guess whether the converter failed, storage denied the
                # update, or the operation remains uncertain. Emit only the
                # authenticated callback phase for the candidate observer.
                if getattr(settings, 'P0_OFFICE_CALLBACK_DIAGNOSTICS', False) is True:
                    status = json.loads(request.body, object_pairs_hook=unique_object)['status']
                    category = {1:'join', 2:'save', 3:'save-error', 4:'close',
                                6:'force-save', 7:'force-save-error'}[status]
                    import sys
                    try:
                        print('office-native-refused-' + category, file=sys.stderr, flush=True)
                    except OSError:
                        pass
                return JsonResponse({'error':1},status=502)
        except Exception:
            # A committed save without a durable acknowledgement remains uncertain.
            return JsonResponse({'error':1},status=503)
        return response


if __name__=='__main__':
    import sys
    try:
        if len(sys.argv)!=3 or sys.argv[1]!='--readonly-collector':
            raise ValueError('Foreign native Office collector invocation')
        result=CallbackLedger().observe_readonly(sys.argv[2])
        encoded=json.dumps(result,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)
        if len(encoded)>4096:raise ValueError('Unbounded native callback collector result')
        print(encoded)
    except Exception:
        raise SystemExit('Original native Office callback collector refused; preserve pending intent') from None
