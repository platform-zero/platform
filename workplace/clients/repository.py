"""Read the advertised HEAD over authenticated smart HTTPS with stock Git."""
import base64
import fcntl
import os
import re
import subprocess
import tempfile


class AuthenticationRequired(PermissionError):
    """Git received a challenge with no interactive authentication available."""


def head(url,username,token,owner,repo,*,forward=None,ca=None):
    # Reject Git config syntax, escapes, relative and remote-helper forms. Do not
    # inherit the caller's Git helpers, URL rewrites, redirects, proxies or traces.
    if (url.scheme!='https' or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,250}',url.hostname or '')
            or url.netloc!=url.hostname or url.path or url.query or url.fragment
            or not re.fullmatch(r'[A-Za-z0-9_-]{20,256}',token)
            or not all(isinstance(v,str) and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9._-]{0,127}',v)
                       for v in (username,owner,repo))):
        raise ValueError('invalid Git resource')
    host=url.hostname
    address=host
    options=[]
    if forward is not None:
        if host!='forgejo.p0.home.arpa' or not 1024<=forward<=65535 or ca is None:
            raise ValueError('invalid disposable transport')
        address=f'{host}:{forward}'
        options=['-c',f'http.curloptResolve={address}:127.0.0.1']
    remote=f'https://{address}/{owner}/{repo}.git'
    data=base64.b64encode(f'{username}:{token}'.encode('ascii'))
    fd=os.memfd_create('git-read',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
    try:
        config=b'[http "'+remote.encode('ascii')+b'"]\n\textraHeader = Authorization: Basic '+data+b'\n'
        if os.write(fd,config)!=len(config): raise RuntimeError('credential handoff failed')
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_SEAL|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_WRITE)
        with tempfile.TemporaryDirectory(dir='/tmp') as root:
            env={'PATH':'/usr/bin:/bin','HOME':root,'LANG':'C','GIT_CONFIG_NOSYSTEM':'1',
                 'GIT_CONFIG_GLOBAL':f'/proc/self/fd/{fd}','GIT_TERMINAL_PROMPT':'0',
                 'GIT_CEILING_DIRECTORIES':'/tmp','GIT_ALLOW_PROTOCOL':'https'}
            if ca is not None: env['GIT_SSL_CAINFO']=os.fspath(ca)
            result=subprocess.run(['/usr/bin/git','-c','http.followRedirects=false','-c','http.sslVerify=true',
                *options,'ls-remote','--exit-code','--quiet','--',remote,'HEAD'],
                env=env,cwd=root,pass_fds=(fd,),timeout=20,stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            if result.returncode:
                # LANG=C, credential-free remote, no helpers or terminal. Only
                # Git's own final challenge is positive evidence of refusal.
                # Never expose diagnostics, including remote-controlled text.
                challenge=f"fatal: could not read Username for 'https://{address}': terminal prompts disabled\n".encode('ascii')
                if (result.returncode==128 and not result.stdout and
                        result.stderr.rsplit(b'\n',2)[-2:]==[challenge[:-1],b'']):
                    raise AuthenticationRequired('Git authentication required')
                raise subprocess.CalledProcessError(result.returncode,['git','ls-remote'])
    finally: os.close(fd)
    match=re.fullmatch(rb'([a-f0-9]{40}(?:[a-f0-9]{24})?)\tHEAD\n',result.stdout)
    if not match or not int(match[1],16): raise ValueError('missing or ambiguous repository HEAD')
    return {'head':match[1].decode('ascii')}
