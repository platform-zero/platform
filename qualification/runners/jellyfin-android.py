#!/usr/bin/python3
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import importlib.util
import re
from pathlib import Path
from home_android_input import enter_password
witness_spec = importlib.util.spec_from_file_location('home_phase_android_witness', Path(__file__).with_name('home_phase_android_witness.py'))
witness = importlib.util.module_from_spec(witness_spec); witness_spec.loader.exec_module(witness)
spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
source_spec = importlib.util.spec_from_file_location('home_phase_source', Path(__file__).with_name('home_phase_source.py'))
source = importlib.util.module_from_spec(source_spec); source_spec.loader.exec_module(source)
PACKAGE = 'org.jellyfin.mobile'

def ui_text(context, text):
    a.require(isinstance(text,str) and re.fullmatch(r'[A-Za-z0-9_@./:\-]{4,256}', text),
        'Android shell input is not safely representable')
    a.android_device(context,'shell','input','text',text)

def login(context, role):
    account = context['jellyfin'][role]
    a.android_tap(context,r'Username|User name')
    ui_text(context,account['username'])
    a.android_tap(context,r'Password')
    enter_password(context, account['password'], a.android_device, 'jellyfin')
    a.android_tap(context,r'Log in|Sign in')

def execute(request):
    host = a.case_host(request)
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    a.require(invocation['serviceId'] == 'jellyfin' and invocation['surface'] == 'ANDROID' and
        invocation['variant'] in ('API34','API36') and request['url'] == 'https://' + host + '/',
        'Foreign official media Android invocation')
    if phase == 'RESTORE': receipt = a.startup(request, ['jellyfin-media-init'])
    else:
        a.require(phase == 'INSTALL' and request['sourceOracle'] is None, 'Foreign Android media oracle')
        receipt = None
    native = source.original(request, 'jellyfin', phase, receipt)
    a.android_gate(request, host)
    android = context['android']
    a.require(android['packageName'] == PACKAGE and android['apiLevel'] == int(invocation['variant'][3:])
        and android['originalHost'] == host and
        PACKAGE in a.android_device(context,'shell','pm','path',PACKAGE),
        'Official Jellyfin Android package/API/original-host isolation changed')
    a.android_device(context,'shell','monkey','-p',PACKAGE,'-c','android.intent.category.LAUNCHER','1')
    a.android_tap(context,r'Add server|Connect to server')
    a.android_tap(context,r'Server address|Host|URL')
    ui_text(context, 'https://' + host + '/')
    a.android_tap(context,r'Connect|Next|Continue')
    login(context,'owner')
    titles = ' '.join(n.get('text','') for n in a.android_nodes(context))
    a.require('Platform Zero private tone' in titles, 'Official Android media client did not display original synthetic library')
    a.android_tap(context,r'Platform Zero private tone')
    playback = witness.jellyfin_playback(request,native,
        lambda: a.android_tap(context,r'^Play$|^Play now$'))
    player = ' '.join(n.get('text','') + ' ' + n.get('content-desc','') for n in a.android_nodes(context))
    a.require('Platform Zero private tone' in player, 'Official Android UI did not play original item')
    a.android_tap(context,r'Profile|Settings')
    a.android_tap(context,r'Log out|Sign out')
    login(context,'outsider')
    outsider = ' '.join(n.get('text','') for n in a.android_nodes(context))
    a.require('Platform Zero private tone' not in outsider,
        'Restricted outsider saw original private Android library')
    oracle = {'originalItemTitle':native['itemName'], 'itemId':native['itemId'],
        'audioSha256':native['audioSha256'], 'ownerId':native['ownerId'],
        'outsiderId':native['outsiderId'],
        'originalOwner':context['jellyfin']['owner']['username'],
        'originalOutsider':context['jellyfin']['outsider']['username'], 'officialPackage':PACKAGE}
    if phase == 'RESTORE': a.require(oracle == request['sourceOracle'], 'Original Jellyfin app history changed')
    return a.complete(request, oracle, {'originalItemPlayedByOfficialApp':True,
        'appPlayback':playback, 'restrictedMediaDenied':True,'officialPackage':PACKAGE}, 'jellyfin-android')

if __name__ == '__main__': a.cli(execute)
