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

PACKAGE = 'io.homeassistant.companion.android.minimal'

def ui_text(context, text):
    a.require(isinstance(text,str) and re.fullmatch(r'[A-Za-z0-9_@./:\-]{4,256}', text),
        'Android shell input text is not safely representable')
    a.android_device(context,'shell','input','text',text)

def execute(request):
    host = a.case_host(request)
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    a.require(invocation['serviceId'] == 'homeassistant' and invocation['surface'] == 'ANDROID' and
        invocation['variant'] in ('API34','API36') and request['url'] == 'https://' + host + '/',
        'Foreign Home Assistant official Android invocation')
    if phase == 'RESTORE': receipt = a.startup(request, ['homeassistant-config-init'])
    else:
        a.require(phase == 'INSTALL' and request['sourceOracle'] is None, 'Foreign original Android oracle')
        receipt = None
    native = source.original(request, 'homeassistant', phase, receipt)
    a.require(native['ownerUsername'] == context['homeAssistant']['owner']['username'],
        'Original native owner differs from official app credentials')
    a.android_gate(request, host)
    a.require(context['android']['packageName'] == PACKAGE and context['android']['apiLevel'] ==
        int(invocation['variant'][3:]) and context['android']['originalHost'] == host,
        'Official minimum Android package/API or original-host bridge changed')
    a.require(PACKAGE in a.android_device(context,'shell','pm','path',PACKAGE),
        'Official minimal Home Assistant app is not installed')
    a.android_device(context,'shell','monkey','-p',PACKAGE,'-c','android.intent.category.LAUNCHER','1')
    a.android_tap(context,r'Enter manually|Enter address|Connect to another server')
    a.android_tap(context,r'Server address|Home Assistant URL|Server URL')
    ui_text(context, 'https://' + host + '/')
    a.android_tap(context,r'Connect|Continue|Next')
    a.android_tap(context,r'Username|User name')
    ui_text(context, context['homeAssistant']['owner']['username'])
    a.android_tap(context,r'Password')
    enter_password(context, context['homeAssistant']['owner']['password'], a.android_device, 'homeassistant')
    a.android_tap(context,r'Log in|Sign in')
    nodes = a.android_nodes(context)
    displayed = ' '.join((n.get('text','') + ' ' + n.get('content-desc','')) for n in nodes)
    a.require('Private trigger' in displayed and 'Private automated result' in displayed,
        'Official Android UI did not expose original source automation and result')
    a.android_tap(context,r'Private automated result')
    details = ' '.join(n.get('text','') for n in a.android_nodes(context))
    a.require('Private automated result' in details, 'Official Android UI native state detail absent')
    a.android_tap(context,r'^History$|^Activity$')
    history = ' '.join((n.get('text','') + ' ' + n.get('content-desc',''))
        for n in a.android_nodes(context))
    a.require('Private automated result' in history,
        'Official app history view did not show the original result entity')
    # The release WebView does not export HTTP response bodies. Instead the
    # first-use native workflow persists a uniquely ID'd notification whose
    # visible message names the original recorder timestamp. RESTORE first
    # checks that the same notification and event survived import via native API.
    a.android_device(context,'shell','input','keyevent','KEYCODE_BACK')
    a.android_tap(context,r'^Notifications$')
    observed = witness.visible_original_notification(a.android_nodes(context),native)
    a.android_device(context,'shell','input','keyevent','KEYCODE_BACK')
    # An outsider must be a distinct source-account identity; this sequence uses the
    # official app sign-out and sign-in controls, not an API shortcut or new APK.
    a.android_tap(context,r'Profile|Settings')
    a.android_tap(context,r'Log out|Sign out')
    a.android_tap(context,r'Username|User name')
    ui_text(context, context['homeAssistant']['outsider']['username'])
    a.android_tap(context,r'Password')
    enter_password(context, context['homeAssistant']['outsider']['password'], a.android_device, 'homeassistant')
    a.android_tap(context,r'Log in|Sign in')
    a.android_tap(context,r'Settings|Configuration')
    denied = ' '.join(n.get('text','') for n in a.android_nodes(context))
    a.require(re.search(r'Unauthorized|Permission denied|Not allowed',denied,re.I) is not None,
        'Non-admin official HA app reached owner-only configuration')
    oracle = {'owner':context['homeAssistant']['owner']['username'], 'ownerId':native['ownerId'],
        'outsider':context['homeAssistant']['outsider']['username'], 'outsiderId':native['outsiderId'],
        'sourceEntities':['input_boolean.private_probe','input_boolean.private_result'],
        'originalRecorderEvent':native['originalRecorderEvent'],
        'originalNotificationId':native['originalNotificationId'],'officialPackage':PACKAGE}
    if phase == 'RESTORE': a.require(oracle == request['sourceOracle'], 'Original app entities or identity changed')
    return a.complete(request, oracle, {'officialPackage':PACKAGE,'originalStateVisible':True,
        'originalAppHistoryWitness':observed, 'nonAdminUIAccessDenied':True}, 'homeassistant-android')

if __name__ == '__main__': a.cli(execute)
