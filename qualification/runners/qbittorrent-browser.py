#!/usr/bin/python3
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import importlib.util
import json
import re
from pathlib import Path
spec = importlib.util.spec_from_file_location('a12_private', Path(__file__).with_name('a12_private.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)

def native_original(request, phase, receipt=None):
    """Only executor-selected completed NATIVE originals may name browser bytes/hash."""
    ctx=request['context']; invocation=request['invocation']
    source=Path(ctx['sourceNativeOracleFile']); result=Path(ctx['sourceNativeObservationFile'])
    a.require(source.name == 'oracle.json' and result == source.parent / 'native-result.json' and
        a.DIGEST.fullmatch(ctx['sourceNativeOracleSha256']) and
        a.DIGEST.fullmatch(ctx['sourceNativeObservationSha256']),
        'Original torrent native predecessor not co-located')
    raw=a.protected(source); observed=a.protected(result)
    a.require(a.sha(raw)==ctx['sourceNativeOracleSha256'] and
        a.sha(observed)==ctx['sourceNativeObservationSha256'],
        'Original torrent native oracle or observation bytes changed')
    oracle=json.loads(raw,object_pairs_hook=a.unique)
    native=json.loads(observed,object_pairs_hook=a.unique)
    generation=invocation['binding']['generationId'] if phase == 'INSTALL' else receipt['sourceGeneration']
    expected={'authorization-denial','private-torrent-transfer','public-swarm-disabled','session-history'}
    a.require(native['schemaVersion']==2 and native['serviceId']=='qbittorrent' and
        native['surface']=='HEADLESS' and native['variant']=='NATIVE' and
        native['phase']=='INSTALL' and native['journey']=='workflow' and native['generationId']==generation and
        native['artifacts']['oracle.json']==ctx['sourceNativeOracleSha256'] and
        set(native['assertions'])==expected and all(value is True for value in native['assertions'].values()) and
        set(oracle)=={'infoHash','length','downloadSha256','torrentSha256','originalTorrentName','addedOn'} and
        oracle['originalTorrentName']=='p0v3-original-private.bin' and oracle['length']==131072 and
        type(oracle['addedOn']) is int and oracle['addedOn']>0 and
        re.fullmatch(r'[a-f0-9]{40}',oracle['infoHash']) and
        a.DIGEST.fullmatch(oracle['downloadSha256']) and a.DIGEST.fullmatch(oracle['torrentSha256']) and
        (phase=='INSTALL' or receipt['targetGeneration']==invocation['binding']['generationId']),
        'Original target-downloaded private torrent/hash/byte result absent')
    return oracle


def webui_read(page, path, host):
    a.require(path == '/api/v2/app/preferences' or
        re.fullmatch(r'/api/v2/torrents/info\?hashes=[a-f0-9]{40}',path),
        'Unreviewed browser WebUI readback')
    result=page.evaluate('''async ({path, origin}) => {
        if (location.origin !== origin) throw Error('Foreign torrent UI origin');
        const response=await fetch(path,{method:'GET',credentials:'same-origin',
            cache:'no-store',redirect:'error'});
        const text=await response.text();
        if (text.length>65536) throw Error('Oversized torrent UI response');
        return {status:response.status,body:text};
    }''',{'path': path, 'origin': 'https://' + host})
    a.require(isinstance(result['status'],int) and isinstance(result['body'],str),
        'Foreign WebUI response')
    return result


def original_webui_torrent(native, status, rows, settings):
    a.require(status==200 and isinstance(rows,list) and len(rows)==1 and isinstance(rows[0],dict) and
        rows[0]['hash']==native['infoHash'] and
        rows[0]['name']==native['originalTorrentName'] and
        rows[0]['size']==native['length'] and type(rows[0]['progress']) in (int,float) and
        rows[0]['progress']==1 and type(rows[0]['downloaded']) is int and
        type(rows[0].get('downloaded_session',0)) is int and
        max(rows[0]['downloaded'],rows[0].get('downloaded_session',0))>=native['length'] and
        rows[0]['added_on']==native['addedOn'] and
        isinstance(settings,dict) and
        all(settings[name] is False for name in ('dht','pex','lsd','upnp')),
        'Browser original hash/byte count/history or private-swarm policy changed')
    return rows[0]['hash']


def select_completed_row(page, name):
    # The API row below is separate corroboration, not evidence of rendering.
    row = page.get_by_role('row').filter(has=page.get_by_text(name, exact=True))
    row.get_by_text(name, exact=True).click(timeout=25000)
    percent = row.get_by_text(re.compile(r'^100(?:\.0+)?%$'))
    percent.and_(page.locator(':visible')).first.wait_for(state='visible', timeout=15000)


def execute(request):
    host = a.case_host(request)
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    a.require(invocation['serviceId'] == 'qbittorrent' and invocation['surface'] == 'WEB' and
        invocation['variant'] == 'BROWSER' and request['url'] == 'https://' + host + '/',
        'Foreign official transfer browser origin')
    if phase == 'RESTORE': receipt=a.startup(request, ['qbittorrent-config-init'])
    else:
        a.require(phase == 'INSTALL' and request['sourceOracle'] is None, 'Foreign transfer browser oracle')
        receipt=None
    native=native_original(request,phase,receipt)
    a.qclient_gate(request, host)
    from playwright.sync_api import sync_playwright
    executable, args = a.chrome(context, host, phase, request=request)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True, executable_path=executable, args=args)
        try:
            stranger = browser.new_page(ignore_https_errors=False)
            a.limit_browser(stranger, host, request=request)
            stranger.goto(request['url'], wait_until='domcontentloaded', timeout=25000)
            stranger.locator('input#username').wait_for(timeout=15000)
            stranger.locator('input#password').wait_for(timeout=15000)
            denied=webui_read(stranger,'/api/v2/torrents/info?hashes='+native['infoHash'],host)
            visible = stranger.locator('body').inner_text()
            a.require(denied['status'] in (401,403) and all(value not in text
                for value in (native['infoHash'],native['originalTorrentName'])
                for text in (denied['body'],visible)),
                'Anonymous official WebUI/API read original private transfer')
            owner = browser.new_page(ignore_https_errors=False)
            a.limit_browser(owner, host, request=request)
            owner.goto(request['url'], wait_until='domcontentloaded', timeout=25000)
            owner.locator('input#username').fill(context['qbittorrent']['owner']['username'])
            owner.locator('input#password').fill(context['qbittorrent']['owner']['password'])
            owner.locator('#login').click()
            select_completed_row(owner, native['originalTorrentName'])
            # Read ONLY through this authenticated Chromium UI session: no native
            # token impersonation or newly downloaded surrogate file. The NATIVE
            # predecessor has separately SHA-verified actual target /downloads bytes.
            response=webui_read(owner,'/api/v2/torrents/info?hashes='+native['infoHash'],host)
            rows=json.loads(response['body'],object_pairs_hook=a.unique)
            preferences=webui_read(owner,'/api/v2/app/preferences',host)
            a.require(preferences['status']==200,'Original browser private swarm policy denied')
            settings=json.loads(preferences['body'],object_pairs_hook=a.unique)
            original_webui_torrent(native,response['status'],rows,settings)
        finally: browser.close()
    oracle = {'originalTorrentName':native['originalTorrentName'],
        'owner':context['qbittorrent']['owner']['username'],'transferComplete':True,
        'infoHash':native['infoHash'],'length':native['length'],
        'downloadSha256':native['downloadSha256'],
        'torrentSha256':native['torrentSha256'],'addedOn':native['addedOn'],
        'nativeOracleSha256':context['sourceNativeOracleSha256']}
    if phase == 'RESTORE': a.require(oracle == request['sourceOracle'], 'Original UI transfer history changed')
    return a.complete(request,oracle, {'originalTorrentName':oracle['originalTorrentName'],
        'unauthenticatedUIDenied':True,'completedProgressVisible':True},'qbittorrent-browser')

def execute_appliance_browser(binding,row,paths,verify,save,check_only):
    import runpy
    a.require(binding['case']=='qbittorrent--workflow--web--browser' and
              row['url']=='https://torrents.datamancy.net/', 'Unexpected historical case selector')
    verify()
    runpy.run_path(str(Path(__file__).with_name('appliance_keycloak_case.py')))['execute'](
        binding,row,paths,verify,save,check_only)

if __name__ == '__main__': a.cli(execute)
