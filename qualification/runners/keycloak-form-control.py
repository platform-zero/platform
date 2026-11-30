"""Offline red control for guest_keycloak_browser.BROWSER_DRIVER.formFor. No browser or submit."""
from pathlib import Path
import runpy
import subprocess

driver = runpy.run_path(str(Path(__file__).with_name('guest_keycloak_browser.py')))['BROWSER_DRIVER']
# Exercise the actual form admission function, not a second implementation. Strip the Playwright
# import, driver entry point and IO. Neither context() nor a browser method can run here.
functions = driver[driver.index('const only ='):driver.index('function accountQuery')]
control = r'''
const realm = new URL('https://auth.p0.home.arpa/realms/p0v3');
const need = ok => { if (!ok) throw Error('refused'); };
async function admitted(client) {
    const page = {url: () => realm.href + '/login-actions/required-action', locator: () => ({
        waitFor: async () => {}, evaluate: async () => [realm.href +
            '/login-actions/required-action?execution=UPDATE_PASSWORD&tab_id=test&client_id=' + client, 'post']})};
    try { await formFor(page, '#kc-passwd-update-form', 'required-action', 'UPDATE_PASSWORD'); return true; }
    catch { return false; }
}
(async () => {
    if (!await admitted('account-console')) throw Error('selected form was refused');
    if (await admitted('other-client')) throw Error('wrong-client required-action form was admitted');
})();
'''
raise SystemExit(subprocess.run(['/usr/bin/node', '-'], input=functions + control, text=True, timeout=5).returncode)
