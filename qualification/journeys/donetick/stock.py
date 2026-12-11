"""Stock 1.2.0 UI only. No CA installation, device session reads, or endpoint override."""
import re

from inspect_transport import PKG, bounds, server_settings, tap


def cutover_host(record):
    # The fresh guest observer reads this from the actual serving config, not
    # from a caller-supplied URL. The isolated DNS bridge serves only this name.
    m = re.fullmatch(r'https://(donetick-native\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})\n', record)
    if not m or len(m[1]) > 253 or m[1].endswith(('.arpa','.invalid','.test','.example','.localhost','.local','.internal','.onion')):
        raise ValueError('stock Android requires a real-domain DoneTick direct image with an Android-trusted certificate')
    return m[1]


def select(d, host):
    url='https://'+host
    field=server_settings(d,'stock')
    if field.get('text')==url: raise RuntimeError('stock client was not fresh')
    tap(d,field); d.shell('input','keycombination','KEYCODE_CTRL_LEFT','KEYCODE_A'); d.type(url)
    if d.find('serverURL').get('text')!=url: raise RuntimeError('stock server field did not match')
    d.shell('input','keyevent',4); d.tap('Save'); d.find('email')
    d.shell('am','force-stop',PKG)
    if server_settings(d,'stock').get('text')!=url: raise RuntimeError('stock app did not retain the site after restart')
    # Save (not Cancel and Reset) returns to the stock login form. This alone is not TLS or sign-in evidence.
    d.tap('Save'); d.find('email')


def visible(nodes, label):
    def matches(n):
        x,y,r,b=bounds(n)
        return (n.get('package')==PKG and label in (n.get('text'),n.get('content-desc'))
                and n.get('enabled')=='true' and 0<=x<r<=720 and 0<=y<b<=1280)
    matches_=[n for n in nodes if n.get('package')==PKG and matches(n)]
    if len(matches_)!=1: raise RuntimeError('stock app lacks a unique visible task control')
    return matches_[0]


def complete_card(d, title):
    # Pinned publisher 1.2.0: the task row opens details, where the
    # named “Mark as done” action calls DoneTick. Never use the local APK's
    # anonymous checkmark geometry or a browser to complete the task.
    tap(d,visible(d.nodes(),title)); d.find('Mark as done',timeout=30)
    nodes=d.nodes(); visible(nodes,title); action=visible(nodes,'Mark as done')
    tap(d,action)  # One write only. Browser history and date are the proof.
