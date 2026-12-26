#!/usr/bin/env python3
"""Real Brave per-container proxy acceptance test via public UI and loopback fixtures."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import quote

from playwright.sync_api import Error as PlaywrightError, expect, sync_playwright
from smoke_servers import (MAPPED_IP, RELAY_IP, RTC_RELAY_HOST, TLS_HOST,
                           auth_proxy, dead_proxy, origin, proxy, rtc_probe)

NAME_A, NAME_B = "SmokeProxyAlpha", "SmokeProxyBeta"

def sandbox_flags() -> list[str]:
    root_linux = sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0
    return ["--no-sandbox"] if root_linux else []

def window_id(context, page) -> int:
    session = context.new_cdp_session(page)
    try:
        return int(session.send("Browser.getWindowForTarget")["windowId"])
    finally:
        session.detach()

def launch(pw, brave_exe: str, udd: str, restore: bool = False, *,
           netlog: Path | None = None, spki: str | None = None):
    args = ["--no-first-run", "--no-default-browser-check", *sandbox_flags()]
    args += ["--restore-last-session"] if restore else []
    if netlog:
        args.append(f'--log-net-log={netlog}')
    if spki:
        args.append(f'--ignore-certificate-errors-spki-list={spki}')
    return pw.chromium.launch_persistent_context(
        user_data_dir=udd, executable_path=brave_exe, headless=False,
        no_viewport=True, args=args, timeout=60_000)

def cli_open(context, brave_exe: str, udd: str, name: str, url: str):
    with context.expect_page(timeout=30_000) as opened:
        subprocess.run([brave_exe, f"--user-data-dir={udd}", f"--container={name}",
                        *sandbox_flags(), url], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=30, check=True)
    return opened.value

def body_has(page, text: str, present: bool = True) -> None:
    if present:
        expect(page.locator("body")).to_contain_text(text)
    else:
        expect(page.locator("body")).not_to_contain_text(text)

def check_tab(context, page, win: int, marker: str) -> None:
    body_has(page, marker)
    if window_id(context, page) != win: raise AssertionError(f"Tab not in window {win}: {marker}")

def store(page) -> dict:
    return page.evaluate("() => ({ls: localStorage.getItem('iso'), ck: document.cookie})")

def open_settings(settings) -> None:
    settings.goto("brave://settings/braveContent")
    toggle = settings.locator('settings-toggle-button[pref-key="brave.containers.enabled"] cr-toggle')
    add_btn = settings.locator("settings-brave-content-containers .containers-add-row cr-button")
    expect(toggle).to_be_attached()
    try:
        expect(add_btn).to_be_visible(timeout=3_000)
    except AssertionError:
        toggle.click()
    expect(add_btn).to_be_visible()

def capture_settings(page, name: str) -> None:
    output = os.environ.get('BRAVE_SMOKE_SCREENSHOTS')
    if output:
        page.screenshot(path=Path(output) / f'{name}.png', animations='disabled')

def row(settings, name: str):
    return settings.locator("settings-brave-content-containers div.container[data-drag-id]").filter(
        has=settings.locator("div.label", has_text=re.compile(rf"^\s*{re.escape(name)}\s*$")))

def row_proxy(settings, name: str):
    return row(settings, name).locator(".proxy-summary")

def dlg_parts(settings):
    d = settings.locator("cr-dialog#editContainerDialog")
    return (d, d.locator(".name-section cr-input input"), d.locator("#containerProxy input"),
            d.locator("cr-button.action-button"))

def open_edit(settings, name: str) -> None:
    settings.bring_to_front()
    expect(row(settings, name)).to_have_count(1)
    row(settings, name).locator('cr-icon-button[iron-icon="edit-pencil"]').click()
    expect(dlg_parts(settings)[2]).to_be_visible()

def displayed(uri: str) -> str:
    return "socks5://***@" + uri.split("@", 1)[1] if "@" in uri else uri

def fill_and_save(settings, name: str, new_uri: str) -> None:
    d, _, p, s = dlg_parts(settings)
    p.fill(new_uri); expect(p).to_have_value(new_uri)
    if "@" in new_uri:
        expect(p).to_have_attribute("type", "password")
    expect(d.locator(".field-error")).to_have_count(0)
    expect(s).not_to_have_attribute("disabled", "")
    s.click(); expect(d).to_have_count(0)
    expect(row_proxy(settings, name)).to_have_attribute("title", displayed(new_uri))

def edit_proxy(settings, name: str, old_uri: str, new_uri: str) -> None:
    open_edit(settings, name)
    expect(dlg_parts(settings)[2]).to_have_value(displayed(old_uri))
    fill_and_save(settings, name, new_uri)

def add_container(settings, name: str, uri: str) -> None:
    settings.bring_to_front()
    settings.locator("settings-brave-content-containers .containers-add-row cr-button").click()
    _, n, p, _ = dlg_parts(settings)
    expect(p).to_have_value("")
    n.fill(name); expect(n).to_have_value(name)
    fill_and_save(settings, name, uri)
    expect(row(settings, name)).to_have_count(1)

def find_restored(context, url_a: str, url_b: str):
    # Background tabs may defer navigation until activated. Wait through
    # Playwright so the sync client can process page and navigation events.
    deadline = time.monotonic() + 30
    activated = set()
    while time.monotonic() < deadline:
        for page in context.pages:
            if page not in activated:
                page.bring_to_front()
                activated.add(page)
        pages = {p.url: p for p in context.pages}
        if url_a in pages and url_b in pages:
            return pages[url_a], pages[url_b]
        context.pages[0].wait_for_timeout(100)
    raise AssertionError(f"Restored tabs missing; open: {[p.url for p in context.pages]}")

def expect_blocked(page, canary) -> None:
    before = canary.hits
    page.bring_to_front()
    page.goto("about:blank")
    # Chromium reports the failed request before committing its error document.
    # Wait for that document, or its navigation can interrupt the recovery probe.
    failure = None
    with page.expect_event('load', timeout=15_000):
        try:
            response = page.goto(canary.url, wait_until='load', timeout=15_000)
        except PlaywrightError as exc:
            errors = (
                'ERR_NO_SUPPORTED_PROXIES', 'ERR_SOCKS_CONNECTION_FAILED',
                'ERR_PROXY_CONNECTION_FAILED', 'ERR_NAME_NOT_RESOLVED',
                'ERR_CONNECTION_CLOSED')
            failure = next((err for err in errors if err in str(exc)), None)
            if not failure:
                raise
    if not failure:
        marker = page.locator('body').inner_text().strip()
        if marker not in ('DIRECT', 'AUTH_ALPHA', 'AUTH_BETA', 'UNEXPECTED_ANONYMOUS'):
            marker = 'unknown'
        partition = page.evaluate("localStorage.getItem('testContainer')")
        raise AssertionError(f'Expected a network failure, got HTTP {response.status if response else None}, '
                             f'route={marker}, partition={partition}, direct hits={canary.hits - before}')
    if not page.url.startswith('chrome-error://'):
        raise AssertionError(f'Unexpected error document after {failure}: {page.url}')
    if canary.hits != before:
        raise AssertionError("Proxy failure reached the direct origin")

def gather_webrtc(page, probe, target: str, *, keep_open: bool = False) -> dict:
    page.bring_to_front()
    scheme = 'turns' if target == TLS_HOST else 'turn'
    servers = [
        {'urls': f'stun:{probe.host}:{probe.udp_port}'},
        {'urls': [f'turn:{probe.host}:{probe.udp_port}?transport=udp',
                  f'{scheme}:{target}:{probe.tcp_port}?transport=tcp'],
         'username': 'smoke', 'credential': 'smoke'},
    ]
    return page.evaluate('''async ([iceServers, keepOpen]) => {
      const pc = new RTCPeerConnection({iceServers});
      const candidates = [], errors = [];
      let timeout;
      try {
        const done = new Promise(resolve => {
          pc.onicecandidate = ({candidate: c}) => {
            if (!c) return resolve();
            candidates.push([c.type, c.address, c.relatedAddress]);
          };
          pc.onicecandidateerror = e => errors.push([e.errorCode, e.address]);
          timeout = setTimeout(resolve, 3500);
        });
        pc.createDataChannel('probe');
        await pc.setLocalDescription(await pc.createOffer());
        await done;
        if (keepOpen) window.activeRtcProbe = pc;
        return {candidates, errors, state: pc.iceGatheringState};
      } finally {
        clearTimeout(timeout);
        if (window.activeRtcProbe !== pc) pc.close();
      }
    }''', [servers, keep_open])


def check_direct_rtc(page, probe) -> None:
    before = probe.udp_hits, probe.direct_tcp
    result = gather_webrtc(page, probe, probe.host)
    if probe.udp_hits <= before[0] or probe.direct_tcp <= before[1]:
        raise AssertionError(f'No direct control traffic: UDP={probe.udp_hits - before[0]}, '
                             f'TCP={probe.direct_tcp - before[1]}, ICE={result["state"]}')
    print('PASS: unproxied WebRTC reaches both local UDP and TCP canaries', flush=True)


def check_proxy_rtc(page, probe, server, marker: str | None, target: str) -> None:
    before = probe.udp_hits, probe.direct_tcp
    offset, rejections = len(probe.allocations), server.rejections
    result = gather_webrtc(page, probe, target)
    if (probe.udp_hits, probe.direct_tcp) != before:
        raise AssertionError('Proxied WebRTC reached a direct UDP or TCP canary')
    allocated = set(probe.allocations[offset:])
    candidates = result['candidates']
    hidden = (None, '', '0.0.0.0', '::')
    if any(addr and addr.strip('[]') not in hidden for _, addr in result['errors']):
        raise AssertionError('ICE error exposed a local address')
    if marker is None:
        if server.rejections <= rejections or allocated or candidates:
            raise AssertionError('WebRTC did not fail closed on rejected proxy credentials')
        print('PASS: live SOCKS5 credential change rejects TURN without direct fallback', flush=True)
        return
    if allocated != {(marker, target)} or not candidates:
        raise AssertionError(f'TURN failed: expected {marker}, allocations={len(allocated)}, '
                             f'ICE={result["state"]}, errors={[e[0] for e in result["errors"]]}')
    if any(kind != 'relay' or addr != RELAY_IP or related not in (*hidden, MAPPED_IP)
           for kind, addr, related in candidates):
        raise AssertionError('Non-relay or unexpected address in proxied ICE candidates')
    print(f'PASS: WebRTC {marker} TURN over {"TLS" if target == TLS_HOST else "TCP"}, '
          'relay candidate only, no direct UDP/TCP', flush=True)


def check_auth(pw, brave_exe: str, udd: str, canary) -> None:
    # One physical endpoint, two accounts. Include URI delimiters, UTF-8,
    # a literal plus and the RFC 1929 limit of 255 bytes per field.
    user_a, pass_a = "alpha-identity", "alpha-secret@/;:+=%#тест"
    user_b, pass_b = "B" * 255, "ю" * 127 + "!"
    accounts = {(user_a.encode(), pass_a.encode()): "AUTH_ALPHA",
                (user_b.encode(), pass_b.encode()): "AUTH_BETA"}
    with auth_proxy(canary.port, accounts) as server:
        def uri(user, password):
            auth = quote(user, safe='') + ':' + quote(password, safe='+:;=')
            return server.uri.replace('://', f'://{auth}@')

        good_a, good_b = uri(user_a, pass_a), uri(user_b, pass_b)
        wrong = uri(user_a, 'incorrect')
        name_a, name_b = 'AuthAlpha', 'AuthBeta'
        netlog = Path(udd) / 'smoke-net-log.json'
        with rtc_probe(server) as p:
            ctx = launch(pw, brave_exe, udd, netlog=netlog, spki=server.spki)
            baseline = canary.hits
            try:
                settings = ctx.pages[0]
                open_settings(settings)
                add_container(settings, name_a, good_a)
                add_container(settings, name_b, good_b)
                a = cli_open(ctx, brave_exe, udd, name_a, canary.url)
                b = cli_open(ctx, brave_exe, udd, name_b, canary.url)
                check_tab(ctx, a, window_id(ctx, settings), 'AUTH_ALPHA')
                check_tab(ctx, b, window_id(ctx, settings), 'AUTH_BETA')
                print('PASS: two RFC 1929 accounts on one endpoint, escaping, UTF-8, 255 bytes', flush=True)

                control = ctx.new_page()
                try:
                    control.goto(f'http://127.0.0.1:{canary.port}/rtc')
                    check_direct_rtc(control, p)
                finally:
                    control.close()
                check_proxy_rtc(a, p, server, 'AUTH_ALPHA', p.host)
                check_proxy_rtc(b, p, server, 'AUTH_BETA', RTC_RELAY_HOST)
                check_proxy_rtc(a, p, server, 'AUTH_ALPHA', TLS_HOST)

                a.goto(f'https://{TLS_HOST}/probe'); body_has(a, 'AUTH_ALPHA')
                b.goto(f'https://{TLS_HOST}/probe'); body_has(b, 'AUTH_BETA')
                print('PASS: HTTPS with SOCKS-side hostname resolution for both accounts', flush=True)
                a.goto(canary.url); b.goto(canary.url)
                open_edit(settings, name_a)
                dialog, _, field, save = dlg_parts(settings)
                expect(field).to_have_value(displayed(good_a))
                capture_settings(settings, 'saved-socks-auth')
                save.click(); expect(dialog).to_have_count(0)
                a.reload(); body_has(a, 'AUTH_ALPHA')

                # Leave a genuine TURN allocation running while rotating the
                # password. The original TCP tunnel must close before PC.close().
                count = len(p.closures)
                active = gather_webrtc(a, p, p.host, keep_open=True)
                try:
                    tunnels = p.closures[count:]
                    if not active['candidates'] or not tunnels or any(t.is_set() for t in tunnels):
                        raise AssertionError('No live TURN tunnel for the proxy-change check')
                    edit_proxy(settings, name_a, good_a, wrong)
                    if not all(t.wait(4) for t in tunnels):
                        raise AssertionError('Old authenticated TURN tunnel survived proxy change')
                finally:
                    a.evaluate('() => { window.activeRtcProbe.close(); delete window.activeRtcProbe; }')
                print('PASS: existing WebRTC tunnels closed on proxy change', flush=True)
                check_proxy_rtc(a, p, server, None, p.host)
                rejects = server.rejections
                expect_blocked(a, canary)
                # A second attempt now leaves an isolated network error document
                # via about:blank. It must still be in the same container.
                expect_blocked(a, canary)
                if server.rejections <= rejects:
                    raise AssertionError('The proxy never rejected the wrong password')
                b.reload(); body_has(b, 'AUTH_BETA')

                edit_proxy(settings, name_a, wrong, good_a)
                a.goto(canary.url); body_has(a, 'AUTH_ALPHA')
                print('PASS: password-only rotation, rejection without DIRECT, recovery, sibling unaffected', flush=True)
                for mode in ('downgrade', 'bad_version', 'truncated'):
                    server.mode = mode
                    attempts = server.attempts
                    expect_blocked(a, canary)
                    if server.attempts <= attempts:
                        raise AssertionError(f'No SOCKS exchange for {mode}')
                    server.mode = 'normal'
                    a.goto(canary.url); body_has(a, 'AUTH_ALPHA')
                if server.protocol_errors or canary.hits != baseline:
                    raise AssertionError('Invalid SOCKS negotiation or direct access')
                print('PASS: no anonymous downgrade, bad version, truncated response', flush=True)
                a.goto(canary.url + '#authA'); b.goto(canary.url + '#authB')
                for pg in list(ctx.pages):
                    if pg not in (a, b): pg.close()
            finally:
                ctx.close()

        prefs_path = Path(udd) / 'Default' / 'Preferences'
        prefs = json.loads(prefs_path.read_text(encoding='utf-8'))
        containers = prefs['brave']['containers']
        ids = {c['name']: c['id'] for c in containers['list']}
        entries = [containers['proxies'][ids[n]] for n in (name_a, name_b)]
        if (any(e['endpoint'] != server.uri or not e['dpapi'] for e in entries)
                or entries[0]['dpapi'] == entries[1]['dpapi']
                or any(s in json.dumps(prefs, ensure_ascii=False) for s in
                       (user_a, 'alpha-secret', user_b, pass_b, 'incorrect'))):
            raise AssertionError('Missing protection or exposed proxy credentials in Preferences')
        ctx = launch(pw, brave_exe, udd, restore=True)
        try:
            a, b = find_restored(ctx, canary.url + '#authA', canary.url + '#authB')
            a.bring_to_front(); body_has(a, 'AUTH_ALPHA')
            b.bring_to_front(); body_has(b, 'AUTH_BETA')
            a.evaluate("localStorage.setItem('testContainer', 'A')")
            b.evaluate("localStorage.setItem('testContainer', 'B')")
            settings = ctx.new_page(); open_settings(settings)
            expect(row_proxy(settings, name_a)).to_have_attribute('title', displayed(good_a))
            edit_proxy(settings, name_b, good_b, '')
            b.reload(); body_has(b, 'DIRECT')
            with rtc_probe(server) as p:
                check_direct_rtc(b, p)
                check_proxy_rtc(a, p, server, 'AUTH_ALPHA', p.host)
            a.reload(); body_has(a, 'AUTH_ALPHA')
            if canary.hits != baseline + 1:
                raise AssertionError('Unexpected direct access after restart or removal')
            print('PASS: encrypted persistence, restored routes, explicit removal only', flush=True)
            # Do not let a restored, intentionally direct tab hit the canary
            # during the next launch or be mistaken for the new CLI tab.
            a.close()
            b.close()
        finally:
            ctx.close()

        network_events = netlog.read_text(encoding='utf-8')
        if not network_events or user_a in network_events or 'alpha-secret' in network_events:
            raise AssertionError('Network log missing or contains credentials')
        print('PASS: no test credentials in the default network log', flush=True)
        log = json.loads(network_events)
        resolver_events = {code for name, code in log['constants']['logEventTypes'].items()
                           if name.startswith(('HOST_RESOLVER_', 'DNS_TRANSACTION'))}
        if not resolver_events or any(event['type'] in resolver_events and
                                      RTC_RELAY_HOST in json.dumps(event.get('params'))
                                      for event in log['events']):
            raise AssertionError('Could not verify proxy-only DNS for the TURN hostname')
        print('PASS: TURN hostname reached SOCKS without a local DNS lookup', flush=True)

        # Simulate a copied DPAPI blob in this disposable test profile.
        prefs = json.loads(prefs_path.read_text(encoding='utf-8'))
        entry = prefs['brave']['containers']['proxies'][ids[name_a]]
        if entry != entries[0] or entry['dpapi'] == entries[1]['dpapi']:
            raise AssertionError('The two saved test accounts were not distinct before the copy')
        entry['dpapi'] = entries[1]['dpapi']
        prefs_path.write_text(json.dumps(prefs), encoding='utf-8')
        attempts = server.attempts
        ctx = launch(pw, brave_exe, udd)
        try:
            settings = ctx.pages[0]
            open_settings(settings)
            expect(row_proxy(settings, name_a)).to_have_attribute('title', displayed(good_a))
            a = cli_open(ctx, brave_exe, udd, name_a, canary.url + '?copied')
            # The error document can display the original URL in location.href.
            # Check the browser's committed frame, not just that displayed URL.
            expect(a).to_have_url(re.compile(r'^chrome-error://|\?copied$'))
            a.wait_for_load_state()
            if not a.url.startswith('chrome-error://'):
                raise AssertionError(f'Expected an error page for copied credentials, got {a.url}')
            if server.attempts != attempts or canary.hits != baseline + 1:
                raise AssertionError('Copied credential reached the proxy or origin on first load')
            expect_blocked(a, canary)
            if server.attempts != attempts:
                raise AssertionError('Copied credentials reached the SOCKS server')
            if canary.hits != baseline + 1:
                raise AssertionError('Unreadable credentials fell back to DIRECT')
        finally:
            ctx.close()
        saved = json.loads(prefs_path.read_text(encoding='utf-8'))
        if saved['brave']['containers']['proxies'].get(ids[name_a]) != entry:
            raise AssertionError('Browser did not retain the copied test entry')
        print('PASS: copied credential blob blocked', flush=True)

        # Restore the original ciphertext to test a clean launch into a blank
        # container tab independently of restoration and the failed navigation.
        saved['brave']['containers']['proxies'][ids[name_a]] = entries[0]
        prefs_path.write_text(json.dumps(saved), encoding='utf-8')
        ctx = launch(pw, brave_exe, udd)
        try:
            a = cli_open(ctx, brave_exe, udd, name_a, canary.url)
            body_has(a, 'AUTH_ALPHA')
            if a.evaluate("localStorage.getItem('testContainer')") != 'A':
                raise AssertionError('Saved container missing before opening blank tab')
            blank = cli_open(ctx, brave_exe, udd, name_a, 'about:blank')
            expect(blank).to_have_url('about:blank')
            blank.goto(canary.url)
            if canary.hits != baseline + 1:
                raise AssertionError('New about:blank container tab sent a direct request')
            body_has(blank, 'AUTH_ALPHA')
            if blank.evaluate("localStorage.getItem('testContainer')") != 'A':
                raise AssertionError('Blank tab did not inherit the saved container')
        finally:
            ctx.close()
        print('PASS: new about:blank tab retained the authenticated container', flush=True)

def run_smoke(brave_exe: str) -> None:
    expect.set_options(timeout=20_000)
    mark_a = f"SMOKE_PROXY_A_{os.urandom(4).hex()}"
    mark_b = f"SMOKE_PROXY_B_{os.urandom(4).hex()}"
    udd = tempfile.mkdtemp(prefix="brave-container-proxy-smoke-")
    try:
        with (origin() as canary, proxy(mark_a, canary.port) as uri_a,
              proxy(mark_b, canary.port) as uri_b):
            with sync_playwright() as pw:
                ctx = None
                try:
                    ctx = launch(pw, brave_exe, udd)
                    settings = ctx.pages[0] if ctx.pages else ctx.new_page()
                    open_settings(settings)
                    add_container(settings, NAME_A, uri_a)
                    add_container(settings, NAME_B, uri_b)
                    row(settings, NAME_B).scroll_into_view_if_needed()
                    capture_settings(settings, 'containers')

                    settings.bring_to_front()
                    win, hits0 = window_id(ctx, settings), canary.hits
                    page_a = cli_open(ctx, brave_exe, udd, NAME_A, canary.url)
                    check_tab(ctx, page_a, win, mark_a)
                    page_b = cli_open(ctx, brave_exe, udd, NAME_B, canary.url)
                    check_tab(ctx, page_b, win, mark_b)
                    if canary.hits != hits0: raise AssertionError("Proxied loads hit direct origin")
                    plain = ctx.new_page()
                    plain.goto(canary.url)
                    body_has(plain, "DIRECT")
                    if canary.hits != hits0 + 1: raise AssertionError("Default tab did not go direct once")

                    page_a.evaluate("() => { localStorage.setItem('iso', 'A-store'); document.cookie = 'iso=A-cookie; path=/' }")
                    sb = store(page_b)
                    if sb["ls"] is not None or "iso=" in sb["ck"]: raise AssertionError(f"A leaked to B: {sb}")
                    page_b.evaluate("() => { localStorage.setItem('iso', 'B-store'); document.cookie = 'iso=B-cookie; path=/' }")
                    page_a.reload(wait_until="load")
                    body_has(page_a, mark_a)
                    sa = store(page_a)
                    if sa["ls"] != "A-store" or "iso=A-cookie" not in sa["ck"] or "iso=B-cookie" in sa["ck"]:
                        raise AssertionError(f"Container A storage/cookie mismatch: {sa}")
                    sd = store(plain)
                    if sd["ls"] is not None or "iso=" in sd["ck"]: raise AssertionError(f"Leaked to default: {sd}")
                    plain.close()

                    for bad in ("socks5://127.0.0.1:0", "http://127.0.0.1:65536",
                                "socks5://127.0.0.1", "socks4://127.0.0.1:1080",
                                "http://user:pass@127.0.0.1:1080", "socks5://127.0.0.1:1080/path",
                                "socks5://user@a:1", "socks5://:pass@a:1", "socks5://user:@a:1",
                                "socks5://***@a:1", "socks5://user:bad%1@a:1", "socks5://user:%00@a:1",
                                "socks5://user:p@@a:1", "socks5://user:p@a:1,direct://",
                                "socks5://" + "u" * 256 + ":p@a:1", "socks5://u:" + "ю" * 128 + "@a:1",
                                "socks5://127.0.0.1:1080?x=1", "socks5://direct:1080"):
                        open_edit(settings, NAME_A)
                        d, _, p, s = dlg_parts(settings)
                        expect(p).to_have_value(uri_a)
                        p.fill(bad)
                        expect(d.locator(".field-error")).to_be_visible()
                        expect(s).to_have_attribute("disabled", "")
                        d.locator("cr-button.cancel-button").click()
                        expect(d).to_have_count(0)
                        expect(row_proxy(settings, NAME_A)).to_have_attribute("title", uri_a)

                    edit_proxy(settings, NAME_A, uri_a, uri_b)
                    page_a.reload(wait_until="load"); body_has(page_a, mark_b)
                    edit_proxy(settings, NAME_A, uri_b, "")
                    page_a.reload(wait_until="load"); body_has(page_a, "DIRECT")
                    if canary.hits != hits0 + 2: raise AssertionError("Cleared proxy A did not go direct")
                    edit_proxy(settings, NAME_A, "", uri_a)
                    page_a.reload(wait_until="load"); body_has(page_a, mark_a)
                    if canary.hits != hits0 + 2: raise AssertionError("Reset proxy A reached origin directly")

                    page_a.evaluate("localStorage.setItem('restartMark', 'A-kept')")
                    url_a, url_b = canary.url + "#smokeA", canary.url + "#smokeB"
                    page_a.goto(url_a); page_b.goto(url_b)
                    expect(page_a).to_have_url(url_a); expect(page_b).to_have_url(url_b)
                    for pg in list(ctx.pages):
                        if pg not in (page_a, page_b): pg.close()
                    if len(ctx.pages) != 2: raise AssertionError("Unneeded tabs remained before restart")
                    ctx.close(); ctx = None

                    prefs = json.loads((Path(udd) / "Default" / "Preferences").read_text(encoding="utf-8"))
                    cont = prefs["brave"]["containers"]
                    items = [c for c in cont["list"] if isinstance(c, dict)]
                    ids = {c["name"]: c.get("id") for c in items}
                    id_a, id_b = ids.get(NAME_A), ids.get(NAME_B)
                    if not id_a or not id_b or id_a == id_b: raise AssertionError(f"Bad container ids: {ids}")
                    if cont.get("proxies") != {id_a: uri_a, id_b: uri_b}:
                        raise AssertionError("Persisted local brave.containers.proxies map mismatch")
                    if any("proxy" in c for c in items):
                        raise AssertionError("Proxy stored inside synced containers list struct")

                    ctx = launch(pw, brave_exe, udd, restore=True)
                    ra, rb = find_restored(ctx, url_a, url_b)
                    ra.bring_to_front(); expect(ra).to_have_url(url_a); body_has(ra, mark_a)
                    rb.bring_to_front(); expect(rb).to_have_url(url_b); body_has(rb, mark_b)
                    if window_id(ctx, ra) != window_id(ctx, rb): raise AssertionError("Restored tabs split")
                    page_cmd = cli_open(ctx, brave_exe, udd, NAME_A, canary.url)
                    check_tab(ctx, page_cmd, window_id(ctx, ra), mark_a)
                    if ra.evaluate("localStorage.getItem('restartMark')") != "A-kept":
                        raise AssertionError("Container A localStorage did not survive restart")
                    if canary.hits != hits0 + 2: raise AssertionError("Restored/CLI tabs hit direct origin")

                    settings2 = ctx.new_page()
                    open_settings(settings2)
                    expect(row_proxy(settings2, NAME_A)).to_have_attribute("title", uri_a)
                    expect(row_proxy(settings2, NAME_B)).to_have_attribute("title", uri_b)
                    open_edit(settings2, NAME_A)
                    _, n, p, _ = dlg_parts(settings2)
                    expect(n).to_have_value(NAME_A); expect(p).to_have_value(uri_a)
                    capture_settings(settings2, 'edit-proxy')

                    with dead_proxy() as dead_uri:
                        hits_before = canary.hits
                        fill_and_save(settings2, NAME_A, dead_uri)
                        expect_blocked(ra, canary)
                        body_has(ra, "DIRECT", False); body_has(ra, mark_a, False)
                        if canary.hits != hits_before: raise AssertionError("Dead proxy A went direct")
                        rb.bring_to_front(); rb.reload(wait_until="load")
                        body_has(rb, mark_b)
                        if canary.hits != hits_before: raise AssertionError("Direct hits added while A dead")
                    ctx.close(); ctx = None
                finally:
                    if ctx is not None:
                        ctx.close()
                check_auth(pw, brave_exe, udd, canary)
    finally:
        shutil.rmtree(udd, ignore_errors=True)

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("brave_exe", help="Absolute path to brave executable")
    args = parser.parse_args(argv)
    brave_exe = os.path.abspath(args.brave_exe)
    if not os.path.isfile(brave_exe):
        print(f"smoke.py: browser executable not found: {brave_exe}", file=sys.stderr)
        return 2
    try:
        run_smoke(brave_exe)
    except Exception as exc:
        detail = " ".join(str(exc).split())[:600]
        print(f"SMOKE FAILED: {type(exc).__name__}: {detail}", file=sys.stderr)
        return 1
    print("SMOKE PASSED")
    return 0

if __name__ == "__main__":
    sys.exit(main())
