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

from playwright.sync_api import Error as PlaywrightError, expect, sync_playwright
from smoke_servers import dead_proxy, origin, proxy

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

def launch(pw, brave_exe: str, udd: str, restore: bool = False):
    args = ["--no-first-run", "--no-default-browser-check", *sandbox_flags()]
    args += ["--restore-last-session"] if restore else []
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

def fill_and_save(settings, name: str, new_uri: str) -> None:
    d, _, p, s = dlg_parts(settings)
    p.fill(new_uri); expect(p).to_have_value(new_uri)
    expect(d.locator(".field-error")).to_have_count(0)
    expect(s).not_to_have_attribute("disabled", "")
    s.click(); expect(d).to_have_count(0)
    expect(row_proxy(settings, name)).to_have_attribute("title", new_uri)

def edit_proxy(settings, name: str, old_uri: str, new_uri: str) -> None:
    open_edit(settings, name)
    expect(dlg_parts(settings)[2]).to_have_value(old_uri)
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
                                "socks5://user:pass@127.0.0.1:1080", "socks5://127.0.0.1:1080/path",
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
                        ra.bring_to_front(); ra.goto("about:blank")
                        try:
                            ra.goto(canary.url, wait_until="load", timeout=20_000)
                        except PlaywrightError as exc:
                            msg = str(exc)
                            if "ERR_PROXY_CONNECTION_FAILED" not in msg and "SOCKS" not in msg.upper():
                                raise AssertionError(f"Expected proxy failure, got: {msg}") from exc
                        else:
                            raise AssertionError("Dead proxy navigation unexpectedly succeeded")
                        body_has(ra, "DIRECT", False); body_has(ra, mark_a, False)
                        if canary.hits != hits_before: raise AssertionError("Dead proxy A went direct")
                        rb.bring_to_front(); rb.reload(wait_until="load")
                        body_has(rb, mark_b)
                        if canary.hits != hits_before: raise AssertionError("Direct hits added while A dead")
                    ctx.close(); ctx = None
                finally:
                    if ctx is not None:
                        ctx.close()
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
