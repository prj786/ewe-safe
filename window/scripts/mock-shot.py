#!/usr/bin/env python3
# Screenshot Safe 0.5.3's page (app/, the dev mock: /?mock=1) the way the
# Tauri window shows it: a GTK 3 window with one WebKitGTK 4.1 view, inside a
# headless compositor, grabbed with grim. Run it INSIDE cage
# (window/scripts/mock-shots.sh does):
#
#   WLR_BACKENDS=headless WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1 \
#     dbus-run-session -- cage -- python3 -I window/scripts/mock-shot.py \
#       --theme theme-show-dark.json --url URL --out a.png
#
# One shot:   --url URL --out PNG [--width W] [--height H] [--wait S] [--js CODE]…
# Many shots: --jobs FILE   one JSON object per line:
#             {"url": …, "out": …, "width": 1040, "height": 680, "wait": 1,
#              "pre": ["code", …], "js": ["code", …], "step": 0.6,
#              "expect": "code", "retry": ["code", …]}
# Many shots in one window are much faster than one cage per shot, and every
# load is a fresh page (the mock keeps no state outside the page).
#
# ewe Settings' shooter (ewe-settings, tag tauri-final), with Safe's window
# size (1040×680, app/src-tauri/tauri.conf.json) as the default and these
# Safe-specific parts, all injected at document start, before the page's
# own modules run:
#   - CLOCK: Date is pinned to 2026-12-13 10:30 Asia/Tbilisi (mock-shots.sh
#     sets TZ) and ticks from there, so "2 min ago", "today, 10:28", the
#     Emergency Kit's date and the mock's own timestamps are the same every
#     run.
#   - THEME (--theme FILE, an `ewe-theme show ewe` reply): written into the
#     page's look cache (localStorage `safe.theme`, applied before the first
#     paint) and answered for `theme_tokens`, so the page wears today's Ewe
#     Dark or Ewe Light, not the compiled tokens.css.
#   - STILL: a user style sheet turns every CSS animation and transition off.
#     Safe's keyframes are all entrances (`from` only) or loops (spinner,
#     progress, shimmer), so the page shows its settled state; a toast's
#     timer bar shows full.
#   - The mock's answers made repeatable (`window.__SAFE_MOCK__` is wrapped
#     when devmock.js installs it): `generate` follows a fixed rule (below:
#     the libewe app's demo back end must give the same strings),
#     `reveal --field otp` answers 284957 with 21 s left, `theme_key` never
#     changes. Per scene: `__shotOver[cmd] = (args) => answer | __shotHANG |
#     undefined` answers a command instead of the mock (HANG = never
#     answers: a busy state), `__shotWrap[cmd] = (reply, args) => reply`
#     changes the mock's own answer, `__shotFreeze(ms)` makes every timer of
#     exactly `ms` never fire (a countdown, a toast, a reveal's 30 s). A job's
#     `pre` snippets run here too (before the page), its `js` steps after.
#
# A shot is taken when the page is ready and has stopped changing:
#   1. the load finished, the page's root (.ewe-appwin, or .safe-compact in a
#      compact prompt) is there, the fonts it uses (Geist, Geist Mono, the
#      Lucide icon font) are loaded and the load event has run;
#   2. `wait` more seconds;
#   3. each `js` snippet runs, `step` seconds apart (a click, typed text); a
#      snippet that returns a Promise is awaited (an import of a store);
#   4. `expect` (a JS expression) is true — the page is in the state the shot
#      is of; a shot whose state never came within 10 s fails instead of
#      showing something else. A job may also say `retry`: snippets run
#      again (once a second) while it is false;
#   5. every image in the page has loaded (or failed);
#   6. grim grabs the output every 0.25 s until it has not changed for
#      --still-for seconds (default 2; "changed" = 0.05 % of the pixels or
#      more, a blinking caret is ~0.002 %), at most --settle seconds (12).
#      The last grab is saved if `expect` is still true after it.
# The window always fills cage's output (1280×720); the web view sits at its
# top left at the job's size and the shot is cropped to it, so the page lays
# itself out for a window that size (1040×680, 560×200 for a compact prompt,
# or a narrow 900/760/640/480).
# Prints one JSON line per shot: {"out", "ok", "ms", "settled", "width", "height"}
# or {"out", "ok": false, "error"} and no file. MOCK_SHOT_DEBUG=1 logs every
# change it waited out.
import argparse
import io
import json
import os
import subprocess
import sys
import time

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("WebKit2", "4.1")
from gi.repository import GLib, Gtk, WebKit2  # noqa: E402

from PIL import Image, ImageChops  # noqa: E402

DEBUG = bool(os.environ.get("MOCK_SHOT_DEBUG"))
WIDTH, HEIGHT = 1040, 680  # tauri.conf.json → lib.rs: the main window

READY_JS = r"""
(() => {
  const f = document.fonts;
  if (!window.__shotKick) {
    window.__shotKick = 1;
    // ask for every face the page uses, so "loaded" means they are in
    for (const s of ['400 13px Geist', '500 13px Geist', '600 13px Geist', '600 20px Geist', '400 12px "Geist Mono"', '16px lucide'])
      f.load(s).catch(() => {});
  }
  const nav = performance.getEntriesByType('navigation')[0];
  return !!document.querySelector('#app .ewe-appwin, #app .safe-compact') && f.status === 'loaded'
    && f.check('400 13px Geist') && f.check('16px lucide')
    && document.readyState === 'complete' && !!nav && nav.loadEventEnd > 0;
})()
"""
IMAGES_JS = "[...document.images].every((i) => i.complete)"

# The clock every shot sees: 2026-12-13 10:30 in Asia/Tbilisi, ticking.
CLOCK_MS = 1797143400000
CLOCK_JS = r"""
(() => {
  const D = Date, t0 = D.now(), base = %d;
  const now = () => base + (D.now() - t0);
  class Pinned extends D {
    constructor(...a) { if (a.length) super(...a); else super(now()); }
    static now() { return now(); }
  }
  Pinned.UTC = D.UTC; Pinned.parse = D.parse;
  window.Date = Pinned;
})();
""" % CLOCK_MS

# Every animation and transition off (see the header).
STILL_CSS = "*, *::before, *::after { animation: none !important; transition: none !important; }"

# The mock made repeatable and changeable per scene (see the header). The
# `generate` rule — the same strings in the libewe app's demo back end:
#   characters: pool = the 48 letters "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ",
#     then "23456789" unless noDigits, then "!#@$%&*" unless noSymbols;
#     character i (from 0) = pool[(i * 37 + 11) % pool.length];
#     bits = round(length * log2(pool.length))  (the mock's own formula)
#   words: the first N of amble crisp lantern oyster velvet harbor tundra
#     quill mosaic ember, joined with "-"; bits = round(N * 12.9)
HOOK_JS = r"""
(() => {
  const HANG = { hang: true };
  window.__shotHANG = HANG;
  window.__shotOver = {};
  window.__shotWrap = {};
  window.__shotTheme = %s;
  try {
    const t = window.__shotTheme;
    if (t && t.css_vars) localStorage.setItem('safe.theme', JSON.stringify({ css_vars: t.css_vars, motion: t.motion, input: t.input, scheme: t.scheme }));
  } catch (e) {}
  // timers of exactly `ms` never fire
  window.__shotFreeze = (ms) => {
    const st = window.setTimeout, si = window.setInterval;
    window.setTimeout = (f, d, ...a) => st(f, d === ms ? 1e9 : d, ...a);
    window.setInterval = (f, d, ...a) => (d === ms ? 0 : si(f, d, ...a));
    return true;
  };
  const LETTERS = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ';
  const WORDS = ['amble', 'crisp', 'lantern', 'oyster', 'velvet', 'harbor', 'tundra', 'quill', 'mosaic', 'ember'];
  const fixed = {
    theme_tokens: () => window.__shotTheme || null,
    theme_key: () => 'shot',
    generate: ({ length, words, noDigits, noSymbols }) => {
      if (words) return { ok: true, value: WORDS.slice(0, words).join('-'), bits: Math.round(words * 12.9) };
      const pool = LETTERS + (noDigits ? '' : '23456789') + (noSymbols ? '' : '!#@$%%&*');
      const n = length ?? 20;
      let v = '';
      for (let i = 0; i < n; i++) v += pool[(i * 37 + 11) %% pool.length];
      return { ok: true, value: v, bits: Math.round(n * Math.log2(pool.length)) };
    }
  };
  // devmock.js names one of "your own" SSH hosts after a real machine: every
  // shot shows it as home-pc (home-pc.lan) instead
  const hostsShown = (r) => (r && r.ok && Array.isArray(r.hosts))
    ? { ...r, hosts: r.hosts.map((h) => h.source === 'yours' && h.alias !== 'nas' && /\.lan$/.test(h.host_name || '')
        ? { ...h, alias: 'home-pc', host_name: 'home-pc.lan' } : h) }
    : r;
  let mock;
  Object.defineProperty(window, '__SAFE_MOCK__', {
    configurable: true,
    get() { return mock; },
    set(m) {
      mock = m;
      const inv = m.invoke.bind(m);
      m.invoke = async (cmd, args) => {
        const a = args || {};
        const over = window.__shotOver[cmd];
        if (over) {
          const r = await over(a);
          if (r === HANG) return new Promise(() => {});
          if (r !== undefined) return r;
        }
        let r = fixed[cmd] ? fixed[cmd](a) : await inv(cmd, args);
        if (cmd === 'reveal' && a.field === 'otp' && r && r.ok) r = { ok: true, value: '284957', expires_in: 21 };
        if (cmd === 'ssh_hosts') r = hostsShown(r);
        const wrap = window.__shotWrap[cmd];
        return wrap ? await wrap(r, a) : r;
      };
    }
  });
})();
"""

# small helpers the scene snippets may use (window/scripts/mock-shots.sh)
HELPERS_JS = r"""
// an element's text without the Lucide glyphs (private-use characters) and
// with its spaces collapsed, so /^New$/ matches the New button
const clean = (s) => String(s || '').replace(/[-]/g, '').replace(/\s+/g, ' ').trim();
window.__shot = {
  HANG: window.__shotHANG,
  clean,
  // click the first element of `sel` whose text matches the regex
  clickText(sel, re) {
    const el = [...document.querySelectorAll(sel)].find((e) => re.test(clean(e.textContent)));
    if (el) el.click();
    return !!el;
  },
  // click a button inside `scope` (a selector or an element; the page when
  // null) whose text or aria-label matches the regex
  press(scope, re) {
    const root = scope ? (typeof scope === 'string' ? document.querySelector(scope) : scope) : document;
    if (!root) return false;
    const b = [...root.querySelectorAll('button')].find((x) => re.test(clean(x.textContent)) || re.test(x.getAttribute('aria-label') || ''));
    if (b) b.click();
    return !!b;
  },
  // the list row (.ewe-row) whose title is exactly `title`
  row(title) {
    return [...document.querySelectorAll('.ewe-row')].find((r) => clean(r.querySelector('.ewe-row__title')?.textContent) === title) || null;
  },
  // click the first element of `sel`
  click(sel) {
    const el = typeof sel === 'string' ? document.querySelector(sel) : sel;
    if (el) el.click();
    return !!el;
  },
  // the first element of `sel` whose text matches (or null)
  find(sel, re) {
    return [...document.querySelectorAll(sel)].find((e) => re.test(clean(e.textContent))) || null;
  },
  // set a field's value the way typing does (Svelte's bind:value hears `input`)
  type(sel, text) {
    const el = typeof sel === 'string' ? document.querySelector(sel) : sel;
    if (!el) return false;
    el.focus();
    el.value = text;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
  },
  // a <select>'s value (bind:value hears `change`)
  choose(sel, value) {
    const el = typeof sel === 'string' ? document.querySelector(sel) : sel;
    if (!el) return false;
    el.value = value;
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  },
  // submit the form `sel` is in (or `sel` itself)
  submit(sel) {
    const el = typeof sel === 'string' ? document.querySelector(sel) : sel;
    const form = el && (el.tagName === 'FORM' ? el : el.closest('form'));
    if (!form) return false;
    form.requestSubmit();
    return true;
  },
  // a key press on an element (or the window)
  key(sel, key, mods = {}) {
    const el = sel ? (typeof sel === 'string' ? document.querySelector(sel) : sel) : window;
    if (!el) return false;
    el.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...mods }));
    return true;
  },
  // is any element of `sel`'s text matched by the regex?
  text(sel, re) {
    return [...document.querySelectorAll(sel)].some((e) => re.test(clean(e.textContent)));
  },
  // the window's (or the compact prompt's) text matches
  has(re) {
    const el = document.querySelector('#app');
    return !!el && re.test(clean(el.textContent));
  },
  // the pane header's title
  title(re) {
    const el = document.querySelector('.ewe-appwin__pane .ewe-headerbar__title');
    return !!el && re.test(clean(el.textContent));
  },
  // the open item's (or editor's) title
  item(re) {
    const el = document.querySelector('.safe-detail .safe-dhead__title');
    return !!el && re.test(clean(el.textContent));
  },
  // a sheet / a dialog is open with this title
  sheet(re) {
    return [...document.querySelectorAll('.ewe-sheet .ewe-sheet__title')].some((e) => re.test(clean(e.textContent)));
  },
  dialog(re) {
    return [...document.querySelectorAll('.ewe-dialog')]
      .some((d) => re.test(clean(d.querySelector('.ewe-dialog__title')?.textContent) || d.getAttribute('aria-label') || ''));
  },
  // every box that scrolls in the page (and an open sheet), scrolled to its
  // end — what is below the fold; the rail stays where it is
  scrollEnd() {
    for (const el of document.querySelectorAll('.ewe-appwin__pane *, .safe-scrim *')) {
      const oy = getComputedStyle(el).overflowY;
      if ((oy === 'auto' || oy === 'scroll') && el.scrollHeight > el.clientHeight + 2) el.scrollTop = el.scrollHeight;
    }
    return true;
  },
  // the element (or the first of `sel` whose text matches) at the top of its scroller
  scrollTo(sel, re) {
    const el = re ? this.find(sel, re) : document.querySelector(sel);
    if (!el) return false;
    el.scrollIntoView({ block: 'start' });
    return true;
  },
  // the page's own stores (Vite serves one module per URL, so this is the
  // store the page reads): __shot.lib('ui.svelte').then((m) => m.ui.go('ssh'))
  lib(name) {
    return import(`/src/lib/${name}.js`);
  },
  ui(fn) {
    return this.lib('ui.svelte').then((m) => (fn(m.ui), true));
  },
  // open an item by its title (and say so to a narrow window: the detail)
  open(title) {
    return Promise.all([this.lib('ui.svelte'), this.lib('safe.svelte')]).then(([u, s]) => {
      const it = s.safe.items.find((i) => i.title === title) || s.safe.deleted.find((i) => i.title === title);
      if (!it) return false;
      u.ui.selected = it.id;
      u.ui.detail = true;
      return true;
    });
  },
  // a narrow window shows the item, not the list
  detail() {
    return this.ui((u) => (u.detail = true));
  },
  toast(text, opts) {
    return this.lib('toast.svelte').then((m) => (m.toasts.show(text, opts), true));
  },
  mock(cmd, fn) {
    window.__shotOver[cmd] = fn;
    return true;
  },
  wrap(cmd, fn) {
    window.__shotWrap[cmd] = fn;
    return true;
  },
  freeze(ms) {
    return window.__shotFreeze(ms);
  },
};
true
"""


def grab():
    """The whole output as a PIL image (grim → PPM on stdout)."""
    out = subprocess.run(["grim", "-t", "ppm", "-"], capture_output=True, check=True).stdout
    return Image.open(io.BytesIO(out)).convert("RGB")


def changed_fraction(a, b):
    diff = ImageChops.difference(a, b).convert("L").point(lambda v: 255 if v else 0)
    return diff.histogram()[255] / (a.width * a.height)


class Shooter:
    def __init__(self, jobs, settle, still_for, out_w, out_h, theme):
        self.jobs = list(jobs)
        self.settle = settle
        self.still_for = still_for
        self.failures = 0
        self.hook = HOOK_JS % json.dumps(theme)
        ctx = WebKit2.WebContext.new_with_website_data_manager(WebKit2.WebsiteDataManager.new_ephemeral())
        self.view = WebKit2.WebView.new_with_context(ctx)
        self.ucm = self.view.get_user_content_manager()
        self.ucm.add_style_sheet(WebKit2.UserStyleSheet.new(
            STILL_CSS, WebKit2.UserContentInjectedFrames.TOP_FRAME,
            WebKit2.UserStyleLevel.USER, None, None))
        s = self.view.get_settings()
        s.set_enable_write_console_messages_to_stdout(True)
        self.win = Gtk.Window()
        self.win.set_decorated(False)
        self.win.set_default_size(out_w, out_h)
        self.fixed = Gtk.Fixed()
        self.fixed.put(self.view, 0, 0)
        self.win.add(self.fixed)
        self.win.connect("destroy", Gtk.main_quit)
        self.view.connect("load-changed", self.on_load)
        self.win.show_all()

    def scripts(self, pre):
        """The document-start scripts of one job: the clock, the hook, its `pre`."""
        self.ucm.remove_all_scripts()
        for code in [CLOCK_JS, self.hook, *pre]:
            self.ucm.add_script(WebKit2.UserScript.new(
                code, WebKit2.UserContentInjectedFrames.TOP_FRAME,
                WebKit2.UserScriptInjectionTime.START, None, None))

    # ── one job at a time ──
    def next(self):
        if not self.jobs:
            Gtk.main_quit()
            return False
        self.job = self.jobs.pop(0)
        self.t0 = time.monotonic()
        # a shot that fails leaves no file behind (not an older one either)
        if os.path.exists(self.job["out"]):
            os.remove(self.job["out"])
        self.loaded = False
        w, h = int(self.job.get("width", WIDTH)), int(self.job.get("height", HEIGHT))
        self.view.set_size_request(w, h)
        self.scripts(self.job.get("pre") or [])
        self.view.load_uri(self.job["url"])
        GLib.timeout_add(150, self.poll_ready)
        return False

    def on_load(self, _view, event):
        if event == WebKit2.LoadEvent.FINISHED:
            self.loaded = True

    def js(self, code, done=None):
        def fin(view, res):
            try:
                v = view.evaluate_javascript_finish(res)
                val = v.to_boolean() if v and v.is_boolean() else (v.to_string() if v else None)
            except GLib.Error as e:
                val = None
                print(f"js error: {e.message}", file=sys.stderr)
            if done:
                done(val)

        self.view.evaluate_javascript(code, -1, None, None, None, fin)

    def js_async(self, code, done=None):
        """Run a snippet; when it returns a Promise, wait for it (call_async_javascript_function)."""
        body = f"return await (async () => {{ return ({code}); }})();"

        def fin(view, res):
            try:
                view.call_async_javascript_function_finish(res)
            except GLib.Error as e:
                print(f"js error: {e.message}", file=sys.stderr)
            if done:
                done(None)

        self.view.call_async_javascript_function(body, -1, None, None, None, None, fin)

    def elapsed(self):
        return time.monotonic() - self.t0

    def poll_ready(self):
        if self.elapsed() > 30:
            return self.finish(False, "the page never became ready")
        if not self.loaded:
            return True

        def got(ready):
            if ready:
                self.js(HELPERS_JS)
                GLib.timeout_add(int(float(self.job.get("wait", 1)) * 1000), self.run_steps)
            else:
                GLib.timeout_add(150, self.poll_ready)

        self.js(READY_JS, got)
        return False

    def run_steps(self):
        steps = list(self.job.get("js") or [])
        step = int(float(self.job.get("step", 0.6)) * 1000)

        def one():
            if not steps:
                self.expect_deadline = time.monotonic() + 10
                self.next_retry = time.monotonic() + 1
                GLib.timeout_add(50, self.poll_expect)
                return False
            self.js_async(steps.pop(0), lambda _v: GLib.timeout_add(step, one))
            return False

        one()
        return False

    def poll_expect(self):
        expect = self.job.get("expect")
        if not expect:
            self.img_deadline = time.monotonic() + 5
            GLib.timeout_add(100, self.poll_images)
            return False

        def got(ok):
            if ok:
                self.img_deadline = time.monotonic() + 5
                GLib.timeout_add(100, self.poll_images)
            elif time.monotonic() > self.expect_deadline:
                self.finish(False, f"never true: {expect}")
            else:
                if self.job.get("retry") and time.monotonic() > self.next_retry:
                    self.next_retry = time.monotonic() + 1
                    for code in self.job["retry"]:
                        self.js(code)
                GLib.timeout_add(200, self.poll_expect)

        self.js(f"!!({expect})", got)
        return False

    def poll_images(self):
        def got(ok):
            if ok or time.monotonic() > self.img_deadline:
                self.still_img = None
                self.settle_until = time.monotonic() + self.settle
                GLib.timeout_add(250, self.poll_settle)
            else:
                GLib.timeout_add(150, self.poll_images)

        self.js(IMAGES_JS, got)
        return False

    def poll_settle(self):
        img = grab()
        now = time.monotonic()
        if self.still_img is None or changed_fraction(self.still_img, img) >= 0.0005:
            if self.still_img is not None and DEBUG:
                print(f"  changed at {self.elapsed():.2f}s", file=sys.stderr)
            self.still_img, self.still_since = img, now
        elif now - self.still_since >= self.still_for:
            return self.save(img, True)
        if now > self.settle_until:
            return self.save(img, False)
        return True

    def save(self, img, settled):
        # `expect` once more, after the grab: a state that went away while the
        # page settled (a sheet closed) is not what the shot is of
        expect = self.job.get("expect")
        if expect:
            self.js(f"!!({expect})", lambda ok: self.write(img, settled) if ok else
                    self.finish(False, f"no longer true after the grab: {expect}"))
        else:
            self.write(img, settled)
        return False

    def write(self, img, settled):
        # `report` (a JS expression, for debugging a scene): its value goes in
        # the JSON line
        if self.job.get("report") and not hasattr(self, "_reported"):
            def got(v):
                self._reported = v
                self.write(img, settled)
            self.js(f"String({self.job['report']})", got)
            return
        report = getattr(self, "_reported", None)
        if hasattr(self, "_reported"):
            del self._reported
        w, h = int(self.job.get("width", WIDTH)), int(self.job.get("height", HEIGHT))
        if (w, h) != img.size:
            img = img.crop((0, 0, min(w, img.width), min(h, img.height)))
        img.save(self.job["out"])
        line = {"out": self.job["out"], "ok": True, "ms": round(self.elapsed() * 1000),
                "settled": settled, "width": img.width, "height": img.height}
        if report is not None:
            line["report"] = report
        print(json.dumps(line), flush=True)
        GLib.idle_add(self.next)

    def finish(self, ok, why):
        self.failures += 1
        print(json.dumps({"out": self.job["out"], "ok": ok, "error": why}), flush=True)
        GLib.idle_add(self.next)
        return False


def main():
    p = argparse.ArgumentParser(description="screenshot Safe's dev-mock page inside cage")
    p.add_argument("--url")
    p.add_argument("--out")
    p.add_argument("--theme", help="an `ewe-theme show ewe` reply (JSON) the page wears")
    p.add_argument("--width", type=int, default=WIDTH)
    p.add_argument("--height", type=int, default=HEIGHT)
    p.add_argument("--wait", type=float, default=1, help="seconds after the page is ready")
    p.add_argument("--js", action="append", default=[], help="a snippet to run (repeatable)")
    p.add_argument("--pre", action="append", default=[], help="a snippet to run at document start (repeatable)")
    p.add_argument("--step", type=float, default=0.6, help="seconds after each snippet")
    p.add_argument("--expect", help="a JS expression that must be true before the shot")
    p.add_argument("--jobs", help="a file of JSON lines, one shot each")
    p.add_argument("--settle", type=float, default=12, help="most seconds to wait for a still page")
    p.add_argument("--still-for", type=float, default=2, dest="still_for",
                   help="seconds the page must not change before the shot")
    a = p.parse_args()
    theme = None
    if a.theme:
        with open(a.theme) as f:
            theme = json.load(f)
    if a.jobs:
        with open(a.jobs) as f:
            jobs = [json.loads(line) for line in f if line.strip()]
    elif a.url and a.out:
        jobs = [{"url": a.url, "out": a.out, "width": a.width, "height": a.height,
                 "wait": a.wait, "pre": a.pre, "js": a.js, "step": a.step, "expect": a.expect}]
    else:
        p.error("--url and --out, or --jobs")
    first = grab()  # the output's size (cage: one output, the window fills it)
    shooter = Shooter(jobs, a.settle, a.still_for, first.width, first.height, theme)
    GLib.timeout_add(300, shooter.next)
    Gtk.main()
    sys.exit(1 if shooter.failures else 0)


if __name__ == "__main__":
    main()
