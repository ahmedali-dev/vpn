#!/usr/bin/env python3
"""Rendered GUI gate (roadmap Phase 11).

Serves desktop/ui locally with a stub control API and drives headless
Chromium via Playwright: no console/page errors, no horizontal overflow at
1280px and 390px, the Add connection dialog opens, the profile delete flow
reaches its confirmation dialog (and cancels), and basic vendor-free a11y
checks (accessible names on visible buttons, image alt, focus visibility,
theme-token contrast). axe-core is intentionally not fetched from a CDN
(offline/CSP); CI may add it as an optional extra step, see
.github/workflows/rendered-ui.yml.

Locally, when Playwright/Chromium is absent this skips gracefully (exit 0
with a SKIP line) unless --require-browser is passed, which CI uses so the
gate cannot silently pass without a browser.
"""
import argparse
import functools
import http.server
import json
import os
import pathlib
import sys
import threading

ROOT = pathlib.Path(__file__).resolve().parents[1]
UI_DIR = ROOT / 'desktop' / 'ui'

STUB_PROFILE = {
    'id': 1, 'name': 'Rendered-test profile', 'mode': 'ssh', 'locked': False,
    'args': ['-mode', 'ssh', '-H', 'example.invalid', '-P', '443',
             '-u', 'tester', '-S', 'example.invalid'],
}


def stub_response(path):
    """JSON body for a stubbed /api/<path> request."""
    if path == 'status':
        return {'state': 'disconnected', 'version': '0.0.0-test',
                'connected': False, 'mode': '', 'routing': 'proxy'}
    if path == 'profiles':
        return [STUB_PROFILE]
    if path == 'profiles/legacy':
        return {'pending': False, 'count': 0}
    if path == 'profiles/last':
        return {'id': 1}
    if path == 'logs':
        return {'directory': '/tmp', 'files': []}
    if path.startswith('logs/'):
        return {'name': 'test.log', 'text': ''}
    return {'ok': True}


A11Y_JS = r"""
() => {
  const problems = [];
  const visible = (el) => {
    const r = el.getBoundingClientRect(), s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
  };
  for (const el of document.querySelectorAll('button')) {
    if (!visible(el)) continue;
    const name = (el.getAttribute('aria-label') || el.textContent || el.title || '').trim();
    if (!name) problems.push('button without accessible name: #' + (el.id || '?'));
  }
  for (const img of document.querySelectorAll('img')) {
    if (visible(img) && img.getAttribute('alt') === null)
      problems.push('img without alt attribute');
  }
  for (const el of document.querySelectorAll('input, select, textarea')) {
    if (!visible(el) || el.type === 'hidden') continue;
    const labelled = el.getAttribute('aria-label') || el.getAttribute('aria-labelledby')
      || (el.id && document.querySelector(`label[for="${el.id}"]`))
      || el.closest('label') || el.placeholder;
    if (!labelled) problems.push('form control without label: #' + (el.id || el.type));
  }
  // Theme-token contrast: --ink on --bg must reach WCAG AA for normal text (4.5:1).
  const parse = (v) => {
    v = v.trim();
    const hex = v.match(/^#([0-9a-f]{6})$/i);
    if (hex) return [0, 2, 4].map((i) => parseInt(hex[1].slice(i, i + 2), 16));
    const rgb = v.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
    return rgb ? rgb.slice(1, 4).map(Number) : null;
  };
  const lum = (c) => c.map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; })
    .reduce((a, v, i) => a + v * [0.2126, 0.7152, 0.0722][i], 0);
  const styles = getComputedStyle(document.documentElement);
  const ink = parse(styles.getPropertyValue('--ink'));
  const bg = parse(styles.getPropertyValue('--bg'));
  if (ink && bg) {
    const ratio = (Math.max(lum(ink), lum(bg)) + 0.05) / (Math.min(lum(ink), lum(bg)) + 0.05);
    if (ratio < 4.5) problems.push(`--ink on --bg contrast ${ratio.toFixed(2)}:1 < 4.5:1`);
  }
  return problems;
}
"""


class _Handler(http.server.SimpleHTTPRequestHandler):
    def _api(self):
        path = self.path.split('/api/', 1)[-1].split('?')[0]
        body = json.dumps(stub_response(path)).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if '/api/' in self.path:
            return self._api()
        return super().do_GET()

    def do_POST(self):
        if '/api/' in self.path:
            return self._api()
        self.send_error(405)

    def log_message(self, *args):
        pass


def serve_ui():
    handler = functools.partial(_Handler, directory=str(UI_DIR))
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f'http://127.0.0.1:{server.server_address[1]}/index.html#rendered-test-token'


STATES = {
    'disconnected': ('disconnected', {}, {}),
    'connecting': ('connecting', {'state': 'connecting'}, {}),
    'checking': ('connected', {'state': 'unverified'}, {}),
    'protected': ('connected', {'state': 'healthy', 'verifiedAt': '2026-12-30T12:00:00Z'}, {}),
    'degraded': ('connected', {'state': 'degraded', 'error': 'No reply'}, {}),
    'reconnecting': ('reconnecting', {'state': 'degraded'}, {'attempt': 2}),
    'failed': ('error', {'state': 'failed'}, {'lastFailure': {'errorCode': 'E-SSH-AUTH'}}),
}

# Smallest readable label, and largest-enough touch targets when narrow.
LAYOUT_JS = r"""
(narrow) => {
  const visible = (el) => { const r = el.getBoundingClientRect(); return r.width > 1 && r.height > 1; };
  const problems = [];
  for (const el of document.querySelectorAll('main *, .appRail *, #consoleStatusBar *')) {
    const text = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
    if (text && visible(el) && !el.closest('.srOnly, .stepMark') && parseFloat(getComputedStyle(el).fontSize) < 12)
      problems.push('text below 12px: ' + el.textContent.trim().slice(0, 30));
  }
  if (narrow) for (const el of document.querySelectorAll('main button, .appRail button')) {
    const r = el.getBoundingClientRect();
    if (visible(el) && r.height < 44 && !el.matches('.profilePick, .copyProxy, .railBrand'))
      problems.push('touch target below 44px: ' + (el.id || el.textContent.trim().slice(0, 30)));
  }
  return problems;
}
"""


def _state_handler(status):
    def handle(route):
        path = route.request.url.split('/api/', 1)[-1].split('?')[0]
        body = status if path == 'status' else stub_response(path)
        route.fulfill(status=200, content_type='application/json', body=json.dumps(body))
    return handle


def check_states(page, url, screenshot_dir=None):
    """Every connection state, light and dark, wide and narrow, both reading
    directions. Green appears only when the tunnel is proven."""
    failures = []
    fills = {}
    for name, (state, health, recovery) in STATES.items():
        status = dict(stub_response('status'), state=state, health=health,
                      recovery=recovery, connected=state == 'connected',
                      logs='', errorCode='E-SSH-AUTH' if state == 'error' else None)

        page.goto('about:blank')
        page.unroute('**/api/**')
        page.route('**/api/**', _state_handler(status))
        page.goto('about:blank')
        page.set_viewport_size({'width': 1280, 'height': 900})
        page.goto(url, wait_until='networkidle')
        page.wait_for_timeout(500)
        shown = page.evaluate('() => document.body.dataset.panelState')
        if shown != name:
            failures.append(f'state {name}: panel shows {shown}')
        for theme in ('light', 'dark'):
            page.evaluate('(t) => { document.documentElement.dataset.theme = t; }', theme)
            for width in (1280, 390):
                page.set_viewport_size({'width': width, 'height': 900})
                for direction in ('ltr', 'rtl'):
                    page.evaluate('(d) => { document.documentElement.dir = d; }', direction)
                    page.wait_for_timeout(60)
                    where = f'{name}/{theme}/{width}/{direction}'
                    if page.evaluate('() => document.documentElement.scrollWidth - innerWidth') > 1:
                        failures.append(f'{where}: horizontal overflow')
                    failures += [f'{where}: {p}' for p in page.evaluate(LAYOUT_JS, width == 390)]
                    if screenshot_dir:
                        page.screenshot(path=str(pathlib.Path(screenshot_dir) / (where.replace('/', '-') + '.png')))
        page.wait_for_timeout(400)
        fills[name] = page.evaluate("() => getComputedStyle(document.getElementById('connectionSummary')).backgroundColor")
    if any(fill == fills['protected'] for name, fill in fills.items() if name != 'protected'):
        failures.append('another state uses the "protected" colour')
    return failures


def check_menu(page, url):
    """Small windows: no sidebar until the menu button opens it."""
    failures = []
    page.set_viewport_size({'width': 820, 'height': 650})
    page.goto(url, wait_until='networkidle')
    page.wait_for_timeout(400)
    toggle, rail = page.locator('#menuToggle'), page.locator('#appRail')

    def expect(visible, step):
        page.wait_for_timeout(350)
        if rail.is_visible() != visible or toggle.get_attribute('aria-expanded') != str(visible).lower():
            failures.append(f'menu: wrong state after {step}')
    expect(False, 'load')
    toggle.click()
    expect(True, 'opening')
    if not page.evaluate("() => document.getElementById('appRail').contains(document.activeElement)"):
        failures.append('menu: focus did not move into the menu')
    page.keyboard.press('Escape')
    expect(False, 'Escape')
    if page.evaluate('() => document.activeElement.id') != 'menuToggle':
        failures.append('menu: focus did not return to the button')
    toggle.click()
    page.mouse.click(700, 400)
    expect(False, 'clicking outside')
    toggle.click()
    page.locator('#sidebarToggle').click()
    expect(False, 'its close button')
    toggle.click()
    page.locator('#railSettings').click()
    expect(False, 'choosing an item')
    if not page.locator('#settingsDialog').is_visible():
        failures.append('menu: Settings did not open')
    page.keyboard.press('Escape')
    page.set_viewport_size({'width': 1280, 'height': 900})
    page.wait_for_timeout(350)
    if toggle.is_visible() or not rail.is_visible():
        failures.append('menu: wide window must show the sidebar, not the button')
    return failures


def run_checks(page, url, screenshot_dir=None):
    failures = []
    errors = []
    page.on('console', lambda msg: errors.append(msg.text)
            if msg.type == 'error' and 'favicon' not in msg.text else None)
    page.on('pageerror', lambda exc: errors.append(str(exc)))

    def handle_api(route):
        path = route.request.url.split('/api/', 1)[-1].split('?')[0]
        route.fulfill(status=200, content_type='application/json',
                      body=json.dumps(stub_response(path)))
    page.route('**/api/**', handle_api)

    for width in (1280, 390):
        page.set_viewport_size({'width': width, 'height': 900})
        page.goto(url, wait_until='networkidle')
        page.wait_for_timeout(500)
        overflow = page.evaluate(
            '() => document.documentElement.scrollWidth - window.innerWidth')
        if overflow > 1:
            failures.append(f'horizontal overflow at {width}px: {overflow}px')
        if screenshot_dir:
            pathlib.Path(screenshot_dir).mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(pathlib.Path(screenshot_dir) / f'ui-{width}.png'))

    page.set_viewport_size({'width': 1280, 'height': 900})
    page.goto(url, wait_until='networkidle')
    page.wait_for_timeout(500)

    # Add button opens the single "Add connection" dialog.
    trigger = page.locator('#newProfileNav')
    if trigger.count():
        trigger.click()
        page.wait_for_timeout(300)
        if page.locator('#importDialog').is_hidden():
            failures.append('add connection dialog did not open')
        page.keyboard.press('Escape')
    else:
        failures.append('#newProfileNav trigger not found')

    # Delete flow: profile row -> More actions -> Delete -> confirm -> cancel.
    more = page.locator('.moreActions').first
    if more.count():
        more.click()
        page.get_by_role('menuitem', name='Delete').first.click()
        page.wait_for_timeout(300)
        dialog = page.locator('#profileDeleteDialog')
        if not dialog.evaluate('el => el.open'):
            failures.append('delete confirmation dialog did not open')
        else:
            page.locator('#cancelProfileDelete').click()
            page.wait_for_timeout(200)
            if dialog.evaluate('el => el.open'):
                failures.append('delete dialog did not close on cancel')
    else:
        failures.append('no actions menu rendered for the stub profile')

    # Focus visibility via real keyboard navigation (:focus-visible does not
    # reliably trigger for programmatic .focus() after mouse interaction).
    page.goto('about:blank')
    page.goto(url, wait_until='networkidle')
    page.wait_for_timeout(300)
    page.keyboard.press('Tab')
    focus = page.evaluate('''() => {
      const el = document.activeElement;
      if (!el || el === document.body) return 'no element took keyboard focus';
      const s = getComputedStyle(el);
      return (s.outlineStyle === 'none' && s.boxShadow === 'none')
        ? 'keyboard-focused element has no outline or shadow: #' + (el.id || el.tagName)
        : '';
    }''')
    if focus:
        failures.append('a11y: ' + focus)
    failures += ['a11y: ' + p for p in page.evaluate(A11Y_JS)]
    failures += ['console/page error: ' + e for e in errors]
    return failures


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--require-browser', action='store_true',
                        help='Fail instead of skipping when Playwright/Chromium is absent (CI)')
    parser.add_argument('--screenshots', default='',
                        help='Directory for 1280px/390px screenshots')
    args = parser.parse_args(argv)
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        message = ('SKIP rendered UI test: Playwright is not installed '
                   '(pip install playwright && playwright install chromium)')
        print(message, file=sys.stderr if args.require_browser else sys.stdout)
        return 1 if args.require_browser else 0
    server, url = serve_ui()
    try:
        with sync_playwright() as playwright:
            try:
                exe = os.environ.get('TUNNELNEST_CHROMIUM_PATH') or None
                browser = playwright.chromium.launch(executable_path=exe)
            except Exception as exc:  # browser binary missing
                print(f'SKIP rendered UI test: Chromium unavailable: {exc}')
                return 1 if args.require_browser else 0
            page = browser.new_page()
            failures = run_checks(page, url, args.screenshots or None)
            failures += check_menu(page, url)
            failures += check_states(page, url, args.screenshots or None)
            browser.close()
    finally:
        server.shutdown()
    if failures:
        print('Rendered UI test FAILED:')
        for failure in failures:
            print(' -', failure)
        return 1
    print('Rendered UI test passed: no console errors, no overflow at '
          '1280/390 in every state, theme and direction, dropdown opens, delete dialog opens/cancels, a11y checks clean')
    return 0


if __name__ == '__main__':
    sys.exit(main())
