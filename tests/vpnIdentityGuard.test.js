// tests/vpnIdentityGuard.test.js
//
// ⛔ AN IDENTITY TAB MUST BE REFUSED BY THE PAGE, NOT ONLY HIDDEN FROM THE STRIP.
//
// `lib/vpnTabs.js` states the contract: a tab marked `identity: true` "NAMES
// INDIVIDUAL PEOPLE — who logged in, from where", `visibleVpnTabs()` keeps it
// out of the strip, and "The page must ALSO refuse to render an identity tab
// body". CLAUDE.md puts it more bluntly: "a hidden tab whose URL still works is
// decoration, not a boundary."
//
// ⛔ THE DEFECT THIS EXISTS FOR, found 2026-12-29 on production code:
// `app/(dashboard)/devices/[id]/vpn/page.js` COMPUTED `identityBlocked` and used
// it nowhere, and IMPORTED `NoAccess` and rendered it nowhere, under a comment
// asserting both halves were live. `isUsers = tab === 'users'` drove both the
// `getVpnSessions()` read and the Active Users render, so an **operator** —
// who does not hold `view_identity` — could reach named, currently-connected
// VPN users by typing `?tab=users`. The fleet `/vpn` page had always done it
// correctly. One of two call sites, which is the trap this repo records most.
//
// ⛔ NOTHING COVERED EITHER PAGE, which is why it survived. This test covers
// BOTH, and DERIVES the page list by scanning for `visibleVpnTabs` so a third
// VPN page cannot be added unguarded.
//
// ⛔ A page cannot be `require`d into `npm test` (next-auth), so these are
// source assertions — stated as such rather than implying behavioural coverage.
// Each one is mutation-verified; see the header note in each case.

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const REPO = path.join(__dirname, '..');
const APP = path.join(REPO, 'app');

// ⛔ LINE PASS BEFORE BLOCK PASS — tests/stripOrder.test.js. The reverse order
// lets a `/*` inside a `//` comment open a phantom block that eats real code.
// It matters acutely here: the defect was a correct COMMENT over absent code,
// so a scan that reads comments would have passed over it.
function stripComments(src) {
  return src.replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');
}

function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, out);
    else if (entry.name.endsWith('.js')) out.push(full);
  }
  return out;
}

// Every page that renders a VPN tab strip, derived — never a hardcoded list.
function vpnTabPages() {
  return walk(APP).filter((f) => /\bvisibleVpnTabs\b/.test(fs.readFileSync(f, 'utf8')));
}

// The identity-marked tab keys, read from the registry rather than restated.
function identityTabKeys() {
  const { DEVICE_VPN_TABS, FLEET_VPN_TABS } = require('../lib/vpnTabs');
  const all = []
    .concat(Array.isArray(DEVICE_VPN_TABS) ? DEVICE_VPN_TABS : [])
    .concat(Array.isArray(FLEET_VPN_TABS) ? FLEET_VPN_TABS : []);
  return all.filter((t) => t && t.identity === true).map((t) => t.key);
}

test('the registry actually marks some tabs as identity — otherwise this suite is vacuous', () => {
  const keys = identityTabKeys();
  assert.ok(keys.length > 0, 'no identity: true tab found; this whole file would prove nothing');
});

test('every VPN tab page is found by the derived scan', () => {
  const pages = vpnTabPages();
  // Two today: the fleet page and the per-device page. A floor, so the scan
  // cannot silently stop matching and go green over zero files.
  assert.ok(pages.length >= 2, `expected >= 2 VPN tab pages, found ${pages.length}`);
});

test('⛔ every VPN tab page RENDERS NoAccess, not merely imports it', () => {
  // Mutation-verified: deleting the `{identityBlocked && (<NoAccess …` block
  // from either page turns this red. An import alone does NOT satisfy it — that
  // is exactly the state the device page shipped in.
  for (const file of vpnTabPages()) {
    const code = stripComments(fs.readFileSync(file, 'utf8'));
    const rel = path.relative(REPO, file);
    assert.match(code, /<NoAccess\b/, `${rel} must RENDER <NoAccess>, not just import it`);
    assert.match(
      code,
      /identityBlocked\s*&&/,
      `${rel} must render NoAccess gated on identityBlocked`
    );
  }
});

test('⛔ identityBlocked is computed from the capability AND the requested tab', () => {
  for (const file of vpnTabPages()) {
    const code = stripComments(fs.readFileSync(file, 'utf8'));
    const rel = path.relative(REPO, file);
    assert.match(
      code,
      /identityBlocked\s*=\s*!\s*canViewIdentity\s*&&/,
      `${rel} must fail closed: identityBlocked requires !canViewIdentity`
    );
  }
});

test('⛔ the identity tab FLAG is capability-gated, so the data read is refused too', () => {
  // The sharpest assertion here. On the device page the flag drove BOTH
  // `getVpnSessions()` and the render, so gating only the render would still
  // have fetched a live session list for somebody not entitled to it.
  // Mutation-verified: reverting to `tab === 'users'` turns this red.
  const keys = identityTabKeys();
  let checked = 0;

  for (const file of vpnTabPages()) {
    const code = stripComments(fs.readFileSync(file, 'utf8'));
    const rel = path.relative(REPO, file);

    for (const key of keys) {
      // Find a flag assignment comparing `tab` to this identity key, if the
      // page has one. A page may legitimately not reference every key.
      const re = new RegExp(`const\\s+(\\w+)\\s*=\\s*tab\\s*===\\s*['"]${key}['"]([^;]*);`);
      const m = code.match(re);
      if (!m) continue;
      checked += 1;
      assert.match(
        m[2],
        /&&\s*canViewIdentity/,
        `${rel}: the flag for identity tab "${key}" must include "&& canViewIdentity" — ` +
          'it gates the data read as well as the render'
      );
    }
  }

  assert.ok(checked > 0, 'no identity tab flag was inspected; the pattern has drifted');
});

test('⛔ EVERY reference to an identity tab is capability-gated, in either pattern', () => {
  // The two pages express the gate differently and both are legitimate:
  //   device: `const isUsers = tab === 'users' && canViewIdentity`  (flag)
  //   fleet:  `{canViewIdentity && tab === 'presence' && (…)}`      (inline)
  // The assertion above only reaches the flag form, so a regression on any ONE
  // of the fleet page's FOUR independently-gated identity tabs would pass it.
  // This checks the property both forms share: `canViewIdentity` must appear
  // within the same expression as the comparison.
  //
  // Mutation-verified: removing `canViewIdentity &&` from any single identity
  // tab on either page turns this red.
  const keys = identityTabKeys();
  let inspected = 0;

  for (const file of vpnTabPages()) {
    const code = stripComments(fs.readFileSync(file, 'utf8'));
    const rel = path.relative(REPO, file);

    for (const key of keys) {
      const re = new RegExp(`tab\\s*===\\s*['"]${key}['"]`, 'g');
      let m;
      while ((m = re.exec(code)) !== null) {
        inspected += 1;
        // Look at the surrounding expression, not the whole file: a mention of
        // canViewIdentity 200 lines away must not satisfy this.
        const from = Math.max(0, m.index - 60);
        const near = code.slice(from, m.index + m[0].length + 60);
        assert.match(
          near,
          /canViewIdentity/,
          `${rel}: "tab === '${key}'" is an identity tab and must be gated on ` +
            `canViewIdentity in the same expression. Found: ${JSON.stringify(near.trim())}`
        );
      }
    }
  }

  assert.ok(inspected > 0, 'no identity tab reference was inspected; the pattern has drifted');
});

test('⛔ the strip is still filtered too — both halves, not one', () => {
  // Belt and braces: the page-level refusal does not make hiding it optional.
  // A discoverable tab that then refuses is a worse experience and tells an
  // unentitled viewer that the data exists.
  for (const file of vpnTabPages()) {
    const code = stripComments(fs.readFileSync(file, 'utf8'));
    const rel = path.relative(REPO, file);
    assert.match(
      code,
      /visibleVpnTabs\s*\(/,
      `${rel} must still call visibleVpnTabs() to keep the tab out of the strip`
    );
  }
});
