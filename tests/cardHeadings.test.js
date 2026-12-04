'use strict';

// ⛔ A CARD TITLE THAT LOOKS AND READS LIKE A HEADING MUST BE ONE.
//
// v2.215.0 gave card titles the right TREATMENT — 18px/600 on --text-primary,
// replacing a 12px uppercase LABEL treatment that rendered the title smaller and
// fainter than the body text under it — and left them the wrong ELEMENT. So
// every card in the product was a styled `<div>` and none of it reached the
// document outline: a device page several screens long had one `h1` and nothing
// to jump through, and "go to next heading" walked past every section.
//
// ⛔ EXACTLY THE DEFECT v2.223.1 FIXED FOR `PageHeader` ACROSS THIRTY PAGES, ONE
// LEVEL DOWN — and invisible for the same reason: the rendered pixels are
// identical either way, so only reading the MARKUP finds it. Reported by an
// outside review of the running console (roadmap 89i).
//
// ⛔ WHAT THIS FILE PINS, AND WHY EACH HALF IS NEEDED:
//   · the shared component emits a heading and never a div — the one definition;
//   · `h1` is not in its set, because the page owns the only h1;
//   · an unrecognised level falls back to a HEADING, not to a div, so the
//     failure direction is a debatable level rather than no heading at all;
//   · every card reachable from a route whose `h1` is the FIREWALL'S NAME passes
//     `h3`, and that set is DERIVED by walking imports rather than listed, so a
//     card added to a device page later cannot quietly default to `h2`;
//   · the hand-rolled bypasses that still exist are a RATCHET that can only
//     shrink, so the next one added fails the build.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { stripComments } = require('./stripComments');

const ROOT = path.join(__dirname, '..');
const CARD = path.join(ROOT, 'components', 'ui', 'Card.js');

function walkJs(dir) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name.startsWith('.')) continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...walkJs(p));
    else if (e.name.endsWith('.js')) out.push(p);
  }
  return out;
}

const SOURCES = [
  ...walkJs(path.join(ROOT, 'components')),
  ...walkJs(path.join(ROOT, 'app')),
];

const rel = (p) => path.relative(ROOT, p).replace(/\\/g, '/');

describe('the shared card title is a real heading', () => {
  const code = stripComments(fs.readFileSync(CARD, 'utf8'));

  it('⛔ CardTitle renders a heading element, never a div', () => {
    const body = code.slice(code.indexOf('export function CardTitle'));
    assert.match(body, /<Title\b/, 'CardTitle must render a resolved heading tag');
    assert.doesNotMatch(
      body.slice(0, body.indexOf('export function CardBody')),
      /<div\b/,
      'CardTitle is back to a div — the defect this guard exists for'
    );
  });

  it('⛔ h1 is NOT an allowed level: the page owns the only h1', () => {
    assert.match(code, /CARD_HEADING_LEVELS\s*=\s*new Set\(\[([^\]]*)\]\)/);
    const set = code.match(/CARD_HEADING_LEVELS\s*=\s*new Set\(\[([^\]]*)\]\)/)[1];
    assert.ok(/'h2'/.test(set), 'h2 must be allowed');
    assert.ok(!/'h1'/.test(set), 'an h1 here would be a second heading source on the page');
  });

  it('⛔ an unrecognised level falls back to a heading, not to a div', () => {
    // The div is the defect, so the failure direction must stay a heading.
    assert.match(code, /CARD_HEADING_LEVELS\.has\(titleAs\)\s*\?\s*titleAs\s*:\s*'h[2-4]'/);
  });

  it('⛔ no call site asks for a level the component will silently reject', () => {
    const offenders = [];
    for (const f of SOURCES) {
      const src = stripComments(fs.readFileSync(f, 'utf8'));
      for (const m of src.matchAll(/<CardTitle[^>]*titleAs=["{]([^"}\s/>]*)/g)) {
        const v = m[1].replace(/['"]/g, '');
        // A threaded prop (titleAs={titleAs}) is resolved by the parent.
        if (v === 'titleAs' || v === '') continue;
        if (!['h2', 'h3', 'h4'].includes(v)) offenders.push(`${rel(f)}: ${v}`);
      }
    }
    assert.deepEqual(offenders, [], 'these would fall back to h2 with no warning');
  });
});

// ── The device-route rule, DERIVED rather than listed ──────────────────────
//
// On the six per-device routes and on /compliance/[deviceId], DeviceContextHeader's
// `h1` is the FIREWALL'S NAME and PageHeader is already demoted to `h2` for the
// view. A card there is a subsection of the view, so it is an `h3`. Hardcoding
// the file list would go stale the first time a card is added; walking the
// imports cannot.
describe('a card on a firewall-titled route is an h3', () => {
  // ⛔ DERIVED, NOT LISTED, AND THE HARDCODED VERSION WAS WRONG ON ITS FIRST
  // RUN. It included `/compliance/[deviceId]`, reasoning that a page titled
  // "Compliance — <firewall>" is firewall-titled — but that route does NOT
  // mount DeviceContextHeader: its PageHeader is a plain h1. Requiring h3 there
  // produced h1 → h3 on the live page, a SKIPPED LEVEL, which is the same class
  // of defect as a missing heading. Caught by rendering, not by this file.
  // ⛔ The condition that matters is "does this page mount the component that
  // owns the h1", so that is what is tested for. A page cannot be added to or
  // removed from the set by editing a list.
  const DEVICE_ROUTES = walkJs(path.join(ROOT, 'app'))
    .filter((p) => path.basename(p) === 'page.js')
    .filter((p) => /DeviceContextHeader/.test(fs.readFileSync(p, 'utf8')));

  it('⛔ the derivation still finds the firewall-titled routes', () => {
    // If DeviceContextHeader is renamed or its h1 moves, this set empties and
    // every assertion below would pass over nothing.
    assert.ok(
      DEVICE_ROUTES.length >= 6,
      `only ${DEVICE_ROUTES.length} routes mount DeviceContextHeader; re-derive this rule`
    );
  });

  function resolveImport(fromFile, spec) {
    if (!spec.startsWith('.')) return null;
    const base = path.normalize(path.join(path.dirname(fromFile), spec));
    for (const cand of [base, `${base}.js`, path.join(base, 'index.js')]) {
      if (fs.existsSync(cand) && fs.statSync(cand).isFile()) return cand;
    }
    return null;
  }

  function reachable(entries, maxDepth = 3) {
    const seen = new Set();
    let frontier = entries.map((f) => [f, 0]);
    while (frontier.length) {
      const [f, d] = frontier.pop();
      if (seen.has(f) || d > maxDepth) continue;
      seen.add(f);
      const src = fs.readFileSync(f, 'utf8');
      for (const m of src.matchAll(/from\s+'([^']+)'/g)) {
        const t = resolveImport(f, m[1]);
        if (t && !seen.has(t) && !/\/lib\//.test(t)) frontier.push([t, d + 1]);
      }
    }
    return [...seen];
  }

  it('⛔ no card reachable from a device route defaults to h2', () => {
    const offenders = [];
    for (const f of reachable(DEVICE_ROUTES)) {
      const src = stripComments(fs.readFileSync(f, 'utf8'));
      for (const m of src.matchAll(/<CardTitle([^>]*)>/g)) {
        const attrs = m[1];
        if (!/titleAs=/.test(attrs)) offenders.push(`${rel(f)} — <CardTitle${attrs}>`);
      }
    }
    assert.deepEqual(
      offenders,
      [],
      'a card on a firewall-titled page must pass titleAs="h3" (or thread it); '
      + 'defaulting to h2 makes it a sibling of the view heading instead of a child'
    );
  });

  it('⛔ a dual-host panel threads the level rather than hardcoding it', () => {
    // WebActivityPanel is mounted on the Overview (h2) AND under /devices/[id]
    // (h3). A hardcoded level is wrong on one of the two, and which one is not
    // something the panel can know.
    const p = path.join(ROOT, 'components', 'traffic', 'WebActivityPanel.js');
    const src = stripComments(fs.readFileSync(p, 'utf8'));
    assert.match(src, /function WebActivityPanel\(\{[^}]*titleAs/, 'must accept the level');
    assert.match(src, /<CardTitle[^>]*titleAs=\{titleAs\}/, 'and pass it through');
  });
});

// ── The bypasses, as a ratchet ─────────────────────────────────────────────
describe('hand-rolled card headings can only shrink', () => {
  // ⛔ A RATCHET, NOT A PASS. These render the card-title CLASS on a div
  // directly, going round the shared component, so they are still outside the
  // document outline. The number may fall and may never rise: the next one
  // added fails the build, which is what stops this class of defect coming back
  // one file at a time. Measured 2026-12-04.
  const BYPASS_CEILING = 6;

  it(`⛔ at most ${BYPASS_CEILING} divs still carry a card-title class directly`, () => {
    const found = [];
    for (const f of SOURCES) {
      if (rel(f) === 'components/ui/Card.js') continue;
      const src = stripComments(fs.readFileSync(f, 'utf8'));
      for (const m of src.matchAll(/<div[^>]*className=["'`][^"'`]*card-title[^"'`]*["'`]/g)) {
        found.push(`${rel(f)} — ${m[0].slice(0, 60)}`);
      }
    }
    assert.ok(
      found.length <= BYPASS_CEILING,
      `${found.length} bypasses, ceiling ${BYPASS_CEILING}:\n  ${found.join('\n  ')}`
    );
  });
});
