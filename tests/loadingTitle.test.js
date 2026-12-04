'use strict';

// ⛔ THE LOADING FALLBACK MUST NAME THE PAGE IT IS WAITING FOR, OR SAY NOTHING.
//
// `app/(dashboard)/loading.js` replaces everything below the shared layout, so
// for the seconds a slow page is querying the operator sees a bare spinner with
// the title, subtitle and filter bar all gone. Reported by an outside review of
// the running console (roadmap row 89c): "nothing on screen confirmed the click
// landed". The wait is real and already measured — `/work` awaits
// `evaluateSegmentation()` before rendering a byte, which CLAUDE.md records at
// 9.8s cold over 1,803 rules and a 65-day evidence window.
//
// ⛔ THE RISK THE FIX INTRODUCES IS A TITLE THAT IS WRONG, WHICH IS WORSE THAN
// NONE. The reader has nothing else on screen to correct it, and v2.220.0's rule
// is that the page you land on is named the same as the link you clicked. So
// this file checks the fallback's title against THE PAGE'S OWN `PageHeader`
// title parsed out of its source — not against the registry it is derived from,
// which would only prove the derivation is self-consistent.
//
// ⛔ AND IT CHECKS THE REFUSAL SIDE TOO. A device sub-page's h1 is the
// FIREWALL'S NAME, so the prefix ranking the sidebar uses would answer
// "Firewalls" there; `loadingTitleFor` must return null for anything it cannot
// name exactly. A one-ended guard would pass a version of this that guesses.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const {
  NAV_SECTIONS,
  SETTINGS_ITEM,
  NAV,
  loadingTitleFor,
  LOADING_TITLE_EXCEPTIONS,
} = require('../lib/navRegistry');
// ⛔ THE SHARED STRIPPER, never a local pair of regexes. Rolling one's own gets
// the ORDER wrong — block-before-line lets a `/*` inside a `//` comment open a
// phantom block that eats real code, which `tests/stripOrder.test.js` records
// at 52,339 characters discarded across 17 files. This file's first draft did
// exactly that and that guard caught it.
const { stripComments } = require('./stripComments');

const REPO = path.join(__dirname, '..');
const LOADING_FILE = path.join(REPO, 'app', '(dashboard)', 'loading.js');

// Same decoding as tests/pageTitles.test.js, and for the same reason: a JSX
// title is written `&amp;` where the registry holds a literal `&`.
const decode = (s) => String(s)
  .replace(/&amp;/g, '&')
  .replace(/&mdash;/g, '—')
  .replace(/&rsquo;/g, '’')
  .trim();

function leaves() {
  const out = [];
  for (const s of NAV_SECTIONS) {
    if (s.group) out.push(...s.items);
    else out.push(s);
  }
  out.push(SETTINGS_ITEM);
  return out;
}

function pageFileOf(href) {
  return path.join(REPO, 'app', '(dashboard)', href === '/' ? '' : href.slice(1), 'page.js');
}

// The FIRST PageHeader title in the page source, exactly as
// tests/pageTitles.test.js reads it — one parser, so the two guards cannot
// disagree about what a page's title is.
function pageTitleOf(href) {
  const file = pageFileOf(href);
  if (!fs.existsSync(file)) return null;
  const src = fs.readFileSync(file, 'utf8');
  const m = src.match(/<PageHeader[\s\S]{0,300}?title=(?:"([^"]+)"|\{`([^`]+)`\}|\{'([^']+)'\})/);
  return m ? decode(m[1] || m[2] || m[3]) : null;
}

describe('the loading fallback names the page it is waiting for', () => {
  for (const leaf of leaves()) {
    const real = pageTitleOf(leaf.href);
    // A destination whose header is built elsewhere has no static title to
    // compare; tests/pageTitles.test.js already owns that case.
    if (real === null) continue;
    it(`${leaf.href} shows "${real}"`, () => {
      assert.equal(
        loadingTitleFor(leaf.href),
        real,
        `the loading boundary would name ${leaf.href} differently from the page itself`
      );
    });
  }

  it('⛔ /work is covered, because it is the destination this exists for', () => {
    // Its leaf label is "Queue" and its h1 is "Work queue", so it is the one
    // destination where reading the registry naively gives the wrong answer —
    // and the slowest page in the product. A guard that skipped it would leave
    // the whole feature unverified where it matters most.
    assert.equal(loadingTitleFor('/work'), 'Work queue');
    assert.equal(pageTitleOf('/work'), 'Work queue');
  });

  it('⛔ the Overview shows no title rather than a name it never renders', () => {
    // It opens with its three questions, not a name (v2.218.0). Printing
    // "Overview" here would be replaced by no visible title on arrival.
    assert.equal(loadingTitleFor('/'), null);
  });
});

describe('it refuses to guess rather than naming an ancestor', () => {
  // ⛔ The h1 on every one of these is the FIREWALL'S NAME, which no fallback
  // can know. The sidebar's own resolver answers "Firewalls" for all of them by
  // design; using it here would print one name and land on another.
  for (const p of [
    '/devices/abc-123',
    '/devices/abc-123/rules',
    '/devices/abc-123/analysis',
    '/compliance/abc-123',
    '/compliance/controls/rule-no-any-any-allow',
    '/indicators/abc-123',
  ]) {
    it(`${p} gets no title`, () => {
      assert.equal(loadingTitleFor(p), null);
    });
  }

  it('an unknown path, a non-string and an empty path get no title', () => {
    assert.equal(loadingTitleFor('/nope'), null);
    assert.equal(loadingTitleFor(undefined), null);
    assert.equal(loadingTitleFor(null), null);
    assert.equal(loadingTitleFor(''), null);
    assert.equal(loadingTitleFor('/devices/'), 'Firewalls'); // a trailing slash is the same place
    assert.equal(loadingTitleFor('/devices?sort=name'), 'Firewalls');
  });

  it('⛔ a path that merely STARTS with a destination is not that destination', () => {
    // `/devicesomething` shares a prefix with `/devices` and is a different
    // route. A `startsWith` implementation would name it "Firewalls".
    assert.equal(loadingTitleFor('/devicesomething'), null);
    assert.equal(loadingTitleFor('/compliance-x'), null);
  });
});

describe('the exception list stays a list of exceptions', () => {
  it('⛔ every exception still names a real destination', () => {
    const hrefs = new Set(NAV.map((it) => it.href));
    for (const href of Object.keys(LOADING_TITLE_EXCEPTIONS)) {
      assert.ok(hrefs.has(href), `exception for ${href} no longer matches any nav entry`);
    }
  });

  it('⛔ it has not grown into a second copy of every page title', () => {
    // Each entry is a destination whose title is NOT derived from the registry,
    // so each is a thing that can drift. Two is the number that have a reason.
    assert.ok(
      Object.keys(LOADING_TITLE_EXCEPTIONS).length <= 2,
      'an exception is a hand-written page title; derive it instead'
    );
  });
});

// ⛔ WHAT THIS SECTION CAN AND CANNOT PROVE — READ IT BEFORE TRUSTING IT.
//
// Everything above is behavioural: `loadingTitleFor` is pure and is exercised
// against the real page titles. Everything below is a SOURCE SCAN of the
// boundary's wiring, and a source scan is exactly what failed here once already.
//
// ⛔ THE FIRST IMPLEMENTATION WAS A SERVER COMPONENT TAKING THE PATHNAME FROM
// MIDDLEWARE'S FORWARDED HEADER — the mechanism app/(dashboard)/layout.js uses
// for the device-scope refusal — AND IT RENDERED NO TITLE AT ALL. Probed against
// a running build with a 4s delay on two pages: the spinner appeared and
// `document.querySelector('h1')` was null through the whole wait, on a hard load
// and on three client navigations. `headers()` did not throw and nothing was
// logged; the header is simply absent from whatever request renders this
// fallback. **This file was GREEN over that no-op**, because it asserted the
// mechanism and no unit test in this suite can render a Suspense fallback.
//
// So the scan below pins that the wiring does not quietly disappear, and the
// thing that proves the feature WORKS is the live probe — a built app, a running
// server and a browser, which is `npm run smoke` territory, not this file's.
// Stated rather than implied, the way roadmap 89h states the same limit for its
// three `title` attributes.
describe('the boundary reads that one source and renders a real heading', () => {
  const src = fs.readFileSync(LOADING_FILE, 'utf8');
  // ⛔ Comments stripped FIRST. This file's own header explains the mechanism at
  // length, so a raw scan would be satisfied by the prose explaining it — the
  // trap tests/emptyState.test.js, tests/deviceScopeCoverage.test.js and
  // tests/buttonContrast.test.js each record in their own history.
  const code = stripComments(src);

  it('⛔ it calls loadingTitleFor, not just imports it', () => {
    // A mention satisfies an import check; the defect this guard exists for is
    // a boundary that imports the resolver and renders a hardcoded string.
    assert.match(code, /import\s*\{[^}]*loadingTitleFor[^}]*\}\s*from/);
    assert.match(code, /loadingTitleFor\s*\(/);
  });

  it('⛔ the pathname comes from usePathname, the signal that was MEASURED to work', () => {
    // `location.pathname` is already the target route while the fallback is up,
    // because Next updates the URL before the server responds — measured in the
    // same probe that falsified the header approach. The forwarded header must
    // NOT come back here: it reads as more correct and renders nothing.
    assert.match(code, /'use client'/);
    assert.match(code, /usePathname/);
    assert.match(code, /loadingTitleFor\s*\(\s*usePathname\s*\(\s*\)\s*\)/);
    assert.doesNotMatch(code, /PATHNAME_HEADER/);
  });

  it('⛔ the title is an h1, not a styled div', () => {
    // The defect v2.223.1 fixed on thirty pages, which it would be easy to
    // reintroduce here because the pixels are identical either way.
    assert.match(code, /<h1[^>]*className="page-title"/);
  });

  it('⛔ it renders no title when there is none, rather than an empty heading', () => {
    // An `<h1></h1>` on the Overview and every device page would put an empty
    // entry in the document outline — decorative markup that looks like a fix.
    assert.match(code, /\{title\s*&&/);
  });

  it('⛔ the wait is announced, not only drawn', () => {
    assert.match(code, /aria-live=/);
  });

  it('⛔ it still refuses a content-shaped skeleton', () => {
    // The refusal that predates this change: a grid of grey bars pre-announces
    // rows that may never arrive. Checked against the CODE, so the header
    // paragraph explaining the refusal cannot satisfy it.
    assert.doesNotMatch(code, /skeleton/i);
  });
});
