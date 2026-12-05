// tests/navigationOverlap.test.js
//
// ONE DESTINATION, ONE NAVIGATION — roadmap 89d, closed in v2.244.14.
//
// ⛔ WHAT THIS CAUGHT, MEASURED ON THE RUNNING CONSOLE. On
// /compliance/controls the sidebar rendered Compliance -> Scores / **Controls**
// / Exceptions with Controls lit, and the PAGE rendered its own strip Cards /
// Compare firewalls / **Controls** / Exceptions with Controls lit as well. Two
// navigations claiming the same route, each telling the reader it was the thing
// that got them there, and the same two labels appearing twice on one screen.
// The Overview's own 7-tab strip added a third collision: 'Rules' beside the
// sidebar's 'Rule hygiene' and 'Fleet Health' beside 'Lifecycle & health', so a
// reader had no way to tell a fleet-wide SUMMARY from the page that owns it.
//
// ⛔ WHY IT NEEDED A TEST RATHER THAN A FIX. Nothing in this repository could
// compare the three navigations: tests/navigation.test.js knows the sidebar,
// tests/dashboardTabs.test.js knows the tab model, and neither knows the other
// exists. A label collision is invisible to both by construction, which is why
// it accumulated through three successive nav restructures.
//
// ⛔ EVERY HREF IS UNCHANGED BY THAT WORK and tests/navigation.test.js still
// asserts every historical destination is in the registry with a page behind
// it. This file is about LABELS and about which control owns which route.

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { stripComments } = require('./stripComments');

const REPO = path.join(__dirname, '..');
const { NAV_SECTIONS, SETTINGS_ITEM } = require('../lib/navRegistry');
const { DASHBOARD_TABS } = require('../lib/dashboardTabs');
const read = (p) => stripComments(fs.readFileSync(path.join(REPO, p), 'utf8'));

// ⛔ DESTINATIONS ONLY — a group HEADER is deliberately excluded, and that is a
// distinction rather than a loophole. CLAUDE.md: "A SECTION HEADER IS A BUTTON
// AND NAVIGATES NOWHERE"; it is a CATEGORY name whose landing page is its first
// child. So the Overview's 'Compliance' section and the sidebar's 'Compliance'
// disclosure are not two routes competing for one name — they are a section of
// the dashboard and a category of the product, and the review named only
// 'Rules' and 'Fleet Health' as duplicates for exactly that reason. Two
// DESTINATIONS sharing a name is the defect; a category sharing its domain's
// name is how categories work.
function sidebarDestinations() {
  const out = [];
  for (const s of NAV_SECTIONS) {
    if (s.items) for (const i of s.items) out.push(i.label);
    else out.push(s.label);
  }
  out.push(SETTINGS_ITEM.label);
  assert.ok(out.length > 20, `expected the whole sidebar, found ${out.length} destinations`);
  return out;
}

// Kept so a future change cannot quietly start comparing against nothing.
function sidebarGroups() {
  const out = NAV_SECTIONS.filter((s) => s.items).map((s) => s.group);
  assert.ok(out.length >= 5, `expected the sidebar groups, found ${out.length}`);
  return out;
}

// ⛔ 'Overview' is the ONE legitimate repeat: the sidebar entry and the tab are
// the same page (`/`), so sharing a name is correct rather than confusing. It
// is named here so a SECOND legitimate repeat has to be argued for in writing.
const SHARED_BY_DESIGN = new Set(['Overview']);

test('⛔ no Overview tab label is also a sidebar DESTINATION', () => {
  const sidebar = new Set(sidebarDestinations());
  const clashes = DASHBOARD_TABS
    .map((t) => t.label)
    .filter((l) => sidebar.has(l) && !SHARED_BY_DESIGN.has(l));
  assert.deepEqual(
    clashes, [],
    `these Overview section labels are also sidebar labels: ${clashes.join(', ')}. The ` +
      'Overview deliberately DUPLICATES widgets that live on a specialised page ("a landing ' +
      'page that makes you go hunting has failed at being a landing page"), so the ' +
      'duplication is intended and the shared NAME is what makes it unreadable — v2.244.14 ' +
      "renamed 'Rules' to 'Ruleset' and 'Fleet Health' to 'Fleet' for exactly this. Pick a " +
      'label the sidebar does not use, or add it to SHARED_BY_DESIGN with a reason.'
  );
});

// ⛔ THIS REPLACED A WORD-OVERLAP HEURISTIC THAT COULD NOT CATCH THE ONE PAIR
// ITS OWN COMMENT NAMED (v2.244.14). The first draft flagged a clash when the
// shared words were "most of both labels", so 'Fleet health' against
// 'Lifecycle & health' — the exact pair the review reported and the exact pair
// the comment cited as what it ruled out — shared one word of two each way and
// passed. Found by mutation. A guard whose prose claims more than its
// arithmetic is the shape this repo names most often, so the claim is now as
// narrow as the check: the FINAL NOUN is what a label is read as, and two
// navigations may not end in the same one.
test('⛔ no Overview tab label ends in the same noun as a sidebar destination', () => {
  const lastWord = (s) => s.toLowerCase().replace(/[^a-z0-9 ]/g, ' ').trim().split(/\s+/).pop();
  const byNoun = new Map();
  for (const l of sidebarDestinations()) {
    if (SHARED_BY_DESIGN.has(l)) continue;
    byNoun.set(lastWord(l), l);
  }
  const clashes = [];
  for (const t of DASHBOARD_TABS) {
    if (SHARED_BY_DESIGN.has(t.label)) continue;
    const noun = lastWord(t.label);
    if (byNoun.has(noun)) clashes.push(`Overview "${t.label}" ends in "${noun}", like sidebar "${byNoun.get(noun)}"`);
  }
  assert.deepEqual(
    clashes, [],
    `these read as the same destination:\n  ${clashes.join('\n  ')}\n` +
      "This is what ruled out 'Fleet health' as a replacement for 'Fleet Health' — it still " +
      "ends in the same noun as 'Lifecycle & health' — and 'Device health', which ends in " +
      "the same noun as 'Data health', a page about SecVault's COLLECTION rather than the " +
      'firewalls. One word apart is how somebody reads our gap as their fault.'
  );
});

// ⛔ READ FROM SOURCE, NOT require()d. The component is JSX in an ESM file, so
// `node:test` cannot load it — the same reason tests/coverageRegisterView.test.js
// scans text. The array is a plain literal, which is what makes that safe here.
function complianceViews() {
  const src = read('components/compliance/ComplianceViewToggle.js');
  const m = /const VIEWS = \[([\s\S]*?)\];/.exec(src);
  assert.ok(m, 'expected a "const VIEWS = [ ... ];" literal in ComplianceViewToggle.js');
  const out = [...m[1].matchAll(/\{\s*key:\s*'([^']+)',\s*href:\s*'([^']+)',\s*label:\s*'([^']+)'\s*\}/g)]
    .map(([, key, href, label]) => ({ key, href, label }));
  assert.ok(out.length >= 2, `parsed ${out.length} views from the literal; expected at least 2`);
  return out;
}

test('⛔ the compliance strip is a VIEW toggle: one route, one query param', () => {
  const COMPLIANCE_VIEWS = complianceViews();
  const paths = new Set(COMPLIANCE_VIEWS.map((v) => v.href.split('?')[0]));
  assert.deepEqual(
    [...paths], ['/compliance'],
    `the strip names more than one route: ${[...paths].join(', ')}. A control that mixes two ` +
      'renderings of ONE route with links to OTHER routes is doing the sidebar\'s job as ' +
      'well as its own, which is how Controls and Exceptions came to be lit in two places ' +
      'at once. Every entry here must differ only in its ?view= value.'
  );
  for (const v of COMPLIANCE_VIEWS) {
    assert.match(v.href, /^\/compliance\?view=[a-z]+$/, `"${v.href}" is not a ?view= of /compliance`);
  }
});

test('⛔ no compliance VIEW label is also a sidebar destination or group', () => {
  const COMPLIANCE_VIEWS = complianceViews();
  const sidebar = new Set([...sidebarDestinations(), ...sidebarGroups()]);
  const clashes = COMPLIANCE_VIEWS.map((v) => v.label).filter((l) => sidebar.has(l));
  assert.deepEqual(
    clashes, [],
    `these view labels are also sidebar destinations: ${clashes.join(', ')} — the exact ` +
      'double-navigation 89d closed.'
  );
});

test('⛔ a route the sidebar owns does not ALSO mount the view toggle', () => {
  // The three routes that used to carry it, and the one that still should.
  const owned = [
    'app/(dashboard)/compliance/controls/page.js',
    'app/(dashboard)/compliance/controls/[slug]/page.js',
    'app/(dashboard)/compliance/exceptions/page.js',
  ];
  for (const p of owned) {
    const src = read(p);
    assert.equal(
      /ComplianceViewToggle/.test(src), false,
      `${p} mounts the view toggle. This route is a sidebar destination in the Compliance ` +
        'group, so mounting the toggle puts it in two navigations at once — and the toggle ' +
        'has nothing to offer it, because it only switches ?view= on /compliance.'
    );
  }
  // ⛔ AN IMPORT AND A RENDER, CHECKED SEPARATELY. The first draft asserted
  // /ComplianceViewToggle/ and so was satisfied by the import line: replacing
  // every `<ComplianceViewToggle .../>` with `<div />` left this GREEN, which is
  // the `useFocusTrap` trap CLAUDE.md already records — an identifier that
  // appears is not a thing that runs. Found by mutation.
  const landing = read('app/(dashboard)/compliance/page.js');
  assert.match(
    landing, /^import ComplianceViewToggle from/m,
    '/compliance does not import the view toggle'
  );
  const mounts = (landing.match(/<ComplianceViewToggle\b/g) || []).length;
  assert.ok(
    mounts >= 1,
    '/compliance imports the view toggle but never RENDERS it, so its two ?view= renderings ' +
      'have no control at all — the toggle is the only way to reach "Compare firewalls".'
  );
});

test('⛔ and losing the toggle does not strand those routes: each keeps a breadcrumb', () => {
  // ⛔ THIS IS THE HALF THAT MAKES THE REMOVAL SAFE, so it is asserted rather
  // than assumed. PageHeader's `eyebrow` renders above the h1, which is the
  // drawer-width answer: below 1024px the sidebar is off-canvas, so a page with
  // neither a strip nor a breadcrumb would have no visible way back.
  for (const p of [
    'app/(dashboard)/compliance/controls/page.js',
    'app/(dashboard)/compliance/controls/[slug]/page.js',
    'app/(dashboard)/compliance/exceptions/page.js',
  ]) {
    const src = read(p);
    const eyebrows = [...src.matchAll(/eyebrow=\{<Link href="(\/compliance[^"]*)">/g)].map((m) => m[1]);
    assert.ok(
      eyebrows.length > 0,
      `${p} has no breadcrumb eyebrow. With the view toggle gone it would have no in-page ` +
        'route back to /compliance at drawer width.'
    );
    // Every PageHeader on the page needs one, not just the happy path — the
    // control-detail route renders a DIFFERENT header on its unknown-slug
    // branch, which is precisely the branch somebody arrives on from a stale link.
    const headers = (src.match(/<PageHeader/g) || []).length;
    assert.equal(
      eyebrows.length, headers,
      `${p} renders ${headers} PageHeader(s) but only ${eyebrows.length} carry a breadcrumb — ` +
        'the branch without one is reachable and has no way back.'
    );
  }
});

test('⛔ the Overview tab KEYS are untouched, because they are URL values', () => {
  // The labels moved in v2.244.14; the keys are a public contract (?tab=) and
  // every bookmark, ticket link and already-sent notification depends on them.
  assert.deepEqual(
    DASHBOARD_TABS.map((t) => t.key),
    ['overview', 'security', 'rules', 'compliance', 'traffic', 'fleet', 'server'],
    'an Overview tab key changed. lib/dashboardTabs.js own contract: "key is a URL value ... ' +
      'treat these as a public contract: add and deprecate, don\'t rename in place."'
  );
});

// ════════════════════════════════════════════════════════════════════════════
// SETTINGS IS PINNED, AND "PINNED" MEANS OUTSIDE THE THING THAT SCROLLS
// ════════════════════════════════════════════════════════════════════════════
//
// ⛔ MEASURED IN A REAL BROWSER BEFORE AND AFTER (v2.244.14). `.sv-nav` was
// both the scroller and Settings' parent, pinned with `margin-top: auto` — and
// an auto margin has no slack to take once its box overflows. Four of the seven
// groups open at 1440x900: the scroller overflowed by 328px and the old shape,
// reproduced in the live DOM, put Settings at y=1088-1148, i.e. **248px below
// the fold**. The review reported exactly this. At RAIL width it was worse and
// older: every destination renders flat there, so 21 rows overflow a 760px-tall
// window by 135px with no group open at all.
// ⛔ THE FIX IS STRUCTURAL, so the guard is too: no number here can express it,
// and a screenshot test would pin a layout rather than the property.

test('⛔ the nav landmark does not scroll — an inner element does', () => {
  const css = fs.readFileSync(path.join(REPO, 'app/globals.css'), 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '');
  const rule = (sel) => {
    const m = new RegExp(`\\${sel}\\s*\\{([^}]*)\\}`).exec(css);
    assert.ok(m, `expected a "${sel} { ... }" rule`);
    return m[1];
  };
  assert.equal(
    /overflow(-y)?:\s*(auto|scroll)/.test(rule('.sv-nav')), false,
    '.sv-nav scrolls again. While it does, anything it contains scrolls with it — which is ' +
      'how the pinned Settings row ended up 248px below the fold with four groups open.'
  );
  assert.match(
    rule('.sv-nav-scroll'), /overflow-y:\s*auto/,
    '.sv-nav-scroll is not the scroller, so nothing is: the sidebar will clip instead.'
  );
  assert.match(
    rule('.sv-nav-scroll'), /flex:\s*1/,
    '.sv-nav-scroll must take the slack, or the pinned row does not reach the bottom.'
  );
  assert.equal(
    /margin-top:\s*auto/.test(rule('.sv-nav-group-pinned')), false,
    'the pinned row is back on `margin-top: auto`. That only reaches the bottom while the ' +
      'content FITS, which is the whole defect — it is a sibling of a flex:1 scroller now.'
  );
});

test('⛔ and the Settings row really is outside the scroller in the markup', () => {
  const src = read('components/layout/Sidebar.js');
  const open = src.indexOf('className="sv-nav-scroll"');
  assert.notEqual(open, -1, 'Sidebar.js no longer renders a .sv-nav-scroll element');
  const pinned = src.indexOf('sv-nav-group-pinned');
  assert.notEqual(pinned, -1, 'Sidebar.js no longer renders the pinned Settings group');

  // Walk <div>/</div> from the scroller's tag to find where it closes. A CSS
  // rule cannot say which ELEMENT contains which, and that is the half that
  // broke: the stylesheet was right and the nesting was wrong.
  let i = src.lastIndexOf('<div', open);
  let depth = 0;
  let close = -1;
  const tag = /<div\b|<\/div>/g;
  tag.lastIndex = i;
  let m;
  while ((m = tag.exec(src))) {
    depth += m[0] === '</div>' ? -1 : 1;
    if (depth === 0) { close = m.index; break; }
  }
  assert.notEqual(close, -1, 'could not find where the .sv-nav-scroll element closes');
  assert.ok(
    pinned > close,
    'the pinned Settings group is INSIDE .sv-nav-scroll, so it scrolls with the list. ' +
      '"Pinned" has to mean outside the scrolling element; inside it, it is just the last row.'
  );
});
