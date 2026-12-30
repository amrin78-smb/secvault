#!/usr/bin/env node
'use strict';
//
// scripts/smoke.js — does every page actually RENDER?
//
// ⛔ THE GAP THIS FILLS, IN ONE INCIDENT. v2.120.0 shipped a blank /reports
// page. 2,399 tests passed. The build was clean. The deploy verified. The cause
// was a `builder` FUNCTION passed from a server component to a client one,
// which React refuses to serialise — and in a production build Next withholds
// the message "to avoid leaking sensitive details", so the browser shows a bare
// digest. Nothing in the suite could observe it, because nothing in the suite
// renders a page:
//
//   tests/jsxSyntax.test.js     parses every file — syntax only, never runs one
//   tests/moduleLoad.test.js    require()s lib/ and services/ — EXCLUDES app/
//   tests/importIntegrity.test.js  scans for a mentioned-but-unimported name
//   tests/reportRoute.test.js   regex-asserts clientSafe() — /reports ONLY
//
// Every dashboard page is `dynamic = 'force-dynamic'`, so `next build` never
// evaluates one. The same structural blindness produced the v2.86.1 outage (a
// wrong column name, digest 539791548) where "the only real gate was loading
// the page". This loads the pages.
//
// ⛔ IT IS NOT PART OF `npm test` AND MUST NOT BE. It needs a built app, a
// running server and a database. A test that silently skips when it cannot
// reach one is the guard-that-cannot-fire pattern this codebase treats as worse
// than no guard — so this FAILS LOUDLY when it cannot connect, and lives behind
// its own `npm run smoke`.
//
// Usage:
//   npm run smoke                       (defaults to https://127.0.0.1:3010)
//   SMOKE_URL=https://192.168.7.69:3010 SMOKE_USER=admin SMOKE_PASS=… npm run smoke
//
// Exit code 0 = every page rendered. Non-zero = at least one did not.

const BASE = (process.env.SMOKE_URL || 'https://127.0.0.1:3010').replace(/\/+$/, '');
const USER = process.env.SMOKE_USER || 'admin';
const PASS = process.env.SMOKE_PASS || '';
const TIMEOUT_MS = Number(process.env.SMOKE_TIMEOUT_MS || 30000);

// ⛔ SELF-SIGNED CERTIFICATES ARE ACCEPTED ONLY FOR A LOCAL TARGET, and only
// deliberately. SecVault mints its own certificate at install, so a local sweep
// cannot verify it — but silently disabling verification for ANY url would make
// this script a convenient way to talk to an impostor. A remote host needs
// SMOKE_INSECURE=1 typed by a human who meant it.
const isLocal = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:|$|\/)/i.test(BASE);
if (BASE.startsWith('https://') && (isLocal || process.env.SMOKE_INSECURE === '1')) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
}

// ─── the route table ────────────────────────────────────────────────────────
//
// ⛔ A MARKER MUST NOT BE A NAV LABEL. components/layout/Sidebar.js renders
// "Overview, Work queue, Alerts, Log search, Reports, Firewalls, Topology,
// Lifecycle, Vulnerabilities, Exposure, Segmentation, Applications, Rule
// hygiene, Compliance, VPN & identity, Settings" into EVERY dashboard page from
// the shared layout. A marker equal to any of those would be satisfied by a
// rendered shell around an empty page — which is precisely the failure being
// hunted. Page SUBTITLES are unique; titles frequently are not.
//
// `markers` is an OR: any one present counts. Several pages have more than one
// legitimate branch (an empty-state and a populated one) and both are a
// successful render.
//
// `alsoMarkers` is an AND: every one must be present. Use it when a page renders
// two INDEPENDENT sections, because adding to `markers` can only ever make a
// page easier to pass — the old marker satisfies the OR while the new section is
// blank.
//
// ⛔ NAV_LABELS IS NOT DECORATION -- tests/smokeHarness.test.js asserts that no
// marker in the table below equals one of these. The first draft of this file
// declared the list, wrote the warning above it, and then never used it, which
// would have let the next person add `markers: ['Compliance']` and get a green
// sweep from a blank page wrapped in a working sidebar.
// ⛔ DERIVED FROM THE REGISTRY, NOT A SECOND COPY. This was a hardcoded list,
// and v2.220.0's nav renames made it STALE THE MOMENT THEY LANDED: it still
// said 'Topology', 'Segmentation' and 'Coverage' while the sidebar had moved
// to 'Topology & paths', 'Intent' and 'Data health'. So the guard was
// protecting against three labels that no longer render and failing to protect
// against the three that do — a guard that cannot fire, in the file whose own
// comment explains why this guard exists. Reading lib/navRegistry.js means a
// future rename cannot do it again.
const { NAV_SECTIONS } = require('../lib/navRegistry');
const NAV_LABELS = (() => {
  const out = new Set();
  for (const s of NAV_SECTIONS) {
    if (s.group) { out.add(s.group); for (const i of s.items) out.add(i.label); }
    else out.add(s.label);
  }
  // Rendered by the shell outside the nav registry.
  out.add('Settings');
  return [...out];
})();

const STATIC_ROUTES = [
  { path: '/login', anon: true, markers: ['Firewall security posture, in one place.'] },
  // ⛔ `Overview sections` WAS A SECOND OR-BRANCH SATISFIED BY PAGE CHROME. It
  // is the TabBar's `ariaLabel`, so it renders from the tab strip whether or
  // not the body beneath it does — "a tab LABEL would be satisfied by the tab
  // bar around a dead body", which this file's own comment forbids. The
  // Overview's body is `{tab === 'overview' && (<div className="dashboard-widget-grid">
  // …six widgets…)}` and none of the six contributed a marker, so an empty
  // body still went green. `Ruleset overview` is one of those widgets' own
  // CardTitles, and it is an AND so it cannot be satisfied by the chrome.
  // ⛔ `altMarkers` BECAUSE A FRESH INSTALL RENDERS A DIFFERENT PAGE HERE, AND
  // THIS CHECK FAILED ON EVERY ONE OF THEM. With no firewall in the inventory
  // `app/(dashboard)/page.js` returns `FirstRun()` INSTEAD of the dashboard --
  // deliberately, so a new install reads as empty rather than broken. Neither
  // `Security Score` nor `Ruleset overview` can exist in that state, so the
  // sweep reported the blank-page shape for a page working exactly as designed,
  // ⛔ AND THE MARKER IS A STATIC SENTENCE, NOT THE HEADING. The heading reads
  // `Welcome to {PRODUCT_NAME}` in JSX, and React SERIALISES AN INTERPOLATION
  // BOUNDARY AS `<!-- -->`: the bytes on the wire are `Welcome to <!-- -->SecVault`,
  // so the obvious marker `Welcome to SecVault` can NEVER match. The first fix used
  // it and the sweep still reported 24/25 -- a marker verified against the SOURCE
  // instead of against the RESPONSE. Every marker here must be checked against real
  // captured HTML; this one was.
  // and `Update-SecVault.ps1` then refused to report the deploy successful. A
  // gate that cries wolf on every first deploy is one an operator learns to
  // ignore. Measured on a genuine fresh install: 200, 48,746 bytes, welcome screen.
  { path: '/', markers: ['Security Score'], alsoMarkers: ['Ruleset overview'], altMarkers: ['No firewalls have been added yet, so there is nothing to report on.'] },
  // ⛔ THE SECOND MARKER IS THE OWNERSHIP DISCLOSURE PARAGRAPH (v2.244.15, roadmap
  // 89e), and it is worth being precise about what it does and does not prove.
  // It is rendered UNCONDITIONALLY by WorkQueueBoard — a server component — so
  // it is not data-dependent, which is the mistake the /coverage note below
  // records. What it proves is that the board rendered its 89e changes.
  // ⛔ WHAT NEITHER MARKER PROVES is that the BAND LIST mounted:
  // components/work/WorkQueueList.js became a CLIENT component in 89e, and
  // every band inside it is gated on `inBand.length > 0`, so there is no
  // unconditional string in it to assert — a band title would fail a sweep of a
  // fleet whose queue is legitimately empty. Stated rather than implied.
  // ⛔ The SERIALISATION class — the v2.120.0 shape, a non-serialisable prop
  // crossing server→client — IS covered, and by the FIRST marker: that throws
  // during render, takes the whole route to its error boundary, and the
  // PageHeader subtitle disappears with it.
  {
    path: '/work',
    markers: ['Everything outstanding across the product, in the order worth doing it.'],
    alsoMarkers: ['An owner, a due date and a park are decisions, not measurements.'],
  },
  // ⛔ `alsoMarkers`, NOT a second `markers` entry — this is the exact case the
  // AND exists for, and I got it wrong first: `markers` is an OR, so adding the
  // anomaly heading there left the page passing with the panel deleted
  // (verified: 33,556 bytes instead of ~63,000, still reported ok). The panel is
  // an INDEPENDENT second section below the alert feed, so the feed's own marker
  // satisfies the OR while the panel renders nothing.
  // The heading renders unconditionally, including on the panel's error branch,
  // which is deliberate: it proves the panel MOUNTED. A marker from inside the
  // findings list would be DATA-DEPENDENT and fail on a fleet with nothing
  // anomalous, which is the mistake the note below records.
  {
    path: '/alerts',
    markers: ['Fleet-wide items needing attention'],
    alsoMarkers: ['Traffic and reporting anomalies'],
  },
  // ⛔ NOT a nav label ('Coverage' is one, rendered into every page by the
  // shared layout) AND NOT DATA-DEPENDENT. The first draft used
  // 'Gaps by evidence source', which CoverageRegister.js renders inside
  // `rows.length > 0` -- so a fleet with no recorded gaps fails a sweep of two
  // pages that rendered perfectly, and Update-SecVault.ps1 then sets
  // `hadFailure` and refuses to say the deploy completed. 'Firewalls with a
  // blind spot' is an unconditional StatCard label, the same shape as the
  // /vulnerability?tab=upgrade marker below. The second marker is the
  // scope-refusal branch, which renders no register at all.
  { path: '/coverage', markers: ['Firewalls with a blind spot', 'Coverage could not be shown'] },
  // ⛔ SAME DEFECT, SAME FIX. 'In the smaller group' is a <th> ConformanceBoard
  // renders only when a `measured` cohort holds at least one VALUE deviation --
  // and on a fleet of, say, two FortiGates and two Palo Altos every cohort is
  // below MIN_COHORT, nothing renders, and both pages are CORRECT. (Its
  // RANKING_HEADING's lowercase "...in the smaller group" does not satisfy a
  // case-sensitive includes() either, so the marker was narrower still.)
  // BOARD_PURPOSE is printed unconditionally above the tiles.
  { path: '/conformance', markers: ['A cohort is one vendor collected one way', 'Conformance could not be shown'] },
  // ⛔ THE MARKER IS THE SUBTITLE, NOT THE TITLE. 'Bandwidth trend' is this
  // page's nav LABEL, and the sidebar renders every label into every page from
  // the shared layout — so a title marker is satisfied by a working shell around
  // a dead page, which is the exact failure this sweep exists to catch. The
  // subtitle renders in all three branches (unscoped, scoped, and the
  // scope-unknown refusal), and the refusal heading is OR'd beside it.
  { path: '/capacity', markers: ['where the measured trend reaches', 'The bandwidth trend could not be shown'] },
  // ⛔ 'Log search is not available' USED TO SIT HERE AND NOTHING RENDERED IT
  // (found 2026-09-27 by tests/smokeHarness.test.js's new source check). The
  // capability-refusal branch draws `components/ui/NoAccess.js`, whose wording is
  // "Log search is not part of the ... role". A marker no page can produce is a
  // marker that can only ever fail — harmless here only because the two beside it
  // are OR'd and do render, which is exactly how it went unnoticed.
  // ⛔ `received_at` WAS A DEAD MARKER — nothing in the /logs render path emits
  // it. It appears only as a SQL fragment and prose inside
  // lib/syslog/logSearch.js; the page renders the camel-case `receivedAt`. It
  // was inert inside an OR, so it made nothing easier to pass — the cost was
  // that the harness reported coverage it did not have, and NOTHING in the
  // sweep proved /logs renders its results table at all (the two surviving
  // markers are the page subtitle and NoAccess.js's refusal text, both of
  // which render with the table entirely blank). `App / Rule` is a column
  // heading of that table. This is the THIRD dead marker on this line: the
  // comment below records the previous two.
  // ⛔ BOTH REAL RENDER PATHS OF THE RESULTS COMPONENT. `App / Rule` is a column
  // heading of the results table and `Nothing in this window matched` is its
  // zero-rows EmptyState — either one proves LogResults itself rendered, where
  // the page subtitle only ever proved the shell did. Keeping both as OR
  // branches is what makes the marker independent of whether the smoke fleet
  // happens to hold matching events in the default window.
  {
    path: '/logs',
    markers: [
      'App / Rule',
      'Nothing in this window matched',
      'Search raw firewall logs',
      'is not part of the',
    ],
  },
  // ⛔ NOT 'Indicators': that is the nav label, and the shared layout renders
  // every label into every page, so a label marker is satisfied by a working
  // shell around a dead page -- the exact failure this harness exists to catch.
  // 'What this watchlist can see' is rendered by IndicatorCoverageNote from
  // SERVER-COMPUTED PROPS, so it proves the child component rendered, which is
  // the v2.120.0 server->client prop shape. The two EmptyState titles cover a
  // fleet with no indicator and one with no match, and the last branch is
  // NoAccess -- this page is gated on view_log_search exactly as /logs is, so a
  // SMOKE_USER without it legitimately lands on the refusal.
  // ⛔ THREE PAGE STATES, AND THE TWO THAT ARE NOT THE POPULATED ONE ARE
  // `altMarkers` RATHER THAN EXTRA `markers` (v2.242.0). `markers` is an OR, so
  // the refusal text sitting in it made `alsoMarkers` unusable: a reader without
  // `view_log_search` renders NoAccess and nothing else, and an AND over the
  // sources panel would have failed that render. `altMarkers` is a SEPARATE
  // COMPLETE page and short-circuits before both.
  //   · refused            -> NoAccess (a SMOKE_USER without view_log_search
  //                           legitimately lands here, as it does on /logs)
  //   · nothing on the list -> IndicatorSources' own empty panel. ⛔ THAT STRING
  //                           IS RENDERED ONLY BY THAT COMPONENT, so a fresh
  //                           install still proves the panel mounted rather than
  //                           being waved through — the first-run case this file
  //                           got wrong at `/` and had to measure.
  //   · populated          -> the coverage note AND, as a required second
  //                           section, the sources panel's own headline.
  // ⛔ 'being matched at ingest' COMES FROM SERVER-COMPUTED PROPS inside
  // IndicatorSources (summariseSources -> the panel), so it is the v2.120.0
  // server->client prop shape this harness exists for, and it is NOT satisfiable
  // by the shell. The old 'No indicator has been added' / 'No match has been
  // recorded' markers are gone from the OR deliberately: they are empty states
  // that would let a populated page pass with the sources panel blank.
  // ⛔ 'Matches by matched field' IS A SECOND REQUIRED SECTION (v2.243.0), and
  // it is the breakdown rather than the chart for a measured reason: the title
  // is rendered by `MatchAxis` in EVERY state it has — including its own
  // "could not be computed" panel — whereas the trend widget legitimately
  // renders a sentence instead of a chart when nothing has ever been on the
  // watchlist, so a chart-internal marker would fail on a fresh install for a
  // reason that is not a bug. It also comes from SERVER-COMPUTED PROPS
  // (`summariseMatchAxis` -> the component), which is the v2.120.0
  // server->client prop shape this harness exists for, and it is NOT
  // satisfiable by the shell.
  // ⛔ NOT the page's own `<h2>`. "Matches per day" and "Where these matches
  // were recorded" are written by the page itself, so either would pass with
  // both widgets rendering nothing — the blank-body shape, one level in.
  // ⛔ ONE ENTRY PER TAB SINCE v2.244.0, AND THE SWEEP WOULD HAVE PASSED OVER A
  // DEAD TAB WITHOUT THEM. `/indicators` became three `?tab=` views, and the
  // markers above were written when it was one stack: measured by rendering the
  // real page, 'being matched at ingest' is ABSENT from the default (overview)
  // tab because `IndicatorSources` now lives on `?tab=watchlist`. A sweep that
  // only ever requests `/indicators` therefore proves ONE of the three views
  // renders and says nothing about the other two — which is the blank-body
  // shape this harness exists for, one level up from the one it was built for.
  //
  // ⛔ EVERY MARKER BELOW COMES FROM SERVER-COMPUTED PROPS AND NONE IS A PAGE
  // `<h2>`. "Matches per day", "Where these matches were recorded", "Recorded
  // matches" and "Where these indicators came from" are all written by the page
  // itself, so any of them would pass with the widget beneath it rendering
  // nothing. They are deliberately not used.
  {
    path: '/indicators',
    altMarkers: [
      'is not part of the',
      'No indicator is on the watchlist',
    ],
    // The coverage panel (`coverageNote` -> IndicatorCoverageNote).
    markers: ['What this watchlist can see'],
    // ⛔ `MatchAxis` renders this title in EVERY state it has, including its own
    // "could not be computed" panel — which is why it is the breakdown rather
    // than the trend: the trend legitimately renders a sentence instead of a
    // chart when nothing has ever been on the watchlist, so a chart-internal
    // marker would fail on a fresh install for a reason that is not a bug.
    alsoMarkers: ['Matches by matched field'],
  },
  {
    path: '/indicators?tab=watchlist',
    altMarkers: [
      'is not part of the',
      'No indicator is on the watchlist',
    ],
    // `summariseSources` -> IndicatorSources. The v2.120.0 server->client prop
    // shape this harness was written for, and not satisfiable by the shell.
    markers: ['being matched at ingest'],
    // ⛔ NO SECOND REQUIRED MARKER FOR THE TABLE, AND THAT GAP IS STATED RATHER
    // THAN PAPERED OVER WITH A BRITTLE ONE. This tab renders two independent
    // sections, which is exactly what `alsoMarkers` exists for — but
    // `IndicatorTable` offers no stable server-computed string: its pager label
    // is the bare word "indicators" (which appears all over this page), its
    // range is data-dependent ("1–25 of 1,266" moves with the Tor feed), its
    // column headers are static markup that would survive an empty tbody, and
    // its "Add indicator" control is gated on `canWrite`. A marker that cries
    // wolf gets waived and the check stops happening, so the table's render is
    // left to `tests/indicatorSurface.test.js` and
    // `tests/indicatorsPageWindow.test.js`, which render it WITH a query string.
    // If a stable sentence ever lands in that component, add it here.
  },
  {
    path: '/indicators?tab=matches',
    altMarkers: [
      'is not part of the',
      // ⛔ THE MEASURED-EMPTY PAGE IS A SEPARATE COMPLETE RENDER, not a third way
      // to satisfy `markers`. `ABSENCE_CLAIM` opens with this, and it cannot
      // appear on the populated page, so it can never short-circuit a real one.
      'No match has been recorded',
    ],
    // `rows.length` straight from `listRecentHits` -> IndicatorHitList's scope
    // line. ⛔ Deliberately NOT 'could not be read': the error banner renders
    // above the tab strip on EVERY tab, so a failure in an unrelated read would
    // match it, short-circuit `altMarkers` and let the sweep pass without ever
    // checking that the hit list rendered.
    markers: ['most recent recorded matches'],
  },
  { path: '/reports', markers: ['Point-in-time PDFs you can hand to an auditor'] },
  { path: '/devices', markers: ['Firewalls sending syslog from an address that is not in the inventory', 'Add firewall'] },
  { path: '/devices/discovered', markers: ['Discovered Senders'] },
  // ⛔ THE MARKER IS THE SMC DOMAIN FIELD, AND IT IS DELIBERATELY THE ONLY ONE.
  // Markers are ANY-match (`route.markers.find`), so a second, laxer marker does
  // not strengthen this entry — it REPLACES it, because the laxer one satisfies
  // the check first. This used to be 'Add firewall', which is also /devices's
  // marker and renders from the page shell, so it proved the route resolved and
  // nothing about the form inside it.
  //
  // `Administrative Domain` (v2.245.0) is the Forcepoint SMC domain input. It is
  // a good marker precisely because it is CONDITIONAL: it renders only for an
  // SMC-connected vendor that will actually be dialled, and the form opens on
  // `forcepoint` by default — so this one string asserts that the route
  // resolved, that DeviceForm mounted, and that its vendor-conditional branch
  // ran. A client component is exactly what `npm test` cannot see.
  //
  // ⛔ If the form's default vendor is ever changed to a non-SMC one, this marker
  // must change in the SAME commit. That is not fragility — it is the sweep
  // correctly reporting that the Add Device form no longer opens on an SMC
  // vendor, which is a decision somebody should have to make on purpose.
  { path: '/devices/new', markers: ['Administrative Domain'] },
  // ⛔ TWO MARKERS, AND THE SECOND IS THE ONE THAT PROVES THE TAB RENDERED.
  // The subtitle is the PageHeader's, so it is satisfied as soon as page.js
  // returns — it says nothing about the query tab mounted beneath it, which is
  // where every caveat and the whole form live. The second marker is one of
  // PathQueryTab's own unconditional claims, so a tab that renders empty fails
  // the sweep instead of passing behind a correct header. Raised by the agent
  // that rebuilt this page's opening, against this harness's own rule that a
  // marker satisfied by shared chrome is a marker that proves nothing.
  {
    path: '/topology',
    markers: [
      'Multi-hop path simulation across your managed firewall fleet.',
      'A rule permits this',
    ],
  },
  { path: '/lifecycle', markers: ['Support contracts, HA state and signature freshness across the fleet.'] },
  { path: '/vulnerability', markers: ['CVE Posture', 'Advisories'] },
  { path: '/vulnerability/advisories', markers: ['Advisory Applicability'] },
  { path: '/exposure', markers: ['What is reachable from the internet, through which rule, to which internal host'] },
  { path: '/segmentation', markers: ['What you say must not connect'] },
  { path: '/applications', markers: ['What each application needs from the network'] },
  // ⛔ THE SUBTITLE, NOT THE TITLE. This read 'Rule hygiene — Fleet' until
  // v2.220.0 aligned every page title with the nav entry that leads to it —
  // at which point the title BECAME a nav label, which this harness forbids as
  // a marker because the sidebar renders it into every page. The sweep caught
  // it on the first run after the rename, which is the harness working.
  { path: '/analysis', markers: ['Rule findings across every active firewall'] },
  { path: '/compliance', markers: ['Compare PCI DSS', 'No active devices', 'PCI DSS'] },
  // ⛔ `?view=table` IS A SEPARATE ENTRY BECAUSE IT IS A SEPARATE PAGE'S WORTH
  // OF CONTENT, AND FOR THREE RELEASES NOTHING SWEPT IT. `/compliance` above
  // renders the CARDS view; the compliance trend and the top-failing-controls
  // teaser mount only on the TABLE view, so "37/37 pages rendered" was true
  // and said nothing about either of them. That is this harness's own
  // v2.225.0 lesson repeating — "/capacity was not in the smoke table, and
  // 25/25 pages said nothing was wrong" — one query parameter further in.
  //
  // ⛔ THE MARKER IS `TREND_CLAIM`, WHICH BOTH RENDER PATHS EMIT (the chart
  // prints it above an unavailable-reason panel as well as above a drawn
  // chart), so it cannot depend on the fleet having gradeable history — the
  // rule that caught a guessed marker in v2.228.0.
  // ⛔ `alsoMarkers` IS AN AND: the teaser is a SECOND independent section,
  // and with `markers` being an OR, listing it there would let either one
  // alone pass for both.
  {
    path: '/compliance?view=table',
    markers: ['a history of readings, not a continuous measurement'],
    alsoMarkers: ['Top failing controls'],
  },
  // ⛔ THE MARKERS ARE PAGE PROSE, NEVER THE NAV LABEL. "Controls" and
  // "Exceptions" are both sidebar entries since v2.227.0, and the sidebar
  // renders every label into every page — so either word as a marker would be
  // satisfied by a working shell around a dead page, which is the exact
  // failure this sweep exists to catch.
  { path: '/compliance/controls', markers: ['measured across the whole fleet', 'No checks are seeded'] },
  { path: '/compliance/exceptions', markers: ['formally accepted', 'No risk has been formally accepted'] },
  // ⛔ A REAL SLUG FROM THE SEED LIBRARY, and the markers are the detail
  // page's own section headings — never the control's NAME, which the list
  // page also renders, and never a nav label, which the shell renders into
  // every page.
  { path: '/compliance/controls/rule-no-any-any-allow', markers: ['What this control checks', 'is in the compliance library'] },
  { path: '/settings', markers: ['Manage app configuration, users, and updates.'] },
  // ⛔ SWEPT SEPARATELY, because `/vulnerability` alone only loads the DEFAULT
  // tab (`posture`) — so `advisories` and `upgrade` were never rendered by any
  // gate. The marker is the recommendation heading, which only this tab
  // produces; a tab LABEL would be satisfied by the tab bar around a dead body.
  { path: '/vulnerability?tab=upgrade', markers: ['Recommended — patch within this branch', 'Firewalls with an upgrade to make'] },
  // Both render paths are successful renders, so both are markers (an OR).
  // The purpose line sits AFTER the failed-read early return, so it alone
  // would report a merely-unavailable source as a broken page.
  { path: '/vulnerability?tab=velocity', markers: ['How long a vulnerability SecVault knows about stays open', 'Remediation velocity could not be measured'] },
  { path: '/vpn', markers: ['Fleet-wide VPN/remote-access exposure'] },
  // ⛔ THE DETECTIONS TAB IS SWEPT SEPARATELY, because `/vpn` alone only ever
  // loads the DEFAULT tab (`status`) — so the other six were never rendered by
  // any gate. This one is now the densest page in the product (a headline
  // strip, a client filter bar, six detection panels and six export buttons)
  // and it is IDENTITY-GATED, which the sweep only reaches because SMOKE_USER
  // is a super_admin; an operator account would 403 here and the marker would
  // fail for a reason that is not a bug. The marker is a headline tile label
  // that only this tab produces — never a detection title, which predates the
  // rebuild and would pass over the old page.
  { path: '/vpn?vtab=detections', markers: ['Firewalls reporting'] },
];

// ─── plumbing ───────────────────────────────────────────────────────────────

const jar = new Map();

function storeCookies(res) {
  const raw = typeof res.headers.getSetCookie === 'function'
    ? res.headers.getSetCookie()
    : [res.headers.get('set-cookie')].filter(Boolean);
  for (const line of raw) {
    const [pair] = String(line).split(';');
    const i = pair.indexOf('=');
    if (i > 0) jar.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
  }
}

const cookieHeader = () => [...jar].map(([k, v]) => `${k}=${v}`).join('; ');

async function req(path, opts = {}) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(BASE + path, {
      redirect: 'manual',
      ...opts,
      signal: ctl.signal,
      headers: { cookie: cookieHeader(), ...(opts.headers || {}) },
    });
    storeCookies(res);
    return res;
  } finally {
    clearTimeout(timer);
  }
}

async function login() {
  // NextAuth's credentials flow: a CSRF token bound to a cookie, then a form post.
  const csrfRes = await req('/api/auth/csrf');
  if (!csrfRes.ok) throw new Error(`could not reach ${BASE} — /api/auth/csrf returned ${csrfRes.status}`);
  const { csrfToken } = await csrfRes.json();
  // ⛔ THE PROVIDER ID IS `local`, NOT `credentials`. SecVault registers two
  // credentials providers (`local` and `ldap`) with explicit ids, so NextAuth's
  // default /callback/credentials path does not exist here and answers 400.
  // `totp` is sent empty: the harness deliberately cannot supply a second
  // factor, and says so when a session does not come back.
  const body = new URLSearchParams({
    csrfToken, username: USER, password: PASS, totp: '', callbackUrl: BASE + '/', json: 'true',
  });
  const res = await req('/api/auth/callback/local', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });
  const authed = [...jar.keys()].some((k) => /next-auth\.session-token|__Secure-next-auth\.session-token/.test(k));
  if (!authed) {
    // ⛔ ONE AUTH FAILURE, NOT TWENTY PAGE FAILURES. Without a session every
    // page 307s to /login and the sweep would report the whole product broken.
    throw new Error(
      `sign-in as "${USER}" did not return a session cookie (HTTP ${res.status}). `
      + 'Set SMOKE_USER / SMOKE_PASS. If MFA is enabled on that account, use one without it — '
      + 'this harness deliberately cannot supply a second factor.'
    );
  }
}

// A page that errored server-side in a production build renders Next's digest
// shell. Catch it by name as well as by status, in case a future Next serves it
// with a 200.
const ERROR_SHAPES = [
  /Application error: a server-side exception has occurred/i,
  /digest:\s*['"]?\d{6,}/i,
  /Internal Server Error/i,
];

// ⛔ PURE, AND EXPORTED, SO THE HARNESS ITSELF CAN BE TESTED. A sweep that has
// only ever returned green proves nothing: the failing path is the one that
// matters and it is the one a live run never exercises. tests/smokeHarness.test.js
// feeds this synthetic responses, including the exact v2.120.0 shape.
// ⛔ THE GUARD RUNS ON DISCOVERED ROUTES TOO, NOT JUST THE STATIC TABLE.
// tests/smokeHarness.test.js asserted NAV_LABELS only over STATIC_ROUTES, so a
// marker added in discoverRoutes() escaped it entirely — and one had. A sweep
// that can be made green by a blank page is worse than no sweep, so this throws
// rather than warning: the update's own log would otherwise report a pass.
function assertUsableMarkers(routes) {
  for (const r of routes || []) {
    for (const m of r.markers || []) {
      if (NAV_LABELS.includes(m)) {
        throw new Error(
          `${r.path}: "${m}" is a navigation label, which the shared layout renders into every `
          + 'page — a blank body would pass. Use a string only this page produces.'
        );
      }
    }
  }
  return routes;
}

function pageVerdict(route, { status, location, body }) {
  const fail = (reason) => ({ path: route.path, ok: false, reason, status });

  if (route.anon !== true && (status === 307 || status === 302)) {
    return fail(`redirected to ${location} — the session was not accepted`);
  }
  if (status !== 200) return fail(`HTTP ${status}`);

  for (const shape of ERROR_SHAPES) {
    if (shape.test(body)) {
      return fail(`rendered Next's server-error shell (${shape.source.slice(0, 40)}…) — check logs/app-error.log for the digest`);
    }
  }
  // ⛔ A SHELL IS NOT A PAGE. The layout (sidebar, header) renders even when the
  // page body throws or returns nothing, so byte length alone proves nothing.
  // ⛔ AN ALTERNATIVE RENDER IS A PASS, AND IS REPORTED AS THE STATE IT IS.
  // `altMarkers` is a SEPARATE COMPLETE page for the same route -- not a third
  // way to satisfy `markers`. It is checked first and short-circuits, because
  // the normal markers CANNOT be present in that state; folding it into the OR
  // would instead make the populated page easier to pass, which is the exact
  // mistake `alsoMarkers` exists to prevent. A genuinely blank page still has
  // neither and still fails.
  const alt = (route.altMarkers || []).find((m) => body.includes(m));
  if (alt) {
    return { path: route.path, ok: true, status: 200, bytes: body.length, marker: alt, altState: true };
  }
  const hit = route.markers.find((m) => body.includes(m));
  if (!hit) {
    return fail(
      `200 and ${body.length} bytes, but none of its content markers rendered `
      + `(${route.markers.map((m) => JSON.stringify(m.slice(0, 40))).join(', ')}) — `
      + 'this is the blank-page shape'
    );
  }
  // ⛔ `alsoMarkers` IS AN AND, AND THAT IS THE WHOLE REASON IT EXISTS. `markers`
  // is an OR, so adding a second entry to it can only ever make a page EASIER to
  // pass. A page that renders two independent sections — an existing one and a
  // newly added board below it — therefore cannot be covered by `markers` at all:
  // the old marker satisfies the OR while the new section renders nothing, which
  // is exactly the blank-body failure this sweep was written for.
  for (const m of route.alsoMarkers || []) {
    if (!body.includes(m)) {
      return fail(
        `200 and ${body.length} bytes, and ${JSON.stringify(hit.slice(0, 40))} rendered, `
        + `but a REQUIRED second section did not (${JSON.stringify(m.slice(0, 60))}) — `
        + 'one section of this page is blank'
      );
    }
  }
  return { path: route.path, ok: true, status: 200, bytes: body.length, marker: hit };
}

async function check(route) {
  const res = await req(route.path);
  return pageVerdict(route, {
    status: res.status,
    location: res.headers.get('location'),
    body: res.status === 200 ? await res.text() : '',
  });
}

// ⛔ THE PARAMETERISED ROUTES ARE DISCOVERED, NEVER HARDCODED. A pinned device
// id rots the moment that firewall is removed, and the sweep would then report
// a page as broken because its fixture went away.
async function discoverRoutes() {
  const out = [];
  try {
    const res = await req('/api/devices');
    if (res.ok) {
      const data = await res.json();
      const list = Array.isArray(data) ? data : (data.devices || []);
      const dev = list.find((d) => d && d.id);
      if (dev) {
        for (const suffix of ['', '/analysis', '/changes', '/rules', '/snmp', '/vpn']) {
          out.push({
            path: `/devices/${dev.id}${suffix}`,
            markers: suffix === '' ? ['← Back to firewalls', '&#x2190; Back to firewalls', dev.name]
              : suffix === '/changes' ? ['Configuration changes']
                : [dev.name],
            // ⛔ THE A7 BOARD IS A SECOND SECTION ON THIS PAGE, so it needs an AND
            // rather than another OR branch. It is a server component handing a
            // whole computed object to a client one — the shape that shipped a
            // blank /reports in v2.120.0 with 2,399 tests passing and a clean
            // build. This sentence comes from ChangeOutcomeBoard's BOARD_PURPOSE
            // and renders before any list, so it is present on every branch
            // including "nothing detected".
            alsoMarkers: suffix === '/changes'
              ? ['compared with how much that firewall normally varies']
              : undefined,
          });
        }
        // ⛔ NOT the bare word 'Compliance' — that is the SIDEBAR's label, which
        // the shared layout renders into every dashboard page, so it passed on a
        // blank body. This file's own NAV_LABELS comment predicted this exact
        // line. The page's own header is `Compliance — <device>`.
        out.push({ path: `/compliance/${dev.id}`, markers: [`Compliance — ${dev.name}`, dev.name] });
        out.push({ path: `/compliance/${dev.id}/standards`, markers: ['All Checks', dev.name] });
      }
    }
  } catch { /* reported below as a missing section, never silently */ }

  // ⛔ /indicators/[id] — THE ID IS DISCOVERED, NEVER PINNED, for the reason
  // the device block above states: a hardcoded uuid rots the moment that
  // indicator is deleted, and the sweep would then report the detail page as
  // broken because its fixture went away. On this estate the watchlist is a
  // 1,265-entry Tor exit feed whose rows turn over with the feed, so a pinned
  // id would rot within days.
  // ⛔ ONE THAT HAS MATCHED IS PREFERRED, because that is the populated render
  // path: a chart with a measured day, both breakdowns with rows, and a list of
  // observed values. An indicator with no match renders every one of those as
  // its own measured-absence panel, which is a real state and a weaker check.
  try {
    const res = await req('/api/indicators');
    if (res.ok) {
      const data = await res.json();
      const rows = data && data.indicators && Array.isArray(data.indicators.rows)
        ? data.indicators.rows
        : [];
      const withHits = rows.find((r) => r && r.id && typeof r.hitCount === 'number' && r.hitCount > 0);
      const any = rows.find((r) => r && r.id);
      const pick = withHits || any;
      if (pick) {
        out.push({
          path: `/indicators/${encodeURIComponent(pick.id)}`,
          // ⛔ THE PAGE'S OWN SUBTITLE, never the nav label and never the
          // indicator's value (which would make the marker depend on which row
          // was discovered).
          markers: ['which firewall saw it, and on which'],
          // ⛔ AN AND, from inside IndicatorDetail — a CLIENT component handed
          // whole computed objects by a server component, which is exactly the
          // shape that shipped a blank /reports in v2.120.0 with 2,399 tests
          // passing and a clean build. This card title renders on every branch
          // the component has, including an unreadable observed-value read.
          alsoMarkers: ['Values this indicator matched'],
          // ⛔ TWO SEPARATE COMPLETE PAGES. A SMOKE_USER without
          // `view_log_search` lands on NoAccess exactly as it does on /logs and
          // /indicators; and an indicator deleted between the discovery call
          // and this request renders the measured-absence page, which is
          // correct behaviour rather than a broken render.
          altMarkers: ['is not part of the', 'Not on the watchlist'],
        });
      }
    }
  } catch { /* reported below as a missing section, never silently */ }
  return out;
}

async function main() {
  const started = Date.now();
  console.log(`[smoke] ${BASE} as "${USER}"`);

  try {
    await login();
  } catch (err) {
    console.error(`[smoke] FAILED before any page was checked: ${err.message}`);
    process.exit(2);
  }

  const dynamic = await discoverRoutes();
  // ⛔ BOTH TABLES, EVERY RUN. The static one was guarded by a test; the
  // discovered one was not, and that is where a nav label had been sitting.
  const routes = assertUsableMarkers([...STATIC_ROUTES, ...dynamic]);
  if (dynamic.length === 0) {
    console.log('[smoke] NOTE: no device id could be discovered, so no per-device page was checked.');
  }

  const results = [];
  for (const r of routes) results.push(await check(r));

  const bad = results.filter((r) => !r.ok);
  for (const r of results) {
    console.log(r.ok
      // ⛔ AN ALTERNATIVE RENDER SAYS SO. A silent green over the first-run
      // screen would hide that the dashboard itself was never exercised.
      ? `  ok    ${r.path}  (${r.bytes} bytes)${r.altState ? ` [${r.marker}  — alternative page state; the populated view was NOT exercised]` : ''}`
      : `  FAIL  ${r.path}  ${r.reason}`);
  }
  const secs = ((Date.now() - started) / 1000).toFixed(1);
  console.log(`[smoke] ${results.length - bad.length}/${results.length} pages rendered in ${secs}s`);

  if (bad.length) {
    console.error(`[smoke] ${bad.length} page(s) did not render: ${bad.map((b) => b.path).join(', ')}`);
    process.exit(1);
  }
}

// Only sweep when RUN; `require`d (by its test) this file must touch no network.
if (require.main === module) {
  main().catch((err) => {
    console.error(`[smoke] harness error: ${err && err.stack ? err.stack : err}`);
    process.exit(3);
  });
}

module.exports = { pageVerdict, STATIC_ROUTES, NAV_LABELS, ERROR_SHAPES, assertUsableMarkers };
