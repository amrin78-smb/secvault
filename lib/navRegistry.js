/**
 * Every destination in the product, as DATA.
 *
 * ⛔ WHY THIS IS NOT INSIDE components/layout/Sidebar.js ANY MORE. It was, and
 * three test files reached it by REGEX over the component's source —
 * `/\{\s*href:\s*'([^']+)'/`, `/Icon: (Icon\w+)/`. That worked while the
 * registry was a flat list and stopped working the moment it gained a level:
 * a regex cannot tell a section header's glyph from its children's, so the
 * glyph-uniqueness guard could only express "every icon mentioned anywhere in
 * this file is different", which is not the invariant (see below). It also
 * silently depended on `href` being the FIRST key in each object literal, so
 * writing `label` first would have hidden a destination from the guard that
 * exists to stop destinations going missing.
 *
 * A guard that can only see the shape of the source is the "testing the
 * mechanism, not the outcome" pattern this codebase has already paid for three
 * times. The structure is data now, and the tests assert the structure.
 *
 * ⛔ CommonJS, like `lib/rbac.js` and `lib/navLayout.js`, so `node:test` can
 * `require()` it with no transform. Icons are named as STRINGS rather than
 * imported, because this file must stay loadable outside a JSX pipeline —
 * `components/layout/Sidebar.js` owns the name → component map, and
 * `tests/navigation.test.js` fails the build on a name that is not a real
 * export of `components/icons.js`.
 */

'use strict';

// ⛔ SEVEN PRIMARY DESTINATIONS, NOT FIFTEEN (v2.216.0).
//
// The previous structure was four labelled CLUSTERS of fifteen peer links. The
// groups were real and the labels were right, but a label with no disclosure is
// a caption, not a structure: all fifteen destinations were always on screen,
// which is what pushed the rail to the bottom of a 900px viewport and made the
// vertical-space tuning in globals.css necessary in the first place. Seven
// collapsible sections is the same information arranged so the operator reads
// SEVEN things to find where they are going.
//
// ⛔ HREFS ARE UNCHANGED, AGAIN, AND THIS IS THE THIRD RESTRUCTURE TO SAY SO.
// Only what is RENDERED moved. Every bookmark, every link in a sent
// notification, every URL pasted into a ticket still resolves, and no route was
// added, removed or redirected.
//
// ⛔ A SECTION IS A LEAF **OR** A GROUP, DISCRIMINATED ON `items`.
//   leaf  — { href, label, icon }     one row, navigates
//   group — { group, icon, items[] }  a disclosure button, navigates nowhere
// A group header is deliberately NOT also a link. "Clicking it navigates AND
// expands" has two outcomes for one gesture, cannot be given one accessible
// name, and makes the keyboard behaviour unexplainable. The group's landing
// page is its FIRST CHILD instead (Assets → Firewalls, Work queue → Queue), so
// nothing is one click further away than its own label.
//
// ⛔ TWO GLYPH LAYERS, AND THEY CARRY DIFFERENT INVARIANTS.
// At rail width (1024–1279px) the group HEADERS are hidden by the stylesheet
// and every item is shown flat as an icon, so no destination is ever more than
// one click away and nothing hides behind a hover. That means:
//   • every ITEM glyph must be distinct from every other ITEM glyph — this is
//     the wayfinding cue and it is what the rail actually shows. ⛔ The count is
//     deliberately NOT restated here: this sentence read "all fifteen still
//     are" while the registry held twenty, because a number in prose beside a
//     list that grows is a claim nothing enforces. `tests/navigation.test.js`
//     asserts the PROPERTY against the registry, which cannot go stale;

//   • the seven TOP-LEVEL glyphs must be distinct from EACH OTHER, because in
//     the wide and drawer shapes those seven rows are what the operator scans.
//     This is why Investigate takes IconActivity rather than the IconSearch
//     that would have read better: IconSearch is Compliance's, and two
//     identical glyphs at the top level is exactly what the rule prevents;
//   • a group header MAY repeat one of ITS OWN children's glyphs (Assets and
//     Firewalls are both IconDevices; Investigate and Indicators are both
//     IconActivity) — a header only ever renders beside its
//     label, where the label disambiguates, and sharing the landing page's
//     glyph is what makes the pair read as one place. It may NOT borrow an
//     unrelated section's.
// All three are asserted in tests/navigation.test.js.
const NAV_SECTIONS = [
  { href: '/', label: 'Overview', icon: 'IconDashboard', exact: true },
  {
    group: 'Work queue',
    icon: 'IconChecklist',
    items: [
      // ⛔ The queue is the group's landing page and so comes first. The
      // Overview answers "how is the fleet"; this answers "what do I do about
      // it", which is why the whole section sits second rather than first.
      { href: '/work', label: 'Queue', icon: 'IconChecklist' },
      { href: '/alerts', label: 'Alerts', icon: 'IconBell' },
    ],
  },
  {
    group: 'Assets',
    icon: 'IconDevices',
    items: [
      { href: '/devices', label: 'Firewalls', icon: 'IconDevices' },
      { href: '/lifecycle', label: 'Lifecycle & health', icon: 'IconLifecycle' },
      // Where SecVault cannot see. Filed under Assets rather than Risk because
      // it is not a finding about the firewalls — it is a statement about how
      // much of everything else in this product is actually measured, which is
      // a property of the inventory.
      { href: '/coverage', label: 'Data health', icon: 'IconEyeOff' },
    ],
  },
  {
    group: 'Investigate',
    icon: 'IconActivity',
    items: [
      // ⛔ ONE OF TWO NAV ENTRIES WITH A CAPABILITY REQUIREMENT, and this
      // comment said "the only" one until /indicators joined it below — the
      // count is corrected in the same commit that falsified it, which is the
      // rule CLAUDE.md's index list records going stale seven times.
      // Log search returns unredacted syslog; the Operator role does not
      // include it. Hiding it here stops discovery — app/(dashboard)/logs/page.js
      // is what actually refuses the request.
      { href: '/logs', label: 'Log search', icon: 'IconDocument', requires: 'view_log_search' },
      // ⛔ SAME CAPABILITY AS LOG SEARCH, AND FOR THE SAME REASON RATHER THAN BY
      // ANALOGY: `indicator_hits` carries `src_user`, `src_ip`, `dst_ip` and the
      // observed hostname, so the hit list is a narrow, pre-filtered slice of
      // exactly the personal data `/logs` is gated for. Gating it lower would
      // let an Operator read through the watchlist what they may not read
      // through the search. The PAGE refuses too — a hidden entry whose URL
      // still works is decoration, not a boundary.
      //
      // ⛔ IconActivity IS THE INVESTIGATE GROUP'S OWN HEADER GLYPH, which is
      // permitted ("a group header MAY repeat one of ITS OWN children's") and is
      // the only free glyph in components/icons.js with any bearing on the page:
      // the other seven unused exports are chrome (sun, moon, menu, two
      // chevrons, logout, refresh, more-vertical). It is distinct from every
      // other ITEM glyph, which is the invariant the rail depends on — and at
      // rail width the group headers are hidden, so the width where the glyph is
      // the ONLY cue shows IconActivity exactly once. A dedicated glyph would be
      // better and belongs in components/icons.js.
      { href: '/indicators', label: 'Indicators', icon: 'IconActivity', requires: 'view_log_search' },
      { href: '/topology', label: 'Topology & paths', icon: 'IconTopology' },
      { href: '/vpn', label: 'VPN & identity', icon: 'IconUser' },
      // ⛔ 'Bandwidth trend', NOT 'Capacity planning'. The page reports the trend each
      // firewall's OWN logs account for and withholds a projection on the 8 of 10
      // devices whose trend cannot be separated from their day-to-day variation.
      // 'Capacity planning' promises a forecast the data usually cannot support, and
      // a nav label is a promise the page has to keep. The label must stay byte-equal
      // to the PageHeader title — tests/pageTitles.test.js checks BOTH directions.
      { href: '/capacity', label: 'Bandwidth trend', icon: 'IconTrendingUp' },
    ],
  },
  {
    group: 'Risk',
    icon: 'IconAlertTriangle',
    items: [
      { href: '/vulnerability', label: 'Vulnerabilities', icon: 'IconShield' },
      { href: '/exposure', label: 'Exposure', icon: 'IconAlertTriangle' },
      { href: '/analysis', label: 'Rule hygiene', icon: 'IconChart' },
      // ⛔ ONE RENDERED ENTRY FOR TWO ROUTES (2026-09-29). This pair is the only
      // place where merging is a LEGIBILITY win rather than hiding a
      // destination behind a click: /segmentation and /applications are the
      // SAME MECHANIC one grain apart — declared intent re-checked against the
      // collected rulebase, honest about what it could not verify.
      // `components/layout/IntentTabs.js` carries the strip between them.
      //
      // ⛔ NOTHING MOVED AT THE ROUTING LAYER. Both routes still exist and
      // still resolve; only what the sidebar RENDERS changed.
      { href: '/segmentation', label: 'Intent', icon: 'IconGrid', alsoActiveFor: ['/applications'] },
      // Which firewall is unlike its peers. In Risk rather than Assets because
      // a deviation is a triage lead — though never, on its own, a fault: the
      // odd one out may be the only one configured deliberately.
      { href: '/conformance', label: 'Conformance', icon: 'IconOddOneOut' },
      // ⛔ `navHidden` REMOVES IT FROM THE RAIL, NOT FROM THE PRODUCT. It must
      // stay in NAV_SECTIONS because `NAV` is what HeaderSearch's matchPages()
      // filters over — dropping the entry outright would make Ctrl+K answer "no
      // results" to 'applications', 'apps', 'flows', 'cloud', 'office 365' and
      // 'saas', which is precisely the failure PAGE_KEYWORDS exists to prevent.
      // Reachable by URL, by the palette, and by the Intent tab strip.
      { href: '/applications', label: 'Applications', icon: 'IconApplications', navHidden: true },
    ],
  },
  // ⛔ COMPLIANCE IS A GROUP SINCE v2.227.0, AND THE CONDITION FOR THAT WAS
  // WRITTEN DOWN BEFORE IT WAS MET. This entry used to be a LEAF with a
  // refusal beside it: a group over Assessments / Framework comparison /
  // Exceptions would have held ONE real destination and two entries that could
  // not be opened — the framework comparison was a `?view=` and exceptions
  // were a panel inside a device's assessment — and "a disclosure containing
  // one real destination and two entries that cannot be opened is a menu that
  // lies about what the product does".
  //
  // All three are routes now: `/compliance` (the scores), `/compliance/controls`
  // (v2.227.0, the library read across the fleet) and `/compliance/exceptions`
  // (v2.227.0, accepted risk fleet-wide). The refusal stopped applying the
  // moment three of three were real, so it was retired in the same commit that
  // made the third one real, rather than being left to rot into a sentence
  // describing a product that no longer exists — which is what the five stale
  // "PROPOSAL ONLY" entries at the top of CLAUDE.md are a monument to.
  //
  // ⛔ THE LEAF WAS RENAMED "Scores", NOT "Compliance". A child sharing its
  // group's own label reads as a duplicate row rather than a destination, and
  // `tests/pageTitles.test.js` requires the page's h1 to match the label
  // BYTE FOR BYTE, so the page title moved with it in the same commit. The
  // href did NOT move: every bookmark, ticket link and already-sent
  // notification still resolves. This is the Work queue shape — group
  // "Work queue" over leaf "Queue" — one level down.
  //
  // ⛔ IconClock FOR EXCEPTIONS IS SEMANTIC, NOT A LEFTOVER. The defining
  // property of an exception here is its MANDATORY EXPIRY, evaluated at read
  // time; a clock is what that is. It is also distinct from every other item
  // glyph, which is the rule the rail depends on.
  {
    group: 'Compliance',
    icon: 'IconSearch',
    items: [
      { href: '/compliance', label: 'Scores', icon: 'IconSearch' },
      { href: '/compliance/controls', label: 'Controls', icon: 'IconClipboardCheck' },
      { href: '/compliance/exceptions', label: 'Exceptions', icon: 'IconClock' },
    ],
  },
  { href: '/reports', label: 'Reports', icon: 'IconReport' },
];

// ⛔ Settings is deliberately OUTSIDE the seven and pinned last. It is not one
// of the operator's seven questions, and filing it under any of them would make
// that section mean less. It carries NO capability gate: CLAUDE.md's licensing
// section records why — the Server ID lives there and is the one thing a
// customer must read off the server to buy or renew anything, so every role can
// open the page even though most of its tabs refuse to save.
const SETTINGS_ITEM = { href: '/settings', label: 'Settings', icon: 'IconSettings' };

/** The seven top-level rows, section headers included. */
const NAV_TOP_LEVEL = NAV_SECTIONS.map((s) => (s.items
  ? { label: s.group, icon: s.icon, group: true }
  : { label: s.label, icon: s.icon, href: s.href }));

/**
 * Every destination, flattened — the active-item lookup and Ctrl+K read this.
 *
 * ⛔ INCLUDES `navHidden` AND CAPABILITY-GATED ENTRIES. A destination may leave
 * the SIDEBAR; it may never leave this list. The command palette filters over
 * it, and an entry missing here is a page the palette quietly stops finding —
 * no error, no broken link, just a search that answers "no results" for a page
 * that works.
 */
const NAV = [
  ...NAV_SECTIONS.flatMap((s) => (s.items ? s.items : [s])),
  SETTINGS_ITEM,
];

/** Just the destinations the sidebar renders, for a given capability set. */
function visibleNavItems(section, capabilities) {
  if (!section.items) return [section];
  // ⛔ TWO SEPARATE REASONS AN ENTRY IS NOT RENDERED, and they are not the same
  // thing. `requires` is an AUTHORISATION gate — the page itself refuses too,
  // this only stops discovery. `navHidden` is a LAYOUT choice for a destination
  // that is still fully available by URL, by Ctrl+K and from another page's tab
  // strip. Collapsing them into one flag would eventually hide a page from
  // someone entitled to it, or advertise one they are not.
  return section.items.filter(
    (it) => !it.navHidden
      && (!it.requires || !capabilities || capabilities[it.requires])
  );
}

/**
 * The base this entry matched the pathname on, or null for no match.
 *
 * ⛔ ONE DEFINITION, because `isActive` and `activeNavHref` below must never
 * disagree about what counts as a match — an entry the predicate lights and
 * the resolver does not is a row that renders active on one render path and
 * inactive on another.
 *
 * It returns the BASE rather than a boolean so the caller can rank two
 * matches by how specific they are. `/compliance` and `/compliance/controls`
 * both match `/compliance/controls`; only the length of what matched tells
 * them apart.
 */
function matchedBase(pathname, href, exact, alsoActiveFor) {
  if (typeof pathname !== 'string') return null;
  if (exact) return pathname === href ? href : null;
  const under = (base) => typeof base === 'string'
    && (pathname === base || pathname.startsWith(`${base}/`));
  if (under(href)) return href;
  // ⛔ A SIBLING ROUTE SHARING THIS ENTRY MUST LIGHT IT UP. Without this the
  // Intent entry goes dark on /applications and the sidebar claims you are
  // nowhere — worse than an unmerged list, because the operator cannot tell
  // which section they are in.
  if (!Array.isArray(alsoActiveFor)) return null;
  // The LONGEST of this entry's own claims, so the value returned is the most
  // specific thing it can say about this pathname.
  let best = null;
  for (const base of alsoActiveFor) {
    if (under(base) && (best === null || base.length > best.length)) best = base;
  }
  return best;
}

/**
 * Is this href (or one of its `alsoActiveFor` siblings) the current page?
 *
 * Pure, and exported so the active-state rules are tested by BEHAVIOUR rather
 * than by a regex looking for the right words in the component.
 *
 * ⛔ THIS IS A PER-ENTRY PREDICATE AND IS *NOT* WHAT THE SIDEBAR RENDERS WITH.
 * It answers "could this entry claim this page", and on a group whose landing
 * page is a PREFIX of its siblings more than one entry answers yes. Render
 * with `activeNavHref`, which picks the winner. Kept exported because
 * `sectionIsActive` asks exactly this question — a section header is not
 * exclusive, so there is nothing to resolve there.
 */
function isActive(pathname, href, exact, alsoActiveFor) {
  return matchedBase(pathname, href, exact, alsoActiveFor) !== null;
}

/** Every entry the sidebar actually RENDERS, in registry order. */
function renderedNavEntries(capabilities) {
  const entries = [];
  for (const section of NAV_SECTIONS) {
    if (!section.items) entries.push(section);
    else entries.push(...visibleNavItems(section, capabilities));
  }
  entries.push(SETTINGS_ITEM);
  return entries;
}

/**
 * Which ONE rendered entry is the current page? `null` when none is.
 *
 * ⛔ EXACTLY ONE ENTRY IS LIT, AND THE SIDEBAR MUST RESOLVE THAT RATHER THAN
 * ASKING EACH ROW SEPARATELY. Reported from production on /compliance/controls:
 * **Scores and Controls both highlighted at once**, so the "you are here" signal
 * had two answers on one screen. `isActive` matches by PREFIX and `/compliance`
 * — the Compliance group's own landing page — is a prefix of `/compliance/controls`
 * and `/compliance/exceptions`, so the group's first child claimed every page in
 * its own group. lib/navRegistry.js had RECORDED this exact failure as the reason
 * Controls could not ship as a second top-level leaf ("`isActive` matches by
 * PREFIX, so both light up"), and promoting Compliance to a group moved the
 * collision inside the group rather than removing it.
 *
 * ⛔ `exact: true` ON THE LANDING CHILD IS NOT THE FIX, AND IT IS WORSE THAN THE
 * BUG. Four live routes hang under `/compliance/<deviceId>` (the assessment, its
 * checks, its standards, its print view) and `/compliance/controls/<slug>` under
 * Controls. Under `exact` every one of them lights NOTHING — the sidebar claiming
 * you are nowhere, which is the failure `alsoActiveFor` was added to prevent. Two
 * entries lit is a confusing answer; zero is no answer at all.
 *
 * ⛔ LONGEST MATCH WINS, the rule `lib/deviceScopePaths.js` already applies to
 * its own register ("first match wins, most specific first"). A sub-route falls
 * through to the nearest ancestor that claims it, so `/compliance/<uuid>` still
 * lights Scores and `/compliance/controls/<slug>` lights Controls.
 *
 * ⛔ IT RANKS ONLY WHAT IS RENDERED. `/applications` is `navHidden`, so Intent
 * keeps that page through its `alsoActiveFor` instead of losing it to a row the
 * operator cannot see — which would leave the rail dark on a page you can stand
 * on. A capability-gated entry is excluded for the same reason: it cannot be the
 * visible answer if it is not visible.
 *
 * ⛔ AN ENTRY'S OWN HREF OUTRANKS A BORROWED CLAIM at equal length, so un-hiding
 * a route that some other entry lists in `alsoActiveFor` hands the page to the
 * route itself rather than to whichever sits earlier in the registry. Latent
 * today (Applications is the only such pair and it is hidden); stated so the
 * tie-break is a decision rather than registry order.
 */
function activeNavHref(pathname, capabilities) {
  let winner = null;
  let best = -1;
  for (const entry of renderedNavEntries(capabilities)) {
    const base = matchedBase(pathname, entry.href, entry.exact, entry.alsoActiveFor);
    if (base === null) continue;
    const rank = base.length * 2 + (base === entry.href ? 1 : 0);
    if (rank > best) {
      best = rank;
      winner = entry.href;
    }
  }
  return winner;
}

/**
 * Is anything inside this section the current page?
 *
 * ⛔ IT TESTS EVERY ITEM INCLUDING THE HIDDEN AND THE UNAUTHORISED ONES, and
 * that is deliberate on both counts. /applications is navHidden but IS a page
 * you can be standing on, and a section header that went dark there would tell
 * the operator they are nowhere. Authorisation is irrelevant to this question:
 * if the page rendered, you are on it.
 */
function sectionIsActive(pathname, section) {
  if (!section.items) return isActive(pathname, section.href, section.exact, section.alsoActiveFor);
  return section.items.some((it) => isActive(pathname, it.href, it.exact, it.alsoActiveFor));
}

/**
 * The title the page at this pathname will open with, for the route-level
 * LOADING boundary to show while that page is still querying — or `null` when
 * nothing can be said honestly.
 *
 * ⛔ IT EXISTS BECAUSE THE FALLBACK ERASED THE PAGE. `app/(dashboard)/loading.js`
 * replaces everything below the shared layout, so a navigation to a page that
 * takes seconds left the operator looking at a bare spinner with the title,
 * subtitle and filter bar all gone — nothing on screen saying the click had
 * landed, or WHERE it had landed. Measured on `/work`, which awaits
 * `evaluateSegmentation()` before it renders a byte: CLAUDE.md records that call
 * at **9.8s cold** over 1,803 rules and a 65-day window, so the wait is real and
 * is not going away by making a query faster.
 *
 * ⛔ EXACT MATCH ONLY, NEVER THE PREFIX RANKING `activeNavHref` USES. That
 * resolver deliberately falls through to the nearest ancestor so a sub-route
 * still lights a section — correct for the sidebar, wrong here: it would answer
 * "Firewalls" for `/devices/<id>/rules`, whose h1 is the FIREWALL'S NAME, and
 * the operator would read one name and then land on another. v2.220.0's whole
 * rule is that the page you land on is named the same as the link you clicked;
 * a fallback that guesses breaks it in the one moment the reader has nothing
 * else to go on. A pathname this cannot name EXACTLY gets no title at all.
 *
 * ⛔ THE TITLE IS NOT A SECOND DEFINITION — it is the nav label, which
 * `tests/pageTitles.test.js` already requires to equal the page's own h1 BYTE
 * FOR BYTE in both directions. So the fallback cannot drift from the page, and
 * `tests/loadingTitle.test.js` asserts that for every destination against the
 * real `PageHeader` title parsed out of each page file.
 *
 * ⛔ AND IT SAYS ONLY THE PAGE'S NAME, never a skeleton of its CONTENT — which
 * is the refusal `loading.js` already carried and still carries. A grid of grey
 * bars pre-announces rows that may never arrive, on a product whose pages
 * legitimately come back empty or as a coverage gap. A page's NAME is not a
 * claim about its answer: it is known before the first query runs.
 */
const LOADING_TITLE_EXCEPTIONS = Object.freeze({
  // ⛔ NAMED EXCEPTIONS WITH A REASON EACH, not a derivation — the convention
  // `tests/pageTitles.test.js`'s own EXEMPT list follows, and these are the
  // same two destinations, for the same two reasons. Deriving "use the group
  // label when the leaf is exempt" would give the right answer for /work by
  // coincidence and there is no second case to tell a rule from an accident.
  //
  // The leaf is "Queue" inside the group "Work queue"; the page's h1 is the two
  // read together. This is also the destination the whole feature is for.
  '/work': 'Work queue',
  // The Overview builds its heading from the fleet answer and opens with its
  // three questions rather than a name (v2.218.0), so there is no static title
  // to show. ⛔ `null`, not the label 'Overview': printing a name the page will
  // never print is the same mismatch the exact-match rule above refuses.
  '/': null,
});

function loadingTitleFor(pathname) {
  if (typeof pathname !== 'string') return null;
  // ⛔ A query string or a trailing slash must not defeat the match and must
  // not be allowed to match something else either, so it is stripped rather
  // than tolerated by a looser comparison.
  const clean = pathname.replace(/[?#].*$/, '');
  const path = clean.length > 1 ? clean.replace(/\/+$/, '') : clean;
  if (Object.prototype.hasOwnProperty.call(LOADING_TITLE_EXCEPTIONS, path)) {
    return LOADING_TITLE_EXCEPTIONS[path];
  }
  // ⛔ EVERY destination, `navHidden` and capability-gated ones included. A
  // capability check here would be a SECOND authorisation decision in a
  // cosmetic place: the page itself refuses, and a fallback that went blank for
  // an unauthorised route would leak that the route exists by behaving
  // differently from one that does not.
  const entry = NAV.find((it) => it.href === path);
  return entry ? entry.label : null;
}

module.exports = {
  NAV_SECTIONS,
  NAV_TOP_LEVEL,
  SETTINGS_ITEM,
  NAV,
  visibleNavItems,
  isActive,
  activeNavHref,
  renderedNavEntries,
  sectionIsActive,
  loadingTitleFor,
  LOADING_TITLE_EXCEPTIONS,
};
