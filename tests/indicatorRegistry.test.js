'use strict';
// tests/indicatorRegistry.test.js — the indicator watchlist's REGISTRY
// obligations (Phase 3, v2.241.0).
//
// ⛔ WHY A SECOND TEST FILE WHEN navigation.test.js AND deviceScopeCoverage.test.js
// ALREADY EXIST. Those two assert GENERAL properties: every destination has a
// page, every surface is classified, the aware count never falls. Both are
// satisfied by a `/indicators` entry that is in the wrong group, gated on the
// wrong capability, or classified 'no-device-data' — each of which is a real
// defect and none of which is a general-property violation. This file pins the
// SPECIFIC decisions the Phase 3 contract froze, so changing one of them is a
// build failure rather than a sentence in a document nobody re-reads.
//
// ⛔ IT ASSERTS AGAINST THE REGISTRY OBJECTS, NEVER AGAINST SOURCE TEXT.
// CLAUDE.md records two separate occasions where a source-shape test FAILED ON
// CORRECT CODE — tests/consolidationTab.test.js pinning a call-site spelling,
// and the sidebar glyph guard asserting "every icon mentioned anywhere in
// Sidebar.js is unique" after the registry gained a level. navRegistry.js's own
// header is about that exact lesson. So: require the modules, read the data.
//
// ⛔ AND IT INCLUDES THE "COULD NOT MEASURE" CASES, not only the pass case:
// an UNREADABLE capability set, and a path that is NOT in the register. In this
// codebase those are the arms that regress silently, because the wrong answer
// is a plausible one rather than a crash.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const {
  NAV_SECTIONS,
  NAV_TOP_LEVEL,
  SETTINGS_ITEM,
  NAV,
  visibleNavItems,
  activeNavHref,
  renderedNavEntries,
  sectionIsActive,
} = require('../lib/navRegistry');
const {
  COVERAGE,
  CLASSIFICATIONS,
  isScopeAware,
  touchesDeviceData,
  countByClassification,
} = require('../lib/deviceScopeCoverage');

// The three frozen names. Byte-equal to the contract, and to the page's own
// <PageHeader> title in the case of the label — tests/pageTitles.test.js checks
// that pair in BOTH directions, so a rename here fails there too.
const HREF = '/indicators';
const LABEL = 'Indicators';
const GROUP = 'Investigate';
const CAP = 'view_log_search';

const SURFACES = Object.freeze([
  'app/api/indicators/route.js',
  'app/api/indicators/[id]/route.js',
  'app/(dashboard)/indicators/page.js',
]);

/** Every DESTINATION in the registry — hidden and capability-gated included. */
const allItems = () => NAV_SECTIONS
  .flatMap((s) => (s.items ? s.items : [s]))
  .concat([SETTINGS_ITEM]);

const indicatorEntry = () => allItems().find((i) => i.href === HREF);
const investigate = () => NAV_SECTIONS.find((s) => s.group === GROUP);

describe('⛔ the Indicators nav entry', () => {
  it('exists, and in the Investigate group rather than loose at the top level', () => {
    const group = investigate();
    assert.ok(group, `the ${GROUP} group has gone from NAV_SECTIONS`);
    const inGroup = group.items.filter((i) => i.href === HREF);
    assert.equal(inGroup.length, 1,
      `${HREF} must appear exactly once inside ${GROUP}, found ${inGroup.length}`);
    // ⛔ And nowhere ELSE. A duplicate entry in a second group would light two
    // sections at once, which is the failure activeNavHref exists to resolve.
    assert.equal(allItems().filter((i) => i.href === HREF).length, 1,
      `${HREF} is registered more than once`);
  });

  it('is in NAV, so Ctrl+K can find it even though the rail may hide it', () => {
    // ⛔ A capability-gated destination may leave the SIDEBAR; it may never
    // leave NAV. An entry missing from NAV is a page the command palette
    // quietly stops finding — no error, no broken link, just "no results".
    assert.ok(NAV.some((n) => n.href === HREF), `${HREF} is missing from NAV`);
  });

  it('carries the frozen label, byte for byte', () => {
    assert.equal(indicatorEntry().label, LABEL);
  });

  it(`requires ${CAP} — the same capability as log search, for the same reason`, () => {
    // indicator_hits carries src_user, src_ip, dst_ip and the observed
    // hostname: a narrow, pre-filtered slice of exactly the personal data
    // /logs is gated for. Gating it lower would let an Operator read through
    // the watchlist what they may not read through the search.
    assert.equal(indicatorEntry().requires, CAP);
  });

  it('is gated, NOT navHidden — those are different fields and different facts', () => {
    // `requires` is an AUTHORISATION gate (the page refuses too; this only
    // stops discovery). `navHidden` is a LAYOUT choice for a destination that
    // is still fully available to everyone. Setting navHidden here would hide
    // the page from people entitled to it and advertise nothing.
    assert.equal(indicatorEntry().navHidden, undefined);
  });

  it('declares no `exact` and no `alsoActiveFor` — it owns no sibling route', () => {
    assert.equal(indicatorEntry().exact, undefined);
    assert.equal(indicatorEntry().alsoActiveFor, undefined);
  });
});

describe('⛔ the glyph, which at rail width is the ONLY cue', () => {
  it('is distinct from every other destination\'s glyph', () => {
    const mine = indicatorEntry().icon;
    const clashes = allItems().filter((i) => i.href !== HREF && i.icon === mine);
    assert.deepEqual(clashes.map((c) => c.href), [],
      `${mine} is also used by ${clashes.map((c) => c.href).join(', ')}`);
  });

  it('every destination glyph is still distinct — the invariant, not just mine', () => {
    const glyphs = allItems().map((i) => i.icon);
    const dupes = glyphs.filter((g, n) => glyphs.indexOf(g) !== n);
    assert.deepEqual(dupes, [], 'two destinations share a glyph');
  });

  it('the top-level glyphs are still distinct from each other', () => {
    const glyphs = NAV_TOP_LEVEL.map((t) => t.icon);
    assert.equal(new Set(glyphs).size, glyphs.length,
      `two of the top-level rows share a glyph: ${glyphs.join(', ')}`);
  });

  it('⛔ it borrows only its OWN group header\'s glyph, never another section\'s', () => {
    // navRegistry's rule: a group header MAY repeat one of ITS OWN children's
    // glyphs, because a header only ever renders beside its label. Indicators
    // shares IconActivity with the Investigate header it sits under. The thing
    // that would be wrong is borrowing an UNRELATED section's glyph, so assert
    // that directly rather than asserting the literal name.
    const mine = indicatorEntry().icon;
    const owners = NAV_SECTIONS.filter((s) => s.items && s.icon === mine);
    for (const s of owners) {
      assert.ok(s.items.some((i) => i.href === HREF),
        `${mine} is the ${s.group} header's glyph, and Indicators is not in ${s.group}`);
    }
  });
});

describe('⛔ /indicators collides with no existing route by PREFIX', () => {
  // isActive matches by prefix, which is how /compliance and
  // /compliance/controls once lit two sidebar rows at once on one screen.
  it('is not a prefix of, and is not prefixed by, any other destination', () => {
    for (const other of allItems()) {
      if (other.href === HREF) continue;
      assert.ok(!`${other.href}/`.startsWith(`${HREF}/`) && other.href !== HREF,
        `${other.href} sits under ${HREF}`);
      if (other.exact) continue;
      assert.ok(!`${HREF}/`.startsWith(`${other.href}/`),
        `${HREF} sits under ${other.href}, which would light that row instead`);
    }
  });

  it('exactly ONE rendered entry is active on /indicators', () => {
    const caps = { [CAP]: true };
    const lit = renderedNavEntries(caps)
      .filter((e) => activeNavHref(HREF, caps) === e.href);
    assert.deepEqual(lit.map((e) => e.href), [HREF]);
    assert.equal(activeNavHref(HREF, caps), HREF);
  });

  it('exactly ONE section is active on /indicators, and it is Investigate', () => {
    const active = NAV_SECTIONS.filter((s) => sectionIsActive(HREF, s));
    assert.equal(active.length, 1, 'more than one section claims /indicators');
    assert.equal(active[0].group, GROUP);
  });
});

describe('⛔ the capability filter, including the case nobody can measure', () => {
  it('an Operator (no view_log_search) does not see the entry', () => {
    const shown = visibleNavItems(investigate(), { operate: true });
    assert.ok(!shown.some((i) => i.href === HREF),
      'an account without view_log_search was offered the Indicators entry');
    // The rest of Investigate is unaffected — a gate on one entry must not
    // take its neighbours with it.
    assert.ok(shown.some((i) => i.href === '/topology'));
  });

  it('a holder of view_log_search sees it', () => {
    const shown = visibleNavItems(investigate(), { [CAP]: true });
    assert.ok(shown.some((i) => i.href === HREF));
  });

  it('⛔ COULD NOT MEASURE: an absent capability set REVEALS it, and the PAGE is the boundary', () => {
    // This is not a leak and it is not an oversight. `visibleNavItems` is given
    // `null` when the layout has no capability object to hand — which is a
    // failure to READ the session, not a statement that the session lacks the
    // capability — and it shows every non-navHidden entry. Hiding a destination
    // because we could not read the session would make an unreadable session
    // indistinguishable from an unauthorised one, and the operator would
    // conclude the product is broken.
    //
    // So this arm is only safe BECAUSE app/(dashboard)/indicators/page.js
    // refuses on its own. ⛔ If that page ever stops refusing, this test is the
    // record of why it had to. A hidden entry whose URL still works is
    // decoration, not a boundary; so is a shown entry whose page does not
    // refuse.
    for (const caps of [null, undefined]) {
      const shown = visibleNavItems(investigate(), caps);
      assert.ok(shown.some((i) => i.href === HREF),
        'an unreadable capability set must not be read as a denial');
    }
  });

  it('an EMPTY capability object is a denial, not an unreadable one', () => {
    // {} is a successful read of an account that holds nothing. Opposite fact
    // from null, and it must produce the opposite answer.
    const shown = visibleNavItems(investigate(), {});
    assert.ok(!shown.some((i) => i.href === HREF));
  });
});

describe('⛔ the device-scope register classifies all three new surfaces', () => {
  it('every one of them is present — an unclassified surface is a default, not a decision', () => {
    for (const s of SURFACES) {
      assert.ok(Object.prototype.hasOwnProperty.call(COVERAGE, s),
        `${s} is not in the device-scope register`);
    }
  });

  it('every one of them is BLOCKED', () => {
    for (const s of SURFACES) {
      assert.equal(COVERAGE[s], 'blocked',
        `${s} is classified ${COVERAGE[s]}; it reads indicator_hits.device_id and `
        + 'does not narrow by the session scope, so default-deny is the answer');
      assert.equal(isScopeAware(s), false);
      assert.equal(touchesDeviceData(s), true);
    }
  });

  it('⛔ the PAGE and its API are classified the SAME WAY', () => {
    // Blocking a page and leaving its API open is the exact shape of hole this
    // register exists to prevent, and it has happened: six /api/applications
    // routes were open beside an already-blocked page.
    const classes = new Set(SURFACES.map((s) => COVERAGE[s]));
    assert.equal(classes.size, 1,
      `the page and its routes disagree: ${[...SURFACES.map((s) => `${s}=${COVERAGE[s]}`)].join(', ')}`);
  });

  it('each classification is one of the three real ones', () => {
    for (const s of SURFACES) assert.ok(CLASSIFICATIONS.includes(COVERAGE[s]));
  });

  it('⛔ COULD NOT MEASURE: an unregistered path is `undefined`, never a classification', () => {
    // The register must not answer for something it was never told about.
    // `touchesDeviceData` returning false for an unknown path is correct ONLY
    // because deviceScopeCoverage.test.js fails the build on an unclassified
    // surface — the two halves together are the guarantee, and reading a
    // missing entry as 'no-device-data' would quietly remove one of them.
    const notThere = 'app/api/indicators/[id]/hits/route.js';
    assert.equal(COVERAGE[notThere], undefined);
    assert.equal(isScopeAware(notThere), false);
    assert.equal(touchesDeviceData(notThere), false);
  });
});

describe('⛔ Phase 3 promotes nothing — the aware count is unchanged', () => {
  it('still exactly six scope-aware surfaces', () => {
    // tests/deviceScopeCoverage.test.js holds AWARE_FLOOR as a local const and
    // does not export it, so the testable form of "the floor is untouched" is
    // the live count. ⛔ EQUALITY, not >=: this phase adds three BLOCKED
    // surfaces and must not be the commit that silently promotes or demotes
    // anything, and a >= here would pass on a demotion to five if something
    // else were promoted to six in the same change.
    assert.equal(countByClassification().aware, 6,
      'the aware count moved in a phase that promotes nothing — if a surface was '
      + 'genuinely made scope-aware, raise AWARE_FLOOR and name it in '
      + 'tests/deviceScopeCoverage.test.js in the SAME commit');
  });

  it('and the three new surfaces are counted in `blocked`', () => {
    const counts = countByClassification();
    assert.equal(
      counts.aware + counts.blocked + counts['no-device-data'],
      Object.keys(COVERAGE).length
    );
    assert.ok(counts.blocked >= SURFACES.length);
  });
});
