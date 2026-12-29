'use strict';
// How `/devices/[id]/rules` decides WHICH rules to ask for and WHAT TO SAY when
// the answer is empty.
//
// ── ⛔ THE TWO DEFECTS THIS FILE PINS ──────────────────────────────────────
//
// An operator reported a rule they can read off the firewall as "missing from
// SecVault". It was never missing. It sits at sequence_number 55, the page
// shows 50 rules at a time, and BOTH of the ways they tried to reach it
// answered with the same sentence — "No rules match these filters." — over a
// policy containing 706 rules:
//
//   1. A PAGE PAST THE END READ AS AN EMPTY POLICY. The page hand-rolled its
//      own `offset = (page - 1) * PAGE_SIZE` with no clamp, although
//      `lib/pagination.js`'s `pageWindow()` has clamped for `/changes`,
//      `/alerts` and `/vpn` all along. `?page=60` on a 706-rule device
//      returned zero rows and rendered the empty panel.
//   2. THE RULE YOU READ OFF THE FIREWALL WAS NOT SEARCHABLE. The search
//      covered rule_name, src/dst addresses and services — not
//      `rule_id_vendor`, which is the identifier printed on the device's own
//      console and therefore the first thing an operator types, and not the
//      sequence number they can see beside it.
//
// Both produce a confident sentence about the FIREWALL'S POLICY from a fact
// about OUR QUERY, which is this codebase's signature failure wearing a
// pagination hat. So the assertions below are mostly about WORDING and about
// which parameters get bound — not about SQL mechanics.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const {
  buildFilters,
  resolveSort,
  emptyReason,
  describeClampedPage,
  EMPTY_STATES,
  RULE_PAGE_SIZE,
  SORT_OPTIONS,
} = require('../lib/engines/rulePolicyQuery');

const DEVICE = '00000000-0000-4000-8000-000000000001';

// The clause the search term contributes, isolated from device_id and the rest.
function searchClause(searchParams) {
  const { where } = buildFilters(DEVICE, searchParams);
  const parts = where.replace(/^WHERE\s+/, '').split(' AND ');
  return parts.find((p) => p.includes('ILIKE') || p.includes('sequence_number')) || '';
}

describe('⛔ defect 2: the rule an operator reads off the firewall must be findable', () => {
  it('searches the vendor rule id — the identifier printed on the device console', () => {
    const clause = searchClause({ search: 'POLICY-55' });
    assert.ok(
      /rule_id_vendor ILIKE \$\d+/.test(clause),
      `vendor rule id is not searched: ${clause}`
    );
  });

  it('searches the comment, where the rule description usually lives', () => {
    const clause = searchClause({ search: 'payroll' });
    assert.ok(/\bcomment ILIKE \$\d+/.test(clause), `comment is not searched: ${clause}`);
  });

  it('keeps every field it already searched', () => {
    const clause = searchClause({ search: 'web-dmz' });
    for (const field of ['rule_name', 'src_addresses::text', 'dst_addresses::text', 'services::text']) {
      assert.ok(clause.includes(`${field} ILIKE`), `${field} stopped being searched`);
    }
  });

  it('⛔ matches sequence_number EXACTLY for an integer term, never as text', () => {
    // `sequence_number::text ILIKE '%55%'` would also match 155, 550 and 1550 —
    // a different, wrong answer that looks like a working search. The integer
    // is bound separately and compared with `=`.
    const { where, params } = buildFilters(DEVICE, { search: '55' });
    assert.ok(/sequence_number = \$\d+/.test(where), `no exact sequence match: ${where}`);
    assert.ok(
      !/sequence_number\s*::\s*text/.test(where),
      `sequence_number is matched as text, which also matches 155 and 550: ${where}`
    );
    assert.ok(params.includes(55), `55 was not bound as an integer: ${JSON.stringify(params)}`);
    assert.ok(params.includes('%55%'), 'the ILIKE arms lost their term');
  });

  it('⛔ binds NO integer parameter for a non-integer term', () => {
    const { where, params } = buildFilters(DEVICE, { search: 'web-dmz' });
    assert.ok(!/sequence_number/.test(where), `a text search reached sequence_number: ${where}`);
    assert.ok(
      params.every((p) => typeof p !== 'number'),
      `a text search bound a number: ${JSON.stringify(params)}`
    );
  });

  it('treats a mixed term as text only', () => {
    for (const term of ['55a', 'rule-55', '5.5', '-55', '', ' ']) {
      const { where } = buildFilters(DEVICE, { search: term });
      assert.ok(!/sequence_number/.test(where), `"${term}" reached sequence_number: ${where}`);
    }
  });

  it('⛔ does not bind an out-of-range integer, which int4 would reject', () => {
    // sequence_number is INTEGER. `9999999999` as an `= $n` bind raises 22003
    // and the page would report that it could not read the policy — over a
    // healthy ruleset, which is the indicatorWindow OFFSET_CEILING lesson.
    const { where, params } = buildFilters(DEVICE, { search: '9999999999' });
    assert.ok(!/sequence_number/.test(where), `out-of-range integer was bound: ${where}`);
    assert.ok(params.includes('%9999999999%'), 'the ILIKE arms should still search it as text');
  });

  it('⛔ never interpolates a search value into the SQL text', () => {
    const nasty = "55' OR 1=1 --";
    const { where, params } = buildFilters(DEVICE, { search: nasty, zone: nasty, action: nasty });
    assert.ok(!where.includes(nasty), `raw value reached the SQL: ${where}`);
    assert.ok(!where.includes('OR 1=1'), `raw value reached the SQL: ${where}`);
    assert.ok(where.includes('$1'), 'device_id must stay a bound parameter');
    assert.equal(params[0], DEVICE);
  });

  it('keeps the non-search filters working unchanged', () => {
    const { where, params } = buildFilters(DEVICE, {
      action: 'deny,drop', enabled: 'false', nat: 'true', zone: 'untrust',
    });
    assert.ok(where.includes('action = ANY('), 'the comma-separated action list regressed');
    assert.ok(where.includes('enabled = $'), 'the enabled filter regressed');
    assert.ok(where.includes('nat_enabled = $'), 'the NAT filter regressed');
    assert.ok(where.includes('src_zones @>'), 'the zone filter regressed');
    assert.deepEqual(params[1], ['deny', 'drop']);
  });
});

describe('⛔ sort options move with their reasoning intact', () => {
  it('defaults to sequence and rejects an unknown key', () => {
    assert.equal(resolveSort({}).sortKey, 'sequence');
    assert.equal(resolveSort({ sort: 'nonsense' }).sortKey, 'sequence');
    assert.equal(resolveSort({ sort: 'hits' }).sortKey, 'hits');
    assert.equal(resolveSort({ sort: 'hits' }).orderBy, SORT_OPTIONS.hits);
  });

  it('⛔ keeps NULLS LAST on the hit-count sort', () => {
    // Postgres sorts NULLs FIRST in a DESC ordering, so without this every
    // UNMEASURED rule heads the "most hits" list ahead of the busiest rules.
    assert.ok(/NULLS LAST/.test(SORT_OPTIONS.hits));
    assert.ok(/NULLS LAST/.test(SORT_OPTIONS.sequence));
  });

  it('emits only a known literal as ORDER BY, never caller text', () => {
    const { orderBy } = resolveSort({ sort: 'sequence_number; DROP TABLE firewall_rules' });
    assert.ok(Object.values(SORT_OPTIONS).includes(orderBy));
  });
});

// ── THE SIX COLLECTION STATES ─────────────────────────────────────────────
// `total` is the device's UNFILTERED rule count, `filtered` the count matching
// the current filters. Only the pair can tell "this firewall has no rules
// collected" from "your filters match none of its rules", and conflating them
// is the reported symptom.
describe('⛔ the six collection states', () => {
  it('1. never collected — no rules at all is a COLLECTION gap, not an empty policy', () => {
    assert.equal(emptyReason({ total: 0, filtered: 0, page: 1, totalPages: 1 }), 'no_rules_collected');
  });

  it('2. stale — rules present, and the page claims nothing about their age', () => {
    // This page cannot see when the ruleset was collected. It must therefore
    // neither claim freshness nor claim emptiness: rows exist, so there is no
    // empty state at all.
    assert.equal(emptyReason({ total: 706, filtered: 706, page: 1, totalPages: 15 }), null);
    const all = Object.values(EMPTY_STATES).map((s) => `${s.title} ${s.message}`).join(' ').toLowerCase();
    for (const word of ['up to date', 'current as of', 'freshly collected']) {
      assert.ok(!all.includes(word), `an empty state claims freshness: "${word}"`);
    }
  });

  it('3. partial collection — fewer rules than one page is still a measured answer', () => {
    assert.equal(emptyReason({ total: 12, filtered: 12, page: 1, totalPages: 1 }), null);
    // and a filter over that short list that matches nothing is no_match, not
    // a collection gap
    assert.equal(emptyReason({ total: 12, filtered: 0, page: 1, totalPages: 1 }), 'no_match');
  });

  it('4. ⛔ currently failing — an uncountable policy NEVER reads as "no rules"', () => {
    // A failed COUNT is not a measurement of zero. Both unknown counts must
    // yield no claim at all, so the page can say it could not tell.
    for (const total of [null, undefined, NaN, 'x']) {
      assert.notEqual(
        emptyReason({ total, filtered: 0, page: 1, totalPages: 1 }),
        'no_rules_collected',
        `unknown total=${String(total)} claimed the firewall has no rules`
      );
      assert.equal(emptyReason({ total, filtered: 0, page: 1, totalPages: 1 }), null);
    }
    for (const filtered of [null, undefined, NaN]) {
      assert.equal(emptyReason({ total: 706, filtered, page: 1, totalPages: 15 }), null);
    }
    assert.equal(emptyReason(), null);
    assert.equal(emptyReason({}), null);
  });

  it('5. just recovered — rules present again after zero', () => {
    assert.equal(emptyReason({ total: 0, filtered: 0, page: 1, totalPages: 1 }), 'no_rules_collected');
    assert.equal(emptyReason({ total: 706, filtered: 706, page: 1, totalPages: 15 }), null);
  });

  it('6. healthy — 706 rules, and page 2 is where sequence 55 lives', () => {
    const { pageWindow } = require('../lib/pagination');
    const w = pageWindow(2, RULE_PAGE_SIZE, 706);
    assert.equal(w.offset, 50);
    assert.equal(w.limit, 50);
    // sequence 55 is the 55th rule in sequence order: offset 50, within page 2.
    assert.ok(55 > w.offset && 55 <= w.offset + w.limit, 'sequence 55 is not on page 2');
    assert.equal(emptyReason({ total: 706, filtered: 706, page: 2, totalPages: w.totalPages }), null);
  });
});

describe('⛔ defect 1: a page past the end must not read as an empty policy', () => {
  it('clamps ?page=60 on a 706-rule device to the LAST page', () => {
    const { pageWindow } = require('../lib/pagination');
    const w = pageWindow(60, RULE_PAGE_SIZE, 706);
    assert.equal(w.totalPages, 15);
    assert.equal(w.page, 15, 'page 60 was not clamped to the last page');
    assert.equal(w.offset, 700, 'the clamped offset would still return no rows');
  });

  it('⛔ reports BOTH the page asked for and the page shown', () => {
    const note = describeClampedPage({ requestedPage: 60, shownPage: 15 });
    assert.ok(note.includes('60'), `the requested page is not named: ${note}`);
    assert.ok(note.includes('15'), `the page actually shown is not named: ${note}`);
  });

  it('says nothing when no clamp happened', () => {
    assert.equal(describeClampedPage({ requestedPage: 2, shownPage: 2 }), '');
    assert.equal(describeClampedPage({ requestedPage: 1, shownPage: 1 }), '');
    assert.equal(describeClampedPage(null), '');
    assert.equal(describeClampedPage({}), '');
  });

  it('⛔ is about the PAGE NUMBER only — it may not describe the policy', () => {
    const note = describeClampedPage({ requestedPage: 60, shownPage: 15 });
    const lower = note.toLowerCase();
    // Same contract as indicatorWindow's describeStalePage: no all-clear, and
    // no implication that anything was deleted.
    for (const banned of ['no rules', 'clean', 'all clear', 'none found', 'not present',
      'secure', 'safe', 'empty', 'deleted', 'removed from the firewall']) {
      assert.ok(!lower.includes(banned), `the clamp note claims "${banned}": ${note}`);
    }
  });

  it('handles the state that becomes unreachable once clamping works', () => {
    // Kept rather than assumed away: if a future caller forgets to clamp, the
    // page must still say "that page does not exist" and not "no rules".
    assert.equal(emptyReason({ total: 706, filtered: 706, page: 60, totalPages: 15 }), 'page_past_end');
    assert.equal(emptyReason({ total: 706, filtered: 706, requestedPage: 60, totalPages: 15 }), 'page_past_end');
  });
});

describe('⛔ the three empty states are worded APART', () => {
  const reasons = ['no_rules_collected', 'no_match', 'page_past_end'];

  it('every reason has a registered title and message', () => {
    for (const r of reasons) {
      assert.ok(EMPTY_STATES[r], `no copy registered for ${r}`);
      assert.ok(EMPTY_STATES[r].title && EMPTY_STATES[r].message, `${r} is missing title or message`);
    }
    assert.ok(EMPTY_STATES.unknown, 'no copy for an uncountable policy');
  });

  it('⛔ no_match and no_rules_collected share no sentence', () => {
    const gap = EMPTY_STATES.no_rules_collected;
    const miss = EMPTY_STATES.no_match;
    assert.notEqual(gap.title, miss.title);
    assert.notEqual(gap.message, miss.message);
    assert.ok(!gap.message.includes(miss.message), 'the collection gap repeats the filter sentence');
    assert.ok(!miss.message.includes(gap.message), 'the filter miss repeats the collection sentence');
    // The reported symptom was ONE sentence serving both.
    assert.ok(
      !Object.values(EMPTY_STATES).some((s) => s.message === 'No rules match these filters.'),
      'the single conflated sentence is still in use'
    );
  });

  it('⛔ no_match states that FILTERS are narrowing, so it cannot read as "not on the firewall"', () => {
    const m = EMPTY_STATES.no_match.message.toLowerCase();
    assert.ok(/filter/.test(m), `no_match does not mention filters: ${m}`);
    assert.ok(
      /rule/.test(m) && /(this firewall|collected|policy)/.test(m),
      `no_match does not say rules exist on the device: ${m}`
    );
  });

  it('⛔ no_rules_collected does not claim the firewall has an empty policy', () => {
    const text = `${EMPTY_STATES.no_rules_collected.title} ${EMPTY_STATES.no_rules_collected.message}`;
    const lower = text.toLowerCase();
    assert.ok(/collect/.test(lower), `it does not name collection as the gap: ${text}`);
    for (const banned of [
      'this firewall has no rules', 'the policy is empty', 'no rules exist',
      'has no policy', 'nothing is configured',
    ]) {
      assert.ok(!lower.includes(banned), `it claims the policy is empty: "${banned}"`);
    }
  });

  it('⛔ no empty state may read as an all-clear about the estate', () => {
    for (const [key, s] of Object.entries(EMPTY_STATES)) {
      const lower = `${s.title} ${s.message}`.toLowerCase();
      for (const banned of ['all clear', 'no threats', 'nothing to worry', 'secure', 'clean']) {
        assert.ok(!lower.includes(banned), `${key} reads as an all-clear: "${banned}"`);
      }
    }
  });

  it('⛔ the uncountable state blames the read, not the firewall', () => {
    const lower = `${EMPTY_STATES.unknown.title} ${EMPTY_STATES.unknown.message}`.toLowerCase();
    assert.ok(/could not|cannot|unable/.test(lower), 'it does not say the read failed');
    assert.ok(!/no rules/.test(lower), 'an unreadable count claims there are no rules');
  });
});

describe('the page size is one definition', () => {
  it('is unchanged at 50 and is exported for the page to import', () => {
    assert.equal(RULE_PAGE_SIZE, 50);
  });
});

describe('⛔ the search field label names what is actually searched', () => {
  it('the page does not still advertise the old three fields', () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const src = fs.readFileSync(
      path.join(__dirname, '..', 'app', '(dashboard)', 'devices', '[id]', 'rules', 'page.js'),
      'utf8'
    );
    assert.ok(
      !src.includes('Search (name / IP / port)'),
      'the label still omits rule id, sequence and comment'
    );
    const label = (src.match(/htmlFor="search">([^<]*)</) || [])[1] || '';
    assert.ok(/rule id|rule-id|id/i.test(label), `the label does not mention the rule id: "${label}"`);
    assert.ok(/#|seq/i.test(label), `the label does not mention the sequence number: "${label}"`);
  });
});

// ── ⛔ THE PAGE ITSELF ─────────────────────────────────────────────────────
// Everything above proves the MODULE behaves. None of it proves the PAGE
// consults it — and `app/(dashboard)/devices/[id]/rules/page.js` cannot be
// `require`d into this suite, so these are source assertions, which is stated
// rather than implied. They exist because the pure tests above would stay green
// with the page still hand-rolling its own unclamped offset: the exact
// guard-that-cannot-fire shape this repo keeps finding.
describe('⛔ the page consults the shared pagination rather than its own arithmetic', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const { stripComments } = require('./stripComments');
  const PAGE = stripComments(fs.readFileSync(
    path.join(__dirname, '..', 'app', '(dashboard)', 'devices', '[id]', 'rules', 'page.js'),
    'utf8'
  ));

  it('imports and CALLS pageWindow', () => {
    assert.match(PAGE, /from\s+'[^']*lib\/pagination'/, 'the page does not import lib/pagination');
    // An import alone is not use — CLAUDE.md records a guard satisfied by an
    // import line twice.
    assert.match(PAGE, /pageWindow\s*\(/, 'the page imports pageWindow and never calls it');
  });

  it('⛔ no longer computes its own OFFSET — that was the unclamped defect', () => {
    // ⛔ THE FIRST DRAFT OF THIS ASSERTION WAS `/\(\s*page\s*-\s*1\s*\)\s*\*/`
    // AND THE MUTATION SURVIVED IT: `(requestedPage - 1) * RULE_PAGE_SIZE` does
    // not contain `(page`, so the page could go back to hand-rolling an
    // unclamped offset with this suite green. The positive assertion is the
    // load-bearing half — the LIMIT and OFFSET must come FROM the window —
    // because a negative scan can always be stepped around by a rename.
    assert.match(
      PAGE,
      /win\.limit/,
      'the LIMIT must come from the clamped window'
    );
    assert.match(
      PAGE,
      /win\.offset/,
      'the OFFSET must come from the clamped window — that is the whole fix'
    );
    assert.ok(
      !/-\s*1\s*\)\s*\*\s*RULE_PAGE_SIZE/.test(PAGE),
      'the page still derives an offset from a page number itself, so it can still exceed the end'
    );
    assert.ok(
      !/Math\.ceil\(\s*total\s*\//.test(PAGE),
      'the page still derives totalPages itself, which can disagree with the window it fetched'
    );
  });

  it('⛔ reads the UNFILTERED device total, which is what separates the two empty states', () => {
    assert.match(PAGE, /deviceTotal/, 'the page does not read an unfiltered total');
    assert.match(
      PAGE,
      /COUNT\(\*\)::int AS total FROM firewall_rules WHERE device_id = \$1/,
      'the unfiltered count must not carry the filters, or it cannot tell a gap from a miss'
    );
  });

  it('⛔ an absent count stays null and is never read as a measured zero', () => {
    assert.ok(
      !/rows\[0\]\?\.total \?\? 0/.test(PAGE),
      'a count the driver did not return is being read as zero, which claims a collection gap'
    );
    assert.match(PAGE, /rows\[0\]\?\.total \?\? null/, 'the counts must default to null');
  });

  it('⛔ renders a distinct empty state and the clamp note', () => {
    assert.match(PAGE, /emptyReason\s*\(/, 'the page does not ask why the view is empty');
    assert.match(PAGE, /EMPTY_STATES\[/, 'the page does not resolve the registered copy');
    // ⛔ RESOLVING IT IS NOT RENDERING IT. `/EMPTY_STATES\[/` matches the
    // assignment, so disabling the render (`{false ? (`) left this green with
    // no empty state reachable at all — the third assertion in this file to
    // have matched a computation instead of its output. The branch itself is
    // the guard.
    assert.match(
      PAGE,
      /\{\s*emptyState\s*\?/,
      'the empty state is resolved and its render is not gated on it — it is unreachable'
    );
    assert.match(PAGE, /describeClampedPage\s*\(/, 'the page does not report a clamped page number');
    // ⛔ `/\{clampNote/` WAS NOT ENOUGH AND THE MUTATION SURVIVED IT: it also
    // matches the `{clampNote}` INSIDE the block, so disabling the conditional
    // (`{false && (`) left the suite green with the note unreachable. The
    // GUARD is the conditional itself.
    assert.match(
      PAGE,
      /\{\s*clampNote\s*&&/,
      'the clamp note is computed and its render is not gated on it — it is unreachable'
    );
    assert.ok(
      !/No rules match these filters\./.test(PAGE),
      'the single conflated sentence is still on the page'
    );
  });

  it('⛔ an unreadable count falls to the "could not read" copy, never to a gap', () => {
    // `emptyReason` returns null for an unknown count; the page must map that
    // to EMPTY_STATES.unknown rather than to no_rules_collected.
    assert.match(
      PAGE,
      /emptyReason\([^)]*\)\s*\|\|\s*'unknown'/,
      'an unexplained empty view must say the count could not be read'
    );
  });
});
