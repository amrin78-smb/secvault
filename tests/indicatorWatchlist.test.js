'use strict';

// tests/indicatorWatchlist.test.js
//
// ⛔ WHAT THIS FILE IS FOR.
//
// Every bug this surface can ship is one of three shapes, and the cases below
// lead with the first because it is the one that regresses silently:
//
//   1. A FAILED READ RENDERED AS A RESULT. An empty hit list reading as "this
//      fleet is clean"; a watchlist nobody could read reading as "nobody has
//      added an indicator"; a total summed over the rows that happened to parse.
//      Each produces a confident, plausible, wrong number rather than a crash,
//      so every group here includes the "could not measure" case and not only
//      pass and fail.
//   2. A UNIT ERROR. `hitRows` counts grain rows and `totalMatches` sums
//      `hit_count`; the production Phase 1 plant measured 84 against 1,438. They
//      are asserted apart deliberately.
//   3. A SECOND DEFINITION. `value_normalised` is THE MATCH KEY. A validator
//      with its own normaliser stores a key the collector re-derives
//      differently — an indicator the operator can see, that is counted as
//      armed, and that can never match. The tests below drive the REAL
//      `normaliseIndicatorValue` and compare against it rather than against
//      hand-typed expectations.
//
// ⛔ AND THE VOCABULARY IS DERIVED, NOT LISTED. `INDICATOR_TYPE_META` must hold
// exactly one entry per `INDICATOR_TYPES` member, because a hand-named SUBSET of
// that vocabulary is bug B1 (see lib/syslog/indicatorMatch.js's BUCKET_PROPERTY
// header: four silent faults, one of which reported a dead row as ARMED). The
// set equality below is what stops a fifth type being silently missing from the
// form, and the module-load throw is tested by actually provoking it.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync, execFileSync } = require('node:child_process');

const { stripComments } = require('./stripComments');

const {
  INDICATOR_TYPE_META,
  SEVERITIES,
  WATCHLIST_CLAIM,
  ABSENCE_CLAIM,
  INDICATOR_STATES,
  MATCHED_FILTERS,
  NO_SOURCE,
  BULK_SOURCE_MIN,
  INDICATOR_PAGE_SIZE,
  INDICATOR_PAGE_SIZES,
  INDICATOR_FILTER_KEYS,
  validateIndicatorInput,
  describeArmedState,
  summariseHits,
  coverageNote,
  deleteRefusal,
  resolveIndicatorQuery,
  summariseSources,
  describeSourceGroup,
  MATCH_SERIES_MAX_DAYS,
  MATCH_SERIES_DEFAULT_DAYS,
  DAY_STATES,
  MATCH_SERIES_CLAIM,
  MATCH_AXIS_CLAIM,
  MATCH_AXES,
  MATCHED_FIELD_META,
  buildMatchSeries,
  summariseMatchAxis,
} = require('../lib/engines/indicatorWatchlist');

// ⛔ THE RETENTION WINDOW IS DRIVEN, NOT RESTATED. `MATCH_SERIES_MAX_DAYS`
// exists because indicatorHitRetention keeps the newest row per (indicator,
// firewall) pair at ANY age, so a day beyond the window under-reports while
// looking measured. Asserting the two against each other is what stops the cap
// being edited wider than the window it protects.
const {
  DEFAULT_INDICATOR_HIT_RETENTION_DAYS,
} = require('../lib/engines/indicatorHitRetention');

// ⛔ THE SHARED PAGER AND THE SHARED QUERY ARITHMETIC ARE DRIVEN, NOT SCRAPED.
// Asserting that the engine's source mentions `resolvePage` is satisfied by the
// import line — the `useFocusTrap`-satisfied-by-an-import failure this repo
// records twice. What is asserted below is that the engine's answers EQUAL
// these functions' answers over a grid, which a second local `parseInt` could
// not survive.
const { resolvePage, resolvePageSize, MAX_PAGE_SIZE } = require('../lib/pagination');
const { NON_FILTER_PARAMS, mergeFilterQuery } = require('../lib/urlFilters');

const {
  INDICATOR_TYPES,
  MATCHED_FIELDS,
  normaliseIndicatorValue,
} = require('../lib/syslog/indicatorMatch');

// The OTHER engine that ranks these words, driven rather than scraped.
const { severityRank } = require('../lib/engines/workQueue');

const ENGINE_PATH = path.join(__dirname, '..', 'lib', 'engines', 'indicatorWatchlist.js');

/**
 * Load a FRESH copy of the engine against a stubbed matcher, then restore both
 * cache entries.
 *
 * ⛔ A CACHE SWAP IS THE ONLY WAY TO PROVE THE IMPORT IS CONSULTED. The engine
 * DESTRUCTURES `normaliseIndicatorValue` at module load, so patching the live
 * exports object afterwards changes nothing — and asserting the identifier
 * merely APPEARS in the source is satisfied by the import line itself, which is
 * verbatim the `useFocusTrap`-satisfied-by-an-import failure this repo records.
 * ⛔ The stub also answers `derivePrefixMinimum`'s probe, which runs at load.
 * ⛔ The fake cache entry is a plain object rather than a `Module` instance:
 * node's fast path reads only presence plus `loaded`, so this depends on a Node
 * internal and is stated rather than left to be discovered.
 */
function withStubbedMatcher(overrides, fn) {
  const matchPath = require.resolve('../lib/syslog/indicatorMatch');
  const enginePath = require.resolve('../lib/engines/indicatorWatchlist');
  const realMatchEntry = require.cache[matchPath];
  const realEngineEntry = require.cache[enginePath];
  const realMatch = require('../lib/syslog/indicatorMatch');
  try {
    require.cache[matchPath] = {
      id: matchPath, filename: matchPath, loaded: true, children: [], paths: [],
      exports: Object.assign({}, realMatch, overrides),
    };
    delete require.cache[enginePath];
    // eslint-disable-next-line global-require
    return fn(require('../lib/engines/indicatorWatchlist'));
  } finally {
    require.cache[matchPath] = realMatchEntry;
    require.cache[enginePath] = realEngineEntry;
  }
}

/** Run a snippet in a child process under a fixed TZ. Returns trimmed stdout. */
function inZone(tz, script) {
  const r = spawnSync(process.execPath, ['-e', script], {
    cwd: path.join(__dirname, '..'),
    env: Object.assign({}, process.env, { TZ: tz }),
    encoding: 'utf8',
  });
  assert.equal(r.status, 0, `child failed under TZ=${tz}: ${r.stderr}`);
  return (r.stdout || '').trim();
}

/** An object whose every property read throws — the one input a bare `obj.x` cannot survive. */
function hostile() {
  return new Proxy({}, { get() { throw new Error('hostile getter'); } });
}

/**
 * A describable name for a test input, which `JSON.stringify` is not: it reads
 * properties, so it THROWS on `hostile()` and the failure then names the
 * harness instead of the case. Found by this file's first run — six subtests
 * reported 'hostile getter' while the engine itself had survived every one.
 */
function label(value) {
  if (value === null) return 'null';
  if (value === undefined) return 'undefined';
  if (typeof value === 'object') {
    try { return JSON.stringify(value); } catch { return '<unreadable object>'; }
  }
  return `${typeof value} ${String(value)}`;
}

/**
 * The all-clear vocabulary this surface may never print.
 *
 * ⛔ ONE LIST, ASSERTED AGAINST EVERY SENTENCE THAT COULD READ AS AN ABSENCE.
 * It was local to the ABSENCE_CLAIM group until `describeSourceGroup` arrived
 * with a per-source sentence that answers the same question one grain down
 * ("has this feed matched anything"). A second copy of the list is the shape of
 * duplication this repo has watched drift every time: the copy that loses a
 * word is the one guarding the newer sentence, which is the one nobody has read
 * yet.
 */
const ABSENCE_BANNED = [
  'no threats', 'clean', 'all clear', 'secure', 'none found', 'not present', 'safe',
];

// ──────────────────────────────────────────────────────────────────────────
describe('INDICATOR_TYPE_META is derived from the matcher, never hand-typed', () => {
  it('holds exactly one entry per INDICATOR_TYPES member — the set equality that stops B1', () => {
    const offered = INDICATOR_TYPE_META.map((m) => m.type);
    const known = Object.values(INDICATOR_TYPES);
    // Both directions: a missing type is a shipped matcher capability the
    // operator cannot reach, and an extra one is a form offering something
    // nothing will ever match.
    assert.deepEqual([...offered].sort(), [...known].sort());
    // ⛔ AND THE DUPLICATE CHECK HAS TO BE A SET, which the length comparison
    // above could never be: two INDICATOR_TYPES keys holding one value appear in
    // BOTH arrays, so the sorted deepEqual passes while the form offers the same
    // type twice. The old assertion carried the word 'no duplicates' and did not
    // test for one.
    assert.equal(new Set(offered).size, offered.length, 'no duplicate type offered');
  });

  it('preserves the matcher\'s own iteration order', () => {
    assert.deepEqual(INDICATOR_TYPE_META.map((m) => m.type), Object.values(INDICATOR_TYPES));
  });

  it('⛔ does NOT offer `cidr` — measured and deferred, not unimplemented', () => {
    assert.equal(INDICATOR_TYPE_META.some((m) => m.type === 'cidr'), false);
    // ⛔ THE LOAD-BEARING PREMISE IS THE `ip` TYPE, NOT THE WORD 'cidr'.
    // `normaliseIndicatorValue('cidr', …)` is null for ANY unknown type string
    // ('banana' too), so asserting that tested the dispatch fallthrough and not
    // CIDR at all. B1's fourth fault was that "a normalised CIDR network would
    // have become a matchable exact IPv4 key, firing on one host while being
    // reported as range coverage" — so what must hold is that the type we DO
    // offer refuses the syntax.
    assert.equal(normaliseIndicatorValue(INDICATOR_TYPES.IP, '10.0.0.0/8'), null);
    assert.equal(normaliseIndicatorValue(INDICATOR_TYPES.IP, '10.0.0.0/32'), null);
    // And an unknown type is null whatever it is called, which is a weaker and
    // separate fact.
    assert.equal(normaliseIndicatorValue('cidr', '10.0.0.0/8'), null);
    assert.equal(normaliseIndicatorValue('banana', '10.0.0.0/8'), null);
  });

  it('gives every type a label, help text, an example and at least one matched field', () => {
    for (const m of INDICATOR_TYPE_META) {
      assert.equal(typeof m.label, 'string');
      assert.ok(m.label.length > 0, `${m.type} label`);
      assert.equal(typeof m.help, 'string');
      assert.ok(m.help.length > 20, `${m.type} help is a sentence, not a word`);
      assert.equal(typeof m.example, 'string');
      assert.ok(m.example.length > 0, `${m.type} example`);
      assert.ok(Array.isArray(m.matchedFields) && m.matchedFields.length > 0, `${m.type} fields`);
    }
  });

  it('names only real `indicator_hits.matched_field` values — it is a schema contract', () => {
    const real = new Set(Object.values(MATCHED_FIELDS));
    for (const m of INDICATOR_TYPE_META) {
      for (const f of m.matchedFields) assert.ok(real.has(f), `${m.type} -> ${f}`);
    }
    // The `ip` type genuinely reaches two columns; a surface showing one would
    // understate where an IP indicator can fire.
    const ip = INDICATOR_TYPE_META.find((m) => m.type === INDICATOR_TYPES.IP);
    assert.deepEqual([...ip.matchedFields].sort(), [MATCHED_FIELDS.DST_IP, MATCHED_FIELDS.SRC_IP].sort());
  });

  it('every example VALIDATES against the real matcher — an example that cannot be stored is a lie', () => {
    for (const m of INDICATOR_TYPE_META) {
      const r = validateIndicatorInput({ type: m.type, value: m.example });
      assert.equal(r.ok, true, `${m.type}: ${JSON.stringify(r.errors)}`);
    }
  });

  it('is frozen, entries and field lists included', () => {
    assert.equal(Object.isFrozen(INDICATOR_TYPE_META), true);
    for (const m of INDICATOR_TYPE_META) {
      assert.equal(Object.isFrozen(m), true, m.type);
      assert.equal(Object.isFrozen(m.matchedFields), true, m.type);
    }
  });

  // ⛔ THE COULD-NOT-MEASURE CASE FOR THE VOCABULARY ITSELF: a type the matcher
  // knows and this file has no words for. Both silent alternatives were
  // rejected (skip it = B1's shape; synthesise a label = invented help text),
  // so the module must THROW at load. Provoked rather than read, by swapping
  // the matcher in `require.cache` — tests/moduleLoad.test.js then turns that
  // throw into a build failure on the real commit.
  it('⛔ THROWS AT MODULE LOAD for a matcher type with no operator-facing description', () => {
    const matchPath = require.resolve('../lib/syslog/indicatorMatch');
    const enginePath = require.resolve('../lib/engines/indicatorWatchlist');
    const realMatchEntry = require.cache[matchPath];
    const realEngineEntry = require.cache[enginePath];
    const realMatch = require('../lib/syslog/indicatorMatch');

    try {
      require.cache[matchPath] = {
        id: matchPath,
        filename: matchPath,
        loaded: true,
        children: [],
        paths: [],
        exports: Object.assign({}, realMatch, {
          INDICATOR_TYPES: Object.freeze(
            Object.assign({}, realMatch.INDICATOR_TYPES, { CIDR: 'cidr' }),
          ),
        }),
      };
      delete require.cache[enginePath];
      assert.throws(
        () => require('../lib/engines/indicatorWatchlist'),
        (err) => {
          // ⛔ THE SENTENCE THAT IDENTIFIES *THIS* GUARD, not merely two words
          // that any init-time throw might happen to contain. `/cidr/` plus
          // `/description/i` could be satisfied by an unrelated failure.
          assert.match(err.message, /cidr/);
          assert.match(err.message, /TYPE_DESCRIPTIONS/);
          assert.match(err.message, /same commit/);
          return true;
        },
      );
    } finally {
      require.cache[matchPath] = realMatchEntry;
      require.cache[enginePath] = realEngineEntry;
    }

    // ⛔ BOTH MODULES ARE CHECKED BACK, not just the engine. A botched MATCHER
    // restore is the one that would poison other subjects, and nothing was
    // asserting it. (The suite runs a file per process — scripts/runTests.js
    // spawns `node --test <files>` — so a leak is contained to this file; the
    // assertion is what makes that containment checkable rather than assumed.)
    const matchAfter = require('../lib/syslog/indicatorMatch');
    assert.equal(matchAfter, realMatch, 'the real matcher is back');
    assert.equal('CIDR' in matchAfter.INDICATOR_TYPES, false, 'and carries no fake type');
    assert.equal(
      require('../lib/engines/indicatorWatchlist').INDICATOR_TYPE_META,
      INDICATOR_TYPE_META,
      'and the engine is the same object this file imported',
    );
  });

  it('moduleLoad.test.js really does turn that throw into a build failure', () => {
    // ⛔ A CROSS-FILE CLAIM THE COMMENT ABOVE MAKES, PINNED. The throw is only a
    // gate because something requires this file; if lib/engines ever left that
    // guard's DIRS, or this engine joined its PARSE_ONLY set, the throw would
    // become unreachable and the vocabulary could go out of step in silence.
    const guard = stripComments(fs.readFileSync(
      path.join(__dirname, 'moduleLoad.test.js'), 'utf8',
    ));
    assert.match(guard, /'lib\/engines'/, 'moduleLoad still sweeps lib/engines');
    assert.equal(
      /indicatorWatchlist/.test(guard), false,
      'this engine is not exempted from the load sweep',
    );
  });
});

// ──────────────────────────────────────────────────────────────────────────
describe('SEVERITIES', () => {
  it('⛔ carries `null` as a REAL member — UNRATED is an answer, not an absence', () => {
    assert.ok(SEVERITIES.includes(null), 'unrated must be an offerable choice');
    assert.equal(SEVERITIES[SEVERITIES.length - 1], null, 'and it sits last, after the rated ones');
  });

  it('is frozen and worst-first', () => {
    assert.equal(Object.isFrozen(SEVERITIES), true);
    const rated = SEVERITIES.filter((s) => s !== null);
    assert.deepEqual(rated, ['critical', 'high', 'medium', 'low', 'info']);
  });

  it('⛔ every word here RANKS in lib/engines/workQueue.js, and ranks worst-first', () => {
    // One severity vocabulary, so a future `indicator_hit` work-queue source has
    // nothing to reconcile.
    //
    // ⛔ ITS EXPORTED FUNCTION IS DRIVEN, NOT ITS SOURCE SCRAPED. The first
    // version of this test regex'd `SEVERITY_RANK = {...}` out of that file,
    // which fails on CORRECT code the moment the table is expressed any other
    // way (Object.fromEntries, an array, a nested brace) — the cry-wolf
    // direction, which is how a guard gets waived. It also could not see the
    // ORDERING claim, because it sorted both sides.
    const rated = SEVERITIES.filter((s) => s !== null);
    const ranks = rated.map((s) => severityRank(s));
    for (const [i, r] of ranks.entries()) {
      assert.equal(Number.isFinite(r), true, `${rated[i]} has no rank in workQueue.js`);
    }
    assert.equal(new Set(ranks).size, rated.length, 'no two words share a rank');
    assert.deepEqual(ranks, [...ranks].sort((a, b) => a - b), 'SEVERITIES is worst-first');
    // A word workQueue does not know falls back to its `medium` rank, which is
    // why "has a finite rank" alone would not be enough: the set must be exact.
    assert.equal(ranks.length, 5);
  });
});

// ──────────────────────────────────────────────────────────────────────────
describe('the two claims this surface is allowed to make', () => {
  // ⛔ EACH BANNED WORDING GETS ITS OWN ASSERTION, so a failure names the one
  // that crept in rather than reporting that "a word" did.
  for (const word of ABSENCE_BANNED) {
    it(`⛔ ABSENCE_CLAIM does not contain "${word}"`, () => {
      assert.equal(
        ABSENCE_CLAIM.toLowerCase().includes(word),
        false,
        `ABSENCE_CLAIM may not read as an all-clear: it contains "${word}"`,
      );
    });
  }

  it('ABSENCE_CLAIM says what it IS, not only what it is not', () => {
    const t = ABSENCE_CLAIM.toLowerCase();
    // It must state the two measured coverage gaps, because those are the
    // reason an empty list is not a measurement of absence.
    assert.ok(t.includes('observed'), 'names what SecVault saw');
    assert.ok(t.includes('hostname'), 'names the hostname coverage gap');
    assert.ok(/palo alto/.test(t), 'names the vendor that writes no plain-allow URL row');
    assert.ok(t.includes('coverage'), 'points at the coverage figures');
    assert.ok(ABSENCE_CLAIM.length > 120, 'a one-liner cannot carry the caveat');
  });

  it('⛔ WATCHLIST_CLAIM does not claim a connection succeeded', () => {
    const t = WATCHLIST_CLAIM.toLowerCase();
    assert.ok(t.includes('log line'), 'a hit is an observation of a log line');
    assert.ok(/blocked/.test(t), 'a blocked request is a hit — Palo Alto writes no allow row');
    // The inference the reader wants to make, refused by name.
    assert.equal(/\bcontacted\b/.test(t), false, 'never "contacted"');
    assert.equal(/\bcompromised\b/.test(t), false, 'never "compromised"');
    assert.equal(/\bguarantee\b/.test(t), false);
  });


});

// ──────────────────────────────────────────────────────────────────────────
describe('validateIndicatorInput — the refusals first', () => {
  it('⛔ an unreadable input is refused, never treated as an empty form', () => {
    for (const bad of [null, undefined, 'domain', 42, [], [{ type: 'domain' }], true]) {
      const r = validateIndicatorInput(bad);
      assert.equal(r.ok, false, label(bad));
      assert.equal(r.normalised, null);
      assert.ok(Object.keys(r.errors).length > 0);
    }
  });

  it('never throws, even on an object whose getters throw', () => {
    const r = validateIndicatorInput(hostile());
    assert.equal(r.ok, false);
    assert.equal(r.normalised, null);
  });

  it('a missing type is refused and a missing value is refused', () => {
    const r = validateIndicatorInput({});
    assert.equal(r.ok, false);
    assert.ok(r.errors.type, 'type');
    assert.ok(r.errors.value, 'value');
  });

  it('⛔ an unknown type is refused BY NAME, with the available kinds listed', () => {
    const r = validateIndicatorInput({ type: 'url_regex', value: 'x' });
    assert.equal(r.ok, false);
    assert.match(r.errors.type, /url_regex/);
    for (const m of INDICATOR_TYPE_META) assert.match(r.errors.type, new RegExp(m.type));
  });

  it('⛔ `cidr` is refused with its MEASURED reason, not a generic "unknown type"', () => {
    const r = validateIndicatorInput({ type: 'cidr', value: '10.0.0.0/8' });
    assert.equal(r.ok, false);
    assert.match(r.errors.type, /cidr/);
    assert.match(r.errors.type, /row budget|prefix/i, 'names why it is deferred');
    assert.match(r.errors.type, /exact IP address/i, 'names what to use instead');
  });

  it('⛔ a CIDR typed into the `ip` type is refused as a NETWORK, not as unreadable text', () => {
    // normaliseIp returns null for it, so without the named reason the operator
    // would be told "could not be read as an IP address" and retype it.
    const r = validateIndicatorInput({ type: INDICATOR_TYPES.IP, value: '10.0.0.0/8' });
    assert.equal(r.ok, false);
    assert.match(r.errors.value, /network, not an address/i);
    assert.match(r.errors.value, /row budget|prefix/i);
  });

  it('⛔ a type named twice and disagreeing is refused, never silently resolved', () => {
    const r = validateIndicatorInput({ type: 'domain', indicatorType: 'ip', value: 'evil.com' });
    assert.equal(r.ok, false);
    assert.match(r.errors.type, /two different/i);
  });

  it('accepts either spelling of the type field, and both when they agree', () => {
    assert.equal(validateIndicatorInput({ type: 'domain', value: 'evil.com' }).ok, true);
    assert.equal(validateIndicatorInput({ indicatorType: 'domain', value: 'evil.com' }).ok, true);
    assert.equal(
      validateIndicatorInput({ type: 'domain', indicatorType: 'domain', value: 'evil.com' }).ok,
      true,
    );
  });

  it('⛔ an explicitly empty `types` list refuses everything rather than failing OPEN', () => {
    const r = validateIndicatorInput({ type: 'domain', value: 'evil.com' }, { types: [] });
    assert.equal(r.ok, false);
    assert.match(r.errors.type, /configuration fault/i);
    // A narrowed list is honoured in the ordinary direction too.
    const narrow = validateIndicatorInput({ type: 'ip', value: '1.1.1.1' }, { types: ['domain'] });
    assert.equal(narrow.ok, false);
    assert.match(narrow.errors.type, /"ip"/);
  });

  it('⛔ a supplied `types` list with nothing usable in it refuses too', () => {
    // A third shape beside an explicit [] and a non-array: a list whose members
    // are all non-strings. It must reach the same fail-CLOSED branch, not fall
    // back to the full vocabulary.
    const r = validateIndicatorInput({ type: 'domain', value: 'evil.com' }, { types: [1, 2] });
    assert.equal(r.ok, false);
    assert.match(r.errors.type, /configuration fault/i);
  });

  it('an unreadable `opts` falls back to the matcher\'s own types', () => {
    for (const opts of [null, undefined, {}, { types: 'domain' }, hostile()]) {
      assert.equal(validateIndicatorInput({ type: 'domain', value: 'evil.com' }, opts).ok, true);
    }
  });

  it('⛔ a value the MATCHER cannot normalise is refused at the form, per type', () => {
    const cases = [
      [INDICATOR_TYPES.DOMAIN, 'trusted.com evil.com', /hostname/i],
      [INDICATOR_TYPES.DOMAIN, '/images/a.png', /hostname/i],
      [INDICATOR_TYPES.IP, '192.168.010.1', /octal|ambiguous/i],
      [INDICATOR_TYPES.IP, 'not-an-address', /IP address/i],
      [INDICATOR_TYPES.DOMAIN_SUFFIX, 'evil..com', /empty label/i],
      [INDICATOR_TYPES.HOSTNAME_PREFIX, 'ab', /at least 3 characters/i],
      [INDICATOR_TYPES.HOSTNAME_PREFIX, 'a', /at least 3 characters/i],
    ];
    for (const [type, value, re] of cases) {
      // The premise: the matcher really does refuse it. If it stops refusing,
      // this expectation is wrong and should fail here rather than silently.
      assert.equal(normaliseIndicatorValue(type, value), null, `matcher refuses ${type} ${value}`);
      const r = validateIndicatorInput({ type, value });
      assert.equal(r.ok, false, `${type} ${value}`);
      assert.match(r.errors.value, re, `${type} ${value}`);
    }
  });

  it('the prefix minimum is DERIVED from the matcher, not copied — 3 is refused\'s boundary', () => {
    assert.equal(validateIndicatorInput({ type: INDICATOR_TYPES.HOSTNAME_PREFIX, value: 'ab' }).ok, false);
    assert.equal(validateIndicatorInput({ type: INDICATOR_TYPES.HOSTNAME_PREFIX, value: 'abc' }).ok, true);
  });

  it('a bad value is NOT blamed when the type is the thing that is wrong', () => {
    // With no usable type there is nothing to normalise against, so reporting a
    // value error would send the operator to the wrong field.
    const r = validateIndicatorInput({ type: 'nonsense', value: 'anything at all' });
    assert.equal(r.ok, false);
    assert.ok(r.errors.type);
    assert.equal(r.errors.value, undefined);
  });

  it('⛔ an unknown severity is refused, NEVER defaulted to medium', () => {
    const r = validateIndicatorInput({ type: 'domain', value: 'evil.com', severity: 'sev1' });
    assert.equal(r.ok, false);
    assert.match(r.errors.severity, /sev1/);
    assert.equal(r.normalised, null, 'and nothing is stored with a guessed rating');
    for (const bad of [5, true, {}, 'CRITICAL']) {
      assert.equal(
        validateIndicatorInput({ type: 'domain', value: 'evil.com', severity: bad }).ok,
        false,
        label(bad),
      );
    }
  });

  it('absent or empty severity is UNRATED (null), which is a real answer', () => {
    for (const sev of [undefined, null, '']) {
      const r = validateIndicatorInput({ type: 'domain', value: 'evil.com', severity: sev });
      assert.equal(r.ok, true, label(sev));
      assert.equal(r.normalised.severity, null);
    }
    for (const sev of SEVERITIES.filter((s) => s !== null)) {
      const r = validateIndicatorInput({ type: 'domain', value: 'evil.com', severity: sev });
      assert.equal(r.ok, true, sev);
      assert.equal(r.normalised.severity, sev);
    }
  });

  it('⛔ `isEnabled` is not coerced — Boolean("false") is true, and that would arm a disabled row', () => {
    const base = { type: 'domain', value: 'evil.com' };
    assert.equal(validateIndicatorInput(base).normalised.isEnabled, true, 'absent = column default');
    assert.equal(validateIndicatorInput({ ...base, isEnabled: false }).normalised.isEnabled, false);
    assert.equal(validateIndicatorInput({ ...base, isEnabled: 'false' }).normalised.isEnabled, false);
    assert.equal(validateIndicatorInput({ ...base, isEnabled: 'true' }).normalised.isEnabled, true);
    assert.equal(validateIndicatorInput({ ...base, enabled: false }).normalised.isEnabled, false);
    // ⛔ THE TWO SPELLINGS DISAGREEING IS REFUSED, not silently resolved. Before
    // the fix the FIRST key won, so `{isEnabled: true, enabled: false}` ARMED an
    // indicator somebody had switched off — the dangerous direction, and the
    // `type`/`indicatorType` rule above already said why not to guess.
    const clash = validateIndicatorInput({ ...base, isEnabled: true, enabled: false });
    assert.equal(clash.ok, false);
    assert.match(clash.errors.isEnabled, /disagree/i);
    // Agreeing is fine.
    assert.equal(
      validateIndicatorInput({ ...base, isEnabled: false, enabled: false }).normalised.isEnabled,
      false,
    );
    for (const bad of [0, 1, 'yes', 'on', 'FALSE', {}]) {
      const r = validateIndicatorInput({ ...base, isEnabled: bad });
      assert.equal(r.ok, false, label(bad));
      assert.ok(r.errors.isEnabled);
    }
  });

  it('⛔ an unreadable expiry is REFUSED, not dropped into "never expires"', () => {
    const r = validateIndicatorInput({ type: 'domain', value: 'evil.com', expiresAt: 'next tuesday' });
    assert.equal(r.ok, false);
    assert.match(r.errors.expiresAt, /could not be read/i);
    assert.equal(r.normalised, null);
  });

  it('an absent expiry is "no expiry", and a readable one survives as a Date', () => {
    const none = validateIndicatorInput({ type: 'domain', value: 'evil.com' });
    assert.equal(none.normalised.expiresAt, null);
    const blank = validateIndicatorInput({ type: 'domain', value: 'evil.com', expiresAt: '' });
    assert.equal(blank.normalised.expiresAt, null);
    const set = validateIndicatorInput({
      type: 'domain', value: 'evil.com', expiresAt: '2027-01-01T00:00:00.000Z',
    });
    assert.ok(set.normalised.expiresAt instanceof Date);
    assert.equal(set.normalised.expiresAt.toISOString(), '2027-01-01T00:00:00.000Z');
  });

  it('an expiry handed in as a real Date survives, and a hostile one is refused', () => {
    const d = new Date('2027-06-01T12:00:00.000Z');
    const r = validateIndicatorInput({ type: 'domain', value: 'evil.com', expiresAt: d });
    assert.equal(r.ok, true);
    assert.equal(r.normalised.expiresAt.toISOString(), d.toISOString());
    // A value whose coercion THROWS is refused, not crashed on: `new
    // Date(Symbol())` raises a TypeError.
    const bad = validateIndicatorInput({
      type: 'domain', value: 'evil.com', expiresAt: Symbol('nope'),
    });
    assert.equal(bad.ok, false);
    assert.ok(bad.errors.expiresAt);
  });

  it('⛔ a PAST expiry is accepted here, because this function holds no clock', () => {
    // The armed/lapsed judgement is indicatorStore.loadIndicatorRows', made in
    // SQL against the database's clock — the clock the collector matched with.
    // Refusing a past date here would need a second clock that can disagree
    // with it, and a past expiry simply never arms.
    const r = validateIndicatorInput({
      type: 'domain', value: 'evil.com', expiresAt: '2001-01-01T00:00:00.000Z',
    });
    assert.equal(r.ok, true);
    assert.ok(r.normalised.expiresAt instanceof Date);
  });

  it('optional text: empty and whitespace become null, a non-string is refused', () => {
    for (const field of ['label', 'source', 'reference']) {
      const blank = validateIndicatorInput({ type: 'domain', value: 'evil.com', [field]: '   ' });
      assert.equal(blank.ok, true, field);
      assert.equal(blank.normalised[field], null, `${field} '' is the absence of a value`);
      const bad = validateIndicatorInput({ type: 'domain', value: 'evil.com', [field]: 7 });
      assert.equal(bad.ok, false, field);
      assert.ok(bad.errors[field], field);
    }
  });

  it('⛔ `source` is NOT defaulted to "operator" — NULL means provenance unknown', () => {
    const r = validateIndicatorInput({ type: 'domain', value: 'evil.com' });
    assert.equal(r.normalised.source, null);
  });
});

// ──────────────────────────────────────────────────────────────────────────
describe('validateIndicatorInput — what it produces', () => {
  it('⛔ reuses the matcher\'s normaliser for every type, byte for byte', () => {
    const values = [
      [INDICATOR_TYPES.DOMAIN, 'WWW.Bing.com/search?q=1'],
      [INDICATOR_TYPES.DOMAIN, 'evil.com.'],
      [INDICATOR_TYPES.DOMAIN, 'host.example.com:8443'],
      [INDICATOR_TYPES.IP, '23.215.7.18'],
      [INDICATOR_TYPES.IP, '2001:0DB8::1'],
      [INDICATOR_TYPES.IP, '[2001:db8::1]'],
      [INDICATOR_TYPES.IP, 'fe80::1%eth0'],
      [INDICATOR_TYPES.DOMAIN_SUFFIX, '.Google.COM.'],
      [INDICATOR_TYPES.HOSTNAME_PREFIX, 'Clients'],
      [INDICATOR_TYPES.HOSTNAME_PREFIX, 'etailers.'],
    ];
    for (const [type, value] of values) {
      const r = validateIndicatorInput({ type, value });
      assert.equal(r.ok, true, `${type} ${value}: ${JSON.stringify(r.errors)}`);
      assert.equal(
        r.normalised.valueNormalised,
        normaliseIndicatorValue(type, value.trim()),
        `${type} ${value}`,
      );
    }
  });

  it('⛔ the MATCHER\'s function is CONSULTED AT CALL TIME, proven by a sentinel', () => {
    // ⛔ WHAT THIS ADDS OVER THE VALUE-AGREEMENT TEST ABOVE. That one compares
    // the engine's key against `normaliseIndicatorValue`'s output on ten
    // inputs — strong evidence, but a second normaliser that happened to agree
    // on all ten would pass it. This replaces the real function with one that
    // answers SENTINEL for everything: only code that actually calls the
    // import can produce that.
    const seen = withStubbedMatcher(
      { normaliseIndicatorValue: () => 'SENTINEL' },
      (engine) => engine.validateIndicatorInput({ type: 'domain', value: 'evil.com' }),
    );
    assert.equal(seen.ok, true);
    assert.equal(seen.normalised.valueNormalised, 'SENTINEL');
    // And the real engine is untouched afterwards.
    assert.equal(
      validateIndicatorInput({ type: 'domain', value: 'evil.com' }).normalised.valueNormalised,
      'evil.com',
    );
  });

  it('⛔ AN UNDERIVABLE PREFIX FLOOR NAMES NO NUMBER rather than printing a guess', () => {
    // The engine derives the minimum by probing the real normaliser, and
    // documents that an underivable one must omit the figure — "a refusal that
    // names the wrong threshold is worse than one that names none, because the
    // operator acts on it". Nothing in production reaches that branch, so it is
    // provoked: a normaliser that refuses every prefix however long.
    const real = require('../lib/syslog/indicatorMatch');
    const msg = withStubbedMatcher({
      normaliseIndicatorValue: (type, raw) => (
        type === real.INDICATOR_TYPES.HOSTNAME_PREFIX
          ? null
          : real.normaliseIndicatorValue(type, raw)
      ),
    }, (engine) => engine.validateIndicatorInput({
      type: real.INDICATOR_TYPES.HOSTNAME_PREFIX, value: 'abcdefgh',
    }).errors.value);
    assert.match(msg, /is too short/);
    assert.equal(/at least \d+ characters/.test(msg), false, 'no fabricated threshold');
    assert.equal(/\d/.test(msg), false, 'and no digit of any kind');
    // The real engine still names the derived floor.
    const realMsg = validateIndicatorInput({
      type: INDICATOR_TYPES.HOSTNAME_PREFIX, value: 'ab',
    }).errors.value;
    assert.match(realMsg, /at least 3 characters/);
  });

  it('IPv6 canonicalisation reaches the stored key, so two spellings are ONE indicator', () => {
    const a = validateIndicatorInput({ type: INDICATOR_TYPES.IP, value: '2001:0db8::1' });
    const b = validateIndicatorInput({ type: INDICATOR_TYPES.IP, value: '2001:db8:0:0:0:0:0:1' });
    assert.equal(a.normalised.valueNormalised, b.normalised.valueNormalised);
  });

  it('⛔ `valueNormalised` is always DERIVED — a supplied one is ignored', () => {
    // Taking the match key off the body lets a caller store a key the collector
    // re-derives differently: an indicator the operator can see that can never
    // match. (And the UNIQUE constraint would then be guarding the wrong value.)
    const r = validateIndicatorInput({
      type: 'domain', value: 'evil.com', valueNormalised: 'something-else.example',
    });
    assert.equal(r.ok, true);
    assert.equal(r.normalised.valueNormalised, 'evil.com');
  });

  it('⛔ `createdBy` never comes from the input, in any spelling', () => {
    const r = validateIndicatorInput({
      type: 'domain', value: 'evil.com', createdBy: 'someone-else', created_by: 'someone-else',
    });
    assert.equal(r.ok, true);
    assert.equal('createdBy' in r.normalised, false);
    assert.equal('created_by' in r.normalised, false);
    assert.equal(JSON.stringify(r.normalised).includes('someone-else'), false);
  });

  it('keeps the operator\'s own spelling in `value` and the match key in `valueNormalised`', () => {
    // The ldap_role_mappings split: the spelling is what they recognise on
    // screen, the normalised form is the only thing that may be compared.
    const r = validateIndicatorInput({ type: 'domain', value: '  WWW.Bing.COM  ' });
    assert.equal(r.normalised.value, 'WWW.Bing.COM', 'trimmed, not lowercased');
    assert.equal(r.normalised.valueNormalised, 'www.bing.com');
  });

  it('emits exactly the row fields the data layer writes, and no others', () => {
    const r = validateIndicatorInput({ type: 'ip', value: '1.1.1.1' });
    assert.deepEqual(Object.keys(r.normalised).sort(), [
      'expiresAt', 'indicatorType', 'isEnabled', 'label',
      'reference', 'severity', 'source', 'value', 'valueNormalised',
    ]);
  });

  it('a successful validation carries no errors, and a failed one carries no row', () => {
    const ok = validateIndicatorInput({ type: 'domain', value: 'evil.com' });
    assert.deepEqual(ok.errors, {});
    assert.notEqual(ok.normalised, null);
    const bad = validateIndicatorInput({ type: 'domain', value: '' });
    assert.equal(bad.normalised, null);
    assert.ok(Object.keys(bad.errors).length > 0);
  });
});

// ──────────────────────────────────────────────────────────────────────────
describe('describeArmedState', () => {
  it('⛔ a null count is `unknown` and NEVER `empty`', () => {
    for (const args of [
      { total: null, enabled: 0, expired: 0 },
      { total: 3, enabled: null, expired: 0 },
      { total: 3, enabled: 2, expired: null },
      { total: undefined, enabled: undefined, expired: undefined },
      {},
      null,
      undefined,
      hostile(),
    ]) {
      const r = describeArmedState(args);
      assert.equal(r.state, 'unknown', label(args));
      assert.equal(r.tone, 'unknown', 'hueless — our failed read is not a severity');
    }
  });

  it('an unreadable count SHAPE is unknown too, never coerced', () => {
    for (const bad of ['', ' 3 ', '3.5', '1e3', -1, 1.5, true, {}, [], Number.NaN, '-2']) {
      const r = describeArmedState({ total: bad, enabled: 0, expired: 0 });
      assert.equal(r.state, 'unknown', label(bad));
    }
  });

  it('⛔ two figures that cannot both be true are unknown, not clamped', () => {
    // More enabled rows than rows, or more lapsed than enabled, means one read
    // is wrong. Clamping prints a confident count built from a contradiction.
    assert.equal(describeArmedState({ total: 2, enabled: 5, expired: 0 }).state, 'unknown');
    assert.equal(describeArmedState({ total: 5, enabled: 2, expired: 4 }).state, 'unknown');
  });

  it('`empty` and `unknown` are worded apart, not merely gated apart', () => {
    const empty = describeArmedState({ total: 0, enabled: 0, expired: 0 });
    const unknown = describeArmedState({ total: null, enabled: null, expired: null });
    assert.equal(empty.state, 'empty');
    assert.notEqual(empty.sentence, unknown.sentence);
    // Neither may read as a result about the firewalls.
    for (const r of [empty, unknown]) {
      assert.equal(/\bclean\b/i.test(r.sentence), false);
      assert.equal(/no indicators were found/i.test(r.sentence), false);
    }
    assert.match(empty.sentence, /gap in this list|nothing to look for/i);
    assert.match(unknown.sentence, /could not be read/i);
    assert.match(unknown.sentence, /not a statement that the list is empty/i);
  });

  it('`none_armed` is a WARNING: rows exist and the operator believes they are live', () => {
    const r = describeArmedState({ total: 4, enabled: 4, expired: 4 });
    assert.equal(r.state, 'none_armed');
    assert.equal(r.tone, 'warn');
    assert.match(r.sentence, /4 indicators exist/);
    assert.match(r.sentence, /nothing on this list is watching anything/i);
    // Disabled-only, with nothing expired, is the same state and says nothing
    // about expiry.
    const off = describeArmedState({ total: 2, enabled: 0, expired: 0 });
    assert.equal(off.state, 'none_armed');
    assert.equal(/expired/.test(off.sentence), false);
  });

  it('`armed` reports how many of how many', () => {
    const r = describeArmedState({ total: 5, enabled: 4, expired: 1 });
    assert.equal(r.state, 'armed');
    assert.equal(r.tone, 'ok');
    assert.match(r.sentence, /3 of 5 indicators/);
    assert.match(r.sentence, /1 other has expired/);
  });

  it('reads BIGINT counts, which is how pg returns every count(*)', () => {
    const r = describeArmedState({ total: '5', enabled: '4', expired: '1' });
    assert.equal(r.state, 'armed');
    assert.match(r.sentence, /3 of 5/);
  });

  it('singular grammar at one indicator', () => {
    assert.match(describeArmedState({ total: 1, enabled: 1, expired: 0 }).sentence, /1 of 1 indicator is/);
    assert.match(describeArmedState({ total: 1, enabled: 0, expired: 0 }).sentence, /1 indicator exists and it is not/);
  });

  it('⛔ `now` CANNOT CHANGE THE STATE — the expiry judgement is the loader\'s, in SQL', () => {
    // Re-deciding expiry here, from a clock that is not the database's, is how a
    // surface comes to disagree with the matcher about which indicators are live.
    const counts = { total: 5, enabled: 4, expired: 1 };
    const clocks = [
      undefined, null, '', 'not a date', 0,
      new Date('1999-01-01T00:00:00Z'), new Date('2099-01-01T00:00:00Z'),
      '2026-12-01T10:00:00.000Z',
    ];
    const states = new Set(clocks.map((now) => describeArmedState({ ...counts, now }).state));
    assert.deepEqual([...states], ['armed']);
    const tones = new Set(clocks.map((now) => describeArmedState({ ...counts, now }).tone));
    assert.deepEqual([...tones], ['ok']);
  });

  it('an unreadable `now` omits the date rather than inventing one', () => {
    const bad = describeArmedState({ total: 5, enabled: 4, expired: 1, now: 'not a date' });
    assert.equal(/as at/.test(bad.sentence), false);
    const good = describeArmedState({
      total: 5, enabled: 4, expired: 1, now: new Date('2026-12-01T10:00:00Z'),
    });
    assert.match(good.sentence, /as at \d{4}-\d{2}-\d{2}/);
  });

  it('⛔ the date is the LOCAL day — measured in two zones, in a child process', () => {
    // ⛔ AN IN-PROCESS TEST CANNOT SEE THIS, and the existing
    // `/as at \d{4}-\d{2}-\d{2}/` assertion accepts any date at all, so it
    // cannot tell `isoDay` from `toISOString()`. v2.228.2 is the incident: pg
    // parses a DATE at LOCAL midnight and UTC formatting reported every day a
    // day early on the reference deployment (Asia/Bangkok, UTC+7). Under a UTC
    // host the broken code is correct, and a negative offset cannot expose it
    // either — so the pair below is a positive and a negative offset, which is
    // the same pairing tests/complianceTrendZone.test.js uses.
    const script = (iso) => 'const {describeArmedState}=require("./lib/engines/indicatorWatchlist");'
      + `process.stdout.write(describeArmedState({total:5,enabled:4,expired:1,now:new Date("${iso}")}).sentence);`;

    // 17:30Z is 00:30 the NEXT day in Bangkok. UTC formatting would say 12-01.
    assert.match(inZone('Asia/Bangkok', script('2026-12-01T17:30:00.000Z')), /as at 2026-12-02/);
    // 02:00Z is 21:00 the PREVIOUS day in New York. UTC would say 12-01.
    assert.match(inZone('America/New_York', script('2026-12-01T02:00:00.000Z')), /as at 2026-11-30/);
    // And +14, the far edge.
    assert.match(inZone('Pacific/Kiritimati', script('2026-12-01T11:00:00.000Z')), /as at 2026-12-02/);
  });

  it('⛔ EVERY state\'s tone is pinned — an untested tone is a hue nobody chose', () => {
    // ⛔ `empty`'s tone was asserted NOWHERE, and a second file in this repo
    // already disagreed about it (a stub in tests/indicatorSurface.test.js uses
    // `info`, which is not even in this codebase's tone vocabulary). A gap in
    // OUR data is hueless, so `empty` and `unknown` share `unknown` — and they
    // are told apart by their SENTENCES, which is pinned separately above.
    assert.equal(describeArmedState({ total: null, enabled: null, expired: null }).tone, 'unknown');
    assert.equal(describeArmedState({ total: 0, enabled: 0, expired: 0 }).tone, 'unknown');
    assert.equal(describeArmedState({ total: 3, enabled: 0, expired: 0 }).tone, 'warn');
    assert.equal(describeArmedState({ total: 3, enabled: 3, expired: 0 }).tone, 'ok');
    // ⛔ NOTHING IS GREEN EXCEPT A GENUINELY ARMED LIST, and no state borrows a
    // severity tone: a curation gap is not a severity of the customer's.
    for (const args of [
      { total: null, enabled: null, expired: null },
      { total: 0, enabled: 0, expired: 0 },
      { total: 3, enabled: 0, expired: 0 },
    ]) {
      assert.notEqual(describeArmedState(args).tone, 'ok');
      assert.equal(['critical', 'bad'].includes(describeArmedState(args).tone), false);
    }
  });

  it('the lapsed clause is exercised in both numbers and both states', () => {
    // Grammar branches the four-state test walks past.
    assert.match(describeArmedState({ total: 3, enabled: 3, expired: 3 }).sentence,
      /3 of them have expired/);
    assert.match(describeArmedState({ total: 3, enabled: 1, expired: 1 }).sentence,
      /1 of them has expired/);
    assert.match(describeArmedState({ total: 5, enabled: 4, expired: 2 }).sentence,
      /2 others have expired and are no longer matched/);
    assert.match(describeArmedState({ total: 5, enabled: 4, expired: 1 }).sentence,
      /1 other has expired and is no longer matched/);
    // The dated clause inside the none_armed sentence, which nothing reached.
    assert.match(
      describeArmedState({
        total: 3, enabled: 0, expired: 0, now: new Date('2026-12-01T10:00:00Z'),
      }).sentence,
      /being matched \(as at \d{4}-\d{2}-\d{2}\)/,
    );
  });

  it('every state is one of the four named by the contract', () => {
    const seen = new Set([
      describeArmedState({ total: null, enabled: null, expired: null }).state,
      describeArmedState({ total: 0, enabled: 0, expired: 0 }).state,
      describeArmedState({ total: 2, enabled: 0, expired: 0 }).state,
      describeArmedState({ total: 2, enabled: 2, expired: 0 }).state,
    ]);
    assert.deepEqual([...seen].sort(), ['armed', 'empty', 'none_armed', 'unknown']);
  });
});

// ──────────────────────────────────────────────────────────────────────────
describe('summariseHits', () => {
  const hit = (over = {}) => Object.assign({
    indicatorId: 'ind-1', deviceId: 'dev-1', hitCount: '1',
  }, over);

  it('⛔ an unreadable input yields null for EVERY figure, never zeros', () => {
    for (const bad of [null, undefined, 'rows', 42, { rows: 'nope' }, {}, hostile()]) {
      const s = summariseHits(bad);
      assert.equal(s.hitRows, null, label(bad));
      assert.equal(s.totalMatches, null);
      assert.equal(s.distinctIndicators, null);
      assert.equal(s.distinctFirewalls, null);
      assert.equal(s.unattributed, null);
    }
  });

  it('⛔ a BARE ARRAY cannot say whether it was truncated, so `truncated` is null', () => {
    assert.equal(summariseHits([]).truncated, null);
    // Reporting `false` here would be the one disclosure that stops a shortened
    // list reading as a complete one, answered from a list that never said.
    // (`assert.equal` is strict, so `=== null` already excludes `false`.)
    assert.equal(summariseHits([hit()]).truncated, null);
  });

  it('honours the data layer\'s own `{rows, truncated}` shape', () => {
    assert.equal(summariseHits({ rows: [hit()], truncated: true }).truncated, true);
    assert.equal(summariseHits({ rows: [hit()], truncated: false }).truncated, false);
    assert.equal(summariseHits({ rows: [hit()] }).truncated, null, 'absent = unknown');
    for (const bad of ['yes', 1, {}, null]) {
      assert.equal(summariseHits({ rows: [hit()], truncated: bad }).truncated, null, label(bad));
    }
  });

  it('⛔ a FAILED read (`ok: false`) yields nulls even though it carries an empty array', () => {
    // The data layer's shape is {ok, rows, error}, so a broken query hands over
    // `{ok: false, rows: []}`. Summarised as zeros it renders through
    // ABSENCE_CLAIM as "nothing was observed" — a failed read presented as a
    // result, on the one output this feature has.
    const failed = summariseHits({ ok: false, rows: [], error: 'relation does not exist' });
    assert.equal(failed.hitRows, null);
    assert.equal(failed.totalMatches, null);
    assert.equal(failed.distinctIndicators, null);
    assert.equal(failed.distinctFirewalls, null);
    assert.equal(failed.unattributed, null);
    // Even with rows attached — a partial read is still a failed one.
    assert.equal(summariseHits({ ok: false, rows: [hit()] }).totalMatches, null);
  });

  it('⛔ only an EXPLICIT `ok: false` refuses — an absent `ok` makes no claim', () => {
    // Treating a falsy or absent `ok` as failure would refuse every honest
    // empty window, which is the opposite error.
    assert.equal(summariseHits({ ok: true, rows: [] }).hitRows, 0);
    assert.equal(summariseHits({ rows: [] }).hitRows, 0);
    assert.equal(summariseHits({ ok: undefined, rows: [hit()] }).hitRows, 1);
    assert.equal(summariseHits([]).hitRows, 0);
  });

  it('an unreadable `truncated` still reports the figures it COULD read', () => {
    const s = summariseHits({ rows: [hit()], truncated: 'maybe' });
    assert.equal(s.truncated, null);
    assert.equal(s.hitRows, 1);
    assert.equal(s.totalMatches, 1);
  });

  it('an empty window is a measured zero, not a gap', () => {
    const s = summariseHits([]);
    assert.deepEqual(
      { r: s.hitRows, m: s.totalMatches, i: s.distinctIndicators, f: s.distinctFirewalls, u: s.unattributed },
      { r: 0, m: 0, i: 0, f: 0, u: 0 },
    );
  });

  it('⛔ TWO UNITS: `hitRows` counts grain rows, `totalMatches` sums hit_count', () => {
    // The production Phase 1 plant: 84 rows, 1,438 matches. A 17x difference,
    // so printing one under the other's label is out by an order of magnitude.
    const rows = [];
    for (let i = 0; i < 84; i += 1) rows.push(hit({ deviceId: 'dev-1', hitCount: String(i === 0 ? 1355 : 1) }));
    const s = summariseHits(rows);
    assert.equal(s.hitRows, 84);
    assert.equal(s.totalMatches, 1438);
  });

  it('⛔ ONE unreadable hit_count nulls `totalMatches` and nothing else', () => {
    const s = summariseHits([hit({ hitCount: '5' }), hit({ hitCount: 'lots' })]);
    assert.equal(s.totalMatches, null, 'a partial sum presented as a total understates an incident');
    assert.equal(s.hitRows, 2, 'the row count is still readable');
    assert.equal(s.distinctIndicators, 1);
    assert.equal(s.distinctFirewalls, 1);
  });

  it('a missing hit_count is unreadable, not zero', () => {
    const row = { indicatorId: 'ind-1', deviceId: 'dev-1' };
    assert.equal(summariseHits([row]).totalMatches, null);
  });

  it('reads BIGINT hit_count as a string and in snake_case', () => {
    const s = summariseHits([
      { indicator_id: 'a', device_id: 'd1', hit_count: '1438' },
      { indicatorId: 'b', deviceId: 'd2', hitCount: 137 },
    ]);
    assert.equal(s.totalMatches, 1575);
    assert.equal(s.distinctIndicators, 2);
    assert.equal(s.distinctFirewalls, 2);
  });

  it('⛔ a sum that cannot be represented EXACTLY is null, not approximate', () => {
    const big = String(Number.MAX_SAFE_INTEGER);
    const s = summariseHits([hit({ hitCount: big }), hit({ hitCount: big })]);
    assert.equal(s.totalMatches, null);
    assert.equal(s.hitRows, 2);
    // A single value beyond the safe range is unreadable on its own.
    assert.equal(summariseHits([hit({ hitCount: '9007199254740993' })]).totalMatches, null);
  });

  it('⛔ an unreadable indicator reference nulls `distinctIndicators` only', () => {
    const s = summariseHits([hit(), hit({ indicatorId: '' }), hit({ indicatorId: { id: 'x' } })]);
    assert.equal(s.distinctIndicators, null);
    assert.equal(s.hitRows, 3);
    assert.equal(s.totalMatches, 3);
    assert.equal(s.distinctFirewalls, 1);
  });

  it('⛔ a NULL device_id is an UNATTRIBUTED hit — counted, never dropped, never a firewall', () => {
    // An unmanaged firewall logging to us is a finding, not noise, and the
    // schema says never to invent a device for it.
    const s = summariseHits([
      hit({ deviceId: 'dev-1' }),
      hit({ deviceId: null }),
      hit({ device_id: null, deviceId: undefined }),
    ]);
    assert.equal(s.hitRows, 3, 'nothing is dropped');
    assert.equal(s.distinctFirewalls, 1, 'only firewalls SecVault can name');
    assert.equal(s.unattributed, 2);
    assert.equal(s.totalMatches, 3);
  });

  it('⛔ an unreadable device reference nulls BOTH device figures', () => {
    // We cannot say whether that row belongs to a firewall or to none, so an
    // `unattributed` count would silently exclude it.
    const s = summariseHits([hit({ deviceId: 'dev-1' }), hit({ deviceId: 7 }), hit({ deviceId: null })]);
    assert.equal(s.distinctFirewalls, null);
    assert.equal(s.unattributed, null);
    assert.equal(s.hitRows, 3);
    assert.equal(s.totalMatches, 3);
  });

  it('counts DISTINCT indicators and firewalls, not rows', () => {
    const s = summariseHits([
      hit({ indicatorId: 'a', deviceId: 'd1' }),
      hit({ indicatorId: 'a', deviceId: 'd1' }),
      hit({ indicatorId: 'a', deviceId: 'd2' }),
      hit({ indicatorId: 'b', deviceId: 'd1' }),
    ]);
    assert.equal(s.hitRows, 4);
    assert.equal(s.distinctIndicators, 2);
    assert.equal(s.distinctFirewalls, 2);
  });

  it('⛔ A ROW NOTHING CAN BE READ FROM IS NOT AN UNATTRIBUTED HIT — all six figures', () => {
    // ⛔ THIS TEST USED TO ASSERT THREE OF THE SIX FIGURES AND SO ENDORSED A REAL
    // BUG BY OMISSION. Measured against the engine before the fix:
    // `summariseHits([hostile()])` returned
    // `{distinctFirewalls: 0, unattributed: 1}` — a confident "zero named
    // firewalls, one unmanaged sender" computed from a row whose every property
    // read throws. `device_id IS NULL` is a REAL grain member ("an unmanaged
    // firewall logging to us is a finding, not noise"); a row we cannot read is
    // not. Sixteen green mutations could not see it, because every mutation
    // changes a line that exists and this was a distinction that did not.
    const s = summariseHits([hostile()]);
    assert.equal(s.hitRows, 1, 'an object IS a row, even if no field reads');
    assert.equal(s.totalMatches, null);
    assert.equal(s.distinctIndicators, null);
    assert.equal(s.distinctFirewalls, null);
    assert.equal(s.unattributed, null);
    assert.equal(s.truncated, null);
  });

  it('⛔ a member that is not a row at all makes `hitRows` unreadable too', () => {
    // Counting `[null, 7, 'x']` as three hits reported junk as findings — and
    // before the fix it reported them as three hits from unmanaged firewalls.
    const s = summariseHits([null, 7, 'x']);
    assert.equal(s.hitRows, null);
    assert.equal(s.totalMatches, null);
    assert.equal(s.distinctIndicators, null);
    assert.equal(s.distinctFirewalls, null);
    assert.equal(s.unattributed, null);
    // One junk member among good ones still poisons only what it must.
    const mixed = summariseHits([hit({ deviceId: 'd1' }), null]);
    assert.equal(mixed.hitRows, null, 'we cannot say how many rows were hits');
    assert.equal(mixed.distinctFirewalls, null);
  });

  it('⛔ a row whose projection OMITTED device_id is unreadable, not unattributed', () => {
    // An absent column says nothing about attribution; a column holding NULL
    // says a great deal. Collapsing them invents an unmanaged sender.
    const omitted = summariseHits([{ indicatorId: 'i', hitCount: '1' }]);
    assert.equal(omitted.distinctFirewalls, null);
    assert.equal(omitted.unattributed, null);
    assert.equal(omitted.hitRows, 1);
    assert.equal(omitted.totalMatches, 1, 'the figures it COULD read survive');
    // Present-and-null is the opposite answer.
    const present = summariseHits([{ indicatorId: 'i', hitCount: '1', deviceId: null }]);
    assert.equal(present.unattributed, 1);
    assert.equal(present.distinctFirewalls, 0);
  });

  it('⛔ an id is TRIMMED, so one firewall is never counted as two', () => {
    // `idOrNull` claimed to match indicatorMatch's `isUsableId`; the PREDICATE
    // matched and the RETURN did not, so ' d ' and 'd' were two Set members.
    const s = summariseHits([
      { indicatorId: ' i ', deviceId: ' d1 ', hitCount: '1' },
      { indicatorId: 'i', deviceId: 'd1', hitCount: '1' },
    ]);
    assert.equal(s.distinctFirewalls, 1);
    assert.equal(s.distinctIndicators, 1);
    // Whitespace alone is still not an id.
    const blank = summariseHits([{ indicatorId: '   ', deviceId: '   ', hitCount: '1' }]);
    assert.equal(blank.distinctIndicators, null);
    assert.equal(blank.distinctFirewalls, null);
  });

  it('reads a BIGINT hit_count given as a real bigint, and refuses an impossible one', () => {
    assert.equal(summariseHits([hit({ hitCount: 128n })]).totalMatches, 128);
    assert.equal(summariseHits([hit({ hitCount: -1n })]).totalMatches, null, 'negative');
    assert.equal(
      summariseHits([hit({ hitCount: 9007199254740993n })]).totalMatches, null,
      'beyond exact representation',
    );
  });

  it('returns exactly the six contracted figures', () => {
    assert.deepEqual(Object.keys(summariseHits([])).sort(), [
      'distinctFirewalls', 'distinctIndicators', 'hitRows', 'totalMatches', 'truncated', 'unattributed',
    ]);
  });
});

// ──────────────────────────────────────────────────────────────────────────
describe('coverageNote', () => {
  it('⛔ `blended` IS ALWAYS null — the two axes are never averaged', () => {
    const inputs = [
      // The production measurement: hostname reached 1 firewall, IP reached 3,
      // in the SAME window. Averaging makes the weaker axis look better.
      { hostnameDevices: 1, ipDevices: 3, totalDevices: 17 },
      { hostnameDevices: 7, ipDevices: 17, totalDevices: 17 },
      // The tempting case: the two agree, so a blended figure would be exactly
      // right today and wrong the first time they diverge.
      { hostnameDevices: 5, ipDevices: 5, totalDevices: 17 },
      { hostnameDevices: 0, ipDevices: 0, totalDevices: 17 },
      { hostnameDevices: 17, ipDevices: 17, totalDevices: 17 },
      { hostnameDevices: null, ipDevices: null, totalDevices: null },
      {}, null, undefined, hostile(),
    ];
    for (const args of inputs) {
      const r = coverageNote(args);
      // ⛔ `assert.equal` is strict, so an ABSENT key already fails here
      // (`undefined !== null`) — the refusal being a visible field rather than
      // an omission is pinned by this line, not by a separate `in` check.
      assert.equal(r.blended, null, label(args));
    }
  });

  it('reports the two axes separately, with their own numerators', () => {
    const r = coverageNote({ hostnameDevices: 1, ipDevices: 3, totalDevices: 17 });
    assert.deepEqual(r.hostname, { n: 1, of: 17, state: 'partial' });
    assert.deepEqual(r.ip, { n: 3, of: 17, state: 'partial' });
    // 3x apart on the same fleet in the same window — the measurement that is
    // the case against ever averaging them.
  });

  it('⛔ an unreadable figure is `unknown` with null counts, never 0 of 0', () => {
    // ⛔ THE AXIS IS NAMED. The first draft picked whichever axis happened to
    // read `unknown` and then asserted that it was `unknown` — the condition it
    // had selected on — so a regression on the intended axis failed while
    // naming the other one.
    for (const [args, axis] of [
      [{ hostnameDevices: null, ipDevices: 3, totalDevices: 17 }, 'hostname'],
      [{ hostnameDevices: 'some', ipDevices: 3, totalDevices: 17 }, 'hostname'],
      [{ hostnameDevices: -1, ipDevices: 3, totalDevices: 17 }, 'hostname'],
      [{ hostnameDevices: 1, ipDevices: null, totalDevices: 17 }, 'ip'],
      // An unreadable DENOMINATOR takes both axes with it.
      [{ hostnameDevices: 1, ipDevices: 3, totalDevices: null }, 'both'],
    ]) {
      const r = coverageNote(args);
      const axes = axis === 'both' ? ['hostname', 'ip'] : [axis];
      for (const a of axes) assert.equal(r[a].state, 'unknown', `${a}: ${label(args)}`);
      if (axis === 'hostname') assert.equal(r.ip.state, 'partial', 'the other axis is unaffected');
      if (axis === 'ip') assert.equal(r.hostname.state, 'partial', 'the other axis is unaffected');
    }
    const nulls = coverageNote({ hostnameDevices: null, ipDevices: null, totalDevices: null });
    assert.deepEqual(nulls.hostname, { n: null, of: null, state: 'unknown' });
  });

  it('⛔ 0 of 0 is `unknown`, not `full` — complete coverage of an empty fleet is fabricated', () => {
    const r = coverageNote({ hostnameDevices: 0, ipDevices: 0, totalDevices: 0 });
    assert.equal(r.hostname.state, 'unknown');
    assert.equal(r.ip.state, 'unknown');
  });

  it('⛔ a numerator larger than its denominator is `unknown`, not a percentage', () => {
    const r = coverageNote({ hostnameDevices: 20, ipDevices: 3, totalDevices: 17 });
    assert.equal(r.hostname.state, 'unknown');
    assert.equal(r.ip.state, 'partial');
  });

  it('distinguishes none / partial / full', () => {
    assert.equal(coverageNote({ hostnameDevices: 0, ipDevices: 0, totalDevices: 17 }).hostname.state, 'none');
    assert.equal(coverageNote({ hostnameDevices: 7, ipDevices: 0, totalDevices: 17 }).hostname.state, 'partial');
    assert.equal(coverageNote({ hostnameDevices: 17, ipDevices: 0, totalDevices: 17 }).hostname.state, 'full');
  });

  it('reads BIGINT counts', () => {
    const r = coverageNote({ hostnameDevices: '1', ipDevices: '3', totalDevices: '17' });
    assert.deepEqual(r.hostname, { n: 1, of: 17, state: 'partial' });
  });

  it('returns exactly the three contracted keys', () => {
    assert.deepEqual(Object.keys(coverageNote({})).sort(), ['blended', 'hostname', 'ip']);
  });
});

// ──────────────────────────────────────────────────────────────────────────
describe('deleteRefusal', () => {
  it('⛔ an UNCOUNTABLE hit total REFUSES — the one fail-closed decision here', () => {
    for (const bad of [null, undefined, '', 'many', -1, 1.5, {}, Number.NaN, true]) {
      const r = deleteRefusal({ hitCount: bad });
      assert.equal(r.allowed, false, label(bad));
      assert.equal(r.offer, 'disable');
      assert.match(r.reason, /could not count/i, label(bad));
    }
    for (const args of [null, undefined, {}, hostile()]) {
      assert.equal(deleteRefusal(args).allowed, false, label(args));
    }
  });

  it('the "could not count" refusal has its OWN sentence, not the has-matches one', () => {
    const unknown = deleteRefusal({ hitCount: null });
    const has = deleteRefusal({ hitCount: 4 });
    assert.notEqual(unknown.reason, has.reason);
    assert.equal(/could not count/i.test(has.reason), false);
  });

  it('an indicator with no recorded matches may be deleted', () => {
    for (const zero of [0, '0', 0n]) {
      const r = deleteRefusal({ hitCount: zero });
      assert.equal(r.allowed, true, label(zero));
      assert.equal(r.reason, null);
      assert.equal(r.offer, null);
    }
  });

  it('⛔ an indicator WITH matches is refused, names the count, and offers disable', () => {
    const r = deleteRefusal({ hitCount: '128' });
    assert.equal(r.allowed, false);
    assert.equal(r.offer, 'disable');
    assert.match(r.reason, /128/);
    assert.match(r.reason, /cannot be rebuilt/i, 'the evidence, not the foreign key, is the reason');
    assert.match(r.reason, /expire/i, 'because the raw logs behind the rows expire');
    assert.match(r.reason, /disable/i);
    // The raw 23503 / internal constraint name must never reach the operator.
    assert.equal(/indicator_hits_indicator_id_fkey|23503/.test(r.reason), false);
  });

  it('singular grammar on BOTH units', () => {
    // ⛔ TWO UNITS, AND THE SENTENCE USED TO PRINT ONE WHILE NAMING THE OTHER.
    // `hitRows` is the grain-row count the `ON DELETE RESTRICT` key fires on;
    // `hitMatches` is the sum of `hit_count` across those rows. The old wording
    // read "N recorded matches" off the ROW count, so production's 9 rows
    // carrying 5,511 matches were announced as "9 recorded matches" — the
    // evidence at stake understated a thousandfold, in the one sentence written
    // to stop an operator destroying it.
    assert.match(deleteRefusal({ hitRows: 1, hitMatches: 1 }).reason, /1 row of recorded evidence/);
    assert.match(deleteRefusal({ hitRows: 1, hitMatches: 1 }).reason, /recording 1 match,/);
    assert.match(deleteRefusal({ hitRows: 2, hitMatches: 2 }).reason, /2 rows of recorded evidence/);
    assert.match(deleteRefusal({ hitRows: 2, hitMatches: 5 }).reason, /recording 5 matches,/);
    // ⛔ THE TWO FIGURES MUST BE ABLE TO DIFFER ON SCREEN, which is the whole
    // point: one row may record thousands of matches.
    const wide = deleteRefusal({ hitRows: 9, hitMatches: 5511 }).reason;
    assert.match(wide, /9 rows of recorded evidence/);
    assert.match(wide, /5511 matches/);
    // ⛔ AN UNREADABLE MATCH SUM IS OMITTED, NEVER GUESSED AND NEVER 0: the
    // refusal still stands on the row count, which is what RESTRICT fires on.
    const rowsOnly = deleteRefusal({ hitRows: 9, hitMatches: null }).reason;
    assert.match(rowsOnly, /9 rows of recorded evidence/);
    assert.doesNotMatch(rowsOnly, /recording/, 'no match figure may be invented');
    assert.doesNotMatch(rowsOnly, /\b0 match/, 'and above all not a fabricated zero');
  });

  it('⛔ the GATE is the row count, and `hitCount` still means rows', () => {
    // `hitCount` is accepted as an alias for `hitRows` because that is what it
    // has always held. Dropping it would silently change the gate for any
    // caller not updated in the same commit — and the gate is what stands
    // between an operator and unrebuildable evidence.
    assert.equal(deleteRefusal({ hitCount: 0 }).allowed, true);
    assert.equal(deleteRefusal({ hitCount: 9 }).allowed, false);
    assert.equal(deleteRefusal({ hitCount: null }).allowed, false);
    // ⛔ AND A MATCH SUM CAN NEVER OPEN THE GATE. A zero row count with a
    // non-zero sum is incoherent, and if it ever arrives the rows decide.
    assert.equal(deleteRefusal({ hitRows: 0, hitMatches: 4000 }).allowed, true);
    assert.equal(deleteRefusal({ hitRows: 1, hitMatches: 0 }).allowed, false);
    // An unreadable ROW count refuses whatever the sum says.
    assert.equal(deleteRefusal({ hitRows: null, hitMatches: 0 }).allowed, false);
  });

  it('returns exactly the three contracted keys on EVERY branch', () => {
    // All three branches, not just the permissive one.
    for (const args of [{ hitCount: 0 }, { hitCount: 7 }, { hitCount: null }]) {
      assert.deepEqual(
        Object.keys(deleteRefusal(args)).sort(), ['allowed', 'offer', 'reason'], label(args),
      );
    }
  });
});

// ──────────────────────────────────────────────────────────────────────────
// ──────────────────────────────────────────────────────────────────────────
describe('the filter vocabulary and the page size', () => {
  it('INDICATOR_STATES and MATCHED_FILTERS are exactly the values the data layer answers', () => {
    assert.deepEqual(INDICATOR_STATES, ['armed', 'disabled', 'expired']);
    assert.deepEqual(MATCHED_FILTERS, ['matched', 'unmatched']);
    // No duplicates, so an unrecognised value cannot be accidentally recognised
    // by a second spelling of the same member.
    assert.equal(new Set(INDICATOR_STATES).size, INDICATOR_STATES.length);
    assert.equal(new Set(MATCHED_FILTERS).size, MATCHED_FILTERS.length);
  });

  it('⛔ the state filter is NOT describeArmedState’s state vocabulary', () => {
    // Those two sets answer different questions at different grains, and
    // offering `?state=unknown` would put a fact about the READ into a row
    // predicate. `empty`/`unknown` are not row states.
    for (const notAState of ['empty', 'unknown', 'none_armed']) {
      assert.equal(INDICATOR_STATES.includes(notAState), false, notAState);
    }
  });

  it('⛔ every offered page size is REACHABLE through the shared resolver', () => {
    // The real property, and the reason the two numbers are not restated here:
    // `resolvePageSize` clamps at its own MAX_PAGE_SIZE, so an offered size
    // above that ceiling would render a link that silently resolves to a
    // DIFFERENT size — a control whose largest option does not do what it says.
    for (const size of INDICATOR_PAGE_SIZES) {
      assert.equal(
        resolvePageSize(String(size), INDICATOR_PAGE_SIZE), size,
        `page size ${size} does not survive resolvePageSize (ceiling ${MAX_PAGE_SIZE})`,
      );
    }
  });

  it('the page-size list is ascending, unique, and contains the default', () => {
    assert.ok(INDICATOR_PAGE_SIZES.includes(INDICATOR_PAGE_SIZE), 'the default must be offerable');
    assert.equal(new Set(INDICATOR_PAGE_SIZES).size, INDICATOR_PAGE_SIZES.length);
    for (let i = 1; i < INDICATOR_PAGE_SIZES.length; i += 1) {
      assert.ok(INDICATOR_PAGE_SIZES[i] > INDICATOR_PAGE_SIZES[i - 1], 'ascending');
    }
    for (const n of INDICATOR_PAGE_SIZES) {
      assert.ok(Number.isSafeInteger(n) && n >= 1, `${n} is a usable page size`);
    }
  });

  it('⛔ NO_SOURCE SURVIVES the shared query merger — an empty value would not', () => {
    // The sentinel exists because `mergeFilterQuery` DELETES an empty value
    // ("All" in a select is the absence of a filter). Driven rather than
    // reasoned about: if NO_SOURCE were '' or null, the one group an operator
    // most wants to isolate would be unreachable from the sources panel.
    const qs = mergeFilterQuery('', { source: NO_SOURCE });
    assert.equal(new URLSearchParams(qs).get('source'), NO_SOURCE);
    assert.notEqual(NO_SOURCE, '');
    assert.equal(typeof NO_SOURCE, 'string');
    // And it must not look like a feed name a publisher would choose, or it
    // would silently swap one group's rows for another's.
    assert.match(NO_SOURCE, /^__.*__$/);
  });

  it('⛔ the filter keys are filters, and `page`/`limit` are not', () => {
    assert.deepEqual(INDICATOR_FILTER_KEYS, ['q', 'type', 'state', 'source', 'matched']);
    for (const key of INDICATOR_FILTER_KEYS) {
      assert.equal(
        NON_FILTER_PARAMS.has(key), false,
        `${key} is declared a non-filter in lib/urlFilters.js, so it can never render as a chip`,
      );
    }
    // The other half, from the shared registry rather than from a literal here.
    for (const key of ['page', 'limit']) {
      assert.ok(NON_FILTER_PARAMS.has(key), `${key} must stay a non-filter`);
      assert.equal(INDICATOR_FILTER_KEYS.includes(key), false);
    }
  });

  it('BULK_SOURCE_MIN is a usable positive integer', () => {
    // It is a STATED JUDGEMENT (see the engine): on production the three groups
    // are 1,265 / 1 / 1, so nothing in the data chooses the number and no test
    // can derive it. What is pinned is that it cannot be 0 or 1 — at 1 every
    // source would be a "bulk feed", which is the wording the flag exists to
    // avoid.
    assert.ok(Number.isSafeInteger(BULK_SOURCE_MIN) && BULK_SOURCE_MIN >= 2);
  });
});

// ──────────────────────────────────────────────────────────────────────────
describe('resolveIndicatorQuery', () => {
  it('⛔ nothing in the URL is NO FILTER — never a filter whose value is nothing', () => {
    for (const sp of [null, undefined, {}, hostile(), 'not an object', 42]) {
      const r = resolveIndicatorQuery(sp);
      assert.deepEqual(
        [r.q, r.type, r.state, r.source, r.matched], [null, null, null, null, null], label(sp),
      );
      assert.equal(r.appliedCount, 0, label(sp));
      assert.equal(r.filtered, false, label(sp));
      assert.deepEqual(r.unrecognised, [], label(sp));
      assert.equal(r.page, 1);
      assert.equal(r.pageSize, INDICATOR_PAGE_SIZE);
    }
  });

  it('⛔ AN EMPTY VALUE IS ABSENT FOR EVERY KEY — "All" in a select must not match NOTHING', () => {
    // `?state=` is exactly what a <select> on "All" produces, and
    // `mergeFilterQuery` deletes an empty value for that reason. Reading it as
    // an unrecognised filter would apply an always-false predicate and empty
    // the table while appearing to widen it.
    for (const key of INDICATOR_FILTER_KEYS) {
      for (const empty of ['', '   ', '\t', ['']]) {
        const r = resolveIndicatorQuery({ [key]: empty });
        assert.equal(r[key], null, `${key}=${label(empty)}`);
        assert.equal(r.appliedCount, 0, `${key}=${label(empty)} must not count as applied`);
        assert.equal(r.filtered, false);
        assert.deepEqual(r.unrecognised, [], 'an absent filter is not an unrecognised one');
      }
    }
  });

  it('a recognised value for each key is kept and counted', () => {
    const r = resolveIndicatorQuery({
      q: 'duckdns', type: INDICATOR_TYPE_META[0].type, state: 'armed',
      source: 'Tor Project bulk exit list', matched: 'matched',
    });
    assert.equal(r.q, 'duckdns');
    assert.equal(r.type, INDICATOR_TYPE_META[0].type);
    assert.equal(r.state, 'armed');
    assert.equal(r.source, 'Tor Project bulk exit list');
    assert.equal(r.matched, 'matched');
    assert.deepEqual(r.unrecognised, []);
    assert.equal(r.appliedCount, 5);
    assert.equal(r.filtered, true);
  });

  it('every member of each vocabulary is recognised — the whole set, not a sample', () => {
    for (const state of INDICATOR_STATES) {
      assert.deepEqual(resolveIndicatorQuery({ state }).unrecognised, [], state);
    }
    for (const matched of MATCHED_FILTERS) {
      assert.deepEqual(resolveIndicatorQuery({ matched }).unrecognised, [], matched);
    }
    for (const m of INDICATOR_TYPE_META) {
      assert.deepEqual(resolveIndicatorQuery({ type: m.type }).unrecognised, [], m.type);
    }
  });

  it('⛔ AN UNRECOGNISED VALUE IS KEPT, APPLIED AND REPORTED — never dropped', () => {
    // A dropped filter returns the WHOLE list looking as though it had been
    // narrowed. `filtered` must be true as well, because that is what makes the
    // page render "No indicator matches these filters" rather than the
    // empty-watchlist sentence.
    const cases = [
      ['type', 'cidr'],
      ['type', 'DOMAIN'],
      ['state', 'bogus'],
      ['state', 'ARMED'],
      ['state', ' armed '],
      ['matched', 'yes'],
      ['matched', 'unmatche'],
    ];
    for (const [key, value] of cases) {
      const r = resolveIndicatorQuery({ [key]: value });
      assert.equal(r[key], value, `${key}=${value} must come back VERBATIM`);
      assert.deepEqual(r.unrecognised, [key], `${key}=${value} must be reported`);
      assert.equal(r.appliedCount, 1, `${key}=${value} is still an applied filter`);
      assert.equal(r.filtered, true);
    }
  });

  it('⛔ A WHITESPACE-ONLY SEARCH IS ABSENT FOR EVERY PURPOSE — value AND count', () => {
    // ⛔ BOTH HALVES, IN ONE ASSERTION, BECAUSE EITHER ALONE WOULD STAY GREEN
    // OVER THE DEFECT. `q: ''` with `appliedCount: 1` is a chip the FilterBar
    // renders and a "Clear filters" link it offers over a table nothing has
    // narrowed — `dHours`, `cols` and the redirect params, a fourth time — and
    // agent C picks its "no indicator matches these filters" empty state off
    // `filtered`, so a phantom filter there replaces the empty-watchlist
    // sentence with one about filters nobody applied.
    for (const raw of ['  ', '\t', '\n', ' \t ', ['  '], '']) {
      const r = resolveIndicatorQuery({ q: raw });
      assert.equal(r.q, null, `q=${label(raw)} must be absent, not an empty search term`);
      assert.equal(r.appliedCount, 0, `q=${label(raw)} must not be COUNTED as a filter`);
      assert.equal(r.filtered, false, `q=${label(raw)} must not make the table read as filtered`);
      assert.deepEqual(r.unrecognised, []);
    }
    // And the trimmed form is what is APPLIED, so the chip, the count and the
    // predicate are one value: a real term still counts, once.
    const real = resolveIndicatorQuery({ q: '  tor  ' });
    assert.equal(real.q, 'tor');
    assert.equal(real.appliedCount, 1);
    assert.equal(real.filtered, true);
  });

  it('⛔ an enum value is NOT trimmed, and that is not the same decision as `q`', () => {
    // `q` is a substring search where surrounding space changes what matches.
    // An enum is compared exactly, so a stray space is reported rather than
    // silently repaired — a silent repair is a second opinion about what the
    // operator meant.
    assert.equal(resolveIndicatorQuery({ q: '  evil.com  ' }).q, 'evil.com');
    assert.equal(resolveIndicatorQuery({ state: ' armed' }).state, ' armed');
    assert.deepEqual(resolveIndicatorQuery({ state: ' armed' }).unrecognised, ['state']);
  });

  it('several unrecognised values are all reported, in key order', () => {
    const r = resolveIndicatorQuery({ type: 'nope', state: 'nope', matched: 'nope' });
    assert.deepEqual(r.unrecognised, ['type', 'state', 'matched']);
    assert.equal(r.appliedCount, 3);
  });

  it('⛔ `q` and `source` can NEVER be unrecognised', () => {
    // The set of sources is whatever a publisher wrote into the column and the
    // set of search terms is unbounded. A source matching no row is an empty
    // FILTERED table, which is a different sentence from an unrecognised value.
    for (const source of ['no such feed', NO_SOURCE, '%', '__none__x', 'NULL']) {
      const r = resolveIndicatorQuery({ source });
      assert.equal(r.source, source);
      assert.deepEqual(r.unrecognised, [], source);
      assert.equal(r.filtered, true);
    }
    assert.deepEqual(resolveIndicatorQuery({ q: '%_\\' }).unrecognised, []);
  });

  it('⛔ a repeated param takes the FIRST, exactly as resolvePage does', () => {
    const r = resolveIndicatorQuery({
      state: ['armed', 'expired'], q: ['tor', 'nope'], type: [], matched: ['matched'],
    });
    assert.equal(r.state, 'armed');
    assert.equal(r.q, 'tor');
    assert.equal(r.type, null, 'an empty array carries no value');
    assert.equal(r.matched, 'matched');
    assert.equal(r.appliedCount, 3);
  });

  it('⛔ paging comes from lib/pagination.js and is never re-derived', () => {
    // Driven against the real functions over a grid, so a local `parseInt`
    // (which would answer NaN, 0 and '2x' differently) could not survive.
    const raws = [undefined, null, '', '1', '3', '40', '0', '-2', 'abc', '2.7', '1e3',
      ['7', '9'], '99999', 1, true, {}];
    for (const raw of raws) {
      assert.equal(
        resolveIndicatorQuery({ page: raw }).page, resolvePage(raw),
        `page=${label(raw)} disagrees with the shared resolver`,
      );
      assert.equal(
        resolveIndicatorQuery({ limit: raw }).pageSize,
        resolvePageSize(raw, INDICATOR_PAGE_SIZE),
        `limit=${label(raw)} disagrees with the shared resolver`,
      );
    }
  });

  it('an absent or unusable page/limit lands on page 1 at the default size', () => {
    for (const raw of [undefined, '', 'abc', '0', '-5']) {
      assert.equal(resolveIndicatorQuery({ page: raw }).page, 1, label(raw));
      assert.equal(resolveIndicatorQuery({ limit: raw }).pageSize, INDICATOR_PAGE_SIZE, label(raw));
    }
    assert.equal(resolveIndicatorQuery({ limit: '200' }).pageSize, 200);
    assert.equal(resolveIndicatorQuery({ limit: '99999' }).pageSize, MAX_PAGE_SIZE);
  });

  it('⛔ `page` and `limit` are not filters and never raise appliedCount', () => {
    const r = resolveIndicatorQuery({ page: '4', limit: '100' });
    assert.equal(r.appliedCount, 0);
    assert.equal(r.filtered, false, 'a page number has not narrowed anything');
  });

  it('`filtered` is exactly `appliedCount > 0`, over a grid', () => {
    const grid = [
      {}, { q: 'a' }, { type: 'x' }, { state: 'armed' }, { source: NO_SOURCE },
      { matched: 'unmatched' }, { q: 'a', state: 'armed' },
      { q: '', state: '' }, { page: '2' }, { limit: '50' },
    ];
    for (const sp of grid) {
      const r = resolveIndicatorQuery(sp);
      assert.equal(r.filtered, r.appliedCount > 0, label(sp));
    }
  });

  it('⛔ does not mutate or depend on mutating what it was handed', () => {
    const sp = Object.freeze({ q: '  tor  ', state: 'armed', page: '3' });
    const r = resolveIndicatorQuery(sp);
    assert.equal(r.q, 'tor');
    assert.deepEqual(Object.keys(sp), ['q', 'state', 'page']);
    assert.deepEqual(resolveIndicatorQuery(sp), r, 'identical input, identical answer');
  });

  it('⛔ a value a query string cannot carry is read as absent, and that is stated', () => {
    // The one place this function widens rather than narrows. `'[object
    // Object]'` is a filter value nobody typed, and printing it back at an
    // operator as the filter they chose is worse than ignoring a caller's
    // mistake. A NUMBER is carried through, because `?limit=` aside, a numeric
    // filter value is reachable from a hand-written URL.
    assert.equal(resolveIndicatorQuery({ state: {} }).state, null);
    assert.equal(resolveIndicatorQuery({ state: () => 'armed' }).state, null);
    assert.equal(resolveIndicatorQuery({ source: 12 }).source, '12');
    assert.deepEqual(resolveIndicatorQuery({ state: 3 }).unrecognised, ['state']);
  });
});

// ──────────────────────────────────────────────────────────────────────────
describe('summariseSources', () => {
  // The production shape, measured 2026-12-02: 1,267 indicators in three groups.
  const TOR = {
    source: 'Tor Project bulk exit list', indicators: '1265', armed: '1265', disabled: '0',
    expired: '0', matchedIndicators: '4', hitRows: '8', totalMatches: '14',
    distinctFirewalls: '2', lastSeenAt: '2026-11-30T10:00:00.000Z',
  };
  const VERIFY = {
    source: 'SecVault verification', indicators: '1', armed: '0', disabled: '0', expired: '1',
    matchedIndicators: '1', hitRows: '396', totalMatches: '5497', distinctFirewalls: '9',
    lastSeenAt: '2026-11-30T09:00:00.000Z',
  };
  const BY_HAND = {
    source: null, indicators: '1', armed: '1', disabled: '0', expired: '0',
    matchedIndicators: '0', hitRows: '0', totalMatches: '0', distinctFirewalls: '0',
    lastSeenAt: null,
  };

  it('⛔ A FAILED READ REFUSES EVERY FIGURE — never a confident zero', () => {
    for (const bad of [null, undefined, 'rows', 42, { ok: false, rows: [] },
      { ok: false, rows: [TOR] }, {}, hostile()]) {
      const s = summariseSources(bad);
      assert.equal(s.unreadable, true, label(bad));
      assert.deepEqual(s.sources, [], label(bad));
      for (const key of ['sourceCount', 'bulkCount', 'handCount', 'indicators', 'armed']) {
        assert.equal(s[key], null, `${key} on ${label(bad)}`);
      }
    }
  });

  it('⛔ `[]` ON A SUCCESSFUL READ IS A MEASURED ZERO, not a failed one', () => {
    // "No indicator has a source" is a real answer about curation; the surface
    // renders its EmptyState on `unreadable`, so conflating the two would hide
    // a measurement behind a fault.
    for (const empty of [[], { ok: true, rows: [] }, { rows: [] }]) {
      const s = summariseSources(empty);
      assert.equal(s.unreadable, false, label(empty));
      assert.equal(s.sourceCount, 0);
      assert.equal(s.indicators, 0);
      assert.equal(s.armed, 0);
      assert.equal(s.bulkCount, 0);
      assert.equal(s.handCount, 0);
      assert.equal(s.partial, false);
    }
  });

  it('sums the production shape exactly, from pg’s BIGINT strings', () => {
    const s = summariseSources([TOR, VERIFY, BY_HAND]);
    assert.equal(s.sourceCount, 3);
    assert.equal(s.indicators, 1267, 'the measured fleet total');
    assert.equal(s.armed, 1266);
    assert.equal(s.bulkCount, 1, 'one bulk feed');
    assert.equal(s.handCount, 2);
    assert.equal(s.unreadable, false);
    assert.equal(s.partial, false);
    // The data layer's whole result is accepted, not only its rows.
    assert.deepEqual(summariseSources({ ok: true, rows: [TOR, VERIFY, BY_HAND] }), s);
  });

  it('⛔ ONE UNREADABLE MEMBER MAKES THE TOTAL null, NEVER A SHORT TOTAL', () => {
    // 1,002 presented as the fleet total is a confident wrong number: the
    // operator either believes they are watching less than they are, or never
    // asks where the rest went. The OTHER rows keep their own figures, because
    // the table must still render.
    const broken = Object.assign({}, TOR, { indicators: null });
    const s = summariseSources([broken, VERIFY, BY_HAND]);
    assert.equal(s.indicators, null, 'the sum is unreadable');
    assert.notEqual(s.indicators, 2, 'and it is certainly not the short total');
    assert.equal(s.sources[1].indicators, 1, 'the readable rows survive');
    assert.equal(s.partial, true, 'the partial case is disclosed');
    assert.equal(s.unreadable, false, 'but the GROUPING read — the EmptyState must not fire');
    assert.equal(s.sourceCount, 3, 'three groups exist and were counted');
  });

  it('the two sums are independent — an unreadable `armed` does not null `indicators`', () => {
    const s = summariseSources([Object.assign({}, TOR, { armed: 'nope' }), BY_HAND]);
    assert.equal(s.armed, null);
    assert.equal(s.indicators, 1266);
  });

  it('⛔ a sum that cannot stay exact is unreadable, not approximate', () => {
    const big = String(Number.MAX_SAFE_INTEGER);
    const s = summariseSources([
      Object.assign({}, TOR, { indicators: big, armed: big }),
      Object.assign({}, TOR, { indicators: big, armed: big }),
    ]);
    assert.equal(s.indicators, null);
    assert.equal(s.armed, null);
  });

  it('⛔ a member that is not a row at all makes `sourceCount` unreadable', () => {
    for (const junk of [null, undefined, 42, 'Tor', true]) {
      const s = summariseSources([TOR, junk]);
      assert.equal(s.sourceCount, null, label(junk));
      assert.equal(s.bulkCount, null, label(junk));
      assert.equal(s.handCount, null, label(junk));
      assert.equal(s.partial, true);
      assert.equal(s.unreadable, false, 'the read itself succeeded');
      assert.equal(s.sources[0].indicators, 1265, 'the real group survives');
    }
  });

  it('a hostile row is survived and reported, never thrown', () => {
    const s = summariseSources([TOR, hostile()]);
    assert.equal(s.indicators, null, 'a row whose fields will not read makes the sum unreadable');
    assert.equal(s.sourceCount, 2, 'an object IS evidence that a group exists');
    assert.equal(s.partial, true);
  });

  it('`bulk` turns at BULK_SOURCE_MIN and claims nothing it did not measure', () => {
    const at = summariseSources([{ source: 'f', indicators: String(BULK_SOURCE_MIN), armed: '1' }]);
    assert.equal(at.sources[0].bulk, true, 'at the floor is a bulk feed');
    const below = summariseSources([
      { source: 'f', indicators: String(BULK_SOURCE_MIN - 1), armed: '1' },
    ]);
    assert.equal(below.sources[0].bulk, false);
    assert.equal(below.sources[0].bulkUnknown, false);
  });

  it('⛔ AN UNREADABLE SIZE IS NEITHER A BULK FEED NOR A HAND-CURATED ONE', () => {
    // `bulk: false` must not be read as "somebody typed these in": a count
    // nobody could read has no business naming a 1,265-row feed as an
    // operator's own work. The two counts therefore do NOT have to sum to
    // `sourceCount`, and this pins that they do not.
    const s = summariseSources([TOR, { source: 'mystery', indicators: null, armed: null }]);
    assert.equal(s.sources[1].bulk, false);
    assert.equal(s.sources[1].bulkUnknown, true);
    assert.equal(s.bulkCount, 1);
    assert.equal(s.handCount, 0);
    assert.equal(s.bulkCount + s.handCount, 1);
    assert.notEqual(s.bulkCount + s.handCount, s.sourceCount);
  });

  it('`matched` reads from whichever evidence column was readable', () => {
    const rows = [
      [{ matchedIndicators: '4', hitRows: '8', totalMatches: '14' }, true, false],
      [{ matchedIndicators: '0', hitRows: '0', totalMatches: '0' }, false, false],
      // matchedIndicators unreadable but hits exist: this source DID match.
      [{ matchedIndicators: null, hitRows: '8', totalMatches: '14' }, true, false],
      // hitRows of 0 proves matchedIndicators is 0, so this is not unknown.
      [{ matchedIndicators: null, hitRows: '0', totalMatches: null }, false, false],
      // Nothing readable at all: the third answer.
      [{ matchedIndicators: null, hitRows: null, totalMatches: null }, false, true],
    ];
    for (const [cols, matched, unknown] of rows) {
      const row = Object.assign({ source: 'f', indicators: '2', armed: '2' }, cols);
      const s = summariseSources([row]);
      assert.equal(s.sources[0].matched, matched, label(cols));
      assert.equal(s.sources[0].matchedUnknown, unknown, label(cols));
    }
  });

  it('a row’s own fields survive the summary — source, lastSeenAt and the counts', () => {
    const s = summariseSources([TOR]);
    const row = s.sources[0];
    assert.equal(row.source, TOR.source, 'verbatim, because the link href is built from it');
    assert.equal(row.lastSeenAt, TOR.lastSeenAt);
    // ⛔ The counts are re-read as NUMBERS: pg hands BIGINT over as a string,
    // and '1265' sorts, compares and renders as text.
    assert.equal(row.indicators, 1265);
    assert.equal(typeof row.indicators, 'number');
    assert.equal(row.totalMatches, 14);
    assert.equal(summariseSources([BY_HAND]).sources[0].source, null, 'a null source stays null');
  });

  it('an unreadable count becomes null on the row, never 0', () => {
    const s = summariseSources([Object.assign({}, TOR, { totalMatches: 'lots', hitRows: -1 })]);
    assert.equal(s.sources[0].totalMatches, null);
    assert.equal(s.sources[0].hitRows, null);
    assert.equal(s.partial, true);
  });

  it('⛔ does not mutate the rows it was handed', () => {
    const frozen = Object.freeze(Object.assign({}, TOR));
    const s = summariseSources(Object.freeze([frozen]));
    assert.equal(s.sources[0].indicators, 1265);
    assert.equal(frozen.indicators, '1265', 'the caller still sees what it read');
    assert.equal(frozen.bulk, undefined, 'nothing was written back');
  });
});

// ──────────────────────────────────────────────────────────────────────────
describe('describeSourceGroup', () => {
  const armedRow = {
    source: 'Tor Project bulk exit list', indicators: '1265', armed: '1265', expired: '0',
    matchedIndicators: '4', hitRows: '8', totalMatches: '14',
  };
  const quietRow = {
    source: 'Abuse.ch feodo', indicators: '30', armed: '30', expired: '0',
    matchedIndicators: '0', hitRows: '0', totalMatches: '0',
  };
  const noneArmedRow = {
    source: 'SecVault verification', indicators: '1', armed: '0', expired: '1',
    matchedIndicators: '1', hitRows: '396', totalMatches: '5497',
  };
  const byHandRow = Object.assign({}, quietRow, { source: null, indicators: '1', armed: '1' });
  const unreadableCountRow = Object.assign({}, quietRow, { indicators: null, armed: null });
  const unreadableMatchRow = Object.assign({}, quietRow, {
    matchedIndicators: null, hitRows: null, totalMatches: null,
  });
  const contradictoryRow = Object.assign({}, quietRow, { indicators: '2', armed: '5' });
  const noSourceKeyRow = { indicators: '1', armed: '1', expired: '0', matchedIndicators: '0' };
  // ⛔ PARTLY readable: the per-indicator figure did not read but the hit rows
  // did, so this source DID match and the sentence may not name a figure it
  // does not have. Found by a mutation that stayed GREEN: with no row of this
  // shape in the grid, printing `null of them have appeared` passed every test.
  const partialMatchRow = Object.assign({}, quietRow, { matchedIndicators: null, hitRows: '8' });
  const unreadableExpiryRow = Object.assign({}, quietRow, { expired: null });

  const GRID = [armedRow, quietRow, noneArmedRow, byHandRow, unreadableCountRow,
    unreadableMatchRow, contradictoryRow, noSourceKeyRow, partialMatchRow, unreadableExpiryRow,
    Object.assign({}, noneArmedRow, { expired: null }),
    { source: 7, indicators: '1', armed: '1' }, { source: '   ', indicators: '1', armed: '1' },
    null, undefined, 'Tor', 42, hostile(), {}];

  it('⛔ NO SENTENCE EVER PRINTS A FIGURE IT DOES NOT HAVE', () => {
    // The one assertion that covers every arm at once, and the reason it
    // exists: two mutations that fabricated a count — `null of them have
    // appeared` and `null have expired` — survived the whole suite, because
    // every branch was pinned and no test asserted what the TEXT may not
    // contain. An unreadable figure is an em-dash or a different sentence,
    // never the word "null" in front of an operator.
    for (const row of GRID) {
      const { sentence, label: lbl } = describeSourceGroup(row);
      for (const ghost of ['null', 'undefined', 'NaN', '[object']) {
        assert.equal(
          sentence.includes(ghost), false,
          `"${ghost}" reached an operator-facing sentence for ${label(row)}: ${sentence}`,
        );
        assert.equal(lbl.includes(ghost), false, `"${ghost}" reached a label for ${label(row)}`);
      }
    }
  });

  it('⛔ a partly-readable match count says SO, and names no figure', () => {
    // `matchedIndicators` did not read but `hitRows` is 8: this source matched,
    // and the honest sentence is that some of them did — not a count nobody
    // measured, and not "none", which is the opposite fact.
    const d = describeSourceGroup(partialMatchRow);
    assert.match(d.sentence, /Some of them have appeared/);
    assert.equal(/none of them/i.test(d.sentence), false);
    assert.equal(d.tone, 'ok');
  });

  it('⛔ an unreadable expiry count is left out, never reported as a number', () => {
    const d = describeSourceGroup(unreadableExpiryRow);
    assert.equal(/expired/.test(d.sentence), false, 'no expiry clause at all');
    // And a readable one IS reported, so the branch above is a refusal rather
    // than the clause never working.
    assert.match(describeSourceGroup(noneArmedRow).sentence, /1 has expired/);
  });

  it('⛔ a null source is "Added by hand" — that is what the column MEANS here', () => {
    // Every row a feed writes carries its own provenance; the column is NULL
    // exactly when a person typed the indicator into the form. Production has
    // one such row.
    assert.equal(describeSourceGroup(byHandRow).label, 'Added by hand');
  });

  it('a source string is the label, verbatim', () => {
    assert.equal(describeSourceGroup(armedRow).label, 'Tor Project bulk exit list');
    assert.equal(
      describeSourceGroup({ source: 'Feed — "beta" <v2>', indicators: '1', armed: '1' }).label,
      'Feed — "beta" <v2>',
    );
  });

  it('⛔ A ROW WE CANNOT READ IS NOT "Added by hand"', () => {
    // A projection that OMITTED `source` tells us nothing about provenance; one
    // carrying NULL tells us a great deal. Collapsing them names an unreadable
    // group after the one thing a null source means — the distinction
    // `readDeviceRef` already draws for an unattributed hit.
    for (const bad of [noSourceKeyRow, { source: 7, indicators: '1', armed: '1' },
      null, undefined, 'Tor', 42, hostile(), {}]) {
      const d = describeSourceGroup(bad);
      assert.notEqual(d.label, 'Added by hand', label(bad));
      assert.equal(d.tone, 'unknown', label(bad));
      assert.match(d.label, /could not be read/i, label(bad));
    }
  });

  it('a source recorded as blank text is named as such, not as hand-added', () => {
    const d = describeSourceGroup({ source: '   ', indicators: '1', armed: '1' });
    assert.notEqual(d.label, 'Added by hand');
    assert.match(d.label, /blank/i);
  });

  it('⛔ tone is ok / warn / unknown and has NO danger member', () => {
    // Whether a feed is armed is CONFIGURATION, not severity. A green chip
    // beside a match count reads as an all-clear, and a red one claims the
    // customer's fleet has a problem that this figure does not measure.
    for (const row of GRID) {
      const d = describeSourceGroup(row);
      assert.ok(['ok', 'warn', 'unknown'].includes(d.tone), `${label(row)} -> ${d.tone}`);
    }
  });

  it('tone: armed is ok, none armed is warn, an unreadable count is unknown', () => {
    assert.equal(describeSourceGroup(armedRow).tone, 'ok');
    assert.equal(describeSourceGroup(quietRow).tone, 'ok', '0 matches is not a fault');
    assert.equal(describeSourceGroup(noneArmedRow).tone, 'warn');
    assert.equal(describeSourceGroup(unreadableCountRow).tone, 'unknown');
    assert.notEqual(describeSourceGroup(unreadableCountRow).tone, 'ok');
  });

  it('⛔ two figures that cannot both be true are unknown, never clamped', () => {
    const d = describeSourceGroup(contradictoryRow);
    assert.equal(d.tone, 'unknown');
    assert.equal(/\b5 of 2\b/.test(d.sentence), false, 'no count built from a contradiction');
  });

  // ⛔ ONE BANNED VOCABULARY, ASSERTED OVER EVERY SENTENCE THIS FUNCTION CAN
  // PRODUCE. It is the same list ABSENCE_CLAIM is held to, because this is the
  // same claim one grain down: "has this feed matched anything".
  for (const word of ABSENCE_BANNED) {
    it(`⛔ no sentence contains "${word}"`, () => {
      for (const row of GRID) {
        const { sentence } = describeSourceGroup(row);
        assert.equal(
          sentence.toLowerCase().includes(word), false,
          `a source sentence may not read as an all-clear: "${word}" in ${label(row)}`,
        );
      }
    });
  }

  it('⛔ a source with 0 matches says what SecVault OBSERVED, not what is absent', () => {
    const s = describeSourceGroup(quietRow).sentence.toLowerCase();
    assert.ok(s.includes('observed'), 'names what SecVault saw');
    assert.ok(s.includes('coverage'), 'points at the coverage figures');
    assert.ok(/measurement of absence/.test(s), 'refuses the inference by name');
    assert.ok(/\bnone of them\b/.test(s));
  });

  it('⛔ "we could not count the matches" and "nothing matched" are DIFFERENT sentences', () => {
    // Opposite facts with opposite first steps, so they are worded apart rather
    // than merely gated apart.
    const quiet = describeSourceGroup(quietRow).sentence;
    const unread = describeSourceGroup(unreadableMatchRow).sentence;
    assert.notEqual(quiet, unread);
    assert.match(unread, /could not read|unmeasured/i);
    assert.equal(/none of them/i.test(unread), false, 'an unread count is not a zero');
    // And the group is still reported as armed, because that half DID read.
    assert.equal(describeSourceGroup(unreadableMatchRow).tone, 'ok');
  });

  it('the sentence states armed-against-total for THAT source', () => {
    assert.match(describeSourceGroup(armedRow).sentence, /1265 of 1265/);
    assert.match(describeSourceGroup(armedRow).sentence, /4 of them have appeared/);
    assert.match(describeSourceGroup(noneArmedRow).sentence, /none of them is being matched/i);
    assert.match(describeSourceGroup(noneArmedRow).sentence, /1 has expired/);
  });

  it('⛔ reads a summariseSources row as happily as a raw one — the real pipeline', () => {
    const summary = summariseSources([armedRow, byHandRow]);
    assert.deepEqual(
      describeSourceGroup(summary.sources[0]), describeSourceGroup(armedRow),
      'the counts are re-read, so a number and a BIGINT string give one answer',
    );
    assert.equal(describeSourceGroup(summary.sources[1]).label, 'Added by hand');
  });

  it('never throws, for anything at all', () => {
    for (const row of GRID) {
      const d = describeSourceGroup(row);
      assert.equal(typeof d.label, 'string', label(row));
      assert.ok(d.label.length > 0, label(row));
      assert.ok(d.sentence.length > 40, `${label(row)} needs a real sentence`);
    }
  });
});

describe('the engine is pure — asserted by BEHAVIOUR first', () => {
  // ⛔ THESE COME BEFORE THE SOURCE SCAN DELIBERATELY. A scan can only say the
  // text does not contain `Date.now`; these say the engine ANSWERS as though it
  // has no clock, which is the property callers depend on.

  it('⛔ with `now` OMITTED the sentence carries no date — there is no clock to fall back on', () => {
    // A hidden `new Date()` fallback would print today's date here. Nothing can
    // produce that string except a clock the engine is not allowed to read.
    const r = describeArmedState({ total: 5, enabled: 4, expired: 1 });
    assert.equal(/as at/.test(r.sentence), false);
    assert.equal(/\d{4}-\d{2}-\d{2}/.test(r.sentence), false, 'no date of any shape');
    // Same for the three other functions: no output may carry a date nobody supplied.
    const everywhere = JSON.stringify([
      validateIndicatorInput({ type: 'domain', value: 'evil.com' }),
      summariseHits([{ indicatorId: 'i', deviceId: 'd', hitCount: '1' }]),
      coverageNote({ hostnameDevices: 1, ipDevices: 3, totalDevices: 17 }),
      deleteRefusal({ hitCount: 3 }),
      // ⛔ The three fleet-scale additions are in the SAME list, because the
      // purity claim is a property of the FAMILY: a page that resolves its
      // query through a function holding a clock would date a filter.
      resolveIndicatorQuery({ q: 'tor', state: 'armed', page: '2' }),
      summariseSources([{ source: 'f', indicators: '2', armed: '1' }]),
      describeSourceGroup({ source: 'f', indicators: '2', armed: '1', matchedIndicators: '0' }),
    ]);
    assert.equal(/\d{4}-\d{2}-\d{2}T/.test(everywhere), false, 'no timestamp appears from nowhere');
    // ⛔ AND NO BARE DATE EITHER, which the timestamp pattern above would miss:
    // `isoDay` returns 'YYYY-MM-DD', so a hidden clock here prints a day with
    // no 'T' in it. `describeArmedState`'s own case above asserts this; these
    // three take no clock at all, so any date is from nowhere.
    const dateless = JSON.stringify([
      resolveIndicatorQuery({ state: 'armed' }),
      summariseSources([{ source: 'f', indicators: '2', armed: '1' }]),
      describeSourceGroup({ source: 'f', indicators: '2', armed: '1', matchedIndicators: '0' }),
    ]);
    assert.equal(/\d{4}-\d{2}-\d{2}/.test(dateless), false, 'no date of any shape');
  });

  it('⛔ identical input gives byte-identical output — nothing varies with the moment', () => {
    const args = { total: 5, enabled: 4, expired: 1 };
    assert.deepEqual(describeArmedState(args), describeArmedState(args));
    const sp = { q: 'tor', state: 'armed', page: '2', limit: '50' };
    assert.deepEqual(resolveIndicatorQuery(sp), resolveIndicatorQuery(sp));
    const srcRows = [{ source: 'f', indicators: '2', armed: '1', matchedIndicators: '0' }];
    assert.deepEqual(summariseSources(srcRows), summariseSources(srcRows));
    assert.deepEqual(describeSourceGroup(srcRows[0]), describeSourceGroup(srcRows[0]));
    assert.deepEqual(
      validateIndicatorInput({ type: 'ip', value: '1.1.1.1' }),
      validateIndicatorInput({ type: 'ip', value: '1.1.1.1' }),
    );
    assert.deepEqual(coverageNote({ hostnameDevices: 1, ipDevices: 3, totalDevices: 17 }),
      coverageNote({ hostnameDevices: 1, ipDevices: 3, totalDevices: 17 }));
    assert.deepEqual(deleteRefusal({ hitCount: 3 }), deleteRefusal({ hitCount: 3 }));
  });

  it('⛔ no function mutates what it was handed — a frozen input still works', () => {
    // These objects come off a request body and are read by the caller
    // afterwards; a validator that wrote back into one would change what the
    // route thinks it received.
    const input = Object.freeze({ type: 'domain', value: '  EVIL.com  ', severity: 'high' });
    const r = validateIndicatorInput(input);
    assert.equal(r.ok, true);
    assert.equal(r.normalised.valueNormalised, 'evil.com');
    assert.deepEqual(Object.keys(input), ['type', 'value', 'severity']);

    const counts = Object.freeze({ total: 5, enabled: 4, expired: 1 });
    assert.equal(describeArmedState(counts).state, 'armed');

    const rows = Object.freeze([Object.freeze({ indicatorId: 'i', deviceId: 'd', hitCount: '7' })]);
    assert.equal(summariseHits(rows).totalMatches, 7);

    const cov = Object.freeze({ hostnameDevices: 1, ipDevices: 3, totalDevices: 17 });
    assert.equal(coverageNote(cov).blended, null);

    assert.equal(deleteRefusal(Object.freeze({ hitCount: 0 })).allowed, true);
  });
});

describe('the engine is pure — and the source scan behind it', () => {
  // ⛔ A SOURCE SCAN, AND ITS LIMITS ARE STATED. It is the only way to assert
  // the ABSENCE of a thing — there is no input that makes a module prove it
  // never reached for a clock. It reads comment-stripped source, because the
  // prose explaining why there is no clock contains the words `Date.now`.
  // What it CANNOT see: an indirect clock read, or a pool arriving inside an
  // argument object. Those are covered by the behavioural tests above, each of
  // which passes a clock explicitly and gets the same answer back.
  const src = stripComments(fs.readFileSync(ENGINE_PATH, 'utf8'));

  it('⛔ takes no pool and never requires the database', () => {
    assert.equal(/require\(['"][^'"]*\/db['"]\)/.test(src), false);
    assert.equal(/\bnew Pool\b/.test(src), false);
    assert.equal(/\bpool\b/.test(src), false, 'no parameter, property or local named pool');
  });

  it('⛔ nothing it imports, TRANSITIVELY, reaches lib/db.js or pg', () => {
    // ⛔ THE FILE-LOCAL SCAN ABOVE IS BLIND TO A POOL ONE IMPORT AWAY, and this
    // engine is currently safe only because lib/engines/complianceTrend.js
    // happens to require nothing. That is luck, not a property. Walking the
    // real module graph is the outcome-level form, and it is what would catch a
    // future `require('./somethingData')`.
    const enginePath = require.resolve('../lib/engines/indicatorWatchlist');
    const seen = new Set();
    const walk = (mod) => {
      if (!mod || seen.has(mod.filename)) return;
      seen.add(mod.filename);
      for (const child of mod.children || []) walk(child);
    };
    walk(require.cache[enginePath]);
    assert.ok(seen.size >= 2, 'the closure really was walked');
    for (const f of seen) {
      assert.equal(/[\\/]lib[\\/]db\.js$/.test(f), false, `reaches the pool via ${f}`);
      assert.equal(/[\\/]node_modules[\\/]pg[\\/]/.test(f), false, `reaches pg via ${f}`);
    }
  });

  it('⛔ never reads the clock — every moment is handed in', () => {
    assert.equal(/Date\.now\s*\(/.test(src), false);
    // `new Date()` with no argument is the clock; `new Date(value)` is a parse.
    assert.equal(/new Date\s*\(\s*\)/.test(src), false);
    // ⛔ AND `new Date` WITH NO PARENTHESES IS THE SAME CLOCK READ, which the
    // line above cannot see: `const now = new Date;` and `+new Date` both
    // parse and both read the clock. So does a bare `Date()` with no `new`,
    // which returns the current moment as a string.
    assert.equal(/\bnew Date\b(?!\s*\()/.test(src), false, 'new Date without parens');
    // ⛔ THE LOOKBEHIND IS REQUIRED: `[^.\w$]Date\s*\(` matches the SPACE in
    // `new Date(value)`, so the first draft of this line failed on correct code
    // — the cry-wolf direction, which is how a guard gets waived.
    assert.equal(/(?<!\bnew\s+)(?<![.\w$])Date\s*\(/.test(src), false, 'bare Date() call');
    assert.equal(/\bperformance\.now\b/.test(src), false);
  });

  it('declares no second normaliser of its own (an absence scan)', () => {
    assert.match(src, /require\(['"]\.\.\/syslog\/indicatorMatch['"]\)/);
    // ⛔ THE POSITIVE HALF OF THIS USED TO BE `assert.match(src,
    // /normaliseIndicatorValue/)`, WHICH THE IMPORT LINE SATISFIES. It is now
    // proven behaviourally by the sentinel test in the suite above; what is left
    // here is the ABSENCE claim, which no input can demonstrate. It forbids four
    // names only — an inlined `v.toLowerCase().replace(...)` would pass — so the
    // sentinel is what actually holds the match key.
    assert.equal(/function\s+normalise(Host|Ip|Suffix|Prefix)\b/.test(src), false);
    assert.equal(/function\s+normaliseIndicatorValue\b/.test(src), false);
  });

  it('⛔ derives the local day through the ONE shared reader, never a UTC one', () => {
    assert.match(src, /require\(['"]\.\/complianceTrend['"]\)/);
    assert.equal(/toISOString\s*\(/.test(src), false);
    // ⛔ `toISOString` IS NOT THE ONLY DOOR TO THE v2.228.2 BUG, and forbidding
    // only that one is how it comes back in a shape the regex misses.
    assert.equal(/getUTC(FullYear|Month|Date)\s*\(/.test(src), false, 'UTC date parts');
    assert.equal(/toLocaleDateString\s*\(/.test(src), false, 'a locale-dependent day key');
  });

  it('⛔ `blended` is never given a value other than null', () => {
    // ⛔ THE FIRST DRAFT OF THIS WAS THREE NEAR-VACUOUS REGEXES, one of which
    // could not catch the mutation it named: `/\bblended\s*=/` looks for an
    // ASSIGNMENT while the engine writes a PROPERTY (`blended:`), and
    // `/\/\s*2\b/` forbids exactly one spelling of one mean (missing `* 0.5`,
    // `>> 1` and `(h + i) / total`). The behavioural test in the coverageNote
    // suite is what actually holds this; what is kept here is the one form that
    // can catch a property being given anything else.
    // ⛔ THE `\s*` LIVES INSIDE THE LOOKAHEAD, AND THAT IS NOT A STYLE CHOICE.
    // With it outside (`blended\s*[:=]\s*(?!null\b)`) the engine FAILED this
    // test: the regex backtracks `\s*` to zero width, the lookahead then sees
    // " null" rather than "null", `null\b` does not match, and the negative
    // lookahead succeeds on the one line it exists to permit. A guard defeated
    // by its own backtracking.
    assert.equal(/\bblended\b\s*[:=](?!\s*null\b)/.test(src), false, 'blended is only ever null');
    assert.equal(/\baverage\s*\(/.test(src), false);
  });
});

// ──────────────────────────────────────────────────────────────────────────
// ⛔ THE SERIES: ZERO IS NOT NOT-WATCHED.
//
// Everything below exists for ONE defect, and it is the one this repo names
// most often rendered as a picture: a day before an indicator existed plotted
// as a bar of height ZERO. That is not a quiet day, it is SecVault not
// looking, and the two must be separately representable, separately counted
// and impossible to make indistinguishable by any input. So the cases lead
// with the three refusals (`matches` is null on a not-watched day; a day after
// the boundary with no row is a MEASURED zero; a failed read is not a run of
// zeroes) and only then check the arithmetic.
//
// ⛔ THE PRODUCTION SHAPE IS THE PRIMARY FIXTURE. Measured 2026-12-02: 15
// matches over 9 hit rows, on TWO DAYS (2026-12-01 and -02), watchlist armed
// 2026-12-01 15:28 +07, first hit 17:39 +07. Every chart this feature ships
// is built over that, so the engine is driven with it rather than with a
// comfortable synthetic month.
describe('buildMatchSeries — the boundary, and the three day states', () => {
  // The whole production shape, as a function so each case gets a fresh copy.
  const prod = (over) => ({
    rows: [
      { day: new Date(2026, 11, 1), matches: '8', hitRows: '5' },
      { day: new Date(2026, 11, 2), matches: '7', hitRows: '4' },
    ],
    watchedSince: new Date(2026, 11, 1, 15, 28, 0),
    armedCounts: [
      { day: new Date(2026, 11, 1), armed: '1265' },
      { day: new Date(2026, 11, 2), armed: '1266' },
    ],
    days: 5,
    now: new Date(2026, 11, 2, 13, 0, 0),
    ...(over || {}),
  });

  it('⛔ a NOT-WATCHED day carries NO VALUE — `matches` is null and never 0', () => {
    const s = buildMatchSeries(prod());
    const before = s.cells.filter((c) => c.state === 'not_watched');
    assert.equal(before.length, 3, 'three days precede the 2026-12-01 boundary');
    for (const c of before) {
      // ⛔ STRICT null. A mutation setting these to 0 is the whole defect, and
      // a falsy assertion would pass over it.
      assert.strictEqual(c.matches, null, `${c.day} must carry no match count at all`);
      assert.strictEqual(c.hitRows, null, `${c.day} must carry no row count at all`);
    }
    // And nothing anywhere in the result turns them into a number.
    const asText = JSON.stringify(s.cells.filter((c) => c.state === 'not_watched'));
    assert.equal(/"matches":\s*0/.test(asText), false, 'no not-watched day holds a zero');
  });

  it('⛔ a day AFTER the boundary with no row is a MEASURED ZERO, not not-watched', () => {
    // The boundary is 2026-12-01; the window reaches 2026-12-05 with rows only
    // on the first two days. The last three are days the indicator existed and
    // the matcher ran and nothing matched — which is a measurement.
    const s = buildMatchSeries(prod({ days: 5, now: new Date(2026, 11, 5, 13, 0, 0) }));
    const quiet = s.cells.filter((c) => c.day > '2026-12-02');
    assert.equal(quiet.length, 3);
    for (const c of quiet) {
      assert.equal(c.state, 'watched', `${c.day} was watched, so its zero is measured`);
      assert.strictEqual(c.matches, 0, `${c.day} is a measured zero, not an absence`);
    }
    assert.equal(s.measuredZeroDays, 3);
  });

  it('⛔ the two kinds of nothing are SEPARATELY COUNTED, and nothing sums them', () => {
    // Ten days; boundary four days in; six watched days of which four are
    // measured zeroes. 4 + 4 = 8, which must appear NOWHERE: a single "quiet
    // days" figure covering both is the artefact this engine exists to refuse.
    const s = buildMatchSeries({
      rows: [
        { day: '2026-12-01', matches: 100, hitRows: 7 },
        { day: '2026-12-02', matches: 23, hitRows: 2 },
      ],
      watchedSince: '2026-11-27',
      armedCounts: [],
      days: 10,
      now: new Date(2026, 11, 2, 9, 0, 0),
    });
    assert.equal(s.windowDays, 10);
    assert.equal(s.notWatchedDays, 4, 'four days before watching began');
    assert.equal(s.watchedDays, 6);
    assert.equal(s.measuredZeroDays, 4, 'four watched days with a real zero');
    assert.equal(s.unreadableDays, 0);
    assert.equal(s.totalMatches, 123);
    // ⛔ THE FORBIDDEN SUM. 8 is `measuredZeroDays + notWatchedDays` and is not
    // any other figure in this result, so its appearance anywhere means the two
    // have been merged.
    for (const [key, value] of Object.entries(s)) {
      assert.notEqual(value, 8, `${key} looks like measuredZeroDays + notWatchedDays`);
    }
    // The window length is allowed to be the sum of the three STATES — it is a
    // window length, not a count of quiet days — and is asserted so a reader
    // can see which sum is permitted and why.
    assert.equal(s.watchedDays + s.notWatchedDays + s.unreadableDays, s.windowDays);
  });

  it('⛔ `rows: null` makes EVERY day unreadable — never an empty measured series', () => {
    for (const bad of [null, undefined, 'nope', 42, { ok: false, rows: [] }, { nope: 1 }]) {
      const s = buildMatchSeries(prod({ rows: bad }));
      assert.equal(s.cells.length, 5);
      for (const c of s.cells) {
        assert.equal(c.state, 'unreadable', `${JSON.stringify(bad)} must not measure anything`);
        assert.strictEqual(c.matches, null);
      }
      assert.equal(s.unreadableDays, 5);
      assert.equal(s.watchedDays, 0);
      assert.equal(s.measuredZeroDays, 0);
      assert.strictEqual(s.totalMatches, null, 'no total over a read that failed');
      assert.strictEqual(s.peakDay, null);
      assert.strictEqual(s.unreadableRows, null);
    }
    // ⛔ AND A SUCCESSFUL EMPTY READ IS THE OPPOSITE ANSWER — the one input that
    // proves `ok: false` is honoured rather than the array being trusted.
    const good = buildMatchSeries(prod({ rows: { ok: true, rows: [] } }));
    assert.equal(good.unreadableDays, 0);
    assert.equal(good.measuredZeroDays, 2, 'the two watched days are measured zeroes');
    assert.equal(good.totalMatches, 0);
  });

  it('⛔ an UNREADABLE boundary does not become "always watched"', () => {
    // With no `watchedSince` a day with hits is still watched (a hit proves
    // somebody was looking); a day without is UNREADABLE, because nothing makes
    // an empty day a measured zero. Reading them as zeroes is the whole defect
    // one step removed.
    for (const bad of [null, undefined, '', 'not a date', {}, NaN]) {
      const s = buildMatchSeries(prod({ watchedSince: bad }));
      assert.strictEqual(s.boundary, null);
      const states = s.cells.map((c) => c.state);
      assert.deepEqual(states, ['unreadable', 'unreadable', 'unreadable', 'watched', 'watched']);
      assert.equal(s.notWatchedDays, 0, 'nothing may be asserted not-watched with no boundary');
      assert.strictEqual(s.totalMatches, null, 'a partial sum is not a total');
    }
  });

  it('⛔ a boundary AFTER the clock is a clock disagreement, not a measurement', () => {
    // `created_at` in the future would otherwise mark every day in the window
    // not-watched — including days that demonstrably hold hits.
    const s = buildMatchSeries(prod({ watchedSince: new Date(2027, 0, 1) }));
    assert.equal(s.boundarySkewed, true);
    assert.strictEqual(s.boundary, null);
    assert.equal(s.notWatchedDays, 0);
    assert.ok(s.cells.some((c) => c.state === 'watched'), 'the days with hits are still watched');
  });

  it('⛔ ONE unreadable day refuses the total and the peak — no partial sum', () => {
    const s = buildMatchSeries(prod({
      rows: [
        { day: new Date(2026, 11, 1), matches: '8', hitRows: '5' },
        { day: new Date(2026, 11, 2), matches: 'not a number', hitRows: '4' },
      ],
    }));
    const last = s.cells[s.cells.length - 1];
    assert.equal(last.state, 'unreadable');
    assert.strictEqual(last.matches, null);
    assert.equal(s.unreadableDays, 1);
    assert.equal(s.watchedDays, 1);
    assert.strictEqual(s.totalMatches, null, 'a total computed over the days that parsed');
    assert.strictEqual(s.peakDay, null, 'the real peak may be the day nobody could read');
    assert.equal(s.partial, true);
  });

  it('an unreadable `hitRows` nulls THAT figure and leaves the day measured', () => {
    // Two units, kept apart: `matches` is the plotted value and the only one
    // that can unmeasure a day.
    const s = buildMatchSeries(prod({
      rows: [{ day: new Date(2026, 11, 2), matches: '7', hitRows: 'x' }],
    }));
    const last = s.cells[s.cells.length - 1];
    assert.equal(last.state, 'watched');
    assert.equal(last.matches, 7);
    assert.strictEqual(last.hitRows, null);
    assert.equal(s.totalMatches, 7);
  });

  it('⛔ a row that cannot be placed on the calendar is COUNTED, never dropped', () => {
    const s = buildMatchSeries(prod({
      rows: [
        { day: new Date(2026, 11, 2), matches: '7', hitRows: '4' },
        { day: 'whenever', matches: '99', hitRows: '9' },
      ],
    }));
    assert.equal(s.unreadableRows, 1);
    assert.strictEqual(s.totalMatches, null, '99 matches exist and were not counted');
    assert.equal(s.partial, true);
  });

  it('a row outside the window is disclosed rather than silently discarded', () => {
    const s = buildMatchSeries(prod({
      rows: [
        { day: new Date(2026, 11, 2), matches: '7', hitRows: '4' },
        { day: '2026-06-01', matches: '400', hitRows: '40' },
      ],
    }));
    assert.equal(s.outOfWindowRows, 1);
    assert.equal(s.totalMatches, 7, 'the window total excludes it deliberately');
    assert.equal(s.partial, false, 'older history is not a fault');
  });

  it('⛔ the window is capped at MATCH_SERIES_MAX_DAYS and SAYS SO', () => {
    const s = buildMatchSeries(prod({ days: 400, watchedSince: '2020-01-01' }));
    assert.equal(s.truncatedToRetention, true);
    assert.equal(s.windowDays, MATCH_SERIES_MAX_DAYS);
    assert.equal(s.requestedDays, 400);
    assert.equal(s.cells.length, MATCH_SERIES_MAX_DAYS);
    // At or below the cap nothing is truncated.
    const inside = buildMatchSeries(prod({ days: MATCH_SERIES_MAX_DAYS }));
    assert.equal(inside.truncatedToRetention, false);
    assert.equal(inside.cells.length, MATCH_SERIES_MAX_DAYS);
  });

  it('⛔ the cap EQUALS the retention window, driven from the retention engine', () => {
    // ⛔ NOT A LITERAL 365 ON BOTH SIDES. The cap exists because
    // indicatorHitRetention keeps the newest row per (indicator, firewall) pair
    // at ANY age, so one day beyond the window a day shows survivor rows only
    // and under-reports while looking measured. A cap WIDER than retention is
    // worse than no cap, so the relation is what is pinned — the engines cannot
    // be edited apart without failing this.
    assert.equal(MATCH_SERIES_MAX_DAYS, DEFAULT_INDICATOR_HIT_RETENTION_DAYS);
    assert.ok(MATCH_SERIES_MAX_DAYS <= DEFAULT_INDICATOR_HIT_RETENTION_DAYS,
      'a series may never reach past the day retention stops being complete');
  });

  it('⛔ no clock means no series — it is never today', () => {
    for (const bad of [undefined, null, '', 'soon', {}]) {
      const s = buildMatchSeries(prod({ now: bad }));
      assert.deepEqual(s.cells, []);
      assert.strictEqual(s.watchedDays, null, 'zero watched days claims a window was built');
      assert.strictEqual(s.notWatchedDays, null);
      assert.strictEqual(s.unreadableDays, null);
      assert.ok(/fault in the request/.test(s.unavailableReason));
      assert.equal(/\d{4}-\d{2}-\d{2}/.test(JSON.stringify(s.cells)), false);
    }
  });

  it('an absent `days` takes the stated default; an unreadable one is a fault', () => {
    const d = buildMatchSeries(prod({ days: undefined }));
    assert.equal(d.windowDays, MATCH_SERIES_DEFAULT_DAYS);
    assert.equal(d.unavailableReason, null);
    // ⛔ PRESENT-BUT-UNREADABLE IS REFUSED, because the data layer is handed the
    // same `days` to bound its query with: a silent fallback would render a
    // 30-day chart over 90 days of fetched rows.
    for (const bad of ['90x', -1, 0, 1.5, {}, NaN]) {
      const s = buildMatchSeries(prod({ days: bad }));
      assert.deepEqual(s.cells, [], `days=${JSON.stringify(bad)} must refuse`);
      assert.ok(/could not be read as a number of days/.test(s.unavailableReason));
    }
  });

  it('every cell carries exactly one of DAY_STATES, and all three are reachable', () => {
    const seen = new Set();
    const grids = [
      prod(),
      prod({ rows: null }),
      prod({ rows: [{ day: new Date(2026, 11, 2), matches: 'x' }] }),
      prod({ watchedSince: null }),
      prod({ days: 1 }),
    ];
    for (const g of grids) {
      for (const c of buildMatchSeries(g).cells) {
        assert.ok(DAY_STATES.includes(c.state), `${c.state} is not a declared day state`);
        seen.add(c.state);
      }
    }
    assert.deepEqual([...seen].sort(), [...DAY_STATES].sort(), 'every state is exercised');
  });
});

// ──────────────────────────────────────────────────────────────────────────
describe('buildMatchSeries — the coverage ramp', () => {
  const base = {
    rows: [{ day: '2026-12-02', matches: 7, hitRows: 4 }],
    watchedSince: '2026-11-30',
    days: 3,
    now: new Date(2026, 11, 2, 13, 0, 0),
  };

  it('⛔ every cell carries `armedOnDay` — a rise in coverage must not read as threat', () => {
    const s = buildMatchSeries({
      ...base,
      armedCounts: [
        { day: '2026-11-30', armed: '1' },
        { day: '2026-12-01', armed: '1265' },
        { day: '2026-12-02', armed: '1266' },
      ],
    });
    for (const c of s.cells) {
      assert.ok('armedOnDay' in c, `${c.day} dropped the coverage figure`);
    }
    assert.deepEqual(s.cells.map((c) => c.armedOnDay), [1, 1265, 1266]);
    // The spread is summarised so a caption can state it without re-walking.
    assert.equal(s.armedMin, 1);
    assert.equal(s.armedMax, 1266);
    assert.equal(s.armedUnknownDays, 0);
    // ⛔ THE RAMP IS THE WHOLE POINT: 1 -> 1266 while matches went 0 -> 7. A
    // surface with only the matches figure would read that as activity.
    assert.notEqual(s.armedMin, s.armedMax, 'this fixture IS a ramp');
  });

  it('⛔ an unknown armed count is null, NEVER 0 — a fabricated zero is the ramp defect', () => {
    for (const bad of [null, undefined, { ok: false, rows: [] }, 'nope']) {
      const s = buildMatchSeries({ ...base, armedCounts: bad });
      for (const c of s.cells) assert.strictEqual(c.armedOnDay, null, `${c.day} invented a count`);
      assert.strictEqual(s.armedMin, null);
      assert.strictEqual(s.armedMax, null);
    }
    // A day missing from an otherwise good read is unknown too: nothing here
    // can tell "the aggregate reported zero" from "the aggregate did not cover
    // that day".
    const gap = buildMatchSeries({ ...base, armedCounts: [{ day: '2026-12-02', armed: 1266 }] });
    assert.deepEqual(gap.cells.map((c) => c.armedOnDay), [null, null, 1266]);
    // The boundary is 2026-11-30, so all three days are watched and two of
    // them had no readable count.
    assert.equal(gap.armedUnknownDays, 2, 'two WATCHED days had no readable count');
    // And an unreadable value on a row that IS present is null, not dropped.
    const bad = buildMatchSeries({ ...base, armedCounts: [{ day: '2026-12-02', armed: -4 }] });
    assert.strictEqual(bad.cells[2].armedOnDay, null);
  });

  it('`boundaryBeforeWindow` says every day shown was watched', () => {
    const old = buildMatchSeries({ ...base, watchedSince: '2020-01-01' });
    assert.equal(old.boundaryBeforeWindow, true);
    assert.equal(old.notWatchedDays, 0);
    assert.equal(buildMatchSeries(base).boundaryBeforeWindow, false);
    // Unknown boundary: neither true nor false — there is nothing to compare.
    assert.strictEqual(buildMatchSeries({ ...base, watchedSince: null }).boundaryBeforeWindow, null);
  });

  it('the peak names the first of a tie and is null when nothing matched', () => {
    const tie = buildMatchSeries({
      ...base,
      watchedSince: '2026-11-30',
      rows: [{ day: '2026-12-01', matches: 5 }, { day: '2026-12-02', matches: 5 }],
    });
    assert.deepEqual(tie.peakDay, { day: '2026-12-01', matches: 5 });
    const quiet = buildMatchSeries({ ...base, rows: [] });
    assert.strictEqual(quiet.peakDay, null, 'a peak of zero is not a peak');
    assert.equal(quiet.totalMatches, 0, 'but the measured zero total IS a measurement');
  });
});

// ──────────────────────────────────────────────────────────────────────────
// ⛔ THE DAY KEY, UNDER A REAL TIMEZONE, IN A CHILD PROCESS.
//
// `pg` parses a DATE column (no time, no zone) into a JS Date at LOCAL
// MIDNIGHT. Formatting that with `toISOString()` hands back the PREVIOUS day on
// any positive UTC offset — CLAUDE.md records it costing every one of 100
// snapshots on the compliance trend chart, on this product's own UTC+7
// reference deployment.
//
// ⛔ AND A UTC-ONLY TEST CANNOT SEE IT: under a UTC host local midnight IS UTC
// midnight, so the broken code is correct there. ⛔ A NEGATIVE OFFSET CANNOT
// SEE IT EITHER — local midnight in UTC-5 is 05:00Z on the SAME day. The zone
// has to be forced, V8 caches it per process, so each case runs in its own
// child. This is tests/complianceTrendZone.test.js's shape, applied to the
// engine that consumes its `isoDay`.
describe('buildMatchSeries keeps a DATE column\'s own day in every timezone', () => {
  const ZONES = ['UTC', 'Asia/Bangkok', 'Pacific/Kiritimati', 'America/New_York'];

  function seriesUnder(zone) {
    // ⛔ `new Date(y, m - 1, d)` IS LOCAL MIDNIGHT — verbatim the shape `pg`
    // hands a caller for a `date` column, which is what makes this a
    // reproduction rather than a restatement of the implementation. `now`
    // carries a TIME on purpose: a midday moment formats identically either
    // way, so the only thing that can shift here is the DATE-shaped row.
    const script = `
      const { buildMatchSeries } = require(${JSON.stringify(ENGINE_PATH)});
      const s = buildMatchSeries({
        rows: [
          { day: new Date(2026, 11, 1), matches: 8, hitRows: 5 },
          { day: new Date(2026, 11, 2), matches: 7, hitRows: 4 },
        ],
        watchedSince: new Date(2026, 11, 1, 15, 28, 0),
        armedCounts: [{ day: new Date(2026, 11, 2), armed: 1266 }],
        days: 4,
        now: new Date(2026, 11, 2, 13, 0, 0),
      });
      console.log(JSON.stringify({
        days: s.cells.map((c) => c.day),
        states: s.cells.map((c) => c.state),
        matches: s.cells.map((c) => c.matches),
        total: s.totalMatches,
        boundary: s.boundary,
        armed: s.cells.map((c) => c.armedOnDay),
      }));
    `;
    const out = execFileSync(process.execPath, ['-e', script], {
      env: { ...process.env, TZ: zone },
      encoding: 'utf8',
    });
    return JSON.parse(out);
  }

  for (const zone of ZONES) {
    it(`⛔ TZ=${zone}: the production two-day shape keeps its own days`, () => {
      const r = seriesUnder(zone);
      assert.deepEqual(r.days, ['2026-11-29', '2026-11-30', '2026-12-01', '2026-12-02'],
        `under TZ=${zone} a day read from the database came back as a different day`);
      assert.deepEqual(r.states, ['not_watched', 'not_watched', 'watched', 'watched']);
      // ⛔ THE SHARPER HALF: a shifted day key does not only mislabel the axis,
      // it moves a row ACROSS THE BOUNDARY, where its matches are discarded as
      // not-watched. The total is what catches that.
      assert.deepEqual(r.matches, [null, null, 8, 7]);
      assert.equal(r.total, 15, `under TZ=${zone} a match was lost across the boundary`);
      assert.equal(r.boundary, '2026-12-01');
      // The ramp has to land on the right day too.
      assert.deepEqual(r.armed, [null, null, null, 1266]);
    });
  }

  it('⛔ a plain day string is unchanged in every zone, with no Date round trip', () => {
    for (const zone of ZONES) {
      const script = `
        const { buildMatchSeries } = require(${JSON.stringify(ENGINE_PATH)});
        const s = buildMatchSeries({
          rows: [{ day: '2026-12-01', matches: 8 }],
          watchedSince: '2026-12-01', days: 2, now: '2026-12-02T06:00:00Z',
        });
        console.log(JSON.stringify(s.cells.map((c) => [c.day, c.state, c.matches])));
      `;
      const out = execFileSync(process.execPath, ['-e', script], {
        env: { ...process.env, TZ: zone }, encoding: 'utf8',
      });
      assert.deepEqual(JSON.parse(out), [['2026-12-01', 'watched', 8], ['2026-12-02', 'watched', 0]],
        `under TZ=${zone}`);
    }
  });

  it('the calendar walk crosses a month, a year and a leap day without a gap', () => {
    // The walk is integer arithmetic over day numbers rather than millisecond
    // subtraction, which is what makes it immune to a DST transition. These
    // boundaries are what would expose an off-by-one in it.
    const spans = [
      [new Date(2026, 2, 2, 12), 4, ['2026-02-27', '2026-02-28', '2026-03-01', '2026-03-02']],
      [new Date(2027, 0, 2, 12), 4, ['2026-12-30', '2026-12-31', '2027-01-01', '2027-01-02']],
      [new Date(2028, 2, 1, 12), 3, ['2028-02-28', '2028-02-29', '2028-03-01']],
    ];
    for (const [now, days, expected] of spans) {
      const s = buildMatchSeries({ rows: [], watchedSince: expected[0], days, now });
      assert.deepEqual(s.cells.map((c) => c.day), expected);
      assert.equal(s.cells.length, days, 'no day is skipped or duplicated');
    }
  });

  it('⛔ a DST transition does not skip or duplicate a day', () => {
    // ⛔ THE MEASURED SHAPE THE INTEGER WALK EXISTS FOR: at America/New_York,
    // 2026-03-09T00:30 local minus 24h is 2026-03-07T23:30 local, so a
    // millisecond walk emits 03-07 twice and loses 03-08 entirely. Spring
    // forward and fall back are both here, driven in their own zone.
    for (const [zone, now] of [['America/New_York', '2026, 2, 9, 0, 30'],
      ['America/New_York', '2026, 10, 2, 0, 30'],
      ['Australia/Lord_Howe', '2026, 9, 5, 0, 30']]) {
      const script = `
        const { buildMatchSeries } = require(${JSON.stringify(ENGINE_PATH)});
        const s = buildMatchSeries({ rows: [], watchedSince: '2000-01-01', days: 5,
          now: new Date(${now}) });
        console.log(JSON.stringify(s.cells.map((c) => c.day)));
      `;
      const out = execFileSync(process.execPath, ['-e', script], {
        env: { ...process.env, TZ: zone }, encoding: 'utf8',
      });
      const days = JSON.parse(out);
      assert.equal(new Set(days).size, 5, `TZ=${zone}: a day was duplicated`);
      assert.deepEqual([...days].sort(), days, `TZ=${zone}: the walk is not in order`);
    }
  });
});

// ──────────────────────────────────────────────────────────────────────────
describe('summariseMatchAxis', () => {
  // Production, 2026-12-02: src_ip 14 matches / 8 rows, url_hostname 1/1,
  // dst_ip a hard ZERO — and that zero is the most informative figure on the
  // surface, because it says which axis produced evidence.
  const fieldRows = [
    { matchedField: 'src_ip', matches: '14', hitRows: '8' },
    { matchedField: 'url_hostname', matches: '1', hitRows: '1' },
  ];
  const fwRows = [
    { deviceId: 'fw-1', deviceName: 'TFM-MH', matches: '9', hitRows: '5' },
    { deviceId: 'fw-2', deviceName: 'TFM-RN', matches: '6', hitRows: '4' },
  ];

  it('⛔ the FIELD axis zero-fills from MATCHED_FIELDS — the hard zero is the point', () => {
    const a = summariseMatchAxis(fieldRows, { axis: 'field' });
    assert.equal(a.unreadable, false);
    assert.equal(a.total, 15, 'the production total');
    const keys = a.items.map((i) => i.key);
    // Every field the MATCHER can write is present, derived from its own
    // vocabulary rather than from the rows.
    assert.deepEqual([...keys].sort(), Object.values(MATCHED_FIELDS).slice().sort());
    const dst = a.items.find((i) => i.key === 'dst_ip');
    assert.strictEqual(dst.matches, 0, 'dst_ip is a MEASURED zero, not a missing row');
    assert.strictEqual(dst.share, 0, 'and its share is a measured zero too');
    // Labels are words, never the raw column name.
    assert.equal(dst.label, 'Destination address');
    for (const i of a.items) assert.equal(/_/.test(i.label), false, `${i.key} rendered raw`);
  });

  it('every MATCHED_FIELDS member has operator-facing words, derived by iteration', () => {
    assert.deepEqual(
      MATCHED_FIELD_META.map((m) => m.field).slice().sort(),
      Object.values(MATCHED_FIELDS).slice().sort(),
    );
    for (const m of MATCHED_FIELD_META) assert.ok(m.label.length > 3, `${m.field} has no label`);
  });

  it('⛔ an UNRECOGNISED field is kept and NAMED, never dropped', () => {
    // The matcher is the authority on what it writes; a field this module has
    // no words for is a disagreement between two halves of one feature, and
    // dropping it would hide real evidence.
    const a = summariseMatchAxis([...fieldRows, { matchedField: 'dns_query', matches: 3 }],
      { axis: 'field' });
    assert.deepEqual(a.unrecognisedKeys, ['dns_query']);
    assert.ok(a.items.some((i) => i.key === 'dns_query' && i.matches === 3));
    assert.equal(a.total, 18);
  });

  it('⛔ `unattributed` is ALWAYS a key, on BOTH axes, and is never dropped', () => {
    // Today's production figure is 0, which is exactly why a renderer that
    // quietly omitted it would not be caught until the day it was not 0 — a
    // NULL `device_id` is an unmanaged firewall whose traffic matched.
    for (const axisName of MATCH_AXES) {
      const rows = axisName === 'field' ? fieldRows : fwRows;
      const a = summariseMatchAxis(rows, { axis: axisName });
      assert.ok('unattributed' in a, `${axisName} dropped the unattributed figure`);
      assert.ok('unattributedRows' in a);
    }
    // No unattributed row on the firewall axis is a MEASURED zero...
    assert.strictEqual(summariseMatchAxis(fwRows, { axis: 'firewall' }).unattributed, 0);
    // ...and the field axis cannot answer the question at all, which is null
    // rather than zero: a different fact, and why the key does not disappear.
    assert.strictEqual(summariseMatchAxis(fieldRows, { axis: 'field' }).unattributed, null);
  });

  it('⛔ a NULL `device_id` is a real grain member, carried in `items` AND summarised', () => {
    const a = summariseMatchAxis([...fwRows, { deviceId: null, matches: '4', hitRows: '2' }],
      { axis: 'firewall' });
    const orphan = a.items.find((i) => i.key === null);
    assert.ok(orphan, 'the unattributed row must appear in items for a consumer that walks them');
    assert.equal(orphan.matches, 4);
    assert.equal(orphan.unattributed, true);
    assert.ok(/not in the inventory/i.test(orphan.label), 'and it is NAMED, not blank');
    assert.equal(a.unattributed, 4, 'and summarised for a consumer that reads the summary');
    assert.equal(a.unattributedRows, 2);
    assert.equal(a.total, 19);
    // Every other item declares it is NOT the unattributed one, so a renderer
    // cannot mark the wrong row.
    for (const i of a.items.filter((x) => x.key !== null)) assert.equal(i.unattributed, false);
  });

  it('⛔ an UNREADABLE device reference is not the unattributed row', () => {
    // Collapsing those two was a live failed-read-as-a-fact bug in
    // `summariseHits` — a confident "one unmanaged sender" computed from a row
    // with no readable property. A row with no `device_id` key at all tells us
    // nothing about attribution.
    const a = summariseMatchAxis([...fwRows, { matches: '4' }], { axis: 'firewall' });
    assert.equal(a.unreadableItems, 1);
    assert.equal(a.partial, true);
    assert.strictEqual(a.total, null, 'four matches exist and could not be filed anywhere');
    // ⛔ NOT COUNTED AS UNATTRIBUTED, AND NOT A CONFIDENT ZERO EITHER. This
    // assertion used to demand `0`, which is the stronger claim that NO
    // unattributed matches exist — and the unreadable row is precisely one that
    // MIGHT have been unattributed, so a zero here is a fabricated measurement
    // of the thing that could not be read. `null` keeps the property this test
    // was written for (the four matches are not added to the unattributed
    // figure) without inventing the figure.
    assert.strictEqual(a.unattributed, null, 'they were NOT counted as unattributed, and the figure is unknown rather than zero');
    assert.strictEqual(a.unattributedRows, null, 'same for the row count beside it');
  });

  it('⛔ a GENUINE NULL device_id still reports a MEASURED unattributed figure', () => {
    // The guard above must not make the unattributed row unmeasurable in the
    // ordinary case — that would trade a fabricated zero for a lost
    // measurement, which is the opposite error. With every row readable, a real
    // NULL `device_id` is a measurement and is reported as one.
    const a = summariseMatchAxis([
      { deviceId: 'fw-1', deviceName: 'A', matches: '10', hitRows: '2' },
      { deviceId: null, matches: '3', hitRows: '1' },
    ], { axis: 'firewall' });
    assert.equal(a.unreadableItems, 0);
    assert.strictEqual(a.unattributed, 3);
    assert.strictEqual(a.unattributedRows, 1);
    assert.strictEqual(a.total, 13);
  });

  it('⛔ a SEEDED field zero does not survive an unreadable row', () => {
    // The field vocabulary is seeded with zeros so a field with no hits shows a
    // visible measured zero — the file calls that zero "the most informative
    // number on the surface". But a row whose `matched_field` could not be read
    // MIGHT have belonged to any of those fields, so once anything is
    // unreadable a member no row arrived for is unknown, not zero.
    const bad = { matched_field: null, matches: '5', hit_rows: '1' };
    const allBad = summariseMatchAxis([bad, bad, bad], { axis: 'field' });
    assert.strictEqual(allBad.total, null);
    assert.equal(allBad.unreadableItems, 3);
    for (const i of allBad.items) {
      assert.strictEqual(i.matches, null, `${i.label} asserts a measured zero over a failed read`);
      assert.strictEqual(i.hitRows, null, `${i.label} asserts a measured zero row count`);
    }

    // ⛔ AN OBSERVED MEMBER KEEPS ITS FIGURE. Its own rows were read; another
    // row failing elsewhere does not unmeasure it.
    const mixed = summariseMatchAxis(
      [{ matched_field: 'src_ip', matches: '14', hit_rows: '2' }, bad], { axis: 'field' },
    );
    const src = mixed.items.find((i) => i.key === 'src_ip');
    assert.strictEqual(src.matches, 14, 'a member whose own rows were read keeps its measurement');
    for (const i of mixed.items.filter((x) => x.key !== 'src_ip')) {
      assert.strictEqual(i.matches, null, `${i.label} was never observed and must read as unknown`);
    }

    // ⛔ AND WITH EVERY ROW READABLE THE SEEDED ZEROS SURVIVE, which is the
    // case they exist for.
    const clean = summariseMatchAxis(
      [{ matched_field: 'src_ip', matches: '14', hit_rows: '2' }], { axis: 'field' },
    );
    assert.strictEqual(clean.total, 14);
    const zeros = clean.items.filter((i) => i.key !== 'src_ip');
    assert.ok(zeros.length >= 1, 'the field vocabulary must still be seeded');
    for (const i of zeros) {
      assert.strictEqual(i.matches, 0, `${i.label} is a MEASURED zero and must stay one`);
    }
  });

  it('⛔ `share` is null when the total is unreadable, NEVER 0', () => {
    const a = summariseMatchAxis([
      { deviceId: 'fw-1', deviceName: 'A', matches: 'junk', hitRows: '5' },
      { deviceId: 'fw-2', deviceName: 'B', matches: '6', hitRows: '4' },
    ], { axis: 'firewall' });
    assert.strictEqual(a.total, null);
    for (const i of a.items) {
      assert.strictEqual(i.share, null, `${i.label} claims a share of a total nobody could read`);
    }
    // And the unreadable member keeps its row with a null count rather than
    // vanishing from the breakdown.
    assert.equal(a.items.length, 2);
    assert.strictEqual(a.items.find((i) => i.label === 'A').matches, null);
    assert.equal(a.partial, true);
  });

  it('⛔ a share is null over a ZERO total — nothing for it to be a share of', () => {
    const a = summariseMatchAxis([], { axis: 'field' });
    assert.equal(a.total, 0);
    for (const i of a.items) assert.strictEqual(i.share, null, `${i.key} divided by zero`);
  });

  it('⛔ a failed read is `unreadable`, never an empty breakdown', () => {
    for (const bad of [null, undefined, 'nope', 7, { ok: false, rows: [] }, { nope: 1 }]) {
      const a = summariseMatchAxis(bad, { axis: 'firewall' });
      assert.equal(a.unreadable, true, `${JSON.stringify(bad)} read as a measurement`);
      assert.deepEqual(a.items, []);
      assert.strictEqual(a.total, null);
      assert.strictEqual(a.unattributed, null);
      assert.ok(/fault to investigate/.test(a.unavailableReason));
    }
    // A SUCCESSFUL empty read is the opposite answer.
    const good = summariseMatchAxis({ ok: true, rows: [] }, { axis: 'firewall' });
    assert.equal(good.unreadable, false);
    assert.equal(good.total, 0);
  });

  it('⛔ an unrecognised or missing axis degrades to "cannot tell", not to an empty list', () => {
    for (const bad of [undefined, null, {}, { axis: null }, { axis: 'device' }, { axis: 7 }]) {
      const a = summariseMatchAxis(fwRows, bad);
      assert.equal(a.unreadable, true, `${JSON.stringify(bad)} guessed a grain`);
      assert.deepEqual(a.items, []);
      assert.strictEqual(a.total, null);
      assert.ok(/configuration fault/.test(a.unavailableReason));
      // It must NOT have read `deviceId` off rows grouped by field, or the
      // reverse.
      assert.equal(/fw-1|TFM/.test(JSON.stringify(a)), false);
    }
  });

  it('a firewall with no name is labelled by its id rather than left blank', () => {
    const a = summariseMatchAxis([{ deviceId: 'fw-9', matches: 2 }], { axis: 'firewall' });
    assert.equal(a.items[0].label, 'fw-9');
  });

  it('accepts the data layer\'s snake_case spellings as well as camelCase', () => {
    const a = summariseMatchAxis([{ device_id: 'fw-1', device_name: 'X', matches: '5', hit_rows: '3' }],
      { axis: 'firewall' });
    assert.equal(a.items[0].label, 'X');
    assert.equal(a.items[0].matches, 5);
    assert.equal(a.items[0].hitRows, 3);
  });

  it('duplicate keys are summed rather than letting row order decide', () => {
    const a = summariseMatchAxis([
      { matchedField: 'src_ip', matches: 10, hitRows: 2 },
      { matchedField: 'src_ip', matches: 4, hitRows: 1 },
    ], { axis: 'field' });
    assert.equal(a.items.find((i) => i.key === 'src_ip').matches, 14);
    assert.equal(a.items.find((i) => i.key === 'src_ip').hitRows, 3);
  });

  it('ordering is deterministic and an unreadable member sorts last, never away', () => {
    const rows = [
      { deviceId: 'a', deviceName: 'Aaa', matches: 1 },
      { deviceId: 'b', deviceName: 'Bbb', matches: 9 },
      { deviceId: 'c', deviceName: 'Ccc', matches: 'junk' },
      { deviceId: 'd', deviceName: 'Ddd', matches: 9 },
    ];
    const a = summariseMatchAxis(rows, { axis: 'firewall' });
    assert.deepEqual(a.items.map((i) => i.label), ['Bbb', 'Ddd', 'Aaa', 'Ccc']);
    // Reversing the input must not change the order.
    const b = summariseMatchAxis([...rows].reverse(), { axis: 'firewall' });
    assert.deepEqual(a.items.map((i) => i.label), b.items.map((i) => i.label));
  });
});

// ──────────────────────────────────────────────────────────────────────────
describe('what the series and the breakdowns may claim', () => {
  // ⛔ ONE BANNED VOCABULARY, ASSERTED OVER EVERY SENTENCE THIS WAVE ADDS. It
  // is the same list ABSENCE_CLAIM is held to, because these are the same
  // claim rendered as a picture — and a chart's caption is read by more people
  // than any paragraph on the page.
  const SENTENCES = () => {
    const out = [MATCH_SERIES_CLAIM, MATCH_AXIS_CLAIM];
    const grid = [
      { rows: [], watchedSince: '2026-12-01', days: 3, now: new Date(2026, 11, 2) },
      { rows: null, watchedSince: '2026-12-01', days: 3, now: new Date(2026, 11, 2) },
      { rows: [], days: 3 },
      { rows: [], days: 'x', now: new Date(2026, 11, 2) },
      { rows: [], watchedSince: null, days: 400, now: new Date(2026, 11, 2) },
    ];
    for (const g of grid) {
      const s = buildMatchSeries(g);
      out.push(s.claim);
      if (s.unavailableReason !== null) out.push(s.unavailableReason);
    }
    for (const axisName of [...MATCH_AXES, 'nonsense']) {
      for (const rows of [[], null, [{ matchedField: 'src_ip', matches: 0 }]]) {
        const a = summariseMatchAxis(rows, { axis: axisName });
        out.push(a.claim);
        if (a.unavailableReason !== null) out.push(a.unavailableReason);
        for (const i of a.items) out.push(i.label);
      }
    }
    return out;
  };

  for (const word of ABSENCE_BANNED) {
    it(`⛔ no sentence or label contains "${word}"`, () => {
      for (const s of SENTENCES()) {
        assert.equal(String(s).toLowerCase().includes(word), false,
          `may not read as an all-clear: "${word}" in ${JSON.stringify(s).slice(0, 120)}`);
      }
    });
  }

  it('⛔ MATCH_SERIES_CLAIM refuses the "gap means quiet" reading in its first clause', () => {
    const t = MATCH_SERIES_CLAIM.toLowerCase();
    assert.ok(/^a gap in this series is not a quiet day/.test(t), 'it leads with the gap');
    assert.ok(t.includes('not watched'), 'names the state');
    assert.ok(/counted separately/.test(t), 'says the two are not added together');
    assert.ok(/rise in/.test(t), 'names the coverage ramp');
    assert.ok(MATCH_SERIES_CLAIM.length > 200, 'a one-liner cannot carry this caveat');
  });

  it('⛔ MATCH_AXIS_CLAIM names the two coverage gaps and the unattributed row', () => {
    const t = MATCH_AXIS_CLAIM.toLowerCase();
    assert.ok(t.includes('observed'), 'names what SecVault saw');
    assert.ok(t.includes('hostname'), 'names the hostname coverage gap');
    assert.ok(/palo alto/.test(t), 'names the vendor that writes no plain-allow URL row');
    assert.ok(/never averaged/.test(t), 'the two coverage figures are never blended');
    assert.ok(/not in the inventory/.test(t), 'names the unattributed row');
    assert.ok(/\bfinding\b/.test(t), 'and says what it is');
  });

  it('⛔ no sentence claims a connection succeeded', () => {
    for (const s of SENTENCES()) {
      assert.equal(/\bcontacted\b/i.test(String(s)), false, `"contacted" in ${String(s)}`);
      assert.equal(/\bcompromised\b/i.test(String(s)), false);
    }
  });

  it('⛔ no blended coverage figure appears in either result', () => {
    const s = buildMatchSeries({ rows: [], watchedSince: '2026-12-01', days: 2,
      now: new Date(2026, 11, 2) });
    const a = summariseMatchAxis([], { axis: 'field' });
    for (const r of [s, a]) {
      assert.equal(Object.prototype.hasOwnProperty.call(r, 'blended'), false);
      assert.equal(/blended/i.test(JSON.stringify(r)), false);
    }
  });
});

// ──────────────────────────────────────────────────────────────────────────
describe('the series and the breakdowns are pure too', () => {
  // The family property, asserted of the new members: these are the two
  // functions most likely to reach for a clock, because one of them is ABOUT
  // time.
  it('⛔ identical input gives byte-identical output', () => {
    const args = { rows: [{ day: '2026-12-01', matches: 8 }], watchedSince: '2026-12-01',
      armedCounts: [{ day: '2026-12-01', armed: 3 }], days: 3, now: '2026-12-02T06:00:00Z' };
    assert.deepEqual(buildMatchSeries(args), buildMatchSeries(args));
    const rows = [{ deviceId: 'a', deviceName: 'A', matches: 2 }];
    assert.deepEqual(summariseMatchAxis(rows, { axis: 'firewall' }),
      summariseMatchAxis(rows, { axis: 'firewall' }));
  });

  it('⛔ with `now` omitted no date appears from nowhere', () => {
    const s = buildMatchSeries({ rows: [{ day: '2026-12-01', matches: 8 }], days: 3 });
    assert.equal(/\d{4}-\d{2}-\d{2}/.test(JSON.stringify(s.cells)), false);
    const a = summariseMatchAxis([{ deviceId: 'a', matches: 1 }], { axis: 'firewall' });
    assert.equal(/\d{4}-\d{2}-\d{2}/.test(JSON.stringify(a)), false);
  });

  it('⛔ nothing mutates what it was handed — frozen inputs still work', () => {
    const row = Object.freeze({ day: '2026-12-01', matches: 8, hitRows: 2 });
    const args = Object.freeze({
      rows: Object.freeze([row]),
      armedCounts: Object.freeze([Object.freeze({ day: '2026-12-01', armed: 3 })]),
      watchedSince: '2026-12-01', days: 2, now: '2026-12-02T06:00:00Z',
    });
    assert.equal(buildMatchSeries(args).totalMatches, 8);
    assert.deepEqual(Object.keys(row), ['day', 'matches', 'hitRows']);
    const fwRow = Object.freeze({ deviceId: 'a', deviceName: 'A', matches: 2 });
    assert.equal(summariseMatchAxis(Object.freeze([fwRow]), Object.freeze({ axis: 'firewall' }))
      .total, 2);
  });

  it('⛔ a hostile row survives — no getter can make either function throw', () => {
    const hostile = new Proxy({}, { get() { throw new Error('nope'); },
      has() { throw new Error('nope'); } });
    assert.doesNotThrow(() => buildMatchSeries({ rows: [hostile], watchedSince: '2026-12-01',
      days: 2, now: '2026-12-02T06:00:00Z' }));
    const s = buildMatchSeries({ rows: [hostile], watchedSince: '2026-12-01', days: 2,
      now: '2026-12-02T06:00:00Z' });
    assert.equal(s.unreadableRows, 1);
    assert.strictEqual(s.totalMatches, null);
    assert.doesNotThrow(() => summariseMatchAxis([hostile], { axis: 'firewall' }));
    assert.equal(summariseMatchAxis([hostile], { axis: 'firewall' }).unreadableItems, 1);
    assert.doesNotThrow(() => summariseMatchAxis([hostile], { axis: 'field' }));
  });
});
