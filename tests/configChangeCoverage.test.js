// tests/configChangeCoverage.test.js
//
// "No configuration changes" IS A CLAIM, and it is only sayable when SecVault
// actually compared something INSIDE the window the sentence names.
//
// ── THE DEFECT THIS PINS (measured on production, 2026-12-29) ───────────────
// components/devices/OverviewConfigChangesCard.js gated that sentence on
//
//     const canDetectChanges = coverage.snapshot_count >= 2;
//
// computed from a LIFETIME count with no time predicate, while the diff query
// beside it was windowed (`detected_at > now() - $2 days`). Two halves, two
// different questions. TSR_EKC held 10 snapshots, every one of them from 4–7
// August, and 0 config_diffs rows, with collection dead for 144 days — so the
// gate was `true` and the card rendered, verbatim:
//
//   "No configuration changes detected in the last 7 days. SecVault holds 10
//    configuration snapshots for this device, so this is a real comparison,
//    not a gap."
//
// It was a gap. A 144-day collection outage read as four months of a stable
// firewall. That is CLAUDE.md's signature bug — a failed/absent read recorded
// as an affirmative fact — on the card whose own header comment was written to
// prevent exactly it, one time predicate short.
//
// Two further call sites were worse: components/dashboard/ConfigChangesWidget.js
// had NO coverage gate of any kind, and app/(dashboard)/devices/[id]/changes/
// page.js rendered a bare "No configuration changes detected yet".
//
// ── WHY THESE ARE BEHAVIOURAL, NOT A SOURCE SCAN ───────────────────────────
// Every wrong answer here is a CONFIDENT, PLAUSIBLE SENTENCE on screen, and
// `npm test` cannot render a React page (no devDependencies, no harness). So
// the verdict AND the sentence it produces were extracted into pure exports of
// the card, and the note is a presentational component with no pool — both are
// required and exercised here, compiled with the same `next/dist/build/swc`
// hook tests/deltaBadge.test.js already uses. A test asserting the SHAPE of
// the gate would have passed over the original defect too: `>= 2` was there,
// correct-looking, and answering the wrong question.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');

const REPO = path.join(__dirname, '..');

/** Compile-on-require for the app's own ESM+JSX (see tests/deltaBadge.test.js). */
function installRenderHooks() {
  const swc = require('next/dist/build/swc');
  const origExt = Module._extensions['.js'];
  Module._extensions['.js'] = function (mod, filename) {
    if (filename.split(path.sep).join('/').includes('/node_modules/')) {
      return origExt(mod, filename);
    }
    const out = swc.transformSync(fs.readFileSync(filename, 'utf8'), {
      filename,
      jsc: {
        parser: { syntax: 'ecmascript', jsx: true },
        target: 'es2020',
        transform: { react: { runtime: 'automatic' } },
      },
      module: { type: 'commonjs' },
    });
    return mod._compile(out.code, filename);
  };
}

let React = null;
let renderToStaticMarkup = null;
let card = null;
let evidenceEngine = null;
let loadError = null;
try {
  installRenderHooks();
  React = require('react');
  ({ renderToStaticMarkup } = require('react-dom/server'));
  card = require('../components/devices/OverviewConfigChangesCard');
  evidenceEngine = require('../lib/engines/evidenceAge');
} catch (err) {
  // ⛔ Reported as a FAILURE, never skipped. A suite that quietly stops
  // checking is the same shape of problem as the bug it covers.
  loadError = err;
}

function mod() {
  assert.ok(
    card,
    'could not load OverviewConfigChangesCard: ' + (loadError ? loadError.stack : 'unknown')
  );
  return card;
}

const NOW = new Date('2026-12-29T12:00:00Z');
// The real production case: last configuration observed 2026-08-07.
const TSR_EKC_LAST = new Date('2026-08-07T03:26:00Z');
const DAY = 86400000;
const ago = (days) => new Date(NOW.getTime() - days * DAY);

// Default cadence, stated rather than inherited from the host environment —
// `freshnessOf` reads CONFIG_PULL_INTERVAL_HOURS at call time, so a dev box
// with it set would otherwise shift every threshold in this file.
const ENV_24H = { CONFIG_PULL_INTERVAL_HOURS: '24' };

function verdict(over) {
  return mod().configChangeEvidence({ now: NOW, env: ENV_24H, days: 7, ...over });
}

// ── the all-clear guard, as data ────────────────────────────────────────────
//
// ⛔ The phrases that may appear ONLY when a comparison really ran. Checked
// against every non-comparable sentence, because the defect was not a missing
// state — it was a reassuring sentence reaching a state that had not earned it.
const ALL_CLEAR_PHRASES = [
  /no configuration change/i,
  /real comparison/i,
  /nothing has changed/i,
];

function assertNotAnAllClear(v, label) {
  assert.equal(v.comparable, false, `${label}: must not be comparable`);
  for (const re of ALL_CLEAR_PHRASES) {
    assert.ok(
      !re.test(v.message),
      `${label}: message reads as an all-clear (matched ${re}): ${JSON.stringify(v.message)}`
    );
  }
  // ⛔ THE DENIAL IS MANDATORY, not merely permitted. A sentence that only
  // OMITS the all-clear still reads as "nothing to report" — the quieter half
  // of the same bug, and the half components/ui/EmptyState.js records swallowing
  // a whole "could not be measured" title for its entire life. Asserted as the
  // one canonical clause so four messages cannot drift into four denials.
  assert.match(
    v.message,
    /NOT a statement that the configuration is unchanged/,
    `${label}: message does not deny the all-clear: ${JSON.stringify(v.message)}`
  );
  // And it must name WHAT is missing, so the reader's next step is derivable.
  assert.match(
    v.message,
    /unknown|ever been collected|nothing can be detected|could not read/i,
    `${label}: message does not state the gap: ${JSON.stringify(v.message)}`
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// STATE 1 — never collected
// ─────────────────────────────────────────────────────────────────────────────
describe('1. never collected — nothing to compare, and never an all-clear', () => {
  it('zero snapshots and no timestamp', () => {
    const v = verdict({ snapshotCount: 0, lastCollectedAt: null });
    assert.equal(v.state, mod().CHANGE_EVIDENCE_STATES.NEVER_COLLECTED);
    assertNotAnAllClear(v, 'never_collected');
    assert.match(v.message, /has ever been collected/i);
    // No date may be printed: there is none.
    assert.equal(v.asOfDay, null);
  });

  it('a snapshot count that cannot be read fails CLOSED, not to "compared"', () => {
    for (const bad of [null, undefined, NaN, 'ten', -1]) {
      const v = verdict({ snapshotCount: bad, lastCollectedAt: ago(1) });
      assert.equal(v.comparable, false, `snapshotCount=${String(bad)} must not be comparable`);
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// STATE 2 — exactly one snapshot (the case the original comment was written for)
// ─────────────────────────────────────────────────────────────────────────────
describe('2. one snapshot — a change needs a PREDECESSOR', () => {
  it('one fresh snapshot is still not a comparison', () => {
    const v = verdict({ snapshotCount: 1, lastCollectedAt: ago(0.1) });
    assert.equal(v.state, mod().CHANGE_EVIDENCE_STATES.ONE_SNAPSHOT);
    assertNotAnAllClear(v, 'one_snapshot');
    assert.match(v.message, /one configuration snapshot/i);
  });

  it('the pre-existing behaviour is preserved: two observations DO clear this gate', () => {
    // ⛔ SUM(observation_count), not COUNT(*) — the card's own existing rule.
    // A device deduped down to one ROW with two OBSERVATIONS has a predecessor.
    const v = verdict({ snapshotCount: 2, lastCollectedAt: ago(0.1) });
    assert.notEqual(v.state, mod().CHANGE_EVIDENCE_STATES.ONE_SNAPSHOT);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// STATE 3 — collected, but NOT within the window. The defect.
// ─────────────────────────────────────────────────────────────────────────────
describe('3. collected but not within the window — unknown SINCE a named date', () => {
  it('TSR_EKC: 10 snapshots, 144 days dead, 7-day window', () => {
    const v = verdict({ snapshotCount: 10, lastCollectedAt: TSR_EKC_LAST });
    assert.equal(
      v.state,
      mod().CHANGE_EVIDENCE_STATES.NOT_IN_WINDOW,
      'the production case must not be graded as a comparison'
    );
    assertNotAnAllClear(v, 'not_in_window');
    // ⛔ THE EXACT SENTENCE THAT SHIPPED. It must be unreachable here.
    assert.ok(
      !/so this is a real comparison, not a gap/i.test(v.message),
      'the shipped all-clear sentence reached the 144-day-dead case'
    );
  });

  it('names the last good collection date, and says changes since it are UNKNOWN', () => {
    const v = verdict({ snapshotCount: 10, lastCollectedAt: TSR_EKC_LAST });
    assert.ok(v.asOfDay, 'a measured evidence date must be reported');
    assert.ok(
      v.message.includes(v.asOfDay),
      `the date must appear in the sentence: ${JSON.stringify(v.message)}`
    );
    assert.match(v.message, /unknown/i);
  });

  it('the date comes from evidenceAge/evidenceDay, not a second formatter', () => {
    // ⛔ Pins the REUSE. A local toISOString().slice(0,10) renders a
    // 02:00-local timestamp a day early on the reference deployment (UTC+7),
    // which is the whole answer on the day somebody checks.
    const v = verdict({ snapshotCount: 10, lastCollectedAt: TSR_EKC_LAST });
    const expected = evidenceEngine.evidenceDay(
      evidenceEngine.evidenceAge(TSR_EKC_LAST, NOW, ENV_24H).asOf
    );
    assert.equal(v.asOfDay, expected);
  });

  it('delegates the staleness decision to evidenceAge, unchanged', () => {
    const v = verdict({ snapshotCount: 10, lastCollectedAt: TSR_EKC_LAST });
    const age = evidenceEngine.evidenceAge(TSR_EKC_LAST, NOW, ENV_24H);
    assert.equal(v.age.state, age.state);
    assert.equal(v.age.stale, age.stale);
    assert.equal(v.age.measured, age.measured);
  });

  it('the CADENCE is honoured, not a hardcoded 7 days', () => {
    // On a 1-hour pull interval, 3 days of silence is long past stale — and
    // the last 3 days of a 7-day window genuinely were never collected.
    const v = mod().configChangeEvidence({
      snapshotCount: 10,
      lastCollectedAt: ago(3),
      days: 7,
      now: NOW,
      env: { CONFIG_PULL_INTERVAL_HOURS: '1' },
    });
    assert.equal(v.state, mod().CHANGE_EVIDENCE_STATES.NOT_IN_WINDOW);
    assertNotAnAllClear(v, 'short-cadence stale');
  });

  it('⛔ EVIDENCE INSIDE THE CADENCE BUT OUTSIDE THE WINDOW IS STILL NOT A COMPARISON', () => {
    // ⛔ THE WINDOW DISJUNCT IS LOAD-BEARING AND THIS IS WHAT PROVES IT. The
    // two disjuncts answer different questions: `age.stale` asks "is collection
    // behind its own cadence", the window asks "did anything land in the period
    // this sentence names". A snapshot can satisfy the first and fail the
    // second, and then the card would claim a 1-day comparison over 3-day-old
    // evidence.
    //
    // ⛔ THIS FIXTURE WAS REWRITTEN ON INTEGRATION, AND THE REASON IS WORTH
    // KEEPING. It originally used CONFIG_PULL_INTERVAL_HOURS=720 to push
    // `stale` out to 210 days so a 144-day gap graded merely `ageing`. That
    // became unreachable when the primary agent clamped
    // `pullIntervalHours` to 24 -- the ceiling the SCHEDULER actually honours
    // (`engine-worker.js` accepts only 1-24 and warns otherwise), so a 720 that
    // the worker ignores can no longer be honoured by staleness. The old
    // fixture's own precondition assertion FAILED LOUDLY rather than silently
    // proving nothing, which is why this was caught at all.
    //
    // It is re-expressed with a SHORT WINDOW instead of a long cadence: 3-day-
    // old evidence is 3 intervals at the 24h cadence (`ageing`, not stale) and
    // is outside a 1-day window.
    const threeDaysOld = new Date(NOW.getTime() - 3 * DAY);
    const v = mod().configChangeEvidence({
      snapshotCount: 10,
      lastCollectedAt: threeDaysOld,
      days: 1,
      now: NOW,
      env: ENV_24H,
    });
    assert.equal(
      v.age.stale,
      false,
      'fixture precondition: evidenceAge must NOT call this stale, or the test proves nothing'
    );
    assert.equal(v.state, mod().CHANGE_EVIDENCE_STATES.NOT_IN_WINDOW);
    assertNotAnAllClear(v, 'inside cadence, outside window');
  });

  it('an UNREADABLE collection date is its own state, never a comparison', () => {
    for (const [label, ts] of [
      ['unparseable', 'not-a-date'],
      ['in the future (clock disagreement)', new Date(NOW.getTime() + 5 * DAY)],
      ['absent beside a non-zero count', null],
    ]) {
      const v = verdict({ snapshotCount: 10, lastCollectedAt: ts });
      assert.equal(
        v.state,
        mod().CHANGE_EVIDENCE_STATES.EVIDENCE_UNREADABLE,
        `${label}: expected evidence_unreadable`
      );
      assertNotAnAllClear(v, `evidence_unreadable (${label})`);
      assert.equal(v.asOfDay, null, `${label}: no date may be invented`);
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// STATE 4 — the comparison really ran. The ONLY state that may say so.
// ─────────────────────────────────────────────────────────────────────────────
describe('4. compared — the only state licensed to claim no changes', () => {
  it('two snapshots, collected inside the window and inside the cadence', () => {
    const v = verdict({ snapshotCount: 10, lastCollectedAt: ago(0.5) });
    assert.equal(v.state, mod().CHANGE_EVIDENCE_STATES.COMPARED);
    assert.equal(v.comparable, true);
    assert.match(v.message, /no configuration change/i);
    assert.ok(v.message.includes(v.asOfDay), 'a real comparison still states its evidence date');
  });

  it('the all-time list (no window) skips the window test but keeps staleness', () => {
    // app/(dashboard)/devices/[id]/changes/page.js counts EVERY diff ever, so
    // there is no window to fall outside of.
    const fresh = verdict({ snapshotCount: 10, lastCollectedAt: ago(0.5), days: null });
    assert.equal(fresh.state, mod().CHANGE_EVIDENCE_STATES.COMPARED);

    const dead = verdict({ snapshotCount: 10, lastCollectedAt: TSR_EKC_LAST, days: null });
    assert.equal(
      dead.state,
      mod().CHANGE_EVIDENCE_STATES.NOT_IN_WINDOW,
      'a 144-day outage is still an uncovered tail even with no window'
    );
    assertNotAnAllClear(dead, 'no-window, stale');
  });

  it('every state is one of the declared five, and exactly one is comparable', () => {
    const states = Object.values(mod().CHANGE_EVIDENCE_STATES);
    assert.equal(new Set(states).size, states.length, 'state keys must be distinct');
    const seen = new Set();
    for (const v of [
      verdict({ snapshotCount: 0, lastCollectedAt: null }),
      verdict({ snapshotCount: 1, lastCollectedAt: ago(0.1) }),
      verdict({ snapshotCount: 10, lastCollectedAt: TSR_EKC_LAST }),
      verdict({ snapshotCount: 10, lastCollectedAt: 'not-a-date' }),
      verdict({ snapshotCount: 10, lastCollectedAt: ago(0.5) }),
    ]) {
      assert.ok(states.includes(v.state), `undeclared state ${v.state}`);
      seen.add(v.state);
    }
    assert.equal(seen.size, 5, 'all five states must be reachable and distinct');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// The rendered note — hueless, visible, and never behind a disclosure.
// ─────────────────────────────────────────────────────────────────────────────
describe('the note an operator actually reads', () => {
  const html = (evidence) => {
    mod();
    return renderToStaticMarkup(
      React.createElement(card.ConfigChangeEvidenceNote, { evidence })
    );
  };
  const text = (evidence) => html(evidence).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();

  const NON_COMPARABLE = [
    verdict({ snapshotCount: 0, lastCollectedAt: null }),
    verdict({ snapshotCount: 1, lastCollectedAt: ago(0.1) }),
    verdict({ snapshotCount: 10, lastCollectedAt: TSR_EKC_LAST }),
    verdict({ snapshotCount: 10, lastCollectedAt: 'not-a-date' }),
  ];

  it('renders the sentence as visible text, not only in a title attribute', () => {
    for (const v of NON_COMPARABLE) {
      const markup = html(v);
      const stripped = text(v);
      assert.ok(stripped.length > 20, `${v.state}: nothing visible rendered`);
      assert.ok(
        stripped.includes(v.message.slice(0, 40)),
        `${v.state}: the sentence is not in the rendered text`
      );
      // ⛔ A load-bearing honesty sentence may not hide behind a disclosure.
      assert.ok(!/<details/i.test(markup), `${v.state}: sentence inside <details>`);
      assert.ok(
        !/title="/i.test(markup) || stripped.includes(v.message.slice(0, 40)),
        `${v.state}: sentence carried only by a title attribute`
      );
    }
  });

  it('⛔ HUELESS. A gap in OUR collection is not a severity of the customer\'s', () => {
    for (const v of NON_COMPARABLE) {
      const markup = html(v);
      assert.match(markup, /var\(--unmeasured\)/, `${v.state}: not toned --unmeasured`);
      for (const banned of ['--red', '--sev-crit', '--sev-high', '--sev-med', '--tint-danger', '--orange']) {
        assert.ok(
          !markup.includes(banned),
          `${v.state}: a collection gap must never be drawn with ${banned}`
        );
      }
    }
  });

  it('a real comparison is NOT drawn as unmeasured', () => {
    const v = verdict({ snapshotCount: 10, lastCollectedAt: ago(0.5) });
    assert.ok(!html(v).includes('var(--unmeasured)'), 'a measured answer must not be hatched');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// The fleet widget — same definition, aggregated. Counts NEVER summed.
// ─────────────────────────────────────────────────────────────────────────────
describe('fleet roll-up — one definition, reused', () => {
  const fleet = (rows, over) =>
    mod().fleetChangeEvidence(rows, { days: 7, now: NOW, env: ENV_24H, ...over });

  const row = (snapshotCount, lastCollectedAt) => ({ snapshotCount, lastCollectedAt });

  it('zero comparable firewalls may never read as an all-clear', () => {
    const f = fleet([row(10, TSR_EKC_LAST), row(1, ago(0.1)), row(0, null)]);
    assert.equal(f.comparable, 0);
    assert.equal(f.anyComparable, false);
    for (const re of ALL_CLEAR_PHRASES) {
      assert.ok(!re.test(f.message), `fleet all-clear over 0 comparable (matched ${re})`);
    }
  });

  it('an EMPTY fleet is not a clean fleet', () => {
    const f = fleet([]);
    assert.equal(f.anyComparable, false);
    for (const re of ALL_CLEAR_PHRASES) {
      assert.ok(!re.test(f.message), `fleet all-clear over an empty fleet (matched ${re})`);
    }
  });

  it('a partial fleet states the coverage beside the claim', () => {
    const f = fleet([
      row(10, ago(0.5)),
      row(10, ago(0.5)),
      row(10, TSR_EKC_LAST),
      row(1, ago(0.1)),
      row(0, null),
    ]);
    assert.equal(f.total, 5);
    assert.equal(f.comparable, 2);
    assert.equal(f.notInWindow, 1);
    assert.equal(f.oneSnapshot, 1);
    assert.equal(f.neverCollected, 1);
    assert.match(f.message, /2 of 5/);
  });

  it('⛔ THE GAP COUNTS ARE NEVER SUMMED INTO ONE', () => {
    // Three different first steps: fix collection, wait for the next pull, and
    // add the device to collection at all. A combined "3 firewalls could not
    // be compared" loses which one you have — the call capacityForecast.js
    // makes between no_log_coverage and bytes_not_summable.
    const f = fleet([row(10, ago(0.5)), row(10, TSR_EKC_LAST), row(1, ago(0.1)), row(0, null)]);
    assert.equal(f.notComparable, undefined, 'no combined not-comparable total may be exported');
    assert.equal(f.unavailable, undefined, 'no combined unavailable total may be exported');
    assert.equal(f.notInWindow + f.oneSnapshot + f.neverCollected, 3);
  });

  it('a fully comparable fleet may say no changes', () => {
    const f = fleet([row(10, ago(0.5)), row(4, ago(0.2))]);
    assert.equal(f.comparable, 2);
    assert.equal(f.anyComparable, true);
    assert.match(f.message, /no configuration change/i);
  });

  it('an unreadable fleet read is not an empty fleet', () => {
    // ⛔ null (the query failed) must not be graded as "no devices".
    const f = fleet(null);
    assert.equal(f.measured, false);
    for (const re of ALL_CLEAR_PHRASES) {
      assert.ok(!re.test(f.message), `fleet all-clear over an unreadable read (matched ${re})`);
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ The three call sites must all consult the verdict. A fix applied to one of
// three is a defect waiting to be rediscovered (CLAUDE.md, v2.228.10).
// ─────────────────────────────────────────────────────────────────────────────
describe('all three call sites are wired, and none keeps a lifetime-count gate', () => {
  const SITES = [
    'components/devices/OverviewConfigChangesCard.js',
    'components/dashboard/ConfigChangesWidget.js',
    'app/(dashboard)/devices/[id]/changes/page.js',
  ];

  // Comments stripped FIRST: this repo has repeatedly watched a guard be
  // satisfied by a file's own prose explaining the thing it forbids.
  const bare = (rel) =>
    fs
      .readFileSync(path.join(REPO, rel), 'utf8')
      // ⛔ LINE PASS BEFORE BLOCK PASS — tests/stripOrder.test.js. The reverse
      // order lets a `/*` inside a `//` comment open a phantom block that eats
      // real code to the next `*/`; measured across this repo at 52,339
      // characters of real code discarded. This file originally stripped
      // block-first and stripOrder caught it on integration.
      .replace(/\/\/[^\n]*/g, ' ')
      .replace(/\{\/\*[\s\S]*?\*\/\}/g, ' ')
      .replace(/\/\*[\s\S]*?\*\//g, ' ');

  // ⛔ THE FIRST DRAFT OF THIS BLOCK WAS SATISFIED BY A MENTION, AND
  // MUTATION TESTING CAUGHT IT. It asserted that the identifiers
  // `configChangeEvidence` / `ConfigChangeEvidenceNote` appeared SOMEWHERE in
  // each file — which an import line satisfies, and which a dead
  // `{false ? (<ConfigChangeEvidenceNote .../>) : ...}` branch satisfies too.
  // Replacing the fleet widget's note with a literal "No configuration changes
  // in the last 7 days." span, and the page's with its old bare EmptyState,
  // both left the suite GREEN. Same shape as the `useFocusTrap` check that
  // passed on a file importing it and never calling it.
  //
  // What actually matters is not that the identifier is present: it is that
  // NO CALL SITE CARRIES THE SENTENCE ITSELF. The original defect was exactly
  // a hardcoded all-clear in a ternary, so the sentence having one and only
  // one source — the shared verdict — is the property worth pinning.
  const RENDERED_ALL_CLEAR = [/no configuration change/i, /real comparison/i];

  for (const rel of SITES) {
    it(`${rel} consults the shared verdict`, () => {
      const src = bare(rel);
      assert.match(
        src,
        /configChangeEvidence|fleetChangeEvidence/,
        `${rel} does not compute a change-evidence verdict`
      );
      assert.match(
        src,
        /<ConfigChangeEvidenceNote[\s/>]/,
        `${rel} does not RENDER the shared note as an element`
      );
    });

    it(`${rel} hardcodes no all-clear sentence of its own`, () => {
      // The card owns the verdict, so the sentence legitimately lives in its
      // PURE half. Nothing below its render function may restate it.
      const src = bare(rel);
      const cut = src.indexOf('export default');
      const renderHalf = cut === -1 ? src : src.slice(cut);
      for (const re of RENDERED_ALL_CLEAR) {
        assert.ok(
          !re.test(renderHalf),
          `${rel} renders its own all-clear sentence (matched ${re}) instead of the verdict's`
        );
      }
    });
  }

  it('the card no longer gates on a lifetime snapshot count alone', () => {
    const src = bare(SITES[0]);
    assert.ok(
      !/canDetectChanges\s*=\s*[^;]*snapshot_count\s*>=\s*2/.test(src),
      'the lifetime-count gate is still the thing deciding the sentence'
    );
    // The coverage read must now carry an evidence timestamp.
    assert.match(src, /max\(\s*collected_at\s*\)/i, 'coverage read has no evidence timestamp');
  });
});
