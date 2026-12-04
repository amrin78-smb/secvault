'use strict';

/**
 * Why a compliance donut's ring is hueless and its figure an em-dash.
 *
 * ⛔ PURE, AND IN `lib/` SO IT CAN BE TESTED BY BEHAVIOUR. It started life
 * inside `components/compliance/StandardDonut.js`, which is a JSX module a
 * CommonJS test cannot `require()` — so the only available check would have
 * been a source scan, and this repo has watched that shape of assertion pass
 * over a broken guard four times. The convention it follows is the one every
 * engine here follows: the judgement is the value, so the judgement lives
 * somewhere it can be exercised.
 *
 * ⛔ WHY IT EXISTS AT ALL (v2.244.13, roadmap 89f). `StandardDonut`'s header has
 * always said `reason` is "REQUIRED in spirit whenever `pct` can be null (the
 * caller knows WHY — never audited vs. every check unanswerable; this component
 * cannot tell)". "In spirit" is not a guard: measured 2026-12-05, THREE of its
 * FOUR call sites passed no reason, so both causes landed on the same em-dash
 * with the same generic tooltip. The worst were the six small per-standard
 * donuts on a firewall's Overview tab, which carry only a label beneath them.
 *
 * ⛔ `total === 0` IS THE DIVIDING LINE. No finding row for this standard on
 * this device means the audit never put a question to it — a fact about
 * SecVault's COVERAGE. A non-zero total with nothing gradeable means every
 * question WAS put and none could be answered — a fact about what a config
 * SNAPSHOT can see. Different first steps, so different sentences, which is the
 * same `warning`-vs-`na` distinction CLAUDE.md draws one layer up.
 *
 * ⛔ AN UNREADABLE TOTAL RETURNS `undefined` AND PICKS NEITHER. Guessing a cause
 * is the failed-read-as-a-fact rule aimed at the sentence that exists to
 * explain a failed read; `undefined` leaves the component's own generic
 * fallback standing, which claims neither.
 *
 * @param {{total?:number}|null|undefined} stats the per-standard counts
 * @returns {string|undefined}
 */
function standardNullReason(stats) {
  const total = stats && Number.isFinite(stats.total) ? stats.total : null;
  if (total === null) return undefined;
  return total === 0
    ? 'Not measured: this standard has never been audited on this device.'
    : `Not measured: all ${total} checks mapped to this standard resolved N/A — questions SecVault could not ask of this device, excluded from the score.`;
}

module.exports = { standardNullReason };
