// A region whose DATA has not arrived yet, while the page around it has.
//
// Roadmap 89c, the cache half: "render the shell (title, subtitle, filter bar)
// immediately, put skeleton rows in the data region, and stream counts ahead of
// rows." Two of those three were refused on measurement — see below — and what
// shipped is the first plus this.
//
// ⛔ ═══ IT IS DELIBERATELY NOT A ROW SKELETON, AND THAT REFUSAL IS INHERITED
// RATHER THAN INVENTED HERE. `app/(dashboard)/loading.js` already records it:
// "A fake table of grey bars implies a shape the answer may not have — on a
// page that might legitimately come back empty, or as a coverage gap, a
// skeleton pre-announces rows that will never arrive." That reasoning does not
// weaken one layer down; it gets STRONGER, because this fallback sits inside a
// page whose header has already rendered, so a reader is further into
// believing the page. On this product specifically, `/work` coming back EMPTY
// is a real and meaningful answer — an all-clear the product is prepared to
// stand behind — and three grey bars would pre-announce the opposite.
//
// ⛔ ═══ "STREAM COUNTS AHEAD OF ROWS" IS NOT AVAILABLE, AND THE REASON IS
// ARITHMETIC RATHER THAN EFFORT. The counts a reader wants are the band totals,
// and `summarise()` computes them over the WHOLE item list — the same list the
// rows come from. There is nothing to send earlier. Worse, the one shape that
// would send something earlier is to stream each SOURCE separately, and that
// is forbidden: `buildWorkQueueAnswer` is not allowed to claim an empty queue
// while any source is missing, so a first paint over 11 of 13 sources would
// render the product's strongest claim — "Nothing is outstanding across any
// engine" — over an incomplete read. That is the filter-becoming-an-all-clear
// bug, reached through streaming instead of through a query parameter.
//
// ⛔ SO WHAT THIS SAYS IS "NOT YET", NEVER "NOTHING". It is hueless (a pending
// read is neither good news nor bad news — the same rule as NotMeasured and
// the `verify` band), it names what is being computed, and it carries
// `aria-busy` + `role="status"` so the wait is announced rather than only
// drawn. A screen-reader user otherwise hears the page title and then silence.

import LoadingSpinner from './LoadingSpinner';

/**
 * @param {string} label   what is being computed, in the operator's words
 * @param {string} [note]  optional second line — e.g. why it is slow
 */
export default function PendingRegion({ label, note }) {
  return (
    <div
      // ⛔ `aria-busy` on the region, so assistive tech knows this subtree is
      // incomplete rather than reading it as the finished answer.
      aria-busy="true"
      role="status"
      aria-live="polite"
      style={{
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 'var(--s2)',
        minHeight: '28vh',
        padding: 'var(--s5) var(--s4)',
        // ⛔ Hueless and HATCHED-adjacent: a dashed border, the same visual
        // vocabulary `[data-unmeasured]` uses on a stat tile, so this reads as
        // "no value here yet" rather than as an empty card.
        border: '1px dashed var(--border)',
        borderRadius: 'var(--radius)',
        background: 'var(--surface-subtle)',
        color: 'var(--text-muted)',
      }}
    >
      <LoadingSpinner size={20} />
      <span style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
        {label}
      </span>
      {note ? (
        <span style={{ fontSize: 'var(--text-sm)', maxWidth: '60ch', textAlign: 'center' }}>
          {note}
        </span>
      ) : null}
      {/* ⛔ THE LOAD-BEARING SENTENCE. Without it a reader who sees a header and
          a quiet box below it has every reason to conclude there is nothing to
          report — which on this product's queue is a claim, not an absence. */}
      <span style={{ fontSize: 'var(--text-sm)', maxWidth: '60ch', textAlign: 'center' }}>
        This is not a result yet. Nothing here says whether anything is outstanding.
      </span>
    </div>
  );
}
