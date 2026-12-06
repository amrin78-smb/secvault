import Card, { CardBody } from '../ui/Card';
import AnswerHeader from '../ui/AnswerHeader';
import Disclosure from '../ui/Disclosure';
import EmptyState from '../ui/EmptyState';
import WorkQueueFilters from './WorkQueueFilters';
// ⛔ THE BAND LIST IS A CLIENT COMPONENT SINCE roadmap 89e, because
// multi-select is inherently stateful. Everything that does NOT need state
// stayed in this file and on the server: the answer sentence, both
// incompleteness banners and the methodology disclosure. That split is
// deliberate — the banners ARE this page's honesty layer and must render even
// if hydration never happens, and this page is its own headline, with nothing
// else to read while JS loads.
import WorkQueueList from './WorkQueueList';

// THE WORK QUEUE, drawn. One ranked list across every engine in the product.
//
// ⛔ SERVER component — the page hands it an already-computed result. Every
// judgement is made in lib/engines/workQueue.js; this file only decides how to
// draw it.
//
// ⛔ ═══ THE THREE BANDS ARE RENDERED AS THREE SECTIONS, ALWAYS ═══════════
// `verify` is NOT a collapsed footer and NOT the tail of `scheduled`. It is the
// band that holds everything SecVault could not measure — a licence expiry it
// could not parse, a firewall it could not read — and those are precisely the
// items that vanish from every other product's dashboard. A firewall SecVault
// cannot collect from produces no CVEs, no failing checks and no rule findings,
// which on every other screen in this product makes it look like the healthiest
// device on the fleet. This band is where that is said out loud.
//
// ⛔ `verify` CARRIES NO HUE. Same rule as ui/NotMeasured and CoverageBar: a
// gap in what SecVault can see is neither good news nor bad news, and giving it
// a severity colour would claim one or the other.

// ⛔ BANDS, Field, WorkItem AND Band MOVED TO WorkQueueList.js (roadmap 89e),
// NOT COPIED. Two renderers for one row is the duplication this directory has
// already been bitten by twice — workItemTypes.js records two type-label maps
// that had each lost entries the other had. The band config moved with them
// because it is the list's own data, and leaving a copy here would be a second
// source of the `verify` band's hueless dot and its blurb.
export default function WorkQueueBoard({ result, totalItems, options }) {
  const { items, summary, answer, sources, ownership } = result;
  // ⛔ `items` IS THE FILTERED LIST; `summary` DESCRIBES THE WHOLE QUEUE.
  // The headline sentence, the band counts and both incompleteness banners
  // below are deliberately computed from the UNFILTERED queue in
  // app/(dashboard)/work/page.js — a filter that narrowed the summary would
  // let "Severity: critical" with no matches render this page's own headline
  // as "nothing outstanding".
  const total = typeof totalItems === 'number' ? totalItems : items.length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s4)' }}>
      <Card>
        <CardBody>
          <AnswerHeader
            answer={answer}
            context={
              `Across ${summary.sourcesTotal} engines · `
              + `${summary.deviceCount} firewall${summary.deviceCount === 1 ? '' : 's'} involved`
            }
          />
        </CardBody>
      </Card>

      {options ? (
        <WorkQueueFilters options={options} shown={items.length} total={total} />
      ) : null}

      {/* ⛔ THE OWNERSHIP STRIP IS COUNTS, NEVER A PERCENTAGE, and it is
          computed on the UNFILTERED queue for the same reason `summarise()` is
          — a "92% owned" figure under a narrowed list would be a second,
          disagreeing measure of the same queue beside the band counts. Owned
          and unowned are both printed because "14 owned" alone reads as
          progress whatever the denominator is. */}
      {ownership && !ownership.unavailable && (ownership.owned > 0 || ownership.snoozed > 0) ? (
        <Card>
          <CardBody>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--s4)', fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
              <span><strong>{ownership.owned}</strong> owned</span>
              <span><strong>{ownership.unowned}</strong> unowned</span>
              {ownership.overdue > 0 ? (
                <span style={{ color: 'var(--tint-warn-fg)' }}>
                  <strong>{ownership.overdue}</strong> past their due date
                </span>
              ) : null}
              {ownership.snoozed > 0 ? (
                <span>
                  <strong>{ownership.snoozed}</strong> parked — still counted above and still alerted on
                </span>
              ) : null}
              {/* ⛔ NEVER FOLDED INTO THE COUNTS BESIDE IT. A date SecVault
                  cannot read is a fault in our own store, not a fact about the
                  work, and the two send a reader to different places. */}
              {ownership.unreadable > 0 ? (
                <span style={{ color: 'var(--unmeasured)' }}>
                  <strong>{ownership.unreadable}</strong> with a date that could not be read
                </span>
              ) : null}
            </div>
          </CardBody>
        </Card>
      ) : null}

      {/* ⛔ A FAILED OWNERSHIP READ IS SAID OUT LOUD, AND THE CONTROLS GO AWAY
          WITH IT. `ownership.unavailable` means the `work_item_state` read
          FAILED — which is a different answer from "nobody has assigned
          anything", and rendering it as the latter would be a failed read
          presented as a fact on the screen an operator triages from. Selection
          and the per-item form are both withheld rather than shown empty,
          because a bulk assignment made over state nobody can see would
          silently overwrite somebody else's, with no undo. The QUEUE itself is
          unaffected: every item, band and count below is computed from the
          engines, not from this table. */}
      {ownership && ownership.unavailable ? (
        <Card>
          <CardBody>
            <div
              style={{
                borderLeft: '3px solid var(--unmeasured)',
                paddingLeft: 'var(--s3)',
                fontSize: 'var(--text-sm)',
                color: 'var(--text-secondary)',
              }}
            >
              <strong>Ownership could not be read.</strong> Owners, due dates and parked items are
              not shown, and assignment is unavailable until this clears — this is not a statement
              that nothing is assigned. The queue below is unaffected.
            </div>
          </CardBody>
        </Card>
      ) : null}

      {/* ⛔ A FAILED SOURCE IS A BANNER, NOT A FOOTNOTE. The queue is shorter
          than the truth whenever this shows, and a shorter queue reads as good
          news. It is drawn hueless rather than red: the sources did not find a
          problem, they failed to answer. */}
      {summary.sourcesFailed > 0 ? (
        <Card>
          <CardBody>
            <div
              style={{
                borderLeft: '3px solid var(--unmeasured)',
                paddingLeft: 'var(--s3)',
                fontSize: 'var(--text-sm)',
                color: 'var(--text-secondary)',
              }}
            >
              <strong>This queue is incomplete.</strong>{' '}
              {summary.sourcesFailed} of {summary.sourcesTotal} sources could not be read, so work
              they would have contributed is missing from every band below.
              <ul style={{ margin: 'var(--s2) 0 0', paddingLeft: 'var(--s4)' }}>
                {summary.failedSources.map((f) => (
                  <li key={f.key}>
                    <code>{f.key}</code> — {f.error}
                  </li>
                ))}
              </ul>
            </div>
          </CardBody>
        </Card>
      ) : null}

      {/* ⛔ A CAP THAT BIT IS THE SECOND WAY THIS LIST IS SHORTER THAN THE
          TRUTH, and it is the more insidious one: a failed source at least
          announces itself, whereas a truncated list looks complete. An operator
          works to the bottom of it and believes they are finished. */}
      {summary.sourcesTruncated > 0 ? (
        <Card>
          <CardBody>
            <div
              style={{
                borderLeft: '3px solid var(--unmeasured)',
                paddingLeft: 'var(--s3)',
                fontSize: 'var(--text-sm)',
                color: 'var(--text-secondary)',
              }}
            >
              <strong>Not everything is listed.</strong> A per-source cap keeps one noisy engine
              from drowning the queue, and it bit here — so reaching the bottom of a band below is
              not the same as being finished.
              <ul style={{ margin: 'var(--s2) 0 0', paddingLeft: 'var(--s4)' }}>
                {summary.truncatedSources.map((t) => (
                  <li key={t.key}>
                    <code>{t.key}</code> — showing {t.shown} of{' '}
                    {t.of === 'unknown' ? 'an unknown total' : t.of}
                  </li>
                ))}
              </ul>
            </div>
          </CardBody>
        </Card>
      ) : null}

      {/* ⛔ THE ALL-CLEAR REQUIRES THE **UNFILTERED** QUEUE TO BE EMPTY, AND
          THE FILTERED CASE GETS ITS OWN SENTENCE. Adding filters to this page
          put the product's strongest claim one query parameter away from being
          false: `items` is now the narrowed list, so `?severity=critical` with
          no matches would have rendered "Nothing is outstanding across any
          engine... an all-clear that SecVault is prepared to stand behind"
          over a queue with forty items in it. That is a filter silently
          becoming an all-clear — the failed-read-as-a-fact rule aimed at the
          one screen whose entire job is to say what is outstanding.

          ⛔ The two states are also WORDED apart, not merely gated apart. "No
          items match these filters" says nothing about the fleet; the
          all-clear says everything about it, and a reader must never have to
          check the filter chips to work out which one they are looking at. */}
      {total === 0 && summary.sourcesFailed === 0 ? (
        <Card>
          <CardBody>
            <EmptyState
              message={
                'Nothing is outstanding across any engine, and every source was readable. '
                + 'This is an all-clear that SecVault is prepared to stand behind.'
              }
            />
          </CardBody>
        </Card>
      ) : null}

      {items.length === 0 && total > 0 ? (
        <Card>
          <CardBody>
            <EmptyState
              message={
                `No items match these filters. The queue still holds ${total} item`
                + `${total === 1 ? '' : 's'} — clear the filters above to see them.`
              }
            />
          </CardBody>
        </Card>
      ) : null}

      <WorkQueueList
        items={items}
        ownershipUnavailable={!!(ownership && ownership.unavailable)}
      />

      <Card>
        <CardBody>
          <Disclosure summary="How this queue is built, and what it deliberately leaves out">
            <p style={{ margin: 0 }}>
              Every item is computed at read time from facts other engines already collected. There
              is no stored queue and no scheduled job behind this page — a saved to-do list would go
              stale against the data it indexes, and a stale to-do list is worse than none because
              people work it.
            </p>
            <p style={{ margin: 0 }}>
              <strong>An item is a decision, not a finding.</strong> This fleet holds over a thousand
              rule-analysis findings; they appear here as one item per firewall, linking to the tab
              where that work is actually done. The count travels with the item so the aggregation is
              visible rather than hidden.
            </p>
            <p style={{ margin: 0 }}>
              <strong>Deliberately excluded:</strong> compliance checks with a <code>warning</code>{' '}
              or <code>na</code> status, and CVEs banded <code>scheduled</code> or{' '}
              <code>monitor</code>. Neither is a confirmed piece of work a person can action, and
              padding the queue with items whose first step is &ldquo;find out whether this is even a
              problem&rdquo; is how a queue stops being used.
            </p>
            <p style={{ margin: 0 }}>
              <strong>Nothing here is acknowledged by ticking a box.</strong> Each item states how
              SecVault will independently observe that it is done — a re-assessed version, a
              re-collected ruleset, a re-evaluated check. The one exception is the unreviewed config
              change, where acknowledgement is the action.
            </p>
            <p style={{ margin: 0 }}>
              <strong>An owner, a due date and a park are decisions, not measurements.</strong>{' '}
              They are stored and they survive a reload, but they never change an item&rsquo;s band,
              its severity, its evidence grade, or whether it is alerted on. A park does not remove
              anything: a parked item is still listed, still counted in the band totals above and
              still dispatched to your notification channels &mdash; it is sorted down and dimmed,
              and that is all. Nothing can promote an item into <code>Act now</code> except
              measured evidence, so an overdue date cannot.
            </p>
            <p style={{ margin: 0 }}>
              Sources read this time:{' '}
              {sources.map((s) => `${s.key} (${s.ok ? s.count : 'failed'})`).join(', ')}.
            </p>
          </Disclosure>
        </CardBody>
      </Card>
    </div>
  );
}
