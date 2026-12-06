import { Suspense } from 'react';
import PageHeader from '../../../components/ui/PageHeader';
import PendingRegion from '../../../components/ui/PendingRegion';
import Card, { CardBody } from '../../../components/ui/Card';
import EmptyState from '../../../components/ui/EmptyState';
import WorkQueueBoard from '../../../components/work/WorkQueueBoard';
import { pool } from '../../../lib/db';
import { gatherWorkQueue } from '../../../lib/engines/workQueueData';
import { rankItems, summarise, filterWorkItems, workFilterOptions } from '../../../lib/engines/workQueue';
// ⛔ THE OWNERSHIP LAYER IS APPLIED **HERE**, AFTER THE GATHER, AND THAT IS A
// STRUCTURAL SAFETY PROPERTY RATHER THAN A LAYOUT CHOICE (roadmap 89e).
// `gatherWorkQueue()` is also what the 15-minute `work_act_now` dispatch poll
// calls, and notification_dispatch_log's natural key for that alert type is
// literally 'work:' + an item's key. If an owner, a due date or a snooze could
// reach the gather, an item dropped or re-keyed there would make the
// dispatcher's reconcile step read a live alert as RESOLVED, clear it, and
// re-raise it later — so somebody parking a task would silently resolve a
// security alert. Keeping this out of workQueueData.js means the dispatcher
// cannot see it even by accident.
import { applyOwnership, sortByOwnership, ownershipSummary } from '../../../lib/engines/workOwnership';
import { loadWorkItemState, loadOwners } from '../../../lib/engines/workOwnershipData';
import { evaluateSegmentation } from '../../../lib/engines/segmentationData';
import { evaluateAllApplications } from '../../../lib/engines/applicationViewData';
import { buildWorkQueueAnswer } from '../../../lib/answers';

export const dynamic = 'force-dynamic';

// THE WORK QUEUE — the single prioritised feed across every engine (Phase 3).
//
// ⛔ FULLY SERVER-RENDERED, no client fetch. Every other answer-first page in
// this product puts its headline on the server for the same reason: the
// sentence an operator acts on must not wait behind the slowest part of the
// page. Here it matters more than usual, because this page IS the headline —
// there is nothing else on it to read while a fetch resolves.
//
// ⛔ Segmentation is computed HERE and passed in, rather than being left to
// workQueueData.js, because evaluateSegmentation() loads the whole fleet's
// rules with traffic evidence — far and away the most expensive single source,
// measured against the reference deployment 2026-11-14 at 9.8s cold over 1,803
// rules, 16 firewalls and a 65-day window — and doing it only behind the
// queue's own abstraction would hide that cost from anyone reading the gather
// list. (That 9.8s is a COLD STANDALONE figure, i.e. roughly what this render
// pays. It is not what the background poll adds: inside gatherWorkQueue the
// eleven sources run under one Promise.all, where the measured marginal cost is
// ~112ms — see gatherSegmentation().)
//
// ⛔ IT IS NO LONGER THE ONLY WAY THAT SOURCE CAN RUN, AND THAT MATTERS HERE
// (v2.228.5). gatherSegmentation() now evaluates for itself when handed
// nothing, behind a COUNT on `segmentation_intents` — it had to, or the
// 15-minute dispatch poll would go on contributing a silent zero for a
// declared security boundary. Passing the result keeps the work happening
// exactly once on this render, and keeps the cost where a reader can see it.

// ⛔ ═══ THE SHELL FLUSHES BEFORE THE DATA (roadmap 89c, the cache half) ════
// This page used to await `evaluateSegmentation` — measured at 9.8s cold over
// 1,803 rules, 16 firewalls and a 65-day evidence window — plus
// `evaluateAllApplications` and an 13-source gather BEFORE emitting a byte. On
// a hard load that is the whole page blank for the duration; the route-level
// `loading.js` only covers a NAVIGATION, so a first load or a refresh got
// nothing at all.
//
// The page component is now synchronous and renders the header immediately;
// everything slow moved into `<WorkQueueData>` behind a `<Suspense>`, so Next
// flushes the shell and streams the rest.
//
// ⛔ THE DATA REGION IS ONE SUSPENSE BOUNDARY, NEVER ONE PER SOURCE. Streaming
// each source separately is the obvious next step and it is forbidden:
// `summarise()` computes the band counts over the WHOLE item list and
// `buildWorkQueueAnswer` may not claim an empty queue while any source is
// missing — so a first paint over 11 of 13 sources would render "Nothing is
// outstanding across any engine" over an incomplete read. That is the
// filter-becoming-an-all-clear bug reached through streaming.
//
// ⛔ THE EYEBROW MOVED INSIDE with the data, because it COUNTS items and a
// count is an answer. It cannot be part of the shell, and inventing a
// placeholder for it would be worse than leaving it out.
export default function WorkQueuePage({ searchParams }) {
  return (
    <div>
      {/* ⛔ The ONLY h1 on the page, rendered before any query runs — its text
          is known in advance and is not a claim about the answer, which is the
          same test `loading.js` applies to showing the page's name. */}
      <PageHeader
        title="Work queue"
        subtitle="Everything outstanding across the product, in the order worth doing it."
      />
      <Suspense
        fallback={(
          <PendingRegion
            label="Working out what is outstanding…"
            note={'Thirteen engines are being read, including a fleet-wide segmentation pass over '
              + 'every rule with its traffic evidence. That one is the slow part.'}
          />
        )}
      >
        <WorkQueueData searchParams={searchParams} />
      </Suspense>
    </div>
  );
}

async function WorkQueueData({ searchParams }) {
  // ⛔ A FAILURE HERE IS LEFT TO THE GATHER TO REPORT, AND THE SECOND ERROR
  // CHANNEL THAT USED TO LIVE HERE IS NOW GONE. While gatherSegmentation() only
  // read what it was handed, recording the message was the only way the page
  // could say the band was missing. Now the gather RETRIES, so overriding its
  // verdict from here would mark the source failed on a page where the retry
  // actually succeeded — a worse lie than the cost of retrying, and precisely
  // the reasoning the application source below has carried all along.
  let segmentation = null;
  try {
    segmentation = await evaluateSegmentation(pool);
  } catch (_err) {
    // Left null on purpose: the gather re-attempts and runSource() banners it.
  }

  // ⛔ THE APPLICATION VIEW IS COMPUTED HERE FOR THE SAME REASON AS SEGMENTATION
  // ABOVE, and the reason is visibility of cost, not convenience. It loads the
  // whole fleet's rules AND every network object (measured: ~740ms, 1,757 rules
  // and 10,044 objects live), which makes it the second most expensive source in
  // this file. Doing that behind the queue's own gather list would hide it from
  // anyone reading what the queue costs.
  //
  // gatherApplications() can still reach it on its own — it has to, or a caller
  // that does not pass one would contribute a silent zero forever — but it puts
  // a cheap COUNT in front of the load and skips it entirely while nothing is
  // declared. Passing it here means the work that IS needed happens exactly once.
  //
  // ⛔ NO SECOND ERROR CHANNEL HERE EITHER, FOR THE REASON STATED ABOVE — and
  // as of v2.228.5 the two sources finally handle this the same way. This one
  // always did its own evaluation when handed nothing, and runSource() banners
  // whatever that throws, so recording the error here as well could mark the
  // source failed on a page where the retry actually succeeded.
  let applications = null;
  try {
    applications = await evaluateAllApplications(pool);
  } catch (_err) {
    // Left null on purpose: the gather re-attempts and reports it properly.
  }

  let gathered = null;
  let fatal = null;
  try {
    gathered = await gatherWorkQueue(pool, { segmentation, applications });
  } catch (err) {
    // gatherWorkQueue catches per source, so reaching here means something
    // structural failed. Say so — never render an empty, reassuring page.
    fatal = err.message;
  }

  if (fatal) {
    // ⛔ NO PageHeader HERE ANY MORE — the shell above already rendered the only
    // h1, and a second one would break the one-h1-per-page rule
    // `tests/pageHeading.test.js` enforces.
    return (
      <div>
        <Card>
          <CardBody>
            <EmptyState
              message={
                'The work queue could not be built, so this page is not a statement that nothing '
                + `is outstanding. The error was: ${fatal}`
              }
            />
          </CardBody>
        </Card>
      </div>
    );
  }

  const sources = gathered.sources;

  const ranked = rankItems(gathered.items);

  // ⛔ `null` AND AN EMPTY MAP ARE DIFFERENT ANSWERS AND ARE NOT COLLAPSED.
  // loadWorkItemState returns null when the READ FAILED; applyOwnership turns
  // that into an explicit `ownership: null` on every item, which the board
  // states on screen and which withholds the assignment controls. An empty Map
  // means nobody has assigned anything, which is an ordinary and very common
  // state. Rendering the first as the second would be a failed read presented
  // as a fact — on the screen an operator uses to decide what to do next.
  const state = await loadWorkItemState(pool, ranked.map((i) => i.key));
  const owned = applyOwnership(ranked, state, new Date());

  // ⛔ SORTS WITHIN A BAND ONLY, AND NEVER FILTERS. An active snooze sinks a
  // row and an overdue due date lifts one, but nothing here can move an item
  // between bands: a band is a claim about EVIDENCE, and a date somebody typed
  // is evidence about a plan rather than about a firewall.
  const items = sortByOwnership(owned);
  const ownership = ownershipSummary(items);

  // ⛔ THE SUMMARY IS COMPUTED ON THE **UNFILTERED** LIST, AND THAT SEPARATION
  // IS THE WHOLE SAFETY PROPERTY OF ADDING FILTERS TO THIS PAGE.
  // `summarise()` carries the band counts, the failed-source list and the
  // truncation disclosure, and `buildWorkQueueAnswer` is forbidden from
  // claiming an empty queue while any of those is non-zero. Summarising the
  // filtered list instead would make "Severity: critical" with no matches
  // render the page's own headline as "nothing outstanding" — a filter
  // silently becoming an all-clear, on the one screen whose job is to say what
  // is outstanding. The banners above the list describe the REAL queue for the
  // same reason: a source that failed is still missing from a filtered view.
  const summary = summarise(items, sources);
  const answer = buildWorkQueueAnswer(summary);

  const filters = {
    band: searchParams?.band || '',
    severity: searchParams?.severity || '',
    type: searchParams?.type || '',
    evidence: searchParams?.evidence || '',
    device: searchParams?.device || '',
    owner: searchParams?.owner || '',
    snoozed: searchParams?.snoozed || '',
    q: searchParams?.q || '',
  };
  const shown = filterWorkItems(items, filters);
  // ⛔ Options come from the FULL list, so narrowing by one field never empties
  // the controls for the others — a filter set that collapses as you use it is
  // one you cannot back out of.
  const options = workFilterOptions(items);

  // ⛔ THE OWNER LIST IS THE UNION OF "OWNS SOMETHING ON SCREEN" AND "OWNS
  // ANYTHING ON RECORD". Deriving it from the items alone would drop an owner
  // whose only item is currently filtered out, so the control would empty as
  // it is used — the collapsing-filter-set failure this page already guards
  // against for every other field. A failed read returns null and simply
  // contributes nothing rather than emptying the control.
  const recorded = await loadOwners(pool);
  options.owners = [...new Set([...(options.owners || []), ...(recorded || [])])].sort();

  return (
    <div>
      {/* ⛔ The count that used to be the PageHeader eyebrow lives here now: it
          is an ANSWER, so it cannot render in the shell ahead of the data. */}
      <p
        style={{
          margin: '0 0 var(--s3)',
          fontSize: 'var(--text-xs)',
          textTransform: 'uppercase',
          letterSpacing: '0.04em',
          color: 'var(--text-muted)',
          fontWeight: 600,
        }}
      >
        {`${items.length} item${items.length === 1 ? '' : 's'} across ${summary.sourcesTotal} engines`}
      </p>
      <WorkQueueBoard
        result={{ items: shown, summary, answer, sources, ownership }}
        totalItems={items.length}
        options={options}
      />
    </div>
  );
}
