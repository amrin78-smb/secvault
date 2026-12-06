'use client';

import { useSearchParams } from 'next/navigation';
import FilterBar, { FilterSelect, FilterSearch, useFilterNav } from '../ui/FilterBar';
// ⛔ ONE MAP, SHARED WITH THE BOARD. This file's copy offered four options
// (`application`, `ingest`, `device`, `conformance`) that NO source emits,
// against its own header rule that an option which can only ever return
// nothing is indistinguishable from a broken filter.
import { WORK_TYPE_LABEL } from './workItemTypes';
import { UNASSIGNED } from '../../lib/engines/workQueue';

// The work queue's triage controls.
//
// ⛔ THE BANDS BECAME A FILTER AS WELL AS A GROUPING, NOT INSTEAD OF ONE.
// "Act now / Scheduled / Needs a human" are still rendered as three sections,
// because the three are a statement about EVIDENCE and an operator needs to
// see all three to understand the queue. What is new is being able to narrow
// to one — which is what makes a long queue workable without hiding the fact
// that the other two bands exist.
//
// ⛔ EVERY OPTION IS DERIVED FROM THE ITEMS ACTUALLY PRESENT
// (`workFilterOptions`), never hardcoded. A static list goes stale the moment
// a source is added, and an option that can only ever return nothing is
// indistinguishable from a filter that is broken.
//
// ⛔ THERE IS AN OWNER AND A PARKED CONTROL SINCE roadmap 89e, AND THERE IS
// STILL NO STATUS OR COMMENT CONTROL. The old refusal recorded here was
// correct and its last sentence said "when the backend exists, this is the
// file that gains them" — `work_item_state` is that backend, so owner and
// parked are now real filters over real columns. **Status and comment are
// still refused on the unchanged original reasoning**: neither is persisted
// anywhere, and a control backed by component state forgets what was typed on
// the screen used to decide what to do next. tests/workQueueFilter.test.js
// still fails the build on either, and on a dueDate FILTER — a due date is
// rendered and sortable but filtering on one needs a range control nobody has
// asked for, so offering a single-date equality match would be a filter that
// almost never matches.
//
// ⛔ EVERY OPTION STILL COMES FROM `workFilterOptions`, so an install where
// nobody has assigned anything gets no Owner control at all rather than an
// empty one — an option that can only ever return nothing is indistinguishable
// from a filter that is broken.

const BAND_LABEL = {
  act_now: 'Act now',
  scheduled: 'Scheduled',
  verify: 'Needs a human',
};

const EVIDENCE_LABEL = {
  measured: 'Measured',
  reported: 'Reported',
  unmeasured: 'Not measurable',
};

const SNOOZE_LABEL = {
  hide: 'Hide parked',
  only: 'Only parked',
};

// ⛔ IMPORTED, NOT RETYPED. `filterWorkItems` matches this exact sentinel, and
// a second literal here would be a control that silently stops matching the
// moment either side is edited.


const titleCase = (s) => s.charAt(0).toUpperCase() + s.slice(1);

export default function WorkQueueFilters({ options, shown, total }) {
  const nav = useFilterNav('/work');
  const params = useSearchParams();
  // ⛔ EVERY CONTROL IS DRIVEN BY THE URL, not by local state. The page is a
  // server component that re-renders from the query string, so a control
  // holding its own copy would show one thing while the list below it showed
  // another — and the applied-filter chips, which read the URL, would agree
  // with the list and contradict the control.
  const cur = (k) => (params ? params.get(k) || '' : '');
  const set = (k, v) => nav.set({ [k]: v });

  const opt = (values, labels) => [
    { value: '', label: 'All' },
    ...values.map((v) => ({ value: v, label: (labels && labels[v]) || titleCase(v) })),
  ];

  const bandOpts = opt(options.bands, BAND_LABEL);
  const sevOpts = opt(options.severities);
  const typeOpts = opt(options.types, WORK_TYPE_LABEL);
  const evOpts = opt(options.evidences, EVIDENCE_LABEL);
  const devOpts = opt(options.devices);
  // ⛔ "Unassigned" is an OPTION, not the absence of one: '' already means "no
  // filter applied" for every control here, so without the sentinel "show me
  // what nobody owns" would be indistinguishable from "show me everything".
  const ownerOpts = (options.owners && options.owners.length)
    ? [
      { value: '', label: 'All' },
      { value: UNASSIGNED, label: 'Unassigned' },
      ...options.owners.map((o) => ({ value: o, label: o })),
    ]
    : null;
  const snoozeOpts = (options.snoozeStates && options.snoozeStates.length)
    ? opt(options.snoozeStates, SNOOZE_LABEL)
    : null;

  const defs = [
    { key: 'q', label: 'Search' },
    { key: 'band', label: 'Band', options: bandOpts },
    { key: 'severity', label: 'Severity', options: sevOpts },
    { key: 'type', label: 'Source', options: typeOpts },
    // ⛔ Evidence and firewall sit behind "More filters" because the first
    // three answer the question an operator opens this page with. The panel
    // OPENS ITSELF when either is applied, so an active filter can never hide
    // inside a collapsed section — see FilterBar.
    { key: 'evidence', label: 'Evidence', options: evOpts, advanced: true },
    { key: 'device', label: 'Firewall', options: devOpts, advanced: true },
    // ⛔ Only declared when the option list exists, so FilterBar never renders
    // an Owner control on an install where nobody has assigned anything.
    ...(ownerOpts ? [{ key: 'owner', label: 'Owner', options: ownerOpts, advanced: true }] : []),
    ...(snoozeOpts ? [{ key: 'snoozed', label: 'Parked', options: snoozeOpts, advanced: true }] : []),
  ];

  return (
    <FilterBar
      basePath="/work"
      defs={defs}
      count={{ shown, total, noun: 'items' }}
      advanced={(
        <>
          <FilterSelect label="Evidence" param="evidence" value={cur('evidence')} options={evOpts} onChange={set} idPrefix="wq" />
          <FilterSelect label="Firewall" param="device" value={cur('device')} options={devOpts} onChange={set} idPrefix="wq" />
          {ownerOpts ? (
            <FilterSelect label="Owner" param="owner" value={cur('owner')} options={ownerOpts} onChange={set} idPrefix="wq" />
          ) : null}
          {snoozeOpts ? (
            <FilterSelect label="Parked" param="snoozed" value={cur('snoozed')} options={snoozeOpts} onChange={set} idPrefix="wq" />
          ) : null}
        </>
      )}
    >
      <FilterSearch param="q" placeholder="Title or firewall…" value={cur('q')} onChange={set} idPrefix="wq" />
      <FilterSelect label="Band" param="band" value={cur('band')} options={bandOpts} onChange={set} idPrefix="wq" />
      <FilterSelect label="Severity" param="severity" value={cur('severity')} options={sevOpts} onChange={set} idPrefix="wq" />
      <FilterSelect label="Source" param="type" value={cur('type')} options={typeOpts} onChange={set} idPrefix="wq" />
    </FilterBar>
  );
}
