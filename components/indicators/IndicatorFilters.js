'use client';

// components/indicators/IndicatorFilters.js
//
// Narrowing controls for /indicators, on the SHARED FilterBar.
//
// ⛔ A SECOND FILTER BAR WOULD BE THE FIFTH HAND-ROLLED COPY. `lib/urlFilters.js`
// records what the first four cost: each rebuilt the query from the parameters
// it knew about, and `/exposure` silently reset a reader who had chosen 200 rows
// back to 50. `useFilterNav` MERGES, which is what keeps `?limit=` and `?page=`
// alive across a filter change — and on this page that matters more than most,
// because the whole point of the work is that the list is now paged.
//
// ⛔ EVERY OPTION IS DERIVED FROM WHAT EXISTS, never typed out. The types come
// from the engine's registry, the states and the matched filters from its own
// frozen lists, and the SOURCES from the grouping actually read — so the control
// cannot offer a source that no indicator carries, which is indistinguishable
// from a filter that is broken.
//
// ⛔ AN ACTIVE VALUE THAT IS NOT IN THE LIST IS STILL RENDERED AS A SELECTED
// OPTION. A <select> whose `value` matches no <option> renders as the FIRST
// option — "All" — so a bookmarked `?source=an-old-feed` would show the control
// claiming no filter was applied over a table that was filtered to nothing.
// Appending the active value is what stops the control lying about its own
// state; the chip below it is the second indicator, not the only one.
//
// ⛔ AND AN UNRECOGNISED VALUE IS NAMED ON SCREEN RATHER THAN SILENTLY REPAIRED.
// The engine keeps it and the data layer applies an always-false predicate for
// it, which is the rule `/work`'s filters and `ControlsFilters` already follow —
// a dropped filter returns the WHOLE list looking as though it had been
// narrowed. The chips alone cannot say WHY a recognised key with a misspelt
// value matched nothing, so the line below the bar does.
//
// ⛔ NO `count` IS PASSED TO FilterBar, AND THAT IS DELIBERATE. Its summary reads
// "Showing N of M indicators", and the <Pagination> above the table already says
// "1–25 of 1,267" over the same set. Two figures for one label on one screen is
// the defect this product spends most of its guards on, and the pager's version
// is the exact one.
//
// ⛔ NO OWNER, STATUS, DUE DATE OR BULK-ACTION CONTROL HERE, AND THAT IS A
// REFUSAL RATHER THAN AN OMISSION — the call `WorkQueueFilters` and
// `ControlsFilters` both record. `threat_indicators` carries no workflow column;
// a control backed by nothing would forget what the operator typed the moment
// they paged.

import { useSearchParams } from 'next/navigation';
import FilterBar, { FilterSelect, FilterSearch, useFilterNav } from '../ui/FilterBar';

const BASE_PATH = '/indicators';

const NOTE_STYLE = {
  margin: 0,
  fontSize: 'var(--text-xs)',
  lineHeight: 1.5,
  maxWidth: '82ch',
};

const titleCase = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : s);

// The words the operator reads, rather than the engine's own identifiers.
const STATE_LABEL = {
  armed: 'Armed',
  disabled: 'Disabled',
  expired: 'Expired',
};

const MATCHED_LABEL = {
  matched: 'Has matched',
  unmatched: 'No match recorded',
};

/**
 * `?source=` reads a raw column value, so its option label is the engine's
 * wording for the group rather than the value itself.
 *
 * ⛔ A null source is 'Added by hand' because that is what it MEANS here: every
 * row a feed writes carries its own provenance, and the column is NULL exactly
 * when a person typed the indicator into the form. Rendering it as "unknown"
 * would hide the group an operator is most likely to want behind a word that
 * reads like a fault.
 */
function sourceOptions(sources, noSource, active) {
  const out = [{ value: '', label: 'All sources' }];
  const seen = new Set(['']);
  for (const row of Array.isArray(sources) ? sources : []) {
    if (row === null || row === undefined || typeof row !== 'object') continue;
    let carries = false;
    try {
      carries = 'source' in row;
    } catch {
      carries = false;
    }
    // ⛔ A GROUP WHOSE SOURCE COULD NOT BE READ IS NOT OFFERED. There is no value
    // to filter on, and offering one would be a control that cannot work.
    if (!carries) continue;
    const raw = row.source;
    let value;
    let label;
    if (raw === null) {
      value = noSource;
      label = 'Added by hand';
    } else if (typeof raw !== 'string') {
      continue;
    } else if (raw === '') {
      // ⛔ THIS BRANCH IS AN EQUIVALENT MUTANT TODAY AND IS RECORDED AS ONE
      // RATHER THAN PRESENTED AS A WORKING GUARD — the call CLAUDE.md makes
      // about `isInRange`'s min-side check. Measured by rendering both arms: with
      // the branch replaced by `false` the output is BYTE-IDENTICAL (1,668 bytes),
      // because `seen` is seeded with '' and deduplicates the option away anyway.
      // So what stands between this page and the bug below is the dedupe, which
      // is a line nobody wrote for this purpose and nothing protects. The branch
      // stays because it says WHY, and because the safety stops being incidental
      // the moment the seeding changes.
      //
      // ⛔ A SOURCE RECORDED AS EMPTY TEXT CANNOT BE OFFERED, AND THAT IS NOT
      // A GAP — IT IS THE ONLY SAFE ANSWER. An option whose value is '' is how
      // this whole product spells "All": `mergeFilterQuery` DELETES an empty
      // value, so choosing it would clear the filter and show the whole 1,267-row
      // list while the control read as narrowed to one group. Offering it under
      // any other value would be a control that filters on something the group
      // does not carry. `IndicatorSources.sourceLink` refuses the matching link
      // for the same reason and says so on the row, which is where an operator
      // meets this at all.
      continue;
    } else if (raw.trim() === '') {
      // ⛔ WHITESPACE IS ADDRESSABLE AND ITS LABEL IS NOT. `?source=%20` is a
      // real, distinct, non-empty value the data layer can match on exactly, so
      // the option is offered — but rendering the raw text as the label gives an
      // option nobody can read or find in the list. The wording is
      // `describeSourceGroup`'s own, so the select and the sources panel name the
      // group the same way.
      value = raw;
      label = 'Source recorded as blank text';
    } else {
      value = raw;
      label = raw;
    }
    if (seen.has(value)) continue;
    seen.add(value);
    const n = row.indicators;
    // ⛔ THE COUNT IS PART OF THE LABEL, NOT A SECOND CONTROL — the call
    // `ControlsFilters` makes. A null count is left OUT rather than printed as
    // 0: a "(0)" beside a 1,265-row feed is a fabricated measurement.
    out.push({
      value,
      label: n === null || n === undefined ? label : `${label} (${Number(n).toLocaleString()})`,
    });
  }
  // ⛔ THE ACTIVE VALUE LAST, AND ONLY IF IT IS NOT ALREADY OFFERED. See the
  // header: without it the control renders "All sources" over a filtered table.
  if (active && !seen.has(active)) {
    out.push({
      value: active,
      label: active === noSource ? 'Added by hand' : `${active} (no indicator carries this source)`,
    });
  }
  return out;
}

/**
 * Options for a frozen enum, with an active value that is not in it appended so
 * the control still shows what is applied.
 */
function enumOptions(values, labels, allLabel, active) {
  const list = Array.isArray(values) ? values : [];
  const out = [
    { value: '', label: allLabel },
    ...list.map((v) => ({ value: v, label: (labels && labels[v]) || titleCase(v) })),
  ];
  if (active && !list.includes(active)) {
    out.push({ value: active, label: `${active} (not a value SecVault knows)` });
  }
  return out;
}

/**
 * @param {Array<string|{type:string,label?:string}>} types  the offerable types
 * @param {string[]} states          the engine's INDICATOR_STATES
 * @param {string[]} matchedFilters  the engine's MATCHED_FILTERS
 * @param {Array<object>|null} sources  `summariseSources().sources`, or null
 * @param {string} noSource          the engine's NO_SOURCE sentinel
 * @param {string[]} [unrecognised]  the keys whose value this product does not know
 */
export default function IndicatorFilters({
  types,
  states,
  matchedFilters,
  sources,
  noSource,
  unrecognised,
}) {
  const nav = useFilterNav(BASE_PATH);
  const params = useSearchParams();
  // ⛔ EVERY CONTROL IS DRIVEN BY THE URL. The page is a server component that
  // re-renders from the query string, so a control holding its own copy would
  // disagree with the table beneath it.
  const cur = (k) => (params ? params.get(k) || '' : '');
  const set = (k, v) => nav.set({ [k]: v });

  const typeList = (Array.isArray(types) ? types : [])
    .map((t) => (t && typeof t === 'object' ? t.type : t))
    .filter((t) => typeof t === 'string' && t !== '');
  const typeLabels = {};
  for (const t of Array.isArray(types) ? types : []) {
    if (t && typeof t === 'object' && typeof t.type === 'string' && t.label) {
      typeLabels[t.type] = t.label;
    }
  }

  const typeOpts = enumOptions(typeList, typeLabels, 'All types', cur('type'));
  const stateOpts = enumOptions(states, STATE_LABEL, 'Any state', cur('state'));
  const matchedOpts = enumOptions(matchedFilters, MATCHED_LABEL, 'Matched or not', cur('matched'));
  const sourceOpts = sourceOptions(sources, noSource, cur('source'));

  // ⛔ THE LITERAL `key: '...'` SHAPE IS LOAD-BEARING. `tests/urlFilters.test.js`
  // extracts these with /key:\s*'([a-zA-Z_]+)'/g and requires every
  // `searchParams?.X` this page reads to be either one of them or a declared
  // non-filter — so a computed key here would make this page invisible to the
  // guard that exists because "a page which forgets to join it is covered by
  // NOTHING".
  //
  // ⛔ `page` AND `limit` ARE NOT HERE. Both are already declared non-filters in
  // lib/urlFilters.js: a chip that removes a page number is a chip that
  // navigates rather than narrows, and "Clear filters" must not throw away the
  // rows-per-page the operator chose.
  const defs = [
    { key: 'q', label: 'Search' },
    { key: 'type', label: 'Type', options: typeOpts },
    { key: 'state', label: 'State', options: stateOpts },
    { key: 'source', label: 'Source', options: sourceOpts },
    { key: 'matched', label: 'Matched', options: matchedOpts },
  ];

  const unknownKeys = (Array.isArray(unrecognised) ? unrecognised : [])
    .filter((k) => typeof k === 'string' && k !== '');
  const sourceUnread = sources === null || sources === undefined;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s2)' }}>
      <FilterBar basePath={BASE_PATH} defs={defs}>
        <FilterSearch
          param="q"
          label="Search"
          placeholder="Indicator value or label…"
          value={cur('q')}
          onChange={set}
          idPrefix="ind"
        />
        <FilterSelect label="Type" param="type" value={cur('type')} options={typeOpts} onChange={set} idPrefix="ind" />
        <FilterSelect label="State" param="state" value={cur('state')} options={stateOpts} onChange={set} idPrefix="ind" />
        <FilterSelect label="Source" param="source" value={cur('source')} options={sourceOpts} onChange={set} idPrefix="ind" />
        <FilterSelect label="Matched" param="matched" value={cur('matched')} options={matchedOpts} onChange={set} idPrefix="ind" />
      </FilterBar>

      {unknownKeys.length > 0 && (
        // ⛔ AMBER AS TEXT TAKES THE CONTRAST-SAFE COUNTERPART, never the raw
        // ramp — `--yellow` measures 3.44:1 on this ground and 1.4.3 wants 4.5.
        <p style={{ ...NOTE_STYLE, color: 'var(--tint-warn-fg)' }} role="status">
          ⚠ {unknownKeys.length === 1 ? 'The filter' : 'The filters'}{' '}
          {unknownKeys.join(', ')}{' '}
          {unknownKeys.length === 1 ? 'carries a value' : 'carry values'} SecVault does
          not recognise, so {unknownKeys.length === 1 ? 'it matches' : 'they match'} nothing.
          The table below is empty because of that, not because the watchlist is —
          the figures above it are computed over the whole list and are unaffected.
        </p>
      )}

      {sourceUnread && (
        <p style={{ ...NOTE_STYLE, color: 'var(--text-muted)' }}>
          The list of sources could not be read, so this control offers only a
          source already applied. It is not a statement that no indicator has a
          source.
        </p>
      )}
    </div>
  );
}
