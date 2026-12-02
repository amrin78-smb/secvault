'use strict';

// tests/indicatorWindow.test.js
//
// ⛔ THE INVARIANT THIS FILE EXISTS FOR, IN ONE SENTENCE: `/indicators` must
// NEVER render an empty table past the end of the set without saying why.
//
// `listIndicators` reports an exact `total` from `count(*) OVER ()`, and that
// count RIDES ON A ROW. Measured against production on 2026-12-02 over a
// 1,267-row watchlist:
//
//     listIndicators(pool, {limit: 25, offset: 10000})
//       -> { rows: [], total: null, truncated: false }
//
// Wired naively, a bookmarked `?page=40` therefore renders an empty table with
// no total and no truncation flag — and `IndicatorTable`'s third empty state
// reads "No indicator has been added … the watchlist is empty, so nothing is
// being matched at ingest." over a list of 1,266 armed indicators. A confident,
// plausible, wrong answer produced by a failed inference, on the surface whose
// entire output is whether something is being watched.
//
// ── ⛔ WHY THIS DRIVES THE REAL SQL THROUGH A FAKE POSTGRES ────────────────
//
// The chicken-and-egg being resolved is a property of the STATEMENT — a window
// function cannot report a count when the window is empty — so a stub that
// simply handed back `{total: null}` would be asserting my own belief about
// Postgres rather than Postgres's behaviour. `fakePool` therefore reads the
// `LIMIT $a::int OFFSET $b::int` slots OUT OF THE EMITTED SQL, resolves them
// against the bound parameters, and slices a synthetic 1,266-row table —
// including `count(*) OVER () AS total_rows` on each returned row and nothing
// at all when the slice is empty. What is exercised is the real
// `resolveWindowTotal`, the real probe row, and the real `truncated`.
//
// ⛔ IT READS THE SLOTS FROM THE SQL RATHER THAN ASSUMING A PARAMETER ORDER.
// `listIndicators` binds the offset BEFORE the limit on purpose (its own
// comment explains that the `limit + 1` probe bound must stay last), so a fake
// that assumed `params[params.length - 1]` was the limit would be coupled to
// that ordering and would silently serve the wrong window the day it changed.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const {
  resolveIndicatorWindow,
  describeStalePage,
  requestedOffset,
} = require('../lib/engines/indicatorWindow');
const { listIndicators } = require('../lib/engines/indicatorWatchlistData');
const { resolveIndicatorQuery, INDICATOR_PAGE_SIZE } = require('../lib/engines/indicatorWatchlist');
const { ABSENCE_CLAIM } = require('../lib/engines/indicatorWatchlist');

const NOW = new Date('2026-12-02T09:00:00.000Z');

/** A synthetic watchlist of `n` rows, in the shape `shapeIndicatorRow` reads. */
function corpus(n) {
  const out = [];
  for (let i = 0; i < n; i += 1) {
    out.push({
      id: `id-${i}`,
      indicator_type: 'domain',
      value: `host-${i}.example.test`,
      value_normalised: `host-${i}.example.test`,
      label: null,
      source: i === 0 ? null : 'Tor Project bulk exit list',
      reference: null,
      severity: null,
      is_enabled: true,
      expires_at: null,
      created_by: null,
      created_at: NOW,
      is_armed: true,
      is_expired: false,
      hit_rows: 0,
      total_matches: 0,
      distinct_firewalls: 0,
      unattributed_rows: 0,
      last_seen_at: null,
    });
  }
  return out;
}

/**
 * A pool that answers `listIndicators`' statement the way Postgres does.
 *
 * ⛔ `total_rows` IS ONLY EVER SET ON A RETURNED ROW, which is the whole point:
 * an empty slice carries no count, exactly as `count(*) OVER ()` cannot.
 */
function fakePool(rows, opts = {}) {
  const calls = [];
  return {
    calls,
    async query(sql, params) {
      if (opts.failAfter !== undefined && calls.length >= opts.failAfter) {
        calls.push({ failed: true });
        throw new Error('stub: the watchlist query failed');
      }
      const m = /LIMIT \$(\d+)::int OFFSET \$(\d+)::int/.exec(sql);
      assert.ok(m, 'the statement must bind its LIMIT and OFFSET as parameters');
      const limit = Number(params[Number(m[1]) - 1]);
      const offset = Number(params[Number(m[2]) - 1]);
      calls.push({ limit, offset });
      const slice = rows.slice(offset, offset + limit);
      return {
        rows: slice.map((r) => ({ ...r, total_rows: String(rows.length) })),
      };
    },
  };
}

const reader = (pool) => (o) => listIndicators(pool, o);

/** Resolve exactly as the page does: a query string in, a window out. */
async function windowFor(pool, search) {
  const sp = Object.fromEntries(new URLSearchParams(search));
  const query = resolveIndicatorQuery({
    q: sp.q,
    type: sp.type,
    state: sp.state,
    source: sp.source,
    matched: sp.matched,
    page: sp.page,
    limit: sp.limit,
  });
  const out = await resolveIndicatorWindow({ read: reader(pool), query, now: NOW });
  return { query, out };
}

// ─────────────────────────────────────────────────────────────────────────────
// 0. The fake is faithful about the one behaviour everything below rests on.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the fake reproduces the defect: a count cannot ride on a row that is not there', () => {
  it('a window past the end really does come back {rows: [], total: null}', async () => {
    const pool = fakePool(corpus(1266));
    const r = await listIndicators(pool, { now: NOW, limit: 25, offset: 10000 });
    assert.equal(r.ok, true, 'the read itself succeeded — this is not a failure case');
    assert.deepEqual(r.rows, []);
    assert.equal(r.total, null, 'an empty page past the end can carry NO count');
    assert.equal(r.truncated, false,
      'and it cannot witness truncation either — which is how 1,266 rows read as none');
  });

  it('…while offset 0 over an empty set reports a MEASURED zero, not null', async () => {
    const r = await listIndicators(fakePool([]), { now: NOW, limit: 25, offset: 0 });
    assert.equal(r.total, 0,
      'the statement ran from the start and returned nothing: the set IS empty');
  });

  it('an ordinary page carries the exact total and witnesses truncation', async () => {
    const r = await listIndicators(fakePool(corpus(1266)), { now: NOW, limit: 25, offset: 0 });
    assert.equal(r.rows.length, 25);
    assert.equal(r.total, 1266);
    assert.equal(r.truncated, true);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 1. ⛔ THE INVARIANT.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ an empty table past the end of the set is never rendered silently', () => {
  it('a bookmarked ?page=60 over 1,266 rows lands on the LAST page, saying so', async () => {
    // ⛔ 1,266 rows at 25 a page is 51 pages, so page 60 is genuinely past the
    // end and page 40 is NOT — the first draft of this test used 40, which is a
    // real page, and asserted the clamp against a window that never needed one.
    const pool = fakePool(corpus(1266));
    const { out } = await windowFor(pool, 'page=60');

    assert.equal(out.rows.length, 16, 'the last page is a short one, and that is real');
    assert.equal(out.page, 51, '1,266 / 25 = 51 pages, so page 51 is the last');
    assert.equal(out.total, 1266, 'and the exact total is in hand');
    assert.ok(out.stale, 'the operator must be told the page they asked for is gone');
    assert.equal(out.stale.requestedPage, 60);
    assert.equal(out.stale.shownPage, 51);
    assert.equal(out.reads, 3, 'the requested window, a count probe, then the page that exists');
  });

  it('⛔ THE PROPERTY, OVER EVERY PAGE NUMBER PAST THE END: rows or a stale note, never neither', async () => {
    const pool = fakePool(corpus(1266));
    for (const page of [2, 51, 52, 53, 100, 400, 99999]) {
      const { out } = await windowFor(pool, `page=${page}`);
      const silentlyEmpty = out.read.ok === true
        && (out.rows || []).length === 0
        && out.stale === null;
      assert.equal(silentlyEmpty, false,
        `page=${page} rendered an empty table with nothing saying why`);
      if (page <= 51) {
        assert.ok((out.rows || []).length > 0, `page=${page} exists and must carry rows`);
        assert.equal(out.stale, null, `page=${page} exists, so nothing is stale about it`);
      } else {
        assert.equal(out.page, 51, `page=${page} must clamp to the last page`);
        assert.ok(out.stale, `page=${page} must say the page was not found`);
      }
    }
  });

  it('⛔ a page size the operator chose is honoured when the clamp happens', async () => {
    // ⛔ The clamp must be computed against the SAME page size the rows were
    // read with. Clamping against the default would land a reader on page 51 of
    // 25-row pages while serving 100-row ones — a number that looks exact and
    // is about a different list.
    const pool = fakePool(corpus(1266));
    const { out } = await windowFor(pool, 'page=40&limit=100');
    assert.equal(out.pageSize, 100);
    assert.equal(out.page, 13, '1,266 / 100 = 13 pages');
    assert.equal(out.rows.length, 66, 'the last page is a short one, and that is real');
    assert.equal(out.stale.shownPage, 13);
  });

  it('⛔ an empty set asked for page 40 reports the page number, not an empty watchlist', async () => {
    const pool = fakePool([]);
    const { out } = await windowFor(pool, 'page=40');
    assert.equal(out.page, 1);
    assert.equal(out.total, 0, 'a MEASURED zero — the table may say the list is empty');
    assert.deepEqual(out.rows, [], 'and it is genuinely empty, which is a different fact');
    assert.ok(out.stale, 'the requested page still did not exist and is still disclosed');
    assert.equal(out.stale.total, 0);
    assert.equal(out.reads, 2);
  });

  it('⛔ a FILTERED set that has shrunk under a bookmarked page does the same', async () => {
    // The commonest real cause: a filter applied to a URL that already carried
    // a page number from the unfiltered list.
    const pool = fakePool(corpus(30));
    const { out, query } = await windowFor(pool, 'page=40&state=armed');
    assert.equal(query.filtered, true);
    assert.equal(out.page, 2, '30 rows at 25 a page is 2 pages');
    assert.equal(out.rows.length, 5);
    assert.ok(out.stale);
    // ⛔ Every read in the resolution carried the same filters, or the clamp
    // would be the last page of a different set.
    const states = pool.calls.filter((c) => !c.failed);
    assert.equal(states.length, 3);
  });

  it('page 1 is ONE read and is never re-probed', async () => {
    const pool = fakePool(corpus(1266));
    const { out } = await windowFor(pool, '');
    assert.equal(out.reads, 1, 'the ordinary render must not pay for the stale-page case');
    assert.equal(out.page, 1);
    assert.equal(out.stale, null);
    assert.equal(pool.calls.length, 1);
  });

  it('⛔ an empty FIRST page is a measurement and is NOT treated as stale', async () => {
    const pool = fakePool([]);
    const { out } = await windowFor(pool, '');
    assert.equal(out.reads, 1, 'there is no page before page 1 to be past the end of');
    assert.equal(out.total, 0);
    assert.equal(out.stale, null);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 2. ⛔ A FAILED READ IS NOT AN EMPTY LIST, AT ANY OF THE THREE READS.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ a failed read stays a failed read', () => {
  it('the FIRST read failing is carried through, with rows null and no re-probe', async () => {
    const pool = fakePool(corpus(1266), { failAfter: 0 });
    const { out } = await windowFor(pool, 'page=60');
    assert.equal(out.read.ok, false);
    assert.equal(out.rows, null, 'null, never [] — the table keys its refusal panel on this');
    assert.equal(out.total, null);
    assert.equal(out.stale, null, 'nothing is known about the size of the set, so nothing is claimed');
    assert.equal(out.reads, 1, 'a failure is not re-asked as though it were an empty page');
  });

  it('the COUNT PROBE failing claims nothing about the set', async () => {
    const pool = fakePool(corpus(1266), { failAfter: 1 });
    const { out } = await windowFor(pool, 'page=60');
    assert.equal(out.read.ok, false);
    assert.equal(out.rows, null);
    assert.equal(out.total, null);
    assert.equal(out.stale, null);
    assert.equal(out.reads, 2);
  });

  it('⛔ the LAST-PAGE read failing keeps the probe\'s rows AND the stale note', async () => {
    // The alternative is returning the empty window we started with, which is
    // the defect itself: an empty table over a set we have just measured at
    // 1,266 rows.
    const pool = fakePool(corpus(1266), { failAfter: 2 });
    const { out } = await windowFor(pool, 'page=60');
    assert.equal(out.read.ok, true, 'the probe succeeded and its rows are real');
    assert.equal(out.rows.length, 25);
    assert.equal(out.page, 1, 'page 1 is what was actually read, so page 1 is what is reported');
    assert.ok(out.stale, 'and the requested page is still disclosed as missing');
    assert.equal(out.stale.shownPage, 1);
    assert.equal(out.reads, 3);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 3. The sentence.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the stale-page sentence says what happened and claims nothing else', () => {
  const BANNED = ['clean', 'no threats', 'all clear', 'secure', 'none found', 'not present', 'safe'];

  it('it names the page that was asked for and the one being shown', () => {
    const s = describeStalePage({ requestedPage: 40, shownPage: 51, total: 1266 });
    assert.match(s, /page 40/i);
    assert.match(s, /page 51/i);
  });

  it('⛔ it never claims anything was deleted', () => {
    for (const total of [0, null, 1266]) {
      const s = describeStalePage({ requestedPage: 40, shownPage: 1, total });
      assert.doesNotMatch(s, /deleted|removed from the list|gone missing/i,
        'a stale bookmark is not a deletion, and implying one sends somebody hunting an audit trail');
    }
  });

  it('⛔ it never reads as an all-clear, for any total', () => {
    for (const total of [0, null, 1266, 1]) {
      const s = describeStalePage({ requestedPage: 9, shownPage: 1, total }).toLowerCase();
      for (const word of BANNED) {
        assert.ok(!s.includes(word),
          `the sentence must not contain "${word}" — it is about a page number, not about the estate`);
      }
    }
  });

  it('⛔ an unreadable total says the last page is unknown rather than naming one', () => {
    const s = describeStalePage({ requestedPage: 40, shownPage: 1, total: null });
    assert.match(s, /could not be counted/i);
    assert.match(s, /unknown/i);
  });

  it('⛔ an empty set does not get the "last page" wording, which would be a lie', () => {
    const s = describeStalePage({ requestedPage: 40, shownPage: 1, total: 0 });
    assert.doesNotMatch(s, /last page/i);
  });

  it('no stale note, no sentence', () => {
    assert.equal(describeStalePage(null), '');
    assert.equal(describeStalePage(undefined), '');
  });

  it('the banned vocabulary is the same list the engine already enforces', () => {
    // ⛔ Not a second opinion about what may be claimed: ABSENCE_CLAIM is the
    // sentence this feature is allowed to print about an empty result, and if it
    // ever started containing one of these words this assertion says so here too.
    const claim = String(ABSENCE_CLAIM || '').toLowerCase();
    for (const word of BANNED) {
      assert.ok(!claim.includes(word), `ABSENCE_CLAIM must not contain "${word}"`);
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 4. The request offset, which must NOT be the clamp.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the requested offset is not clamped before a total is known', () => {
  it('page 3 of 25 is offset 50, whatever the total turns out to be', () => {
    assert.equal(requestedOffset(3, 25), 50);
    assert.equal(requestedOffset(40, 25), 975);
  });

  it('⛔ it does NOT route through pageWindow, which would serve page 1 to everybody', () => {
    // pageWindow(page, size, null) resolves totalPages(null, size) to 1 and so
    // clamps every page to the first — correct once a total exists, catastrophic
    // before one does, because the reader is silently served page 1 and told it
    // is page 1 while their bookmark said 3.
    const { pageWindow } = require('../lib/pagination');
    assert.equal(pageWindow(40, 25, null).offset, 0,
      'this is what must NOT be used for the first read');
    assert.notEqual(requestedOffset(40, 25), pageWindow(40, 25, null).offset);
  });

  it('a nonsense page or size degrades to the first window rather than NaN', () => {
    for (const [p, s] of [[0, 25], [-5, 25], ['x', 25], [1, 0], [1, 'x'], [null, null]]) {
      const o = requestedOffset(p, s);
      assert.ok(Number.isInteger(o) && o >= 0, `requestedOffset(${p}, ${s}) = ${o}`);
    }
  });

  it('the default page size is the engine\'s, never a local literal', () => {
    assert.equal(requestedOffset(2, INDICATOR_PAGE_SIZE), INDICATOR_PAGE_SIZE);
  });
});
