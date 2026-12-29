// tests/sqlColumns.test.js
//
// Every SQL identifier in this repo names a column that exists.
//
// ⛔ WHY THIS EXISTS. On 2026-09-09 the dashboard home page threw a
// server-side exception for every user, on every load, because its
// feed-freshness query asked for `feed_sync_log.completed_at`. That column has
// never existed — it is called `finished_at`. Nothing caught it:
//
//   node --check  — a SQL string is an opaque string to the JS parser
//   npm test      — the pure-engine tests take stub pools and touch no schema
//   npm run build — a force-dynamic page's query is never executed at build
//
// So the only gate was loading the page, and the page that broke was the one
// route nobody clicks while verifying a feature, because you are already on
// it. A wrong column name is not a rare mistake — it is the cheapest way to
// take this app down, and it deserves a gate that is not human attention.
//
// ⛔ NO DATABASE. This reads lib/schema.sql, exactly like lib/migrate.js does,
// which keeps the test runnable on any checkout and keeps package.json free of
// devDependencies. It was cross-checked once against the live 52-table
// database and agreed on every table except those whose grants deliberately
// hide them from the readonly role. (That sentence said FIVE; counted against
// `lib/schema-grants.sql` on 2026-11-30 the hidden set is SIX —
// `device_credentials`, `user_mfa`, `credential_profiles`,
// `notification_channels`, `settings` and `users`, the last two reachable only
// through a column-filtered view. The original cross-check is left described as
// it happened rather than restated, since nobody has re-run it.)
//
// ⛔ CONSERVATIVE BY CONSTRUCTION. A query this cannot understand is SKIPPED,
// never guessed at: an unknown table, a dynamic ${} fragment that changes the
// identifier set, an information_schema probe. A false failure here would
// train the next person to delete the test, which costs more than the coverage
// it gives up.
//
// ⛔ AND THAT CONSERVATISM WAS DOCUMENTED WHILE ITS CONSEQUENCE WAS NOT, WHICH
// IS WHAT TURNED A STATED LIMITATION INTO A GUARD THAT COULD NOT FIRE. Measured
// 2026-11-30: ONE unresolvable table reference skips the WHOLE statement, and
// `ON CONFLICT ... DO UPDATE SET` yielded a table named `SET` — so ALL 27 upsert
// statements in this repo, across 23 files, had never once been checked, on
// `advisories`, `device_cve_assessments`, `audit_findings`, `device_credentials`
// and the permanent rollups. Proved by injecting
// `zzz_column_that_never_existed = 1` into the CVE assessment upsert and watching
// this suite stay GREEN. Nothing anywhere said that a documented skip silently
// covered an entire statement form, and **a skip that is never counted is
// indistinguishable from a pass**.
//
// So this file now REPORTS what it judged and what it declined to judge, in the
// TAP output, and carries a measured floor that fails when either falls — via
// the shared `tests/scanFloor.js`, because `tests/stripOrder.test.js` was found
// with the identical residual in the same week. Full measurement, the two
// same-class keyword misreads fixed alongside `SET`, and the one variant that was
// measured and REFUSED: `.ai-codex/roadmap.md` row 76.

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

// ⛔ THE SHARED FLOOR MECHANISM, not a local one. Two guards in this repo were
// found on the same day silently covering a fraction of their subject; writing
// the accounting twice is how the two copies drift, which is the thing both
// defects were about. See tests/scanFloor.js.
const { assertScanFloor } = require('./scanFloor');

const REPO = path.join(__dirname, '..');

// ⛔ FORWARD SLASHES, ALWAYS. `path.relative` returns BACKSLASHES on Windows,
// while every key in UPSERT_UNREACHABLE (and every file name this guard reports)
// is written with forward slashes — so on Windows no exemption ever matched and
// this guard reported all four named files as unchecked. Measured on the staging
// server 2026-12-29: `npm test` there was 10594 pass / 4 fail, every failure this
// one cause, while Linux was 10596 / 0. ⛔ THAT MEANS IT HAD NEVER PASSED ON
// WINDOWS — the authoritative platform for the PowerShell gate — so the full
// suite could not be used as a deploy gate there at all. Same family as
// `tests/psScripts.js`'s readPs() normalising CRLF→LF, and for the same reason:
// a guard that compares against a string nobody writes reports clean or reports
// noise, never the truth.
const relPath = (file) => path.relative(REPO, file).split(path.sep).join('/');


// ── schema.sql -> table -> Set(column) ────────────────────────────────────
// The closing paren is `\n)` followed by anything up to the semicolon, NOT
// `\n);` — syslog_events ends `) PARTITION BY RANGE (received_at);` and the
// stricter pattern silently swallowed the NEXT table's body into it.
function parseSchema(sql) {
  const tables = new Map();
  for (const m of sql.matchAll(/CREATE TABLE IF NOT EXISTS\s+([a-z_][a-z0-9_]*)\s*\(([\s\S]*?)\n\)[^;]*;/gi)) {
    const body = m[2].replace(/--[^\n]*/g, '');
    const cols = new Set();
    // Split on top-level commas only: a column can carry its own parens
    // (NUMERIC(5,2), CHECK (...), DEFAULT ARRAY[]::text[]).
    let depth = 0;
    let cur = '';
    const parts = [];
    for (const ch of body) {
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
      if (ch === ',' && depth === 0) { parts.push(cur); cur = ''; continue; }
      cur += ch;
    }
    parts.push(cur);
    for (const part of parts) {
      const c = part.trim().match(/^([a-z_][a-z0-9_]*)\s+[A-Za-z]/);
      if (!c) continue;
      if (['primary', 'unique', 'foreign', 'constraint', 'check', 'exclude', 'like'].includes(c[1].toLowerCase())) continue;
      cols.add(c[1]);
    }
    tables.set(m[1], cols);
  }
  // A column added to an already-deployed table lives in an ALTER, not in the
  // CREATE body (CLAUDE.md's IF NOT EXISTS rule) — those count too.
  for (const m of sql.matchAll(/ALTER TABLE\s+(?:IF EXISTS\s+)?([a-z_][a-z0-9_]*)\s+ADD COLUMN IF NOT EXISTS\s+([a-z_][a-z0-9_]*)/gi)) {
    if (!tables.has(m[1])) tables.set(m[1], new Set());
    tables.get(m[1]).add(m[2]);
  }
  return tables;
}

// Words that appear in a query but are not columns. Deliberately generous:
// every entry here is coverage given up, and giving up coverage is the safe
// direction for a lint.
const NOT_A_COLUMN = new Set(
  ('select distinct on from where group by order having limit offset as and or not in is null '
    + 'true false case when then else end asc desc join left right inner outer full cross lateral '
    + 'union all except intersect with insert into values update set delete returning conflict do '
    + 'nothing exists between like ilike similar any some array interval now coalesce nullif greatest '
    + 'least count sum max min avg round abs cast text int integer bigint smallint boolean date '
    + 'timestamptz timestamp jsonb json uuid inet cidr numeric real float double precision char varchar '
    + 'extract date_trunc to_char to_timestamp age host masklen network family filter over partition '
    + 'rows range unbounded preceding following current row nulls first last using natural only recursive '
    + 'temp temporary table commit drop create index concurrently if not unnest generate_series '
    + 'percentile_cont within lower upper trim btrim split_part length position substring concat '
    + 'string_agg array_agg json_agg jsonb_agg json_build_object jsonb_build_object bool_or bool_and '
    + 'xmax ctid tableoid oid epoch second minute hour day week month year local session default '
    + 'analyze vacuum explain begin rollback savepoint declare fetch close cursor set_config').split(/\s+/)
);

// ⛔ KEYWORDS THAT CAN FOLLOW FROM/JOIN/INTO/UPDATE AND ARE NOT TABLES.
const NOT_A_TABLE_AFTER_REF = new Set(['lateral', 'only', 'set', 'skip']);

function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name === '.next' || e.name === '.git' || e.name === 'tests') continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.js')) out.push(p);
  }
  return out;
}

// Strip what is not identifier text: SQL comments, string literals, and
// ${...} interpolations (a fragment can introduce its own tables and columns,
// so anything it contributes is unknowable from here).
function normalize(lit) {
  return lit
    // ⛔ BLOCK COMMENTS TOO, not just `--` lines. A `/* ... */` inside a query
    // is never an identifier, and leaving it in made the parser read the
    // comment's own words as column names: lib/reports/vulnerabilityPosture.js
    // tags each statement `SELECT /* vp:assessments */ ...` so a test stub can
    // route on it, and this test reported "assessments — not a column of
    // device_cve_assessments" for three of them.
    //
    // Worth noting WHICH WAY that failed. It produced a false POSITIVE — a
    // loud complaint about correct SQL — which is the safe direction and gets
    // fixed immediately. The dangerous direction is the one the LATERAL note
    // below records: a parse failure that silently marks a query unverifiable
    // and skips it, leaving a real wrong column name undetected.
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/--[^\n]*/g, ' ')
    .replace(/'(?:[^']|'')*'/g, " '' ")
    .replace(/\$\{[^{}]*\}/g, ' ');
}

// Aliases: `FROM t alias` and `JOIN t AS alias`.
function collectAliases(q, knownTables) {
  const aliasOf = new Map();
  for (const m of q.matchAll(/\b(?:FROM|JOIN|UPDATE|INTO)\s+([a-z_][a-z0-9_]*)(?:\s+AS)?\s+([a-z_][a-z0-9_]*)/gi)) {
    const [, table, alias] = m;
    if (!knownTables.has(table)) continue;
    if (NOT_A_COLUMN.has(alias.toLowerCase())) continue; // `FROM t WHERE ...`
    aliasOf.set(alias, table);
  }
  return aliasOf;
}

const schema = parseSchema(fs.readFileSync(path.join(REPO, 'lib', 'schema.sql'), 'utf8'));

test('lib/schema.sql parses into tables and columns', () => {
  assert.ok(schema.size > 40, `only ${schema.size} tables parsed — the CREATE TABLE regex has drifted`);
  // Two spot-checks, one of them the exact column this test was written for.
  assert.ok(schema.get('feed_sync_log').has('finished_at'));
  assert.ok(!schema.get('feed_sync_log').has('completed_at'));
  // A partitioned table must not have swallowed its neighbour's columns.
  assert.ok(schema.get('syslog_events').has('received_at'));
  assert.ok(!schema.get('syslog_events').has('bucket_hour'));
});

// ── the scan, as a function so its own coverage can be counted ────────────
// ⛔ EXTRACTED FROM THE TEST BODY FOR TWO REASONS, AND BOTH WERE DEFECTS.
//
// 1. THE SKIP COUNT COULD NOT EXIST. While the walk lived inside the assertion
//    there was nowhere for a `continue` to be recorded, so every skip was
//    invisible by construction — see the skip-accounting note in the header.
// 2. NO RULE IN HERE COULD BE EXERCISED. The only way to test one was to find or
//    inject a real statement in the product, and a rule nothing can construct an
//    input for is a rule nothing can pin. The `SET` keyword and the `EXCLUDED`
//    alias are both verified against synthetic statements further down, and both
//    mutations go RED there.
//
// @returns {{problems: string[], skip: null|{reason: string, detail: string}}}
function scanStatement(rel, lit) {
  const problems = [];
  const q = normalize(lit);
  // Catalog probes describe tables rather than reading them.
  if (/information_schema|pg_catalog|pg_class|pg_stat/i.test(q)) {
    return { problems, skip: { reason: 'catalog_probe', detail: '' } };
  }

  // ⛔ THREE THINGS IN THIS ONE REGEX, AND TWO OF THEM ARE SCARS.
  //
  // `(?!\s*\.)` refuses `FROM <expr>`: `extract(hour FROM a.bucket_hour)` and
  // `IS NOT DISTINCT FROM c.vendor` both captured `a`/`c` as tables, which are not
  // in the schema, which skipped the whole statement — the same defect as `SET`,
  // measured on 2026-11-30 in the same pass. It is safe ONLY because this repo
  // schema-qualifies no table anywhere (measured: zero `FROM public.x`); if one
  // ever appears, the statement is SKIPPED rather than falsely failed.
  //
  // ⛔ THE `\b` BEFORE THAT LOOKAHEAD IS LOAD-BEARING AND NOT DECORATION. Without
  // it the engine BACKTRACKS when the lookahead fails and matches a TRUNCATED
  // table name — `FROM devices (` rejects `devices`, retries, and matches
  // `device`, which is not in the schema and so skips the statement. Measured:
  // the un-anchored form took coverage from 609 checked DOWN to 540 while looking
  // like a tightening. `\b` makes the shorter match impossible, because `device`
  // followed by `s` is not a word boundary.
  //
  // The `NOT_A_TABLE_AFTER_REF` filter is the third: `DO UPDATE SET` and
  // `FOR UPDATE SKIP LOCKED` put a KEYWORD where a table goes.
  const refs = [...q.matchAll(/\b(?:FROM|JOIN|INTO|UPDATE)\s+([a-z_][a-z0-9_]*)\b(?!\s*\.)/gi)]
    .map((m) => m[1])
    .filter((t) => !NOT_A_TABLE_AFTER_REF.has(t.toLowerCase()));
  if (refs.length === 0) {
    // Nothing to check against. Overwhelmingly a FRAGMENT: a conflict clause
    // assembled separately from its own `INSERT INTO`, so the target table is
    // not in this literal at all.
    return { problems, skip: { reason: 'no_table_reference', detail: '' } };
  }
  // Any table this file does not know about (a CTE, a temp table, a
  // fragment-supplied name, a set-returning function in FROM position) makes the
  // whole query unverifiable.
  const unknown = [...new Set(refs.filter((t) => !schema.has(t)))];
  if (unknown.length) {
    return { problems, skip: { reason: 'unknown_table', detail: unknown.join(',') } };
  }

  const tables = new Set(refs);
  const aliasOf = collectAliases(q, schema);
  const allowed = new Set();
  for (const t of tables) for (const c of schema.get(t)) allowed.add(c);
  for (const m of q.matchAll(/\bAS\s+([a-z_][a-z0-9_]*)/gi)) allowed.add(m[1]);
  // A subquery alias — `... LIMIT 30 ) recent ORDER BY ...` — and a temp
  // table this query creates for itself (rollups.js's rollup_src).
  for (const m of q.matchAll(/\)\s*([a-z_][a-z0-9_]*)\b/g)) allowed.add(m[1]);
  for (const m of q.matchAll(/CREATE\s+(?:TEMP\s+|TEMPORARY\s+)?TABLE\s+([a-z_][a-z0-9_]*)/gi)) allowed.add(m[1]);

  // ⛔ `EXCLUDED` IS AN ALIAS OF THE INSERT'S TARGET TABLE, not an unknown
  // qualifier — and resolving it is what stops un-skipping the upserts from
  // turning this guard into one that cries wolf. Measured: with `SET`
  // treated as a keyword but `EXCLUDED` left unresolved, the right-hand side
  // of every `DO UPDATE SET` is a reference nothing can place.
  //
  // Worth being exact about WHICH half each change buys, because the two are
  // easy to conflate. `SET` recovers the statement; without it nothing in a
  // `DO UPDATE SET` is read at all. `EXCLUDED` recovers the right-hand side;
  // the LEFT-hand side — `kev_listed = ...` — is a bare identifier and is
  // caught by rule 2 below. Both are mutation-verified in the roadmap note
  // for row 76: an `EXCLUDED.<nonexistent>` injection goes RED here only
  // because of this block.
  const target = (q.match(/\bINSERT\s+INTO\s+([a-z_][a-z0-9_]*)/i) || [])[1];
  if (target && schema.has(target)) {
    // Registered as an alias so the lowercase spelling flows through rule 1
    // and so a bare `excluded` is not read as a column.
    aliasOf.set('excluded', target);
    // ⛔ CASE-INSENSITIVE, because rule 1's regex is lowercase-only and every
    // upsert in this repo spells it `EXCLUDED`. Checking only the lowercase
    // form would be a guard that cannot fire on the real corpus.
    for (const m of q.matchAll(/\bEXCLUDED\s*\.\s*([a-z_][a-z0-9_]*)\b/gi)) {
      const col = m[1];
      if (NOT_A_COLUMN.has(col.toLowerCase())) continue;
      if (!schema.get(target).has(col)) {
        problems.push(`${rel}: EXCLUDED.${col} — ${target} has no such column`);
      }
    }
  }

  // 1. Qualified refs are checked against THEIR OWN table — the strongest
  //    form, because `dca.finished_at` is wrong even when some other table
  //    in the same query happens to have a finished_at.
  for (const m of q.matchAll(/\b([a-z_][a-z0-9_]*)\.([a-z_][a-z0-9_]*)\b/g)) {
    const [, qual, col] = m;
    const table = aliasOf.get(qual) || (schema.has(qual) ? qual : null);
    if (!table) continue;
    if (NOT_A_COLUMN.has(col.toLowerCase())) continue;
    if (!schema.get(table).has(col)) {
      problems.push(`${rel}: ${qual}.${col} — ${table} has no such column`);
    }
  }

  // 2. Bare identifiers must exist somewhere in the referenced tables.
  //    This is the case that actually broke production: `completed_at` was
  //    unqualified. It is also the case that catches the LEFT-hand side of a
  //    `DO UPDATE SET`, which is what twenty upserts never had looked at.
  for (const m of q.matchAll(/(^|[^.\w])([a-z_][a-z0-9_]{2,})\b/g)) {
    const id = m[2];
    const at = m.index + m[1].length;
    if (NOT_A_COLUMN.has(id) || allowed.has(id) || schema.has(id) || aliasOf.has(id)) continue;
    if (/^\s*\(/.test(q.slice(at + id.length))) continue;       // function call
    if (/\bAS\s+$/i.test(q.slice(0, at))) continue;             // its own alias
    problems.push(`${rel}: ${id} — not a column of ${[...tables].join(', ')}`);
  }

  return { problems, skip: null };
}

function scanRepo() {
  const problems = [];
  const checked = [];                      // {file, lit}
  const skipped = [];                      // {file, reason, detail, lit}
  for (const file of walk(REPO)) {
    const rel = relPath(file);
    const src = fs.readFileSync(file, 'utf8');
    for (const lit of src.match(/`[^`]*`/g) || []) {
      if (!/\b(SELECT|INSERT INTO|UPDATE|DELETE FROM)\b/.test(lit)) continue;
      const r = scanStatement(rel, lit);
      problems.push(...r.problems);
      if (r.skip) skipped.push({ file: rel, lit, ...r.skip });
      else checked.push({ file: rel, lit });
    }
  }
  return { problems, checked, skipped };
}

// Scanned once: three test points read the same result, and walking the repo
// three times would make the slowest guard in the suite three times slower.
const scan = scanRepo();

test('every SQL identifier names a column that exists', () => {
  assert.deepEqual(scan.problems, [], '\n  ' + scan.problems.join('\n  ') + '\n');
});

// ── ⛔ THE UPSERT DECISIONS, EXERCISED ON SYNTHETIC STATEMENTS ────────────
// Both halves of the row-76 fix are pinned here rather than by an injection into
// product SQL. An injection proves the guard fires today; these prove it fires
// on an input the repo may not currently contain, and they go RED on the two
// mutations that matter without anybody having to find a live upsert first.
//
// ⛔ THE "NOT SKIPPED" ASSERTION IS THE LOAD-BEARING ONE. A skipped statement
// reports NO problems, so every assertion below it would pass vacuously on the
// pre-fix code — which is exactly how 27 real upserts read as clean for the
// guard's whole life.
const UPSERT_HEAD = 'INSERT INTO devices (id, name, vendor) VALUES ($1, $2, $3)\n'
  + '  ON CONFLICT (id) DO UPDATE SET ';

test('⛔ an upsert conflict clause is read, and both sides of it are checked', () => {
  const scanOne = (clause) => scanStatement('fixture.js', UPSERT_HEAD + clause);

  const good = scanOne('name = EXCLUDED.name, site = EXCLUDED.site');
  assert.equal(good.skip, null,
    'an `ON CONFLICT ... DO UPDATE SET` must not be skipped: `SET` is a keyword, not a '
    + `table. Got skip=${JSON.stringify(good.skip)}`);
  assert.deepEqual(good.problems, [], 'a correct upsert must not be reported');

  // The LEFT-hand side is a bare identifier — the `feed_sync_log.completed_at`
  // shape, inside a clause nothing used to look at.
  const lhs = scanOne('zzz_no_such_column = EXCLUDED.name');
  assert.equal(lhs.skip, null);
  assert.ok(lhs.problems.some((x) => /zzz_no_such_column/.test(x)),
    `the left-hand side of DO UPDATE SET must be checked; got ${JSON.stringify(lhs.problems)}`);

  // The RIGHT-hand side is `EXCLUDED.<col>`, which resolves only because the
  // scanner aliases EXCLUDED onto the INSERT's target table.
  const rhs = scanOne('name = EXCLUDED.zzz_no_such_column');
  assert.equal(rhs.skip, null);
  assert.ok(rhs.problems.some((x) => /EXCLUDED\.zzz_no_such_column/.test(x)),
    'EXCLUDED must resolve to the INSERT target, or a typo on the right-hand side of '
    + `every upsert in the repo goes unseen; got ${JSON.stringify(rhs.problems)}`);

  // ⛔ AND IT MUST NOT CRY WOLF. Resolving EXCLUDED is what keeps the 27
  // previously-skipped statements from each reporting a phantom unknown column
  // the day they were un-skipped — the way a guard gets waived.
  assert.deepEqual(scanOne('site = EXCLUDED.site, name = EXCLUDED.name').problems, []);
  // The lowercase spelling goes through the same alias rather than being read as
  // a column in its own right.
  assert.deepEqual(scanOne('name = excluded.name').problems, []);
  // A column that is real on ANOTHER table is still wrong here.
  assert.ok(scanOne('name = EXCLUDED.bucket_hour').problems.length > 0,
    'EXCLUDED is checked against the target table, not against the whole schema');
});

// ⛔ MEASURED 2026-11-30 ON A CLEAN TREE, AFTER THE `SET`/`EXCLUDED` FIX:
//   609 statements checked, 82 skipped (54 unknown_table, 21 no_table_reference,
//   7 catalog_probe) — 88.1% covered.
// Before the fix, on the same tree: 583 checked, 108 skipped — 84.4%.
const CHECKED_FLOOR = 609;

// ⛔ 0.85 IS DERIVED FROM BOTH SIDES, NOT PICKED. It is the tightest round value
// that (a) FIRES on the defect this commit fixes — 84.4% coverage, which is what
// the `SET` token cost — and (b) still leaves room for ~22 new genuinely
// unverifiable statements before an ordinary CTE query fails somebody's build. A
// floor at the measured 88.1% would fail on the FIRST new CTE, and a guard that
// cries wolf gets waived, which is the failure mode this file's own header names.
const CHECKED_SHARE_FLOOR = 0.85;

test('⛔ the scan reports how much it actually judged, and may not quietly judge less', (t) => {
  // The skipped NAMES are the per-reason tallies plus every distinct unresolvable
  // table name, not 82 statement positions: a position moves whenever anyone
  // edits a file above it, so it would be noise, while the table names are what
  // a reader needs to see a class disappear.
  const byReason = {};
  const unknownNames = new Map();
  for (const s of scan.skipped) {
    byReason[s.reason] = (byReason[s.reason] || 0) + 1;
    if (s.reason !== 'unknown_table') continue;
    for (const d of s.detail.split(',')) unknownNames.set(d, (unknownNames.get(d) || 0) + 1);
  }
  const names = Object.entries(byReason).sort().map(([r, n]) => `${n} ${r}`);
  names.push('unresolvable names: ' + [...unknownNames.entries()].sort()
    .map(([n, c]) => `${n}(${c})`).join(' '));

  assertScanFloor(t, {
    label: 'tests/sqlColumns.test.js',
    unit: 'SQL statement',
    covered: scan.checked.length,
    skipped: scan.skipped.length,
    skippedNames: names,
    minCovered: CHECKED_FLOOR,
    minCoveredShare: CHECKED_SHARE_FLOOR,
    // ⛔ NO SKIP CEILING HERE, DELIBERATELY. A new CTE, temp table or
    // set-returning function is unverifiable BY CONSTRUCTION and arrives with
    // ordinary feature work, so a ceiling would fail builds for correct code and
    // this guard would be waived. The share floor is what notices a class
    // disappearing. `tests/stripOrder.test.js` makes the opposite call, for the
    // opposite reason: there a new unjudgeable stripper is exactly the thing to
    // refuse.
    maxSkipped: null,
    measuredOn: '2026-11-30',
  });
});

// ── the upsert class, named rather than counted ───────────────────────────
// ⛔ WHY A SECOND, NARROWER ASSERTION. A coverage floor notices a class
// disappearing from the TOTAL; it cannot say WHICH class. `ON CONFLICT ... DO
// UPDATE SET` is the class that was invisible for the guard's whole life, on the
// tables where a wrong column costs most, so it is pinned by NAME — the lesson
// `tests/deviceScopeCoverage.test.js` records of a count that could be satisfied
// by six other surfaces going aware while the named ones regressed.
//
// ⛔ THE LIST IS DERIVED FROM THE REPO, NOT TYPED OUT. A frozen list of 20
// filenames would go stale the first time somebody adds an upsert — the floor
// would still pass while the new one went unchecked. What is frozen is the
// RESIDUAL: the files whose upsert this scanner structurally cannot reach.
const UPSERT_RE = /DO\s+UPDATE\s+SET/i;

// ⛔ NAMED RESIDUALS WITH A REASON EACH, never a silent skip. Both reasons are
// structural, not accidental — neither is fixable by a keyword list.
const UPSERT_UNREACHABLE = Object.freeze({
  'lib/engines/dashboardSnapshot.js':
    'its conflict clause is a separate template literal composed onto '
    + 'SNAPSHOT_INSERT_HEAD, so the fragment carries no INSERT target to check '
    + 'against — reaching it needs fragment composition, not a parser tweak',
  'lib/syslog/indicatorStore.js':
    'same shape: HIT_CONFLICT_SQL is its own literal. tests/indicatorStore.test.js '
    + 'validates those column names directly against lib/schema.sql, and says so '
    + 'in its own header',
  'lib/feeds/osHub.js':
    'its INSERT selects `FROM unnest($1::text[], ...)`, a set-returning function '
    + 'that is correctly not a table; the statement is skipped as unverifiable for '
    + 'that reason rather than for the conflict clause',
  'lib/engines/workOwnershipData.js':
    'same shape as osHub above — its INSERT selects `FROM unnest($1::text[]) AS k` '
    + 'so there is no table to resolve the target against. The unnest form is '
    + 'right here (bulk assignment is the feature, and the alternative is a '
    + 'dynamically built placeholder list), so the residual is named rather than '
    + 'engineered away. tests/workOwnership.test.js validates every column that '
    + 'statement names directly against lib/schema.sql, the way '
    + 'tests/indicatorStore.test.js does for its own unreachable upsert',
});

test('⛔ every ON CONFLICT ... DO UPDATE SET in the repo is checked, or named', () => {
  const carry = new Set();
  const reached = new Set();
  for (const file of walk(REPO)) {
    const rel = relPath(file);
    const src = fs.readFileSync(file, 'utf8');
    for (const lit of src.match(/`[^`]*`/g) || []) if (UPSERT_RE.test(lit)) carry.add(rel);
  }
  for (const c of scan.checked) if (UPSERT_RE.test(c.lit)) reached.add(c.file);

  // ⛔ A discovery that found nothing would make every assertion below
  // vacuously true, which is the defect this whole test point is about.
  assert.ok(carry.size >= 23,
    `expected the repo's upsert statements, found ${carry.size} files carrying one`);

  const unreached = [...carry].filter((f) => !reached.has(f) && !UPSERT_UNREACHABLE[f]).sort();
  assert.deepEqual(unreached, [],
    'these files hold an `ON CONFLICT ... DO UPDATE SET` that this guard does not check. '
    + 'For the whole of its life that was EVERY upsert in the repo, including the CVE '
    + 'assessment path. Find what made the statement unverifiable; if it is structural, '
    + 'add it to UPSERT_UNREACHABLE with the reason:\n  ' + unreached.join('\n  '));

  // ⛔ AND A RESIDUAL THAT IS NO LONGER NEEDED IS REMOVED. A stale exemption
  // makes coverage look narrower than it is and hides the next real one.
  const stale = Object.keys(UPSERT_UNREACHABLE).filter((f) => reached.has(f) || !carry.has(f)).sort();
  assert.deepEqual(stale, [],
    'no longer unreachable (or no longer carry an upsert) — drop them from '
    + `UPSERT_UNREACHABLE:\n  ${stale.join('\n  ')}`);
});
