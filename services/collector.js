// services/collector.js
// SecVault-Collector — syslog listener (Phase 8a, added 2026-09-08).
//
// CommonJS ONLY — NSSM launches this as plain `node services\collector.js`,
// not through Next.js's bundler.
//
// Replaces ManageEngine Firewall Analyzer on this same host. Measured live
// load before FWA was removed: ~1,083 datagrams/sec sustained (~93M/day) from
// 27 devices.
//
// ── DURABILITY: spool to disk BEFORE the database ─────────────────────────
// CLAUDE.md's Reliability Rules require "durable write-to-disk before DB
// insert, replay on restart" for exactly this component. The cycle is:
//
//   datagram -> in-memory buffer
//   every FLUSH_MS: buffer -> spool file (fsync'd, .ready) -> parse ->
//                   batch INSERT -> only then delete the spool file
//   on startup:     any quarantined .failed files are re-armed to .ready, and
//                   every leftover .ready file is drained by the ordinary
//                   flush cycle — there is no separate replay path, because
//                   two paths over one directory duplicated events
//
// The spool file is deleted ONLY after a successful insert. A crash between
// write and insert costs a duplicate replay, never a lost event — and for
// firewall logs, losing evidence is far worse than storing it twice.
//
// ⛔ WHAT THIS SERVICE MUST NEVER DO: pretend it kept up. If the buffer
// overflows, `dropped` is counted and reported, because a collector that
// silently loses datagrams under load looks exactly like a quiet network.
// That is the same failed-read-as-a-fact rule as hit_count, applied to
// ingest.

'use strict';

const dgram = require('dgram');
const net = require('net');
const fs = require('fs');
const path = require('path');

// --- .env.local loader (same reasoning as engine-worker.js) ----------------
function loadEnvLocal() {
  const envPath = path.join(__dirname, '..', '.env.local');
  try {
    const content = fs.readFileSync(envPath, 'utf8');
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const eq = line.indexOf('=');
      if (eq === -1) continue;
      const key = line.slice(0, eq).trim();
      let value = line.slice(eq + 1).trim();
      if ((value.startsWith('"') && value.endsWith('"')) ||
          (value.startsWith("'") && value.endsWith("'"))) {
        value = value.slice(1, -1);
      } else {
        // ⛔ Strip an UNQUOTED trailing comment. .env.local.example documents
        // most settings on their own line, but one used an inline '# ...' and
        // the whole comment was read AS the value: SYSLOG_ARCHIVE_DIR became
        // '# blank = <install dir>\\archive', which is truthy, so the sane
        // default never engaged and every archive write failed with ENOENT --
        // silently, every 2 seconds, while ~89% of raw lines exist NOWHERE
        // else because SYSLOG_RAW_MESSAGE=security drops them from the DB.
        // Fixing only the one line would leave the trap armed for the next
        // setting someone documents inline.
        const hash = value.indexOf('#');
        if (hash !== -1) value = value.slice(0, hash).trim();
      }
      if (!(key in process.env)) process.env[key] = value;
    }
  } catch (err) {
    if (err.code !== 'ENOENT') {
      console.error(`[collector] could not read .env.local: ${err.message}`);
    }
  }
}
loadEnvLocal();

const { pool } = require('../lib/db');
const { parseSyslogLine } = require('../lib/syslog/syslogParser');
const { parseVendorPayload } = require('../lib/syslog/vendorParsers');
const { buildEvent } = require('../lib/syslog/eventShape');
const { buildDeviceMap } = require('../lib/syslog/deviceMap');
const archive = require('../lib/syslog/archive');
const spoolFile = require('../lib/syslog/spoolFile');
const {
  bindTracker, awaitBind: awaitBindRaw, listenerVerdict, fmtListener, fmtListenerError,
} = require('../lib/syslog/listenerState');
// How long a listener gets to say whether it bound, and how often an unbound
// one is retried. Both are constants rather than env vars: they are not a
// tuning surface, and a deployment that could set the bind timeout to zero
// could switch the check off without meaning to.
const BIND_TIMEOUT_MS = 10000;
const LISTENER_RETRY_MS = 60000;
const awaitBind = (ready, protocol, port) => awaitBindRaw(ready, protocol, port, BIND_TIMEOUT_MS);
const store = require('../lib/syslog/eventStore');
const { parsePortList } = require('../lib/syslog/collectorConfig');
const {
  buildIndicatorIndex,
  matchEvent,
  aggregateHits,
} = require('../lib/syslog/indicatorMatch');
const { loadIndicatorRows, persistHits } = require('../lib/syslog/indicatorStore');
const {
  runRollupMaintenance, trimDetailRollups, trimIngestStats, refreshThreatRollup,
} = require('../lib/syslog/rollups');

// --- configuration ---------------------------------------------------------
function intEnv(name, def, min, max) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return def;
  const n = Number(raw);
  if (!Number.isFinite(n)) {
    console.warn(`[collector] ${name}="${raw}" is not a number - using ${def}`);
    return def;
  }
  const t = Math.trunc(n);
  if ((min !== undefined && t < min) || (max !== undefined && t > max)) {
    console.warn(`[collector] ${name}=${t} out of range - using ${def}`);
    return def;
  }
  return t;
}

// A LIST, not a single port. Firewall Analyzer listened on 514 AND 1514 and
// most of this fleet was configured to 1514; binding only 514 left the
// collector receiving ~7.5/sec where FWA had seen ~1,373/sec, with no error
// anywhere -- the OS discards datagrams sent to an unbound UDP port silently.
const UDP_PORTS = parsePortList(process.env.SYSLOG_UDP_PORT, [514, 1514]);
const TCP_PORTS = parsePortList(process.env.SYSLOG_TCP_PORT, [514, 1514]);
const FLUSH_MS      = intEnv('SYSLOG_FLUSH_MS', 2000, 250, 60000);
// ⛔ 400k, not 200k, and the arithmetic matters. Measured 2026-09-12: ingest runs
// ~1,000 datagrams/sec, so 200k was 200 SECONDS of headroom — against a wide rollup
// sweep measured at 199-501 seconds. The buffer was guaranteed to overflow, twice,
// and did: 324,875 datagrams dropped.
//
// Cost, measured rather than guessed: the average raw line is 749 bytes, so 400k
// items is ~300 MB of strings and ~480 MB with JS object overhead — and only when
// actually full. The server has 16 GB with 7.9 GB free (PostgreSQL holds 9.5 GB) and
// the collector idles at ~109 MB. ⛔ Do not raise this much further without
// re-measuring free RAM: PostgreSQL grows as partitions do, and an OOM kill of the
// collector loses the in-memory buffer entirely — strictly worse than a bounded drop.
//
// ⛔ THIS IS A SAFETY MARGIN, NOT THE FIX. The fix is deferWideSweep() below.
const MAX_BUFFER    = intEnv('SYSLOG_MAX_BUFFER', 400000, 1000, 5000000);
// 30, not 7. Dropping the raw line for ordinary allowed traffic (see
// SYSLOG_RAW_MESSAGE below) took the row from 1,122 bytes to 367, which is
// what makes a 30-day window affordable: ~37 GB/day, ~1.1 TB for 30 days.
const RETENTION_DAYS = intEnv('SYSLOG_RETENTION_DAYS', 30, 1, 3650);
// The DETAIL rollups (per-host / per-application / blocked-destination) are
// keyed on high-cardinality values, so unlike the two PERMANENT rollups they
// are bounded by time. Deliberately LONGER than the raw retention: the whole
// point of a rollup is to still answer "who was the top talker last month"
// after the raw events behind it have been dropped.
const DETAIL_RETENTION_DAYS = intEnv('SYSLOG_DETAIL_RETENTION_DAYS', 30, 1, 3650);

// Compressed raw-log archive -- the storage model Firewall Analyzer used.
// Measured on this fleet: the raw text compresses 10.8x, so the 90 GB/day of
// `message` the database stores UNCOMPRESSED becomes ~8.4 GB/day here.
// ⛔ Default ON. An archive nobody enabled is not an archive.
const ARCHIVE_ENABLED = String(process.env.SYSLOG_ARCHIVE_ENABLED || 'true').toLowerCase() !== 'false';
const ARCHIVE_DIR = process.env.SYSLOG_ARCHIVE_DIR || path.join(__dirname, '..', 'archive');
const ARCHIVE_RETENTION_DAYS = intEnv('SYSLOG_ARCHIVE_RETENTION_DAYS', 60, 1, 3650);
// Log the archive ratio roughly every GB of raw text, not every flush.
const ARCHIVE_LOG_EVERY_BYTES = 1e9;

// How much of the raw line the DATABASE keeps. The archive above keeps every
// line regardless; this only decides what stays searchable in SQL.
//   all | security (default) | none  -- see shouldKeepRawMessage().
// ⛔ Only meaningful while the archive is running. With the archive disabled
// AND this set to none, a line nothing could parse would exist nowhere.
const RAW_MESSAGE_MODE = String(process.env.SYSLOG_RAW_MESSAGE || 'security').toLowerCase();
const SPOOL_DIR     = process.env.SYSLOG_SPOOL_DIR || path.join(__dirname, '..', 'spool');
// ⛔ HOW LONG we keep retrying a spool file the database refused — a DURATION,
// not a number of attempts. It was 5 attempts, and because drainBacklog() runs
// once per 2-second flush, "5 attempts" was a TEN-SECOND budget: a ten-second
// database blip quarantined the file as `.failed`, and nothing in this process
// ever read a `.failed` file again. At ~1,300 events/sec a spool file holds
// ~2,600 events, so a one-minute outage permanently stranded ~78,000 events
// that had been written durably, exactly as designed, and then never inserted.
// "Kept for retry" with a ten-second retry budget is just a slower kind of
// loss. Quarantine now needs BOTH a real number of attempts AND this much
// elapsed time, and rearmFailedSpool() puts quarantined files back in the
// queue on every start.
const SPOOL_RETRY_MINUTES = intEnv('SYSLOG_SPOOL_RETRY_MINUTES', 30, 1, 10080);

// Rollup tiers. See lib/syslog/rollups.js for why this is tiered rather than
// LogVault's single 24h-every-5-minutes window: at ~1,400 events/sec that
// design would re-aggregate ~93M rows 288 times a day.
// ⛔ 1, not 3. sweepWindow() adds an hour, so this is already a 2-hour pass
// every SYSLOG_ROLLUP_INTERVAL_MINUTES. At 3 it was a 4-hour pass taking
// 233-262s against a 300s cycle on the live fleet -- about to overrun it.
//
// This is NOT the same trade-off as shrinking the wide lookback, which would
// lose late events permanently. The RECENT tier's only job is keeping the
// newest buckets fresh for the dashboards; every hour is still rebuilt by the
// sliced wide sweep, so nothing is dropped by narrowing this one.
const ROLLUP_RECENT_HOURS   = intEnv('SYSLOG_ROLLUP_RECENT_HOURS', 1, 1, 48);
const ROLLUP_LOOKBACK_HOURS = intEnv('SYSLOG_ROLLUP_LOOKBACK_HOURS', 24, 2, 168);

// ⛔ INGEST WINS OVER AGGREGATION. A dropped datagram is gone forever; a deferred
// rollup is not — the wide sweep exists precisely to re-aggregate a 24h window and
// pick up whatever landed late, so running it five minutes from now costs nothing.
//
// Root cause it fixes, measured 2026-09-12: the wide sweep runs IN THIS PROCESS and
// took 199-501 seconds (one slice reported `build 131,218ms`), saturating the same E:
// volume the partitions and the spool live on. The flush immediately before each
// overflow reported batch_ms of 290,208 and 228,298 while storing barely 2,000 rows
// — it was starved, not busy. So the collector must not START a multi-minute sweep
// while it is already holding a meaningful share of its buffer.
//
// Only the WIDE tier is gated. The recent pass measures 17-31s, which fits inside the
// headroom; gating it too would stall aggregation for no benefit.
const ROLLUP_DEFER_AT_FRACTION = 0.25;

// ⛔ AND IT MUST NOT DEFER FOREVER. rollups.js’s header records the LogVault incident
// where a skipped wide sweep left buckets permanently under-counted with no error
// anywhere. So after this many consecutive defers the sweep RUNS regardless, and says
// loudly that it is doing so. A silently-never-running sweep is the worse failure.
const ROLLUP_MAX_CONSECUTIVE_DEFERS = 4;
const ROLLUP_INTERVAL_MIN   = intEnv('SYSLOG_ROLLUP_INTERVAL_MINUTES', 5, 1, 60);

// --- state -----------------------------------------------------------------
let buffer = [];
let dropped = 0;          // datagrams refused because the buffer was full
let received = 0;
let flushing = false;
let shuttingDown = false;
let deviceByIp = new Map();   // source_ip -> device_id, refreshed periodically

// The indicator watchlist, refreshed on the same cadence as the device map.
// ⛔ `indicatorsLoadedAt` IS NOT DECORATION. An empty index has TWO causes --
// nobody has added an indicator, or we have never managed to read the list --
// and they are opposite facts: the first is a fleet with nothing to hunt for,
// the second is a feature that is silently off. NULL means never loaded.
// .ai-codex/indicator-watchlist-proposal.md requires the Phase 3 surface to
// report these apart; this is where the distinction is kept.
//
// ⛔ AND FOR ITS WHOLE LIFE THAT LAST SENTENCE WAS FALSE (roadmap row 86c,
// fixed v2.244.4). This variable reached LOG LINES and nothing else -- no
// reader existed anywhere in services/, lib/, app/ or components/ -- so the
// Phase 3 surface could not report the two apart, whatever this comment said.
// A collector that starts while the database is unreachable leaves the index
// empty, skips the per-event hook entirely, and `/indicators` goes on saying
// "N armed" while nothing is matched at ingest. `recordIndicatorState` below
// is the durable half, read by lib/engines/indicatorWatchlistData.js.
let indicatorIndex = buildIndicatorIndex([]);
let indicatorsLoadedAt = null;
// The last state written, so a row is recorded on TRANSITION rather than on
// every 5-minute refresh. `null` until the first write.
let indicatorStateWritten = null;
let spoolCorrupt = 0;     // spool records skipped for an unreadable timestamp
// ⛔ AN UNREADABLE SPOOL DIRECTORY USED TO READ AS AN EMPTY ONE. Three
// separate readdir calls swallowed their error and returned a value meaning
// "nothing there" — `drainBacklog` empty totals, `rearmFailedSpool` 0, and
// `countReadyFiles`/`countFailedFiles` 0 — with no log line anywhere. Because
// `syslog_ingest_stats.spool_backlog` is `INTEGER NOT NULL DEFAULT 0` there is
// no NULL to mean "unknown" either, so a permission change or a remounted
// volume was recorded as a CONFIRMED empty backlog while the whole retry
// mechanism was dead: the failed-read-as-a-fact rule, in the collector's only
// durable health record.
//
// ⛔ The loud path does not cover this. `writeSpool`'s `ensureSpoolDir()`
// throws, but only on a cycle that actually has a batch to write — and
// `drainBacklog` is called UNCONDITIONALLY precisely because "the backlog is
// exactly the state where live traffic may have stopped", which is the quiet
// case the silent catch defeats.
//
// Counted and reported rather than thrown: a spool directory that cannot be
// listed must not take down a collector that is still receiving and still
// writing, but it must never again look like a clean, empty queue.
let spoolUnreadable = 0;
// Last-reported values for the rewrite counters, so the line below prints only
// when one of them actually moves.
let lastTruncated = 0;
let lastNulStripped = 0;
let lastSpoolCorrupt = 0;

function noteSpoolUnreadable(where, err) {
  spoolUnreadable += 1;
  // Rate-limited to the first occurrence and then every 100th, because this
  // runs every flush: a condition that persists must not bury the log it is
  // trying to appear in.
  if (spoolUnreadable === 1 || spoolUnreadable % 100 === 0) {
    log(
      `ERROR spool directory could not be listed in ${where} (${spoolUnreadable}x): ` +
      `${err && err.message ? err.message : err}. Stranded spool files are NOT being ` +
      'retried and the reported backlog is NOT a measurement.'
    );
  }
}

function log(msg) {
  console.log(`[${new Date().toISOString()}] [collector] ${msg}`);
}

// --- device resolution -----------------------------------------------------
// ⛔ An unmatched sender stores device_id NULL. It is NOT dropped and NOT
// guessed: a firewall we do not manage still produces evidence, and silently
// discarding it would make the fleet look quieter than it is.
async function refreshDeviceMap() {
  try {
    // ⛔ BOTH queries, or NEITHER. A partial refresh — one succeeding, one
    // failing — would install a half-map, and every address in the missing half
    // would start filing its events as unattributed. That is worse than keeping
    // a slightly stale complete map, which is the failure mode this function
    // was already written to prefer.
    const [devices, aliases] = await Promise.all([
      // \u26d4 smc_host IS INCLUDED, AND IT IS WHY THE COLLISION GUARD BELOW
      // EXISTS. A Forcepoint device has NO mgmt_ip -- it is reached through the
      // SMC -- so without smc_host its syslog could never be attributed to it
      // at all. Measured on the six-vendor mock fleet: 637 Forcepoint events,
      // every one stored with device_id NULL.
      pool.query('SELECT id, mgmt_ip, snmp_host, smc_host FROM devices WHERE active = true'),
      // Additional syslog source addresses for a managed device — HA passive
      // peers, mainly. See lib/engines/deviceDiscovery.js: on this fleet 5 of 8
      // unmatched senders were peers of devices SecVault already had.
      pool.query(
        `SELECT s.device_id AS id, host(s.source_ip) AS ip
           FROM device_syslog_sources s
           JOIN devices d ON d.id = s.device_id AND d.active = true`
      ),
    ]);
    // The resolution itself lives in lib/syslog/deviceMap.js so it can be
    // unit-tested; this file starts listeners on require and cannot be.
    // \u26d4 An address claimed by more than one device is left OUT of the map
    // and the events stay unattributed, rather than being filed under an
    // arbitrary one of them. See that module's header for why.
    const { map, ambiguous } = buildDeviceMap(devices.rows, aliases.rows);
    if (ambiguous.length > 0) {
      // Counted and logged, never silent: an operator needs to know WHY a
      // device's events are unattributed, and that a device_syslog_sources row
      // naming the real sender is the fix.
      log(`device map: ${ambiguous.length} address(es) claimed by more than one device `
        + `(${ambiguous.slice(0, 3).map((a) => a.ip).join(', ')}${ambiguous.length > 3 ? ', ...' : ''}) `
        + '— left unattributed rather than guessed; add a device_syslog_sources row to resolve');
    }
    deviceByIp = map;
  } catch (err) {
    // Keep the previous map rather than blanking it: a transient DB blip must
    // not turn every event into an unattributed one.
    log(`WARN device map refresh failed, keeping previous (${deviceByIp.size} entries): ${err.message}`);
  }
}

// Sibling of refreshDeviceMap, and it follows the same rule for the same
// reason: a FAILED refresh KEEPS THE PREVIOUS LIST rather than blanking it.
// ⛔ loadIndicatorRows THROWS on a read failure and never returns [] -- an
// empty array here is an INSTRUCTION to match nothing, so a transient blip
// resolving to [] would switch the watchlist off with every signal still
// green. That is the ldapRoles.loadMappings lesson; the throw is what lets
// this function tell the two apart.
/**
 * Record whether the watchlist is actually armed, durably.
 *
 * ⛔ A LOG LINE IS NOT A HEALTH SIGNAL — the same argument that produced
 * `syslog_listener_state`, applied to the same blind spot one table over.
 *
 * ⛔ `armed` STAYS NULL UNTIL A LOAD SUCCEEDS. Writing 0 would assert "the
 * watchlist is empty", which is a fabricated measurement of precisely the thing
 * in doubt, and it is the reading an operator would act on.
 *
 * ⛔ ON TRANSITION ONLY. The refresh runs every 5 minutes; a row per run is
 * ~105,000 rows a year of identical facts. Staleness is derived at read time.
 *
 * ⛔ NEVER THROWS. Failing to record must not stop the collector matching;
 * that would turn an accounting problem into the outage it exists to report.
 */
async function recordIndicatorState(state, detail) {
  if (state === indicatorStateWritten) return;
  try {
    await pool.query(
      `INSERT INTO syslog_indicator_state (state, armed, rejected, duplicates, loaded_at, detail)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        state,
        // ⛔ NULL, never 0, while nothing has ever loaded.
        indicatorsLoadedAt ? indicatorIndex.size : null,
        indicatorsLoadedAt ? (indicatorIndex.rejected || 0) : null,
        indicatorsLoadedAt ? (indicatorIndex.duplicates || 0) : null,
        indicatorsLoadedAt,
        detail || null,
      ]
    );
    indicatorStateWritten = state;
  } catch (err) {
    log(`WARN could not record indicator watchlist state: ${err.message}`);
  }
}

async function refreshIndicators() {
  try {
    const rows = await loadIndicatorRows(pool, new Date());
    const next = buildIndicatorIndex(rows);
    // ⛔ A ROW THE INDEX COULD NOT USE IS AN INDICATOR THE OPERATOR BELIEVES
    // IS ARMED AND IS NOT -- an unknown type, or a value that would not
    // normalise. Never silent.
    //
    // ⛔ REJECTED AND DUPLICATE ARE REPORTED SEPARATELY, AND AN EARLIER DRAFT
    // HERE COLLAPSED THEM INTO `rows.length - size`. That attributes a HARMLESS
    // collision -- two spellings of one indicator, `evil.com` and `.EVIL.COM.`
    // -- to a rejection, and sends an operator hunting a curation error that
    // does not exist. Two facts, two first steps: fix the row, or remove the
    // duplicate. The same call capacityForecast.js makes between
    // `bytes_not_summable` and `no_log_coverage`.
    //
    // ⛔ AND THE THREE RECONCILE EXACTLY (size + rejected + duplicates ===
    // rows.length), which is what makes this disclosure CHECKABLE rather than
    // merely present -- a count that cannot be reconciled is a number nobody
    // can act on.
    if (next.rejected > 0) {
      log(`WARN indicator watchlist: ${next.rejected} of ${rows.length} row(s) REJECTED and NOT armed `
        + '(unreadable value or unknown type) - they will never match anything');
    }
    if (next.duplicates > 0) {
      log(`indicator watchlist: ${next.duplicates} row(s) are duplicate spellings of an already-armed `
        + 'indicator - harmless, but one of each pair is doing nothing');
    }
    const accounted = next.size + next.rejected + next.duplicates;
    if (accounted !== rows.length) {
      log(`WARN indicator watchlist: ${rows.length} row(s) read but ${accounted} accounted for `
        + `(${next.size} armed + ${next.rejected} rejected + ${next.duplicates} duplicate) `
        + '- the index is not reporting what it did with every row');
    }
    const firstEver = !indicatorsLoadedAt;
    indicatorIndex = next;
    indicatorsLoadedAt = new Date();
    await recordIndicatorState('loaded', firstEver ? 'startup' : 'recovered');
  } catch (err) {
    log('WARN indicator watchlist refresh failed, keeping previous '
      + `(${indicatorIndex.size} armed, last loaded `
      + `${indicatorsLoadedAt ? indicatorsLoadedAt.toISOString() : 'NEVER'}): ${err.message}`);
    // ⛔ TWO STATES, NOT ONE. "We have never read the list" and "we read it
    // once and this refresh failed" send an operator to different places: the
    // first means nothing is being matched at all, the second means matching
    // continues against a list that may be out of date. Collapsing them would
    // reproduce the defect this table exists to close.
    await recordIndicatorState(
      indicatorsLoadedAt ? 'refresh_failed' : 'never_loaded',
      err.message
    );
  }
}

// --- ingest ----------------------------------------------------------------
function accept(line, sourceIp) {
  received += 1;
  if (buffer.length >= MAX_BUFFER) {
    dropped += 1;
    return;
  }
  buffer.push({ line, sourceIp, receivedAt: new Date() });
}

// ⛔ The parsed-line -> stored-event mapping lives in lib/syslog/eventShape.js,
// NOT here. It used to be inline, and because this file starts listeners on
// require it could not be unit-tested -- so when eight new fields were added
// on 2026-09-08 the parser and the store were both updated and this hop was
// not. 360,025 events were stored with every new column silently NULL, which
// is indistinguishable from "the devices never sent it". Keep it importable.
function toEvent(raw) {
  const frame = parseSyslogLine(raw.line, raw.receivedAt);
  const payload = parseVendorPayload(frame.message);
  return buildEvent(raw, frame, payload, deviceByIp.get(raw.sourceIp) || null, RAW_MESSAGE_MODE);
}

// --- spool -----------------------------------------------------------------
function ensureSpoolDir() {
  fs.mkdirSync(SPOOL_DIR, { recursive: true });
}

// Written as .tmp then renamed to .ready, so a crash mid-write can never leave
// a half-line that the replay would treat as a real event. rename() is atomic.
//
// ⛔ THE BYTES AND THE RETRY DECISION LIVE IN lib/syslog/spoolFile.js, NOT
// HERE. This file binds sockets at module load, so nothing in it can be
// required by a test and every guard it carries is asserted against its SOURCE
// TEXT — which this repo has twice watched pass over an inverted guard. The
// spool file is the one place where a wrong decision destroys evidence held
// nowhere else, so its contract is exercised for real against a temp directory
// in tests/spoolFile.test.js and this stays a wrapper.
function writeSpool(records) {
  // Self-heal a spool directory that vanished after startup (a removed or
  // remounted volume); without this every subsequent flush fails identically.
  ensureSpoolDir();
  return spoolFile.writeSpoolFile(SPOOL_DIR, records);
}

function readSpool(file) {
  const { records, corrupt } = spoolFile.parseRecords(fs.readFileSync(file, 'utf8'));
  spoolCorrupt += corrupt;
  return records;
}

async function processSpoolFile(file) {
  const records = readSpool(file);
  if (records.length === 0) { fs.unlinkSync(file); return { stored: 0, parsed: 0 }; }

  // ⛔ Archive BEFORE the insert, and never let it block the insert. The
  // spool file is still on disk at this point, so a crash here costs a
  // replay (and at worst a duplicated archive member), never a lost line.
  // ⛔ An archive failure is a WARNING, not an abort: the database is the
  // primary store and ingest must survive a full disk on the archive volume.
  // ⛔ Filed under each record's OWN receivedAt, never `new Date()`. The day
  // file must line up with the daily PARTITION the same records go into, and
  // two entirely routine paths break that if the insert time is used instead:
  // a spool file replayed after an outage or a deploy, and every flush that
  // crosses UTC midnight. This archive is the only copy of the raw line for
  // the ~89% of traffic SYSLOG_RAW_MESSAGE=security drops from the database,
  // so a `zgrep` of the right day would silently come back short.
  //
  // ⛔ AND A REPLAY APPENDS ONLY WHAT IS NOT ALREADY THERE. Every record this
  // pass archives successfully is marked in the spool file itself, so a file
  // stranded by a database outage — retried every 2s for the full 30-minute
  // budget, ~900 times — contributes exactly ONE gzip member rather than ~900.
  // The mark is written only after a SUCCESSFUL append, so the failure
  // direction is a duplicate, never a gap.
  let archivedNow = false;
  if (ARCHIVE_ENABLED) {
    const fresh = records.filter((r) => r.archived !== true);
    if (fresh.length === 0) {
      archivedNow = true;        // nothing new to append; they are already in
    } else {
      const a = archive.appendRecords(ARCHIVE_DIR, fresh);
      if (!a.ok) {
        archiveFailures += 1;
        log(`WARN archive append failed (${archiveFailures} so far): ${a.error}`);
      } else {
        archivedNow = true;
        archiveRaw += a.bytesRaw;
        archiveGz += a.bytesCompressed;
      }
    }
  }

  const events = records.map(toEvent);
  const { stored, failedChunks, failedIndexes } = await store.insertEvents(pool, events);

  // ── Indicator watchlist ────────────────────────────────────────────────
  // ⛔ AFTER the insert, and only over the records the insert CONFIRMED. A
  // hit row is PERMANENT and the event it describes is not, so a hit for a
  // record that never landed would outlive the only thing that could
  // corroborate it. `failedIndexes` exists for exactly this attribution.
  //
  // ⛔ IT IS AN ARRAY, NOT A SET. An earlier draft of this hook called
  // `.has()` on it (always false -- every record would have been matched,
  // including the failed ones), and `.includes()` per event would be O(n²) on
  // a 400k batch.
  //
  // ⛔ WRAPPED, AND THE ASYMMETRY IS THE REASON. A throw here would escape
  // before the spool lifecycle below, so the file would be replayed and every
  // event in it RE-INSERTED -- the primary key is (received_at, id) with id
  // BIGSERIAL, so nothing dedupes them. Losing one hit row costs an
  // observation that the next occurrence or a retro sweep can recover;
  // duplicating a batch corrupts every count derived from it. Never let a
  // watchlist fault reach the ingest path's own durability.
  if (!indicatorIndex.isEmpty()) {
    try {
      const skip = failedIndexes.length ? new Set(failedIndexes) : null;
      const raw = [];
      let matchErrors = 0;
      for (let i = 0; i < events.length; i += 1) {
        if (skip && skip.has(i)) continue;
        // ⛔ THE try IS PER RECORD, NOT PER BATCH. An outer try around the whole
        // loop means ONE hostile record costs the hits of every other record in
        // the flush — up to SYSLOG_MAX_BUFFER of them — behind a single log
        // line, and `syslog_ingest_stats` has no indicator column to record it
        // in. Phase 1's matcher cannot throw (its contract says so and its
        // tests exercise it); the inexact matchers are where a throw becomes
        // plausible, so one bad record must cost one record.
        try {
          const hits = matchEvent(events[i], indicatorIndex);
          for (let h = 0; h < hits.length; h += 1) raw.push(hits[h]);
        } catch (_) {
          matchErrors += 1;
        }
      }
      if (matchErrors > 0) {
        log(`WARN indicator watchlist: ${matchErrors} event(s) threw during matching `
          + '- those events were NOT checked against the watchlist');
      }
      if (raw.length > 0) {
        const { rows, undatable } = aggregateHits(raw);
        // ⛔ DROPPED, NOT DATED. A hit whose timestamp is unreadable cannot be
        // filed under a guessed day, and it must not vanish quietly either.
        if (undatable > 0) {
          log(`WARN indicator watchlist: ${undatable} hit(s) had no readable timestamp `
            + '- DROPPED rather than dated');
        }
        if (rows.length > 0) {
          const {
            written, reattributed, rejected, rejectedConstraints,
          } = await persistHits(pool, rows);
          log(`indicator watchlist: ${written} hit row(s) from ${raw.length} match(es)`);
          // ⛔ BOTH OF THESE ARE A RACE WITH A DELETE, NOT A FAULT IN THE
          // MATCHER, AND NEITHER MAY BE SILENT. The device map refreshes every
          // 5 minutes and the indicator index on the same tick, so for up to
          // one tick after a device or an indicator is deleted this process is
          // still attributing events to an id the database no longer has. The
          // store re-drives such a chunk row by row rather than losing the
          // whole flush's hits to one stale id.
          //
          // `reattributed` landed with device_id NULL, which is the SAME
          // representation deviceDeletion.js's fold already chose for every one
          // of that firewall's historical hits -- not a guessed attribution.
          // `rejected` did not land at all and the constraint names say why.
          if (reattributed > 0) {
            log(`indicator watchlist: ${reattributed} hit row(s) named a device that no longer `
              + 'exists - recorded as UNATTRIBUTED (device_id NULL), matching how a deleted '
              + "firewall's existing hits are already filed");
          }
          if (rejected > 0) {
            log(`WARN indicator watchlist: ${rejected} hit row(s) REJECTED and NOT recorded `
              + `(${rejectedConstraints.join(', ')}) - most likely an indicator deleted since `
              + 'the last watchlist refresh');
          }
        }
      }
    } catch (err) {
      log(`WARN indicator watchlist match/persist failed for this batch: ${err.message}`);
    }
  }

  if (failedChunks === 0) {
    fs.unlinkSync(file);          // ONLY on full success
  } else {
    // ⛔ KEEP ONLY WHAT IS STILL OWED. The committed chunks are in the database;
    // replaying them inserts them AGAIN, and the primary key is
    // (received_at, id) with id BIGSERIAL, so nothing dedupes them. Before this
    // the whole file went round again every flush until the retry budget
    // expired — roadmap row 34.
    const plan = spoolFile.planRetry(records, failedIndexes, { archivedNow });
    let kept = records.length;
    if (plan.rewrite && plan.remaining.length > 0) {
      try {
        spoolFile.rewriteSpoolFile(file, plan.remaining);
        kept = plan.remaining.length;
      } catch (err) {
        // ⛔ The ORIGINAL file is untouched by a failed rewrite (write-then-
        // rename), so this degrades to replaying all of it — the behaviour
        // that existed before — rather than risking a truncated one.
        log(`WARN could not rewrite ${path.basename(file)}: ${err.message} - keeping all ${records.length} record(s)`);
      }
    }
    log(
      `WARN ${path.basename(file)} kept for replay - ${failedChunks} chunk(s) failed, ` +
      `${stored} record(s) committed, ${kept} still owed` +
      (plan.reason === 'unattributable' ? ' (chunk attribution unavailable - whole file retried)' : '')
    );
  }
  return {
    stored,
    parsed: events.filter((e) => e.vendor !== null).length,
    unknownVendor: events.filter((e) => e.vendor === null).length,
    unknownSource: events.filter((e) => e.deviceId === null).length,
  };
}

// ⛔ THERE IS NO SEPARATE STARTUP REPLAY, AND THAT IS THE FIX.
//
// replayBacklog() used to iterate the .ready files once at startup, launched
// fire-and-forget so the listeners could bind first. Its comment claimed it
// "shares the flush cycle's `flushing` mutex". It did not — it never read or
// set `flushing`, so two seconds later the first flush fired, drainBacklog()
// scanned the SAME directory, and both called processSpoolFile() on the same
// file. Every event in it was INSERTed twice (syslog_events has no unique
// constraint that would catch it), appended to the archive twice, and
// double-counted in every rollup that recomputes from raw; the losing
// unlinkSync() threw ENOENT into a swallowed catch. A one-hour DB outage
// strands ~1,800 files / ~3.6M events, so the startup path was precisely when
// the collision was largest.
//
// drainBacklog() already scans that directory every single flush cycle, so
// startup catch-up needs no second mechanism — deleting the duplicate one
// leaves exactly ONE process-wide caller of processSpoolFile(), serialised by
// the `flushing` mutex it actually runs inside. Bind-first is preserved for
// free: the drain happens on the flush timer, so no datagram is missed while a
// backlog clears.
//
// What startup still owes the spool is the OPPOSITE of a replay: putting back
// anything a previous run quarantined.
function rearmFailedSpool() {
  // ⛔ A `.failed` file is undelivered evidence, and NOTHING in this process
  // ever reads one — both scanners filter on `.ready`. Quarantine was designed
  // to stop one poison file blocking the queue, not to be a delete with extra
  // steps, so every start gives them another full retry budget. If a file is
  // genuinely unparseable it will be re-quarantined within the hour and logged
  // again; if it was quarantined by a database outage that has since ended, it
  // lands. Re-armed LOUDLY, by name, so this never looks like a clean start.
  let names;
  try {
    names = fs.readdirSync(SPOOL_DIR).filter((f) => f.endsWith('.failed')).sort();
  } catch (err) {
    noteSpoolUnreadable('rearmFailedSpool', err);
    return 0;
  }
  if (names.length === 0) return 0;
  log(`spool: re-arming ${names.length} quarantined .failed file(s) from a previous run`);
  let armed = 0;
  for (const name of names) {
    const full = path.join(SPOOL_DIR, name);
    try {
      fs.renameSync(full, full.replace(/\.failed$/, '.ready'));
      armed += 1;
      // Capped so a pathological backlog cannot bury the rest of the banner.
      if (armed <= 20) log(`  re-armed ${name}`);
    } catch (err) {
      log(`  ERROR re-arming ${name}: ${err.message}`);
    }
  }
  if (armed > 20) log(`  ... and ${armed - 20} more`);
  return armed;
}

// --- flush cycle -----------------------------------------------------------
// ⛔ Returns the IN-FLIGHT promise rather than undefined when a flush is
// already running. shutdown() awaits flush() to drain memory before exit; with
// a bare `return` that await resolved instantly while a flush was mid-insert,
// and everything accepted since that flush started was discarded at exit.
// Update-SecVault.ps1 stops this service on every deploy, so that was the
// normal path, not an exceptional one.
let flushInFlight = null;

async function flush() {
  if (flushing) return flushInFlight;
  const p = doFlush();
  flushInFlight = p;
  try {
    return await p;
  } finally {
    flushInFlight = null;
  }
}

async function doFlush() {
  if (flushing) return;
  flushing = true;
  const started = Date.now();
  const batch = buffer;
  buffer = [];
  const droppedThisCycle = dropped;
  const receivedThisCycle = received;
  dropped = 0;
  received = 0;

  // ⛔ Set only once the batch is safely on disk. Until then a failure must put
  // the events BACK, because at this point they exist nowhere else: `buffer`
  // was already emptied above, so an exception here would drop them silently
  // -- the exact opposite of this file's durability contract, and invisible to
  // every DB-side health signal.
  let spooled = false;

  try {
    let r = { stored: 0, parsed: 0, unknownVendor: 0, unknownSource: 0 };
    let file = null;
    if (batch.length > 0) {
      file = writeSpool(batch);             // durable first
      spooled = true;
      r = await processSpoolFile(file);     // then the DB
    }

    // ⛔ UNCONDITIONAL, not inside the `batch.length > 0` branch it used to
    // live in. The backlog is exactly the state where live traffic may have
    // stopped — a device stops sending, or every datagram is being dropped —
    // and gating the only retry path on new arrivals meant a quiet fleet
    // stranded its own spool indefinitely. Bounded per cycle so draining a
    // large backlog still cannot starve live ingest.
    const drain = await drainBacklog(file);

    if (batch.length > 0 || droppedThisCycle > 0 || drain.files > 0) {
      // ⛔ `stored` COUNTS THE DRAIN. It used to report only the current
      // file's rows, so while a backlog was clearing the health panel showed
      // stored far below received and read as ongoing loss — during the one
      // window when the opposite was true and everything was landing. The
      // reconciliation `stored + dropped === received` is an AGGREGATE
      // identity over time, not a per-row one: a file that fails in cycle A
      // counts as received there with stored 0, and its rows are credited in
      // whichever later cycle actually inserted them. Omitting the drain broke
      // that identity permanently in the pessimistic direction.
      await recordStats({
        received: receivedThisCycle,
        parsed: r.parsed + drain.parsed,
        stored: r.stored + drain.stored,
        dropped: droppedThisCycle,
        unknownVendor: r.unknownVendor + drain.unknownVendor,
        unknownSource: r.unknownSource + drain.unknownSource,
        backlog: countReadyFiles(),
        ms: Date.now() - started,
      });
    }

    if (droppedThisCycle > 0) {
      // ⛔ Always logged AND always persisted above. `dropped` is the one
      // number an operator cannot reconstruct from anywhere else, and a stdout
      // line is not a record.
      log(
        `WARN dropped ${droppedThisCycle} datagram(s)` +
        (batch.length > 0 ? ` - buffer hit ${MAX_BUFFER}` : ' with an empty batch')
      );
    }

    // ⛔ THREE COUNTERS THAT WERE WRITTEN AND NEVER READ. `truncationCount()`
    // was exported with a docstring saying it exists "so the collector can
    // report it rather than have it happen unobserved", and had NO caller
    // anywhere in the repo; `spoolCorrupt` was incremented and never logged;
    // the NUL counter is new. All three are silent rewrites of stored data, and
    // a truncated `rule_name` is the one that costs most: Phase 8b joins it
    // back to `firewall_rules`, so it either fails to correlate or collides
    // with a different rule sharing the prefix, which lands in
    // `ruleHitCorrelation`'s measured-zero vs no-coverage distinction and from
    // there in `unused` findings and rule-deletion recommendations.
    //
    // ⛔ Reported only when NON-ZERO. A permanent line reading "0 truncated"
    // every cycle is how an operator learns to skip this part of the log — the
    // same reason a feed's `skipped` chip is muted rather than amber. Totals
    // are since process start, so this is a growing figure, not a per-cycle
    // one, and it is labelled as such.
    //
    // ⛔ REPORTED ON CHANGE, which is what makes it both quiet and complete:
    // a cycle that rewrote nothing prints nothing, and no rewrite can pass
    // unreported because any increase trips the comparison. A cadence gate
    // (every Nth cycle, or every GB like the archive line below) would have
    // dropped a one-off rewrite that happened between two ticks — and a single
    // truncated `rule_name` is exactly the case worth seeing.
    const truncated = store.truncationCount();
    const nulled = store.nulStrippedCount();
    if (truncated !== lastTruncated || nulled !== lastNulStripped
        || spoolCorrupt !== lastSpoolCorrupt) {
      const rewrites = [];
      if (truncated > 0) rewrites.push(`${truncated} field(s) truncated`);
      if (nulled > 0) rewrites.push(`${nulled} NUL byte(s) stripped`);
      if (spoolCorrupt > 0) {
        rewrites.push(`${spoolCorrupt} spool record(s) skipped (unreadable timestamp)`);
      }
      log(`rewrites  : since start - ${rewrites.join(', ')}`);
      lastTruncated = truncated;
      lastNulStripped = nulled;
      lastSpoolCorrupt = spoolCorrupt;
    }

    // Report the archive's REAL ratio periodically rather than trusting the
    // measured 10.8x forever — it moves with the traffic mix, and this is the
    // number the retention sizing depends on.
    if (ARCHIVE_ENABLED && archiveRaw > ARCHIVE_LOG_EVERY_BYTES) {
      log(
        `archive   : ${(archiveRaw / 1e9).toFixed(2)} GB raw -> ` +
        `${(archiveGz / 1e9).toFixed(3)} GB stored (${(archiveRaw / archiveGz).toFixed(1)}x)` +
        (archiveFailures > 0 ? `, ${archiveFailures} failure(s)` : '')
      );
      archiveRaw = 0;
      archiveGz = 0;
    }
  } catch (err) {
    log(`ERROR flush failed: ${err.stack || err.message}`);

    // ⛔ The spool write is the durability boundary. If we never crossed it,
    // these events are ONLY in `batch` and dropping them here is silent data
    // loss on every subsequent cycle too (a full or missing spool volume fails
    // identically every time). Put them back; if the buffer has since filled,
    // count the remainder as dropped so the loss is REPORTED, never hidden.
    if (!spooled && batch.length > 0) {
      const room = Math.max(0, MAX_BUFFER - buffer.length);
      const keep = Math.min(room, batch.length);
      if (keep > 0) buffer = batch.slice(batch.length - keep).concat(buffer);
      const lost = batch.length - keep;
      if (lost > 0) {
        dropped += lost;
        log(`ERROR spool failed and buffer is full - ${lost} event(s) counted as dropped`);
      } else {
        log(`WARN spool failed - ${keep} event(s) returned to the buffer for retry`);
      }
    }

    // Counters must survive the failure, or the ingest-health view shows a gap
    // where it should show a problem.
    try {
      await recordStats({
        received: receivedThisCycle,
        parsed: 0,
        stored: 0,
        dropped: droppedThisCycle,
        unknownVendor: 0,
        unknownSource: 0,
        backlog: countReadyFiles(),
        ms: Date.now() - started,
      });
    } catch (_e) {
      // recordStats already swallows its own errors; this guards the
      // countReadyFiles() call on a broken spool volume.
    }
  } finally {
    flushing = false;
  }
}

// Cheap and failure-tolerant: a broken spool directory must not turn a flush
// error into a second, masking error.
//
// ⛔ AN UNREADABLE DIRECTORY RETURNS null, NOT 0 (roadmap row 36). It returned
// 0, and `syslog_ingest_stats.spool_backlog` was `INTEGER NOT NULL DEFAULT 0`,
// so there was not even a value available to mean "unknown": a permission
// change or a remounted volume was recorded as a CONFIRMED EMPTY QUEUE in the
// collector's only durable health record, while the whole retry mechanism was
// dead. The column is nullable now and this is what fills it. Every consumer
// already maps NULL to "not measured" — `max()` skips NULLs, so a window with
// one real reading still reports that reading, and a window with none reports
// nothing rather than zero.
function countReadyFiles() {
  try {
    return fs.readdirSync(SPOOL_DIR).filter((f) => f.endsWith('.ready')).length;
  } catch (err) {
    noteSpoolUnreadable('countReadyFiles', err);
    return null;
  }
}

function countFailedFiles() {
  try {
    return fs.readdirSync(SPOOL_DIR).filter((f) => f.endsWith('.failed')).length;
  } catch (err) {
    noteSpoolUnreadable('countFailedFiles', err);
    return 0;
  }
}

// How many stranded spool files to retry per flush cycle, and the budget one
// file gets before it is quarantined.
//
// ⛔ THE BUDGET IS A DURATION AND A COUNT, NOT A COUNT ALONE. This function
// runs once per flush (every SYSLOG_FLUSH_MS = 2s by default), so the old
// "5 attempts" rule expired a file's retries after about TEN SECONDS. Any
// database restart, failover or lock storm longer than that quarantined
// perfectly good events into `.failed`, which nothing ever reads. Both
// conditions must now be met, so the wall-clock budget is what actually
// governs and a faster flush interval cannot silently shrink it.
const BACKLOG_DRAIN_PER_CYCLE = 5;
const MIN_SPOOL_ATTEMPTS = 5;
const SPOOL_RETRY_MS = SPOOL_RETRY_MINUTES * 60 * 1000;
const spoolAttempts = new Map();   // filename -> { attempts, firstAt }

/**
 * Retry spool files that a previous cycle could not insert.
 *
 * ⛔ WHY THIS EXISTS: processSpoolFile() deliberately KEEPS a file whose insert
 * failed, but nothing ever picked it back up -- it was only ever called on a
 * freshly written file. So a database outage stranded every
 * file it produced until someone restarted the service: at ~2,000 events per
 * 2s flush, a one-hour outage leaves ~1,800 files holding ~3.6M events that are
 * invisible in SQL while ingest happily continues. "Kept for retry" with no
 * retry is just a slower kind of loss.
 *
 * Bounded per cycle so draining a large backlog cannot starve live ingest.
 *
 * ⛔ This is now the ONLY path that picks up a spool file other than the one
 * the current flush just wrote, including at startup. See rearmFailedSpool()
 * for why the separate startup replay was deleted rather than synchronised.
 *
 * Returns the totals it inserted so the caller can add them to the cycle's
 * ingest stats — without that, `stored` reads below `received` for the whole
 * duration of a drain, which looks exactly like loss.
 */
async function drainBacklog(currentFile) {
  const totals = { files: 0, stored: 0, parsed: 0, unknownVendor: 0, unknownSource: 0 };
  let files;
  try {
    files = fs.readdirSync(SPOOL_DIR).filter((f) => f.endsWith('.ready')).sort();
  } catch (err) {
    noteSpoolUnreadable('drainBacklog', err);
    return totals;
  }
  const current = currentFile ? path.basename(currentFile) : null;
  let done = 0;
  for (const name of files) {
    if (done >= BACKLOG_DRAIN_PER_CYCLE) break;
    if (name === current) continue;
    const full = path.join(SPOOL_DIR, name);
    const prev = spoolAttempts.get(name);
    const state = { attempts: (prev ? prev.attempts : 0) + 1, firstAt: prev ? prev.firstAt : Date.now() };
    spoolAttempts.set(name, state);
    try {
      const r = await processSpoolFile(full);
      if (!fs.existsSync(full)) {
        spoolAttempts.delete(name);
        totals.files += 1;
        totals.stored += r.stored || 0;
        totals.parsed += r.parsed || 0;
        totals.unknownVendor += r.unknownVendor || 0;
        totals.unknownSource += r.unknownSource || 0;
        log(`drained spool ${name}: stored ${r.stored}`);
      } else {
        const tryingMs = Date.now() - state.firstAt;
        if (state.attempts >= MIN_SPOOL_ATTEMPTS && tryingMs >= SPOOL_RETRY_MS) {
          // ⛔ Quarantine, never delete. A file we cannot insert is still
          // evidence; renaming keeps it for inspection and stops it blocking
          // the queue forever, and the rename is LOUD. rearmFailedSpool()
          // gives it a fresh budget on the next start, so this is a pause,
          // not a verdict.
          fs.renameSync(full, full.replace(/\.ready$/, '.failed'));
          spoolAttempts.delete(name);
          log(
            `ERROR spool ${name} failed ${state.attempts}x over ` +
            `${Math.round(tryingMs / 60000)}min - quarantined as .failed ` +
            `(NOT deleted; re-armed on next start)`
          );
        }
      }
    } catch (err) {
      log(`ERROR draining spool ${name}: ${err.message}`);
    }
    done++;
  }
  return totals;
}

async function recordStats(s) {
  try {
    await pool.query(
      `INSERT INTO syslog_ingest_stats
         (received, parsed, stored, dropped, unknown_vendor, unknown_source, spool_backlog, batch_ms)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
      [s.received, s.parsed, s.stored, s.dropped, s.unknownVendor, s.unknownSource, s.backlog, s.ms]
    );
  } catch (err) {
    log(`WARN could not record ingest stats: ${err.message}`);
  }
}

// --- maintenance -----------------------------------------------------------
async function maintenance() {
  try {
    await store.ensurePartitions(pool, new Date());
    const dropped2 = await store.dropOldPartitions(pool, RETENTION_DAYS, new Date());
    if (dropped2.length > 0) log(`retention: dropped partition(s) ${dropped2.join(', ')}`);

    const trimmed = await trimDetailRollups(pool, DETAIL_RETENTION_DAYS);
    const trimTotal = Object.values(trimmed.deleted).reduce((a, b) => a + b, 0);
    if (trimTotal > 0) {
      log(`retention: trimmed ${trimTotal} detail rollup row(s) older than ${trimmed.days}d`);
    }
    // trimDetailRollups never throws, so without this the failure would be
    // SILENT -- and an un-trimmed high-cardinality table is exactly how a
    // disk fills up with every health signal still reporting green.
    if (trimmed.error) log(`WARN detail rollup trim: ${trimmed.error}`);

    // ⛔ syslog_ingest_stats is trimmed HERE, beside the rollups, because
    // retention is the collector's job -- trimDetailRollups has exactly one
    // production caller and this is it. The engine worker does not touch rollup
    // retention at all, so putting this in its nightly job would have looked
    // right and run nowhere near the rest of the policy.
    const ingestTrim = await trimIngestStats(pool, DETAIL_RETENTION_DAYS);
    if (ingestTrim.deleted > 0) {
      log(`retention: trimmed ${ingestTrim.deleted} ingest-stat row(s) older than ${ingestTrim.keepDays}d`);
    }
    if (ingestTrim.error) log(`WARN ingest stats trim: ${ingestTrim.error}`);

    // ⛔ Quarantined files are counted NOWHERE else: syslog_ingest_stats'
    // spool_backlog counts .ready only, so a .failed file is undelivered
    // evidence that is invisible to every health signal between restarts.
    // Say so hourly, not just in the startup banner.
    const quarantined = countFailedFiles();
    if (quarantined > 0) {
      log(
        `WARN spool: ${quarantined} quarantined .failed file(s) awaiting the next ` +
        `restart to be re-armed - these events are NOT in the database`
      );
    }

    if (ARCHIVE_ENABLED) {
      const pruned = archive.pruneArchive(ARCHIVE_DIR, ARCHIVE_RETENTION_DAYS, new Date());
      if (pruned.removed.length > 0) {
        log(`archive: removed ${pruned.removed.length} file(s) older than ${ARCHIVE_RETENTION_DAYS}d`);
      }
      if (pruned.error) log(`WARN archive prune: ${pruned.error}`);
    }
  } catch (err) {
    log(`ERROR maintenance failed: ${err.stack || err.message}`);
  }
}

// --- rollups ---------------------------------------------------------------
// Archive counters, reported in the flush log so the ratio is visible rather
// than assumed. Reset each time they are logged.
let archiveRaw = 0;
let archiveGz = 0;
let archiveFailures = 0;

let rollupRunning = false;
let wideDefers = 0;        // consecutive wide-sweep defers (rollup)
let threatWideDefers = 0;  // consecutive wide-sweep defers (threat rollup)

/**
 * Should a WIDE sweep stand aside right now?
 *
 * Returns null to proceed, or a reason string to defer. Never defers more than
 * ROLLUP_MAX_CONSECUTIVE_DEFERS times in a row — see the constant’s note.
 */
function deferWideSweep(label, defers) {
  const limit = Math.floor(MAX_BUFFER * ROLLUP_DEFER_AT_FRACTION);
  if (buffer.length <= limit) return null;
  if (defers >= ROLLUP_MAX_CONSECUTIVE_DEFERS) {
    log(
      `WARN ${label} wide sweep running DESPITE a ${buffer.length}-deep buffer - `
      + `already deferred ${defers} time(s) consecutively, and a sweep that never runs `
      + `leaves buckets permanently under-counted`
    );
    return null;
  }
  return `buffer at ${buffer.length}/${MAX_BUFFER} (over the ${limit} watermark)`;
}

// `wide` sweeps further back to pick up events that landed LATE. Skipping it
// would leave those buckets permanently under-counted with no error anywhere
// -- see lib/syslog/rollups.js's header for the LogVault incident this
// prevents. Never overlap two sweeps: they would fight over the same buckets.
async function rollupCycle(wide) {
  if (rollupRunning) { log('rollup skipped - previous sweep still running'); return; }
  if (wide) {
    const why = deferWideSweep('rollup', wideDefers);
    if (why) {
      wideDefers += 1;
      log(`rollup wide sweep DEFERRED (${wideDefers}/${ROLLUP_MAX_CONSECUTIVE_DEFERS}) - ${why}`);
      return;
    }
    wideDefers = 0;
  }
  rollupRunning = true;
  // ⛔ This function is invoked from bare setInterval callbacks whose promises
  // nobody awaits, so a throw here becomes an unhandled rejection — which under
  // Node's default --unhandled-rejections=throw TERMINATES the collector.
  // Every sibling timer in this file (flush, maintenance, refreshDeviceMap)
  // already has its own catch; this one did not, and ingest is the last thing
  // that should die for a rollup bug.
  try {
    const r = await runRollupMaintenance(pool, {
      wide,
      recentHours: ROLLUP_RECENT_HOURS,
      lookbackHours: ROLLUP_LOOKBACK_HOURS,
    });
    if (r.ok) {
      // ⛔ Report EVERY rollup, derived from the result object rather than a
      // hand-written list. The old line named five of nine, so inboundRows,
      // countryRows, userRows and urlCatRows were invisible: a rollup that
      // silently returns zero rows (an empty address set, a column that stops
      // parsing) would commit, log "success", and flatline unnoticed. Deriving
      // the list means a tenth rollup cannot be added without appearing here.
      //
      // ⛔ AND ITS DURATION, from the same derivation, for the same reason in
      // the other axis. A sweep that slows from 130s to 900s still commits and
      // still reports honest counts; its only symptom was "rollup skipped -
      // previous sweep still running", which names no pass and left the 2026-09
      // investigation guessing between the window scan and ten aggregations.
      // The answer turned out to be the scan (`build`), which no line reported
      // at all — so build/analyze/deletes are named explicitly and every pass
      // carries its own ms.
      const t = r.timings || {};
      const counts = Object.keys(r)
        .filter((k) => k.endsWith('Rows'))
        .map((k) => {
          const name = k.slice(0, -4);
          const ms = t[name];
          return `${r[k]} ${name}${ms === undefined ? '' : `/${ms}ms`}`;
        })
        .join(' + ');
      const prologue = ['build', 'analyze', 'deletes']
        .filter((k) => t[k] !== undefined)
        .map((k) => `${k} ${t[k]}ms`)
        .join(', ');
      log(
        `rollup ${r.tier} (${r.hours}h` +
        (r.sliceIndex === null || r.sliceIndex === undefined
          ? ''
          : `, slice ${r.sliceIndex}/${r.sliceHours}h`) +
        `): ${counts} row(s) in ${r.ms}ms` +
        (prologue ? ` [${prologue}]` : '')
      );
    } else {
      log(`ERROR rollup ${r.tier} failed after ${r.ms}ms: ${r.error}`);
    }
  } catch (err) {
    log(`ERROR rollup threw: ${err.stack || err.message}`);
  } finally {
    rollupRunning = false;
  }
}

// --- listeners -------------------------------------------------------------
//
// ⛔ NOTHING EVER CHECKED THAT A LISTENER ACTUALLY BOUND (roadmap row 36).
// `sock.bind` / `server.listen` reported failure only through an 'error'
// handler that logged and returned; `main()` never inspected the outcome and
// then printed `collector ready.` regardless. If every port failed the process
// stayed alive with no socket — and `lib/serverHealth.js` derives collector
// liveness from `max(recorded_at) FROM syslog_ingest_stats`, which `doFlush()`
// writes only when there IS a batch. So a deaf collector was indistinguishable
// from a quiet fleet, which is the exact pair `lib/syslog/collectorConfig.js`'s
// header names: "'we are listening and receiving nothing' and 'we are not
// listening where they are sending' look identical from the inside".
//
// ⛔ `reuseAddr: true` IS GONE, AND THAT IS WHAT MAKES THE CHECK MEAN
// ANYTHING. Measured 2026-11-15 on BOTH platforms with two real processes on
// an unused port, because the roadmap row recorded this as an unconfirmed
// Windows suspicion and it is neither unconfirmed nor Windows-only:
//
//   Windows 11 / Node 24  second process bound OK, received 0 of 10 datagrams
//                         (the FIRST holder kept them all)
//   Linux / Node 22       second process bound OK, received 10 of 10
//                         (the SECOND holder TOOK them all — libuv maps
//                          reuseAddr to SO_REUSEPORT there)
//
// Either way the bind SUCCEEDS and the datagrams silently go somewhere else,
// so a bind check over a reuseAddr socket certifies a collector that is deaf.
// 514 is LogVault's collector port on the shared staging box, so this is a
// live configuration, not a hypothetical. With the flag removed, the same
// probe returns EADDRINUSE on both platforms — a failure the check can see.
//
// ⛔ AND REMOVING IT COSTS NOTHING, WHICH WAS ALSO MEASURED RATHER THAN
// ASSUMED: closing the socket and immediately rebinding the same port without
// the flag succeeds on both platforms (UDP has no TIME_WAIT), so a restart —
// every deploy — is unaffected.
//
// ⛔ IT DOES NOT STOP SOMEBODY ELSE HIJACKING OUR PORT. A third party setting
// SO_REUSEADDR can still bind on top of us, and from inside this process that
// is indistinguishable from a quiet network. What changed is that WE can no
// longer be the silent second binder.
function startUdp(port) {
  const sock = dgram.createSocket({ type: 'udp4' });
  sock.on('message', (msg, rinfo) => {
    // Firewalls can pack several lines into one datagram.
    const text = msg.toString('utf8');
    for (const line of text.split('\n')) {
      if (line.trim().length > 0) accept(line, rinfo.address);
    }
  });
  const ready = new Promise((resolve) => {
    const track = bindTracker(resolve);
    // !! A bind failure on ONE port must not take the others down. Report it
    // loudly, resolve this one as failed, and keep the rest listening.
    sock.on('error', (err) => {
      log(`ERROR udp/${port}: ${err.message}`);
      // ⛔ CLOSE ONLY A SOCKET THAT NEVER BOUND. A failed bind must release the
      // port or the retry cannot take it; a runtime fault on a LIVE listener
      // must only be logged, exactly as before this check existed — closing
      // there would answer one bad packet by going deaf.
      if (track.failed({ protocol: 'udp', port, ok: false, error: err.message })) {
        // An unbound dgram socket throws on close.
        try { sock.close(); } catch (_e) {}
      }
    });
    sock.bind(port, () => {
      log(`listening udp/${port}`);
      track.listening({ protocol: 'udp', port, ok: true, error: null });
    });
  });
  return { socket: sock, ready };
}

// A syslog line far longer than this is a framing failure, not a log line.
// Bounding it matters because `partial` is per-connection and otherwise grows
// without limit.
const MAX_TCP_LINE = 65536;
const TCP_IDLE_MS = 300000;

function startTcp(port) {
  const server = net.createServer((socket) => {
    // ⛔ No 'unknown' sentinel. source_ip is INET NOT NULL, so a sentinel
    // coerces to NULL and fails the INSERT for the entire 500-row chunk it
    // lands in -- which then strands the spool file. remoteAddress is
    // genuinely undefined for a socket the peer destroyed before this handler
    // ran, which is routine on a public listener. Refuse the connection
    // instead of manufacturing an address we cannot store.
    if (!socket.remoteAddress) {
      socket.destroy();
      return;
    }
    const peer = socket.remoteAddress.replace(/^::ffff:/, '');
    let partial = '';

    socket.setTimeout(TCP_IDLE_MS, () => socket.destroy());

    socket.on('data', (chunk) => {
      partial += chunk.toString('utf8');
      const lines = partial.split('\n');
      partial = lines.pop();   // keep the incomplete tail for the next chunk
      for (const line of lines) {
        if (line.trim().length > 0) accept(line, peer);
      }
      // A sender that never emits a newline would otherwise grow this string
      // until the process dies. Emit what we have, count it, and reset.
      if (partial.length > MAX_TCP_LINE) {
        log(`WARN tcp/${port} ${peer}: line exceeded ${MAX_TCP_LINE} bytes - truncating`);
        accept(partial.slice(0, MAX_TCP_LINE), peer);
        partial = '';
      }
    });
    socket.on('error', () => {});
    socket.on('close', () => {
      if (partial.trim().length > 0) accept(partial.slice(0, MAX_TCP_LINE), peer);
      partial = '';
    });
  });
  // Bounded so a connection flood cannot exhaust file descriptors.
  server.maxConnections = 2048;
  const ready = new Promise((resolve) => {
    const track = bindTracker(resolve);
    server.on('error', (err) => {
      log(`ERROR tcp/${port}: ${err.message}`);
      // Same asymmetry as the UDP path: release a port we never got, never
      // tear down a listener that is working.
      if (track.failed({ protocol: 'tcp', port, ok: false, error: err.message })) {
        try { server.close(); } catch (_e) {}
      }
    });
    server.listen(port, () => {
      log(`listening tcp/${port}`);
      track.listening({ protocol: 'tcp', port, ok: true, error: null });
    });
  });
  return { socket: server, ready };
}

/**
 * Record what bound, durably.
 *
 * ⛔ A LOG LINE IS NOT A HEALTH SIGNAL. The whole defect is that a deaf
 * collector looks like a quiet fleet to every surface in the product, and
 * `engine.log` is not a surface. One row per OBSERVATION — the start, and each
 * later transition — so the newest row is the current state.
 *
 * ⛔ NEVER THROWS. A failure to record must not stop the collector listening;
 * that would turn an accounting problem into the outage it exists to report.
 */
async function recordListenerState(v, detail) {
  try {
    await pool.query(
      `INSERT INTO syslog_listener_state (state, bound, failed, detail)
       VALUES ($1, $2::text[], $3::text[], $4)`,
      [v.state, v.bound.map(fmtListener), [...v.failed, ...v.unknown].map(fmtListenerError), detail || null]
    );
  } catch (err) {
    log(`WARN could not record listener state: ${err.message}`);
  }
}

// --- lifecycle -------------------------------------------------------------

// ⛔ RECORD THE WINDOW IN WHICH NOTHING WAS LISTENING.
//
// `dropped` in syslog_ingest_stats is honest about overflow, but it can only
// count datagrams that reached this process. While the service is stopped --
// every deploy, 144-182s measured on the reference fleet -- the OS discards
// each datagram before any socket sees it. UDP has no retry, so those events
// exist nowhere and no counter moves. That is precisely the shape this
// codebase refuses elsewhere: a loss indistinguishable from a quiet network.
//
// ⛔ IT RECORDS A WINDOW AND NEVER AN EVENT COUNT. How many arrived while
// nothing listened is unknowable; multiplying a neighbouring rate by the gap
// would manufacture a measurement out of an absence.
//
// ⛔ THE GAP IS AN UPPER BOUND, AND THE BOUND IS LOOSER THAN "ONE FLUSH
// INTERVAL" -- which is what this comment used to claim. The signal is
// `max(recorded_at) FROM syslog_ingest_stats`, and doFlush() only writes a
// stats row when something actually happened (a batch, a drop, or a spool
// drain). NO TRAFFIC MEANS NO ROW. So the span measured here is "time since a
// datagram last arrived", NOT "time the collector was not running", and on a
// quiet fleet those differ by hours: a collector that ran all night over
// silent firewalls would report the whole silence as a gap.
//
// ⛔ THE REFERENCE FLEET CANNOT SHOW THIS -- it floors at 381 events/sec, so a
// stats row lands every flush and the bound is tight to ~2s. It would be wrong
// at the first low-volume or single-site install, which is exactly the shape of
// fabricated measurement this product exists not to produce. So the reason is
// named `since_last_event` rather than `measured`, and the UI says "at most".
// ⛔ THE PROPER FIX IS A SHUTDOWN MARKER, NOT A BETTER GUESS: recording the
// stop time on SIGTERM would make this a true downtime measurement for every
// clean restart (which is what a deploy is), with this bound kept as the
// fallback for a hard crash. Deliberately a follow-up rather than rushed in
// beside the deploy it would be measuring.
//
// ⛔ NEVER THROWS AND NEVER BLOCKS THE BIND. A failure to record a gap must
// not stop the collector listening -- that would turn an accounting problem
// into the very outage it exists to measure.
async function recordIngestGap() {
  try {
    const { rows } = await pool.query(
      'SELECT max(recorded_at) AS last_stat FROM syslog_ingest_stats'
    );
    const last = rows.length > 0 ? rows[0].last_stat : null;
    if (last === null || last === undefined) {
      // No previous flush at all: a first-ever start is not an outage, and
      // calling it a zero-second one would be a fabricated measurement.
      await pool.query(
        'INSERT INTO syslog_ingest_gaps (last_stat_at, gap_seconds, reason) VALUES (NULL, NULL, $1)',
        ['first_start']
      );
      log('ingest gap: none measurable - no previous flush recorded (first start).');
      return;
    }
    const lastMs = new Date(last).getTime();
    if (!Number.isFinite(lastMs)) {
      await pool.query(
        'INSERT INTO syslog_ingest_gaps (last_stat_at, gap_seconds, reason) VALUES (NULL, NULL, $1)',
        ['unreadable']
      );
      log('WARN ingest gap: the last flush timestamp could not be read - gap NOT measured.');
      return;
    }
    // ⛔ A clock that moved backwards gives a negative span. That is not a
    // zero-length gap, it is a disagreement -- the same call vpn_sessions
    // makes on a negative duration.
    // ⛔ TESTED BEFORE ROUNDING. `Math.round(-0.4)` is `-0`, and `-0 < 0` is
    // FALSE -- so a last-flush timestamp between 1ms and 600ms in the future
    // skipped the clock-mismatch branch and inserted `gap_seconds = -0`, stored
    // as 0. That is precisely the value lib/schema.sql forbids ("NULL
    // gap_seconds IS 'COULD NOT BE DETERMINED', NEVER ZERO"), and the panel
    // renders it un-tinted as "0s", i.e. "the collector never stopped", out of
    // a clock disagreement.
    const deltaMs = Date.now() - lastMs;
    if (!(deltaMs > 0)) {
      await pool.query(
        'INSERT INTO syslog_ingest_gaps (last_stat_at, gap_seconds, reason) VALUES ($1, NULL, $2)',
        [new Date(lastMs), 'clock_mismatch']
      );
      log('WARN ingest gap: last flush is in the FUTURE - clock disagreement, gap NOT measured.');
      return;
    }
    // ⛔ FLOORED AT 1, NEVER 0. A genuine sub-second span rounds to 0, which the
    // schema reserves for "could not be determined". Overstating by under a
    // second is the safe direction; claiming no gap at all is not.
    const secs = Math.max(1, Math.round(deltaMs / 1000));
    await pool.query(
      'INSERT INTO syslog_ingest_gaps (last_stat_at, gap_seconds, reason) VALUES ($1, $2, $3)',
      [new Date(lastMs), secs, 'since_last_event']
    );
    log(
      `ingest gap: at most ${secs}s with nothing listening (measured from the last ` +
      `event, so it includes any quiet period; last flush ` +
      `${new Date(lastMs).toISOString()}). Datagrams arriving while nothing was ` +
      'bound were discarded by the OS and are not counted anywhere.'
    );
  } catch (err) {
    log(`WARN ingest gap could not be recorded: ${err.message}`);
  }
}

async function main() {
  log('SecVault-Collector starting.');
  log(`spool dir : ${SPOOL_DIR}`);
  log(`raw line  : ${RAW_MESSAGE_MODE} in the database (the archive keeps every line regardless)`);
  // ⛔ The one combination that can lose a line nothing understood.
  if (!ARCHIVE_ENABLED && RAW_MESSAGE_MODE === 'none') {
    log('WARN archive is DISABLED and raw lines are not stored - unparsed lines will exist nowhere');
  }
  log(
    `retention : ${RETENTION_DAYS} day(s) of raw events, ` +
    `${DETAIL_RETENTION_DAYS} day(s) of detail rollups`
  );
  if (ARCHIVE_ENABLED) {
    const st = archive.archiveStats(ARCHIVE_DIR);
    log(
      `archive   : ${ARCHIVE_DIR} (${ARCHIVE_RETENTION_DAYS}d) - ` +
      `${st.files} file(s), ${(st.bytes / 1e9).toFixed(1)} GB` +
      (st.oldest ? ` covering ${st.oldest}..${st.newest}` : '')
    );
  } else {
    log('archive   : DISABLED');
  }
  // ⛔ REPORT THE BUFFER. The startup banner named retention, archive and rollup
  // cadence but NOT the one parameter that decides whether events are lost — so
  // after raising it there was no way to confirm from the log which value was
  // actually in force. A config line that omits the risky setting is the least
  // useful line in the banner.
  log(
    `buffer    : ${MAX_BUFFER.toLocaleString()} datagrams; wide rollup sweeps defer above ` +
    `${Math.floor(MAX_BUFFER * ROLLUP_DEFER_AT_FRACTION).toLocaleString()} ` +
    `(max ${ROLLUP_MAX_CONSECUTIVE_DEFERS} consecutive defers, then it runs anyway)`
  );
  log(`rollups   : recent ${ROLLUP_RECENT_HOURS}h every ${ROLLUP_INTERVAL_MIN}min, wide ${ROLLUP_LOOKBACK_HOURS}h hourly`);
  log(
    `threat    : ${ROLLUP_LOOKBACK_HOURS}h now, then ${ROLLUP_RECENT_HOURS + 1}h every ` +
    `${ROLLUP_INTERVAL_MIN}min and ${ROLLUP_LOOKBACK_HOURS}h hourly (separate from the sweep)`
  );
  log(`spool     : ${SPOOL_RETRY_MINUTES}min retry budget before a file is quarantined as .failed`);

  ensureSpoolDir();
  // Before maintenance, so the hourly "quarantined files" warning does not
  // fire on files this is about to put back. Nothing drains yet — the drain
  // runs on the flush timer, which starts only after the listeners bind.
  const rearmed = rearmFailedSpool();
  await pool.query('SELECT 1');
  log('database connectivity verified.');

  // After connectivity, before binding: it reads the last flush time, which
  // must be the PREVIOUS process's. Doing it after the listeners are up would
  // race the first flush of this one.
  await recordIngestGap();

  await maintenance();
  await refreshDeviceMap();
  log(`device map: ${deviceByIp.size} source address(es) resolvable`);
  await refreshIndicators();
  // ⛔ Reports "NEVER loaded" distinctly from "0 armed". See indicatorsLoadedAt.
  log(`indicator watchlist: ${indicatorIndex.size} indicator(s) armed`
    + (indicatorsLoadedAt ? '' : ' - WARNING: the list has NEVER been read, so nothing can match'));
  for (const p of UDP_PORTS.rejected) log(`WARN ignoring invalid SYSLOG_UDP_PORT entry '${p}'`);
  for (const p of TCP_PORTS.rejected) log(`WARN ignoring invalid SYSLOG_TCP_PORT entry '${p}'`);
  // ⛔ BIND FIRST. A startup backlog is drained by the ordinary flush cycle,
  // which cannot leave the collector deaf: it processes at most
  // BACKLOG_DRAIN_PER_CYCLE files per FLUSH_MS while the sockets are already
  // up, and datagrams sent to an unbound UDP port are discarded by the OS with
  // no counter anywhere — the one failure mode invisible from inside this
  // process. There is deliberately NO separate startup replay; the drain path
  // runs inside doFlush() and is therefore genuinely serialised by the
  // `flushing` mutex, which the old fire-and-forget replayBacklog() only
  // claimed to be. See rearmFailedSpool().
  const udpSockets = [];
  const tcpServers = [];
  const starts = [
    ...UDP_PORTS.ports.map((p) => { const h = startUdp(p); udpSockets.push(h.socket); return awaitBind(h.ready, 'udp', p); }),
    ...TCP_PORTS.ports.map((p) => { const h = startTcp(p); tcpServers.push(h.socket); return awaitBind(h.ready, 'tcp', p); }),
  ];
  // ⛔ AWAITED, AND THAT IS THE WHOLE POINT. The sockets are already created
  // and already receiving by the time this resolves — binding is not delayed
  // by waiting for its result — but the timers below, the banner, and the
  // durable health row all now depend on an ANSWER rather than on an
  // assumption. `awaitBind` is bounded, so a listener that never reports
  // cannot hold the flush timer hostage.
  let verdict = listenerVerdict(await Promise.all(starts));
  await recordListenerState(verdict, 'startup');
  const pending = [...verdict.failed, ...verdict.unknown];
  if (verdict.state === 'deaf') {
    log(
      'ERROR NOTHING IS LISTENING. This collector is running and DEAF: ' +
      (verdict.failed.length === 0 && verdict.unknown.length === 0
        ? 'no valid syslog port is configured (check SYSLOG_UDP_PORT / SYSLOG_TCP_PORT).'
        : `every listener failed to bind - ${[...verdict.failed, ...verdict.unknown].map(fmtListenerError).join('; ')}.`) +
      ' Datagrams are being discarded by the OS and are counted nowhere.'
    );
  } else if (verdict.state !== 'listening') {
    log(
      `WARN listening on ${verdict.bound.map(fmtListener).join(', ')} but ` +
      `${pending.length} listener(s) did not bind - ${pending.map(fmtListenerError).join('; ')}`
    );
  }

  const startupBacklog = countReadyFiles();
  if (startupBacklog === null) {
    log('WARN spool: the spool directory could not be listed at startup - the backlog is UNKNOWN, not empty');
  } else if (startupBacklog > 0) {
    log(
      `spool: ${startupBacklog} file(s) waiting` +
      (rearmed > 0 ? ` (including ${rearmed} re-armed)` : '') +
      ` - draining ${BACKLOG_DRAIN_PER_CYCLE} per ${FLUSH_MS}ms flush while listening`
    );
  }

  // ⛔ THREAT ROLLUP RUNS SEPARATELY AND EAGERLY, on purpose.
  //
  // It used to be one of the eleven passes inside the heavy sweep, and the
  // Security tab was consequently HOURS behind: that sweep builds a ~10M-row
  // temp table for the traffic rollups, its wide tier fires once an hour and
  // covers a 6-hour slice per run, so a 24-hour backfill took four hourly
  // passes. An operator opening a SECURITY view expects what the firewalls
  // just reported, not what they reported before lunch.
  //
  // This pass reads syslog_events through the partial log_class index, where
  // an hour of threat events is ~59k rows and ~256ms, so a full 24h rebuild
  // is seconds. Running it immediately at startup means the tab is populated
  // by the time anyone can click it, and re-running the recent window every
  // cycle keeps it current.
  //
  // ⛔ Awaited nowhere: like every sibling timer here it must not let a
  // rejection escape, or an unhandled rejection kills ingest. refreshThreatRollup
  // never throws, and this catch is the second line of that defence.
  //
  // ⛔ BUT IT STILL NEEDS ITS OWN WIDE TIER, for the same reason
  // recomputeWindow() has one. Being outside the sweep also means being
  // outside the sliced wide pass that exists solely to catch LATE arrivals.
  // `received_at` is stamped when the datagram arrives and is never rewritten,
  // so a spool file drained more than the recent window later — a DB outage, a
  // deploy, a quarantined file re-armed at startup, all routine — belongs to a
  // bucket the recent tier no longer covers. With only a startup 24h pass,
  // that bucket stayed permanently under-counted with no error anywhere: the
  // exact LogVault bug rollups.js's header warns about, reintroduced in the
  // one rollup that had opted out of the protection. The wide pass is hourly
  // and unsliced because it can be: it reads the partial log_class index at
  // ~256ms per hour of threat events, so a full 24h rebuild is seconds.
  let threatRunning = false;
  async function threatRollupCycle(hours, tier) {
    // ⛔ Never overlap two passes. They DELETE and re-INSERT the same buckets,
    // and syslog_threat_hourly's UNIQUE NULLS NOT DISTINCT key means the loser
    // aborts its bucket — turning a slow wide pass into an every-cycle error
    // rather than a queued one.
    if (threatRunning) { log(`threat rollup (${tier}) skipped - previous pass still running`); return; }
    if (tier === 'wide') {
      const why = deferWideSweep('threat rollup', threatWideDefers);
      if (why) {
        threatWideDefers += 1;
        log(`threat rollup wide DEFERRED (${threatWideDefers}/${ROLLUP_MAX_CONSECUTIVE_DEFERS}) - ${why}`);
        return;
      }
      threatWideDefers = 0;
    }
    threatRunning = true;
    try {
      const r = await refreshThreatRollup(pool, hours);
      if (r.ok) {
        log(`threat rollup ${tier} (${r.hours}h): ${r.rows} row(s) over ${r.buckets} bucket(s) in ${r.ms}ms`);
      } else {
        log(`ERROR threat rollup ${tier} (${r.hours}h) failed after ${r.ms}ms: ${r.error}`);
      }
    } catch (err) {
      log(`ERROR threat rollup threw: ${err && err.message ? err.message : err}`);
    } finally {
      threatRunning = false;
    }
  }

  // Full window once, now, so the Security tab is not empty for a moment
  // longer than it has to be after a restart.
  threatRollupCycle(ROLLUP_LOOKBACK_HOURS, 'wide');

  const flushTimer = setInterval(() => { flush(); }, FLUSH_MS);
  // Only the recent window on the frequent tick — rebuilding 24h every few
  // minutes would be wasted work, since older buckets cannot change.
  const threatTimer = setInterval(
    () => { threatRollupCycle(ROLLUP_RECENT_HOURS + 1, 'recent'); },
    ROLLUP_INTERVAL_MIN * 60 * 1000,
  );
  // The late-arrival tier. Hourly, matching rollupWideTimer below.
  const threatWideTimer = setInterval(
    () => { threatRollupCycle(ROLLUP_LOOKBACK_HOURS, 'wide'); },
    60 * 60 * 1000,
  );
  const mapTimer = setInterval(() => { refreshDeviceMap(); }, 5 * 60 * 1000);
  const indicatorTimer = setInterval(() => { refreshIndicators(); }, 5 * 60 * 1000);
  const maintTimer = setInterval(() => { maintenance(); }, 60 * 60 * 1000);
  const rollupTimer = setInterval(() => { rollupCycle(false); }, ROLLUP_INTERVAL_MIN * 60 * 1000);
  const rollupWideTimer = setInterval(() => { rollupCycle(true); }, 60 * 60 * 1000);
  // Seed the rollups immediately so a restart does not leave a visible gap
  // until the first timer fires.
  rollupCycle(true);

  // ⛔ A FAILED LISTENER IS RETRIED, NOT MOURNED. The usual cause is a port
  // held by something that is itself transient (a sibling service restarting,
  // a deploy overlapping), so the recoverable outcome is to keep trying — and
  // the alternative, exiting so NSSM restarts the process, would crash-loop at
  // the service throttle and write a health row per attempt. The timer stops
  // itself once nothing is pending, so a healthy collector pays nothing.
  let listenerRetrying = false;
  const listenerRetryTimer = setInterval(async () => {
    if (listenerRetrying || shuttingDown || pending.length === 0) return;
    listenerRetrying = true;
    try {
      const retried = await Promise.all(pending.map((r) => {
        const h = r.protocol === 'udp' ? startUdp(r.port) : startTcp(r.port);
        if (r.protocol === 'udp') udpSockets.push(h.socket); else tcpServers.push(h.socket);
        return awaitBind(h.ready, r.protocol, r.port);
      }));
      const recovered = retried.filter((r) => r.ok === true);
      if (recovered.length > 0) {
        pending.length = 0;
        for (const r of retried) if (r.ok !== true) pending.push(r);
        verdict = listenerVerdict([...verdict.bound, ...retried]);
        log(`listener recovered: now bound on ${verdict.bound.map(fmtListener).join(', ')}`);
        await recordListenerState(verdict, 'rebound');
      }
    } catch (err) {
      log(`WARN listener retry failed: ${err.message}`);
    } finally {
      listenerRetrying = false;
    }
  }, LISTENER_RETRY_MS);

  async function shutdown(signal) {
    if (shuttingDown) return;
    shuttingDown = true;
    log(`${signal} received - draining.`);
    clearInterval(flushTimer);
    clearInterval(listenerRetryTimer);
    clearInterval(mapTimer);
    clearInterval(indicatorTimer);
    clearInterval(maintTimer);
    clearInterval(threatTimer);
    clearInterval(threatWideTimer);
    clearInterval(rollupTimer);
    clearInterval(rollupWideTimer);
    for (const s of udpSockets) { try { s.close(); } catch (_e) {} }
    for (const s of tcpServers) { try { s.close(); } catch (_e) {} }
    // Drain what is in memory so a restart does not lose the current window.
    // Two calls on purpose: the first awaits any in-flight flush (which does
    // NOT touch the current buffer), the second spools whatever arrived while
    // that one was running.
    await flush();
    await flush();
    try { await pool.end(); } catch (_e) {}
    log('stopped cleanly.');
    process.exit(0);
  }
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));

  // ⛔ `collector ready.` USED TO PRINT UNCONDITIONALLY, INCLUDING OVER A
  // COLLECTOR THAT HAD BOUND NOTHING. The closing line of the banner is the
  // one an operator reads after a deploy; it may not claim a state nobody
  // checked.
  if (verdict.state === 'listening') {
    log(`collector ready - listening on ${verdict.bound.map(fmtListener).join(', ')}.`);
  } else if (verdict.state === 'deaf') {
    log('collector started but is NOT LISTENING - see the ERROR above. Ingest is dead.');
  } else {
    log(
      `collector ready on ${verdict.bound.map(fmtListener).join(', ') || 'no port'} ` +
      `(${pending.length} listener(s) still unbound, retried every ${LISTENER_RETRY_MS / 1000}s).`
    );
  }
}

main().catch((err) => {
  console.error(`[collector] fatal: ${err.stack || err.message}`);
  process.exit(1);
});
