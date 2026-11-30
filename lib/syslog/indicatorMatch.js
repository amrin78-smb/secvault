// lib/syslog/indicatorMatch.js
//
// Does this event touch anything on the indicator watchlist? — Phase 1 of
// .ai-codex/indicator-watchlist-proposal.md.
//
// ── WHY THIS IS ITS OWN FILE ──────────────────────────────────────────────
// The decision runs inside `doFlush()` in services/collector.js, which binds
// sockets at module load — tests/moduleLoad.test.js lists that file
// parse-only — so any guard left inside it can only be asserted against its
// SOURCE TEXT, and this repo has twice watched that shape of assertion pass
// over an inverted guard. Same reason lib/syslog/spoolFile.js was extracted.
// Everything below is pure, so every "we could not read it" branch is
// reachable from a test, which is the half a live run can never exercise.
//
// PURE, and the three halves of that word are each load-bearing here:
//   * NO POOL and no I/O. The caller already holds the events in memory.
//   * NO CLOCK. There is no `new Date()` and no `Date.now()` in this file. A
//     hit is dated from the EVENT's own `receivedAt`; dating it from "now"
//     would put a replayed spool file's evidence on the day of the replay.
//   * NEVER THROWS, on any input — null, undefined, numbers, arrays, an
//     object whose getters throw. This runs per event at ~810 events/sec
//     (measured 2026-11-14) immediately after the insert that is the only
//     thing standing between a datagram and permanent loss; a throw here
//     would take the flush, and therefore the spool file, with it.
//
// ── PHASE 1 IS EXACT MATCH ONLY ───────────────────────────────────────────
// Two indicator types, 'domain' and 'ip', compared by SET MEMBERSHIP against
// a Map. Suffix, prefix and CIDR matching are Phase 2 and are deliberately
// NOT implemented and NOT stubbed here: they are the types that reintroduce
// cardinality risk (one suffix indicator can match thousands of DGA
// subdomains in a day), and a half-built inexact matcher is how a cap and its
// overflow disclosure get skipped. With exact matching, `observedValue` always
// equals the indicator's own normalised value, so there is no cardinality risk
// at all.
//
// ⛔ A MISS IS NOT A MEASUREMENT OF ABSENCE. Two separate reasons, and neither
// may be rendered as an all-clear by any surface built on this:
//   * COVERAGE. Measured 2026-11-27, 7 of 17 firewalls send hostname-bearing
//     logs with usable volume, and Palo Alto writes a URL row only for
//     `block-url` and `alert` — there is no plain-allow URL row — so a
//     hostname watchlist sees blocked and alerted requests, not all web
//     traffic. IP indicators read src/dst, which every traffic row carries,
//     so the two types' coverage differs materially and must be stated
//     SEPARATELY, never averaged into one reassuring number.
//   * NORMALISATION. Everything this file cannot confidently read becomes
//     `null` and therefore matches nothing. That is the safe direction — it
//     can only ever under-report — but it is a gap, not a clean result.
//
// ⛔ KNOWN AND ACCEPTED UNDER-REPORT: IPv6 IS NOT CANONICALISED. `normaliseIp`
// lowercases and strips brackets and a `%zone`, and does NOT collapse or
// expand zero groups, so `2001:0db8::1` and `2001:db8::1` are two different
// keys. An indicator typed in one spelling will not match an event written in
// the other. Both sides go through this same function, so a consistent
// spelling works; the inconsistent case MISSES rather than mismatching, which
// is why it is tolerable in Phase 1 — but it is a hole, it is stated here
// rather than discovered later, and closing it means a real address parser,
// not a regex.

'use strict';

// ⛔ THE ONLY REQUIRE, AND THE DATE RULE IS WHY IT EXISTS AT ALL.
// `hit_date` is derived in the SERVER'S LOCAL ZONE: the syslog partitions are
// bounded at local midnight (+07 on the reference deployment) and every
// nightly job writes `CURRENT_DATE`, which PostgreSQL also evaluates locally.
// A UTC-derived date puts every hit on the wrong day for 7 hours out of 24 —
// the exact bug lib/engines/complianceTrend.js shipped and v2.228.2 fixed, in
// the very function imported here. CLAUDE.md's rule is explicit: a third
// reader of a day key must REUSE one of the two existing implementations
// rather than write another.
//
// ⛔ complianceTrend.js, NOT lib/reports/executiveSummary.js's `localDay()`,
// although CLAUDE.md names either. Verified: complianceTrend.js requires
// NOTHING, while executiveSummary.js drags in pdfkit and a dozen engines —
// none of which may reach the collector's hot path or its startup time.
const { isoDay } = require('../engines/complianceTrend');

// Phase 1's two types. Frozen so a caller cannot extend the vocabulary
// without the matcher that would honour it.
const INDICATOR_TYPES = Object.freeze({ DOMAIN: 'domain', IP: 'ip' });

// Which event field the hit was seen on. These strings are stored verbatim in
// `indicator_hits.matched_field`, so they are a schema contract, not labels.
const MATCHED_FIELDS = Object.freeze({
  URL_HOSTNAME: 'url_hostname',
  DST_IP: 'dst_ip',
  SRC_IP: 'src_ip',
});

// ── group key encoding ────────────────────────────────────────────────────
// ⛔ THE GROUPING MUST BE NULL-SAFE, because the database's own grain is
// `UNIQUE NULLS NOT DISTINCT`: `device_id` is legitimately NULL for an
// unmatched sender ("an unmanaged firewall logging to us is a finding, not
// noise" — and never invent one), and `src_ip` can be absent. If two null
// device ids did not group together here, every flush would hand the upsert a
// separate row per occurrence instead of one incremented row, and the counts
// for exactly the senders we know least about would be wrong. The usual
// workaround — an 'unknown' sentinel — is the fabricated-value pattern this
// codebase bans.
const GROUP_SEP = '\u0000';
// A null part renders as this marker. It cannot be produced by a real value
// because a real value always renders LENGTH-PREFIXED and therefore always
// begins with a digit (see `encodePart`).
//
// ⛔ AND THE LENGTH PREFIX IS WHAT DOES THE WORK — THESE TWO CONSTANTS DO NOT,
// WHICH IS MEASURED RATHER THAN ASSUMED. Mutating the separator to '|' and the
// null marker to '' both leave the suite GREEN: with every value encoded as
// `<len>:<value>`, the encoding is injective for ANY separator, and no real
// value can render as '' either. Both are EQUIVALENT MUTANTS, recorded as such
// rather than presented as working guards — the precedent CLAUDE.md sets for
// `isInRange`'s min-side check. Drop the length prefix and both become
// load-bearing immediately: that mutation is RED on its own, and RED again in
// combination with either of these. So the control characters are belt and
// braces; do not "simplify" the length prefix away on the grounds that the
// separator looks like it is already unambiguous.
const NULL_PART = '\u0001';

/**
 * Encode one part of a group key.
 *
 * ⛔ LENGTH-PREFIXED, NOT JUST SEPARATED. A bare `parts.join(sep)` is only
 * collision-free while no value can contain the separator — and these values
 * come off the wire. `observed_value` is a hostname read out of a Palo Alto
 * URL field; `src_user` is whatever the directory put there. A length prefix
 * makes the encoding injective whatever the bytes are, so two different
 * tuples cannot produce one key and two observations can never be merged into
 * one row (which would under-count) or a single one split (which would
 * over-count rows).
 */
function encodePart(value) {
  if (value === null || value === undefined) return NULL_PART;
  const s = typeof value === 'string' ? value : safeString(value);
  if (s === null) return NULL_PART;
  return `${s.length}:${s}`;
}

/**
 * String coercion that cannot throw. An object with a hostile `toString` is
 * not a value — it is unreadable, so it is null.
 */
function safeString(value) {
  try {
    if (typeof value === 'string') return value;
    if (value === null || value === undefined) return null;
    // Deliberately narrow: only a primitive is coerced. An object reaching
    // here is a caller bug, and guessing a string for it would be exactly the
    // fabricated value the rest of this file refuses.
    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
      return String(value);
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Read one property without trusting the object.
 *
 * The event handed in is buildEvent()'s output — a plain object — so this is
 * defence in depth rather than a live hazard. It is here because the contract
 * for this file is "never throws on ANY input", and a getter that throws is
 * the one input a plain property read cannot survive.
 */
function readField(obj, name) {
  if (obj === null || obj === undefined) return null;
  try {
    const v = obj[name];
    return v === undefined ? null : v;
  } catch {
    return null;
  }
}

// ── normalisation ─────────────────────────────────────────────────────────

// Only a dotted quad. Each octet is range- and leading-zero-checked below.
const IPV4_SHAPE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
// Any whitespace at all disqualifies a host or an address.
const HAS_WHITESPACE = /\s/;
// A trailing ':<digits>' whose left-hand side contains no colon of its own.
// The `[^:]+` is what keeps an IPv6 literal out of this branch.
const HOST_WITH_PORT = /^([^:]+):\d+$/;

/**
 * A hostname reduced to its one comparable form, or null.
 *
 * Steps, in order, and each one is answering something a real vendor does:
 *
 *   1. Only a STRING is read. A number, an array or an object is not a
 *      hostname; coercing one would invent a key.
 *   2. trim, lowercase. Hostnames are case-insensitive and both sides of the
 *      comparison go through this function.
 *   3. Everything before the FIRST '/'. Palo Alto writes "host/path" into the
 *      URL field and truncates the whole thing at 255 characters, so the path
 *      half is ROUTINE, not exceptional. Fortinet writes a bare
 *      `f.hostname || f.sni` and Juniper a bare WEBFILTER `url`, so for those
 *      this step is a no-op.
 *   4. A trailing ':port' is dropped — but only when what remains carries no
 *      colon of its own, so an IPv6 literal is never mutilated into something
 *      that looks like an address and is not.
 *   5. ONE trailing '.' is dropped. A fully-qualified name may legitimately
 *      carry the root label, and "evil.com." and "evil.com" are the same host.
 *      Exactly one, so "evil.com.." stays visibly odd rather than being
 *      tidied into a match.
 *
 * ⛔ WHAT IT DOES NOT DO, deliberately:
 *   * It does not validate that the result LOOKS like a domain — no dot
 *     requirement, no TLD list. A hostname indicator may legitimately be a
 *     bare label (an intranet host, a Windows name), and the Phase 2
 *     indicator set from the SleeperWidget assessment contained bare prefixes.
 *   * It does not TRUNCATE to the column's 255 characters. Truncating would
 *     let a 300-character hostname collide with a 255-character indicator —
 *     a fabricated match, which is the one direction this file may not fail
 *     in. An over-long host simply matches nothing.
 *
 * ⛔ The whitespace refusal is applied to the HOST portion, after the path has
 * been cut away, because the path half is junk by construction and may
 * contain anything. The host portion itself may never contain whitespace: a
 * value like "trusted.com evil.com/x" reduces to "trusted.com evil.com",
 * which contains a space and is therefore refused rather than matched against
 * either name.
 *
 * @param {*} raw
 * @returns {string|null} null = could not be read. Never '' and never a
 *   sentinel: an empty string is a value, and a value here means "we know
 *   what this host was".
 */
function normaliseHost(raw) {
  if (typeof raw !== 'string') return null;
  let host = raw.trim().toLowerCase();
  if (host === '') return null;

  const slash = host.indexOf('/');
  if (slash !== -1) host = host.slice(0, slash);
  host = host.trim();

  // A value that was ONLY a path ("/images/a.png") leaves nothing behind.
  if (host === '') return null;
  if (HAS_WHITESPACE.test(host)) return null;

  const withPort = HOST_WITH_PORT.exec(host);
  if (withPort) host = withPort[1];

  if (host.endsWith('.')) host = host.slice(0, -1);

  if (host.length < 1) return null;
  return host;
}

/**
 * An IP address reduced to its one comparable form, or null.
 *
 * ⛔ LEADING ZEROS ARE REFUSED, NOT NORMALISED, and this is the rule with a
 * live incident behind it. CLAUDE.md records that `192.168.010.1` was ACCEPTED
 * by the console-address validator and saved as **192.168.8.1**, because a
 * leading zero makes the WHATWG URL parser read the octet as OCTAL. An
 * ambiguous address has two plausible readings and this file is entitled to
 * neither, so it refuses: "010" could be 10 or 8 and guessing either is how a
 * watchlist ends up watching an address nobody put on it. The same refusal
 * covers `0177.0.0.1`, which is 127.0.0.1 to some resolvers and nothing at all
 * to others.
 *
 * ⛔ NO CIDR. A '/' here is not a prefix length to honour, it is a value this
 * function cannot read, so it is null. CIDR is Phase 2 and needs a masked
 * lookup per distinct prefix length; accepting the syntax now would silently
 * treat `10.0.0.0/8` as an exact indicator that matches one host out of
 * sixteen million, and report that as coverage.
 *
 * @param {*} raw
 * @returns {string|null}
 */
function normaliseIp(raw) {
  if (typeof raw !== 'string') return null;
  let ip = raw.trim().toLowerCase();
  if (ip === '') return null;

  // A bracketed literal, as a URL or a log line writes IPv6. Stripped only
  // when BOTH brackets are present — a lone bracket is a malformed value, and
  // the shape tests below will refuse what is left.
  if (ip.length >= 2 && ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1).trim();

  // A scope/zone suffix identifies an INTERFACE, not an address: 'fe80::1%eth0'
  // and 'fe80::1%eth1' are the same address seen from two links. The zone is
  // dropped so both compare equal; it is not retained anywhere because this
  // function's output is a match key, and `indicator_hits.src_ip` is an INET.
  const pct = ip.indexOf('%');
  if (pct !== -1) ip = ip.slice(0, pct).trim();

  if (ip === '') return null;
  if (HAS_WHITESPACE.test(ip)) return null;

  if (ip.includes(':')) {
    // ⛔ A PERMISSIVE IPv6 TEST, STATED RATHER THAN HIDDEN. Anything carrying
    // a colon and nothing but address characters is taken as written. It is
    // not parsed, so it is not canonicalised (see the file header) and a
    // malformed value becomes an unmatchable key rather than an error. That is
    // the safe direction: the only consequence is a miss.
    return /^[0-9a-f:.]+$/.test(ip) ? ip : null;
  }

  const quad = IPV4_SHAPE.exec(ip);
  if (!quad) return null;
  for (let i = 1; i <= 4; i += 1) {
    const octet = quad[i];
    // The leading-zero refusal. '0' itself is fine; '00' and '010' are not.
    if (octet.length > 1 && octet.startsWith('0')) return null;
    const n = Number(octet);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
  }
  return ip;
}

/**
 * Normalise an indicator's value for its declared type.
 *
 * ⛔ AN UNRECOGNISED TYPE RETURNS null AND DOES NOT FALL BACK TO THE HOSTNAME
 * NORMALISER. Phase 2 adds 'domain_suffix', 'hostname_prefix' and 'cidr';
 * until the matcher for one of those exists, a row carrying it must match
 * NOTHING. A fallback would quietly demote a suffix indicator to an exact one,
 * and a suffix indicator entered against a bare parent domain matches almost
 * nothing — so the watchlist would report itself as watching something it was
 * not. A miss the operator can see beats a silent downgrade.
 */
function normaliseIndicatorValue(type, raw) {
  if (type === INDICATOR_TYPES.DOMAIN) return normaliseHost(raw);
  if (type === INDICATOR_TYPES.IP) return normaliseIp(raw);
  return null;
}

// ── the index ─────────────────────────────────────────────────────────────

function isUsableId(id) {
  return typeof id === 'string' && id.trim() !== '';
}

/**
 * Build the two lookup Maps the hot path uses.
 *
 * Keys are NORMALISED values; values are the indicator's id. The id is what
 * travels onto the hit row, so the indicator's own text never does — a hit
 * records what was ACTUALLY seen, resolved back to its indicator by the FK.
 *
 * ⛔ THE STORED `valueNormalised` IS RE-NORMALISED HERE, and that is not
 * belt-and-braces: it is the only thing that makes the two sides of the
 * comparison provably the same shape. The event side is normalised by this
 * file; if a stored key were ever written by something else — an older row, a
 * feed import, a hand-run SQL INSERT — an unnormalised key would be a key that
 * can NEVER match, i.e. an indicator the operator believes is armed and is
 * not. Both normalisers are idempotent, so re-running them over an
 * already-normalised value changes nothing.
 *
 * ⛔ A ROW THAT CANNOT BE READ IS SKIPPED, NEVER DEFAULTED. No id, an
 * unrecognised type, or a value that normalises to null: all skipped. A
 * skipped row can only ever cause a MISS; admitting one on a guess could cause
 * a hit against a key nobody entered.
 *
 * ⛔ FIRST ROW WINS on a duplicate key, stated rather than left to row order.
 * The schema's UNIQUE (indicator_type, value_normalised) makes an exact
 * duplicate unreachable, but re-normalising CAN collapse two distinct stored
 * spellings onto one key — so the rule has to exist.
 *
 * @param {Array<{id: string, indicatorType: string, valueNormalised: string}>} rows
 * @returns {{domains: Map<string,string>, ips: Map<string,string>, size: number,
 *            isEmpty: () => boolean}}
 */
function buildIndicatorIndex(rows) {
  const domains = new Map();
  const ips = new Map();

  // An unreadable `rows` yields an EMPTY index rather than throwing. The
  // caller's own contract is what protects the feature from that being
  // mistaken for a clean watchlist: lib/syslog/indicatorStore.js keeps the
  // PREVIOUS list when a refresh fails, exactly as buildDeviceMap does, so an
  // empty index never reaches the hot path because a read went wrong.
  const list = Array.isArray(rows) ? rows : [];

  for (const row of list) {
    const id = readField(row, 'id');
    if (!isUsableId(id)) continue;
    const type = readField(row, 'indicatorType');
    const key = normaliseIndicatorValue(type, readField(row, 'valueNormalised'));
    if (key === null) continue;

    const target = type === INDICATOR_TYPES.DOMAIN ? domains : ips;
    if (!target.has(key)) target.set(key, id);
  }

  return Object.freeze({
    domains,
    ips,
    size: domains.size + ips.size,
    isEmpty() {
      return domains.size === 0 && ips.size === 0;
    },
  });
}

/**
 * Is there anything to look up?
 *
 * ⛔ DECIDED FROM THE MAPS, NOT FROM `index.isEmpty()`. The two states this has
 * to tell apart are "no index" and "an index whose Maps are empty", and a
 * caller may hand over a hand-built object with no `isEmpty` at all (every
 * test fixture in this file's suite is entitled to). Trusting a supplied
 * function would also mean trusting it not to throw.
 */
function readMaps(index) {
  const domains = readField(index, 'domains');
  const ips = readField(index, 'ips');
  return {
    domains: domains instanceof Map ? domains : null,
    ips: ips instanceof Map ? ips : null,
  };
}

// ── the match ─────────────────────────────────────────────────────────────

/**
 * Which indicators does this one event touch?
 *
 * At most ONE hit per matched field, so 0..3 entries.
 *
 * ⛔ ONE INDICATOR MATCHING TWO FIELDS YIELDS TWO HITS, and that is correct
 * rather than a duplicate: "we talked TO this address" and "this address
 * talked to us" are different observations with different first steps, and
 * `matched_field` is part of the database's own grain for that reason.
 *
 * ⛔ `observedValue` IS DERIVED FROM THE EVENT, NEVER READ BACK OUT OF THE
 * INDEX. In Phase 1 the two are always equal — that is what exact matching
 * means — so the distinction looks academic today and stops being academic the
 * moment Phase 2 lands an inexact type, where the indicator says
 * `*.example.com` and the thing actually seen is `c2.example.com`. The index
 * holds ids, not text, so there is nothing here to copy by accident; the rule
 * is written down so the Phase 2 author inherits it.
 *
 * ⛔ `srcIp`/`dstIp` ON THE HIT ARE THE NORMALISED FORMS. Those columns are
 * INET, so a value this file could not read as an address could not be stored
 * anyway — and null there honestly means "the vendor reported no readable
 * address", which is a different fact from a wrong one.
 *
 * ⛔ `at` is carried through UNTOUCHED, whatever it is. Validating it is
 * aggregateHits' job, which counts what it cannot date; a fallback clock here
 * would make that count permanently zero.
 *
 * @param {object} event  buildEvent() output
 * @param {object} index  buildIndicatorIndex() output
 * @returns {Array<object>} rawHit[]
 */
function matchEvent(event, index) {
  const hits = [];
  const { domains, ips } = readMaps(index);
  const haveDomains = domains !== null && domains.size > 0;
  const haveIps = ips !== null && ips.size > 0;
  if (!haveDomains && !haveIps) return hits;
  // ⛔ A FAST PATH, NOT A GUARD, and measured as one: removing this line leaves
  // the suite green, because `readField` already answers null for every field
  // of a null object, so a null event produces no hit either way. Kept because
  // it states the intent at the top of the function instead of leaving it to be
  // inferred from a helper — and recorded here so nobody reads it as the thing
  // standing between the hot path and a throw. That is `readField`.
  if (event === null || event === undefined) return hits;

  // Read once. Every field below is nullable by design in eventShape.js, and
  // a null one simply produces no hit — there is no "absent" sentinel to
  // match against, by design.
  const deviceId = orNull(readField(event, 'deviceId'));
  const srcIp = normaliseIp(readField(event, 'srcIp'));
  const dstIp = normaliseIp(readField(event, 'dstIp'));
  const srcUser = orNull(readField(event, 'srcUser'));
  const action = orNull(readField(event, 'action'));
  const logClass = orNull(readField(event, 'logClass'));
  const logSubtype = orNull(readField(event, 'logSubtype'));
  const at = readField(event, 'receivedAt');

  const push = (indicatorId, matchedField, observedValue) => {
    hits.push({
      indicatorId,
      deviceId,
      matchedField,
      observedValue,
      srcIp,
      srcUser,
      dstIp,
      action,
      logClass,
      logSubtype,
      at,
    });
  };

  // Hostname first, then destination, then source — a fixed order, so a
  // caller that writes hits in the order received gets a deterministic result.
  if (haveDomains) {
    const host = normaliseHost(readField(event, 'urlHostname'));
    if (host !== null) {
      const id = domains.get(host);
      if (id !== undefined) push(id, MATCHED_FIELDS.URL_HOSTNAME, host);
    }
  }

  if (haveIps) {
    if (dstIp !== null) {
      const id = ips.get(dstIp);
      if (id !== undefined) push(id, MATCHED_FIELDS.DST_IP, dstIp);
    }
    if (srcIp !== null) {
      const id = ips.get(srcIp);
      if (id !== undefined) push(id, MATCHED_FIELDS.SRC_IP, srcIp);
    }
  }

  return hits;
}

/**
 * A field that is only a value when it is a non-empty string.
 *
 * '' is not a username, an action or a log class — it is the absence of one,
 * and storing it would make "the vendor reported nothing" indistinguishable
 * from "the vendor reported the empty string" in a TEXT column.
 */
function orNull(value) {
  if (typeof value === 'string') {
    const t = value.trim();
    return t === '' ? null : t;
  }
  return value === undefined ? null : value;
}

// ── aggregation ───────────────────────────────────────────────────────────

/**
 * A usable Date, or null.
 *
 * Both of the row's timestamp columns are NOT NULL, so a hit whose moment
 * cannot be read cannot become a row at all. An Invalid Date is not a moment.
 */
function toDate(value) {
  try {
    const d = value instanceof Date ? value : new Date(value);
    return Number.isNaN(d.getTime()) ? null : d;
  } catch {
    return null;
  }
}

/**
 * Collapse raw hits onto the database's own grain.
 *
 * Grain: (indicatorId, deviceId, srcIp, matchedField, observedValue, hitDate),
 * which is `indicator_hits_grain` verbatim. `hitCount` is summed,
 * `firstSeenAt`/`lastSeenAt` are the min and max — chosen so the upsert's
 * `LEAST`/`GREATEST` and this function cannot disagree, and so a spool replay
 * cannot move either timestamp.
 *
 * ⛔ A HIT WHOSE DATE CANNOT BE DERIVED IS DROPPED AND COUNTED, NEVER DATED.
 * Both wrong answers were available and both are worse: silently dropping it
 * loses an observation that something on the fleet touched a known indicator,
 * and substituting today's date files that observation on a day it did not
 * happen — into a PERMANENT table, during an investigation that will be read
 * as a timeline. The count is the disclosure, and it is the caller's to
 * surface; this function will not invent a moment to avoid reporting a gap.
 *
 * ⛔ `undatable` IS A COUNT, NOT A FLAG. One undatable hit among a thousand
 * and a thousand among a thousand are different situations.
 *
 * ⛔ NON-GROUPING FIELDS TAKE THE FIRST NON-NULL VALUE SEEN and a later null
 * NEVER ERASES AN EARLIER REAL ONE. This is the JS half of the upsert's
 * `COALESCE(EXCLUDED.x, indicator_hits.x)`: within one flush, two events on
 * the same grain where only the first carried a username must not aggregate
 * into a row with no username — the two halves of the write path would then
 * disagree about the same rule.
 *
 * @param {Array<object>} rawHits  matchEvent() output, concatenated
 * @returns {{rows: Array<object>, undatable: number}}
 */
function aggregateHits(rawHits) {
  const grouped = new Map();
  let undatable = 0;

  const list = Array.isArray(rawHits) ? rawHits : [];

  for (const hit of list) {
    const indicatorId = readField(hit, 'indicatorId');
    if (!isUsableId(indicatorId)) {
      // ⛔ UNREACHABLE FROM matchEvent, whose indicatorId is always a Map
      // value that buildIndicatorIndex already proved to be a non-empty
      // string. It is dropped rather than counted because `undatable` means
      // one specific thing — "the moment could not be read" — and widening it
      // to mean "malformed somehow" would make the only number this function
      // discloses unreadable. A caller fabricating hits is a programming
      // error, and the test suite is where that is caught.
      continue;
    }

    const hitDate = isoDay(readField(hit, 'at'));
    const when = toDate(readField(hit, 'at'));
    // Both are required and for different columns: hit_date is a DATE and the
    // two seen-at columns are TIMESTAMPTZ. A value that yields one and not the
    // other is still a hit that cannot be stored honestly.
    if (hitDate === null || when === null) {
      undatable += 1;
      continue;
    }

    const matchedField = readField(hit, 'matchedField');
    const observedValue = readField(hit, 'observedValue');
    const deviceId = readField(hit, 'deviceId');
    const srcIp = readField(hit, 'srcIp');

    const key = [
      encodePart(indicatorId),
      encodePart(deviceId),
      encodePart(srcIp),
      encodePart(matchedField),
      encodePart(observedValue),
      encodePart(hitDate),
    ].join(GROUP_SEP);

    const existing = grouped.get(key);
    if (existing === undefined) {
      grouped.set(key, {
        indicatorId,
        deviceId: deviceId === undefined ? null : deviceId,
        matchedField: matchedField === undefined ? null : matchedField,
        observedValue: observedValue === undefined ? null : observedValue,
        srcIp: srcIp === undefined ? null : srcIp,
        srcUser: readField(hit, 'srcUser'),
        dstIp: readField(hit, 'dstIp'),
        action: readField(hit, 'action'),
        logClass: readField(hit, 'logClass'),
        logSubtype: readField(hit, 'logSubtype'),
        hitDate,
        hitCount: 1,
        firstSeenAt: when,
        lastSeenAt: when,
      });
      continue;
    }

    existing.hitCount += 1;
    if (when.getTime() < existing.firstSeenAt.getTime()) existing.firstSeenAt = when;
    if (when.getTime() > existing.lastSeenAt.getTime()) existing.lastSeenAt = when;
    // First non-null wins, for the COALESCE reason above.
    for (const field of ['srcUser', 'dstIp', 'action', 'logClass', 'logSubtype']) {
      if (existing[field] === null || existing[field] === undefined) {
        const v = readField(hit, field);
        if (v !== null) existing[field] = v;
      }
    }
  }

  return { rows: Array.from(grouped.values()), undatable };
}

module.exports = {
  // vocabulary
  INDICATOR_TYPES,
  MATCHED_FIELDS,
  // normalisation
  normaliseHost,
  normaliseIp,
  normaliseIndicatorValue,
  // the hot path
  buildIndicatorIndex,
  matchEvent,
  aggregateHits,
};
