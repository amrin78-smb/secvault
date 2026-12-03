// lib/syslog/indicatorMatch.js
//
// Does this event touch anything on the indicator watchlist? — Phases 1 and 2
// of .ai-codex/indicator-watchlist-proposal.md.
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
// ── THE FOUR INDICATOR TYPES ──────────────────────────────────────────────
//   domain           exact hostname          Phase 1, live since v2.238.0
//   ip               exact address           Phase 1
//   domain_suffix    apex AND any subdomain  Phase 2
//   hostname_prefix  hostname starts with    Phase 2
//
// ⛔ `cidr` IS DELIBERATELY ABSENT AND IS PHASE 2b, FOR A MEASURED REASON
// RATHER THAN A DIFFICULTY. The whole hostname axis — every suffix and prefix
// indicator combined, against every hostname-bearing event on the fleet — is
// ~27,000 distinct (device, src, hostname) grains/day, about 4 MB/day, and
// distinct `url_hostname` fleet-wide is only 576/hour. A CIDR indicator reads
// `dst_ip`, which EVERY traffic row carries: ~5.4M rows/day, about 816 MB/day,
// a ~200x difference. That needs its own row budget argued on measured
// cardinality, and the originating use case needed none of it — the
// SleeperWidget indicator set published no IP addresses at all. So the type is
// not here and not stubbed, and `normaliseIndicatorValue` returns null for it,
// which is the one direction that cannot manufacture a match.
// ⛔ A v6 CIDR was refused for a second, independent reason that still applies
// whenever 2b is built: a 128-bit mask needs BigInt or a four-word split, and a
// matcher that is subtly wrong on a watchlist UNDER-reports. Exact `ip`
// indicators cover IPv6 today and are unaffected.
//
// ⛔ `domain_suffix` MATCHES THE APEX TOO, DELIBERATELY. An analyst writing
// "any subdomain of viewpoint3dearth.com" means viewpoint3dearth.com as well,
// and on a watchlist the safe direction is WIDER: a false positive costs an
// analyst a minute, a false negative is a missed compromise. Do not "fix" this
// into subdomains-only.
//
// ⛔ THE SUFFIX WALK IS BOUNDED BY THE INDICATOR LIST, NOT BY THE HOSTNAME,
// and that bound is EXACT rather than a guessed depth limit.
// `buildIndicatorIndex` records `maxSuffixLabels` — the largest label count of
// any suffix indicator it armed — and `matchEvent` generates candidates
// apex-first up to that many labels and no further. A suffix indicator of N
// labels can only ever equal a candidate of N labels, so stopping there loses
// nothing; the consequence is that a two-label watchlist costs two lookups per
// event even against a pathological 200-label hostname. A magic depth cap
// would be both arbitrary and capable of missing a real match.
//
// ⛔ THE PREFIX COST IS LINEAR IN THE PREFIX-LIST LENGTH AND IS BOUNDED BY
// NOTHING, WHICH IS THE ONE PERFORMANCE INPUT THIS FILE CANNOT HIDE.
// `hostname_prefix` is not a set lookup and cannot be made into one, so every
// hostname-bearing event is tested against EVERY prefix indicator. It runs ONLY
// on events carrying a hostname — measured 2026-09-21 at 1.3% of the stream
// (18,723 of 1,405,000 in a 20-minute sample) — and the arithmetic is stated
// here so list size is never an unstated input:
//
//     910k hostname-bearing events/day
//       x    500 prefix indicators  ~=   91 s CPU/day   (~0.1% of one core)
//       x  5,000 prefix indicators  ~=  15 min CPU/day
//
// ⛔ **500 PREFIX INDICATORS IS THE STATED MAXIMUM.** Beyond it what degrades
// is the per-flush latency rather than the daily total, and the collector's
// flush is what stands between a datagram and permanent loss.
// ⛔ THIS FILE DOES NOT ENFORCE THAT CEILING, AND THAT IS A DECISION. Disarming
// an indicator an operator entered is a silent FALSE NEGATIVE — the failure
// this whole module is written to avoid — and it would be traded for ~0.1% of
// a core. Enforcement belongs in the store's creation-time validation, where
// the operator is standing and can be told; the same place the reason for
// refusing a v6 CIDR belongs. An index that armed 5,000 prefixes would report
// them honestly in `size`, which is how anyone would find out.
//
// ⛔ A PREFIX MUST BE AT LEAST `MIN_PREFIX_CHARS` LONG AFTER NORMALISATION, and
// a shorter one is REFUSED rather than armed. A one-character prefix matches a
// large fraction of every hostname on the fleet, so it would turn every flush
// into thousands of writes — and the one property this feature sells is that it
// costs NOTHING when it finds nothing. Write cost is zero on a clean fleet.
//
// ── NAMED GAPS, STATED RATHER THAN DISCOVERED LATER ───────────────────────
// ⛔ A REFUSAL CARRIES NO MACHINE-READABLE REASON, which is a real limitation:
// `normaliseIndicatorValue` returns `string|null` and has nowhere to put one,
// so an operator learns a row was not armed (the index's `rejected` count)
// but not why. The place to say why is the store's own validation when the
// indicator is CREATED, which is where the operator is standing.
//
// ⛔ A MISS IS NOT A MEASUREMENT OF ABSENCE. Two separate reasons, and neither
// may be rendered as an all-clear by any surface built on this:
//   * COVERAGE. Measured 2026-11-27, 7 of 17 firewalls send hostname-bearing
//     logs with usable volume, and Palo Alto writes a URL row only for
//     `block-url` and `alert` — there is no plain-allow URL row — so a
//     hostname watchlist (exact, suffix or prefix alike) sees blocked and
//     alerted requests, not all web traffic. An `ip` indicator reads src/dst,
//     which every traffic row carries, so the two families' coverage differs
//     materially and must be stated SEPARATELY, never averaged into one
//     reassuring number.
//   * NORMALISATION. Everything this file cannot confidently read becomes
//     `null` and therefore matches nothing. That is the safe direction — it
//     can only ever under-report — but it is a gap, not a clean result.
//
// ⛔ IPv6 IS NOW CANONICALISED, WHICH CHANGES THE MEANING OF A STORED
// `value_normalised` (Phase 2). Phase 1 lowercased and stripped brackets and a
// `%zone` but did not collapse zero groups, so `2001:0db8::1` and
// `2001:db8::1` were two keys and an indicator typed in one spelling missed an
// event written in the other. `normaliseIp` now expands `::`, strips each
// group's leading zeros and lowercases, so both become
// `2001:db8:0:0:0:0:0:1`.
// ⛔ TWO CONSEQUENCES OF THE DEPLOY THAT LANDS IT, BOTH NIL TODAY AND NEITHER
// NIL NEXT TIME:
//   1. Every stored IPv6 `value_normalised` changes meaning. It is RE-DERIVED
//      at each index build (see `buildIndicatorIndex`), so an old row starts
//      matching again rather than sitting dead — but that is a property of
//      this builder, not a migration anybody ran.
//   2. `observed_value` IS IN THE HIT GRAIN, so an IPv6 hit in flight across
//      the deploy writes a NEW row and stops incrementing the old one: one
//      host's day split across two rows, with nothing saying they are the
//      same thing.
// ⛔ BOTH ARE NIL ONLY BECAUSE `threat_indicators` HELD ZERO ROWS ON
// 2026-11-30, verified after the Phase 1 acceptance plants were removed. Any
// later change to a normaliser is a data migration of `value_normalised` AND a
// grain change for anything in flight.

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

// The four types. Frozen so a caller cannot extend the vocabulary without the
// matcher that would honour it.
const INDICATOR_TYPES = Object.freeze({
  DOMAIN: 'domain',
  IP: 'ip',
  DOMAIN_SUFFIX: 'domain_suffix',
  HOSTNAME_PREFIX: 'hostname_prefix',
});

/**
 * ⛔ ONE TABLE MAPPING A TYPE TO ITS BUCKET, AND IT IS THE REASON B1 CANNOT
 * RECUR. The shipped Phase 1 builder dispatched with
 *
 *     const target = type === INDICATOR_TYPES.DOMAIN ? domains : ips;
 *
 * which was harmless while two types existed — `normaliseIndicatorValue`
 * returned null for everything else, so `ips` only ever saw genuine `ip`
 * rows — and became four silent faults the moment a third type was added:
 *   * a `domain_suffix` row landed in `ips` and could never match;
 *   * `size` still INCREMENTED, so the collector's own disclosure reported
 *     that row as ARMED — the guard built for exactly this, defeated by it;
 *   * the loader's `ORDER BY indicator_type, value_normalised` puts
 *     `domain_suffix` BEFORE `ip` alphabetically and the builder is
 *     first-row-wins, so a mis-filed row EVICTED the genuine IP indicator
 *     holding that key, and the skip count then blamed the wrong row;
 *   * a normalised CIDR network would have become a matchable exact IPv4 key,
 *     firing on one host while being reported as range coverage — a fabricated
 *     match, which `normaliseIp`'s own comment names as the one direction this
 *     file may not fail in.
 *
 * ⛔ EVERYTHING DOWNSTREAM IS DERIVED FROM THIS TABLE BY ITERATION — `size`,
 * `isEmpty()`, `readMaps()` and `matchEvent`'s own gate. Naming a SUBSET of the
 * buckets in any one of them is what made those four faults silent, and a fix
 * applied to one of two gates is the trap this repo records from v2.228.10.
 * Adding a type is one entry here; forgetting one is a REJECTED row, counted.
 */
const BUCKET_PROPERTY = Object.freeze({
  [INDICATOR_TYPES.DOMAIN]: 'domains',
  [INDICATOR_TYPES.IP]: 'ips',
  [INDICATOR_TYPES.DOMAIN_SUFFIX]: 'suffixes',
  [INDICATOR_TYPES.HOSTNAME_PREFIX]: 'prefixes',
});

// Which event field the hit was seen on. These strings are stored verbatim in
// `indicator_hits.matched_field`, so they are a schema contract, not labels.
// ⛔ THE FIELD, NOT THE TYPE. A suffix hit on a hostname is `url_hostname`,
// exactly as an exact `domain` hit is: the column records WHERE it was seen,
// and which indicator matched is already carried by `indicator_id`.
const MATCHED_FIELDS = Object.freeze({
  URL_HOSTNAME: 'url_hostname',
  DST_IP: 'dst_ip',
  SRC_IP: 'src_ip',
});

// ⛔ See the header: a prefix shorter than this is refused, not armed.
const MIN_PREFIX_CHARS = 3;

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
// WHICH IS MEASURED RATHER THAN ASSUMED. THREE mutations of this family are
// EQUIVALENT and all three leave the suite GREEN: the separator to '|', the
// null marker to '', and `.join(GROUP_SEP)` to `.join('')` — because with
// every value encoded as `<type>:<len>:<value>` the encoding is injective with
// NO separator at all, and no real value can render as ''. They are recorded
// as equivalent mutants rather than presented as working guards — the
// precedent CLAUDE.md sets for `isInRange`'s min-side check — so that the next
// reader who mutates one does not think they have found something. Drop the
// length prefix and all three become load-bearing immediately: that mutation
// is RED on its own, and RED again in combination with any of these. So the
// control characters are belt and braces; do not "simplify" the length prefix
// away on the grounds that the separator looks like it is already
// unambiguous.
const NULL_PART = '\u0001';

/**
 * Encode one part of a group key.
 *
 * ⛔ LENGTH-PREFIXED, NOT JUST SEPARATED. A bare `parts.join(sep)` is only
 * collision-free while no value can contain the separator — and these values
 * come off the wire. `observed_value` is a hostname read out of a Palo Alto
 * URL field; `src_user` is whatever the directory put there. A length prefix
 * makes the encoding injective ACROSS BYTE SEQUENCES, so two different tuples
 * cannot produce one key and two observations can never be merged into one row
 * (which would under-count) or a single one split (which would over-count).
 *
 * ⛔ AND IT IS NOT INJECTIVE ACROSS TYPES UNLESS THE TYPE IS IN THE KEY, WHICH
 * THE EARLIER WORDING OF THIS DOCSTRING CLAIMED IT WAS. `safeString` collapses
 * a primitive to its text first, so before the `${t}:` tag below, `42` and
 * `'42'` both encoded as `2:42` and `true` and `'true'` both as `4:true` —
 * two different grains merged into one row. The tag is `typeof value`, which
 * is drawn from a fixed set of lowercase words, none a prefix of another, and
 * is followed by ':' and a digit run — so the whole encoding stays injective.
 *
 * ⛔ AN UNREADABLE VALUE KEYS AS `NULL_PART`, AND THAT BRANCH IS NOW BELT AND
 * BRACES RATHER THAN THE FIX. The fix is in `aggregateHits`, which SANITISES a
 * grain value it cannot encode to null and then builds the key FROM THE
 * SANITISED LOCAL — so an unreadable value never reaches this function from
 * that call site at all. Measured: giving this branch a distinct
 * `${t}:unreadable` key leaves the suite GREEN, because nothing routes an
 * unreadable value here any more. An EQUIVALENT MUTANT, recorded as one rather
 * than presented as a working guard.
 * ⛔ THAT STRUCTURE IS THE POINT, AND IT IS STRONGER THAN TWO BRANCHES AGREEING.
 * The old code destroyed evidence because the key and the row were computed
 * from DIFFERENT values: it keyed an object as null — pooling the hit with the
 * UNATTRIBUTED-SENDER row — while emitting a row that still carried the object,
 * which `$N::uuid` rejects, which loses the whole 500-row chunk. Deriving the
 * key from the stored values makes that entire class of disagreement
 * impossible instead of handled. Hit rows cannot be reconstructed:
 * `syslog_events` has aged out by the time anyone looks.
 */
function encodePart(value) {
  if (value === null || value === undefined) return NULL_PART;
  const t = typeof value;
  const s = t === 'string' ? value : safeString(value);
  if (s === null) return NULL_PART;
  return `${t}:${s.length}:${s}`;
}

/**
 * Can `encodePart` represent this value distinguishably from every other?
 *
 * ⛔ THE POINT IS NOT VALIDATION, IT IS THAT THE KEY MUST IDENTIFY THE ROW.
 * `null` is a value this module carries (an unmatched sender legitimately has
 * no device), so it is encodable. An object, a symbol or a function is NOT:
 * `safeString` refuses to guess a string for one, so it keys as `NULL_PART`,
 * and the only way the stored row can match that key is to be null too.
 */
function isEncodableGrainValue(value) {
  if (value === null || value === undefined) return true;
  if (typeof value === 'string') return true;
  return safeString(value) !== null;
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
// A single IPv6 group: one to four hex digits.
const IPV6_GROUP = /^[0-9a-f]{1,4}$/;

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
 *      half is ROUTINE, not exceptional — confirmed on production 2026-11-30,
 *      where `www.bing.com` matched 1,438 times with `observed_value` coming
 *      back bare. Fortinet writes a bare `f.hostname || f.sni` and Juniper a
 *      bare WEBFILTER `url`, so for those this step is a no-op.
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
 *     bare label (an intranet host, a Windows name).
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
 * A `domain_suffix` indicator reduced to the form `matchEvent` compares, or
 * null.
 *
 * ⛔ IT IS NOT `normaliseHost`, AND THE TRAILING DOT IS WHY. A hostname's
 * trailing dot is the root label and one of them is dropped; a suffix's
 * trailing dots carry no information at all, so ALL of them go — otherwise
 * `viewpoint3dearth.com.` would be armed as a suffix that no normalised
 * hostname can ever end with, i.e. a dead indicator the operator believes is
 * live.
 *
 * ⛔ A LEADING DOT IS STRIPPED, because `.viewpoint3dearth.com` is how half of
 * the industry writes "any subdomain of" and the apex is included anyway (see
 * the header). Stripping it is a widening in the safe direction; refusing it
 * would arm nothing and say nothing.
 *
 * ⛔ AN EMPTY LABEL IS REFUSED rather than armed. `evil..com` cannot match any
 * well-formed hostname, so arming it produces an indicator that is silently
 * dead for ever; refusing it makes the row visible in the collector's
 * post-refresh count of rows it could not use.
 *
 * ⛔ A ONE-LABEL SUFFIX IS ALLOWED, and that is a deliberate acceptance of
 * risk rather than an oversight. `corp` is a real internal domain and
 * refusing it would break a legitimate watchlist entry; `com` is a real entry
 * too and would match most of the fleet's web traffic. A shape rule cannot
 * tell the two apart, so the refusal is not made here. ⛔ There is no
 * distinct-value cap behind it either (see `aggregateHits`): the whole
 * hostname axis is ~4 MB/day, so what a one-label suffix costs is a noisy
 * watchlist rather than a storage risk, and the operator can see it in `size`
 * and withdraw it.
 */
function normaliseSuffix(raw) {
  if (typeof raw !== 'string') return null;
  let v = raw.trim().toLowerCase();
  if (v === '') return null;

  const slash = v.indexOf('/');
  if (slash !== -1) v = v.slice(0, slash);
  v = v.trim();
  if (HAS_WHITESPACE.test(v)) return null;

  v = v.replace(/^\.+/, '').replace(/\.+$/, '');
  if (v === '') return null;                       // zero labels

  const labels = v.split('.');
  if (labels.some((l) => l === '')) return null;    // an empty interior label
  return labels.join('.');
}

/**
 * A `hostname_prefix` indicator, or null.
 *
 * ⛔ TAKEN LITERALLY, with no dot handling in either direction. A trailing dot
 * is the whole point — `etailers.` anchors at a label boundary while
 * `etailers` would also match `etailersupply.example.com` — so it must
 * survive, and a leading dot is left alone because `normaliseHost` can
 * legitimately return a value starting with '.', so such a prefix is not
 * provably dead and this function is not entitled to guess at the intent.
 *
 * ⛔ MINIMUM LENGTH IS THE ONLY REFUSAL THAT MATTERS HERE. See the header: a
 * one- or two-character prefix matches a large fraction of every hostname on
 * the fleet, and there is no cap behind it to absorb that.
 */
function normalisePrefix(raw) {
  if (typeof raw !== 'string') return null;
  let v = raw.trim().toLowerCase();
  if (v === '') return null;

  const slash = v.indexOf('/');
  if (slash !== -1) v = v.slice(0, slash);
  v = v.trim();
  if (v === '') return null;
  if (HAS_WHITESPACE.test(v)) return null;
  if (v.length < MIN_PREFIX_CHARS) return null;
  return v;
}

/**
 * Parse a validated dotted quad into a 32-bit integer, or null.
 *
 * Reuses `normaliseIp`'s refusals by construction: the string must already
 * have passed the quad shape, the 0-255 range and the leading-zero test. Its
 * only caller is the IPv4-tail branch of `canonicaliseIpv6`.
 */
function ipv4ToInt(ip) {
  const quad = IPV4_SHAPE.exec(ip);
  if (!quad) return null;
  let n = 0;
  for (let i = 1; i <= 4; i += 1) {
    const octet = quad[i];
    if (octet.length > 1 && octet.startsWith('0')) return null;
    const v = Number(octet);
    if (!Number.isInteger(v) || v < 0 || v > 255) return null;
    n = (n * 256) + v;
  }
  return n >>> 0;
}

/**
 * Expand an IPv6 literal to its canonical comparable form, or null.
 *
 * Output is the eight groups, uncompressed, each with leading zeros stripped,
 * lowercased: `2001:0db8::1` and `2001:db8::1` both become
 * `2001:db8:0:0:0:0:0:1`. The UNCOMPRESSED form is chosen because it is
 * trivially canonical — RFC 5952's compression rules have their own edge cases
 * (which run of zeros, and never a single group) and a subtly wrong
 * compressor would produce two keys for one address, which is the exact defect
 * this function exists to close. The operator's own spelling is preserved by
 * the caller in `threat_indicators.value`; this is only the match key.
 *
 * ⛔ STRICT NOW, WHERE PHASE 1 WAS PERMISSIVE. A malformed literal used to
 * become an unmatchable key; it is now null, so the row is never armed and is
 * counted. An unmatchable key and a refusal have the same effect on matching
 * and very different effects on what an operator can find out.
 *
 * ⛔ AN EMBEDDED IPv4 TAIL IS SUPPORTED (`::ffff:192.168.1.1`) because that is
 * how a v4-mapped address is written everywhere, and reading it as 'not an
 * address' would refuse a real one.
 */
function canonicaliseIpv6(raw) {
  if (typeof raw !== 'string' || raw === '') return null;
  let s = raw;

  // At most one '::'.
  const parts = s.split('::');
  if (parts.length > 2) return null;

  // A trailing dotted quad occupies the last two groups.
  let tail = [];
  const lastColon = s.lastIndexOf(':');
  const after = lastColon === -1 ? '' : s.slice(lastColon + 1);
  if (after.includes('.')) {
    const n = ipv4ToInt(after);
    if (n === null) return null;
    tail = [((n >>> 16) & 0xFFFF).toString(16), (n & 0xFFFF).toString(16)];
    s = s.slice(0, lastColon + 1);
    // Re-split: removing the quad may have left a trailing ':'.
    //
    // ⛔ A TRAILING `::` IS THE COMPRESSION MARKER AND MUST BE KEPT WHOLE. This
    // used to strip ONE character from it, leaving a lone `:` — which produces
    // an empty group in `readGroups` and returns null, so every `::`-compressed
    // address whose IPv4 tail abuts the compression was refused outright.
    // Measured: `::192.168.1.1`, `::13.1.68.3` and `64:ff9b::1.2.3.4` (the
    // RFC 6052 NAT64 well-known prefix) all returned null, while the
    // uncompressed `0:0:0:0:0:0:192.168.1.1` normalised fine — two spellings of
    // one address disagreeing.
    // ⛔ IT COST BOTH SIDES OF THE COMPARISON, which is why it is worth fixing
    // even though firewalls usually log v6 in hex: an INDICATOR typed that way
    // is counted in `rejected` and never armed, and an EVENT logged that way
    // normalises to null, so it is never looked up in the `ips` bucket AND the
    // hit row written for any other indicator on that event stores a null
    // address. Under-reporting only, which is the safe direction — but silent.
    // ⛔ The `else if` was always right for `::ffff:1.2.3.4`, where an explicit
    // group sits between the compression and the quad, and that is the one
    // spelling the docstring named — which is how this survived.
    if (s.endsWith('::')) { /* keep: dropping a colon here breaks the marker */ }
    else if (s.endsWith(':')) s = s.slice(0, -1);
  }

  const halves = s.split('::');
  if (halves.length > 2) return null;

  const readGroups = (text) => {
    if (text === '') return [];
    const out = [];
    for (const g of text.split(':')) {
      if (!IPV6_GROUP.test(g)) return null;
      out.push(g.replace(/^0+(?=.)/, ''));
    }
    return out;
  };

  let groups;
  if (halves.length === 1) {
    const only = readGroups(halves[0]);
    if (only === null) return null;
    groups = only.concat(tail);
    if (groups.length !== 8) return null;
  } else {
    const left = readGroups(halves[0]);
    const right = readGroups(halves[1]);
    if (left === null || right === null) return null;
    const fixed = left.length + right.length + tail.length;
    if (fixed > 8) return null;
    // '::' must stand for AT LEAST one group; `1:2:3:4:5:6:7::8` is not legal
    // and must not be quietly accepted as the same address as without it.
    if (fixed === 8) return null;
    const zeros = new Array(8 - fixed).fill('0');
    groups = left.concat(zeros, right, tail);
  }

  return groups.join(':');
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
 * ⛔ A '/' IS NOT A PREFIX LENGTH TO HONOUR. `10.0.0.0/8` is not an address,
 * so it is null — and there is no `cidr` type behind it in this phase either
 * (see the header). Accepting the syntax here would turn a range indicator
 * into an exact one that fires on a single host, which is a fabricated match
 * reported as range coverage.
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
  // ⛔ BOTH BRACKETS, AND THE `&&` IS LOAD-BEARING: stripping on either one
  // alone does not refuse a malformed value, it REINTERPRETS it into a
  // different well-formed key — measured, '[2001:db8::1' becomes
  // '2001:db8::' and '2001:db8::1]' becomes '001:db8::1', either of which can
  // collide with a real indicator. A fabricated match, in the one direction
  // this function may not fail in. ⛔ The `length >= 2` test is an equivalent
  // mutant and is recorded as one: a one-character string cannot both start
  // with '[' and end with ']', so it can never fire. Kept for symmetry with
  // the slice below rather than presented as a working guard.
  if (ip.length >= 2 && ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1).trim();

  // A scope/zone suffix identifies an INTERFACE, not an address: 'fe80::1%eth0'
  // and 'fe80::1%eth1' are the same address seen from two links. The zone is
  // dropped so both compare equal; it is not retained anywhere because this
  // function's output is a match key, and `indicator_hits.src_ip` is an INET.
  const pct = ip.indexOf('%');
  if (pct !== -1) ip = ip.slice(0, pct).trim();

  if (ip === '') return null;
  if (HAS_WHITESPACE.test(ip)) return null;

  if (ip.includes(':')) return canonicaliseIpv6(ip);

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
 * ⛔ AN UNRECOGNISED TYPE RETURNS null AND DOES NOT FALL BACK TO ANY OF THE
 * FOUR NORMALISERS. A fallback would quietly demote one type to another — a
 * suffix read as an exact domain matches almost nothing, and a `cidr` read as
 * an exact address matches ONE HOST while being reported as range coverage —
 * so the watchlist would report itself as watching something it was not. A
 * miss the operator can see beats a silent downgrade. ⛔ `cidr` is among the
 * types this returns null for, deliberately, until Phase 2b.
 */
function normaliseIndicatorValue(type, raw) {
  if (type === INDICATOR_TYPES.DOMAIN) return normaliseHost(raw);
  if (type === INDICATOR_TYPES.IP) return normaliseIp(raw);
  if (type === INDICATOR_TYPES.DOMAIN_SUFFIX) return normaliseSuffix(raw);
  if (type === INDICATOR_TYPES.HOSTNAME_PREFIX) return normalisePrefix(raw);
  return null;
}

// ── the index ─────────────────────────────────────────────────────────────

function isUsableId(id) {
  return typeof id === 'string' && id.trim() !== '';
}

function labelCount(suffix) {
  let n = 1;
  for (let i = 0; i < suffix.length; i += 1) if (suffix[i] === '.') n += 1;
  return n;
}

/**
 * Which index property holds this type's bucket, or null if nothing does.
 *
 * ⛔ `hasOwnProperty`, NOT A BARE LOOKUP. `BUCKET_PROPERTY['constructor']` and
 * `['__proto__']` resolve through the prototype chain, so a row whose
 * `indicator_type` is one of those words would otherwise be routed to a
 * property name that is not a bucket at all.
 */
function bucketPropertyFor(type) {
  if (typeof type !== 'string') return null;
  return Object.prototype.hasOwnProperty.call(BUCKET_PROPERTY, type)
    ? BUCKET_PROPERTY[type]
    : null;
}

/**
 * Build the lookup structures the hot path uses.
 *
 * Keys are NORMALISED values; values are the indicator's id. The id is what
 * travels onto the hit row, so the indicator's own text never does — a hit
 * records what was ACTUALLY seen, resolved back to its indicator by the FK.
 *
 * Shape:
 *   domains          Map<host, id>          exact
 *   ips              Map<address, id>       exact
 *   suffixes         Map<suffix, id>        walked apex-first
 *   prefixes         Map<prefix, id>        iterated
 *   maxSuffixLabels  the largest label count armed in `suffixes` (0 if none)
 *   size             how many indicators are ARMED, summed over every bucket
 *   rejected         how many rows could NOT be armed
 *   duplicates       how many rows normalised onto a key already armed
 *   isEmpty()        size === 0
 *
 * ⛔ `size` IS SUMMED BY ITERATING THE BUCKETS, never by naming two of them.
 * See `BUCKET_PROPERTY`: naming a subset is precisely what made B1's four
 * faults silent, and `size` is the number the collector compares against the
 * rows it supplied.
 *
 * ⛔ `rejected` AND `duplicates` ARE SEPARATE COUNTS AND MUST NOT BE SUMMED,
 * because they are different facts with different first steps. A REJECTED row
 * is a curation or coverage problem — an unreadable value, or a type this
 * build has no bucket for — and it is an indicator the operator believes is
 * armed and that is not. A DUPLICATE is two spellings of ONE indicator
 * collapsing onto one key: working correctly, costing nothing. Before these
 * existed the caller could only infer `rows.length - size`, which blames a
 * harmless collision on a rejection. ⛔ `size + rejected + duplicates` equals
 * the number of rows handed in, exactly, which is what makes the disclosure
 * checkable rather than merely available.
 *
 * ⛔ THE STORED `valueNormalised` IS RE-NORMALISED HERE, and that is not
 * belt-and-braces: it is the only thing that makes the two sides of the
 * comparison provably the same shape. The event side is normalised by this
 * file; if a stored key were ever written by something else — an older row, a
 * feed import, a hand-run SQL INSERT — an unnormalised key would be a key that
 * can NEVER match, i.e. an indicator the operator believes is armed and is
 * not. Every normaliser is idempotent, so re-running one over an
 * already-normalised value changes nothing. ⛔ It is also what re-arms the
 * Phase 1 IPv6 keys whose canonical form changed in Phase 2 — a property of
 * this builder, not a migration anybody ran.
 *
 * ⛔ A ROW THAT CANNOT BE READ IS SKIPPED, NEVER DEFAULTED, AND IS NOW
 * COUNTED. No id, an unrecognised type, a value that normalises to null, or a
 * type with no bucket: all skipped, all counted. A skipped row can only ever
 * cause a MISS; admitting one on a guess could cause a hit against a key
 * nobody entered.
 *
 * ⛔ FIRST ROW WINS on a duplicate key, stated rather than left to row order.
 * The schema's UNIQUE (indicator_type, value_normalised) makes an exact
 * duplicate unreachable, but re-normalising CAN collapse two distinct stored
 * spellings onto one key — so the rule has to exist. ⛔ And it is PER BUCKET,
 * so one spelling may legitimately be four indicators of four types; under
 * B1's ternary a non-domain row could evict a genuine `ip` one.
 *
 * @param {Array<{id: string, indicatorType: string, valueNormalised: string}>} rows
 */
function buildIndicatorIndex(rows) {
  const buckets = new Map();
  for (const prop of Object.values(BUCKET_PROPERTY)) buckets.set(prop, new Map());

  let maxSuffixLabels = 0;
  let rejected = 0;
  let duplicates = 0;

  // An unreadable `rows` yields an EMPTY index rather than throwing. The
  // caller's own contract is what protects the feature from that being
  // mistaken for a clean watchlist: lib/syslog/indicatorStore.js keeps the
  // PREVIOUS list when a refresh fails, exactly as buildDeviceMap does, so an
  // empty index never reaches the hot path because a read went wrong.
  const list = Array.isArray(rows) ? rows : [];

  for (const row of list) {
    const id = readField(row, 'id');
    if (!isUsableId(id)) { rejected += 1; continue; }

    const type = readField(row, 'indicatorType');

    // ⛔ AN UNROUTABLE TYPE IS COUNTED, NEVER FILED SOMEWHERE PLAUSIBLE: a row
    // with nowhere correct to go must be a VISIBLE rejection, not an entry in
    // whichever map the control flow happened to fall into. That is B1.
    //
    // ⛔ ROUTE FIRST, NORMALISE SECOND — A TESTABILITY CHANGE, NOT A BEHAVIOUR
    // ONE, AND MEASURED AS BOTH. `normaliseIndicatorValue` dispatches on TYPE
    // and returns null for anything outside the four, so EITHER order rejects
    // exactly the same rows with exactly the same counts: swapping these two
    // blocks is an equivalent mutant and the suite stays green. What the order
    // changes is which branch does the counting, and therefore what a test can
    // see. With normalisation first, this branch was reachable only by future
    // drift (a type with a normaliser and no bucket), and mutating it to skip
    // silently left the suite GREEN — a guard that could not fire, inside the
    // fix for a bug whose entire character was being silent. This way round
    // every unknown type, `cidr` included, flows through here, so the silent
    // skip is now RED.
    //
    // ⛔ AND THE TWO CHECKS GUARD ONE FACT INDEPENDENTLY, WHICH IS WORTH HAVING
    // AND MUST NOT BE READ AS THIS ONE DOING THE WORK. Because a misroute can
    // never produce a key — the normaliser would have to recognise the type to
    // return one — mutating `bucketPropertyFor` to drop its `hasOwnProperty`
    // guard, to drop its `typeof` guard, or to default a missing bucket to
    // `domains` ALL leave the suite green. They are equivalent mutants today,
    // masked by the normaliser's own dispatch, and are recorded as such rather
    // than presented as working guards — the precedent CLAUDE.md sets for
    // `isInRange`'s min-side check. The drift they exist for is exactly the one
    // that removes the mask: a fifth type that gains a normaliser and not a
    // bucket, at which point this is the only check left and the `rejected`
    // count is what discloses it.
    const prop = bucketPropertyFor(type);
    if (prop === null) { rejected += 1; continue; }

    const key = normaliseIndicatorValue(type, readField(row, 'valueNormalised'));
    if (key === null) { rejected += 1; continue; }

    const bucket = buckets.get(prop);
    if (bucket.has(key)) { duplicates += 1; continue; }
    bucket.set(key, id);

    if (type === INDICATOR_TYPES.DOMAIN_SUFFIX) {
      const n = labelCount(key);
      if (n > maxSuffixLabels) maxSuffixLabels = n;
    }
  }

  let size = 0;
  for (const bucket of buckets.values()) size += bucket.size;

  const index = { maxSuffixLabels, size, rejected, duplicates, isEmpty() { return size === 0; } };
  for (const [prop, bucket] of buckets) index[prop] = bucket;
  return Object.freeze(index);
}

/**
 * Pick the lookup structures out of whatever was handed over, keyed by type.
 *
 * ⛔ DERIVED FROM `BUCKET_PROPERTY` BY ITERATION, so this function, `size` and
 * the gate in `matchEvent` cannot name different subsets of the buckets. That
 * is B1's lesson, and the second place was B2: `matchEvent` had its OWN
 * independent `haveDomains || haveIps` early return, so fixing `isEmpty()`
 * alone would have left it answering `[]` for a suffix-only watchlist — a
 * whole feature inert with every signal green. A fix applied to one of two
 * gates is the trap this repo records from v2.228.10.
 *
 * ⛔ DECIDED FROM THE MAPS, NOT FROM `index.isEmpty()`. The two states this has
 * to tell apart are "no index" and "an index whose Maps are empty", and a
 * caller may hand over a hand-built object with no `isEmpty` at all (every
 * test fixture in this file's suite is entitled to). Trusting a supplied
 * function would also mean trusting it not to throw, and an index that LIES
 * about being empty would silently switch the whole feature off with every
 * signal still green.
 *
 * ⛔ A PHASE 1 INDEX — `domains` and `ips` only — STILL WORKS. An absent bucket
 * reads as null and contributes no matches, so a caller that has not been
 * redeployed loses the new types and keeps the old ones rather than throwing
 * on the hot path.
 */
function readMaps(index) {
  const maps = new Map();
  for (const type of Object.keys(BUCKET_PROPERTY)) {
    const m = readField(index, BUCKET_PROPERTY[type]);
    maps.set(type, m instanceof Map ? m : null);
  }
  return maps;
}

/** Is any bucket armed? The gate, from the same iteration that gives `size`. */
function anyArmed(maps) {
  for (const m of maps.values()) {
    if (m !== null && m.size > 0) return true;
  }
  return false;
}

/**
 * How many labels of a hostname may be worth looking up.
 *
 * ⛔ AN UNREADABLE `maxSuffixLabels` IS RECOMPUTED FROM THE MAP, NEVER TREATED
 * AS ZERO. Zero would skip suffix matching altogether — a silent false
 * negative, which is the direction this module may not fail in — so a
 * hand-built or stale index pays an O(suffixes) walk instead of losing its
 * matches. `buildIndicatorIndex` always supplies the value, so nothing on the
 * hot path ever reaches the fallback.
 */
function suffixDepth(index, suffixes) {
  const declared = readField(index, 'maxSuffixLabels');
  if (Number.isInteger(declared) && declared >= 1) return declared;
  let n = 0;
  for (const key of suffixes.keys()) {
    if (typeof key !== 'string') continue;
    const c = labelCount(key);
    if (c > n) n = c;
  }
  return n;
}

// ── the match ─────────────────────────────────────────────────────────────

/**
 * Which indicators does this one event touch?
 *
 * ⛔ EVERY MATCHING INDICATOR IS REPORTED, ONE HIT PER (FIELD, INDICATOR) —
 * WHICH IS A DELIBERATE WIDENING OF PHASE 1's "at most one hit per field", AND
 * THE REASON IS THE SAME ONE THAT PUTS THE APEX IN A SUFFIX MATCH. With four
 * types, three indicators can legitimately match one hostname: an exact
 * `evil.com`, a suffix `evil.com` and a prefix `evi`. Reporting only one of
 * them would be a silent false negative for the other analyst's indicator, on
 * the one feature whose entire job is to say "this fleet touched something you
 * are watching". The database grain already carries `indicator_id`, so each is
 * its own row and nothing has to choose.
 * ⛔ The same indicator can still only hit a given field ONCE, however many
 * candidates reach it.
 *
 * ⛔ THE HOSTNAME MATCHERS RUN ONLY WHEN THERE IS A HOSTNAME. Measured at 1.3%
 * of the stream, which is what makes the prefix loop — the one matcher that is
 * not a lookup, and whose cost is LINEAR in the list length — affordable at
 * all. See the header's arithmetic and its stated maximum.
 *
 * ⛔ `observedValue` IS DERIVED FROM THE EVENT, NEVER READ BACK OUT OF THE
 * INDEX, and in Phase 2 the two genuinely differ: a suffix indicator
 * `evil.com` matched by `c2.evil.com` records `c2.evil.com`, because what the
 * fleet actually contacted is the fact an investigator needs.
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

  // ⛔ ONE GATE, DERIVED FROM THE SAME ITERATION AS `size` AND `isEmpty()`.
  // This early return is B2: the shipped Phase 1 had a SECOND, independent
  // `haveDomains || haveIps` test right here, so fixing `isEmpty()` alone
  // would have left this one answering `[]` for a suffix-only watchlist — the
  // whole feature inert with every signal green. There is deliberately nothing
  // in this gate that names a bucket.
  const maps = readMaps(index);
  if (!anyArmed(maps)) return hits;

  const domains = maps.get(INDICATOR_TYPES.DOMAIN);
  const ips = maps.get(INDICATOR_TYPES.IP);
  const suffixes = maps.get(INDICATOR_TYPES.DOMAIN_SUFFIX);
  const prefixes = maps.get(INDICATOR_TYPES.HOSTNAME_PREFIX);
  // Per-type from here on, because the matching STRATEGY differs by type and
  // that is irreducible: a domain is looked up, a suffix is walked, a prefix is
  // iterated. What may not differ by type is whether we look at all.
  const armed = (m) => m !== null && m.size > 0;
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

  // One indicator may not hit one field twice, however many candidates reach
  // it. Allocated only when a field actually has something to look up.
  let seen = null;
  const push = (indicatorId, matchedField, observedValue) => {
    if (seen === null) seen = new Set();
    const dedupe = `${matchedField}${GROUP_SEP}${indicatorId}`;
    if (seen.has(dedupe)) return;
    seen.add(dedupe);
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

  // ── the hostname, if there is one ───────────────────────────────────────
  if (armed(domains) || armed(suffixes) || armed(prefixes)) {
    const host = normaliseHost(readField(event, 'urlHostname'));
    if (host !== null) {
      if (armed(domains)) {
        const id = domains.get(host);
        if (id !== undefined) push(id, MATCHED_FIELDS.URL_HOSTNAME, host);
      }

      if (armed(suffixes)) {
        // ⛔ APEX-FIRST, AND BOUNDED BY THE INDICATOR LIST. See the header: an
        // N-label indicator can only equal an N-label candidate, so stopping
        // at the deepest armed suffix loses nothing and costs the same whether
        // the hostname has three labels or two hundred.
        const labels = host.split('.');
        const depth = Math.min(suffixDepth(index, suffixes), labels.length);
        for (let n = 1; n <= depth; n += 1) {
          const candidate = labels.slice(labels.length - n).join('.');
          const id = suffixes.get(candidate);
          if (id !== undefined) push(id, MATCHED_FIELDS.URL_HOSTNAME, host);
        }
      }

      if (armed(prefixes)) {
        // The only matcher that is not a lookup, which is why it is inside the
        // "there is a hostname" branch rather than beside the address ones.
        for (const [prefix, id] of prefixes) {
          if (typeof prefix === 'string' && prefix !== '' && host.startsWith(prefix)) {
            push(id, MATCHED_FIELDS.URL_HOSTNAME, host);
          }
        }
      }
    }
  }

  // ── the two addresses ──────────────────────────────────────────────────
  if (armed(ips)) {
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
 * ⛔ THERE IS NO DISTINCT-VALUE CAP, AND THAT IS A MEASURED DECISION RATHER
 * THAN AN OMISSION. One was designed and deleted UNBUILT, for two reasons:
 *
 *   * WRONG AXIS, BY ~200x. The whole hostname axis — every suffix and prefix
 *     indicator combined, against every hostname-bearing event on the fleet —
 *     is ~27,000 distinct (device, src, hostname) grains/day, about 4 MB/day,
 *     and distinct `url_hostname` fleet-wide is only 576/hour. The volume risk
 *     is on the ADDRESS axis (`cidr` on `dst_ip`, ~816 MB/day), which is why
 *     `cidr` is Phase 2b and needs a row budget argued on ITS OWN
 *     cardinality — not this one. A seeded per-key budget, a suppression
 *     disclosure and an overflow table is a guard-and-a-half for 4 MB/day.
 *   * WRONG UNIT. The intended seed, `count(*) ... GROUP BY indicator_id,
 *     device_id`, counts ROWS, while the budget meant distinct
 *     `observed_value`s — and the grain carries `src_ip` and `matched_field`
 *     too, measured at up to 12,856 rows per device-day. Applied to the Phase
 *     1 production plant (`www.bing.com`: 84 rows, ONE distinct value, 84
 *     sources) it would have declared an EXACT-type indicator overflowing and
 *     stopped recording sources after ~54 seconds.
 *
 * ⛔ IF A CAP IS EVER BUILT, THE ONE THING TO CARRY FORWARD IS THAT IT MUST NOT
 * PUT A SENTINEL ROW IN `rows`. `observed_value` is the record of what was
 * ACTUALLY seen, and a fabricated '(overflow)' value is indistinguishable from
 * a real observation to anyone reading the table afterwards. The disclosure
 * belongs somewhere that is not this table.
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
    const rawDeviceId = readField(hit, 'deviceId');
    const rawSrcIp = readField(hit, 'srcIp');

    // ⛔ A GRAIN VALUE THE KEY COULD NOT ENCODE IS STORED AS null, SO THE ROW
    // MATCHES THE KEY IT WAS GROUPED UNDER. Before this, an object `deviceId`
    // keyed as NULL_PART — pooling it with the unattributed-sender row — while
    // the emitted row still carried the object; `$N::uuid` rejects that, and
    // the whole 500-row chunk is lost. A hit row is the one thing here that
    // cannot be reconstructed afterwards.
    // ⛔ NULLING IT IS NOT A FABRICATION, WHICH IS THE ONLY REASON IT IS
    // ALLOWED: the key already said "no readable device", so null is what this
    // function already believed. Keeping the object would mean the key and the
    // row disagree about the same hit.
    // ⛔ AND IT SHARES THE NULL KEY DELIBERATELY RATHER THAN TAKING AN
    // "unreadable" MARKER OF ITS OWN. A separate key would emit TWO rows that
    // both store null on the same grain, and two conflicting rows inside one
    // multi-VALUES upsert raise "ON CONFLICT DO UPDATE command cannot affect
    // row a second time" — which loses the chunk by a different route.
    // ⛔ THE KEY BELOW IS BUILT FROM THESE SANITISED LOCALS, NOT FROM THE RAW
    // FIELDS, AND THAT ORDERING IS THE WHOLE INVARIANT: the thing identifying
    // the row is computed from the thing that gets stored, so the two cannot
    // disagree however strange the input. Read the raw fields there instead
    // and the defect is back.
    const deviceId = isEncodableGrainValue(rawDeviceId) ? rawDeviceId : null;
    const srcIp = isEncodableGrainValue(rawSrcIp) ? rawSrcIp : null;

    // ⛔ `matched_field` AND `observed_value` ARE `NOT NULL`, so an unreadable
    // one can neither be stored nor nulled: the hit cannot become a row at
    // all, by either route, and it is DROPPED — the same call this function
    // already makes for a hit with no usable `indicatorId`, and unreachable
    // from `matchEvent` for the same reason (it passes a frozen literal and a
    // normalised string). It is not counted in `undatable`, which means one
    // specific thing.
    if (!isEncodableGrainValue(matchedField) || !isEncodableGrainValue(observedValue)) continue;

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
        // ⛔ The SANITISED locals, never the raw fields: these are the values
        // the key above was built from, and the row must match the key.
        deviceId,
        matchedField,
        observedValue,
        srcIp,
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
