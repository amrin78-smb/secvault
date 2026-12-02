// lib/engines/indicatorWatchlist.js
//
// The JUDGEMENT half of the indicator-watchlist operator surface — Phase 3 of
// .ai-codex/indicator-watchlist-proposal.md.
//
// The MATCHER has been live and production-verified since v2.238.0/v2.239.1 and
// no operator has ever been able to use it: nothing under app/ or components/
// touched `threat_indicators` or `indicator_hits`, so an indicator could only be
// added by hand-written SQL and production held 0 indicators and 0 hits. This
// file is what the page and the API decide with; lib/engines/indicatorWatchlistData.js
// is the SQL beside it. The split is the same one lib/syslog/indicatorMatch.js
// made against lib/syslog/indicatorStore.js, for the same reason: the judgement
// is the thing worth pinning, so it is kept where every "we could not read it"
// branch is reachable from a test.
//
// ── PURE, AND EACH HALF OF THAT WORD IS LOAD-BEARING ──────────────────────
//   * NO POOL. Nothing here opens, takes or requires a database connection,
//     and there is no `require('../db')`.
//   * NO CLOCK. There is no `new Date()` with no argument and no `Date.now()`
//     anywhere below. Every function that needs a moment is HANDED one. The
//     matcher it serves refuses a clock for a stronger reason still (a replayed
//     spool file's evidence must not be dated to the day of the replay) and the
//     surface has no business disagreeing with it.
//   * CommonJS, because services/ loads this family under plain node.
//
// One deliberate exception to "never throws": `buildTypeMeta` THROWS AT MODULE
// LOAD when the matcher knows an indicator type this file has no operator-facing
// description for. See INDICATOR_TYPE_META.
//
// ── WHAT THIS SURFACE IS NOT ALLOWED TO SAY ───────────────────────────────
// Everything below exists to keep two sentences honest, and both are exported
// as constants so a test can pin them:
//
//   * A HIT IS AN OBSERVATION OF A LOG LINE, NOT A SUCCESSFUL CONNECTION.
//     The matcher reads `url_hostname`, `dst_ip` and `src_ip`, and Palo Alto
//     writes a URL row ONLY for `block-url` and `alert` — there is no
//     plain-allow URL row at all. So a hostname hit is frequently a request the
//     firewall BLOCKED. Rendering that as "this firewall contacted the C2" is an
//     overclaim an operator catches us in once, after which they stop trusting
//     the honest statements beside it (lib/osBranch.js's BRANCH_CLAIM makes the
//     identical trade).
//   * AN ABSENCE OF HITS IS NOT AN ABSENCE OF THE INDICATOR. Measured
//     2026-11-27: 7 of 17 firewalls send hostname-bearing logs with usable
//     volume, and everything `normaliseIndicatorValue` cannot read becomes null
//     and therefore matches nothing. A clean watchlist is a statement about what
//     SecVault SAW, and ABSENCE_CLAIM below may never read as an all-clear.
//
// ── AND THE TWO COVERAGE FIGURES ARE NEVER AVERAGED ───────────────────────
// `coverageNote().blended` IS ALWAYS null, and a test pins it. This is not
// fastidiousness: measured on production 2026-11-30 in ONE window, the hostname
// matcher reached 1 firewall and the IP matcher reached 3 — a 3x difference
// inside a single result. One reassuring blended number covering two materially
// different coverage levels is the exact failure the proposal's coverage
// paragraph was written to prevent, and it is `complianceCoverage.js`'s
// "TWO UNITS, KEPT APART" rule one feature over.

'use strict';

// ⛔ THE NORMALISER IS IMPORTED, NEVER REIMPLEMENTED, AND THAT IS THE SINGLE
// MOST IMPORTANT LINE IN THIS FILE. `value_normalised` is THE MATCH KEY. A
// second normaliser here would mean the form stores a key the collector's index
// re-derives differently, i.e. an indicator the operator can see, that is
// counted as armed, and that can never match — a silent false negative on the
// one feature whose whole job is to say "this fleet touched something you are
// watching". Every refusal below is the MATCHER's refusal, surfaced where the
// operator is standing, which is exactly where indicatorMatch.js's own header
// says a refusal reason belongs ("A REFUSAL CARRIES NO MACHINE-READABLE
// REASON... The place to say why is the store's own validation when the
// indicator is CREATED").
const {
  INDICATOR_TYPES,
  MATCHED_FIELDS,
  normaliseIndicatorValue,
} = require('../syslog/indicatorMatch');

// The shared local-day reader. ⛔ NOT `toISOString()` and NOT a third
// implementation: this is the same function indicatorMatch.js derives `hit_date`
// with, so a date this surface prints and a date the matcher stored cannot
// disagree. v2.228.2 is the incident behind that rule.
const { isoDay } = require('./complianceTrend');

// The SHARED pager. ⛔ NOT a second copy of the paging arithmetic: `resolvePage`
// already handles the array Next produces for a repeated param and already
// refuses a NaN, a negative and a raw string, and `resolvePageSize` already
// clamps to the one ceiling every paginated view in this app shares. A local
// `parseInt(searchParams.page)` here would be a second definition of "which
// page is this", and the one that drifted would be deciding a LIMIT/OFFSET.
// It is pure and dependency-free, so importing it costs this module nothing it
// is not allowed to have.
const { resolvePage, resolvePageSize } = require('../pagination');

// ── the vocabulary an operator is offered ─────────────────────────────────

/**
 * Operator-facing prose for each type the MATCHER can actually honour.
 *
 * ⛔ THIS TABLE IS NOT THE LIST. The list is `INDICATOR_TYPES` in
 * lib/syslog/indicatorMatch.js, and INDICATOR_TYPE_META is derived from it by
 * ITERATION. This holds only the words, which cannot be derived from anything.
 *
 * ⛔ `matchedFields` IS THE FIELD, NOT THE TYPE, because that is what
 * `indicator_hits.matched_field` stores — a suffix hit on a hostname is
 * `url_hostname` exactly as an exact `domain` hit is (MATCHED_FIELDS' own
 * comment). It is a list because the `ip` type genuinely reaches two columns,
 * and a surface that showed one of them would understate where an IP indicator
 * can fire.
 */
const TYPE_DESCRIPTIONS = Object.freeze({
  [INDICATOR_TYPES.DOMAIN]: Object.freeze({
    label: 'Exact hostname',
    help: 'Matches only this exact hostname. The comparison is case-insensitive, and a port, '
      + 'a path and one trailing dot are stripped from both sides before comparing.',
    example: 'viewpoint3dearth.com',
    matchedFields: [MATCHED_FIELDS.URL_HOSTNAME],
  }),
  [INDICATOR_TYPES.IP]: Object.freeze({
    label: 'Exact IP address',
    help: 'Matches this one address wherever it appears as the source or the destination. '
      + 'IPv6 is supported and is compared in its expanded form, so 2001:0db8::1 and '
      + '2001:db8::1 are the same indicator. A network in CIDR form is not an address.',
    example: '23.215.7.18',
    matchedFields: [MATCHED_FIELDS.DST_IP, MATCHED_FIELDS.SRC_IP],
  }),
  [INDICATOR_TYPES.DOMAIN_SUFFIX]: Object.freeze({
    label: 'Domain and any subdomain',
    help: 'Matches the domain itself and anything beneath it: c2.evil.com and evil.com both '
      + 'match the suffix evil.com. The apex is included deliberately — on a watchlist the '
      + 'safe direction is wider, because a false positive costs a minute and a false '
      + 'negative is a missed compromise.',
    example: 'evil.com',
    matchedFields: [MATCHED_FIELDS.URL_HOSTNAME],
  }),
  [INDICATOR_TYPES.HOSTNAME_PREFIX]: Object.freeze({
    label: 'Hostname starts with',
    help: 'Matches any hostname beginning with this text. A trailing dot anchors it at a label '
      + 'boundary: "etailers." matches etailers.example.com but not etailersupply.example.com.',
    example: 'clients',
    matchedFields: [MATCHED_FIELDS.URL_HOSTNAME],
  }),
});

/**
 * Types the matcher does NOT hold, with the measured reason, so the refusal an
 * operator meets names its own cause.
 *
 * ⛔ `cidr` IS THE ONE THAT MATTERS, BECAUSE SOMEBODY WILL TYPE `10.0.0.0/8`.
 * `normaliseIp` already returns null for it, so without this table the refusal
 * would read "could not be read as an IP address" — true, unhelpful, and it
 * invites the operator to retype it. The reason is a measurement
 * (.ai-codex/roadmap.md row 75): a CIDR indicator reads `dst_ip`, which every
 * traffic row carries, at ~5.4M rows/day against ~50,313 on `src_ip` — a ~100x
 * split INSIDE one indicator, because `matched_field` is part of the hit grain.
 * That needs a prefix floor and a row budget, not a type registration.
 *
 * ⛔ IT IS A MESSAGE, NEVER A FILTER. Nothing below removes a type from
 * INDICATOR_TYPE_META: if `cidr` is ever added to the matcher's own
 * INDICATOR_TYPES, `buildTypeMeta` THROWS for want of a description rather than
 * quietly keeping a shipped type off the form. A filter here would be the
 * guard-that-cannot-fire pattern pointed at Phase 2b.
 */
const DEFERRED_TYPES = Object.freeze({
  cidr: 'An address range is measured and deferred, not unimplemented: a CIDR indicator reads '
    + 'the destination address of every traffic row (~5.4M rows a day against ~50,313 on the '
    + 'source side), so it needs a minimum prefix length and a row budget before it can be '
    + 'offered. Use an exact IP address indicator for a single host — IPv6 included.',
});

/**
 * One entry per indicator type the matcher can honour, in the matcher's own
 * order, frozen.
 *
 * ⛔ DERIVED BY ITERATING `INDICATOR_TYPES`, NEVER HAND-TYPED, AND THE REASON IS
 * BUG B1. The shipped Phase 1 index builder dispatched with
 * `type === DOMAIN ? domains : ips` — a hand-named SUBSET of the vocabulary —
 * which was harmless with two types and became four silent faults the moment a
 * third arrived, including a row reported as ARMED by the very disclosure built
 * to catch it. indicatorMatch.js's BUCKET_PROPERTY header records all four.
 * Everything there is now derived from one table by iteration; this is the same
 * discipline applied to the operator's side of the same vocabulary.
 *
 * ⛔ A TYPE WITH NO DESCRIPTION THROWS AT MODULE LOAD. The alternatives were
 * both silent: skipping it omits a shipped type from the form (B1's exact
 * shape — an operator cannot enter an indicator the collector would match), and
 * synthesising a label from the slug prints `hostname_prefix` at an operator and
 * invents help text for matching behaviour nobody described. tests/moduleLoad.test.js
 * requires every file under lib/engines, so this throw fails the build on the
 * commit that adds a type here without words — which is where it belongs, since
 * whoever adds the type is the only person who knows what it does.
 */
function buildTypeMeta(types, descriptions) {
  const meta = [];
  const undescribed = [];
  for (const type of Object.values(types)) {
    if (!Object.prototype.hasOwnProperty.call(descriptions, type)) {
      undescribed.push(type);
      continue;
    }
    const d = descriptions[type];
    meta.push(Object.freeze({
      type,
      label: d.label,
      help: d.help,
      example: d.example,
      matchedFields: Object.freeze(d.matchedFields.slice()),
    }));
  }
  if (undescribed.length > 0) {
    throw new Error(
      'indicatorWatchlist: the matcher knows indicator type(s) '
      + `${undescribed.join(', ')} that have no operator-facing description. `
      + 'INDICATOR_TYPE_META is derived from INDICATOR_TYPES by iteration so a shipped type '
      + 'cannot be silently missing from the entry form; add a TYPE_DESCRIPTIONS entry in the '
      + 'same commit that teaches the matcher the type.',
    );
  }
  return Object.freeze(meta);
}

const INDICATOR_TYPE_META = buildTypeMeta(INDICATOR_TYPES, TYPE_DESCRIPTIONS);

const OFFERABLE_TYPES = Object.freeze(INDICATOR_TYPE_META.map((m) => m.type));

/**
 * The allowed severities, worst first, with `null` as a REAL member meaning
 * UNRATED.
 *
 * ⛔ `null` IS IN THE LIST ON PURPOSE AND MUST BE RENDERED AS A CHOICE. The
 * schema's own comment says it: "NULL = UNRATED. Never defaulted: nobody
 * published one" — the SleeperWidget list published no severities at all.
 * Leaving unrated as an implicit absence is how a form ends up defaulting it to
 * `medium`, which is the `hit_count DEFAULT 0` bug in a column nobody would
 * think to check.
 *
 * ⛔ THE SAME FIVE WORDS `lib/engines/workQueue.js` RANKS WITH, deliberately, so
 * that when a hit becomes a work-queue source (the proposal's "obligations
 * triggered by the later phases") there is one severity vocabulary and not a
 * sixth one to reconcile. `threat_indicators.severity` has no CHECK constraint,
 * so this list is the only thing standing between a typo and a severity nothing
 * can rank.
 */
const SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low', 'info', null]);

/**
 * The ONE sentence the surface may claim about a hit.
 *
 * ⛔ "APPEARED IN A LOG LINE", NEVER "CONTACTED". See the header: Palo Alto
 * writes a URL row only for `block-url` and `alert`, so on this fleet's busiest
 * hostname source a hit is MORE likely to be a blocked request than an allowed
 * one. The claim therefore names the field and the action as the things that
 * travel with the row, and refuses the inference the reader wants to make.
 */
const WATCHLIST_CLAIM =
  'A hit records that this value appeared in a log line a firewall sent to SecVault, in the '
  + 'field and with the action the firewall itself reported — not that a connection succeeded, '
  + 'and not that the firewall failed to stop it: a blocked or an alerted request is a hit.';

/**
 * The sentence for zero hits.
 *
 * ⛔ IT MAY NOT READ AS AN ALL-CLEAR, AND `tests/indicatorWatchlist.test.js`
 * REJECTS SEVEN WORDINGS BY NAME: "no threats", "clean", "all clear", "secure",
 * "none found", "not present", "safe". The reason is measured rather than
 * stylistic. On 2026-11-27, 7 of 17 firewalls sent hostname-bearing logs with
 * usable volume; Palo Alto writes no plain-allow URL row at all; and everything
 * the normaliser cannot read becomes null and matches nothing. So the honest
 * reading of an empty hit list is "nothing was observed on the part of the
 * fleet this can see", and the two coverage figures are what say how large that
 * part is.
 */
const ABSENCE_CLAIM =
  'No matches have been recorded. That is a statement about what SecVault observed, not a '
  + 'measurement of absence: hostname matching only sees firewalls whose logs carry a hostname, '
  + 'Palo Alto records a URL only for a blocked or an alerted request, and any value the matcher '
  + 'could not read matches nothing. Read the hostname and address coverage figures beside this '
  + 'before reading anything more into it.';

// ── small readers, all of which refuse rather than guess ──────────────────

/**
 * Read one property without trusting the object. Same contract as
 * indicatorMatch.js's `readField`, and here for the same reason: a getter that
 * throws is the one input a plain property read cannot survive, and these
 * objects arrive from a request body.
 */
function readProp(obj, name) {
  if (obj === null || obj === undefined) return null;
  try {
    const v = obj[name];
    return v === undefined ? null : v;
  } catch {
    return null;
  }
}

/**
 * A non-negative integer count, or null.
 *
 * ⛔ A STRING IS ACCEPTED BECAUSE `pg` RETURNS `BIGINT` AS ONE. `hit_count` is
 * BIGINT and `count(*)` is BIGINT, so every figure this file is handed arrives
 * as '1438' rather than 1438. Rejecting strings would make every real
 * measurement unreadable, and `Number(x)` alone would read '' as 0, ' 12 ' as
 * 12 and '1e3' as 1000 — three different ways to invent a count.
 *
 * ⛔ AND THE CEILING IS `Number.isSafeInteger`, NOT `isFinite`. Above 2^53 a
 * Number sum stops being exact, and an inexact total silently presented as a
 * measurement is the whole class of bug this file is written against. A value
 * that cannot be represented exactly is unreadable, which is reported, rather
 * than approximate, which is not.
 */
function countOrNull(value) {
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value >= 0 ? value : null;
  }
  if (typeof value === 'bigint') {
    if (value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    return Number(value);
  }
  if (typeof value === 'string') {
    // Digits only: no sign, no exponent, no decimal point, no whitespace.
    if (!/^\d+$/.test(value)) return null;
    const n = Number(value);
    return Number.isSafeInteger(n) ? n : null;
  }
  return null;
}

/** A trimmed non-empty string, or null. '' is the absence of a value, not one. */
function textOrNull(value) {
  if (typeof value !== 'string') return null;
  const t = value.trim();
  return t === '' ? null : t;
}

/** A usable Date, or null. An Invalid Date is not a moment. */
function dateOrNull(value) {
  if (value === null || value === undefined || value === '') return null;
  try {
    const d = value instanceof Date ? value : new Date(value);
    return Number.isNaN(d.getTime()) ? null : d;
  } catch {
    return null;
  }
}

/**
 * A non-empty string id, or null.
 *
 * ⛔ TRIMMED, AND THE EARLIER VERSION CLAIMED TO MATCH `isUsableId` WHILE
 * RETURNING THE RAW STRING. `isUsableId` tests `value.trim() !== ''`, so the
 * PREDICATE matched and the RETURN did not: `' dev-1 '` and `'dev-1'` were two
 * distinct Set members, i.e. one firewall counted as two in
 * `distinctFirewalls`. Latent on a UUID column and a lie in the comment either
 * way — a comment crediting a mechanism that does not exist is how the next
 * reader stops looking.
 */
function idOrNull(value) {
  if (typeof value !== 'string') return null;
  const t = value.trim();
  return t === '' ? null : t;
}

/**
 * How this row names its firewall: a named one, none, or nothing we can read.
 *
 * ⛔ THREE ANSWERS, AND COLLAPSING THE LAST TWO WAS A LIVE FAILED-READ-AS-A-FACT
 * BUG IN THIS FILE. `summariseHits` previously treated "the device reference
 * read as null" as UNATTRIBUTED, which is correct for a row whose `device_id`
 * really is NULL — "an unmanaged firewall logging to us is a finding, not
 * noise" — and WRONG for a row nothing could be read from at all. Measured
 * against the real function: `summariseHits([<object whose getters throw>])`
 * returned `distinctFirewalls: 0, unattributed: 1` — a confident "zero named
 * firewalls, one unmanaged sender", computed from a row with no readable
 * property on it, in the one figure the schema says never to invent. Found by a
 * review pass, not by sixteen green mutations: every mutation changed a line
 * that was there, and this was a distinction that was not.
 *
 * ⛔ `in`, NOT A VALUE TEST, is what separates the two. A row whose projection
 * OMITTED the column tells us nothing about attribution; a row that carries the
 * column holding NULL tells us a great deal. The `try` is because `has` is a
 * trappable operation on a proxy and this contract is "never throws".
 */
function readDeviceRef(row) {
  if (row === null || row === undefined || typeof row !== 'object') return { kind: 'unreadable' };
  let present;
  try {
    present = ('deviceId' in row) || ('device_id' in row);
  } catch {
    return { kind: 'unreadable' };
  }
  if (!present) return { kind: 'unreadable' };
  const raw = readProp(row, 'deviceId') !== null
    ? readProp(row, 'deviceId')
    : readProp(row, 'device_id');
  if (raw === null) return { kind: 'unattributed' };
  const id = idOrNull(raw);
  return id === null ? { kind: 'unreadable' } : { kind: 'named', id };
}

/**
 * The minimum prefix length, DERIVED by asking the real normaliser.
 *
 * ⛔ NOT A COPY OF `MIN_PREFIX_CHARS`, which indicatorMatch.js does not export.
 * A literal `3` here is a second definition of the matcher's own refusal, and
 * the day somebody raises the floor in the matcher this message would send an
 * operator to retype a value that is still going to be refused. Probing the
 * real function cannot drift from it.
 *
 * ⛔ AN UNDERIVABLE MINIMUM IS null AND THE MESSAGE OMITS THE NUMBER rather
 * than printing a guess. A refusal that names the wrong threshold is worse than
 * one that names none, because the operator acts on it.
 */
function derivePrefixMinimum(probeLimit = 64) {
  for (let n = 1; n <= probeLimit; n += 1) {
    if (normaliseIndicatorValue(INDICATOR_TYPES.HOSTNAME_PREFIX, 'a'.repeat(n)) !== null) return n;
  }
  return null;
}

const PREFIX_MINIMUM = derivePrefixMinimum();

// ── validation ────────────────────────────────────────────────────────────

/**
 * Why a value of this type could not be normalised, in the operator's terms.
 *
 * Each sentence names the matcher's actual refusal, because the operator's next
 * action differs: a CIDR needs a different type, a leading zero needs deleting,
 * an empty label needs correcting, a short prefix needs lengthening.
 */
function valueRefusal(type, raw) {
  const looksLikeCidr = typeof raw === 'string' && raw.includes('/');
  if (type === INDICATOR_TYPES.IP) {
    if (looksLikeCidr) return `That is a network, not an address. ${DEFERRED_TYPES.cidr}`;
    return 'That could not be read as an IP address. A leading zero (192.168.010.1) is refused '
      + 'because it is ambiguous — some resolvers read the octet as octal — and whitespace '
      + 'inside the value is refused for the same reason.';
  }
  if (type === INDICATOR_TYPES.HOSTNAME_PREFIX) {
    const floor = PREFIX_MINIMUM === null
      ? 'is too short'
      : `must be at least ${PREFIX_MINIMUM} characters long`;
    return `That could not be read as a hostname prefix: it ${floor}, and it may not contain `
      + 'whitespace. A very short prefix would match a large share of every hostname on the '
      + 'fleet, which is why it is refused rather than accepted and left noisy.';
  }
  if (type === INDICATOR_TYPES.DOMAIN_SUFFIX) {
    return 'That could not be read as a domain suffix. An empty label (evil..com) can never '
      + 'match a real hostname, and whitespace inside the value is refused.';
  }
  return 'That could not be read as a hostname. Whitespace inside the value is refused, and a '
    + 'value that is only a path leaves nothing to match.';
}

/**
 * Validate what an operator typed, and produce exactly what the row needs.
 *
 * `input` may be anything at all, including null — it comes off a request body.
 * Nothing here throws.
 *
 * ── INPUT KEYS ─────────────────────────────────────────────────────────────
 *   type (or indicatorType)  required
 *   value                    required
 *   label, source, reference optional text
 *   severity                 optional, one of SEVERITIES (null = unrated)
 *   isEnabled (or enabled)   optional, defaults to the column default (true)
 *   expiresAt                optional, null = no expiry
 *
 * ⛔ `createdBy` AND `valueNormalised` ARE IGNORED IF SUPPLIED, AND THE OUTPUT
 * NEVER CARRIES EITHER FROM THE INPUT. `created_by` comes from the SESSION, per
 * the saved-views and compliance-exceptions rule — a body that could name its
 * own author can attribute an indicator to somebody else. And
 * `value_normalised` is THE MATCH KEY: taking it from the body would let a
 * caller store a key the collector re-derives differently, which is an indicator
 * the operator can see and that can never match.
 *
 * @param {*} input
 * @param {{types?: string[]}} [opts]  the types this surface will accept.
 *   Defaults to every type the matcher can honour. Narrowing it is how a caller
 *   restricts the form; widening it cannot make an unmatched type work, because
 *   the normaliser would still refuse the value.
 * @returns {{ok: boolean, errors: Object<string,string>, normalised: object|null}}
 */
function validateIndicatorInput(input, opts) {
  const errors = {};

  if (input === null || input === undefined || typeof input !== 'object' || Array.isArray(input)) {
    return {
      ok: false,
      errors: { input: 'No indicator was supplied.' },
      normalised: null,
    };
  }

  const suppliedTypes = readProp(opts, 'types');
  const allowedList = Array.isArray(suppliedTypes) ? suppliedTypes : OFFERABLE_TYPES;
  const allowed = allowedList.filter((t) => typeof t === 'string');
  // ⛔ AN EXPLICIT EMPTY LIST REFUSES EVERY TYPE AND SAYS SO, rather than
  // falling back to the full set. Falling back would be a validator failing
  // OPEN: a caller that narrowed the vocabulary to nothing would silently get
  // the whole of it, which is the one direction a validator may not fail in.
  const noTypesOffered = allowed.length === 0;

  // ── type ────────────────────────────────────────────────────────────────
  // Two spellings are accepted because the column is `indicator_type` and the
  // form field reads better as `type`. ⛔ BOTH SUPPLIED AND DISAGREEING IS
  // REFUSED, never silently resolved: picking one would make the stored type
  // depend on which key the writer of the caller happened to prefer.
  const rawType = readProp(input, 'type');
  const rawTypeAlt = readProp(input, 'indicatorType');
  let type = null;
  if (rawType !== null && rawTypeAlt !== null && rawType !== rawTypeAlt) {
    errors.type = 'The request named two different indicator types (`type` and `indicatorType`). '
      + 'Send one.';
  } else {
    const picked = rawType !== null ? rawType : rawTypeAlt;
    if (picked === null) {
      errors.type = 'Choose what kind of indicator this is.';
    } else if (typeof picked !== 'string') {
      errors.type = 'The indicator type must be one of the named kinds.';
    } else if (noTypesOffered) {
      errors.type = 'This surface was configured to accept no indicator types at all, so '
        + `"${picked}" cannot be stored. That is a configuration fault, not a problem with what `
        + 'you typed.';
    } else if (!allowed.includes(picked)) {
      const deferred = Object.prototype.hasOwnProperty.call(DEFERRED_TYPES, picked)
        ? ` ${DEFERRED_TYPES[picked]}`
        : '';
      errors.type = `"${picked}" is not an indicator type this build can match. `
        + `The kinds available are: ${allowed.join(', ')}.${deferred}`;
    } else {
      type = picked;
    }
  }

  // ── value ───────────────────────────────────────────────────────────────
  const rawValue = readProp(input, 'value');
  let displayValue = null;
  let valueNormalised = null;
  if (rawValue === null) {
    errors.value = 'Enter the hostname or address to watch for.';
  } else if (typeof rawValue !== 'string') {
    errors.value = 'Enter the hostname or address to watch for, as text.';
  } else {
    displayValue = rawValue.trim();
    if (displayValue === '') {
      errors.value = 'Enter the hostname or address to watch for.';
      displayValue = null;
    } else if (type !== null) {
      // ⛔ THE MATCHER'S OWN NORMALISER, and the ONLY place the key is derived.
      // A value it cannot read is REFUSED HERE rather than stored, because a
      // stored unreadable value is counted as armed and never matches.
      valueNormalised = normaliseIndicatorValue(type, displayValue);
      if (valueNormalised === null) {
        errors.value = valueRefusal(type, displayValue);
      }
    }
    // With no usable type there is nothing to normalise against, and reporting
    // a value error here would blame the value for the type's mistake.
  }

  // ── severity ────────────────────────────────────────────────────────────
  // ⛔ AN UNKNOWN SEVERITY IS REFUSED, NEVER DEFAULTED. Absent or empty is the
  // UNRATED state, which is a real answer; a typo is not, and quietly ranking it
  // `medium` invents a rating nobody published.
  const rawSeverity = readProp(input, 'severity');
  let severity = null;
  if (rawSeverity !== null && rawSeverity !== '') {
    if (typeof rawSeverity !== 'string' || !SEVERITIES.includes(rawSeverity)) {
      const named = SEVERITIES.filter((s) => s !== null).join(', ');
      errors.severity = `"${String(rawSeverity)}" is not a severity. Use one of: ${named} — or `
        + 'leave it unrated, which is what a published indicator list usually gives you.';
    } else {
      severity = rawSeverity;
    }
  }

  // ── is_enabled ──────────────────────────────────────────────────────────
  // Absent takes the COLUMN DEFAULT (true), which is the behaviour a creation
  // form implies. A value that is neither a boolean nor one of the two strings a
  // form sends is refused rather than coerced: `Boolean('false')` is true, and
  // that would arm an indicator somebody deliberately switched off.
  // ⛔ THE TWO SPELLINGS ARE REFUSED WHEN THEY DISAGREE, exactly as `type` and
  // `indicatorType` are, and for a sharper reason: silently picking one made the
  // stored value depend on which key the caller's author preferred, and the
  // winner was the FIRST — so `{isEnabled: true, enabled: false}` ARMED an
  // indicator somebody had switched off. Measured before the fix. That is the
  // dangerous direction, and the `type` rule above already said why not to
  // guess.
  const rawEnabledPrimary = readProp(input, 'isEnabled');
  const rawEnabledAlias = readProp(input, 'enabled');
  let isEnabled = true;
  if (rawEnabledPrimary !== null && rawEnabledAlias !== null
      && rawEnabledPrimary !== rawEnabledAlias) {
    errors.isEnabled = 'The request said both `isEnabled` and `enabled`, and they disagree. '
      + 'Send one.';
  } else {
    const rawEnabled = rawEnabledPrimary !== null ? rawEnabledPrimary : rawEnabledAlias;
    if (rawEnabled !== null) {
      if (typeof rawEnabled === 'boolean') {
        isEnabled = rawEnabled;
      } else if (rawEnabled === 'true') {
        isEnabled = true;
      } else if (rawEnabled === 'false') {
        isEnabled = false;
      } else {
        errors.isEnabled = 'Whether this indicator is enabled must be true or false.';
      }
    }
  }

  // ── expires_at ──────────────────────────────────────────────────────────
  // ⛔ AN UNREADABLE EXPIRY IS REFUSED, NOT DROPPED. Dropping it stores an
  // indicator that never expires when the operator asked for one that does —
  // silently, and in the direction that leaves a stale indicator armed for ever.
  // ⛔ A PAST EXPIRY IS NOT JUDGED HERE, and that is deliberate rather than an
  // omission: this function takes no clock (see the header), and the expiry that
  // decides whether an indicator is armed is evaluated in SQL by
  // indicatorStore.loadIndicatorRows against the DATABASE's clock. Re-deciding
  // it here with a second clock would be a second opinion that can disagree with
  // the one the matcher actually used. A past expiry simply never arms, which is
  // what `describeArmedState` reports.
  const rawExpires = readProp(input, 'expiresAt');
  let expiresAt = null;
  if (rawExpires !== null && rawExpires !== '') {
    expiresAt = dateOrNull(rawExpires);
    if (expiresAt === null) {
      errors.expiresAt = 'That expiry could not be read as a date and time. Leave it empty for '
        + 'an indicator with no expiry.';
    }
  }

  // ── free text ───────────────────────────────────────────────────────────
  // Each is nullable in the schema and null means something specific — `source`
  // NULL is "provenance unknown", not "operator". ⛔ NOTHING IS DEFAULTED HERE:
  // only the route knows whether a row came from a person or a feed, so
  // stamping `source: 'operator'` in a pure validator would invent provenance.
  const optionalText = { label: 'label', source: 'source', reference: 'reference' };
  const text = {};
  for (const field of Object.keys(optionalText)) {
    const raw = readProp(input, field);
    if (raw === null) {
      text[field] = null;
    } else if (typeof raw !== 'string') {
      errors[field] = `The ${field} must be text.`;
      text[field] = null;
    } else {
      text[field] = textOrNull(raw);
    }
  }

  if (Object.keys(errors).length > 0) {
    return { ok: false, errors, normalised: null };
  }

  return {
    ok: true,
    errors: {},
    normalised: {
      indicatorType: type,
      value: displayValue,
      valueNormalised,
      label: text.label,
      source: text.source,
      reference: text.reference,
      severity,
      isEnabled,
      expiresAt,
    },
  };
}

// ── is anything actually being matched? ───────────────────────────────────

/**
 * Four states, and the distinction between the first two is the whole point.
 *
 * @param {object} args
 * @param {*} args.total    rows in `threat_indicators`, any state
 * @param {*} args.enabled  rows with `is_enabled = true`, REGARDLESS of expiry
 * @param {*} args.expired  of those enabled rows, how many have lapsed
 * @param {*} [args.now]    a clock for the sentence's date. ⛔ IT CANNOT CHANGE
 *   THE STATE, and a test pins that. The armed/lapsed judgement belongs to
 *   `indicatorStore.loadIndicatorRows`, which makes it in SQL against the
 *   database's own clock — the same clock the collector matched with. Deciding
 *   it a second time here, from a different clock, is how a surface comes to
 *   disagree with the matcher about which indicators are live.
 * @returns {{state: string, tone: string, sentence: string}}
 */
function describeArmedState(args) {
  const total = countOrNull(readProp(args, 'total'));
  const enabled = countOrNull(readProp(args, 'enabled'));
  const expired = countOrNull(readProp(args, 'expired'));
  const asOf = isoDay(dateOrNull(readProp(args, 'now')));
  const dated = asOf === null ? '' : ` (as at ${asOf})`;

  // ⛔ A NULL COUNT IS `unknown` AND NEVER `empty`. "Nobody has added an
  // indicator" and "we could not read the list" are opposite facts with
  // opposite first steps — one is a curation gap, the other is a fault — and
  // lib/syslog/indicatorStore.js already draws the same line on the load path
  // by KEEPING the previous list when a refresh fails rather than matching
  // against an empty one.
  //
  // ⛔ TWO FIGURES THAT CANNOT BOTH BE TRUE ARE ALSO `unknown`. More enabled
  // rows than rows, or more lapsed rows than enabled ones, is not a number to
  // clamp and present — it means one of the reads is wrong, and clamping it
  // would print a confident count built from a contradiction.
  if (total === null || enabled === null || expired === null
      || enabled > total || expired > enabled) {
    return {
      state: 'unknown',
      tone: 'unknown',
      sentence: 'The watchlist could not be read, so SecVault cannot say whether any indicator '
        + 'is being matched. This is a fault to investigate, not a statement that the list is '
        + 'empty.',
    };
  }

  const armed = enabled - expired;

  if (total === 0) {
    return {
      state: 'empty',
      tone: 'unknown',
      sentence: 'No indicators have been added, so nothing is being matched. That is a gap in '
        + 'this list rather than a result about the fleet: the matcher is running and has '
        + 'nothing to look for.',
    };
  }

  if (armed === 0) {
    const lapsed = expired === 0
      ? ''
      : ` ${expired} of them ${expired === 1 ? 'has' : 'have'} expired.`;
    const head = total === 1
      ? `1 indicator exists and it is not being matched${dated} — it is either switched off or `
        + 'past its expiry.'
      : `${total} indicators exist and none of them is being matched${dated} — each is either `
        + 'switched off or past its expiry.';
    return {
      state: 'none_armed',
      tone: 'warn',
      sentence: `${head}${lapsed} Nothing on this list is watching anything.`,
    };
  }

  const lapsed = expired === 0
    ? ''
    : ` ${expired} other${expired === 1 ? '' : 's'} ${expired === 1 ? 'has' : 'have'} expired and `
      + `${expired === 1 ? 'is' : 'are'} no longer matched.`;
  return {
    state: 'armed',
    tone: 'ok',
    sentence: `${armed} of ${total} indicator${total === 1 ? '' : 's'} `
      + `${armed === 1 ? 'is' : 'are'} being matched against every event as it arrives${dated}.`
      + lapsed,
  };
}

// ── what the hit list adds up to ──────────────────────────────────────────

/**
 * Summarise a page of `indicator_hits` rows.
 *
 * ⛔ TWO UNITS, KEPT APART, WHICH IS THIS CODEBASE'S MOST-REPEATED PRESENTATION
 * BUG. `hitRows` counts GRAIN ROWS — one per (indicator, firewall, source,
 * field, observed value, local day) — while `totalMatches` sums `hit_count`
 * across them. The production Phase 1 plant measured 84 rows against 1,438
 * matches, a 17x difference, so a surface that printed one and labelled it the
 * other would be out by more than an order of magnitude. They are separate
 * fields and must stay separately named.
 *
 * ⛔ A FIGURE WITH ONE UNREADABLE INPUT IS null, NEVER A PARTIAL SUM. A total
 * computed over the rows that happened to parse is a confident, plausible,
 * wrong number — exactly the class CLAUDE.md names most often — and on a hit
 * list it would understate an incident.
 *
 * ⛔ `truncated` IS TRI-STATE AND A BARE ARRAY CANNOT ANSWER IT. An array has no
 * way to say whether it was cut off at a LIMIT, so it yields null rather than
 * false: reporting "not truncated" from a list that simply never said would be
 * the failed-read-as-a-fact rule aimed at the one disclosure that stops a
 * shortened list reading as a complete one (`PER_SOURCE_CAP`'s precedent).
 * Accepts either a bare array or the data layer's own `{rows, truncated}`.
 *
 * ⛔ AN EXPLICIT `ok: false` REFUSES EVERY FIGURE, BECAUSE A FAILED READ
 * ARRIVES CARRYING AN EMPTY ARRAY. The data layer's shape is
 * `{ok, rows, error}`, and `{ok: false, rows: []}` is what a broken query hands
 * over — which would otherwise summarise as a confident `0 rows, 0 matches` and
 * render through ABSENCE_CLAIM as "nothing was observed". That is this
 * codebase's signature bug aimed at the one output this feature has.
 * ⛔ IT IS NOT LEFT TO THE CALLER TO REMEMBER. A guard delegated in a comment to
 * a caller that never implements it is the guard-that-cannot-fire pattern with
 * the delegation written down — `getDeviceThreatSummary`'s own comment did
 * exactly that and the widget never read the coverage it named.
 * ⛔ ONLY AN EXPLICIT `false`, never a falsy or absent one: a bare array and a
 * `{rows}` object make no claim about whether the read succeeded, and treating
 * an absent `ok` as a failure would refuse every honest empty window.
 *
 * ⛔ AN UNATTRIBUTED HIT IS A REAL GRAIN MEMBER, NOT A DEFECT. A NULL
 * `device_id` is an unmanaged firewall logging to us, and the schema says never
 * to invent one. It is counted — in ROWS, named as such, because there is no
 * second key that could distinguish one unattributed sender from another — and
 * it deliberately does NOT increment `distinctFirewalls`, which counts
 * firewalls SecVault can name.
 *
 * @param {Array<object>|{rows?: Array<object>, truncated?: boolean}} input
 * @returns {{hitRows: number|null, totalMatches: number|null,
 *   distinctIndicators: number|null, distinctFirewalls: number|null,
 *   unattributed: number|null, truncated: boolean|null}}
 */
function summariseHits(input) {
  let rows = null;
  let truncated = null;
  if (Array.isArray(input)) {
    rows = input;
  } else if (input !== null && input !== undefined && typeof input === 'object') {
    const maybe = readProp(input, 'rows');
    // See the note above: a read that says it FAILED has no figures, whatever
    // array it came with.
    if (Array.isArray(maybe) && readProp(input, 'ok') !== false) rows = maybe;
    const flag = readProp(input, 'truncated');
    if (typeof flag === 'boolean') truncated = flag;
  }

  if (rows === null) {
    return {
      hitRows: null,
      totalMatches: null,
      distinctIndicators: null,
      distinctFirewalls: null,
      unattributed: null,
      truncated,
    };
  }

  let totalMatches = 0;
  let matchesReadable = true;
  const indicators = new Set();
  let indicatorsReadable = true;
  const firewalls = new Set();
  let unattributed = 0;
  // ⛔ ONE FLAG FOR BOTH DEVICE FIGURES. A device reference we cannot read
  // leaves us unable to say whether that row belongs to a firewall or to none,
  // so `distinctFirewalls` AND `unattributed` both go null. Nulling only the
  // first would leave an `unattributed` count that silently excluded the row.
  let devicesReadable = true;
  // ⛔ AND A MEMBER THAT IS NOT A ROW AT ALL MAKES `hitRows` UNREADABLE. An
  // object whose fields will not read is still evidence that a hit row exists,
  // so it is counted; `null`, a number or a string is not a row, so counting it
  // as one would report junk as hits. A FIELD we cannot read and a ROW we
  // cannot read are different facts.
  let rowsReadable = true;

  for (const row of rows) {
    if (row === null || row === undefined || typeof row !== 'object') rowsReadable = false;

    const rawCount = readProp(row, 'hitCount') !== null
      ? readProp(row, 'hitCount')
      : readProp(row, 'hit_count');
    const n = countOrNull(rawCount);
    if (n === null) {
      matchesReadable = false;
    } else if (matchesReadable) {
      totalMatches += n;
      // The sum itself must stay exact — see countOrNull's ceiling note.
      if (!Number.isSafeInteger(totalMatches)) matchesReadable = false;
    }

    const rawIndicator = readProp(row, 'indicatorId') !== null
      ? readProp(row, 'indicatorId')
      : readProp(row, 'indicator_id');
    const indicatorId = idOrNull(rawIndicator);
    if (indicatorId === null) indicatorsReadable = false;
    else indicators.add(indicatorId);

    const device = readDeviceRef(row);
    if (device.kind === 'named') firewalls.add(device.id);
    else if (device.kind === 'unattributed') unattributed += 1;
    else devicesReadable = false;
  }

  return {
    hitRows: rowsReadable ? rows.length : null,
    totalMatches: matchesReadable ? totalMatches : null,
    distinctIndicators: indicatorsReadable ? indicators.size : null,
    distinctFirewalls: devicesReadable ? firewalls.size : null,
    unattributed: devicesReadable ? unattributed : null,
    truncated,
  };
}

// ── coverage, stated twice and never once ─────────────────────────────────

/**
 * One axis of coverage: how many firewalls this matcher can see at all.
 *
 * States: `full` / `partial` / `none` / `unknown`.
 *
 * ⛔ `0 of 0` IS `unknown`, NOT `full`. With no firewalls in the denominator
 * there is nothing for the numerator to be a share of, and reporting complete
 * coverage of an empty fleet is a fabricated completeness — the same call
 * `complianceCoverage.js` makes when nothing is gradeable.
 * ⛔ `n > of` IS `unknown` TOO: two figures that cannot both be true mean one
 * read is wrong, and the arithmetic must not launder that into a percentage.
 */
function axis(n, of) {
  const num = countOrNull(n);
  const den = countOrNull(of);
  if (num === null || den === null || den === 0 || num > den) {
    return { n: num, of: den, state: 'unknown' };
  }
  if (num === 0) return { n: num, of: den, state: 'none' };
  if (num === den) return { n: num, of: den, state: 'full' };
  return { n: num, of: den, state: 'partial' };
}

/**
 * The two coverage figures, side by side, never averaged.
 *
 * ⛔ `blended` IS ALWAYS null AND IT IS AN EXPORTED FIELD RATHER THAN AN
 * ABSENCE, SO THE REFUSAL IS VISIBLE TO WHOEVER READS THIS NEXT. Measured on
 * production 2026-11-30 inside ONE window: hostname matching reached 1 firewall
 * and IP matching reached 3. Averaging those into "2 of 17" describes neither
 * matcher, and the direction of the error is the dangerous one — it makes the
 * weaker axis look better than it is, on a feature whose absence of findings
 * must never read as an all-clear. The proposal states it in terms: "never
 * averaged into one reassuring number".
 *
 * ⛔ IT IS NOT A PLACEHOLDER FOR A FUTURE NUMBER. If a caller ever needs a
 * single figure, the answer is that there is not one.
 *
 * @param {{hostnameDevices: *, ipDevices: *, totalDevices: *}} args
 * @returns {{hostname: object, ip: object, blended: null}}
 */
function coverageNote(args) {
  const total = readProp(args, 'totalDevices');
  return {
    hostname: axis(readProp(args, 'hostnameDevices'), total),
    ip: axis(readProp(args, 'ipDevices'), total),
    blended: null,
  };
}

// ── deleting an indicator that found something ────────────────────────────

/**
 * May this indicator be deleted?
 *
 * ⛔ THE EVIDENCE IS THE REASON, NOT THE FOREIGN KEY.
 * `indicator_hits.indicator_id` is `ON DELETE RESTRICT` deliberately — CASCADE
 * would destroy what an indicator found the moment somebody tidies the list —
 * and this was exercised on production on 2026-11-30, where the refusal arrived
 * as a bare 23503 naming `indicator_hits_indicator_id_fkey`. An operator cannot
 * act on that. The hit rows cannot be rebuilt either: they outlive the
 * `syslog_events` partitions that produced them, which is the whole point of the
 * table.
 *
 * ⛔ AN UNREADABLE COUNT REFUSES, WHICH IS THE ONE FAIL-CLOSED DECISION IN THIS
 * FILE. Allowing a delete on a count nobody could read either destroys evidence
 * or hands the operator the raw 23503 this function exists to replace. It has
 * its own sentence — "could not be counted" is a fault, where "has matches" is
 * a decision — because the two send the operator to different places.
 *
 * ⛔ IT OFFERS `disable` RATHER THAN JUST SAYING NO. `is_enabled = false` stops
 * the matching and keeps the evidence, which is what the operator almost always
 * meant; the same shape `scopesEmptiedByDeviceDeletion()` uses.
 *
 * @param {{hitCount: *}} args
 * @returns {{allowed: boolean, reason: string|null, offer: 'disable'|null}}
 */
function deleteRefusal(args) {
  const hitCount = countOrNull(readProp(args, 'hitCount'));

  if (hitCount === null) {
    return {
      allowed: false,
      reason: 'SecVault could not count the matches recorded against this indicator, so it will '
        + 'not delete it. Recorded matches are evidence that cannot be rebuilt — the raw logs '
        + 'behind them expire — and deleting on a figure nobody could read risks destroying '
        + 'them. Disable the indicator instead, or retry once the count can be read.',
      offer: 'disable',
    };
  }

  if (hitCount === 0) {
    return { allowed: true, reason: null, offer: null };
  }

  return {
    allowed: false,
    reason: `This indicator has ${hitCount} recorded match${hitCount === 1 ? '' : 'es'}, and `
      + 'those rows are evidence that cannot be rebuilt: the raw logs they came from expire, so '
      + 'deleting the indicator would be the only copy going. Disable it instead — that stops '
      + 'the matching and keeps what it already found.',
    offer: 'disable',
  };
}

// ── the list at fleet scale: the filter vocabulary and the paging ─────────
//
// ⛔ WHY THIS LIVES HERE AND NOT ON THE PAGE. Production holds 1,267
// indicators in THREE sources (1,265 of them one Tor exit list), and the page
// was rendering the first 500 of them with nothing on screen saying so —
// `listIndicators` MEASURED `truncated` and the page never read it. "A
// truncated list looks COMPLETE, which is the more insidious failure: the
// operator works to the bottom and believes they are finished." Fixing that
// means a filter vocabulary, a page window and a per-source collapse, and each
// of those is a JUDGEMENT about what the operator is being shown. The page is
// where it would have been written four times and tested none.

/**
 * The three states an indicator can be filtered to.
 *
 * ⛔ THEY ARE NOT THE `describeArmedState` STATES AND MUST NOT BE CONFLATED.
 * That function answers "is anything being matched" over the WHOLE list and has
 * `empty`/`unknown` members, which are facts about the read rather than
 * properties of a row — there is no `?state=unknown` to offer. These three are
 * row predicates, and the data layer answers each of them with the MATCHER's
 * own SQL rather than a second spelling of "is this armed".
 */
const INDICATOR_STATES = Object.freeze(['armed', 'disabled', 'expired']);

/** Has this indicator ever appeared in a log line SecVault read? */
const MATCHED_FILTERS = Object.freeze(['matched', 'unmatched']);

/**
 * The URL sentinel for `source IS NULL`.
 *
 * ⛔ A SENTINEL IS NEEDED BECAUSE A QUERY STRING CANNOT CARRY NULL. `?source=`
 * is the ABSENCE of the filter (`mergeFilterQuery` deletes an empty value, and
 * "All" in a select is the absence of a filter, not a filter whose value is
 * nothing), so without a distinct token the one source an operator most wants
 * to isolate — the indicators they typed in themselves — would be the only one
 * unreachable from the sources panel.
 *
 * ⛔ IT IS DELIBERATELY NOT A PLAUSIBLE SOURCE NAME. `__none__` cannot collide
 * with a feed name a publisher would choose; `none` or `null` could, and a
 * collision here silently swaps one group's rows for another's.
 */
const NO_SOURCE = '__none__';

/**
 * At or above this many indicators, a source is a BULK FEED rather than a
 * hand-curated set.
 *
 * ⛔ IT IS A STATED JUDGEMENT AND IS LABELLED AS ONE, not a derivation. Measured
 * on production 2026-12-02 the three real groups are 1,265 / 1 / 1, so every
 * threshold between 2 and 1,265 gives the identical answer on this fleet and
 * nothing in the data chooses the number. What it is FOR is the sentence a
 * sources row carries: nobody manages 1,265 Tor exit nodes individually, they
 * manage "the Tor exit list" as a set, and 25 is a size at which that stops
 * being true. It changes no count, no filter and no verdict — only wording.
 */
const BULK_SOURCE_MIN = 25;

/**
 * The watchlist page window.
 *
 * ⛔ 25, AND SMALLER THAN `DEFAULT_PAGE_SIZE` (50) ON PURPOSE. A watchlist row
 * carries a type, a value, a state, a severity, a source and two tri-state
 * figures, several of which wrap; fifty of those is the "long never ending list"
 * this work exists to answer.
 *
 * ⛔ EVERY MEMBER OF `INDICATOR_PAGE_SIZES` IS REACHABLE THROUGH
 * `resolvePageSize`, WHICH CLAMPS AT ITS OWN `MAX_PAGE_SIZE` (500). 200 is
 * inside that, so no offered size silently resolves to a different one — a
 * page-size control whose largest link does not do what it says is worse than
 * not offering it. A test pins the relation rather than the two numbers, so
 * raising the list past the shared ceiling fails a build.
 */
const INDICATOR_PAGE_SIZE = 25;
const INDICATOR_PAGE_SIZES = Object.freeze([25, 50, 100, 200]);

/**
 * The five filter keys, in the order their chips read.
 *
 * ⛔ `page` AND `limit` ARE NOT HERE. They are already declared non-filters in
 * `lib/urlFilters.js`, and a chip that removes a page number is a chip that
 * navigates rather than narrows.
 */
const INDICATOR_FILTER_KEYS = Object.freeze(['q', 'type', 'state', 'source', 'matched']);

/**
 * One query parameter, as Next hands it over.
 *
 * ⛔ A REPEATED PARAM ARRIVES AS AN ARRAY (`?state=armed&state=expired`) and the
 * FIRST is taken, which is exactly what `resolvePage` already does with
 * `?page=`. Two spellings of that choice in one request would put the chip and
 * the SQL on different values.
 *
 * ⛔ AN EMPTY STRING IS ABSENT, FOR EVERY KEY AND NOT ONLY `q`. `?state=` is
 * what a <select> on "All" produces, and `mergeFilterQuery` deletes an empty
 * value for exactly that reason. Reading it as a filter whose value is nothing
 * would make choosing "All" match NOTHING — a control that empties the table
 * while appearing to widen it.
 *
 * ⛔ WHAT IT CANNOT READ: a value that is not a string and not a number. A query
 * string carries text, so an object here is a caller's mistake rather than an
 * operator's input, and `'[object Object]'` is a filter value nobody typed. It
 * is read as ABSENT, which is the one place this function widens rather than
 * narrows, and it is stated rather than hidden because the alternative is to
 * print that string back at an operator as the filter they chose.
 */
function firstParam(raw) {
  let v = Array.isArray(raw) ? (raw.length === 0 ? null : raw[0]) : raw;
  if (v === null || v === undefined) return null;
  if (typeof v === 'number' || typeof v === 'bigint' || typeof v === 'boolean') v = String(v);
  if (typeof v !== 'string') return null;
  return v.trim() === '' ? null : v;
}

/**
 * Resolve `?q=&type=&state=&source=&matched=&page=&limit=` into the window the
 * data layer is handed and the chips the operator is shown.
 *
 * ⛔ AN UNRECOGNISED VALUE IS KEPT AND APPLIED, NEVER DROPPED. A dropped filter
 * returns the WHOLE list looking as though it had been narrowed, which is the
 * rule `/work`'s filters and `ControlsFilters` already follow ("an unrecognised
 * filter value matches NOTHING, never everything, and is named on screen"). It
 * is reported in `unrecognised` so the chip can say so in words, and the data
 * layer applies an always-false predicate for it.
 *
 * ⛔ ONLY `q` IS TRIMMED, AND THE ASYMMETRY IS DELIBERATE. `q` is a substring
 * search where surrounding space changes what matches, so leading and trailing
 * space is noise. An enum value is compared exactly, so `' armed '` is reported
 * as unrecognised rather than silently repaired — a silent repair is a second
 * opinion about what the operator meant, and this module does not hold one.
 *
 * ⛔ `source` AND `q` CAN NEVER BE UNRECOGNISED, because the set of sources is
 * whatever a publisher wrote into the column and the set of search terms is
 * unbounded. A source that matches no row renders an empty FILTERED table,
 * which is a different sentence from an empty watchlist (the page's third empty
 * state) — not an unrecognised value.
 *
 * ⛔ PAGING IS `lib/pagination.js`'s, NEVER RE-DERIVED. The clamp that turns a
 * bookmarked `?page=40` into the LAST page lives in `pageWindow`, which needs a
 * total this function does not have, so the caller applies it after the count
 * is read. What is resolved here is only the operator's REQUEST.
 *
 * @param {object|null|undefined} searchParams  Next's own searchParams object
 * @returns {{q: string|null, type: *, state: *, source: *, matched: *,
 *   page: number, pageSize: number, unrecognised: string[],
 *   appliedCount: number, filtered: boolean}}
 */
function resolveIndicatorQuery(searchParams) {
  // ⛔ `q` IS RESOLVED TO ITS FINAL FORM BEFORE THE APPLIED DECISION, AND THAT
  // ORDERING IS THE POINT RATHER THAN THE TRIM. One value, trimmed once, used
  // for the chip, the count and the predicate alike — so a whitespace-only
  // search is ABSENT for every purpose, exactly as `''` is.
  //
  // ⛔ IT WAS ALREADY ABSENT, AND THE SAFETY WAS IN THE WRONG PLACE. The trim
  // used to happen on the way out, with `appliedCount` computed from the
  // untrimmed value, and that was correct ONLY because `firstParam` rejects a
  // whitespace-only value for every key — measured: `?q=%20%20` resolved to
  // `{q: null, appliedCount: 0}` before this change as well. But the invariant
  // lived one function away, so reading this one could not establish it, and
  // the reading it invited is a real defect class: `filtered` true over a table
  // nothing has narrowed renders a chip and a "Clear filters" link that do
  // nothing, which is `dHours`, `cols` and the redirect params three times
  // over. Local now, so the next reader does not have to trace a helper to know
  // a search term and an applied filter cannot disagree.
  //
  // ⛔ `textOrNull` IS THIS MODULE'S OWN READER AND IS REUSED RATHER THAN
  // RESPELT. It already means "a trimmed non-empty string, or null" — the
  // validator above reads `label`, `source` and `reference` through it — and a
  // local `q.trim() || null` here would be a second definition of "is this text
  // a value", free to drift from the one every other field is read with.
  const q = textOrNull(firstParam(readProp(searchParams, 'q')));
  const type = firstParam(readProp(searchParams, 'type'));
  const state = firstParam(readProp(searchParams, 'state'));
  const source = firstParam(readProp(searchParams, 'source'));
  const matched = firstParam(readProp(searchParams, 'matched'));

  const unrecognised = [];
  if (type !== null && !OFFERABLE_TYPES.includes(type)) unrecognised.push('type');
  if (state !== null && !INDICATOR_STATES.includes(state)) unrecognised.push('state');
  if (matched !== null && !MATCHED_FILTERS.includes(matched)) unrecognised.push('matched');

  const applied = [q, type, state, source, matched].filter((v) => v !== null);

  return {
    q,
    type,
    state,
    source,
    matched,
    page: resolvePage(readProp(searchParams, 'page')),
    pageSize: resolvePageSize(readProp(searchParams, 'limit'), INDICATOR_PAGE_SIZE),
    unrecognised,
    appliedCount: applied.length,
    filtered: applied.length > 0,
  };
}

/**
 * Own enumerable keys, without trusting the object. A hostile row's getters are
 * the caller's problem to survive, not ours to propagate.
 */
function ownKeys(obj) {
  try {
    return Object.keys(obj);
  } catch {
    return [];
  }
}

/**
 * Every figure a `listIndicatorSources` row carries, which is also the list
 * re-read through `countOrNull`.
 *
 * ⛔ IT INCLUDES COLUMNS THIS MODULE DOES NOT ITSELF SUM, because the surface
 * renders all of them and `pg` hands every BIGINT over as a string: '1265'
 * sorts, compares and renders as text, and an unreadable one must arrive as
 * null rather than as whatever junk was in the column. A column absent from the
 * projection reads as null too, which is correct — a figure that was not
 * selected was not measured.
 */
const SOURCE_COUNT_COLUMNS = Object.freeze(['indicators', 'armed', 'disabled', 'expired',
  'matchedIndicators', 'hitRows', 'totalMatches', 'distinctFirewalls']);

// ── the collapse: 1,267 indicators as 3 rows ──────────────────────────────

/**
 * Add up `listIndicatorSources`' groups.
 *
 * ⛔ A SUM OVER AN UNREADABLE MEMBER IS null, NEVER A SHORT TOTAL, AND THIS IS
 * THE PART MOST LIKELY TO BE GOT WRONG. One source whose count did not read
 * makes the fleet total unreadable: a total that silently omits a source reads
 * as a smaller watchlist than exists, which on this surface means an operator
 * believes they are watching less than they are — or, the other way round,
 * takes 1,002 for 1,267 and never asks where the rest went. An em-dash with a
 * reason is recoverable; a confident wrong total is not. Same rule
 * `summariseHits` states for `totalMatches`.
 *
 * ⛔ `unreadable` MEANS THE GROUPING ITSELF COULD NOT BE READ, AND NOTHING ELSE.
 * The surface renders an EmptyState on it rather than an empty table ("no
 * sources" is a lie about curation), so widening it to "some figure in some row
 * did not read" would HIDE two good rows to disclose one bad figure. The
 * partial case is carried by `partial` beside it, and by the per-figure nulls,
 * which is where it belongs.
 *
 * ⛔ IT ACCEPTS THE DATA LAYER'S WHOLE RESULT, NOT JUST ITS ROWS, AND HONOURS
 * `ok: false`. `listIndicatorSources` answers a failed read with
 * `{ok: false, rows: [], error}`, so a caller that hands over `result.rows`
 * passes `[]` — which would summarise as a confident "no indicator has a
 * source". `[]` on a SUCCESSFUL read is a real measurement and keeps its
 * meaning. Not left to the caller to remember: a guard delegated in a comment
 * to a caller that never implements it is the guard-that-cannot-fire pattern
 * with the delegation written down.
 *
 * ⛔ `bulk` AND `matched` ARE BOOLEANS THAT CLAIM ONLY WHAT WAS MEASURED.
 * `bulk: false` means "not provably at or above the floor", not "hand
 * curated" — a count nobody could read must not name a 1,265-row feed as
 * something an operator typed — so `bulkUnknown` carries that case and
 * `bulkCount + handCount` deliberately does NOT have to equal `sourceCount`.
 * `matched: false` is the same shape: it is read from a count that WAS
 * measured, and `matchedUnknown` is the third answer.
 *
 * @param {Array<object>|{rows?: Array<object>, ok?: boolean}|null} input
 */
function summariseSources(input) {
  let rows = null;
  if (Array.isArray(input)) {
    rows = input;
  } else if (input !== null && input !== undefined && typeof input === 'object') {
    const maybe = readProp(input, 'rows');
    if (Array.isArray(maybe) && readProp(input, 'ok') !== false) rows = maybe;
  }

  if (rows === null) {
    return {
      sources: [],
      sourceCount: null,
      bulkCount: null,
      handCount: null,
      indicators: null,
      armed: null,
      unreadable: true,
      partial: false,
    };
  }

  const sources = [];
  let indicators = 0;
  let indicatorsReadable = true;
  let armed = 0;
  let armedReadable = true;
  let bulkCount = 0;
  let handCount = 0;
  // ⛔ A MEMBER THAT IS NOT A ROW AT ALL MAKES `sourceCount` UNREADABLE, the
  // same distinction `summariseHits` draws: an object whose fields will not
  // read is still evidence that a group exists, so it is counted; `null`, a
  // number or a string is not a group, so counting it as one reports junk as
  // curation.
  let rowsReadable = true;
  let partial = false;

  for (const row of rows) {
    if (row === null || row === undefined || typeof row !== 'object') rowsReadable = false;

    const out = {};
    // Spread first so `source`, `lastSeenAt` and anything the data layer adds
    // later survive; then OVERWRITE every count with its `countOrNull` reading,
    // because `pg` returns BIGINT as a string and '1265' sorts, compares and
    // renders as text rather than as a number.
    if (row !== null && row !== undefined && typeof row === 'object') {
      for (const key of ownKeys(row)) out[key] = readProp(row, key);
    }
    for (const key of SOURCE_COUNT_COLUMNS) {
      const n = countOrNull(readProp(row, key));
      out[key] = n;
      if (n === null) partial = true;
    }

    const n = out.indicators;
    if (n === null) indicatorsReadable = false;
    else if (indicatorsReadable) {
      indicators += n;
      if (!Number.isSafeInteger(indicators)) indicatorsReadable = false;
    }

    const a = out.armed;
    if (a === null) armedReadable = false;
    else if (armedReadable) {
      armed += a;
      if (!Number.isSafeInteger(armed)) armedReadable = false;
    }

    out.bulk = n !== null && n >= BULK_SOURCE_MIN;
    out.bulkUnknown = n === null;
    // A group whose size did not read is neither counted as a bulk feed nor as
    // a hand-curated one — see the `bulkCount + handCount` note above.
    if (!out.bulkUnknown) {
      if (out.bulk) bulkCount += 1;
      else handCount += 1;
    }

    // ⛔ `hitRows` AND `totalMatches` ARE CONSULTED AS WELL, because a group
    // whose `matchedIndicators` did not read but whose `hitRows` is 5 DID
    // match, and a `hitRows` of 0 proves `matchedIndicators` is 0 — so the
    // unknown case is only when every one of the three is unreadable.
    const evidence = [out.matchedIndicators, out.hitRows, out.totalMatches];
    out.matched = evidence.some((v) => v !== null && v > 0);
    out.matchedUnknown = evidence.every((v) => v === null);

    sources.push(out);
  }

  return {
    sources,
    sourceCount: rowsReadable ? rows.length : null,
    bulkCount: rowsReadable ? bulkCount : null,
    handCount: rowsReadable ? handCount : null,
    indicators: indicatorsReadable ? indicators : null,
    armed: armedReadable ? armed : null,
    unreadable: false,
    partial: partial || !rowsReadable,
  };
}

/**
 * What one sources row is CALLED and what may be said about it.
 *
 * ⛔ A NULL `source` IS 'Added by hand', BECAUSE THAT IS WHAT IT MEANS HERE.
 * Every row a feed writes carries its own provenance; the column is NULL
 * exactly when a person typed the indicator into the form. Production has one
 * such row (`duckdns.org`). Rendering it as "unknown" would hide the one group
 * an operator is most likely to be looking for behind a word that reads like a
 * fault.
 *
 * ⛔ AND A ROW WE CANNOT READ IS NOT 'Added by hand'. A projection that omitted
 * `source` tells us nothing about provenance; a projection carrying NULL tells
 * us a great deal. The two are separated by `in`, exactly as `readDeviceRef`
 * separates an unattributed hit from an unreadable one, and for the same
 * reason: collapsing them names an unreadable group after the one thing a null
 * source means.
 *
 * ⛔ THE SENTENCE MAY NOT READ AS AN ALL-CLEAR, AND IT IS SUBJECT TO THE SAME
 * BANNED VOCABULARY AS `ABSENCE_CLAIM` — one word list, asserted against both.
 * A source with 0 matches has observed nothing on the part of the fleet this
 * matcher can see, which is not the same statement as "nothing is there": 7 of
 * 17 firewalls send hostname-bearing logs, and Palo Alto writes no plain-allow
 * URL row at all.
 *
 * ⛔ `tone` IS 'ok' | 'warn' | 'unknown' AND HAS NO DANGER MEMBER. Whether a
 * feed is armed is CONFIGURATION, not severity — a source that matched nothing
 * is not a problem with the customer's fleet, and 0 ARMED is the only thing
 * here worth a warning (it is on the list and watching nothing). An unreadable
 * count is 'unknown' and never 'ok'.
 *
 * @param {object} row  one member of `summariseSources().sources`, or a raw
 *   `listIndicatorSources` row — the counts are re-read either way.
 * @returns {{label: string, sentence: string, tone: string}}
 */
function describeSourceGroup(row) {
  const isObject = row !== null && row !== undefined && typeof row === 'object';
  let carriesSource = false;
  if (isObject) {
    try {
      carriesSource = 'source' in row;
    } catch {
      carriesSource = false;
    }
  }

  if (!isObject || !carriesSource) {
    return {
      label: 'Source could not be read',
      sentence: 'SecVault could not read this group of indicators, so it cannot say where they '
        + 'came from or whether any of them is being matched. This is a fault to investigate, '
        + 'not a statement about the list.',
      tone: 'unknown',
    };
  }

  const rawSource = readProp(row, 'source');
  let label;
  if (rawSource === null) {
    label = 'Added by hand';
  } else if (typeof rawSource !== 'string') {
    return {
      label: 'Source could not be read',
      sentence: 'This group names its source as something SecVault cannot read as text, so it '
        + 'cannot be reported. This is a fault to investigate, not a statement about the list.',
      tone: 'unknown',
    };
  } else {
    label = textOrNull(rawSource) === null ? 'Source recorded as blank text' : rawSource;
  }

  const total = countOrNull(readProp(row, 'indicators'));
  const armed = countOrNull(readProp(row, 'armed'));
  const expired = countOrNull(readProp(row, 'expired'));
  const matchedIndicators = countOrNull(readProp(row, 'matchedIndicators'));
  const hitRows = countOrNull(readProp(row, 'hitRows'));
  const totalMatches = countOrNull(readProp(row, 'totalMatches'));

  // ⛔ TWO FIGURES THAT CANNOT BOTH BE TRUE ARE `unknown`, NOT CLAMPED. More
  // armed rows than rows in the group means one of the reads is wrong, and
  // clamping it would print a confident count built from a contradiction — the
  // call `describeArmedState` already makes over the whole list.
  if (total === null || armed === null || armed > total) {
    return {
      label,
      sentence: 'SecVault could not read how many of these indicators are being matched. Read '
        + 'this group as unmeasured rather than as empty: the figure is missing, which is a '
        + 'fault, not a result.',
      tone: 'unknown',
    };
  }

  const plural = total === 1 ? 'indicator' : 'indicators';
  const lapsed = expired === null || expired === 0
    ? ''
    : ` ${expired} ${expired === 1 ? 'has' : 'have'} expired.`;

  // ⛔ THE MATCH HALF IS A SEPARATE SENTENCE AND NEVER AN ALL-CLEAR. The
  // unknown case comes FIRST, because "we could not count the matches" and
  // "nothing matched" are opposite facts with opposite first steps.
  let matchPart;
  const evidence = [matchedIndicators, hitRows, totalMatches];
  if (evidence.every((v) => v === null)) {
    matchPart = ' SecVault could not read how many of them have appeared in a log line, so read '
      + 'that figure as unmeasured.';
  } else if (evidence.some((v) => v !== null && v > 0)) {
    const named = matchedIndicators === null
      ? 'Some of them have'
      : `${matchedIndicators} of them ${matchedIndicators === 1 ? 'has' : 'have'}`;
    matchPart = ` ${named} appeared in a log line a firewall sent to SecVault.`;
  } else {
    matchPart = ' None of them has appeared in a log line SecVault read, which is a statement '
      + 'about what SecVault observed on the firewalls whose logs carry the field being matched '
      + '— read it beside the coverage figures, not as a measurement of absence.';
  }

  if (armed === 0) {
    return {
      label,
      sentence: `${total} ${plural} came from this source and none of them is `
        + `being matched — each is switched off or past its expiry.${lapsed}${matchPart}`,
      tone: 'warn',
    };
  }

  return {
    label,
    sentence: `${armed} of ${total} ${plural} from this source `
      + `${armed === 1 ? 'is' : 'are'} being matched against every event as it arrives.`
      + `${lapsed}${matchPart}`,
    tone: 'ok',
  };
}

module.exports = {
  INDICATOR_TYPE_META,
  SEVERITIES,
  WATCHLIST_CLAIM,
  ABSENCE_CLAIM,
  INDICATOR_STATES,
  MATCHED_FILTERS,
  NO_SOURCE,
  BULK_SOURCE_MIN,
  INDICATOR_PAGE_SIZE,
  INDICATOR_PAGE_SIZES,
  INDICATOR_FILTER_KEYS,
  validateIndicatorInput,
  describeArmedState,
  summariseHits,
  coverageNote,
  deleteRefusal,
  resolveIndicatorQuery,
  summariseSources,
  describeSourceGroup,
};
