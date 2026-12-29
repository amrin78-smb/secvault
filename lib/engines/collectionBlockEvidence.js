// lib/engines/collectionBlockEvidence.js
//
// When a collection FAILS, what is blocking it — answered from evidence
// SecVault already holds, with no new probe, no new table and no contact with
// the firewall.
//
// ── WHY IT EXISTS (measured on production, 2026-12-29) ─────────────────────
// TSR_EKC and TSR-TL have never been collected from. The reason was sitting in
// the detail rollups the whole time: over 30 days, 19,553 of 19,613 events
// (99.7%) from the SecVault server's own address to TSR_EKC were DENIED, and
// 19,218 of 19,299 (99.6%) to TSR-TL. One aggregate, milliseconds, no raw
// access. The raw line is self-diagnosing — `action=deny`, `rule_id=0`
// (FortiOS implicit deny: no policy matched, as distinct from a policy
// refusing), `subtype="local"` — but the rollup alone is enough to say it.
//
// ⛔ THE SIGNAL IS THE RATIO, NEVER THE VOLUME, and that is not a stylistic
// preference. Measured over 7 days: the noisiest private broad-breadth talker
// on this fleet is 192.168.8.22 at 7,048,542 events and ZERO denies, 134x the
// traffic of the address that carries the finding. The two genuinely blocked
// firewalls rank 5th and 6th by event count. A "noisiest talker" view buries
// the answer.
//
// ⛔ AND IT IS JUDGED ON A WILSON LOWER BOUND, NOT THE POINT ESTIMATE. One
// event denied once is a ratio of 1.00 and means nothing; `wilsonLowerBound`
// puts 1/1 at 0.21 and 4349/4451 at 0.973, so a threshold on the bound needs
// no picked minimum-event floor. CLAUDE.md records what ranking configurations
// on a bare percentage cost the A6 harness.
//
// ── THE TWO HALVES, AND WHY NEITHER IS PROOF ───────────────────────────────
// SOURCE half (`syslog_talker_hourly`): a management-shaped source address was
//   denied on this firewall. ⛔ `denied_count` counts denies from that source
//   to ANY destination on that device, so it is strong evidence and NOT a
//   single-row proof. It says WHO, and nothing about WHAT was refused.
// DESTINATION half (`syslog_blocked_dst_hourly`): traffic to this firewall's
//   own `(mgmt_ip, mgmt_port)` was denied. It says WHAT (the management plane)
//   and nothing about WHO.
// Measured, the two agree on exactly the two blocked firewalls (718 and 717
// denied hours out of 720) and disagree usefully elsewhere: Vietnam-YCC shows
// 66% denies from a private broad talker and ZERO at its management address —
// a real finding about something, and NOT evidence that collection is blocked.
// So agreement is reported as CONFIDENCE and a single half never claims both.
//
// ⛔ `syslog_device_inbound_hourly` IS THE WRONG TABLE and the reason is this
// feature's own subject. It bounds on `device_interfaces`, which
// `collectAndStore` DELETE+reinserts — so TSR_EKC, never successfully
// collected, had no interface rows, the rollup had no address to bound on, and
// it was absent from numerator and denominator alike over a 2.9M-row table.
// The fault erased the evidence of itself from that table. The two used here
// take no interface bound and held the fact for all 30 days.
//
// Pure: no pool, no clock it does not take as an argument, never throws.
// CommonJS, so services/engine-worker.js can require it under plain node.

'use strict';

// ⛔ THE CLAIM, EXPORTED AS DATA so a test can pin it rather than trusting
// prose. It must state the limit of the rollup it is computed from: a comment
// cannot fail a build, and CLAUDE.md records three separate occasions where a
// guard read a file's own explanatory prose as the thing it was checking for.
const BLOCK_CLAIM =
  'Denied traffic was recorded between a management-shaped source address and '
  + 'this firewall. The hourly rollup counts denies from that source to any '
  + 'destination on the device, so this is evidence that something on the path '
  + 'is refusing, not proof that a specific session was refused. SecVault did '
  + 'not probe the firewall to establish this and does not assert which host '
  + 'the address belongs to.';

// ⛔ THE RULE THIS MODULE EXISTS FOR. Finding no denies is a statement about
// SecVault's evidence and about nothing else. A firewall that sends no syslog
// to SecVault, or whose logs do not reach these rollups, produces the identical
// zero — and so does a firewall whose vendor reports no action verb at all,
// because `syslog_talker_hourly.denied_count` is NOT NULL DEFAULT 0.
const ABSENCE_CLAIM =
  'No denied traffic was found in the evidence SecVault holds. That is not a '
  + 'statement about whether anything on the path is refusing: a firewall that '
  + 'sends no syslog here, one whose logs never reached these rollups, and one '
  + 'whose outage predates the retention window all produce the same zero. '
  + 'Nothing here was measured on the path itself.';

const STATES = Object.freeze({
  DENIES_OBSERVED: 'denies_observed',
  NO_DENIES_OBSERVED: 'no_denies_observed',
  NOT_ANSWERABLE: 'not_answerable',
  UNREADABLE: 'unreadable',
});

// ⛔ FIVE REASONS, COUNTED SEPARATELY AND NEVER SUMMED. Each sends an operator
// somewhere different: enable logging to SecVault, accept that the vendor
// reports no verb, widen nothing because retention already deleted it, or look
// at why no candidate source exists at all. A combined "unavailable" total
// loses which one you have — the call `capacityForecast.js` makes between
// `no_log_coverage` and `bytes_not_summable`.
const NOT_ANSWERABLE = Object.freeze({
  NO_SYSLOG_COVERAGE: 'no_syslog_coverage',
  DEVICE_REPORTS_NO_ACTION: 'device_reports_no_action',
  WINDOW_PREDATES_RETENTION: 'window_predates_retention',
  NO_CANDIDATE_SOURCE: 'no_candidate_source',
  SOURCE_NOT_SEEN_ON_DEVICE: 'source_not_seen_on_device',
});

const CONFIDENCE = Object.freeze({
  CORROBORATED: 'corroborated',
  SOURCE_ONLY: 'source_only',
  DESTINATION_ONLY: 'destination_only',
  NONE: 'none',
});

const DEST_STATES = Object.freeze({
  DENIED: 'denied',
  ABSENT: 'absent',
  NOT_APPLICABLE: 'not_applicable',
  UNREADABLE: 'unreadable',
});

// ⛔ A STATED JUDGEMENT, LABELLED AS ONE. On the measured fleet the denial
// ratios are 0.977, 0.976, 0.664, 0.0018 and 0 — so 0.05, 0.5 and 0.9 give the
// identical partition of the two blocked firewalls from the rest, and nothing
// in the data chooses between them. It is a parameter so a caller can move it
// without editing this file; it is NOT presented as derived.
const DENIED_RATIO_THRESHOLD = 0.5;

// 95% one-sided-ish; the same constant the A6 harness reads its interval at.
const WILSON_Z = 1.96;

// ⛔ BREADTH IS A DISCOVERY HEURISTIC AND IS BADLY CONFOUNDED ON ITS OWN.
// Measured over 48 hours with no address filter, breadth >= 5 returned
// 192.168.7.69 at 10 devices — and then eight internet scanners at 6-8 devices
// each with near-100% denial ratios, which would have ranked ABOVE the real
// finding. Two filters are what make it usable, and both are in the SQL rather
// than here because PostgreSQL's own `inet` semantics are the authority on an
// address range and a second JS implementation would be free to disagree:
// private address space only, and `0.0.0.0` excluded as the SENTINEL it is
// (9 devices, 99.2% denied, not a host).
const CANDIDATE_MIN_DEVICES = 5;

const num = (v) => {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
};

/**
 * Lower bound of the Wilson score interval for a proportion.
 *
 * ⛔ RETURNS null, NEVER 0, when there is nothing to estimate from. Zero is a
 * real proportion and would rank a source SecVault knows nothing about
 * alongside one measured at genuinely no denies.
 */
function wilsonLowerBound(successes, total, z = WILSON_Z) {
  const k = num(successes);
  const n = num(total);
  if (k === null || n === null) return null;
  if (n <= 0 || k < 0 || k > n) return null;
  const p = k / n;
  const z2 = z * z;
  const denom = 1 + z2 / n;
  const centre = p + z2 / (2 * n);
  const margin = z * Math.sqrt((p * (1 - p)) / n + z2 / (4 * n * n));
  return Math.max(0, (centre - margin) / denom);
}

/**
 * The denial profile of one (source, device) pair, or of one source fleet-wide.
 *
 * `measured` is false when there is nothing to divide — which is a different
 * fact from a measured zero, and the two must not share a rendering.
 */
function deniedRatio(row) {
  const events = num(row && row.events);
  const denied = num(row && row.denied);
  if (events === null || denied === null || events <= 0 || denied < 0 || denied > events) {
    return { ratio: null, lower: null, measured: false };
  }
  return {
    ratio: denied / events,
    lower: wilsonLowerBound(denied, events),
    measured: true,
  };
}

/**
 * Rank sources by how CONFIDENTLY denied they are.
 *
 * ⛔ BY THE INTERVAL'S LOWER BOUND, NEVER BY EVENT VOLUME AND NEVER BY THE
 * POINT ESTIMATE. Returns a new array; the input is not mutated.
 */
function rankSources(rows) {
  if (!Array.isArray(rows)) return [];
  return rows
    .filter((r) => r && typeof r === 'object')
    .map((r) => ({ ...r, ...deniedRatio(r) }))
    .sort((a, b) => {
      const al = a.lower === null ? -1 : a.lower;
      const bl = b.lower === null ? -1 : b.lower;
      if (bl !== al) return bl - al;
      // ⛔ Ties break on BREADTH, not on events. A tie on the bound already
      // means the two are equally well evidenced; falling back to volume there
      // would reintroduce the sort this function exists to refuse.
      const ad = num(a.devices) || 0;
      const bd = num(b.devices) || 0;
      if (bd !== ad) return bd - ad;
      return String(a.srcIp || '').localeCompare(String(b.srcIp || ''));
    });
}

// ⛔ THE LIMITS OF A BEHAVIOURAL IDENTIFICATION ARE PART OF THE ANSWER, so
// they travel with it as data rather than living in a comment. Every one of
// these was reached by measuring, not by imagining a failure mode.
const DISCOVERY_LIMITS = Object.freeze([
  'The source address is discovered from traffic patterns, never from '
  + 'configuration: a candidate is an address that talks to many of this '
  + 'fleet\'s firewalls, which is the shape a management station has.',
  'A NAT anywhere on the path means the address a remote firewall logs need '
  + 'not be any address SecVault holds, so a genuine block can leave no '
  + 'candidate at all.',
  'A jump host, a monitoring system or another administrator\'s workstation '
  + 'has the same shape. SecVault cannot confirm from this evidence that a '
  + 'candidate is itself, and does not claim to.',
  'Only private address space is considered. A deployment whose console '
  + 'reaches a firewall over a public path is outside what this can discover.',
]);

/**
 * Which source addresses look like a management station on this fleet?
 *
 * @param {{rows:Array|null, knownAddresses?:string[], minDevices?:number}} input
 *   `rows` null means the read FAILED, which is `unreadable`; `[]` means the
 *   read succeeded and found none, which is a different answer.
 *   `knownAddresses` is optional corroboration and may only ANNOTATE — it never
 *   filters, never reorders and is never required. No caller supplies it today.
 */
function discoverSourceCandidates(input) {
  const rows = input && input.rows;
  if (!Array.isArray(rows)) {
    return { state: 'unreadable', candidates: [], limits: DISCOVERY_LIMITS.slice() };
  }
  const known = new Set(
    (Array.isArray(input.knownAddresses) ? input.knownAddresses : [])
      .filter((a) => typeof a === 'string' && a)
      .map((a) => a.trim())
  );
  const minDevices = num(input.minDevices) || CANDIDATE_MIN_DEVICES;
  const candidates = rankSources(rows)
    .filter((r) => (num(r.devices) || 0) >= minDevices)
    .map((r) => ({
      srcIp: r.srcIp,
      devices: num(r.devices),
      events: num(r.events),
      denied: num(r.denied),
      ratio: r.ratio,
      lower: r.lower,
      // ⛔ An annotation, not an identification. There is deliberately no
      // `isSecVault` field: the evidence cannot support one.
      matchesConfiguredAddress: known.has(String(r.srcIp)),
    }));
  return {
    state: candidates.length > 0 ? 'candidates_found' : NOT_ANSWERABLE.NO_CANDIDATE_SOURCE,
    candidates,
    limits: DISCOVERY_LIMITS.slice(),
  };
}

// ── The destination half ───────────────────────────────────────────────────

function destinationHalf(device, mgmtDenials, window) {
  const d = device || {};
  const m = mgmtDenials || {};
  const base = { mgmtIp: d.mgmtIp || null, mgmtPort: num(d.mgmtPort), hours: null, events: null };
  if (m.read === false) return { ...base, state: DEST_STATES.UNREADABLE, persistence: null };
  // ⛔ NO PORT IS INFERRED. The adapter defaults (443 API / 22 SSH / 8082 SMC)
  // live in lib/adapters, and guessing one here would put a fabricated port in
  // a finding about a firewall nobody can reach. A device with no declared
  // management endpoint simply has no destination half.
  if (m.applicable === false || !base.mgmtIp || base.mgmtPort === null) {
    return { ...base, state: DEST_STATES.NOT_APPLICABLE, persistence: null };
  }
  const hours = num(m.hours);
  if (hours === null) return { ...base, state: DEST_STATES.UNREADABLE, persistence: null };
  const windowHours = num(window && window.hours);
  return {
    ...base,
    hours,
    // ⛔ `events` stays null when the LEFT JOIN found no row. That is "no such
    // row", not a measured zero, and the distinction is the whole point of the
    // module.
    events: num(m.events),
    // ⛔ PERSISTENCE, NOT VOLUME, for the same reason the source half uses a
    // ratio. Measured: TSR_EKC's single highest-volume denied port is 53/UDP at
    // 5,752 events, while the management port carries 19,109 across 718 of 720
    // hours. A blocked poller is denied every hour for ever; a scan is denied
    // once.
    persistence: windowHours && windowHours > 0 ? hours / windowHours : null,
    state: hours > 0 ? DEST_STATES.DENIED : DEST_STATES.ABSENT,
  };
}

/**
 * The per-device verdict.
 *
 * ⛔ FAILS CLOSED. Anything it cannot read becomes `unreadable`; anything it
 * cannot ask becomes `not_answerable` with a named reason. Neither is ever
 * `no_denies_observed`, and `no_denies_observed` is never an all-clear.
 */
function assessDevice(input) {
  const args = input && typeof input === 'object' ? input : {};
  const device = args.device && typeof args.device === 'object' ? args.device : {};
  const window = args.window && typeof args.window === 'object' ? args.window : {};
  const destination = destinationHalf(device, args.mgmtDenials, window);

  const limits = [];
  if (Array.isArray(window.reasons)) {
    for (const r of window.reasons) if (typeof r === 'string' && r) limits.push(r);
  }

  const out = {
    deviceId: device.deviceId || device.id || null,
    deviceName: device.name || null,
    windowHours: num(window.hours),
    source: null,
    destination,
    claim: BLOCK_CLAIM,
    absenceClaim: ABSENCE_CLAIM,
    limits,
    reason: null,
    confidence: CONFIDENCE.NONE,
    state: STATES.UNREADABLE,
  };

  // ── Unreadable outranks everything, because every other verdict is a claim
  // about data we would then not have read.
  const cov = args.coverage;
  if (!cov || typeof cov !== 'object' || destination.state === DEST_STATES.UNREADABLE) {
    out.state = STATES.UNREADABLE;
    return out;
  }

  const srcProfile = args.source && typeof args.source === 'object'
    ? { ...args.source, ...deniedRatio(args.source) }
    : null;
  if (srcProfile) {
    out.source = {
      srcIp: srcProfile.srcIp || null,
      events: num(srcProfile.events),
      denied: num(srcProfile.denied),
      hours: num(srcProfile.hours),
      ratio: srcProfile.ratio,
      lower: srcProfile.lower,
      measured: srcProfile.measured === true,
    };
  }

  const sourceDenied = !!(srcProfile && srcProfile.measured
    && srcProfile.lower !== null && srcProfile.lower >= DENIED_RATIO_THRESHOLD);
  const destDenied = destination.state === DEST_STATES.DENIED;

  // ── A finding is a finding whichever half carries it. Ordering matters: a
  // MEASUREMENT outranks a declaration, the rule complianceControls.js already
  // follows, so the answerability checks below cannot suppress a real deny.
  if (sourceDenied || destDenied) {
    out.state = STATES.DENIES_OBSERVED;
    if (sourceDenied && destDenied) out.confidence = CONFIDENCE.CORROBORATED;
    else if (sourceDenied) out.confidence = CONFIDENCE.SOURCE_ONLY;
    else out.confidence = CONFIDENCE.DESTINATION_ONLY;
    return out;
  }

  // ── Nothing found. Before that may be reported as a measured zero, every
  // way of producing the SAME zero without measuring anything is excluded.
  if (window.predatesRetention === true) {
    out.state = STATES.NOT_ANSWERABLE;
    out.reason = NOT_ANSWERABLE.WINDOW_PREDATES_RETENTION;
    return out;
  }
  const events = num(cov.events);
  if (events === null) {
    out.state = STATES.UNREADABLE;
    return out;
  }
  if (events <= 0) {
    out.state = STATES.NOT_ANSWERABLE;
    out.reason = NOT_ANSWERABLE.NO_SYSLOG_COVERAGE;
    return out;
  }
  // ⛔ `syslog_talker_hourly.denied_count` is NOT NULL DEFAULT 0 and the table
  // carries no action column, so a vendor reporting no action verb at all is
  // INDISTINGUISHABLE in it from a firewall with no denies. The only place that
  // distinction survives is `syslog_rollup_hourly.action`, which is why the
  // coverage read exists at all.
  const actionRows = num(cov.actionRows);
  if (actionRows === null) {
    out.state = STATES.UNREADABLE;
    return out;
  }
  if (actionRows <= 0) {
    out.state = STATES.NOT_ANSWERABLE;
    out.reason = NOT_ANSWERABLE.DEVICE_REPORTS_NO_ACTION;
    return out;
  }
  if (args.candidatesFound === false) {
    out.state = STATES.NOT_ANSWERABLE;
    out.reason = NOT_ANSWERABLE.NO_CANDIDATE_SOURCE;
    return out;
  }
  if (!srcProfile && destination.state !== DEST_STATES.ABSENT) {
    out.state = STATES.NOT_ANSWERABLE;
    out.reason = NOT_ANSWERABLE.SOURCE_NOT_SEEN_ON_DEVICE;
    return out;
  }

  out.state = STATES.NO_DENIES_OBSERVED;
  return out;
}

/**
 * The sentence printed beside a verdict.
 *
 * ⛔ IT MAY NEVER READ AS AN ALL-CLEAR, and a test rejects the wordings that
 * would. "No denied traffic was found" is a statement about our evidence;
 * "the path is clear" is a statement about the network, which nothing here
 * measured.
 */
function blockNote(verdict) {
  const v = verdict && typeof verdict === 'object' ? verdict : {};
  const where = v.deviceName ? ` on ${v.deviceName}` : '';
  if (v.state === STATES.UNREADABLE) {
    return `The denied-traffic evidence${where} could not be read, so nothing is claimed either way.`;
  }
  if (v.state === STATES.NOT_ANSWERABLE) {
    switch (v.reason) {
      case NOT_ANSWERABLE.NO_SYSLOG_COVERAGE:
        return `This firewall sent no syslog to SecVault in this window, so there is no denied-traffic evidence${where} to search. ${ABSENCE_CLAIM}`;
      case NOT_ANSWERABLE.DEVICE_REPORTS_NO_ACTION:
        return `This firewall logged traffic but reported no allow/deny verb on any of it, so a deny could not have been counted${where}. ${ABSENCE_CLAIM}`;
      case NOT_ANSWERABLE.WINDOW_PREDATES_RETENTION:
        return `The period asked about is older than the detail rollups are retained for, so the evidence was deleted rather than absent. ${ABSENCE_CLAIM}`;
      case NOT_ANSWERABLE.NO_CANDIDATE_SOURCE:
        return `No management-shaped source address could be discovered on this fleet, so the source half of the evidence is missing${where}. ${ABSENCE_CLAIM}`;
      default:
        return `This question could not be asked${where}. ${ABSENCE_CLAIM}`;
    }
  }
  if (v.state === STATES.NO_DENIES_OBSERVED) {
    return `No denied traffic was found between a management-shaped source and this firewall${where}. ${ABSENCE_CLAIM}`;
  }
  const s = v.source || {};
  const d = v.destination || {};
  const pct = s.ratio === null || s.ratio === undefined ? null : (s.ratio * 100).toFixed(1);
  if (v.confidence === CONFIDENCE.CORROBORATED) {
    return `${s.denied} of ${s.events} events (${pct}%) from ${s.srcIp}${where} were denied, and traffic to this firewall's own management address ${d.mgmtIp}:${d.mgmtPort} was denied in ${d.hours} separate hours. Two independent rollups agree. ${BLOCK_CLAIM}`;
  }
  if (v.confidence === CONFIDENCE.SOURCE_ONLY) {
    return `${s.denied} of ${s.events} events (${pct}%) from ${s.srcIp}${where} were denied, but no denied traffic to this firewall's own management address was recorded, so only one half of the evidence is present and it is not corroborated. ${BLOCK_CLAIM}`;
  }
  return `Traffic to this firewall's own management address ${d.mgmtIp}:${d.mgmtPort} was denied in ${d.hours} separate hours, but no management-shaped source address was seen being denied, so only one half of the evidence is present. ${BLOCK_CLAIM}`;
}

/**
 * Fleet roll-up.
 *
 * ⛔ The not-answerable reasons are counted SEPARATELY and there is deliberately
 * no combined total: the causes have different first steps. ⛔ `tone` can never
 * be `ok` while anything is unreadable, not answerable, or denied — and an
 * EMPTY fleet is not an all-clear either, because zero verdicts means nothing
 * was examined.
 */
function summariseBlockEvidence(verdicts) {
  const list = Array.isArray(verdicts) ? verdicts.filter((v) => v && typeof v === 'object') : [];
  const byState = {};
  for (const k of Object.values(STATES)) byState[k] = 0;
  const notAnswerableByReason = {};
  for (const k of Object.values(NOT_ANSWERABLE)) notAnswerableByReason[k] = 0;
  const byConfidence = {};
  for (const k of Object.values(CONFIDENCE)) byConfidence[k] = 0;

  for (const v of list) {
    // ⛔ An unrecognised state counts as UNREADABLE, never as a clean one. That
    // column has no CHECK constraint on it anywhere and a state this build does
    // not know is not a measurement.
    const st = Object.values(STATES).includes(v.state) ? v.state : STATES.UNREADABLE;
    byState[st] += 1;
    if (st === STATES.NOT_ANSWERABLE) {
      const r = Object.values(NOT_ANSWERABLE).includes(v.reason)
        ? v.reason : NOT_ANSWERABLE.NO_CANDIDATE_SOURCE;
      notAnswerableByReason[r] += 1;
    }
    if (st === STATES.DENIES_OBSERVED) {
      const c = Object.values(CONFIDENCE).includes(v.confidence) ? v.confidence : CONFIDENCE.NONE;
      byConfidence[c] += 1;
    }
  }

  const clean = list.length > 0
    && byState[STATES.DENIES_OBSERVED] === 0
    && byState[STATES.UNREADABLE] === 0
    && byState[STATES.NOT_ANSWERABLE] === 0;

  return {
    total: list.length,
    byState,
    notAnswerableByReason,
    byConfidence,
    // ⛔ HUELESS whenever anything is unmeasured. A gap in our evidence is not
    // a severity of the customer's.
    tone: byState[STATES.DENIES_OBSERVED] > 0 ? 'bad' : (clean ? 'measured_none' : 'unknown'),
    absenceClaim: ABSENCE_CLAIM,
  };
}

module.exports = {
  BLOCK_CLAIM,
  ABSENCE_CLAIM,
  STATES,
  NOT_ANSWERABLE,
  CONFIDENCE,
  DEST_STATES,
  DENIED_RATIO_THRESHOLD,
  WILSON_Z,
  CANDIDATE_MIN_DEVICES,
  DISCOVERY_LIMITS,
  wilsonLowerBound,
  deniedRatio,
  rankSources,
  discoverSourceCandidates,
  assessDevice,
  blockNote,
  summariseBlockEvidence,
};
