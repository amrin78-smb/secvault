import Badge from '../ui/Badge';
import StatusDot from '../ui/StatusDot';
import NotMeasured from '../ui/NotMeasured';
import { titleCase } from '../../lib/formatDisplay';
// ⛔ THE engine that decides whether an HA pair is healthy. Imported rather
// than re-implemented: a second opinion here is exactly what made /devices and
// /lifecycle disagree about the same five rows.
import { haStatus } from '../../lib/engines/deviceHealth';

// Presentational cells shared by the Devices table. Server components (no
// interactivity), defined at module top level per CLAUDE.md.

// ⛔ TWO MEASURES THAT MOVE IN OPPOSITE DIRECTIONS, AND THEY MAY NOT SHARE ONE
// GLYPH. The FIGURE is the security score (`securityScore.js`, 0-100, higher is
// BETTER). The RISK BAND is `riskScore.js`'s (0-100, higher is WORSE).
//
// This cell used to print the first and take its colour, its bar fill AND its
// label from the second. The pairing was deliberate — the mockup carried Risk
// Level and Security Score as adjacent columns and "they move in OPPOSITE
// directions, which is a reliable way to get one read as the other", so per the
// user's decision the score became the only figure and the band its colour.
// ⛔ BUT STACKING THEM DID NOT REMOVE THE COLLISION, IT HID WHICH MEASURE WAS
// WHICH, and an external review of the live console on 2026-12-04 is the
// evidence: given `37 /100 High risk` and `47 /100 Critical risk` two rows
// apart it concluded THE BANDING WAS BROKEN — "a higher score carrying a worse
// label than a lower one means the band is not derived from the number shown".
// It is not derived from it, by design; a label that disagrees with the number
// above it can only be read as one inconsistent scale. Roadmap row 89a.
//
// ⛔ THE BAR WAS THE WORST OF IT AND NOBODY HAD NOTICED: `width` was the
// security score while `background` was the risk band, so a firewall at 24/100
// drew a SHORT bar in CRITICAL red — length saying "little of something", hue
// saying "bad", in a single object. Width and hue now come from one measure.
//
// ⛔ NEITHER ENGINE'S POLARITY CHANGED, AND NEITHER MAY BE CHANGED HERE. The
// review's own remedy was "pick one direction and apply it everywhere";
// `securityScore.js` records that the inversion lives in exactly one place and
// nowhere else, and CLAUDE.md makes a polarity change a document-it-first
// contract. This is a PRESENTATION fix and must stay one.

// Tone for the figure, from the figure's OWN band.
// ⛔ THE CUT POINTS ARE NOT RE-DERIVED HERE. `securityBand` is
// `securityScoreBand()`'s answer, computed once in `deviceInventory.js` and
// passed in — a local copy of a 0-100 banding is what once had one widget
// drawing 55% red while its neighbour drew the same number yellow.
// ⛔ TEXT TAKES `--tint-*-fg`; THE BAR TAKES THE RAW RAMP. The raw ramp measures
// ~3.3-3.6:1, which clears 1.4.11's 3:1 for a graphic and FAILS 1.4.3's 4.5:1
// for text — and this figure is weight 700 at `--text-lg`, which is not WCAG
// large text. The old code put the raw ramp on the number, and the v2.228.7
// sweep could not see it because the hue arrived through a variable rather than
// as a literal (roadmap row 63).
const SCORE_FG = {
  excellent: 'var(--tint-success-fg)',
  good: 'var(--tint-success-fg)',
  fair: 'var(--tint-warn-fg)',
  poor: 'var(--tint-danger-fg)',
};

const SCORE_BAR = {
  excellent: 'var(--sev-ok)',
  good: 'var(--sev-ok)',
  fair: 'var(--sev-med)',
  poor: 'var(--sev-crit)',
};

// The risk band keeps its own hue, on a Badge — a tint wash with its paired fg,
// so contrast is the design system's problem rather than this file's.
// ⛔ `low` is GREEN, not the `--sev-low` slate: here "low" means the firewall is
// in good shape, which is the ramp's OK end, not the colour reserved for a
// low-severity finding. (Carried over from the map this replaced.)
const RISK_BADGE = {
  critical: 'danger',
  high: 'orange',
  medium: 'warning',
  low: 'success',
};

const RISK_TITLE =
  'Rule-hygiene risk band, from the risk score — higher is worse. A SEPARATE '
  + 'measure from the security score above it, which runs the other way.';

export function SecurityScoreCell({ score, securityBand, riskBand, components }) {
  // Null is "nothing measurable yet", NOT zero — the app-wide rule. A device
  // with no rules collected and no compliance run must not read as 0/100,
  // which would say "measured, and terrible".
  if (score === null || score === undefined) {
    return (
      <NotMeasured reason="No security score yet — this device has no rule analysis, no compliance findings and no CVE assessment, so none of the three components can be scored. This is not a zero." />
    );
  }
  // A score with no band was produced but not classified — --unmeasured, the
  // hueless "not measured" colour, never a point on the ramp.
  const figureFg = SCORE_FG[securityBand] || 'var(--unmeasured)';
  const figureBar = SCORE_BAR[securityBand] || 'var(--unmeasured)';
  // Hover shows the decomposition — an opaque composite nobody can explain
  // gets ignored.
  const breakdown = Array.isArray(components)
    ? components.map((c) => `${c.label}: ${c.score === null ? 'not measurable' : c.score}`).join(' · ')
    : undefined;

  return (
    <span style={{ display: 'flex', flexDirection: 'column', gap: 2 }} title={breakdown}>
      <span style={{ display: 'flex', alignItems: 'baseline', gap: 3 }}>
        <span style={{ fontWeight: 700, fontSize: 'var(--text-lg)', color: figureFg }}>{score}</span>
        <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>/100</span>
      </span>
      {/* ⛔ Proportional bar — WIDTH AND HUE FROM THE SAME MEASURE. The width is
          the security score, so the hue must be the security score's band too;
          taking it from the risk band made 24/100 a short CRITICAL-red bar. */}
      <span style={{ display: 'block', height: 3, background: 'var(--border)', borderRadius: 'var(--radius-pill)' }}>
        <span
          style={{
            display: 'block',
            height: '100%',
            width: `${Math.max(0, Math.min(100, score))}%`,
            background: figureBar,
            borderRadius: 'var(--radius-pill)',
          }}
        />
      </span>
      {/* ⛔ THE RISK BAND NAMES ITS OWN MEASURE, and that is the whole fix. A
          bare "Critical" under a number is what got read AS that number's band;
          "Risk: Critical" on a badge cannot be. It sits BELOW the bar so the
          figure and its bar group as one measure and this reads as a second. */}
      {riskBand ? (
        <Badge color={RISK_BADGE[riskBand] || 'muted'} title={RISK_TITLE}>
          {`Risk: ${titleCase(riskBand)}`}
        </Badge>
      ) : (
        /* Hueless, and it says WHICH measure is missing — the score above it was
           produced, so "Not analysed" alone read as though nothing had been. */
        <span style={{ fontSize: 'var(--text-xs)', color: 'var(--unmeasured)' }}>Risk not analysed</span>
      )}
    </span>
  );
}

// Support-contract expiry. ⛔ This is NOT OS end-of-life — SecVault collects no
// vendor EOL dates. It is the licence/support contract state from
// device_licenses, and the three states are kept distinct because they call for
// different actions (renew now / plan a renewal / go and look).
export function SupportCell({ expiredCount, soonestFutureExpiry, unknownCount }) {
  if (expiredCount > 0) {
    return (
      <span style={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
        <Badge color="danger">Lapsed</Badge>
        <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
          {expiredCount} licence{expiredCount === 1 ? '' : 's'}
        </span>
      </span>
    );
  }
  if (soonestFutureExpiry) {
    const date = new Date(soonestFutureExpiry);
    const days = Math.round((date.getTime() - Date.now()) / 86400000);
    const soon = days <= 90;
    return (
      <span style={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
        <span style={{ color: soon ? 'var(--tint-warn-fg)' : 'var(--text-primary)' }}>
          {date.toISOString().slice(0, 10)}
        </span>
        <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
          in {days}d
        </span>
      </span>
    );
  }
  if (unknownCount > 0) {
    // An unparsed vendor date is NOT "fine" — treating it as no-expiry is how a
    // contract lapses unnoticed.
    return (
      <span title={`${unknownCount} licence date(s) could not be parsed`}>
        <Badge color="warning">Unknown</Badge>
      </span>
    );
  }
  // ⛔ Nothing expired, nothing expiring, nothing unparsed — which also covers
  // a device from which NO licence rows were ever collected (Check Point,
  // Cisco ASA, Sangfor, Forcepoint and Fortinet-over-API collect none). Hence
  // NotMeasured rather than a reassuring colour or a "Current" badge: this
  // cell cannot tell "all licences fine" from "never looked", and the reason
  // string is what lets the operator find out which of the two it is.
  return (
    <NotMeasured reason="No licence or support-contract data has been collected from this device. Only Palo Alto (both transports) and Fortinet-over-SSH report licences to SecVault — this is NOT a statement that support is current." />
  );
}

// HA state from device_ha_status. A device whose adapter does not report HA at
// all is blank, NOT "standalone" — those are different facts (Fortinet HA is
// simply not collected yet).
export function HaCell({
  enabled,
  mode,
  localState,
  peerStatus,
  versionCompatOk,
  configSyncState,
  peerState,
  lastNonfunctionalReason,
}) {
  if (enabled === null || enabled === undefined) {
    return (
      <NotMeasured reason="No HA state collected — this vendor/transport does not report HA to SecVault. Blank is NOT 'standalone': those are different facts." />
    );
  }
  if (!enabled) return <span style={{ color: 'var(--text-muted)' }}>Standalone</span>;

  // ⛔ DRIVEN BY THE ENGINE, NOT RE-DERIVED HERE. This used to redden on one
  // condition — `peerStatus !== 'up'` — while deviceHealth.js's haStatus()
  // derives `degraded` from FIVE inputs. Live on 2026-09-09, 5 of 6 HA pairs
  // were degraded (four on version_compat_ok=false, two also reporting "Link
  // down") and this cell drew every one of them in ordinary body text,
  // indistinguishable from the single genuinely healthy pair — while
  // /lifecycle, which calls the engine, showed the SAME rows as red Degraded.
  // Two pages, one dataset, opposite verdicts, and the fleet-overview page was
  // the reassuring one. "Versions do not match across the pair" is precisely
  // the condition under which a failover does not deliver redundancy.
  //
  // A second implementation of "is this pair healthy" is what created the
  // disagreement; do not add a third.
  const ha = haStatus({
    enabled,
    peer_connection_status: peerStatus,
    peer_state: peerState,
    config_sync_state: configSyncState,
    version_compat_ok: versionCompatOk,
    last_nonfunctional_reason: lastNonfunctionalReason,
  });
  const degraded = ha.status === 'degraded';
  return (
    <span
      style={{ display: 'flex', flexDirection: 'column', gap: 1 }}
      /* ⛔ A TITLE ALWAYS, NOT ONLY WHEN DEGRADED (roadmap 89h). This column is
         10% wide and clipped "Active, version r…" on the live console, and a
         healthy row had no title at all — so the one case where the value was
         unreadable was also the case with nothing on hover. The degraded
         reasons are still appended when there are any. */
      title={[mode || 'HA', localState ? titleCase(localState) : 'no local HA state reported',
        degraded ? ha.reasons.join(' ') : null].filter(Boolean).join(' · ')}
    >
      <span style={{ color: degraded ? 'var(--red)' : 'var(--text-primary)' }}>{mode || 'HA'}</span>
      <span style={{ fontSize: 'var(--text-xs)', color: degraded ? 'var(--red)' : 'var(--text-muted)' }}>
        {/* An em-dash, not "?". The rest of this table already uses — for
            "not reported", and a question mark reads as the app being
            confused rather than the device being silent. Title Case matches
            the /lifecycle HA table's wording for the same value. Now the
            SHARED marker, so it carries a reason and follows the palette. */}
        {localState ? (
          titleCase(localState)
        ) : (
          <NotMeasured reason="HA is enabled on this device but it did not report a local HA state (active/passive) in the last collection." />
        )}
        {/* One word for WHY, so the row is actionable without a hover. The
            full reason list is on the title attribute above, and /lifecycle
            shows it in full — this only has to say which of the five fired. */}
        {degraded ? ` · ${shortHaReason(ha.reasons)}` : ''}
      </span>
    </span>
  );
}

// The shortest honest label for the worst reason haStatus() gave. Ordered by
// how directly each one breaks a failover, not alphabetically.
function shortHaReason(reasons) {
  const all = (reasons || []).join(' ');
  if (/Peer connection is/.test(all)) return 'peer down';
  if (/versions do not match/i.test(all)) return 'version mismatch';
  if (/not synchronized/i.test(all)) return 'config out of sync';
  if (/non-functional/i.test(all)) return 'peer went non-functional';
  if (/No peer state/i.test(all)) return 'no peer state';
  return 'degraded';
}

// ⛔ THE 0 IN THIS CELL WAS AMBIGUOUS. deviceInventory.js COALESCEs both counts
// to 0, so a device that has NEVER BEEN ASSESSED rendered the same bare `0` as
// one assessed and found clean. Neither number is wrong; the CLAIM around it
// was — the same shape as the Support tile's old green "All current".
//
// What the data CAN and CANNOT tell apart, established by reading the
// producers rather than guessing:
//
//   CAN: no firmware version collected  ->  NOT MEASURED, definitively.
//        versionMatcher.js's runMatchForAllDevices() SKIPS any device with no
//        device_versions row outright ("no version row - skipped") — CVE
//        matching cannot even begin, so a 0 there is the absence of an
//        attempt, not a result. deviceInventory.js already SELECTs
//        dv.version_string, so this needs NO query change: the Devices page
//        only has to forward it (see the ⛔ below).
//
//   NOW ALSO CAN (2026-09-09): version present, zero rows. This used to be
//        indistinguishable BY CONSTRUCTION — matchDeviceToAdvisories() emits
//        rows only for advisories that still apply and the reconciliation
//        DELETE removes the rest, so a clean device holds zero rows and there
//        is no assessed_at left to read. Fixed by persisting the RUN rather
//        than its output: devices.last_cve_assessed_at, stamped by
//        versionMatcher.js inside the per-device transaction only when the
//        match completed (never for a skipped device), and passed here as
//        `lastAssessedAt`.
//
// ⛔ TWO SIGNALS, ORed, and neither is redundant:
//   lastAssessedAt   — proof the run happened. The authoritative one, but NULL
//                      on every already-deployed device until the matcher next
//                      runs, so it cannot stand alone yet.
//   assessmentCount  — total device_cve_assessments rows in ANY band. Rows can
//                      only exist because a match produced them, so a non-zero
//                      count is independent proof of the same fact. It also
//                      covers a case the two visible numbers never will: this
//                      column shows patch_now + scheduled ONLY, so a device
//                      holding nothing but monitor-band rows is fully assessed
//                      and would otherwise be reported as unmeasured.
// Requiring BOTH would flag the entire fleet as unassessed on the day this
// shipped; accepting EITHER flags only devices for which SecVault holds no
// evidence at all. Absence of both is the honest "we do not know".
//
// ⛔ A real zero here is still MUTED, never green and never a "Clear" badge —
// "no advisory currently matches this firmware" is a fact about today's feed,
// not a clean bill of health.
//
// `versionString`, `lastAssessedAt` and `assessmentCount` are all optional so
// the cell degrades to exactly its previous behaviour if a caller omits them.
export function CveCell({ patchNow, scheduled, versionString, lastAssessedAt, assessmentCount }) {
  const hasVersion = versionString !== null && versionString !== undefined && versionString !== '';
  if (versionString !== undefined && !hasVersion) {
    return (
      <NotMeasured reason="No firmware version has been collected from this device, so CVE matching has never run for it. This is an absence of assessment, not a clean result." />
    );
  }
  // A non-zero band count is itself proof the matcher ran — show the numbers
  // before asking any coverage question.
  if (patchNow > 0 || scheduled > 0) {
    return (
      <span style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
        {patchNow > 0 && <Badge color="danger">{patchNow} now</Badge>}
        {scheduled > 0 && <Badge color="warning">{scheduled}</Badge>}
      </span>
    );
  }
  // Zero in both bands. Whether that is a result or an absence depends
  // entirely on the two coverage signals.
  const legacyCaller = lastAssessedAt === undefined && assessmentCount === undefined;
  const assessed = Boolean(lastAssessedAt) || (assessmentCount || 0) > 0;
  if (!legacyCaller && !assessed) {
    return (
      <NotMeasured reason="No completed CVE assessment is on record for this device — no assessment run has been stamped and it holds no assessment rows in any band. This is an absence of assessment, not a clean result. It clears itself the next time the match engine runs (after each feed sync, or via Assess Now)." />
    );
  }
  return (
    <span
      style={{ color: 'var(--text-muted)' }}
      title={
        lastAssessedAt
          ? `Assessed ${new Date(lastAssessedAt).toISOString().replace('T', ' ').slice(0, 16)} UTC — no advisory currently matches this firmware in the patch-now or scheduled bands.`
          : 'Assessed — this device holds CVE assessment rows, none of them in the patch-now or scheduled bands.'
      }
    >
      0
    </span>
  );
}

// Collector health for one device. ⛔ Replaces the StatusDot that used to be
// driven by devices.last_connectivity_ok — a single LATEST BOOLEAN, where this
// is a success RATE over history, and only the second can tell a firewall that
// is answering from one that answered once. It showed TSR_EKC as fine while
// every one of its polls had failed for 19 days.
//
// ⛔ "written ONLY by the manual 'Test connectivity' button" was the reason
// given here and it has gone stale: lib/adapters/index.js now writes that
// column on EVERY collectAndStore pass. The conclusion stands on the
// boolean-vs-rate distinction above, which does not expire.
//
// ⛔ Per-source, never blended. TUG is 166/166 on metrics and badly degraded on
// its VPN poll; one averaged number would hide precisely the broken collector.
// The operator's words for each poller, not the internal source key. `collect`
// is the scheduled configuration/rule pull, `metrics` the CPU/memory poll,
// `vpn` the session-count poll, `test` the manual button.
const SOURCE_LABEL = {
  collect: 'config collection',
  metrics: 'metrics polling',
  vpn: 'VPN session polling',
  test: 'connection test',
};

const POLL_TONE = {
  healthy: { color: 'green', label: 'Healthy' },
  flaky: { color: 'green', label: 'Mostly healthy' },
  // ⛔ `amber`, NOT `yellow`. StatusDot's map is keyed green/amber/red/grey
  // and resolves an unknown key with `|| STATUS_COLOR.grey` — so `yellow`
  // rendered the SAME dot as `unknown` below, collapsing a MEASURED
  // "Degraded" into "no polls recorded at all" in the one cell that
  // reports fleet reachability, on /devices and all six per-device pages.
  // This codebase's signature measured-vs-not-measured collapse, caused by
  // a token name where a semantic name belongs.
  degraded: { color: 'amber', label: 'Degraded' },
  failing: { color: 'red', label: 'Failing' },
  unknown: { color: 'grey', label: 'Not observed' },
};

export function PollHealthDot({ band, health }) {
  const tone = POLL_TONE[band] || POLL_TONE.unknown;
  const detail = health && health.sources
    ? Object.entries(health.sources)
        .map(([k, v]) => `${k}: ${v.ok}/${v.total}`)
        .join(' · ')
    : 'no polls recorded in the last 3 days';
  const err = health && health.lastError ? ` — last error: ${health.lastError}` : '';
  return (
    <span
      title={`Polling ${tone.label} — ${detail}${err}`}
      style={{ display: 'inline-flex', alignItems: 'center' }}
    >
      <StatusDot status={tone.color} />
    </span>
  );
}

// Shown under the device name only when there IS something to say, so a
// healthy fleet stays visually quiet.
export function PollHealthNote({ band, health }) {
  if (band === 'healthy' || band === 'flaky') return null;
  const tone = POLL_TONE[band] || POLL_TONE.unknown;
  // ⛔ NAME THE SOURCE. "0% of polls succeeding" with no subject reads as
  // "nothing about this device works", and on 2026-09-09 it said exactly that
  // about OKF(F2) — a firewall that had just been collected in full, was
  // answering its metric and test polls, and had one unreadable optional
  // capability. worstRate is the MINIMUM across sources by design (a device is
  // as broken as its most broken collector), so the figure is only actionable
  // once the operator knows which collector it describes.
  const pct =
    health && health.worstRate !== null && health.worstRate !== undefined
      ? ` — ${SOURCE_LABEL[health.worstSource] || health.worstSource || 'polling'}`
        + ` ${Math.round(health.worstRate * 100)}% succeeding`
      : '';
  return (
    <span
      /* ⛔ THE FULL SENTENCE ON HOVER (roadmap 89h). This clipped to "Failing,
         config collection 0% succ" under the device name on the live console —
         a sentence cut mid-word, in the cell that reports whether SecVault can
         reach the firewall at all. The visible text is unchanged; what was
         missing was any way to read the end of it. */
      title={`${tone.label}${pct}`}
      style={{
        fontSize: 'var(--text-xs)',
        // healthy/flaky returned above, so the fall-through band is 'unknown'
        // — never observed, which is --unmeasured and not a ramp hue.
        //
        // ⛔ THE PAIRED `-fg` FORMS, NOT THE RAW RAMP. globals.css states that
        // the raw --sev-*/--yellow/--red ramp is for GRAPHICS: measured,
        // --yellow is 3.641:1 on --bg-card and 3.450:1 on --bg-primary, which
        // clears 1.4.11's 3:1 for a graphic and FAILS 1.4.3's 4.5:1 for text.
        // This is text. --tint-warn-fg is 5.801/5.496 and --tint-danger-fg
        // 6.787/6.431. It mattered more once this note was mounted on the six
        // per-device pages as well as /devices.
        color: band === 'failing'
          ? 'var(--tint-danger-fg)'
          : band === 'degraded' ? 'var(--tint-warn-fg)' : 'var(--unmeasured)',
      }}
    >
      {tone.label}{pct}
    </span>
  );
}
