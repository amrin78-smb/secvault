import Link from 'next/link';
import Badge from '../ui/Badge';
import TimeAgo from '../ui/TimeAgo';
import { vendorLabel } from './vendorMeta';
import { PollHealthDot, PollHealthNote } from './DevicePostureCells';
import MonitoringOnlyMark from './MonitoringOnlyMark';
import { isMonitoringOnly } from '../../lib/monitoringOnly';

// THE PERSISTENT DEVICE CONTEXT HEADER. Rendered at the top of every
// per-device page, so the asset, how fresh SecVault's view of it is, and what
// is outstanding on it travel with the operator instead of being re-stated as
// a title suffix on each page.
//
// Facts come from lib/deviceContext.js (pure); the device nav from
// lib/deviceNav.js (data). This file is the renderer and holds no judgement.
//
// ⛔ ═══ IT IS A HEADER, NOT A DASHBOARD ══════════════════════════════════
// Phase 3's whole point is bringing content above the fold, so a context
// header that spent 200px restating the device page would defeat the change it
// arrived with. Four rows, all single-line: breadcrumb, identity, measurement
// strip, nav. The posture figures are INLINE TEXT, not stat tiles — a tile row
// here would be a second set of headline figures competing with whatever the
// page itself is showing, which is the complaint the Overview sections exist
// to answer.
//
// ⛔ ═══ THE MEASUREMENT STRIP IS THE REASON THIS IS WORTH THE SPACE ══════
// "706 rules" on /devices/[id]/rules said nothing about whether those were the
// rules the firewall is running today. The strip states when the config was
// last collected and when the device was last assessed, beside the figures
// that depend on both. A freshness note placed after the numbers it qualifies
// has already been overtaken by the reader.
//
// ⛔ ═══ A FIGURE THAT WAS NOT MEASURED IS NOT A ZERO ═════════════════════
// Every `posture.*` entry is {value, measured, reason}. An unmeasured one
// renders as an em-dash with its reason on hover — never as 0, and never with
// a hue. This is the same rule as the dashed border on an unmeasured stat
// tile, and it matters more here because this header appears on six pages: a
// fabricated "0 critical CVEs" would be repeated six times per device.

// Tone for the freshness states. ⛔ `never` and `stale` are both amber rather
// than one amber and one red: a gap in OUR collection is not a severity of the
// customer's, which is the rule the Overview trust section follows.
const FRESH_TONE = {
  fresh: { color: 'var(--text-secondary)', glyph: null },
  stale: { color: 'var(--tint-warn-fg)', glyph: '⚠' },
  never: { color: 'var(--tint-warn-fg)', glyph: '⚠' },
  unknown: { color: 'var(--unmeasured)', glyph: '⚠' },
};

// ⛔ The failure's own span, rendered as text rather than hidden in a hover.
// Self-suppressing: nothing is rendered when nothing has failed since the last
// success, or when the read failed — `collectFailure` is null in both cases and
// an empty object is never constructed, because that would read as "no failures".
function CollectFailureNote({ failure }) {
  if (!failure || !failure.firstFailureAt || !failure.failuresSince) return null;

  const since = new Date(failure.firstFailureAt);
  if (Number.isNaN(since.getTime())) return null;
  const sinceDay = `${since.getFullYear()}-${String(since.getMonth() + 1).padStart(2, '0')}-${String(
    since.getDate()
  ).padStart(2, '0')}`;

  // ⛔ NULL means NOT CLASSIFIED, which is said rather than rendered as
  // "unknown" — every observation written before v2.244.26 is NULL.
  const cause = failure.lastErrorClass
    ? `, last classified as ${failure.lastErrorClass}`
    : ' (recorded before failures were classified)';

  return (
    <span className="fact" style={{ color: 'var(--tint-warn-fg)' }}>
      <span aria-hidden="true">⚠ </span>
      <span className="fact-label">Collection failing since</span>{' '}
      <strong>{sinceDay}</strong>
      <span className="fact-label">
        {' '}— {failure.failuresSince} consecutive attempts{cause}
      </span>
    </span>
  );
}

function Freshness({ label, fresh, staleAfterDays, evidence, evidenceSubject, overstated }) {
  // ⛔ A RUN TIME THAT OVERSTATES ITS EVIDENCE IS TONED AND DATED, NOT LEFT
  // GREEN. When `overstated` is true the engine ran recently over evidence that
  // is stale, so the run time alone is a true statement that produces a false
  // impression. `--tint-warn-fg` rather than a danger hue: the firewall may be
  // perfectly healthy; what is wrong is that we cannot currently tell.
  const tone = overstated
    ? FRESH_TONE.stale
    : FRESH_TONE[fresh.state] || FRESH_TONE.unknown;
  const title = overstated && evidence && evidence.asOfDay
    ? `This ran recently, but the ${evidenceSubject || 'evidence'} it was computed from was ` +
      `collected on ${evidence.asOfDay}. It describes the firewall as it was then, ` +
      'which may not be how it is now.'
    : fresh.state === 'never'
      ? `SecVault has no record of this ever happening for this firewall.`
      : fresh.state === 'stale'
        ? `Over ${staleAfterDays} days ago. Everything derived from it is that old too.`
        : fresh.state === 'unknown'
          // ⛔ THE CARRIED REASON WINS. `unknown` has two causes now — a future
          // timestamp (clocks disagree) and "it happened but no timestamp was
          // recorded" — and printing the clock sentence for the second would be
          // a confident wrong mechanism on a strip whose job is saying what is
          // and is not known.
          ? (fresh.reason
            || 'The recorded time is in the future — the device clock and the server clock disagree, so the age cannot be stated.')
          : undefined;
  return (
    <span className="fact" style={{ color: tone.color }} title={title}>
      {tone.glyph && <span aria-hidden="true">{tone.glyph} </span>}
      <span className="fact-label">{label}</span>{' '}
      {fresh.state === 'never' ? (
        <strong>never</strong>
      ) : (
        <strong><TimeAgo value={fresh.at} /></strong>
      )}
      {/* ⛔ VISIBLE TEXT, NEVER ONLY A `title`. This is the sentence that stops
          the run time being read as currency, so by CLAUDE.md's rule ("a
          coverage caveat behind a hover is one most readers never meet", and
          the repo-wide ban on a caveat living only in a hover) it must be on
          screen. `asOfDay` is pre-formatted on the server from LOCAL date
          parts — a component formatting its own would be a second formatter
          free to drift. */}
      {overstated && evidence && evidence.asOfDay && (
        <span className="fact-label">
          {' '}— from {evidenceSubject || 'evidence'} collected {evidence.asOfDay}
        </span>
      )}
    </span>
  );
}

// ⛔ NO HUE ON AN UNMEASURED FIGURE, and the em-dash carries the reason. The
// `tone` a caller asks for is applied ONLY to a measured, non-zero value: a
// measured zero is good news stated quietly, and an unmeasured one is not news
// at all.
function Figure({ label, fig, tone, href, suffix = '' }) {
  if (!fig.measured) {
    return (
      <span className="fact" style={{ color: 'var(--unmeasured)' }} title={fig.reason || undefined}>
        <span className="fact-label">{label}</span> <strong>—</strong>
      </span>
    );
  }
  const hot = fig.value > 0 && tone;
  const body = (
    <>
      <span className="fact-label">{label}</span>{' '}
      <strong style={hot ? { color: tone } : undefined}>
        {fig.value}
        {suffix}
      </strong>
    </>
  );
  return href ? (
    <Link href={href} className="fact link-quiet">{body}</Link>
  ) : (
    <span className="fact">{body}</span>
  );
}

export default function DeviceContextHeader({
  context,
  nav = [],
  // Fallback identity for the case loadDeviceContext returned null (a failed
  // aggregate, or a row the query could not see). ⛔ The header still renders:
  // chrome that disappears when a query fails takes the operator's sense of
  // where they are with it.
  fallback,
  actions,
}) {
  const c = context || null;
  const name = (c && c.name) || (fallback && fallback.name) || 'Firewall';
  const vendor = (c && c.vendor) || (fallback && fallback.vendor) || null;
  const id = (c && c.id) || (fallback && fallback.id) || null;

  // The identity line's secondary facts, each omitted when absent rather than
  // rendered as an em-dash — a header is not a table and a row of dashes reads
  // as a fault.
  const ident = [
    c && c.model ? c.model : null,
    c && c.version ? c.version : null,
    c && c.site ? c.site : null,
    c && c.address ? c.address : null,
  ].filter(Boolean);

  return (
    <div className="dev-ctx">
      <Link href="/devices" className="dev-ctx-back">
        <span aria-hidden="true">←</span> All firewalls
      </Link>

      <div className="dev-ctx-head">
        <div className="dev-ctx-ident">
          {/* ⛔ THE DOT ALONE CARRIED `degraded` BY COLOUR, ON SIX PAGES. A
              firewall whose config collection is succeeding 4 polls in 10 showed
              a yellow dot and nothing else: unreadable on touch, invisible to
              anyone not hovering, and status by hue alone, which this product
              forbids. /devices had always paired the same dot with this note;
              the header imported only the dot. PollHealthNote self-suppresses
              for healthy and flaky, so a healthy header stays quiet. */}
          {c ? (
            <>
              <PollHealthDot band={c.reachability.band} health={c.reachability.health} />
              <PollHealthNote band={c.reachability.band} health={c.reachability.health} />
              {/* ⛔ SINCE WHEN, AND WHY — AS VISIBLE TEXT. `PollHealthNote`
                  carries the band and a percentage; the ERROR reached exactly one
                  renderer in the whole product and it was inside a `title=` on a
                  non-focusable span, so keyboard and touch never saw it. And the
                  percentage is computed over 3 days, so on a 108-day outage it
                  said "every poll in the last 3 days failed" — true, and useless
                  for working out when collection stopped. */}
              <CollectFailureNote failure={c.collectFailure} />
            </>
          ) : null}
          <h1 className="dev-ctx-name">{name}</h1>
          {vendor && (
            <Badge color="info" title={vendor}>{vendorLabel(vendor, { short: true })}</Badge>
          )}
          {/* ⛔ BESIDE THE VENDOR, because that is the claim it qualifies. The
              posture strip below is already correctly tri-state for one of
              these firewalls — every figure reads "not measured" — but it says
              why for NONE of them, and the badge to the left now reads
              "FortiGate" on a device SecVault has never connected to. */}
          {/* ⛔ FALLS BACK TO THE RAW ROW, NEVER TO `false`. `loadDeviceContext`
              returns null on a failed aggregate BY DESIGN and the renderer
              falls back to the identity it was handed — and `fallback` is a
              `SELECT *`, so it carries `mgmt_method`. Reading `false` there
              rendered the FortiGate badge beside no marker on a device
              SecVault has never connected to, i.e. a failed read asserting
              "this firewall is managed": the very defect the comment above
              says this marker exists to prevent, inside the marker. */}
          <MonitoringOnlyMark
            monitoringOnly={c ? c.monitoringOnly : isMonitoringOnly(fallback)}
          />
          {/* ⛔ Criticality is shown ONLY when it is above the default. Every
              device carries `medium` (the column default), so rendering it
              would put an identical chip on every firewall in the fleet and
              teach the operator to ignore the one that says `critical`. */}
          {c && (c.criticality === 'critical' || c.criticality === 'high') && (
            <Badge color={c.criticality === 'critical' ? 'danger' : 'warning'}>
              {c.criticality === 'critical' ? 'Critical asset' : 'High-value asset'}
            </Badge>
          )}
          {ident.length > 0 && <span className="dev-ctx-sub">{ident.join(' · ')}</span>}
        </div>
        {actions && <div className="dev-ctx-actions">{actions}</div>}
      </div>

      {c && (
        <div className="fact-strip">
          {/* ⛔ "Collected" IS ALSO A RUN TIME, AND IT WAS THE LAST ONE TRAVELLING
              ALONE. `devices.last_collected_at` is stamped when ANY of rules,
              config or version came back — `lib/engines/collectionOutcome.js`
              owns that predicate and counting a version-only pull is CORRECT —
              so the stamp advances while `device_configs` gains nothing. The
              two then part company exactly when collection is half-broken,
              which is when somebody is reading this strip.

              ⛔ Measured on production 2026-12-29: `last_collected_at`
              2026-08-25 11:41:43 (126 days) against a newest config snapshot of
              2026-08-07 (144 days) — the one staleness signal every surface
              renders was 18 days NEWER than any artefact it describes, and
              newer in the reassuring direction. The 08-25 stamp is the last
              UNCONDITIONAL one, written nine minutes before the guard commit
              that stopped stamping it on a failed pull.

              ⛔ The run figure STAYS. It answers "when did SecVault last get
              anything from this firewall", which the collection-failure note
              below is built on; what was missing is the second date. */}
          <Freshness
            label="Collected"
            fresh={c.collected}
            staleAfterDays={c.staleAfterDays}
            evidence={c.configEvidence}
            evidenceSubject="the config"
            overstated={c.collectOverstated}
          />
          {/* ⛔ "Assessed" is the RUN time (versionMatcher stamps now() on every
              match, under a comment reading "STAMP THE RUN, NOT ITS OUTPUT").
              That is correct for telling a clean firewall from a never-assessed
              one, and it is exactly the figure that launders stale evidence
              when it travels alone — measured 2026-12-29, this strip rendered
              "⚠ Collected 144 days ago" directly beside "Assessed 3h ago",
              which is one of the things derived from it. `evidence` makes the
              contradiction impossible to render. */}
          <Freshness
            label="Assessed"
            fresh={c.assessed}
            staleAfterDays={c.staleAfterDays}
            evidence={c.versionEvidence}
            evidenceSubject="the version"
            overstated={c.assessedOverstated}
          />
          <span className="fact-sep" aria-hidden="true" />
          <Figure
            label="Patch now"
            fig={c.posture.patchNow}
            tone="var(--tint-danger-fg)"
            href={id ? `/devices/${id}?tab=cve` : null}
          />
          <Figure
            label="Rules"
            fig={c.posture.rules}
            href={id ? `/devices/${id}/rules` : null}
          />
          <Figure
            label="Open findings"
            fig={c.posture.openFindings}
            tone="var(--tint-orange-fg)"
            href={id ? `/devices/${id}/analysis?tab=findings` : null}
          />
          <Figure
            label="Compliance"
            fig={c.posture.compliancePct}
            suffix="%"
            href={id ? `/compliance/${id}` : null}
          />
          <Figure
            label="Unreviewed changes"
            fig={c.posture.openDiffs}
            tone="var(--tint-warn-fg)"
            href={id ? `/devices/${id}/changes` : null}
          />
        </div>
      )}

      {/* ⛔ THE GAPS ARE NAMED, NOT SUMMED. "62% coverage" would be one number
          over four problems with four different first steps. Rendered only
          when there is something to say, so a well-collected firewall's header
          stays three rows. */}
      {c && c.gaps.length > 0 && (
        <div className="dev-ctx-gaps">
          <span aria-hidden="true">⚠</span>{' '}
          <span className="sr-only">Coverage gaps: </span>
          {c.gaps.map((g) => g.label).join(' · ')}
        </div>
      )}

      {nav.length > 0 && (
        <nav className="dev-ctx-nav" aria-label={`${name} sections`}>
          {nav.map((e) => (
            <Link
              key={e.key}
              href={e.href}
              className="dev-ctx-tab"
              data-active={e.active ? '' : undefined}
              aria-current={e.active ? 'page' : undefined}
            >
              {e.label}
            </Link>
          ))}
        </nav>
      )}
    </div>
  );
}
