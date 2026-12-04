import { pool } from '../../lib/db';
import Card, { CardBody } from '../ui/Card';
import Table from '../ui/Table';
import Badge from '../ui/Badge';
import EmptyState from '../ui/EmptyState';
import NotMeasured from '../ui/NotMeasured';
import TimeAgo from '../ui/TimeAgo';
import { SEVERITY_TEXT_COLOR } from '../analysis/severityRamp';
import { vendorLabel } from '../devices/vendorMeta';
import { getVpnTunnelHealth } from '../../lib/engines/vpnTunnelHealth';
import AnswerHeader from '../ui/AnswerHeader';
import CoverageBar from '../ui/CoverageBar';
import Disclosure from '../ui/Disclosure';
import { buildTunnelAnswer } from '../../lib/answers';

// Fleet-wide SITE-TO-SITE IPSEC TUNNEL HEALTH — "which tunnels are down, and
// how much of the fleet can SecVault actually answer that for?"
//
// ⛔ SERVER component. It fetches its own data through `pool`, exactly like
// VpnUserHeatmap / VpnUserTraffic, so it survives AutoRefresh's
// router.refresh() and needs no client JS at all. Every judgement is made in
// lib/engines/vpnTunnelHealth.js; this file only decides how to draw them.
//
// ⛔ Distinct from components/vpn/IpsecTunnelsTable.js, which lists ONE
// device's tunnels on /devices/[id]/vpn. This is the fleet view, and its
// subject is as much the COVERAGE as the tunnels — see below.
//
// ⛔ ═══ WHAT THIS SCREEN IS ALLOWED TO CLAIM ══════════════════════════════
// A tunnel dashboard is one of the easiest places in this product to draw a
// confident lie, because the failure modes all look like good news:
//
//   * a vendor SecVault cannot ask contributes zero down tunnels, which reads
//     identically to a vendor with zero down tunnels. So EVERY active device
//     appears in the coverage table, including the ones nothing was ever
//     collected from, and the headline numbers carry their denominator;
//   * a stale snapshot's "up" is a fact about the past. It is drawn as NOT
//     MEASURED with its last known state and age in the tooltip — never as a
//     green Up badge. Live, one firewall's newest tunnel snapshot is over a
//     month old while its VPN poll fails every cycle;
//   * a status verb the engine does not recognise is hueless and shown
//     verbatim, never mapped onto Down;
//   * "down since" is not rendered, because it is not derivable. The panel
//     says so, and says what it would take, rather than quietly implying that
//     the collection time is the failure time.

const SUBTLE = { fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' };

const TH = {
  textAlign: 'left',
  fontSize: 'var(--text-xs)',
  textTransform: 'uppercase',
  letterSpacing: '0.04em',
  color: 'var(--text-muted)',
  fontWeight: 600,
};

const NUM = { textAlign: 'right', fontVariantNumeric: 'tabular-nums' };

const MONO = { fontFamily: 'var(--font-mono)', wordBreak: 'break-word' };

// The hueless treatment, as a style rather than a colour. Used for every state
// that means "SecVault could not measure this" — a gap is neither good news
// nor bad news, and giving it a ramp hue in either direction is the same lie.
const UNMEASURED_CHIP = {
  background: 'var(--surface-subtle)',
  color: 'var(--unmeasured)',
  border: '1px solid var(--border)',
};


/**
 * A hueless chip whose REASON is available to everyone, not only to a mouse.
 *
 * ⛔ `title` ALONE IS NOT A LABEL. It needs a hover to appear, never appears on
 * a touch device, is skipped by keyboard navigation entirely, and is read
 * inconsistently by screen readers. On this screen the reason IS the content —
 * "Not measured" without "because this vendor lists established tunnels only"
 * is exactly the bare em-dash ui/NotMeasured.js says is "only marginally better
 * than a fabricated zero". So every hand-rolled chip here carries both, the
 * same way ui/NotMeasured.js already does.
 *
 * ⛔ The aria-label REPLACES the visible text for assistive tech, so it must
 * repeat the label as well as the reason — an aria-label of just the reason
 * loses the state the chip is showing.
 *
 * Defined at module top level, never inside another component (CLAUDE.md's
 * first Critical Rule).
 */
function UnmeasuredChip({ label, reason }) {
  return (
    <span
      className="badge"
      style={UNMEASURED_CHIP}
      title={reason}
      aria-label={reason ? `${label}. ${reason}` : label}
    >
      {label}
    </span>
  );
}

const COVERAGE_LABEL = {
  reporting: 'Reporting',
  no_rows_polled: 'No tunnels reported',
  no_rows_unconfirmed: 'Not confirmed',
  unsupported: 'Cannot be collected',
  support_unknown: 'Support unknown',
};

function formatCount(n) {
  const v = Number(n);
  if (!Number.isFinite(v)) return '—';
  return v.toLocaleString('en-US');
}

/**
 * A tunnel's CURRENT health. Four outcomes, and only two of them are a
 * statement about the tunnel itself.
 *
 * ⛔ `unmeasured` is not a fifth flavour of down. It means the snapshot this
 * row came from is older than the staleness window, so the device's last
 * answer — whatever it was — has expired. The last answer is preserved in the
 * tooltip as evidence, never as the badge.
 */
function HealthBadge({ tunnel }) {
  if (tunnel.health === 'up') return <Badge color="success">Up</Badge>;
  if (tunnel.health === 'down') return <Badge color="danger">Down</Badge>;
  if (tunnel.health === 'unknown') {
    const raw = tunnel.rawStatus;
    return (
      <UnmeasuredChip
        label={raw ? `“${raw}”` : 'No status'}
        reason={
          raw
            ? `The device reported "${raw}", which SecVault does not recognise as either up or down. `
              + 'An unrecognised word is never mapped onto a state — that would raise an alarm no '
              + 'device raised, or hide one it did.'
            : 'The device returned this tunnel without any status — neither up nor down was reported.'
        }
      />
    );
  }
  const known = tunnel.lastKnownStatus === 'unknown' ? 'an unrecognised status' : tunnel.lastKnownStatus;
  return (
    <UnmeasuredChip
      label="Not measured"
      reason={
        `Last measured ${tunnel.ageMinutes === null ? 'at an unknown time' : `${formatCount(tunnel.ageMinutes)} minutes ago`}`
        + `, when the device reported ${known}. That is a fact about the past: this tunnel’s current `
        + 'state is unmeasured.'
      }
    />
  );
}

/**
 * What the far end of a tunnel is, as far as SecVault can tell.
 *
 * ⛔ “Not matched” is deliberately not called “external”. Peer matching runs
 * against collected device_interfaces addresses, and that collection is itself
 * partial — a managed firewall whose interfaces were never collected is
 * unmatchable no matter how well known it is.
 */
function PeerCell({ tunnel, note }) {
  if (tunnel.peerKind === 'unreadable') {
    return (
      <NotMeasured
        reason={
          tunnel.peerRaw
            ? `The device reported the peer as "${tunnel.peerRaw}", which is not an address SecVault can parse.`
            : 'The device did not report a peer address for this tunnel.'
        }
      />
    );
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s1)' }}>
      <span style={MONO}>{tunnel.peerIp}</span>
      {tunnel.peerKind === 'managed_device' ? (
        <Badge color="teal" title="This peer address is an interface of another firewall SecVault manages.">
          {tunnel.peerDeviceNames.join(', ')}
        </Badge>
      ) : null}
      {tunnel.peerKind === 'self' ? (
        <Badge
          color="warning"
          title="This peer address is one of this same device's own interfaces — a configuration oddity or a parsing artefact, worth a look either way."
        >
          own interface
        </Badge>
      ) : null}
      {tunnel.peerKind === 'dialup' ? (
        <UnmeasuredChip
          label="dial-up peer"
          reason="0.0.0.0 — a dial-up or unnumbered peer. There is no fixed far end to identify."
        />
      ) : null}
      {tunnel.peerKind === 'unmatched' ? <UnmeasuredChip label="not matched" reason={note} /> : null}
    </div>
  );
}

function CoverageBadge({ device }) {
  const label = COVERAGE_LABEL[device.coverage] || device.coverage;
  // ⛔ Only a device that is reporting AND current gets a hue. Every other
  // state is a gap in what SecVault knows, and gaps are hueless.
  if (device.coverage === 'reporting' && device.snapshotFreshness === 'fresh') {
    return <Badge color="teal" title={device.coverageReason}>{label}</Badge>;
  }
  if (device.coverage === 'reporting') {
    return (
      <UnmeasuredChip
        label="Stale snapshot"
        reason={
          'Tunnel rows exist for this device, but the snapshot they came from is older than the '
          + 'staleness window, so none of their states can be treated as current.'
        }
      />
    );
  }
  return <UnmeasuredChip label={label} reason={device.coverageReason} />;
}

// Plain functions returning JSX, called imperatively — NOT nested component
// definitions (CLAUDE.md's first Critical Rule).
function statTile(label, value, hint, color) {
  return (
    <div
      style={{
        flex: '1 1 170px',
        minWidth: 170,
        border: '1px solid var(--border)',
        borderRadius: 'var(--radius)',
        padding: 'var(--s3)',
        background: 'var(--surface-subtle)',
      }}
    >
      <div
        style={{
          fontSize: 'var(--text-xs)',
          textTransform: 'uppercase',
          letterSpacing: '0.04em',
          color: 'var(--text-muted)',
        }}
      >
        {label}
      </div>
      <div style={{ fontSize: 'var(--text-xl)', fontWeight: 600, fontVariantNumeric: 'tabular-nums', color }}>
        {value}
      </div>
      {hint ? <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>{hint}</div> : null}
    </div>
  );
}

// ⛔ PERCENTAGE COLUMNS NEED A `minWidth` OR THEY COMPRESS INSTEAD OF SCROLLING.
// ui/Table wraps every table in `overflowX: auto`, but that wrapper can never
// engage while the table itself is `width: 100%` — there is nothing to overflow.
// With `tableLayout: fixed` (which CLAUDE.md requires alongside percentage
// widths) the columns then resolve to whatever the viewport allows: at 768px the
// 8%-wide Up and Down columns are ~40px, and the CELLS overflow and ellipsise
// instead of the TABLE offering the horizontal scroll the wrapper exists for.
// Density makes it worse, not better — `dense` shrinks the padding, not the
// content. These two floors are the natural widths of the narrowest readable
// version of each table; below them the reader scrolls, which is the behaviour
// that keeps every value legible rather than truncating a firewall name.
const DOWN_TABLE_MIN_WIDTH = 880;
const COVERAGE_TABLE_MIN_WIDTH = 980;

function downTable(rows, peerNote) {
  return (
    <Table minWidth={DOWN_TABLE_MIN_WIDTH}>
      <colgroup>
        <col style={{ width: '20%' }} />
        <col style={{ width: '22%' }} />
        <col style={{ width: '24%' }} />
        <col style={{ width: '10%' }} />
        <col style={{ width: '10%' }} />
        <col style={{ width: '14%' }} />
      </colgroup>
      <thead>
        <tr>
          <th scope="col" style={TH}>Firewall</th>
          <th scope="col" style={TH}>Tunnel</th>
          <th scope="col" style={TH}>Peer</th>
          <th scope="col" style={TH}>State</th>
          <th scope="col" style={TH}>IKE</th>
          <th scope="col" style={TH}>Last measured</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((t) => (
          <tr key={t.tunnelId}>
            <td>
              {t.deviceName}
              <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                {vendorLabel(t.vendor)}
                {t.site ? ` · ${t.site}` : ''}
              </div>
            </td>
            <td style={MONO}>
              {t.name || <NotMeasured reason="The device did not report a name for this tunnel." />}
            </td>
            <td>
              <PeerCell tunnel={t} note={peerNote} />
            </td>
            <td>
              <HealthBadge tunnel={t} />
            </td>
            <td>
              {t.ikeVersion || (
                <NotMeasured reason="The device did not report an IKE version for this tunnel." />
              )}
            </td>
            <td>
              <TimeAgo value={t.collectedAt} empty="Never" />
            </td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

function coverageTable(devices) {
  return (
    <Table minWidth={COVERAGE_TABLE_MIN_WIDTH}>
      <colgroup>
        <col style={{ width: '22%' }} />
        <col style={{ width: '16%' }} />
        <col style={{ width: '18%' }} />
        <col style={{ width: '8%' }} />
        <col style={{ width: '8%' }} />
        <col style={{ width: '14%' }} />
        <col style={{ width: '14%' }} />
      </colgroup>
      <thead>
        <tr>
          <th scope="col" style={TH}>Firewall</th>
          <th scope="col" style={TH}>Vendor / access</th>
          <th scope="col" style={TH}>Coverage</th>
          <th scope="col" style={{ ...TH, ...NUM }}>Up</th>
          <th scope="col" style={{ ...TH, ...NUM }}>Down</th>
          <th scope="col" style={TH}>Snapshot</th>
          <th scope="col" style={TH}>Last VPN poll OK</th>
        </tr>
      </thead>
      <tbody>
        {devices.map((d) => (
          <tr key={d.deviceId}>
            <td>
              {d.name}
              {d.site ? (
                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>{d.site}</div>
              ) : null}
            </td>
            <td>
              {vendorLabel(d.vendor)}
              <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>{d.mgmtMethod}</div>
            </td>
            <td>
              <CoverageBadge device={d} />
            </td>
            {/* ⛔ A device we cannot ask has no zero to show. An em-dash with a
                reason, never a 0 — a 0 in a Down column reads as "nothing is
                wrong here", which is precisely what is not known. */}
            <td style={NUM}>
              {d.snapshotFreshness === 'fresh' ? (
                formatCount(d.counts.up)
              ) : (
                <NotMeasured reason={d.coverageReason} />
              )}
            </td>
            {/* ⛔ FRESHNESS IS NOT ENOUGH FOR THIS COLUMN, and gating on it alone
                was a bug that survived the fleet-level fix. A Palo Alto answers
                the tunnel query with ESTABLISHED tunnels only, so a down tunnel
                is absent from the response rather than reported down: the
                snapshot is current, the badge beside it says "Reporting" in
                teal, and the cell printed a hard "0". Live on 2026-09-14 that
                was 10 of 16 firewalls and 127 tunnels, IDC FW alone holding 101.
                The bar at the top of the page already said so — but a reader
                scanning a column reads the column, not the bar, so the caveat
                has to be IN the cell. The engine decides (downCountMeasured);
                this only draws it, and it draws a REAL reported down even from a
                firewall we believe cannot report one, because evidence outranks
                the map. */}
            <td style={NUM}>
              {d.downCountMeasured ? (
                <span style={d.counts.down > 0 ? { color: SEVERITY_TEXT_COLOR.critical, fontWeight: 600 } : undefined}>
                  {formatCount(d.counts.down)}
                </span>
              ) : (
                <NotMeasured reason={d.downCountReason || d.coverageReason} />
              )}
            </td>
            <td>
              {d.collectedAt ? (
                <TimeAgo value={d.collectedAt} />
              ) : (
                <NotMeasured reason="No tunnel snapshot has ever been stored for this device." />
              )}
            </td>
            <td>
              {d.lastVpnPollOkAt ? (
                <TimeAgo value={d.lastVpnPollOkAt} />
              ) : (
                <NotMeasured reason="No successful VPN poll was recorded for this device inside the lookback window." />
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

function unrecognisedPanel(rows, devicesById) {
  return (
    <Card>
      <CardBody>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 'var(--text-base)', fontWeight: 600 }}>
              Status values SecVault does not recognise
            </h3>
            {/* ⛔ CUSTOMER-FACING PROSE NAMES NO SOURCE FILE. This sentence used
                to end "add it to the enumeration in
                lib/engines/vpnTunnelHealth.js", which is an instruction the
                reader cannot carry out: an operator has no repository, and the
                only actionable step available to them is to report the value.
                CLAUDE.md's rule for this text is that it names a PRODUCT
                behaviour and a SecVault POLICY — never a path, never a table.
                The path belongs in a comment like this one, for whoever widens
                the recognised set. */}
            <p style={{ margin: 'var(--s1) 0 0', ...SUBTLE, maxWidth: '90ch' }}>
              These tunnels came back with a word that is neither <code>up</code> nor{' '}
              <code>down</code>. They are counted as unknown and shown verbatim — mapping an
              unfamiliar vendor verb onto a state would either invent an outage or hide one.
              SecVault recognises a new state only on evidence, so if a value here is genuinely an
              up or down state, report it and it will be added to the recognised set in a future
              release.
            </p>
          </div>
          <Table>
            <colgroup>
              <col style={{ width: '30%' }} />
              <col style={{ width: '15%' }} />
              <col style={{ width: '55%' }} />
            </colgroup>
            <thead>
              <tr>
                <th scope="col" style={TH}>Reported value</th>
                <th scope="col" style={{ ...TH, ...NUM }}>Tunnels</th>
                <th scope="col" style={TH}>Seen on</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.value}>
                  <td style={MONO}>{r.value}</td>
                  <td style={NUM}>{formatCount(r.count)}</td>
                  <td>{r.deviceIds.map((id) => devicesById.get(id) || id).join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      </CardBody>
    </Card>
  );
}

/**
 * @param {object}  props
 * @param {number} [props.staleAfterMinutes] how old a tunnel snapshot may be
 *   before its states are reported as unmeasured. Default 120 (the VPN poll
 *   runs every 5-59 minutes, so this is 2-4 missed polls).
 * @param {string} [props.deviceId] restrict the tunnel/coverage rows to one
 *   firewall. Peer matching stays fleet-wide regardless.
 */
export default async function VpnTunnelHealth({ staleAfterMinutes, deviceId = null }) {
  const health = await getVpnTunnelHealth(pool, { staleAfterMinutes, deviceId });
  const { fleet, devices, down, notes } = health;

  // ⛔ AN UNKNOWN FILTER MUST SAY SO, NOT RENDER CONFIDENT ZEROS. A bogus
  // ?thDevice=<uuid> scoped every query to nothing and the page answered
  // "TUNNELS DOWN 0 · TUNNELS UP 0 · UNMEASURED 0 · No active firewalls" with
  // HTTP 200 — four measurements SecVault never made, presented as facts.
  // components/vpn/VpnUserHeatmap.js already refuses to silently scope its grid
  // to nothing; this is the same rule.
  if (deviceId && devices.length === 0) {
    return (
      <Card>
        <CardBody>
          <EmptyState
            message={
              'That firewall filter matched no active device, so nothing here was measured. '
              + 'Clear the filter to see the fleet.'
            }
          />
        </CardBody>
      </Card>
    );
  }
  const devicesById = new Map(devices.map((d) => [d.deviceId, d.name]));


  // ⛔ ANSWER FIRST, MECHANISM LAST. This panel used to open with eight
  // paragraphs of qualification before the first number — every one of them
  // true, and by all appearances none of them read. The rule applied here, and
  // the one to apply to anything added later:
  //
  //   A caveat that CHANGES HOW YOU READ THE NUMBER goes in the sentence or the
  //   coverage line. A caveat that EXPLAINS THE MECHANISM goes in the
  //   disclosure at the bottom.
  //
  // Nothing was deleted. The down-blind COUNT stayed at the top, because
  // without it "Tunnels down: 2" reads as a fleet all-clear and is not one; the
  // PAN-OS command that causes it moved down, because that is the reason rather
  // than the warning.
  const answer = buildTunnelAnswer(health);

  // The bar carries in FORM what four of those paragraphs carried in prose.
  // ⛔ Only a firewall that is both readable AND able to report a tunnel as down
  // gets the solid segment. Everything else is hatched and hueless.
  // ⛔ blindAndFresh, NOT min(blindDevices, reportingFresh). `blindDevices`
  // counts blind devices across the WHOLE fleet — including stale ones and ones
  // that returned no rows — so clamping it against the fresh count mixed two
  // populations and double-counted any device that was both blind and
  // stale/empty. Live, that drew "1 fully readable / 11 cannot show a tunnel as
  // down" when the truth was 2 and 10, and the segments still summed to 16
  // because the two errors cancelled. The engine now computes the fresh subsets.
  const obs = fleet.tunnels.downObservability || {};
  // ⛔ NO `|| 0` FALLBACK HERE, DELIBERATELY. These used to read
  // `Number(obs.blindAndFresh) || 0`, which turns a MISSING field into a
  // confident zero — and a missing field is exactly what happened once already
  // on this screen, when downObservability moved and every read of it became
  // undefined. A zero there says "no firewall is down-blind", which is the
  // reassuring answer, produced by a read that failed. Left as NaN, the missing
  // value propagates into the segment counts and CoverageBar refuses to draw a
  // proportion at all, which is the honest outcome.
  const blindFresh = Number(obs.blindAndFresh);
  // A fresh device whose down-observability is UNKNOWN is not "fully readable"
  // either — we do not know whether it could show a down tunnel. It gets the
  // same partial treatment rather than being drawn solid.
  const unknownFresh = Number(obs.unknownAndFresh);
  const coverageSegments = [
    {
      key: 'full',
      label: 'fully readable',
      count: Math.max(0, fleet.devices.reportingFresh - blindFresh - unknownFresh),
      tone: 'measured',
      title:
        'A current snapshot, from a vendor and access method that can report a tunnel as down. '
        + 'These are the only firewalls the headline is a measurement for.',
    },
    {
      key: 'blind',
      label: 'cannot show a tunnel as down',
      count: blindFresh + unknownFresh,
      tone: 'partial',
      title:
        'A current snapshot, but this vendor lists only ESTABLISHED tunnels — a down tunnel is '
        + 'simply absent from the response, so it is neither counted down nor counted up.',
    },
    {
      key: 'stale',
      label: 'stale snapshot',
      count: fleet.devices.reportingStale + fleet.devices.reportingUnknownAge,
      tone: 'gap',
      title:
        'The newest tunnel snapshot is older than the staleness window, so its states have '
        + 'expired. A tunnel that was up when we last looked is not evidence that it is up now.',
    },
    {
      key: 'norows',
      label: 'reported no tunnels',
      count: fleet.devices.noRowsPolled + fleet.devices.noRowsUnconfirmed,
      tone: 'gap',
      title:
        'No tunnel rows are stored. SecVault cannot tell whether the device has none configured '
        + 'or the tunnel command failed on a reachable device — both look identical here.',
    },
    {
      key: 'unsupported',
      label: 'cannot be asked',
      count: fleet.devices.unsupported + fleet.devices.supportUnknown,
      tone: 'gap',
      title:
        'No tunnel collection exists for this vendor and access method, or its support is '
        + 'unknown. Nothing about this firewall’s tunnels is known either way.',
    },
  ];

  const header = (
    <Card>
      <CardBody>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s4)' }}>
          <AnswerHeader
            answer={answer}
            context={
              `Site-to-site IPsec · ${formatCount(fleet.tunnels.total)} collected tunnel`
              + `${fleet.tunnels.total === 1 ? '' : 's'} across `
              + `${formatCount(fleet.devices.total)} active firewall`
              + `${fleet.devices.total === 1 ? '' : 's'}`
            }
          />

          <CoverageBar
            segments={coverageSegments}
            caption="Every active firewall is in this bar. Hover a segment for what it means."
          />

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--s3)' }}>
            {statTile(
              'Tunnels down',
              formatCount(fleet.tunnels.down),
              'Reported down on a current snapshot',
              fleet.tunnels.down > 0 ? SEVERITY_TEXT_COLOR.critical : undefined
            )}
            {statTile('Tunnels up', formatCount(fleet.tunnels.up), 'Reported up on a current snapshot')}
            {statTile(
              'Status not recognised',
              formatCount(fleet.tunnels.unknownStatus),
              'Neither up nor down was readable'
            )}
            {statTile(
              'Unmeasured',
              formatCount(fleet.tunnels.unmeasured),
              `Snapshot older than ${formatCount(health.staleAfterMinutes)} min`
            )}
          </div>
        </div>
      </CardBody>
    </Card>
  );

  // ⛔ THE MECHANISM, NOT THE WARNING. Everything in here explains WHY a gap
  // exists. The test for what is allowed to live behind a disclosure: a reader
  // who never opens it must still be unable to draw a WRONG CONCLUSION from the
  // numbers on screen. That is why the down-blind COUNT stayed in the coverage
  // line at the top while the PAN-OS command that causes it sits down here.
  const methodPanel = (
    <Card>
      <CardBody>
        <Disclosure summary="How this is measured, and what SecVault cannot see">
          <p style={{ margin: 0 }}>
            {notes.scope} {notes.staleness}
          </p>
          <p style={{ margin: 0 }}>{notes.vendorCoverage}</p>

          <p style={{ margin: 0 }}>
            Measured across <strong>{formatCount(fleet.devices.claimable)}</strong> of{' '}
            <strong>{formatCount(fleet.devices.total)}</strong> active firewalls, holding{' '}
            <strong>{formatCount(fleet.tunnels.total)}</strong> collected tunnel
            {fleet.tunnels.total === 1 ? '' : 's'}.
          </p>

          {/* ⛔ REPORTING TUNNELS AND REPORTING *DOWN* TUNNELS ARE DIFFERENT
              CAPABILITIES. Palo Alto's `show vpn ipsec-sa` lists ESTABLISHED
              SAs only, so a down tunnel is simply ABSENT — never a row with
              status "down". Measured live: that is 139 of 150 tunnels. The
              COUNT is in the coverage line at the top of the panel, where it
              qualifies the headline; this is the explanation of why. */}
          {fleet.tunnels.downObservability
            && fleet.tunnels.downObservability.blindDevices > 0 ? (
            <p style={{ margin: 0 }}>
              <strong>
                Why {formatCount(fleet.tunnels.downObservability.blindTunnels)} of these tunnels
                cannot show as down.
              </strong>{' '}
              {formatCount(fleet.tunnels.downObservability.blindDevices)} firewall
              {fleet.tunnels.downObservability.blindDevices === 1 ? '' : 's'} (
              {fleet.tunnels.downObservability.blindVendors.join(', ')}) answer the tunnel query
              with established tunnels only. A tunnel that is down is absent from the response
              rather than present with a &ldquo;down&rdquo; status, so it is neither counted down
              nor counted up. For those firewalls the tile above is a count of
              currently-established tunnels, not of configured ones.
            </p>
          ) : null}

          {fleet.devices.noRowsPolled > 0 ? (
            <p style={{ margin: 0 }}>
              {/* ⛔ DO NOT RANK ONE BRANCH OF THIS AMBIGUITY. This said "most likely means
                  none are configured" and was demonstrably wrong live: OKF(F2) is counted
                  here while its own syslog, in this same database, carries IPsec
                  tunnel-stats and SA-installed events. Saying "most likely" turned a
                  per-device collection failure into a claim about the customer's network.
                  ⛔ The engine's COVERAGE_REASON says the same thing; this is a SECOND copy
                  of that wording and both had to be fixed. Keep them in step. */}
              <strong>
                {fleet.devices.noRowsPolled} firewall
                {fleet.devices.noRowsPolled === 1 ? '' : 's'} returned no tunnels at all.
              </strong>{' '}
              The poll reached them recently and succeeded. SecVault cannot tell whether they
              have none configured or the tunnel command failed on a device that was otherwise
              reachable — nothing records a successful tunnel pull, so both look identical. An
              IPsec event from one of them in the firewall logs means it has tunnels this view is
              missing.
            </p>
          ) : null}

          {/* ⛔ THE DURATION QUESTION, answered rather than implied. The
              operator's next question after "which are down" is always "since
              when", and the collection time is sitting in the table looking
              like an answer. It is not one. */}
          <p style={{ margin: 0 }}>{notes.downSince}</p>
        </Disclosure>
      </CardBody>
    </Card>
  );

  const downPanel = (
    <Card>
      <CardBody>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 'var(--text-base)', fontWeight: 600 }}>
              Tunnels currently reported down ({formatCount(down.length)})
            </h3>
            {/* ⛔ THE DURATION QUESTION STAYS ABOVE THE TABLE, because “Last
                measured” is sitting in that table looking exactly like an
                answer to it. It is not one, and a reader who assumed it was
                would be wrong about how long an outage has run — so this is a
                caveat that changes how a number reads, not a mechanism, and it
                does not go behind the disclosure.
                What DID move down is the two paragraphs explaining what it
                would take to derive it. That is the reason, and the reason can
                wait until someone asks. */}
            <p style={{ margin: 'var(--s1) 0 0', ...SUBTLE, maxWidth: '90ch' }}>
              <strong>“Last measured” is not “down since.”</strong> How long a tunnel has been
              down is not derivable today — see the note at the foot of this page for why.
            </p>
          </div>
          {down.length === 0 ? (
            // ⛔ Not "all tunnels healthy". The statement is scoped to the
            // firewalls that could be asked and answered recently, because that
            // is the only population it is true of.
            <EmptyState
              message={
                fleet.devices.claimable === 0
                  ? 'No firewall has a current tunnel snapshot, so nothing can be said about whether any '
                    + 'tunnel is down. See the coverage table below.'
                  : `No tunnel is reported down on the ${formatCount(fleet.devices.claimable)} firewall`
                    + `${fleet.devices.claimable === 1 ? '' : 's'} with a current snapshot. `
                    + 'This says nothing about the firewalls listed as uncovered below.'
              }
            />
          ) : (
            downTable(down, notes.peering)
          )}
        </div>
      </CardBody>
    </Card>
  );

  const coveragePanel = (
    <Card>
      <CardBody>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 'var(--text-base)', fontWeight: 600 }}>
              Coverage by firewall ({formatCount(devices.length)})
            </h3>
            <p style={{ margin: 'var(--s1) 0 0', ...SUBTLE, maxWidth: '90ch' }}>
              Every active firewall appears here, including the ones SecVault cannot ask. A firewall
              that reports nothing is a gap in what is known, not a firewall with no tunnels — the
              two are drawn differently on purpose.
            </p>
          </div>
          {devices.length === 0 ? (
            <EmptyState message="No active firewalls." />
          ) : (
            coverageTable(devices)
          )}
        </div>
      </CardBody>
    </Card>
  );

  const peeringPanel = (
    <Card>
      <CardBody>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 'var(--text-base)', fontWeight: 600 }}>
              Where the far ends are
            </h3>
            <p style={{ margin: 'var(--s1) 0 0', ...SUBTLE, maxWidth: '90ch' }}>{notes.peering}</p>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--s3)' }}>
            {statTile(
              'Another managed firewall',
              formatCount(fleet.peering.managedDevice),
              'Peer matched a collected interface address'
            )}
            {statTile('Not matched', formatCount(fleet.peering.unmatched), 'No managed interface carries this address')}
            {statTile('Dial-up peer', formatCount(fleet.peering.dialup), '0.0.0.0 — no fixed far end')}
            {statTile('Peer unreadable', formatCount(fleet.peering.unreadable), 'Absent or unparseable')}
          </div>
          <span style={SUBTLE}>
            Interface addresses have been collected from{' '}
            <strong>{formatCount(fleet.peering.devicesWithInterfaceData)}</strong> of{' '}
            <strong>{formatCount(fleet.peering.devicesTotal)}</strong> active firewalls, so a peer can
            only ever be matched against that much of the fleet.
          </span>
          {fleet.peering.self > 0 ? (
            <span style={SUBTLE}>
              {fleet.peering.self} tunnel{fleet.peering.self === 1 ? '' : 's'} name a peer that is one
              of the reporting device&rsquo;s own interfaces — worth a look either way.
            </span>
          ) : null}
        </div>
      </CardBody>
    </Card>
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s4)' }}>
      {header}
      {downPanel}
      {health.unrecognisedStatuses.length > 0
        ? unrecognisedPanel(health.unrecognisedStatuses, devicesById)
        : null}
      {coveragePanel}
      {peeringPanel}
      {methodPanel}
    </div>
  );
}
