'use client';

import { useState } from 'react';
import Badge from '../ui/Badge';
import Button from '../ui/Button';
import Card, { CardBody } from '../ui/Card';
import Disclosure from '../ui/Disclosure';
import NotMeasured from '../ui/NotMeasured';

// Fleet-wide "Path Query" tool — type a source/destination IP (optional
// protocol/port) and see the multi-hop path that traffic takes ACROSS the
// whole managed firewall fleet, not just one device's own ruleset. This is
// the fleet-scoped successor to components/analysis/AccessPathTab.js (which
// stays single-device, config-object-resolving) — deliberately mirrors that
// component's form/fetch/error-handling shape for visual and behavioral
// consistency between the two sibling tools, but renders a CHAIN of hops
// instead of one device's decided rule. Backed by lib/engines/topology.js via
// POST /api/topology/path-query.
//
// ─────────────────────────────────────────────────────────────────────────────
// ⛔ WHY THE OPENING WAS REBUILT (roadmap 89k). An outside review of the
// running console found this view opening with "a four-field form, a caveat
// LONGER THAN THE FEATURE, and ~500px of void". Both halves of that are real
// and they are the SAME defect: the page had one 70-word paragraph of
// qualification and nothing else, so the only thing on screen was the hedge.
//
// ⛔ THE FIX IS v2.244.0's, NOT A DELETION. That release's lesson is that a
// page nobody reads to the bottom carries no caveats at all, so stacking
// qualification is the same failure as omitting it reached from the other side
// — and its remedy was to move the longer JUSTIFICATION one click away, never
// into a hover and never out of the document. So:
//
//   OUTSIDE any <details>, as four short lines nobody can miss:
//     1. the answer is "a rule permits this", NEVER "this is reachable";
//     2. `unspecified` is the absence of a verdict and is never "denied";
//     3. SecVault holds NO default/implicit-policy data for any vendor;
//     4. a path can end at the edge of the managed fleet rather than at the
//        real destination — stated with this fleet's own measured
//        interface-collection gap beside it, which is the concrete form of it.
//
//   INSIDE the Disclosure, the MECHANISM only: how a hop is chosen, which
//   vendors implement getInterfaces()/getRoutingTable()/getNatRules(), and how
//   this differs from the per-device Access Path tool. A reader who never opens
//   it cannot draw a wrong conclusion from anything on screen — the test
//   components/ui/Disclosure.js states — they simply would not know WHY.
//
// ⛔ NOTHING WAS SHORTENED BY DROPPING A CLAIM. The opening makes MORE claims
// than it did: (1) and (4) were not stated anywhere on this page before, and
// (2) and (3) existed only as the hover text of a chip that appears after a
// query runs.
// ─────────────────────────────────────────────────────────────────────────────

const VERDICT_BADGE_COLOR = { allow: 'success', deny: 'danger' };
const VERDICT_LABEL = { allow: 'Allow', deny: 'Deny', unspecified: 'Unspecified' };

// ⛔ `unspecified` IS NOT A THIRD OUTCOME, IT IS THE ABSENCE OF ONE. No rule on
// that device decided this traffic, and SecVault holds no default/implicit-
// policy data for ANY vendor (lib/engines/topology.js is explicit that it must
// never be upgraded to 'deny'). A muted Badge put it in the same visual family
// as Allow and Deny, one shade quieter — so the reader saw a verdict. It is
// hueless with a reason instead: the firewall's real behaviour here is unknown
// to this tool, and the operator must go and look.
const UNSPECIFIED_REASON =
  'No rule on this device decided this traffic, and SecVault holds no default/implicit-policy data for any vendor. This is not "denied" and not "allowed" — it is unknown.';

// ⛔ A CAVEAT IS UNCERTAINTY, NOT SEVERITY. This was a `warning` Badge, which
// borrows the amber of a risk finding to say "one address/service object in the
// matched rule could not be resolved" — a limitation of what SecVault could
// read, exactly the state NotMeasured exists to render hueless.
const CAVEAT_REASON =
  'The rule that matched involved an object SecVault could not fully resolve (an FQDN address, or a name with no matching object), so this hop is a best-effort match rather than a certain one.';

// ⛔ THE FOUR CLAIMS, AS DATA, SO NOTHING CAN COLLAPSE ONE WITHOUT DELETING IT.
// Every one of these is load-bearing in Disclosure.js's sense: a reader who
// never saw it would read the verdict on screen as something it does not say.
// They are rendered unconditionally, before any result and outside every
// <details>.
const ANSWER_CLAIMS = [
  {
    key: 'permits',
    lead: 'A rule permits this — not that the traffic is reachable.',
    body:
      'An Allow means at least one enabled rule on that firewall matched. Addresses, services, '
      + 'security profiles and rule order all still apply and are deliberately not modelled here.',
  },
  {
    key: 'unspecified',
    lead: 'Unspecified is the absence of a verdict, and is never "denied".',
    body:
      'Where no rule on a firewall decided the traffic, this tool says so and stops. SecVault holds '
      + 'no default-policy or implicit-deny data for any vendor, so there is nothing honest to fall '
      + 'back on — the real behaviour there is unknown to SecVault and has to be read off the device.',
  },
  {
    key: 'boundary',
    lead: 'A path can end at the edge of the managed fleet rather than at the real destination.',
    body:
      'The walk stops at a deny, a dead-end route, the fleet boundary, or a 25-hop cap, and says '
      + 'which. A short chain is not evidence that nothing else is in the way.',
  },
];

const FIELD_LABEL_STYLE = {
  marginBottom: 4,
  display: 'block',
  fontSize: 'var(--text-xs)',
  textTransform: 'uppercase',
  letterSpacing: '0.06em',
  color: 'var(--text-muted)',
};

// ⛔ THE SHARED .input / .select CLASSES, NOT A LOCAL STYLE OBJECT (v2.244.14,
// roadmap 89j). This file and components/analysis/AccessPathTab.js — the same
// query at two grains — each carried a BYTE-IDENTICAL `INPUT_STYLE` with
// `padding: '6px 10px'`, `borderRadius: 'var(--radius)'`,
// `background: 'var(--bg-primary)'` and `fontSize: 'var(--text-sm)'`. Every one
// of those four disagrees with app/globals.css's `.input` (9px 12px,
// --radius-sm, --bg-card, --text-base), so the path-query form was the one form
// in the product at its own size, on its own ground, with its own corner — and
// components/ui/FilterBar.js's own comment already states the rule it broke: "a
// control that hardcodes its own padding and border opts itself out of the
// density and corner settings silently".
// ⛔ THE REVIEW CALLED THIS "the native select for Protocol sitting beside
// custom dropdowns everywhere else", WHICH IS WRONG IN WORDS AND RIGHT IN
// SUBSTANCE. There is no custom dropdown anywhere in this codebase — all 66
// selects are native <select>. What `.select` does is `appearance: none` plus
// the house chevron plus a focus ring, so a select without it renders the raw
// OS control: the difference the reviewer saw was real, the mechanism they
// named was not.
// ⛔ WHAT IT ALSO GAINS: `.input:focus` / `.select:focus` set a --primary border
// and a 3px --focus-ring. The local object set none, so these five controls had
// only the user-agent default focus indicator.
// ⛔ The select carries width: '100%' because `.select` deliberately has NO
// width of its own (see the ⛔ beside it in globals.css — an uncapped .select
// inside a flex column detaches its option popup in Chromium), and here it sits
// in a fixed-width flex field beside 100%-width inputs.

// ⛔ A REAL HEADING, SO THE CAVEATS ARE IN THE DOCUMENT OUTLINE (roadmap 89i's
// rule, one level down). The treatment is the small-label idiom this file
// already uses for its field labels rather than the `card-title` class, because
// this block sits on the page canvas and is not a card — app/globals.css resets
// every margin to 0, so the element carries no UA spacing of its own.
const SECTION_HEADING_STYLE = {
  margin: 0,
  fontSize: 'var(--text-xs)',
  fontWeight: 600,
  textTransform: 'uppercase',
  letterSpacing: '0.06em',
  color: 'var(--text-muted)',
};

const CLAIM_LEAD_STYLE = { color: 'var(--text-secondary)', fontWeight: 600 };
const CLAIM_BODY_STYLE = { color: 'var(--text-muted)' };

// ⛔ ONE SENTENCE PER REASON, NEVER A SHARED "no examples available". Each of
// these sends the operator somewhere different — add a firewall, collect from
// one, accept that this vendor has no getInterfaces(), or supply a second
// endpoint — and a single collapsed message would hide which one applies. The
// read-failure case is deliberately worded as OUR failed read rather than as a
// fact about the fleet.
const STARTER_REFUSALS = {
  read_failed:
    'SecVault could not read this fleet’s interface inventory, so no example is offered and the '
    + 'collection figure below could not be measured. That is a failed read on our side, not a '
    + 'statement that no interface data exists.',
  no_devices:
    'No active firewall is in the inventory, so this fleet holds no real address to offer as an example.',
  // ⛔ This one deliberately does NOT repeat the per-vendor collection scope.
  // In exactly this state the coverage line below always renders its "N of N
  // firewalls have no collected interface data" branch, which already carries
  // the vendor sentence — and saying it twice, forty words apart, is the
  // density v2.244.0 found readers stop reading.
  no_interface_data:
    'No firewall on this fleet has collected interface data, so there is no real address to offer as '
    + 'an example. The collection gap below says which firewalls, and why.',
  no_usable_address:
    'Interface data has been collected, but no interface carries an address this tool can use as an '
    + 'endpoint — an address that does not parse, a disabled interface, and an unnumbered tunnel '
    + '(0.0.0.0) each yield none.',
  single_endpoint:
    'Only one usable interface address was found across the whole fleet, and a path needs two '
    + 'different endpoints. Collect interfaces from a second firewall, or type both ends by hand.',
};

const STARTER_REFUSAL_FALLBACK =
  'No example query could be built from this fleet’s collected interface data.';

// Verdict chip, shared by the per-hop card and the overall result. Module top
// level (never define a component inside another, per CLAUDE.md's #1 rule).
function VerdictChip({ verdict }) {
  if (verdict === 'allow' || verdict === 'deny') {
    return <Badge color={VERDICT_BADGE_COLOR[verdict]}>{VERDICT_LABEL[verdict]}</Badge>;
  }
  return <NotMeasured text={VERDICT_LABEL[verdict] || verdict || 'Unspecified'} reason={UNSPECIFIED_REASON} />;
}

// One hop card in the horizontal chain — top-level component (never define a
// component inside another, per CLAUDE.md's #1 critical rule).
function HopCard({ hop }) {
  return (
    <div
      style={{
        flex: '0 0 auto',
        minWidth: 220,
        border: '1px solid var(--border)',
        borderRadius: 'var(--radius)',
        padding: 12,
        background: 'var(--bg-primary)',
        display: 'flex',
        flexDirection: 'column',
        gap: 6,
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
        <strong style={{ fontSize: 'var(--text-sm)' }}>{hop.deviceName}</strong>
        <VerdictChip verdict={hop.verdict} />
      </div>
      <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
        {hop.matchedRule ? (
          hop.matchedRule.ruleName || hop.matchedRule.ruleIdVendor || '(unnamed rule)'
        ) : (
          <NotMeasured text="No deciding rule" reason={UNSPECIFIED_REASON} />
        )}
      </div>
      {(hop.natApplied || hop.hasCaveat) && (
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 'var(--s1)' }}>
          {hop.natApplied && (
            <Badge color="info">NAT{hop.natRuleName ? `: ${hop.natRuleName}` : ''}</Badge>
          )}
          {/* ⛔ Hueless, with the reason — see CAVEAT_REASON above. */}
          {hop.hasCaveat && <NotMeasured text="Unresolved object" reason={CAVEAT_REASON} />}
        </div>
      )}
    </div>
  );
}

// The hatched swatch FleetMap and CoverageNote both use for "SecVault has not
// looked here". Hueless by construction: a gap in OUR collection is not a
// severity of the customer's.
function GapSwatch() {
  return (
    <span
      aria-hidden="true"
      style={{
        width: 14,
        height: 8,
        flex: 'none',
        borderRadius: 'var(--radius-bar)',
        border: '1px solid var(--border)',
        background: 'var(--hatch)',
        backgroundColor: 'var(--surface-subtle)',
      }}
    />
  );
}

// ⛔ WHICH FIREWALLS HAVE NO INTERFACE DATA, AS TEXT ON THE QUERY TAB. The Fleet
// Map has always drawn these nodes hollow and dashed rather than omitting them,
// "so the map stays honest about fleet coverage gaps" — but a path query
// through such a firewall simply ENDS THERE, and the operator asking the
// question was never shown the fact. Same measurement, same definition
// (buildFleetTopologyGraph's hasInterfaceData), stated where it changes how an
// answer must be read.
//
// ⛔ WORDED AS A COLLECTION GAP, NEVER AS A FAULT OF THE FIREWALL. Only Palo
// Alto (both transports) and Fortinet over SSH implement getInterfaces(), and
// CLAUDE.md records that incompleteness as deliberate — "by design, not a bug".
// A firewall of any other vendor is uncollected because SecVault has no adapter
// method to call, which is a statement about this product.
//
// ⛔ AN UNREADABLE COUNT IS `null` AND RENDERS HUELESS, never 0. "Every firewall
// has interface data" computed from a query that failed is this codebase's
// signature bug aimed at the one line on this page that claims coverage.
function InterfaceCoverageLine({ starters }) {
  const rowStyle = {
    display: 'flex',
    alignItems: 'baseline',
    gap: 'var(--s2)',
    fontSize: 'var(--text-sm)',
    color: 'var(--text-muted)',
    margin: 0,
  };

  if (!starters || starters.ok !== true) {
    return (
      <p style={rowStyle}>
        <GapSwatch />
        <span>
          <NotMeasured text="Interface collection coverage could not be measured" />{' '}
          — SecVault could not read the interface inventory for this fleet. This is a failed read, not
          a count of zero.
        </span>
      </p>
    );
  }

  const { totalDevices, uncollectedCount, uncollectedNames, uncollectedUnnamed } = starters;

  if (!totalDevices) {
    return (
      <p style={rowStyle}>
        <GapSwatch />
        <span>
          No active firewall is in the inventory, so there is nothing for a path to cross. An empty
          inventory is not a measured absence of network paths.
        </span>
      </p>
    );
  }

  if (!uncollectedCount) {
    return (
      <p style={{ ...rowStyle, color: 'var(--text-secondary)' }}>
        <span>
          Interface data has been collected from all {totalDevices} active firewalls. That is what
          lets a hop be chosen at all; it is not a promise that the path below reaches its
          destination.
        </span>
      </p>
    );
  }

  return (
    <p style={rowStyle}>
      <GapSwatch />
      <span>
        <strong style={{ color: 'var(--text-secondary)' }}>
          {uncollectedCount} of {totalDevices} firewalls have no collected interface data
        </strong>{' '}
        — a path that would cross one of them ends there. This is a gap in what SecVault collects,
        not a fault of the firewall: interface and route collection is implemented for Palo Alto
        (both transports) and Fortinet over SSH, and no other vendor&apos;s adapter offers it yet.
        {uncollectedNames.length > 0 ? (
          <>
            {' '}
            Not collected: {uncollectedNames.join(', ')}
            {uncollectedUnnamed > 0 ? ` and ${uncollectedUnnamed} more` : ''}.
          </>
        ) : null}
      </span>
    </p>
  );
}

// ⛔ THE EXAMPLES FILL THE FORM; THEY DO NOT NAVIGATE AND THEY DO NOT
// AUTO-SUBMIT. Exactly ReportWorkspace's range presets — "a preset simply FILLS
// the two boxes, so what is sent is identical to a hand-typed range and the
// operator can see exactly what they chose". The same reason FleetMap's node
// click-through pre-fills the Source IP and never submits it.
//
// ⛔ Protocol and port are left at "Any" rather than being filled with a
// plausible 443. A port is a claim about what service runs on this fleet, and
// this read measured addresses, not services.
function StarterButtons({ examples, onPick }) {
  return (
    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--s2)' }}>
      {examples.map((ex) => {
        const label = `${ex.from.ip} → ${ex.to.ip}`;
        const origin = `${ex.from.deviceName} (${ex.from.interfaceName}) → `
          + `${ex.to.deviceName} (${ex.to.interfaceName})`;
        return (
          <button
            key={`${ex.from.ip}->${ex.to.ip}`}
            type="button"
            className="btn btn-secondary"
            style={{
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'flex-start',
              gap: 2,
              padding: '6px 10px',
              height: 'auto',
              textAlign: 'left',
            }}
            aria-label={`Fill the form with a path query from ${origin}`}
            onClick={() => onPick(ex)}
          >
            <span style={{ fontSize: 'var(--text-sm)', fontFamily: 'var(--font-mono)' }}>{label}</span>
            <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontWeight: 400 }}>
              {origin}
            </span>
          </button>
        );
      })}
    </div>
  );
}

// initialSrcIp: pre-filled Source IP, passed from the Fleet Map's node
// click-through (?srcIp=... query param, read server-side by
// app/(dashboard)/topology/page.js) — editable, never auto-submitted.
//
// starters: the server-side read in that same page — the example queries built
// from REAL device_interfaces rows, and the interface-collection coverage. May
// be null (the map view does not load it) or carry `ok: false` (the read
// failed), and both render as a stated gap rather than as an empty fleet.
export default function PathQueryTab({ initialSrcIp = '', starters = null }) {
  const [srcIp, setSrcIp] = useState(initialSrcIp);
  const [dstIp, setDstIp] = useState('');
  const [protocol, setProtocol] = useState('');
  const [port, setPort] = useState('');
  const [querying, setQuerying] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const examples = Array.isArray(starters?.examples) ? starters.examples : [];
  const starterRefusal = examples.length === 0
    ? (STARTER_REFUSALS[starters?.reason] || STARTER_REFUSAL_FALLBACK)
    : null;

  function pickExample(ex) {
    // The whole query is replaced, so what is submitted is exactly what the two
    // boxes show — a half-applied example (new source, old destination) would
    // ask a question nobody chose.
    setSrcIp(ex.from.ip);
    setDstIp(ex.to.ip);
    setProtocol('');
    setPort('');
    setError(null);
  }

  async function handleQuery(e) {
    e.preventDefault();
    if (querying) return;
    if (!srcIp.trim() || !dstIp.trim()) {
      setError('Source and destination IP are both required.');
      return;
    }
    setQuerying(true);
    setError(null);
    setResult(null);
    try {
      const res = await fetch('/api/topology/path-query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          srcIp: srcIp.trim(),
          dstIp: dstIp.trim(),
          protocol: protocol || undefined,
          port: port ? Number(port) : undefined,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || 'Path query failed');
      }
      setResult(data);
    } catch (err) {
      setError(err.message || 'Path query failed');
    } finally {
      setQuerying(false);
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* The lead is ONE line and carries the load-bearing half of claim 1. The
          form is the next thing on the page, which is the point of roadmap 89k:
          the feature used to be preceded by more qualification than feature. */}
      <p style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', margin: 0, maxWidth: '95ch' }}>
        Ask whether the rules on every managed firewall a packet would cross permit traffic from one
        address to another. The answer is a statement about the rulebase &mdash; <em>a rule permits
        this</em> &mdash; never that the traffic is reachable.
      </p>

      <Card>
        <CardBody>
          <form onSubmit={handleQuery} style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'flex-end' }}>
            <div style={{ minWidth: 160 }}>
              <label style={FIELD_LABEL_STYLE} htmlFor="topology-path-src">
                Source IP
              </label>
              <input
                id="topology-path-src"
                className="input"
                value={srcIp}
                onChange={(e) => setSrcIp(e.target.value)}
                placeholder="10.1.2.3"
              />
            </div>
            <div style={{ minWidth: 160 }}>
              <label style={FIELD_LABEL_STYLE} htmlFor="topology-path-dst">
                Destination IP
              </label>
              <input
                id="topology-path-dst"
                className="input"
                value={dstIp}
                onChange={(e) => setDstIp(e.target.value)}
                placeholder="10.5.0.10"
              />
            </div>
            <div style={{ minWidth: 120 }}>
              <label style={FIELD_LABEL_STYLE} htmlFor="topology-path-protocol">
                Protocol
              </label>
              <select
                id="topology-path-protocol"
                className="select"
                style={{ width: '100%' }}
                value={protocol}
                onChange={(e) => setProtocol(e.target.value)}
              >
                <option value="">Any</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="icmp">ICMP</option>
              </select>
            </div>
            <div style={{ minWidth: 100 }}>
              <label style={FIELD_LABEL_STYLE} htmlFor="topology-path-port">
                Port
              </label>
              <input
                id="topology-path-port"
                className="input"
                type="number"
                min="0"
                max="65535"
                value={port}
                onChange={(e) => setPort(e.target.value)}
                placeholder="443"
              />
            </div>
            <Button type="submit" disabled={querying}>
              {querying ? 'Querying…' : 'Query'}
            </Button>
          </form>

          {/* ⛔ THE EXAMPLES, OR THE NAMED REASON THERE ARE NONE — never a
              disabled control and never an invented placeholder address. */}
          <div
            style={{
              marginTop: 'var(--s4)',
              paddingTop: 'var(--s3)',
              borderTop: '1px solid var(--border-light)',
              display: 'flex',
              flexDirection: 'column',
              gap: 'var(--s2)',
            }}
          >
            {/* ⛔ The heading has to read correctly over BOTH branches. "Start
                from a real address on this fleet" promises something that is
                not there whenever the fleet supplies no pair, which is the
                shape of a control that cannot work. */}
            <h2 style={SECTION_HEADING_STYLE}>Example queries from this fleet</h2>
            {examples.length > 0 ? (
              <>
                <StarterButtons examples={examples} onPick={pickExample} />
                <p style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', margin: 0, maxWidth: '95ch' }}>
                  {/* ⛔ NAMES NO TABLE. A schema identifier in customer-facing
                      copy is the drawer-footer rule one surface over: say what
                      the figure is, not where it is stored. */}
                  Every address here is an interface address SecVault collected from one of these
                  firewalls &mdash; real addresses on this installation, not sample data. Choosing
                  one fills the form above and submits nothing; press Query to run it. Protocol and
                  port are left at <em>Any</em>, because this read measured addresses and not which
                  services run on them.
                  {/* ⛔ `maxExamples` comes FROM the server read rather than
                      being a second copy of the cap on this side. A missing
                      value makes this sentence not render, which is the safe
                      direction: an unexplained short list beats a claim that
                      the fleet is short of data. */}
                  {typeof starters?.maxExamples === 'number' && examples.length < starters.maxExamples ? (
                    <>
                      {' '}
                      {examples.length === 1 ? 'One example is' : `${examples.length} examples are`} offered
                      because that is as many distinct endpoint pairs as this fleet&apos;s collected
                      interface data supports.
                    </>
                  ) : null}
                </p>
              </>
            ) : (
              <p style={{ fontSize: 'var(--text-sm)', color: 'var(--unmeasured)', margin: 0, maxWidth: '95ch' }}>
                {starterRefusal} Nothing is substituted in its place: a made-up address would return
                &ldquo;no hops resolved&rdquo; on every fleet it was shown to and read as a broken
                feature rather than as a coverage gap.
              </p>
            )}
          </div>

          {/* ⛔ An error is not a verdict. Say that the query did not RUN, so a
              reader cannot carry away "nothing was found" from a request that
              never completed. */}
          {error && (
            <div
              style={{
                marginTop: 'var(--s3)',
                padding: 'var(--s2) var(--s3)',
                borderRadius: 'var(--radius-sm)',
                background: 'var(--tint-danger)',
                color: 'var(--tint-danger-fg)',
                fontSize: 'var(--text-sm)',
              }}
              role="alert"
            >
              <strong>The path query did not run.</strong> {error}
            </div>
          )}
        </CardBody>
      </Card>

      {/* ⛔ THE CAVEATS SIT BETWEEN THE QUESTION AND THE ANSWER, on the page
          canvas rather than in a fourth card, and OUTSIDE every <details>. They
          are read on the way to the result, which is the one place they cannot
          be scrolled past. Nothing here is conditional on a query having run or
          on the starters read having succeeded. */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
        <h2 style={SECTION_HEADING_STYLE}>What this answer does and does not say</h2>
        <ul
          style={{
            margin: 0,
            paddingLeft: 'var(--s4)',
            display: 'flex',
            flexDirection: 'column',
            gap: 'var(--s2)',
            fontSize: 'var(--text-sm)',
            lineHeight: 1.55,
            maxWidth: '95ch',
          }}
        >
          {ANSWER_CLAIMS.map((claim) => (
            <li key={claim.key}>
              <span style={CLAIM_LEAD_STYLE}>{claim.lead}</span>{' '}
              <span style={CLAIM_BODY_STYLE}>{claim.body}</span>
            </li>
          ))}
        </ul>

        <InterfaceCoverageLine starters={starters} />

        {/* ⛔ MECHANISM ONLY. Everything above is a caveat that changes how the
            verdict must be READ and so may never move in here; everything in
            here explains WHY the tool behaves as it does, which is exactly what
            Disclosure's own header reserves it for. */}
        <Disclosure summary="How the path is walked, and what SecVault collects to walk it">
          <p style={{ margin: 0 }}>
            This is the fleet-scoped sibling of the <strong>Access Path</strong> tool on each
            firewall&apos;s Rule Analysis page. That one resolves a single device&apos;s own ruleset,
            expanding its address and service objects; this one adds one layer on top — it works out
            which firewall is next and calls the same per-device evaluator unchanged at every hop, so
            the two can never disagree about a rule.
          </p>
          <p style={{ margin: 0 }}>
            Two firewalls are treated as adjacent when their collected interface addresses overlap on
            a subnet; from there the next hop is chosen by longest-prefix match against the collected
            routing table, with any matching NAT rule applied between hops. The walk stops at a deny,
            a dead-end route, a subnet shared with no known firewall, or a 25-hop cap that guards a
            routing loop — and the result names which of those happened.
          </p>
          <p style={{ margin: 0 }}>
            The interface, route and NAT data this depends on comes from three optional adapter
            methods, implemented today for <strong>Palo Alto</strong> on both its SSH and API
            transports and for <strong>Fortinet over SSH</strong>. The other vendors are not wired up
            because there is no live device to verify their real command output against, which this
            product treats as a precondition for writing a parser at all. That is a deliberate,
            documented limit rather than a defect, and the coverage line above is its measured effect
            on this particular fleet.
          </p>
        </Disclosure>
      </section>

      {/* Loading state: the result panel is replaced, not left showing a stale
          answer next to a spinning button. */}
      {querying && (
        <Card>
          <CardBody>
            <p style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', margin: 0 }}>
              Walking the path across every managed firewall the traffic might cross…
            </p>
          </CardBody>
        </Card>
      )}

      {result && !querying && (
        <Card>
          <CardBody>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span style={{ fontSize: 'var(--text-xs)', textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--text-muted)' }}>
                  Overall verdict
                </span>
                <VerdictChip verdict={result.finalVerdict} />
              </div>

              {result.note && (
                <p style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', margin: 0 }}>{result.note}</p>
              )}

              {Array.isArray(result.hops) && result.hops.length > 0 ? (
                <div style={{ overflowX: 'auto' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '4px 2px' }}>
                    {result.hops.map((hop, i) => (
                      <div key={hop.deviceId || i} style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                        {i > 0 && (
                          <span style={{ color: 'var(--text-muted)', fontSize: 'var(--text-lg)' }}>&rarr;</span>
                        )}
                        <HopCard hop={hop} />
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                // ⛔ Zero hops is a COVERAGE result, not a network result. The
                // verdict above already renders hueless for `unspecified`; this
                // says why, so nobody reads an empty chain as "nothing is in
                // the way".
                <p style={{ fontSize: 'var(--text-sm)', color: 'var(--unmeasured)', margin: 0 }}>
                  No hops resolved — neither the source nor the destination address landed on a device this
                  tool has routing/interface data for (collected today for Palo Alto and Fortinet only). SecVault
                  did not evaluate a single rule for this traffic; this says nothing about whether it is allowed.
                </p>
              )}
            </div>
          </CardBody>
        </Card>
      )}
    </div>
  );
}
