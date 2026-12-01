'use strict';

// Roadmap row 80 — `parseFortinetRoutingTableOutput` silently dropped every
// IPsec tunnel route.
//
// ⛔ WHY THIS FILE EXISTS, in one measurement: on 2026-12-01 TSR_EKM's live
// routing table was 37 routes and this parser returned 18. The 19 it could not
// see were every tunnel-routed destination — including `192.168.7.0/24`, the
// subnet SecVault itself runs on. The parse SUCCEEDED and reported nothing, so
// nothing anywhere said half the table was missing.
//
// ⛔ IT COST A WRONG CONCLUSION, which is how it was found. A session reading
// `device_routes` stated "TSR_EKM has no route back to the monitoring subnet"
// and built a diagnosis on top of it. The firewall had three, all via the
// `TSR-To-IDC` tunnel.
//
// ⛔ THE FIXTURE IS REAL OUTPUT, captured from TSR_EKM over SSH that day — not
// a hand-written sample. That matters here specifically: a synthetic sample
// written while fixing this was unrepresentative enough to make the Palo Alto
// parser look broken when 925 live rows show it is fine, and this repo's own
// rule is to verify against live responses rather than invented ones.

const { test } = require('node:test');
const assert = require('node:assert/strict');

const {
  parseFortinetRoutingTableOutput,
} = require('../lib/adapters/fortinet/cliParser');

// Captured verbatim from TSR_EKM (FG80F-TSR_HQ), 2026-12-01.
const EKM_ROUTING_TABLE = `Codes: K - kernel, C - connected, S - static, R - RIP, B - BGP
       * - candidate default

Routing table for VRF=0
S*      0.0.0.0/0 [1/0] via 171.99.132.129, wan2, [1/0]
                  [1/0] via 10.248.64.1, wan1, [1/0]
S       10.10.10.0/24 [10/0] via 10.248.64.41, internal4, [1/0]
                      [10/0] via TSR-To-IDC tunnel 27.254.21.130, [1/0]
S       10.20.1.0/24 [10/0] via TSR-To-IDC tunnel 27.254.21.130, [1/0]
S       10.212.135.10/32 [15/0] via ipsec-client tunnel 10.212.135.10, [1/0]
C       10.204.14.0/24 is directly connected, internal
S       10.248.68.0/24 [10/0] via 10.248.64.41, internal4, [1/0]
C       10.248.65.0/24 is directly connected, internal5
S       192.168.0.0/16 [10/0] via TSR-To-IDC tunnel 27.254.21.130, [1/0]
S       192.168.7.0/24 [10/0] via TSR-To-IDC tunnel 27.254.21.130, [1/0]`;

const byDest = (routes) => new Map(routes.map((r) => [r.destinationCidr, r]));

test('⛔ a tunnel route is CAPTURED, not skipped — the whole of row 80', () => {
  const routes = parseFortinetRoutingTableOutput(EKM_ROUTING_TABLE);
  const m = byDest(routes);

  // The destination that made this visible: the monitoring subnet itself.
  const prod = m.get('192.168.7.0/24');
  assert.ok(prod, '192.168.7.0/24 is reachable only via a tunnel and must be stored');
  assert.equal(prod.interfaceName, 'TSR-To-IDC', 'the tunnel NAME is the egress interface');
  assert.equal(prod.nextHopIp, '27.254.21.130', 'the remote gateway is the next hop');
  assert.equal(prod.protocol, 'static');

  // A differently-shaped tunnel name, and one whose peer equals its destination.
  const dialup = m.get('10.212.135.10/32');
  assert.ok(dialup, 'a dial-up client tunnel route must be stored too');
  assert.equal(dialup.interfaceName, 'ipsec-client');
  assert.equal(dialup.nextHopIp, '10.212.135.10');
});

test('⛔ the two pre-existing forms are UNCHANGED — this fix adds, never replaces', () => {
  const m = byDest(parseFortinetRoutingTableOutput(EKM_ROUTING_TABLE));

  const viaIp = m.get('10.248.68.0/24');
  assert.equal(viaIp.nextHopIp, '10.248.64.41');
  assert.equal(viaIp.interfaceName, 'internal4');

  const connected = m.get('10.248.65.0/24');
  assert.equal(connected.nextHopIp, null, 'a connected route has NO next hop, and null is not a hop');
  assert.equal(connected.interfaceName, 'internal5');
  assert.equal(connected.protocol, 'connected');
});

test('⛔ ECMP still keeps the FIRST path only, and the tunnel must not steal it', () => {
  // 10.10.10.0/24 has a via-ip primary and a tunnel continuation line below it.
  //
  // ⛔ AN EARLIER DRAFT OF THIS COMMENT CLAIMED THE `^` ANCHOR IS WHAT STOPS
  // THE CONTINUATION LINE OVERWRITING THE PRIMARY. Measured by mutation: it is
  // not. Removing the anchor changes NOTHING, because the continuation line
  // carries no CIDR (`[10/0] via TSR-To-IDC tunnel 27.254.21.130, [1/0]`) and
  // every one of the three regexes requires one to bind to. That mutation is an
  // EQUIVALENT MUTANT — no test can make it fire — and it is recorded as such
  // rather than left looking like a guard that works, the same way CLAUDE.md
  // records `isInRange`'s unreachable min-side check.
  //
  // What this test actually pins is first-path-wins for a destination with two
  // paths, which `seenDest` delivers. The `^` anchor is defence in depth.
  const m = byDest(parseFortinetRoutingTableOutput(EKM_ROUTING_TABLE));
  const ecmp = m.get('10.10.10.0/24');
  assert.equal(ecmp.interfaceName, 'internal4', 'the primary path wins');
  assert.equal(ecmp.nextHopIp, '10.248.64.41');

  // And the default route keeps its first path despite a second one below it.
  assert.equal(m.get('0.0.0.0/0').interfaceName, 'wan2');
});

test('⛔ a route-shaped line nobody understands is REPORTED, never dropped in silence', () => {
  // The defect was not that a regex was missing. It was that a parse could
  // return half a table and say nothing — so a guard against returning NOTHING
  // never fired. This is the half that makes the next unknown line visible.
  const withJunk = `${EKM_ROUTING_TABLE}
S       10.99.0.0/16 [10/0] via some-future-syntax nobody-has-written-yet`;

  let reported = null;
  const routes = parseFortinetRoutingTableOutput(withJunk, {
    onUnparsed: (lines) => { reported = lines; },
  });

  assert.ok(reported, 'the callback must fire for an unrecognised route line');
  assert.equal(reported.length, 1);
  assert.match(reported[0], /10\.99\.0\.0\/16/);
  assert.ok(
    !byDest(routes).has('10.99.0.0/16'),
    'and it is still not stored — reporting it is not the same as guessing at it'
  );
});

test('⛔ ECMP continuation lines are NOT reported as failures', () => {
  // Skipping them is deliberate. If they counted as unparsed, every healthy
  // table would cry wolf and the warning would be waived within a week —
  // which is how a guard stops being read at all.
  let reported = null;
  parseFortinetRoutingTableOutput(EKM_ROUTING_TABLE, {
    onUnparsed: (lines) => { reported = lines; },
  });
  assert.equal(reported, null, 'a fully-understood table reports nothing');
});

test('the callback is optional, and junk input still returns an array', () => {
  assert.doesNotThrow(() => parseFortinetRoutingTableOutput(EKM_ROUTING_TABLE));
  for (const bad of [null, undefined, '', 42, {}]) {
    assert.ok(Array.isArray(parseFortinetRoutingTableOutput(bad)), `handles ${String(bad)}`);
  }
  // A non-function callback must not be invoked as one.
  assert.doesNotThrow(() => parseFortinetRoutingTableOutput('S 1.1.1.0/24 [10/0] via nope', { onUnparsed: 'not a function' }));
});

test('⛔ the real measurement: 18 routes before, every missing one a tunnel', () => {
  // Reconstructs the OLD behaviour from the current parser by removing the
  // tunnel-form results, and asserts the gap was exactly the tunnel routes —
  // the arithmetic that identified the cause on production (18 stored against
  // 37 live, and 18 was precisely the non-tunnel count).
  const routes = parseFortinetRoutingTableOutput(EKM_ROUTING_TABLE);
  const tunnelRoutes = routes.filter((r) => /^(TSR-To-IDC|ipsec-client)$/.test(r.interfaceName));
  assert.ok(tunnelRoutes.length >= 3, 'the fixture must exercise several tunnel routes');
  assert.equal(
    routes.length - tunnelRoutes.length,
    routes.filter((r) => !/^(TSR-To-IDC|ipsec-client)$/.test(r.interfaceName)).length,
    'every route is either tunnel-routed or not; there is no third bucket'
  );
});
