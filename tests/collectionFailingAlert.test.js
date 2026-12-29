// tests/collectionFailingAlert.test.js
//
// ⛔ A LONG COLLECTION FAILURE COULD NOT REACH ANY CHANNEL, AND NOT BECAUSE
// NONE WAS CONFIGURED.
//
// Measured on production 2026-12-29: `notification_dispatch_log` held ZERO rows,
// ever, for all eight alert types. But the channel count was never the reason.
// A collection failure's only route was `work_act_now`, which filters
// `bandFor(it) === 'act_now'`; `gatherCollectionGaps` hardcodes
// `evidence: 'unmeasured'`; and `workQueue.js:85` is unconditional:
//
//     if (evidence === 'unmeasured') return 'verify';
//
// So it was STRUCTURALLY incapable of notifying, at any duration, on any fleet,
// with every channel subscribed to every type. That rule is CORRECT and is not
// weakened here — `collection_gap` still says "we cannot see this firewall, so
// its posture is unknown". This alert makes a different, MEASURED claim about
// SecVault's own reach: it failed N consecutive times since a known date.
//
// And escalation: `gatherCollectionGaps` emits a flat severity whose only
// time-dependent part is the title wording at a single 7-day boundary, so day 8
// and day 146 rendered byte-identically.

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { ALERT_TYPES, OPEN_ITEM_FETCHERS } = require('../lib/engines/notificationDispatch');

const NOW = new Date('2026-12-29T15:00:00+07:00');
const DAY = 86400000;
const DEV = '11111111-1111-1111-1111-111111111111';

// A stub pool that answers the two reads the gatherer makes: getFailureSpans'
// aggregate and the active-device list.
function stubPool({ spans = [], devices = [] } = {}) {
  return {
    async query(sql) {
      if (/device_connectivity_history/.test(sql)) return { rows: spans };
      if (/FROM devices/.test(sql)) return { rows: devices };
      return { rows: [] };
    },
  };
}

const span = (over = {}) => ({
  device_id: DEV,
  source: 'collect',
  last_ok_at: null,
  first_failure_at: new Date(NOW.getTime() - 146 * DAY),
  failures_since: 921,
  last_error: 'SSH connection error: Timed out while waiting for handshake',
  last_error_class: 'timeout_unknown_phase',
  last_tcp_connected: null,
  ...over,
});

const device = (over = {}) => ({ id: DEV, name: 'FW-UNDER-TEST', mgmt_method: 'ssh', ...over });

const fetch = (opts) => OPEN_ITEM_FETCHERS.collection_failing(stubPool(opts), NOW);

// ── the type exists and is wired ─────────────────────────────────────────

test('⛔ collection_failing is a registered, dispatchable alert type', () => {
  assert.ok(ALERT_TYPES.includes('collection_failing'), 'must be in ALERT_TYPES');
  assert.equal(
    typeof OPEN_ITEM_FETCHERS.collection_failing,
    'function',
    'and must have a fetcher — a type with no fetcher silently never fires'
  );
});

// ── the production case ──────────────────────────────────────────────────

test('⛔ a 146-day failure raises an alert naming the date and the count', async () => {
  const items = await fetch({ spans: [span()], devices: [device()] });

  assert.equal(items.length, 1);
  const it = items[0];
  assert.match(it.summary, /921 consecutive failed attempts/);
  assert.match(it.summary, /since 20\d\d-\d\d-\d\d/, 'must name the date it started');
  assert.match(it.summary, /timeout_unknown_phase/, 'must name the classified cause');
  // ⛔ It must say what the stale findings now mean — the whole operator point.
  assert.match(it.summary, /describe how it was configured then/i);
  assert.equal(it.deviceId, DEV);
});

test('⛔ severity ESCALATES with duration — day 8 and day 146 must differ', async () => {
  const eight = await fetch({
    spans: [span({ first_failure_at: new Date(NOW.getTime() - 8 * DAY), failures_since: 8 })],
    devices: [device()],
  });
  const long = await fetch({ spans: [span()], devices: [device()] });

  assert.equal(eight.length, 1);
  assert.equal(long.length, 1);
  assert.equal(eight[0].severe, false, '8 days is not yet severe');
  assert.equal(long[0].severe, true, '146 days is');
  assert.notEqual(
    eight[0].title,
    long[0].title,
    'the titles must differ — a flat alert is what this replaces'
  );
});

test('⛔ the NATURAL KEY carries no date and no count', async () => {
  // The dispatcher reconciles on this key: a key containing the failure count
  // would resolve and re-raise the alert on EVERY cycle, which is the churn
  // CLAUDE.md records from v2.228.10's moving window boundary.
  const a = await fetch({ spans: [span({ failures_since: 921 })], devices: [device()] });
  const b = await fetch({
    spans: [span({ failures_since: 922, last_error_class: 'tcp_refused' })],
    devices: [device()],
  });

  assert.equal(a[0].naturalKey, b[0].naturalKey, 'identity must survive a changed count');
  assert.ok(!/921|922/.test(a[0].naturalKey), 'no count in the key');
  assert.ok(!/20\d\d-\d\d-\d\d/.test(a[0].naturalKey), 'no date in the key');
});

// ── what must NOT alert ──────────────────────────────────────────────────

test('⛔ a short failure does not page anybody', async () => {
  for (const days of [0, 1, 3, 6]) {
    const items = await fetch({
      spans: [span({ first_failure_at: new Date(NOW.getTime() - days * DAY), failures_since: days })],
      devices: [device()],
    });
    assert.equal(items.length, 0, `${days} days must not alert — a missed nightly pull is not news`);
  }
});

test('⛔ a MONITORING-ONLY firewall is never failing', async () => {
  // Nothing was ever going to dial it; collectAndStore returns early. CLAUDE.md
  // records a log-only device reading "Failing — 0% succeeding" 20 minutes after
  // being created, which is the outcome the skip exists to prevent.
  const items = await fetch({
    spans: [span()],
    devices: [device({ mgmt_method: 'syslog' })],
  });
  assert.equal(items.length, 0);
});

test('⛔ a source other than collect is ignored', async () => {
  // A firewall whose metrics poll fails and whose collect works is not failing
  // to collect. CLAUDE.md records OKF(F2) reporting "collect 0/14" while its
  // collect had just succeeded, from exactly this conflation.
  for (const source of ['metrics', 'vpn', 'test']) {
    const items = await fetch({ spans: [span({ source })], devices: [device()] });
    assert.equal(items.length, 0, `source=${source} must not raise a COLLECTION alert`);
  }
});

test('nothing has failed since the last success → no alert', async () => {
  const items = await fetch({
    spans: [span({ first_failure_at: null, failures_since: 0, last_ok_at: NOW })],
    devices: [device()],
  });
  assert.equal(items.length, 0);
});

test('a span for a device that is not active is dropped', async () => {
  const items = await fetch({ spans: [span()], devices: [] });
  assert.equal(items.length, 0, 'no device row means nothing to name');
});

// ── the tri-states ───────────────────────────────────────────────────────

test('⛔ an unclassified failure says so, rather than reporting "unknown"', async () => {
  // NULL error_class means NOT CLASSIFIED — true of all 33,801 rows written
  // before v2.244.26 — which is a different fact from classified-as-unknown.
  const items = await fetch({
    spans: [span({ last_error_class: null })],
    devices: [device()],
  });
  assert.match(items[0].summary, /predate error classification/i);
  assert.ok(!/classified as unknown/i.test(items[0].summary));
});

test('⛔ tcp_connected is tri-state and NULL claims nothing about the network', async () => {
  const unknown = await fetch({ spans: [span({ last_tcp_connected: null })], devices: [device()] });
  assert.ok(
    !/reachable on the network|Nothing answered/.test(unknown[0].summary),
    'a null must make no claim either way'
  );

  const connected = await fetch({
    spans: [span({ last_tcp_connected: true, last_error_class: 'ssh_auth' })],
    devices: [device()],
  });
  assert.match(connected[0].summary, /was reachable on the network/);

  const notConnected = await fetch({
    spans: [span({ last_tcp_connected: false, last_error_class: 'tcp_refused' })],
    devices: [device()],
  });
  assert.match(notConnected[0].summary, /Nothing answered/);
});

test('an unparseable first_failure_at is skipped, never dated', async () => {
  const items = await fetch({
    spans: [span({ first_failure_at: 'not-a-date' })],
    devices: [device()],
  });
  assert.equal(items.length, 0, 'no usable date means no alert, not an invented one');
});
