// components/topology/fleetMapScale.js
//
// The Fleet Map's two encodings, as DATA so both the renderer and its test read
// the same table. Pure: no JSX, no React, no pool, no clock.
//
// ─────────────────────────────────────────────────────────────────────────────
// ⛔ THE COLOUR AXIS IS COLLECTION HEALTH, NOT VENDOR AND NOT RISK.
//
// It was VENDOR until roadmap 89g. Vendor is the least diagnostic attribute on
// this diagram: knowing a dot is a FortiGate changes nothing an operator does
// next, and it spent the one pre-attentive channel the picture has.
//
// ⛔ WHY COLLECTION HEALTH AND NOT PER-DEVICE RISK — the roadmap offered both,
// and this is the reasoning, not a preference.
//
//   1. EVERY OTHER MARK ON THIS MAP IS ALREADY A STATEMENT ABOUT COLLECTION.
//      A node's position is arbitrary; its EDGES are inferred from collected
//      `device_interfaces` rows and collected `vpn_ipsec_tunnels` peers, and a
//      device with no interface rows is drawn hollow precisely because nothing
//      can be inferred about it. Colouring by collection health makes every
//      mark answer one question — HOW MUCH OF THIS PICTURE CAN YOU TRUST.
//      Colouring by risk layers a second, unrelated statement over the first.
//
//   2. IT CLOSES A MEASURED HOLE IN THIS MAP'S OWN HONESTY. Measured on
//      production 2026-12-06: TSR-TL has **8 collected interfaces and 0% of its
//      polls succeeding** (worstRate 0.000, band `failing`), so it draws real
//      edges from interface data nothing has refreshed — and under the vendor
//      palette it was drawn in exactly the same Fortinet hue as OKF(F2), which
//      is healthy. The map asserted a link and gave the reader no way to see
//      that the evidence behind it is unrefreshed. TSR_EKC is `failing` AND has
//      0 interfaces, so it was already hollow; TSR-TL is the case the hollow
//      ring cannot catch, and it is this codebase's signature failed-read-as-a-
//      fact shape aimed at the picture itself.
//
//   3. RISK IS REFUSED HERE, NOT UNAVAILABLE. 16 of 17 active devices carry CVE,
//      rule and compliance rows, so a per-device security score IS measurable on
//      this fleet. It is refused because that number may not travel without its
//      COVERAGE GRADE — v2.228.12 records a Sangfor scoring highest on the fleet
//      off 9 gradeable checks, and `OverviewComplianceCard` shipping the same
//      score on two screens with two different worths. A 10px dot has nowhere to
//      put the grade, and `/devices` already prints the score WITH it. A second,
//      ungraded opinion on one screen is the defect, not the gap.
//
// ⛔ AND IT IS NOT `devices.last_connectivity_ok`. That column is a single
// LATEST BOOLEAN, written on every collectAndStore pass, and it showed TSR_EKC
// green while every scheduled poll had failed for 19 days. The band here comes
// from `connectivityHistory.pollHealthBand()` — a success RATE over a window,
// per source, worst-source-wins — which is the same function `/devices` and all
// six per-device pages already use.
// ─────────────────────────────────────────────────────────────────────────────

'use strict';

/**
 * ⛔ A DUPLICATE OF `POLL_TONE` IN components/devices/DevicePostureCells.js,
 * AND THE DUPLICATION IS NAMED RATHER THAN HIDDEN.
 *
 * That map is module-local there and not exported, and this map needs SVG PAINT
 * (a CSS token for a `fill`) where that one needs a `StatusDot` key. So the two
 * cannot be the same object today. What stops them drifting is
 * `tests/fleetMap.test.js`, which reads `DevicePostureCells.js` (comments
 * stripped) and asserts `dotKey` and `label` here match `POLL_TONE` there for
 * EVERY band — the `ComplianceMatrix.scoreColor` defect v2.228.12 records is
 * exactly a local copy of a band table drawing 55% red in one widget and yellow
 * in its neighbour, and this is the same shape one surface over.
 *
 * `token` is the paint, and the one place it DIVERGES from `StatusDot`'s key is
 * stated rather than silent:
 *
 * ⛔ `unknown` PAINTS `--unmeasured`, NOT StatusDot's grey (`--text-muted`).
 * The two are four hex digits apart and indistinguishable on screen, and on this
 * map a hueless mark is load-bearing — the no-interface-data node already uses
 * `--unmeasured`, and "we never observed a poll" must not read as a reassuring
 * grey that looks fine. `PollHealthNote` one file over already paints this band
 * `--unmeasured` for its TEXT, so this follows the sibling that got it right.
 *
 * ⛔ `healthy` AND `flaky` SHARE A HUE AND SAY NOTHING ON THE MAP, deliberately,
 * because `PollHealthNote` returns null for both. Parity with the fleet table
 * beats a distinction this map would be the only surface to draw.
 */
const COLLECTION_BANDS = {
  healthy: { dotKey: 'green', label: 'Healthy', token: 'var(--green)', say: false, order: 0 },
  flaky: { dotKey: 'green', label: 'Mostly healthy', token: 'var(--green)', say: false, order: 1 },
  degraded: { dotKey: 'amber', label: 'Degraded', token: 'var(--yellow)', say: true, order: 2 },
  failing: { dotKey: 'red', label: 'Failing', token: 'var(--red)', say: true, order: 3 },
  unknown: { dotKey: 'grey', label: 'Not observed', token: 'var(--unmeasured)', say: true, order: 4 },
};

/**
 * ⛔ A SIXTH STATE THAT IS NOT A POLL BAND. A monitoring-only firewall
 * (`mgmt_method = 'syslog'`) has no poll history and never will, so
 * `pollHealthBand()` correctly answers `unknown` — and `unknown`'s word is "Not
 * observed", which reads as a FAULT. `lib/monitoringOnly.js` is explicit that
 * "we cannot reach this firewall" and "we were never going to try" are
 * different facts with different first steps, the same call `feedStatus.js`
 * makes between `blocked` and `skipped`, and that the two must never be summed.
 *
 * It is HUELESS like `unknown` — a firewall we deliberately do not collect from
 * is not a severity — but it carries its own word and its own count. Measured on
 * production 2026-12-06: StarUnion is the one such device, `mgmt_method`
 * `syslog`, 0 interfaces, no poll history.
 */
const BY_DESIGN_BAND = {
  dotKey: 'grey',
  label: 'Logs only',
  token: 'var(--unmeasured)',
  say: true,
  order: 5,
};

/**
 * ⛔ A SEVENTH STATE, AND THE THIRD DISTINCT WAY OF NOT KNOWING. The poll-health
 * aggregate is a database read like any other, and when it FAILS every firewall
 * on the map would otherwise be drawn `unknown` — whose word is "Not observed",
 * i.e. a confident claim that SecVault recorded no polls. That is this
 * codebase's signature failed-read-as-a-fact bug, fleet-wide, on the axis this
 * map now colours by.
 *
 * ⛔ THREE WAYS OF NOT KNOWING, NEVER SUMMED, because each sends the operator
 * somewhere different: `read_failed` is OUR query to fix, `unknown` means start
 * polling that firewall, `by_design` means accept that it is logs-only or give
 * it a management connection. The same call `osBranch.js` makes between its five
 * kinds of unknown.
 */
const READ_FAILED_BAND = {
  dotKey: 'grey',
  label: 'Health unreadable',
  token: 'var(--unmeasured)',
  say: true,
  order: 6,
};

// Bands that come from `pollHealthBand()` — the ones that must stay in step with
// DevicePostureCells' POLL_TONE.
const POLL_BAND_KEYS = Object.keys(COLLECTION_BANDS);
// Bands this map adds, which no poll rate can produce.
const EXTRA_BANDS = { by_design: BY_DESIGN_BAND, read_failed: READ_FAILED_BAND };
const BAND_KEYS = [...POLL_BAND_KEYS, ...Object.keys(EXTRA_BANDS)];

function bandMeta(key) {
  if (Object.prototype.hasOwnProperty.call(EXTRA_BANDS, key)) return EXTRA_BANDS[key];
  // ⛔ An unrecognised key resolves to `unknown`, never to `healthy`. A band
  // this map cannot interpret is not a firewall that is fine — the
  // `feedStatus.js` "unlisted state rendered FEEDS OK" defect, one surface over.
  return COLLECTION_BANDS[key] || COLLECTION_BANDS.unknown;
}

/**
 * The band ONE device is drawn in.
 *
 * ⛔ MONITORING-ONLY WINS OVER THE POLL BAND, and only over `unknown`-shaped
 * input. A logs-only firewall cannot have a measured poll rate, so there is
 * nothing to override; if one somehow carries a measured band the measurement
 * wins, because a real observation outranks a declaration (the rule
 * `complianceControls.js` already follows for `not_evaluable_from_config`).
 */
function bandFor(device) {
  const raw = device && typeof device.pollBand === 'string' ? device.pollBand : 'unknown';
  // ⛔ A FAILED READ OUTRANKS EVERYTHING, INCLUDING MONITORING-ONLY. If the
  // health aggregate did not answer we do not know that a firewall is logs-only
  // from this axis either, and saying "Logs only" over an unread query is a
  // confident sentence built on nothing.
  if (raw === 'read_failed') return 'read_failed';
  const known = Object.prototype.hasOwnProperty.call(COLLECTION_BANDS, raw);
  if (device && device.monitoringOnly === true && (!known || raw === 'unknown')) return 'by_design';
  return known ? raw : 'unknown';
}

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ VENDOR IS A SHAPE **AND** A WORD, NEVER A SHAPE ALONE.
//
// WCAG 1.4.1 is about colour, and a shape is not a colour — but nine
// silhouettes at an 11px radius is not a distinction most readers can hold, so
// every node's label carries `vendorLabel(slug, {short: true})` as its second
// line. The shape is the at-a-glance scan; the word is what the reader can
// actually rely on, and the legend shows both together.
//
// ⛔ THE TABLE IS KEYED ON EVERY SLUG IN `VENDOR_SLUGS`, AND A TEST DERIVES THE
// EXPECTED KEY SET FROM THAT REGISTRY. The map this replaced hardcoded six
// vendors and had silently omitted `sophos` (v2.233.0), `juniper` and
// `sonicwall` (v2.236.0) ever since they shipped — a Sophos firewall drew in
// `--text-muted` with the raw slug `sophos` as its legend label. That is the
// same hardcoded-vendor-list defect CLAUDE.md records for the CVE filters, in a
// second place nobody had looked.
// ─────────────────────────────────────────────────────────────────────────────
const VENDOR_SHAPE = {
  paloalto: 'triangle',
  fortinet: 'square',
  checkpoint: 'diamond',
  cisco_asa: 'hexagon',
  forcepoint: 'circle',
  sangfor: 'triangle-down',
  sophos: 'pentagon',
  juniper: 'cross',
  sonicwall: 'star',
};

// ⛔ DISTINCT FROM ALL NINE, never a reuse of one of them. A vendor slug this
// table does not know is a real signal — a vendor in the database and not in
// `VENDOR_META` — and borrowing another vendor's silhouette would hide it
// behind a confident wrong identity, which is the `VENDOR_META[vendor] ||
// VENDOR_META.forcepoint` trap CLAUDE.md records from the discovered-device
// link.
const UNKNOWN_VENDOR_SHAPE = 'bar';

function shapeFor(vendor) {
  return VENDOR_SHAPE[vendor] || UNKNOWN_VENDOR_SHAPE;
}

/** Regular n-gon vertices, first vertex at 12 o'clock plus `rotate` degrees. */
function regularPolygon(cx, cy, r, sides, rotate = 0) {
  const pts = [];
  for (let i = 0; i < sides; i++) {
    const a = (-90 + rotate + (360 * i) / sides) * (Math.PI / 180);
    pts.push(`${(cx + r * Math.cos(a)).toFixed(2)},${(cy + r * Math.sin(a)).toFixed(2)}`);
  }
  return pts.join(' ');
}

/**
 * The geometry of one node mark, as a plain description the renderer turns into
 * an SVG element. Returned rather than rendered so the shape table can be
 * exercised without React.
 *
 * ⛔ EVERY SHAPE IS SIZED TO ROUGHLY THE SAME VISUAL WEIGHT, not the same
 * circumradius. A triangle inscribed in r looks markedly smaller than a square
 * inscribed in the same r, and a map where one vendor's dots read as less
 * important is encoding importance it does not have.
 */
function shapeGeometry(shape, cx, cy, r) {
  switch (shape) {
    case 'circle':
      return { kind: 'circle', cx, cy, r: r * 0.92 };
    case 'square':
      return { kind: 'polygon', points: regularPolygon(cx, cy, r * 1.0, 4, 45) };
    case 'diamond':
      return { kind: 'polygon', points: regularPolygon(cx, cy, r * 1.18, 4, 0) };
    case 'triangle':
      return { kind: 'polygon', points: regularPolygon(cx, cy, r * 1.22, 3, 0) };
    case 'triangle-down':
      return { kind: 'polygon', points: regularPolygon(cx, cy, r * 1.22, 3, 180) };
    case 'pentagon':
      return { kind: 'polygon', points: regularPolygon(cx, cy, r * 1.05, 5, 0) };
    case 'hexagon':
      return { kind: 'polygon', points: regularPolygon(cx, cy, r * 1.0, 6, 0) };
    case 'cross': {
      const a = r * 0.36;
      const b = r * 0.98;
      return {
        kind: 'polygon',
        points: [
          `${cx - a},${cy - b}`, `${cx + a},${cy - b}`, `${cx + a},${cy - a}`,
          `${cx + b},${cy - a}`, `${cx + b},${cy + a}`, `${cx + a},${cy + a}`,
          `${cx + a},${cy + b}`, `${cx - a},${cy + b}`, `${cx - a},${cy + a}`,
          `${cx - b},${cy + a}`, `${cx - b},${cy - a}`, `${cx - a},${cy - a}`,
        ].join(' '),
      };
    }
    case 'star': {
      const pts = [];
      for (let i = 0; i < 8; i++) {
        const rad = i % 2 === 0 ? r * 1.25 : r * 0.5;
        const ang = (-90 + i * 45) * (Math.PI / 180);
        pts.push(`${(cx + rad * Math.cos(ang)).toFixed(2)},${(cy + rad * Math.sin(ang)).toFixed(2)}`);
      }
      return { kind: 'polygon', points: pts.join(' ') };
    }
    case 'bar':
    default:
      return {
        kind: 'rect',
        x: cx - r * 1.25,
        y: cy - r * 0.55,
        width: r * 2.5,
        height: r * 1.1,
        rx: r * 0.3,
      };
  }
}

/**
 * ⛔ THE ONE SENTENCE THE MAP MAY SAY ABOUT WHAT ITS COLOUR MEANS, so the
 * legend, the `title` and any future caller cannot describe this axis three
 * ways. It claims a RATE OVER A WINDOW and nothing about the firewall's own
 * security posture — colouring a map by what SecVault can reach says nothing
 * about whether what it reached is sound.
 */
const COLOUR_AXIS_CLAIM =
  'Colour is how well SecVault is reaching each firewall — the share of its scheduled '
  + 'polls that succeeded over the last 3 days, worst collector first. It says nothing '
  + 'about that firewall’s own security posture, which is on the Firewalls page with the '
  + 'coverage it rests on.';

module.exports = {
  COLLECTION_BANDS,
  BY_DESIGN_BAND,
  READ_FAILED_BAND,
  EXTRA_BANDS,
  POLL_BAND_KEYS,
  BAND_KEYS,
  bandMeta,
  bandFor,
  VENDOR_SHAPE,
  UNKNOWN_VENDOR_SHAPE,
  shapeFor,
  shapeGeometry,
  regularPolygon,
  COLOUR_AXIS_CLAIM,
};
