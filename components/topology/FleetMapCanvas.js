'use client';

// components/topology/FleetMapCanvas.js — the interactive half of the Fleet Map.
//
// ⛔ CLIENT, BECAUSE ZOOM, PAN AND SEARCH ARE STATE. `FleetMap.js` stays a
// server component and keeps every database read; this file receives PLAIN DATA
// ONLY — arrays of strings, numbers and booleans, with every `title` sentence
// already composed into a string on the server. CLAUDE.md records v2.120.0:
// a FUNCTION passed from a server component to a client one shipped `/reports`
// BLANK past 2,399 passing tests and a clean build, and a production build
// withholds the reason. So the shape table, the band table and the geometry are
// IMPORTED HERE rather than threaded in as props.
//
// ⛔ STILL HAND-ROLLED SVG. `recharts` renders a 127-byte empty wrapper on the
// server with no `<svg>` and not one datum, this page is `force-dynamic`, and
// this repo has no diagramming library. Nothing here needs one: the layout is a
// circle and the marks are polygons.
//
// ⛔ NO WHEEL ZOOM, DELIBERATELY. React attaches `onWheel` passively, so
// `preventDefault()` is unreliable and a wheel handler that cannot cancel the
// event hijacks the page scroll instead of zooming. The zoom affordances are
// real <button>s plus keyboard keys, which is also the only form a keyboard or
// touch user can reach — a wheel-only zoom is a mouse-only control (WCAG 2.1.1),
// the same defect `NotificationBell`'s <div onClick> rows were.

import { useCallback, useMemo, useRef, useState } from 'react';
import Card, { CardBody } from '../ui/Card';
import {
  CENTER_X,
  CENTER_Y,
  NODE_R,
  IDENTITY_VIEW,
  layoutNodes,
  placeLabels,
  clampPan,
  zoomTo,
  searchVerdict,
  MIN_SCALE,
  MAX_SCALE,
} from './fleetMapLayout';
import {
  BAND_KEYS,
  bandMeta,
  shapeFor,
  shapeGeometry,
  COLOUR_AXIS_CLAIM,
} from './fleetMapScale';

const ZOOM_STEP = 1.35;
const PAN_STEP = 60;
const DIM = 0.16;

// One hatch paint server per band. ⛔ An SVG `fill` cannot take a CSS
// `repeating-linear-gradient` — `--hatch` is unusable as a shape fill — so the
// not-measured treatment is a real `<pattern>`, in the BAND'S OWN HUE. That is
// what lets one node carry two facts at once: WHAT SecVault can reach (the hue)
// and that it holds no interface rows for this firewall, so no line to or from
// it can be inferred (the hatch plus the dashed ring).
function HatchDefs() {
  return (
    <defs>
      {BAND_KEYS.map((key) => (
        <pattern
          key={key}
          id={`fm-hatch-${key}`}
          width={5}
          height={5}
          patternTransform="rotate(45)"
          patternUnits="userSpaceOnUse"
        >
          <rect width={5} height={5} fill="var(--bg-card)" />
          <line x1={0} y1={0} x2={0} y2={5} stroke={bandMeta(key).token} strokeWidth={2.2} />
        </pattern>
      ))}
    </defs>
  );
}

function Shape({ geom, fill, stroke, dashed, opacity, strokeWidth = 1.6, children = null }) {
  const common = { fill, stroke, strokeWidth, opacity, strokeDasharray: dashed ? '3 3' : undefined };
  if (geom.kind === 'circle') {
    return <circle cx={geom.cx} cy={geom.cy} r={geom.r} {...common}>{children}</circle>;
  }
  if (geom.kind === 'rect') {
    return (
      <rect x={geom.x} y={geom.y} width={geom.width} height={geom.height} rx={geom.rx} {...common}>
        {children}
      </rect>
    );
  }
  return <polygon points={geom.points} {...common}>{children}</polygon>;
}

// Legend swatches, drawn with the SAME functions the map uses so the chip can
// never stop matching the mark — the reason the map this replaced drew its
// legend in inline SVG rather than describing it in prose.
function ShapeSwatch({ shape }) {
  const geom = shapeGeometry(shape, 9, 9, 7);
  return (
    <svg width={18} height={18} aria-hidden="true">
      <Shape geom={geom} fill="var(--text-secondary)" stroke="var(--text-secondary)" opacity={1} />
    </svg>
  );
}

function BandSwatch({ band }) {
  const meta = bandMeta(band);
  return (
    <svg width={18} height={18} aria-hidden="true">
      <circle cx={9} cy={9} r={6.5} fill={meta.token} stroke={meta.token} strokeWidth={1.6} />
    </svg>
  );
}

// ⛔ ITS OWN <defs>, NOT A REFERENCE INTO THE MAP'S. An SVG paint server is
// resolved by document id, so `url(#fm-hatch-unknown)` would couple this chip to
// an element in a different <svg> further down the page — and a legend chip that
// silently loses its fill is a legend that stops matching the mark, which is the
// whole reason these swatches are drawn rather than described.
function HatchSwatch({ idSuffix = 'legend' }) {
  const id = `fm-swatch-hatch-${idSuffix}`;
  return (
    <svg width={18} height={18} aria-hidden="true">
      <defs>
        <pattern id={id} width={5} height={5} patternTransform="rotate(45)" patternUnits="userSpaceOnUse">
          <rect width={5} height={5} fill="var(--bg-card)" />
          <line x1={0} y1={0} x2={0} y2={5} stroke="var(--unmeasured)" strokeWidth={2.2} />
        </pattern>
      </defs>
      <circle
        cx={9}
        cy={9}
        r={6.5}
        fill={`url(#${id})`}
        stroke="var(--unmeasured)"
        strokeWidth={1.6}
        strokeDasharray="3 3"
      />
    </svg>
  );
}

function LineSwatch({ color, dashed }) {
  return (
    <svg width={22} height={10} aria-hidden="true">
      <line
        x1={1}
        y1={5}
        x2={21}
        y2={5}
        stroke={color}
        strokeWidth={dashed ? 1.5 : 2}
        strokeDasharray={dashed ? '5 3' : undefined}
        opacity={dashed ? 0.75 : 1}
      />
    </svg>
  );
}

function LegendItem({ swatch, label }) {
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--s2)' }}>
      {swatch}
      <span style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>{label}</span>
    </span>
  );
}

const LEGEND_GROUP_LABEL = {
  fontSize: 'var(--text-2xs)',
  fontWeight: 600,
  letterSpacing: '0.06em',
  textTransform: 'uppercase',
  color: 'var(--text-muted)',
};

export default function FleetMapCanvas({ nodes = [], edges = [], total = 0, initialQuery = '' }) {
  // ⛔ A PLAIN STRING SEEDED FROM `?find=`, so a search on this map is a URL
  // somebody can paste into a ticket — and so the searched state is reachable by
  // a server render, which is the only way a test can assert what a search
  // actually DOES to the picture. Typing in the box moves local state and not
  // the URL; that divergence is the ordinary initial-value contract and is why
  // this is `initialQuery` rather than `query`.
  const [query, setQuery] = useState(typeof initialQuery === 'string' ? initialQuery : '');
  const [view, setView] = useState(IDENTITY_VIEW);
  const [dragging, setDragging] = useState(false);
  const dragRef = useRef(null);

  const positioned = useMemo(() => layoutNodes(nodes), [nodes]);
  const layout = useMemo(() => placeLabels(positioned), [positioned]);
  const byId = useMemo(() => new Map(positioned.map((n) => [n.id, n])), [positioned]);

  // ⛔ ONE PURE FUNCTION OWNS THE VERDICT AND THE SENTENCE, and it hands back a
  // SET OF IDS rather than a node list — see searchVerdict()'s own note. The
  // renderer below walks `positioned` unconditionally, so there is no code path
  // on which a search can remove a firewall from the drawing.
  const verdict = useMemo(() => searchVerdict(positioned, query), [positioned, query]);
  const { matched, searching } = verdict;

  // ⛔ ONLY THE BANDS AND VENDORS ACTUALLY ON THIS FLEET, so the legend is not a
  // catalogue of states nobody has. Counted per band and NEVER summed: a
  // firewall nothing has observed and one SecVault was never going to poll are
  // different facts with different first steps (lib/monitoringOnly.js), and one
  // "4 not collected" figure would hide which you have.
  const bandCounts = useMemo(() => {
    const counts = new Map();
    for (const n of positioned) counts.set(n.band, (counts.get(n.band) || 0) + 1);
    return BAND_KEYS.filter((k) => counts.has(k)).map((k) => ({ key: k, count: counts.get(k) }));
  }, [positioned]);

  const presentVendors = useMemo(() => {
    const seen = new Map();
    for (const n of positioned) if (!seen.has(n.vendor)) seen.set(n.vendor, n.vendorLabel || n.vendor);
    return [...seen.entries()]
      .map(([slug, label]) => ({ slug, label }))
      .sort((a, b) => String(a.label).localeCompare(String(b.label)));
  }, [positioned]);

  const zoom = useCallback((factor) => {
    setView((v) => zoomTo(v, v.scale * factor, CENTER_X, CENTER_Y, layout.width, layout.height));
  }, [layout.width, layout.height]);

  const pan = useCallback((dx, dy) => {
    setView((v) => ({ ...v, ...clampPan(v.tx + dx, v.ty + dy, v.scale, layout.width, layout.height) }));
  }, [layout.width, layout.height]);

  const onKeyDown = useCallback((e) => {
    const k = e.key;
    if (k === 'ArrowLeft') { pan(PAN_STEP, 0); e.preventDefault(); return; }
    if (k === 'ArrowRight') { pan(-PAN_STEP, 0); e.preventDefault(); return; }
    if (k === 'ArrowUp') { pan(0, PAN_STEP); e.preventDefault(); return; }
    if (k === 'ArrowDown') { pan(0, -PAN_STEP); e.preventDefault(); return; }
    if (k === '+' || k === '=') { zoom(ZOOM_STEP); e.preventDefault(); return; }
    if (k === '-' || k === '_') { zoom(1 / ZOOM_STEP); e.preventDefault(); return; }
    if (k === '0') { setView(IDENTITY_VIEW); e.preventDefault(); }
  }, [pan, zoom]);

  const onPointerDown = useCallback((e) => {
    // Never swallow a click on a device link.
    if (e.target && typeof e.target.closest === 'function' && e.target.closest('a')) return;
    if (e.button !== undefined && e.button !== 0) return;
    dragRef.current = { x: e.clientX, y: e.clientY, tx: view.tx, ty: view.ty };
    setDragging(true);
  }, [view.tx, view.ty]);

  const onPointerMove = useCallback((e) => {
    const start = dragRef.current;
    if (!start) return;
    // Client pixels -> viewBox units. The <svg> is width:100%, so one screen
    // pixel is width/VIEW_W viewBox units; without this the drag runs at the
    // wrong speed on every viewport but one.
    const rect = e.currentTarget.getBoundingClientRect ? e.currentTarget.getBoundingClientRect() : null;
    const k = rect && rect.width > 0 ? layout.width / rect.width : 1;
    setView((v) => ({
      ...v,
      ...clampPan(start.tx + (e.clientX - start.x) * k, start.ty + (e.clientY - start.y) * k, v.scale, layout.width, layout.height),
    }));
  }, [layout.width, layout.height]);

  const endDrag = useCallback(() => {
    dragRef.current = null;
    setDragging(false);
  }, []);

  const atMin = view.scale <= MIN_SCALE + 1e-6;
  const atMax = view.scale >= MAX_SCALE - 1e-6;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s4)' }}>
      {/* ── controls ─────────────────────────────────────────────────────── */}
      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'flex-end', gap: 'var(--s3)' }}>
        <label style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s1)' }}>
          <span style={{ fontSize: 'var(--text-xs)', color: 'var(--text-secondary)', fontWeight: 600 }}>
            Find a firewall
          </span>
          <input
            className="input"
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="name, vendor or state"
            style={{ minWidth: 220 }}
          />
        </label>

        <div style={{ display: 'inline-flex', gap: 'var(--s1)' }}>
          <button type="button" className="btn" onClick={() => zoom(ZOOM_STEP)} disabled={atMax} aria-label="Zoom in">
            Zoom in
          </button>
          <button type="button" className="btn" onClick={() => zoom(1 / ZOOM_STEP)} disabled={atMin} aria-label="Zoom out">
            Zoom out
          </button>
          <button type="button" className="btn" onClick={() => setView(IDENTITY_VIEW)}>
            Reset view
          </button>
        </div>
      </div>

      {/* ⛔ A SEARCH ON THIS MAP DIMS AND NEVER REMOVES, AND THE SENTENCE SAYS
          SO. Hiding the non-matching firewalls would redraw the fleet smaller
          than it is — a filter reading as a measurement, which is the rule
          /work's own summary follows ("a filter must never become an
          all-clear"). Nothing here may read as "those firewalls are gone". */}
      {/* ⛔ THE LIVE REGION IS ALWAYS IN THE DOM, EMPTY WHEN THERE IS NOTHING TO
          SAY. A region rendered only once a search is active is CREATED by the
          first search rather than MUTATED, and a created node announces
          nothing — CLAUDE.md records exactly that for FilterBar's own
          "Showing N of M". An empty block element occupies no height, so this
          costs no layout. */}
      <p
        aria-live="polite"
        style={{ margin: 0, fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}
      >
        {verdict.sentence || ''}
      </p>

      {/* ── legend ───────────────────────────────────────────────────────── */}
      <div
        style={{
          display: 'flex',
          flexDirection: 'column',
          gap: 'var(--s3)',
          padding: 'var(--s3) var(--s4)',
          background: 'var(--surface-subtle)',
          border: '1px solid var(--border)',
          borderRadius: 'var(--radius)',
        }}
      >
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'baseline', gap: 'var(--s2) var(--s4)' }}>
          <span style={LEGEND_GROUP_LABEL}>Colour — collection health</span>
          {bandCounts.map(({ key, count }) => (
            /* ⛔ A SOLID CHIP FOR EVERY BAND, INCLUDING THE TWO HUELESS ONES.
               The hatch means "no interface data collected" — a DIFFERENT fact
               from the collection-health band — and the first draft of this
               legend drew the hueless bands hatched, which would have taught
               the reader that hatching and not-observed are the same thing. It
               has its own group below. */
            <LegendItem
              key={key}
              swatch={<BandSwatch band={key} />}
              label={`${bandMeta(key).label} (${count})`}
            />
          ))}
        </div>
        {/* The colour axis in words, under the swatches it explains. A legend of
            coloured chips is not a statement of what the colour MEANS, and this
            axis is easy to misread as the firewall's own security posture. */}
        <p style={{ margin: 0, fontSize: 'var(--text-xs)', color: 'var(--text-muted)', maxWidth: '72ch' }}>
          {COLOUR_AXIS_CLAIM}
        </p>

        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'baseline', gap: 'var(--s2) var(--s4)' }}>
          <span style={LEGEND_GROUP_LABEL}>Shape — vendor</span>
          {presentVendors.map((v) => (
            <LegendItem key={v.slug} swatch={<ShapeSwatch shape={shapeFor(v.slug)} />} label={v.label} />
          ))}
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'baseline', gap: 'var(--s2) var(--s4)' }}>
          <span style={LEGEND_GROUP_LABEL}>Lines and fills</span>
          <LegendItem swatch={<LineSwatch color="var(--text-muted)" />} label="Shared subnet" />
          <LegendItem swatch={<LineSwatch color="var(--primary)" dashed />} label="VPN tunnel (active)" />
          <LegendItem swatch={<HatchSwatch idSuffix="fills" />} label="Hatched and dashed: no interface data collected, so no link can be inferred" />
        </div>
      </div>

      <Card>
        <CardBody>
          <div style={{ overflow: 'hidden' }}>
            <svg
              viewBox={`0 0 ${layout.width} ${layout.height}`}
              width="100%"
              style={{
                display: 'block',
                margin: '0 auto',
                maxWidth: layout.width,
                touchAction: 'none',
                cursor: dragging ? 'grabbing' : 'grab',
              }}
              tabIndex={0}
              role="img"
              aria-label={
                `Fleet topology map: ${total} firewalls, coloured by how well SecVault is reaching each one `
                + 'and shaped by vendor. Arrow keys pan, plus and minus zoom, 0 resets. '
                + 'The same firewalls are listed in text below this map.'
              }
              onKeyDown={onKeyDown}
              onPointerDown={onPointerDown}
              onPointerMove={onPointerMove}
              onPointerUp={endDrag}
              onPointerLeave={endDrag}
            >
              <HatchDefs />
              <g transform={`translate(${view.tx} ${view.ty}) scale(${view.scale})`}>
                {edges.map((edge, i) => {
                  const a = byId.get(edge.a);
                  const b = byId.get(edge.b);
                  if (!a || !b) return null;
                  const isVpn = edge.type === 'vpn';
                  const lit = !searching || matched.has(edge.a) || matched.has(edge.b);
                  return (
                    <line
                      key={i}
                      x1={a.x}
                      y1={a.y}
                      x2={b.x}
                      y2={b.y}
                      stroke={isVpn ? 'var(--primary)' : 'var(--text-muted)'}
                      strokeWidth={isVpn ? 1.5 : 2}
                      strokeDasharray={isVpn ? '5 3' : undefined}
                      opacity={(isVpn ? 0.75 : 1) * (lit ? 1 : DIM)}
                    >
                      {/* ⛔ react-dom's server renderer accepts only ONE text-node
                          child on <title>; multiple children render empty on the
                          server and then mismatch on hydration (React #418). The
                          string is composed on the server and passed whole. */}
                      <title>{edge.title}</title>
                    </line>
                  );
                })}

                {positioned.map((node) => {
                  const meta = bandMeta(node.band);
                  const geom = shapeGeometry(shapeFor(node.vendor), node.x, node.y, NODE_R);
                  const label = layout.byId.get(node.id);
                  const lit = !searching || matched.has(node.id);
                  const op = lit ? 1 : DIM;
                  const body = (
                    <g>
                      {label ? (
                        <line
                          x1={label.leader.x1}
                          y1={label.leader.y1}
                          x2={label.leader.x2}
                          y2={label.leader.y2}
                          stroke="var(--border)"
                          strokeWidth={1}
                          opacity={0.75 * op}
                        />
                      ) : null}
                      <Shape
                        geom={geom}
                        /* ⛔ HUE SURVIVES THE COVERAGE GAP. A hollow node would
                           have lost the collection-health reading entirely, so
                           the not-measured treatment is a hatch IN THE BAND'S
                           HUE plus a dashed --unmeasured ring — both facts, one
                           mark, neither silently dropped. */
                        fill={node.hasInterfaceData ? meta.token : `url(#fm-hatch-${node.band})`}
                        stroke={node.hasInterfaceData ? meta.token : 'var(--unmeasured)'}
                        dashed={!node.hasInterfaceData}
                        opacity={op}
                      >
                        <title>{node.title}</title>
                      </Shape>
                      {label ? (
                        <g opacity={op}>
                          <text
                            x={label.x}
                            y={label.y}
                            textAnchor={label.anchor}
                            /* A TOKEN on `style`, never a fontSize attribute: a
                               literal 11 opts this label out of the type scale
                               the way a hex opts out of the palette. */
                            style={{ fontSize: 'var(--text-xs)' }}
                            fill={node.srcIp ? 'var(--primary)' : 'var(--text-primary)'}
                          >
                            {node.name}
                          </text>
                          {/* ⛔ THE VENDOR AS A WORD, AND THE COLLECTION STATE AS
                              A WORD WHEN THERE IS ONE TO SAY. Nine silhouettes at
                              11px is not a distinction a reader can rely on, and
                              status carried by colour alone fails WCAG 1.4.1 — so
                              the shape is the scan and this line is the fact.
                              Healthy and mostly-healthy say nothing, matching
                              PollHealthNote on /devices exactly. */}
                          <text
                            x={label.x}
                            y={label.y + label.lineHeight}
                            textAnchor={label.anchor}
                            style={{ fontSize: 'var(--text-2xs)' }}
                            fill="var(--text-muted)"
                          >
                            {node.sublabel}
                          </text>
                        </g>
                      ) : null}
                    </g>
                  );
                  return node.srcIp ? (
                    <a
                      key={node.id}
                      href={`/topology?view=query&srcIp=${encodeURIComponent(node.srcIp)}`}
                      style={{ cursor: 'pointer' }}
                    >
                      {body}
                    </a>
                  ) : (
                    <g key={node.id}>{body}</g>
                  );
                })}
              </g>
            </svg>
          </div>

          {/* ⛔ THE MAP'S CONTENT IN TEXT. An SVG diagram is unreadable to a
              screen reader whatever its aria-label says, so every firewall on it
              is also here with its vendor, its collection state and whether
              SecVault holds interface data for it. `sr-only`, never
              `display:none` — a hidden element is not in the accessibility tree
              either, which would be decorative markup that looks like a fix. */}
          <ul className="sr-only">
            {positioned.map((node) => (
              <li key={node.id}>{node.title}</li>
            ))}
          </ul>
        </CardBody>
      </Card>

      <p style={{ margin: 0, fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
        Drag the map to pan, or focus it and use the arrow keys; <strong>+</strong> and <strong>−</strong> zoom and{' '}
        <strong>0</strong> resets. Click a firewall to query a path starting from one of its own addresses.
      </p>
    </div>
  );
}
