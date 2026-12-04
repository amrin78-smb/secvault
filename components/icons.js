// Inline SVG icons (no external icon dependency) — matches the NocVault suite's
// shared Feather-compatible convention: viewBox 0 0 24 24, stroke currentColor,
// strokeWidth 2, round caps/joins. Every icon accepts and spreads extra props
// (width/height/style/className) so callers can size/color them per use site.

function base(props) {
  return {
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 2,
    strokeLinecap: 'round',
    strokeLinejoin: 'round',
    // ⛔ DECORATIVE BY DEFAULT (v2.244.9, roadmap 89i). An external review of
    // the live console found 38 of 48 SVGs on one page carrying neither an
    // accessible label nor `aria-hidden`, so a screen reader announced each as
    // an unlabelled graphic — 38 interruptions between the reader and the
    // content. Almost every icon in this product sits BESIDE its own label (nav
    // entries, buttons, badges), where the icon is pure decoration and the text
    // is the name, so hidden is the correct default and labelling each one
    // individually would make the page MORE verbose, not less.
    // ⛔ `...props` SPREADS AFTER THIS ON PURPOSE, so the handful of icons that
    // carry meaning on their own can override: pass `aria-hidden={false}` with
    // `role="img"` and `aria-label`. Had this sat after the spread it would
    // have silently overridden every such caller — a default that cannot be
    // opted out of is not a default.
    // ⛔ Safe because every button in this product already has an accessible
    // name from its own text or `aria-label`; an icon-only button whose name
    // came from the SVG would be broken by this, and there are none.
    'aria-hidden': 'true',
    ...props,
  };
}

export function IconDashboard(p) {
  return (
    <svg {...base(p)}>
      <rect x="3" y="3" width="7" height="9" />
      <rect x="14" y="3" width="7" height="5" />
      <rect x="14" y="12" width="7" height="9" />
      <rect x="3" y="16" width="7" height="5" />
    </svg>
  );
}

export function IconDevices(p) {
  return (
    <svg {...base(p)}>
      <rect x="2" y="3" width="20" height="14" rx="2" />
      <line x1="8" y1="21" x2="16" y2="21" />
      <line x1="12" y1="17" x2="12" y2="21" />
    </svg>
  );
}

export function IconShield(p) {
  return (
    <svg {...base(p)}>
      <path d="M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z" />
    </svg>
  );
}

export function IconChart(p) {
  return (
    <svg {...base(p)}>
      <line x1="18" y1="20" x2="18" y2="10" />
      <line x1="12" y1="20" x2="12" y2="4" />
      <line x1="6" y1="20" x2="6" y2="14" />
    </svg>
  );
}

export function IconDocument(p) {
  return (
    <svg {...base(p)}>
      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
      <polyline points="14 2 14 8 20 8" />
      <line x1="8" y1="13" x2="16" y2="13" />
      <line x1="8" y1="17" x2="16" y2="17" />
    </svg>
  );
}

export function IconSettings(p) {
  return (
    <svg {...base(p)}>
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
    </svg>
  );
}

export function IconSearch(p) {
  return (
    <svg {...base(p)}>
      <circle cx="11" cy="11" r="8" />
      <line x1="21" y1="21" x2="16.65" y2="16.65" />
    </svg>
  );
}

export function IconBell(p) {
  return (
    <svg {...base(p)}>
      <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" />
      <path d="M13.73 21a2 2 0 0 1-3.46 0" />
    </svg>
  );
}

export function IconSun(p) {
  return (
    <svg {...base(p)}>
      <circle cx="12" cy="12" r="5" />
      <line x1="12" y1="1" x2="12" y2="3" />
      <line x1="12" y1="21" x2="12" y2="23" />
      <line x1="4.22" y1="4.22" x2="5.64" y2="5.64" />
      <line x1="18.36" y1="18.36" x2="19.78" y2="19.78" />
      <line x1="1" y1="12" x2="3" y2="12" />
      <line x1="21" y1="12" x2="23" y2="12" />
      <line x1="4.22" y1="19.78" x2="5.64" y2="18.36" />
      <line x1="18.36" y1="5.64" x2="19.78" y2="4.22" />
    </svg>
  );
}

export function IconMoon(p) {
  return (
    <svg {...base(p)}>
      <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
    </svg>
  );
}

// The off-canvas navigation trigger. Only ever rendered below 1024px, where
// the rail cannot share the screen with content — see lib/navLayout.js.
export function IconMenu(p) {
  return (
    <svg {...base(p)}>
      <line x1="3" y1="6" x2="21" y2="6" />
      <line x1="3" y1="12" x2="21" y2="12" />
      <line x1="3" y1="18" x2="21" y2="18" />
    </svg>
  );
}

export function IconChevronLeft(p) {
  return (
    <svg {...base(p)}>
      <polyline points="15 18 9 12 15 6" />
    </svg>
  );
}

export function IconChevronDown(p) {
  return (
    <svg {...base(p)} strokeWidth={p?.strokeWidth ?? 1.5} viewBox="0 0 12 12">
      <path d="M2 4l4 4 4-4" />
    </svg>
  );
}

export function IconUser(p) {
  return (
    <svg {...base(p)}>
      <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" />
      <circle cx="12" cy="7" r="4" />
    </svg>
  );
}

export function IconLogout(p) {
  return (
    <svg {...base(p)}>
      <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
      <polyline points="16 17 21 12 16 7" />
      <line x1="21" y1="12" x2="9" y2="12" />
    </svg>
  );
}

export function IconRefresh(p) {
  return (
    <svg {...base(p)}>
      <polyline points="23 4 23 10 17 10" />
      <polyline points="1 20 1 14 7 14" />
      <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15" />
    </svg>
  );
}

export function IconAlertTriangle(p) {
  return (
    <svg {...base(p)}>
      <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
      <line x1="12" y1="9" x2="12" y2="13" />
      <line x1="12" y1="17" x2="12.01" y2="17" />
    </svg>
  );
}

export function IconClock(p) {
  return (
    <svg {...base(p)}>
      <circle cx="12" cy="12" r="10" />
      <polyline points="12 6 12 12 16 14" />
    </svg>
  );
}

export function IconActivity(p) {
  return (
    <svg {...base(p)}>
      <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
    </svg>
  );
}

export function IconTrendingUp(p) {
  return (
    <svg {...base(p)}>
      <polyline points="23 6 13.5 15.5 8.5 10.5 1 18" />
      <polyline points="17 6 23 6 23 12" />
    </svg>
  );
}

export function IconGrid(p) {
  return (
    <svg {...base(p)}>
      <rect x="3" y="3" width="7" height="7" />
      <rect x="14" y="3" width="7" height="7" />
      <rect x="14" y="14" width="7" height="7" />
      <rect x="3" y="14" width="7" height="7" />
    </svg>
  );
}

// Row-actions overflow trigger (components/ui/RowActionsMenu.js). Solid dots
// (fill/no-stroke) rather than base()'s outline convention -- a 1px-radius
// stroked circle renders as a near-invisible ring at this size.
export function IconMoreVertical(p) {
  return (
    <svg {...base(p)} stroke="none">
      <circle cx="12" cy="5" r="2" fill="currentColor" />
      <circle cx="12" cy="12" r="2" fill="currentColor" />
      <circle cx="12" cy="19" r="2" fill="currentColor" />
    </svg>
  );
}

// Network/nodes glyph for the Topology page (sidebar nav + any future use) --
// one central node with lines out to three satellite nodes.
export function IconTopology(p) {
  return (
    <svg {...base(p)}>
      <circle cx="12" cy="12" r="2.5" />
      <circle cx="4" cy="5" r="2" />
      <circle cx="20" cy="5" r="2" />
      <circle cx="12" cy="20" r="2" />
      <line x1="6" y1="6.3" x2="10.3" y2="10.3" />
      <line x1="18" y1="6.3" x2="13.7" y2="10.3" />
      <line x1="12" y1="14.5" x2="12" y2="18" />
    </svg>
  );
}

// Shield-with-pulse glyph for the Lifecycle & Health page (sidebar nav + any
// future use) -- IconShield's outline (already the Vulnerability icon) with a
// heartbeat trace through it, reading as "is this device still healthy /
// supported", distinct from Vulnerability's plain shield at 16px.
export function IconLifecycle(p) {
  return (
    <svg {...base(p)}>
      <path d="M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z" />
      <polyline points="7.5 12 10 12 11.5 9.5 13.5 14.5 15 12 16.5 12" />
    </svg>
  );
}

// Work queue. A checklist: two ticked lines and one still open.
//
// ⛔ A NEW GLYPH RATHER THAN A REUSED ONE, deliberately. The sidebar's
// invariant is that every entry keeps a DISTINCT glyph — that, not colour, is
// the per-item wayfinding cue (see the note at the top of Sidebar.js). The
// nearest existing candidates were IconDocument (already Log search) and
// IconChart (already Rule hygiene). Hand-rolled here in the existing
// Feather-compatible convention; the standing rule bans an icon LIBRARY, not a
// fifteen-line path.
export function IconChecklist(p) {
  return (
    <svg {...base(p)}>
      <polyline points="3 6 4.5 7.5 7.5 4.5" />
      <polyline points="3 12 4.5 13.5 7.5 10.5" />
      <line x1="11" y1="6" x2="21" y2="6" />
      <line x1="11" y1="12" x2="21" y2="12" />
      <line x1="11" y1="18" x2="21" y2="18" />
      <circle cx="5" cy="18" r="2" />
    </svg>
  );
}

// Reports. A document with a bar chart on it — the deliverable, not the data.
//
// ⛔ A NEW GLYPH, because every sidebar entry must keep a DISTINCT one; that,
// not colour, is the per-item wayfinding cue (see the note at the top of
// Sidebar.js). IconDocument was the obvious reuse and is already Log search,
// and IconChart is already Rule hygiene. Hand-rolled in the existing
// Feather-compatible convention — the standing rule bans an icon LIBRARY, not
// a twelve-line path.
export function IconReport(p) {
  return (
    <svg {...base(p)}>
      <path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" />
      <polyline points="14 3 14 9 20 9" />
      <line x1="8" y1="17" x2="8" y2="13" />
      <line x1="12" y1="17" x2="12" y2="11" />
      <line x1="16" y1="17" x2="16" y2="15" />
    </svg>
  );
}

// Applications. A closed box seen in three-quarter view — the standard
// "a packaged thing the business owns" mark, and the one silhouette in this
// file that is neither a rectangle, a shield, nor a node graph.
//
// ⛔ A NEW GLYPH RATHER THAN A REUSED ONE. The sidebar's invariant is that
// every entry keeps a DISTINCT glyph — that, not colour, is the per-item
// wayfinding cue (see the note at the top of Sidebar.js). The near candidates
// were all already taken and all already confusable at 16px: IconGrid is
// Segmentation (and sits directly above this entry), IconDevices is Firewalls,
// IconTopology is Topology. Hand-rolled in the existing Feather-compatible
// convention — the standing rule bans an icon LIBRARY, not a four-line path.
export function IconApplications(p) {
  return (
    <svg {...base(p)}>
      <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z" />
      <polyline points="3.3 7 12 12 20.7 7" />
      <line x1="12" y1="22" x2="12" y2="12" />
    </svg>
  );
}

// Coverage / blind-spot register. ⛔ An eye with a slash: the nav rule is that
// every entry keeps a DISTINCT GLYPH, and "what SecVault cannot see" has no
// near neighbour in this set — IconSearch, IconGrid and IconChecklist are all
// already spoken for by pages that mean something else.
export function IconEyeOff(p) {
  return (
    <svg {...base(p)}>
      <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 10 8 10 8a18.5 18.5 0 0 1-2.16 3.19" />
      <path d="M6.61 6.61A18.15 18.15 0 0 0 2 12s3 8 10 8a9.12 9.12 0 0 0 5.39-1.61" />
      <path d="M14.12 14.12a3 3 0 1 1-4.24-4.24" />
      <line x1="2" y1="2" x2="22" y2="22" />
    </svg>
  );
}

// Fleet conformance / odd-one-out. Four bars of equal height and one that
// differs — the whole question the page asks, and distinct from IconChart's
// ascending bars and IconGrid's squares at 16px.
export function IconOddOneOut(p) {
  return (
    <svg {...base(p)}>
      <line x1="4" y1="9" x2="4" y2="20" />
      <line x1="9" y1="9" x2="9" y2="20" />
      <line x1="14" y1="9" x2="14" y2="20" />
      <line x1="19" y1="3" x2="19" y2="20" />
      <circle cx="19" cy="3" r="1.4" fill="currentColor" stroke="none" />
    </svg>
  );
}

// Compliance controls — the check library read across the fleet. A clipboard
// with a tick: the LIBRARY (the board) plus the answer (the tick), which is
// what the page is.
//
// ⛔ A NEW GLYPH, because every nav entry must keep a DISTINCT one and that,
// not colour, is the per-item wayfinding cue. The three near neighbours were
// all taken and all read wrong here: IconChecklist is the Work queue,
// IconSearch is Compliance itself, and IconDocument is Log search. At 16px the
// clipboard's top tab is what separates this from IconDocument's folded
// corner. Hand-rolled in the existing Feather-compatible convention — the
// standing rule bans an icon LIBRARY, not a ten-line path.
export function IconClipboardCheck(p) {
  return (
    <svg {...base(p)}>
      <path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2" />
      <rect x="8" y="2" width="8" height="4" rx="1" />
      <polyline points="9 13 11 15 15 11" />
    </svg>
  );
}
