import IconChip from './IconChip';
import { EvidenceMark } from './Evidence';

// The standard stat-grid unit used across every dashboard/summary page.
// ⛔ THE "colored-left-border tile" THIS COMMENT USED TO CALL ITSELF HAS HAD NO
// COLOURED BORDER SINCE v2.200.0, and `color` has not been "applied as the left
// border accent" since then either — it is the input to the headline NUMBER's
// colour (see `valueColor` below), plus the one data-unmeasured signal. The
// stale sentence sat at the top of the file the restyle was made in, which is
// how three other files ended up describing the same removed border; fixed
// here and in components/dashboard/HeadlineStats.js in the same sweep.
// `compact` swaps in the smaller `-compact` class variants (app/globals.css)
// for the main Dashboard's higher-density widget grid — every other page's
// StatCard usage is unaffected since compact defaults to false.
//
// `icon`/`iconColor`/`iconBg` are optional (all undefined by default) — only
// the main Dashboard's top 4 stat tiles pass them today, every other
// existing call site across the app renders pixel-identical to before.
// When provided, an IconChip (same colored-badge language as the sidebar's
// nav chips) renders pinned to the tile's top-right corner, positioned so it
// never disturbs the existing value/label/sub stack below it.
// Raw ramp hue -> its text-safe counterpart. These are the same --tint-*-fg tokens
// components/analysis/severityRamp.js maps the whole ramp to; the pairing lives
// there, this is just the lookup by raw value.
const TEXT_SAFE_VALUE = {
  'var(--red)': 'var(--tint-danger-fg)',
  'var(--orange)': 'var(--tint-orange-fg)',
  'var(--yellow)': 'var(--tint-warn-fg)',
  'var(--green)': 'var(--tint-success-fg)',
  'var(--blue)': 'var(--tint-info-fg)',
  'var(--purple)': 'var(--tint-purple-fg)',
  'var(--teal)': 'var(--tint-teal-fg)',
  'var(--accent-teal)': 'var(--tint-teal-fg)',
  'var(--sev-crit)': 'var(--tint-danger-fg)',
  'var(--sev-high)': 'var(--tint-orange-fg)',
  'var(--sev-med)': 'var(--tint-warn-fg)',
  'var(--sev-ok)': 'var(--tint-success-fg)',
  // ⛔ ADDED v2.200.0, AND THE RESTYLE IS WHAT MADE IT MATTER. --sev-low was
  // the one ramp hue missing from this map, so it fell through to the
  // passthrough branch and rendered the number in the RAW slate. That was
  // survivable while the 4px border carried the signal and the text was a
  // second copy of it; now the number is the only carrier, so a ramp value
  // that skips the text-safe remap is a contrast gap on the sole signal.
  // Matches severityRamp.js's SEVERITY_TEXT_COLOR, where both `low` and
  // `info` resolve to --text-muted.
  'var(--sev-low)': 'var(--text-muted)',
  // ⛔ THE SERIES FAMILY (v2.244.14, roadmap 89j). --series-* are RAW hues, so a
  // tile passed one renders its number in a colour that clears 1.4.11's 3:1 for
  // a graphic and NOT 1.4.3's 4.5:1 for text — which is exactly the hole
  // --sev-low fell through above, and the device SNMP page passes these as
  // `color` on four tiles. They resolve to the same --tint-*-fg pairs their
  // underlying hues do, so a series tile and a --blue tile cannot print the
  // same number in two colours.
  'var(--series-1)': 'var(--tint-info-fg)',
  'var(--series-2)': 'var(--tint-purple-fg)',
  'var(--series-3)': 'var(--tint-teal-fg)',
};

export default function StatCard({
  label,
  value,
  sub,
  // ⛔ The (then) accent border and the VALUE TEXT are different jobs and must
  // not share a default. This was one `color` prop applied to BOTH, defaulting
  // to --border — so any call site that omitted it rendered its headline number
  // in the border token. Measured live: "24" on /vulnerability at 1.39:1
  // contrast in dark and 1.23:1 in light (28px/800 weight needs 3.0), i.e.
  // effectively invisible. Same on /devices/<id>/analysis?tab=summary for
  // "Total Rules", "Inactive Rules" and "Total Findings".
  color = 'var(--border)',
  className = '',
  compact = false,
  icon,
  iconColor,
  iconBg,
  delta,
  // "stack" (default, unchanged everywhere) or "row" -- number to the RIGHT of
  // the label rather than above it. See the layout note below.
  layout = 'stack',
  // ⛔ A raw severity hue and the value TEXT are different jobs with different
  // contrast requirements, and `color` used to do both (it drove a 4px accent
  // border as well, removed in v2.200.0). A raw hue is fine as a border or a
  // dot; as 17px text it measured 3.64:1 on white for
  // --yellow and --orange, under WCAG 1.4.3’s 4.5:1 minimum. The old justification
  // ("32px/800 clears the large-text threshold") stopped holding when the compact
  // tiles shrank the value. Pass the text-safe counterpart here —
  // components/analysis/severityRamp.js’s SEVERITY_TEXT_COLOR already maps the
  // whole ramp to the --tint-*-fg tokens that exist for exactly this.
  // Omitted => falls back to `color`, so every existing call site is unchanged.
  textColor,
  // Optional evidence descriptor (lib/evidence.js). When present, a violet
  // mark opens the global drawer.
  //
  // ⛔ Authored inside the label element but positioned into the card's
  // BOTTOM-RIGHT CORNER by app/globals.css — settled by measurement, not taste.
  // Inline beside the label wrapped "Security Score" onto a second line, which
  // added 9px to ALL SIX dashboard tiles (96 -> 105, measured live) because the
  // grid stretches every tile to the tallest — the same failure this file's own
  // layout comments already warn about. Shrinking the mark does NOT fix it:
  // probed live at 15/13/12/11px and every size still wrapped, because the
  // compact row label has zero headroom once the value sits beside it. The
  // top-right corner is taken in both layouts (IconChip in stack, the NUMBER in
  // row), so the bottom-right corner is where it goes.
  evidence,
  // ⛔ "WAS THIS MEASURED" IS NOT "WHAT COLOUR IS THE NUMBER", AND INFERRING ONE
  // FROM THE OTHER LOST THE SIGNAL ON EVERY CALLER THAT DID NOT HAPPEN TO SPELL
  // IT AS A HUE (added v2.228.12). The dashed border below was armed ONLY by
  // `color === 'var(--unmeasured)'` — i.e. the fact was encoded in a colour
  // string, so a caller that stated it any other way got a tile that looked
  // measured. Two did, both already rendering a NotMeasured em-dash AS THEIR VALUE:
  //
  //   components/analysis/ConformanceBoard.js  passes `textColor` and no `color`
  //   components/vpn/VpnDetections.js          passes NEITHER
  //
  // So the em-dash said "not measured" and the tile around it said "measured
  // and unremarkable" — on the one component v2.200.0 added the dashed border
  // to because grey alone was judged insufficient (--unmeasured and
  // --text-muted are four hex digits apart).
  //
  // ⛔ THE TWO FACTS GENUINELY DIVERGE, WHICH IS WHY A PROP AND NOT A THIRD
  // COLOUR CONVENTION. ConformanceBoard's "Firewalls not compared" tile is
  // toned --unmeasured because it COUNTS unmeasured firewalls; the count itself
  // is measured, and dashing that tile would claim SecVault could not read it.
  // Its real unmeasured case is `value === null`, a different condition
  // entirely. No colour string can carry both readings.
  //
  // ⛔ ADDITIVE AND THE INFERENCE IS KEPT. ~40 call sites rely on
  // `color: 'var(--unmeasured)'` arming this (ConsolidationTab.js passes
  // exactly that, deliberately), so removing it would silently unarm them all —
  // trading two missing borders for forty. Explicit `false` still wins, so a
  // caller that tones a number hueless for a MEASURED value can say so.
  unmeasured: unmeasuredProp,
}) {
  const cardClass = compact ? 'kpi-card-compact' : 'kpi-card';
  // ⛔ THE TILE BORDER IS NEUTRAL ON ALL FOUR SIDES (v2.200.0) and `color` no
  // longer reaches it — it survives ONLY as the input to `valueColor` below,
  // which tints the number. The accent edge was removed because "Colour means
  // RISK" and most call sites were spending the risk vocabulary on decoration.
  //
  // ⛔ REMOVING THE CSS `border-left-width` ALONE WOULD NOT HAVE WORKED. The
  // hue was applied here, INLINE, and an inline style beats any stylesheet —
  // the tile would have rendered a 1px box with one coloured edge and three
  // neutral ones, on every call site that passes a deliberate colour.
  //
  // ⛔ ONE EXCEPTION, AND IT IS NOT A HUE. An unmeasured tile is marked so the
  // stylesheet can dash its border; see the ⛔ block beside
  // `.kpi-card[data-unmeasured]` in app/globals.css for why neutralising this
  // edge would otherwise have made "we could not measure this" look identical
  // to "we measured this and it was unremarkable".
  //
  // ⛔ EXPLICIT WINS, INCLUDING AN EXPLICIT `false`. `undefined` means the
  // caller said nothing and the legacy colour inference decides; `false` means
  // the caller stated this value IS measured and must not be dashed even though
  // its number is toned hueless.
  const unmeasured = (
    unmeasuredProp === undefined ? color === 'var(--unmeasured)' : Boolean(unmeasuredProp)
  ) ? '' : undefined;
  const valueClass = compact ? 'stat-value-compact' : 'stat-value';
  const labelClass = compact ? 'stat-label-compact' : 'stat-label';
  const subClass = compact ? 'stat-sub-compact' : 'stat-sub';
  // ⛔ THE VALUE IS ALWAYS TEXT, so it always takes the text-safe form of the ramp.
  // Passing a raw severity hue is correct for the 4px accent border and wrong for
  // the number: measured on the live dashboard, --orange and --yellow both sat at
  // 3.63-3.64:1 against the card, under WCAG 1.4.3’s 4.5:1.
  //
  // ⛔ Mapped HERE rather than at each call site on purpose. Fixing only the six
  // dashboard headline tiles left the CVE-severity and ruleset tiles failing at the
  // same ratios — there are ~40 call sites and the next one added would have been
  // wrong again. An explicit  still wins, and anything not in the map is
  // passed through untouched.
  const valueColor = textColor
    || TEXT_SAFE_VALUE[color]
    || (color === 'var(--border)' ? 'var(--text-primary)' : color);

  // ⛔ ROW LAYOUT. The value moves out of the vertical stack and sits beside the
  // label, which removes one block of height. Measured on the dashboard headline
  // row: 114px -> see the commit. Two things differ from the stacked layout and
  // both are deliberate:
  //
  //   1. The icon is INLINE before the label, not absolutely positioned in the
  //      top-right corner -- that corner is now where the number lives, and two
  //      things cannot occupy it.
  //   2. `sub` and `delta` still span the FULL card width underneath, rather than
  //      being trapped in the narrower left column. A long sub (the Security
  //      Score tile reads "Needs attention — Vulnerability 49 · Rule 46 ·
  //      Compliance 51") would otherwise wrap MORE than before and give back the
  //      height this layout exists to save.
  if (layout === 'row') {
    return (
      <div className={`${cardClass} ${className}`} data-unmeasured={unmeasured}>
        <div className="kpi-head-row">
          <div className="kpi-head-left">
            {icon && <IconChip icon={icon} color={iconColor} bg={iconBg} />}
            <div className={labelClass}>
              {label}
              <EvidenceMark evidence={evidence} subject={typeof label === 'string' ? label : undefined} />
            </div>
          </div>
          <div className={valueClass} style={{ color: valueColor }}>
            {value}
          </div>
        </div>
        {sub && <div className={subClass}>{sub}</div>}
        {delta && <div className="stat-delta">{delta}</div>}
      </div>
    );
  }

  return (
    <div
      className={`${cardClass} ${className}`}
      data-unmeasured={unmeasured}
    >
      {/* ⛔ These offsets MIRROR the card's padding so the chip lines up with
          the content column beneath it; app/globals.css now pads
          --s3/--s4 (12/16) and --s2/--s3 (8/12). Change the padding there and
          these two numbers are wrong — they live in JS, so they will not show
          up in a stylesheet diff. */}
      {icon && (
        <div style={{ position: 'absolute', top: compact ? 8 : 12, right: compact ? 12 : 16 }}>
          <IconChip icon={icon} color={iconColor} bg={iconBg} />
        </div>
      )}
      {/* The value falls back to readable body text, NOT to the border accent.
          An explicit `color` from the caller still styles both, which is what
          every deliberate call site (red for Patch Now, green for a good score)
          relies on. */}
      <div className={valueClass} style={{ color: valueColor }}>
        {value}
      </div>
      <div className={labelClass}>
        {label}
        <EvidenceMark evidence={evidence} subject={typeof label === 'string' ? label : undefined} />
      </div>
      {sub && <div className={subClass}>{sub}</div>}
      {/* Optional day-over-day change, rendered by DeltaBadge. Undefined by
          default, so every pre-existing call site is pixel-identical. ⛔ The
          CALLER decides the colour, because "up" is good for a compliance
          score and bad for a critical-alert count — see DeltaBadge. */}
      {delta && <div className="stat-delta">{delta}</div>}
    </div>
  );
}
