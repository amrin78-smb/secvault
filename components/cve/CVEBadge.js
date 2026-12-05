// KEV badge — per CLAUDE.md design system: solid danger background, white text, "KEV"
// label. Renders nothing when the advisory is not KEV-listed.
//
// Deliberately NOT built on <Badge> (components/ui/Badge.js): Badge's color="danger"
// resolves to the `.badge-red` class, which is a soft *tint* (background:
// var(--tint-danger), foreground: var(--tint-danger-fg)) — the same tinted treatment
// used for every other badge in the app, including PriorityBadge's "Patch Now". KEV
// specifically needs to stand out from that as a SOLID fill per CLAUDE.md's Design
// System section ("KEV badge -> solid --danger background, white text"), so this stays
// a hand-rolled solid-fill span instead.
export default function CVEBadge({ kevListed }) {
  if (!kevListed) return null;

  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        borderRadius: 'var(--radius-sm)',
        padding: '3px 7px',
        fontSize: 'var(--text-2xs)',
        fontWeight: 600,
        textTransform: 'uppercase',
        letterSpacing: '0.04em',
        // ⛔ A PAIR, NOT A FIXED WHITE (v2.244.9, roadmap 89i). The solid fill
        // is unchanged and still deliberate — see the header above — but the
        // foreground has to flip with the ground: white measures 4.80:1 on the
        // light --red and 2.77:1 on the dark one, which an external review
        // caught on the live console. --kev-fg is white in light and near-black
        // in dark (6.43:1). This badge is 10px, so the 4.5:1 small-text
        // threshold applies and there is no large-text exemption to lean on.
        background: 'var(--kev-bg)',
        color: 'var(--kev-fg)',
        whiteSpace: 'nowrap',
      }}
    >
      KEV
    </span>
  );
}
