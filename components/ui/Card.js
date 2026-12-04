// Suite `.card` class (app/globals.css) — bg-card surface, border, radius,
// shadow-sm. Optional CardHeader/CardTitle/CardBody sub-components for pages
// that want the standard header/body split; plain Card still works as a bare
// container for callers that lay out their own padding.
//
// All four accept `style`. The sub-components did NOT until 2026-09-08, so the
// `display:flex` the syslog widgets passed to CardTitle -- to sit an IconChip
// beside its text -- was silently dropped. React does not warn on an unused
// prop, so it rendered subtly wrong and looked deliberate.
// ⛔ NO WIDGET PASSES THAT ANY MORE (v2.215.0): the chips are off card headings
// entirely, so the flex wrapper they needed is gone with them. The RULE above
// still stands and is why `style` is still forwarded -- a prop accepted and
// ignored is worse than one that does not exist.
export default function Card({ className = '', children, style }) {
  return (
    <div className={`card ${className}`} style={style}>
      {children}
    </div>
  );
}

export function CardHeader({ children, className = '', style }) {
  return <div className={`card-header ${className}`} style={style}>{children}</div>;
}

/**
 * ⛔ THE HEADING LAYER, AND IT WAS BEING BYPASSED (v2.215.0). Every dashboard
 * widget rolled its own `headingStyle` instead of using this: 12px, UPPERCASE,
 * .06em tracked, on --text-muted — a LABEL treatment applied to a HEADING, so
 * the card title rendered smaller and fainter than the body text beneath it.
 * With nothing on the page announcing itself as a title, structure had to be
 * read off the boxes, which is very likely why more boxes kept being added.
 *
 * `compact` selects .card-title-compact (14px / 600 / --text-primary, sentence
 * case) for widget-grid cards; the default .card-title (18px) stays for
 * page-level cards. Both already existed in app/globals.css and both are the
 * right treatment — only adoption was missing.
 */
/*
 * ⛔ AND IT WAS A `<div>`, SO NONE OF IT WAS IN THE DOCUMENT OUTLINE (fixed
 * v2.244.11, roadmap 89i). v2.215.0 gave card titles the right TREATMENT and
 * left them the wrong ELEMENT, so a device page several screens long had one
 * `h1` and nothing to jump through: a screen-reader user listing a page's
 * headings got the page name and then nothing, and "go to next heading" — the
 * first thing a keyboard user does on arrival — walked past every section on
 * the page. ⛔ Exactly the defect v2.223.1 fixed for `PageHeader` across thirty
 * pages, one level down, and invisible for the same reason: the rendered pixels
 * are identical either way.
 *
 * ⛔ `h2` BY DEFAULT, BECAUSE A CARD IS A SECTION OF A PAGE WHOSE NAME IS THE
 * `h1`. The level is overridable and the set is deliberately `h2`/`h3`/`h4`
 * with **no `h1`** — the page owns the only `h1`, and
 * `tests/pageHeading.test.js` fails the build on a second heading source.
 * ⛔ `h3` IS CORRECT ON THE SIX PER-DEVICE ROUTES and on
 * `/compliance/[deviceId]`, where `DeviceContextHeader`'s `h1` is the
 * FIREWALL'S NAME and `PageHeader` is already demoted to `h2` for the view —
 * so a card there is a subsection of the view, not a sibling of it.
 *
 * ⛔ AN UNRECOGNISED VALUE FALLS BACK TO `h2`, NEVER TO A `div`: the div is the
 * defect, so the failure direction must be a heading at a debatable level
 * rather than silently no heading at all. Same rule, same reason, as
 * `PageHeader`'s own `titleAs`.
 *
 * ⛔ VISUALLY INERT, AND THAT IS MEASURED RATHER THAN ASSUMED. `app/globals.css`
 * opens with `*, *::before, *::after { margin: 0; padding: 0 }`, so a heading
 * element carries no UA margin here, and `.card-title` / `.card-title-compact`
 * already set font-size, weight and colour over the UA defaults. Verified by
 * rendering the real stylesheet before and after: every card heading's computed
 * font-size, weight, colour and margin is byte-identical.
 */
const CARD_HEADING_LEVELS = new Set(['h2', 'h3', 'h4']);

export function CardTitle({ children, className = '', style, compact = false, titleAs }) {
  const base = compact ? 'card-title-compact' : 'card-title';
  // A plain string, never a component reference, so a caller cannot pass an
  // arbitrary element in — the contract PageHeader.titleAs already follows.
  const Title = CARD_HEADING_LEVELS.has(titleAs) ? titleAs : 'h2';
  return <Title className={`${base} ${className}`} style={style}>{children}</Title>;
}

export function CardBody({ children, className = '', style }) {
  return <div className={`card-body ${className}`} style={style}>{children}</div>;
}
