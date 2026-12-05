import Link from 'next/link';

// The two VIEWS of /compliance — one route, one `?view=` parameter.
//
// ⛔ IT WAS `ComplianceTabs` AND IT CARRIED FOUR ENTRIES, TWO OF WHICH WERE
// ALSO SIDEBAR DESTINATIONS (narrowed v2.244.14, roadmap 89d). On
// /compliance/controls the sidebar showed Compliance -> Scores / **Controls** /
// Exceptions with Controls lit, and this strip showed Cards / Compare
// firewalls / **Controls** / Exceptions with Controls lit as well: two
// navigations claiming one route, each telling the reader it was the thing
// that got them there. The review counted that as one of three overlapping
// strips and it was the most direct of them.
//
// ⛔ THE FIX IS A SPLIT OF JOBS, NOT A DELETION. Controls and Exceptions are
// real routes with their own engines, and they stay exactly where v2.227.0 put
// them — in the sidebar group, which is the NAVIGATION. What is left here is
// the thing a sidebar cannot express: two renderings of the SAME route, which
// is a view toggle. Every href is unchanged, and so is every page.
//
// ⛔ WHY NOT THE OTHER WAY ROUND — collapsing the sidebar group back to a leaf
// and keeping four entries here. That is the review's own proposal and it
// REVERSES v2.227.0, which promoted Compliance from leaf to group precisely
// BECAUSE all three children had become real routes; lib/navRegistry.js had
// refused the group while four of six candidate children were `?view=` params,
// on the grounds that "a disclosure containing one real destination and two
// entries that cannot be opened is a menu that lies about what the product
// does". Three of three are routes now, so the group is the honest shape and
// the strip was the part claiming more than it is. `isActive` also matches by
// PREFIX, so a second top-level leaf under /compliance/... lights two sections
// at once — the shape tests/navigation.test.js caught on its first run.
//
// ⛔ THE THREE CHILD PAGES NO LONGER MOUNT THIS, AND THEY ARE NOT STRANDED.
// Each carries PageHeader's `eyebrow` breadcrumb back to /compliance, which is
// the drawer-width answer the breadcrumb was added for; lateral moves between
// Scores, Controls and Exceptions are the sidebar's job, and at rail width
// (1024-1279px) section headers are hidden with every item FLAT, so all three
// stay one click away. Below 1024px it costs one extra hop through the drawer
// or the breadcrumb — stated rather than hidden.
const VIEWS = [
  { key: 'cards', href: '/compliance?view=cards', label: 'Cards' },
  { key: 'table', href: '/compliance?view=table', label: 'Compare firewalls' },
];

export default function ComplianceViewToggle({ active }) {
  return (
    <nav
      // ⛔ Still a <nav> with <Link>s and aria-current, NOT role="tablist".
      // Each entry is a URL and selecting one is a server navigation, so the
      // tab pattern would promise a tabpanel in this document and override the
      // link role — CLAUDE.md's "A HEADING, A TABLE HEADER AND A TAB ARE THREE
      // SEPARATE CONTRACTS". Narrowing it to two entries did not change that.
      aria-label="Compliance views"
      style={{
        display: 'inline-flex',
        gap: 4,
        padding: 4,
        background: 'var(--bg-primary)',
        borderRadius: 'var(--radius)',
        border: '1px solid var(--border)',
      }}
    >
      {VIEWS.map((v) => {
        const on = active === v.key;
        return (
          <Link
            key={v.key}
            href={v.href}
            // ⛔ `aria-current`, not only a colour. The active entry is
            // otherwise carried by background alone, which is status by colour
            // alone for anyone not seeing it.
            aria-current={on ? 'page' : undefined}
            style={{
              padding: '6px 14px',
              fontSize: 'var(--text-sm)',
              fontWeight: 600,
              borderRadius: 'var(--radius-sm)',
              textDecoration: 'none',
              // ⛔ --btn-primary-fg, NOT '#fff'. White on the dark theme's
              // --primary (#22C1D6) measures 2.17:1 — the failure
              // app/globals.css's SOLID-FILL BUTTON INK block exists for, and
              // it was live on the one label that says which view you are in.
              color: on ? 'var(--btn-primary-fg)' : 'var(--text-secondary)',
              background: on ? 'var(--primary)' : 'transparent',
            }}
          >
            {v.label}
          </Link>
        );
      })}
    </nav>
  );
}

export { VIEWS as COMPLIANCE_VIEWS };
