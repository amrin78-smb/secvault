import Link from 'next/link';

// ⛔ THE 404 WAS THE RAW FRAMEWORK DEFAULT — a plain white page reading "404",
// with no SecVault shell, no theme and no way back. Flagged by an external
// review of the live console on 2026-12-04 (roadmap row 89k), whose judgement
// is the right one: "for an internal tool that is cosmetic, for a product you
// intend to sell it is the kind of thing a prospect notices."
//
// ⛔ IT DELIBERATELY DOES NOT RENDER THE REAL SIDEBAR. `app/not-found.js` is
// served from the ROOT layout, outside `(dashboard)`, and it is reachable both
// signed in and signed out — the nav is built from a session's capabilities, so
// rendering it here would mean either inventing a session or drawing an empty
// rail. Two links out is "a way back"; a fake navigation is not.
//
// ⛔ What it DOES inherit from the root layout is the whole point: `globals.css`
// and the blocking theme script, so this page is themed, uses the real tokens
// and flips with the rest of the product. Every colour here comes from a token
// that exists in BOTH themes — a literal would be right in one and wrong in the
// other, and this is the one page nobody tests by eye.
//
// ⛔ IT MAKES NO CLAIM ABOUT WHY. "You do not have access" and "this page does
// not exist" are different facts with different next steps, and this file cannot
// tell them apart: an out-of-scope device answers 404 ON PURPOSE so a restricted
// account cannot enumerate the estate by walking ids. Saying "it may not exist,
// or it may not be yours to see" is the only honest sentence available, and it
// is also the one that leaks nothing.

export const metadata = {
  title: 'Page not found · SecVault',
};

export default function NotFound() {
  return (
    <main
      style={{
        minHeight: '100vh',
        background: 'var(--bg-primary)',
        color: 'var(--text-primary)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: 'var(--s6)',
      }}
    >
      <div style={{ maxWidth: 440, width: '100%' }}>
        <div
          style={{
            fontSize: 'var(--text-sm)',
            fontWeight: 600,
            letterSpacing: '0.08em',
            textTransform: 'uppercase',
            color: 'var(--primary)',
            marginBottom: 'var(--s3)',
          }}
        >
          SecVault
        </div>

        {/* Exactly one h1, as every page in this product has. */}
        <h1 style={{ fontSize: 'var(--text-2xl)', margin: 0, marginBottom: 'var(--s3)' }}>
          Page not found
        </h1>

        <p
          style={{
            margin: 0,
            marginBottom: 'var(--s5)',
            color: 'var(--text-secondary)',
            lineHeight: 1.6,
          }}
        >
          That address does not match a page in SecVault. It may have been mistyped, or it
          may point at something this account cannot see.
        </p>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--s3)' }}>
          <Link href="/" className="btn btn-primary">
            Go to Overview
          </Link>
          <Link href="/devices" className="btn btn-secondary">
            Firewalls
          </Link>
        </div>

        <p
          style={{
            margin: 0,
            marginTop: 'var(--s5)',
            fontSize: 'var(--text-sm)',
            color: 'var(--text-muted)',
          }}
        >
          If you reached this from a link inside SecVault, that link is wrong — worth
          reporting.
        </p>
      </div>
    </main>
  );
}
