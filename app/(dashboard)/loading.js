'use client';

import { usePathname } from 'next/navigation';
import LoadingSpinner from '../../components/ui/LoadingSpinner';
import { loadingTitleFor } from '../../lib/navRegistry';

// app/(dashboard)/loading.js
//
// Route-level loading boundary for EVERY dashboard page. Next renders this the
// instant a navigation to a different route segment begins, so the operator gets
// feedback immediately instead of a page that appears frozen while the server
// queries.
//
// ⛔ This does NOT cover tab changes. Every tab in this product is a SEARCH PARAM
// on the same segment (/vpn?vtab=…, /vulnerability?tab=…), and a
// searchParams-only navigation does not remount this boundary. That case is
// handled by components/layout/NavProgress.js — the two are complementary and
// removing either leaves a real gap.
//
// ⛔ Deliberately NOT a content-shaped skeleton, AND THAT REFUSAL STILL STANDS.
// A fake table of grey bars implies a shape the answer may not have — on a page
// that might legitimately come back empty, or as a coverage gap, a skeleton
// pre-announces rows that will never arrive.
//
// ⛔ IT NAMES THE PAGE, AND A NAME IS NOT A SKELETON. Reported by an outside
// review of the running console (roadmap row 89c): on `/work` the whole content
// area went blank but for a centred spinner — title, subtitle and filter bar all
// gone — so "nothing on screen confirmed the click landed". The wait itself is
// real and measured rather than incidental: `/work` awaits
// `evaluateSegmentation()` before it renders a byte, and CLAUDE.md records that
// call at **9.8s cold** over 1,803 rules and a 65-day evidence window. A page's
// NAME is known before the first query runs and is not a claim about the answer,
// which is exactly what separates it from the skeleton refused above.
//
// ⛔ THE TITLE IS THE NAV LABEL, so it cannot disagree with the h1 the page is
// about to render — `tests/pageTitles.test.js` pins label-to-h1 equality in both
// directions, and `tests/loadingTitle.test.js` pins that this boundary reads
// that same source. A pathname `loadingTitleFor` cannot name EXACTLY (a device
// sub-page, whose h1 is the firewall's name) gets the spinner alone rather than
// a guess at its ancestor's name.
//
// ⛔ A CLIENT COMPONENT READING `usePathname()`, AND THE SERVER-SIDE VERSION WAS
// WRITTEN FIRST AND MEASURED TO DO NOTHING. The obvious shape is a server
// component taking the pathname from middleware's forwarded header — the
// mechanism `app/(dashboard)/layout.js` uses for the device-scope refusal, and
// it reads as correct. Probed against a running build with a 4s delay on two
// pages: the spinner appeared and `document.querySelector('h1')` was **null**
// through the whole wait, on a hard load and on every client navigation.
// `headers()` did not throw and nothing was logged — the header is simply absent
// from whatever request renders this fallback, so the feature shipped as a
// no-op that looked finished and whose own guard was green. ⛔ The signal that
// IS available was measured in the same probe: `location.pathname` is ALREADY
// the target route while the spinner is up, because Next updates the URL before
// the server responds. CLAUDE.md's rule about probing rather than reasoning
// about Next's internals is what this cost.
//
// ⛔ It fails toward NO TITLE, never a wrong one. An unknown pathname, a null
// from `usePathname()` and a route this cannot name exactly all render the
// spinner alone — the reader has nothing else on screen to correct a wrong name
// with, which is why guessing an ancestor's label is worse than silence.
export default function DashboardLoading() {
  const title = loadingTitleFor(usePathname());

  return (
    <>
      {title && (
        <div className="page-header">
          <div className="page-header-main">
            {/* ⛔ A REAL h1, and the only one on screen while this renders: the
                page's own PageHeader has not rendered yet, so there is no second
                heading source to compete with. It carries the page's own class
                so the title does not move when the content arrives. */}
            <h1 className="page-title">{title}</h1>
          </div>
        </div>
      )}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          gap: 'var(--s3)',
          minHeight: title ? '32vh' : '40vh',
          color: 'var(--text-muted)',
        }}
      >
        <LoadingSpinner size={22} />
        {/* ⛔ `aria-live` so the wait is ANNOUNCED, not only drawn. A screen
            reader otherwise hears nothing at all between the click and the
            page — the same silence sighted users were getting, which is what
            this file is fixing. */}
        <span style={{ fontSize: 'var(--text-base)' }} role="status" aria-live="polite">
          Loading…
        </span>
      </div>
    </>
  );
}
