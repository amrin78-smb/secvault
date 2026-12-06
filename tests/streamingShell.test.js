'use strict';

// tests/streamingShell.test.js
//
// Roadmap 89c, the cache half: the page shell flushes before its data.
//
// ⛔ WHAT THIS GUARDS, AND WHY IT IS A SOURCE-SHAPE TEST DESPITE THIS REPO'S
// RULE ABOUT PREFERRING OUTCOMES. Whether Next actually streams is a fact
// about a RUNNING SERVER and was MEASURED rather than asserted — probed with a
// 4s delay injected into the data region, the `<h1>` flushed at 54ms and the
// data at 4,123ms. `npm test` cannot reach that (nothing here renders a page).
// So what is pinned here is the STRUCTURE that measurement depended on: a
// synchronous page component, the slow work behind a Suspense boundary, and a
// fallback that does not pre-announce an answer. If any of those is undone the
// measurement stops being true and nothing else in the suite would notice.
//
// ⛔ AND v2.244.10 IS WHY THE MEASUREMENT CAME FIRST. Its sibling feature
// shipped a server-component implementation that read as correct, passed its
// own guard, and was measured doing NOTHING — `document.querySelector('h1')`
// was null through the whole wait.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { stripComments } = require('./stripComments');

const ROOT = path.join(__dirname, '..');
const code = (p) => stripComments(fs.readFileSync(path.join(ROOT, p), 'utf8'));

// ⛔ DERIVED FROM THE NAV REGISTRY, so a fallback title cannot drift from the
// h1 the page is about to render — the same both-ends property
// tests/pageTitles.test.js enforces. A title that CHANGES when the data
// arrives is a visible flicker and a correctness bug.
const { loadingTitleFor } = require('../lib/navRegistry');

const STREAMED = [
  { page: 'app/(dashboard)/work/page.js', route: '/work', shellComponent: 'WorkQueuePage', dataComponent: 'WorkQueueData' },
  { page: 'app/(dashboard)/devices/page.js', route: '/devices', shellComponent: 'DevicesPage', dataComponent: 'DevicesData' },
  { page: 'app/(dashboard)/compliance/page.js', route: '/compliance', shellComponent: 'CompliancePage', dataComponent: 'ComplianceData' },
  { page: 'app/(dashboard)/analysis/page.js', route: '/analysis', shellComponent: 'FleetAnalysisPage', dataComponent: 'FleetAnalysisData' },
];

describe('⛔ the shell must be able to flush before the data', () => {
  for (const { page, shellComponent, dataComponent } of STREAMED) {
    it(`${page} — the page component is SYNCHRONOUS`, () => {
      const src = code(page);
      // ⛔ THE LOAD-BEARING LINE. An `async` page component cannot emit a byte
      // until its own promise settles, so no amount of Suspense inside it
      // helps — this is exactly the shape the change replaced.
      assert.match(src, new RegExp(`export default function ${shellComponent}\\(`),
        'an async page component cannot flush a shell');
      assert.doesNotMatch(src, new RegExp(`export default async function ${shellComponent}\\(`));
    });

    it(`${page} — the slow work is behind a Suspense boundary`, () => {
      const src = code(page);
      assert.match(src, /import \{ Suspense \} from 'react'/);
      assert.match(src, new RegExp(`<Suspense`), 'the data region must be suspended');
      assert.match(src, new RegExp(`async function ${dataComponent}\\(`),
        'the awaits must live in an async CHILD, not in the page');
      assert.match(src, new RegExp(`<${dataComponent}\\b`), 'and that child must be rendered');
    });

    it(`${page} — the fallback is PendingRegion, not a fabricated row skeleton`, () => {
      const src = code(page);
      assert.match(src, /fallback=/);
      assert.match(src, /<PendingRegion/,
        'loading.js records the refusal: a fake table of grey bars pre-announces rows that may never arrive');
    });
  }

  it('⛔ /work has exactly ONE Suspense boundary — never one per source', () => {
    // Streaming each source separately would let the first paint render
    // "Nothing is outstanding across any engine" over 11 of 13 sources.
    // `summarise()` computes the band counts over the WHOLE list and
    // `buildWorkQueueAnswer` may not claim an empty queue while a source is
    // missing — so a per-source boundary is the filter-becoming-an-all-clear
    // bug reached through streaming.
    const src = code('app/(dashboard)/work/page.js');
    const n = (src.match(/<Suspense\b/g) || []).length;
    assert.equal(n, 1, `expected exactly one Suspense boundary on /work, found ${n}`);
  });

  it('⛔ a fallback header carries the page NAME and no invented copy', () => {
    // The first draft of this change gave each fallback a subtitle I had
    // written — copy nobody asked for, which would ALSO have changed when the
    // real (view-dependent) subtitle arrived.
    for (const { page, route } of STREAMED) {
      const src = code(page);
      const at = src.indexOf('fallback=');
      if (at < 0) continue;
      const block = src.slice(at, src.indexOf('>', src.indexOf('<PendingRegion', at)));
      const header = /<PageHeader\s+title="([^"]+)"\s*(\/>|subtitle)/.exec(block);
      if (!header) continue;
      assert.doesNotMatch(block.slice(0, block.indexOf('<PendingRegion')), /subtitle=/,
        `${page}: a fallback header must not carry a subtitle — it is not known before the data`);
      const expected = loadingTitleFor(route);
      if (expected) {
        assert.equal(header[1], expected,
          `${page}: the fallback title must equal the nav label, or the title changes when data arrives`);
      }
    }
  });
});

describe('⛔ PendingRegion says "not yet", never "nothing"', () => {
  const src = code('components/ui/PendingRegion.js');

  it('it carries the sentence that stops it reading as an all-clear', () => {
    assert.match(src, /This is not a result yet\. Nothing here says whether anything is outstanding\./,
      'without this a reader who sees a header over a quiet box concludes there is nothing to report');
  });

  it('the wait is ANNOUNCED, not only drawn', () => {
    assert.match(src, /aria-busy="true"/, 'assistive tech must know the subtree is incomplete');
    assert.match(src, /role="status"/);
    assert.match(src, /aria-live="polite"/);
  });

  it('⛔ it is HUELESS — a pending read is neither good news nor bad news', () => {
    assert.doesNotMatch(src, /--sev-|--red\b|--orange\b|--yellow\b|--green\b|--tint-danger|--tint-success/,
      'the same rule NotMeasured and the verify band follow');
  });

  it('⛔ it draws NO fabricated rows, cells or bars', () => {
    // The refusal inherited from loading.js. A row skeleton on a page that can
    // legitimately come back empty pre-announces the opposite answer.
    assert.doesNotMatch(src, /<table|<tr\b|<td\b|<th\b/,
      'a fake table implies a shape the answer may not have');
    const bars = (src.match(/height:\s*\d+/g) || []).length;
    assert.ok(bars <= 1, `expected no bank of fake bars, found ${bars} fixed heights`);
  });

  it('it uses tokens, not literals, so it follows the theme and the corners switch', () => {
    assert.match(src, /var\(--radius\)/);
    assert.doesNotMatch(src, /borderRadius:\s*\d/, 'a literal radius opts out of [data-corners="square"]');
    assert.doesNotMatch(src, /fontSize:\s*\d/, 'the type scale has a named floor (--text-2xs)');
  });
});
