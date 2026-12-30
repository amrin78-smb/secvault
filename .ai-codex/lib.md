# lib/ — Library Export Index

Every export from `lib/`, grouped by file. `[SENSITIVE]` = touches credentials, encryption,
device auth, or config/secret storage — treat any change to these with extra care.

Part 1: `lib/*.js` (root) + `lib/engines/**`. Part 2: `lib/adapters/**` + `lib/feeds/**`.

---

## lib/db.js

`pool` -> `pg.Pool` — singleton PostgreSQL connection pool (`connectionString: DATABASE_URL`); has an `error` listener registered to prevent unhandled-rejection crashes on idle-client errors.

## lib/activityLog.js

`logActivity(pool, {actor, action, deviceId, detail})` -> `Promise<void>` — inserts one `activity_log` audit row; NEVER throws (catches and console.warns on failure).

## lib/apiUtils.js

`isValidUuid(value)` -> `boolean` — regex-checks a string looks like a UUID (8-4-4-4-12 hex), used to guard path params before hitting a UUID-typed SQL column.

## lib/theme.js
(ES module, `'use client'` — exports via `export`, not `module.exports`; only top-level `lib/*.js` file that isn't CommonJS)

`THEME_KEY` -> `string` — `'secvault-theme'`, the localStorage key.
`getTheme()` -> `'light'|'dark'` — reads current `data-theme` attribute off `<html>`.
`applyTheme(theme)` -> `void` — sets/removes `data-theme="dark"` on `<html>`, persists to localStorage, dispatches `secvault:theme` CustomEvent.
`toggleTheme()` -> `'light'|'dark'` — flips current theme via `applyTheme`, returns the new value.
`THEME_INIT_SCRIPT` -> `string` — inline `<script>` body (no-flash theme pre-paint init), injected into `app/layout.js`'s `<head>`.

## lib/credStore.js
[SENSITIVE] — entire file (AES-256-GCM credential encryption)

`encrypt(plaintext)` -> `{encrypted: string, iv: string}` — AES-256-GCM encrypt; `encrypted` = `hex(ciphertext):hex(authTag)`, `iv` = hex. Key from `CREDENTIAL_KEY` env (32-byte hex). [SENSITIVE]
`decrypt(encrypted, iv)` -> `string` (plaintext) — inverse of `encrypt`. [SENSITIVE]
`getCredential(deviceId, credentialType, pool)` -> `Promise<string|null>` — fetches+decrypts latest `device_credentials` row for `(deviceId, credentialType)`. Requires `pool`. [SENSITIVE]
`setCredential(deviceId, credentialType, plaintext, pool)` -> `Promise<void>` — encrypts + `INSERT ... ON CONFLICT (device_id, credential_type) DO UPDATE` (atomic upsert, relies on `UNIQUE(device_id, credential_type)`). Requires `pool`. [SENSITIVE]

## lib/feedStatus.js

`getLastSyncs(pool)` -> `Promise<object[]>` — up to 10 most recent `feed_sync_log` rows (`feed_name, status, started_at, finished_at`).
`getSyncPillStatus(pool, {now})` -> `Promise<{state, ok, label, title, feeds[], lastSyncs[]}>` — one query (`getLatestPerFeed`), then `summarisePill`. `lastSyncs` is attached here.
`summarisePill(feeds)` -> `{state, ok, label, title, feeds[]}` (v2.228.6) — **PURE**, the whole verdict as a function of the per-feed states. ⛔ Split out so it could be tested BY BEHAVIOUR: no `feed_sync_log.status` string can make `feedState` return a state the branch chain does not handle (`feedStatusRank` funnels every unrecognised status into rank 1 and so into `degraded`), so the two defects below were unreachable through the pool-stubbed entry point.
`PILL_STATES` -> `string[]` (v2.228.6) — the NINE states `summarisePill` can return, exported so `Header.js`'s `PILL_TONE` table can be pinned against it. A state with no tone entry falls through `PILL_TONE[state] || PILL_TONE.none` and paints danger red — safe, and still wrong for `uncollected`.
`feedState` also returns **`blocked`** (v2.152.0) — the feed RAN and the publisher REFUSED it, distinct from `skipped` (which is SecVault's own decision). Excluded from the worst-state reduction like `skipped`/`missing`, NAMED in every title, and `FEEDS BLOCKED` when every feed is in that state. `FEED_STATUS_ORDER.blocked = 5`.
`severityOf(state)` -> `number` — rank used by the worst-state reduction. ⛔ An UNLISTED state ranks **-1, worse than `error`**, never `undefined`: `undefined < n` is false, so a state that fell through the `rated` filter used to leave the accumulator on `ok`. The filter and the severity table were coupled by nothing but happening to agree.
⛔ **AND THAT RANKING PROTECTED NOTHING UNTIL v2.228.6 — THE PILL WENT GREEN.** The unlisted state duly won the reduce at -1, matched no `worst === ...` branch, and fell through to the final `return`: **`{state:'ok', ok:true, label:'FEEDS OK'}`**. Measured by injecting one synthetic state into `feedState` and calling the real function — green both beside a clean feed AND when the unlisted feed was the ONLY one. ⛔ The existing test asserted `severityOf()` and passed: the MECHANISM was right and the thing it protected was wrong, one function apart. The fix is a terminal `if (worst !== 'ok')` → state **`unknown`**, label `FEEDS UNKNOWN`, which makes the green return unreachable for anything but a literal `ok`. It enumerates no state names, so it cannot drift out of step with `feedState` the way `STATE_SEVERITY` and the `rated` filter did.
⛔ **BLOCKED + SKIPPED TOGETHER CLAIMED SECVAULT CHOSE NOT TO COLLECT (fixed v2.228.6).** The all-blocked branch was gated `blockedFeeds.length > 0 && skippedFeeds.length === 0`, so ONE skipped feed beside any number of refused ones fell through to the skip sentence — *"Every advisory feed was deliberately skipped on its most recent cycle (…)"* — naming only the skipped feeds. Measured on a synthetic full-coverage cycle (4 blocked, 3 skipped): `FEEDS SKIPPED`, three feeds named, **four publisher refusals neither counted nor named anywhere**. New state **`uncollected`** (`NO ADVISORIES`, hueless) names both groups in separate sentences and **never sums them** — a refusal is not ours to fix and cannot be retried, a skip is a recorded decision, and the two send an operator to different places. Same call `capacityForecast.js` makes between `bytes_not_summable` and `no_log_coverage`. ⛔ Reachable only when EVERY known feed is missing/skipped/blocked; one rated feed still outranks both.
⛔ **`skipped` is its own pill state, and all-skipped is NOT "no sync yet" (v2.148.0).** The never-run branch accepted skipped feeds, then told the operator no feed had EVER completed a sync and that every CVE count was empty for want of data — both false, since a skip is written BY a cycle that ran and made a decision. `PILL_TONE.skipped` is hueless (not amber, not red, not green).
⛔ **The `ok` title names the skipped feeds too.** It listed only `rated`, so on this deployment — where the direct NVD sync is skipped every cycle because the central feed delivered — the evidence behind a green pill had NVD missing from it with no explanation.
⛔ **A skip's recorded reason is not an error count.** `logSkipped()` writes the reason into `errors` (no detail column exists), so `jsonb_array_length` reported `errorCount: 1` for a feed working as designed; `getLatestPerFeed` now zeroes it for `status='skipped'`. Tests: `tests/feedStatusPill.test.js`.

## lib/formatDisplay.js

Added v2.83.0 during the raw-text UI sweep; indexed 2026-09-09. Pure, no DB, CommonJS — the shared
home for "a stored value, in words". Server and client components both import it.

`timeAgo(value)` -> `string|null` — `'4 min ago'` / `'in 2 h'`; `null` (not `'—'`, not `'never'`) when the value is absent or unparseable, so the CALLER decides what absence reads as.
`absoluteUtc(value)` -> `string|null` — `'2026-09-09 08:41 UTC'`. Always paired with `timeAgo` on a `title=`, because a relative time alone cannot be cross-referenced against a device log.
`titleCase(v)` -> `string` — `snake_case`/`kebab-case` enum to `'Snake Case'`. For vendor action words and status enums with no curated label.
`FEED_LABELS` -> `object` — feed slug to product name (`nvd` -> `'NVD'`, `kev` -> `'CISA KEV'`).
`feedStatusRank(status)` -> `number` — sort order for feed status. ⛔ An UNKNOWN status ranks as bad (`1`), not good — a status this app has never seen is not evidence things are fine.
`newestFeedAt(rows)` -> `Date|null` — newest `finished_at || started_at` across feed rows. ⛔ The column is `finished_at`; asking for `completed_at` here and on the dashboard is what took `/` down on 2026-09-09 (gotchas.md).
`STANDARD_LABELS` / `standardLabel(key)` -> `string` — compliance standard DB key to its real name (`PCI_DSS` -> `'PCI DSS'`). Unrecognised keys fall through to `titleCase`, never to a guess.

## lib/reports/ruleRiskByTraffic.js + ruleRiskByTrafficPdf.js (Phase 4, v2.158.0)

The fusion report: which rules carry the traffic, and which of those also carry a hygiene finding.
Pure-ish data layer (`buildRuleRiskData`, `headlineSentence`, `worstFinding`) plus a renderer that
leads with a bar chart, red where a busiest rule also has a finding.

⛔ **THE RANKED UNIT IS `loggedHits`, NEVER `effectiveHitCount`, AND THIS IS THE WHOLE
CORRECTNESS OF THE REPORT.** `ruleHitCorrelation.js` defines `effectiveHitCount` as the DEVICE's own
counter where one exists, falling back to logs — the right call for `unused`, and wrong here for two
independent reasons measured live 2026-09-21:
1. a PAN-OS counter is CUMULATIVE SINCE ITS LAST RESET, not windowed. Against the same rule's 30-day
   logged hits it ran **33x to 1,076x** (`Allow-M365-MDE-Intune`: 4,183,915,499 vs 3,886,420);
2. every device's counter resets on its own unknown date, so the ratio between two rules on two
   firewalls means nothing. `IDC FW`'s `PRIVATE TO DMZ1` showed **4.0 billion lifetime hits and ZERO
   logged hits in 30 days** — under the old measure the fleet's 4th busiest rule, on evidence about
   nothing recent. The counter is KEPT and SHOWN as `lifetimeHits`, labelled lifetime, never summed
   and never compared between rows.

⛔ **THE DEFAULT WINDOW IS 7 DAYS, BY MEASUREMENT.** A rule is MEASURED only if its firewall logged
throughout the window (`MIN_COVERAGE_RATIO` 0.9). The collector holds ~313 hours, so a 30-day window
sits at 0.43 coverage: **0 of 15 devices covered, 278 of 1,283 rules measurable, ZERO cleanup
candidates**. At 7 days all 15 pass, 1,235 rules are measurable and 566 candidates appear. The engine
is right at both; the window was wrong.

⛔ **AN EMPTY CLEANUP LIST IS THE MOST DANGEROUS OUTPUT HERE**, because its next step is deleting
firewall rules. `cleanupMeasurable` is the denominator: zero candidates out of zero answerable rules
is a coverage gap, zero out of a thousand is good news, and they render differently — including the
COVER CHIP, which shows a hueless dash rather than `0` (caught by rendering the 30-day document,
where the chip said 0 under a note explaining it could not look). `headlineSentence` leads with the
coverage failure and the words "nothing here may be read as a cleanup list".

⛔ **A SLUG IS NOT AN EXPLANATION (v2.190.0+).** `UNMEASURED_REASON` gained `insufficient-history`
and `no-rule-identity` (joining `no-coverage` / `window-too-short` / `rule-logging-disabled`), and the
PDF's `unmeasuredReasonText[k] || k` fallback is REPLACED by the exported `unmeasuredReasonPhrase()`.
At `days: 30` the dominant line read literally **`970 — insufficient-history`**, which an operator
reads as a fault on their firewalls; it now says this is a limit of SecVault's OWN log history. ⛔ An
UNMAPPED code renders *"SecVault holds no explanation for this state (<code>), so why these rules
could not be measured is itself unknown"* — the code appears only parenthesised inside a sentence,
never alone. A test asserts the `|| k` form is GONE from the renderer, not merely unreachable.

⛔ **THREE MORE CONDITIONS ON A CLEANUP CANDIDATE, because its next step is deleting a rule.** Beyond
`windowHits === 0 && evidence === 'measured-zero'` the filter now requires `deletionEvidence === true`
(so an A3 NAME-grade zero can never authorise a removal), `!(lifetimeHits > 0)` (the device's own
counter disagreeing with the window outranks the window) and a non-null `worstFinding` (a RISK
finding, not merely any finding). Live: **410 -> 106 candidates, and 299 rules carrying real lifetime
hits left the list entirely** — every one of them a rule this report was offering for deletion while
the firewall itself said it had matched traffic.

⛔ **`RISK_FINDINGS` EXCLUDES THREE TYPES DELIBERATELY**, each wrong in its own way on a table of
the busiest rules: `unused` is the opposite claim, `correlation` is a merge suggestion about ruleset
complexity, `reorder_candidate` is a performance hint whose whole argument IS being busy. ⛔ And
`log_disabled` can never reach the busiest list BY CONSTRUCTION — a rule that cannot emit a log line
is `rule-logging-disabled`, i.e. unmeasured — which the document states rather than leaving as a
silent dead entry.

⛔ **The Pareto cap is DISCLOSED when it bites.** `MAX_BUSIEST` 25 against a 0.8 target; the
headline says the list "stops at N because that is this report's limit, not because the traffic ran
out" and names how many rules carried traffic. Same failure as the work queue's `PER_SOURCE_CAP`.

Pinned by `tests/ruleRiskByTraffic.test.js` (19 cases, 5 mutations verified).

## lib/engines/complianceReport.js — scope (v2.166.0)

`generateReportPdf(pool, { standard, deviceId })` — both axes optional and independent. `deviceId` narrows every read in SQL (scores, findings appendix, and BOTH coverage denominators); an unresolvable one returns `null` → 404. New export `summaryFromPerDevice`. Full rules: `.ai-codex/compliance-pipeline.md`.

## configDiff readability — names, headings and corruption (v2.174.0)

`lib/engines/configDiff.js` + `lib/configDiffDisplay.js`. Measured on 189 live
`config_diffs`: entries carrying a plain-English description went **77.4% -> 94.9%**, and
`tree.`-prefixed entries **55/573 -> 580/580**.

- `nameTreePath(path)` names a PAN-OS CLI/brace-grammar path (`tree.address.<name>`,
  `tree.shared.local-user-database.user-group.<group>.user[N]`). ⛔ It anchors on a SECTION
  PREFIX and a FIELD SUFFIX and **never splits on `.`** — the names carry dots and spaces.
  Called twice: LAST (as the fallback) and FIRST when the remainder holds a dot or space,
  because those are exactly the names a dot-splitting builder states wrongly as fact
  (`Address object "NW_GoogleCloud-10"`).
  ⛔ A tail is a FIELD only when its first token is real PAN-OS schema (`TREE_FIELD_TOKENS`)
  or the value is scalar — otherwise the live FQDN objects (`tree.address.adobe.com`) read
  `Address object "adobe"'s com was added`: an object that is not on the device and a setting
  that does not exist.
- `classifyPath()` recovers a RULE name the same way. ⛔ It used to take the first segment, so
  the live rule `Allow_URL_tfcc.fisheries.go.th` was reported as `Allow_URL_tfcc` — **a rule
  that does not exist**, named on the page an operator reads to see what changed. 47 of 1,780
  live rules carry a dot. The search for the field token starts at index 1, so a rule NAMED
  after a field still resolves.
- ⛔ `PATH_SHAPE_VIOLATION` was `/[\s{}]/` — ANY whitespace — and a space is LEGAL in a PAN-OS
  name (`65.32 allow all`, `Batch Scan for 27.254.123.18`, `HR TO Jobsdb.`). Every one
  rendered as "(unreadable path…)", including in the RULE NAME column. That is the
  failed-read-as-a-fact rule inverted: a good read recorded as a failure, which costs the
  operator's trust just as fast. Now braces, control characters or a RUN of whitespace only.
- `sectionNoun` singularises every word and detects an acronym/proper noun by SHAPE (a capital
  after the first letter), not a list that goes stale. Gone: `1 dn`, `2 global protects`,
  `system infos`, `password policys`.
- `headingNamesObject(description, value)` (`configDiffDisplay.js`) — does the heading already
  contain the object's name? ⛔ Replaces `hasDescription`, which only meant "a description
  exists": two builders are name-blind by design, so the name row was dropped from the table
  while the heading never showed it.
- Corruption is bounded AT THE SOURCE — a shape-violating or over-long segment becomes
  `Other (unreadable)`, so the section HEADING is bounded too, not just the summary. The
  `change-summary-readability` backfill is at **revision 2** so deployed servers re-derive.

Tests: `configDiffTreePaths`, `configDiffHeadings`, `configDiffHeadingName`,
`configDiffRuleNames`, `configDiffReadability`, `configDiffDisplay`.

## lib/configDiffDisplay.js (v2.172.0)

Pure. Turns one changed config object into the rows of the Field | Value table under a diff row. `flattenForDisplay` presents one level of nesting (a PAN-OS service object's `protocol.tcp.port`) instead of dumping raw JSON; `displayRowsFor` also drops the object's own name row when the heading above already names it. ⛔ Past its depth/width bounds it returns `null` so the caller falls back to raw JSON — it never truncates a table into looking complete. ⛔ Extracted from `components/config/DiffViewer.js` so it could be tested at all.

## lib/engines/complianceFreshness.js (v2.165.0)

Pure. How old is a compliance result? `freshnessOf(evidenceAt, now, env)` grades ONE timestamp into
`fresh|ageing|stale|never|unknown` at 2x/7x `CONFIG_PULL_INTERVAL_HOURS`;
`complianceFreshness({evidenceAt, evaluatedAt})` takes both, grades on the EVIDENCE (config
collection) time and reports `evaluationLagHours` / `evaluatedAgainstOldConfig`. Plus `ageLabel`,
`freshnessNote`, `summariseFreshness` (fleet roll-up naming who is behind), `pullIntervalHours`.

⛔ Grading on `audit_findings.detected_at` flatters: the auditor reads the newest `device_configs`
row whatever its age and stamps `now()`. Full rationale and the live measurements:
`.ai-codex/compliance-pipeline.md`.

## lib/engines/capacityForecast.js + capacityForecastData.js (v2.225.0)

Per-device daily traffic volume, trend, and a projection ONLY where the trend separates from the
device's own variation. PURE engine + pool-first plumbing (3 statements). Read-time; **no schema
change, no cron job**. Rendered by `/capacity`, labelled **"Bandwidth trend"**.

Method: **Theil–Sen** for magnitude, **Mann–Kendall** for direction, **Sen's interval** (from MK's
`Var(S)`) for uncertainty — chosen so the interval excludes zero EXACTLY when MK rejects, which means
the engine cannot print a direction its own interval contradicts (asserted by a test).

⛔ **THE 13-DAY GATE IS DERIVED.** `minObservationsFor(0.9) = 20` slopes must sit beneath the
interval's lower order statistic `M1 = (N − z√Var(S))/2`, solved for the smallest n: n=12 → 18 ✗,
n=13 → 22 ✓. ⛔ It counts **DAYS, not PAIRS** — 20 pairwise slopes are reached at n=7, so counting
pairs would arm the model at a week while appearing to satisfy a 20-observation gate.

⛔ **THE CONTROL WAS MEASURED, NOT INHERITED.** Each device's own daily values shuffled (trend
destroyed, distribution kept), 40 reps: fires 4.1–6.1% at every window length, so MK's nominal 5%
holds on this data and no inflation factor is warranted. ⛔ **A robust percentile band was tried and
REFUSED**: the 10th–90th of pairwise slopes straddles zero on ALL TEN forecastable devices — a
detector that cannot fire anywhere on the fleet it was measured against.

⛔ **A DAY IS AN OBSERVATION ONLY WITH 24 BYTE-BEARING HOURS.** Partials are counted and excluded;
missing days are absent, never zero. Measured cost of getting it wrong: counting partials flips
TFM-RN's trend SIGN (+0.0141 → −0.0625 GB/day), because one 3-hour day holds 13.3 GB against a
~180 GB typical day. This is also what stops a deploy gap reading as a traffic drop.

⛔ **TWO "CANNOT FORECAST" REASONS, NEVER SUMMED**: `bytes_not_summable` (PERMANENT — the vendor's
counters are cumulative; 5 devices, all Fortinet) and `no_log_coverage` (CLEARABLE; 1 device). A test
asserts no combined total exists. ⛔ And `bytes_not_summable` is decided from an **UNBOUNDED** probe,
not inside the lookback window — deciding it inside the window asserted a permanent vendor
limitation about a firewall whose byte history was merely older than the window.

⛔ `FORECAST_CLAIM` is pinned against `will` / `guaranteed` / `exactly` across **every string the
engine can emit**, with a meta-assertion that the harvester actually found strings so the scan
cannot pass by matching nothing. Pinned by `tests/capacityForecast.test.js` (95 cases, 23 mutations
— 22 red; the one that survived did so correctly, because `round()` already refuses non-finite
values, and the test now asserts both halves of that doubled protection rather than mistaking one
for the whole).

## lib/reports/customReport.js + customReportData.js (v2.225.0)

A named, saved selection of 9 sections over 6 datasets, each dataset being the shipped report's own
`buildXData`/`gather…` — nothing is recomputed. Pure half holds the section registry, validation,
capability ranking and the renderer (pdfkit required lazily).

⛔ **CAVEATS ARE RENDERED BY THE FRAMEWORK, NOT THE SECTION.** Each entry declares `caveats(data)`
and `validateRegistry()` refuses a section without one; a `caveats()` that THROWS yields an explicit
"read this section as unqualified", never `[]` — an empty array means "nothing to qualify", the
opposite claim. A user-chosen layout must not be able to strip the sentence that makes a figure
honest.
⛔ **`CUSTOM_REPORT_CAPABILITY` is ONE constant shared with the catalogue entry** so they cannot
drift; `requiredCapability()` returns the strictest section's and an UNRANKED value wins
(`Infinity`), so a typo escalates rather than slips; `assertCapabilityFloor()` refuses to render by
name if a section exceeds the declared capability.
⛔ **A withdrawn section is named three times and never dropped**; all-withdrawn throws before a
byte is buffered. A section id is CODE, so a saved report can outlive it.
Pinned by `tests/customReport.test.js` (56 cases, 12 mutations verified).

## lib/engines/reportSchedule.js + reportScheduleData.js (v2.225.0)

Scheduled delivery of any entry in `lib/reports/catalogue.js`. `reportSchedule.js` is PURE with
**zero requires**, so the client panel can import `describeSchedule` directly (the
`lib/licenceBanner.js` contract). `reportScheduleData.js` takes `pool` first.

Pure: `FREQUENCIES`, `DAY_NAMES`, `DUE_REASONS`, `MAX_DAY_OF_MONTH`, `periodKeyFor`, `dueState`,
`describeSchedule`, `validateSchedule`.
Pool: `listSchedules`, `getSchedule`, `createSchedule`, `updateSchedule`, `deleteSchedule`,
`resolveDueSchedules`, `runReportScheduleJob`, plus `evaluateSchedules` (one shared loader so the job
can report EVERY skip reason, not only the due ones), `listDeliveries`, `recipientCount`,
`formatScheduleSummary`.

⛔ **NO STORED `next_run_at`** — `dueState(schedule, now, lastSuccessPeriod)` derives it, and
`period` is the firing SLOT (`YYYY-MM-DD` / `YYYY-Www` / `YYYY-MM`), never a timestamp. See
`.ai-codex/schema.md`.
⛔ **An UNREADABLE last-delivery SKIPS rather than delivering**, and the skip goes into
`summary.errors`: a late report is fixed by the next tick, a duplicated audit PDF cannot be unsent.
A guard that only skipped, without the error, would be a silently stuck schedule.
⛔ **`runReportScheduleJob` NEVER THROWS** — per-schedule failures are returned in the summary, like
`runConfigRetention()`, so one bad schedule cannot stop the others.
⛔ **ISO week arithmetic is its own trap**: the week-numbering YEAR is not the calendar year at a
year boundary, and ISO day position is not `Date#getDay()` (Sunday is 0 there and 7 in ISO). Both
were caught by mutation rather than by review.
⛔ **A withdrawn `report_id` writes a NAMED error row**, never a silent skip. Pinned by
`tests/reportSchedule.test.js` (52 assertions, 10 mutations verified). ⛔ One guard the author wrote
was FAKE and the mutation exposed it: a `hasOwnProperty` test wrapped the history read with a
comment calling it *the* guard, but an absent property is `undefined` either way, so the mutation
changed nothing and the test stayed green — a guard that cannot fire, behind a test that could not
see it. Removed, and the invariant is asserted where it actually lives.

## lib/engines/complianceCoverage.js (v2.163.0)

PURE, no pool. `COVERAGE_CLAIM`, `GRADES`, `GRADE_*`, `gradeFor`, `buildStandardCoverage`,
`buildCoverageSet`, `coverageEvidence`. Per standard: mapped / applicable-to-vendor / evaluated /
gradeable / `na`, plus an evidence grade on the ABSOLUTE gradeable-check count (thin <= 7, moderate
8-19, broad >= 20). Live: NIST thin, PCI+SANS moderate, ISO+CIS broad.

⛔ No framework total is invented — see CLAUDE.md's "A per-standard score is a share of OUR OWN
checks". ⛔ The grade keys on DISTINCT CHECKS, never on finding rows (a finding is a device x check
pair, so 7 checks produce 91 rows on this fleet). ⛔ `unknown` (read failed) is distinct from `none`
(nothing ran). Pinned by `tests/complianceCoverage.test.js` (48 cases, 19 mutations verified — two
survived the first pass and both were real test gaps: an unreachable fallback branch, and a
`libraryCoverage()` that fabricated a library size on a failed read).

**Device grain, added v2.225.0**: `DEVICE_COVERAGE_CLAIM`, `deviceGradeFor`,
`DEVICE_GRADE_THIN_MAX` (**13**) / `DEVICE_GRADE_BROAD_MIN` (20, aliased to the standard one),
`buildDeviceCoverage`, `buildDeviceCoverageSet`, `deviceCoverageEvidence`. Same contract: pure,
every figure supplied by the caller, `scorePct` carried through verbatim.
⛔ **`gradeFor` is UNTOUCHED and the two grains are separate functions** that disagree on exactly
8-13 — reusing the standard bands would have graded a 9-check firewall `moderate`, which is the
defect this was built to fix. ⛔ `DEVICE_GRADE_THIN_MAX = 13` is `cisco_asa`'s full applicable count
(3 vendor + 10 shared), the lowest ceiling any supported vendor has, so a device at or below it
cannot have been broadly measured by construction — the derivation, not the number, is what survives
a library resize. ⛔ A distinct-check count exceeding `applicable` is `inconsistent` -> grade
`unknown` -> `—`, never a printed impossible number. Pinned by
`tests/complianceDeviceCoverage.test.js` (63 cases incl. react-dom/server renders, 14 mutations
verified — one ESCAPED first time because the hueless assertion counted `var(--unmeasured)`
occurrences that the count text also carries, so green pips passed; rewritten to isolate each cell
and assert the ABSENCE of every severity token).

## lib/engines/complianceTrend.js (v2.227.0)

The compliance history, charted for the first time. `fleet_dashboard_snapshots` has carried
`compliance_overall_score` AND `compliance_by_standard` nightly since the table existed, and
nothing read it as a SERIES — `ComplianceScoreWidget` reads it `LIMIT 1`. PURE; the chart is
`components/compliance/ComplianceTrendChart.js`.

⛔ **FOUR DAY-STATES, NOT TWO, AND BOTH ABSENCES BREAK THE LINE**: `measured` (a finite 0-100),
`unmeasurable` (a row exists, score is NULL — the job ran, nothing was gradeable),
`not_recorded` (NO ROW for that date — the four lost cron days CLAUDE.md records) and
`unreadable` (a value that is not a usable percentage). An absent date is emitted as its own
point so a categorical axis cannot stand the two surviving snapshots side by side and draw a
straight line across the hole. ⛔ **Interior only** — days before the first snapshot are never
padded, because "the job had not started" is not "the job was down".

⛔ **THE TWO GAP CAUSES ARE NEVER SUMMED** and a test fails on a field named like a combined
total: a lost nightly tick is an ENGINE problem and "nothing gradeable" is a COVERAGE problem,
with different first steps. Same call `capacityForecast.js` makes refusing to add
`bytes_not_summable` to `no_log_coverage`.

⛔ **A DELTA NEEDS TWO READABLE ENDPOINTS** — fewer than two reports null, never 0, which reads
as "no change". ⛔ **The Y axis is pinned `[0,100]`**, never recharts' auto-fit, which would
draw a 71→73 fortnight as a dramatic climb. ⛔ **`MAX_SPAN_DAYS` (400)** truncates from the OLD
end and reports it, so one stray ancient `snapshot_date` cannot generate ~20k absent points.
⛔ **No six-hue series palette** — the severity ramp is a risk claim and violet is
evidence-only, so all six sit in one cool family separated by DASH PATTERN, with the exact
numbers in a table beneath.

⛔ **A BUG ITS OWN TESTS FOUND: `readScore([])` returned a MEASURED 0%.** `Number([])` is 0,
finite and in range, so an empty array would have plotted as a confident 0% compliance. Fixed
with a type check before the coercion. `tests/complianceTrend.test.js`, 49 cases, 8/8 mutations
killed.

## lib/engines/complianceControls.js + complianceControlsData.js (v2.227.0)

The check library read on the CHECK axis instead of the device axis — the data behind
`/compliance/controls`. Pure engine + pool-taking loader, the same split
`segmentation`/`segmentationData` uses.

⛔ **A CONTROL HAS NO SINGLE FLEET-WIDE STATUS.** `audit_findings` rows are (device, check)
PAIRS, so one control is failing on four firewalls and passing on eleven at the same time.
`buildControl()` therefore returns a DISTRIBUTION plus a roll-up state, and every number it
emits is a count of FIREWALLS. `summariseControls()` keeps `failingControls` (checks) and
`failingPairs` (answers) as separately named fields for the same reason v2.163.0 keeps the
standard-grain units apart.

⛔ **SEVEN STATES, AND THE FOUR NON-FAILURES ARE NOT INTERCHANGEABLE**: `failing` /
`warning` / `not_measured` (applicable and unanswered — CLEARABLE) / `partial` ("passing
where measured" — passing everywhere it was asked, and not asked everywhere) / `clean` /
`not_evaluable` (`predicate_type: 'not_evaluable_from_config'` — PERMANENT) /
`not_applicable`. `partial` is the state the view exists to surface: a control passing on 3
of 16 applicable firewalls is not a green tick. All four non-failure states are toned
`unmeasured` and carry NO hue.

⛔ **A MEASUREMENT OUTRANKS A DECLARATION** — `fail`/`warning` are tested before
`not_evaluable_from_config`. ⛔ **A duplicated (device, check) pair collapses to the WORST
status**, never the first. ⛔ **An unrecognised `audit_findings.status` is counted as
`unreadable`** (that column has no CHECK constraint) and can never produce `clean`.
⛔ **An unreadable applicable count leaves `notEvaluatedDeviceCount` null**, which blocks
`clean` — completeness we cannot prove is not claimed.

`gatherControls(pool)` THROWS on the library, findings or vendor-scope read rather than
returning an empty library: `[]` here renders in green as "no control is failing". The
EXCEPTIONS read alone fails soft, to `null` (never `0`), and reuses `exceptionState()` in JS
rather than re-expressing "is this live" as a second SQL predicate. Registered in
`scripts/dbCheck.js`. `tests/complianceControls.test.js`, 36 cases, 10/10 mutations killed.

## lib/engines/complianceExceptions.js — fleet reads (v2.227.0)

`listFleetExceptions(pool)` and `countFleetFailingChecks(pool)` back
`/compliance/exceptions`. The JUDGEMENT is unchanged — `describeExceptions` and
`summariseExceptions` are reused verbatim — so the fleet page and the device panel can never
disagree about whether an acceptance is live.

⛔ `listFleetExceptions` **appends** `JOIN devices d ON d.id = ce.device_id AND d.active = true`
to the shared `EXCEPTION_SELECT` rather than restating it. A second copy would drift, and the
first thing to diverge would be the LEFT-ness of the two existing joins — at which point a
withdrawn check or a never-audited device silently drops an operator's decision off the fleet
page while it still shows on the device page. ⛔ The inner join is also what excludes a
DEACTIVATED firewall: counting its acceptances would report risk accepted on machines nobody
manages. ⛔ The device NAME is fetched separately so the column list stays byte-identical.

⛔ `countFleetFailingChecks` counts (firewall, check) PAIRS, not DISTINCT checks — the unit
`covers` uses, so `unaccepted = failing - covering` subtracts like for like. ⛔ It returns
**null**, never 0, on an unreadable count (`Number(null)` is 0 and 0 is finite), and
`summariseExceptions` already suppresses `unaccepted` entirely on a null rather than claiming
full cover.

Registered in `scripts/dbCheck.js` — the exceptions engine was in that registry **nowhere at
all** before v2.227.0, because the completeness guard only insists on `lib/engines/*Data.js`
and this one keeps its storage in the engine file. `tests/complianceFleetExceptions.test.js`,
13 cases, 5/5 mutations killed.

## lib/engines/complianceExceptions.js (v2.163.0)

Pool-taking storage plus PURE state helpers: `exceptionState`, `describeException(s)`,
`summariseExceptions`, `validateExpiry`, `listExceptions`, `listFailingChecks`, `createException`,
`revokeException`, `getExceptionView`. Full rules in CLAUDE.md's "Compliance exceptions" section.
The three that bite: the score is computed WITHOUT exceptions and `summariseExceptions` has no
score-shaped field (pinned); the slug/UUID join always routes through `audit_checks` (pinned
NEGATIVELY — the wrong forms are asserted absent); and `expires_at` is mandatory with expiry
resolved at read time. `tests/complianceExceptions.test.js`, 64 cases, 30/30 mutations killed.

## scripts/runTests.js (v2.195.0) — what `npm test` runs

Enumerates `tests/**/*.test.js` in JS and spawns `node --test <files…>`. ⛔ Replaces
`node --test tests/`, which is **Node-20-only**: on Node 22 and 24 the DIRECTORY form resolves as a
MODULE and the run dies with `Cannot find module '<repo>/tests'`, reporting `# fail 1` over ZERO
executed tests — a suite that never started, wearing the summary of one ordinary failure. The dev
box runs Node 22 and the server Node 20, so a command working on only one is not a gate. ⛔ The
shell-glob alternative is not portable either (npm uses `cmd.exe` on Windows, which does not glob).
⛔ **Fewer than `MIN_EXPECTED_FILES` test files is a FAILURE**: `node --test` with no files exits 0,
so a wrong directory would turn the main gate into a green tick over nothing. Forwards extra argv.

## tests/psScripts.js (v2.195.0) — the one PowerShell-authority decision

`readPs` / `readAllPs` / `powershellHost` / `runPsProbe`. ⛔ **Windows PowerShell 5.1 is the only
authority**: `pwsh` accepts `&&`, `||`, `??`, `?:` and `?.`, which 5.1 REJECTS, so a green pwsh run
would certify a script that cannot execute on the server. ⛔ Off Windows `powershellHost()` returns
`exe: null` and the caller SKIPS with the reason printed — never a pass, never `spawnSync powershell
ENOENT` (which is what killed the whole suite on the Linux dev box). `SECVAULT_ALLOW_PWSH=1` is an
opt-in spot-check whose reason still says NOT authoritative. ⛔ `readPs` normalises CRLF→LF: a
Windows checkout stores `.ps1` with CRLF, and `split('\n')[n]` then yields a line with a trailing
`\r` against which every anchored regex silently stops matching.

## scripts/apiSweep.js + scripts/dbCheck.js (v2.163.0)

The two gates added beside `npm run smoke`; see CLAUDE.md's "three gates OUTSIDE npm test" table
for what each proves, what neither covers, and the live 500 `apisweep` found on its first run.
Harnesses: `tests/apiSweepHarness.test.js` (66 cases, 12/12 mutations) and
`tests/dbCheckHarness.test.js` (59 cases, 17/17).

## lib/syslog/applications.js (v2.157.0)

The single source of truth for what an application string and a URL-category string MEAN, beside
`actions.js` and for the same reason that file exists. Exports `UNATTRIBUTED_APPLICATIONS` /
`isUnattributedApplication` and `UNCLASSIFIED_URL_CATEGORIES` / `isUnclassifiedCategory`.

⛔ A TRANSPORT IS NOT AN APPLICATION AND A NON-ANSWER IS NOT A CATEGORY. `ssl`, `quic-base`,
`web-browsing`, `unknown-tcp`, `incomplete`, `insufficient-data` and FortiOS's `tcp/8443` /
`udp/29810` / `icmp6/131/0` shapes are the firewall naming a transport or declaring that it could
not identify the session. Measured 24h on the live fleet, `ssl` alone is **869 GB against YouTube's
4.2 GB**, so a single list ranked by size answers "what is using our bandwidth" with "encrypted
traffic we did not identify", three times, before naming anything a person would recognise. Same
for `any` / `unscanned` / `license-expired` / `not-resolved` on the category side: they were
**34.2M of 43.7M sessions (78%)**, an order of magnitude larger than every real category put
together.

⛔ THE CRITERION IS THE VENDOR'S OWN MEANING, NOT OUR INTEREST, and nothing is ever DROPPED —
both buckets are returned whole with their totals and every caller prints them. A real application
moved here because it looked dull would be a report editing its own evidence.

⛔ `license-expired` IS AN OPERATIONAL FINDING WEARING A CATEGORY'S CLOTHES. Live: SMT (2.8M
sessions) and TUG (0.6M) hold a lapsed PAN-DB subscription, so they classify NOTHING — their users
vanish from every category figure while their traffic still counts everywhere else, and the picture
reads as though those sites are not being visited. A coverage hole that looks like good news. Both
the PDF and the panel name the firewalls and lead with it.

## lib/syslog/webActivityText.js (v2.157.0, `noVolumeReason` rebuilt v2.237.10)

Pure sentence builders for the web-activity panel: `fmtBytes`, `volumeAttributionSentence`,
`categoryCaveatSentence`, `coverageSentence`, `noVolumeReason`, plus the exported
`RELOGGED_SESSION_VENDORS`. Separate from the component because
JSX cannot be required by `node:test` (no transform in this repo, deliberately) and because **the
sentences ARE the feature** — two bar charts are almost incapable of being wrong, the three claims
beside them are where a plausible wrong answer renders perfectly. Pinned by `tests/webActivity.test.js`
(22 cases, 4 mutations verified).

⛔ **`noVolumeReason` HAD TWO BRANCHES FOR THREE FACTS, AND REPORTED THE THIRD AS THE FIRST
(fixed v2.237.10).** It gated on `bytesCapable > 0` alone, so every per-device case that fell
through was told *"This firewall re-logs a session with a running cumulative byte counter"* — a
VENDOR MECHANISM, asserted with nothing having read one — while the docblock directly above it
stated the rule being broken (*"'WE MAY NOT SUM THIS' AND 'THERE WAS NO TRAFFIC' ARE OPPOSITE
FACTS"*). ⛔ **Measured on production 2026-11-25: StarUnion (10.248.40.254)** sends ~476 events a
day and every one is a PAN-OS `audit` record from a `log-critical-activity` profile with no
application, no protocol and no byte field — so it produces **no `syslog_app_hourly` row at all**
(`APP_INSERT` requires an application or a protocol), its `bytesReported` is NULL, and it is counted
in neither `bytesCapable` nor `bytesIncapable`. Its vendor has never been identified by any parser
either (`discovered_devices.observed_vendor` NULL since 2026-09-08 under a COALESCE that never
erases), so the panel named a byte counter on a firewall whose log format SecVault cannot read.
⛔ **THE TRI-STATE ALREADY EXISTED AND NOTHING CONSULTED IT** — `coverage[].bytesReported` is
exactly this distinction and its SQL comment says why it is tri-state: `true` summable, `false` rows
arrived with none summable, `null` nothing reached the rollup. ⛔ **IT DEGRADES TOWARD "WE DO NOT
KNOW"**: an absent coverage row or any unenumerated shape says SecVault could not establish why
rather than picking the likeliest cause.
⛔ **THE MECHANISM IS VENDOR-GATED, NOT AN `else`.** `RELOGGED_SESSION_VENDORS` is
`fortinet`/`juniper` (hard-coded `bytesSummable: false`, both measured — Junos over-counts 2.55x)
plus `sophos` (session end only) and `sonicwall` (close only). **PAN-OS gates on `isTraffic`, so a
Palo Alto forwarding only THREAT logs reaches `bytesReported === false` with counters that are NOT
cumulative** — naming the mechanism for every unsummable firewall is the same fabricated claim one
branch over.
⛔ **THE SAME CLAIM WAS IN TWO SIBLING SENTENCES AND ALL THREE MOVED TOGETHER**, because fixing
one of N is the trap this codebase records repeatedly. `coverageSentence`'s fleet clause asserted it
of a COUNT of devices; `lib/reports/trafficActivity.js`'s `coverageSentence` asserted it of a **named
list**, and that one reads `syslog_rollup_hourly` — which EVERY event reaches — so StarUnion is
**named by the PDF** rather than falling into the panel's unknown bucket. Both now state the reason
generally and claim it of no individual firewall.

## lib/syslog/trafficStats.js — getWebActivity (v2.157.0)

Feeds `WebActivityPanel` on both the fleet Traffic tab and every firewall's. Returns FOUR things and
a caller must show all four: `identified` (by BYTES), `unattributed` (kept whole), `categories`
(classified/unclassified split, plus `licenceLapsed`), `coverage` (per firewall, how much it names).

⛔ IT DOES NOT REPLACE `getTopApplications`, which ranks every application string by EVENT COUNT —
the right shape for "what is chatty" and the reason `ssl`, `dns-base` and `ping` sit on top of it.
One list cannot be both.

⛔ BYTES ARE SCOPED TO THE DEVICES WHOSE COUNTERS MAY BE SUMMED, established first from the same
rollup the traffic totals use, so this widget and the Traffic Activity PDF always describe the same
firewalls. FortiOS re-logs a session with a running cumulative counter; on this fleet that is 5 of
16 devices and `bytesCapable` is 10. A Fortinet-scoped call returns `identified: []` with
`bytesCapable: 0`, and the panel prints WHY rather than rendering empty — "we may not sum this" and
"there was no traffic" are opposite facts.

⛔ `namedRatio` IS TRI-STATE. A firewall that sent nothing to the rollup is `null`, never 0 — 0%
would state our coverage gap as a fact about their device. Live: every PAN-OS names 100%, four of
five FortiGates name under half, OKF(F2) names 3%.

⛔ **`bytesReported` IS TRI-STATE TOO, AND THE THIRD STATE WENT UNREAD FOR ITS WHOLE LIFE.** The
`FILTER (WHERE a.device_id IS NOT NULL)` is what makes it so, and only `noVolumeReason` (v2.237.10)
ever consulted the distinction: `null` means nothing reached `syslog_app_hourly` — which a device
sending no application AND no protocol cannot, since `APP_INSERT` requires one of them — so such a
firewall is in neither `bytesCapable` nor `bytesIncapable`. ⛔ A device in that state is INVISIBLE
to `bytesIncapable`, so any sentence built from that list alone cannot describe it.

## lib/reports/chassis.js — charts (v2.157.0)

`drawBarChart` / `drawDonut` / `drawTimeSeries` / `chartColor` / `fmtCompact`, plus `ALLOWED_RAMP`
and `DENIED_RAMP`. Hand-rolled pdfkit vectors — **no charting library**, same call as the topology
map, because `npm ci` runs on a firewall-management box and a donut is thirty lines of arithmetic.

⛔ A CHART MAY NOT HIDE WHAT A TABLE WOULD HAVE SHOWN, and all four rules are pinned by
`tests/reportCharts.test.js` (12 cases, 4 mutations verified):
- an unmeasured bar row gets a HUELESS RULE across its track and an em dash, never a short bar and
  never a 0; the scale comes from the largest MEASURED value;
- a donut slice marked `unmeasured` is drawn at true size in `UNMEASURED` and EXCLUDED from the
  percentages — dropping it would re-normalise the ring, including it would imply we know its share;
- a `null` point in a time series is a hueless baseline tick, never a zero-height bar: an hour with
  no data and an hour with no traffic are different facts and closing the line over the first
  invents a smooth trend. A real 0 is still a measurement and is NOT drawn as a gap;
- `max` truncates SILENTLY, so every call site spells it out. A chart sliced to 15 by its caller
  rendered 10 and looked complete — the work queue's `PER_SOURCE_CAP` failure, in a picture.

⛔ NO GREY AND NO NAVY IN `CHART_PALETTE`. Both were in the first version; `UNMEASURED` grey is
this product's printed mark for "we could not measure this" and NAVY is the chrome, so a category
in either reads as a non-answer. Observed live: `ms-ds-smbv3` rendered in the same grey the report
uses for an em dash.

⛔ THE OUTCOME RAMPS EXIST BECAUSE ONE SEMANTIC FAMILY HOLDS SEVERAL SLICES, and they are long
enough not to wrap: five allowed verbs against a four-entry ramp drew `server-rst` in exactly the
same green as `allow`. Slice colour comes from `classifyAction` in `lib/syslog/actions.js`
UNCHANGED — an early draft used a regex written in the report file, which would have been a FIFTH
deny list and wrong on this fleet today (`close`/`client-rst`/`server-rst` are teardown verbs of
permitted traffic; `reset-both` looks like that family and is a block). Its word is `'blocked'`,
not `'denied'`.

⛔ **`pdfSafe()` IS A `GLYPH_MAP` NOW, AND IT WAS MEASURED, NOT GUESSED.** Alongside the existing
dash/bullet/quote/NBSP folds it maps U+26A0 and U+26A1 (+ a trailing U+FE0F) to `!`, U+2713/U+2714 to
`y`, U+2717/U+2718 to `x`, U+2192/U+21D2 to `->`, and strips a bare U+FE0F. U+26A0 was reaching the
page as **`&`** — a warning marker rendered as an ampersand in an audit PDF. ⛔ **U+2026 IS
DELIBERATELY NOT MAPPED**: probed the same way, the bundled pdfkit's WinAnsi encodes the ellipsis as
the single byte `0x85` at width 10, so it draws correctly, and mapping it would have changed the bytes
of TWO ALREADY-SHIPPED audit reports for no defect — this chassis exists precisely so extraction does
not change output. ⛔ The test (`tests/reportUnmeasuredText.test.js`) MEASURES unrenderability against
the real Helvetica (`widthOfString` === 0) rather than asserting a hardcoded list, and pins U+2026 as
the counter-case — a list would go stale against the font the way a second parser goes stale against
the first.

⛔ **A FIX VERSION AND A GUESS AT ONE MAY NOT SHARE A TINT.** New `FIX_PROVENANCE`
(`published`/`derived`/`none`/`unknown`), the pure `fixProvenance(fixedIn, fixedInVersions,
affectedRanges)` and `fixVersionCell(...)`. **Only a VENDOR-PUBLISHED version gets the green tint.** A
bound DERIVED from the affected range still PRINTS the version — withholding it would leave the
fleet's urgent CVEs with no upgrade target at all, which is worse than a hedged one — but hueless and
labelled *"(from the affected range, not published as a fix)"*. ⛔ **A caller that did not select the
advisory columns gets `unknown`, never `published`**: with both `fixedInVersions` and `affectedRanges`
absent the function cannot tell a published fix from a derived one, and defaulting to `published`
would paint a green, authoritative-looking version on the strength of a query that never asked.
`none` prints "None published" in `UNMEASURED`.

⛔ `drawCover` NOW SETS `doc.y` UNCONDITIONALLY. Every caller passing `footerStamp` already did;
the ones that did not got back whatever y pdfkit was at, which on a cover drawing summary CHIPS was
a point INSIDE them — the Traffic Activity coverage note was drawn across the chips. No-op for the
eight reports that pass `footerStamp`, and `tests/reportChassis.test.js`'s byte comparison confirms
the compliance PDF is unchanged.

## lib/reports/trafficWindow.js + trafficActivity.js

The **Traffic Activity** report (v2.156.0): per-firewall or fleet, over an ARBITRARY window.

⛔ **Why a second query module rather than `lib/syslog/trafficStats.js`.** Every query there is
anchored to NOW ("the last N hours") — right for a dashboard widget, and unable to answer
"1-15 September" at all. A date picker that silently slid to "the last N days" would be this
codebase's signature bug in a report. ⛔ What IS shared is the only JUDGEMENT involved: the
allowed/denied vocabulary from `lib/syslog/actions.js`, unchanged. Everything else is a GROUP BY.
A second copy of that list would put the PDF and the dashboard permanently ~5% apart (the
2026-09-09 `timeout` reclassification moved 5.2% of the fleet's denied total).

`resolveWindow(from, to, now, retentionDays)` — pure. Clamps to `SYSLOG_DETAIL_RETENTION_DAYS`,
trims a future end, swaps an inverted range, and returns `requestedFrom/requestedTo` BESIDE
`from/to` plus `reasons[]`, so the cover can print both. ⛔ The clamp is stated on page one.

⛔ **COVERAGE BEFORE TOTALS.** `windowCoverage()` reports every active device, whether it logged,
and whether its bytes are summable (TRI-STATE: null = logged nothing, so unknown). Live: 16 active,
15 logging, 10 summable. A traffic total without those three numbers is a statement about 15 devices
wearing a label that says 16.

⛔ Exports are prefixed `window*` deliberately: `timeline`/`actions`/`protocols` collided with local
variable names across the UI and `tests/importIntegrity.test.js` flagged six files — the same
generic-export-name trap the `source` incident already records.

## lib/consoleUrl.js

`validateConsoleUrl(input, {tlsActive})` -> `{ok, url, scheme, host, port, warnings}` | `{ok:false, error}`.
Pure. ⛔ REFUSES rather than warns on: http-while-TLS-active (and the reverse), a path, a query or
fragment, embedded credentials. Each breaks sign-in with NO visible error anywhere. A missing scheme
is caught BEFORE `new URL()`, which parses `host:3010` as a protocol and would otherwise report the
hostname as an unsupported one. IP and localhost are allowed WITH warnings.
`hostPointsHere(host, {lookup, localAddresses})` -> `{resolved, pointsHere, addresses}`.
⛔ `pointsHere: null` on an unresolvable host — neither a pass nor a refusal, because an internal
name may resolve from every workstation and not from this one. Tests: `tests/consoleAddress.test.js`.

## lib/envFile.js

`parseEnv(text)` · `readEnvFile(path)` · `setEnvValue(path, key, value)` -> `{ok, previous, backupPath, unchanged}`.
⛔ Guards the file holding `CREDENTIAL_KEY`, the database password and `NEXTAUTH_SECRET`. LINE EDIT
only — comments, ordering and untouched values survive byte for byte. Backs up first, then RE-READS
and verifies every other key is unchanged, restoring the backup if not. ⛔ Writes IN PLACE, never by
rename, so an ACL on that file is not silently replaced by a fresh default. ⛔ A DUPLICATED key is
REFUSED: which copy the loader honours is not this file's property, and editing the wrong one
reports success while changing nothing.

## lib/density.js

Client module. Table density, stamped as `data-density` on `<html>`. Structural mirror of lib/corners.js and lib/theme.js — same storage/attribute/event/no-flash-script shape, so there is one pattern for all three.

`DENSITIES` -> `string[]` — `['comfortable','compact','dense']`; the default is first, and a value not in this list is ignored rather than guessed at.
`DENSITY_LABELS` -> `object` — display names.
`getDensity()` / `applyDensity(d)` / `DENSITY_INIT_SCRIPT` — read, set (+persist +`secvault:density` event), and the pre-paint inline script.
⛔ Works ONLY because table padding/font resolve through `--row-pad-y`/`--row-pad-x`/`--row-font`. A hardcoded cell padding opts itself out silently.
⛔ Density changes ROW GEOMETRY ONLY — it must never hide a column, truncate a value or drop a badge. A denser table shows the same facts in less space, not fewer facts.

## lib/engines/workQueue.js — filtering (v2.218.0)

`filterWorkItems(items, filters)` and `workFilterOptions(items)`, both pure.

⛔ **`filterWorkItems` FILTERS WHAT IS DRAWN AND MUST NEVER FEED `summarise()`.** The summary
carries the band counts, the failed-source list and the truncation disclosure, and
`buildWorkQueueAnswer` refuses to claim an empty queue while any is non-zero. Summarising the
filtered list would make `?severity=critical` with no matches render the page's headline as
"nothing outstanding". `app/(dashboard)/work/page.js` summarises the full list and filters only for
display; `tests/workQueueFilter.test.js` pins the separation from both sides.
⛔ **AN UNRECOGNISED VALUE MATCHES NOTHING, NEVER EVERYTHING** — a full list returned for
`?severity=criticl` reads as "all of these are critical".
⛔ **THE FIREWALL FILTER MATCHES `affects` (DISPLAY NAMES), NOT device ids.** An item spanning
several firewalls deliberately names no `device_id` (the one-device-or-none rule), so an id filter
would drop exactly the broad items an operator most wants when filtering by a firewall.
⛔ **`workFilterOptions` IS DERIVED FROM THE ITEMS**, never hardcoded, and keeps the CANONICAL order
for bands and evidence (sorting them would put "Needs a human" in the middle of the control). The
page derives them from the FULL list, so narrowing by one field never empties the controls for the
others.

## lib/engines/fleetHeadline.js — collection freshness (v2.218.0)

`devicesCollectedFresh`, `devicesNeverCollected` and `collectionStaleAfterDays` join the returned
headline. ⛔ Both counts are FILTERs on the `devices` scan `getDeviceCounts` was already doing — no
new query, no new round trip. ⛔ `STALE_AFTER_DAYS` is imported from `coverageRegister.js` rather
than written as a literal: `/coverage` is the page the trust section links to, and a summary
calling a device stale on a different threshold would send the operator to a page that disagrees
with the line they clicked. ⛔ Three separate counts, never one percentage — "collected recently",
"collected, but longer ago" and "never collected" are three problems with three different first
steps.

## lib/urlFilters.js (v2.217.0)

The URL is the filter state; this is the pure arithmetic on it. CommonJS, so `node:test` can
require it.

`mergeFilterQuery(current, changes, {reset})` · `filterHref(basePath, current, changes, opts)` ·
`clearedFilterQuery(current)` · `hasActiveFilters(current)` · `activeFilterChips(current, defs)` ·
`NON_FILTER_PARAMS`.

⛔ **MERGE, NEVER REBUILD — and the bug this ends is recorded in the codebase itself.**
`components/exposure/ExposureFilters.js` carried a comment admitting that choosing a firewall
silently reset a reader who had selected 200 rows back to 50, because that copy REBUILT the query
from the two parameters it knew about. Its own header claimed everything but `page` was carried
over; the comment ended "and the code carried nothing". Four pages each had a copy and each got a
different subset right. A filter control knows about its own parameters and must not have an
opinion about anybody else's.
⛔ **AN EMPTY VALUE DELETES.** "All" in a select is the ABSENCE of a filter, not a filter whose
value is nothing — `?vendor=` is something the server then has to decide how to read. But a falsy
REAL value (`0`, `false`) is kept: collapsing the two is how a legitimate 0 disappears.
⛔ **`page` RESETS BY DEFAULT**, because a page number from a larger result set lands past the end
of a smaller one and renders an empty table — which on `/exposure` reads as "no exposure found"
rather than "wrong page". An EXPLICIT `{page: n}` still wins, so pagination itself works.
⛔ **"Clear filters" KEEPS THE NON-FILTERS** (`limit`, `tab`, `sort`…). Three of the four copies
pushed a bare path, throwing away state the operator deliberately set.
⛔ **`tab`/`vtab`/`view` ARE NON-FILTERS** because a chip that removes them is a chip that
NAVIGATES SOMEWHERE ELSE while appearing to widen a result set.
⛔ **AN UNRECOGNISED FILTER STILL YIELDS A CHIP**, marked `known: false`. Skipping it hides an
active filter from the one row whose job is to list them — "unknown is not nothing", pointed at the
UI's own state.

## lib/navLayout.js (v2.216.0)

Where the navigation rail changes shape, in ONE place. Fourth member of the theme/corners/density
family, and the only one that also installs a RESIZE LISTENER — the other three read a stored
preference once, but the right shape here changes while the page is open.

`NAV_DRAWER_BELOW` = 1024 · `NAV_RAIL_BELOW` = 1280 · `NAV_MODES` -> `['wide','rail','drawer']`
`NAV_MODE_ATTR` = `'data-nav'` (on `<html>`) · `NAV_MODE_EVENT` = `'secvault:navmode'`
`navModeFor(width)` -> the shape · `navModeFromDocument()` -> the shape in force, safe on the server
`NAV_MODE_INIT_SCRIPT` — the pre-paint inline script, BUILT from the two constants above.

⛔ **`app/globals.css` CONTAINS NO RAIL WIDTH AT ALL** — it keys purely on `html[data-nav]`, and
`tests/navLayout.test.js` fails the build on a width-based `@media` touching the shell. Three
parties need to agree on the shape (script, stylesheet, component); written as literals that is two
numbers in three languages, and the dangerous disagreement is silent: if the stylesheet pushes the
rail off-canvas while the component still thinks the viewport is wide, the header's trigger is
`display:none` and there is NO WAY to reach the navigation at all.
⛔ **THE READER IS `innerWidth`, NOT A MEDIA QUERY, DELIBERATELY.** The two measure the viewport
differently by the width of a scrollbar. Keying the CSS on an attribute means there is nothing for
the script to disagree WITH.
⛔ **AN UNMEASURABLE WIDTH IS `wide`, WHICH HIDES NOTHING.** This renders on the server, where there
is no viewport. Guessing `drawer` there would serve a screen with the navigation pushed off the side
and, if the script then failed, permanently. The failed-read rule pointed at a layout.

## lib/navRegistry.js (v2.216.0)

Every destination in the product, as DATA. CommonJS (like `rbac.js`/`navLayout.js`) so `node:test`
can require it; icons are named as STRINGS because this file must load outside a JSX pipeline —
`components/layout/Sidebar.js` owns the name → component map.

`NAV_SECTIONS` -> the seven sections, each a LEAF (`{href,label,icon,exact?}`) or a GROUP
(`{group,icon,items[]}`), discriminated on `items`.
`NAV_TOP_LEVEL` -> the seven rows the operator scans. `SETTINGS_ITEM` -> pinned outside the seven.
`NAV` -> every destination flattened, `navHidden` and capability-gated ones INCLUDED.
`visibleNavItems(section, capabilities)` -> what the rail renders. `isActive(pathname, href, exact,
alsoActiveFor)` and `sectionIsActive(pathname, section)` -> pure active-state rules.

⛔ **IT MOVED OUT OF THE COMPONENT BECAUSE THE TESTS COULD NOT SEE IT.** Three test files reached
the registry by REGEX over `Sidebar.js` — `/\{\s*href:\s*'([^']+)'/` and `/Icon: (Icon\w+)/`. The
first silently required `href` to be the FIRST key in each object literal, so writing `label` first
would have hidden a destination from the guard that exists to stop destinations going missing. The
second could only express "every icon named anywhere in this file is unique", which stopped being
the invariant once the registry gained a level — and then failed on correct code. A guard that can
only see the shape of the source is the test-the-mechanism pattern this codebase has paid for
repeatedly.
⛔ **`NAV` INCLUDES WHAT THE SIDEBAR HIDES.** `HeaderSearch`'s `matchPages()` filters over it, so an
entry missing here is a page the palette quietly stops finding — no error, no broken link, just "no
results" for a page that works.
⛔ **`sectionIsActive` TESTS HIDDEN AND UNAUTHORISED ITEMS TOO.** `/applications` is `navHidden` but
IS a page you can be standing on, and a section header going dark there would tell the operator they
are nowhere. Authorisation is irrelevant to the question: if the page rendered, you are on it.
⛔ **`isActive` REQUIRES A PATH-SEGMENT BOUNDARY** (`pathname === base || startsWith(base + '/')`).
A bare `startsWith` would light Firewalls for a future `/devices-archive` and the Work queue for
`/workspaces`.

## lib/savedViews.js

Named filter/column/sort states per user per table (`saved_views`). All functions take `pool`.

`listSavedViews(pool, userId, scope)` -> own views plus anyone’s shared ones; own sort first.
`saveView(pool, userId, {scope,name,query,shared,isDefault})` -> upsert on (user_id, scope, name). ⛔ Clears the previous default INSIDE the transaction BEFORE inserting — `uq_saved_views_one_default` is a real partial unique index, so the other order fails the insert instead of moving the default (same rule as `device_configs.is_baseline`).
`deleteSavedView(pool, userId, id)` -> ⛔ owner scoping lives in the SQL WHERE clause, not the route, so no future caller can forget it.
`getDefaultView(pool, userId, scope)`.
`normalizeScope/Name/Query` — ⛔ the stored query string is REPLAYED into the address bar, so it is untrusted input: leading `?` stripped, length capped, anything with whitespace, quotes, a scheme or a path separator rejected.

## lib/evidence.js

(v2.107.0) Pure, dependency-free CommonJS builders that turn data a caller ALREADY HAS into a
serializable evidence descriptor `{title, claim, formula, inputs[], unmeasured[], source, rule?}`
for components/ui/Evidence.js. Runs no queries and imports no pool, which is what lets a React
SERVER component build one and pass it to the client drawer as a prop.

Exports: `isRenderableEvidence` (the guard — a mark never renders without it),
`deviceCountEvidence`, `securityScoreEvidence`, `patchNowEvidence`, `highRiskEvidence`,
`rulesEvidence`, `complianceScoreEvidence`, `cveCoverageGap`, (v2.108.0)
`cvePostureEvidence`, `deviceComplianceEvidence`, `ruleHygieneEvidence`, and (v2.109.0)
`lifecycleEvidence`, `deviceInventoryEvidence`, `exposureEvidence`.

⛔ `source` and `rule` are CUSTOMER-FACING PROSE rendered verbatim in the drawer footer: a
PRODUCT name ("CVE prioritisation engine") and a SecVault POLICY name, never a source path and
never CLAUDE.md. Pinned by `tests/noInternalRefs.test.js`.

⛔ `cvePostureEvidence` shows BOTH units side by side and labels them — `*_cves` is
COUNT(DISTINCT advisory_id), `*_count` is device-CVE PAIRS. They never sum together, and the
dashboard shipped that exact conflation once (v2.107.0: "3 vulnerabilities" for one CVE on three
firewalls). ⛔ `ruleHygieneEvidence` renders hit_count's three buckets explicitly (with-hits /
measured-zero / NOT MEASURED) and states that unmeasured rules are REFUSED from cleanup requests
server-side, not merely flagged.

⛔ `unmeasured: []` IS A CLAIM — the drawer renders it as "everything this number depends on was
measured". Never leave it empty to mean "I did not look". ⛔ Never fabricate an input: if the caller
does not have the number, the row does not appear and the builder returns null, because a plausible
0 inside an evidence panel is worse than the same 0 on a tile — the panel is where the operator went
specifically to check. ⛔ `securityScoreEvidence` DERIVES its formula from the components the engine
returned rather than restating 40/30/30, so a weight change in securityScore.js cannot leave the
drawer confidently explaining arithmetic that no longer runs. Pinned by tests/evidence.test.js.

## lib/answers.js

(v2.107.0) `buildFleetAnswer(headline)` -> `{sentence, lead, tone, coverage}`. The one-sentence
plain-English answer above the dashboard grid. Pure CommonJS.

(v2.108.0) also `buildCveAnswer`, `buildDeviceComplianceAnswer`, `buildRuleHygieneAnswer`, and
(v2.109.0) `buildLifecycleAnswer`, `buildDeviceInventoryAnswer`, `buildExposureAnswer` — one per
wired page, each with its OWN coverage question: unassessed devices / `na` checks / rules with no
usage data / an unparseable licence expiry / never-probed devices / never-watched exposure paths.

⛔ FOUR tones, not three: `critical`/`warn`/`ok`/`unknown`. An ALL-CLEAR IS FORBIDDEN WHILE COVERAGE
IS INCOMPLETE — "nothing outstanding" over a fleet where three firewalls were never assessed returns
`unknown` (hueless), never `ok` (green). That is the failed-read-as-a-fact rule in prose, and it is
the whole reason this is a module with tests rather than a template string in a component. ⛔ The
coverage caveat SURVIVES the critical branch too: a gap does not stop mattering because something
worse was found — the real number may be higher than the one displayed.

## lib/totp.js

(v2.111.0) Pure RFC 6238 TOTP + RFC 4648 base32 on node `crypto`. Zero dependencies. Exports
`generateSecret`, `generateCode`, `verifyCode` (returns `{valid, counter}` so the caller can
enforce single use), `buildOtpauthUri`, `base32Encode/Decode`, `hotp`, `counterFor`.
⛔ HMAC-SHA1 is the RFC default and what every authenticator implements — not a defect.
⛔ ±1 step window only; each extra step widens the replay window by 30s.
Pinned against RFC 6238's published vectors in `tests/mfa.test.js`.

## lib/mfa.js

(v2.111.0) Stateful MFA over `lib/totp.js`: `startEnrolment`, `confirmEnrolment`,
`verifyForLogin`, `getStatus`, `isEnabledFor`, `resetFor`, `setRequired`. Secret encrypted with
credStore's AES-256-GCM; recovery codes bcrypt-hashed.
⛔ `verifyForLogin` enforces SINGLE USE via `last_counter` (`<=`, not `!==`) and consumes a used
recovery code by deleting it. ⛔ A short code never reaches the bcrypt loop — otherwise every
failed 6-digit attempt runs ten compares and the form becomes a CPU-exhaustion target.
⛔ `getStatus` never returns the secret or the hashes. ⛔ A placeholder row created by
`setRequired` is NOT an enrolment (`enrolled` checks for a secret).

## lib/mfa-reset.js

(v2.111.0) Offline CLI: `node lib/mfa-reset.js <username>` / `--list`. The third lockout path.
⛔ Guarded by `require.main === module` — without it, merely requiring the file runs `main()` and
sets a non-zero exit code, which is exactly what `tests/moduleLoad.test.js` caught.

## lib/tlsConfig.js

(v2.112.0) `resolveTlsConfig(env, fsImpl)` -> THREE states: `active` / `disabled` / `failed`.
⛔ `failed` (certs configured but unreadable, or half-configured — one path set alone) must
never be reported as `disabled`. Also `describeTlsStatus`, `nextAuthUrlMismatch` (catches the
scheme mismatch that breaks sign-in silently) and `portFrom` (junk never yields NaN or 0 — a
port of 0 binds a RANDOM port and presents as "started but unreachable").

## lib/certValidate.js

(v2.112.0) `validateCertificatePair(certPem, keyPem, now)` and `describeCertificate(certPem)`.
⛔ The pair check uses `X509Certificate.checkPrivateKey()` — a mismatched certificate and key
both parse fine and fail only at the TLS handshake, i.e. at the next restart. Refuses an
expired certificate and one with no SANs (browsers ignore the CN). ⛔ `describeCertificate` is
separate because `validateCertificatePair` refuses a missing key BEFORE parsing anything.

## lib/engines/segmentation.js

(v2.113.0) PURE. `evaluateIntent(intent, rules, ctx)` -> a verdict; `summarise`, `zoneListMatches`,
`trafficEvidence`, `isAllowAction`/`isDenyAction`, `VERDICTS`.
⛔ `any` and an EMPTY zone list are both WILDCARDS — matching literally understates reachability,
which on a segmentation report is a false assurance. ⛔ `trafficEvidence` is tri-state and `null`
WINS OVER `false`: one unmeasured permitting rule makes the pair UNKNOWN, because that rule might
be the one carrying the traffic. ⛔ CAN means "an enabled allow rule matches", NOT "a packet would
pass" — addresses/services/rule order are deliberately not modelled.

## lib/engines/segmentationData.js

(v2.113.0) The pool half: `listFleetZones` (derived from rules, never typed), `listIntents`,
`loadFleetRulesWithEvidence`, `evaluateSegmentation`, `upsertIntent`, `deleteIntent`.
⛔ Traffic evidence is NOT re-derived — it reuses `ruleHitCorrelation.js` unchanged, because two
implementations of measured-zero vs no-coverage would eventually disagree and the wrong one would
be recommending rule deletions. ⛔ Returns `rulesCollected:false` so an uncollected fleet reports
UNKNOWN instead of a perfect score built from missing data.

## lib/engines/applicationView.js

(v2.124.0) PURE. The application view's judgement: `normaliseFlow`, `evaluateFlowOnDevice`,
`aggregateFlow`, `usedVerdict`, `flowFinding`, plus the box algebra (`makeBox`/`intersectBox`/
`subtractBox`/`boxVolume`) and `parseCidr`/`rangeToString`. `VERDICTS` =
`permitted`/`partially_permitted`/`blocked`/`unspecified`; `USED` =
`rule-active`/`rule-idle`/`unknown`.
⛔ **It does NOT reuse `queryAccessPath()`, and cannot.** That function requires src/dst to be
SINGLE /32 ADDRESSES and throws otherwise; a declared flow is almost never a point. Sampling one
address out of a /24 and reporting the answer for the whole range is the fabricated-measurement bug.
The hard part — group expansion, FQDNs, vendor service grammars — IS reused unchanged
(`resolveAddressField`/`resolveServiceField`/`buildObjectMap` from `objectResolver.js`); only the
RANGE comparison is new.
⛔ **Exact decomposition, not "weakest dimension".** Rules are walked in `sequence_number` order
against a set of undecided (src x dst x port) boxes that split as rules claim parts of them, so the
permitted/blocked/unspecified VOLUMES are exact. Comparing dimensions separately reports a flow whose
254 of 255 addresses are permitted as BLOCKED — a hole reported as closed, the dangerous direction.
⛔ `MAX_UNDECIDED_BOXES` (4000) makes a pathological rulebase `unverified`, never a partial answer
dressed as a whole one. ⛔ The action vocabulary is BORROWED from `segmentation.js`; an unrecognised
action decides nothing and is counted. ⛔ A NULL `sequence_number` sorts LAST, same as
`queryAccessPath` — a rule whose position is unknown must not be assumed to sit at the top.
⛔ `aggregateFlow` takes the BEST SINGLE DEVICE's answer: **volumes are never unioned across
devices**, because two firewalls each permitting half a flow does not add up to a permitted flow.
⛔ `usedVerdict` speaks about the permitting RULES, never about the flow, and one rule with no
usable hit count makes the whole answer `unknown`. ⛔ `unspecified` is NEVER rendered as denied —
there is no implicit-policy data in this codebase for any vendor.

## lib/engines/applicationViewData.js

(v2.124.0) The pool half: CRUD (`listApplications`/`getApplication`/`createApplication`/
`updateApplication`/`deleteApplication`/`addFlow`/`updateFlow`/`deleteFlow`), `loadFleet`,
`evaluateFlow`, `summariseFlows`, `evaluateApplication`, `orphanCoverage`,
`evaluateAllApplications`.
⛔ Nothing is cached and NO VERDICT IS STORED — a verdict is a function of the current rulebase and
traffic window, and a stored one goes stale and is then read as fact. ⛔ Traffic evidence is NOT
re-derived: `ruleHitCorrelation.js` unchanged, same as `segmentationData.js`. ⛔ `loadFleet` builds
each device's object maps ONCE and passes them into every flow evaluation — rebuilding them per flow
per device (10,044 `network_objects` rows fleet-wide) was the dominant cost. ⛔ A device with no
collected rules is NAMED in `devicesWithoutRules`, never omitted, and its presence makes every flow
`unverified` rather than "blocked". ⛔ `addFlow`/`updateFlow` validate with the SAME
`normaliseFlow` that will later evaluate the row, so an unanswerable flow is never stored.
⛔ `orphanCoverage()` is a **COVERAGE figure, not a finding** (`isCoverageNotFinding:true`): with
nothing declared it reports ~1,095 unclaimed allow rules, which is accurate and useless. And
"unclaimed" is NEVER "unused" — `unused` is `ruleAnalysis.js`'s word and requires a MEASURED zero.
⛔ `evaluateAllApplications` isolates each stage and returns `errors[]` INSTEAD of throwing; every
caller must re-raise or banner them (see `gatherApplications`).
⛔ Per-flow traffic usage is NOT ANSWERABLE at all — no rollup carries both flow endpoints — so only
rule-level usage is reported, in weaker words.

## lib/engines/workQueue.js

(v2.115.0) PURE. `bandFor` / `rankItems` / `summarise` / `WORK_BANDS`. ⛔ `evidence` decides the
BAND: `unmeasured` can never reach `act_now`, and an unknown value fails CLOSED to `verify`.
⛔ `rankItems` is STABLE (band -> severity -> count -> title) — a queue that reorders between
refreshes destroys the one thing a queue is for. ⛔ `summarise` reports `sourcesFailed` AND
`sourcesTruncated`; both block the all-clear in `buildWorkQueueAnswer`.

## lib/engines/workQueueData.js

(v2.115.0, tenth gather v2.124.0, eleventh v2.188.0, twelfth `os_lifecycle` v2.229.0) **TWELVE**
gathers, each isolated in `runSource` so a throw reports `{ok:false,error}` rather than contributing
zero items. ⛔ This line said TEN until v2.228.5 and ELEVEN until v2.230.0 — twice stale, the
second time within one release of being corrected — so count them in `gatherWorkQueue`'s
`Promise.all`, not here. ⛔ The ack join in `gatherRuleCleanup` MUST go through
`firewall_rules` — `rule_analysis_results.rule_id` is a UUID FK, `finding_acknowledgements.
rule_id_vendor` is the vendor text id; joining them directly is `text = uuid` and Postgres
refuses it. ⛔ `groupBy` collapses CVE and compliance to ONE ITEM PER PROBLEM (not per device) — devices survive
as `affects`/`deviceIds`. ⛔ Grouping sources fetch `ROW_FETCH_LIMIT` rows and cap AFTER grouping:
capping rows first would silently drop devices from an item that still looked complete, a truncation
the truncation banner itself could not see. ⛔ `withCap` discloses shown-of-total when `PER_SOURCE_CAP` bites, at the cost of one
COUNT only in that case. ⛔ Licences produce TWO item kinds: a parsed expiry (`reported`) and an
UNPARSEABLE one (`unmeasured` -> verify band) — `expires_at IS NULL` with raw `Never` is
perpetual and is NOT listed.
⛔ `gatherApplications` (v2.124.0) emits **ONE ITEM PER APPLICATION**, never per flow — a
declaration is exhaustive, so an item per flow would grow the queue with the SIZE OF THE DECLARATION.
Work states are `violation`/`broken`/`partial`/`invalid`; `unspecified` and `ok_unverified` are
deliberately EXCLUDED (not confirmed work), and the orphan COVERAGE figure is never an item.
⛔ ONE unverified flow makes the whole item `unmeasured` -> `verify`; a fully-verified violation is
`reported` AT MOST, never `measured` — SecVault read the rulebase, it did not observe a packet.
⛔ Its cost is guarded twice: an already-computed `opts.applications` is used as-is, otherwise a
single COUNT on `application_flows` decides whether the whole-fleet load happens at all. ⛔ That
probe FAILS OPEN — an unreadable count falls through to the evaluation, because "we could not read
the count" is not "nothing is declared".

⛔ **`gatherSegmentation` IS THE SECOND GATHER THAT RUNS AN ENGINE, AND THIS LINE USED TO SAY
`gatherApplications` WAS THE ONLY ONE (v2.228.5).** It was — and that asymmetry was a live hole in
outbound alerting: `gatherSegmentation` opened with `if (!segmentationResult) return []`, so the
15-minute `notification-dispatch` poll (which passes no precomputed results) got a silent empty list
reported as `{ok:true, count:0}`, and `violation_active` — the only segmentation verdict that reaches
the `act_now` band — could never leave `/work`. Measured before and after on production 2026-11-14,
same data and same dispatch options: `segmentation ok=true count=0` → `count=1`. It now carries the
identical two guards (handed-in result, else one COUNT on `segmentation_intents`, probe FAILS OPEN),
and a handed-in result with no `intents` array THROWS rather than returning `[]`. ⛔ The marginal
cost is **~112ms**, not the ~6s first claimed from two runs at different cache states: the twelve
sources run under one `Promise.all`, so these queries overlap the rest. A cold standalone
`evaluateSegmentation()` is 9.8s over 1,803 rules and 16 firewalls, which is what `/work` pays.

## lib/sessionOwner.js (v2.223.0)

Can this session own PER-USER rows? Exports `ownerOf(session)` -> `{state, userId, provider}`,
`OWNER_STATES` (`owner`/`non-owning`/`unknown`), `providerLabel`, plus `OWNING_PROVIDERS`
(`local`), `NON_OWNING_PROVIDERS` (`ldap`, `entra`) and `LOCAL_ID_SHAPE`. CommonJS, like
`rbac.js`, so `node:test` requires it untransformed while the ESM routes `import` from it.

⛔ **EXTRACTED BECAUSE THE DECISION HAD THREE HAND-WRITTEN COPIES AND ONE WAS STILL WRONG.**
v2.205.0 established product-wide that scopability is decided on `session.user.provider`, NEVER on
the SHAPE of `session.user.id` — an Entra `oid` is a 36-character GUID that passes any local-UUID
test. `lib/deviceScope.js` was fixed then and both `/api/saved-views` handlers were converted;
**`/api/mfa` was not**, and kept `/^[0-9a-f-]{36}$/i` under a comment still asserting the
superseded rule verbatim. An Entra session was therefore read as LOCAL, offered MFA enrolment it
cannot hold (`user_mfa.user_id` references `users(id)`, which an Entra account has no row in), and
the enrolment POST could only ever raise a foreign-key violation — on a route with no try/catch and
a panel with no `catch`, i.e. a silently dead button.

⛔ **THE TWO SAVED-VIEWS COPIES WERE "A HOPE, NOT AN INVARIANT"** — byte-identical constants under
a comment reading "change both in the same commit", the same structure `evidenceWindow.js` was
extracted for. A fourth provider added to one copy and missed in the other gives an account that
can CREATE saved views and never delete one, told by a 500 that it is a fault.

⛔ **THREE STATES, NEVER TWO.** "This provider cannot own rows" is a LIMITATION to explain;
"we do not know who this is" is a FAULT to report, and they send a person to two different places.
A missing/empty id is checked AHEAD of the provider branches (the load-bearing order
`deviceScope.js` uses); an unclassified provider is `unknown`; and a `local` claim carrying a
non-UUID id is a CONTRADICTION, also `unknown`. `LOCAL_ID_SHAPE` survives ONLY as that
contradiction check and is no longer how the decision is made.

⛔ `tests/sessionOwner.test.js` pins the states AND scans the three consumers: each must import
this module, none may redefine `ownerOf` or the provider sets, and **no file under `app/`, `lib/`
or `components/` may contain the loose `[0-9a-f-]{36}` form** — that regex is what an Entra GUID
defeats. The scan is what replaces "change both in the same commit".

[SENSITIVE] — entire file (authorization-adjacent: decides whose rows a session may touch)

## lib/rbac.js

⛔ REWRITTEN v2.110.0 — three roles (`super_admin`/`admin`/`operator`) behind a capability layer.
Exports `can(session, cap)` (the one check), `capabilitiesOf`, `roleOf`, `isSuperAdmin`,
`isAssignableRole`, `ASSIGNABLE_ROLES`/`ROLE_LABELS`/`ROLE_DESCRIPTIONS`, the eight capability
constants, and `forbiddenResponse(cap)` which names the missing authority. `isAdmin()` remains as
a legacy alias for `manage_devices` so un-migrated routes deny operators by default. Fails closed
on every malformed input including an unrecognised capability string. Matrix pinned exhaustively
by `tests/rbac.test.js`, which also scans every route file for a missing guard.

[SENSITIVE] — entire file (auth/authorization guard)

`ADMIN_ROLE` -> `string` — `'admin'`. [SENSITIVE]
`VIEWER_ROLE` -> `string` — `'viewer'`. [SENSITIVE]
`isAdmin(session)` -> `boolean` — true iff `session.user.role === 'admin'`. [SENSITIVE]
`forbiddenResponse()` -> `Response` — standard 403 JSON `{error: 'Forbidden — admin role required'}`. [SENSITIVE]

## lib/updateCheck.js

`findGitRoot(start)` -> `string` — walks up from `start` looking for `.git` (max 6 levels).
`localCommitHash(repoRoot)` -> `string|null` — `git rev-parse HEAD` short SHA (7 chars) for the local checkout; null on failure.
`remoteCommitHash(repoRoot)` -> `Promise<string|null>` — `git ls-remote origin main` short SHA via git transport (not GitHub REST API); uses SSH deploy-key override. [SENSITIVE] (touches deploy SSH key path resolution)
`remoteVersion(repoRoot)` -> `Promise<string>` — reads `package.json` version from `FETCH_HEAD` after `git fetch`; falls back to local `pkg.version` on failure.
`pkg` -> `object` — the loaded root `package.json`.
(internal, not exported: SSH command string is built with forward slashes only — git's bundled MSYS2 shell mangles backslashes in `core.sshCommand`. Resolves the deploy key path: `C:\ProgramData\SecVault\ssh\secvault_deploy` then repo-relative fallback.) [SENSITIVE]

## lib/auditChecksSeed.js

`CHECKS` -> `object[]` — curated array of compliance check definitions (`checkId, name, description, standards, vendor, severity, predicateConfig, remediationGuidance`); predicate types include `config_key_exists`/`config_value_equals`/`config_value_matches`/`feature_enabled`/`admin_access_from_zone`/`not_evaluable_from_config`/`rule_scan`/`ruleset_property`. ⛔ `not_evaluable_from_config` resolves `na` (excluded from the score denominator), NOT `warning`, since 2026-08-25 — `configAuditor.evaluateCheck()` short-circuits it before the `pass_when` guard. Current count (45) matches CLAUDE.md's Compliance Engine section — recount via `grep -c "checkId:"` if this file changes. Full mechanics: `.ai-codex/compliance-pipeline.md`.
`seedAuditChecks(pool)` -> `Promise<{count: number}>` — idempotent `INSERT ... ON CONFLICT (check_id) DO UPDATE` seed/refresh of `audit_checks` from `CHECKS`.

## lib/credentialProfiles.js
[SENSITIVE] — entire file (reusable credential bundles: device auth, SSH, API keys, SNMP creds)

`deriveDisplayUsername(plaintext)` -> `string|null` — best-effort extracts a non-secret `username` field from a JSON-shaped credential plaintext, for display only; never throws. [SENSITIVE]
`buildProfilePlaintext(credentialType, {authMode, secret, username, password, enablePassword, snmpVersion, authProtocol, authPassword, privProtocol, privPassword})` -> `string|null` — builds the stored plaintext JSON/raw-string shape per `credentialType` (`smc_api|rest_api|ssh|snmp`); returns null if fields insufficient. [SENSITIVE]
`listProfiles(pool)` -> `Promise<object[]>` — metadata-only rows (`id, name, credential_type, username, created_at, updated_at`) — safe for HTTP response.
`getProfileMeta(id, pool)` -> `Promise<object|null>` — metadata-only single profile row.
`getProfilePlaintext(id, pool)` -> `Promise<{credentialType: string, plaintext: string}|null>` — decrypts profile secret; SERVER-SIDE USE ONLY, must never leave the process. [SENSITIVE]
`createProfile({name, credentialType, plaintext}, pool)` -> `Promise<object>` — encrypts + inserts a new profile, returns metadata row. [SENSITIVE]
`updateProfile(id, {name, plaintext}, pool)` -> `Promise<object|null>` — rename and/or rotate-secret (either omittable); `credential_type` immutable. [SENSITIVE]
`deleteProfile(id, pool)` -> `Promise<void>` — deletes a credential profile row.

## lib/notificationChannels.js
[SENSITIVE] — entire file (outbound notification channels: webhook URLs, SMTP passwords). Added 2026-08-01, mirrors lib/credentialProfiles.js's shape exactly.

`NOTIFICATION_CHANNEL_TYPES` -> `string[]` — `['slack_webhook','teams_webhook','email','generic_webhook']`.
`ALERT_TYPES` -> `string[]` — `['patch_now_cve','compliance_critical','config_diff','compliance_report']` (4th value added 2026-08-02, email-only — see `components/settings/NotificationsPanel.js`'s `EMAIL_ONLY_ALERT_TYPES` gate and `lib/engines/complianceReport.js`).
`buildChannelPlaintext(channelType, {webhookUrl, smtpPassword})` -> `string|null` — the three webhook types store the raw URL as the whole secret; `email` stores the SMTP password only (host/port/from/to live in the non-secret `config` JSONB). [SENSITIVE]
`listChannels(pool)` -> `Promise<object[]>` — metadata-only rows, safe for HTTP response.
`getChannelMeta(id, pool)` -> `Promise<object|null>` — metadata-only single channel row.
`getChannelPlaintext(id, pool)` -> `Promise<{id, name, channelType, alertTypes, config, plaintext}|null>` — decrypts one channel; SERVER-SIDE USE ONLY (the test-send route). [SENSITIVE]
`listEnabledChannelsWithSecrets(pool)` -> `Promise<object[]>` — decrypts every ENABLED channel in one query; used by lib/engines/notificationDispatch.js's poll job. SERVER-SIDE USE ONLY. [SENSITIVE]
`createChannel({name, channelType, alertTypes, config, plaintext}, pool)` -> `Promise<object>` — encrypts + inserts, returns metadata row. [SENSITIVE]
`updateChannel(id, {name, enabled, alertTypes, config, plaintext}, pool)` -> `Promise<object|null>` — partial update (each field omittable); `channel_type` immutable. [SENSITIVE]
`deleteChannel(id, pool)` -> `Promise<void>`.
`recordChannelSuccess(id, pool)` / `recordChannelError(id, message, pool)` -> `Promise<void>` — updates `last_success_at`/`last_error`/`last_error_at`, called by lib/notify.js's callers after every dispatch attempt.

## lib/notify.js
Added 2026-08-01. CommonJS, no DB access — pure dispatch, callers pass an already-decrypted channel object.

`dispatchNotification(channel, message)` -> `Promise<void>` — single entry point, routes to the per-`channel_type` sender ({alertType, title, summary, url, deviceName, attachments?} message shape); throws on failure. `NOTIFY_TIMEOUT_MS = 8000` (shorter than every other outbound timeout in this codebase — fire-and-forget inside a poll loop over N channels x M items). Teams payload (Adaptive Card via a `message` envelope, the current Power Automate Workflows webhook shape) logs its raw response once on first live send (`loggedFirstTeamsResponse`) — live-verification risk, not a settled spec, same `loggedFirst*` convention as the vendor adapters. `email` uses `nodemailer` (new dependency, 2026-08-01 — none existed in this codebase before); `message.attachments` (added 2026-08-02, nodemailer-native `[{filename, content: Buffer, contentType}]`) passes straight through to `sendMail()` — used by `lib/engines/complianceReport.js` for the PDF report, ignored by every webhook sender.

## lib/snmpClient.js
[SENSITIVE] — entire file (SNMP session/credential handling)

`createSession(credential, host, port, timeoutMs)` -> `net-snmp.Session` — builds a v1/v2c or v3 SNMP session from a parsed credential (see `lib/adapters/snmpCredential.js`). Throws if no credential/host. [SENSITIVE]
`getMetrics(session, oidMap, timeoutMs, host)` -> `Promise<Object<string,string|null>>` — GETs a flat map of named scalar OIDs; per-OID error resolves to `null`, not a thrown error; wrapped in an outer hard-timeout race.
`walkSubtree(session, baseOid, timeoutMs, host)` -> `Promise<Array<{oid:string,value:*}>>` — SNMP WALK a subtree (table-indexed metrics); per-row errors skipped.
`closeSession(session)` -> `void` — best-effort session close.
`DEFAULT_TIMEOUT_MS` -> `number` — `8000`.

## lib/migrate.js

`runSchema(pool)` -> `Promise<void>` — executes `lib/schema.sql` verbatim against the DB.
`seedUsers(pool)` -> `Promise<{migrated: boolean, seeded: boolean, username?: string}>` — guarded on `users` table being empty: migrates legacy `settings.admin_username/admin_password_hash` into `users`, or seeds default `admin/changeme`. [SENSITIVE] (touches password hash migration)
`main()` -> `Promise<void>` (not exported, run via `require.main === module`) — orchestrates: runSchema → seedUsers → seedAuditChecks (NOT best-effort, throws loud) → backfillVulnerabilityCategories (best-effort) → cleanupVolatileConfigDiffs (best-effort) → regenerateOversizedChangeSummaries (best-effort) → migrateZoneClassificationsToPerDevice (best-effort) → backfillPaloAltoVersionRanges (best-effort) → backfillNvdNativeVersionRanges (best-effort, added 2026-07-31, the other five vendors).
(internal, not exported: `loadEnvLocal()`; `migrateZoneClassificationsToPerDevice(pool)` -> `Promise<{discardedGlobalRows: number}>` — migrates `zone_classifications` from global to per-device schema shape, adds `device_id` column/constraint/index — the index creation lives HERE not in schema.sql, see schema.md's "Known schema debt".)

---

## lib/engines/prioritization.js

`computePriority(assessment, device, cvssScore)` -> `'patch_now'|'scheduled'|'monitor'` — pure priority-band decision tree (KEV → log_hit → CVSS≥9 → CVSS≥7 → unknown-applicability → default), then asset-criticality bump-one-band modifier. Order is fixed per CLAUDE.md, do not reorder.
`updatePrioritiesForDevice(deviceId, pool)` -> `Promise<void>` — recomputes+persists `priority_band` for every `device_cve_assessments` row of a device.

## lib/engines/versionMatcher.js

`matchDeviceToAdvisories(device, deviceVersionTuple, advisories, recommendedReleases, applicability=null)` -> `object[]` (pure) — matches one device against pre-filtered advisories, computing `version_affected`, `config_applies` (tri-state via applicability engine), `kev_listed`, `fixed_in`, `is_fixed_recommended`. Only emits rows where `version_affected===true`.
`runMatchForAllDevices(pool)` -> `Promise<{assessed: number, matched_cves: number, errors: object[]}>` — full engine run over all active devices; per-device `pg_advisory_xact_lock` guards concurrent DELETE+UPSERT+prioritization against 3 independent call sites. **This is where `device_cve_assessments` gets cleared/rewritten** — see cve-pipeline.md stage on assessment clearing.

## lib/engines/adminAccountSummary.js

`summarizeAdminAccounts(vendor, configParsed)` -> `{supported: boolean, accounts: {username, privilege, twoFactorEnabled, sourceRestricted}[], totalCount: number, superuserCount: number, error?: boolean}` — vendor-dispatched (fortinet/paloalto/cisco_asa) interpretation of already-collected config for "who can log in"; never throws, degrades to `error:true` on parse failure. [SENSITIVE] (reads admin account identity/privilege from device config, though not passwords)

## lib/engines/applicability.js

`evaluatePredicate(predicateType, predicateConfig, configParsed)` -> `'yes'|'no'|'unknown'` (pure, never throws) — evaluates one CVE-applicability predicate (`config_key_exists|config_value_equals|config_value_matches|feature_enabled|port_exposed|admin_access_from_zone`) against parsed config.
`computeConfigApplies(conditions, configParsed)` -> `'yes'|'no'|'unknown'` — AND-combines a list of predicate conditions; empty/no-usable-config always → `'unknown'`, never `'no'`.
`evaluateConditionsDetailed(conditions, configParsed)` -> `{config_applies, per_condition: {id, condition_description, predicate_type, result}[]}` — per-condition breakdown for the admin "test predicate" UI.
`getLatestConfigParsed(deviceId, pool)` -> `Promise<object|null>` — latest `device_configs.config_parsed`, normalized via `normalizeConfigParsedRoot` (fixes Palo Alto SSH `.tree` wrapper / XML `devices.entry.deviceconfig` nesting).
`loadConditionsByAdvisory(pool, vendor)` -> `Promise<Map<string, object[]>>` — all `advisory_conditions` for a vendor, grouped by `advisory_id`.
`getConfigAppliesForDevice(deviceId, advisoryId, pool)` -> `Promise<'yes'|'no'|'unknown'>` — single device×advisory applicability lookup.
`hasUsableConfig(configParsed)` -> `boolean` — true only for a non-empty interrogatable object (guards `{}`/null/array).
`normalizeConfigParsedRoot(configParsed)` -> `object` — hoists Palo Alto SSH `.tree` / XML `deviceconfig` to top level; no-op for other vendors.

## lib/engines/cidrUtils.js

`parseCidrOrIp(str)` -> `{network: number, prefixLen: number}|null` — parses IPv4 literal/CIDR into masked network + prefix; `null` for anything non-IPv4-shaped (IPv6, object names, "any").
`cidrContains(outerStr, innerStr)` -> `boolean|null` — true if outer CIDR range contains inner; `null` if either isn't parseable (never coerced to `false`).
`cidrEquals(aStr, bStr)` -> `boolean|null` — true if both denote the same masked range; `null` if either isn't parseable.
`parseIpRange(str)` -> `{start,end}|null` (added 2026-08-02, for `objectResolver.js`) — parses a literal `"start-end"` IPv4 range (both sides bare `/32`s); `null` for anything else.
`rangeContains(outer, inner)` / `rangeOverlaps(a, b)` -> `boolean` — numeric `{start,end}` containment/overlap, uniform across CIDR and range shapes.
`cidrToRange(cidr)` -> `{start,end}` — widens a parsed CIDR to a `{start,end}` range. ⛔ `/32` needs a special case (`0xffffffff >>> 32` is a no-op in JS, same mod-32 footgun `maskForPrefixLen()` already guards for `/0` — get this backwards and every single-host CIDR silently widens to the whole address space).

## lib/engines/configDiff.js

`diffConfigs(oldParsed, newParsed, vendor?)` -> `{added, removed, modified}` (pure) — deep recursive diff of two parsed config trees; applies vendor-specific volatile-path filtering + defense-in-depth secret redaction; caps at 500 entries. Arrays are aligned by VALUE not position: all-primitive arrays via LCS (`diffPrimitiveArrayLCS`), all-object arrays sharing a unique `@_name`/`name` key via identity alignment (`diffObjectArrayByIdentity`, added 2026-07-31 — kills the Palo Alto XML/API rulebase shift cascade); everything else falls back to positional. Forward-only, no backfill for existing rows.
`summarizeDiff(diff)` -> `string` — human one-liner (`"N added, M removed — e.g. path1, path2"`), with sanitized/truncated example paths.
`isEmptyDiff(diff)` -> `boolean` — true if added/removed/modified are all empty.
`detectAndStoreDiff(deviceId, pool, vendor?)` -> `Promise<{changed, diffId, summary, suppressed, suppressedReason?, lostSections?}>` — diffs the 2 latest `device_configs` snapshots and inserts a `config_diffs` row if changed. ⛔ **REFUSES TO RECORD A MASS DELETION IT CANNOT BELIEVE (v2.226.0, roadmap row 37).** It used to diff the two newest rows with NO test of whether the NEWER one is usable, and `diffConfigs` treats a truncated tree as a legitimate config — measured on production, TSR_EKM 2026-08-06 produced `0 added, 142 removed` across six unrelated top-level sections and then `142 added, 0 removed` **54 minutes later**, with nothing changed on the device; the operator was told the firewall's SSL-VPN, FortiGuard, SNMP, NTP and syslog config had been wiped, and it drove a CVE re-match, an `auto` backup and the `config_diff` alert. Two branches, two sentences: an unusable newest snapshot (via `hasUsableConfig`, imported not re-implemented) and `lostTopLevelSections`. ⛔ **The suppression is REPORTED** — `collectAndStore` pushes `suppressedReason` into `result.errors`, because a guard that swallowed diffs silently would be indistinguishable from a device that stopped changing. ⛔ It suppresses the DIFF, never the snapshot. `tests/configDiffReadFailure.test.js` (13 cases, 7 mutations verified).
`lostTopLevelSections(oldParsed, newParsed)` -> `string[]` (pure, v2.226.0) — top-level sections present in the old parsed config and wholly absent from the new one, sorted; `[]` when either side is not a real object (that case has its own branch and its own sentence). ⛔ **The threshold is DERIVED: across the whole retained history on the reference fleet — 259 consecutive snapshot pairs, 16 firewalls, both vendors — ZERO pairs lose a top-level section**, so one vanished section is already outside everything this fleet has ever done.
`createBackup(deviceId, label, pool)` -> `Promise<{backupId: string|null}>` — copies latest `config_raw` into `config_backups` (`label` ∈ auto/manual/pre-change).
`filterDiffForCurrentRules(diff, vendor)` -> `object` — re-applies current volatile-path filter + secret redaction to an already-computed diff object; also DECOMPOSES a whole registered-volatile-subtree-root entry (`content-preview`/`system_info` captured as one object) back through `diffValue` so the current per-leaf allowlist applies (drops content-preview entirely, keeps only system_info's allowlisted fields) — added 2026-07-31 to clean historical whole-block noise rows the leaf-only filter missed. [SENSITIVE] (secret-redaction pass over stored config diffs)
`cleanupVolatileConfigDiffs(pool)` -> `Promise<{checked, deleted, updated}>` — retroactive migration: deletes/updates existing `config_diffs` rows per current noise/secret rules. [SENSITIVE]
`classifyDiff(diff)` -> `{ruleChanges: object[], sections: object[]}` — presentation-layer grouping of a diff into a rule-change table + labeled sections; pure, read-time only. Section entries also carry `friendlyDescription` and (added 2026-07-31) `ruleIndex`/`ruleField` — the positional index + in-rule field of a Palo Alto XML/API `...rulebase.<sec|nat|pbf>.rules.entry[N].<field>` path (both `null` for any other shape), so `DiffViewer.js` can regroup the flat per-field rows of the (renamed) "Security Rules" section into one table per rule. `extractIndexedRuleEntry(path)` is the pure `{index, field}` extractor. The label `Security Rules` (was `Rules (detail unavailable for this device)` pre-2.29.0) is a stable classification key — `components/devices/OverviewConfigChangesCard.js`'s `HIGH_IMPACT_LABELS` keys off it, change both together.
`regenerateOversizedChangeSummaries(pool)` -> `Promise<{checked, updated}>` — backfill: re-derives `change_summary` for any oversized (>500 char) stored row.
`collapsePrimitiveArrayShifts(diff)` -> `diff` (pure) — collapses a primitive-array positional-shift cascade (a set-like membership list where the OLD positional diff reported a 1-element insert/remove as N "modified" + a mis-named tail add/remove) back to the true added/removed via LCS reconstruction of the changed region. Gated: ≥3 primitive modified entries at one array path + contiguous indices. Uses `lcsPrimitiveDiff`.
`collapseHistoricalArrayShiftCascades(pool)` -> `Promise<{checked, updated}>` — migration applying the above to every stored `config_diffs` row + re-deriving `change_summary`; idempotent, best-effort. Wired into migrate.js. Fixes the historical "246 modified" membership-list rows (new diffs never produce them — their array branch already uses LCS).

## lib/engines/vpnSessions.js

`storeVpnSessions(deviceId, sessions, pool)` -> `Promise<{count}>` — DELETE+reinsert (one transaction) the LIVE per-user active-session set into `vpn_active_sessions`. Engine-worker calls it only after a SUCCESSFUL poll (a failed pull never wipes; an empty array clears — nobody connected). Session objects: `{username, tunnel_type, source_ip, assigned_ip, login_time, duration_seconds, bytes_in, bytes_out, client, gateway, raw}` (any field nullable). Added 2026-07-31.
`getVpnSessions(deviceId, pool)` -> `Promise<object[]>` — current active-session rows for the per-device VPN page.

## lib/engines/vpnTunnels.js

`storeVpnTunnels(deviceId, tunnels, pool)` / `getVpnTunnels(deviceId, pool)` — same live-snapshot DELETE+reinsert + read pattern as vpnSessions.js, for `vpn_ipsec_tunnels`. Tunnel shape: `{name, peer, status, ike_version, bytes_in, bytes_out, raw}`. Fed by the adapters' optional `getVpnTunnels()` (PAN-OS `show vpn ipsec-sa`, Fortinet `diagnose vpn tunnel list`, Cisco `show vpn-sessiondb l2l`), stored by the engine-worker VPN poll in its own try/catch (a tunnel-pull failure never fails the session poll). Added 2026-07-31.
⛔ **`tunnels` IS TRI-STATE AND THE RETURN IS `{count, measured}` (2026-11-13).** An array is a
measurement — `[]` means the device genuinely has none and the rows ARE cleared; `null`/`undefined`
means NOT MEASURED and the DELETE is SKIPPED (returns `{count: null, measured: false}` BEFORE the
transaction opens, so no path leaves a delete without its reinsert); any other shape throws a
`TypeError`. It was `Array.isArray(tunnels) ? tunnels : []`, which turned every unreadable answer —
including the `undefined` a method returns when it falls off its own end — into a wipe. The
engine-worker reads `measured` back, logs the device and counts it into the job summary, because a
correct skip that nothing reports is a snapshot that silently stops advancing.

## lib/engines/dashboardSnapshot.js

`computeAndStoreDashboardSnapshot(pool, { ifAbsent })` — `ifAbsent:true` switches the upsert from
`ON CONFLICT DO UPDATE` to `DO NOTHING` and returns `{stored}` reporting honestly whether a row was
written. ⛔ Used by the STARTUP catch-up; the 00:10 cron still uses the default DO UPDATE.

⛔ There used to be TWO startup paths that cancelled each other: an unconditional run in `main()`
and a guarded `runDashboardSnapshotIfMissing()` in `scheduleJobs()`, which is called AFTER it. The
guard always found the row the unconditional run had just written, so it was a permanent no-op —
and because the write was DO UPDATE, every deploy restart REPLACED that day’s snapshot with
mid-day numbers. A day’s trend point was whatever the last restart happened to see.

⛔ The catch-up leans on the existing `UNIQUE (snapshot_date)` constraint, not on a read-then-write
check, so two racing startups cannot both conclude the row is missing.

⛔ It writes `CURRENT_DATE` as a SQL literal and never as a parameter, so the engine has no way to
express any other date. Past gaps are permanent by design: those days’ CVE bands, compliance
findings and rule analysis no longer exist, and writing today’s numbers under an old date would
fabricate history.


`computeFleetCveSeverity(pool)` -> `Promise<{critical, high, medium, low}>` — fleet-wide (active devices) CVE counts by CVSS bucket; unscored CVEs excluded from all buckets.
`computeFleetComplianceScores(pool)` -> `Promise<{overall: number|null, byStandard: Record<string, number|null>, byStandardCounts: Record<string, {pass,fail,warning}>}>` — fleet-wide pass/(pass+fail+warning) scores per standard + overall; `null` when unmeasurable. `byStandardCounts` (added 2026-08-02, additive — `computeAndStoreDashboardSnapshot` below ignores it) is the raw counts behind each percentage, for `lib/engines/complianceReport.js`'s fleet summary section.
`computeAndStoreDashboardSnapshot(pool)` -> `Promise<{cve, compliance}>` — computes + `UPSERT`s today's `fleet_dashboard_snapshots` row (idempotent per calendar day).

## lib/engines/objectUsage.js

`analyzeObjectUsage(objects, rules)` -> `{object_id, finding_type: 'unused'|'duplicate', detail, related_object_ids}[]` (pure) — namespace-partitioned (address vs service) unused/duplicate object detection with transitive group-membership closure.
`storeObjects(deviceId, objects, pool)` -> `Promise<{count: number}>` — DELETE+reinsert `network_objects` from an adapter's `getObjects()` result.
`runObjectUsageAnalysisForDevice(deviceId, pool)` -> `Promise<{findings: object[]}>` — loads objects+rules, analyzes, DELETE+reinsert `object_analysis_results` in one transaction.

Also exports `namespaceForType` / `unevaluatableObjects` / `KNOWN_OBJECT_TYPES`
(`address`/`address_group`/`service`/`service_group`; `namespaceForType` returns `address`, `service`
or **`other`**), plus `NAT_ADDRESS_FIELDS` / `NAT_SERVICE_FIELDS`.

⛔ **AN OBJECT TYPE THIS ENGINE CANNOT EVALUATE IS EXCLUDED FROM THE USAGE TEST, NOT REPORTED
`unused`** — `if (ns === 'other') continue;` sits BEFORE the usage lookup, not after it. Previously
an unrecognised `object_type` had no namespace to search, matched nothing, and was therefore reported
unused UNCONDITIONALLY: a vendor type SecVault does not parse presented as a deletable object, on the
strength of a lookup that never ran. The reverse of the failed-read rule — our own gap asserted as a
fact about the customer's firewall. ⛔ **Live: 0 of 10,092 `network_objects` rows are `other` today
and all 4,286 stored `unused` findings are unchanged — a LATENT guard**, which is why it is pinned by
a test and not by a screenshot. `unevaluatableObjects()` exists so a caller can COUNT what was
excluded rather than have it vanish.

⛔ **THE ANALYSIS RUNS AFTER THE TOPOLOGY BLOCK IN `collectAndStore`, AND IS GATED ON NAT.** NAT rows
are an object REFERENCE surface, so running the usage test before they are stored reports objects
referenced only by a NAT rule as unused. The gate is
`natCapable = typeof adapter.getNatRules === 'function'` and then
`result.natRulesCollected === true` — so a NAT-capable adapter whose NAT pull FAILED skips the
analysis entirely (with its own message, distinct from the objects-failed one) rather than running it
against a half-populated reference set. Not NAT-capable ⇒ nothing to wait for, analysis runs.

## lib/syslog/eventStore.js

`buildPartitionSql(date)` / `partitionNameFor(date)` — daily partition DDL. ⛔ **THE NAME IS UTC AND THE BOUND IS NOT, AND THIS LINE CLAIMED A SAFETY PROPERTY THAT DOES NOT HOLD.** It read "**UTC** so a boundary is the same instant everywhere and does not move under DST". The name is built from `getUTCFullYear/Month/Date`, but the DDL emits a **zone-less** literal (`FOR VALUES FROM ('2026-11-30')`), which PostgreSQL resolves in the session's `TimeZone`. Measured on production 2026-11-30: `TimeZone` is `Asia/Bangkok` and `syslog_events_20261130` is `FOR VALUES FROM ('2026-11-30 00:00:00+07')`, i.e. **local midnight** — so the boundary is NOT the same instant everywhere and WOULD move under DST in a zone that observes it, and the name and the range describe days 7 hours apart. **Not a live defect** (`ensurePartitions`' rolling three-day window masks it) and deliberately not fixed here: see `roadmap.md` row 72, because naming an explicit zone moves where every existing boundary falls. Range is `[day, day+1)`; an off-by-one here leaves a whole day of events with nowhere to land.
`buildInsertSql(rowCount)` / `flattenRow(event)` / `chunk(arr, size)` — multi-row parameterized INSERT. ⛔ 35 columns x `MAX_ROWS_PER_INSERT` (500) = 17,500 binds, kept well under PostgreSQL's 65535-parameter cap; a test asserts this, because exceeding it fails under load rather than in review. `COLUMNS.length` and `flattenRow()`'s array length must stay equal — they are positional, and a mismatch shifts every value one column left.
`ensurePartitions(pool, now)` — creates yesterday/today/tomorrow. Yesterday matters: an event can arrive just after a partition-boundary rollover and without the partition the INSERT fails outright. ⛔ "UTC midnight" is what this line used to say and the boundary is whatever the database's `TimeZone` makes it (see above) — which is also what makes this rolling three-day window the thing masking that skew.
`dropOldPartitions(pool, retentionDays, now)` — ⛔ DROPs partitions, never DELETEs rows, and only ever names matching `^syslog_events_\d{8}$`. A partition name is an identifier and cannot be a bind parameter, so it is generated then re-validated before interpolation.
`insertEvents(pool, events)` -> `{stored, failedChunks, failedIndexes}` — one bad chunk does not sink the flush, and the caller keeps the spool file whenever `failedChunks > 0` so nothing is silently discarded. ⛔ **`failedIndexes` was added in v2.228.16 and is what makes a correct retry possible** (roadmap row 34): the aggregate alone left the caller no choice but to keep the WHOLE file and re-insert every chunk next cycle, including the ones that had already committed — ~900 times over the 30-minute quarantine budget at a 2s flush. ⛔ It indexes the CALLER'S array, not the events, because the collector has to map back to the spool RECORDS to rewrite the file; the two are 1:1 (`records.map(toEvent)`). ⛔ `stored + failedIndexes.length === events.length` ALWAYS — a record is either in the database or still owed — and a test pins the identity rather than trusting the loop.

## lib/syslog/spoolFile.js   (added 2026-11-15)

The spool file's on-disk contract and the partial-insert decision. ⛔ **It is a module because `services/collector.js` CANNOT BE REQUIRED** — it binds sockets at module load, so every durability guard left in that file can only be asserted against its source text, and this repo has twice watched that shape of assertion pass over an inverted guard. The spool file is the one place where a wrong decision destroys evidence held nowhere else.
`serialiseRecords(records)` / `parseRecords(text)` -> `{records, corrupt}` — one JSON record per line. ⛔ The `a` (archived) key is OMITTED when false, so a first write is byte-identical to what this collector has always produced and an older build simply re-archives — the safe direction. ⛔ A record whose timestamp is unreadable is SKIPPED AND COUNTED, never stamped `new Date()`: `received_at` is the partition key.
`writeSpoolFile(dir, records)` / `rewriteSpoolFile(file, records)` — both write-then-fsync-then-rename. ⛔ The rewrite's scratch suffix is `.partial`, never `.ready`, because both spool scanners filter on that suffix; and on a throw the ORIGINAL file is intact and complete, so the caller degrades to replaying all of it rather than risking a truncated one.
`planRetry(records, failedIndexes, {archivedNow})` -> `{remaining, rewrite, reason}` — what is still owed. ⛔ **An unattributable failure keeps the WHOLE file** (`reason: 'unattributable'`): degrading toward the old behaviour is a cost, degrading toward a smaller file is a loss. ⛔ `rewrite` is false when the bytes would not change, so the steady database-outage case — every chunk failing over already-archived records — costs no write per 2s cycle. ⛔ It never marks a record archived when the append FAILED: that would turn a duplicate (harmless) into a gap (permanent, in the only copy of the raw line for ~89% of traffic).

## lib/syslog/listenerState.js   (added 2026-11-15)

Whether this collector is actually hearing anything (roadmap row 36). Here rather than in the collector for the same reason as `spoolFile.js`.
`listenerVerdict(results)` -> `{state, bound, failed, unknown}` — ⛔ **FOUR STATES, and `deaf` requires that EVERY listener be a CONFIRMED failure.** One unknown makes the whole verdict `unknown`: reporting deaf when we merely could not tell sends an operator to restart a service that may be working. ⛔ **No configured listener at all is `deaf`, not `listening`** — an empty set passes "did everything bind?" vacuously, which is how a guard reports an all-clear over nothing.
`awaitBind(ready, protocol, port, timeoutMs)` — ⛔ bounded, and a timeout is `ok: null` (UNKNOWN), never `false`. Waiting forever would hold the flush timer hostage, which is worse than the bug being fixed. ⛔ Its timer is deliberately NOT `unref`'d: it is always cleared on settle, and an unref'd one lets the process exit while this is the only pending work.
`bindTracker(resolve)` -> `{listening, failed}` — ⛔ **a bind failure and a runtime fault need OPPOSITE handling, and `failed()` RETURNS the decision so it can be tested.** A failed bind must release the port or the retry can never take it; a runtime fault on a LIVE listener must only be logged, exactly as this collector behaved before the check existed — closing there would answer one bad packet by going deaf, i.e. the guard causing the outage it detects.
`toInetOrNull` / `toPortOrNull` / `toIntOrNull` / `toTextOrNull` — ⛔ all return NULL rather than a substitute. An INET column rejects malformed input and would abort the WHOLE batch, so a firewall logging a hostname where an IP belongs must yield NULL, never `0.0.0.0`.

## lib/syslog/indicatorMatch.js   (indicator watchlist, added 2026-11-30)

Does an event touch anything on the IOC watchlist? PURE — no pool, no sockets, no clock of its own,
never throws — and its ONLY import is `isoDay` from `lib/engines/complianceTrend.js`. Roadmap row
71; design in `.ai-codex/indicator-watchlist-proposal.md`; columns in `schema.md`.
`INDICATOR_TYPES` / `MATCHED_FIELDS` are the two closed vocabularies — **four types since Phase 2**:
`domain` and `ip` (exact), `domain_suffix` and `hostname_prefix` (inexact). ⛔ **`cidr` is NOT one of
them** — deferred to Phase 2b, `roadmap.md` row 75.
`normaliseHost(raw)` / `normaliseIp(raw)` / `normaliseIndicatorValue(type, raw)` — one definition of
the match key, used for BOTH sides of the comparison, so a stored indicator and an observed value
can never be normalised two different ways.
`buildIndicatorIndex(rows)` -> the lookup structure; `matchEvent(event, index)` -> the hits one event
produces; `aggregateHits(rawHits)` -> `{rows, undatable}`.

⛔ **`normaliseIp` CANONICALISES IPv6 SINCE PHASE 2, CLOSING A HOLE THIS FILE'S OWN HEADER HAD
ALREADY PINNED**: `2001:0db8::1` and `2001:db8::1` were two different keys, so an exact IPv6
indicator matched only the spelling the operator happened to type. ⛔ **It changes the MEANING of
stored `value_normalised` for IPv6 exact indicators.** Nothing needed migrating because production
held zero indicator rows on 2026-11-30 — **that will not be true next time**, so a future change to
any normaliser is a data migration on `threat_indicators`, not just a code change.

⛔ **PHASE 2's TWO INEXACT TYPES, AND THE JUDGEMENT INSIDE EACH.**
`domain_suffix` matches the APEX AND any subdomain (`viewpoint3dearth.com` matches itself and
`etailers.viewpoint3dearth.com`). ⛔ Including the apex is deliberate: on a watchlist the safe
direction is WIDER, because a false positive costs an analyst a minute and a false negative is a
missed compromise. `hostname_prefix` matches any hostname starting with it — the real SleeperWidget
indicator set included bare prefixes (`etailers.`, `prompt.`, `raceway.`) — with a **minimum of 3
characters enforced at normalisation**, so a one-character indicator cannot be stored at all rather
than being stored and matching most of the internet.

⛔ **THE SUFFIX WALK IS BOUNDED BY THE INDICATOR LIST, NOT BY THE HOSTNAME, AND NOT BY A GUESSED
DEPTH CAP — ATTACKED THREE WAYS AND IT HELD.** The index carries `maxSuffixLabels` — the largest
label count among the suffix indicators — and the matcher generates at most that many apex-first
candidates. So a list whose longest suffix has 2 labels costs 2 lookups per event whatever the
hostname looks like, however many labels a DGA stacks on it. Measured (`roadmap.md` row 75): a
20-label indicator costs **3.6 s CPU/day**, and real hostnames on this fleet carry at most 5 labels
and 173 characters. This is EXACT rather than a magic depth limit, which is the obvious wrong
implementation: a depth cap either misses a legitimately deep indicator or does work no indicator
can use.
⛔ **`hostname_prefix` IS NOT BOUNDED THE SAME WAY — IT IS LINEAR IN THE LIST LENGTH**, and that is
fine, measured and now STATED rather than left as an unmeasured input: 500 prefixes ≈ **91 s
CPU/day**. Do not read the suffix bound as covering both; they are different shapes.

⛔ **`cidr` WAS CUT FROM PHASE 2 AND ITS DESIGN NOTES ARE IN `roadmap.md` ROW 75, NOT HERE.** The
short version for anyone about to add it: the volume needs a BUDGET keyed on `matched_field` (not a
prefix floor, and not a `/0`-only refusal, which is decorative because the property degrades
continuously), a masked key that is a **32-bit integer** and not a re-formatted dotted quad — 32
prefix lengths x 2 fields x 70M events is **4.5 billion probes/day**, acceptable as integer lookups
and not as 4.5 billion string allocations on the process whose flush timer must not be starved — and
row 74 (`indicator_hits` is in no retention job) closed first.
⛔ **A HIT WHOSE DAY CANNOT BE DERIVED IS DROPPED AND COUNTED (`undatable`), NEVER DATED.** Dropping
it silently loses an observation; stamping today's date records a WRONG one, on a row that is
permanent and that `hit_date` is part of the grain of. An absent count would make the two
indistinguishable, which is this codebase's signature bug aimed at its own evidence.
⛔ **The day is `isoDay()`, the SERVER'S LOCAL day, REUSED and not reimplemented** — v2.228.2's
incident, and CLAUDE.md's rule that a third reader of a `DATE` column reuses one of the two existing
local-day functions. ⛔ The partition argument the proposal attached to this was wrong in BOTH
directions and is settled by measurement in `schema.md`'s entry (the partition NAME is UTC, the
partition BOUND is local) — the local day is chosen for the `CURRENT_DATE` reason, which is
independent of the partitions and cannot expire.
⛔ **It is a module rather than inline in `services/collector.js` for the `spoolFile.js` reason**:
that file binds sockets at module load (`tests/moduleLoad.test.js` lists it parse-only), so a guard
left inside it can only be asserted against its SOURCE TEXT, and this repo has twice watched that
shape of assertion pass over an inverted guard.
⛔ **THE HOOK GOES IN `doFlush()` AFTER `store.insertEvents`, AND ONLY OVER THE RECORDS THE INSERT
CONFIRMED.** A hit row is PERMANENT and the event it describes is not, so a hit for a record that
never landed would outlive the only thing that could corroborate it. `insertEvents`' `failedIndexes`
already exists for exactly that attribution (v2.228.16) — no new spool marker is needed. ⛔ The
hook IS wired and was verified on production by live plants (v2.238.0, 2026-11-30), both since
removed; nothing in these modules is itself evidence of that, which is the next note.
⛔ **The "could not measure" cases are the ones that regress silently** and the tests must cover
them, not just hit and miss: a NULL `url_hostname`, an unparseable host, and an EMPTY indicator list
must each produce no hit and no fabricated zero.
⛔ **A PASSING TEST IS NOT ACCEPTANCE — a live hit from a planted indicator is**, and the two
matchers fail independently, so each needs its own plant. ⛔ The obvious hostname plant would
certify a broken matcher as working: Palo Alto logs a URL row only for `block-url`/`alert` and no
plain-allow row exists, so a benign allowed domain yields no hit however correct the code is. Read
the plant value out of a real `block-url` row first. ⛔ **Phase 2 added two more matchers and the
same argument applies to each**: `domain_suffix` and `hostname_prefix` fail independently of the two
exact paths and of one another, so one passing plant certifies one matcher and nothing else.

## lib/syslog/indicatorStore.js   (indicator watchlist, added 2026-11-30)

The watchlist's reads and the hit upsert. Takes a `pool`; holds no judgement, which all lives one
file up. ⛔ **Phase 2 changed NOTHING here but two `COALESCE` lines** (`log_class`, `log_subtype`):
it gained no new exports, and it writes the one table it always has. A second table and a per-day
cap were built here and REVERTED the same day — `schema.md`'s entry and `roadmap.md` row 73 carry
why, and the short version is that the cap's seed counted ROWS while the cap counted DISTINCT
VALUES, so it declared the verified Phase 1 plant overflowing within a minute.
`INDICATOR_SELECT_SQL` / `HIT_COLUMNS` — exported so a test can assert the statement that actually
runs rather than a copy of it.
`loadIndicatorRows(pool, now)` — the enabled, unexpired indicators, and only the THREE columns
`buildIndicatorIndex` needs (id, type, `value_normalised`), so no caller can be tempted to match on
the display `value`.
⛔ **EXPIRY AND `is_enabled` ARE BOTH FILTERED HERE, AT LOAD TIME, so no cron job can forget to
run** — the read-time call `compliance_exceptions` already makes — and a disabled indicator would
otherwise go on matching, which matters because `is_enabled = false` is the documented alternative
to a DELETE the FK refuses.
⛔ **`now` IS A REQUIRED PARAMETER AND AN ABSENT OR INVALID ONE IS REFUSED, never defaulted to the
current time**, and never `now()` inside the statement. A clock the caller cannot set is a clock no
test can pin, which is how an expiry that silently never fires survives. This deliberately diverges
from `eventStore.ensurePartitions`, which DOES fall back to `new Date()`: there a boundary is wrong
by a day at worst, here the fallback means an expired indicator matches for ever.
⛔ **IT THROWS ON A READ FAILURE AND MUST NEVER RETURN `[]`**, exactly as `ldapRoles.loadMappings`
does and for the same reason: an empty array is an INSTRUCTION here, not an absence. The matcher
reads it as "match nothing", so swallowing a transient error would switch the whole feature off with
every signal still green. ⛔ **A result carrying no `rows` ARRAY is also a failed read** — a
malformed driver result returned as `[]` is the same fabricated emptiness as catching the error.
⛔ The complement belongs to the CALLER: the collector refreshes this on `buildDeviceMap`'s cadence
and a FAILED refresh KEEPS THE PREVIOUS LIST rather than blanking it — tolerating the failure is
only possible because the failure is REPORTED.
`persistHits(pool, upsertRows)` — the `ON CONFLICT ON CONSTRAINT indicator_hits_grain` upsert.
⛔ `hit_count` is SUMMED, `first_seen_at`/`last_seen_at` are merged with `LEAST`/`GREATEST` (so a
spool replay cannot move them), and every non-grouping field is
`COALESCE(EXCLUDED.x, indicator_hits.x)` — the `vpn_sessions` rule that a field one event omits must
not erase one an earlier event reported. The count is therefore NOT idempotent and may not be
presented as exact; `schema.md` records the direction of that error.
⛔ **Nothing is written unless an indicator matched**, so the write cost on a clean fleet is ZERO —
the property that makes this unlike the rollups, which write continuously whatever happens. ⛔ **AND NOTHING
CAPS OR SUPPRESSES A HIT**, which was measured rather than assumed: the whole hostname axis is
~4 MB/day, so there is nothing worth bounding at the shipped scope. `schema.md` records the refused
cap; `roadmap.md` row 74 records that this table is PERMANENT and in no retention job, which is the
thing to close before `cidr` makes the volume traffic-sized.

## lib/syslog/syslogParser.js

`parseSyslogLine(line, receivedAt)` -> normalized frame — RFC 3164 (BSD) + RFC 5424. Pure, never throws, and REQUIRES `receivedAt` because RFC 3164 year resolution is meaningless without a reference time. Every field is nullable and stays null when the frame does not carry it. Returns `format` (`rfc3164|rfc5424|pri-only|raw|unknown`) and `parseComplete`.
⛔ `tzAssumed` is part of the contract: RFC 3164 has no timezone, so the collector's local zone is assumed and the flag says so. RFC 5424 carries its own offset and sets it false.
⛔ Year resolution picks the candidate year closest to `receivedAt` and returns null beyond ~45 days. A Dec 31 event received Jan 1 must resolve BACKWARD; stamping the receive year puts it 12 months in the future where every "last 7 days" query misses it. Feb 29 in a non-leap year is rejected, not slid to Mar 1.
`decodePri(priText)` -> `{facility, severity}`, both null when malformed. Validates the STRING before `Number()` — `Number('')` is 0, which previously decoded a blank PRI to facility 0 / severity 0, i.e. a kernel EMERGENCY invented from an empty string (found by its own test).

## lib/syslog/vendorParsers.js

`detectVendor(message)` -> slug | `null`. ⛔ NO "generic" fallback: a guessed vendor mis-parses every field after it, so an unrecognised payload is stored raw and unattributed.
`parseVendorPayload(message)` -> normalized event | `null`. `parseFortinet` / `parsePaloAlto` / `parseKeyValue` / `splitCsv` exported for reuse and testing.
⛔ **Every field position/name here was read off REAL CAPTURED LOGS** from this fleet's preserved FWA archive (2026-09-08), never from vendor docs — CLAUDE.md's "documentation lies" rule. The captured lines are the fixtures in `tests/vendorParsers.test.js`, so the evidence sits next to the code.
Fortinet: space-separated key=value; `eventtime` is a NANOSECOND epoch (19 digits) paired with `tz`, preferred over the date/time pair. Carries `policyid` AND `poluuid` — the rule linkage that will let log evidence produce real hit counts for the SSH transport, which cannot report them via the API at all.
Palo Alto: POSITIONAL CSV. Rule NAME at index 11, action at index 30, and PAN-OS carries no rule id/uuid in the log at all. ⛔ Positions differ per log TYPE — `PAN_COMMON` + `PAN_TRAFFIC` + `PAN_THREAT` are three separate maps and each row is read only through the map for ITS type; a THREAT row leaves traffic-only fields null rather than borrowing the wrong column.

**Fields added 2026-09-08** — `logSubtype`, `srcUser`, `srcCountry`, `dstCountry`, `urlCategory`, `urlHostname`, `threatName`, `threatSeverity`. Every one was ALREADY arriving in logs both vendors send and was being discarded; none needs a new device command, a GeoIP database or an AD integration. This is what makes geographic, per-user, URL and attack reporting possible without new collection.
⛔ **PAN-OS puts COUNTRY at different indices per log type**: TRAFFIC 41/42, THREAT 38/39. Crossing the maps returns a real, plausible, WRONG value — traffic index 39 is a sequence number and would render as a country name. Pinned by `tests/vendorFields.test.js` using real captured lines from both types.
⛔ FortiOS reports `srccountry="Reserved"` for RFC1918 addresses. That is the device's own answer and is kept verbatim — not rewritten to null (which would discard a real answer) nor to "Private" (which would invent a word the device never said).
⛔ Fortinet's `threatName` accepts only `attack` or `virus`, never `eventtype` — on an app-ctrl row `eventtype` reads "signature", which names nothing and would top every Top Threats report.
`threatSeverityRank(raw)` -> `0-5 | null` — maps PAN-OS (`informational`..`critical`) and FortiOS (`debug`..`emergency`) onto ONE ordered scale so a severity chart does not split a level across two vendor words. ⛔ Returns null for an unrecognized word, never a default level: a threat filed under a guessed severity silently changes where it sorts in a prioritized list.

## lib/syslog/threatStats.js

`getTopAttackers` / `getTopTargets` / `getTopThreats` / `getThreatsBySeverity` / `getThreatTimeline` / `getDeviceThreatSummary` — the Security-tab reports, i.e. Firewall Analyzer's Attack, Virus and Security report families.
⛔ **These read `syslog_events` DIRECTLY while every traffic widget reads a rollup**, and that split is deliberate: threat events are 1.31% of the stream (~70k/hour measured) and are covered by the PARTIAL `idx_syslog_events_class`, so a raw read is cheap AND keeps the per-event attacker/target/signature detail an aggregate destroys. "Which host attacked which host" is the question being asked.
⛔ `getThreatsBySeverity` merges PAN-OS and FortiOS severity vocabularies via `threatSeverityRank()` and returns `unranked` (word not recognized) and `unreported` (no severity at all) as SEPARATE counts — never folded into a level, because a threat filed under a guessed severity silently changes where it sorts. Each level also reports the vendor words that landed on it, so a merge is visibly a merge.
⛔ Rows with no `threat_name` are excluded from `getTopThreats`, not bucketed under a synthetic label that would top the chart.
⛔ **`informativeVendorWords(label, vendorWords)` (pure, v2.244.6) — WHICH of those vendor words are worth printing beside the level name.** `vendorWords` stays the whole MEASUREMENT on the row; this is the DISPLAY rule, and it drops only a word that is a case-insensitive echo of the level name. Palo Alto's own word for critical IS "critical", so `SecurityLogWidgets` rendered **"Critical critical"** and an external review of the live console read it as "a label field and a raw source value both being rendered" — i.e. as a rendering fault, and a reader who believes a panel is broken discounts the rest of it (roadmap 89f). ⛔ **IT FILTERS, IT NEVER COLLAPSES**, and that is the half worth protecting: "Medium error, medium" becomes **"Medium error"**, because the vendor said "error" and SecVault merged it into Medium — which is the case the disclosure exists for. Hiding the words whenever they "look redundant" would remove it exactly there. ⛔ An unrecognised level name (`Level N`, or a null label) suppresses NOTHING: a level SecVault cannot name is where the vendor's own words are the only information available. Pinned both directions by `tests/threatSeverityLabel.test.js`; three mutations verified red, including the over-fix.

⛔ **`buildStandardCoverage` ALSO RETURNS `denominator` / `gaps` / `derivation` (v2.244.7, roadmap 89b) — the same clauses as `detail`, PARTITIONED BY WHAT KIND OF CLAIM THEY ARE.** `detail`, `headline`, `basis`, `statement` and `caveat` are UNCHANGED and byte-identical, so the audit PDF, the per-device page and the custom report are unaffected. The split exists because `detail` is one string mixing the arithmetic path with ABSENCE CLAIMS, so a surface that wants the derivation one click away cannot do it without hiding the gaps too. `denominator` = what the figure rests on (never hidden — without it the percentage stands alone); `gaps` = checks that could not be assessed, or a count of what ran that could not be read (⛔ **never hidden, never in a hover** — v2.244.0's rule and its test are the precedent: every failure, gap and absence claim renders OUTSIDE the disclosure, and hiding an absence claim IS the omission); `derivation` = mapped → applicable → ran, the only part safe behind a click because `coverageEvidence()` already carries each as a drawer row. ⛔ A clause belongs to EXACTLY ONE of the three and `tests/complianceCoverageClaims.test.js` pins that their union accounts for the whole of `detail` by LENGTH, so a clause added later cannot land in none of them and silently stop rendering anywhere.

## lib/cronPlan.js — the engine's cron arithmetic, made testable (added 2026-10-19, v2.198.1)

`planMinutelyCron(interval, offset)` / `planHourlyCron(interval)` (both pure, both returning
`{expr, fellBack}` so the caller logs a fallback in its own voice) plus `minutesOf(field)` /
`hoursOf(field)`. `services/engine-worker.js`'s `buildMinutelyCron`/`buildHourlyCron` now
delegate to them and keep only the logging.

⛔ **IT EXISTS BECAUSE A LIVE COLLISION SHIPPED PAST THE TEST THAT EXISTS TO CATCH ONE.**
`tests/engineSchedules.test.js` scraped `cron.schedule('<literal>'`, so it saw 7 of 12 schedules —
the five COMPUTED ones were invisible — and the engine cannot be `require`d from a test because it
calls `main()` at load. `[dashboard-snapshot catch-up]` was given `37 * * * *` while `[snmp-poll]`
runs `7,22,37,52` on the shipped defaults. ⛔ The test must IMPORT this rather than recompute the
minutes; a second copy of the arithmetic eventually disagrees, and the disagreeing one is the one
reporting the schedule safe. Full detail in `gotchas.md`.

## lib/engines/evidenceWindow.js — the ONE log-evidence window (added 2026-10-19, v2.198.0)

Pure policy (`resolveEvidenceWindow(availableDays)`) plus one bounded read
(`loadFleetLogHistoryDays(pool, now)`), combined by `resolveEvidenceWindowDays(pool, now)`.
Exports `MIN_EVIDENCE_WINDOW_DAYS` (30), `MAX_EVIDENCE_WINDOW_DAYS` (90), `SAFETY_MARGIN_DAYS` (1).

Replaces FOUR hardcoded 30s — `ruleAnalysis.js`'s `logEvidenceDays`,
`ruleChangeRequestReport.js`'s `EVIDENCE_WINDOW_DAYS` (which `ruleHygiene.js` imported),
`coverageRegisterData.js`'s `LOG_EVIDENCE_WINDOW_DAYS` and `ruleHitCorrelation.js`'s
`DEFAULT_WINDOW_DAYS` — plus the no-request defaults in `segmentationData.js` and
`applicationViewData.js`. `coverageRegisterData.js`'s own header had stated the invariant
("the register must agree with the pages it indexes") while relying on four files being
edited together, which is a hope rather than an invariant.

⛔ **The window is resolved INSIDE the functions that already hold a `pool`**, not threaded
from call sites — `loadOptionsFromSettings`, `buildRequestReportData`, `buildRuleHygieneData`,
`getCoverageRegister`, `loadFleetRulesWithEvidence`, `loadFleet` and `correlateDeviceRules`.
So `app/(dashboard)/devices/[id]/rules/page.js`, which passes no window at all, picks up the
resolved value without being touched, and a future caller cannot reintroduce the split by
omitting the argument.

⛔ **A WIDER WINDOW CAN DESTROY EVIDENCE.** `ruleHitCorrelation.js` gates on
`sufficientHistory = historyHours >= windowHours`, so a window that does not fit inside the
history held makes `covered` false everywhere, and `unused` requires a MEASURED zero. Real
gate run against the live fleet (41.1 days of `syslog_rollup_hourly`), 2026-10-19:

| window | sufficientHistory | devices covered | worst ratio |
|---|---|---|---|
| 30d (the old literal) | yes | 15/15 | 0.982 |
| **39d (resolved)** | yes | **15/15** | 0.983 |
| 41d | yes | 15/15 | 0.984 |
| **90d (a naive bump)** | **NO** | **0/15** | 0.448 |

⛔ **Resolved ONCE PER POOL, with a 60s TTL** (`resetEvidenceWindowCache(pool)` for tests). It
first shipped resolving inside `loadOptionsFromSettings`, which `runAnalysisForDevice` calls PER
DEVICE — so the nightly pass issued one aggregate per firewall, and four interactive pages each
gained one per load. The correctness half matters more than the cost: each device resolving
independently meant two firewalls in one pass could get different windows if `floor(availableDays)`
ticked mid-run, and that number is written into the stored finding text. ⛔ Keyed on the POOL
OBJECT, which is what makes it safe in tests (production has one singleton pool; every test builds
a fresh stub, so the query always runs) — a time-only cache would have made query-count assertions
depend on how fast the suite runs. ⛔ An explicit `now` BYPASSES the cache and is threaded into the
read; it used to be ignored while the caller handed its own pinned clock to `getDeviceLogCoverage`,
and with one day of margin a caller pinning `now` a few days back resolved a window WIDER than its
own clock could justify, making `sufficientHistory` false fleet-wide.

⛔ **An unmeasurable history WARNS.** `reason` is returned but nothing renders it, so "30 days of
history" and "the query failed" printed the same number everywhere. If this read ever breaks the
feature reverts to the floor for ever with no banner — the guard-that-cannot-fire pattern — so it
logs once per cache fill.

⛔ **Floored at MIN, so it can never be narrower than the literal it replaced**; capped at MAX;
held one day inside the available history because the gate compares exact hour-bucket counts.
⛔ **An unreadable history falls back to the FLOOR, never the cap** — the cap is the answer that
would empty the rule-cleanup loop on exactly the runs whose read failed.
⛔ **Keyed on the YOUNGEST log source**, which costs 2 days of window today (39 rather than 41)
and keeps the per-device 0.9 ratio budget available for collector restarts and network blips,
which is what `MIN_COVERAGE_RATIO` exists to absorb. Onboarding a new firewall returns the
fleet to the floor until that device has 31 days of its own history — never worse than before.
Pinned by `tests/evidenceWindow.test.js` (35 cases, 6 mutations verified, including a
source scan that fails the build if any consumer reintroduces a literal).

## lib/engines/ruleHitCorrelation.js — A3 grading + history (changed 2026-09-25, v2.189.0)

Phase 8b's log-evidence engine gained the two things A3 is actually about. Fields ADDED to every
enriched rule (nothing renamed — see below):

| field | values |
|---|---|
| `usageGrade` | `device` / `log-id` / `log-name` / `null` |
| `deletionEvidence` | `true` only for `device` and `log-id` |
| `logGrade` | `log-id` / `log-name` / `null` — how the LOG answer was reached |
| `logHistoryHours` | how far back the rollup goes |

`logEvidence` gained two values: **`insufficient-history`** and **`no-rule-identity`**.

⛔ **THE VENDOR SPLIT IS TOTAL** (measured 2026-09-25): Fortinet's 61,835 rule-hit rows carry a
`rule_id` on every one; Palo Alto's 80,203 carry NULL on every one and are matched by NAME. Of 235
unmeasured rules, logs answer **84 — 54 by ID, 30 by NAME**. Live grades across the fleet:
`device` 1,547 / `log-id` 54 / `log-name` 30 / `null` 151.

⛔ **A NAME MATCH MAY NOT AUTHORISE A DELETION.** Names are neither unique nor stable across a
config change, so a RENAMED rule is absent under its new name while passing traffic. The match
direction is safe (it only refuses deletions); the ABSENCE direction is what removes a rule from a
firewall. `ruleChangeRequests.getCleanupCandidates` still gates on the DEVICE's own `hit_count`,
and a test pins that it does not read `effectiveHitCount` — which silently includes name grade.

⛔ **`logEvidence: 'hits'` WAS NOT SPLIT INTO `'hits-id'`/`'hits-name'`.** `ruleAnalysis.js`
compares `logEvidence === 'hits'` to decide a device-reported zero is CONTRADICTED by observed
traffic; moving that string would have disarmed the check silently. The grade is ADDITIVE.

⛔ **`insufficient-history` IS OURS, `no-coverage` IS THE DEVICE'S**, and history is tested FIRST
because a young rollup also produces a low ratio. Full measurement in `gotchas.md` — 1,444 rules
were blaming the firewalls for SecVault's install date, and the gate would have armed itself
fleet-wide around 2026-10-05 with no deploy.

⛔ **`no-rule-identity` NEEDS `rowsSeen > 0`.** Empty hit maps alone are also what a genuinely
idle firewall looks like; the format case is "the device produced rule-hit rows and not one named
a rule" (live: PAKFood). Getting this wrong makes a quiet ruleset permanently unanswerable.

⛔ **ONE QUERY, NOT TWO.** History arrives as an uncorrelated scalar subquery
(`(SELECT min(bucket_hour) FROM syslog_rollup_hourly) AS first_bucket`) on the same statement. Any
stub pool feeding `getDeviceLogCoverage` must supply `first_bucket`, or history reads as unknown
and nothing certifies — deliberately.

⛔ **`logCoverageRatio` COULD EXCEED 1.0 — A COVERAGE FIGURE CANNOT (fixed 2026-09-27).** The window
query bounded on `- ($2 * interval '1 hour')` from a truncated hour, which spans `windowHours + 1`
BUCKETS, so a firewall logging continuously returned `hoursWithEvents 169 / windowHours 168` and the
UI printed **"101% of that window"** — a number that discredits every honest coverage figure beside
it. It now subtracts `(($2::int - 1) * interval '1 hour')`, matching `historyHours`' inclusive `+ 1`:
**ONE convention, bucket-count against bucket-count**, and the two were out of step until they were
moved together. ⛔ The `Math.min(1, …)` clamp is the SECOND expression of the same guard, for the one
thing the query cannot control — a `bucket_hour` in the FUTURE, i.e. a firewall whose clock disagrees
with this server's. Live at `days=7`: **14 of 15 firewalls went from 169/168 (1.006) to 168/168
(1.000); 0 of 15 now exceed 1.**

⛔ **`getLoggedRuleHits` WAS DELIBERATELY LEFT GENEROUS** and still spans `d * 24 + 1` buckets. The
two halves ask opposite questions: the coverage query is a DENOMINATOR and had to be exact, while
this one SEARCHES FOR EVIDENCE OF USE — and narrowing it by one hour could flip a rule whose only
logged hit landed in the boundary hour from `hits` to `measured-zero`, which is what turns it into a
deletion candidate. Erring towards finding something is the safe side here; symmetry would not be.

## lib/engines/fleetConformance.js + fleetConformanceData.js (A5, v2.190.0)

*Which firewall is configured unlike its peers?* The ONLY analytic here that DISCOVERS checks
rather than evaluating the curated 45-check library. `fleetConformance.js` is PURE
(`buildCohorts`/`enumeratePaths`/`findDeviations`/`summariseConformance`);
`fleetConformanceData.js` is the plumbing (`getFleetConformance(pool, {deviceIds?, now?})`).

⛔ **MAJORITY IS NOT CORRECTNESS. ABSOLUTE.** Output is "1 of 5 differs", never "misconfigured".
`CONFORMANCE_CLAIM` is exported and a test rejects that whole vocabulary from every string BOTH
files emit — and the stripper is PROVEN, not assumed: the header deliberately contains
"misconfigured" and a test asserts the raw source matches it while the stripped source does not.
**The live fleet contains the proof of the rule**: `global.admin-ssh-port` is 4x `22` against
OKF(F2) `5022` — OKF is the only firewall NOT on the default port, i.e. the HARDENED one, and
the majority is weaker. ⛔ No score, no grade, no percentage, no band; a test asserts their absence.

⛔ **THE COHORT IS `(vendor, mgmt_method)`, AND THAT IS THE WHOLE DESIGN.** TUG is the only Palo
Alto collected over SSH and its parser emits a different structure entirely (`tree`/`hostname` vs
`devices`/`shared`), so grouped by VENDOR it deviates on nearly every path and every finding is
false. Live cohorts: `paloalto/api` 10 -> **3 value** deviations, `fortinet/ssh` 5 -> **21**,
`paloalto/ssh` 1 -> `insufficient_cohort`. Ranking leads with OKF(F2) at **18 of 21**.

⛔ **THREE STATUSES, NOT TWO**: `measured` / `insufficient_cohort` / `threshold_unreachable` —
the third covers a cohort of exactly 3, which is compared and structurally incapable of producing
a minority inside the threshold. It reports what it compared, so an empty list cannot read as an
all-clear. ⛔ **MINORITY = 25% floored**, derived not chosen: at n=5 a 4-v-1 qualifies and a 3-v-2
does not (a fleet split down the middle is not an odd one out); at n=10, 9-v-1 and 8-v-2 qualify
and 7-v-3 does not.

⛔ **VALUE and PRESENCE deviations are separate and never summed** — presence is much weaker, and
at depth 4+ it produced 40-97 near-useless items. Depth is **3**, measured: noise
(`present-on-exactly-1`) outpaces comparable ground ~3:1 as depth grows. ⛔ **Device-IDENTITY leaves
are excluded by a NAMED list with a reason each** — `system_info.netmask` fires 9v1 and every
firewall legitimately has its own address; matching is on the WHOLE normalised last segment, never
a substring, because `dns.server-hostname` is a real deviation a regex would eat along with
`dns.primary`/`dns.secondary`. ⛔ A device with no parsed config is EXCLUDED and COUNTED, never
treated as agreeing; `devicesCompared` / `devicesInUnreportableCohorts` / `devicesExcluded` are
three different facts.

⛔ The board's failure banner is `--tint-warn`, NOT `--tint-danger` (which `CoverageRegister`
uses for the same job): on a page whose every row is a difference and not a fault, a red panel at
the top lends its reading to the rows beneath it.

## lib/engines/ruleConsolidation.js + ruleConsolidationData.js (A4, v2.190.0)

Rules identical except in ONE of `src_addresses`/`dst_addresses`/`services`, and whether merging
them is safe. ⛔ **NOT `generalization`** — that is a pairwise SUBSUMPTION relation inside the
O(n^2) block that `PAIRWISE_FINDING_TYPES` marks as SKIPPED above 1000 rules. This is O(n)
canonical-key grouping: 272 ms over 1,782 rules including IDC FW 721. ⛔ **Needs NO hit counts**,
so it is the one cleanup analytic conclusive on Fortinet.

Live (after the `raw_rule` fix below): **68 candidate groups / 103 removable rows — 41
`safe_to_merge` (67 rows), 27 `needs_review` (36)**. Before it: 92 / 156 — 41 (55) / 51 (101).
⛔ **THE SAFE GROUP COUNT DID NOT MOVE AND THE SAFE ROW COUNT WENT UP (55 -> 67)**, which looks
backwards for a tightening. It is not: the polluted groups were also the WIDER ones, so their spans
pulled in intervening rules, and a tightened group clears interference more often.

⛔ **MERGING NON-ADJACENT RULES CHANGES SEMANTICS** if anything between them matches the same
traffic, so interference is TESTED against every intervening rule, and an UNDETERMINABLE check
falls to `needs_review`, NEVER `safe_to_merge`. 8 groups carry `undetermined` (was 24, mostly
unresolved object names). Resolution is `objectResolver`'s, unchanged. ⛔ `safe_to_merge` renders as
**"Ordering checked"**, never "safe": it means no interfering rule was FOUND, not that the change is
safe to make. `MERGE_CLAIM` is exported, rendered verbatim, and there is no write path.

⛔ **THE CANONICAL KEY INCLUDES `applications`** — the vendor L7 app-ID is a MATCHING CONSTRAINT,
not metadata, and two rules differing in service AND app-ID are not one rule written twice. Also
`log_enabled`/`nat_enabled`/`schedule`/`expiry_date` (merging a logged rule with an unlogged one
changes what is recorded). A key omitting these over-counts by ~25 rows — the first pass at this
measured 181 and the real figure is 156. ⛔ Set fields are SORTED (they are matched as unions); the
rule LIST never is, because its order is the entire subject of the interference check.

⛔ **NEGATION IS A KNOWN RESIDUAL**: `firewall_rules` has no negation column and no adapter parses
one, so the engine scans `raw_rule` for a truthy `/negate/i`. Verified live — PAN-OS emits it on
133 rules (0 enabled) and Fortinet passthrough preserves 24 distinct keys — but see
`connectors.md`: normalising `raw_rule` into a fixed shape would blind the guard.

### ⛔ 7 of 41 `safe_to_merge` GROUPS WERE NOT THE SAME RULE (fixed 2026-09-27)

The canonical key ignored `raw_rule` entirely — and `raw_rule` is where the matching and
enforcement fields no COLUMN holds still live. So rules differing in a real constraint keyed
identically and were offered as one rule written twice, under a verdict the UI prints as "Ordering
checked". Independently re-derived live against a hand-written diff rather than the engine's own
key: all 7 named sets no longer group.

`RAW_KEY_SIGNIFICANT` (**46** keys) goes into the key; `RAW_KEY_IGNORED` (24) is named and
deliberately excluded — each with the column that already carries the fact (e.g. Fortinet `nat` ->
`nat_enabled`). ⛔ **AN UNLISTED KEY FORCES `needs_review` AND IS NAMED** (`unclassified_raw_rule_key`,
one entry per key per member) — never silently split (which would fragment real groups) and never
silently ignored (which is the bug above). It is deliberately NOT in the key, so an unknown field
can only ever COST a merge, never authorise one. The mechanism proved itself immediately: it flagged
`fortinet:nat` on 54 live rules, which was then classified. **Live unclassified keys are now 0 —
1,782 rows scanned, 0 unclassified.**

⛔ **`canonicalRawValue` MAKES AN EXPLICIT VENDOR DEFAULT KEY IDENTICALLY TO AN ABSENT KEY.** It
strips `@_`-prefixed XML attributes (`ATTRIBUTE_KEY_PREFIX`), unwraps `#text`, SORTS member sets
(they are matched as unions), and folds a NEUTRAL family (`NEUTRAL_VALUES`, 10 entries) to
`NEUTRAL_TOKEN` (`~`), which is then dropped from the key. Load-bearing, with live counts:
`negate-source: no` on 131 of 1,601 rules and `destination-hip: any` on 1,197 of 1,601 — keying
those apart from their absence would have SPLIT real groups, i.e. a false negative that quietly
shrinks the list. ⛔ **`all` IS DELIBERATELY NOT NEUTRAL**: FortiOS `logtraffic: all` logs every
session while the absent default logs only UTM events.

⛔ **THE NEGATION GUARD IS NOW PER-MEMBER IN `checkInterference`** (`member_field_is_negated`),
BEFORE and INDEPENDENT OF the `examined` loop — it could not fire on an ADJACENT group at all, and
20 of 92 groups were adjacent. ⛔ Expressed TWICE: the negate keys are also SIGNIFICANT, so they
flow into the key as well.

⛔ **A DUPLICATE `sequence_number` IS INSIDE THE SPAN, NOT OUTSIDE IT.** The bounds were
`cs <= mergePosition || cs >= maxSeq`, so a non-member sharing a member's position was skipped as
out of range; they are now strict (`cs < mergePosition || cs > maxSeq`) and a shared position sets
`duplicate_sequence_number_in_span`, which makes `clear` false and therefore `adjacent` false.
Without it the UI could print "Nothing enabled sits between these rules" over a deny sitting in the
span. ⛔ **Live duplicates today: 0 — this is a LATENT guard**, which is exactly why it needed a
test rather than a screenshot.

⛔ **`dimensionOverlap` RETURNS `'unknown'` WHEN A NON-WILDCARD SIDE RESOLVED TO ZERO** ranges or
protocols. It used to fall through to a confident `'no'` — an UNENUMERABLE group read as "these do
not overlap", which is the direction that manufactures a merge. Live trigger: 2 empty address groups.

⛔ **`rulesCollected` IS THE TIMESTAMP ALONE** in BOTH `getDeviceConsolidation` and the fleet
`byDevice` row — `Boolean(last_rules_collected_at)`, one definition. It previously ORed in
`ruleCount > 0`, contradicting its own comment, so a device holding stale rows from a collection
that has since stopped succeeding read as collected. Live: TSR_EKC (30 rules, no stamp) now reads
NOT_COLLECTED. `canonicalScalar` (unwraps `#text` once) is shared by the key and the negation guard,
so the two cannot read the same field differently.

## A3 consumers — where the grade travels (v2.189.0)

`usageGrade` / `deletionEvidence` are ADDED to the pass-through shape of both downstream engines,
because a UI that cannot see the grade renders a name-matched zero exactly like a device counter:

- **`segmentation.js`** — `exampleOf()` carries both. ⛔ **AND `trafficEvidence()` COUNTS A
  NAME-GRADE ZERO AS UNMEASURED.** `violation_permitted` is this board's deletion recommendation
  (its own hover text: "the safest kind to close") and `unused_permission` is the same for an allow
  intent; neither licence can rest on a rule NAME. A name-grade zero now yields
  `violation_unverified`, which this engine already documents as "assume it is live".
  ⛔ **ONLY THE ZERO.** A name-grade HIT stays a hit: at worst a collision attributes another
  rule's traffic here, producing `violation_active`/`ok_in_use` — "do not close this" — and
  erring toward KEEPING a rule is the safe side. The asymmetry is the design.
- **`applicationView.js`** — the permitting/denying rule summaries carry both, so "a rule
  permitting this flow is in use" is not asserted from a name match without saying so.

⛔ **`workQueueData.gatherCoverage` SPLITS TWO SEVERITIES THAT MUST NOT SHARE A FATE.** A failure
of the register's own query empties `entries`, so a fleet with blind spots is indistinguishable
from one without — it throws and the source is banner'd. A `rule_log_evidence` failure is an
ENRICHMENT failure: every device is still present, the affected `ruleUsage` cells fall back to the
DEVICE-ONLY (worse) reading and are marked `certain: false`. Treating that as fatal would discard
~14 real open items of security work to protest a cosmetically pessimistic gap number.

⛔ **STILL NOT WIRED, deliberately named rather than left implied**: `/analysis`'s fleet tri-state
counter reads `firewall_rules.hit_count` only, so it reports 151+ rules as having no usage data
that logs can now answer; and `GET /api/devices/[id]/rules` (CSV) exports the raw counter with no
grade column, so the export and the screen disagree. Both need `lib/` changes beyond A3's scope.

## lib/engines/coverageRegister.js + coverageRegisterData.js (added 2026-09-25, v2.188.0)

The A2 blind-spot register: where SecVault cannot see, and what that costs. `coverageRegister.js`
is PURE (`assessDevice` / `rankRegister` / `summariseRegister` / `branchOf`-free — no pool);
`coverageRegisterData.js` is the plumbing (`getCoverageRegister(pool, {deviceIds?, now?})` →
`{entries, summary, failures, generatedAt}`, entries already ranked).

Seven evidence sources per device, each naming the product engines it gates: `ruleset`,
`ruleUsage` (hit counts), `syslog`, `interfaces`, `objects`, `config`, `version`. Four states:
`measured` / `partial` / `absent` / `stale`.

⛔ **RANK BY CONSEQUENCE, NOT GAP COUNT.** All 16 devices on the reference fleet have at least one
gap, so a list of devices-with-gaps is a list of the fleet. `answersWithheld` = sum over gaps of
(weight factor × number of engines that source gates). A device missing ONE source that gates five
engines outranks one missing three that gate nothing.

⛔ **A `partial` GAP IS WEIGHTED BY THE SHARE IT AFFECTS, NOT BY A FLAT 0.5.** With a flat weight
"rank by consequence" COLLAPSED: ten devices sat on exactly 1.5 with the same blocked-engine count
and the order fell through to `localeCompare` on the device NAME — putting **HRIS (74 of 90 object
references unresolvable, 82%) level with TUM (6 of 263, 2%)**. Worse, ONE log-answered rule in a
hundred HALVED the score. The cell now carries a `share`, clamped by `PARTIAL_MIN_SHARE` 0.01 (a tiny
gap still costs something) and `PARTIAL_MAX_SHARE` 0.95 (**a partial may never weigh as much as an
absence** — "some of this is answered" and "none of it is" are different claims), with log-answered
rules discounted by GRADE rather than zeroed: `LOG_ID_RESIDUAL` 0.5, `LOG_NAME_RESIDUAL` 0.75. ⛔ **An
unreadable share falls back to the flat 0.5, never to 0** — an unreadable proportion is not a small
one. The residuals encode the grade ORDER this file documents at length and a test pins the ORDER, not
the numbers.

⛔ **RANKING USES `answersWithheldExact`, NOT THE DISPLAYED `answersWithheld`.** The displayed figure
is rounded to one decimal, which RE-CREATED the exact tie the proportional weight existed to break.
Re-derived live after the fix: no pair in the ranking is decided by `localeCompare` any more.

⛔ **`sharePct()` NEVER PRINTS `0%` FOR A NON-ZERO GAP** (`<1%`) **AND NEVER `100%` FOR A NON-TOTAL
ONE** (`>99%`). `Math.round` printed 1 of 878 as "(0%)" on the one page in this product whose subject
is that a zero can mean nothing; and "100%" and "all of them" are read as the same statement, so
rounding up makes one of them false.

⛔ **STALE IS WORSE THAN ABSENT AND IS ITS OWN STATE**, ranked above a heavier pure gap. Absent
evidence reads as a gap; stale evidence reads as an ANSWER. Live: **TSR_EKC's rule analysis last
ran 2026-08-07, `last_rules_collected_at` is NULL, and its 22 `unused` findings PREDATE the
`hit_count` tri-state fix** — artefacts of a bug corrected a month earlier, still rendering beside
today's findings with nothing distinguishing them.

⛔ **EVERY ONE OF THE SEVEN SOURCES ALWAYS EMITS A CELL** — `assessDevice` pushes exactly seven, with
no `return`, `continue` or conditional skip, and a test pins one cell per source. It did not. On an
unreadable count `ruleUsage`, `interfaces` and BOTH halves of `objects` dropped the cell ENTIRELY,
while `versionRows`/`configAgeDays` asserted a *certain* ABSENCE. Both failures land in the same
place: one field nulled on an otherwise healthy device produced `fullyCovered: true` with
`uncertainCount: 0` — **"Fully visible", on the one page whose subject is unreadable measurements.**
All seven now emit `absent` + `certain: false` in that case.

⛔ **`config_rows` WAS ADDED TO `REGISTER_SQL` BECAUSE A NULL AGE MEANT TWO OPPOSITE THINGS.**
`configAgeDays` comes back SQL NULL both when a firewall has NO configuration snapshot (a certain
absence) and when the value could not be read (unknown). The count disambiguates into three branches:
`rows === 0` ⇒ `absent` CERTAIN; `rows === null` ⇒ unreadable; `rows > 0` with a null age ⇒
unreadable age. Without it, "never collected" and "we could not tell" shared a cell.

⛔ **NO RULESET ⇒ `ruleUsage` AND `objects` ARE GAPS TOO**, each with its own cost sentence ("`unused`
cannot fire here and rule cleanup has nothing to work from"; "there are no object references to
resolve"). Otherwise a NEVER-COLLECTED firewall carried fewer gaps than a collected-but-blind one and
ranked BELOW it. ⛔ But `rules > 0` with `refs === 0` stays **MEASURED** — "no rule on this firewall
references a named object, so there is nothing to resolve" is an ANSWER, and filing it as a gap would
punish a ruleset written entirely in literals.

⛔ **THE GAP AND ITS MITIGATION ARE SEPARATE CERTAINTIES.** `certain: false` means WE COULD NOT
ESTABLISH THIS GAP. `ruleUsageCell` was using it for something else: `hit_count IS NULL` for 38 of 38
rules is read straight off `firewall_rules` and is a FACT, while the log-evidence enrichment that may
SHRINK it is a second, independent read. Marking the whole cell uncertain when only the ENRICHMENT
failed reported an established blind spot as an unanswered question — and downstream
`gatherCoverageGaps` then DELETED a real work-queue item and reported `ok: true` with no banner. So
the gap keeps `certain: true` and the unread mitigation travels separately as `mitigationUnknown: true`
(`mitigationUnknownCount` on the entry, `devicesWithUnreadMitigations` on the summary). A state reached
that way is reported as a **FLOOR**: the gap is at least this large.

⛔ **`fullyCovered` IS NAMED FOR VISIBILITY AND IS NOT AN ALL-CLEAR.** It means SecVault can see
the firewall, nothing more. A test rejects any field here that reads as a security verdict.

⛔ **`num()` DOES NOT USE A BARE `Number.isFinite(Number(v))`.** `Number(null)` is 0 and 0 is
finite — the same trap CLAUDE.md documents for `maxDevices` — so the naive guard turns every
unreadable count into a MEASURED ZERO, which is the precise bug class this engine exists to
surface. It was live here until the mandated "we could not measure this" test caught it; the test
now covers the whole coercion family (`null`/`undefined`/`''`/`[]`/`false`/`NaN`), and a real `0`
and pg's string `'0'` still read as measurements.

⛔ **A FAILED READ RETURNS EMPTY `entries` PLUS `failures`, and the two are indistinguishable from
a clean fleet by the summary alone** (both give `devices: 0`). Two tests assert that, so the
obligation is explicitly on the caller: no consumer may render a verdict, a count or an all-clear
while `failures` is non-empty.

⛔ **`rulesLogAnswered` / `rulesLogAnsweredDeletionGrade` (v2.189.0)** shrink the `ruleUsage` gap
where a device's LOGS answer what its counters cannot — 84 of 235 rules fleet-wide, so the cell
used to overstate the gap on six firewalls. ⛔ It shrinks to `partial`, **NEVER to `measured`**:
a bounded-window observation is not the device's own lifetime counter. ⛔ An unreadable log-evidence
count leaves the cell where it was but keeps `certain: true`, flagging `mitigationUnknown` instead —
see the separate-certainties rule above. ⛔ Costs a BOUNDED N+1 (165ms -> ~420ms live): only devices with at least
one unmeasured rule are visited, and a fleet whose devices all report counters issues zero extra
queries, pinned by a test. Collapsing them would mean reimplementing `getLoggedRuleHits`.

⛔ **`syslog_events` IS FORBIDDEN** — coverage counts come from `syslog_rollup_hourly`. Pinned by a
source scan with comments STRIPPED FIRST.

⛔ `rule_analysis_results` has **`analyzed_at`, not `created_at`** — verified against
`schema.sql:681`. The probe SQL this was designed from used `created_at`, which would have thrown
and returned an empty register that looked like a clean fleet.

**Work queue source #11** (`coverage_gap`, `gatherCoverageGaps` — which lives in
`workQueueData.js`, not in the engine): always `evidence: 'unmeasured'`, so it can never reach
`act_now`. ⛔ **It EXCLUDES devices `collection_gap` already reports**, reusing that source's own
`COLLECTION_STALE_DAYS` rather than a second copy — an unreachable firewall has one problem, not
two, and its coverage gaps are a symptom of the collection failure. ⛔ An incomplete register THROWS
so `runSource` banners it, rather than contributing zero items silently.

⛔ **TWO EXCEPTIONS TO THAT EXCLUSION, BOTH FOUND BY MEASURING IT.**
1. **STALE FINDINGS ARE THEIR OWN ITEM** (`coverage-stale:<deviceId>`, `severity: 'high'`) and are
   pushed BEFORE the exclusion, which they only read in order to REWORD themselves
   (`alsoUncollectable`). Live, the `collection_gap` exclusion was exactly `{TSR-TL, TSR_EKC}` — i.e.
   **precisely the two devices that had stale findings**, so the exclusion was suppressing the entire
   point of the register. Stale evidence reads as an ANSWER; that is worse than the collection gap it
   sits behind, not a duplicate of it.
2. **AN UNCHECKED CELL STILL PRODUCES ITS OWN ITEM** (`coverage-unchecked:<deviceId>`,
   `severity: 'low'`). An unchecked cell is not an established gap, so it may not be counted as one —
   but "we could not tell whether we can see this" is itself work, and dropping it silently is the
   failed-read rule one level up.

⛔ **`why` / `severity` / `count` ARE BUILT FROM CONFIRMED GAPS ONLY** (`certain !== false`). They
were computed over uncertain gaps too, so an unchecked cell inflated a severity and a count that the
item's own text then could not account for. An unread mitigation is stated SEPARATELY in `why`, never
folded into the number.

⛔ **THE COVERAGE SOURCE IS OMITTED FROM THE OUTBOUND DISPATCHER** — `NEVER_ACT_NOW_SOURCES`
(exactly `['coverage']`) passed as `opts.omitSources` from `notificationDispatch.fetchOpenWorkQueue`.
⛔ **Omitted is not absent**: an omitted source still reports `{key, ok: true, omitted: true,
items: [], count: 0}` and `omitted` survives the projection, because a source that simply stopped
appearing is indistinguishable from one that silently broke. Two reasons, both measured: the source
can never produce an `act_now` item (it is structurally `unmeasured`), yet it was filling
`PER_SOURCE_CAP` (50) and so **permanently silencing `work_act_now` on any fleet above ~50 devices**;
and it was paying 2+N queries plus a 720-hour aggregate every 15 minutes for items that were then
discarded.

## lib/engines/upgradePlan.js + upgradePlanData.js (added 2026-09-25, v2.187.0)

One upgrade DECISION per firewall, from the CVE assessments already computed. `upgradePlan.js` is
PURE (`buildUpgradePlan` / `rankPlans` / `summarisePlans` / `branchOf`); `upgradePlanData.js` is the
plumbing (`getFleetUpgradePlan`). Read-time, no table, no cron job.
Measured live: **246 open assessments across 16 firewalls -> 16 decisions**, 27 unplannable.

⛔ **A BRANCH JUMP IS NOT A PATCH.** The first prototype ranked on "clears the most, KEV first"
and told three FortiGates on 7.4.9 to go to **7.6.7** — a platform migration — because it cleared 8
against the in-branch 7.4.12's 3. Both numbers were right; the advice was wrong. `inBranch` and
`crossBranch` are SEPARATE FIELDS, never one ranked list, and the in-branch option is recommended
EVEN WHEN a branch move clears more. `branchOf` takes TWO components — FortiOS 7.4 and 7.6 are both
"7", and a one-component branch reintroduces the conflation.

⛔ **THREE BUGS THE TESTS AND THE DATA AGENT FOUND, NOT THE AUTHOR.**
(a) `parseVersion(vendor, 'nope')` returns FABRICATED ZEROS, so `branchOf` produced the branch
`"0.0"` and two unreadable versions were in-branch with each other — guarded by requiring a digit.
⛔ That is a property of `versionComparator.parseVersion` itself and OTHER CALL SITES INHERIT IT.
⛔ **PARTIALLY ADDRESSED v2.226.0 (roadmap row 24), and `parseVersion` is UNCHANGED on purpose.**
`parseVersionReadable(vendor, str)` -> `{tuple, readable, badSegments}` and
`isVersionReadable(vendor, str)` -> `boolean` are additive, and are built from the SAME parsers
(all five funnel through `parseForcepointVersion`'s single `Number.isNaN`) rather than a second
regex. ONE call site converted — `isInRange`, where a fabricated zero becomes a vulnerability
verdict: an unreadable bound is IGNORED rather than compared (CLAUDE.md's "widen an uncertain
bound, never narrow it"), an unreadable safe-checkpoint is skipped, and a range with NO readable
bound decides nothing and is COUNTED by `versionMatcher.isUnassessableAdvisory`. Measured: **7 live
advisories qualify, all `checkpoint` legacy CPE product names, all with 0 assessments**; 0 ranges
have the mixed readable-min/unreadable-max shape, so zero live assessments changed.
⛔ **STILL NOT AUDITED**: `versionMatcher`'s other 2 sites, `feeds/nvd.js`, `feeds/paloalto.js` and
every adapter's `version_tuple` — tracked as roadmap row 51.
(b) `rankPlans` threw on a non-array.
(c) With no running version every target fell into `crossBranch` and the recommendation became
`cross_branch_only` — a branch move for a device whose current version is UNKNOWN, contradicting the
file's own header. Now `blockedReason`: `no_running_version` vs `unreadable_running_version`.
⛔ The author's test asserted `inBranch === null` and stopped — two SYMPTOMS checked and mistaken
for the fix, while nothing asserted what was RECOMMENDED.

⛔ `upgradePlanData` is DEVICES-DRIVEN, not assessments-driven, so no firewall can vanish from
the plan, and it carries **FIVE** coverage states — `never_assessed` / `assessed_no_version` /
**`assessed_unreadable_version`** / `assessed_clear` / `assessed` — because `openCount: 0` means the
same thing for "clear" and "never asked" on the one page whose job is to say what still needs doing.
It reuses `fleetHeadline.isAssessed()` unchanged rather than writing a second definition.

⛔ **THE FIFTH STATE: ASSESSED, VERSIONED, AND THE VERSION IS NOT READABLE.** Reached via the newly
exported `hasReadableFix`, counted as `assessedUnreadableVersion`, and it makes `coverageComplete`
FALSE. Without it a device whose running version cannot be parsed sat in a state that claimed the plan
had looked — a fabricated all-clear on the page that decides which firewalls get upgraded.

⛔ **`blockedReason` IS NOW CONSUMED, NOT RE-DERIVED.** `noPlanReason()` (in
`components/vulnerability/UpgradePlan.js`) reads the engine's field; the `!blocked && !plan.X`
fallbacks survive only for a plan arriving without it, and are labelled as such. Two places deciding
"why is there no plan" would eventually disagree, and the view's copy is the one with no tests over
the version grammar.

⛔ **`unplannable` NAMES ITS SECOND REASON.** `fix_version_unreadable` (a `fixed_in` exists and cannot
be parsed) beside `no_known_fix` (there is none) — it was falling through to a generic fallback, so
"the vendor published nothing" and "we could not read what they published" printed the same sentence,
and only one of those is a fact about the vendor.

⛔ **`clears()` GAINED THE DIGIT GUARD `branchOf` ALREADY HAD** (`if (!/\d/.test(fixedIn)) return
false;` plus a finiteness check on every component). Same root cause as bug (a) above: `parseVersion`
returns FABRICATED ZEROS for an unparseable string, so a `fixed_in` of `"see advisory"` compared as
`0.0.0` and CLEARED every target — an advisory silently marked as fixed by an upgrade nobody made. One
guard, two call sites, and the second had been missed.

⛔ **`numericOrNull` is gone from the upgrade-plan layer and `adv.cvss_score` is gone from
`ASSESSMENTS_SQL`** (a test asserts the export is `undefined` — "an exported, tested helper with no
caller is dead code with a test defending it"). The identifier still exists as unrelated LOCAL helpers
in `forcepoint/index.js`, `vpnTunnels.js` and `vpnSessions.js`; do not read the removal as repo-wide.

**Open follow-up, not built**: a THIRD unplannable reason `fix_version_derived`. A fix boundary
DERIVED from the affected range (see `lib/feeds/fixBoundary.js`) is a PLANNABLE target but not a
vendor commitment, and today it is indistinguishable from a published one here. `chassis.js`'s
`fixProvenance` already draws that line for the PDF; nothing in `upgradePlan.js` does.

## lib/vpnDetectionFilters.js (added 2026-09-25, v2.185.0)

`matchesFilters` / `filtersActive` / `countriesIn` / `countriesOf` / `searchableOf`. PURE — the
narrowing behind `/vpn?vtab=detections`, kept out of the JSX so the judgement is testable directly
rather than by scanning a component for the right words.

⛔ **THE SIX DETECTIONS CARRY COUNTRY IN THREE SHAPES** — `country` (spray, brute force),
`countries[]` (account targeted, off hours) and a from/to PAIR (country change). A filter written
against the first shape silently drops three detections out of every country query, and the reader
concludes nothing came from that country.

⛔ **A FINDING NAMING NO COUNTRY IS EXCLUDED BY A COUNTRY FILTER, not passed through.** "We do not
know where this came from" is not a match for "Switzerland". The cost — that narrowing hides
findings whose country the firewall never reported — is why the caller prints "showing N of M".

⛔ **`countriesIn` READS `unverifiable` AS WELL AS `findings`.** Those items are shown on the page;
a dropdown built from findings alone offers no option for a country that appears only among the
observations we could not judge, so filtering for it returns nothing and looks like an answer.
Pinned by `tests/vpnDetectionFilters.test.js` (25).

## lib/engines/vpnDetectionsExport.js (added 2026-09-25, v2.185.0)

One detection object -> a CSV document, pure. Columns are PER DETECTION rather than a union of all
six, so a field a detection does not emit is ABSENT and an empty cell means exactly one thing.
Exports `findings` AND `unverifiable` separated by a `record_class` column, with trailing `note`
rows disclosing truncation and a non-`measured` status. Escaping via `lib/csv.js`; BOM on by default
(these rows carry Thai usernames and Excel ignores `charset=utf-8` on a download). Backs
`GET /api/vpn/detections/export`. Pinned by `tests/vpnDetectionsExport.test.js` (38).

## lib/vpnDetectionLinks.js (added 2026-09-24, v2.178.0)

Pure. Turns ONE VPN detection finding into a `/logs` query showing the raw events it was computed
from. `buildDetectionLogHref(finding, {windowStart, windowEnd})` -> `{href, title, filters}`, or
**null**. Consumed by `components/vpn/VpnDetections.js`; pinned by `tests/vpnDetectionLinks.test.js`.

⛔ **The filters ARE the rollup's own predicate.** `syslog_vpn_auth_hourly` is built with
`WHERE log_class = 'vpn' AND auth_outcome IS NOT NULL`, grouping on `src_ip`/`src_country`/
`device_id` and aggregating `src_user`. Every link is built from those same columns, so it lands on
the population the finding was counted from BY CONSTRUCTION. A link assembled from some other notion
of "VPN login" would drift from the number printed beside it.

⛔ **The window always travels with the link.** `/logs` defaults to the LAST HOUR when given
none. A spray finding reading "2,106 failures over 18 hours" that opens onto the last hour does not
look like a narrower view — it looks like the detection was wrong.

⛔ **A filter is never invented to make a link look precise.** `credential_spray` -> srcIp only
(many usernames); `brute_force` -> srcIp + srcUser (the only one precise in both);
`account_targeted` -> srcUser only (dozens of sources); `country_change` -> srcUser only (TWO
addresses, and the pair is the finding); `new_country_for_user` -> srcUser + srcCountry;
`off_hours_success` -> srcUser only, because an hour-of-day is not expressible as a contiguous
window. An unfilterable finding gets NO link rather than a window-only one that would dump the whole
fleet's VPN traffic as this finding's evidence.

⛔ **`new Date(null)` IS EPOCH 0, not an invalid date.** A missing windowStart would otherwise
emit `1970-01-01T07:00` — a well-formed link `/logs` clamps to eight days ending in 1970 and
reports as an ordinary empty result, from which the only reading is that the finding has no events
behind it. Rejected before the Date constructor, the same call `lib/consoleUrl.js` makes on a
missing scheme.

⛔ **`from`/`to` are `datetime-local`, in the SERVER's zone, not ISO `Z`.** `searchEvents`
would parse either, but `<input type="datetime-local">` renders BLANK for a value carrying a zone —
results covering 24 hours above two empty window boxes, one re-submit from silently becoming the
default hour. Local because a zone-less string re-parses as local, so it round-trips; UTC digits
would shift the window by the server's offset on the way back in.

## lib/downloadState.js (added 2026-09-24, v2.181.0)

Pure, zero-dependency. The judgement half of `components/ui/DownloadButton.js`: `STATES`,
`nextState`, `shouldIntercept`, `filenameFromDisposition`, `describeFailure`, `coverageNote`,
`DONE_LINGER_MS`. 74 tests, 12 mutations verified.

⛔ **`shouldIntercept` refuses anything but a plain left click.** Ctrl/cmd/middle/shift-click mean
"open in a new tab"; hijacking them breaks muscle memory AND loses the download.

⛔ **`nextState` ignores a terminal event outside `preparing`.** A late response from a superseded
request must not revive a finished control.

⛔ **`filenameFromDisposition` SANITISES.** Path separators, `..`, control characters, quotes,
and (for Windows) `:` are stripped, so a `Content-Disposition` cannot steer the browser's save path
or name an NTFS alternate data stream. An empty result falls back rather than yielding `""`.

⛔ **`describeFailure` can never return an empty string**, and an ABSENT or `0` status gets its
own sentence rather than "HTTP 0" — `Number(null)` is 0 and 0 is finite, the same trap CLAUDE.md
records against `maxDevices`. This function exists because the browser used to swallow the reason
entirely and the operator saw only "Something went wrong".

⛔ **`coverageNote` matches `true` CASE-INSENSITIVELY, and the asymmetry is the argument.** Only
the word `true` can match in any case, so relaxing it cannot manufacture a false warning — while an
exact match would MISS a real one the day a producer or proxy changes case, and a missed warning
means an operator reads a six-hour file as a twenty-four-hour one.

## lib/csv.js (added 2026-09-24, v2.179.0)

`csvEscape` / `csvRow` / `csvDocument`. Pure. Extracted from
`lib/engines/ruleChangeRequestReport.js` when the log export became the second caller: two files
deciding independently how to neutralise a spreadsheet formula would eventually disagree, and the
one that disagreed quietly would be the one writing a document that runs code on open.

⛔ **The formula guard could not fire on the case its own comment named.** The original folded
`
	` to a SPACE and *then* tested `/^[=+\-@]/`, so `"	=cmd|..."` — the exact input the comment
described as the thing being defended against — arrived at the test with a space at index 0 and
went out unneutralised. Worse, `tests/ruleChangeRequestReport.test.js` PINNED the broken output
under a test whose NAME stated the correct property. Now `/^\s*[=+\-@]/`, and the whitespace is
kept rather than trimmed: the apostrophe neutralises it, and deleting leading characters from an
attacker-controlled log line would tidy the evidence instead of protecting the reader.

⛔ **The BOM is opt-in, not the default.** Excel ignores `charset=utf-8` on a downloaded file, so
a Thai or accented username opens as mojibake — a corrupted identifier on an evidence export. But a
BOM also confuses strict parsers, so each caller chooses: the change-request CSV (also diffed by
hand) goes without; the log export takes it.

## lib/syslog/logExport.js (added 2026-09-24, v2.179.0; rewritten v2.180.0)

The CSV a log search leaves the product as. `exportEvents(pool, filters, now, opts)` walks the
requested window in SLICES, newest first, each slice a separate `searchEvents` call. Every column
the search returns is exported, `message` last.

⛔ **THE COST IS THE WINDOW, NOT THE ROW COUNT.** Measured live, one source address with
`log_class='vpn'`: **1 hour -> 123 rows in 0.25s; 23 hours -> 2,254 rows in 97s.** Superlinear,
because recent partitions are hot in the buffer cache and older ones come off the disk the
collector is writing to at ~1,000 rows/sec. `syslog_events` has no `src_ip` index and deliberately
never will.

⛔ **THE FIRST VERSION ASKED FOR `LIMIT 50001` IN ONE STATEMENT AND SO COULD NEVER STOP EARLY.**
`/logs` answers that same query in **12ms** precisely BECAUSE it stops at 51 rows; asking for fifty
thousand destroys that property. Every export of a result set smaller than the ceiling therefore
paid for a full-window scan and was cancelled at the 10s statement timeout — **the ceiling meant to
bound the work was what caused it.** Raising the timeout would not have helped: the scan needs ~100s.

⛔ **THE FILE IS NEVER PARTIAL WITHIN THE WINDOW IT NAMES.** When the whole range cannot be read,
the export returns a COMPLETE answer to a NARROWER question rather than an incomplete answer to the
one asked. Stops on whichever arrives first: the row ceiling (`EXPORT_MAX_ROWS`), the wall-clock
budget (`BUDGET_MS` 45s), or the start of the window. `shortened`/`stopReason`/`requestedFrom` are
returned, the filename carries `-window-shortened`, and the `activity_log` row records the range
ACTUALLY covered — a trail claiming the full request for a six-hour file would be wrong in exactly
the way the trail exists to prevent.

⛔ **A TIMED-OUT SLICE ENDS THE RUN AT ITS OWN END, NOT ITS START.** Nothing inside it was read,
so claiming any of that hour would be claiming rows never seen.

⛔ **THE ONLY REFUSAL LEFT IS "NOT ONE SLICE COULD BE READ"** — the single shape with no window
to name. It carries no `csv` key at all, so the route cannot serve one by accident.

⛔ **`page` and `limit` are stripped, in two places** (the route's param list and `exportEvents`
itself). The export is the whole result set for the window, not the page on screen.

⛔ **No metadata rows above the header**: a leading `# query: ...` line is not CSV and every
importer would read it as the header. The window travels in the FILENAME and the full query in
`activity_log`.

⛔ **Timestamps are ISO-8601 UTC with the `Z`**, and the FILENAME says `Z` too — the search form
takes a zone-less local time, so on the +07:00 reference deployment a search for 08:00 produces a
file named 0100, correct and indistinguishable from a bug unless marked.
`event_time_zone_assumed` is its own column, because a reader who cannot see that an event time was
assumed treats it as measured.

## lib/syslog/logSearch.js

`buildSearchQuery(filters, now)` -> `{sql, params, from, to, clamped, limit, applied, rejected}` · `searchEvents(pool, filters, now)` · `getFilterOptions(pool, hours)` · `clampPage` / `MAX_PAGE` (200) · `STATEMENT_TIMEOUT_MS` (10000).
⛔ **`ruleId` is a filter as well as `ruleName` (v2.148.0).** The rollups store both and a vendor may populate either — FortiOS names most policies by number — so the Traffic tab's top-rules widget routinely holds an ID. Searching an ID in the NAME column matches nothing, and an empty forensics result reads as "no such traffic".
⛔ **A client whose ROLLBACK failed is DESTROYED, not returned to the pool** (`client.release(err)`). A bare `release()` hands back a connection that may still be inside a failed transaction, and every later borrower gets "current transaction is aborted" on a perfectly good query.
⛔ **NO COUNT(*), EVER.** Measured on the live fleet: an exact count of a ONE-HOUR window took **43 SECONDS** (1,657,462 rows). Paging works without a total — `limit + 1` reveals whether a next page exists and `<Pagination hasMore>` renders "Page 3" rather than a "of 47" nobody verified. Paging itself is cheap: the PK is `(received_at, id)`, exactly the sort order (measured 5ms page 1, 2ms at OFFSET 500), and MAX_PAGE bounds how deep OFFSET can go. · `resolveWindow` · `clampLimit`.
⛔ **The ONLY place that reads `syslog_events` directly** instead of a rollup — an aggregate has thrown away the individual event, which is exactly what an investigation needs. In exchange it is disciplined about it:
⛔ **A time window is MANDATORY and BOUNDED** (`MAX_WINDOW_DAYS`=8, default last hour). `resolveWindow()` never returns an unbounded or inverted range whatever it is handed. At ~133 GB/day an open-ended search is not a slow query, it is an outage for the ~1,500 rows/sec ingest on the same disk. A clamped range sets `clamped:true` and the UI says so.
⛔ **Truncation is REPORTED**, never silent: the query asks for `limit + 1`, drops the probe row, and returns `truncated`. "Here are 100 of many" and "here are the only 100" are different answers and only one is true.
⛔ **A malformed filter is REJECTED and surfaced** in `rejected`, never silently ignored — dropping `srcIp=10.1.1` would return every host's traffic and read as a confident answer about that one host.
⛔ **`authOutcome` is the only honest "VPN login" filter** (added v2.178.0, `kind: 'enum'`).
Values `success`/`failure`, plus **`any` = `IS NOT NULL` with no bind parameter**. Measured live over
two hours: only **4,871 of 19,600** `log_class='vpn'` rows are authentications — the rest are
portal-prelogin, HIP checks, tunnel latency, getconfig. ⛔ **And a subtype cannot stand in for it**:
Palo Alto names them (`portal-auth`, `gateway-auth`) but **Fortinet labels every VPN row `vpn`**,
auth and non-auth alike, so a subtype filter works for one vendor and silently returns nothing for
the other. An unrecognised value is REJECTED, never dropped — dropping it widens the search to every
VPN event and returns a confident answer to a question nobody asked.

⛔ **A param the FORM cannot render is dropped by the first re-submit.** `LogSearchForm` carries
no hidden inputs, so anything the page accepts without a control disappears the moment an operator
presses Search, silently WIDENING their search while looking like the same one. `srcCountry` had
been in the page's whitelist with no field at all; it and `authOutcome` both got controls in
v2.178.0 because the VPN detection links emit them.

⛔ **Every value is a bind parameter and every column name comes from the `FILTERS` whitelist.** This is the only query in the codebase assembled from user-supplied input, on a security product; `tests/logSearch.test.js` carries the injection guard. LIKE metacharacters are escaped so a literal `%` cannot silently widen a search to everything.
A bare address filters by equality, a CIDR by containment (`<<=`).

## lib/syslog/archive.js

`appendBatch(dir, lines, now)` -> `{ok, bytesRaw, bytesCompressed, file, error}` · `pruneArchive(dir, retentionDays, now)` · `archiveStats(dir)` · `fileNameFor` / `dayKey` / `ARCHIVE_FILE_RE`.
⛔ **Why a file and not a column.** Measured 2026-09-08: PostgreSQL stores `message` at 752 bytes against 748 bytes of text -- NO compression, because TOAST only compresses once a tuple exceeds ~2 KB and these rows are ~1 KB. And it could never match a file anyway: the 10.8x measured on this live stream (13.3x in FWA own archives) comes from compressing ACROSS lines, where a row can only compress against itself (2-3x). The gap is architectural, so the fix is.
⛔ **Concatenated gzip members, one per flush.** Chosen for CRASH SAFETY over ratio: a single long-lived stream compresses marginally better and is unreadable end-to-end if the process dies mid-write -- the one failure that matters for an archive, because you find it months later. Per-flush members mean a crash damages at most the final member. gzip defines a stream as a sequence of members, so the day file stays readable by `gunzip`/`zcat`/`zgrep`.
⛔ **Never throws.** A full or unmounted archive volume degrades to a logged warning; the database is the primary store and ingest must survive it. Archiving happens BEFORE the DB insert while the spool file is still on disk, so a crash costs a replay (at worst a duplicated member), never a lost line.
⛔ `pruneArchive` only ever deletes names matching `ARCHIVE_FILE_RE`, and falls back to the documented default on junk retention input rather than computing a cutoff that wipes everything.

## lib/syslog/eventShape.js

`buildEvent(raw, frame, payload, deviceId)` -> the event object `eventStore.flattenRow()` consumes. Pure — no DB, no sockets, no clock. Never throws.
⛔ **This is the middle of a THREE-hop field path**: `vendorParsers` -> `buildEvent` -> `eventStore` COLUMNS/flattenRow. Miss any hop and the field does not error, it stores NULL — which reads exactly like "the device never sent it". On 2026-09-08 the parser and the store were both updated for eight new fields and this hop was not; 360,025 events were written with every new column silently null.
⛔ It was extracted from `services/collector.js` for exactly that reason: that file starts listeners on require and cannot be unit-tested, so the hop had no test. `tests/eventShape.test.js` now walks a REAL captured log line end to end and fails if any column the store persists is unreachable from the parser, with an explicit excused-columns list so a new column must be either wired or consciously excused.
⛔ `bytesSummable` resolves to `false`, never null — the column is NOT NULL, and "we could not tell" must mean "do not sum it".

## lib/syslog/rollups.js

`floorHour(date)` / `addHours` / `sweepWindow(now, hours)` -> `{from, to}` — UTC hour buckets. `to` is the start of the NEXT hour so the in-progress hour is included and corrected on every later sweep; `from` reaches back one hour further than requested so the earliest bucket is rebuilt WHOLE.
`recomputeWindow(pool, from, to)` -> `{ok, hourlyRows, ruleRows, talkerRows, appRows, blockedRows, ms, error}` — rebuilds all FIVE rollups over one window, in ONE transaction. ⛔ **DELETE-then-INSERT, never increment-on-insert**: that makes every cycle idempotent and self-healing, so a missed cycle, a restart, a double-run or a retry can never double-count. Never throws — the caller is a timer inside the collector.
⛔ **ONE SCAN, FIVE ROLLUPS.** `WINDOW_TEMP` materializes the window into a `rollup_src` temp table and all five aggregate THAT; none may reference `syslog_events` or `received_at`. Before this (measured live 2026-09-08, 9.3M rows in 3h) each rollup was a parallel seq scan of the whole 9.9 GB daily partition — ~9.1 GB of buffer reads EACH, five times, giving an 84s recent sweep every 5 min and a 170s wide sweep hourly; at the steady state (~133 GB/day) the hourly wide sweep alone would have read ~600 GB off the disk simultaneously taking ~1,500 inserts/sec. The temp table omits `message`, ~90% of a row by bytes and read by no rollup.
⛔ **`ON COMMIT DROP`, never an explicit DROP** — the client returns to a POOL, so a surviving temp table would leak onto a pooled connection and the next sweep would fail with "relation already exists"; ON COMMIT DROP also cleans up on ROLLBACK. `ANALYZE rollup_src` runs before the aggregations because a fresh temp table has no statistics at all.
⛔ The window now appears in exactly ONE statement, so a DELETE range disagreeing with its INSERT range — the bug that broke `syslog_rule_hits_daily` — is structurally impossible.
`runRollupMaintenance(pool, {wide, recentHours, lookbackHours, sliceHours, now})` — one tiered cycle. ⛔ **The WIDE tier is SLICED**: it rebuilds one `WIDE_SLICE_HOURS` (6) slice of the lookback per pass, rotating deterministically off the clock, because a single-pass 24h sweep grew 155s -> 248s -> 327s on the live fleet as the partition filled and began overrunning the 5-minute cycle. ⛔ Slicing, never SHRINKING the lookback — a shorter lookback silently and permanently under-counts any bucket that receives a late event. ⛔ The slice overlap is the SLICE COUNT, not one hour: `now` advances an hour per pass while the index steps back a whole slice, so the window drifts a full slice-count over a rotation, and a one-hour overlap left the OLDEST hours covered by no slice at all (caught by the coverage test, not by review). The `recent` tier is deliberately NOT sliced — slicing the live tier would stall the dashboards. ⛔ The WIDE sweep is not optional: `received_at` is stamped at parse time and never rewritten, so an event that lands late belongs to a bucket already out of the recent window. Without the wider periodic sweep that bucket is never revisited and the rollup under-counts PERMANENTLY, with no error anywhere (LogVault shipped exactly that bug with a 2-hour window).
`backfillRange(pool, from, to, onProgress)` — manual recovery for a gap longer than the wide window; one day at a time so a multi-week backfill is never a single enormous transaction.
`trimDetailRollups(pool, retentionDays)` -> `{days, deleted, error}` — bounded retention for the three DETAIL rollups only. ⛔ Junk/zero/negative input falls back to 30 rather than deleting the whole table; the day count is a BOUND PARAMETER; and the error is RETURNED rather than swallowed, because a silently un-trimmed high-cardinality table is how a disk fills up with every health signal still green.
`WINDOW_TEMP` / `HOURLY_INSERT` / `RULE_INSERT` / `TALKER_INSERT` / `APP_INSERT` / `BLOCKED_INSERT` exported for `tests/rollups.test.js` + `tests/detailRollups.test.js` to assert against.
⛔ Every byte aggregate is `sum(...) FILTER (WHERE bytes_summable)` and is never COALESCEd to 0 — see `vendorParsers.bytesSummable`.

## lib/syslog/trafficStats.js

⛔ **Every query here reads a ROLLUP, never `syslog_events`** — that is the entire reason the rollups exist. Two documented exceptions: VPN per-event DETAIL (bounded by `log_class` + a recent window, and carrying per-event fields an aggregate would destroy) and ingest health (`syslog_ingest_stats` is already one small row per flush).
⛔ **"No data" is NULL, never 0** — a fleet not yet collected from renders "—". A dashboard showing 0 events/sec when the collector is DOWN looks identical to a quiet network.
Permanent-rollup readers: `getTrafficTimeline(pool, hours)`, `getTopTalkers(pool, hours, limit)`, `getActionBreakdown`, `getTopRules(pool, days, limit)`, `getIngestHealth(pool, minutes)`, `getVpnActivity`, `getVpnActivityByDevice`, `getThreatActivity`, `getClassTimeline(pool, logClass, hours)`.
Country/user/URL readers (Phase 8b): `getTopCountries(pool, hours, limit)` -> `{countries, internal, unreported}` (⛔ internal + unreported are RETURNED, not dropped — excluded silently the percentages would total 100% of a smaller number while presenting as 100% of traffic), `getTopUsers(...)` -> `{users, attributed, totalEvents, coveragePct}` (⛔ coverage is stated; identity is resolved on only a fraction of events), `getTopUrlCategories(...)`, `isInternalCountry(v)`.
Detail-rollup readers (Phase 8b): `getTopHosts(pool, hours, limit)`, `getTopApplications(pool, hours, limit)` -> `{applications, unclassified}`, `getProtocolBreakdown(pool, hours)`, `getTopBlockedDestinations(pool, hours, limit)`, `getDeviceTrafficStats(pool, hours)`.
⛔ `getTopTalkers` and `getTopHosts` answer DIFFERENT questions and must not be conflated: the first ranks the FIREWALLS sending us syslog (`source_ip` of the datagram), the second ranks the HOSTS inside the traffic those firewalls described (`src_ip` parsed from the payload). One returns ~16 rows, the other thousands.
⛔ `getTopApplications` returns rows with no application as a separate `unclassified` COUNT rather than a synthetic `(unknown)` row — that row would usually rank #1 and bury the real answer behind a label that means nothing.
⛔ `getDeviceTrafficStats` lists every ACTIVE device including ones that sent NOTHING (`events:0`, `lastSeen:null`). A firewall that has silently stopped logging is the most valuable row in that table; a query returning only devices present in the rollup would hide exactly it.

## lib/vpnTabs.js,,Tab models for the two VPN pages — pure CommonJS, same shape as `dashboardTabs.js`. `FLEET_VPN_TABS` (status | activity) · `DEVICE_VPN_TABS` (overview | users | tunnels) · `resolveFleetVpnTab` / `resolveDeviceVpnTab` (always return a VALID key) · `buildVpnTabHrefs(basePath, tabs, searchParams, activeKey, dropParams)`.,⛔ **Tabs here are a COST control, not just layout.** Only the active tab queries. The VPN log view costs ~7s on a COLD cache and it is always cold — a 26 GB/day ingest evicts those rows from a 4 GB buffer pool long before an operator next visits — so stacking it meant every visit paid that even to read the tunnel list. Same reasoning as the dashboard rendering only its active tab.,⛔ `buildVpnTabHrefs` PRESERVES filters but DROPS the other tabs' page params: a page number from the list you are leaving is meaningless in the list you are arriving at, and carrying it lands you on page 7 of something you just opened.,,## lib/pagination.js

Shared server-side pagination. Pure, dependency-free CommonJS (no DB, no React) so both Server Components and API routes use it.
`resolvePage(raw)` -> `>= 1` · `resolvePageSize(raw, def)` (capped at `MAX_PAGE_SIZE` 500) · `totalPages(total, pageSize)` -> `>= 1` · `pageWindow(page, pageSize, total)` -> `{page, pageSize, limit, offset, totalPages}` · `buildPageHref(basePath, searchParams, overrides)` · `describeRange(page, pageSize, total)` · `paginateArray(items, page, pageSize)` · `DEFAULT_PAGE_SIZE` 50.
⛔ **A page number is USER INPUT.** `resolvePage` always returns a usable page (handles arrays, junk, negatives), and `pageWindow` **clamps a past-the-end page to the LAST page** — a bookmarked `?page=40` after rows were deleted must not render a blank table, which reads as "everything is gone".
⛔ **The total must be honest.** `describeRange` renders `51–100 of 1,522` so the rows on screen are never mistaken for the whole set, and returns **null** rather than inventing a count when the caller genuinely cannot count — `<Pagination>` then says "total not counted". Same class of honesty as log search's truncation notice.
⛔ `buildPageHref` preserves every other query param: losing the active filter on "next" silently changes what the reader is looking at halfway through reading it. A `null` override REMOVES a param, which is how page 1 drops `page=` from the URL.
`paginateArray` is for genuinely computed in-memory collections only — prefer SQL `LIMIT/OFFSET` + `COUNT` wherever rows come from a table.

## lib/dashboardTabs.js

`DASHBOARD_TABS` -> `{key,label,description}[]` — the dashboard's tab model, the single source for the tab bar, the `?tab=` whitelist and the default. ⛔ `key` is a URL value and therefore a public contract: add and deprecate, never rename in place.
`resolveDashboardTab(raw)` -> `string` — ALWAYS returns a key present in `DASHBOARD_TABS`, never the caller's input and never undefined. Handles the array Next.js produces for a repeated param (`?tab=a&tab=b`) by taking the first entry, and trims/lowercases a hand-typed value. A `?tab=` is user-supplied input, and a blank dashboard is indistinguishable from an outage.
`dashboardTabByKey(key)` -> tab | `null`.
Pure, dependency-free CommonJS (no DB, no React) so the Server Component imports it and `tests/dashboardTabs.test.js` unit-tests it. The **Traffic** tab was deliberately absent until there was something real behind it; `services/collector.js` shipped 2026-09-08 and it was added the same day.

## lib/engines/indicatorHitRetention.js   (indicator watchlist, added 2026-12-01, roadmap row 74)

`runIndicatorHitRetention(pool, options)` -> `Promise<summary>` — daily retention over
`indicator_hits`, run inside the 00:30 `[snapshot-retention]` job on its own window
(`INDICATOR_HIT_RETENTION_DAYS`, default 365, the THIRD window in that job).
⛔ **NEVER THROWS** (errors land in the summary, as `runConfigRetention` does), and a count it could
not read is `null`, **never `0`** — a zero would read as "there was nothing to delete" on exactly the
runs whose read failed.
⛔ **THE NEWEST ROW PER `(indicator_id, device_id)` PAIR IS NEVER DELETED, AT ANY AGE, and that
protection is the reason the engine exists in this shape rather than being a one-line DELETE.** The
feature's single output is the presence or absence of rows, so an absence reads as *"this indicator
never hit"*; ageing out the last surviving row for an indicator that fired once and never again
silently turns a YES into a NO. Expressed TWICE — candidate query and DELETE predicate — under
`configRetention`'s own doubling rule, because this engine deletes real customer security evidence.
⛔ Keyed on the PAIR, not on `indicator_id` alone, so "has anything contacted this" and "has THIS
firewall contacted this" both survive; the kept set is bounded by indicators x devices.
⛔ `device_id IS NULL` is a real pair member (the grain is NULLS NOT DISTINCT and
`deviceDeletion.js`'s fold files a removed firewall's hits there) — `PARTITION BY` treats NULLs as
equal, which is what covers that group.
⛔ The window is DELIBERATELY ~12x `SYSLOG_RETENTION_DAYS`: `url_hostname` dies with its partition,
so the hit row is the only thing that can still answer the question afterwards. A floor in the engine
CLAMPS a too-small setting UPWARD — a safety floor, not a tuning knob, same call `MIN_KEEP_CONFIGS`
makes. `formatIndicatorHitRetentionSummary(summary)` reports what was KEPT and by which protection
beside what was deleted, so engine.log distinguishes retention from data loss.

## lib/engines/indicatorWatchlist.js   (indicator watchlist Phase 3, added 2026-12-01, v2.241.0; query resolution + the source collapse in v2.242.0; the match series and the two axes in v2.243.0; the ingest verdict in v2.244.4)

⛔ **`indicatorIngestVerdict(row, {now, staleAfterMs})` — IS ANY OF THIS ARMED AT INGEST?**
(roadmap row 86c, v2.244.4.) Everything else in this module counts what is IN the watchlist; this
reads the collector's own `syslog_indicator_state` record of whether it ever managed to READ the
list. `INGEST_STATES` = `matching` / `stale` / `never_loaded` / `refresh_failed` / `unknown`;
`INGEST_STALE_AFTER_MS` is 1h, a STATED CADENCE (twelve missed 5-minute refreshes) and labelled as
one. ⛔ `refresh_failed` reports `matching: true` — the collector keeps its previous index rather
than blanking it, so what is at risk is CURRENCY, and the alarming reading is the wrong one.
⛔ `armed` is NULL whenever the column is, never `Number(null)`'s 0. ⛔ A load stamped in the
FUTURE cannot be stale and reads as matching; no clock-skew state is claimed, because a skewed
stamp does not change whether the list is armed. ⛔ The `loadedOk &&` clause that used to guard the
armed count was an EQUIVALENT MUTANT — measured, the `!loadedOk` branch returns first — and was
removed rather than kept, because a clause that cannot fire reads as protection and is not any.

PURE — no pool, no `Date.now()` it is not handed. The judgement layer for `/indicators`, split from
the plumbing for the reason `segmentation.js` and `applicationView.js` are: the judgement is the
value, so the judgement has to be testable.

`INDICATOR_TYPE_META` — a frozen ORDERED array, one entry per `INDICATOR_TYPES` value in
`lib/syslog/indicatorMatch.js`, each `{type, label, help, example, matchedFields}`.
⛔ **DERIVED BY ITERATING THAT OBJECT, NEVER A HAND-TYPED LIST.** A hand-typed SUBSET is exactly what
caused bug B1 — every non-`domain` type filed into the exact-IP map, where it could never match,
while `size` still incremented so the collector reported it ARMED. A form offering a subset of the
types the matcher supports is the same defect one layer up. ⛔ `cidr` MUST NOT appear: measured and
refused, roadmap row 75.

`SEVERITIES` — frozen ordered array plus `null`. ⛔ `null` means **UNRATED**, never "low": nobody
published a severity, and defaulting one would invent a figure. An unknown severity is REFUSED, not
coerced.

`WATCHLIST_CLAIM` / `ABSENCE_CLAIM` — the ONE sentence the surface may make about a hit, and the
sentence for zero hits.
⛔ **`ABSENCE_CLAIM` MAY NOT CONTAIN** *no threats*, *clean*, *all clear*, *secure*, *none found*,
*not present* or *safe*, and a test rejects each word. A clean watchlist is NOT proof of absence:
only **7 of 17** firewalls send hostname-bearing logs, and Palo Alto writes a URL row only for
`block-url`/`alert` — there is no plain-allow row — so the watchlist sees blocked and alerted
requests, not all web traffic.

`validateIndicatorInput(input, {types})` -> `{ok, errors:{field:message}, normalised|null}`.
⛔ **IT REUSES `normaliseIndicatorValue` FROM `lib/syslog/indicatorMatch.js`, NEVER A SECOND
NORMALISER.** A value the matcher cannot normalise must be refused AT THE FORM, because otherwise it
is stored, counted as armed, and never matches — armed-but-inert. `hostname_prefix` under
`MIN_PREFIX_CHARS` (3) is refused at normalisation. An unknown `type` is refused BY NAME.

`describeArmedState({total, enabled, expired, now})` -> `{state, tone, sentence}`, states
`'unknown' | 'empty' | 'none_armed' | 'armed'`.
⛔ **`total: null` IS `'unknown'`, NEVER `'empty'`.** "Nobody has added an indicator" and "we could
not read the list" are opposite facts with opposite first steps — the distinction
`services/collector.js` already draws for this same table when its loader's refresh fails.

`summariseHits(rows)` -> `{hitRows, totalMatches, distinctIndicators, distinctFirewalls,
unattributed, truncated}`. ⛔ An unreadable member yields `null` for THAT figure, never `0`.
⛔ `unattributed` counts hits whose `device_id` is NULL, which is a REAL grain member (an unmanaged
firewall logging to us), never a bug and never dropped.

`coverageNote({hostnameDevices, ipDevices, totalDevices})` ->
`{hostname:{n,of,state}, ip:{n,of,state}, blended:null}`.
⛔ **`blended` IS ALWAYS `null` AND A TEST PINS THAT.** Measured on production 2026-11-30 in ONE
window: hostname matching reached **1** firewall and IP matching **3** — a 3x difference inside one
feature. One reassuring averaged number covering two very different coverage levels is the failure
this field's existence prevents, which is why it is a hard `null` rather than a convention.

`deleteRefusal({hitCount})` -> `{allowed, reason, offer:'disable'|null}` — the decision behind the
409 below, pure so it can be exercised without a database.

### ⛔ Added in v2.242.0 — the query and the collapse

`INDICATOR_STATES` (`armed`/`disabled`/`expired`), `MATCHED_FILTERS` (`matched`/`unmatched`),
`NO_SOURCE` (`'__none__'`, the URL sentinel for `source IS NULL`), `BULK_SOURCE_MIN` (25),
`INDICATOR_PAGE_SIZE` (25), `INDICATOR_PAGE_SIZES`, `INDICATOR_FILTER_KEYS`. ⛔ The route IMPORTS
the two closed sets rather than respelling them — a set the API declared for itself would eventually
refuse a value the page happily applies, or accept one the data layer has no predicate for.

`resolveIndicatorQuery(searchParams)` -> `{q, type, state, source, matched, page, pageSize,
unrecognised[], appliedCount, filtered}`.
⛔ **AN UNRECOGNISED VALUE IS KEPT AND APPLIED, NEVER DROPPED** — a dropped filter returns the WHOLE
list looking as though it had been narrowed — and it is reported in `unrecognised` so the chip can
say so in words. ⛔ A repeated param arrives as an ARRAY and the FIRST is taken, as `resolvePage`
already does. ⛔ An EMPTY STRING is ABSENT for every key, not only `q`: `?state=` is what a select on
"All" emits, and reading it as a filter whose value is nothing would make choosing "All" match
NOTHING. ⛔ Only `q` is TRIMMED; an enum value is compared exactly, so `' armed '` is reported
unrecognised rather than silently repaired. ⛔ `source` and `q` can NEVER be unrecognised — the set
of sources is whatever a publisher wrote into the column — so a source matching no row renders the
FILTERED empty table, which is a different sentence from an empty watchlist. ⛔ **PAGING IS
`lib/pagination.js`'s AND IS NEVER RE-DERIVED**; what is resolved here is only the operator's
REQUEST, because the clamp needs a total this function does not have.

`summariseSources(input)` -> `{sources[], sourceCount, bulkCount, handCount, indicators, armed,
unreadable, partial}`.
⛔ **A SUM OVER AN UNREADABLE MEMBER IS `null`, NEVER A SHORT TOTAL.** One source whose count did not
read makes the fleet total unreadable: a total silently omitting a source reads as a smaller
watchlist than exists, and an operator who takes 1,002 for 1,267 never asks where the rest went.
⛔ **IT TAKES THE DATA LAYER'S WHOLE RESULT AND HONOURS `ok: false`.** A caller handing over
`result.rows` passes `[]` on a failed read, which summarises as a confident "no indicator has a
source"; `[]` on a SUCCESSFUL read keeps its meaning as a measurement. Not delegated to the caller —
a guard delegated in a comment to a caller that never implements it is the guard-that-cannot-fire
pattern with the delegation written down. ⛔ `unreadable` means the GROUPING could not be read and
nothing else; the partial case is `partial` plus the per-figure nulls, so one bad figure never hides
two good rows. ⛔ `bulkCount + handCount` need NOT equal `sourceCount`: `bulkUnknown` carries a count
nobody could read, because `bulk: false` means "not provably at or above the floor" and must not name
a 1,265-row feed as something an operator typed.

`describeSourceGroup(row)` -> `{label, sentence, tone}`.
⛔ **A NULL `source` IS `'Added by hand'`, BECAUSE THAT IS WHAT IT MEANS HERE** — every row a feed
writes carries its own provenance, so the column is NULL exactly when a person typed it into the
form (production has one, `duckdns.org`). ⛔ **AND A ROW WE CANNOT READ IS NOT 'Added by hand'**: a
projection that omitted `source` says nothing about provenance while one carrying NULL says a great
deal, and the two are separated by `in`. ⛔ The sentence never claims an all-clear for a source with
0 matches, under the `ABSENCE_CLAIM` vocabulary ban. ⛔ `tone` is `ok`/`warn`/`unknown`: a source with
0 armed is `warn` (on the list, matching nothing) and an unreadable count is `unknown`, NEVER `ok`.

⛔ **v2.243.0 ADDS THE SERIES AND THE AXES, STILL PURE**: `MATCH_SERIES_MAX_DAYS` (365),
`MATCH_SERIES_DEFAULT_DAYS` (30), `DAY_STATES`, `MATCH_SERIES_CLAIM`, `MATCH_AXIS_CLAIM`,
`MATCH_AXES`, `MATCHED_FIELD_META`, `UNATTRIBUTED_LABEL`, `buildMatchSeries({rows, watchedSince,
armedCounts, days, now})` and `summariseMatchAxis(rows, {axis})`.

⛔ **THREE DAY-STATES AND NEVER TWO, WHICH IS THE WHOLE POINT OF THE ENGINE.** A day is `watched`
(a count, INCLUDING a real 0), `not_watched` (no value at all — the indicator did not exist yet, or
the window reaches past `watchedSince`) or `unreadable`. ⛔ **A zero plotted for a day before the
indicator existed is the defect this engine exists to prevent**: it reads as "nothing happened" when
it means "we were not looking", and on the one surface whose entire output is whether something is
being watched that is a confident wrong answer.

⛔ **IT TAKES THE WHOLE READ RESULT, NEVER `.rows`.** Handed `{rows: read.rows}` after a failed
read over a window that WAS watched, it would emit a run of `watched: 0` cells — fabricated measured
zeros — where the whole object yields `unreadable`. Pinned by its own suite and by a mutation.

⛔ **THE COVERAGE RAMP ERRS IN BOTH DIRECTIONS AND SAYS SO.** `armedCounts` is reconstructed from
`created_at`, so `armedOnDay` OVER-counts armedness (there is no history on `is_enabled` or
`expires_at`, so an indicator disabled last week counts as armed all month) and UNDER-counts the
historical list (a deleted indicator leaves no trace). It is therefore **neither an upper nor a
lower bound**, which is stated in the caption rather than hidden behind a figure that looks exact.

⛔ **ms-SUBTRACTION LOSES A DAY ACROSS DST**, so the day walk is integer civil-date arithmetic:
`2026-03-09T00:30` local minus 24h is `2026-03-07T23:30` in `America/New_York`.

⛔ **`summariseMatchAxis` COMPUTES SHARES WITHIN ONE AXIS AND THE TWO AXES ARE NEVER COMBINED.**
One hit row is counted on BOTH axes (it has a firewall and a `matched_field`), so a total across
them would double-count by construction. `UNATTRIBUTED_LABEL` is *"Firewall not in the inventory"* —
a hit with a NULL `device_id` is a real grain member and is never dropped and never given an invented
device name.

## lib/indicatorTabs.js   (indicator watchlist, added 2026-12-02, v2.244.0)

PURE, CommonJS, modelled on `lib/analysisTabs.js`. `INDICATOR_TABS` (frozen, in order:
overview/watchlist/matches), `INDICATOR_TAB_KEYS`, `DEFAULT_INDICATOR_TAB` (**derived as
`INDICATOR_TABS[0].key`, never a second literal**), `resolveIndicatorTab(value)` ->
`{key, requested, recognised}`, `indicatorTab(key)` (never null), `indicatorTabHref(key, sp)`,
`indicatorTabStrip(raw, sp)`, `describeUnrecognisedTab(resolved)`.

⛔ **`recognised` IS A THIRD ANSWER, NOT A BOOLEAN CONVENIENCE.** An ABSENT `tab` is
`recognised: true` (no view was asked for, so nothing was refused); an UNRECOGNISED one is
`recognised: false` and the page NAMES it. Collapsing the two would make a bookmark to a retired
view silently show something else — the silent fall-through `lib/analysisTabs.js` records.

⛔ **`indicatorTabHref` MERGES AND CHANGES ONLY `tab`.** Rebuilding the query from the parameters
one control knows about is what silently reset a reader's rows-per-page on `/exposure`;
`useFilterNav` merges for that reason and so does this. A mutation dropping `{reset: []}` fails 3
tests.

⛔ **`tab` IS ALREADY IN `lib/urlFilters.js`'s `NON_FILTER_PARAMS`** and must NOT be given a filter
def: it narrows no result set, so it may neither render as a removable chip nor be dropped by "Clear
filters".

## lib/engines/indicatorWindow.js   (indicator watchlist, added 2026-12-02, v2.242.0)

Which page of the watchlist `/indicators` renders, and what it says when the page that was asked for
no longer exists. `resolveIndicatorWindow({read, query, now})` -> `{read, rows, page, pageSize,
total, truncated, stale, reads}`; `describeStalePage(stale)` -> the sentence;
`requestedOffset(page, pageSize)`.

⛔ **IT EXISTS BECAUSE AN EXACT `count(*) OVER ()` TOTAL RIDES ON A ROW.** Measured against
production 2026-12-02 over 1,267 indicators: `listIndicators(pool, {limit: 25, offset: 10000})`
returns `{rows: [], total: null, truncated: false}`. Wired naively, a bookmarked `?page=60` renders
`IndicatorTable`'s third empty state — *"No indicator has been added … the watchlist is empty, so
nothing is being matched at ingest"* — over 1,266 armed indicators.

⛔ **`pageWindow` IS THE CLAMP AND IT CANNOT BE REACHED FIRST**, because it needs a total that only
arrives attached to a row. That chicken-and-egg is resolved EXPLICITLY: run the window that was
asked for; ONLY if it came back empty from a NON-ZERO offset, re-read at offset 0 to learn the real
total, clamp, and read the page that does exist. ⛔ **At most THREE reads and only for a stale page
number; the ordinary render is ONE** — resolving the total first on every load would cost a second
aggregate on every page view to serve a case that arises from a bookmark.

⛔ **`requestedOffset` IS NOT `pageWindow`, AND THAT IS NOT AN OVERSIGHT.** `pageWindow(p, s, null)`
resolves `totalPages(null, s)` to 1 and so clamps EVERY page to the first, which before a count is
known would silently serve page 1 to a reader who asked for page 3 and label it page 1.

⛔ **IT TAKES ITS READER AS AN ARGUMENT AND `pool` NEVER REACHES THIS FILE.** The page stays the only
caller of `listIndicators`, so the surface's own harness (which substitutes that module) still sees
every read the page makes — and the decision can be exercised against the REAL statement through a
stub pool, so what is tested is `count(*) OVER ()`'s actual behaviour at an offset past the end
rather than a second opinion about it. `tests/indicatorWindow.test.js` reads the `LIMIT $a OFFSET $b`
slots out of the emitted SQL rather than assuming a parameter order, because `listIndicators` binds
the offset FIRST on purpose.

⛔ **THE FAILURE DIRECTIONS.** A failed FIRST read is carried through with `rows: null` (never `[]`)
and is NOT re-probed — a failure is not an empty page. A failed COUNT PROBE claims nothing about the
set, so no stale note is raised. A failed LAST-PAGE read keeps the probe's rows AND its stale note,
rather than returning the empty window we started with, which is the defect itself. ⛔ The stale note
is raised BEFORE the last read is attempted, so no later failure can lose it. ⛔ An unreadable total
stays `null` and the table's own warning discloses it — degrading toward "we do not know", never
toward 0.

⛔ **`describeStalePage` IS ABOUT THE PAGE NUMBER AND NOTHING ELSE.** Whether the watchlist is empty,
whether a filter matched nothing and whether a read failed are three other facts with three other
sentences, all of them `IndicatorTable`'s. It may not read as an all-clear (the `ABSENCE_CLAIM`
vocabulary ban applies) and it says nothing was DELETED, because the ordinary cause is the reader's
own bookmark and implying removal would send somebody hunting an audit trail that does not exist.
⛔ An EMPTY set does not get the "last page" wording, which would be a lie.

⛔ **A MUTATION THAT COMPUTED THE SENTENCE AND NEVER RENDERED IT PASSED 193 OF 193 TESTS**, which is
the `getThreatCoverage()`-awaited-into-an-unread-variable shape. A source scan was considered and
REFUSED — `{false && staleNote && …}` still contains the identifier — so
`tests/indicatorsPageWindow.test.js` renders the page WITH a query string, against a stub that
HONOURS the window it is handed. It is the only test in the repo that does either.

## lib/engines/indicatorWatchlistData.js   (indicator watchlist Phase 3, added 2026-12-01, v2.241.0; filters, exact totals and two new reads in v2.242.0; six visualisation reads in v2.243.0; the ingest-state read in v2.244.4)

⛔ **`getIndicatorIngestState(pool)` (v2.244.4)** — the newest `syslog_indicator_state` row,
`ORDER BY recorded_at DESC, id DESC LIMIT 1` (the id tiebreak because two rows can share
`recorded_at` to the microsecond on a fast transition and "newest" has to be deterministic).
⛔ It fails to `{ok:false, error}` and NEVER to a null row: an unreadable table rendered as "no
record" would print `unknown` — right for an absent row, wrong for our own failure, and the page
words the two apart. ⛔ **`42P01` is NOT an error here**: a server that has not run `migrate.js`
since this table shipped has no table and no row, which IS `unknown`, and a red banner for an
install merely mid-upgrade is crying wolf.

The reads and writes, **`pool` always FIRST** — ⛔ this line said "always LAST" and was simply wrong
about every signature in the file; it is `listIndicators(pool, opts)` and has been since it was
written. `listIndicators(pool, opts)` -> `{ok, rows, error, truncated, limit, offset, total}`;
`listIndicatorSources(pool, opts)` -> `{ok, rows, error}`; `listRecentHits(pool, opts)` ->
`{ok, rows, error, truncated}`; `getIndicatorCounts(pool, opts)` ->
`{total, enabled, expired, armed}`; `getHitTotals(pool)` ->
`{hitRows, totalMatches, distinctIndicators, distinctFirewalls, unattributed, error}`;
`getHitCoverage(pool, opts)` -> `{hostnameDevices, ipDevices, totalDevices}`;
`createIndicator(pool, input, who)` -> `{ok, id, error, conflict}`;
`updateIndicator(pool, id, patch, who)`; `deleteIndicator(pool, id)`.
Also exported for the tests and for the drift guard: `NO_SOURCE`, `STATE_PREDICATES`,
`MATCHED_PREDICATES`, `NEVER_MATCHES_SQL`, `likePattern`, `clampOffset`, `ARMED_PREDICATE_SQL`,
`EXPIRED_PREDICATE_SQL`, `EXPIRED_AMONG_ENABLED_SQL`, `HOSTNAME_FIELDS`, `IP_FIELDS`, `PATCHABLE`,
`PREFIX_CEILING`, `HOSTNAME_PREFIX_TYPE`, `REQUIRED_NORMALISED`, `missingNormalised`,
`DEFAULT_HIT_LIMIT`, `MAX_HIT_LIMIT`, `INDICATOR_LIMIT`, `HIT_INDICATOR_FK`, `INDICATOR_UNIQUE`,
`isHitEvidenceRestriction`, `isDuplicateIndicator`, and a re-export of `INDICATOR_SELECT_SQL`.
⛔ **v2.243.0 ADDS SIX READS**: `getMatchSeries(pool, opts)` and `getArmedCounts(pool, opts)` ->
`{ok, rows, error, days, truncatedToRetention}`; `getMatchesByFirewall(pool, opts)` and
`getMatchesByField(pool, opts)` -> `{ok, rows, error}`; `getIndicatorById(pool, id, opts)` ->
`{ok, row, error}`; `getObservedValues(pool, opts)` -> `{ok, rows, error, truncated}`. Each takes an
optional `indicatorId`, which is what makes `/indicators` and `/indicators/[id]` the SAME arithmetic
at two scopes rather than two implementations of one question. Plus `MATCH_SERIES_MAX_DAYS`,
`DEFAULT_MATCH_SERIES_DAYS`, `DEFAULT_OBSERVED_LIMIT`, `MAX_OBSERVED_LIMIT`, and the three pure
helpers `resolveSeriesWindow`, `dayGrid` and `buildArmedSeries`.

⛔ **`getObservedValues` REFUSES WITHOUT AN `indicatorId`** — `ok: false` before it composes any
SQL, because dropping the filter would answer a fleet-wide question under a heading naming one
indicator. `getIndicatorById` instead RUNS and returns at `if (!row)`, which is why
`scripts/dbCheck.js` discovers a real id for both rather than inventing a uuid.

⛔ **ALL ELEVEN READS ARE REGISTERED IN `scripts/dbCheck.js`, AND THAT LIST IS HAND-MAINTAINED** —
`listIndicatorSources` and `getHitTotals` shipped beside four already-registered reads and were
swept by nothing until they were added. **This line said SIX while eleven existed**, which is the
same drift one release on. Every one of them SWALLOWS a failed read into `{ok:false}`
or an all-null figure object, which is the shape `harvestSwallowedErrors` exists for: without an
entry a broken query here renders as an em-dash on the page and passes every gate in the repo.
⛔ **The two per-indicator entries report `blocked` rather than half-running when no indicator can
be discovered**, with the reason printed — the lesson `gatherControlDetail` taught this file by being
registered with a deliberately impossible slug and reporting a pass over two statements that never
ran.

⛔ **THE DAY GRID IS A PURE EXPORTED FUNCTION, NOT `generate_series`.** `generate_series` needs an
`interval '1 day'` literal, which trips the no-quoted-literal gate these statements are held to; and
a grid built in SQL cannot be unit-tested against the DST and civil-date cases that decide whether a
day is `watched` or `not_watched`. `dayGrid` + `buildArmedSeries` are therefore JS, and
`buildArmedSeries` **carries `armed: null` forward once any day's `added` is unreadable** rather than
resuming a running total that would understate the watchlist from that day on.

⛔ **A pg `DATE` ARRIVES AS LOCAL MIDNIGHT AND THESE READS HONOUR THAT** — CLAUDE.md records the
day-early bug `isoDay` shipped on this UTC+7 box and forbids a third reader of a `DATE` column.
`buildMatchSeries` re-derives the civil day with integer arithmetic rather than `toISOString()`, and
the engine's own suite pins it under `Asia/Bangkok` and `Pacific/Kiritimati`.

⛔ **`listIndicators`' `total` IS EXACT AND COMES FROM `count(*) OVER ()` ON THE SAME STATEMENT AS
THE ROWS** — one query, so the count and the rows can never disagree; a second `COUNT` could be
served a different snapshot. ⛔ **IT RIDES ON A ROW, SO AN EMPTY PAGE CARRIES NO COUNT, AND THE TWO
WAYS OF HAVING AN EMPTY PAGE ARE OPPOSITE FACTS**: at `offset 0` the set is genuinely EMPTY (a
MEASURED zero), and past the first page "the list is empty" and "this page is past the end" produce
the identical result, so the answer is `null` and never 0. `lib/engines/indicatorWindow.js` is what
keeps a caller off that branch. ⛔ `truncated` has TWO independent witnesses — the `limit + 1` probe
row and `total > offset + rows.length` — and EITHER is enough, because failing toward disclosing
truncation costs a sentence while missing it costs the operator the belief that they have finished.

⛔ **`getHitTotals` IS ONE AGGREGATE OVER THE WHOLE `indicator_hits` TABLE, no LIMIT and no sample**,
and it is what fixed v2.242.0's second defect: three headline tiles were computed from the newest 200
of 405 hit rows and printed as totals (true figures 6 indicators / 9 firewalls / 5,512 matches).
⛔ `distinctFirewalls` is `count(DISTINCT device_id)`, which EXCLUDES NULL in PostgreSQL — correct,
and why `unattributed` is reported BESIDE it rather than folded in. ⛔ Every figure `null` on failure,
never 0: it has no `ok` flag, so a caller testing the OBJECT rather than each FIGURE would sail past
a failed read into four confident zeros.

⛔ **`listIndicatorSources` GROUPS BY `i.source` AND IS THE COLLAPSE.** `count(DISTINCT i.id)`, never
`count(*)` — one indicator with three hit rows arrives as THREE joined rows — and a PLAIN join rather
than a lateral roll-up, because `distinctFirewalls` is not summable across indicators. A LEFT join,
so a feed that has never matched still has a row; that is most of them, and it is the state the panel
exists to report. ⛔ `source` is left NULL and is NOT labelled here: what a null source is CALLED is
the pure module's decision.

⛔ **`state`/`matched` REUSE THE EXISTING PREDICATES, NEVER A RE-EXPRESSION** (`ARMED_PREDICATE_SQL`,
`EXPIRED_AMONG_ENABLED_SQL`), and an UNRECOGNISED value gets `NEVER_MATCHES_SQL` — it matches
NOTHING, never everything, because a dropped filter returns the whole list looking as though it had
been narrowed. ⛔ `predicateFor` goes through `hasOwnProperty`, so `?state=constructor` cannot put a
Function into a WHERE clause. ⛔ The `NO_SOURCE` sentinel becomes `i.source IS NULL` and is never
BOUND as text — `source = '__none__'` would match nothing and read as "no indicator was added by
hand", which is false on this fleet. ⛔ **`q` ESCAPES `\`, `%` AND `_` AND USES `ESCAPE '\'`**
(`likePattern`), matched against `value`, `value_normalised` AND `label` under one parameter: an
unescaped `%` typed by an operator silently WIDENS the filter while appearing to narrow it. That
escape now exists twice in the repo — see roadmap row 82.

⛔ **A FAILED READ IS `{ok:false, error}`, NEVER AN EMPTY LIST, AND THIS IS THE SURFACE WHERE THAT
MATTERS MOST**: zero hits is also the ordinary healthy state, so an unreadable table and a clean
estate would render identically. Each figure of `getIndicatorCounts`/`getHitCoverage` is
individually `null` on a failed read rather than the whole object failing.

⛔ **`deleteIndicator` CATCHES `indicator_hits_indicator_id_fkey` BY NAME** (the
`constraintNameOf`/`isDeviceFkViolation` shape `lib/syslog/indicatorStore.js` already uses) and
returns the 409 refusal. `ON DELETE RESTRICT` is deliberate — CASCADE would destroy the evidence an
indicator found the moment somebody tidies the list — and the matches **cannot be rebuilt**, because
the raw logs expire. ⛔ A DIFFERENT 23503 is NOT this case and must not be reported as one.
⛔ A duplicate value is `uq_threat_indicators` -> 409 naming the existing holder, not a 500.

⛔ **`created_by` COMES FROM THE SESSION, NEVER THE REQUEST BODY** — the saved-views and
compliance-exceptions rule.

⛔ **`listRecentHits` ALWAYS CARRIES A `LIMIT` AND REPORTS `truncated` WHEN IT BITES.** A truncated
list that looks complete is the more insidious failure: the operator reads to the bottom and
believes they have seen every match. `PER_SOURCE_CAP` is the precedent.

⛔ **IT ADDS NO INDEX AND NO COLUMN.** Reads go through the three that already exist —
`idx_indicator_hits_recent (last_seen_at DESC)`,
`idx_indicator_hits_indicator (indicator_id, hit_date DESC)` and
`idx_indicator_hits_device (device_id, hit_date DESC) WHERE device_id IS NOT NULL`. The
`(indicator_id, device_id, hit_date DESC)` index roadmap row 75 owes is for the RETENTION
protection and is still owed; nothing here depends on it.

⛔ **IT RE-EXPORTS `INDICATOR_SELECT_SQL` SO A TEST CAN ASSERT THE TWO ARMED/EXPIRED PREDICATES
AGAINST THE STATEMENT THE COLLECTOR REALLY RUNS.** Two definitions of "is this indicator armed" —
one on the page, one in the matcher — would eventually disagree, and the visible symptom would be an
indicator shown as armed on screen that matches nothing, which is indistinguishable from a clean
estate.

## lib/engines/configRetention.js

`runConfigRetention(pool, options)` -> `Promise<{dryRun, durationMs, deviceConfigs, configBackups}>` — daily retention over `device_configs` + `config_backups`. ⛔ NEVER THROWS (per-table errors land in `summary.<table>.error`), idempotent, and structurally incapable of deleting a baseline, a device's newest row, its `MIN_KEEP_*` most recent rows, or a non-`'auto'` backup — every one of those tests is written TWICE, once in the classify query and once in the DELETE. `options`: `{configRetentionDays, backupRetentionDays, minKeepConfigs, minKeepBackups, maxRowsPerRun, dryRun}`; `dryRun:true` runs only the classification and reports `wouldDelete`. Per-run row cap (5000/table, oldest-first) so a first run on a huge table drains over several runs rather than one giant transaction, reported as `capped:true` so the log never understates.
`formatRetentionSummary(summary)` -> `string[]` — pure; the engine.log lines, which state what was KEPT and by which protection alongside what was deleted.
Exports `DEFAULT_CONFIG_RETENTION_DAYS` (60) / `DEFAULT_BACKUP_RETENTION_DAYS` (365) / `MIN_KEEP_CONFIGS` (10) / `MIN_KEEP_BACKUPS` (5) / `DEFAULT_MAX_ROWS_PER_RUN` / `AUTO_BACKUP_LABEL` — `services/engine-worker.js` imports the defaults as its env-parsing fallbacks rather than hardcoding a second copy, so worker/`.env.local.example`/CLAUDE.md cannot drift.

Verified against live production data 2026-08-25 (1,730 rows / 449 MB / 16 devices): at the default 60d the job is a provable no-op (nothing on this fleet is older than 41 days); at 30d it would free 150 MB and at 14d 351 MB, and in ALL THREE the delete set contained zero baselines, zero newest-per-device rows, and left every device at or above the min-keep floor.

## lib/engines/deviceHealth.js

Added 2026-08-03. PURE derived-status layer over the four lifecycle/health tables
(`device_licenses`/`device_ha_status`/`device_disk_usage`/`device_content_versions`) — no DB
access, and `now` is always an explicit parameter (never `Date.now()` baked in) so every branch is
fixture-testable. Same "scoring/banding over data another module collected" role as `riskScore.js`.

Status is computed at READ time, not stored as findings: the raw facts are persisted, and
"is that expiring/stale/degraded" is a pure function of those facts plus the current time, so
storing it would only create a second thing that can go stale.

`licenseStatus(row, now, warnDays=60)` -> `{status:'expired'|'expiring'|'ok'|'perpetual'|'unknown', daysRemaining}`
— the device's own `expired===true` wins over date arithmetic (clock skew, grace periods), but
`expired===false` is NOT taken as authoritative the other way, since a currently-valid licence can
still be days from lapsing. 60-day window (vs `ruleAnalysis.js`'s 14 for rules) because a support
contract needs procurement lead time.
`worstLicenseStatus(rows, now)` — worst-by-severity, tie-broken by soonest expiry so a summary tile
points at the most urgent renewal.
`signatureStatus(row, now, staleDays=7)` / `worstSignatureStatus(...)` -> `stale|ok|unknown` — 7
days because Palo Alto ships AV/threat content at least daily.
`haStatus(row)` -> `{status:'standalone'|'healthy'|'degraded'|'unknown', reasons[]}` — `degraded` on
peer-connection-not-up, config-not-synchronized, `version_compat_ok===false`, a missing peer state,
or a `last_nonfunctional_reason`. ⚠️ A `User requested` suspension deliberately does NOT degrade a
pair (the parser already keeps it out of that column).
`diskStatus(rows)` -> worst `use_percent` banded `critical`(>=90)/`warning`(>=80)/`ok`.

⛔ Every function returns `unknown` rather than a confident value on missing/unparseable data —
the same tri-state discipline `config_applies` and compliance `pass_when` already enforce.

## lib/engines/deviceInventory.js

Everything behind the Devices page in one place (added 2026-08-06, v2.56.0). `getDeviceInventory(pool, {sort})` -> `{rows, tiles, sortKey}`; also `decorate(row)`, `computeTiles(rows)`, `SORT_OPTIONS`.

One query gathers real columns/aggregates; posture is derived in JS so it reuses `riskScore.js` and `securityScore.js` rather than re-implementing them in SQL. The per-device security score uses the SAME composition as the fleet score (for one device, "devices with patch_now" is 0 or 1), so a row and the dashboard tile can never disagree. A device with no analysis rows passes `[]` for hygiene so it reports "not measurable" rather than a confident 100 it hasn't earned.

⛔ CVSS lives on `advisories`, NOT on `device_cve_assessments` (the assessment stores SecVault's judgement, the advisory the published severity) — the join is required.
⛔ Support expiry is NOT `MIN(expires_at)`: that returns the OLDEST licence, which on a real device lapsed years ago (HRIS's earliest is 2021-12-24), and as a "supported until" figure reads as the current date. Split into `expired_count` / `soonest_future_expiry` / `unknown_expiry_count` — three states, three different actions. A perpetual licence (NULL date + raw 'Never') is correctly none of them.
⛔ `SORT_OPTIONS` is a plain KEY SET, not ORDER BY fragments. Sorting happens in JS (score/risk are derived); the query has no ORDER BY. It briefly held fragments naming `security_sort`/`risk_sort`, columns that never existed — fixed v2.57.0. The raw `?sort=` param is only ever a lookup key, never interpolated into SQL.

## lib/engines/riskScore.js

`computeRiskScore(findings)` -> `{score: number, band: 'low'|'medium'|'high'|'critical', raw: number}` — tallies severity counts from a raw findings array then scores.
`computeRiskScoreFromCounts(counts)` -> `{score, band, raw}` — weighted (critical:10/high:5/medium:2/info:0), **each tier's contribution capped independently BEFORE summing** (critical 60/high 30/medium 20, info uncapped since its weight is already 0 — caps deliberately sum above 100, so the outer `Math.min(100,...)` clamp is load-bearing) — fixed 2026-07-23, see CLAUDE.md's Rule Analysis Dashboard section for why the old "clamp the total" formula saturated at 100 for 13/14 of a real fleet, and for the same-day follow-up that raised the critical cap from an initial 40 (still below the high/critical band boundary) to 60. `raw` is the true UNCAPPED sum, diagnostic only, no current caller reads it.
`computeRuleRiskBand(ruleFindings, enabled)` -> `'low'|'medium'|'high'|'critical'|'attention'` — per-rule risk band = worst severity among the rule's own findings; `'attention'` for an enabled rule with zero findings, `'low'` for a disabled one. Untouched by the 2026-07-23 fix (different function, per-rule not per-device).
`SEVERITY_WEIGHTS` -> `object` — `{critical:10, high:5, medium:2, info:0}`.
`TIER_CAPS` -> `object` — `{critical:60, high:30, medium:20}` (no `info` key — its weight is 0, so a cap could never bind; 2026-07-23).
`MAX_SCORE` -> `number` — `100`.

## lib/engines/ruleReorder.js

`computeRecommendedOrder(rules, findings)` -> `{recommendedOrder: RuleRow[], changedRuleIds: string[], unresolvedRuleIds: string[], resolvedFindingCount: number, unresolvedFindingCount: number}` (pure) — topological sort (Kahn's algorithm) over `reorder_candidate` findings' precedence constraints; cycles left unresolved/unmoved rather than guessed; stable-merge minimal diff from current order.

## lib/engines/vpnSummary.js

`summarizeVpnConfig(vendor, configParsed)` -> `{supported, hasConfig, enabled?, sourceInterface?, port?, idleTimeout?, minTlsVersion?, foundAt?, fields, lowConfidence?, error?}` — vendor-dispatched (fortinet/cisco_asa/sangfor/paloalto) VPN config interpreter over already-collected `config_parsed`; never throws, degrades to `error:true`.

## lib/engines/vulnerabilityCategory.js

`CATEGORIES` -> `object` — `{RCE, PRIV_ESC, INFO_DISCLOSURE, DOS, OTHER}` display-label map.
`CWE_CATEGORY_MAP` -> `object` — curated CWE-numeric-id → category map (~35 entries).
`normalizeCweId(raw)` -> `string|null` — normalizes `"CWE-78"|"cwe-78"|78` → `"78"`; null for unparseable/NVD placeholder values.
`categorizeCwes(cweIds)` -> `string` — priority-ordered (RCE>PRIV_ESC>INFO_DISCLOSURE>DOS>OTHER) categorization of a CWE list; never throws, defaults to `'Other'`.
`extractCweIdsFromRawData(rawData)` -> `string[]` — pulls CWE ids from NVD/CVE-Record/CSAF raw_data shapes; never throws, `[]` on failure.
`backfillVulnerabilityCategories(pool)` -> `Promise<{processed: number}>` — one-time-safe-rerunnable backfill of `cwe_ids`/`vulnerability_category` for advisories with `vulnerability_category IS NULL`.

## lib/engines/snmpConfigDetection.js

`detectSnmpConfig(vendor, configParsed)` -> `{supported, hasConfig, enabled: boolean|null, foundAt?, fields, lowConfidence?, error?}` — vendor-dispatched (fortinet/paloalto) detector for "does config show SNMP already configured"; never returns/touches the actual community string or SNMPv3 secret.
`looksConfigured(detected)` -> `boolean` — convenience predicate: `hasConfig && enabled !== false`.

## lib/engines/configAuditor.js

`runComplianceAuditForDevice(deviceId, pool)` -> `Promise<{findings: object[]}>` — loads device+config+applicable `audit_checks`+rule findings+zone roles, evaluates every check (config-predicate / rule_scan / ruleset_property), DELETE+reinsert `audit_findings` in one transaction.
`evaluateCheck(check, configParsed)` -> `{status: 'pass'|'fail'|'warning'|'na', detail: string}` — evaluates a config-predicate check via `applicability.evaluatePredicate` + `pass_when` polarity. ⛔ Short-circuits `predicate_type: 'not_evaluable_from_config'` to `na` FIRST, before the `pass_when` guard (those checks carry a placeholder `pass_when` that is never consulted). `na` is excluded from the score denominator; the finding is still written and shown with its `reason`.
`evaluateRuleScanCheck(check, ruleFindingsByType, skippedFindingTypes?, analysisRan?)` -> `{status: 'pass'|'fail'|'warning'|'na', detail, matchedRuleIds: string[]}` — checks whether any rule carries one of the check's target Phase-5 finding types.
`evaluateRulesetPropertyCheck(check, rules, zoneRoleMap?, ruleFindingsByType?, analysisRan?)` -> `{status: 'pass'|'fail'|'warning'|'na', detail, matchedRuleIds?}` — evaluates `has_explicit_deny_all`/`blocks_icmp`/`no_external_to_internal_access` against a device's live rule set.
`analysisRanState(v)` -> `'ran'|'never'|'unknown'` / `ruleScanNoRunDetail(check, runState)` -> `string` / `loadAnalysisRunState(deviceId, pool)` -> `Promise<boolean|null>` (v2.226.0, roadmap row 27) — ⛔ **9 checks returned `pass` on a device whose rule analysis had never run**: 8 `rule_scan` plus `rule-no-external-to-internal-access`, which also decides entirely from `ruleFindingsByType`. Zero `rule_analysis_results` rows means either "ran and found nothing" or "never ran", and the 2026-09-09 guard wrote that sentence out then tested only the O(n²) size cap. ⛔ **8 of the 9 are `vendor: null`** and only 10 vendor-null checks are gradeable, so a never-analysed Sangfor could not score below 80%. ⛔ The signal is `device_risk_history` (one row per completed run — what `lib/deviceContext.js` already uses), NEVER `rule_analysis_results`, whose zero-row state IS the ambiguity. ⛔ A failed read is `null` -> `'unknown'` -> `na` with its OWN sentence; an OMITTED argument is also `na`, never a pass. ⛔ The guard applies to the **ZERO case only** — a present finding is a measurement and still `fail`s — and sits AFTER the curated-data branch so a broken check definition stays visible. ⛔ `Number(null)` is 0 and 0 is finite, so the loader refuses an absent count explicitly rather than reading it as "no run". Live: 0 of 16 firewalls affected today; this is the fresh-install and newly-onboarded case. `tests/complianceAnalysisRun.test.js` (23 cases, 8 mutations verified).
`statusFromResult(result, passWhen)` -> `'pass'|'fail'|'warning'` — maps a tri-state predicate result + polarity to a compliance status.

## lib/engines/notificationDispatch.js
Added 2026-08-01. Consumed by services/engine-worker.js's `notification-dispatch` job (5-59 min, `NOTIFICATIONS_POLL_INTERVAL_MINUTES`).

`runNotificationDispatch(pool)` -> `Promise<{dispatched: number, errors: number}>` — for each of the 3 alert types (`patch_now_cve`/`compliance_critical`/`config_diff`), fetches currently-open items (near-verbatim copies of app/api/events/route.js's `fetchPatchNow`/`fetchConfigDiffs` query shapes, plus a new `audit_findings`+`audit_checks.severity='critical'` query — compliance has no ack mechanism, so "open" there is just every currently-failing critical check), reconciles `notification_dispatch_log` (clears anything no longer open), skips anything already dispatched+still-open, else sends via lib/notify.js's `dispatchNotification` to every channel whose `alert_types` matches, THEN writes the dispatch-log row (send-before-log, so a crash mid-send risks a duplicate message next tick rather than a silently-lost alert). Best-effort per item/channel — one bad webhook or malformed item never stops the rest.
(internal, not exported: `fetchOpenPatchNowCve`/`fetchOpenComplianceCritical`/`fetchOpenConfigDiff`, `buildMessage`.)

## lib/engines/complianceReport.js
Added 2026-08-02. Consumed by `app/api/compliance/report/{pdf,generate}` and `services/engine-worker.js`'s monthly `compliance-report` job.

`buildReportData(pool)` -> `Promise<{fleet, perDevice, findingsAppendix, generatedAt}>` — `fleet` via `dashboardSnapshot.js`'s `computeFleetComplianceScores`; `perDevice` and `findingsAppendix` (fail+warning only, grouped by device) are each a deliberate 5th duplicate of the fleet-scoring formula (see `app/api/compliance/fleet/route.js`'s own "kept as a literal array, not an import" comment — same established convention, not unified).
`generateReportPdf(pool)` -> `Promise<Buffer>` — pure-JS vector PDF via **`pdfkit`** (no browser/native process — rewritten 2026-08-02, replacing an abandoned `puppeteer-core`+headless-Edge implementation that failed to launch specifically under the NSSM Windows services; see CLAUDE.md's Compliance Reports entry). Drawing helpers (`drawCover`/`drawTable`/`stampHeadersFooters`/`sectionTitle`/`pdfSafe`/`installPdfSafeText`) ported from `spanvault/api/reportsPdf.js`'s pattern — read-only reference on this dev machine, not a runtime import (no cross-suite-app dependency). `bufferPages:true` + a final `stampHeadersFooters` pass over `doc.bufferedPageRange()` adds running header/footer + page numbers once total page count is known. Returns the assembled `Buffer` via `doc.on('data'/'end'/'error')`, used identically by the on-demand download route and the email-attachment scheduler.
`dispatchMonthlyReport(pool)` -> `Promise<{skipped: boolean, reason?, period, sent?}>` — shared orchestration for BOTH the scheduled job and the manual `POST /generate` route (one code path). Idempotent per `'YYYY-MM'` period via `compliance_report_log`'s partial unique index; emails every `notification_channels` row with `channel_type='email'` + `'compliance_report'` in `alert_types`; logs `status='error'` (not `'success'` with 0 recipients) if every channel send fails, so the unique index never blocks a same-month retry.
(internal, not exported: `buildPerDeviceStandards`, `buildFindingsAppendix`, `buildFleetSummaryTable`, `buildPerDeviceTable`, `buildFindingsTable`, `renderReportBody`, `currentPeriod`, `scoreColorHex`.)

## lib/engines/exposureCorrelation.js

`EXPOSURE_FINDING_TYPES` -> `string[]` — `['any_any', 'overly_permissive', 'risky_service', 'external_exposure']`.
`getExposureCorrelationForDevice(deviceId, pool)` -> `Promise<{finding: {id, rule_id, finding_type, severity, detail}, cves: {advisory_id, cve_id, cvss_score, kev_listed, advisory_url}[]}[]>` — device-level join of open exposure-widening rule findings with open `patch_now` CVE assessments (both excluding acknowledged/dismissed).
`countDevicesWithExposureCorrelation(pool)` -> `Promise<number>` — fleet-wide count of devices with ≥1 correlation.

## lib/engines/reachabilityMatrix.js

`computeZoneReachability(rules)` -> `{zones: string[], matrix: Object<string, Object<string, {verdict: 'allow'|'deny'|'unspecified', ruleName: string|null}>>, hasZoneData: boolean}` (pure) — single-device zone×zone reachability matrix via first-matching-enabled-rule-wins walk in `sequence_number` order.

## lib/engines/objectResolver.js

Added 2026-08-02, for `app/api/devices/[id]/access-path`'s per-device "Access Path Query" tool
(`components/analysis/AccessPathTab.js`) — resolves `firewall_rules` address/service field entries
(almost always OBJECT NAMES, e.g. `"LAN-subnet"`) to real IP ranges/ports via a device's
`network_objects` rows, recursively expanding `address_group`/`service_group` membership
(cycle-guarded). Nothing else in this codebase resolves object NAMES — `ruleAnalysis.js`'s
`fieldCovers`/`fieldEquals` only compare address-list values as strings/sets. Pure, no DB access —
caller loads a device's `firewall_rules` + `network_objects` once and passes both in.

`resolveAddressField(fieldValues, addressObjectsByName)` -> `{ranges: {start,end}[], unresolvedFqdns: string[], unresolvedNames: string[], isAny: boolean}` — literal IP/CIDR/range first, else object lookup + recursive group expansion; an FQDN value or an unmatched name never silently becomes a non-match.
`resolveServiceField(fieldValues, serviceObjectsByName)` -> `{protocols: {proto, portStart:number|null, portEnd:number|null}[], unresolvedNames: string[], isAny: boolean}` — ⛔ object-name lookup MUST come first, literal-parse fallback second (opposite order from `resolveAddressField`) — a bare object name like `"HTTPS"` is shape-indistinguishable from a bare protocol keyword like `"icmp"`; parsing the raw entry first would silently misread the object name as a protocol literal.
`matchesAddress(resolved, queryIpUint32)` / `matchesService(resolved, queryProto?, queryPort?)` -> `'match'|'no-match'|'unresolved'` — tri-state; an unresolved object is never coerced to `'no-match'`.
`groupExpansionBlock(obj, visited, depth)` -> `null|'cycle'|'depth'|'not_enumerated'` (v2.226.0) / `groupUnresolvedLabel(name, block)` -> `string|null` / `MAX_GROUP_DEPTH` (50) — ⛔ **the group branch had THREE exits and flagged NONE, so a definitive exclusion was built from an object nobody read.** A true CYCLE still returns no caveat (its members were already accumulated on the first visit, so nothing is lost — the only case the original in-code comment justified); `depth` and `not_enumerated` now push `unresolvedNames`. ⛔ **An EMPTY `members` array counts as `not_enumerated` too**, because all six parsers build a group row with an array either way, so `[]` arrives meaning both "enumerated empty" and "never read" — the safe side is the one `exposure.js` names. ⛔ Reproduced before the fix: Access Path returning `verdict: deny, hasCaveat: false` for traffic a rule permits; `/applications` flipping a violation to `unspecified` with `unverified: false`; `applicationRetire`'s "only this application claims it" property defeated with zero taints. Live cost of the fix: **2 empty address groups on the fleet, 0 referencing rules**. Shared by both the address and the service branch so they cannot diverge. `tests/objectGroupResolution.test.js` (13 cases, 7 mutations verified).
`queryAccessPath(rules, objects, {srcIp, dstIp, protocol?, port?})` -> `{verdict, matchedRule, hasCaveat, walk}` — walks enabled rules in `sequence_number` order; the FIRST rule not definitively excluded (none of src/dst/service resolved `'no-match'`) decides — including a rule whose match involved an `'unresolved'` object, which still wins but sets `hasCaveat:true` rather than being skipped past. No rule decides -> `verdict:'unspecified'`, NEVER `'deny'` — no default/implicit-policy data exists anywhere in this codebase. `walk` includes every excluded rule that was still partially relevant (at least one dimension not `'no-match'`), for audit transparency.

Deliberately single-device, config-only — was true unconditionally until `topology.js` (below,
added 2026-08-02) added a cross-device layer ON TOP of this file, reusing `queryAccessPath()`
UNCHANGED per hop; `objectResolver.js` itself still never touches more than one device's data.
Sangfor's `getObjects()` is a stub (always empty) — on Sangfor devices only literal IP/port values
typed directly into a rule can ever resolve; the API route surfaces this as an explicit `note`, not
a silently-wrong verdict.

## lib/engines/topology.js

Added 2026-08-02, for `app/api/topology/path-query`'s fleet-wide "Path Query" tool
(`components/topology/PathQueryTab.js`) — Phase 1 of a multi-hop, cross-device path simulator
(Tufin/AlgoSec-style). Adds ONE layer on top of `objectResolver.js`'s already-shipped, UNCHANGED
`queryAccessPath()`: infers which devices are adjacent (shared subnet), applies NAT translation
between hops, and crosses devices via longest-prefix-match routing. Pure functions except the API
route itself, which owns all DB querying (`fleetData` is fully pre-loaded, same "load everything up
front" convention as `objectResolver.js`).

`buildAdjacencyGraph(interfacesByDevice)` -> `Map<string, {deviceId,interfaceName}[]>` keyed by
`` `${deviceId}::${interfaceName}` `` — two DIFFERENT devices' interfaces whose `device_interfaces.ip_address`
ranges overlap (via `cidrUtils.rangeOverlaps`) are adjacent; O(n²) over total fleet interface count
(accepted, same precedent as `ruleAnalysis.js`'s O(n²) shadow analysis — interface counts are orders
of magnitude smaller than rule counts).
`buildFleetTopologyGraph(devices, interfacesByDevice, vpnTunnelsByDevice?)` -> `{nodes: {id,name,vendor,hasInterfaceData}[], edges: {sourceDeviceId,sourceInterface,targetDeviceId,targetInterface,type:'subnet'|'vpn',tunnelName?,status?}[]}`
(added 2026-08-02, for `components/topology/FleetMap.js`'s visual diagram; `vpnTunnelsByDevice` param
added 2026-08-03) — reuses `buildAdjacencyGraph()` internally for `type:'subnet'` edges, deduping its
bidirectional entries into one edge per device PAIR (dedupe key qualified by edge type, so a subnet
edge and a VPN edge for the same pair coexist rather than colliding); every active device becomes a
node EVEN with zero `device_interfaces` rows (`hasInterfaceData:false`), so the map stays honest about
fleet coverage gaps instead of silently omitting uncollected devices.
`buildVpnEdges(deviceList, vpnTunnelsByDevice, ifacesByDevice, seenPairs)` -> `{type:'vpn', ...}[]`
(added 2026-08-03) — a SECOND, independent adjacency signal: branch firewalls often reach the fleet
over unnumbered IPsec tunnel interfaces (`ip: 0.0.0.0` — confirmed live on several Fortinet devices),
invisible to `buildAdjacencyGraph()`'s subnet-overlap check. Cross-references each device's
`vpn_ipsec_tunnels.peer` (already collected fleet-wide by the pre-existing `getVpnTunnels()` adapter
capability, no new collection added) against every OTHER device's `device_interfaces.ip_address`
(stripped of `/prefix`) for an EXACT match — a peer gateway IP must equal a specific address, not
just fall in a shared range. Skips `status !== 'up'` tunnels (down/unknown isn't live connectivity)
and unparseable/`'0.0.0.0'` peers (a real, recurring dialup/unassigned-gateway placeholder value).
**Deliberately visual-only** — NOT wired into `simulateMultiHopPath()`'s adjacency graph; a tunnel's
peer IP alone doesn't say what's routable through it (would need per-tunnel selector subnets).
`resolveRoute(routes, destIpUint32)` -> `{nextHopIp:string|null, interfaceName}|null` — longest-prefix-match
against one device's `device_routes`; `nextHopIp:null` means directly-connected (path ends here,
successfully) — callers MUST distinguish this from "no route at all" (`null` return).
`applyNat(natRules, addressObjectsByName, srcIp, dstIp)` -> `{srcIp, dstIp, natApplied, natRuleName, natUnresolved}`
— reuses `objectResolver.resolveAddressField`/`matchesAddress` UNCHANGED against `nat_rules`' `original_*`
fields (same JSONB-array-of-object-names shape as `firewall_rules`); translates via the first literal
`/32` found in `translated_*`, flags `natUnresolved` rather than guessing when a matched rule has no
usable literal.
`simulateMultiHopPath(fleetData, {srcIp, dstIp, protocol?, port?})` -> `{finalVerdict, hops, note?}`
— finds the entry device by source-IP-in-interface-subnet match (no match -> `unspecified`, never
guessed), then loops (capped at `MAX_HOPS = 25`, defensive against a routing loop between
misconfigured devices) calling `queryAccessPath()` per device, applying NAT, resolving the route,
and crossing the adjacency graph — stopping on a `deny`, a dead-end route, the fleet boundary
(egress subnet not shared with any known device), or the hop cap, each with an explanatory `note`.
Never silently upgrades a trailing/unresolved path to a confident verdict.

**Vendor scope**: `getInterfaces()`/`getRoutingTable()`/`getNatRules()` (optional adapter methods,
see `lib/adapters/interface.js`) are implemented by `paloalto` (BOTH SSH and API transport, as of
2026-08-03) and `fortinet`'s SSH transport only — Fortinet's API transport and the other 4 vendors
are not yet wired (no live device to verify against, for any of them). Fortinet's `getNatRules()`
(added 2026-08-02, live-verified against TSR-TL — see `cliParser.parseFortinetNatRulesOutput()`)
derives NAT from `show firewall policy`/`vip`/`ippool` rather than a separate rulebase: destination
NAT resolves cleanly via VIP objects (they bind to a real physical `extintf`); source NAT
(`set nat enable`) resolves to the egress interface's own IP ONLY when `dstintf` names a real
interface — an SD-WAN virtual interface (e.g. `"virtual-wan-link"`, the common case on live
policies) has no IP of its own, so that case reports `translatedSrcAddresses: null`
(`natUnresolved`), never a guessed WAN link. A device pair not covered by either vendor's
collection simply won't chain together in the adjacency graph — the query still returns a result,
just possibly ending earlier ("path continues beyond SecVault's managed fleet") than the real
network topology.

## lib/engines/ruleAnalysis.js

`analyzeRules(rules, options)` -> `Promise<{rule_id, finding_type, severity, detail, affected_rule_ids, remediation}[]>` (async, pure — yields to event loop every 25 outer-loop iterations) — Phase 5 engine: 12 finding types (`any_any, overly_permissive, external_exposure, risky_service, unused, log_disabled, expiring_soon, shadow, redundant, correlation, generalization, reorder_candidate`); pairwise checks skipped above `maxRulesForShadow` (default 1000).
`runAnalysisForDevice(deviceId, pool)` -> `Promise<{findings: number, byType: Object<string, number>}>` — loads rules+options+zone roles, analyzes, DELETE+reinsert `rule_analysis_results` under `pg_advisory_xact_lock`, snapshots `device_risk_history`.
`runAnalysisForAllDevices(pool)` -> `Promise<{devices: number, totalFindings: number, errors: {device_id, error}[]}>` — runs analysis for every active device; per-device failure isolated.
`DEFAULT_RISKY_PORTS` -> `object[]` — default risky-service definitions (telnet/ftp/rdp/smb/etc.).
`DEFAULT_OPTIONS` -> `object` — `{unusedDays, expiryWindowDays, riskyPorts, maxRulesForShadow, zoneRoles}`.

## lib/engines/ruleRelationships.js

`clusterRelationshipFindings(findings)` -> `{ruleIds: string[], findings: object[], worstSeverity: string}[]` (pure) — union-find clustering of `shadow|redundant|correlation|generalization|reorder_candidate` findings into connected rule-relationship groups; sorted worst-severity-first then by size.
`SEVERITY_RANK` -> `object` — `{critical:0, high:1, medium:2, info:3}`.

## lib/engines/zoneClassification.js

`VALID_ROLES` -> `Set` — `{'internal','external','dmz'}`.
`normalizeZoneName(zoneName)` -> `string` — trim+lowercase.
`getZoneRoleMap(deviceId, pool)` -> `Promise<Record<string, 'internal'|'external'|'dmz'>>` — per-device zone→role lookup map from `zone_classifications`.
`getDeviceZones(deviceId, pool)` -> `Promise<{zone_name, role}[]>` — every distinct real zone name seen in a device's `firewall_rules`, left-joined against classification; `[]` on failure (never throws).
`setZoneRole(deviceId, zoneName, role, pool)` -> `Promise<void>` — upserts one zone's role for one device; throws on invalid role/empty name.
`clearZoneRole(deviceId, zoneName, pool)` -> `Promise<void>` — deletes a zone's classification row (reverts to unclassified).

## lib/engines/versionComparator.js

`parseVersion(vendor, versionString)` -> `number[]` — dispatches to per-vendor tuple parser (forcepoint/fortinet/paloalto/cisco_asa/checkpoint/sangfor); unknown vendor falls back to plain dot-split.
`compareVersions(tupleA, tupleB)` -> `-1|0|1` — tuple-wise comparison, pads shorter with trailing zeros.
`isInRange(vendor, deviceTuple, rangeMin, rangeMax, maxExclusive?, safeCheckpoints?)` -> `boolean` — range membership test; checks named per-hotfix-train `safeCheckpoints` first (via `isSafeOnMatchingTrain`), then min/max bounds.
(internal, not exported: `parseForcepointVersion` (also the generic dot-split fallback + empty-segment filter), `parseFortinetVersion`, `parsePanosVersion`, `parseCiscoAsaVersion`, `parseCheckpointVersion`, `VENDOR_PARSERS` dispatch table, `isSafeOnMatchingTrain(deviceTuple, checkpointTuple)` -> `boolean`.)

---

## lib/adapters/interface.js

`FirewallAdapter` (abstract base class) — constructor({device, pool}); defines the adapter contract: `testConnectivity()` -> `{ok, latency_ms, message}`, `getVersion()` -> `{version_string, version_tuple, build, model}`, `getRules()` -> `NormalizedRule[]`, `getConfig()` -> `{raw, parsed}`, optional `getObjects()` -> `{addresses, addressGroups, services, serviceGroups}`, optional `getSnmpMetrics()` -> `{cpuPercent, memoryPercent, sessionCount, uptimeSeconds, raw, lowConfidence?, targetHost}`, optional `getPerformanceMetrics()` -> the SAME shape as `getSnmpMetrics()` but read over the device's EXISTING management transport (added 2026-08-04, v2.50.0 — paloalto both transports + fortinet SSH). Preferred over `getSnmpMetrics()` by `services/engine-worker.js`'s `snmp-poll` job, which for this method polls every ACTIVE device (no `snmp_enabled` opt-in, no separate `snmp` credential). Same `snmp_metric_snapshots` table, so `lowConfidence` still applies — it is a TRANSPORT change, not a new metric source, optional `getInterfaces()` -> `{interfaces: {name,ipAddress,zone,vdom,enabled}[]}`, optional `getRoutingTable()` -> `{routes: {destinationCidr,nextHopIp,interfaceName,protocol,metric,vdom}[]}`, optional `getNatRules()` -> `{rules: {sequenceNumber,enabled,natType,original*Addresses,translated*Addresses}[]}` (added 2026-08-02, for `lib/engines/topology.js` — paloalto/fortinet SSH transport only as of Phase 1; both implement it, see `topology.js`'s own entry for Fortinet's per-policy-derived NAT shape) — every concrete adapter extends this. [SENSITIVE]

## lib/adapters/index.js

`getAdapter(device, pool)` -> `FirewallAdapter instance` — resolves vendor+mgmt_method to a concrete adapter class via `ADAPTERS`/`DEFAULT_METHOD` tables. [SENSITIVE]
`collectAndStore(device, pool)` -> `Promise<{version, rulesCount, configCollected, configChanged, analysisFindings, complianceFindings, objectsCollected?, objectFindings?, interfacesCollected?, routesCollected?, natRulesCollected?, errors[]}>` — full per-device collect pipeline: version/rules/config persistence + Phase 5 rule analysis + Phase 6 diff/backup + Phase 7 compliance audit + optional object-catalog/usage analysis + optional topology data (interfaces/routes/NAT, added 2026-08-02 — each of the 3 checked/stored independently, one failing never blocks the others), each step isolated in try/catch. [SENSITIVE]
`storeDeviceInterfaces(deviceId, interfaces, pool)` / `storeDeviceRoutes(deviceId, routes, pool)` / `storeNatRules(deviceId, rules, pool)` (internal, not exported) -> DELETE+reinsert per device in one transaction, same pattern as `lib/engines/objectUsage.js`'s `storeObjects()`.
`SUPPORTED_VENDORS` (const array) — `Object.keys(ADAPTERS)`, the 6 canonical vendor slugs.

## lib/adapters/credentials.js

`parseApiCredential(plaintext, vendorLabel?)` -> `{apiKey, username, password}` — parses the `rest_api`/`smc_api`-style stored credential JSON (or legacy bare token string); throws secret-free errors on unusable input. [SENSITIVE]

## lib/adapters/sshClient.js

`runCommands(conn, commands, options?)` -> `Promise<Array<{command, output}>>` — opens one ssh2 shell session, runs commands expect-style against a prompt regex, handles --More-- pagination, enable-mode login; FROZEN CONTRACT for Cisco ASA/Sangfor. [SENSITIVE]
`parseJsonCredential(plaintext)` -> `{username, password, enable_password?}` — parses a stored SSH credential JSON string. [SENSITIVE]

## lib/adapters/snmpCredential.js

`parseSnmpCredential(plaintext)` -> `{version:'v1'|'v2c', community} | {version:'v3', username, authProtocol, authPassword, privProtocol, privPassword}` — parses the stored `snmp` credential_type JSON, validates v3 auth/priv consistency. [SENSITIVE]
`VALID_AUTH_PROTOCOLS` (const array) — `['MD5','SHA']`.
`VALID_PRIV_PROTOCOLS` (const array) — `['DES','AES']`.

## lib/adapters/forcepoint/index.js

`ForcepointAdapter` (class extends FirewallAdapter) — SMC-only adapter (never SSHes to engines). Methods: `_getConn()` (adds `domain` from `devices.smc_domain`), `_withSession(fn)` (acquires the SHARED per-SMC session via smcSessionRegistry, releases in `finally`), `testConnectivity()` (v2.245.0: logs in, reads one element, logs out — it previously called the UNAUTHENTICATED `GET /api`, so a wrong key reported "Connected"), `_resolveEngine(session)` (strict name-match, throws on ambiguity, and names a truncated/partly-refused listing so it cannot read as "wrong device name"), `getVersion()`, `getRules()` (⛔ **rebuilt v2.246.0** — collects all FOUR documented families (IPv4/IPv6 access + IPv4/IPv6 NAT) by following the policy element's own links, fetching each rule body with bounded concurrency, plus the template policy's rules when one is set; ⛔ **REFUSES to store an incomplete or order-uncertain ruleset** rather than letting the analysis read a short one as complete; never returns [] on failure), `getConfig()` (redacts via `parser.redactEngineElement`; `admin_user` resolved from the entry-point list and reported UNKNOWN rather than zero when absent or refused), `getObjects()` (server-wide network/service catalog, capped, degrades per-category), `getSnmpMetrics()` (DELIBERATE exception — polls `device.snmp_host` directly via UDP SNMP, required field for this vendor, always `lowConfidence:true`). [SENSITIVE]

## lib/adapters/forcepoint/smc.js

⛔ **REWRITTEN v2.245.0.** The old surface (`smcRequest`, `getApiInfo`, `getPolicy`,
`getNetworkElements`, `getServiceElements`, `getAdministrators`) is GONE: it sent an
`SMC-API-KEY` header the API does not have, to `/api/elements/<type>` paths it does not serve.
`SmcError` (class) — carries `{category, status, rel, missing}` so callers branch on a key, not a sentence.
`discoverApi(conn)` -> `Promise<{version, offeredVersions, entryPoints}>` — `GET /api` then `GET /<ver>/api`. Both UNAUTHENTICATED, which is why neither proves a credential works.
`login(conn)` -> `Promise<session>` — `POST /<ver>/login` with `{authenticationkey, domain}`; captures the session cookie. ⛔ A 200 that sets NO cookie is refused — it is not a session. Never retried. [SENSITIVE]
`logout(session)` -> `Promise<{ok, status}>` — `PUT /<ver>/logout`. Never throws; a failed logout must not mask the collection's real result.
`smcGet(session, href, {rel, allow403})` -> `Promise<object>` — the only verb used after logon. Bounded retry on 429/503, ONE re-login per request on 401 (bounded per session), named 403.
`fetchList(session, href, {rel, cap, allow403})` -> `Promise<{items, forbidden, capped, partial, partialReasons}>` — reads the documented `{"result":[...]}` envelope. ⛔ An unrecognised paging/truncation field marks the result PARTIAL and logs the field NAME rather than assuming completeness.
`getElement(session, href, {rel, allow403})` -> `Promise<object|null>` — single element; `null` only for a recorded 403.
`getEngines(session, {cap})` -> `Promise<{engines, absentTypes, partial, partialReasons, skipped}>` — enumerates `ENGINE_RELS` ∩ the server's published entry points. ⛔ A 403 on one type is skipped and recorded; EVERY type refused THROWS rather than returning [].
`linkRel(element, rel)` -> `string|null` — reads a rel from an ELEMENT's own `link` array (rule collections hang off the policy element, not off the server-wide entry points).
`getRuleCollection(session, policyElement, familyDef, {cap})` -> `Promise<{entries, partialReasons, absent}>` — one rule family: the stub list, then every rule body with bounded concurrency. ⛔ An ABSENT link is `absent:true` with NO partial reason (nothing to read is a measurement); a 403 or a cap IS `missing:*`.
`getPolicyRuleCollections(session, policyElement, {cap})` -> `Promise<{collections, policyHref, hasTemplate}>` — all four families off the policy, plus all four off its `template` policy when it has one.
`MAX_RULES_PER_FAMILY` (2000) — every rule needs its own GET, so this is the one place the request count is unbounded by the data.
`probeAuthorizedRead(session)` -> `Promise<{ok, via, matched}|{ok:false, reason, message}>` — the authorised read Test Connectivity depends on: a `host` lookup filtered to an improbable term, so a 200 proves authentication AND authorisation without serialising the estate.
`mapWithConcurrency(items, fn, limit?)` -> `Promise<any[]>` — order-preserving, at most `limit` in flight (default 4, `SMC_MAX_CONCURRENCY`).
`logElementShape(label, element)` / `resetShapeLogForTests()` — one-shot `[SMC shape]` log of field NAMES only. ⛔ Never values: the old `[SMC Debug]` log wrote the whole unredacted engine element to disk.
`resolveConcurrency()`, `resolveTimeoutMs()`, `ENGINE_RELS`, `MAX_ENGINES`, `MAX_ATTEMPTS`, `MAX_RELOGINS_PER_SESSION`, `DEFAULT_MAX_CONCURRENCY`, `DEFAULT_REQUEST_TIMEOUT_MS`, `PROBE_FILTER`.

## lib/adapters/forcepoint/smcProtocol.js

PURE protocol decisions — no network, no pool, node builtins only. Every endpoint fact is quoted from the official 7.4 guide or Forcepoint's Python client in the file header.
`pickApiVersion(apiRoot, {verified?})` -> `{ok, version, href, offered}` | `{ok:false, reason, offered, message}` — five outcomes; `unsupported_newer` and `unsupported_older` carry OPPOSITE remedies, and "unreadable" is distinct from "none offered".
`parseEntryPoints(versionRoot)` -> `{ok, entryPoints: Map}` — rel → href; first duplicate wins so a destination never depends on array order.
`resolveEntryPoint(entryPoints, rel)` -> `{ok, href}` | `{ok:false, missing, message}` — never `undefined`, which would be concatenated into a URL as the text "undefined".
`rebuildUrl(href, {smcHost, smcPort, scheme?})` -> `{ok, url, rewritten, originalHost}` — ⛔ keeps only path+query and rebuilds from the CONFIGURED host. Both a NAT fix and a credential boundary; also neutralises a protocol-relative `//other.host` href.
`isRetryableStatus(status, method?)` / `backoffDelayMs(attempt, opts?)` / `parseRetryAfter(header, now?)` — GET-only on 429/503; an unreadable Retry-After is `null`, never 0.
`buildLoginBody({apiKey, domain})` -> `{body, domainUsed, domainConfigured}` — ⛔ the `domain` key is ALWAYS sent (matching Forcepoint's client) but a blank is FLAGGED, never silently applied.
`describeDomain({domainUsed, domainConfigured})` -> `string` — the sentence that stops a blank domain rendering as a bare "Connected".
`extractSessionCookies(setCookieHeaders)` -> `string|null` — all cookies the server set, per the guide's own instruction.
`classifyFailure({err, status, phase})` -> `{category, message}` — the five operator-facing messages. ⛔ `phase` decides 401: at login it is a rejected key, mid-session it is an expired session, and conflating them sends the operator to rotate a working credential.
`scrubSecret(text, secret)` -> `string` — belt-and-braces key removal from anything that leaves the adapter; short secrets left alone rather than corrupting unrelated text.
`VERIFIED_API_VERSIONS` (`['7.3','7.4']`), `DEFAULT_DOMAIN`, `WRITE_METHODS`, `FAILURE`, `FAILURE_MESSAGE`, `RETRYABLE_STATUSES`, `MIN_SCRUBBABLE_SECRET`, `compareVersions`.

## lib/adapters/forcepoint/smcSessionRegistry.js

⛔ ONE session per SMC, shared by every engine behind it, REFERENCE-COUNTED.
`acquire(conn)` -> `Promise<{session, release}>` — logs in only if no live session exists; concurrent first-use awaits one in-flight login rather than duplicating it. `release()` is idempotent and logs out only when the LAST lease goes.
`withSession(conn, fn)` -> `Promise<any>` — runs `fn` with the shared session and releases in a `finally`, so a thrown collection still logs out.
`sessionKeyFor(conn)` -> `string` — `host:port:domain:<sha256 prefix>`. ⛔ Never the API key itself; a registry key reaches logs and error messages.
`closeAll()`, `activeSessionCount()`, `leaseCountFor(conn)` — shutdown and test support.

## lib/engines/ruleCollectionCompleteness.js

PURE. ONE definition of "was this ruleset collected completely", shared by the write path (`lib/adapters/index.js`) and by every consumer that would otherwise conclude something from a short rulebase.
`normaliseRulesResult(result)` -> `{rules, partial, partialReasons, skipped, declared}` — accepts the legacy `NormalizedRule[]` AND the declaring form `{rules, partial, partialReasons, skipped}`. ⛔ **A BARE ARRAY MEANS COMPLETE**, and that is a decision with a reason: five adapters still return one and for them the array genuinely IS the complete answer (each collects the whole rulebase or THROWS). Reading it as "not measured" would leave every Sangfor/Cisco ASA/Check Point/Palo Alto ruleset permanently unconcluded. ⛔ An unreadable shape THROWS rather than degrading to `[]`. ⛔ **The REASONS decide, not the boolean** — `partial:false` with reasons is partial, because the safe reading of a self-contradiction is the one that withholds a conclusion.
`storedCompleteness(normalised)` -> `{partial, reason, skipped}` — what gets written to `devices`. Reason capped at 500 chars.
`allowsAbsenceClaim(partial)` -> `boolean` — ⛔ ONLY an explicit `false`. `null` (never measured) BLOCKS: not-measured is not permission to conclude.
`describeCompleteness({partial, reason, skipped})` -> `string|null` — the operator sentence; distinguishes partial from never-collected, and says nothing at all when complete.
`COMPLETENESS_CLAIM` — "Complete is never inferred from the absence of an error." `PARTIAL_STATE` — the tri-state.

⛔ **THE THREE CONSUMERS THAT READ IT**, and what each would otherwise get wrong:
· `ruleChangeRequests.verifyRequestsForDevice` — decides a rule was REMOVED by its ABSENCE. A partial pull makes a removal `unverifiable` (self-clearing); `still_present` survives, because finding the rule proves it is there whatever else was missed.
· `configAuditor` — `rule_scan`, `rule_property` and `ruleset_property` all return `na` on a partial ruleset. `na` not `warning`: an incomplete collection is SecVault's limitation, so it leaves the denominator rather than scoring against the customer. The completeness read FAILS CLOSED.
· `workQueueData.gatherRuleCleanup` — grades the item `unmeasured` (→ `verify` band) when the ruleset is stale OR incomplete, and says which.

## lib/adapters/forcepoint/smcRuleModel.js

PURE. The SMC rule model: which families exist, how a match field is shaped, how a section is told from a rule, and how a ruleset is assembled in evaluation order with its completeness recorded. Every fact is quoted from the 7.4 guide or Forcepoint's own client in the file header.
`RULE_FAMILIES` — the four documented policy links and their per-rule element types: `fw_ipv4_access_rules`/`fw_ipv6_access_rules`/`fw_ipv4_nat_rules`/`fw_ipv6_nat_rules`.
`matchField(value, listKey)` -> `{state, refs}` — ⛔ FOUR outcomes: `any` (`{any:true}`), `none` (`{none:true}`), `list` (`{src|dst|service:[...]}`), `unknown`. `none` and `unknown` are OPPOSITE facts (a rule that can never fire vs a rule we could not read) and were previously both `[]`.
`normaliseAction(value)` -> `{verb, verbs, readable}` — ⛔ accepts the LIST form (`{action:["allow"]}`), which is what API 6.6+ and therefore 7.3/7.4 send, as well as the legacy string. The first verb is the action; the rest are modifiers.
`isRuleSection(body)` -> `boolean` — a body with neither `sources` nor `destinations`. ⛔ There is no type discriminator for a section; this heuristic is Forcepoint's own.
`natSummary(body)` -> `{present, kinds}` — NAT lives inside `options`, beside the log settings; `NAT_KEYS` are `dynamic_src_nat`/`static_src_nat`/`static_dst_nat`.
`assembleRuleset(collections, {policyHref, hasTemplate})` -> `{rules, sections, skipped, partial, partialReasons, missing, orderUnknown}` — evaluation order is the server's list order; template rules come first and are labelled `inherited` with their source policy; duplicates across the policy/template fetch collapse on `(parent_policy, tag)`.
`INCOMPLETENESS` — ⛔ `missing` (a rule that exists could not be read) and `order_unknown` (all rules read, sequence uncertain) are separate verdicts and are never summed.

## lib/adapters/forcepoint/parser.js

`parseEngineVersion(engineElement)` -> `{version_string, version_tuple, model}` — checks `software_version`/`version`/`engine_version`/`dynamic_package` candidates in that preference order.
`parseRuleRecords(records, networkElements, serviceElements)` -> `{rules: NormalizedRule[], fieldGaps: string[]}` — normalises already-fetched rule BODIES. ⛔ Throws when handed anything that is not an array (a failed read, not an empty rulebase). Replaces `parsePolicy()`, whose inline-array contract the SMC API never had. `fieldGaps` reports rules that were READ but could not be understood (unreadable action or match field on an ACCESS rule), which the caller treats as `missing`.
`parseConfig(engineElement)` -> `{raw, parsed}` — wraps an ALREADY-REDACTED engine element; caller must redact first.
`findEngineByIdentity(engines, device)` -> `object|null` — strict case-insensitive name match, never falls back to positional pick.
`describeEngineCandidates(engines, limit?)` -> `string` — human-readable candidate list for error messages.
`redactEngineElement(value, depth?)` -> `any` — recursive secret-key redaction (`SECRET_KEY_PATTERN` incl. phash/pre-shared/keytab), fail-closed, bounded depth 12. [SENSITIVE]
`parseAddressObjects(networkElements)` -> `{addresses, addressGroups}` — classifies host/network/address_range/group elements.
`parseServiceObjectCatalog(serviceElements)` -> `{services, serviceGroups}` — classifies tcp/udp/icmp service elements and groups.
`mapAction(rawAction)` -> `string|null` — SMC action vocabulary → NormalizedRule action.
`isSecretKey(key)` -> `boolean` — tests a key against `SECRET_KEY_PATTERN`. [SENSITIVE]
`classifyNetworkElement(el)` -> `'group'|'host'|'network'|'address_range'|'other'` — explicit `type` field wins, falls back to shape inference.
`classifyServiceElement(el)` -> `'group'|'service'` — same explicit-type-first pattern.

## lib/adapters/fortinet/index.js

`FortinetAdapter, FortinetSshAdapter` (re-exported; SSH class defined in `./ssh.js`)
`FortinetAdapter` (class extends FirewallAdapter) — FortiOS REST transport, token or session (username/password) auth. Methods: `_getConn()`, `_withSession(fn)` (session login/logout lifecycle), `testConnectivity()`, `getVersion()`, `_discoverVdoms(conn)` -> `string[]|null`, `_getRulesForVdom(conn, vdom, sequenceStart, prefixRuleName)`, `getRules()` (multi-VDOM aware, throws whole on one VDOM's failure), `getConfig()` (11 config sections incl. ntp/dns/log_syslogd/password_policy/fortiguard/autoupdate_schedule, redacts raw backup text), `getVpnSessionSummary()` (VDOM-aware SSL-VPN session count), `getObjects()` (address/addrgrp/service/servicegroup per VDOM, `_collectObjectCategory`), `getSnmpMetrics()` (4 scalar OIDs, `lowConfidence:false`). [SENSITIVE]
`restAddressToNamedAddress(entry)` -> `{name, type?, value}|null` — module-level helper, maps FortiOS cmdb address entry to getObjects() contract.
`restGroupToNamedGroup(entry)` -> `{name, members}|null` — maps addrgrp/servicegroup entry, tolerates bare-object `member`.
`restServiceToNamedService(entry)` -> `{name, value}|null` — maps custom service entry to e.g. `"tcp/443"`.

## lib/adapters/fortinet/api.js

`fortiRequest(conn, path, {rawText?, method?, formBody?, vdom?})` -> `Promise<object|string>` — authenticated FortiOS REST request (token or session cookie+CSRF), redirect-to-login detection. [SENSITIVE]
`loginSession(conn)` -> `Promise<{cookieHeader, csrfToken}>` — POST /logincheck, success determined by presence of real ccsrftoken cookie, not HTTP status. [SENSITIVE]
`logoutSession(conn)` -> `Promise<void>` — POST /logout, closes admin session.
`getSystemStatus(conn)` -> `Promise<object>` — GET /monitor/system/status.
`getFirmware(conn)` -> `Promise<object>` — GET /monitor/system/firmware.
`getPolicyStats(conn, vdom?)` -> `Promise<object>` — GET /monitor/firewall/policy (hit counts, per-VDOM).
`getConfigBackup(conn)` -> `Promise<string>` — GET /monitor/system/config/backup?scope=global (raw text, unredacted). [SENSITIVE]
`getVdoms(conn)` -> `Promise<object>` — GET /cmdb/system/vdom.
`getFirewallPolicies(conn, vdom?)` -> `Promise<object>` — GET /cmdb/firewall/policy.
`getFirewallAddresses(conn, vdom?)` -> `Promise<object>` — GET /cmdb/firewall/address.
`getFirewallAddrgrp(conn, vdom?)` -> `Promise<object>` — GET /cmdb/firewall/addrgrp.
`getFirewallServiceCustom(conn, vdom?)` -> `Promise<object>` — GET /cmdb/firewall.service/custom.
`getFirewallServiceGroup(conn, vdom?)` -> `Promise<object>` — GET /cmdb/firewall.service/group.
`getSystemGlobal(conn)` -> `Promise<object>` — GET /cmdb/system/global.
`getInterfaces(conn)` -> `Promise<object>` — GET /cmdb/system/interface.
`getSslVpnSettings(conn)` -> `Promise<object>` — GET /cmdb/vpn.ssl/settings.
`getSslVpnMonitor(conn, vdom?)` -> `Promise<object>` — GET /monitor/vpn/ssl (active session list).
`getSnmpSysinfo(conn)` -> `Promise<object>` — GET /cmdb/system/snmp/sysinfo.
`getAdmins(conn)` -> `Promise<object>` — GET /cmdb/system/admin. [SENSITIVE]
`getNtp(conn)` -> `Promise<object>` — GET /cmdb/system/ntp.
`getDns(conn)` -> `Promise<object>` — GET /cmdb/system/dns.
`getLogSyslogdSetting(conn)` -> `Promise<object>` — GET /cmdb/log/syslogd/setting.
`getPasswordPolicy(conn)` -> `Promise<object>` — GET /cmdb/system/password-policy.
`getFortiguard(conn)` -> `Promise<object>` — GET /cmdb/system/fortiguard.
`getAutoupdateSchedule(conn)` -> `Promise<object>` — GET /cmdb/system/autoupdate/schedule.
`withVdom(path, vdom)` -> `string` — appends `?vdom=`/`&vdom=`.
`extractCsrfToken(cookies)` -> `string|null` — finds/unquotes `ccsrftoken*` cookie. [SENSITIVE]
`parseSetCookies(response)` -> `Map<name,value>` — parses Set-Cookie headers.

## lib/adapters/fortinet/parser.js

`parseVersionInfo(firmwareBody, statusBody)` -> `{version_string, version_tuple, build, model, serial, hostname}` — merges firmware+status monitor responses.
`parsePolicies(policies, statsResults, {vdom?, prefixRuleName?, sequenceStart?})` -> `NormalizedRule[]` — maps cmdb policy array + hit-count stats to NormalizedRule.
`parseVdomNames(body)` -> `string[]|null` — extracts VDOM names from cmdb/system/vdom body; null means "assume single implicit VDOM".
`redactSecretFields(value, depth?)` -> `any` — recursive secret-key blanking for `parsed` config object, fail-closed. [SENSITIVE]
`buildHitCountIndex(statsResults)` -> `Map<policyid,{hit_count,bytes}>`.
`extractResults(body)` -> `any` — unwraps cmdb `{results: ...}` envelope.
`mapAction(rawAction)` -> `string|null` — FortiOS action → NormalizedRule action.
`mapLogTraffic(logtraffic)` -> `boolean` — `logtraffic` field → `log_enabled`.
`namesOf(field)` -> `string[]` — extracts names from FortiOS reference-array fields.
`withVdomRaw(rule, vdom)` -> `object` — attaches vdom tag to raw_rule.

## lib/adapters/fortinet/cliParser.js

`parseConfigTree(text)` -> `object (root Node)` — tokenizes/parses FortiOS `config/edit/set/end/next` grammar into a tree.
`findBlock(tree, path)` -> `Node|null` — top-level-only block lookup.
`findBlockDeep(tree, path)` -> `Node|null` — first deep match of a `config <path>` block anywhere in the tree.
`findBlocksDeep(tree, path)` -> `Node[]` — every deep match (VDOM-mode duplicates).
`flattenSettings(node)` -> `{key: string|string[]}` — unwraps a node's `set` tokens.
`flattenEntries(node)` -> `Array<{name, ...settings}>` — mirrors cmdb table-endpoint shape.
`parseSystemStatus(text)` -> `{version_string, build, model, serial, hostname, vdom_mode}` — parses `get system status` CLI output.
`isMultiVdom(statusInfo)` -> `boolean` — true when `vdom_mode !== 'disable'`.
`countActiveVpnSessions(text)` -> `number|null` — counts rows under "SSL[-]VPN Login Users:" header (fixed 2026-07-23 to tolerate the real hyphenated device output); null means header not found (untrusted, not a confirmed zero).
`vdomNamesFromConfigText(text)` -> `string[]|null` — parses `show system vdom` output.
`isSafeVdomName(name)` -> `boolean` — validates VDOM name before CLI interpolation.
`policiesFromConfigText(text)` -> `object[]|null` — extracts `config firewall policy` entries as REST-shaped objects; null means no policy block found (retrieval failure, not empty).
`parseFullConfiguration(redactedText)` -> `{global, interfaces, ssl_vpn, snmp, admins, ntp, dns, log_syslogd, password_policy, fortiguard, autoupdate_schedule, collected_via:'ssh'}` — builds getConfig()'s `parsed` object from an already-redacted dump.
`redactConfig(text)` -> `string` — line-by-line secret redaction incl. multi-line quoted values, `ENC` prefix catch-all. [SENSITIVE]
`looksLikeConfig(text)` -> `boolean` — sanity check that text is a real config dump.
`looksLikeCliError(text)` -> `boolean` — matches known FortiOS CLI rejection strings.
`ipMaskToPrefixLength(mask)` -> `number|null` — dotted netmask → CIDR prefix.
`entriesFromConfigText(text, blockPath)` -> `object[]|null` — generic single-block entry extractor for getObjects().
`addressEntryToNamedAddress(entry)` -> `{name, type?, value}|null`.
`groupEntryToNamedGroup(entry)` -> `{name, members}|null`.
`serviceEntryToNamedService(entry)` -> `{name, value}|null`.
`tokenize(str)` -> `string[]` — splits a `set` value into quoted/bare tokens.
`countUnescapedQuotes(s)` -> `number`.
`entryToPolicyObject(entry)` -> `object` — one `edit <id>` entry → REST-shaped policy (defaults `action` to `'deny'`).
`isSecretKey(key)` -> `boolean` — deliberately broad secret-key matcher. [SENSITIVE]
`redactSetLine(rawLine, blockPath)` -> `{line, opensMultiline, isSecret}` — redacts one `set` line, context-sensitive for SNMP community. [SENSITIVE]
`scalarToken(value)` -> `string|null` — unwraps a bare-or-1-array token value.

## lib/adapters/fortinet/ssh.js

`FortinetSshAdapter` (class extends FirewallAdapter) — FortiOS CLI/SSH transport. Methods: `_getSession()`, `_run(commands, extraOptions?)`, `testConnectivity()`, `_getSystemStatus()`, `getVersion()` (incl. serial/hostname), `getVpnSessionSummary()` (dispatches single/multi-VDOM), `_getVpnSessionSummarySingleVdom()`, `getVpnSessionSummaryMultiVdom(status)`, `_discoverVdomsForVpnPoll(status)`, `_rulesFromPolicyOutput(output, opts)`, `getRules()` (throws, never `[]`, on connection/CLI failure; multi-VDOM via `_getRulesMultiVdom`), `_getRulesSingleVdom()`, `_assertVdomEditSucceeded(vdom, editOutput)`, `_getRulesMultiVdom(status)`, `_getConfigText()` (cached, throws on rejection/non-config output), `getConfig()` (redacts before parsing), `getObjects()` (per-VDOM address/addrgrp/service/servicegroup, never throws), `_resolveVdomListForObjects(status)`, `_collectObjectCategory(vdomList, command, blockPath, label, mapFn)`, `_appendObjectEntries(...)`, `getSnmpMetrics()` (4 scalar OIDs, `lowConfidence:false`). [SENSITIVE]

## lib/adapters/paloalto/index.js

`PaloaltoAdapter, PaloaltoSshAdapter` (re-exported; SSH class defined in `./ssh.js`)
`PaloaltoAdapter` (class extends FirewallAdapter) — PAN-OS XML API transport (api_key or username/password→keygen). Methods: `_resolveApiKey()` (cached promise per instance), `_getConn()`, `testConnectivity()`, `getVersion()`, `getRules()` (default-vsys xpath, falls back to any-vsys deep search when zero rules found, then hit-count enrichment), `_enrichHitCounts(conn, rules, vsysName)` (additive, never throws), `getConfig()` (redacts raw XML + config tree before parsing), `getObjects()` (reads back stored `config_parsed` via `getLatestConfigParsed`, no new device call), `getSnmpMetrics()` (PAN-COMMON-MIB + HOST-RESOURCES-MIB, always `lowConfidence:true`), `getInterfaces()`/`getRoutingTable()`/`getNatRules()` (added 2026-08-03, live-verified against ITC-SLY, for `lib/engines/topology.js` — `getNatRules()` reuses `sshParser.parseNatPolicyOutput()` directly, see this file's own `sshParser` require comment). [SENSITIVE]
`averageCpuFromProcessorLoadRows(rows)` -> `number|null` — module-level SNMP helper, averages hrProcessorLoad rows.
`indexHrStorageColumn(rows)` -> `{rowIndex: value}` — reassembles a walked hrStorage column by row index.
`computeMemoryPercentFromHrStorage(session, timeoutMs, host)` -> `Promise<{rows, matchedRowIndex, memoryPercent, matchedDescr?}>` — walks 4 hrStorage columns, matches physical-RAM row by descr text.

## lib/adapters/paloalto/api.js

`panRequest(conn, params, {timeoutMs?})` -> `Promise<{raw, response, result}>` — API-key-authenticated PAN-OS XML request. [SENSITIVE]
`generateApiKey(conn)` -> `Promise<string>` — `?type=keygen` username+password → API key; **password travels as a URL query param (inherent to PAN-OS's own keygen protocol)** — SecVault never logs the constructed URL and the response body is never echoed into errors. [SENSITIVE]
`showSystemInfo(conn)` -> `Promise<object>` — op `show system info`.
`getSecurityRules(conn)` -> `Promise<object>` — config-get on default-vsys security rulebase xpath.
`getSecurityRulesAnyVsys(conn)` -> `Promise<object>` — config-get, predicate-free xpath across all device/vsys entries.
`showRunningConfig(conn)` -> `Promise<{raw, result}>` — op `show config running`, 120s timeout.
`getRuleHitCount(conn, vsysName)` -> `Promise<object>` — op `show rule-hit-count vsys <name> ...`.
`getEffectiveSecurityPolicy(conn)` -> `Promise<{raw, result}>` — op `show running security-policy`, the Panorama-managed-device merged-policy fallback (2026-07-23). ⛔ Live-verified 2026-08-25: the response is the CLI's brace TEXT wrapped in a single `<member>` element, NOT structured XML. Its text is therefore routed through `sshParser.parseEffectiveSecurityPolicy()` (35 rules live), not `parser.parseEffectiveSecurityPolicy()`.
`showPushedSharedPolicy(conn)` -> `Promise<object>` — op `<show><config><pushed-shared-policy/></config></show>` (2026-08-25). The PREFERRED Panorama-managed-device source: clean structured XML that `parser.parseRulesDeep()` extracts unmodified, keeping real object names and full application lists. 33 rules live against PAKFood.
`DEFAULT_VSYS` (const string) — `'vsys1'`.
`SECURITY_RULES_XPATH` (const string) — default-vsys rulebase xpath.
`SECURITY_RULES_XPATH_ANY_VSYS` (const string) — predicate-free fallback xpath.
`redactSecrets(text, secrets)` -> `string` — scrubs literal/URL-encoded secret forms + `key=`/`password=`/`user=` query params from error strings, anchored on parameter NAME (survives re-encoding). [SENSITIVE]
`redactKey(text, apiKey)` -> `string` — back-compat single-secret alias of redactSecrets. [SENSITIVE]
`extractErrorMessage(msg)` -> `string|null` — flattens PAN-OS `<msg>` error node shapes.
`showInterfacesAll(conn)` -> `Promise<object>` (added 2026-08-03, live-verified) — op `<show><interface>all</interface></show>` — ⛔ NOT the usual nested-tag convention (`<all/>` is rejected; `all` must be the tag's VALUE, not a further nested tag).
`showRoutingRoute(conn)` -> `Promise<object>` — op `show routing route`, standard nested-tag form; response is clean structured `<entry>` XML (no column-position parsing needed, unlike SSH).
`showRunningNatPolicy(conn)` -> `Promise<object>` — op `show running nat-policy`; response's `<result><member>` text is byte-identical in format to the SSH transport's plain text — see `parser.js`'s note on why no XML-specific NAT parser exists.

## lib/engines/securityScore.js

Pure, no-DB fleet Security Score (added 2026-08-05, v2.53.0). `computeSecurityScore({activeDevices, devicesWithPatchNow, devicesWithScheduled, deviceRiskScores, fleetCompliancePct})` -> `{score, components[], measuredWeight}`; also `securityScoreBand(score)` (excellent/good/fair/poor), `vulnerabilitySubscore`, `hygieneSubscore`, `complianceSubscore`, `WEIGHTS`, `SCHEDULED_EXPOSURE_FACTOR`.

0-100 **higher is better**, weights vulnerability 40 / hygiene 30 / compliance 30. ⛔ POLARITY: riskScore.js is 0-100 higher-is-WORSE and feeds this; the inversion happens ONLY in `hygieneSubscore` and must not be "simplified" away — getting it backwards throws nothing and renders a plausible number that is exactly wrong. ⛔ An unmeasurable component is dropped from the DENOMINATOR (like compliance's `na`), never scored 0; all-null -> `null`, rendered "—". `monitor`-band CVEs contribute nothing by design.

## lib/engines/fleetHeadline.js

The six dashboard headline numbers + Security Score, in ONE definition (added 2026-08-05, v2.53.0). `getFleetHeadline(pool)`, `getPreviousHeadline(pool)`, `getDeviceRiskScores(pool)`, `getCveExposure(pool)`. ⛔ Exists because BOTH the dashboard and the nightly snapshot job need these; separate implementations would make tomorrow's delta compare two different metrics. ⛔ `getDeviceRiskScores` maps `computeRiskScoreFromCounts(r).score` — that function returns `{score, band, raw}`, and passing the object through silently made the whole hygiene component "not measurable" (real bug, v2.53.0). `getPreviousHeadline` may return per-field nulls (rows predate the columns) — callers must render NO delta, never 0.

## lib/engines/connectivityHistory.js

Append-only fleet reachability log over `device_connectivity_history` (added 2026-08-05, v2.54.0). `recordConnectivity(pool, deviceId, {reachable, latencyMs, source, message})`, `getFleetConnectivityTrend(pool, hours, bucketMinutes)`, `getFleetConnectivityNow(pool)`.

⛔ `recordConnectivity` NEVER THROWS — every caller is doing something more important (test/collect/metric poll) and must not fail because a log insert did. ⛔ Adds NO device load: written only from work that already talked to the device. `source` ('test'|'collect'|'metrics') is recorded because those cadences differ wildly. Trend omits empty buckets rather than emitting 0 — a gap in sampling is not an outage. `getFleetConnectivityNow` distinguishes `neverChecked` from `unreachable`.

## lib/corners.js

Client-only corner-style switch (rounded/square), added 2026-08-05 (v2.52.0). A structural MIRROR of `lib/theme.js` — same localStorage key shape, same `data-*` attribute on `<html>`, same `secvault:*` CustomEvent, same no-flash inline script in `app/layout.js`. Exports `CORNERS_KEY`, `getCorners()`, `applyCorners(corners)`, `toggleCorners()`, `CORNERS_INIT_SCRIPT`. Stores `'rounded'|'square'`; square stamps `data-corners="square"`, rounded REMOVES the attribute (rounded is `:root`'s default, not a second branch).

⛔ Works ONLY because every rounded surface resolves through `var(--radius)` / `var(--radius-sm)` / `var(--radius-pill)` — `:root[data-corners="square"]` in `app/globals.css` overrides just those three. A component hardcoding a numeric `borderRadius` opts itself out SILENTLY (stays rounded while its neighbours square off). ~32 such strays were tokenized in v2.52.0; the ONE deliberate exemption is `RuleHygieneDonut`'s 10px legend swatch at 2px, where `--radius-sm`'s 6px would render as a circle. True circles (status dots, avatars) use `50%` directly and are intentionally outside the switch. No DB, no `settings` table, not admin-gated — a per-browser preference.

## lib/adapters/paloalto/parser.js

`parseSystemInfo(systemInfoResult)` -> `{version_string, version_tuple, build, model, serial, hostname}` — parses `show system info` XML result (hostname on XML/API transport is doc-derived, not yet live-verified — unlike SSH's flat-text field, which IS confirmed).
`parseRules(rulesResult)` -> `NormalizedRule[]` — parses default-vsys rulebase `<entry>` list.
`parseRuleEntry(entry, idx)` -> `NormalizedRule` — one PAN-OS XML rule `<entry>` object → NormalizedRule. Exported 2026-08-04 (v2.51.0) for `components/config/DiffViewer.js`, which uses it to turn a whole-rule add/remove in an XML/API config diff back into a rule it can TABLE rather than dump as raw nested structure — same client-side reuse precedent as `sshParser.ruleFromBraceEntry`. `idx` only sets `sequence_number`, which a point-in-time diff snapshot doesn't use. Never throws.
`parseRulesDeep(rulesResult)` -> `NormalizedRule[]` — shape-agnostic deep walk for the any-vsys fallback, collects every `security.rules` container.
`parseRuleHitCount(hitCountResult)` -> `{[ruleName]: hitCount}` — shape-agnostic deep walk for `show rule-hit-count` response.
`parseEffectiveSecurityPolicy(result)` -> `NormalizedRule[]|null` — Panorama-managed-device merged-policy fallback (2026-07-23), XML/API transport. Deep-walks for any `@_name`+`action`-bearing entry; returns `null` (not `[]`) when nothing rule-like is found. ⛔ **Superseded, and the guessed shape was disproven live on 2026-08-25** — PAN-OS returns brace TEXT in a `<member>`, so this matched nothing and returned `null` on every device. Kept only as `index.js`'s third/last-resort tier in case a future PAN-OS returns the documented shape. See `connectors.md` item 4.
`parseConfig(configResult, systemInfoResult)` -> `object` — builds getConfig()'s parsed tree, merges `system_info`.
`redactConfigXml(text)` -> `string` — regex-redacts `<tag>value</tag>` and `tag="value"` for SECRET_TAGS in raw XML, runs BEFORE parseConfig(). [SENSITIVE]
`redactConfigTree(node)` -> `any` — recursive secret-key redaction of the parsed object tree. [SENSITIVE]
`extractObjects(configTree)` -> `{addresses, addressGroups, services, serviceGroups}` — deep search for address/address-group/service/service-group containers.
`toArray(value)` -> `array` — fast-xml-parser single-vs-array normalizer.
`memberStrings(field)` -> `string[]` — normalizes `<member>` list fields.
`mapAction(rawAction)` -> `string|null` — PAN-OS rule action → NormalizedRule action.
`scalarText(value)` -> `string|null` — extracts scalar text from an XML node.
`parseInterfacesXml(result)` -> `{name,ipAddress,zone,vdom:null,enabled:true}[]` (added 2026-08-03, live-verified) — reads `result.ifnet.entry` directly (clean structured fields); does NOT cross-reference the separate `<hw>` link-state section for `enabled` (sub-interfaces don't appear there at all) — every entry with a real `<ip>` is treated as enabled, a documented simplification.
`parseRoutingTableXml(result)` -> `{destinationCidr,nextHopIp,interfaceName,protocol,metric,vdom:null}[]` — reads `result.entry` directly; same flag-based classification as `sshParser.parseRoutingTableOutput()` but no positional-token parsing needed (every field already arrives separated). Host (`H`-flag) routes excluded, same reasoning as the SSH parser.
(No `parseNatPolicyXml` — the NAT op-command's response is reused via `sshParser.parseNatPolicyOutput()`, see `index.js`'s entry above.)

## lib/adapters/paloalto/sshParser.js

`parseSystemInfoOutput(text)` -> `{version_string, build, model, hostname, serial, fields}` — parses `show system info` flat "key: value" CLI output (hostname live-confirmed on this transport).
`parseSecurityRules(text)` -> `{rules, containersFound, tree}` — parses brace-format config, collects every `rulebase(/pre|post)/security/rules` container.
`resolveVsysNames(tree)` -> `string[]` — best-effort named-vsys discovery for hit-count enrichment (falls back to `['vsys1']`).
`parseRuleHitCountOutput(text)` -> `{[ruleName]: hitCount}` — line-based table parser for `show rule-hit-count` CLI output.
`parseConfig(redactedText, systemInfoOutput)` -> `object` — builds getConfig()'s parsed tree incl. full `.tree`, built from ALREADY-REDACTED text.
`redactConfig(text)` -> `string` — line-by-line secret redaction, quote-structure-preserving (2026-07-20 fix: no longer corrupts brace structure when a quoted free-text field merely contains the word "password"). [SENSITIVE]
`looksLikeCliError(text)` -> `boolean`.
`looksLikePanosConfig(text)` -> `boolean` — accepts both `set` and brace shapes.
`extractObjects(tree)` -> `{addresses, addressGroups, services, serviceGroups}` — brace-tree equivalent of parser.js's extractObjects.
`looksLikeEffectiveSecurityPolicy(text)` -> `boolean` — gate for `show running security-policy` output shape (Panorama-managed fallback).
`parseEffectiveSecurityPolicy(text)` -> `NormalizedRule[]` — parses the Panorama-managed merged-policy fallback command (enabled always true, hit_count always 0, log_enabled defaults true, no NAT).
`parseSystemInfoLines(text)` -> `{key: value}` — raw key:value line parser.
`redactLine(line)` -> `string` — redacts one line, quote-span-aware. [SENSITIVE]
`redactValuePreservingStructure(rest)` -> `string` — redacts a value while keeping quotes/`;` intact. [SENSITIVE]
`findQuotedSpans(line)` -> `Array<{start,end,terminated}>` — mirrors tokenizer's quote-escape handling.
`mapAction(value)` -> `string|null`.
`tokenizeBraceConfig(text)` -> `Array<{kind, text?}>` — brace-format tokenizer.
`parseBraceConfig(text)` -> `object` — full recursive-descent parse to a nested object.
`findSecurityRulesContainers(node, depth)` -> `object[]` — deep search for rulebase/pre-rulebase/post-rulebase security.rules containers.
`parseInterfacesOutput(text)` -> `{name,ipAddress,zone,vdom:null,enabled:true}[]` (added 2026-08-02, live-verified against HRIS, for `lib/engines/topology.js`) — `show interface all`'s logical-interface table; column-padded with 2+ spaces (split on `/\s{2,}/`, not plain whitespace — the "zone" column can be entirely empty, collapsing 7 tokens to 6, handled explicitly).
`parseRoutingTableOutput(text)` -> `{destinationCidr,nextHopIp,interfaceName,protocol,metric,vdom:null}[]` — `show routing route`; the "flags" column can hold MULTIPLE space-separated codes (`"A S"`, `"A C"`) — classified positionally (destination/nexthop/metric fixed, then flag-shaped tokens consumed, then the next token is the interface) rather than a fixed column count. Host (`H`) routes excluded.
`parseNatPolicyOutput(text)` -> `nat_rules`-shaped `{sequenceNumber,enabled,natType,original*Addresses,translated*Addresses}[]` — `show running nat-policy`'s COMPILED policy; a bidirectional static NAT rule appears as TWO separate blocks (outbound `source <ip>`/`translate-to "src: ..."`, return `destination <ip>`/`translate-to "dst: ..."`), each parsed as its own independent row. Also used by the API transport (`api.js`'s `showRunningNatPolicy()` response is byte-identical in format). ⛔ Fixed 2026-08-03 (found live on ITC-SLY): a `dynamic-ip-and-port` (PAT/overload) rule's `translate-to` string has the egress INTERFACE NAME between `"src:"`/`"dst:"` and the IP (`"src: ethernet1/2 118.174.183.36(*) ..."`) — the original regex required the IP immediately after the label and silently produced zero rows for every PAT/overload rule (the most common real-world NAT type) until fixed to skip any token before matching the first dotted-quad.

## lib/adapters/paloalto/ssh.js

`PaloaltoSshAdapter` (class extends FirewallAdapter) — PAN-OS SSH/CLI transport. Methods: `_getSession(extraInitCommands?)`, `_run(commands, opts?)`, `_getSystemInfo()` (cached), `_getConfigText()` (cached, enters `configure` mode, throws on rejection/non-config; logs targeted "rulebase" search / shallow-block-key listing on the no-match case), `testConnectivity()`, `getVersion()` (incl. serial/hostname), `getRules()` (throws unless containers found or Panorama fallback succeeds), `_getEffectivePolicyRules()` (Panorama-managed `show running security-policy` fallback), `_enrichHitCounts(configTree, rules, containersFound)` (skips unless exactly 1 unambiguous container/vsys), `getConfig()` (redact-then-parse), `getObjects()` (reads back stored config_parsed.tree, no new SSH call), `getSnmpMetrics()` (identical OID set to index.js, `lowConfidence:true`). [SENSITIVE]

## lib/adapters/checkpoint/index.js

`CheckpointAdapter` (class extends FirewallAdapter) — Mgmt API adapter, mgmt_ip points at the management server not the gateway. Methods: `_getConn()`, `_fetchAllPages(session, command, extraBody)`, `_fetchGatewaysAndServers(session)`, `_fetchAccessRulebasePages(session, layerUid)`, `_findGateway(session)` (strict identity match, no fallback), `testConnectivity()`, `getVersion()`, `_showGatewayElement(session, gateway)`, `_resolvePolicyPackage(session, packages, pkgResponse)` (4-route resolution, throws rather than positional pick), `getRules()`, `getConfig()` (redacts gateway/api_versions), `getObjects()` (hosts/networks/ranges/groups/tcp+udp services/service-groups, per-category try/catch). [SENSITIVE]

## lib/adapters/checkpoint/api.js

`cpRequest(session, command, body)` -> `Promise<object|null>` — session-scoped POST wrapper.
`login(conn)` -> `Promise<string(sid)>` — POST login with apiKey or username/password. [SENSITIVE]
`logout(session)` -> `Promise<void>` — POST logout, never throws.
`withSession(conn, fn)` -> `Promise<any>` — login/run/logout lifecycle wrapper, guarantees logout in finally.

## lib/adapters/checkpoint/parser.js

`parseRulebasePages(pages)` -> `NormalizedRule[]` — merges object-dictionaries across pages, flattens sections, warns on malformed pages.
`findGatewayByIdentity(objects, device)` -> `object|null` — strict ipv4/name match, requires gateway-like `type`, never falls back.
`redactSecrets(value, depth?)` -> `any` — recursive keyword-based redaction of gateway/api_versions config. [SENSITIVE]
`extractInstalledPolicyName(gateway)` -> `string|null` — tries 8 doc-derived field paths.
`matchPackageByNameOrUid(packages, needle)` -> `object|null` — exact case-insensitive lookup, never positional.
`findPackagesTargetingGateway(packages, gateway)` -> `object[]` — packages whose installation-targets include this gateway (or `'all'`).
`describePackages(packages, limit?)` -> `string` — human-readable candidate list.
`describeGatewayCandidates(objects, limit?)` -> `string` — human-readable candidate list incl. IP.
`parseGatewayVersion(gateway)` -> `{version_string, version_tuple, build, model}`.
`parseHostObjects(objects)` -> `NamedAddress[]` — show-hosts → addresses.
`parseNetworkObjects(objects)` -> `NamedAddress[]` — show-networks → addresses.
`parseAddressRangeObjects(objects)` -> `NamedAddress[]` — show-address-ranges → addresses.
`parseGroupObjects(objects)` -> `NamedGroup[]` — show-groups / show-service-groups (shared shape).
`parseTcpServiceObjects(objects)` -> `NamedService[]` — `{name, value:'tcp/<port>'}`.
`parseUdpServiceObjects(objects)` -> `NamedService[]` — `{name, value:'udp/<port>'}`.
`extractMemberName(member)` -> `string|null` — resolves a group member (inline object or bare uid).
`buildObjectDictionary(objectsDictionary)` -> `Map<uid,object>`.
`resolveName(value, dict)` -> `string|null` — resolves a uid/inline-object ref to a name.
`resolveNameList(field, dict)` -> `string[]`.
`mapAction(actionField, dict)` -> `string|null` — Check Point action → NormalizedRule action.
`flattenRulebase(items, out?)` -> `object[]` — recurses into access-sections.
`normalizeRule(rule, dict, fallbackSequence)` -> `NormalizedRule`.
`isLogEnabled(rule, dict)` -> `boolean` — track.type resolution.
`extractHitCount(rule)` -> `number`.
`isGatewayLikeType(type)` -> `boolean` — `/gateway|cluster/i` test.

## lib/adapters/cisco_asa/index.js

`CiscoAsaAdapter` (class extends FirewallAdapter) — SSH/CLI ASA adapter. Methods: `_getSession()`, `_run(commands)`, `testConnectivity()`, `getVersion()`, `getRules()` (throws on privilege rejection, best-effort hit-count enrichment), `_privilegeErrorMessage(command)`, `getConfig()` (redacts before storing/parsing), `getObjects()` (never throws, parses unredacted config for objects/groups), `getSnmpMetrics()` (CISCO-FIREWALL-MIB + CISCO-PROCESS-MIB + CISCO-MEMORY-POOL-MIB, `lowConfidence:false`). [SENSITIVE]

## lib/adapters/cisco_asa/parser.js

`parseShowVersion(text)` -> `{version_string, model, build}`.
`parseAccessListConfig(text)` -> `NormalizedRule[]` — extended ACLs only, remarks attached as comments.
`parseHitCounts(text)` -> `{[normalizedAceText]: hitcnt}` — parses `show access-list` output.
`parseRunningConfig(text)` -> `{hostname, interfaces, snmp, http_server_enabled, ssh_sources, telnet_sources, usernames, version, webvpn}` — structured Phase 6 predicate object; SNMP communities never stored, only `<redacted>`. [SENSITIVE]
`parseObjects(text)` -> `{addresses, addressGroups, services, serviceGroups}` — `object`/`object-group` block parser.
`redactConfig(text)` -> `string` — 17 REDACTION_RULES + SNMPv3-user two-secret handler. [SENSITIVE]
`looksLikeCliError(text)` -> `boolean`.
`looksLikeRunningConfig(text)` -> `boolean`.
`normalizeAceForMatch(line)` -> `string` — strips line-number/hitcnt/hash suffix for hit-count matching.
`parseExtendedAce(line, tokens, aclName)` -> `NormalizedRule|null` — parses one extended-ACE line.
`redactLine(line)` -> `string` — per-line redaction dispatcher. [SENSITIVE]
`maskToCidr(mask)` -> `number|null` — dotted netmask → CIDR prefix.
`parseObjectBlockLine(line, block)` -> `void` — mutates an open object/object-group block.

## lib/adapters/sangfor/index.js

`SangforAdapter` (class extends FirewallAdapter) — SSH adapter, Cisco/Huawei-flavored CLI fallback tries. Methods: `_getConn()`, `_runOne(conn, options, command)`, `_tryCommands(conn, options, commands)`, `_getConfigText()` (cached, tries 3 config-dump command syntaxes), `testConnectivity()`, `getVersion()`, `getRules()` (throws only on total retrieval failure, `[]` for genuine "no parseable blocks"), `getConfig()` (redacts raw + parsed sections), `getObjects()` (deliberately returns empty stub — no live device/doc trail to ground a parser against), `getSnmpMetrics()` (standard MIB-II/HOST-RESOURCES-MIB only, always `lowConfidence:true`, `sessionCount` always null). [SENSITIVE]

## lib/adapters/sangfor/parser.js

`parseVersionOutput(text)` -> `{version_string, build, model}` — best-effort `show/display version` extraction.
`parseRulesFromConfig(text)` -> `NormalizedRule[]` — block-header (`policy`/`rule`) grouping + keyword-class field extraction, redacts `raw_rule.text`. [SENSITIVE]
`parseConfigSections(text)` -> `{hostname?, version?, interfaces?, ssl_vpn:{enabled:null|true|false}}` — best-effort structural hints; ssl_vpn detection is low-confidence, doc-ungrounded.
`redactConfig(text)` -> `string` — keyword-triggered rest-of-line redaction + PEM private-key block redaction, fail-closed. [SENSITIVE]
`mapAction(word)` -> `string|null` — ACTION_MAP lookup.

## lib/feeds/index.js

`runFullSync(pool)` -> `Promise<{nvd, paloalto_psirt, fortinet_psirt, kev}>` — sequential orchestrator (NVD→PaloAlto→Fortinet→KEV), each isolated.
`getLastSyncStatus(pool)` -> `Promise<object[]>` — last 10 `feed_sync_log` rows.
`getFeedStatusBySource(pool)` -> `Promise<{nvd, paloalto_psirt, fortinet_psirt, kev}>` — latest row per feed_name, nvd entry gains `.circl` usage summary.
`summarizeCirclUsage(nvdErrors)` -> `{used, eventCount}` — scans an NVD sync's errors array for `[CIRCL fallback]`-prefixed entries.

## lib/feeds/kev.js

`syncKev(pool)` -> `Promise<{marked_kev, unmarked_kev, errors}>` — downloads CISA KEV JSON, marks/unmarks `advisories.kev_listed` by cve_id; skips unmark step if feed parses to zero ids (guards against wiping every row). `FETCH_TIMEOUT_MS = 20000`, independently defined (not shared/imported from nvd.js).

## lib/feeds/nvd.js

`fetchAndUpsertVendorCves(pool)` -> `Promise<{inserted, updated, errors, byVendor}>` — runs NVD API 2.0 sync for every vendor in `VENDOR_CPES`, with CIRCL fallback on network-level failure (`err.status == null`).
`fetchAndUpsertForcepointCves(pool)` -> `Promise<{inserted, updated, errors}>` — deprecated back-compat wrapper, Forcepoint-only.
`VENDOR_CPES` (const object) — `{forcepoint, fortinet, paloalto, cisco_asa, checkpoint, sangfor}` → live-verified `virtualMatchString` CPE arrays. Forcepoint has 2 entries (dual-CPE, pre/post v7.1 rebrand) — see cve-pipeline.md. `FETCH_TIMEOUT_MS = 20000`, independently defined.
`backfillNvdNativeVersionRanges(pool)` -> `Promise<{checked, updated}>` — added 2026-07-31, same shape as paloalto.js's `backfillPaloAltoVersionRanges` below but for the other five vendors' NVD-native-shaped (`raw_data.configurations` present) rows only; explicitly excludes `vendor='paloalto'` (already fully covered) and skips any row whose `raw_data` isn't NVD-native shape (a PSIRT/CSAF/CIRCL CVE Record uses a different, unaffected version model — see the function's own header comment). Reuses this file's own `extractAffectedRanges`/`extractFixedVersions` directly, no duplicated logic.
(internal: `extractVersionFromCriteria` — rejects any wildcard-containing CPE version segment as of 2026-07-23 fix; `branchRangeFromWildcardCriteria` — expands a wildcarded segment into a real branch range instead.)

## lib/feeds/paloalto.js

`fetchAndUpsertPaloAltoAdvisories(pool)` -> `Promise<{inserted, updated, skipped, errors}>` — pulls the bulk PSIRT beta advisories endpoint (346 CVE-Record-shaped entries in one call), filters to `product==='PAN-OS'`. `FETCH_TIMEOUT_MS = 20000`, independently defined.
`backfillPaloAltoVersionRanges(pool)` -> `Promise<{checked, updated}>` — retroactively re-derives `affected_version_ranges`/`fixed_in_versions` from already-stored `raw_data` for existing `vendor='paloalto'` rows, using the current (fixed) extraction logic; no re-fetch.

## lib/feeds/fortinet.js

`fetchAndUpsertFortinetAdvisories(pool)` -> `Promise<{inserted, updated, errors, skipped}>` — RSS discovery → per-advisory CSAF 2.0 JSON (HTML-table-scrape fallback), 1s rate-limited sequential loop, merges multi-entry same-CVE version data. `FETCH_TIMEOUT_MS = 20000`, independently defined.

---

## Contradictions vs CLAUDE.md found while building this file

1. `lib/credStore.js`'s CLAUDE.md code sample is a simplified/stale snapshot — the real `setCredential` is a single `INSERT ... ON CONFLICT DO UPDATE` (2026-07-19 concurrency fix), not the DELETE-then-INSERT shown in CLAUDE.md's "credStore" section sample code. Functionally described correctly elsewhere in CLAUDE.md's bug-sweep history; just the front-matter sample is outdated.
2. CLAUDE.md's "Schema Migration" section describes `lib/migrate.js` as running `schema.sql`, but doesn't centralize the now-5 additional best-effort backfill/cleanup passes `main()` runs (each is individually documented elsewhere in CLAUDE.md, just not summarized in one place).
3. ~~`lib/auditChecksSeed.js` count vs CLAUDE.md~~ — resolved 2026-07-30: both now state 45, confirmed by direct tally. `ruleset_property` was found to have drifted separately (CLAUDE.md said "two checks," code has three — `no_external_to_internal_access` was undocumented); corrected in CLAUDE.md and detailed in `.ai-codex/compliance-pipeline.md`.
4. Two undocumented same-day (2026-07-23) additions with no CLAUDE.md entry yet: Fortinet's `hostname` field extraction (mirrors the already-documented `serial` fix pattern) and Palo Alto XML/API's `hostname` extraction (explicitly marked doc-derived/unverified in-code). `backfillPaloAltoVersionRanges()` IS documented (added same session, see CLAUDE.md's NVD CPE Matching section) — not a gap, listed here only for completeness.

## `lib/engines/logHit.js` (added 2026-09-08)

Produces `device_cve_assessments.log_hit` — decision rule 2 of the CVE priority tree, which had
never had a producer, so the column was `false` fleet-wide because nothing ever looked.

Exports: `classifyAction()`, `getCuratedPorts()`, `getDeviceInterfaceIps()`,
`runLogHitCorrelation(pool, {lookbackDays, now})`, `ALLOWED_ACTIONS`, `BLOCKED_ACTIONS`.

Fires `log_hit = true` only when ALL hold: the advisory has a curated `port_exposed` condition;
traffic arrived at one of the DEVICE'S OWN `device_interfaces` addresses on that port; the source
was PUBLIC (outside RFC1918/loopback/link-local/CGNAT); and the action was in `ALLOWED_ACTIONS`.

⛔ `ALLOWED_ACTIONS` includes `close`/`client-rst`/`server-rst`, which are Fortinet SESSION-END
actions — the session existed, so the service was reached. Live proof: FortiGate SSL-VPN on 10443
is reached from public sources and logged `close`/`client-rst`, NEVER `allow`. Matching only
`allow` would miss the most exposed service on the fleet. Palo Alto's `reset-both` looks like
the same family but is a BLOCK.

⛔ An action in neither list is `unknown` and never fires. Rule 2 outranks CVSS 9.0, so an
unrecognised vendor verb must not be able to manufacture a `patch_now`.

⛔ Two SKIP paths write nothing at all, rather than writing `false`: a device with no syslog
coverage in the window, and a device with no collected interface addresses (without which
traffic TO the device is indistinguishable from traffic THROUGH it). Both are UNMEASURED, and
`false` there would be the failed-read-as-a-fact bug again.

⛔ Ports are ORed (any curated port reached ⇒ reached), unlike `applicability.js` which ANDs its
conditions — different question: "does it apply" vs "was it reached".

Never throws; per-device errors are collected into the returned summary. Re-runs
`updatePrioritiesForDevice()` for every device whose value changed. Zero curated conditions ⇒
returns immediately without touching `syslog_events`.

## `lib/engines/advisoryCuration.js` (added 2026-09-08)

Read-only curation surface for `advisory_conditions`, which was EMPTY fleet-wide — leaving every
advisory at `config_applies = unknown`, decision rule 5, and 152 of 155 assessments in a single
`scheduled` band.

Exports: `extractCveRecord(rawData)`, `getCurationWorklist(pool)`, `summarizeWorklist(items)`.

⛔ EXTRACTS ONLY, never infers. It surfaces what the vendor and CISA already published
(description, affected products, CWEs, references, solution, CISA ADP SSVC exploitation/
automatable) so a human can judge. Deriving a predicate from advisory prose is the
"documentation lies" trap. Worked example: CVE-2026-24858 is KEV + CVSS 9.4 and names
FortiAnalyzer/FortiManager/FortiWeb — this fleet runs FortiGate.

⛔ `cvssScore` and `pct` are `null`, never `0` — "no published score" and "0% curated" must not
look like a real zero. Worklist covers only advisories with at least one assessment.

## `lib/engines/exposure.js` + `lib/engines/exposureQuery.js` (added 2026-09-08)

Internet Exposure & Attack Surface — the roadmap's #1 differentiator, scoped honestly.

Split deliberately: `exposure.js` is PURE (path construction + scoring, unit-testable with no DB),
`exposureQuery.js` loads rows and attaches observed-traffic evidence. Reuses `objectResolver.js`
UNCHANGED as its address/service resolver (`buildObjectMap` was exported for this) — the same
pattern topology.js follows.

Reconstructs `Internet -> public IP:port -> [DNAT] -> internal host:port`, permitted by rule N.

⛔ SCOPE STOPS AT THE INTERNAL HOST ADDRESS. The roadmap's graph continues into applications,
identities and data stores; SecVault has no asset or identity inventory, so drawing that would
invent the most security-critical half. The UI says "the device itself" or names the NAT target,
never more.

⛔ THREE-STATE `observation`, and it is the point of the feature:
`observed` (allowed traffic from a PUBLIC source arrived) / `not_observed` (we had syslog coverage
and saw none — a real measurement) / `unmeasured` (no coverage — NOT safe). `unmeasured` and
`not_observed` must never render alike, and an unobserved path is NEVER filtered out or scored
down: an unused open door is still open.

⛔ Severity is EXPLAINABLE — every point carries a reason string, surfaced under the table.
Observation only ever ADDS; `unmeasured` moves the score in neither direction, so a logging gap
cannot masquerade as risk.

Vendor reality handled: a rule frequently names the INTERNAL address (Fortinet VIPs), so paths
match the rule against both the public face and the NAT target — matching only the public side
misses the entire published service. Only `nat_type='destination'` counts; source NAT is outbound.
IPv4 only, explicitly. `device_interfaces.ip_address` carries the literal sentinel `'N/A'` on live
rows and is filtered before any inet cast.

## `syslog_device_inbound_hourly` (rollup, added 2026-09-08)

⛔ EXISTS FOR ONE REASON: the same question against raw `syslog_events` took OVER TWO MINUTES for
ONE device over ONE day (measured live). The `(device_id, received_at)` index cannot help a
`dst_ip` predicate, so it scans the whole device-day. BOTH `exposureQuery.js` and `logHit.js` read
this rollup and neither may revert to raw events — pinned by tests in both files.

Bounded by a join to the device's OWN interface addresses plus destination-NAT published addresses
(~300 rows fleet-wide); rolling up every destination would be unbounded internet addressing.
`allowed` and `public_source` are nullable booleans classified ONCE at rollup time — an action in
neither the allow nor block list stays NULL, and consumers test `IS TRUE`, never `= true`, so an
unknown vendor verb can never escalate a CVE. The regex guard runs BEFORE the `::inet` cast: the
`'N/A'` sentinel would otherwise abort the sweep transaction and take the other eight rollups down
with it.

## `lib/syslog/actions.js` (added 2026-09-09)

THE single source of truth for "was this traffic allowed or blocked", as firewalls actually spell it.

Exports: `ALLOWED_ACTIONS`, `DENIED_ACTIONS` (Sets), `classifyAction()` (→ `allowed|blocked|unknown`),
`sqlList()`, `ALLOWED_SQL`, `DENIED_SQL` (parenthesised, directly substitutable SQL fragments).

⛔ WHY IT EXISTS: there were FOUR divergent deny lists — `rollups.js` (4 verbs), `eventShape.js`
(7), `threatStats.js` (5, exported and imported by nothing), `logHit.js` (13) — and the NARROWEST
drove every dashboard number. Measured live, that under-counted blocks by 6.8% fleet-wide and 24%
on URL-category rows, because `block-url` (the only URL-filtering block verb PAN-OS emits) was
missing; `block` itself never appears on this fleet at all. `syslog_blocked_dst_hourly` DROPPED
those rows entirely (a WHERE, not a FILTER), so they were unrecoverable from the rollup.

⛔ THREE-STATE. A verb in neither set is `unknown` and must never be folded into either. Fortinet's
`close`/`client-rst`/`server-rst` are session-END verbs — the session existed, so the service was
reached — while Palo Alto's `reset-both` resembles them and is a BLOCK.

⛔ `sqlList()` returns the PARENTHESES too. A bare comma list produced `lower(action) IN 'deny',...`
— a syntax error that would abort the whole nine-rollup sweep transaction.

Consumers: `rollups.js` (all rollups), `trafficStats.js`, `threatStats.js`, `eventShape.js`.
`logHit.js`/`exposureQuery.js` keep their own literal list DELIBERATELY — they read the rollup's
pre-classified `allowed`/`public_source` booleans instead, and must test `IS TRUE`, never `= true`,
so the rollup's NULL-for-unclassifiable can never escalate a CVE.

## `lib/engines/exposure.js` — an UNRESOLVABLE source cannot exclude a rule (v2.226.0, roadmap row 42)

`buildExposurePaths` paths now carry **`sourceResolved: boolean`** beside `directionVerified`, and
`scoreExposure` has a THIRD source branch.

⛔ **IT WAS DROPPING RULES AND NOT EVEN COUNTING THEM.** `sourceHasPublic` was true only via
`isAny` or a RESOLVED non-private range, so a source made of object names that resolve to nothing
yields `ranges: []` with `unresolvedNames` populated — `matchesAddress`'s own `'unresolved'`
state — and was `continue`d exactly like a rule proven internal-only. "We could not resolve it"
recorded as "not internet-facing", which is the direction THIS FILE calls the worse one.
⛔ And `unresolvedRules++` sat AFTER that `continue`, so the counter that exists to disclose the
gap could never see the rules it dropped. It is incremented FIRST now.

⛔ **THE PATH IS REPORTED AND FLAGGED, NOT SCORED.** Same contract `directionVerified: false`
already had — "an unverified path is still REPORTED, under-reporting exposure is the more
dangerous direction, but it must not claim to be confirmed". `scoreExposure` adds **no points** for
an unresolved source: not knowing is not evidence, the same call this engine already makes for an
unmeasured observation. A third branch rather than the existing `else`, which asserts "restricted to
specific ranges, but still includes public space" — a claim about an extent nobody could read.
⛔ **The UI caveat is SEPARATE from "direction unverified"**: one is missing zone data, the other
missing network objects, and they send an operator to different places.
⛔ Measured: **0 live paths change today** — 39 enabled allow rules fleet-wide have a fully
unresolvable source (PAKFood 21, TSR_EKC 10, TSR-TL 8, all three with no `network_objects` rows at
all), and the only inbound-or-unverified one is TSR_EKC, which has 0 `device_interfaces` rows and so
produces no paths regardless. It bites the first time an inbound rule on an object-less device meets
a collected public interface. `tests/exposureUnresolvedSource.test.js` (11 cases, 6 mutations
verified).

## `lib/engines/exposure.js` — direction gating (added 2026-09-09)

`externalZoneIds(interfaces)` / `ruleDirection(rule, externalIds)` → `inbound|internal|unverified`.

⛔ THE BIGGEST CORRECTNESS BUG THIS ENGINE HAS HAD. Without a direction test,
`src_addresses:['any']` on an INTERNAL rule read as "reachable from the entire internet" and
`dst_addresses:['any']` on an OUTBOUND rule matched every public face. Live: 257 of 403 paths (64%)
were false positives, ALL at maximum score, so they outranked the genuine ones. Fixing it took the
fleet 403 → 149 paths; TSR-TL 5 → 0 (all internal5→internal3), and TUG's real camera port-forward
became the top finding instead of ranking below fabrications.

Both vendor shapes appear in `src_zones`: Palo Alto puts the interface's ZONE there (WAN1, Untrust),
Fortinet puts the interface NAME (wan2) — and Fortinet's public interfaces frequently carry no zone
at all. `externalZoneIds` therefore collects BOTH from any interface with a public IP.

⛔ `unverified` (no zone data) still REPORTS the path, flagged `directionVerified:false`, because
under-reporting exposure is the more dangerous error. It just may not claim to be confirmed.

## `tests/moduleLoad.test.js` (added 2026-09-09)

Requires every module under `lib/` and `services/` (79). Exists because a syntax error shipped in
`trafficStats.js` and three gates missed it: `node --check` was chained after a script that exited
non-zero so it never ran, no test imported the file, and `npm run build` does not evaluate
server-only modules. A LOAD test, not a behaviour test — do not let it discourage real tests.

## `lib/engines/deviceDiscovery.js` (added 2026-09-09)

Surfaces firewalls sending syslog from an address matching no `devices` row.

Exports: `correlateSender()` (PURE), `runDeviceDiscovery(pool, opts)` (never throws),
`getDiscoveredDevices(pool)`.

⛔ IT SURFACES, IT NEVER AUTO-INSERTS INTO `devices`. The request was "auto add them to the
inventory"; this reads that as "auto-surface a reviewable list", and the difference is the safety
story. UDP syslog is unauthenticated and trivially spoofable, and `devices` is NOT NULL on
vendor/mgmt_method — auto-inserting would both admit spoofed senders into the CVE/compliance/
security-score denominators AND assert a vendor for the 2 of 8 live senders that have none.

⛔ MOST "UNKNOWN" SENDERS ARE ALREADY KNOWN. Measured live: 5 of 8 unmatched senders are HA PASSIVE
PEERS already held in `device_ha_status.peer_mgmt_ip`, each independently confirmed by
`peer_serial`. Those are offered as LINK (writing `device_syslog_sources`), never promote — naive
auto-add would have created five duplicate firewalls on the first run. Correlation is computed at
READ time, never stored: `peer_mgmt_ip` swaps on failover, so a cached match would go stale and read
as a fact (same discipline as deviceHealth.js).

⛔ A peer address must NEVER reach `devices.mgmt_ip` — that is what every adapter opens SSH/HTTPS to.

Anti-fabrication: two-dimensional threshold (>= 2 distinct rollup hours AND >= 100 events); loopback/
link-local/CGNAT excluded in SQL; `vendor_conflict` when one address emits more than one vendor (a
relay, not a device). The UPSERT COALESCEs every observation so a pass that saw no vendor cannot
ERASE one an earlier pass saw — vendor detection is intermittent, and one live sender read 0% for a
full hour. Operator decisions (`status`, `decided_*`, `promoted_device_id`, `linked_device_id`) are
never touched by the job.

⛔ `DISCOVERY_LOOKBACK_HOURS` is MANDATORY and must stay far shorter than `SYSLOG_RETENTION_DAYS`:
the rollup copies `device_id` verbatim and never re-resolves it, so historical rows for a promoted
sender keep `device_id` NULL permanently and an unbounded window would re-list every promoted device
forever.

Runs in the ENGINE (`device-discovery`, hourly at :35, offset from `log-hit` at :20), NOT the
collector — nothing goes in a path handling 250-1,400 events/sec for a feature producing ~8 rows an
hour, and "seen across >= 2 distinct hours" is a rollup question an in-memory accumulator would lose
on every deploy restart.

## `lib/syslog/authOutcomes.js` + `lib/syslog/vpnAuthStats.js` (added 2026-09-09)

VPN login locations — "where are users logging in from, and which are attacks".

⛔ THREE-STATE. `classifyAuthOutcome()` returns `success|failure|null`, and null ("not an
authentication event") is the answer for ~95% of VPN rows: IPsec negotiation, HIP checks,
tunnel-latency reports, pre-login page fetches.

⛔ THE TRAP THAT MAKES THIS A MODULE: PAN-OS writes `status=success` on rows that are NOT logins.
`portal-prelogin`/`before-login` carried success on 3,399 rows in three hours — the portal serving
its page to an anonymous browser, carrying no username. `gateway-connected`/`gateway-register`/
`gateway-setup-ipsec` also carry success and are later stages of the SAME login. So the rule is
gate on the EVENT ID first, then read status; reading status alone inflates successful logins by
roughly an order of magnitude.

⛔ COVERAGE IS LOPSIDED. Measured over 12h: Fortinet logged 2,037 `ssl-login-fail` against ~4
successes — its SSL-VPN success logids are effectively absent, which is a DEVICE-SIDE logging
setting. The UI renders that as "not reported", never 0, and shows NO fleet-wide success/failure
ratio: it would be a Palo Alto ratio with Fortinet's failures in the denominator.

Two attack rules, no score and no severity band (CLAUDE.md bans that class of unfounded escalation):
  A `findUsernameSprayers()` — one address, >= 5 DISTINCT usernames, zero successes. The
    discriminator is the username count, not failure volume: a user mistyping a password fails
    against ONE username. Live separation was 18 vs 1.
  B `findFailureOnlyCountries()` — a country with failures and no successes. ⛔ DISABLED unless a
    vendor actually reported a success in the window; applied to Fortinet data it would flag every
    country including Thailand, where the real users are.

⛔ Private-range pseudo-countries are bucketed, never ranked: PAN-OS writes
"172.16.0.0-172.31.255.255" into the country field and FortiOS writes "Reserved". Both are the
vendor's own answer, kept verbatim, but neither is a location.

Reads `syslog_vpn_auth_hourly`, NEVER raw `syslog_events` — the equivalent raw query was measured at
85.6 SECONDS over 24h (the log_class index finds the rows; they are ~84k needles across a 26 GB
partition, costing 38,502 cold reads).

## `PAN_GLOBALPROTECT` map in `lib/syslog/vendorParsers.js` (added 2026-09-09)

GlobalProtect's own positional map — eventId 8, stage 9, srcUser 12, srcRegion 13, publicIp 15,
error 26, description 27, status 28 — VERIFIED against captured lines from TUM-FW-ACTIVE, counted
field by field across three subtypes. Separate from PAN_COMMON because PAN_COMMON is not common past
index 7; reading it here produced srcIp="vsys1" and application="SM-A066B-<hostid>".

⛔ Index 27 is a QUOTED description genuinely containing commas ("Pre-tunnel latency: 34ms,
Post-tunnel latency: 26ms"), so this must be read with splitCsv() — a naive split shifts the status
at 28. ⛔ Index 4 is the Threat/Content type ("0"), NOT a subtype; the real one is the Event ID at 8.
Fortinet VPN rows carry the peer as `remip=`, not `srcip=`, which is why src_ip was NULL on 100% of
them.

## `lib/engines/ruleChangeRequests.js` (added 2026-09-09, v2.93.0)

The rule-cleanup loop — roadmap Tier 1 item 1. Propose rules for removal, hand the list to whoever
edits the firewall, then **verify against the re-collected ruleset whether they actually went**.

⛔ **The verify half is the whole point.** Listing unused rules is not novel; ManageEngine Firewall
Analyzer has done it for years by inferring usage from logs. SecVault re-collects the ruleset on a
schedule, so it can *state* whether the change was made instead of asking someone to remember. If
this ever degrades into an export button the feature has lost its reason to exist.

Exports: `getCleanupCandidates`, `createRequest`, `submitRequest`, `abandonRequest`,
`verifyRequestsForDevice`, `listRequests`, `getRequest`, plus `REMOVABLE_FINDING_TYPES` /
`VALID_STATUS`.

**Added v2.225.0** (approval + non-deletion request types): `APPROVAL_STATES`, `REQUEST_TYPES`,
`DELETION_TYPE`, `VERIFICATION_NOT_SUPPORTED`, `OPERATOR_REQUEST_FINDING`, `isDeletionType`,
`normaliseRequestType`, `verificationSupport`, `submissionBlock`, `approveRequest`,
`rejectRequest`.

- `submissionBlock(state)` is PURE and is the single definition of "may this be submitted". The
  route reads it for its message and the client imports it to disable the button, so there is no
  second copy of the gate — but it is **not** the guarantee: that is
  `WHERE status='draft' AND approval_state IN ('not_required','approved')` on the UPDATE, and a test
  pins the two against each other. An unrecognised state refuses.
- `approveRequest` / `rejectRequest` write the approval columns **only**. ⛔ An approval can never
  produce a `verified` — see the Rule cleanup loop bullet in CLAUDE.md. Self-approval is refused in
  JS and again in the SQL, fails closed on an unknown identity, and surfaces as **409** because the
  caller does hold the capability.
- `normaliseRequestType` is deliberately **not** called `resolveRequestType`: the existing
  "no transition marks a request done by hand" guard bans any export matching
  `/complete|markDone|resolve/i`, and that guard is worth more than the nicer name.
- `verificationSupport(type)` returns whether this product can confirm a change of that kind.
  ⛔ **ABSENT/NULL means DELETION** (the column's DEFAULT, and what a projection that omitted the
  column yields); an **unrecognised string** means `not_supported`. Opposite instructions:
  `not_supported` is terminal, so failing closed on an absent value would silently stop verification
  fleet-wide.

- `REMOVABLE_FINDING_TYPES` = `unused` | `redundant` | `shadow`. Deliberately **not** every finding
  type: `overly_permissive` means "tighten this", not "delete it", and putting it in a deletion
  list would invite exactly the wrong action.
- `getCleanupCandidates(pool, deviceId)` returns **`{ eligible, withheld }`** — both lists, always.
  A cleanup screen that shows 21 candidates without saying 9 more were held back looks complete and
  is not, so the exclusion is part of the contract rather than an internal filter.
  Two exclusions, each with a `reason` string:
  1. **`hit_count IS NULL` — never measured.** 164 of 1,716 rules on the live fleet, because
     Fortinet SSH / Sangfor / Palo Alto SSH cannot report hit counts at all. "We cannot tell whether
     this rule is used" is not a reason to delete it. ⛔ A measured `0` is the opposite — it is the
     device's own counter affirmatively reporting no matches, and it is the evidence the whole
     feature runs on.
  2. **`rule_id_vendor IS NULL` — no durable identity.** The rule could be proposed and then never
     verified, leaving the request unverifiable forever, which looks like progress and is not.
  Dismissed findings are dropped silently — a dismissal is a decision, not a measurement gap.
- `createRequest` **re-validates server-side** against `getCleanupCandidates` and throws naming the
  offending rules. It does not silently shorten the request: the operator would otherwise believe a
  rule was queued that never was. The UI filter is a convenience; this is the guarantee.
- `verifyRequestsForDevice(pool, deviceId)` **never throws** — it returns
  `{checked, removed, stillPresent, unverifiable, error}`, because it runs as a post-step of
  `collectAndStore` and a bookkeeping problem must never break a collection run.
  ⛔ It requires `devices.last_rules_collected_at > submitted_at` **strictly** before concluding
  anything. `firewall_rules` is DELETEd and reinserted on every successful pull, so "the rule is
  absent" only means something if a pull succeeded after the request was raised. Without that guard
  a device whose rule collection has been failing reports every requested rule as `removed` —
  turning a collection outage into a fabricated success, the worst direction this feature can be
  wrong in. It also re-checks items already marked `unverifiable`, so a request unsticks itself once
  collection recovers.
  ⛔ The parent rollup promotes to `partial` only when no item is still `pending`/`unverifiable` —
  `partial` means "we looked and some were not done", which is a claim an unverifiable item does not
  support.

Pinned by `tests/ruleChangeRequests.test.js` (25 assertions), which covers the "we could not
measure this" case for both halves: unmeasured `hit_count`, missing `rule_id_vendor`, no successful
pull since submission, and a pull landing in the same instant as the submission.

### `ruleChangeRequests.js` — four contract fixes made during the UI build (same day)

Found by building the surface against it, all four in the "a record that quietly says less than the
truth" family:

1. ⛔ **`eligible` is one row per FINDING; a request stores one item per RULE.** 10 rules on the
   live fleet carry two or three removable findings at once (`Block-Line-Streaming` is unused AND
   shadowed AND redundant). `createRequest` built its lookup with a plain last-wins `Map`, so the
   stored `evidence` kept ONE reason and the exported request would give a reviewer one where three
   were found — and it is **not re-derivable later**, because `firewall_rules` and
   `rule_analysis_results` are both rebuilt on every pull. Now merged by `mergeByRule()`:
   `evidence.findings` holds all of them, and the single `finding_type` column takes the
   WORST-severity finding rather than the alphabetically first.
2. `eligible` and `withheld` now share ONE row shape (`shape(r)`), so a caller can render a
   held-back rule in the same table as an offered one. If showing the exclusion costs a second
   query, the exclusion is what gets dropped. ⛔ `hitCount` stays **null** on a withheld row — it is
   the unmeasured value that caused the exclusion.
3. `abandonRequest` was doing `note = COALESCE($2, note)`, overwriting the INSTRUCTION written for
   whoever edits the firewall with the abandon reason. New `rule_change_requests.abandon_reason`
   column; `note` is never touched.
4. ⛔ The status rollup's `NOT EXISTS (… outcome <> 'removed')` is **vacuously true for a request
   with zero items**, which would flip it to `verified` — a fabricated success in the one query
   here that must never produce one. `createRequest` guarantees at least one item so it was
   unreachable, but "unreachable today" is not a property a later caller preserves; every branch is
   now guarded on the request having items. `verified_at` is also stamped for `partial` now, since
   that is the outcome an operator most needs dated.

## Security-score coverage: "never assessed" vs "assessed, nothing found" (v2.94.0)

⛔ **The same bug existed at BOTH levels and was found from the screen, not the code.** On
2026-09-09 the Devices table showed **OKF(F2) at 100/100** — a perfect security score for the one
firewall in the fleet that had never been collected at all. An operator scanning that column would
skip the only device that needed attention.

`vulnerabilitySubscore` is "how many of N devices carry a patch_now/scheduled finding". Feeding it
EVERY active device as N counts a never-assessed device as an assessed-and-clean one. Both call
sites did this:

- `lib/engines/deviceInventory.js` `decorate()` — passed `activeDevices: 1` unconditionally. Now
  gated on `last_cve_assessed_at IS NOT NULL OR assessment_count > 0`, passing `null` otherwise so
  the engine drops the 40% component from the denominator. Hygiene and compliance were already
  correct here; only vulnerability was not.
- `lib/engines/fleetHeadline.js` `getDeviceCounts()` — passed `devices.total`. Now returns a
  SEPARATE `cve_assessed` count, and `getFleetHeadline` uses that as `activeDevices`. Measured live:
  16 active / 15 assessed took the vulnerability component from 51 to **48**.

⛔ **The number that matters is not that 3-point gap, it is the FRESH INSTALL.** With nothing
assessed, `total` as the denominator scores vulnerability a perfect 100 at its full 40% weight, and
the dashboard headline announces excellent security for a fleet SecVault has never looked at.

⛔ **A measured ZERO must keep scoring well.** Only NEVER-ASSESSED becomes unmeasurable. The fix is
about evidence that a run happened, never about the counts being zero — do not "harden" this by
making zero pessimistic.

⛔ The two coverage signals are **ORed**, matching `computeTiles`/`CveCell`/`deviceInventory`: a
timestamp proves a run happened, and surviving assessment rows prove one happened even if it
predates the column. ANDing them reports the whole fleet unmeasured until the matcher next runs.

⛔ **Dropping devices from the denominator is correct but must be SAID.** `getFleetHeadline` returns
`devicesCveAssessed` and `HeadlineStats.js` renders "N firewalls not yet assessed for
vulnerabilities and left out of this score". A fleet number quietly averaged over fewer devices than
the fleet on screen is its own dishonesty.

⛔ `lib/engines/dashboardSnapshot.js` persists this nightly, so rows written before v2.94.0 carry
the optimistic value permanently. Past snapshots are not rewritten — same stance as the missed-
snapshot backfill.

Pinned by `tests/deviceSecurityScoreCoverage.test.js`, including the counter-test that a measured
zero still scores 100.

## `lib/engines/deviceDiscovery.js` — the `managed` correlation kind (v2.94.0)

⛔ **A discovered sender was never reconciled against the inventory.** Reported from the screen
2026-09-09: `/devices/discovered` listed `FG200ETK18912640_OkeanosFOOD` at `10.204.6.1` under
"These addresses match nothing SecVault knows" — while that address WAS `devices.mgmt_ip` for the
active, collected device `OKF(F2)`. Discovery had worked correctly (the device was added at 03:52,
the row was last seen unmatched at 03:00); nothing ever went back and re-checked.

Correlation previously covered `device_ha_status.peer_mgmt_ip` and `device_syslog_sources.source_ip`
but **not `devices.mgmt_ip`** — the most obvious match of all. New fourth kind, `managed`, plus a
`normalizeAddress()` helper.

⛔ **THE TYPE TRAP THAT HID IT.** `devices.mgmt_ip` is **TEXT**; `discovered_devices.source_ip` (and
every `syslog_*.source_ip`) is **INET**. pg renders the INET as `10.204.6.1/32`, so a direct
comparison silently never matches, and `host()` is no help because `host(text)` does not exist —
which is exactly how this survived. Matching is therefore done in JS after normalisation:
- INET side: trim, lowercase, strip a trailing `/nn` rendering artefact.
- TEXT side: trim, lowercase, **mask NOT stripped** — a `mgmt_ip` of `10.204.6.0/24` is a SUBNET,
  not an address, so anything still containing `/` normalises to `null` and matches nothing.
- `null`/blank on either side never matches another `null` — two missing facts must not manufacture
  a device match.

⛔ **Deliberately NOT a SQL join.** `d.mgmt_ip::inet = dd.source_ip` throws for the WHOLE query the
first time any row holds a hostname or a typo, taking the page down instead of failing to match one
sender. A test asserts the SQL contains no `mgmt_ip::inet`.

⛔ **READ TIME, not write time**, and the reason is specific: `promoted_device_id`/`linked_device_id`
survive a device deletion only because of `ON DELETE SET NULL` plus the existing resurrect `UPDATE`.
A match on `mgmt_ip` has **no foreign key to null out**, so a stored verdict could never be
un-stuck — it would strand the row exactly the way that existing ⛔ comment exists to prevent.
`mgmt_ip` is also editable, so a stamped status goes stale on a renumber. And it would mean writing
`status`, which this file states everywhere is an OPERATOR DECISION, not an observation. Nothing in
the read path writes; a test pins that `getDiscoveredDevices` issues no INSERT/UPDATE/DELETE.

Matches `devices.mgmt_ip` **and** `devices.snmp_host` — the same two columns
`services/collector.js`'s `refreshDeviceMap()` uses to attribute an event, so discovery and
ingestion cannot disagree about what counts as known. Precedence: managed → known-alias → ha-peer.

⛔ **A now-managed sender is SHOWN, not hidden.** It moves to its own group naming the device it
matched, because an operator who remembers reviewing an address needs to know where it went, not to
find it silently vanished. Live result: unmanaged drops from 2 to **1** (StarUnion, genuinely
unmanaged), with OKF(F2)'s address listed as managed.

## Background job runner in `services/engine-worker.js` (v2.94.0)

Claims `background_jobs` via `claimNextJob` every **5 seconds** (a `setInterval`, not a cron task —
this is a button's latency budget, not housekeeping, and node-cron's natural unit is the minute),
with a 5-minute `reapStaleJobs` pass. Drains at most 5 jobs per tick; `jobQueueInFlight` prevents
re-entry.

⛔ **Four containment layers, because CLAUDE.md's rule is that one failed job must never crash the
service:** each handler in its own try/catch (a throw becomes `status:'failed'`); a separate
try/catch around the CLAIM itself (a dead DB just retries next tick); both invoked through the
existing `runTrackedJob` so `shutdown()` waits for in-flight work; and
`require('./deviceDeletion')` is **lazy inside the handler** — a module-scope require of a broken or
missing file would take down every scheduled job in the service, so a bad delete module fails that
one job with "The device was NOT deleted" instead.

⛔ **Startup order in `main()`: reap FIRST, then start the queue, both BEFORE the multi-minute
feed-sync/rule-pull startup passes.** A deploy restart is precisely what strands `running` rows, and
the partial unique index would then block re-queueing that device forever. Starting the queue early
means a Collect Now clicked seconds after a deploy is served rather than queued behind a feed sync.
`shutdown()` calls `stopJobQueue()` first — those timers are NOT in `scheduledTasks`, which
`scheduleJobs()` reassigns wholesale.

### The `rulesCount` tri-state across a job boundary

⛔ `background_jobs` has no JSON column, so the worker writes the structured collect result into
`detail` **as JSON**. That indirection is the whole point: a rendered sentence cannot be re-read by
the client, and JSON carries `null` as `null`. `collectAndStore.rulesCount` → `null|undefined → null`,
else `Number(...)`, explicitly never `?? 0` → `detail` → the route's `normalizeDetail` parses it
back (non-JSON detail, e.g. the delete engine's plain progress strings, passes through as `message`)
→ the component branches on `Number.isFinite`. A genuine `0` says "Collected — 0 rules."; `null` or
absent says "Collected, but the device reported no rule count — the ruleset was NOT updated."
Tests assert no `?? 0`/`|| 0` on any of the three files, matched against COMMENT-STRIPPED source,
since those files document the anti-pattern they must not perform.

### What the operator sees, and the three states that are not failure

⛔ `progress_total` stays **NULL** for a collect — `collectAndStore` reports no step count and the
worker does not invent one — so "0 of 0" never renders; a count with no total shows
"(N so far — total not known)".

⛔ **A failed POLL is not a failed JOB.** After 2 consecutive poll failures the UI flips to
`--unmeasured` (no hue) with "Status unknown — SecVault could not read the job. The collect may
still be running." Never red, never "failed". The 20-minute client ceiling behaves the same way and
explicitly does not declare failure; the engine's 30-minute reaper is what actually decides, and it
writes `failed` with "whether the work completed is unknown", never `succeeded`.

A double-click follows the incumbent job rather than opening a second SSH session, via the partial
unique index on `background_jobs`.

⛔ **Test Connectivity stays SYNCHRONOUS** — one probe, not a three-capability collection. Do not
"consistently" background it; the latency it has is the latency it should have.

## `lib/engines/deviceDeletion.js` (added 2026-09-09, v2.94.0; the fold bounded in v2.244.4)

⛔ **STAGE 1b — `foldIndicatorHits()` (roadmap row 87b, v2.244.4).** The `indicator_hits` fold
used to be ONE UNBOUNDED STATEMENT inside stage 3's transaction, after the `FOR UPDATE` — so it
held the exclusive `devices` row lock, the one the collector needs a `FOR KEY SHARE` on to insert
ANY event for ANY device, for however long it took. `DEFAULTS.rollupBatchSize` is 5000 and nothing
applied it; the comment above that constant CLAIMED this table was in its batch class, which is how
it stayed hidden. ⛔ **The bulk is now folded BEFORE the lock**, in bounded batches, exactly as
`ROLLUP_TABLES` already are; stage 3 keeps the fold as its MOP-UP, still unbounded and still inside
the transaction, because that statement is the GUARANTEE the 23505 cannot happen and a bounded
guarantee is not one. ⛔ **It may RACE, deliberately** — a hit inserted after a batch passed over
it is left for the mop-up; making this half race-free means taking the lock here, the thing being
avoided. ⛔ **THE LOOP TERMINATES ON ROWS SCANNED, NEVER ROWS FOLDED.** Most of a batch does not
collide, so `deleteRollupRows`' own `n < batchSize` early return (copied here, the obvious edit)
folds the first batch and declares itself finished with the rest of the table untouched; the
statement reports `scanned` alongside `folded` and only `scanned` decides. ⛔ **A KEYSET CURSOR on
`id`, not a bare LIMIT**: folded rows are deleted and non-colliding ones are not, so a plain LIMIT
re-reads the survivors for ever. `indicator_hits.id` is a **UUID**, not the `BIGSERIAL` every rollup
carries, so `MIN_UUID` is the starting sentinel. ⛔ `summary.moppedUpHitRows` finally records what
`deleteDeviceRow` has always returned and nothing ever read — a large value means stage 1b is
racing more than expected, which is only visible because it is now recorded.

`runDeviceDeleteJob(pool, job, { onProgress })` → summary; throws `DeviceDeleteError`. Executed by
the engine worker's job queue. ⛔ It never calls `finishJob` — the worker claimed the job, so the
worker owns the terminal status.

Three stages, each in SEPARATE transactions (so committed progress is a fact on disk and a re-run
resumes):

1. **DELETE derived rollup rows**, 11 `syslog_*_hourly` tables, batches of 5,000. `syslog_rollup_hourly`
   first — it is the only one that can fail the whole delete (see gotchas.md's 23505 entry).
2. **Batch-NULL `syslog_events.device_id`**, 20,000/batch with a 200 ms pause, each its own
   transaction. ⛔ Raw events are FORENSIC EVIDENCE and are never deleted — the device record goes,
   the logs stay. Setting an FK column to NULL takes no lock on `devices`, so the collector keeps
   inserting throughout; this is the stage that used to run *inside* the delete and stall ingestion.
3. **DELETE the device row**, one short transaction.

⛔ **23505 is impossible by construction, not by luck.** Stage 1 runs minutes before stage 3 and the
rollup sweep runs every few minutes, so a fresh row can re-arm the collision in the gap. Stage 3
therefore does, in ONE transaction and in this order: `SELECT … FROM devices WHERE id=$1 FOR UPDATE`
→ `DELETE FROM syslog_rollup_hourly WHERE device_id=$1` → `DELETE FROM devices`.

⛔ **Partial failure is reported with what actually committed** — "4,102 rollup rows deleted;
1,240,000 raw events unlinked (kept); device row: not reached. Re-running resumes from here." Never
a bare failure, and never a success that was not observed.

## Adapter exports added 2026-09-09 (failed-read contract sweep)

- `lib/adapters/checkpoint/parser.js` → **`parseLayeredRulebasePages(layerGroups)`** — multi-layer
  rulebase assembly with continuous `sequence_number` renumbering. Single-layer delegates straight
  to `parseRulebasePages`, so existing collections are byte-identical.
- `lib/adapters/sangfor/parser.js` → **`detectCliRejection(output)`** — a NEGATIVE guard only. It
  is bounded to two shapes (the FIRST non-empty line matches a rejection pattern, or the whole
  response is ≤6 non-empty lines and any line does) specifically so a real config containing
  "error" or "invalid input" inside an object name cannot be discarded as a rejection. ⛔ No
  positive-anchor parser was invented — CLAUDE.md forbids writing a parser for hardware that cannot
  be tested, and no live Sangfor device exists. A device on an unlisted dialect now fails LOUDLY
  instead of storing a banner as its config.

## `lib/syslog/vpnAuthStats.js` — country grouping for Unusual Sources (v2.99.0)

New exports: **`groupSourcesByCountry`**, **`heatBand`**, **`SOURCES_PER_COUNTRY`**.

`/vpn` → Login Locations listed **247 flagged sources as a flat list**, one stanza each, which the
operator had to scroll through endlessly. Now grouped into country rows (11 on the live fleet),
each expanding to its sources and then to the per-source evidence — all server-rendered
`<details>/<summary>`, no client JS.

⛔ **The worst offender is previewed WITHOUT a click.** Collapsing the list is the goal, but burying
the address running an 837-username spray behind two expansions would be a worse product than the
scrolling. Every country row prints its worst source inline, and that preview survives group
truncation (pinned by test).

⛔ **Two different "country" counts, and they must not be conflated.** ~20 countries have ANY
authentication attempt; only **11 contain a flagged source**. The header states the flagged number
explicitly for that reason.

⛔ **Grouping happens on the NORMALISED country**, because Fortinet reports names (`United States`)
and Palo Alto reports ISO codes (`US`) — grouping on the raw value splits one country into two rows.
A source with no resolvable geo gets its OWN group with `country: null` (never an invented
`"Unknown"`), drawn hueless/hatched at its real proportional width and ranked by failures rather
than sunk to the bottom.

⛔ Heat colour comes from `components/analysis/severityRamp.js`'s `SEVERITY_FILL` — not a seventh
local map, and never blue. `heatBand()` returns `null` (hueless) rather than `'low'` when there is no
denominator: an unrankable group must not be drawn as a mild one.

⛔ **This change is PRESENTATION ONLY.** `findUsernameSprayers` and `findFailureOnlyCountries`'
per-vendor gate are untouched — that gate is what stops the rule flagging Thailand, where the real
users are, and a test pins that Thailand never appears.

## `lib/syslog/vpnPresence.js` (added 2026-09-10, v2.99.0)

`getVpnUserPresence(pool, { days, deviceId })` — the per-user × per-day grid behind the VPN
presence heatmap. Reads `syslog_vpn_auth_hourly`, never raw events.

⛔ **IT MEASURES AUTHENTICATION, NOT CONNECTED TIME, and every surface says so.** A login held open
for eight hours counts as ONE hour here; a client that re-authenticates every 30 minutes counts as
several. The user asked for "how long they were connected" and this is not that — labelling it as
connected time would be a fabricated measurement. True duration needs Phase B's `vpn_sessions`
history.

⛔ **A day with syslog but no SUCCESSFUL-login evidence cannot support a zero for anybody.** The
first live run rendered 2026-09-08 as an earned zero for all 231 users — there were 17 hours of
syslog from 14 firewalls, and zero rows in `syslog_vpn_auth_hourly` because the VPN rollup was not
populating yet. That is now `no-vpn-logs`. When a day has failures but no successes the tooltip says
so explicitly: *a gap in what the firewall reports, not evidence this user stayed away*.

⛔ **Coverage is derived from `syslog_rollup_hourly`, NOT from the VPN table.** Asking "were there
VPN rows that day" cannot tell a dead collector from a quiet Sunday.

⛔ **`usernames_truncated` is honoured in both directions**: a user ABSENT from a capped day is
hatched (their absence proves nothing), and a user PRESENT in one is drawn with a dashed outline and
labelled "AT LEAST", because the count is a floor.

⛔ The fan-out trap that inflated VPN failures 8.4x earlier the same day is pinned here: no query
both unnests `usernames` and sums `event_count`, and a test asserts it. Verified live —
`sum(day.authEvents)` equals a plain `sum(event_count)` over the same window (10,585).

## `lib/engines/vpnSessions.js` — session HISTORY (extended 2026-09-10, v2.99.0)

`storeVpnSessions()` still DELETE+reinserts `vpn_active_sessions` (who is connected RIGHT NOW,
meaning unchanged) and now, in the SAME transaction, upserts `vpn_sessions` history keyed
`(device_id, username, login_time)`. Full rationale and every ⛔ rule: CLAUDE.md's "VPN Session
History" section. Reading side is `getVpnSessionHistory(pool, {deviceId, username, since, until,
openOnly, limit})`.

⛔ `since` filters on OVERLAP, not on `login_time` — a session that began before the window and was
still up inside it belongs in the answer. Filtering on start time alone would hide exactly the
long-running sessions an operator is looking for.

⛔ Retention (`runVpnSessionRetention()`, `VPN_SESSION_RETENTION_DAYS`=365) ages rows on
**`last_seen_at`, not `login_time`** — a session still being observed is never deleted however long
it has been up. It NEVER THROWS (returns `{deleted, retentionDays, error}`) so one table's failure
cannot abort the daily sweep it shares with the other three snapshot tables, which keep their own
180-day window.

⛔ `DEFAULT_VPN_SESSION_RETENTION_DAYS` is EXPORTED from here so the worker and `.env.local.example`
cannot drift from the engine's own default.

## `lib/engines/vpnDetections.js` (added 2026-09-10, v2.100.0)

`getVpnDetections(pool, { hours, baselineDays, now })` — six named VPN detections computed at READ
time over `syslog_vpn_auth_hourly`. No table, no cron job, no env var (the `deviceHealth.js` /
baseline-drift precedent). ⛔ A stored severity would stop matching its own evidence the moment a
threshold moved.

`credential_spray` · `brute_force` · `account_targeted` · `new_country_for_user` · `country_change` ·
`off_hours_success`.

⛔ **`credential_spray` REUSES `vpnAuthStats.findUsernameSprayers()` unchanged** as its candidate set
— it names the finding and attaches evidence, it does not re-derive the flagging. Two files deciding
"is this a sprayer" separately would eventually disagree.

⛔ **Every detection carries `status: 'measured' | 'insufficient_baseline' | 'no_data'`** plus
`baseline: {required, have, unit, satisfied, firstBucketAt}`, and BOTH `findings[]` and
`unverifiable[]`/`unverifiableTotal` (list capped at 25, total always exact). An observation that
could not be judged is COUNTED, never dropped — dropping it makes a gap look like a clean result.

⛔ **"We have never seen this user" (`no-user-baseline`) and "this user has never done this" (a real
finding) are separate code paths and separate output arrays.** Rendering them the same way is the
failed-read-as-a-fact bug in detection form. Live today: `new_country_for_user` and
`off_hours_success` are both `insufficient_baseline` — history is 1.08 days, they need 7 and 14.

⛔ **A device that reports failures but no successes is excluded from every success-dependent
detection, explicitly.** TSR-TL is exactly that. The cost is real and accepted: the fleet's STRONGEST
brute-force candidate (`administrator` ← `179.43.145.110`, Panama, ≥57 attempts over 23h, breadth 1)
is reported as UNVERIFIABLE rather than asserted, because only success-blind devices saw it.

⛔ **`country_change` is NOT impossible travel and must never be relabelled as it.** Verified: no
city and no lat/lon exists anywhere (`syslog_events` carries `src_country` only), so there is no
distance or velocity model to build. It reports the country pair and the hour gap, and its own
caveats state that a commercial VPN, proxy or mobile carrier can change apparent country
legitimately. A `gapHours === 0` row is labelled "same hour" and deliberately avoids "and then" —
two equal bucket timestamps carry no ordering.

⛔ **What keeps Thailand out is the existing SUCCESS GATE, not a country allowlist.** Measured: Thai
NAT gateways do reach spray-shaped username counts (`110.170.190.2` = 7 usernames / 10 failures) but
each also has successes, so `findUsernameSprayers` excludes them. Do not add a geographic allowlist —
it would break the moment an attacker used a Thai host.

Measured false-positive picture, live: of 212 measured spray findings, **0 are Thai-attributed, 0 are
RFC1918/CGNAT, and 0 have ever produced a successful login** anywhere in retained history — 9.9% of
2,137 sources flagged.

## `lib/engines/vpnTrafficAttribution.js` (added 2026-09-10, v2.101.0)

`getVpnUserTraffic(pool, {days, deviceId, username, topUsers, until})` — joins `vpn_sessions.assigned_ip`
against the **`syslog_talker_hourly`** rollup to attribute traffic to NAMED VPN users. Read-time, no
table, no cron job. Also exports the pure `attributeTraffic()`, `normalizeIp`, `clampInt`,
`UNATTRIBUTED_REASONS`.

⛔ **`syslog_talker_hourly` is the ONLY per-address aggregate in the database.** Verified: 174 of 187
live `assigned_ip` values appear in it as `src_ip`, so the join key is empirical, not assumed.
`syslog_blocked_dst_hourly` and `syslog_app_hourly` have NO `src_ip` in their grain, so per-user
destinations and applications are **not possible** and are not approximated — the panel says so.

⛔ **`syslog_events` IS REFUSED, and a test asserts this module never references it.** There is no
index on `src_ip` and partitions are 27 GB/day; a per-user destination query is a full partition scan
against a database taking ~1,000 inserts/sec. An index is not the answer either — at 28M rows/day the
write cost lands on the collector.

⛔ **An hour is attributed ONLY if it falls ENTIRELY inside exactly one session's tenure on that
address.** Partial hour → unattributed. Two sessions overlapping → unattributed AND a recorded
collision (detected across ALL devices, since pools can overlap). No session → gap. Each reason
carries its own bucket/event counts and renders as its own panel, never a footnote.

⛔ **Why that strictness is not paranoia — measured live:** over 7 days of rollup, 3,023 gap buckets
carrying 550,722 events belong to no retained session, versus 2,838 attributed. Two-thirds of
pool-address traffic happened when these sessions did not hold the address. "Most recent holder wins"
would have filed it under a named human being.

⛔ **Coverage is clipped PER GATEWAY, not fleet-wide** (`DEVICE_COVERAGE_SQL`): each session's tenure
is clipped to its own device's first observation. A fleet-wide bound would let a gateway added later
claim weeks its sessions could not be enumerated in — an hour would read as unambiguous while an
invisible second session held the address. Same false unambiguity through the side door. Pinned.

⛔ **Filters are applied AFTER attribution**, so narrowing by user or device can never make an
ambiguous address look clean. Pinned by a test.

Live first run: 226 joinable sessions / 0 unjoinable; **150 of 191 address-hours (78.5%)** and
22,932 of 33,580 events attributed to 105 named users; 1 REAL collision (two different users on one
address, correctly given to neither). Bytes were dense (105/105 measurable) because `bytes_summable`
is true exactly for PAN-OS session-close rows and these gateways are all Palo Alto.

## `lib/engines/vpnTunnelHealth.js` (added 2026-09-10, v2.103.0)

`getVpnTunnelHealth(pool, {now, staleAfterMinutes, pollEvidenceLookbackDays, deviceId})` — site-to-site
IPsec tunnel health, computed at READ time. No table, no cron job (the `deviceHealth.js` precedent).

⛔ **`vpn_ipsec_tunnels` is a LATEST SNAPSHOT** — confirmed live: `count(DISTINCT collected_at)` is
exactly 1 for every device with rows. So **"down since" is NOT derivable**; every tunnel carries
`downSince: null` plus a `downSinceReason`, and the panel states it above the table because
`collected_at` sits right there looking like an answer.

⛔ **A stale snapshot collapses EVERY status to `unmeasured` — including `down`.** A stale "down"
never enters the down list, and fleet counts come only from fresh devices. Live: TSR_EKC held a
34-day-old `up` that was being displayed as current fact.

⛔ **`coverage` is five-valued, never a zero**: `reporting` / `no_rows_polled` / `no_rows_unconfirmed`
/ `unsupported` / `support_unknown`. It uses `device_connectivity_history(source='vpn')`, NOT
`devices.last_rules_collected_at` — that column is stamped by the daily rule/config pull, a different
job. **No column anywhere records a successful TUNNEL pull**, so a tunnel command that failed on a
reachable device is indistinguishable from a device with none configured, and `coverageReason` says so.

⛔ **`downObservable` — reporting tunnels and reporting DOWN tunnels are different capabilities.**
Palo Alto's `show vpn ipsec-sa` and cisco_asa's `show vpn-sessiondb l2l` list ESTABLISHED tunnels
only, so a down tunnel is ABSENT rather than a row saying "down". Live that is **141 of 151 tunnels**.
For those devices the count is CURRENTLY-ESTABLISHED tunnels, not CONFIGURED ones, and a zero in
"Tunnels down" is not a measurement. The UI states this; do not let it read as an all-clear.

⛔ `classifyTunnelStatus` recognises only `up`/`down` — the complete enumeration SecVault's own
adapters write. Anything else is `unknown` AND lands in `unrecognisedStatuses` so the enumeration is
widened on evidence, never on a guess. A lint-shaped test greps the eight adapter sources and fails
if `VENDOR_TUNNEL_SUPPORT` disagrees with which actually define `getVpnTunnels()`.

### `vpnTrafficAttribution` — `result.scope` (added 2026-09-11, v2.104.0)

`attributeTraffic()` now also returns one record per UNATTRIBUTED bucket and per-address `ipTotals`;
`scopeUnattributed(attributed, subjectSessions)` (pure, exported) narrows them to a filtered subject,
and `result.scope` carries the outcome (null when no filter is active).

⛔ **The fleet fields (`unattributed`, `collisions`, `totals`) are UNCHANGED under every filter.** A
bucket that cannot be tied to the subject never vanishes — it stays in the fleet line. `scope ⊆ fleet`
is pinned by a test over every subject. Before this, a filtered view printed the fleet's 728 buckets /
169,066 events as if they were that user's answer, and listed other employees' addresses under their
name.

⛔ **The tie differs PER REASON and each label says which**: `partial_hour` and `collision` are tied by
the subject's OWN session; `gap` is tied by ADDRESS ONLY, because by definition nobody held it then —
so it is labelled "this traffic belongs to NOBODY; it is shown because the address is one they held at
another time". Conflating those two ties would attribute a gap to a person.

⛔ **Filters still apply AFTER attribution** — the rule that stops narrowing making an ambiguous address
look clean. A test asserts the session query takes exactly 3 params (window start/end + ceiling), that
neither the username nor a `device_id =` predicate reaches SQL, and that all pool addresses are still
fetched.

Four zero cases, reusing the existing `{reason, reasonText}` shape: `filter_matched_no_sessions` ·
`no_traffic_on_subject_addresses` · `no_attributable_traffic_for_subject` ·
`nothing_unattributed_for_subject`. ⛔ Only the LAST draws a table — it is a MEASURED zero
(`bucketsConsidered > 0`). The other three draw no table at all, because zeros there would be
fabricated.

Live: `eng_itc_HirunC` scopes to 45 buckets / 10,354 events — **9.9%** of their own traffic, where the
page previously said "27% of all traffic seen". Of 185 named users, 175 have scoped unattributed
traffic and 10 hit the clean-zero branch.

## lib/reports/ — the reporting platform (v2.119.0-v2.121.0)

`chassis.js` — the ONE shared pdfkit drawing surface. Exports palette (`ACCENT NAVY MUTED LIGHT
BORDER GREEN INK STATUS_RED ORANGE YELLOW BLUE UNMEASURED`), text helpers (`pdfSafe`
`installPdfSafeText` `fmtStamp`), layout (`layoutOf` `ensureSpace`) and blocks (`drawBrandMark`
`MARK_RATIO` `drawCover` `sectionTitle` `paragraph` `labelledNote` `drawTable`
`stampHeadersFooters`). ⛔ `drawBrandMark` (v2.199.1) carries the THIRD copy of the mark's
geometry — components/ui/BrandMark.js is JSX and app/icon.svg is a static file, so neither
can be required from the engine; all three say so and change together. ⛔ It CLIPS to the
shield before the even-odd fill: both counters overrun the silhouette by design, and an
unclipped even-odd fill paints those overhangs as solid wedges beside the mark. Only a
RENDERED page shows that, which is how it is verified. ⛔ Extracted in
v2.119.0 from TWO diverged copies (`complianceReport.js` and `ruleChangeRequestReport.js`) — the
change-request copy had grown an `ensureSpace` guard against pdfkit orphaning a table header across
pages and the compliance copy never received it. New report builders MUST use this and must not
hand-roll a cover, table, heading or footer. `drawCover` is parameterised (`fixedGeometry`,
`titleSize`, `footerStamp`) purely to reproduce each pre-existing report's exact geometry.

`catalogue.js` — the single registry. `SCOPES` (`fleet`/`device`/`entity`), `REPORTS`, `reportById`,
`visibleReports(caps)`, `clientSafe(entry)`. Each entry: `id name summary icon contents scope
capability formats optionalDevice? params? builder`. `builder` is a LAZY thunk
(`() => require('./x').generateXPdf`) so the registry stays requireable from a client component
without dragging pdfkit and the engine graph behind it.
⛔ `clientSafe()` is an **ALLOW-LIST**, written as "pick these fields" not "delete builder" — the
next field added might also be a function. It strips `builder`/`capability` and deep-copies `params`.
Passing a raw entry to a client component is what made `/reports` render blank in v2.120.0 with a
bare digest while every test passed and the build was clean.

`reportStats.js` (v2.121.0) — `getReportStats(pool)` / `tilesFor(reportId, stats)`. ONE query of
scalar subqueries (172ms live) feeding the `/reports` panel's headline tiles for all five reports.
⛔ Returns **null** on failure, never a zero-filled object — a Reports page of confident zeros is
indistinguishable from a clean fleet. ⛔ The tiles are an at-a-glance count, NOT the report's own
result (the report applies acknowledgements, coverage rules, caps and the priority tree), and the
panel says so — otherwise every legitimate difference reads as a bug in one of them.

`pdfCompare.js` — `comparePdfs(a, b)` / `contentStreams(buf)`. Decompresses every content stream and
compares DRAWING OPERATORS, normalising `/CreationDate`, `/ModDate`, `/ID` and the report's own
rendered timestamp (which is hex inside `TJ` arrays). Returns `{equal, reason, streams,
firstDifference}` — note the key is `equal`, not `identical`. Used to prove a refactor left an
existing report's output untouched.

Builders, all `generateXPdf(pool, options = {}) -> Promise<Buffer|null>` (null ONLY when a named
record does not exist), each split into a `buildXData` / `renderXPdf` pair so the data half is
testable against a stub pool: `executiveSummary.js` (R1), `ruleHygiene.js` (R3),
`vulnerabilityPosture.js` (R5). `lib/engines/complianceReport.js` and
`lib/engines/ruleChangeRequestReport.js` predate the platform and are registered from where they are.

### The Phase D builders (added 2026-09-15, v2.123.0)

Four more, same contract as above (`generateXPdf(pool, options) -> Promise<Buffer|null>`,
`buildXData`/`renderXPdf` split, chassis-only drawing, engines reused UNCHANGED — none of them
re-implements a verdict, a duration or a status threshold).

`segmentationPosture.js` (R6) — declared zone-to-zone boundaries checked two ways. Reuses
`segmentationData.evaluateSegmentation` + `segmentation.summarise` so the PDF cannot disagree with
the on-screen board. ⛔ Colours the three violations `active > unverified > permitted`, matching
`ACTION_ORDER` rather than the board's old tints — which were ranked backwards and were corrected
in the same release (see CLAUDE.md's Segmentation Intent section). ⛔ `deviceId` narrows WHICH PAIRS
ARE LISTED, never how one was decided: segmentation is an estate-wide judgement and the document
says so, so a narrowed copy cannot be mistaken for the whole policy.

`fleetLifecycle.js` (R7) — renewal planning. ⛔ Derives per-vendor capability from the ADAPTER
REGISTRY (`typeof adapter.getX === 'function'`, nothing connected, nothing called) rather than from
a hardcoded vendor matrix, because CLAUDE.md's prose on Fortinet coverage has now been wrong twice.
⛔ Expiry is FOUR states: a date, perpetual (`expires_raw = 'Never'`), unknown, and `not_licensed`
(FortiOS `'n/a'`, 44 of 305 live rows) which is excluded from the renewal table and counted
separately. ⛔ "No licence rows" is split into `not_supported` (a product limit, hueless) vs
`not_collected` (the device can answer and we have nothing — a failure to chase); identical-looking
in an empty table, completely different owners.

`changeAudit.js` (R8) — what changed, when, and whether anyone reviewed it. ⛔ **Sanitises diff
paths at EXTRACTION**, using `configDiff.js`'s own `PATH_SHAPE_VIOLATION` shape test: a live PAN-OS
`config_diffs` row can carry ~10 KB of raw brace-grammar config *in the path field* (a parser
mis-segmentation `configDiff.js` already documents), which is a config excerpt wearing a key's
clothes. That file names THREE independent render surfaces that each needed fixing; this report was
the FOURTH. Such an entry is reported as **corrupted, never as a credential field** — labelling it
one because the blob happens to contain `phash` would be a confident false claim. ⛔ Separates
"collected, and nothing changed" from "we did not successfully collect" and counts the second;
silence on a change-audit reads as calm. Deliberately does NOT use `finding_acknowledgements` (that
is R3's rule-hygiene review workflow, a different question) or `change_summary` (a cached string
that can be stale or oversized; counts are recomputed from the payload).

`vpnAccessReview.js` (R9) — ⛔ the only entry carrying `VIEW_IDENTITY`; it names individual people,
their source countries and their connection times. ⛔ **States how deep the session record actually
is, directly under the review window on the cover** — `vpn_sessions` began 2026-09-10 and ages on
`VPN_SESSION_RETENTION_DAYS`, so a 365-day review can run over five days of data; the cover
previously asserted "Session history covers <window start> to now" above 411 distinct users.
`historyCoversWindow` is TRI-STATE (`true` / `false` / `null` = could not be read) and `null` never
renders as coverage. ⛔ `getVpnDetections` has no per-device filter, so a device-scoped review
carries FLEET-WIDE detections and says so; and the detection window is clamped at 192h by the
engine, so it is read back from the engine's own answer rather than from what was asked for.

## lib/engines/cloudApps.js + lib/feeds/cloudApps.js — cloud catalogue (v2.125.0)

Names an address or hostname against published cloud address space, so a rule
referencing `outlook.office365.com` or permitting 52.112.0.0/14 is readable instead of opaque.
Live on the reference fleet: **144 of 510 distinct FQDN address objects named (28%)**, plus 53
literal IP objects that fall inside published ranges — 35 of those in Exchange Online space, i.e.
hardcoded Microsoft IPs that break when Microsoft rotates them.

**Engine (pure).** `matchHost` / `matchIp` / `catalogueStatus` / `suggestApplications`.
- ⛔ `unavailable` IS A DISTINCT STATE FROM `no_match`. An empty catalogue means we could not check;
  it never means "not a cloud app". This product installs on segmented networks where the feeds are
  unreachable by design, so that confident negative would be the failed-read-as-a-fact bug in its
  most plausible form. Pinned.
- ⛔ A WILDCARD MATCHES SUBDOMAINS, NEVER THE APEX. Measured cost on this fleet: **8 objects**
  (`microsoft.com`, `office.com`, `office365.com`, `yammer.com`, `lync.com`, …) go unnamed that a
  looser rule would have claimed. Accepted deliberately — under-claiming leaves something
  unlabelled, which is visible and harmless; over-claiming puts a confident wrong name on a rule.
- ⛔ SMALLEST RANGE WINS; two providers claiming the same space is reported `ambiguous`, never
  silently resolved.
- ⛔ A PROVIDER IS NOT AN APPLICATION. AWS's catch-all `AMAZON` is carried verbatim. A feed with no
  service breakdown (Cloudflare) is labelled by provider alone, with `service` honestly null.
- ⛔ THE FEED'S GRANULARITY IS OURS. Microsoft publishes four service areas and 125 of the 144 live
  matches land in its catch-all. Teams can be said; Word cannot.
- ⛔ `catalogueStatus` has FOUR states — `empty` / `stale` / `unknown_age` / `ok`. Stale is still
  USABLE: published ranges move slowly and refusing to name anything from a two-week-old copy is
  worse than naming it with its age attached.
- ⛔ `Number(range_start)` is deliberate — node-pg returns BIGINT as a STRING, and a lexical
  comparison would silently match the wrong ranges.

**Feed.** `syncCloudApps(pool)` → Microsoft 365 / AWS / Google Cloud / Cloudflare, each isolated.
Registered as `cloud_apps` in `feed_sync_log` and run LAST in `runFullSync` so a slow publisher can
never delay the advisory feeds. Live: **11,766 rows in 2.1s.**
- ⛔ A PLAUSIBILITY FLOOR PER SOURCE guards the prune (`MIN_PLAUSIBLE`). A 200 with a truncated body
  must not be able to empty the catalogue — that turns one bad response into "your fleet uses no
  cloud services". Below the floor NOTHING is written or deleted and the sync reports failed.
- ⛔ Deduped on the unique key before insert: Postgres aborts an `ON CONFLICT DO UPDATE` that would
  touch a row twice, so one repeated value would fail an entire sync. Live, Microsoft's 250 parsed
  entries collapse to 226.
- ⛔ IPv6 prefixes are SKIPPED, not stored. The matcher is IPv4; storing rows it can never match
  would overstate coverage.
- Batched via `unnest()` at 1,000 rows per statement — AWS publishes 10,517 prefixes and a row per
  round trip made a sync ten thousand of them.
- `clientRequestId()` keeps Microsoft's GUID stable per install in `settings`, which is what their
  service expects; a fresh GUID per call looks like a new client every sync.

⛔ `suggestApplications()` PROPOSES AND NEVER CREATES. An auto-created application is a declaration
with nobody behind it, which is worse than the stale-but-owned map the competing products ship.

## lib/engines/applicationImpact.js + applicationRetire.js — Phase 2 (v2.129.0)

Both invert the application view: given the declared flows, which RULES matter, and what happens if
one goes. Neither re-implements flow evaluation — both consume `applicationView.evaluateFlowOnDevice`
/ `evaluateAllApplications` unchanged, so "claimed" means exactly what `orphanCoverage` means by it.
Two implementations of "does this rule permit this flow" would eventually disagree, and the wrong one
would be authorising a deletion.

**`applicationImpact.js`** — `buildImpactIndex` (pure) / `impactForRule` / `serialiseImpactIndex` /
`getImpactIndex`. Four states and the three zeroes never look alike (see routes.md). Live: the index
over 16 firewalls takes ~1,053 ms and serialises to 42.6 KB.

**`applicationRetire.js`** — `buildClaimIndex` / `planRetirement` (pure) / `planApplicationRetirement`
/ `retireApplication`. Evaluation runs ONCE per plan; only devices this application actually claims a
rule on are then asked for their cleanup verdict.

### ⛔ What the live fleet does to both, and why it is the RIGHT answer

Neither feature can reach a confident conclusion on this fleet today, and that is the honest outcome
rather than a defect:

- Impact: **29 rules across 12 firewalls** are touched by the one declared application;
  `rulesBreakingSomething = 0` and **`rulesUnknown = 29`**. The column reads "cannot tell" everywhere.
- Retire: **29 claimed, 0 proposed, 29 withheld** — 28 `unverified_evaluation`, 1 `usage_not_measured`.

One root cause, measured: **14 of 16 firewalls carry rules referencing an address or service the
device never reported** (TUFF and TUM 27 each, ITC-SK 22, TSR_EKC 17, HRIS 10). Where that is true,
"only this application claims it" is not established, so nothing may be proposed. Only `OKF(F2)` and
`TUG` evaluate cleanly.

⛔ **Closing that object-collection gap is what makes both features productive here** — not changing
either engine. An engine that concluded anyway would be guessing about a firewall change.

The case the impact feature exists for does already appear: on `TUM(TUTH1)`, `Salaya_TO_SAPRise` is
offered as an `unused` removal candidate with a MEASURED zero hit count — and the declared
application's flows run through it. It renders `2 flows — cannot tell`, naming the application,
above the checkbox that would propose its removal.

## lib/feeds/vendorPsirt.js — the inventory gate (v2.130.0)

`registerVendorPsirt` / `inventoryVendors` / `planVendorPsirts` / `SKIPPED`. Decides which vendor
PSIRT feeds this installation should fetch. See CLAUDE.md's Feed Sources section for the durable
rules; the mechanics:

- `inventoryVendors(pool)` returns `{ok:true, vendors:Set}` or `{ok:false, error}`. ⛔ It NEVER
  returns an empty set on failure — an empty set is an instruction ("skip everything") and a failure
  is not, and a caller cannot tell them apart once that distinction is lost.
- `planVendorPsirts(inventory, registry)` returns one entry per registered feed with `shouldRun` and,
  when skipped, a `reason` that names what still covers the vendor (NVD/CIRCL) and states that
  existing advisories are kept. ⛔ A bare "skipped" reads as "this vendor is no longer watched".
- ⛔ Fails OPEN on `{ok:false}`, `null`, `undefined` or a malformed result. Pinned four ways.
- Registration is keyed by the `devices.vendor` slug EXACTLY, and a test asserts every key exists in
  `VENDOR_META` — a near-miss spelling would compare against the inventory forever without matching,
  i.e. silently mean "never run", which looks identical to the gate working when you own none of that
  vendor.

Live: 11 Palo Alto and 5 Fortinet devices, so both registered feeds run. The four unowned Tier-1
vendors were never PSIRT feeds to begin with; what this changes for them is nothing, and what it
changes the day one is decommissioned is that its feed stops rather than failing quietly forever.

---

## productLicense.js / productLicenseData.js (v2.131.0) — the commercial licence

Pure/plumbing split, same shape as segmentation and workQueue. Full rules in CLAUDE.md's
"Commercial Licensing" section — this is the API surface.

**productLicense.js** (pure; `getServerId()` is the only impure call)
- `getServerId()` → `{serverId, weak, source, hash}`. `SCV-` + 32 hex of
  sha256(hostname + '-' + MachineGuid). ⛔ Falls back to a MAC address, not to '' — NetVault's
  returns '' so every machine failing the same way AND sharing a hostname shares a licence.
  `weak:true` on a fallback, surfaced in the panel rather than presented as certain.
- `deriveServerId(hostname, guid, mac, prefix)` — the testable seam.
- `validateLicenseKey(key, localHash, now)` → `{valid, payload?, error?, code?}` where code is
  `unreadable|wrong_server|wrong_product|expired`. Decrypts the NocVault generator's exact format.
- `serverIdMatches(payloadServerId, localHash)` — ⛔ PREFIX-AGNOSTIC (`SCV-`/`NCV-` both match).
- `coversSecVault(modules)` — ⛔ FAILS CLOSED on empty/missing, the opposite of the satellites.
- `getLicenseStatus({installDate, licenseKey, localHash, deviceCount, now})` → the verdict.
  FIVE statuses; `invalid` is its own, never a silent fall-through to `trial`.
- `deviceAllowance(status, payload)` → limit or **null = unlimited**. ⛔ An absent maxDevices is
  unlimited, not zero (`Number(null)` is 0 and 0 is finite).
- `canAddDevice(verdict)` → `{allowed, reason, code}`. The ONLY thing the device limit does.
- `monitoringAllowed()` → literal `true`, in every state. Pinned by a source-shape test.
- `writeAllowed(verdict)` → false only for `expired`/`invalid`; ⛔ **true for null/undefined** —
  the billing gate fails OPEN.
- `licenceSentence(verdict)` → `{tone, text}`; names the date and the device count, never
  "expiring soon". ⛔ An undeterminable state is `unknown` and HUELESS, never green.
- `bannerFor(info)` — re-exported from **`lib/licenceBanner.js`**, which is a separate,
  IMPORT-FREE module. ⛔ The banner is a `use client` component and this file requires
  `child_process`/`crypto`, so importing it from the browser bundle fails the build outright. The
  rule is not duplicated — one definition, re-exported — and a test asserts `BANNER_STATUS` deep-
  equals `STATUS` so the restated literals cannot drift. Silent on a healthy trial/licence;
  `expired` and `invalid` are NOT dismissible.

**productLicenseData.js** (takes a pool)
- `getLicenseVerdict(pool, {force, now})` — 5-minute cache; ⛔ **only a clean read is cached**, so a
  one-second blip cannot pin the install into "unknown" for five minutes.
- `resolveInstallDate(pool)` — settings first, else derived from the first user account (then the
  oldest device) and written back. ⛔ Deleting the row does not buy a fresh 30 days.
- `countMonitoredDevices(pool)` — `active = true` (same definition the PSIRT gate uses).
  ⛔ Returns **null on failure, never 0**.
- `activateLicense` / `clearLicense` / `invalidate`.
- `licenceBlockForWrite(pool)` / `licenceBlockForNewDevice(pool)` — route guards returning
  `{status, body}` or null. Both ⛔ fail OPEN on an unreadable state.

Enforced in exactly three places: `POST /api/devices` (the licensed unit),
`PUT /api/settings` (inside the admin-field branch only), `POST /api/users`.
`tests/productLicense.test.js` — 35 cases; 7 mutations verified to bite.

---

## ldapRoles.js (v2.134.0) — which role a directory user gets

Pure `resolveRole` + three pool-taking storage functions. Full rules in CLAUDE.md; the surface:

- `resolveRole({groups, mappings})` → `{role, outcome, matched, reason}`.
  Outcomes: `mapped` | `legacy_no_mappings` | `no_matching_group` | `groups_unreadable`.
  ⛔ ZERO mappings → `admin` (legacy ramp, preserves every existing install through the upgrade).
  ⛔ `groups === null` → refused; an unreadable read is not "no groups".
  ⛔ Most privileged match wins.
- `normaliseDn(dn)` — lowercases and trims around commas ONLY; spaces inside a value are
  significant (`CN=Help Desk`).
- `isMappableRole(role)` — validated against rbac's `ASSIGNABLE_ROLES`, never a local list.
- `isPermitted(resolution)` — deliberately not `!!role`.
- `loadMappings(pool, provider = 'ldap')` ⛔ **THROWS** on a read failure; `[]` is an instruction,
  not an absence. ⛔ The `provider` argument (v2.206.0) is what makes this table serve BOTH
  directories; omitting it answers for LDAP, which keeps every existing caller correct.
- `upsertMapping(pool, {groupDn, role, description, provider = 'ldap', displayName})` /
  `deleteMapping`. ⛔ The upsert's `ON CONFLICT` target is `(provider, group_dn_normalised)`,
  matching the index that replaced the old column-level UNIQUE — see schema.md.

`app/api/auth/[...nextauth]/route.js` uses it twice: at `authorize()` (refusing the login when the
mapping table is unreadable) and in `jwt()` on EVERY token use, so a revoked mapping applies at once
rather than at JWT expiry. 24 tests, 7 mutations verified to bite.

## entraRoles.js (v2.206.0) — which role an Entra ID user gets

Phase 1 of `.ai-codex/entra-sso-proposal.md`. ⛔ **IT DELEGATES THE JUDGEMENT TO `ldapRoles`
RATHER THAN RE-IMPLEMENTING IT.** "A directory says this person is in these groups — what role is
that?" is not LDAP-specific, and two files answering it would eventually disagree with the wrong
one granting access. This file owns only what is genuinely different about Entra: the GROUP CLAIM,
which can be absent for a reason that is not "no groups", and the ZERO-MAPPINGS call, which is the
OPPOSITE of LDAP's.

- `OUTCOME` — `mapped` | `no_mappings` | `no_matching_group` | `groups_unreadable` |
  `groups_overage` | `mappings_unreadable` | `mappings_malformed`. ⛔ Every member is returned by
  some input and a test proves it; a seventh (`NOT_CONFIGURED`) that nothing returned and nothing
  read was REMOVED rather than kept for completeness — a dead state in the enum driving an
  authorisation decision invites a branch that can never fire.
- `hasGroupOverage(claims)` — is Entra telling us the claim was TRUNCATED, via
  `_claim_names`/`_claim_sources`? It omits `groups` entirely past ~200 memberships.
- `groupsFromClaims(claims)` → `{groups, overage}`. ⛔ **THREE outcomes, not two**: an array
  (however short), or `null` meaning WE COULD NOT ASK. `null` and `[]` must reach the resolver as
  different things. A user in 201 groups is not a user in zero — and it is the most
  group-assigned accounts, i.e. the customer's administrators, that it would hit.
- `resolveEntraRole({claims, mappings})` → `{role, outcome, matched, reason}`. Checks overage
  FIRST, then an unreadable claim, then zero mappings, then delegates the match to
  `ldapRoles.resolveRole` (most-privileged-match-wins, unchanged; an Entra group GUID simply
  occupies the `groupDn` field).
- `isEntraPermitted(resolution)` — delegates to `ldapRoles.isPermitted`. ⛔ A function, never
  `!!role`: the role must be present AND be one a mapping may grant.
- `decideEntraAccess(pool, claims)` — **the ONE Entra sign-in decision**, called by both
  `callbacks.signIn` and `callbacks.jwt` so the front door and the per-request re-resolution
  cannot disagree.
- `isEntraConfigured(env = process.env)` — all three `ENTRA_*` vars present. ⛔ Unconfigured is
  NOT an error and not a broken button: the provider is never registered, so nothing renders and
  nothing is logged as a fault — the same contract `CVE_HUB_LICENSE_KEY` returning `notRun` has.

⛔ **ZERO MAPPINGS DENY, WHICH IS THE DELIBERATE OPPOSITE OF `ldapRoles`.** LDAP treats an empty
table as "grant `admin`" because it shipped before mappings existed and making empty mean deny
would have locked every installed customer out on the upgrade that delivered it. That reasoning
does not transfer: SecVault has never shipped Entra SSO, so there is no installed base to protect
and failing open would only create a hole. The same call `productLicense.js` makes about `modules`
while the sibling suite apps fail open.

## entraSettings.js — validating and SEQUENCING a change to the trusted directory

Pure decision layer behind `PUT/GET /api/system/entra` (`manage_users`), split out of that route
because the route imports next-auth and could not be tested at all — the same reason
`lib/consoleUrl.js` is "pure and separately tested", for a field that is strictly more dangerous.
Three defects shipped here while it was untestable. Tests: `tests/entraSettingsRoute.test.js`.

- `ENTRA_KEYS` · `ENTRA_FIELD_LABELS` · `REFUSAL_WINDOW_DAYS` (7) · `GUID`
- `normaliseEntraInput(body)` → `{tenantId, clientId, clientSecret, blankedByTrim}`. ⛔ The secret
  is THREE-WAY: `undefined` = keep the stored one, `''` = clear it, a value = replace. It is now
  TRIMMED — `parseEnv` trims on read, so surrounding whitespace never survived the round trip
  anyway, while a pasted trailing NEWLINE hit `setEnvValue`'s line-break refusal. ⛔ A
  whitespace-only secret is `blankedByTrim` and REFUSED, never read as "remove it".
- `duplicateEntraKeys(text, keys)` — pre-flight, using `envFile`'s own `LINE_RE` (one parser, not
  two). ⛔ Following both `.env.local.example` and the setup doc's hand-edit fallback duplicates all
  three keys, which is the reproduced cause of the silent-success bug below.
- `planEntraWrite(input, {storedSecret})` → `{ok, disabling, configured, writes}` |
  `{ok:false, status, error}`. ⛔ **THE WRITE ORDER IS `OFF → CHANGE → ON`**: blank
  `ENTRA_TENANT_ID` first, then the secret and client id, then the real tenant LAST. The route used
  to write the secret first and a comment claimed that left "a tenant WITHOUT a usable secret"; it
  produced the exact inverse — a NEW SECRET beside the OLD TENANT — and since `isEntraConfigured`
  needs all three non-empty, and all three already are on a live install, no partial sequence could
  ever turn the feature off. The order now MAKES that state unreachable instead of asserting it:
  any failure after the first write leaves the tenant blank, so SSO is definitively OFF and local
  accounts are untouched. Costs two extra writes on a secret-only rotation, deliberately.
  ⛔ Blank ids with no secret instruction is a 400 NAMING the Turn-off control — it used to answer
  "must be a GUID", telling the operator to restore the value they had just removed, and the
  `disabling` branch was unreachable from the form at all.
- `applyEntraWrites(writes, write)` → `{ok, landed, changed}` | `{ok:false, failedKey, error,
  landed, backupPath}`. ⛔ **`setEnvValue` RETURNS `{ok:false, error}`; IT DOES NOT THROW** — a
  verdict to INSPECT, not an exception to catch. The route wrapped three bare calls in a
  `try/catch` and read nothing, so every refused write answered HTTP 200 `ok:true` with all three
  keys reported written. `write` is INJECTED, so a test drives every refusal shape with no server.
- `entraWriteFailureAnswer(outcome)` → the 500 body, naming WHICH keys landed and whether SSO is
  now off. ⛔ Labels only, never values.
- `entraRestartPending(saved, running)` → `{pending, fields}`. ⛔ Compares **VALUES, including the
  secret, server-side**; only the field LABEL travels. The panel compared configured-NESS
  (boolean vs boolean, both true on a live install), so a client-secret ROTATION never showed the
  banner — the process kept presenting the REVOKED secret while the UI implied otherwise.
- `refusalQuery(windowDays, limit)` → `{text, values}`. ⛔ Built here so the TIME BOUND is a
  contract a test can assert rather than a line of source; the list had no bound at all, so a
  fixed problem left a permanent amber panel.
- `entraRefusalAnswer(rows, readFailed)` → `{refusals, refusalState, refusalWindowDays,
  refusalNote}`. ⛔ `none` | `some` | `unknown` — a failed log read is NOT an empty list.

⛔ **NOTHING HERE RETURNS THE CLIENT SECRET, AND NOTHING RETURNS `envFile`'s `previous`** — for
`ENTRA_CLIENT_SECRET` that IS the old secret. The console-address route forwards `previous` to its
client; copying that pattern would put a live credential in an HTTP response body.

## deviceScope.js / deviceScopePaths.js / deviceScopeCoverage.js — per-user firewall scoping

Full rules in CLAUDE.md's "Per-user device scoping". The surface:

`lib/deviceScope.js` — pure except the pool-takers.
- `SCOPE_STATES` `unscoped` | `scoped` | `unknown`. ⛔ `unknown` is a FAILED READ and denies
  everywhere; it is a distinct value only so the REASON can be reported.
- `scopeFromRows(rows)` — `null` => unknown, `[]` => unscoped, rows with no usable id => unknown.
- `canSeeDevice` / `filterDevices` / `scopeSqlClause` (⛔ unknown yields ` AND FALSE`, never an
  absent clause) / `isScoped` / `refusalMessage`.
- `loadScopeForSession(session, pool)` — ⛔ **DECIDES ON `session.user.provider`, NEVER ON THE
  SHAPE OF THE ID** (v2.205.0). `SCOPABLE_PROVIDERS` = `{local}`; `UNSCOPABLE_PROVIDERS` =
  `{ldap, entra}` (v2.212.0) => `unscoped`; anything else, including absent, => `unknown`, logged.
  No session, or no usable id for any provider, => `unknown`. The UUID regex survives ONLY as a
  contradiction check on a provider claiming to be local. ⛔ The shape test it replaced was a
  fail-open waiting for a third provider: an Entra `oid` IS a GUID, so an Entra account read as
  local, found zero scope rows, and zero rows means `unscoped` — the whole fleet, silently.
- `scopeAssignmentRefusal(role, deviceIds)` (v2.174.0) → refusal sentence or `null`. ⛔ An account
  holding `manage_users` may not be scoped — the scope endpoint is itself `blocked`, so it would be
  an unrecoverable lockout. Decided on the CAPABILITY; `admin` IS scopable. Clearing is always OK.
- `scopesEmptiedByDeviceDeletion(pool, deviceId)` (v2.174.0) → usernames. ⛔ **THROWS** rather than
  returning `[]` — `[]` here means "safe to delete". Both delete paths call it and refuse on a throw.

`lib/deviceScopePaths.js` — edge-safe (no node imports, no pool), compiles the register to regexes.
- `blockedSurfaceFor(pathname)` / `resolveSurface(patterns, pathname)` (patterns passed in so
  first-match-wins is testable against a synthetic register).
- `pageRefusal(pathname, scope)` (v2.174.0) → `{refused, surface, reason}`. The AUTHORITATIVE page
  verdict, called by `app/(dashboard)/layout.js` with a live scope read, because middleware's
  `getToken()` never runs the `jwt()` callback and its claim can be 30 days old. ⛔ An unresolvable
  pathname refuses NOTHING (middleware did not run; refusing everything would be an outage).
- `PATHNAME_HEADER` — `x-sv-pathname`, set by middleware on the FORWARDED REQUEST. A hint, never a
  permission: overwritten, not appended.
- `surfaceToPattern(file)` — ⛔ strips route groups GENERICALLY (v2.174.0); it previously named
  `app/api/` and `app/(dashboard)/` and dropped anything else, pre-arming an unenforceable block.
- `UNMAPPABLE_BLOCKED` — blocked surfaces that compile to no pattern. Logged loudly at load,
  asserted empty by a test; deliberately not thrown, because middleware imports this module.

`lib/deviceScopeCoverage.js` — `COVERAGE` (4 aware / 88 blocked / 23 no-device-data),
`CLASSIFICATIONS`, `countByClassification`, `isScopeAware`, `touchesDeviceData`, and
`TRANSITIVE_ALLOWED` (v2.174.0) — named exemptions WITH A REASON for surfaces that reach device
data through an import. The transitive check found six routes classified `no-device-data` whose API
backed an already-`blocked` page.

Tests: `tests/deviceScope.test.js`, `tests/deviceScopePaths.test.js`,
`tests/deviceScopeCoverage.test.js`, `tests/deviceScopeEnforcement.test.js` (41 cases, 4 mutations
verified).

## `lib/feeds/cveHub.js` (v2.137.0) — central CVE feed consumer

`fetchAndUpsertHubAdvisories(pool)` -> `{inserted, repaired, updated, unchanged,
degradeRefused, vendorConflict, multiVendorCollapsed, errors, feed_version,
feed_sha256, feed_rows}`; or `{notRun:true, reason}` when `CVE_HUB_LICENSE_KEY` is
unset. Also exports the pure `hasRanges`, `hubIsBetter`, `applyFeed` and the pinned
`FEED_PUBLIC_KEY_SPKI_B64`.

Pulls the Ed25519-signed advisory corpus from `nocvault-eol`
(`/api/v1/cve-feed`). **Exists because this server cannot reach NVD at all** — the
sites' internal public IP ranges overlap NVD's address space. Full rationale,
measurements and the five apply rules are in CLAUDE.md's "Central CVE feed"
section; do not re-derive them here.

The three things most likely to be broken by a well-meaning edit:
- **`hubIsBetter` requires `matchability === 'matched'`**, not merely a non-empty
  array — an `unmatchable` row carrying an array must never overwrite a good local
  one.
- **Rule 3 (never blank out real ranges) is expressed TWICE** — the JS predicate
  and a `WHERE` clause on the `UPDATE`. Removing either leaves the other holding.
- **Signature verification throws.** It is not advisory, and the bytes are verified
  before `JSON.parse`, not after.

Wired in `lib/feeds/index.js` as `runCveHubSync`, running **FIRST in
`runFullSync`** — `advisories.cve_id` is UNIQUE with one vendor, so feed order is
the attribution rule. Logged to `feed_sync_log` as `cve_hub`; `skipped` when not
configured. Tests: `tests/cveHub.test.js` (35 cases).

### ⛔ The repair that reported success and wrote nothing (2026-09-27)

Rule 3 is doubled — a JS predicate and a `WHERE` on the `UPDATE` — and for twelve
consecutive runs the two DISAGREED: `hubIsBetter()` permitted a repair, the
statement refused it, `rowCount` was 0, and the counters still read `updated: 20`.
Live proof: no advisory's `updated_at` fell inside a `cve_hub` window across seven
days while the feed reported twenty repairs per run. The doubling held (nothing bad
was written); the REPORTING did not.

New counters: `statementRefused` / `statementRefusedCves` (permitted then refused),
`repairedCves` (the ids actually written), `insertSkipped` (an INSERT whose
`ON CONFLICT DO NOTHING` wrote nothing — a stale snapshot), plus `considered` and
`unaccounted`.

⛔ **A REFUSED STATEMENT IS AN ERROR, NOT A STATISTIC.** It is pushed into `errors`
(sampled, `REFUSAL_SAMPLE` 8), which is what turns the sync `partial` and puts it on
the status banner. **A counter alone is read by nobody** — that is exactly how this
survived twelve runs.

⛔ **AN ACCOUNTING IDENTITY, CHECKED IN BOTH DIRECTIONS.** `considered` (=
`byCve.size`) is compared against the sum of every branch, and any difference at all
(`!== 0`, not merely a shortfall) pushes its own error. Per-CVE errors are counted
BEFORE the roll-up so a report about the identity cannot satisfy it;
`skippedUnusable` rows never enter `byCve` and are correctly outside the sum.

⛔ **A FEED THAT REPAIRS FOREVER IS NOT REPAIRING.** Pure `repairTrend()` +
`loadRecentRepairCounts()`: `REPAIR_CONVERGENCE_RUNS` (3) consecutive NONZERO repair
runs reports `not_converging` with its own `errors` entry — the same rows are being
rewritten every cycle, which is what a broken guard looks like from outside.
⛔ **An unreadable or too-short history is `unknown`, NEVER `converging`, and
deliberately NOT an error** — a narrow, named exception: this is a DIAGNOSTIC over
our own `feed_sync_log`, and letting a blip reading it turn the sync `partial` would
raise an alarm about CVE DISCOVERY on the strength of a query that has nothing to do
with it.

`fillHourlyGaps(rows, hours, nowMs)` -> densified series, one slot per hour, each `{hour, events, denied, bytesSent, bytesReceived, measured}` (v2.148.0). PURE — no pool, clock is a parameter. ⛔ **A MISSING HOUR IS A GAP, NOT A NARROWER CHART**: the rollup writes no row for an hour in which nothing was stored, so a bar strip mapping only the returned rows spread 14 bars evenly across a 24-hour axis and a ten-hour ingestion outage rendered as an unbroken, healthy-looking series — the one thing a traffic timeline exists to show. ⛔ A filled hour carries `measured:false` and is drawn with `--hatch`, NEVER as a zero bar: no row means nothing was STORED, and a silent firewall is not distinguished from a stopped collector. ⛔ `denied`/bytes stay NULL in a filled hour, so it can move no total — only reveal a hole in the axis. Used by `DeviceTrafficTab` and `SyslogWidgets`; tests `tests/trafficTimelineGaps.test.js`.

⛔ **`getTopRules` returns `rule` (display), `ruleName` and `ruleId` separately** (v2.148.0). It was one `coalesce(rule_name, rule_id)` column, so a caller linking the displayed value into log search as a rule NAME silently searched for what was often an ID and got nothing back — next to a hit count calling that rule the busiest on the firewall.

`lib/syslog/trafficStats.js` — optional device scope (v2.141.0). getTrafficTimeline,
getActionBreakdown, getTopHosts, getTopApplications, getProtocolBreakdown and
getTopBlockedDestinations all take an OPTIONAL trailing `deviceId`; `null` means the
fleet. ⛔ APPENDED, never inserted — reordering would turn an existing caller's `limit`
into a device id. ⛔ An unrecognised id returns NO ROWS, never the fleet. New:
`getDeviceSyslogCoverage(pool, deviceId, hours)` -> `{everSent, inWindow, events,
lastBucket}`, which is what lets a per-device view tell "sends no syslog" from "was
quiet". ⛔ getTopApplications returns `{applications, unclassified}`, NOT an array, and
its unclassified count is scoped too — unscoped it captioned one firewall's list with
the fleet's total.

`getDeviceNamedThreats(pool, deviceId, hours, limit)` -> `{threats[], total}` (v2.142.0).
⛔ A NULL `threat_name` is COUNTED as an explicit `(unnamed)` row, never dropped: live,
946,434 of ITC-SK's 949,950 threat events (99.6%) carry no name, so filtering them would
hide almost the entire threat volume while looking tidier. ⛔ This is ATTACK CONTEXT and
must never feed the CVE priority tree — threat signatures were measured and REJECTED as a
band modifier because they fire on nearly every device.

`getDeviceInboundHits(pool, deviceId, hours, limit)` -> rows from
`syslog_device_inbound_hourly` (v2.142.0) — the same evidence /exposure and `log_hit` are
built on. ⛔ `publicSource` and `allowed` are SEPARATE facts and neither may be collapsed
into the other. ⛔ Ordered by `(public_source AND allowed) DESC` before volume: one allowed
hit on a management port outranks a million blocked scans, and ranking by count buries it.

`getTopRules` also takes the optional trailing `deviceId` now.

## `lib/serverHealth.js` (v2.145.0) — the SERVER, not the fleet

`getServerHealth(pool, opts)` -> `{disks, database, retention, ingest, services, process}`.
Also `diskState`, `volumeFor`, and the five gatherers individually.

⛔ **NOT deviceHealth.js / FleetSystemHealth**, which are about the FIREWALLS' CPU,
memory and licences. This is the box SecVault runs on. The dashboard's `fleet` tab
description used to say "system health" too; it now says "device system health"
because one word apart is how someone reads a firewall's CPU as the server's.

⛔ **EVERY FIGURE IS NULLABLE.** "0 GB free" is an emergency and "we could not read
the volume" is a gap in our own instrumentation; if a failed read becomes a zero
they render identically and the alarming one wins.

⛔ **`diskState` THRESHOLDS ON FREE SPACE, NOT PERCENT.** A 2 TB volume at 90% has
200 GB; a 100 GB volume at 90% has 10, and this product writes ~31 GB/day of raw
syslog. Percentage alone calls the dangerous one healthy. Returns `null`, never
`'ok'`, when the figure is unknown.

⛔ **RETENTION IS COUNTED FROM `pg_tables`, NEVER `count(*)`** — that is a full scan
of ~28M rows per day of retention on a page that renders often.

⛔ **SERVICE LIVENESS IS INFERRED FROM WHAT EACH SERVICE WRITES**, not from `sc.exe`:
NSSM reports a crash-looping process as Running, so the service state is LESS
truthful than the evidence, and asking Windows would mean spawning a process from a
web request. `lastSeen: null` means NEVER (a fresh install) and is reported apart
from an error.

⛔ **NO FLUSHES IS NOT ZERO DROPS.** An absent collector would otherwise render as a
clean ingest — the most reassuring possible way to show nothing is being collected.

⛔ **The PostgreSQL data directory cannot be located from SQL** by the app's role
(`SHOW data_directory` is superuser-only), so it is never claimed to be covered —
only measured when it shares a volume with a path SecVault writes to.

Tests: `tests/serverHealth.test.js` (15 cases, all could-not-measure shaped, plus a
test that the comment stripper in its own source guards actually strips).

## lib/matchedRuleEvidence.js (added 2026-09-25)

`resolveMatchedRules` / `matchedRulesNote` / `matchedRulesReason` / `matchedRulesCell`. Pure, no
pool. Resolves `audit_findings.matched_rule_ids` against the ruleset held NOW, and keeps the count
of what it could not name.

⛔ **"THIS CHECK MATCHED THREE RULES WE CAN NO LONGER NAME" EXPORTED IDENTICALLY TO "THIS CHECK
MATCHED NO RULES"** — an empty cell either way, in the EVIDENCE column of the per-device compliance
CSV an auditor reads, and nothing at all on the check detail page (`RuleEvidenceTable` returned
`null`). `firewall_rules` is fully DELETE+reinserted on every collection, so an id recorded at audit
time is not guaranteed to exist at export time; every call site used
`.map(id => map.get(id)).filter(Boolean)` (or an `id = ANY($1)` that simply returned fewer rows), so
an unresolvable id — and a rule collected with a NULL `rule_name` — vanished with no trace and no
count. CLAUDE.md's failed-read-as-a-fact rule in the highest-stakes column in the product.

⛔ **MEASURED BEFORE THE FIX AND THE LIVE IMPACT WAS ZERO, WHICH IS WHY IT NEEDED A TEST.** Live
2026-09-25: 404 `audit_findings`, 77 carrying matched rule ids, **1,473 ids, all 1,473 resolving,
0 nameless**. The audit runs inside the same collection cycle that reinserts the rules (`detected_at`
is 1-45s after `last_rules_collected_at` on all 16 devices), so the window is seconds wide today. It
widens the moment an audit outlives a collection. Nothing in production would ever have shown this.

⛔ **THREE REASONS, KEPT APART**: `notInRuleset` (a question about the ruleset) / `unnamedInRuleset`
(the vendor collected the rule with no name — the row IS still rendered) / `unusableId` (a defect in
what SecVault stored). Collapsing the third into the first would report a storage bug as a fact
about the customer's firewall.

⛔ **IT MAY NOT SAY "(deleted)".** A failed collection, a partial pull, a re-added device and a
genuine deletion all look the same from here. It also never prints a bare UUID where a name goes.
Following `vpnDetections.js`'s `unverifiable`/`unverifiableTotal`: a caller may shorten the LIST, it
may never shorten the COUNT.

⛔ **ONE COLUMN, NOT A NEW ONE** — the CSV header list is unchanged (that file is saved, scripted
against and attached to audits), so the caveat is bracketed inside the cell it qualifies, ASCII, and
cannot start with a formula character. An empty cell now means exactly one thing: matched nothing.

Consumers: `app/api/compliance/[deviceId]/route.js` (CSV), `compliance/[deviceId]/checks/[findingId]`
+ `compliance/[deviceId]/standards` (pages), `components/compliance/RuleEvidenceTable.js` +
`StandardTabs.js` (on-screen, via the hueless `NotMeasured` vocabulary).

Tests: `tests/matchedRuleEvidence.test.js` (22 cases, 3 mutations verified — including a mutation
that restores the original `.filter(Boolean)` behaviour and is caught by 4 assertions).

## lib/feeds/fixBoundary.js (added 2026-09-27)

`hasUsableFixBoundary(ranges)` / `isUnrecognisedRanges(ranges)` / `hasUsableFixBoundarySql(expr)` —
**ONE shared definition of "this advisory states a usable fix boundary"**, and the whole point is that
it is expressed as BOTH a JS predicate and a SQL fragment **in the same file**, so the doubled guard
this codebase relies on cannot drift into two different answers.

⛔ **THE DEFINITION IS `exclude_fixed === true` (strictly, not truthy) AND A NON-EMPTY TRIMMED `max`.**
A boundary with no `max` NAMES NO VERSION and therefore fixes nothing.

⛔ **THE BUG IT EXISTS TO KILL: `jsonb` CONTAINMENT IS BLIND TO `max`.** The guard was
`@> '[{"exclude_fixed": true}]'`, which cannot express "has a key whose sibling is non-empty", so a
`max`-less boundary SATISFIED it and counted as a stated fix. ⛔ And the same blind test fails the
OTHER WAY in the vendor upserts — refusing a legitimate vendor update — so one wrong predicate
produced opposite errors in two places. `tests/fixBoundary.test.js` runs both halves over one shared
case table and FORBIDS a consumer hand-writing the predicate.

Wired into `lib/feeds/cveHub.js` (all three, including the `UPDATE`'s own `WHERE`), `lib/feeds/fortinet.js`
and `lib/feeds/paloalto.js` (both in `ON CONFLICT`). ⛔ **`paloalto.js` was the file MISSING the guard
entirely** — its `ON CONFLICT` overwrote ranges on a bare `vendor` match — which is what let `cve_hub`
log `updated: 20` on twelve consecutive runs while no advisory's `updated_at` moved in seven days.

## lib/engines/ruleChangeRequestReport.js — `byNameCaveat` (fixed 2026-09-27)

⛔ **THE CAVEAT WAS KEYED ON THE ONE FIELD THAT CAN NEVER CARRY THE VALUE IT TESTED FOR.** It asked
`usageGrade === 'log-name'`, but `usageGrade` is `deviceHits !== null ? 'device' : logGrade` — and
`getCleanupCandidates` only admits a rule with a DEVICE-reported hit count, so on a change request
`usageGrade` is ALWAYS `'device'`. The caveat could not appear on a single row of a single change
request, ever. It now keys on **`logGrade`**, which is how the LOG answer was reached and is
independent of the device counter.

⛔ **A GUARD THAT CANNOT FIRE IS WORSE THAN NO GUARD** — the code reads as handled. Live: **0 of the
202 rules across 9 firewalls carrying `logGrade: 'log-name'` + `usageGrade: 'device'` got the caveat;
it now fires on 232 rules fleet-wide**, in the document somebody uses to delete rules from a firewall.

⛔ **`usageGrade === 'log-name'` IS KEPT AS AN ALIAS, not as the test.** It can only ARISE from
`logGrade === 'log-name'`, so it adds no case — but a caveat only ever REFUSES a deletion, so erring
towards PRINTING it is the safe direction, and an older enriched object missing `logGrade` still
carries its warning.

## lib/engines/remediationVelocity.js + remediationVelocityData.js (A8, v2.192.0)

"How long does a known vulnerability stay open on this fleet" — Kaplan-Meier with right-censoring.
`remediationVelocity.js` is PURE (`buildExposure` / `kaplanMeier` / `summariseVelocity` /
`velocityHeadline` / `daysBetween`, plus `OUTCOMES` / `VELOCITY_CLAIM` / `MEDIAN_NOT_REACHED`);
`remediationVelocityData.js` is the plumbing (`getRemediationVelocity`, `findRemediationEvents`,
`advisoryCovers`, and `OPEN_EXPOSURES_SQL` / `VERSION_HISTORY_SQL` / `ADVISORY_RANGES_SQL`).
Read-time, no table, no cron job. Registered in `scripts/dbCheck.js`'s REGISTRY; surface is
`/vulnerability?tab=velocity`.

Live 2026-09-28 (638 ms; re-verified against the production database while writing this entry):
**246 exposures, 0 remediated, median NOT REACHED in 74 observed days, 3 KEV-listed open ≥69 days,
0 of 16 firewalls have ever changed version** (3,954 version rows, 16 distinct `(device, version)`
pairs), **794 advisories testable, 0 reconstructed events.**

⛔ **`device_cve_assessments.assessed_at` IS NOT AN EXPOSURE CLOCK, AND THE ENGINE IS FORBIDDEN FROM
READING IT** — a test scans the engine source AND `OPEN_EXPOSURES_SQL`, comments stripped. All 246
live rows carry the SAME timestamp, today's, because the row is rewritten on every match run. A
duration measured from it reports every exposure as hours old, forever, resetting every six hours.
The start is instead the LATER of `advisories.created_at` and the device's first
`device_versions.collected_at` — the advisory date alone charges a firewall for weeks before
SecVault had ever collected from it, the device date alone charges it for an advisory that did not
exist yet, and neither is a real exposure.

⛔ **A REMEDIATED EXPOSURE LEAVES NO ROW, SO EVENTS ARE RECONSTRUCTED.** `device_cve_assessments` is
DELETE+reinserted, so a device that moves onto a fixed version simply STOPS HAVING A ROW and the
obvious query ("assessments that disappeared") cannot be written at all. Fed only from that table
the engine reports 0% remediated forever — an ARTEFACT OF THE SCHEMA, indistinguishable from the
true 0% this fleet has. `findRemediationEvents` reconstructs transitions from `device_versions`
(append-only) and reuses `versionComparator.isInRange` UNCHANGED. ⛔ **That path is what makes the
live 0% FALSIFIABLE**: it would have found an event had there been one. Events are dated at the
FIRST OBSERVATION OF THE FIXED VERSION — the late end of
`(before.last_seen_at, after.first_seen_at]` — so a reconstructed time-to-remediate OVER-estimates
while open ages UNDER-estimate, both erring away from flattering us. An exposure that closed while
its advisory also left the corpus is invisible, and that is stated in `caveats`, never folded into
the denominator.

⛔ **TWO CLOCKS, REPORTED SEPARATELY, NEITHER BLENDED.** `daysSinceKnown` (from when SecVault first
held the advisory — what an operator is accountable for) and `daysSincePublished` (from vendor
disclosure — how long the firewall was actually exposed). ⛔ **A MISSING PUBLISH DATE DOES NOT FALL
BACK TO THE OTHER CLOCK**; it stays `null`, or one measurement ships under the other's name.
Measured live: 59 of 246 exposures were published more than 30 days before SecVault ingested them,
mean 27 days, MAX 276 — and **CVE-2025-31514 reads 69 days by our clock and 350 by the vendor's, on
three firewalls**. A single blended figure is wrong in both directions at once. The gap itself is
`unawareDays` (published -> known), summarised as `meanUnawareDays`/`maxUnawareDays`.

⛔ **EVERY DURATION IS A LOWER BOUND** — `isLowerBound: true` on every exposure, left-censored on
both sides: an advisory ingested on the day the feed was switched on was real long before, and 2 of
16 devices sit exactly on the collection-start date (2026-07-16), so for those two the clock is the
install date, not a fact about the firewall. Same contract as
`vpn_sessions.duration_is_lower_bound`, for the same reason.

⛔ **A MEDIAN THAT WAS NEVER REACHED IS `null`** — exported as `MEDIAN_NOT_REACHED`, never the
largest observation. With every subject censored the survival function never crosses 0.5;
substituting the longest observed age would report 74 days as this fleet's median time-to-patch.

⛔ **AN UNREADABLE VERSION PRODUCES NO EVENT, NOT A REMEDIATION.** `advisoryCovers` returns `null`
(never `false`) when it cannot tell, and a `null` on either side of a transition is SKIPPED.
`versionComparator.parseVersion` returns FABRICATED ZEROS for junk, so a naive call tests `0.0.0`
against the range, reads as "not affected" and manufactures a remediation — the same root cause as
`upgradePlan`'s `branchOf` and `clears()` bugs, guarded here by requiring a digit. ⛔ On this page
the fabricated direction is the FLATTERING one and therefore the dangerous one.

⛔ **A NEGATIVE AGE IS `null`**, not 0 and not an absolute value: two clocks disagreeing is not a
measurement. The same call `vpn_sessions` makes on a negative duration.

⛔ **`UNKNOWN_START` IS COUNTED BUT EXCLUDED FROM THE CURVE** — it has no time axis to sit on. It
stays in `summary.unknownStart` and in the `exposures` denominator; dropping it would shrink the
denominator and inflate the remediation rate. At equal times the estimator orders EVENTS BEFORE
CENSORINGS — the standard convention, and it matters: a subject censored at the same instant is
still at risk for that event.

⛔ **A FAILED READ IS NOT AN EMPTY FLEET.** Any of the three queries failing leaves `ok: false`,
`summary: null` and the failing source NAMED in `failures[]`, and no consumer may render a figure
while it is non-empty. A shorter exposure list on this page reads as a fleet that patches better
than it does.

⛔ `OPEN_EXPOSURES_SQL` takes only `version_affected = true` on `active` devices — an advisory that
never applied to the running version was never an exposure, and counting it dilutes the denominator
with work that did not exist. `ADVISORY_RANGES_SQL` takes only `matchability = 'matched'` with a
non-empty range array. `coverage` reports `devicesWithVersionHistory` / `devicesWithAVersionChange`
/ `advisoriesTestable` / `reconstructedEvents` beside three `caveats`, the third of which fires only
when no firewall has been observed changing version at all — without it the 0% is unfalsifiable.

⛔ **`VELOCITY_CLAIM` IS THE ONE SENTENCE THIS ENGINE MAY MAKE**, exported so the UI cannot
paraphrase it into something stronger — the same device as `applicationView`'s `IMPACT_CLAIM` and
A7's `OUTCOME_CLAIM`. `velocityHeadline` refuses `tone: 'ok'` while `allCensored` (nothing was
remediated) and returns `unknown` — never `ok` — both when there are no exposures and when a median
does not exist yet.

Pinned by `tests/remediationVelocity.test.js` (29), `tests/remediationVelocityData.test.js` (16)
and `tests/remediationVelocityView.test.js` (12).

## scripts/seedMockFleet.js + scripts/mockSyslog.js — the staging mock fleet (added 2026-10-01)

Two generators so SecVault can be exercised end to end on a machine with no firewalls attached.
Neither is reachable from the app; both are operator tools run by hand. Pinned by
`tests/mockFixtures.test.js` (19 cases, 17 mutations verified).

**`seedMockFleet.js`** writes four devices, their rules, configs and versions straight into a
database. ⛔ **THREE INDEPENDENT REFUSALS, each separately tested**, because this inserts fabricated
firewalls and a fabricated firewall in the production fleet is indistinguishable from a real one
nobody can find: the host may not be in `PRODUCTION_HOSTS`; the database name must match
`/mock|test|staging|scratch/i`; and `--i-know` must be passed. ⛔ A missing or unparseable
`DATABASE_URL` is REFUSED, never defaulted to localhost — a default would make an unset variable
mean "seed whatever is nearest". Every device name carries the `MOCK-` prefix so it is identifiable
on sight and so the wipe can target it precisely.

⛔ **THE FLEET IS DELIBERATELY UNEVEN, AND THAT IS THE POINT.** A uniformly healthy mock fleet
exercises only the green path, which is the one path this product has never had a bug on. So:
`MOCK-FGT-Branch-01` has `hit_count` NULL throughout (the Fortinet-over-SSH shape — `unused` must
not be claimed from it); `MOCK-PAN-DC-01` has real counts **including a measured zero** (the other
half of the tri-state); `MOCK-FGT-Edge-02` reports version `'unknown'` with a NULL tuple (exercises
`unreadable_running_version`); `MOCK-UNREACHABLE-03` has no rules, no config, no version and a NULL
`last_collected_at` (the coverage-gap path, and never `now()`, which would assert a collection that
never happened). Each of those four properties is pinned by its own test.

**`mockSyslog.js`** emits synthetic FortiOS key=value and PAN-OS positional CSV over UDP, so the
collector → parser → spool → `syslog_events` → rollups → rule-hit-correlation chain runs for real.
Defaults to `127.0.0.1:1514` (no inbound firewall rule needed, no privileged port) and is FINITE
and rate-limited by default — the reference fleet produces ~93M events/day, so an unbounded
generator pointed at a laptop fills its disk. ⛔ Every numeric option is VALIDATED, not coerced:
`Number('fast')` is NaN and every NaN comparison is false, so a typo would silently remove the bound
the flag exists to set.

⛔ **THE GENERATED LINES ARE CHECKED AGAINST THE REAL PARSERS, NOT EYEBALLED — AND THE FIRST DRAFT
FAILED.** `paloAltoLine()` produced output `detectVendor()` returned null for, on two counts that
are invisible when reading the line: the receive-time field is `YYYY/MM/DD` with **SLASHES** (an ISO
`YYYY-MM-DD` fails `PALOALTO_RE` outright), and `PALOALTO_RE` is **ANCHORED**, so the CSV must begin
the syslog MESSAGE — which requires a valid RFC 3164 header for `syslogParser` to strip, or the
frame stays `pri-only` and the message still carries the timestamp and hostname. ⛔ **The failure
would have been silent:** the collector still STORES an unattributed event (correctly — an unmatched
sender is still evidence), so nothing errors; the mock fleet would simply have appeared to produce
no Palo Alto traffic at all, and the obvious conclusion would have been that the collector or the
rollups were broken. Both details are now pinned, and both mutations were verified to fail.

⛔ **THE IDENTIFIERS MUST MATCH THE SEED, NOT MERELY EXIST.** Fortinet correlates on the vendor's
own rule id (`policyid` ↔ `firewall_rules.rule_id_vendor`, which the seed writes as `String(seq)`)
and Palo Alto correlates on the rule NAME. A policyid or name corresponding to no seeded rule parses
perfectly and correlates to nothing, so every rule would read as having no traffic — an `unused`
finding manufactured out of a mismatch between two of our own files. A test asserts the generated
identifiers are a subset of the seeded ones, in both directions of the vendor split.

⛔ **The two vendors exercise DIFFERENT correlation grades on purpose** — an id match authorises a
deletion, a name match deliberately does not — so the mock fleet lights up both halves of the
log-derived usage work, including the name-grade caveat. ⛔ `SENDERS` must match `devices.mgmt_ip`
in the seed or every event stores `device_id NULL` and nothing correlates; that too is pinned.
⛔ The action vocabularies are the REAL ones: FortiGate's `close`/`client-rst` (an established
session that ended, never logged `allow`) and PAN-OS's `reset-both` (which looks like Fortinet's
close family and is a BLOCK).

### Verified end to end over a real UDP socket (2026-10-01)

The generators were run through the collector's OWN chain — socket → `parseSyslogLine` →
`parseVendorPayload` → `buildEvent`, with a device map standing in for the one the collector
refreshes from the database. Everything the collector does except the insert. Result: **360 of 400
datagrams arrived, 0 unattributed** (every one resolved to a vendor AND a device), both correlation
paths populated, all seven real action verbs present.

⛔ **THAT RUN FOUND A REAL FIDELITY GAP, AND IT WAS IN THE DIRECTION THAT LOOKS FINE.** The first
Fortinet generator emitted `date=` and `time=` with no `tz=` and no `eventtime=`. `parseFortinet`
then correctly refused to invent a zone, so **every mock Fortinet event carried a NULL `eventAt`** —
the parser behaving exactly as documented, and the mock fleet testing the timestamp logic not at
all. The live fleet sends both fields. Now ~70% carry a 19-digit nanosecond `eventtime` (the
preferred path), ~20% fall back to `date`+`time`+`tz`, and ~10% carry neither so the refusal itself
is exercised. ⛔ The digit length is pinned, because `parseFortinet` scales by it: a 16-digit value
is read as MICROseconds and resolves to 1970-01-21 — present in the table and outside every time
window and rollup bucket, which is worse than no timestamp at all. All four mutations verified.

⛔ **TWO MEASURED NUMBERS FROM THAT RUN ARE DOCUMENTED RATHER THAN FIXED, because both would
otherwise be misread on the staging box:**

1. **`sent` IS NOT `received`.** 40 of 400 datagrams were lost on LOOPBACK at 400/sec with an 8 MB
   receive buffer — ordinary UDP behaviour under burst. So a shortfall in `syslog_ingest_stats`
   after a mock run is EXPECTED and is not by itself a collector defect; equally, matching numbers
   are not proof there was no loss. The collector's own `dropped` counter is the only thing that
   separates "the buffer overflowed" from "the network lost it". The script prints this caveat on
   every live send, at the point where the confusion happens. (Relevant to the open roadmap item
   that every deploy loses ~200k events while `dropped` reads 0.)
2. **The storage profile is NOT production's.** The action mix is deliberately denial-heavy so both
   branches of `SYSLOG_RAW_MESSAGE=security` are exercised, which keeps the raw line on ~31% of
   rows against the live fleet's ~8.3%. Bytes/row measured against mock traffic over-states
   production by roughly 3x. ⛔ Never size storage from the mock fleet — size from events/sec on the
   real one, per `docs/SIZING-AND-BACKUP.md`.

⛔ **The first version of the verification harness was itself wrong, in two ways worth recording.**
It asserted snake_case field names (`device_id`, `event_time`, `rule_id`) where `buildEvent` returns
camelCase (`deviceId`, `eventAt`, `ruleId`), so it reported every event as unattributed when nothing
was — the "verify field names against the real thing" rule applied to our own internal shape, not
just to vendor APIs. And it parsed inline on the receive path, which lost 54% of the datagrams and
looked exactly like generator loss; the collector buffers first for this reason.

⛔ **The seeder's SQL is pinned against `lib/schema.sql` statically** (31 column references, 0
problems), counting both the `CREATE TABLE` body and every `ALTER TABLE ... ADD COLUMN`. Nothing in
`npm test` can run the seeder — it needs a database, and the Linux dev box has no role to connect as
— so the one failure that would waste the first real attempt is caught without one. A wrong column
name builds clean, passes every static check and fails only when the query runs; it has already cost
time on this project (`rule_action` where the column is `action`) and it is the v2.86.1 outage shape.
The check also asserts THAT IT FOUND SOMETHING, since a regex matching nothing passes every
assertion it never runs.

### Two defects the FIRST REAL RUN found (2026-10-01, local PostgreSQL)

Both were invisible to 24 passing tests and to a UDP round-trip harness, and both are the same
shape: the harness substituted the value the real path derives from its environment.

⛔ **1. NOTHING ATTRIBUTED, AND NOTHING ERRORED.** The collector resolves a device from the
datagram's SOURCE address against `devices.mgmt_ip`. Running on the same box, the generator sent
from loopback — matching no seeded device — so all **1,960 of 2,000** stored events had
`device_id NULL` and rule-hit correlation produced zero rows. The collector was right (an unmatched
sender is still evidence and is still stored); the generator was wrong. ⛔ **The earlier round-trip
harness hid it by FAKING `sourceIp`** — it set the one field the real path reads off the socket, so
it proved the parse chain and nothing about attribution. `mockSyslog.js` now binds one socket per
vendor to that vendor's address and **REFUSES (exit 1) with the exact `ip addr add` / `netsh`
command if it cannot bind**, rather than falling back to loopback and producing a dataset that looks
real and attributes to nothing. `--any-source` overrides it and prints what that costs. After the
fix: 3,950 events, **0 unattributed**, both correlation paths populated.

⛔ **2. THE GENERATOR EMITTED SELF-CONTRADICTORY EVIDENCE.** It picked rule and action
INDEPENDENTLY, so `Deny-All` logged `accept` and `default-deny` logged `allow` — measured, 149 hits
of it. That is not merely unrealistic: **`/segmentation` reads exactly this evidence** to decide
whether a deny-intent zone pair is actually carrying traffic, so the mock data would have
manufactured a violation that exists only because of the generator. Actions are now drawn from the
rule's own intent, and `tests/mockFixtures.test.js` CROSS-CHECKS the generator's intent tables
against the SEEDER's rules rather than restating them, so the two cannot drift. ⛔ `reset-both` is
still permitted on an ALLOW rule and a test requires it to occur — PAN-OS's IPS really does reset an
allowed session, and trimming that would be the opposite error.

**What the first real run proved**, beyond the two fixes: `lib/schema.sql` migrates cleanly into a
**never-migrated** database in 1.4s — the fresh-install case CLAUDE.md records as invisible on every
deployed server — and the seeded tri-state lands exactly as designed (6 unmeasured / 1 measured-zero
/ 4 positive hit counts, one unreadable version with a NULL tuple, one device with nothing collected
and a NULL `last_collected_at`).

## `lib/deviceContext.js` — v2.219.0

`deviceContextFacts(row, {now})` (pure) · `loadDeviceContext(pool, deviceId)` ·
`collectionFreshness` · `postureFigure` · `deviceContextAgeInDays` ·
`REACHABILITY` · `FRESH_AFTER_DAYS` (7, matching `coverageRegister`'s
`STALE_AFTER_DAYS`).

⛔ Every exported name is NAMESPACED. The first draft exported `figure`,
`freshness` and `REACH`; `tests/importIntegrity.test.js` treats any lib/ export
name a page mentions as a helper it must import, and `figure` appears as prose
in 32 other files — the export turned a two-year-old JSX sentence in
`ChangeOutcomeBoard.js` into a build failure in an untouched file.

⛔ Reachability from poll health, never `last_connectivity_ok`. ⛔ Every posture
figure tri-state with `measured` PASSED IN. ⛔ Findings need a ruleset AND a
`device_risk_history` row. ⛔ Drift needs two config snapshots. ⛔ A future
timestamp is `unknown`. ⛔ The loader never throws, returns null, and carries NO
`active = true` filter.

## `lib/deviceNav.js` — v2.219.0

`DEVICE_NAV` (data) · `deviceNavHref` · `activeDeviceNavKey(pathname, tab,
deviceId)` · `visibleDeviceNav({deviceId, pathname, tab, can})`.

Ten destinations: Overview · Policy · Vulnerabilities · Compliance · Changes ·
Logs · VPN · Metrics · Admins · Manage. ⛔ Path beats a stale tab param. ⛔
Suffixes match on a segment boundary. ⛔ An unknown sub-route activates NOTHING.
⛔ `?tab=rules` → Policy and `?tab=config` → Changes, so the two tabs the
overview tiles link to never leave the nav with no active entry. ⛔ Manage is
HIDDEN when no `can` predicate is supplied.

## `lib/analysisTabs.js` — v2.219.0

`ANALYSIS_GROUPS` (data) · `ANALYSIS_TABS` · `DEFAULT_ANALYSIS_TAB` ·
`resolveAnalysisTab` · `groupForAnalysisTab` · `analysisTabRows(deviceId, tab,
href?)`.

Four groups over the fourteen existing leaves. ⛔ The group is DERIVED from the
leaf, never stored in the URL — every `?tab=` value is unchanged. ⛔ The page's
own fourteen-element validation array is gone; this is the one source. ⛔ A group
links to its FIRST leaf. ⛔ The secondary row shows only the active group's
leaves.

## `lib/engines/deviceInventory.js` — `SORT_DIRECTION` added v2.219.0

Maps each sort key to the ARIA token it actually sorts in, for `aria-sort` on
`/devices`' column headers. ⛔ It has to be right rather than plausible: a
screen reader announces it verbatim.

## `lib/logSearchFields.js` — v2.220.0

The log search form's fields as DATA, in three tiers: `essential` (7),
`advanced` (10, behind a disclosure), `hidden` (6 accepted params with no
control, carried as hidden inputs). Plus `advancedIsApplied`, `logFilterChips`,
`withoutLogFilter`, `ALL_FIELD_NAMES`.

⛔ It exists for the COMPLETENESS GUARD: `tests/logSearchFields.test.js`
compares this list against `/logs`' accepted-parameter list, so a param that
the form cannot render (and therefore DELETES on the next submit, widening the
search) fails the build. ⛔ `limit`/`page` are `tier: null` — rendered
elsewhere, never chips. ⛔ An unrecognised param still chips, marked unknown.

## `lib/settingsTabs.js` — v2.220.0

`SETTINGS_GROUPS` (My preferences / Administration / System), `SETTINGS_TABS`,
`LEGACY_TAB_ALIASES`, `resolveSettingsTab`, `visibleSettingsGroups`,
`visibleSettingsTabs`, `groupForSettingsTab`.

⛔ No tab in My preferences may carry a capability — that is the group's
definition. ⛔ An empty group is dropped. ⛔ `general`/`security` kept their keys
though their contents moved. ⛔ The session timeout deliberately stayed personal;
Feed Sync moved to Administration.

## `lib/urlFilters.js` — `dHours` added to NON_FILTER_PARAMS, v2.220.0

The VPN detection window. "Clear filters" dropping it silently reset a 7-day
investigation to 24 hours and changed every number on the page.

## `lib/tableColumns.js` — v2.221.0

`resolveColumns(defs, value)` · `toggleColumn` · `priorityOf`. The `cols` query
parameter names the columns to HIDE. ⛔ In the URL, not localStorage: the tables
are server-rendered, and /devices' saved views store the query string verbatim
so a column choice becomes nameable for free. ⛔ Naming the hidden set means a
column added later appears by default. ⛔ A `required` column cannot be hidden,
guarded in the resolver because the URL can be typed. ⛔ `priority` (1–4, 1 never
drops) is independent of display order.

## `lib/dataHealth.js` — v2.221.0

`describeCollectionHealth(counts)` (pure) · `getCollectionHealth(pool)`. The
header's collection-freshness indicator. ⛔ A separate fact from the feed sync
pill and never merged with it. ⛔ Renders nothing when healthy. ⛔ An unreadable
count is `unknown`, never `ok`. ⛔ "Never collected" and "stale" stay separate
counts. Never throws.

## `lib/settingsTabs.js` — the page is URL-driven since v2.221.0

`resolveSettingsTab` is now called on every render from `useSearchParams`,
replacing a mount-only `?tab=` read that made a link into a tab work only from
off the Settings page.

## `lib/engines/backgroundJobs.js` — `listRecentJobs` added v2.221.0

Recent jobs fleet-wide, newest first, live ones first, in ONE query. Backs
`GET /api/jobs` and the header job panel. ⛔ The device name is LEFT-joined: a
finished delete has no device.

## `lib/feeds/hubFeed.js` (v2.229.0) — the TRUST ANCHOR shared by every hub feed

`FEED_PUBLIC_KEY_SPKI_B64` · `CLOCK_SKEW_TOLERANCE_MS` · `hubUrl()` · `publicKey()` ·
`fetchWithTimeout(url, headers, timeoutMs)` · `verifyFeedBytes({body, signature, expectedSha, label})`
· `stampAge(raw, nowMs)`.

⛔ **IT EXISTS BECAUSE THERE ARE NOW TWO CONSUMERS OF ONE SIGNING KEY.** A second copy of "is this
feed genuine" is the one duplication this product cannot afford: two implementations drift, and the
one that drifts LOOSE imports unverified data into the tables behind the priority decision tree.
`cveHub.js` no longer declares the key — it imports it, and `tests/hubFeed.test.js` asserts the
source does not re-declare one.

⛔ **`verifyFeedBytes` VERIFIES THE EXACT BYTES AND FAILS CLOSED.** The sha256 header is NOT a
second check and is never read as one — it is published by the same party as the body, so it catches
a truncated download and nothing else; the signature is the only thing an attacker cannot also
produce, which is why it is never conditional on the header's presence. A tampered body whose sha
header was updated to match is still refused, and that case is a test.

⛔ **WHAT IS DELIBERATELY NOT SHARED: freshness.** `cveHub.feedFreshness` and `osHub.feedFreshness`
read the same header and reach opposite thresholds (24 hours against 7 days) because they describe
different machines — an hourly automated ingest against a daily watch over a human-curated corpus.
Sharing a threshold would force one of the two to be wrong.

⛔ **`stampAge` HAS FOUR OUTCOMES AND ONLY ONE IS A NUMBER** — missing, unparseable, OFFSETLESS and
in-the-future each return `{ageMs: null}` with a distinct `problem`. An offsetless stamp is refused
rather than guessed: `Date.parse('2026-11-16 06:00:00')` is read in the READER's zone, so on the
reference deployment (UTC+7) a stamp meaning 06:00Z reads 7 hours younger — enough to hide a day of
silence either side of a threshold.

## `lib/feeds/osHub.js` (v2.229.0) — OS/firmware branch lifecycle feed consumer

`fetchAndUpsertOsCycles(pool)` · `fetchSignedOsFeed` · `applyOsFeed` · `feedFreshness` ·
`syncErrors` · `checkCycleRow` · `STALE_AFTER_MS`.

Mirrors `cveHub.js`: same host, same signature scheme, same `x-license-key`, same env vars. **Two
health signals are deliberately INVERTED relative to the CVE feed**, and copying it unchanged would
have made this feed permanently amber for a hub working as designed:

1. **No corpus-advance check.** `generated_at` standing still is the RESTING STATE here — the corpus
   is refreshed by a person against vendor EOL pages that change a few times a year.
2. **A missing `checked_at` is `unknown` and contributes NO error.** It is the hub's known present
   state (its daily source watch has not had a first run), so a `partial` for it would be a chip
   nobody can clear. It is never read as healthy — the state is `unknown` and never claims freshness.
   Once ANY stamp exists, ageing works and a stopped watch reports `stale`.

⛔ **ROWS ABSENT FROM A VERIFIED, NON-EMPTY FEED ARE DELETED.** Safe only because of the two
refusals above it; a retained row would go on telling an operator that a long-dead branch is the
vendor's current statement. ⛔ **A REFUSED ROW IS ALSO DROPPED** — degrade toward "we do not know",
never toward a date the publisher has just contradicted — and the refusal is pushed into `errors`,
so the run reads `partial` rather than quietly losing coverage. ⛔ **AN ALL-REFUSED CORPUS THROWS
AND CHANGES NOTHING**: applying it would empty the table on the strength of a disagreement between
two validators.

## `lib/osBranch.js` (v2.229.0) — is this firewall's OS branch still supported?

PURE. `branchOf` · `branchState` · `classifyBranch` · `branchSentence` · `cycleIsMatchable` ·
`normaliseConfidence` · `isVendorConfirmed` · `summariseBranchStates` · `todayLocal` ·
`BRANCH_CLAIM` · `EXTENDED_CLAIM` · `PRODUCT_FOR_VENDOR` · `UNKNOWN_REASONS` · `OS_BRANCH_VERSION`.

⛔ **`branchOf` IS A MATCHING CONTRACT THAT LIVES ON BOTH SIDES OF A NETWORK.** The hub keys its
corpus on its own `branchOf`; this reduces the version SecVault collected. Disagree by one character
and the join MISSES SILENTLY — every firewall reads "branch unknown" and nothing errors. Leading
zeros are stripped because Cisco writes both `17.9.1` and `17.09.01a` for one branch. An unreadable
version is `null`, never a fabricated `0.0`. `OS_BRANCH_VERSION` (1) tracks the hub's own pin.

⛔ **FOUR STATES.** `extended_end_date` is a SEPARATE date, so `extended_only` is its own state:
reported as supported it hides a contract the customer may not hold, reported as eol it is wrong for
the customers who do. The support-end comparison is INCLUSIVE (the vendor publishes the last
supported day). A row with neither date is `unknown`, never `eol`.

⛔ **FIVE WAYS OF BEING UNKNOWN, NEVER SUMMED**: `no_version`, `unreadable_version`,
`product_not_covered`, `branch_absent`, `cycle_unreadable`. Each sends an operator somewhere
different. An unknown verdict carries NO date and NO confidence.

⛔ **`PRODUCT_FOR_VENDOR` MAPS `paloalto` AND `fortinet` ONLY.** `cisco_asa` is deliberately absent:
an ASA runs ASA Software and Cisco IOS-XE is the Catalyst/ISR OS. The two version spaces happen not
to overlap today, which makes the refusal look cosmetic — it is the only thing standing between this
feature and a confident lifecycle verdict for the wrong operating system.

⛔ **CONFIDENCE IS SURFACED IN THE SENTENCE, NOT ONLY IN A FIELD.** An unrecognised confidence is the
WEAKEST, never the strongest. PAN-OS is `high` (Palo Alto's own table); FortiOS and Cisco IOS-XE are
`low` (endoflife.date).

⛔ **TWO CLAIMS, AND THE SECOND EXISTS BECAUSE THE FIRST WAS AN OVERCLAIM FOR `extended_only`.**
`BRANCH_CLAIM` says a branch past support "no longer carries a vendor commitment to fixes" — never
"no fix will ever ship", which a vendor can still do under enough pressure. `EXTENDED_CLAIM` says
extended support still receives fixes FOR A CONTRACT HOLDER. A test rejects *never*, *guarantee*,
*unpatchable*, *impossible* and *cannot be fixed* in either.

## `lib/osBranchData.js` (v2.229.0) — the reads behind that judgement

`loadOsBranchCorpus` · `loadDeviceBranchSupport` · `loadOpenAdvisoryCounts` ·
`loadUnfixableAdvisories`.

⛔ **A FAILED CORPUS READ THROWS; AN EMPTY TABLE IS `neverSynced`.** Empty is legitimate — before the
feed's first sync, and on every site with no licence key — and a failed read producing the same empty
map would render the identical screen while the corpus sat there intact. ⛔ **Dates come back as TEXT
via `to_char`**, never as a pg `Date`. ⛔ **One `asOf` for the whole fleet**, so two firewalls in one
render cannot straddle a support-end boundary. ⛔ **A firewall with no assessment rows is ABSENT from
`loadOpenAdvisoryCounts`**, and `loadUnfixableAdvisories` reports `openPatchNow: null` for it, never
0 — "nothing affects this firewall" and "this firewall has never been assessed" are different
statements.

## `lib/engines/anomalyDetections.js` — `detectVolumeCollapse` REGISTERED v2.237.9

New exports: `detectVolumeCollapse`, `describeCollapse`, `COLLAPSE_CLAIM`,
`COLLAPSE_DROP_RATIO` / `COLLAPSE_SUSTAIN_DAYS` / `COLLAPSE_MIN_BASELINE_DAYS`.
`DETECTORS` and `ANOMALY_ALERT_TYPES` gain a THIRD member (`volume_collapse` /
`anomaly_volume_collapse`), so the four alert-type registries moved with it:
`notificationDispatch.OPEN_ITEM_FETCHERS`, `notificationChannels.ALERT_TYPES`,
`NotificationsPanel`'s own literal + label map, and `AnomalyPanel`'s
`DETECTOR_LABEL` / `DETECTOR_PHRASE` / `DETECTOR_NOTE`.

⛔ **IT SUBSUMES `device_silent` FINDINGS FOR A COLLAPSED DEVICE, AND THAT IS THE
POINT.** A collapsed firewall reports in gaps, so the silence detector sees each
gap as its own run with its own natural key — measured on production, 38 of 42
fleet-wide findings were `device_silent` on one collapsed firewall. Those runs are
counted and reported ON the collapse finding (`supersededSilenceRuns`, and in the
sentence), never discarded. ⛔ The suppression hides the FINDING, never the
MEASUREMENT: the device is still tallied `measured` in `states.device_silent`, so
the panel's coverage denominator is untouched. ⛔ It fails toward MORE findings —
an empty collapse map suppresses nothing.

⛔ **`describeCollapse` MUST NOT BORROW `device_silent`'s SENTENCE.** "Stopped
sending syslog" is that detector's claim and is FALSE here. `COLLAPSE_CLAIM`
states a FALL IN VOLUME and refuses a cause: SecVault cannot tell a firewall that
stopped GENERATING these events from one that stopped SENDING them. Pinned by
`tests/volumeCollapse.test.js`.

## `lib/engines/anomalyDetectionsData.js` — `loadDailyVolumes` added v2.237.9

Per-device DAILY volume with a fleet-wide judgeability flag per day, over
`COLLAPSE_LOOKBACK_DAYS` (**180**, deliberately NOT the 28-day `LOOKBACK_DAYS`
every other read in that file uses — a 28-day trailing baseline makes a collapse
clear itself while the firewall is still collapsed). Measured at **586ms** against
the live fleet (17 devices, 1,991 grid rows).

⛔ **EVERY ACTIVE FIREWALL, FROM `devices`** — not the set appearing in the
rollups, which is the hole v2.237.3 closed in both other detectors. ⛔ Trimmed to
each device's creation day, so a newly added firewall is not handed gridded zeros.
⛔ **Judgeability is a FLEET fact**: a day SecVault did not cover all 24 hours of
is excluded from every device, or a collector outage reads as the whole fleet
collapsing at once. Today is always partial and so always excluded.

## `lib/engines/anomalyDetectionsData.js` — `loadLastReported` added v2.230.0

⛔ **THE A6 DETECTOR PAIR (`anomalyDetections.js` + `anomalyDetectionsData.js`) IS NOT OTHERWISE
INDEXED HERE** — it is described in `.ai-codex/analytics-proposal.md` and in CLAUDE.md's A6
paragraph. Noted rather than left to be discovered: a reader looking for it in this file will not
find it.

`loadLastReported(pool)` → `Map<deviceId, Date>`: the last hour each device produced ANY
`syslog_rollup_hourly` row, **UNBOUNDED by the evidence window**.

⛔ **IT IS THE ONLY READ IN THAT FILE THAT IGNORES THE WINDOW, AND THAT IS ITS WHOLE PURPOSE.**
`loadReportingGrid` can only report what is inside 28 days, so a firewall dark for 29 produced a
grid byte-identical to one that never existed — and `detectSilence` called it "this device has
never reported", so the most completely silent firewall on the fleet was the one the detector said
nothing about. ⛔ **Widening the grid cannot fix it**, it only moves the boundary; the fact lives
outside the window at every length.

⛔ **PERMANENT ROLLUPS, NEVER `syslog_events`** — one grouped `MAX` over the low-cardinality table,
the same refusal `logSearch.js` and the VPN attribution both record. A test asserts the SQL names
`syslog_rollup_hourly` and carries no `now() -` bound.

⛔ **A DEVICE MISSING FROM THE MAP HAS NEVER REPORTED, and the caller passes that on as an EXPLICIT
`null`.** `detectSilence` reads three answers, not two: a Date (it reported then), `null` (it never
has), and **undefined — nobody asked**, which is reported as its own reason and never collapsed
into either verdict. The read is issued unconditionally, so the wiring cannot be true only on the
happy path.

## `components/work/workItemTypes.js` — one label map, added v2.230.0

`WORK_TYPE_LABEL` + `workTypeLabel(type)`, shared by `WorkQueueBoard` and `WorkQueueFilters`.

⛔ **IT WAS TWO MAPS AND THEY HAD ALREADY DRIFTED.** Measured 2026-11-16 against the sixteen types
`workQueueData.js` emits: the board was missing three (`ingest_silent`, `tunnel_stale`,
`tunnel_unknown`) and the filter dropdown was missing NINE while offering four options —
`application`, `ingest`, `device`, `conformance` — that no source has ever produced, against that
file's own rule that an option which can only ever return nothing is indistinguishable from a
broken filter. Both maps fell through to the RAW TYPE on a miss, so the failure renders a
snake_case identifier rather than failing visibly.

⛔ **A TYPE IS NOT A SOURCE.** `source('tunnel', …)` emits three types; `source('ingest', …)` emits
two. The twelve SOURCE keys are pinned separately in `tests/workQueue.test.js`.

⛔ **THE GUARD IS THE FIX.** `tests/workQueueTypeLabels.test.js` derives the emitted types from the
producer's source (comments stripped first) and fails the build BOTH ways — a type with no label,
and a label for a type nothing emits. One-ended it would have passed over half the defect.
⛔ `workTypeLabel` still falls back to the raw type: a renderer that threw would take the whole
queue down over a cosmetic gap, on the page whose job is saying what is outstanding. The BUILD is
what refuses to ship one.


## lib/syslog/vendorParsers.js — Sophos SFOS (v2.231.0)

New exports: `parseSophos`, `classifySophos`, `parseKeyValueSpanning`, `sophosZoneOffset`,
`looksSophos`. `detectVendor` can now return the slug `sophos`, and `parseVendorPayload`
dispatches to `parseSophos`.

⛔ **`parseKeyValueSpanning` is NOT a replacement for `parseKeyValue`.** Two grammars because the
two devices genuinely differ: SFOS legacy emits unquoted values containing a space
(`ether_type=IPv4 (0x0800)`) which the Fortinet grammar truncates, AND bare orphan tokens with no
key which a naive spanning grammar would absorb into the previous value. See
`.ai-codex/connectors.md` section 13 for the measured counts behind both.

⛔ **Two SHARED vocabularies were extended, not forked**: `NOT_AVAILABLE` in this file gained
`null` (SFOS writes the literal four characters in a field named for a serial, on 100% of captured
lines), and `lib/syslog/actions.js` ALLOWED_ACTIONS gained `allowed`. Both carry the Sophos
evidence inline.

Tests: `tests/sophosSyslog.test.js` (32 cases) against `tests/fixtures/sophosSyslog.js`, which
holds verbatim captured lines for 25 legacy and 24 standard log_ids. The load-bearing case is the
CROSS-FORMAT AGREEMENT test — both formats were captured simultaneously from the same events, so a
mapping wrong in one format shows up as a disagreement between two renderings of one packet. It
found two real bugs that reading either format alone did not.


## lib/adapters/sophos/ (v2.232.0)

`api.js` (XML API transport + response interpretation), `parser.js` (pure XML ->
NormalizedRule/zones/interfaces/objects + config redaction), `console.js` (SSH
device-console transport + its parsers), `index.js` (the SophosAdapter class).

⛔ **Two transports in one adapter**, forced by the device: the XML API has no
version/licence/HA surface and the SSH console cannot list rules.
⛔ **`getLicenses()` is ABSENT, not stubbed** — that is how the optional-capability
contract in `lib/adapters/interface.js` says an adapter declares what it cannot do.
⛔ **`api.interpretResponse()` is a PURE exported function** so the
error-vs-empty-vs-data decision can be exercised; it is the boundary that decides
whether `getRules()` throws or returns `[]`, and `collectAndStore` DELETEs a
device's rules before reinserting.

Full per-decision detail, including every measured count behind it:
`.ai-codex/connectors.md` sections 13 and 13b.

## lib/syslog/junos.js (v2.234.0)

The Junos RFC 5424 + STRUCTURED-DATA grammar, kept out of `vendorParsers.js` for the same reason
`cef.js` is: a distinct, mostly self-describing frame rather than another key=value dialect.

Exports `HEADER_RE`, `JUNOS_APPS`, `JUNOS_MSGID_RE`, `JUNOS_BRIEF_RE`, `JUNOS_FW_FILTER_RE`,
`looksJunosStructured`, `looksJunosBrief`, `parseStructuredData`, `parseJunosFrame`.

- `parseJunosFrame(message)` → `{pri, severity, facility, version, timestamp, hostname, appName,
  procId, msgId, sd, sdIds, text}` or `null`. ⛔ **`severity` is `PRI % 8`**, not the raw PRI —
  Elastic stores the raw composite (165) in `event.severity`, which is a facility+severity pair read
  as a severity. ⛔ **The VERSION digit is optional** (11 of 105 corpus lines omit it).
- `parseStructuredData(rest)` → `{sd, sdIds, text}`. ⛔ **`sd: null` means NO structured data was
  present at all** (19 of 105 lines) and is a different fact from an empty map; a caller testing
  `sd && …` takes the wrong branch if they are collapsed. ⛔ Handles RFC 5424 escaping (`\]`, `\"`,
  `\\`) — scanning to the first `]` truncates a VPN event mid-value and silently drops every key
  after it. ⛔ Accepts typographic quotes U+201C/U+201D as delimiters and **strips** them; Elastic's
  own pipeline leaves them inside the value, producing `'”st0.0”'` as an interface name in an index.
  ⛔ A present-but-EMPTY value is `null`, not `''`.
- `looksJunosStructured` anchors on the APP-NAME/MSGID vocabulary and the `FW:` interface grammar,
  **never on the SD-ID** — see `connectors.md` section 14. It deliberately DECLINES 9 of 105 corpus
  lines (free-prose daemon messages carrying no mapped field), one of which is a generic kernel
  message any Linux host emits.
- `looksJunosBrief` recognises the RFC 3164 default format so a misconfigured SRX becomes a named,
  actionable gap instead of an unattributed line.

## lib/syslog/vendorParsers.js — Juniper (v2.234.0)

`parseJuniper`, `classifyJunos(appName, msgId, isFwFilter)`, `junosAction(msgId, sd)`,
`junosAuthOutcome(msgId)`. ⛔ `classifyJunos` takes `isFwFilter` from the CALLER because the
packet-filter lines have no APP-NAME and no MSGID — computing the class before matching the `FW:`
tail left three fully-populated 5-tuples with `logClass: null`, i.e. real traffic evidence that
every traffic rollup filters out while looking perfectly parsed. ⛔ `junosAction` reads the **MSGID
first and the `action` field second**: `action` names what the security service did, the MSGID names
what the policy did, and the other order lets an IDP drop overwrite a session the policy permitted.

## lib/syslog/sonicos.js + sonicosCatalogue.js (v2.235.0)

The SonicOS Enhanced Syslog grammar and its `m=` dispatch, split out of `vendorParsers.js` because
the tokenizer is NOT the loose key=value grammar the other vendors share.

**`sonicos.js`** — `sonicosBody`, `parseSonicosKv`, `splitSonicosAddress`, `splitSonicosNat`,
`validIpv4`, `validPort`.
- ⛔ `sonicosBody` anchors on the first `id=` **at a token boundary and never on its VALUE**: four
  header shapes exist (`<PRI>` 154, RFC 3164 54, bare host 8, none 4), a `<PRI>` and an RFC 3164
  header NEVER co-occur, and 3 lines carry `id=YYYYYY` because an anonymiser replaced the constant.
- ⛔ `parseSonicosKv` handles **single AND double quotes** (`appName='General UDP'` is the only
  single-quoted key), `\s+` separators (multi-space occurs), and records a **duplicate key** under
  `$dup:<key>` with FIRST WINS rather than dropping it.
- ⛔ `splitSonicosAddress` implements the four validations that make a positional `split(':')` safe
  by construction rather than by luck, and **REFUSES** rather than guessing. The decisive one is the
  interface pattern — `::1` splits to `['','','1']` and only `^[A-Za-z]` stops part[2] being read as
  an interface named "1". Verified against Elastic's independent implementation on **1,724 address
  facets over 220 events, zero mismatches**.
- ⛔ `splitSonicosNat` is a SEPARATE grammar: `ip:port` or a bare `ip`, no interface or hostname
  slot, and the `*V6` variants BRACKET an address carrying a port.

**`sonicosCatalogue.js`** — `classOf(m, gcat)` returns `{logClass, logSubtype, group, source}`.
- ⛔ **`source` is part of the contract**: `vendor` (349 ids from SonicWall's published reference),
  `derived` (21 ids read off a message STRING by us), or `gcat` (inferred from a coarse group).
  Collapsing them is how a guess gets quoted as a vendor fact. A test asserts no derived entry is
  shadowed by a vendor one — `m=713` was, and would have misreported its own provenance.
- ⛔ `c=` is NEVER the class source although it is on 219/220 lines: `c=32` covers Users/Auth,
  Security Services/IPS, Security Services/Attacks AND Firewall Settings/Flood Protection at once.
- ⛔ `gcat=` resolves a class only for groups mapping to exactly ONE class. **Three are deliberately
  omitted**: Security Services (threat/utm, no majority), Firewall Settings (system except Flood
  Protection), and Log — whose catalogued content is all `config` yet which is **observed on 5 web
  site hits**, so mapping it would file browsing as configuration changes.

### v2.244.2 — closing row 86: the guards the v2.244.1 sweep could not write in time (2026-12-03)

Five of the ten defects row 86 recorded, fixed and pinned by BEHAVIOUR. Every new
assertion was mutation-verified; two mutations survived first time and both were
acted on rather than waived.

**`lib/engines/deviceDeletion.js`** — NEW `deviceDeleteScopeRefusal(pool, deviceId, {deviceName})`
→ `{ok, reason, message, accounts}`. The ONE shared verdict and the ONE shared
sentence for "would deleting this firewall widen somebody's access", used by the
`/devices/[id]` enqueue AND by `runDeviceDeleteJob`'s new stage 0. Routes through
`lib/deviceScope.js`'s own query — never a second copy. ⛔ **It NEVER THROWS**,
unlike `scopesEmptiedByDeviceDeletion` beneath it, because a throw from a Server
Action lands in the framework's generic error boundary and a throw in the worker is
an unexplained job failure; a failed read refuses with its own distinct reason
instead. New exports beside it: `SCOPE_BLOCK_LAST_DEVICE`, `SCOPE_BLOCK_UNREADABLE`.
⛔ The `!Array.isArray` arm is a **measured equivalent mutant** and is labelled as
one in the code (the `isInRange` convention): the shared query ends in `rows.map()`,
so every malformed shape reaches the `catch` anyway.

**`lib/engines/workQueueData.js`** — `gatherRuleCleanup`'s `evidence` is now
`x.rules_stale ? 'unmeasured' : 'measured'` (was unconditional `'measured'`), so a
stale-ruleset item bands `verify` rather than `scheduled`. `urgency` and `key` are
UNCHANGED and both are pinned — see CLAUDE.md's Work Queue section for why that
matters to the dispatcher. The stale sentence's hit-count-currency clause is now
conditional on `Number(x.unused) > 0`.

**`components/indicators/IndicatorCoverageNote.js`** — NEW exports
`coverageErrors(read)` → `string[]` and `COVERAGE_UNREADABLE_REASON`. One definition
of "did the coverage read fail", shared by both indicator pages, which previously
never consulted `getHitCoverage().errors` at all. ⛔ An **absent** `errors` key is
read as UNKNOWN and bannered, never as a clean bill of health — so every
`getHitCoverage` stub must now carry `errors: []`. The component's RENDER is
byte-identical.

**`components/indicators/IndicatorSources.js`** — `sourceLink(row)` now emits
`?tab=watchlist&source=…`. It dropped `tab`, so every sources drill-down landed on
Overview with a filter applied and no chip, note or table on screen saying so.

**`components/indicators/IndicatorMatchBreakdown.js`** — `BAR_CELL_STYLE` is
`{flex: '1 1 100%', minWidth: 0}` and the figure is marked up before the bar. Eight
lines of code; the rest of the diff is the measurement. `AXIS_COLUMN`'s 380px
derivation was INVALIDATED by this change and was re-measured rather than left
standing (the knees moved to 400/430); the value is kept at 380 on a restated
justification.

**No change: `components/indicators/IndicatorMatchTrend.js`.** `barHeight(row.matches, max)`
was already correct; what was missing was any assertion that the rendered column
used it. Not touched for the sake of touching it.

### v2.244.1 — the bug sweep over the indicator watchlist (2026-12-03)

A sweep of everything landed between 2026-11-30 and 2026-12-02. Six defects, each
measured by executing the shipping function rather than by reading it. The
library-surface changes are here; the reasoning lives in the code.

**`lib/engines/indicatorWatchlist.js`**
- **NEW export `validateIndicatorPatch(patch)`** → `{ok, errors, normalised}`. Judges
  only the fields PRESENT in a partial edit, reusing the create path's own
  `SEVERITIES`, `dateOrNull`, `textOrNull` and boolean rule — so POST and PATCH
  cannot disagree about what a severity or an expiry is. ⛔ It does NOT decide
  which fields are patchable; that list stays with the columns in
  `indicatorWatchlistData.js`. It exists because the PATCH path had **no value
  validation at all**: an unreadable expiry reached a `::timestamptz` bind and
  surfaced as a 500 carrying the driver's message, a bad severity was stored
  verbatim past the allow-list whose comment calls itself "the only thing
  standing between a typo and a severity nothing recognises", and
  `{"isEnabled":"true"}` DISARMED an indicator while reporting success.
- **`deleteRefusal(args)` now takes `{hitRows, hitMatches}`.** `hitRows` is the
  grain-row count the `ON DELETE RESTRICT` key fires on and is the ONLY thing
  that decides `allowed`; `hitMatches` is the sum of `hit_count` and appears in
  the sentence. ⛔ `hitCount` is still accepted as an alias for `hitRows`,
  because that is what it always held — dropping it would silently change the
  GATE for any un-updated caller. The old sentence read "N recorded matches" off
  the ROW count: production's 9 rows carrying 5,511 matches were announced as
  "9 recorded matches". An unreadable sum is OMITTED, never guessed and never 0.
- **`buildMatchSeries` returns two new fields: `preBoundaryRows` and
  `preBoundaryMatches`,** and `partial` is now true whenever `preBoundaryRows > 0`.
  Matches on a day inside the window but BEFORE `watchedSince` were previously
  discarded with no trace — not in `totalMatches`, not `unreadableRows`, not
  `outOfWindowRows`, `partial` false. Measured: 4,000 matches on one pre-boundary
  day rendering as "7 matches recorded in this window". The cell stays
  `not_watched` (the boundary is what it is); the evidence is counted beside it,
  never summed into the window's total. ⛔ It needs no unusual state, only a
  clock: `hit_date` is the DEVICE-reported event time, so a firewall running
  behind — or a spool replay — produces it. The opposite direction was already
  guarded (`boundarySkewed`); this one was not.
- **`summariseMatchAxis` no longer asserts a measured zero over an unreadable
  row.** The field vocabulary is still seeded with zeros (that zero is the most
  informative number on the surface), but a member no row ever arrived for reads
  `null` once `unreadableItems > 0` — because a row whose `matched_field` could
  not be read might have belonged to it. An OBSERVED member keeps its figure.
  `unattributed`/`unattributedRows` likewise go `null` rather than 0 when a
  device reference was unreadable.

**`lib/engines/indicatorWatchlistData.js`**
- **`shapeIndicatorRow` now uses `matchSum`, like every sibling shaper.** It was
  the only one using a blanket `countOrNull`, so an indicator that had never
  matched reported `hitCount: null` — rendered as "SecVault could not read this
  count" next to `TimeAgo empty="No match"`, and the detail page drew the
  dashed could-not-measure border. 1,261 of production's 1,266 rows; on a clean
  fleet, every row. An ABSENT projection still reads `null`.
- **`getHitTotals(pool, opts)`** takes an optional `indicatorId`. Absent means
  fleet-wide, which is what the page needs; `GET /api/indicators?indicatorId=`
  now scopes it like its two neighbours instead of reporting the whole table
  under one indicator's heading. ⛔ Two COMPLETE statements rather than one with
  an interpolated clause — the interpolation guard in
  `tests/indicatorsRoute.test.js` refused the first draft, correctly.
- **NEW export `OFFSET_CEILING` (2147483647)** — int4's maximum, the bound every
  paged read's `OFFSET $n::int` actually has. `clampOffset` clamps DOWN to it.
  Beyond it PostgreSQL raises 22003, so the route answered 200 with
  `{ok:false, error:'value out of range for type integer'}` and the page drew a
  read-failure banner over a healthy watchlist.
- **`countHitsFor` returns `{rows, matches}`** from one statement.
- **`deleteIndicator` returns `hitCount` beside `hitRows`** on every branch.

**`lib/engines/indicatorWindow.js`**
- `requestedOffset` is bounded by the imported `OFFSET_CEILING`, so an absurd
  `?page=` lands in the documented clamp-and-re-read path instead of failing the
  first read. Any `?page=` at or above ~85,899,347 previously rendered "the
  watchlist could not be read", with no stale-page note, because the recovery
  path requires the first read to have SUCCEEDED.

**`lib/engines/indicatorHitRetention.js`**
- One unreadable hit sum now makes BOTH match figures `null` instead of summing
  across the buckets that parsed: a classify returning `{deletable: 5 rows,
  hits: null}` beside `{newest: 3 rows, hits: 99}` reported "would delete 5
  row(s) [0 of 99 recorded match(es)]", and both halves were wrong.
- An unrecognised `bucket` THROWS rather than being counted in no protection,
  which used to make the kept/deleted tally stop reconciling with `totalRows` in
  the one log line whose purpose is telling retention from data loss.

**`lib/syslog/indicatorMatch.js`**
- `canonicaliseIpv6` keeps a trailing `::` whole. It stripped one character from
  the compression marker, so every `::`-compressed address whose IPv4 tail abuts
  it was refused: `::192.168.1.1`, `::13.1.68.3` and `64:ff9b::1.2.3.4` (the
  RFC 6052 NAT64 prefix) all returned null while `0:0:0:0:0:0:192.168.1.1`
  worked — two spellings of one address disagreeing. It cost both sides: such an
  indicator was never armed, and such an event was never looked up AND stored a
  null address on any other indicator's hit row. `::ffff:1.2.3.4` always worked
  because an explicit group sits between, which is the one spelling the
  docstring named — and is why it survived.

---

## workOwnership.js / workOwnershipData.js / workItemAck.js (v2.244.15, roadmap 89e)

The `/work` page's ownership layer, split the way every judgement in this product is:
`lib/engines/workOwnership.js` is **pure** (no pool, no clock of its own — `now` is always
an argument), `lib/engines/workOwnershipData.js` is the plumbing, and
**`lib/workItemAck.js` has ZERO IMPORTS** so a client bundle can load the same ack policy
the server enforces (the arrangement `lib/licenceBanner.js` already has, for the same
reason — a second copy of a refusal beside the UI drifts from the route that enforces it).

**Pure:** `applyOwnership(items, state, now)` · `sortByOwnership(items)` ·
`ownershipSummary(items)` · `snoozeState(row, now)` · `dueState(row, now)` ·
`todayKey(now)` · `ackSupport(type)` · `OWNERSHIP_CLAIM` · `ACK_REFUSAL` ·
`MAX_SNOOZE_DAYS` (90).

**Data:** `loadWorkItemState(pool, keys)` · `loadOwners(pool)` ·
`setWorkItemState(pool, keys, patch, actor, now)` · `normalisePatch` · `normaliseKeys` ·
`isValidItemKey` · `KEY_PREFIXES` · `WorkOwnershipError`.

⛔ **THREE PROPERTIES, AND RETIRING A REFUSAL IS WHAT MADE THEM PROPERTIES.** CLAUDE.md
and `tests/workQueueFilter.test.js` both used to fail the build on an owner or due-date
control, because nothing persisted one. That refusal is now gone, so every reason it
existed is something code has to keep true rather than something that cannot happen:

1. **Ownership never moves a BAND.** An overdue due date does not promote into `act_now`;
   a park does not demote out of it. `applyOwnership` adds exactly one key (`ownership`)
   and a test compares every other field before and after, byte for byte.
2. **A park never REMOVES an item.** `sortByOwnership` returns the same set, asserted.
3. **The dispatcher cannot SEE any of it.** The layer is applied by the PAGE and never
   inside `workQueueData.js`, asserted from both ends.

⛔ **`sortByOwnership` TAKES THE BAND AS ITS PRIMARY KEY, AND THE FIRST DRAFT DID NOT.**
Without it the comparator sorted globally by ownership tier, so a **parked `act_now` item
sank below an overdue `verify` one** — a person parking a task could push measured, live
exposure below work SecVault had explicitly said it could not measure. `rankItems` having
already ordered by band is not enough, because this sort is free to reorder across that
order. `WORK_BANDS` is imported from `workQueue.js` rather than re-declared, so the two
cannot disagree about the order. Caught by its own test on the first run.

⛔ **EVERY UNREADABLE VALUE DEGRADES TOWARD VISIBLE.** A park whose date cannot be read —
or that carries no reason, which is unwritable through this product and so means a
hand-edited row — is `unreadable`, NOT `active`: the item stays exactly as prominent as it
was and the fault is reported. The opposite default would let one corrupt row silently
park a critical item for ever. A due date gets an explicit `unreadable` state for the same
reason, and `ownershipSummary` reports those **separately and never folded into any other
count** — a date SecVault cannot read is a fault in our own store, not a fact about the
work.

⛔ **A PARK IS INCLUSIVE OF ITS LAST DAY**, matching the vendor-expiry comparison in
`deviceHealth.js`. An exclusive test un-parks an item a day early.

⛔ **`loadWorkItemState` RETURNS `null` ON A FAILED READ, NEVER AN EMPTY MAP**, and never
throws — it is an overlay on somebody else's page, so a failed ownership read costs the
ownership strip and not the queue. `applyOwnership` turns null into an explicit
`ownership: null`, which the board states on screen AND which withholds the assignment
controls: a bulk assign made over state nobody can see would silently overwrite somebody
else's, with no undo. ⛔ `null` and `new Map()` are **opposite claims** and a test pins
them apart.

⛔ **`KEY_PREFIXES` IS DERIVED BY A TEST, NOT MAINTAINED BY HAND.**
`tests/workOwnership.test.js` parses every `key:` template literal out of
`workQueueData.js` and asserts equality in BOTH directions — a prefix missing means an
operator cannot assign a real item, an extra one means rows accumulate for keys nothing
emits. Eighteen hand-copied strings would be right today and wrong at the next source.
⛔ The prefix is everything before the FIRST colon, never a `startsWith` test, or
`coverage-anything:x` would be accepted.

⛔ **BOTH DATE COLUMNS ARE READ THROUGH `complianceTrend.js`'s EXPORTED `isoDay()`** and
nothing here formats a day with `toISOString()`. CLAUDE.md: "a third reader of a DATE
column must reuse one of them rather than write a third." A test asserts the import AND
the absence of the trap.

⛔ **`setWorkItemState`'s UPSERT IS UNREACHABLE BY `tests/sqlColumns.test.js`** — its
INSERT selects `FROM unnest($1::text[]) AS k`, so there is no table to resolve the target
against. It is NAMED in that file's `UPSERT_UNREACHABLE` with the reason, and
`tests/workOwnership.test.js` validates every column the statement names directly against
`lib/schema.sql` — the arrangement `tests/indicatorStore.test.js` already has for its own
unreachable upsert.

### configDiffAck.js (v2.244.15)

`acknowledgeConfigDiffs(pool, pairs, actor, note)` — **one acknowledger, two callers.**
The UPDATE was inline in `app/api/devices/[id]/diffs/[diffId]/route.js` and roadmap 89e
needed a second caller for `/work`'s bulk action. A second copy would be two
implementations deciding whether a real, unreviewed firewall change stays on the queue.

⛔ **THE `(diff, device)` PREDICATE IS NOT REDUNDANT**: a diff id from one firewall cannot
be acknowledged against another, so a caller holding a stale or guessed id gets a miss
rather than a write. ⛔ A miss is returned in `notFound`, never counted as a success.
⛔ `RETURNING cd.*`, not a narrowed column list — the pre-existing route returned
`RETURNING *` and its two clients receive that body, so trimming the columns while
extracting would have been a silent API change made for a refactor's convenience.
⛔ The explanation for that sits in a **JS** comment: its first draft was a SQL `--`
comment inside the template literal, and the backticks in it CLOSED THE LITERAL — a hard
syntax error `node --check` cannot see (it is a no-op on a file reached from ESM), caught
by `tests/jsxSyntax.test.js`.

---

## workGrouping.js (v2.244.16, roadmap 89e)

Root-cause grouping for the work queue. `groupByRootCause(items, spec)` ·
`GROUP_MIN_DEVICES` (3) · `GROUPING_REFUSED` · `worstSeverity`. PURE.

⛔ **THE MEASUREMENT CAME FIRST AND NARROWED THE CHANGE.** Measured on production
2026-12-06: the live queue held 72 items and FIVE types looked fragmented — only TWO were.
`rule_cleanup` (16) is one-per-firewall by a recorded decision; `compliance` (13) is already
grouped by CHECK; `coverage_gap` (16) carries different FIRST STEPS behind one type and is
already keyed apart for that reason. Only the two LICENCE sources are one job fragmented N
ways, which is exactly the review's own example. **Result: 72 → 60 items, `act_now` 16 → 8.**

⛔ **THE PARTITION IS THE SAFETY PROPERTY.** Items group only with others sharing BOTH
`urgency` and `evidence` — the two fields `bandFor()` reads — so grouping cannot move
anything between bands. Both naive alternatives are worse: the WEAKEST evidence across a
mixed set demotes measured-urgent work into `verify`, and the STRONGEST promotes a guess
into `act_now`. Severity may differ and is taken at its WORST, because severity only ranks
within a band.

⛔ **`GROUPING_REFUSED` IS EXPORTED DATA, NOT A COMMENT, AND THE TEST FORCED THAT.** Its
first draft had the three reasons in a comment block; `tests/workGrouping.test.js` reads
source with comments STRIPPED and failed, correctly — a comment cannot be checked. A type
listed there may not also appear as a `keyPrefix`, and a test fails on the contradiction.

⛔ **THE GROUP KEY IS STABLE ACROSS MEMBERSHIP CHANGES**, which is an improvement rather
than a side effect: `licence:fleet-now` survives firewalls entering and leaving, so an
ownership row (`work_item_state`) and an outbound alert (`'work:'` + key) persist while the
condition does. The per-device keys they replace churned on every state change. The key
carries the PARTITION so two bands' groups cannot collide and resolve each other.

⛔ **CAP BEFORE GROUP** — `mapCapped` in `workQueueData.js`. `withCap` decides truncation
against a COUNT of DEVICE rows, so grouping first would compare a two-item list with a
sixteen-device count and the banner would read "showing 2 of 16" over a complete queue. It
also tells the transform whether the cap bit, so a group built from a capped set says
**"at least"** rather than printing a partial count as the whole.

⛔ **`groupedFrom` IS DISCLOSED ON THE CLOSED ROW**, hueless. An aggregation travels WITH
the item (CLAUDE.md's rule), so a grouped row cannot pass as a single one.

---

## smcTestResult.js (v2.244.22)

The verdict over `POST /api/devices/test-smc`'s response: what tone the Add Device form
renders, what sentence it shows, and which SMC engine names the operator may name a device
after. **ZERO IMPORTS**, so the client bundle carries exactly the policy the tests exercise
— the arrangement `lib/workItemAck.js` and `lib/licenceBanner.js` already have.

**Pure:** `describeSmcTest(data)` → `{ok, tone, message, names, unnamedCount, allUnnamed}`.
No pool, no clock, no I/O, never throws.

⛔ **IT EXISTS BECAUSE THE DECISION COULD NOT OTHERWISE BE TESTED.** `DeviceForm.js` is a
client component and this repo has no React test harness (`package.json` carries no
devDependencies, deliberately), so a verdict left inline is assertable only as source text —
the shape CLAUDE.md records passing over an inverted guard more than once. Extracted for the
same reason as `lib/scheduledTaskState.js` and `feedStatus.js`'s `summarisePill`.

⛔ **THREE TONES, NOT TWO, AND THAT IS THE BUG IT WAS EXTRACTED TO FIX.** The route returns
`engineCount: null` when the SMC answered but its engine list could not be read, and the form
rendered that as a GREEN **"Connected — 0 engines found"** (`engineCount ?? 0`) — a measured
zero invented from a failed read, on the screen an operator uses to decide whether their SMC
credentials work. `unmeasured` is hueless, like every other not-measured state here. "This SMC
manages no engines" and "we could not ask this SMC what it manages" send a person to different
places, and a test pins the two apart.

⛔ **`names` IS `null`, NEVER `[]`, WHEN THE LIST WAS NOT READ.** An empty array is the correct
answer for an SMC with no engines and the wrong one for an unread list; `undefined` (an older
server build that predates the field) must not become an empty list either.

⛔ **`ok === true`, NEVER TRUTHY.** `Boolean('yes-ish')` is true, so a malformed or truncated
body would render a green success. `DeviceForm`'s save gate reads `testVerdict.ok` rather than
re-deriving it, so the gate and the sentence beside it cannot disagree and the gate inherits
the strict check.

⛔ **A non-numeric `engineCount` is NOT a count.** `Number(null)` is 0 and 0 is finite, so a
bare `Number.isFinite(Number(x))` guard would convert "not measured" into "no engines" — the
`maxDevices` trap in `productLicense.js`, one form over.

⛔ **Counted-but-unnameable engines are REPORTED** (`unnamedCount`, `allUnnamed`) rather than
silently dropped from the list: an element with no `name` cannot be matched by
`findEngineByIdentity` at all, and a short list that looks complete is the more insidious
failure. Pinned by `tests/smcTestResult.test.js` (14 cases; 8 mutations verified, including
one that initially ESCAPED because the source scan was satisfied by the IMPORT LINE rather
than the call — the `useFocusTrap`/`hasFixedVersionsSql` defect again).

---

## engines/evidenceAge.js + engines/snmpFreshness.js (v2.244.24-.25, Priority 1)

**How old is the EVIDENCE a verdict was computed from**, as opposed to when the engine last ran.

⛔ **NEITHER IS A SECOND DEFINITION OF FRESHNESS.** `evidenceAge` delegates its state machine
to `complianceFreshness.freshnessOf()` unchanged — that function is already generic, already
cadence-relative, and already correct on never / unparseable / future — and
`snmpFreshness` delegates to `evidenceAge`, injecting the SNMP cadence through its `env`
argument rather than inventing a rival threshold. Tests pin both delegations.

**`evidenceAge`:** `evidenceAge(collectedAt, now, env)` → `{state, hours, stale, measured, asOf}`
· `evidenceDay(asOf)` · `evidenceNote(subject, age)` · `runOverstatesEvidence(runAge, evidence)`
· `EVIDENCE_AS_OF_CLAIM`.

**`snmpFreshness`:** `snmpSampleFreshness(latest, now, env)` · `metricTile(freshness, raw)` ·
`pollIntervalMinutes(env)` · `sampleReason(age, minutes)` · `POLL_DEFAULT_MINUTES` · `NO_READING`.

⛔ **MEASURED ON PRODUCTION 2026-12-29 and live when written:** a CVE match ran at 12:03:54
against a `device_versions` row collected 2026-08-07 — 144 days earlier — producing two
KEV-listed `patch_now` rows whose 7.4 ranges end at 7.4.9 and 7.4.11 on a firewall running
7.4.12. Both false positives, and every surface said "Assessed 3h ago".
`versionMatcher.js:562` stamps the run under a comment reading "STAMP THE RUN, NOT ITS
OUTPUT" — correct for telling a clean firewall from a never-assessed one, and exactly the
figure that launders stale evidence when it travels alone. `device_versions.collected_at`
was referenced in ONE place in the whole application (an `ORDER BY`).

⛔ **`measured` IS NOT `state !== 'never'`.** UNKNOWN means a timestamp we could not read;
that is a different fact from holding none, and neither is a measurement — both must block an
"as of" date because there is no date. ⛔ Only a MEASURED stale reading arms `stale`, or a
firewall added five minutes ago reads as carrying months-old evidence.

⛔ **`evidenceDay` formats from LOCAL parts.** `toISOString().slice(0,10)` renders a 02:00
Asia/Bangkok timestamp as the PREVIOUS day. It is deliberately NOT `complianceTrend.isoDay`
and says why: that helper exists for pg `date` values parsed to local midnight; these are
`timestamptz` with a real time of day, so reusing it would be the wrong tool rather than a
reuse. A third `timestamptz` reader reuses THIS one.

⛔ **THE AGE NEVER ENTERS A SCORE.** Stale evidence is real evidence about an old
configuration, not garbage; a test rejects *worthless/invalid/wrong/garbage/meaningless* in
the note, because wording it as garbage makes operators ignore the page instead of fixing the
collection.

⛔ **`snmpFreshness` EXISTS BECAUSE TWO SURFACES GRADED ONE SAMPLE 160x APART.** The helpers
were written inside `devices/[id]/snmp/page.js` (its two components are `'use client'`, and a
server component cannot import from a client module), while the Overview card renders the same
four tiles over the same `latest` row. On the first draft the Overview graded against the
CONFIG cadence (stale at 7 DAYS) and the tab against the metric poll cadence (stale at 7
HOURS) — one sample two days old would have been withheld on one page and printed as current
one click away. `tests/snmpFreshness.test.js` pins that both surfaces import the shared
verdict, that each CALLS it rather than merely importing it, and that neither calls
`evidenceAge()` on a `sampled_at` directly.

⛔ **The SNMP cadence is HONESTLY A CONSTANT TODAY and says so** rather than dressing it as a
derivation: `pullIntervalHours` floors at 1 hour and `SNMP_POLL_INTERVAL_MINUTES` is clamped
5–59, so every legal value resolves to a 1-hour cadence — AGEING past 2h, STALE past 7h. The
division is kept because it is the correct expression and starts working the day that window
widens. The 2h boundary lands on `vpnTunnelHealth.DEFAULT_STALE_AFTER_MINUTES`, the one
measured minute-scale precedent in the product.

⛔ **THE SNMP READ IS NOT WINDOWED, DELIBERATELY.** A `sampled_at > now() - interval` bound
fixes the tiles by DELETING the history: a firewall last polled in August would lose its
charts and read as "never polled", swapping one wrong answer for another. The age is GRADED
instead — tiles withhold, charts keep every sample.

⛔ **`complianceFreshness.pullIntervalHours` NOW CLAMPS AT 24, NOT 720.**
`services/engine-worker.js` accepts only an integer 1–24 and warns and falls back otherwise,
so a mis-set `CONFIG_PULL_INTERVAL_HOURS=720` left the worker collecting DAILY while every
staleness verdict believed the cadence was 30 days — putting STALE at 210 days, so the
144-day outage would have graded merely `ageing`. This can only TIGHTEN a verdict: the real
cadence is already capped at 24 by the scheduler. Measured on production: 23.14h average
collect gap over 14 days (max 24.19), so nothing in the field changes today.

---

## `lib/engines/collectionBlockEvidence.js` + `collectionBlockEvidenceData.js` (NEW)

**What is blocking a failing collection, answered from evidence SecVault already holds.** Pure
engine + pool-taking reads, the same split segmentation and the application view use. Nothing is
wired to a surface yet — deliberate.

⛔ **MEASURED ON PRODUCTION 2026-12-29, 7-day window, through the real engine against the readonly
role: 17 firewalls → 2 `corroborated`, 1 `source_only`, 12 `no_denies_observed`, 2
`not_answerable` (one per reason), 0 `unreadable`, in 3.4s.** TSR_EKC 4,349 of 4,466 events (97.4%,
Wilson lower bound 0.969) from `192.168.7.69` denied, with 166 of 168 hours of denies to its own
`10.248.68.254:22`; TSR-TL the same at 165 hours. Neither has ever been collected from.

### The two halves, and why neither alone is proof
- **SOURCE** (`syslog_talker_hourly`): a management-shaped address was denied on this firewall.
  ⛔ `denied_count` counts denies from that source to **ANY destination** on that device, so it says
  WHO and nothing about WHAT was refused. Strong evidence, never a single-row proof — stated in
  `BLOCK_CLAIM`, which a test pins.
- **DESTINATION** (`syslog_blocked_dst_hourly`): denies to that firewall's own
  `(mgmt_ip, mgmt_port)`. Says WHAT (the management plane) and nothing about WHO.
- Agreement is reported as `confidence`: `corroborated` / `source_only` / `destination_only` /
  `none`. ⛔ **Vietnam-YCC is why that distinction is load-bearing**: 66% denied from a *different*
  private broad talker (`192.168.6.111`) and **zero** at its management address — a real finding
  about something, and not evidence that collection is blocked. Collapsing the two
  (`sourceDenied || destDenied → CORROBORATED`) is a verified-red mutation.

### ⛔ ABSENCE OF DENIES IS NOT A CLEAR PATH — the rule the module exists for
`ABSENCE_CLAIM` names the other causes of the identical zero (a firewall that sends no syslog, logs
that never reached these rollups, an outage older than retention) and a test rejects *path is
clear*, *not blocked*, *reachable*, *all clear*, *nothing is blocking*, *clean* in **both** claim
strings and in every `blockNote()` branch. Four states, and three gates stand between "found
nothing" and `no_denies_observed`:
- `no_syslog_coverage` — the device sent nothing (measured: PAKFood).
- ⛔ `device_reports_no_action` — **the gate nothing else in this repo has.**
  `syslog_talker_hourly.denied_count` is `NOT NULL DEFAULT 0` and that table carries no `action`
  column, so a vendor reporting no allow/deny verb is *indistinguishable in it* from a firewall with
  no denies. `syslog_rollup_hourly.action` is the only place that survives — the same split
  `trafficWindow.js`'s `action_rows` draws. Measured: StarUnion, the unidentified-vendor device.
- `window_predates_retention` — carried from `resolveWindow`'s own reason, never re-derived.
- ⛔ The five reasons are counted **separately** and a test rejects any combined total.

### Source-address discovery: behavioural, never asserted
⛔ **`SERVER_IP` is never read, and a comment-stripped source scan over both files enforces it.**
A candidate is an address that talks to ≥ `CANDIDATE_MIN_DEVICES` (5) of the fleet's firewalls —
the shape a management station has. Two SQL filters make that usable, and both were forced by
measurement rather than imagined:
- ⛔ **Private address space only.** Without it, breadth ≥ 5 over 48h returned the real candidate
  (10 firewalls) followed by **eight public scanners at 6-8 firewalls each with near-100% denial
  ratios** — every one of which outranks it on the ratio this engine sorts by.
- ⛔ **`0.0.0.0` excluded as the SENTINEL it is** — 9 firewalls, 44,809 of 45,193 events denied
  (99.2%). It would have ranked **first** among private candidates.
- Both live in SQL because PostgreSQL's `inet` containment is the authority on an address range; a
  JS twin would be free to drift on the edge cases where a wrong answer is invisible.
- `DISCOVERY_LIMITS` ships as **data**: a NAT on the path means the logged address need not be any
  address SecVault holds; a jump host or monitoring system has the same shape; a public-path console
  is outside what this can discover. There is deliberately **no `isSecVault` field**.
- `knownAddresses` only **annotates** (`matchesConfiguredAddress`) — never filters, never reorders,
  never required, and no caller supplies it. Making it a filter is a verified-red mutation.

### ⛔ THE RATIO, NOT THE VOLUME — and judged on a Wilson LOWER BOUND
The noisiest private broad talker on this fleet is `192.168.8.22` at **7,048,542 events and zero
denies**, 134× the traffic of the address carrying the finding; the two blocked firewalls rank 5th
and 6th by event count. `rankSources` sorts on `wilsonLowerBound` (1/1 → 0.21, so no picked
minimum-event floor is needed), **ties break on breadth, never on events**, and swapping the key to
`events` or reversing the sort are both verified red. The destination half uses **persistence**
(hours with a deny ÷ window hours) for the same reason: TSR_EKC's highest-*volume* denied port at
its own address is 53/UDP, while port 22 carries 718 of 720 hours.
⛔ `DENIED_RATIO_THRESHOLD = 0.5` is a **STATED JUDGEMENT, labelled as one** — the measured ratios
are 0.977 / 0.976 / 0.664 / 0.0018 / 0, so 0.05, 0.5 and 0.9 give the identical partition and
nothing in the data chooses between them.

### Tables: which, and which are refused
⛔ **`syslog_events` is refused** (no index on either address, ~28M rows/day) and
⛔ **`syslog_device_inbound_hourly` is refused for a reason that IS this feature's subject**: it
bounds on `device_interfaces`, which `collectAndStore` DELETE+reinserts, so TSR_EKC — never
successfully collected — had no interface rows, the rollup had no address to bound on, and it was
absent from **numerator and denominator alike** over a 2.9M-row table. *The fault erased the
evidence of itself from that table.* A test fails the build on either name appearing.
⛔ **`host(b.dst_ip) = d.mgmt_ip`, never `::inet`** — `devices.mgmt_ip` is TEXT and may hold a
hostname, on which the cast raises `invalid input syntax for type inet` and takes the read down.
⛔ **Matched on the DECLARED `mgmt_port`, with no port inferred** — the adapter defaults
(443/22/8082) live in `lib/adapters`, and the test rejects a literal `8082`, `443` or `= 22`
appearing in the SQL. A device with no declared endpoint yields `not_applicable`, which corroborates
neither way.
⛔ **A LEFT JOIN**, so a firewall with no denies yields `hours = 0` and `events = NULL` — "no such
row", not a measured zero.

### ⛔ A failed read is `unreadable`, never zero denies
Each read is isolated and returns `{rows: null}` on failure — **never `{rows: []}`**, which is a
successful read that found nothing. `unreadable` outranks every other verdict, because every other
verdict is a claim about data that would then not have been read. Three separate tests pin it (the
corroboration read, the coverage read, and the candidate read, the last of which must not report
"this fleet has no management station"). `gatherCollectionBlockEvidence` never throws and returns
`{ok:false, errors}`.
⛔ **`tone` can never be `ok`**, and an **empty fleet does not share a tone with a measured-clean
one** — zero verdicts means nothing was examined, which is the opposite claim from "every firewall
was examined and none showed denies".

### Window
⛔ **One resolver, not a third**: `lib/reports/trafficWindow.resolveWindow` + `detailRetentionDays`,
imported, so the retention clamp is reported as a LIMIT with its own sentence rather than as
absence. Default **7 days**, shorter than retention on purpose (the same call
`LOG_HIT_LOOKBACK_DAYS` makes): a blocked poller is denied in essentially every hour — measured 167
of 168 over 7 days, 718 of 720 over 30 — so a week answers it at a fraction of the scan. The cost is
stated: an outage that **ended** more than the window ago leaves nothing.

### ⛔ FIVE OF 23 MUTATIONS SURVIVED THE FIRST ROUND, ALL ONE FAMILY
Every survivor was an assertion satisfied by text that outlives the thing it describes — the shape
CLAUDE.md records three times over. `/0\.0\.0\.0/` matched the substring inside `'10.0.0.0/8'`;
`/mgmt_port/` matched the `IS NOT NULL` guard in the same statement; `assert.notEqual(tone,'ok')`
could not fire because the clean tone is `measured_none`; and the failed-read test passed
**vacuously** because its stub also returned `[]` for the coverage read, so the verdict was
`no_syslog_coverage` either way. ⛔ **The fixture was the test**, and the lesson is that a guard over
a SQL string must assert the predicate (`dst_port = d.mgmt_port`), never the identifier.
All 23 are red now, and `tests/sqlColumns.test.js` was confirmed to cover these statements by
injecting `zzz_column_that_never_existed`.

### API
`BLOCK_CLAIM` · `ABSENCE_CLAIM` · `STATES` · `NOT_ANSWERABLE` · `CONFIDENCE` · `DEST_STATES` ·
`DENIED_RATIO_THRESHOLD` · `WILSON_Z` · `CANDIDATE_MIN_DEVICES` · `DISCOVERY_LIMITS` ·
`wilsonLowerBound(k,n,z?)` · `deniedRatio(row)` · `rankSources(rows)` ·
`discoverSourceCandidates({rows,knownAddresses?,minDevices?})` · `assessDevice({device,source,coverage,mgmtDenials,window,candidatesFound?})` ·
`blockNote(verdict)` · `summariseBlockEvidence(verdicts)`; data layer
`gatherCollectionBlockEvidence(pool, {days?,now?,deviceIds?,knownAddresses?,minDevices?})` plus the
five SQL constants, exported so the cost can be re-derived.

## `lib/engines/collectionOutcome.js` (NEW, v2.244.30, Priority 3 item 10c)

ONE definition of "did this collection produce anything". Pure CommonJS, no pool. Exports
`STATES` · `COLLECTION_OUTCOME_CLAIM` · `collectedSomething(result)` · `collectionState(result)`.

⛔ **IT WAS WRITTEN OUT BY HAND IN TWO FILES AND THE COMMENT SAYING OTHERWISE WAS PART OF THE
BUG.** v2.244.26 unified the two predicates' TERMS — the worker's copy had omitted `version`, so a
version-only success stamped `last_collected_at` and `last_connectivity_ok = true` from the adapter
while the worker logged COLLECTED NOTHING — and then wrote *"There is now ONE"* into
`services/engine-worker.js`. There were still two, and they still differed:
`lib/adapters/index.js` used `rulesCount !== null`, `services/engine-worker.js` used
`rulesCount != null`. **Those part company on `undefined`**: an absent key read as COLLECTED
SOMETHING in one file and COLLECTED NOTHING in the other. Unifying the terms and leaving two
copies kept the failure mode and only narrowed the input that triggers it.

⛔ **LATENT, NOT LIVE, AND FIXED ANYWAY.** Both of `collectAndStore`'s return shapes (the ordinary
`result` and the monitoring-only early return) spell every key with an explicit `null`, so
`undefined` is unreachable through either path today. That is a property of two object literals
that any future early return can break without touching this logic — the same call v2.228.12 made
about a `fail` mapped to `{CUSTOM}`.

⛔ **TRI-STATE: `null` MEANS NOT MEASURED, NEVER "collected nothing".** The caller turns `false`
into a recorded `device_connectivity_history` row with `reachable: false` and the sentence
"nothing collected" — an OBSERVATION about a firewall. Producing that from a result nobody could
read is a fabricated failure, the mirror of writing `true` for a connection nobody attempted.
`lib/adapters/index.js` therefore writes NEITHER column and NO history row on `null`, and
`services/engine-worker.js` logs it at `error` with its own word rather than as `warn`.

⛔ **`rulesCount: 0` IS A MEASUREMENT** — the firewall genuinely has no rules; only `null` means
the pull failed. `getRules()` is required to THROW rather than return `[]` for exactly this reason.

⛔ **`!==` vs `!=` IS NOW AN EQUIVALENT MUTANT HERE, AND THE FILE SAYS SO** rather than presenting
it as a tested invariant: the presence guards already turn every `undefined` into `null` before
the comparisons. The defect was two call sites choosing different operators with no guard in front
of either; the guard and the single copy are the fix, not the punctuation.
`tests/collectionOutcome.test.js` (15 cases) fails the build on a third copy, and asserts each
caller CALLS it rather than merely importing it.

## `lib/migrate.js` — `backfillRulesCollectedAt` (NEW, v2.244.30, Priority 3 item 10a)

⛔ **`devices.last_rules_collected_at` SHIPPED 2026-09-09 WITH NO BACKFILL.** It is stamped only by
a successful `getRules()` pull (`lib/adapters/index.js` is the single writer), so on every server
deployed before that date it stays NULL until the next successful rules pull — and on a firewall
whose rule collection is ALREADY broken, that pull never comes, so the NULL is permanent. Measured
on production 2026-12-29: the TSR firewalls' last good rules pull was 2026-08-07, a month BEFORE
the column existed, while `firewall_rules` held their complete collected ruleset.

Two readers act on that NULL and neither recovers on its own: `ruleConsolidationData.js` reports
`rulesCollected: false`, so the product says the ruleset was never collected while showing it; and
`ruleChangeRequests.js` requires the stamp to be STRICTLY NEWER than a request's `submitted_at`,
so **rule-cleanup verification can never conclude on that device**.

⛔ **THE VALUE IS EVIDENCE, NOT AN ESTIMATE.** `collectAndStore` DELETEs a device's
`firewall_rules` and reinserts them on every successful pull, so `max(firewall_rules.collected_at)`
is not a guess at when the last pull happened — it is that same event recorded in another table.

⛔ **IT CAN ONLY EVER FILL A NULL.** Stamping `now()`, or widening it to rows that already hold a
value, would hand the cleanup verifier a timestamp newer than a request's `submitted_at` with no
pull having happened, and it would then report every requested rule as REMOVED — *"turning a
collection outage into a fabricated cleanup"*. An OLD stamp is the SAFE direction: it fails the
strictly-newer test, which is what a device with no recent pull should do. The guard is doubled
(the join excludes a device with no rules; the `WHERE` carries its own `IS NULL`), it is ONE
statement so no real pull can land in a read-then-write window, and it touches neither
`last_collected_at` nor `last_connectivity_ok`. Ledger-gated at revision 1; nine cases in
`tests/rulesCollectedBackfill.test.js`, four mutations verified red.

## `lib/engines/complianceBlend.js` (NEW, v2.244.31, Priority 3 item 9)

Pure. `PAIR_CLAIM` · `BLEND_CLAIM` · `blendStandards(standards, keys, {findings})` ·
`countExcludedGradeable` · `blendDisagreement`.

⛔ **TWO COMPLIANCE PERCENTAGES SAT ON ONE SCREEN AND DISAGREED.** The device context header
renders `deviceContext.js`'s `compliance_pct` — one increment per (device, check) PAIR, counted
once, v2.228.12's corrected unit. `OverviewComplianceCard` renders the MEAN of five per-standard
scores, each computed over STANDARD-EXPANDED counts. **Measured on `secvault_mock` 2026-12-29:
MOCK-SANGFOR-Branch-06 header 78 / card 87, MOCK-CP-Perimeter-04 and MOCK-FP-DC-07 header 70 /
card 68 — the gap goes BOTH WAYS**, so it is not an offset a reader learns once. The library is
85 checks at an expansion factor of **2.729** (2.642 at 74 checks), non-uniform: 4 checks carry 1
standard, 41 carry 2, 22 carry 3, 10 carry 4, 8 carry 5.

⛔ **LABELLED, NOT UNIFIED, AND THAT IS THE USER'S DECISION.** The blended average was a
deliberate user-requested product change (2026-07-21). **The arithmetic is UNCHANGED** and lifted
verbatim; `tests/complianceBlend.test.js` compares the module DIRECTLY against a copy of the inline
function it replaced rather than against hand-written numbers, and the figure was independently
re-derived against the mock fleet (87/68/68 before and after).

⛔ **`BLEND_CLAIM` IS VISIBLE TEXT**, never only a `title=` and never inside a `<details>`, and the
label now names what the figure is an average OF — it read "Compliance Score", which on a screen
also carrying the header's per-check figure reads as THE compliance figure.

⛔ **A GRADEABLE FINDING OUTSIDE ALL FIVE SCORED FRAMEWORKS IS COUNTED, NEVER DROPPED.** Such a
check enters no bucket and vanishes from the average. 0 of 85 today — latent — and structural in
the schema (`standards` is `TEXT[] NOT NULL`, which permits `'{}'`, and `schema.sql` names
`'CUSTOM'` as legitimate). `excludedGradeable` is TRI-STATE: `null` is "the basis could not be
read" and prints a different sentence from a positive count; **0 prints nothing**.

## `lib/engines/rulePolicyQuery.js` (NEW, v2.244.30, Priority 3 item 12)

How `/devices/[id]/rules` decides WHICH rules to ask for and WHAT TO SAY when the answer is empty.
Pure. `RULE_PAGE_SIZE` (50, unchanged) · `SORT_OPTIONS` · `EMPTY_STATES` · `buildFilters` ·
`resolveSort` · `emptyReason` · `describeClampedPage`.

⛔ **AN OPERATOR REPORTED A RULE AS MISSING AND IT WAS NEVER MISSING.** It sits at
`sequence_number 55`, the page shows 50 at a time, and both ways they tried to reach it answered
with the same sentence — *"No rules match these filters."* — over a policy holding 706 rules.

⛔ **DEFECT 1: A PAGE PAST THE END READ AS AN EMPTY POLICY.** The page hand-rolled
`offset = (page - 1) * PAGE_SIZE` with no clamp, while `lib/pagination.js`'s `pageWindow()` has
clamped for `/changes`, `/alerts` and `/vpn` all along — **this was the one paginated view that
never adopted it**, which is why the identical `/indicators` fix did not reach it. The page now
**COUNTS FIRST, CLAMPS, THEN FETCHES**: that costs one extra round trip and is deliberate, because
the offset must be computed before the rows query is sent and the clamp needs the total.
⛔ **The clamp is STATED, naming both page numbers** — a page number silently corrected is
indistinguishable from the list having changed under the reader — and the sentence is about the
PAGE NUMBER only, may not read as an all-clear and may not imply anything was removed.

⛔ **DEFECT 2: THE RULE YOU READ OFF THE FIREWALL WAS NOT SEARCHABLE.** The search covered
`rule_name`, src/dst addresses and services — not `rule_id_vendor`, **the identifier printed on the
device's own console and therefore the first thing an operator types**, and not the sequence number
beside it. Both are now searched, plus `comment`. ⛔ **An integer term matches `sequence_number`
EXACTLY**, bound separately and compared with `=`: `sequence_number::text ILIKE '%55%'` would also
match 155, 550 and 1550, which is a different and wrong answer that looks like a working search.
⛔ **A non-integer term binds no integer at all**, and an out-of-range one is searched as TEXT —
`sequence_number` is int4, so a `9999999999` bind raises 22003 and the page would report it could
not read the policy over a healthy ruleset. ⛔ The field LABEL now names what is searched; it
advertised three fields and omitted the two an operator actually has.

⛔ **FOUR EMPTY STATES, WORDED APART, AND THE CONFLATION WAS THE SYMPTOM.**
`no_rules_collected` (a gap in OUR collection — it may not claim the firewall's policy is empty,
because a firewall nothing was collected from is silently the cleanest device on the fleet) ·
`no_match` (rules exist, filters are narrowing) · `page_past_end` (kept rather than assumed away, so
a future caller that forgets to clamp still gets the right sentence) · `unknown`.
⛔ **AN UNREADABLE COUNT YIELDS NO CLAIM, NEVER `no_rules_collected`** — a failed COUNT is not a
measurement of zero — and the page's counts default to `null`, never `0`.

⛔ **THE PAGE-LEVEL GUARDS EXIST BECAUSE THE PURE TESTS COULD NOT SEE THE PAGE.** A route cannot be
`require`d into `npm test`, so those assertions read source — and **three of them first matched a
COMPUTATION rather than its RENDER and the mutations survived**: `/\{clampNote/` also matched
`{clampNote}` inside the block, `/EMPTY_STATES\[/` matched the assignment, and a negative offset
scan missed `(requestedPage - 1) *` because it looked for `(page`. All three are fixed to assert the
conditional itself, and the positive form (`win.limit` / `win.offset` must appear) is the
load-bearing half, because a negative scan can always be stepped around by a rename.
