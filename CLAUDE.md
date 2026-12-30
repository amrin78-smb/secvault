# CLAUDE.md — SecVault

> **Read this file completely before making any change to this codebase.**
> Update this file whenever a significant architectural decision is made.

---

## Codebase Index — READ FIRST

Pre-built index files live in `.ai-codex/`. Read these BEFORE exploring:
- `.ai-codex/routes.md`         — API routes
- `.ai-codex/pages.md`          — page tree
- `.ai-codex/lib.md`            — library exports
- `.ai-codex/schema.md`         — schema + debt + privilege notes
- `.ai-codex/connectors.md`     — vendor integrations and their quirks
- `.ai-codex/cve-pipeline.md`   — CVE source -> assessment flow
- `.ai-codex/components.md`     — component index
- `.ai-codex/gotchas.md`        — footguns and redaction rules
- `.ai-codex/compliance-pipeline.md` — audit-check seed -> evaluation -> score flow
- `.ai-codex/roadmap.md`        — what is built, what is next, and what is deliberately deferred
- `.ai-codex/syslog-forwarder-proposal.md` — ⛔ **PROPOSAL ONLY (not built). NOTHING IN IT EXISTS
  YET**, and that phrase has now gone stale FOUR times in this very list (central CVE feed,
  analytics, application view, Entra SSO), so treat this line as a liability until someone either
  builds it or deletes it. Relaying ingested syslog to a third-party SIEM. ⛔ The one decision worth
  reading before touching it: it forwards from the COLLECTOR'S SPOOL RECORDS, never from
  `syslog_events` — `SYSLOG_RAW_MESSAGE=security` keeps the raw line for only 11% of rows, so a
  database-sourced forwarder would ship OUR RECONSTRUCTION of 89% of the fleet's logs into the
  customer's system of record, indistinguishable at the far end from what the device actually sent.
  `archive.appendRecords()` is already a second consumer at exactly that point, for exactly that
  reason. ⛔ Forwarding must NEVER gate spool deletion, or a third party's outage becomes our
  ingest backlog and then our dropped datagrams. When a phase ships, correct the file's own status
  line AND this one in the SAME commit
- `.ai-codex/application-view-plan.md` — ⛔ **PHASE 1 BUILT (v2.124.0) AND PHASE 2 BUILT
  (v2.129.0)**; phases 3-4 proposed. This line said "PROPOSAL ONLY (not built)" while BOTH were
  live — the THIRD time that exact phrase has gone stale in THIS LIST, and it sat directly above
  the two entries recording the other two. Read CLAUDE.md's own "Application Intent" sections for
  what runs; the file is the design record, and its own header carried the same error
- `.ai-codex/central-cve-feed-proposal.md` — ⛔ **BUILT in v2.137.0-v2.139.0**, this line said
  "PROPOSAL ONLY (not built)" for thirty-odd versions after it shipped. Kept as the design record
  for `lib/feeds/cveHub.js`; read the "Central CVE feed" section of this file for what actually runs
- `.ai-codex/entra-sso-proposal.md` — ⛔ **PHASES 0, 1 AND 2 ARE BUILT. ONLY PHASE 3 IS PROPOSAL
  ONLY (not built).** Phase 0 v2.205.0 (the scope fail-open below), Phase 1 v2.206.0-v2.208.0
  (provider registered, `ldap_role_mappings.provider`, the Entra mapping panel, fail-closed on zero
  mappings, group overage refused with a named reason), Phase 2 v2.211.0 (the refused-sign-in log,
  so an administrator can see who was turned away and why). **Phase 3** — shadow `users` rows so
  Entra accounts can be device-scoped, plus Graph overage resolution — is the only unbuilt part.
  ⛔ **THIS LINE READ "PHASES 1-3 ARE PROPOSAL ONLY" WHILE TWO OF THEM WERE LIVE, AND THAT IS THE
  FOURTH TIME THAT EXACT PHRASE HAS GONE STALE IN THIS LIST** (central CVE feed, analytics,
  application view, and now this). Worse than the other three: the line was *edited* in v2.212.0 to
  append the `UNSCOPABLE_PROVIDERS` note below, so someone was inside this sentence and left the
  false half of it standing. The pattern — not any one instance — is why the rule under
  "Maintaining the index" says the SAME commit. ⛔ **Phase 0 was a live fail-open and is now FIXED, and it
  was worth doing whether or not Entra is ever built**: `lib/deviceScope.js` used to decide whether
  an account may be scoped from the SHAPE of `session.user.id`, and an Entra `oid` is a GUID that
  passes the local-UUID test — so an Entra account would have been read as local, found to have no
  scope rows, and handed the whole fleet silently; it could not have been restricted even
  deliberately, because `user_device_scopes.user_id` has an FK to `users(id)`. **It now decides on
  `session.user.provider`, and an unclassified provider DENIES.** ⛔ v2.212.0 then listed `entra` as UNSCOPABLE beside `ldap` — an explicit classification, NOT a return to shape-guessing: an Entra account sees the whole fleet as an LDAP one always has, and cannot be restricted to specific firewalls until Phase 3 gives it a local shadow row. ⛔ When Phase 3 ships,
  correct that file's header AND this line in the SAME commit — the entries around this one record
  what happens otherwise
- `.ai-codex/analytics-proposal.md` — ⛔ **MOSTLY BUILT in v2.187.0-v2.191.0**, and this line said
  "PROPOSAL ONLY (not built)" for five versions after the first of them shipped — the same drift the
  central-CVE-feed entry above records, in the same list, two lines apart. Analytics with no LLM and
  no local AI: **A1** upgrade planner (v2.187.0), **A2** blind-spot register (v2.188.0), **A3**
  log-derived rule usage (v2.189.0), **A4** rule/object consolidation + **A5** fleet conformance
  (v2.190.0), **A7** change outcome (v2.191.0), **A8** remediation velocity (v2.192.0).
  ⛔ **A6 IS BUILT (v2.196.0) AND THIS LINE SAID IT WAS NOT, FOR 28 VERSIONS — THE FIFTH TIME THAT
  CLAIM HAS GONE STALE IN THIS LIST, IN A SENTENCE THAT ALREADY RECORDED THE OTHER FOUR.** It read
  "A6 and A9 remain unbuilt" while `lib/engines/anomalyDetections.js` +
  `anomalyDetectionsData.js` + `seasonalBaseline.js` had been live since v2.196.0, with both
  detectors' alert types spread into `notificationDispatch.js`'s `ALERT_TYPES` via
  `ANOMALY_ALERT_TYPES`. ⛔ The cost is not cosmetic: a session reading only this line would rebuild
  a shipped alerting engine, and a deck built off it told a customer a competitor was ahead on
  threshold alerting when it is not. **A6** seasonal baselines + anomaly detectors (v2.196.0) —
  **THREE** detectors measured and shipped (`device_silent`, `denied_spike`, and
  `volume_collapse` since v2.237.9), TWO measured and REFUSED
  (`total-events spike`, `vpn auth burst`); a detector cannot register without a measured alert rate
  and sensitivity (`assertRegisteredDetector()`), and `scripts/a6Harness.js` is what produces them.
  ⛔ **THIS SENTENCE SAID TWO, AND IT IS CORRECTED IN THE COMMIT THAT MADE IT THREE** — the entries
  at the top of this list record what happens otherwise, five times over.
  ⛔ **`volume_collapse` (v2.237.9) EXISTS BECAUSE `device_silent` WAS ANSWERING THE WRONG QUESTION
  LOUDLY.** It asks only "did ANY event arrive this hour", so a firewall whose volume falls 99.999%
  and keeps dribbling is not silent to it — it is 39 SEPARATE SILENCE RUNS. Measured on production
  2026-11-24: of 42 anomaly findings fleet-wide, **38 were `device_silent` on ONE firewall**
  (TFM-MH, 5.5M events/day → 28/day on 2026-11-08, management collection still succeeding and every
  reachability signal green), each titled *"stopped sending syslog"* about a device that had not
  stopped. ⛔ **So the detector REPLACES findings rather than adding one**: a collapsed firewall's
  silence runs are COUNTED and reported on the collapse finding, and the fleet went **42 findings →
  5** on the same data. ⛔ **The suppression fails toward MORE findings, never fewer** — an empty or
  unavailable collapse verdict suppresses nothing and `device_silent` behaves exactly as before.
  ⛔ **Its baseline reads 180 days of PERMANENT rollups, not the 28-day detector window**, because a
  28-day trailing baseline makes a collapse clear itself once the pre-collapse days age out: TFM-MH
  would have stopped being reported around 2026-12-06. ⛔ A longer window DEFERS that and does not
  remove it (the median flips once collapsed days outnumber healthy ones — at 180 days, after ~90),
  which is stated rather than hidden; only a stored pre-onset baseline fixes it. ⛔ **`drop=0.99` is
  a STATED JUDGEMENT and is labelled as one**: 0.95, 0.99 and 0.999 give the identical alert, rate
  and sensitivity on this fleet. ⛔ **`sustain=3` IS measured** — at 2 days the sensitivity point
  estimate is 92% but the Wilson lower bound is 89.85%, so it cannot be SHOWN to clear the 90% bar.
  Full measurement and the two harness-design errors behind it: `.ai-codex/roadmap.md` row 2e.
  ⛔ **BUT A REGISTERED RATE IS A CLAIM ABOUT ONE AFTERNOON, AND NOTHING RE-TESTED IT UNTIL
  v2.228.4.** `assertRegisteredDetector()` only ever checked that `alertsPerDay`, `measuredOn` and
  `method` EXIST, so a rate measured on 2026-10-06 stayed authoritative while the fleet moved
  underneath it. `rateDrift()` now compares each detector's OBSERVED count against its registered
  rate on every run, and found `device_silent` at **17 alerts in 28 days against a registered
  0.074/day (8.2x, p=9.6e-11)** — re-measured 2026-11-24 at 39 in 28 days, and REAL: it is TFM-MH
  (collapsed 2026-11-08, 5.9M/day -> ~30/day, still dark) and TFM-RN (a 236-hour outage, recovered).
  ⛔ **IT ALSO REPORTED `denied_spike` AS "DRIFTED LOW", AND THAT WAS THE META-CHECK'S OWN BUG
  RATHER THAN A FACT ABOUT THE FLEET (fixed v2.237.5).** It was handed ONE window for BOTH
  detectors — `rateDrift(key, counts[key], days)` with `days` = 28. `device_silent` walks the whole
  grid so 28 is right; **`detectSpike` judges only `DEFAULT_JUDGE_WINDOW_HOURS` (24) and trains on
  the rest, so its findings span ONE DAY**, and dividing them by 28 understates the rate exactly
  28-fold. Measured on production: *"3 alert(s) in 28 days … expected 28.00, p=2.8e-9"* about a
  detector actually producing **3/day**; corrected, the same data reads
  `3 over 1 day = 3.000/day, indistinguishable`. ⛔ **The guard built to catch a fabricated rate was
  publishing one.** ⛔ **The cost of being right is that the check is now statistically WEAK for
  `denied_spike`** — one day of evidence can almost never reject a Poisson null — so the HARNESS,
  not this, measures that detector's rate. Stated in the code, not hidden.
  ⛔ **AND `scripts/a6Harness.js` DID NOT RUN THE DETECTOR IT CERTIFIES (also v2.237.5).** It
  re-implemented the pipeline from `seasonalBaseline` primitives, omitting `detectSpike`'s 5% margin
  floor AND its per-device `selectGrain`, so `EVIDENCE.denied_spike.alertsPerDay = 1.0` described a
  detector that does not ship. It now drives the real `detectSpike` one simulated day at a time and
  dedupes by the dispatcher's natural key.
  ⛔ **THE FIRST RE-MEASUREMENT REPORTED 89% SENSITIVITY AND THAT WAS A SAMPLE-SIZE ARTEFACT, NOT A
  RESULT — CORRECTED THE SAME DAY.** The harness scored only the plants that happened to fall in
  the judged window, typically **28**, and at n=28 even a PERFECT 28/28 has a 95% Wilson lower
  bound of **87.9%** — so the >=90% bar was NOT MEASURABLE AT THAT SAMPLE SIZE IN EITHER DIRECTION,
  and the same configuration read **89% at n=28 and 94% at n=375**. A threshold change was nearly
  made on one event's worth of evidence. ⛔ Plants are now confined to the judged region (scattered
  over the whole series ~70% land in TRAINING, where they raise the very threshold the judged ones
  are measured against, so growing the sample degraded the baseline at the same time), `--plants`
  sets the count, and every sensitivity figure carries a **Wilson interval** — the normal
  approximation runs past 100% at small n and understates the lower bound, which is the half a bar
  is read against.
  ⛔ **REGISTERED 2026-11-24 ON 375 PLANTS: q=0.90, persist=3 — 3.75 alerts/day, sensitivity 94%
  (353/375, CI 91-96%).** It **CLEARS the >=90% sensitivity bar** and exceeds the <=3/day guideline
  by 25%. The only configuration inside that ceiling (q=0.95, persist=3, 2.34/day) scores 91% with
  a CI of **88-94%**, so its sensitivity cannot be SHOWN to clear the bar. **No configuration
  satisfies both**, and trading proven detection for 1.4 fewer alerts a day was refused.
  ⛔ **VIABILITY IS JUDGED ON THE INTERVAL'S LOWER BOUND, NEVER THE POINT ESTIMATE** — ranking
  configurations on a bare percentage is what picked noise the first time.
  ⛔ **At `--days 28` the harness cannot reach its own coverage bar at all** (its 70/30 split leaves
  19 samples per hour-of-day bucket where q=0.90 needs 20), so the re-measure instruction in
  `assertRegisteredDetector`'s error text fails at the window it implies. Use >= 60 days. ⛔ **A POISSON TAIL ON THE COUNT,
  never a ratio threshold**: 0.074/day came from TWO observed runs, so a 2x "deviation" is noise
  and counts 0-5 over 28 days all correctly read `indistinguishable`. ⛔ **IT REPORTS AND NEVER
  REFUSES** — disarming a detector for failing a meta-check is the guard-that-cannot-fire pattern
  aimed at the alerting engine itself, and monitoring runs in every state here. ⛔ The measurement
  AGE is a separate fact (`reviewOverdue`, 90 days, a stated cadence rather than a derivation) and
  must never contaminate the statistical verdict.
  ⛔ **A RUN THAT SPANS THE WINDOW'S LEFT EDGE HAS NO KNOWN START, AND REPORTING THE EDGE AS ONE WAS
THREE BUGS AT ONCE (fixed v2.228.10).** `loadReportingGrid` generates hours from `now() - N days`,
so index 0 ADVANCES EVERY HOUR. With `startAt` clamped to it: **`hours` shrank by one every hour**,
so a silence that was not ending rendered as one getting better — and that figure is the only number
the alert carries; the dispatcher's **natural_key churned**, so reconcile cleared the previous key as
RESOLVED and raised the next as fresh, ~24 false pairs a day; and `startAt` was reported as a
measured start when the true start is outside the evidence entirely. ⛔ **It needs no unusual
condition, only TIME** — every silence run crosses the 28-day boundary eventually and churns for its
own duration while it does, so the roadmap's "latent" was wrong: it is deferred by exactly the window
length. ⛔ **`detectSpike` had it too** (`run.startIndex === 0`), which nobody had noticed; a fix
applied to one of two detectors is a defect waiting to be rediscovered. ⛔ **A SENTINEL, NOT A GUESSED
START**: a truncated run keys on `start-before-window`, with no timestamp of any kind, since the bug
WAS a key built from a moving boundary. The sentence says **AT LEAST N hours … began before
SecVault's evidence window**, and the finding carries `truncated` + `hoursAreLowerBound` so no
consumer can render either as exact.

⛔ **AND THE DETECTOR WENT SILENT WHEN THE SILENCE BECAME TOTAL — FIXED v2.230.0 (row 59).** A
device dark for LONGER than the window hit `detectSilence`'s `NO_DATA` branch and
`gatherAnomalies`' `if (r.state !== MEASURED) continue`, so 27 days dark raised an alert and 29 days
dark raised nothing. The branch was right for the case it was written for — "a device that has NEVER
reported is NOT silent, it is uncollected" — but its predicate is "did not report IN THIS WINDOW",
which collapses *never started* with *stopped, maximally*. ⛔ The device was NOT invisible
(`coverageRegister.js` says "This firewall sends no syslog to SecVault"), so what was lost is the
OUTBOUND path — the surface wired to alerting — and the two surfaces disagreed about one firewall.
⛔ **THE WINDOW CANNOT ANSWER THIS AT ANY LENGTH, WHICH IS WHY THE FIX IS NOT A BIGGER NUMBER.**
Widening the grid only moves the boundary; the fact lives outside it. `loadLastReported` is one
unbounded `MAX(bucket_hour)` over the PERMANENT `syslog_rollup_hourly` — never `syslog_events` —
and `detectSilence` now takes that date: a Date means it reported then, an explicit `null` means it
never has, and **OMITTING it is a third answer** that reports neither rather than guessing.
⛔ **`stopped_before_window` IS A NEW STATE, NOT `measured`,** because `hours` is unknowable from a
grid holding nothing but absence — it stays **null** and the real span travels beside it as
`silentDays`, measured from the permanent table. A grid-derived `hours` would be the window's own
length wearing a measurement's clothes, which is the fabricated-edge defect `truncated` exists for.
⛔ **The natural key is the SAME `start-before-window` sentinel** v2.228.10 added, so a run that
crosses the edge and then falls entirely outside it keeps ONE key: the dispatcher does not resolve
and re-raise the alert on the day the firewall becomes MOST silent. ⛔ It is counted as JUDGED in
the panel's coverage line, never as a gap. ⛔ **Measured on production 2026-11-16: not reachable
today and on a clock.** 15 of 16 firewalls were current, PAKFood had never reported, and TFM-RN
last reported 2026-11-08 — 8 days dark, due to cross the 28-day boundary on 2026-12-06.

⛔ **BOTH HALVES OF THAT MEASUREMENT HAVE SINCE EXPIRED, AND ONE OF THEM WAS WRONG WHEN WRITTEN
(re-measured 2026-11-24).** **TFM-RN recovered** — it reported at 14:00 on 2026-11-24, so the
2026-12-06 prediction is void; what the window DID catch is that its outage ran to **236
consecutive silent hours**. And **"PAKFood has never reported (correctly `no_data`)" was FALSE**:
`no_data` was **0**, because `loadReportingGrid`'s `dev` CTE gated the device list on
`EXISTS (… syslog_rollup_hourly …)`, so a firewall that has never produced a rollup row was not in
the grid at all — it reached no detector and incremented no bucket, absent from the numerator AND
the denominator. ⛔ **`components/alerts/AnomalyPanel.js` SAID SO AT THE TIME** ("a monitoring-only
firewall and PAKFood … are invisible to it, so 13-of-16 judged reads exactly like 16"), so two
files in this repository disagreed about one firewall for eight days and the measured one was
right. ⛔ **Closed in v2.237.3**, in BOTH detectors — `loadDeniedSeries` had the same hole through
its window-bounded `reporting` CTE, and fixing one of two is the trap this file already records
from v2.228.10. Such a device is now counted `no_data` and still raises nothing: a firewall that
never started is UNCOLLECTED, not silent. ⛔ **The durable lesson is that a dated measurement in
prose is a liability with a fuse on it** — this one carried a prediction whose expiry date was
printed inside it, and nothing was scheduled to go back.

⛔ **Measured-and-refused is a RESULT, not a gap** — re-measured 2026-11-12 on 2.3x the history
  and both are still refused, for reasons now recorded with dates in that file's own header.
  ⛔ **A9 remains genuinely unbuilt** — this line said A8 did too, for four versions after it
  shipped, which is the same drift three times over in one paragraph. Its tracking table
  carries each item's state and the SQL to re-measure; `.ai-codex/roadmap.md` is the living plan

- `.ai-codex/priority4-proposal.md` — ⛔ **PROPOSAL ONLY (not built).** Items 13-16 of the
  2026-12-29 stale-data report, whose own instruction was "do not build Priority 4 until I approve
  its design". Four unrelated features: config-change attribution from FortiGate/PAN-OS syslog, a
  durable key-event record outliving the 8-day search cap, a warning when the collection account
  holds write access, and answer-first prose on the device pages. ⛔ **Every figure in it is
  measured and dated, and three of them corrected a premise** — including my own first reading of
  the FortiOS numbers, and a Palo Alto admin count I measured as zero because I looked under
  Fortinet's key. ⛔ **The two findings worth reading before anything else: PAN-OS forwards NO
  config or audit log at all today** (so item 13's Palo Alto half delivers nothing until that is
  changed on the firewalls, which is a customer configuration question and not a parser one), and
  **`MAX_WINDOW_DAYS = 8` is a deliberate SCAN-COST cap whose own comment says to raise it only
  with a measurement** — so item 14 is a narrow table, not a bigger number. ⛔ When any item ships,
  correct that file's status line, the item's own section AND this entry in the SAME commit; the
  entries above record what the alternative costs, seven times over.
- `.ai-codex/indicator-watchlist-proposal.md` — ⛔ **PHASES 1, 2 AND 3 ARE BUILT — 1 AND 2 VERIFIED
  ON PRODUCTION (v2.238.0, v2.239.1), 3 DEPLOYED AND EXERCISED AGAINST PRODUCTION DATA (v2.241.0),
  AND THAT EXERCISE FAILED IT IN TWO WAYS, BOTH FIXED IN v2.242.0 (see the block at the end of this
  entry); **v2.243.0 THEN ADDED CHARTS AND A PER-INDICATOR DRILL-DOWN THAT WERE IN NO PHASE AT ALL**
  (roadmap row 83); `cidr` IS MEASURED AND DEFERRED (roadmap row 75); PHASES 4-5 ARE PROPOSAL ONLY.**
  ⛔ **AND v2.244.0 IS THE LESSON THAT HONESTY AND LEGIBILITY ARE NOT THE SAME PROPERTY.** v2.243.0
  satisfied every rule in this file — every chart that could not be read said so, out loud, never in
  a tooltip — and the user's verdict on the result was *"poorly presented. Too much text. Too much
  scrolling down."* Measured: **6,167px / 6.9 screens, 21 paragraphs, 75% of all text explanatory
  prose, and the list of indicators starting on the FOURTH screen of a page called Indicators**, with
  the v2.242.0 sources collapse sitting at position 8. **A page nobody reads to the bottom carries no
  caveats at all**, so stacking qualifications is not a conservative choice — past some density it is
  the same failure as omitting them, reached from the other side. Fixed by three `?tab=` views plus
  moving the longer justification one click away (never into a hover), NOT by deleting a sentence:
  every failure, gap and absence claim is still rendered, and a test asserts each is outside a
  `<details>`. Overview is now 2,017px / 2.24 screens.
  ⛔ **v2.243.0 IS A DIFFERENT FAILURE OF THIS LIST FROM THE SEVEN BELOW, AND WORTH DISTINGUISHING:
  not a phase whose status went stale, but a SCREEN NO PHASE EVER NAMED.** The user asked for
  visualisation and drill-down and asked whether it was "already planned in one of the phases" — it
  was not, and the phase list was CHECKED rather than answered from memory. Every phase was designed
  while production held 0 indicators and 0 hits, where a chart has nothing to draw and a detail page
  nothing to open; the feature became unusable at the moment it started working (1,266 indicators, of
  which FIVE have ever matched). **A phase list is not a complete statement of what a feature will
  need.**
  ⛔ **THE "PROPOSAL ONLY" PHRASE WENT STALE IN THIS LIST SEVEN TIMES, AND THE SEVENTH WAS THIS
  ENTRY** — it read "PHASES 2-5 PROPOSAL ONLY" for two releases after Phase 2 shipped, in the entry
  whose own last sentence demanded it be corrected in the SAME commit, directly beneath six others
  recording what the pattern costs. It is not forgetfulness: a sentence that must be edited by
  whoever ships the next phase has nothing enforcing it, which is why the entries above ask for the
  same commit rather than the same day. ⛔ **THE EIGHTH DID NOT HAPPEN: Phase 3's own commit
  corrected this line, the file's status line, the file's own Phase 3 section and roadmap row 71
  together** — which is evidence about the RULE, not about anybody's diligence, and the rule is the
  same-commit one. **When Phase 4 (the retro sweep) ships, correct all four in the SAME commit
  again.**
  ⛔ **BUILT ≠ VERIFIED, AND THE DISTINCTION IS LOAD-BEARING FOR THIS FEATURE SPECIFICALLY.** Phase
  1's whole lesson is that a passing test proves the matcher COMPUTES and only a live hit proves it
  is WIRED; the same applies to a surface. ⛔ **THIS SENTENCE SAID "production holds 0 indicators and
  0 hits" AND IT WAS STALE WITHIN A DAY**: measured 2026-12-02 production held **1,267 indicators in
  THREE sources and 405 hit rows**, which is precisely what made v2.242.0's two defects measurable.
  **The first real use of a surface WAS its acceptance check, and it failed it twice** — which is the
  argument for the rule rather than against it. Do not upgrade this line to "verified" without a
  measurement and a date.
  Verified on production 2026-11-30, not merely deployed. **Phase 1** (exact `domain` + `ip`): both
  plants fired, hostname matching reached 1 firewall and IP matching 3 in the same window, and the
  `ON DELETE RESTRICT` evidence guard refused a delete with 23503. **Phase 2** (`domain_suffix` with
  the apex included and the walk bounded by `maxSuffixLabels`, `hostname_prefix` at min 3 characters,
  IPv6 canonicalisation): suffix `google.com` → 5 rows / 74 matches / **4 distinct subdomains** / 3
  firewalls, prefix `clients` → 10 rows / 378 matches / 4 distinct across **two parent domains**, and
  `clients2.google.com` from one source recorded under BOTH indicators as 15 rows / 15 distinct grains
  with no collision. ⛔ **`cidr` WAS MEASURED AND REFUSED RATHER THAN SHIPPED**: ~5.4M rows/day on
  `dst_ip` against ~50,313 on `src_ip`, a 100x split inside ONE indicator because `matched_field` is in
  the grain — it needs a prefix floor and a row budget, not a type registration.
  ⛔ **RETENTION EXISTS SINCE ROADMAP ROW 74** (`lib/engines/indicatorHitRetention.js`,
  `INDICATOR_HIT_RETENTION_DAYS`, inside the daily 00:30 job on its own window). The table was
  permanent and in no retention job at all. **The newest row per (indicator, firewall) pair is NEVER
  deleted at any age**, because an absence of rows reads as "this indicator never hit" and ageing out
  the last one would silently turn a YES into a NO — this codebase's signature bug aimed at the one
  output the feature has.
  An indicator/IOC watchlist matched AT INGEST in the collector, writing a permanent `indicator_hits`
  row. Adapted from LogVault's `collector/correlationEngine.js` + `alert_rules` — the architecture, not
  its regex-on-message matcher, which at ~1,000 events/sec is the wrong cost shape (`safeRegex.js` there
  exists because LogVault learned that on the same hot path). ⛔ **The gap is MEASURED**: on 2026-11-27 a
  single question — has anything contacted these domains — cost 4m15s–10m+ PER DAY of history over
  `syslog_events.url_hostname`, which has no index and no rollup, and was abandoned after 2 of 51 days.
  ⛔ **The point is PERMANENCE, not speed**: `url_hostname` dies with the partitions, so the question
  becomes permanently unanswerable, while a hit row accumulates history. ⛔ Write cost on a clean fleet
  is ZERO — nothing is written unless an indicator matches. ⛔ **A clean watchlist is NOT proof of
  absence** (7 of 17 firewalls send hostname-bearing logs; Palo Alto logs no plain-allow URL row), and
  the IP and hostname coverage figures are reported separately, never averaged.
  ⛔ **PHASE 3 IS THE OPERATOR SURFACE (v2.241.0): `/indicators`, `app/api/indicators/**`,
  `lib/engines/indicatorWatchlist.js` (pure) + `indicatorWatchlistData.js`.** Until it existed
  nothing under `app/` or `components/` touched either table, so an indicator could only be added by
  hand-written SQL — a shipped, production-verified matcher with no way to arm it. ⛔ **READ is
  `view_log_search`, the same capability as `/logs` and for the same reason rather than by analogy**
  (`indicator_hits` carries `src_user`, `src_ip`, `dst_ip` and the observed hostname); WRITE is
  `manage_devices`. ⛔ **All three surfaces are `blocked` in `lib/deviceScopeCoverage.js`** — the
  default-deny answer, not a TODO — and a hit whose `device_id` is NULL is why scope-awareness here
  is a design question rather than one `WHERE` clause. ⛔ **Deleting an indicator that has hits is
  refused by name (409), never a 500**: `ON DELETE RESTRICT` raises 23503 on
  `indicator_hits_indicator_id_fkey`, the matches are evidence that cannot be rebuilt once the raw
  logs expire, and the refusal offers `is_enabled = false` instead. ⛔ **`coverageNote().blended` is
  ALWAYS `null` and a test pins it**, and `ABSENCE_CLAIM` may not contain *no threats*, *clean*,
  *all clear*, *secure*, *none found*, *not present* or *safe*. Tracked as `.ai-codex/roadmap.md`
  row 71
  ⛔ **AND THE FIRST REAL USE OF THAT SURFACE FOUND TWO DEFECTS, BOTH OF THEM A WHOLE-TABLE QUESTION
  ANSWERED FROM A SLICE AND PRINTED AS THE WHOLE (fixed v2.242.0, roadmap row 71).** The reported
  complaint was only that the page was "a long never ending list I need to scroll"; the scrolling was
  the symptom and the honesty was the bug.
  ⛔ **1. THE TABLE WAS SILENTLY TRUNCATED AT 500 OF 1,267, WITH 767 INVISIBLE.** `listIndicators`
  has MEASURED `truncated` since it was written — it selects `limit + 1` and reports whether the
  limit bit — and the page **never read it**. This file's own words for that shape: "a truncated list
  looks COMPLETE, which is the more insidious failure — the operator works to the bottom and believes
  they are finished." ⛔ **STILL LIVE**: it is keyed on the list exceeding 500, and the watchlist is
  **1,266 rows** today. Now paginated at 25 with an EXACT total from `count(*) OVER ()`.
  ⛔ **2. THREE OF THE FOUR HEADLINE TILES WERE TOTALS COMPUTED FROM A 200-ROW SAMPLE.** "Indicators
  that matched", "Firewalls with a match" and "Matches recorded" came from `summariseHits` over the
  newest 200 rows of a **405-row** `indicator_hits` table (measured 2026-12-02), where the true
  figures were **6 indicators / 9 firewalls / 5,512 matches**. They now read `getHitTotals`, ONE
  aggregate over the whole table. ⛔ **NOW LATENT, NOT RETIRED**: the verification plant holding 396
  of those 405 rows was deleted from production later the same day, leaving **9 hit rows** — below the
  200 limit — so the sample no longer bites and returns the moment matches accumulate past 200 again.
  A fix whose defect has gone quiet is not a fix that can be removed.
  ⛔ **THE SUBTLER FORM OF DEFECT 2 IS WHAT A TEST NOW PINS.** The two stale fixtures expressed "not
  measured" by failing the hit LIST, so the obvious way to make them pass was to dash the tiles
  whenever that read failed — which would claim SecVault could not read a total it read perfectly: a
  failed read of one thing recorded as a fact about another, on the screen the fix is on. The two
  reads are DECOUPLED and `tests/indicatorSurface.test.js` has a named test for it.
  ⛔ **THE COLLAPSE IS A SOURCES PANEL ABOVE THE TABLE, AT THE GRAIN CURATION HAPPENS AT** — 1,266
  indicators as **TWO** rows (`Tor Project bulk exit list` 1,265/1,265 armed, and `Added by hand`
  1/1, which is what a NULL `source` MEANS here). Nobody manages 1,265 exit nodes individually. ⛔ It
  is a VIEW, never a filter: each row LINKS into the full list narrowed to that source, and **there
  is no default filter** — a filter hiding the bulk feed would be a filter reading as an all-clear.
  ⛔ Every summary figure is computed over the UNFILTERED set and the page SAYS SO on screen when a
  filter is narrowing the table beneath them.
  ⛔ **AN EXACT `count(*) OVER ()` TOTAL RIDES ON A ROW, SO A PAGE PAST THE END CARRIES NO COUNT —
  AND WIRED NAIVELY THAT RENDERS AS AN EMPTY WATCHLIST.** `listIndicators(…, {offset: 10000})` is
  `{rows: [], total: null, truncated: false}`, so a bookmarked `?page=60` would have printed *"No
  indicator has been added … nothing is being matched at ingest"* over 1,266 armed indicators.
  `pageWindow` clamps to the last page and NEEDS a total, which is the chicken-and-egg:
  `lib/engines/indicatorWindow.js` resolves it explicitly — run the requested window, and ONLY if it
  came back empty from a non-zero offset re-read at offset 0 to learn the real total, clamp, and read
  the page that exists, naming both pages on screen. At most THREE reads and only for a stale page
  number; the ordinary render is ONE. ⛔ **The sentence is about the PAGE NUMBER and nothing else** —
  the table owns the three sentences about the SET — and it may not read as an all-clear or imply
  anything was deleted. ⛔ **A mutation that computed that sentence and never rendered it passed 193
  of 193 tests**, which is the `getThreatCoverage`/`EmptyState title` shape again;
  `tests/indicatorsPageWindow.test.js` is the only test in the repo that renders this page WITH a
  query string, and it exists because of that survival

### Maintaining the index — MANDATORY

A stale index is worse than none — it sends sessions confidently to the wrong place, and on a
security product, potentially to the wrong redaction assumption. Any commit that changes the shape
of the codebase MUST update the matching index file in the SAME commit — check this at the same
point as the version bump, don't defer it:

route → routes.md · page → pages.md · lib export → lib.md · schema/migration → schema.md · vendor
connector auth/parsing/quirks → connectors.md · CVE source/matching/clearing logic → cve-pipeline.md
· compliance check/predicate logic → compliance-pipeline.md · component added/removed/props changed
→ components.md · new footgun or redaction field → gotchas.md

This file (CLAUDE.md) is the durable-rules/architecture document. It is NOT a changelog — do not
add dated incident narrative here; put durable lessons in the matching `.ai-codex/*.md` file instead.
Trimmed twice on 2026-07-30 (once from ~5,800 lines, again to move detail already duplicated in
`.ai-codex/` out of here) — full history in git log if needed.

---

## What SecVault Is

Standalone on-premises **firewall security and management platform**.
**SEPARATE PRODUCT** from the NocVault suite — own auth, own DB, own services, own server.
Not a module of NetVault, LogVault, DDIVault, or SpanVault. No runtime dependency on any of them.

- **Port:** 3010 by DEFAULT, configurable (`-AppPort` / `APP_PORT`) â Next.js frontend + API
  routes. Every port in this file is the default; `tests/appPortConfigurable.test.js` fails the
  build if a surface that decides where the console listens hardcodes it again.
- **Install path:** `C:\Apps\SecVault\`
- **Repo:** `amrin78-smb/secvault` (private)
- **DB:** `secvault` (PostgreSQL 16, user: `secvault_user`)

### Machines (changed 2026-10-01 — read this before assuming where anything runs)

| role | host | what it is |
|---|---|---|
| **dev** | `192.168.31.230` · `amrin-Latitude-5400` | **Linux.** Zorin OS 18.1 (Ubuntu 24.04 noble). Repos under `/home/amrin/development/Nocvault/`. Node 22 via nvm, PostgreSQL 16.15 local, `pwsh` 7.6, Playwright 1.63 + browsers, openssh-server, sshpass. |
| **staging** | `192.168.31.9` (was `.10`) · `LAPTOP-6PETB251` | Windows 11 Home, PostgreSQL 16.15, NSSM at `C:\Windows\System32\nssm.exe`, PowerShell **5.1**, Node **24**. Hosts **six** apps: CertVault (3014), NetVault, LogVault, DDIVault, SpanVault, and **SecVault itself** (`C:\Apps\SecVault`, **3020**, since 2026-11-11). ⛔ **DHCP, RESERVATION STILL PENDING, AND THE LEASE MOVED `.10` → `.9` AROUND 2026-11-16** (new lease after a reboot, measured 2026-11-18). ⛔ **THIS FILE CARRIED `.10` FOR THREE WEEKS AFTER THAT, AND SO DID `docs/DEV-CREDENTIALS.md`, `docs/STAGING-MOCK-FLEET.md` AND THE CREDENTIAL STORE — while project memory had recorded the move correctly the whole time.** The 2026-12-08 date on this correction is when the staleness was NOTICED, not when the box moved; a probe of `.10` returns no ARP at all, which looks exactly like a machine that is switched off. ⛔ **IDENTIFY THIS BOX BY ITS SSH HOST KEY, not by a hardcoded address and not by a port being open** — `ssh-keygen -lF <old>` against `ssh-keyscan -T 6 <candidate> | ssh-keygen -lf -`, all three keys matching, which is what makes it a measurement. (Verified again 2026-12-08: RSA, ECDSA and ED25519 identical to the `.10` record.) Expect every IP here to go stale again; a reservation on the router (`192.168.31.1`) is the only real fix. |
| **production** | `192.168.7.69` | The SecVault reference fleet server. Reachable from dev only over the VPN (`tun0`, dev becomes `10.10.10.22`); with it up 3010 and 5432 answer and `/api/health` returns 401, with it down both are no-answer. ⛔ **AND THE VPN IS NOW NORMALLY DOWN BY INSTRUCTION — see the standing rule below. DO NOT BRING IT UP TO SATISFY YOUR OWN CURIOSITY.** |

⛔ **`192.168.31.230` WAS THE OLD WINDOWS STAGING MACHINE AND IS NOW THE LINUX DEV BOX.** That
Windows install was WIPED. Anything a note or script assumes is installed there — services,
databases, an app install — is gone. Do not try to deploy to it or SSH into it as a Windows server.

⛔ **PRODUCTION IS REACHABLE FROM DEV, BUT ONLY WITH THE VPN UP — AND THIS FILE SAID THE
OPPOSITE.** It read "NOT reachable — 3010 and 5432 both no-answer — different network", which was
measured with the VPN DOWN and then written as a property of the network. ASK WHETHER THE VPN IS UP
BEFORE CONCLUDING ANYTHING FROM A FAILED PROBE.

⛔ **AND SINCE 2026-12-08 THAT RULE MATTERS MORE, NOT LESS, BECAUSE THE DEFAULT EXPLANATION HAS
INVERTED.** The VPN is now normally DOWN by instruction, so "production does not answer" is the
EXPECTED state and says nothing whatever about production's health. A session that reads a failed
probe as a fault will be wrong almost every time it tries — the same failed-read-as-a-fact trap
this section already records, now with the odds reversed. Measured 2026-10-01 with `tun0` up (dev is
`10.10.10.22`): 3010 OPEN, 5432 OPEN, `/api/health` → **401** in 117ms — a working app refusing an
unauthenticated call. 22 and 443 do not answer either way.

⛔ **AND THE MECHANISM IT BLAMED WAS ALSO WRONG.** A follow-up note said the database was blocked
by `pg_hba.conf` having no entry for the VPN address. It is not: `psql` from the dev box reaches
**`FATAL: password authentication failed`**, which is returned only AFTER the host has been
admitted — a `pg_hba` rejection answers `no pg_hba.conf entry for host` without ever checking a
credential. So the host IS permitted and the only blocker is the credential, which Amrin rotated.
⛔ Note this contradicts the `DATABASE_URL` comment in the env-var list below, which says a default
`pg_hba.conf` admits loopback ONLY "and nothing in this repo ever widens it" — that is still true
OF THE REPO, so the reference deployment was widened by hand, outside it. Do not "fix" either
statement by assuming the other is stale; they are describing different things.

⛔ **The lesson, which is this file's own rule turned on its own process:** both claims were a
FAILED READ RECORDED AS A FACT. One probe with the VPN down became "different network", and one
inference became a named mechanism. A negative measurement needs its preconditions stated beside it
or it reads as a permanent property — and a confident wrong mechanism is worse than none, because
it sends the next session to fix the wrong thing. When a live check genuinely cannot run, say which
precondition was missing, not that the thing is impossible.

⛔ **SecVault IS NOW INSTALLED ON THE STAGING SERVER, AND THIS LINE SAID THE OPPOSITE.** It read
"SecVault IS NOT INSTALLED... it hosts CertVault today", which was true until **2026-11-11**, when a
genuine `Install-SecVault.ps1` run replaced the hand-built mock. `C:\Apps\SecVault`, console
**https://192.168.31.9:3020** (see the DHCP warning above), HTTP redirect 3081, syslog 1514, services `SecVault-App` /
`SecVault-Engine` / `SecVault-Collector`. **Ask before installing anything there** — that part
stands, and it is now a six-app box.

⛔ **EVERY INSTALLER DEFAULT PORT IS TAKEN ON THAT MACHINE**, which is why it is on 3020: 3010 is
`api\server.js`, 3014 is CertVault, 3080 is the NetVault terminator, 514 is the LogVault collector.
A second install there must pick free ports or it will fight a sibling app.

⛔ **ITS POSTGRESQL IS SHARED BY ALL SIX APPS, AND THE INSTALLER RESETS THE SUPERUSER PASSWORD**
(temporary trust window in `pg_hba.conf`, `ALTER USER postgres`, restore, restart the service). That
restart briefly drops every one of them. Done deliberately on 2026-11-11 with the new value recorded
in `C:\Users\Amrin\.certvault-staging-local-secrets.txt`. Plan for it before re-running the
installer there.

⛔ **STAGING SSH IS KEY-ONLY** (password login refused):
`ssh -i ~/.ssh/certvault_staging_ed25519 -o IdentitiesOnly=yes amrin78@192.168.31.9`. `amrin78` is
a local administrator and the session is an elevated **cmd** shell — for PowerShell, `scp` a `.ps1`
across and run `powershell -NoProfile -ExecutionPolicy Bypass -File <path>`; avoid multi-line
`-Command`. ⛔ **The private key lives on the dev box ONLY. Never copy a private key between
machines** — generate your own and ask for it to be authorised.

⛔ **NEVER RESTART, RECONFIGURE OR STOP `sshd` ON STAGING.** The last attempt took SSH down and only
physical console access recovered it. Its OpenSSH is the GitHub build (`winget
Microsoft.OpenSSH.Preview`); the Windows built-in capability install hangs, and its leftover
`InstallPending` state once unregistered sshd outright. Port 22 needed an explicit inbound rule
(`CertVault-SSH-In`).

⛔ **`sudo` on the dev box needs Amrin's password — ASK, and never write it to a file or a memory.**
Gotcha: `echo pw | sudo -S` consumes stdin, so hand SQL to `sudo -u postgres psql` with `-f <file>`,
never a heredoc.

- **Deploy:** `git push` → `& "C:\Apps\SecVault\installer\Update-SecVault.ps1"`

> **Machines (2026-10-01).** Claude now develops on a **Linux** box (Zorin 18.1,
> `192.168.31.230` — the IP of the old Windows staging laptop, which was WIPED;
> never treat `.230` as a Windows server). The Windows staging machine is
> **192.168.31.9** (`LAPTOP-6PETB251`, moved from `.10` by DHCP on 2026-12-08), and it hosts
> **six apps including SecVault** since 2026-11-11 — the "CertVault only" claim below is STALE —
> SecVault is NOT installed there. **Ask Amrin before installing it.** Staging SSH is
> key-only and ⛔ sshd must never be restarted remotely. Full detail lives in
> project memory (`dev-and-staging-machines`) and in `certvault/CLAUDE.md`.
>
> ⚠️ `pwsh` 7 on the Linux dev box is **not** a valid PS 5.1 gate — it accepts
> `&&`, `||`, `??`, `?:`, `?.` which 5.1 rejects. Tests that parse or run installer
> `.ps1` files must use `powershell` (5.1) on Windows and SKIP elsewhere with
> "could not measure here"; normalise CRLF→LF when reading `.ps1`.


---

## ⛔ Critical Rules — Never Violate

These rules exist because violations build clean, pass all static checks, then silently break in production.

### React
- **NEVER define a React component inside another React component.** Causes full remount on every keystroke, losing input focus. Define all components at module top level.
- **`tableLayout: 'fixed'` is required** when using percentage column widths. Without it, table columns collapse unpredictably on overflow.

### Services
- **NEVER use PowerShell service cmdlets** (`Start-Service`, `Stop-Service`, `Get-Service`). They silently disconnect WinRM sessions and hang terminals. **Always use `sc.exe`:**
  ```powershell
  sc.exe stop SecVault-App
  sc.exe start SecVault-App
  ```
- **NEVER use `npm install`** in any script. Always use `npm ci` (respects lockfile, deterministic).

### Database
- **NEVER remove `pool` from any function that accesses the DB or calls credStore.** Removing it breaks DB connections and credential decryption silently — builds clean, fails at runtime.
- **ALWAYS use parameterized queries.** No string interpolation in SQL. Ever.
- **ALWAYS cast timestamp parameters explicitly:**
  ```javascript
  pool.query('SELECT * FROM t WHERE created_at > $1::timestamptz', [date])
  ```
  Without `::timestamptz`, PostgreSQL returns "could not determine data type of parameter $N".
- **Use `CREATE TABLE IF NOT EXISTS`** in every schema.sql statement — safe to re-run on update.
  **This guards table creation only, never column changes** — adding a column to an existing table
  needs a companion `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` right after it, or every
  already-deployed server silently keeps the old shape and the first query selecting that column
  crashes with "column ... does not exist" — the `CREATE TABLE` body still *looks* correct in the
  diff, which is what makes this easy to repeat.
- **UUIDs as primary keys** (`gen_random_uuid()`), not SERIAL.

### Security
- **NEVER store credentials in plaintext.** All external credentials (SMC API keys, SSH passwords) go through `lib/credStore.js` → `device_credentials` table.
- **NEVER hardcode credentials in source files.** Use `.env.local` (gitignored). Commit `.env.local.example` only.
- **Per-table `GRANT SELECT` for readonly users** — never `GRANT SELECT ON ALL TABLES`. The `device_credentials` table must never be readable by `claude_readonly` or `nocvault_readonly`. Grant per table, explicitly.
- **NEVER commit `.env.local`.** The `.gitignore` must list it.
- **Stored configs are REDACTED — load-bearing, not optional hygiene.** Any adapter returning a raw
  text config (`cisco_asa`, `sangfor`, `checkpoint`) MUST redact secrets before `getConfig()` returns
  — those readonly roles can read `device_configs`/`config_backups` even though they're barred from
  `device_credentials` (full mechanism under CVE Engine Architecture below).

### Tri-state values — never collapse `unknown` to `no`
`config_applies`/predicate evaluation is tri-state (`yes`/`no`/`unknown`) for both CVE applicability
and compliance checks. **`unknown` must never silently default to `no`** — that would silently
downgrade a KEV-listed CVE from `patch_now` to `monitor`. Widen an uncertain bound, never narrow it
(same instinct governs CPE wildcard ranges and compliance's `pass_when` — see below).

### ⛔ A failed read is NOT a measurement — the most-repeated bug in this codebase
Every instance of this class builds clean, passes every static check, and produces a confident,
plausible, WRONG number in production. It has now been found in `getRules()` returning `[]`,
`getConfig()` on a read failure, the Panorama rule fallback, and `hit_count`. The rule:
**when a read fails or a vendor cannot supply a value, store NULL/unknown — never the zero,
empty array, or `false` that looks like a real answer.** Tolerating the failure is correct;
recording it as a fact is not.

`firewall_rules.hit_count` is the canonical example and is **TRI-STATE**: a real count, `0`
meaning the device genuinely reported zero, or **NULL meaning NOT MEASURED**. It was
`NOT NULL DEFAULT 0` until 2026-08-25, so every vendor/transport that cannot read hit counts —
Fortinet SSH, Sangfor, Palo Alto SSH, and, because of a PAN-OS command that was being rejected
outright, **every Palo Alto** — asserted "zero hits", and `ruleAnalysis.js` turned that into a
fabricated `unused` finding. `unused` now requires a MEASURED zero. Never coerce NULL to 0 in a
query, a renderer, or an engine; sort with `NULLS LAST`.

### Adapter contract

⛔ **"WAS THIS RULESET COLLECTED COMPLETELY" HAS EXACTLY ONE DEFINITION, AND IT LIVES IN
`lib/engines/ruleCollectionCompleteness.js` (v2.247.0).** A FAILED rules pull was already safe —
`getRules()` throws, the transaction never opens, and `last_rules_collected_at` is not stamped. A
PARTIAL pull was not: it succeeds, overwrites the good ruleset with a short one, stamps the
timestamp, and every absence-based answer computed from it is then wrong in the dangerous direction.
⛔ **THE SHARPEST CONSUMER IS RULE-CHANGE VERIFICATION, WHICH DECIDES A RULE WAS REMOVED BY ITS
ABSENCE.** `verifyRequestsForDevice`'s own comment says it exists so that *"a device whose rule
collection has been failing for a week would [not] report every requested rule as removed — turning
a collection outage into a fabricated success"*. The guard it implements covers a FAILED pull; it
did not cover a SHORT one, and a short one stamps the very timestamp that guard reads.
⛔ **`getRules()` MAY RETURN `NormalizedRule[]` OR `{rules, partial, partialReasons, skipped}`, AND A
BARE ARRAY MEANS COMPLETE.** That is a decision with a reason, not an assumption: five adapters still
return an array and for them it genuinely IS the complete answer, since each collects the whole
rulebase or THROWS. Reading an array as "not measured" would look safer and would leave every
Sangfor, Cisco ASA, Check Point and Palo Alto ruleset permanently unconcluded. ⛔ **The cost is
named: an adapter that CAN return a short ruleset and does not say so is indistinguishable from one
that cannot.** A new adapter with a degrade path MUST return the declaring form.
⛔ **`devices.last_rules_partial` IS TRI-STATE AND ONLY AN EXPLICIT `false` PERMITS AN ABSENCE-BASED
CONCLUSION.** NULL means completeness was never measured — never collected, or a pull predating the
column — and not-measured is not permission to conclude. It is written in the SAME statement as
`last_rules_collected_at` so a fresh stamp can never sit beside a stale verdict.
⛔ **THREE CONSUMERS READ IT**: rule-change verification (a removal becomes `unverifiable`, while
`still_present` survives — finding the rule proves it is there whatever else was missed);
`configAuditor`'s three rule-reading predicate types (`na`, NOT `warning` — an incomplete collection
is SecVault's limitation, so it leaves the denominator rather than scoring against the customer, and
the completeness read FAILS CLOSED); and the work queue's `rule_cleanup` item (`unmeasured`, exactly
as for a stale ruleset).
⛔ **TWO ADAPTERS DECLARE TODAY.** Forcepoint, which has real partial paths; and **Fortinet REST,
whose VDOM-enumeration failure was a SILENT partial** — `_discoverVdoms()` returning `null` degrades
to the single implicit VDOM, so a multi-VDOM FortiGate whose enumeration failed stored only its
default VDOM's rules AS THE COMPLETE RULESET. CLAUDE.md records that degrade as "investigated, found
NOT a bug" and **that reasoning stands** — REST has no independent multi-VDOM signal, and hard-failing
a box that has always worked is the worse trade. What changed is only that it is no longer silent.
⛔ `vdoms.length <= 1` is NOT the same case and is NOT labelled: an enumeration that SUCCEEDED and
returned one VDOM is a measurement, and marking it partial would flag every single-VDOM FortiGate on
the fleet.


⛔ **"DID THIS COLLECTION PRODUCE ANYTHING" HAS EXACTLY ONE DEFINITION, AND IT LIVES IN
`lib/engines/collectionOutcome.js` (v2.244.30).** It decides three things that must never disagree:
whether `devices.last_collected_at` is stamped, whether the `device_connectivity_history` row says
`reachable: true` or `false`, and whether the scheduled pull logs the device at INFO or WARN.
⛔ **IT WAS WRITTEN OUT BY HAND IN TWO FILES AND THE COMMENT SAYING OTHERWISE WAS PART OF THE BUG.**
v2.244.26 unified the two predicates' TERMS — the worker's copy had omitted `version`, so a
version-only success stamped `last_collected_at` and `last_connectivity_ok = true` from the adapter
while the worker logged COLLECTED NOTHING — and then wrote *"There is now ONE"* into
`services/engine-worker.js`. There were still two, and they still differed: `rulesCount !== null`
in the adapter against `rulesCount != null` in the worker, **which part company on `undefined`**.
Unifying the terms and leaving two copies kept the failure mode and only narrowed its trigger.
⛔ **Latent — both of `collectAndStore`'s return shapes spell every key with an explicit `null` —
and closed anyway**, because that is a property of two object literals any future early return can
break. ⛔ **TRI-STATE: `null` means NOT MEASURED, never "collected nothing"**, so an unreadable
result writes NEITHER column and NO history row rather than a reachability failure nobody observed.
⛔ `rulesCount: 0` is a MEASUREMENT — which is the same reason `getRules()` must throw, below.
⛔ A THIRD collect path must call it; `tests/collectionOutcome.test.js` fails the build on a new
copy and asserts each caller CALLS it rather than merely importing it.

- **`getRules()` must THROW on a retrieval failure — never return `[]`.** `collectAndStore` DELETEs
  a device's `firewall_rules` before reinserting; an empty array from a *failed* pull silently wipes
  the real ruleset. `[]` means "this device genuinely has no rules," nothing else.
- **`zone_classifications` is per-device**, `(device_id, zone_name)` unique — it was originally built
  as a single global table, found unusable in practice, and rebuilt per-device the same day. Don't
  reintroduce a global shape.

### PowerShell (PS5 compatibility — Windows Server uses PS5 not PS7)

⛔ **`pwsh` ON LINUX IS NOT AUTHORITATIVE AND MAY NEVER STAND IN FOR 5.1 (decided 2026-10-01).**
The dev box carries PowerShell 7.6; the servers run Windows PowerShell 5.1. **pwsh ACCEPTS SYNTAX
5.1 REJECTS** — `&&`, `||`, `??`, `?:` and `?.` all parse cleanly in 7 and are hard errors in 5.1.
So a green pwsh run certifies a script that cannot execute on the machine it ships to, which is
worse than no check at all: it is this file's own "a second parser disagreeing with the
authoritative one" trap, with a different binary. The authoritative run happens on the **Windows
staging server**.
- `try/catch` cannot pipe directly in PS5 — assign to a variable first, then pipe: `$out = git pull; $out | Write-Host` (not `try { git pull | Write-Host } catch {}`)
- No `-Parallel` on `ForEach-Object`, no `-TimeoutSeconds` on `Test-Connection` (both PS7-only)
- `$PID` is a reserved variable — use `$procPid` instead
- Write multi-line PS scripts to temp `.ps1` files; never use `-Command` with newlines
- ⛔ **`Get-Content` DECODES WITH THE ANSI CODEPAGE, NOT UTF-8.** Always pass `-Encoding UTF8`
  when reading a file this repo writes as UTF-8 — above all `.env.local`. See the incident below.

#### ⛔ AN ENCODING IS A ROUND TRIP (production outage, 2026-09-24)

`installer/SecVault-Tls.ps1` read `.env.local` with a bare `Get-Content -Raw` and wrote it back as
UTF-8 through .NET — the write side deliberately hand-rolled, with sixteen lines of comment
explaining why. The **read** was never looked at. So every non-ASCII byte was decoded as a separate
cp1252 character and re-encoded as one or two bytes: each character ROUGHLY DOUBLES, once per deploy.

The seed was an em-dash in a COMMENT that `.env.local.example` ships (`# Auth (standalone — ...)`).
Nothing ever read that line. It grew to a single **2,209,122,508-byte** line, at which point node
refused the file outright (`ERR_STRING_TOO_LONG`, 0x1fffffe8 chars) — **no environment loaded at
all**, and the console came up on PLAINTEXT with no `CREDENTIAL_KEY` and no `NEXTAUTH_SECRET`.
`sc.exe` reported Running throughout.

⛔ **AND IT WAS THE `disabled` BRANCH, NOT THE `failed` ONE — this file said `failed` and that was
the more dangerous mistake in the sentence.** The documented degrade-to-HTTP path applies when certs
ARE configured and cannot be loaded, and it is only safe BECAUSE it logs an error banner every
start and reports itself in Settings. Here `.env.local` never parsed, so `ENABLE_TLS` and
`TLS_CERT_PATH` were simply ABSENT — indistinguishable from an install that never had TLS. The
server took the `disabled` branch and came up on plaintext **saying nothing at all**, which is
correct behaviour for that branch and exactly wrong for this cause. The three-state rule held; the
input to it was a lie. ⛔ A total environment failure must not be able to present as a deliberate
configuration choice — which is what the size tripwire on BOTH env writers now prevents upstream,
since nothing in `server.js` can tell the two apart from what it is handed.

⛔ **Checking one half of a round trip proves nothing.** Either half alone looks defensible; it is
the DISAGREEMENT that corrupts. ⛔ **And the damage is invisible until it is total** — doubling a
comment is harmless at 40 bytes, at 400, at 40,000, right up to the deploy where it crosses a limit
in a different language's runtime.

Fixed in every installer script; `Set-SecVaultEnvLine` now also REFUSES to rewrite a `.env.local`
over 1 MB rather than laundering corruption into a freshly-written file, and
`tests/installerEnvEncoding.test.js` fails the build on a bare `Get-Content` of an env path.

#### ⛔ A POWERSHELL PARSE CHECK IS NOT A SYNTAX GATE (measured 2026-09-23)

`[Parser]::ParseFile` reported **7,611 tokens and ZERO ERRORS** over an
`installer\Install-SecVault.ps1` carrying a DUPLICATED `} else {`. PowerShell parses a dangling
`else { ... }` as a **call to a command named `else`** with a ScriptBlock argument; it fails only
at RUNTIME, with *"The term 'else' is not recognized as the name of a cmdlet"*. Both halves were
measured before this was written.

⛔ **The cost was total:** on a fresh install the empty `else {}` ran, **nothing was cloned**, and
the script then died on the bare `else` — so the packaged installer could not install SecVault
at all. It cleared a parse check, a package build, and a read of the diff around it.

⛔ **This is `node --check` on ESM wearing a different hat.** "It parses" has never been evidence
in this repo, and now it is not evidence for the installer scripts either.
`tests/installerKeywordsAsCommands.test.js` asks the REAL AST (never a brace-counting regex, which
would be a second parser disagreeing with the authoritative one) and fails the build when any
block keyword — `else`/`elseif`/`catch`/`finally`/`until` — is parsed as a command name.

⛔ **IT NOW SKIPS OFF WINDOWS, REVERSING THIS FILE'S OWN EARLIER RULE (2026-10-01).** It used to
say "NO skip branch: these scripts only ever run on Windows, and so does their gate." That was
right while development happened on Windows. Development moved to Linux, where the gate no longer
fails on a FINDING — it dies with `spawnSync powershell ENOENT` and takes the entire suite with it,
for a reason that has nothing to do with the scripts. A gate that fails for an unrelated reason
gets deleted or ignored, which loses the check altogether.

⛔ **A SKIP, NEVER A PASS, AND NEVER AN ENOENT.** `tests/psScripts.js` owns the decision in one
place: on Windows it uses `powershell` (5.1); off Windows it returns `null` and the suite SKIPS
with the reason printed in the TAP output — "could not measure here" is visible, where a silent
green tick over an unrun check is the guard-that-cannot-fire pattern. `SECVAULT_ALLOW_PWSH=1`
enables a deliberate local spot-check whose reason string still says **NOT authoritative**.
⛔ The rule is asserted from the OTHER SIDE too (`tests/psScripts.test.js`): **on win32 it must NOT
skip**, or the check would have quietly stopped happening on the one machine that can do it.

⛔ **AND EVERY TEST THAT READS A `.ps1` NORMALISES CRLF→LF** via `psScripts.js`'s `readPs()`. A
Windows checkout stores them with CRLF, so `text.split('\n')[n]` hands back a line with a trailing
`\r` and every anchored regex against it quietly stops matching — the check reports clean because
it compared against a string nobody writes.

### External API Integrations
- **Verify all field names against live responses before writing any parser — documentation lies.**
  Vendor APIs return different fields than documented, especially on older firmware. Log raw
  responses on first integration test; never assume CPE strings/endpoints/field names from docs alone.

### Pre-Commit Checklist
`npm test` + `npm run build` before every commit — full checklist under Claude Code Workflow's
"Before Committing" at the end of this file. ⛔ **`node --check` is a NO-OP on any file with a
top-level `import`** (measured 2026-09-19: four different syntax errors, all exit 0 in ESM, all
exit 1 in CommonJS), so it is a real gate for `lib/**` and `services/**` and worth nothing for
`app/**`. `npm test` is the syntax gate — `tests/jsxSyntax.test.js` parses every file with SWC.

---

## Architecture

### Services (3 NSSM Windows Services)

| Service | Command | Port | Purpose |
|---|---|---|---|
| `SecVault-App` | `next start -p 3010` | 3010 (public) | Next.js frontend + API routes |
| `SecVault-Engine` | `node services/engine-worker.js` | None | Scheduled jobs (feeds, CVE match, config pull) |
| `SecVault-Collector` | `node services/collector.js` | 514 UDP/TCP | Syslog listener (Phase 8a — BUILT 2026-09-08) |

### TLS (v2.112.0)

⛔ **`next start` CANNOT SERVE TLS** — there is no flag for it, in any version. So the
`SecVault-App` service's NSSM `AppParameters` points at **`server.js`**, which wraps the same Next
request handler in `https.createServer`. **Rollback is one command:**
`nssm set SecVault-App AppParameters "node_modules\next\dist\bin\next start -p <APP_PORT>"`.
â **`<APP_PORT>` IS THIS INSTALL'S OWN PORT, read from `.env.local`** â not 3010, which is
only the default. Both this line and the same comment inside `Update-SecVault.ps1` used to quote
the literal, and the updater's rollback FALLBACK used it in code (fixed v2.224.1): on an install
moved off 3010 that put the service back on the default while writing the real port into
`NEXTAUTH_URL`, i.e. the silent sign-in bounce the rollback's own comment exists to prevent.

Three listeners, and the second is the non-obvious one:

| port | what |
|---|---|
| 3010 | HTTPS — **the port is deliberately unchanged**, so every bookmark, ticket link and firewall rule still resolves |
| 3010 | …and plaintext HTTP on the SAME port, answered with a 301 to https |
| 3080 | plain HTTP, redirect only |

⛔ **The same-port plaintext redirect is not a nicety.** A plaintext request into a TLS listener is
not a redirect, it is a protocol failure — an old `http://host:3010` bookmark would get an
unexplained connection error. A TLS handshake begins with byte `0x16`; `server.js` peeks the first
byte and routes the connection to either the TLS server or a redirect server. ⛔ The `socket.unshift`
is load-bearing: the byte has already been consumed, and without pushing it back every request loses
its first character.

⛔ **THREE transport states, never two** (`lib/tlsConfig.js`): `active` / `disabled` (no certs — how
this product shipped for its whole life, not an error) / `failed` (certs configured, could not be
loaded). **`failed` must never look like `disabled`** — the operator asked for TLS and is not getting
it, and a reader concluding "we're encrypted" when they are not is the failed-read-as-a-fact rule at
its most dangerous. It logs a banner at error level every start and is reported in Settings.

⛔ **A broken certificate DEGRADES to HTTP rather than refusing to start.** On a firewall-management
platform an outage means nobody can see the fleet, which has its own security cost. That is only
safe BECAUSE `failed` is never silent — do not make it quiet.

### ⛔ Console address — settable from Settings (v2.155.0)

**Settings → Certificate → Console address** writes `NEXTAUTH_URL` to `.env.local`, so changing the
name the console answers on no longer means editing a file over RDP. It sits beside the certificate
deliberately: a certificate for a new hostname is useless until SecVault is told it is reached on
that hostname, and the two changes are made in the same sitting.

⛔ **IT IS THE MOST DANGEROUS FIELD IN SETTINGS, so the validation IS the feature.**
`lib/consoleUrl.js` is pure and separately tested. It REFUSES (never warns about) a scheme that
disagrees with the transport, a trailing path, a query/fragment, and embedded credentials — each of
which produces a callback URL that fails sign-in with no visible error. A missing scheme is caught
BEFORE `new URL()`, which otherwise parses `host:3010` as a protocol and reports the hostname as an
unsupported one.

⛔ **AND EVERY ONE OF THOSE GUARDS RAN ON A HOST `new URL()` MAY HAVE REWRITTEN (fixed v2.228.4).**
`IPV4_RE`/`isIpv4` and `HOST_RE` were applied to `parsed.hostname`, so the typed text never reached
a check: `http://192.168.010.1:3010` was ACCEPTED and saved as **`192.168.8.1`**, because a leading
zero makes WHATWG read the octet as OCTAL. Confirmed by calling the real validator, which returned
`{ok:true, url:'http://192.168.8.1:3010'}` with no warning naming the change — on the field that
becomes `NEXTAUTH_URL` and that the lockout guard below resolves. ⛔ **A better `IPV4_RE` is NOT the
fix**: the same rewrite arrives by octal, all-octal, bare decimal (`3232235777`, which `HOST_RE`
accepts because it is all alphanumerics), short form, hex and IDN punycode. `typedHostOf()` extracts
the host from the RAW string with no URL parse and ANY disagreement is refused, naming both
addresses; case is the one allowed difference, since lowercasing changes no destination.

⛔ **THE LOCKOUT GUARD.** A host that resolves somewhere other than this server needs explicit
confirmation (HTTP 409 + `needsConfirmation`), because that typo is the one way to make the console
unreachable by the person who made it. ⛔ An UNRESOLVABLE host is `pointsHere: null` — neither a pass
nor a refusal: an internal name may resolve from every workstation and not from this host, and
refusing a correct address because our own resolver is unhappy is its own lockout.

⛔ **`lib/envFile.js` GUARDS THE FILE THAT HOLDS EVERY SECRET** — `CREDENTIAL_KEY`, the database
password, `NEXTAUTH_SECRET`. It does a LINE EDIT (comments, ordering and untouched values survive
byte for byte), backs up first, and then RE-READS AND VERIFIES that every other key is unchanged,
restoring the backup if not. ⛔ It writes IN PLACE rather than by rename, so an ACL on `.env.local`
is not silently replaced by a fresh default. ⛔ A **duplicated key is refused**, not guessed at: which
copy a loader honours is the loader's property, and editing the wrong one reports success while
changing nothing — found by a test where the writer replaced the first occurrence and the parser
read the last.

⛔ **ITS BACKUP IS A RECOVERY MECHANISM, NOT AN ARCHIVE (v2.198.0).** It used to leave the
timestamped backup on disk for ever on the SUCCESS path, and five had accumulated on the
reference deployment — each a full copy of `CREDENTIAL_KEY`, the database password and
`NEXTAUTH_SECRET`. ⛔ The exposure came from the DIRECTORY, not the file: a backup created in
the install root inherits `C:\Apps\SecVault`'s ACL, which granted `BUILTIN\Users`
`ReadAndExecute`, rather than `.env.local`'s own — so a non-admin local user could read the key
that decrypts every row of `device_credentials`. (node's `mode: 0o600` does not produce an ACL
on Windows.) The backup is now removed once the self-check has verified the write and kept only
on a failure path, and it is taken AFTER the read-side refusals — the duplicate-key refusal
used to write one and return no `backupPath`, orphaning it under a name the caller never saw.
`previous` was always the real recovery information, so the console-address route's recovery
sentence names the old value rather than a path. Full incident detail in `gotchas.md`.

⛔ **A restart is required and is stated in the API response, not only in the UI.** The panel shows
the saved value and the RUNNING value separately whenever they differ.

⛔ **`NEXTAUTH_URL` must follow the scheme.** NextAuth builds its callback from it; left on `http://`
while the server speaks https, the cookie is issued for an origin the browser is not on and every
sign-in silently bounces back to the login page with no error anywhere. The updater flips it, and
`server.js` logs loudly if the two disagree.

⛔ **The upgrade verifies and ROLLS BACK.** "Service Running" is not "app serving" — NSSM restarts a
crashing process, so `sc.exe` reports Running while node crash-loops. `Update-SecVault.ps1` probes
`https://127.0.0.1:<port>/api/health` after starting, and on no answer restores the previous
`AppParameters` and `NEXTAUTH_URL`, clears the cert paths and restarts on plain HTTP.

⛔ **Certificates are minted with OpenSSL, not `New-SelfSignedCertificate`** — on PS 5.1 the latter
can only export PFX (.NET Framework has no PKCS#8 private-key export) and node is being handed PEM.
Git for Windows is already a hard dependency and bundles OpenSSL; `installer/SecVault-Tls.ps1` is
shared by both installer scripts so they cannot drift. ⛔ **SANs are mandatory** — browsers ignore the
CN entirely — and an existing certificate is **never overwritten**, so an operator's real corporate
certificate survives every upgrade.

**Settings → Certificate** (`manage_settings`) shows subject/names/expiry and installs a replacement.
⛔ It validates the pair with `X509Certificate.checkPrivateKey()` BEFORE writing: a mismatched
certificate and key both parse perfectly and fail only at the next restart, weeks later, during an
unrelated upgrade. It backs up the previous pair, and states that a service restart is required —
node reads the certificate once, at startup.

### Stack

| Layer | Technology |
|---|---|
| Frontend + API | Next.js 14.2.35, React 18.3, App Router (`app/` directory — NOT `pages/`) |
| Auth | next-auth 4.24.15, standalone (no suite SSO dependency) |
| Database | PostgreSQL 16, `pg` module (pool pattern) |
| Runtime | Node.js v20 **on the server**; the Linux dev box runs **Node 22** via nvm (`. "$NVM_DIR/nvm.sh"; nvm use 22`). ⛔ They are not interchangeable — see Testing. |
| CSS | Plain CSS custom properties + suite utility classes (`app/globals.css`) — NO framework. See "Design System" below. |
| Icons | Hand-rolled inline SVG (`components/icons.js`) — no icon library |
| Charts | `recharts` — ⛔ **BUT IT RENDERS NOTHING ON THE SERVER.** Measured against the vendored **3.9.2**: a 600×200 `BarChart` with `XAxis`/`YAxis`/`Bar` and two real data points renders under `renderToStaticMarkup` as a **127-byte empty `recharts-wrapper` div — no `<svg>` and not one datum** (it computes geometry in a layout effect from the measured container; the byte count moves with the props, the emptiness does not). Fine for the client pages that use it; on a `force-dynamic` server-rendered page it means a blank first paint AND — the deciding reason — that every honesty property is assertable only as SOURCE TEXT, which this repo has twice watched pass over an inverted guard. `components/indicators/IndicatorMatchTrend.js` and `IndicatorMatchBreakdown.js` therefore draw with CSS while still importing `CHART_TITLE_STYLE` from the one chart grammar — see `.ai-codex/components.md`. |
| Credentials | `lib/credStore.js` (AES-256-GCM, per-record IV) |
| Logging | `winston` → `C:\Apps\SecVault\logs\` |
| Scheduling | `node-cron` in engine-worker.js |
| Services | NSSM (Windows service manager) |

### File structure

Don't rely on a hand-drawn tree here — it drifts. For the current, exhaustive,
machine-checked file/route/component inventory use `.ai-codex/pages.md`,
`.ai-codex/routes.md`, and `.ai-codex/components.md`. Top-level orientation:
`app/(auth)/login`, `app/(dashboard)/{alerts,analysis,compliance,devices,settings,
vpn,vulnerability}`, `app/api/{...}` (one route folder per resource — see routes.md).
`lib/adapters/<vendor>/` holds one adapter folder per Tier-1 vendor; `lib/engines/`
holds the shared analysis/CVE/compliance engines; `services/engine-worker.js` is
the scheduled-job runner; `installer/` holds the three PS1 scripts.

---

## Database

### Connection Pool (`lib/db.js`)

Singleton pattern (`lib/db.js` exports one `pool` built from `DATABASE_URL`) — one pool per
process, passed as parameter to all functions, never instantiated per-request.

**NEVER instantiate a new `Pool` inside a request handler or per-query function.**
**NEVER omit `pool` from any function signature that needs DB access** — silent runtime failures.

### Schema Migration

- `lib/schema.sql` uses `CREATE TABLE IF NOT EXISTS` on every table — safe to re-run. `lib/migrate.js` runs it via the `pg` client, connected as `secvault_user`.
- `lib/schema-grants.sql` (readonly role creation + per-table grants) is a **separate file**, run under the `postgres` superuser — **not** run by `migrate.js`, which only has DB-level (not CREATEROLE/superuser) privileges. Both installer scripts apply it automatically, idempotently, every run — Update reads the superuser password back out of the deployed `.env.local`'s `PG_ADMIN_PASSWORD`.
- Never use `DROP TABLE` in schema.sql — destructive and irreversible in production.
- ⛔ **ORDER IS LOAD-BEARING IN `schema.sql`, AND `IF NOT EXISTS` DOES NOT SAVE YOU.**
  `migrate.js` sends the whole file as ONE multi-statement batch, so any statement needing a table
  declared LATER aborts the entire migration. `CREATE TABLE IF NOT EXISTS` guards CREATION and says
  nothing about order; `ADD COLUMN IF NOT EXISTS` tolerates a missing COLUMN, never a missing TABLE.
  ⛔ **This is invisible on every deployed server** — wherever the table already exists the
  statement runs clean, so the file is exercised on every deploy and the defect appears ONLY on a
  database that has never been migrated. Two shipped undetected and were found 2026-09-24 by the
  first real fresh-install test: a `REFERENCES advisories(id)` 430 lines early, and two
  `ALTER TABLE snmp_metric_snapshots ADD COLUMN` 140 lines early — **SecVault could not be installed
  from scratch at all.** `tests/schemaOrder.test.js` now fails the build on any forward dependency
  (REFERENCES / CREATE INDEX / ALTER TABLE / CREATE TRIGGER / COMMENT ON / INSERT INTO).

### Primary Keys

All tables use `UUID` PKs with `gen_random_uuid()`, not `SERIAL`.

```sql
id UUID PRIMARY KEY DEFAULT gen_random_uuid()
```

### Key Tables

Full table list with purpose/phase is in `.ai-codex/schema.md` — keep that current, don't duplicate
here. Notable groupings: `devices`/`device_versions`/`device_credentials`/`device_configs`/
`firewall_rules` (inventory), `advisories`/`advisory_conditions`/`device_cve_assessments` (CVE),
`audit_checks`/`audit_findings` (compliance), `rule_analysis_results`/`finding_acknowledgements`/
`device_risk_history` (rule analysis), `config_diffs`/`config_backups` (change tracking),
`saved_views` (per-user named table filters, v2.88.0), `activity_log` (operator audit trail), `credential_profiles` (reusable creds, excluded from readonly
grants same as `device_credentials`), `notification_channels`/`notification_dispatch_log` (outbound
alerting — Slack/Teams/email/webhook, see Outbound Alerting section below; `notification_channels`
excluded from readonly grants same as `credential_profiles`).

### Readonly Access for Diagnostics

Two readonly users exist for Claude Code to query the live DB directly: `claude_readonly` and
`nocvault_readonly`.

⛔ **THEIR PASSWORD IS GENERATED PER INSTALL AND IS NOT IN THIS REPOSITORY (2026-10-16).**
`lib/schema-grants.sql` used to carry a hardcoded literal, so every installation in the field was
created with the same password and that password was in git. `Install-SecVault.ps1` now generates
one and passes it to psql in the ENVIRONMENT (never argv); the SQL uses it ONLY when a role must be
CREATED, so an operator's later `ALTER ROLE` survives every update, and an update need not supply it.
⛔ **No password supplied and the role absent => created `NOLOGIN`, with a warning.** It fails
CLOSED; a default fallback would reinstate the defect. ⛔ The roles are CLUSTER-WIDE and shared with
sibling suite apps, so if one already exists its password is NOT changed and the installer says so
rather than printing a credential it never applied.
⛔ **EXISTING DEPLOYMENTS KEEP THE OLD PASSWORD UNTIL SOMEONE CHANGES IT** — the `IF NOT EXISTS`
guard means this fix reaches FRESH installs only. Run `ALTER ROLE claude_readonly LOGIN PASSWORD
'...'` (and the same for `nocvault_readonly`) on every server already in the field, including the
reference deployment. Ported from CertVault, whose own `schema-grants.sql` named SecVault as the
app that had shipped it hardcoded.

**These users must NEVER have access to `device_credentials`.** Grant per-table explicitly, in `lib/schema-grants.sql` — **NOT** in `lib/schema.sql`: `GRANT SELECT ON TABLE new_table_name TO claude_readonly;` (and identically to `nocvault_readonly`), never a blanket `ON ALL TABLES`.
**Second exception: `settings`, granted via a `settings_readonly` VIEW, never the base table** — it stores the local admin's bcrypt hash under `key='admin_password_hash'`; a blanket table grant let readonly roles read it via raw SQL even though the app's `HIDDEN_KEYS` filter hid it from HTTP. Any future secret-bearing row added to `settings` needs the same treatment. `users` gets the identical treatment (`users_readonly` view, excludes `password_hash`).

---

## credStore — Credential Encryption

All external credentials (SMC API keys, SSH passwords) encrypted before DB storage.
`lib/credStore.js`, AES-256-GCM (node `crypto`, random 12-byte IV per record), key from
`CREDENTIAL_KEY` env var (32-byte hex, generated at install — **not** derived from
`NEXTAUTH_SECRET`, SecVault is standalone). Ciphertext+authTag stored as one `enc:tag` hex string in
`encrypted_data`, IV stored separately in `iv` — both columns on `device_credentials`.

Callers use `getCredential(deviceId, credentialType, pool)` / `setCredential(deviceId, credentialType, plaintext, pool)` — both require `pool`. **`setCredential` is a single atomic `INSERT ... ON CONFLICT (device_id, credential_type) DO UPDATE`, not DELETE+INSERT** — DELETE+INSERT was atomic per-request but not against two concurrent calls for the same key, which could leave two rows behind. Relies on a `UNIQUE(device_id, credential_type)` constraint. `getCredential` still reads via `ORDER BY created_at DESC LIMIT 1` for defense in depth.

Key generated at install time into `.env.local`'s `CREDENTIAL_KEY` via `RNGCryptoServiceProvider.GetBytes(32)` in `Install-SecVault.ps1`.

---

## Authentication

NextAuth 4.24.15, JWT strategy, **three** providers:
1. **Local admin** — username + bcrypt hash, now stored per-user in the `users` table (see RBAC).
2. **LDAP/AD** — optional, `LDAP_URL` + `LDAP_BASE_DN` in `.env.local`.
3. **Microsoft Entra ID** (v2.206.0) — optional OIDC, `next-auth/providers/azure-ad` under the
   provider id `entra`. ⛔ **Appended ONLY when all three `ENTRA_*` vars are set, which differs
   from LDAP on purpose**: the LDAP credentials provider is always registered and simply never
   authenticates when `LDAP_URL` is unset, which is harmless for a form. Entra is OAuth, so
   registering it unconfigured renders a sign-in button that cannot complete. Absent is the honest
   state. ⛔ **Local sign-in is never affected by any of this** — Entra is a push onto the END of
   the array, and on a segmented or air-gapped install `login.microsoftonline.com` being
   unreachable is the NORMAL state, not a fault.

`NEXTAUTH_SECRET` generated at install, separate from any suite secret. If `NETVAULT_URL` is set,
SecVault can optionally federate SSO to NetVault — default disabled, do not implement suite SSO as
a default code path.

`middleware.js`: protects all `/(dashboard)` routes (redirect to `/login`), allows `/login` +
`/api/auth/*` unauthenticated, API routes return `401` (not redirect) when unauthenticated.

### Idle session timeout (v2.159.0)

`lib/sessionPolicy.js` (pure) owns the whole policy; `SESSION_IDLE_MINUTES` (default **30**, `0`
disables, clamped 2-1440) drives NextAuth's `session` block, and Settings -> Security writes it via
`lib/envFile.js`.

⛔ **THERE WAS NO TIMEOUT AT ALL.** `session: { strategy: 'jwt' }` with no `maxAge` means
NextAuth's default applies — **30 days**. A browser left signed in on a firewall-management console
stayed signed in for a month.

⛔ **THE SERVER IS THE BOUNDARY; THE MODAL IS THE COURTESY.** NetVault's `IdleTimeout.tsx` is
client-only: it calls `signOut()`, which clears the cookie in that one browser while the JWT stays
valid for its full lifetime, so a copied cookie is untouched. Here the token itself expires and
`components/layout/IdleTimeout.js` exists so the expiry is not a surprise. Delete the component and
the timeout still happens — without warning.

⛔ **`updateAge` IS LOAD-BEARING.** With the JWT strategy NextAuth only rewrites (and so extends)
the token once `updateAge` has elapsed. Left at its 24h default beside a 30-minute `maxAge` the
token is never refreshed and every user is signed out 30 minutes after LOGGING IN, however hard
they are working — an ABSOLUTE timeout wearing an idle timeout's name. It is clamped to at most
half the window, and a TEST PINS THE RELATION rather than the number.

⛔ **ONLY AN EXPLICIT `0` DISABLES.** A negative or unparseable value falls back to the default: a
typo must not switch a security control off. Disabling restores `maxAge` to NextAuth's own 30 days,
i.e. exactly the behaviour before this existed, rather than "no expiry" or "expires instantly".

⛔ **ONE SOURCE OF TRUTH.** The browser reads `GET /api/system/session-policy` (open to any
signed-in user — someone who cannot read it is signed out with no warning) rather than carrying its
own copy. A second number in a settings table would drift, and the drift shows up as a modal
promising 60 seconds on a session that already ended. ⛔ A FAILED read arms NOTHING rather than
guessing a window, because a guess shorter than the real one signs people out of a valid session;
NetVault guesses 30 minutes, which it can afford to because there the client IS the timeout.

⛔ **THE LOGIN PAGE HONOURS `callbackUrl` THROUGH `safeReturnPath()`**, which accepts only a
same-site path — never `//` or `/\\`, both of which browsers resolve as absolute URLs to another
host. An unguarded redirect would turn the login page into a hop to a credential-harvesting clone.
A timeout is tinted as INFORMATION, not danger: shown in red it reads as a rejected sign-in and the
next thing the user doubts is their password.

⛔ **A SAVED VALUE IS NOT A RUNNING VALUE.** NextAuth reads its options once at startup, so the
panel reports both and states that a restart is required — the same rule the console-address panel
follows. Pinned by `tests/sessionPolicy.test.js` (16 cases, mutations verified).

### Multi-factor authentication (TOTP, v2.111.0)

`lib/totp.js` (pure RFC 6238/4226 + RFC 4648 base32, **zero dependencies** — node's own
`crypto`) + `lib/mfa.js` (enrolment, verification, recovery; takes a `pool`). Optional per user;
a Super Admin can REQUIRE it on an account (`user_mfa.required`).

⛔ **No library, deliberately.** `Update-SecVault.ps1` runs `npm ci` on a firewall-management
box and this repo carries no devDependencies. TOTP is an HMAC over a counter; `tests/mfa.test.js`
asserts it against **RFC 6238's own published test vectors**, including the one that exercises
the high 32 bits of the counter. A hand-rolled TOTP that is subtly wrong does not crash — it
emits six plausible digits no authenticator agrees with.

⛔ **SHA-1 is correct here and is not a defect.** RFC 6238's default, and what every
authenticator implements. TOTP's security rests on the secret, not on collision resistance;
changing it silently breaks every enrolled device.

⛔ **Single-form login** (username + password + code together) — STILL TRUE, and unchanged by
v2.193.0. NextAuth v4's `authorize()` is ONE call, so a two-step flow needs a pre-auth token table
and custom session wiring — more machinery on the login path of a security product, for no security
gain. The code field is on the same form and the sign-in is still one submission; what changed is
only whether that field is DISPLAYED.

⛔ **A code is SINGLE USE.** `user_mfa.last_counter` records the accepted step and is compared
with `<=`, not `!==` — rejecting only an exact repeat would still allow replaying the previous
step, which is also still live. NULL means never used, not step 0.

⛔ **The dominant risk is LOCKOUT, not bypass**, so there are THREE independent ways back in:
recovery codes (10, single-use, bcrypt-hashed, shown once); a Super Admin resetting **another**
account (`DELETE /api/users/[id]/mfa`, `MANAGE_USERS`); and `node lib/mfa-reset.js <username>`
on the server. The last is not a backdoor — it needs a shell on the host, which is strictly
more access than any SecVault account confers, and it removes only the second factor.

⛔ **A started-but-unconfirmed enrolment must NOT demand a code.** `enabled` stays false until
the user proves a code; otherwise closing the tab mid-enrolment locks them out.

⛔ **Fails closed at login**: if the MFA lookup throws (DB down, `CREDENTIAL_KEY` missing) the
login is REFUSED. An MFA check that degrades to 'skip it' is not a second factor.

⛔ **The login form is not an oracle**, and every failure returns one message with the specific
reason going only to the server log.

⛔ **The code field is HIDDEN for accounts that do not need one (v2.193.0), and the old reason for
keeping it always-visible was wrong.** This file and the login page both said revealing it
per-account "would disclose which accounts are protected". That is true of a check answering on the
USERNAME alone; it is not what `POST /api/auth/mfa/precheck` does. **The password is verified
BEFORE any answer is given** (`lib/localPassword.js`, shared with `authorize()` so the two cannot
disagree), so without valid credentials every caller gets the same `{ok:false}` and the field is
shown regardless.

⛔ **What IS given up is narrower, real, and was accepted deliberately**: a correct password for an
MFA-protected account now returns `mfaRequired:true`, which CONFIRMS THE PASSWORD before the second
factor is supplied. Previously one generic failure left an attacker holding a stolen password
unable to tell whether the password or the code was wrong. This turns a credential-stuffing miss
into a confirmed hit worth pursuing by other means. The disclosure is inherent — any answer useful
enough to drive the form confirms the password — so do not attempt to "fix" it by answering before
the password check, which reinstates the enumeration oracle instead.

⛔ **THE FIELD IS HIDDEN BY DEFAULT, AND v2.193.0 SHIPPED THAT BACKWARDS.** The first
implementation started VISIBLE and hid the field only on an explicit "no". But the answer arrives
only after a submit, and a user without MFA is signed in BY that submit — so the box appeared on
every page load and was never hidden in practice. The feature shipped doing nothing, past 24
passing tests, because every one of them pinned the MECHANISM and none pinned the DEFAULT. Fixed in
v2.193.1; a test now asserts `useState(false)` and mutation-fails on `useState(true)`.

⛔ **THREE PATHS REVEAL IT, so it can never be missing when someone needs it**: the precheck said
yes, the precheck could not tell, or a sign-in FAILED. The last is belt-and-braces for an answer
that was wrong or became wrong between the two calls (MFA enrolled mid-session). An unclear answer
reveals the field AND still submits — refusing there would block every sign-in whenever the
precheck is unavailable, which is the one thing this must never do.

⛔ Starting hidden is NOT an oracle: the initial state is identical for every visitor because
nothing has been asked yet, and the reveal only follows a password-verified answer.

⛔ **THE FIELD IS CONDITIONALLY RENDERED, NEVER JUST `hidden` (v2.193.2).** v2.193.1 marked it with
the HTML `hidden` attribute, which the UA sheet implements as `[hidden] { display: none }` — and
`.login-field` sets `display: flex`, so the AUTHOR rule beat it. The box shipped with `hidden=""`
in the served HTML and fully visible on screen. ⛔ The live check I ran asserted the ATTRIBUTE was
present, not that the box was gone, so it passed: testing the mechanism instead of the outcome,
which is the same defect as the default it was verifying. `app/globals.css` now carries
`[hidden] { display: none !important; }` so the next use of the attribute is not defeated the same
way, but the login field does not rely on it — an element that is not rendered cannot be un-hidden
by a stylesheet.

⛔ **`lib/rateLimit.js` KEYS ON THE USERNAME, NOT THE CLIENT IP**, deliberately diverging from
NetVault's port. `server.js` serves TLS directly with no reverse proxy, so `x-forwarded-for` is
usually absent and NetVault's shared `'unknown'` bucket would throttle the login for the whole
organisation; where the header IS present it is trusted on shape alone and can be spoofed for a
fresh bucket per request. A username key is confined to the account being guessed — safe ONLY
because being limited shows the field rather than blocking anything. **A future caller that uses
this limiter to refuse an action must revisit that choice in the same commit**, or the username key
becomes an account-lockout weapon. It fails open, including on a nonsense configuration.

⛔ SecVault does not implement NetVault's `enrolmentRequired`: `authorize()` here does not refuse a
login for an account whose `user_mfa.required` is set but which never enrolled, so there is no such
state to report. Do not add the response field without adding the enforcement it describes.

⛔ `user_mfa` holds the encrypted secret and the recovery hashes, so it is **excluded from the
readonly grants** — same rule as `device_credentials`. `POST/PUT/DELETE /api/mfa` is the THIRD
documented exception to the mutating-route rule (after own-password and saved views): it acts on
`session.user.id` and never on a body parameter, so the authorisation is structural.

Enrolment shows a QR (rendered SERVER-SIDE by `qrcode` into a data: URI, so nothing is fetched
at display time and it works air-gapped) alongside the setup key for manual entry. ⛔ Both are
shown: someone enrolling on the machine that is displaying the QR cannot scan it with that
machine. ⛔ This approach was taken from NetVault, which has had the same TOTP-on-node:crypto +
`qrcode` combination for longer — check the sibling apps before deciding an approach here, the way
the compliance PDF was ported from SpanVault.

**MFA is unavailable for LDAP accounts** — they have no `users` row to attach a secret to, and
their MFA belongs in the directory.

⛔ **AND SO IS CHANGING YOUR OWN PASSWORD — BUT THE PASSWORD CARD RENDERED A WORKING FORM ANYWAY
UNTIL v2.225.4.** Reported by a user on their own Entra-authenticated console: Settings → My
account showed "MFA is only available for local accounts. This session is authenticated through
Microsoft Entra ID" and, in the very next card, a full, enabled **Change Your Password** form. A
directory account has no `users` row, so there is no local hash to change; the operator could type
both fields and press Update before finding out, and the API's answer then named neither the
provider nor where the password actually lives.

⛔ **THE API WAS REFUSING FOR THE WRONG REASON, WHICH IS WHY THE MESSAGE WAS WRONG.** It looked the
account up with `SELECT ... FROM users WHERE username = $1` and treated "no row" as "not local".
Those are different questions, and they diverge on a NAME COLLISION: an Entra user whose
`session.user.name` matched an unrelated LOCAL username found THAT user's row and was
bcrypt-compared against THEIR hash, so the refusal came back as **"Current password is
incorrect"**. Not a way in — they would still need the real password — but a wrong and alarming
answer to a question that should never have been asked. It now refuses on `ownerOf(session)`
BEFORE any lookup, and looks the row up by **id**.

⛔ **ONE DEFINITION FOR BOTH FEATURES.** `lib/sessionOwner.js` already owned "can this session hold
per-user rows"; it now also owns the SENTENCE (`ownerRefusal()`), so MFA and password cannot drift
apart in either the verdict or the wording. An unidentifiable session keeps its own distinct
answer — "could not be identified … this is a fault, not a permission" — and must never borrow the
directory sentence, because the two send an operator to different places.

⛔ **THE PANEL ASKS THE SERVER, BECAUSE IT CANNOT ASK THE SESSION.** There is no NextAuth
`SessionProvider` mounted in this app, so a client component has no `session.user.provider`;
`GET /api/settings/password` returns `{supported, error}` from the same `ownerOf()`, exactly as the
MFA panel reads `supported` off `GET /api/mfa`. ⛔ The form renders only on an explicit
`supported === true` — never on "not false" — and while the answer is unknown the card shows
neither the form nor the sentence, because one would be a control that may not work and the other
a claim nobody measured.

---

## Supported Vendors (Tier 1) — Slugs, Credentials, Dispatch

SEVEN MANAGED vendors (`sophos` added v2.233.0), plus **TWO MONITORING-ONLY** (`juniper` and
`sonicwall`, v2.236.0) — in `VENDOR_META` and deliberately **NOT** in `ADAPTERS`. The slug is load-bearing: it must match across `devices.vendor`,
`VENDOR_PARSERS` (`lib/engines/versionComparator.js`), `ADAPTERS` (`lib/adapters/index.js`),
`VENDOR_CPES` (`lib/feeds/nvd.js`), and `VENDOR_META` (`components/devices/vendorMeta.js`). Never
invent a new spelling.

**A vendor can support more than one access method.** `devices.mgmt_method` is chosen by the
operator in the Add Device form — dispatch is `(vendor, mgmt_method) → adapter class`.

⛔ **A VENDOR LIST ON A SURFACE IS DERIVED FROM A REGISTRY, NEVER TYPED OUT.** `/vulnerability`'s
Advisories and CVE Posture tabs each carried six hardcoded `<option>` elements and so silently
omitted Sophos from v2.233.0 until it was reported from production after the v2.236.1 deploy —
advisories collected, matched and counted, with no way to narrow the page to them. Both now map
`MANAGED_VENDOR_SLUGS` (`vendorMeta.js`: `VENDOR_SLUGS` minus the monitoring-only partition) and
label with `vendorLabel(slug, {short:true})`, the same call the Vendor column makes, so the filter
and the rows it filters cannot name one vendor two ways. ⛔ **The monitoring-only vendors are
EXCLUDED and must stay excluded**: with no adapter, no version parser and no `VENDOR_CPES` entry,
no `advisories` row can ever carry their slug, so an option for them could only ever return "no
results" — which reads as *this firewall has no vulnerabilities* rather than *this firewall was
never assessed*, and the second is what `monitoring_only` already says in the work queue.
`tests/cveVendorFilter.test.js` asserts the derived set equals `Object.keys(VENDOR_CPES)` — the
registry in the OTHER module system, so it cannot pass merely by being self-consistent.

| slug | mgmt_method | Access | Connection fields | credential_type |
|---|---|---|---|---|
| `forcepoint` | `smc` | SMC REST :8082 | `smc_host`+`smc_port` | `smc_api` (raw API key string, not JSON) |
| `fortinet` | `api` / `ssh` | REST / SSH | `mgmt_ip`+`mgmt_port` | `rest_api` / `ssh` |
| `paloalto` | `api` / `ssh` | XML API (keygen) / SSH | `mgmt_ip`+`mgmt_port` | `rest_api` / `ssh` |
| `checkpoint` | `api` | Mgmt API (mgmt server, **not** gateway) | `mgmt_ip`+`mgmt_port` | `rest_api` |
| `cisco_asa` | `ssh` | SSH | `mgmt_ip`+`mgmt_port` | `ssh` (+`enable_password`?) |
| `sangfor` | `ssh` | SSH | `mgmt_ip`+`mgmt_port` | `ssh` |
| `sophos` | `api` | XML API :4444 | `mgmt_ip`+`mgmt_port` | `rest_api` (username+password — **SFOS has NO api-key mode**) |
| `juniper` | `syslog` | ⛔ **NONE — logs only** | `mgmt_ip` (the address its syslog arrives from) | ⛔ **none** |
| `sonicwall` | `syslog` | ⛔ **NONE — logs only** | `mgmt_ip` (ditto) | ⛔ **none** |

### ⛔ The monitoring-only device kind (v2.236.0) — `lib/monitoringOnly.js`

SecVault parses syslog from more vendors than it can manage. Before this, such a firewall **could
not be added at all** — `POST /api/devices` rejects any vendor outside `VENDOR_META` — so its events
were stored with `device_id NULL`, it appeared only on `/devices/discovered`, and `evidenceWindow`,
`capacityForecast` and `changeOutcome` each excluded it by their deliberate `device_id IS NOT NULL`
filters. A firewall the product could read and could not name.

⛔ **THE EASY HALF IS LETTING IT BE ADDED. THE DANGEROUS HALF IS EVERYTHING AFTER.**
`workQueueData.js` states it: a firewall that has not been collected from "produces NO CVEs, NO
compliance failures and NO rule findings — it is silently the cleanest device on the fleet." A
monitoring-only firewall has that property **by construction and for ever**, so it is the one device
that can top a security score having never been assessed. It is therefore never hidden, never
dropped from a count, and carries its own work-queue item (`monitoring_only`, the THIRTEENTH source)
saying what was not run and how to change that. ⛔ `unmeasured` → the `verify` band; it can never
reach `act_now`.

⛔ **IT IS A METHOD (`mgmt_method = 'syslog'`), NOT A VENDOR FLAG** — untrue otherwise the day
somebody owns a Fortinet they have no credentials for, which is the common case this unlocks next.
⛔ **THAT DAY WAS v2.237.0, AND THE PREDICTION IS WHY IT COST ALMOST NOTHING.** Every managed
vendor's `accessMethods` gained the shared log-only entry and the API, the dispatch guard, the
credential refusal and the work-queue item all worked unchanged, because each of them already asked
`isMonitoringOnly(device)` — which reads `mgmt_method` and never the vendor. **TWO LEVELS, AND
COLLAPSING THEM IS THE WHOLE HAZARD:** `VENDOR_META[slug].monitoringOnly` says the BRAND is
unmanageable (`juniper`, `sonicwall`, excluded from `MANAGED_VENDOR_SLUGS`/`VENDOR_CPES`/the CVE
vendor filter); `mgmt_method === 'syslog'` says ONE DEVICE is unmanaged. Read the vendor flag as the
device state and a log-only FortiGate looks fully assessed; read the device state as the vendor flag
and `fortinet` leaves the managed set, so every managed FortiGate stops being assessed because one
of them has no credentials. ⛔ **`syslog` may NEVER be a managed vendor's `defaultAccessMethod` /
`DEFAULT_METHOD`** — that is the fallback for every row whose `mgmt_method` is null, so it would
convert a legacy fleet to log-only with no adapter call and no error.
⛔ **AND WIDENING IT FORCED THE VISIBLE HALF, WHICH HAD NEVER BEEN BUILT.** While only the two
adapter-less vendors could be log-only, the vendor column was an ACCIDENTAL TELL. A log-only
FortiGate offers no inference, so its row of empty scores and em-dashes is identical to a FortiGate
assessed and found clean — the "silently the cleanest device on the fleet" property, on screen.
`components/devices/MonitoringOnlyMark.js` is the one marker (hueless, a WORD not a glyph, the
shared claim in its `title`), `deviceInventory.js`/`deviceContext.js` project `mgmt_method`, and it
renders on `/devices` — in the **name** cell, because `vendor` is hideable from the ColumnChooser —
and on all six per-device pages. ⛔ `coverageRegisterData.js` still does not project it; that is
`.ai-codex/roadmap.md` row 2 and a RANKING decision, deliberately not folded into this change.
⛔ **AND THE SENTENCE NAMING THE OPTION ON `/devices/discovered` HAD A THIRD STATE NOBODY GATED FOR
(fixed v2.237.2).** `DiscoveredDeviceActions.js` split on "is the DETECTED vendor manageable", which
assumes a vendor was detected at all — but `discovered_devices.observed_vendor` is NULLABLE and its
own schema comment says so (*"NULL = never identified"*). So a third shape reached the render with
`manageable` false (nothing to look up) **and** `vendor` falsy, and **NEITHER note rendered**: two
bare buttons on the page that exists to offer this capability. ⛔ **Measured on production
2026-11-24, minutes after the v2.237.1 deploy: of seven `discovered_devices` rows the ONE still
`new` and still sending — `10.248.40.254`, hostname "StarUnion", 48 observed hours, last seen an
hour earlier — has `observed_vendor IS NULL`.** A detected FortiGate got the full hint; the only row
an operator was going to click got nothing. ⛔ **It is also the shape most likely to NEED the
advice**: somebody who cannot log into a firewall frequently cannot read its brand off a console
either, and the row's vendor is NULL precisely because its syslog did not parse as one of the eight
SecVault knows. ⛔ The note names the vendor gap FIRST and the remedy second, and **guesses no
brand** — naming one would be the `VENDOR_META[vendor] || VENDOR_META.forcepoint` trap reached from
this very link. ⛔ **The durable lesson is about the TEST, not the component**: the three guards over
this panel were SOURCE-TEXT SCANS, and the defect was a HOLE BETWEEN two notes — invisible to any
assertion about either note on its own, and invisible to a scan either way, because every condition
it looked for was present and correct. `tests/discoveredDeviceNotes.test.js` renders the component
and asserts the PARTITION (every shape yields exactly one note or a reasoned zero, with the vendor
table derived from `VENDOR_SLUGS` so a vendor added later cannot be silently omitted the way `null`
was).
⛔ **`collectAndStore` SKIPS, it does not fail**: every pull would otherwise throw and the device
would look BROKEN rather than deliberately log-only — the same `skipped`-vs-`error` distinction
`feedStatus.js` draws, for the same reason. ⛔ `last_collected_at` **stays NULL for ever**, which is
TRUE; stamping it would make it read as freshly collected everywhere.

⛔ **"WE CANNOT REACH IT" AND "WE WERE NEVER GOING TO TRY" ARE DIFFERENT FACTS** with different
first steps, so `collection_gap` excludes it and `monitoring_only` reports it. ⛔ **AND THE
OWNERSHIP SET IS THE UNION, NOT THE SAME PREDICATE — the first draft of v2.236.0 got this wrong.**
`gatherCoverageGaps` asks "is some other source already reporting this firewall's first step?",
which since v2.236.0 is TWO sources. Reusing `collection_gap`'s list predicate there excluded
monitoring-only devices from the ownership set, so `coverage_gap` listed them AGAIN beside
`monitoring_only` and told the operator to collect a ruleset from a firewall with no credentials.
Too wide and the firewall is dropped by BOTH and appears in neither. Three query sites, two
different questions — `.ai-codex/schema.md` and `tests/monitoringOnly.test.js` pin which is which.

⛔ **AND SINCE v2.237.0 EVERY ROW IN THAT TABLE ALSO CARRIES `syslog`.** Each managed vendor's
`accessMethods` gained the same shared log-only entry, so a FortiGate (or any brand) nobody holds
credentials for can be added with `mgmt_method = 'syslog'`. **It is not listed per-row above
because it is not a transport** — it takes no credential, no port and no certificate setting, and
dispatches to nothing. ⛔ **The vendor stays MANAGED**: `fortinet` keeps its adapter, its version
parser, its CPEs and its place in `MANAGED_VENDOR_SLUGS`, because an `advisories` row can still
name it and the missing assessment is a fact about the DEVICE. See the monitoring-only section
below for the two-level distinction, which is the thing to get right here.

Forcepoint is SMC-only **by design** — never SSH to Forcepoint engines (see the SMC section below).
Credential plaintext is built by `buildCredentialPlaintext()` (vendorMeta.js) and read by
`parseApiCredential()`/`parseJsonCredential()`. `parseApiCredential` also accepts a bare non-JSON
string as an api-key — deliberate backward compatibility, don't remove it.

#### Two registries, deliberately duplicated — keep them in step

`components/devices/vendorMeta.js` is an ES module (client components import it); `lib/adapters/index.js` is CommonJS (`engine-worker.js` `require()`s it under plain node, which can't load ESM) — so these two must be updated together: `VENDOR_META[slug].accessMethods` ↔ `ADAPTERS[slug]`'s inner keys, `defaultAccessMethod` ↔ `DEFAULT_METHOD[slug]`. Drift here is a silent runtime bug.

#### Dispatch rules
- **Adapters implement ONLY the FirewallAdapter interface** (testConnectivity/getVersion/getRules/getConfig) — the shared persistence pipeline lives ONCE in `lib/adapters/index.js` (`collectAndStore`), never copied into a vendor folder. New vendor = adapter folder + `ADAPTERS`/`DEFAULT_METHOD` + `VENDOR_PARSERS` + `VENDOR_CPES` + `VENDOR_META` entries.
- **`getRules()` must THROW, never return `[]`, on a retrieval failure** (see Critical Rules above).
- **Check Point: never pick a policy package positionally** (`packages[0]` was a real, fixed bug) and **Fortinet: collect every VDOM or fail** (a partial VDOM failure must throw, not return the rest) — both detailed in `gotchas.md`'s Vendor adapters section.
- SSH vendors share `lib/adapters/sshClient.js` (legacy algorithm compat for old ASA images) — don't open raw ssh2 connections in adapters. `mgmt_port` is nullable, each adapter applies its own default (443 API / 22 SSH / 8082 SMC).
- `advisories.cve_id` is UNIQUE with a single `vendor` — a CVE affecting two vendors stays with
  whichever ingested it first.

### Live validation status

Each adapter logs its raw response (`[<Vendor> Debug]` in `engine.log`) on first live use — live
connections are a verification step, not a smoke test. Full verification history and confirmed
field mappings: `.ai-codex/connectors.md` — check there before assuming a field name.

**Known limitations (by design, not bugs)** — hit-count COVERAGE (which vendors/transports can
read them at all; the tri-state rule above governs how a gap is recorded), gateway resolution, Panorama fallback,
VDOM-aware analysis status: all detailed in `gotchas.md`'s Vendor adapters / Rule analysis sections.

---

## Forcepoint SMC Integration — Condensed

**NEVER SSH directly to Forcepoint engines** — always the SMC REST API on `:8082` (one exception: SNMP, which hits `devices.snmp_host` directly since SMC doesn't proxy per-engine metrics). **Self-signed SSL polarity** is per-device (`devices.allow_self_signed_ssl` column, not the env var — that only seeds the Add Device form default): `rejectUnauthorized: allowSelfSignedSsl === false`, used identically by every vendor adapter — get this backwards and every self-signed endpoint starts failing TLS. SMC responses use HATEOAS `href` links — never construct URLs from element IDs.

⛔ **AND THE AUTHENTICATION THIS SECTION IMPLIED FOR ITS WHOLE LIFE DOES NOT EXIST (corrected
2026-12-30, v2.245.0).** The adapter sent `SMC-API-KEY: <key>` as a header on every request and
addressed elements at `/api/elements/<type>`. **A full-text search of the official SMC 7.4 API User
Guide finds no such header**, and every documented element path carries the VERSION
(`/<version>/elements/<type>`). The real protocol is a session, quoted from the guide:
`GET /api` (version list, UNAUTHENTICATED) → `GET /<ver>/api` (entry points, also unauthenticated) →
`POST /<ver>/login` with `{"authenticationkey":"...","domain":"..."}` → `JSESSIONID` cookie →
requests → `PUT /<ver>/logout`. None of login, session or logout existed. ⛔ **So nothing past the
one unauthenticated endpoint could ever have worked against a real SMC** — and because
`testConnectivity()` called exactly that endpoint, a wrong API key reported "Connected". ⛔ There is
**no `engines` element type** either; the guide documents `single_fw` and `fw_cluster`, with
`engine_clusters`/`fw_clusters` as filter CONTEXTS. Full corrected reference, with the quoted
sources: `.ai-codex/connectors.md`.

⛔ **ONE SESSION PER SMC, SHARED BY EVERY ENGINE BEHIND IT, REFERENCE-COUNTED**
(`lib/adapters/forcepoint/smcSessionRegistry.js`). `collectAndStore()` runs per DEVICE and one SMC
fronts many engines, so a per-device session is one logon per engine per method — and the guide's
documented inactivity timeout is 30 minutes, so abandoned sessions hold server resources for half an
hour. The refcount is what stops two overlapping jobs (the scheduled pass and a "Collect Now") from
closing each other's session, and the logout is in a `finally`.

⛔ **EVERY RETURNED href IS REBUILT FROM THE CONFIGURED SCHEME/HOST/PORT, NEVER FOLLOWED VERBATIM.**
The SMC is behind NAT and its hrefs name its own internal view of itself (every example in the guide
is `http://localhost:8082/...`). This is also a credential boundary: the host never comes from the
response, so a hostile or merely misconfigured href cannot send the session cookie elsewhere, and
`redirect: 'manual'` means a 3xx is refused rather than followed.

⛔ **RULES ARE POLICY SUB-RESOURCES, AND AN INCOMPLETE RULESET IS NOT STORED (v2.246.0).** The SMC
publishes FOUR rule collections as LINKS off the policy element — `fw_ipv4_access_rules`,
`fw_ipv6_access_rules`, `fw_ipv4_nat_rules`, `fw_ipv6_nat_rules` — each resolving to `{href,name,type}`
STUBS with every rule body behind its own GET. The adapter expected an inline array and so threw on
every real policy. ⛔ **Two field-level bugs fell out of checking the real format, and no test could
have caught either, because nothing had ever fed the parser a real rule shape:** `action` is a LIST
on every API version this adapter supports (`{action:["allow"]}`), so no rule's action was readable
at all; and a match field has THREE states (`{any:true}` / `{none:true}` / `{src:[...]}`), with
`{none:true}` — a rule that can NEVER fire — previously collapsing to the same `[]` as a rule whose
objects could not be resolved. ⛔ **A rule SECTION is a heading with no type discriminator** (a body
with neither `sources` nor `destinations`); stored as a rule it is a row matching nothing, and the
guide's one and only rule example is itself a section, which is why no source/destination/service
field name appears anywhere in it. ⛔ **`getRules()` REFUSES to store a ruleset that could make the
analysis lie**, naming which of two causes applies — `missing` (a rule that exists could not be read,
so the ruleset is SHORTER than reality and every absence-based finding is unsound) or `order_unknown`
(all rules read, but the evaluation order across a policy and its template is not exposed by the API,
and that order is exactly what shadow/redundant/reorder findings are computed from). The two are
never summed. ⛔ **Forcepoint rules carry NO hit count at all**, so `hit_count` is always NULL for
this vendor — a measured absence, which is why `unused` can never be raised from it. Full field-level
reference: `.ai-codex/connectors.md`.

⛔ **`devices.smc_domain` IS PART OF THE LOGIN AND IS NEVER DEFAULTED SILENTLY.** Forcepoint's own
client always sends a domain, substituting the literal `"Shared Domain"` when none is given — so
SecVault sends it too rather than inventing an undocumented request shape, but it REPORTS the
fallback on screen. An API client that belongs to a named administrative domain and lands in Shared
Domain sees a different set of engines, or none, and a bare "Connected" gives the operator nothing
to go on. **CVE data is NVD-only** (Forcepoint has no PSIRT/RSS) — use `virtualMatchString`, never `cpeName` (404s on wildcard CPEs), and query both pre-7.1 (`next_generation_firewall`) and 7.1+ (`flexedge_secure_sd-wan`) CPEs, dedupe by `cve_id`. Full endpoint list and field-mapping history: `.ai-codex/connectors.md` / `cve-pipeline.md`.

---

## CVE Engine Architecture

Full pipeline detail (matching, dashboard, cleanup/reorder tabs, config-diff classification) is in
`.ai-codex/cve-pipeline.md` and `.ai-codex/lib.md` — this section keeps only what must not drift
without updating this file first.

### Version Schemes (per vendor — `lib/engines/versionComparator.js`)

| Vendor slug | Example | Tuple |
|---|---|---|
| `forcepoint` | `6.10.21` | `[6, 10, 21]` (7.1+ = FlexEdge rebrand, same scheme) |
| `fortinet` | `v7.4.3,build2573` | `[7, 4, 3, 0]` (leading `v` and `,build…` stripped) |
| `paloalto` | `11.1.2-h3` | `[11, 1, 2, 3]` (hotfix = 4th segment) |
| `cisco_asa` | `9.18(4)15` | `[9, 18, 4, 15]` (interim = 4th segment) |
| `checkpoint` | `R81.20 Take 41` | `[81, 20, 41, 0]` (R stripped, Take = 3rd segment) |
| `sangfor` | `8.0.85` | `[8, 0, 85]` (plain dot-split) |
| `sophos` | `SFOS 22.0.3 MR-3-Build576` | `[22, 0, 3, 576]` (⛔ **Build is the 4th segment, NOT the MR number** — `MR-n` tracks the patch digit and carries nothing it does not) |

⛔ **`parseVersion` RETURNS A FABRICATED ZERO FOR A VERSION IT CANNOT READ, AND IT IS LEFT THAT WAY
ON PURPOSE (v2.226.0).** `parseVersion('fortinet','nope')` is `[0,0,0,0]`, which every conceivable
target compares "at or above" — this codebase's signature bug living in a version parser on the CVE
path. Changing the function to return `null` is a breaking change across `versionMatcher.js`,
`feeds/nvd.js`, `feeds/paloalto.js` and every adapter's `version_tuple`, so what exists instead is
an ADDITIVE **`parseVersionReadable()` / `isVersionReadable()`**, built from the SAME parsers (all
EVERY one funnels through `parseForcepointVersion`'s single `Number.isNaN` —
⛔ this said FIVE and there are now seven slugs over six parser functions; the count is
deliberately not restated as a number, because it has already gone stale once) rather than a second regex
that could disagree with the thing that actually parses. ⛔ It does `console.warn`, so it is not
literally silent — but a log line is not a contract and the RETURN VALUE is what callers act on.

⛔ **`isInRange` WAS THE FIRST CONVERTED CALL SITE, BECAUSE IT IS WHERE A FABRICATED ZERO BECOMES A
VULNERABILITY VERDICT.** An unreadable bound is now IGNORED rather than compared, which is this
file's own Critical Rule — *widen an uncertain bound, never narrow it*. **The two bounds failed in
OPPOSITE directions and only one was dangerous:** an unreadable MIN never excluded anything, while
an unreadable MAX excluded EVERY real version, so a live CVE read **NOT AFFECTED**. (The min-side
check is therefore an equivalent mutant today — measured, no test can make it fire — kept for
symmetry and recorded as such rather than presented as a working guard.)

⛔ **A RANGE WITH NO READABLE BOUND DECIDES NOTHING AND IS COUNTED.** Widening both bounds would
leave no constraint at all and flag every device of that vendor — which would break the very
property this file relies on when it keeps Check Point's legacy CPE strings ("version matching
makes them incapable of producing a false finding"). So such a range returns false AND
`versionMatcher.isUnassessableAdvisory` counts the advisory as one that could not be evaluated, via
the per-device unassessable count the matcher already reports. Measured 2026-11-13: **7 live
advisories qualify, all `checkpoint`, every one carrying a legacy CPE PRODUCT NAME in both version
fields** (`vsx_ng_with_application_intelligence`, `gold`, `ng`, `next_generation`), all with 0
assessments because no Check Point firewall is deployed. 0 ranges have the mixed
readable-min/unreadable-max shape, so **zero live assessments changed** — seven silent
not-affecteds became counted gaps. Remaining call sites are tracked in `.ai-codex/roadmap.md`.

⛔ **AND `isInRange` CHECKED THE BOUNDS WHILE NOTHING CHECKED THE CANDIDATE — CLOSED v2.230.0
(row 51).** The device's OWN version was parsed at `versionMatcher.js` and handed straight in, so
an unreadable version string became `[0,0,0,0]`: **below every real `min`, which is a silent
fleet-wide NOT AFFECTED on the one firewall nobody could read**, and below every `max` on a
max-only range, which is a false positive. Both directions reproduced by calling the real
functions — `isInRange('fortinet', [0,0,0,0], '7.0.0', '7.4.4', …)` is **false** and
`isInRange('fortinet', [0,0,0,0], null, '7.4.4', …)` is **true**. The under-report is the
dangerous half and it is the shape this file names most often.
⛔ **THE DEVICE IS SKIPPED AND RECORDED, exactly as one with no `device_versions` row already
was.** Assessing it anyway and flagging it would still have to pick a tuple and there is no honest
one to pick. The `continue` runs BEFORE the reconciliation `DELETE`, so a firewall that becomes
unreadable KEEPS the assessments it already had rather than having them cleared by a run that
learned nothing about it — and the error names the offending string, because the fix is in a
parser and somebody needs to see what to parse.
⛔ **ONE OTHER SITE WAS MADE EXPLICIT RATHER THAN CHANGED**: an unreadable `fixed_in` candidate
was already dropped, but **by arithmetic, not by a decision** — `[0,0,0,0]` simply never won the
`> 0` comparison, which holds only while the device tuple is non-zero. That is a guard nobody wrote
and nothing protects, so it now says so.
⛔ **STILL OPEN AND DELIBERATELY SO: the seven adapter `version_tuple` sites.** Measured
2026-11-14 — the only read of a `version_tuple` column outside `lib/adapters/` is against a
DIFFERENT table (`vendor_recommended_releases`), and the matcher re-parses `version_string` and
ignores the stored tuple. They are hygiene, not exposure, and converting them is a breaking
contract change across four feeds. ⛔ **Latent on this fleet, fixed anyway**: 16 of 16 active
devices parse readably and no live row yields a zero-only tuple. It needs one vendor to ship one
unexpected string.

### Priority Decision Tree (strict order — do not reorder)

```
1. kev_listed=true + version_affected=true + config_applies!='no'  → patch_now
2. log_hit=true + version_affected=true + config_applies!='no'     → patch_now
3. cvss>=9.0 + version_affected=true + config_applies='yes'        → patch_now
4a. cvss>=7.0 + version_affected=true + config_applies='yes'
    + is_fixed_recommended=true                                     → scheduled
4b. cvss>=7.0 + version_affected=true + config_applies='yes'
    + is_fixed_recommended=false                                    → monitor (wait for stable)
5. version_affected=true + config_applies='unknown'                → scheduled (conservative)
6. all others                                                       → monitor

Asset criticality modifier (apply after base band):
  device.asset_criticality='critical' → bump one band up
  monitor → scheduled | scheduled → patch_now
```

**Any change to this decision tree must be documented here before the code is changed.**

#### What `log_hit` MEANS (defined 2026-09-08, before the producer was written)

The tree above was always correct; `log_hit` simply had no producer, so it was `false`
everywhere. Defining it is a tree-behaviour change even though no branch moved — rule 2 sits
**above CVSS 9.0**, immediately after KEV, so whatever sets it claims a confidence equal to
"known exploited in the wild".

⛔ **`log_hit` = the VULNERABLE SERVICE WAS REACHED on this device, FROM THE INTERNET.** All of:
1. the advisory has at least one curated `port_exposed` condition naming a port; **and**
2. firewall logs show traffic ARRIVING at one of that device's own `device_interfaces`
   addresses on that port; **and**
3. the source was PUBLIC — outside RFC1918/loopback/link-local/CGNAT. An admin on the LAN
   reaching a management port is real reachability but a much weaker claim, and admitting it
   would fire rule 2 on every device with a curated management port; **and**
4. the traffic was **ALLOWED**. A blocked probe is not a reached service.

Ports within one advisory are **ORed** — reaching one exposed port of several is still reaching
the service. This deliberately differs from `applicability.js`, which ANDs its conditions,
because the questions differ: "does this advisory apply" vs "was it reached".

⛔ **"Allowed" is not the same as `action = allow`.** Verified on live logs: Fortinet records a
session that was established and then ended as `close`/`client-rst`/`server-rst`, and FortiGate
SSL-VPN on 10443 is reached from public sources logged `close`, NEVER `allow` — matching only
`allow` would miss the most exposed service on the fleet. Palo Alto's `reset-both` belongs to
the same visual family but is a BLOCK (its IPS resetting both ends). ⛔ An action string in
neither list is **unknown and never fires** — an unrecognised vendor verb must not be able to
manufacture a `patch_now`.

⛔ **Two cases write NOTHING rather than `false`:** a device with no syslog coverage in the
window, and a device with no collected `device_interfaces` rows (without which traffic TO the
device cannot be told from traffic THROUGH it). Both are UNMEASURED; writing `false` there is
the failed-read-as-a-fact bug again.

⛔ **REJECTED definition: "a threat signature fired against this device."** It is available
today and it is wrong here. It is not CVE-specific, so it would escalate EVERY advisory on
that device; measured on this fleet, threat events land on nearly every device, which would
move ~all 155 assessments to `patch_now`. A queue where everything is urgent has no
prioritisation left, which is strictly worse than `log_hit` staying honestly false. That data
is still worth surfacing — as device-level attack CONTEXT beside the CVEs, never as a band
modifier.

⛔ **`false` here means "not observed", NOT "not exploitable".** It is the safe direction
because rule 2 only ever escalates on `true`, but no UI may render a `false` as "this is not
reachable". Absence of an observation is not evidence of absence — the same rule as
`hit_count`.

⛔ **It requires curated conditions, and that is deliberate.** With `advisory_conditions`
empty (as it was on this fleet) `log_hit` can never fire, and that is the correct behaviour:
without a curated port there is nothing to look for, and guessing one from advisory prose is
the "documentation lies" trap. See `/vulnerability/advisories` for the curation worklist.

Computed by `lib/engines/logHit.js` in the ENGINE, never on page load: it reads raw
`syslog_events` over a bounded lookback and that is a background cost, not an interactive one.

### Fleet & per-device Security Score (`lib/engines/securityScore.js`, v2.53.0)

0-100, **higher is better**, weighted: vulnerability 40 / rule hygiene 30 / compliance 30. Each
component reuses the engine that already measures it. Used by the dashboard headline tile, the
nightly snapshot (`fleet_dashboard_snapshots.security_score`) and per-device on `/devices`.

⛔ **POLARITY.** `riskScore.js` is 0-100 higher-is-WORSE and feeds this. The inversion happens in
exactly ONE place (`hygieneSubscore`) and must not be "simplified" away — getting it backwards
throws nothing and renders a plausible number that says the fleet is healthiest exactly when it is
worst.

⛔ An unmeasurable component is **dropped from the denominator**, never scored 0 (same rule as
compliance's `na`) — otherwise a fresh install reports a data gap as a security problem. All three
unmeasurable → `null`, rendered "—". `monitor`-band CVEs contribute nothing by design.

**Any change to these weights or to the polarity must be documented here before the code changes.**

### ⛔ TWO higher-is-better BANDINGS, AND WHICH GOVERNS WHAT (decided 2026-12-04, v2.244.8)

There are **two** shared band functions for a 0-100 higher-is-better figure and **they
have different cut points**:

| function | cut points | bands | governs |
|---|---|---|---|
| `securityScore.js`'s `securityScoreBand()` | 90 / 75 / 50 | excellent · good · fair · poor | **the composite SECURITY SCORE**, everywhere |
| `ComplianceMatrix.js`'s `scoreColor()` | >80 / >=60 | success · warning · danger | **COMPLIANCE percentages**, everywhere |

**A 78 is `good` by the first and `warning` by the second.** Both are imported in several
places, and until this was written down nothing said which applied where.

⛔ **THE DIVERGENCE IS DELIBERATE AND MUST NOT BE "HARMONISED".** A compliance score is a
PASS RATE over checks that were actually answerable; the security score is a WEIGHTED
COMPOSITE of three subscores, one of which is an inverted risk score. They are different
measures, they are read in different places, and there is no reason a pass rate and a
composite should break at the same numbers. ⛔ What was wrong was never that they differ —
it was that a surface could pick either without saying so, which is how v2.228.12's
defect happened one level down (a LOCAL COPY of `scoreColor` drew 55% red in one widget
and yellow in its neighbour). **With two shared functions, "point at the shared one" is
not a well-defined instruction, so the instruction is the table above.**

⛔ **Found while fixing roadmap 89a**, which needed a band for the `/devices` figure and
could have taken either. It took `securityScoreBand()` — the security score's own
function, already computed on the row — which is correct and does not by itself settle
anything for the next surface.

⛔ **Changing either function's cut points needs this table changed FIRST**, same contract
as the weights above, and `tests/scoreBandingDivision.test.js` pins both sets so a drift
toward the other goes red rather than silently re-converging the two vocabularies.

### ⛔ A VENDOR-PUBLISHED 0.0 IS A SCORE — DECIDED 2026-09-19, DO NOT REOPEN

Palo Alto publishes `baseScore: 0` with `baseSeverity: "NONE"` on advisories titled
**"Informational: Impact of \<third-party CVE\>"** — documents whose purpose is to say PAN-OS is
NOT impacted. Verified against the live bulk endpoint: **47 of 350 records score 0, and 45 of those
declare PAN-OS `status: "unaffected"`.** Live in the database: 46 such rows and **0 device
assessments across all of them**.

⛔ **DO NOT IMPORT A THIRD-PARTY SCORE OVER IT.** CVE.org scores CVE-2022-22963 at 9.8 — that is
the SPRING FRAMEWORK's severity, and filing it against a firewall whose own vendor says it is
unaffected would manufacture 46 urgent findings that are not real. Same trade as the vendor-level
CPE wildcard, tested and refused for the same reason. The vendor's 0 answers the question this
product actually asks (does this affect THIS product) and it is the best available answer.

⛔ **A 0.0 WHOSE VECTOR CONTRADICTS IT IS STILL STORED VERBATIM.** Four records carry
`CVSS:4.0/…/VC:H/VI:H/VA:H` with `baseScore: 0`. The vendor publishes both in ONE metric block, so
this is not a pairing error of ours; recomputing a score from the vector would invent a number
nobody published.

⛔ **TWO SEPARATE GUARDS KEEP THESE OFF DEVICES, AND THEY COVER DIFFERENT RECORDS.**
`extractAffectedRanges` skips `status !== 'affected'`, and `looksLikeVersion()` rejects the
`version: "All"` the informational bulletins use. The 45 bulletins are caught by the SECOND; the
status check earns its place on **261 live version entries that pair a non-affected status with a
real numeric version** (CVE-2026-0308 lists `unaffected: 12.2.0` beside three affected branches) —
delete it and an advisory that CLEARS a branch would file every device on it as vulnerable.
Pinned by `tests/cvssZeroScore.test.js`, whose first draft passed with the status check deleted
because its fixtures exercised only the other guard.

### Applicability Tri-State Default

See Critical Rules above for the core "never collapse `unknown` to `no`" rule. Specifics not covered
there: no `advisory_conditions` row for an advisory → `config_applies = 'unknown'`. "No usable
config" (`hasUsableConfig()`) also means an EMPTY object, not just null/non-object/array — a real
reachable failure (an adapter meeting an unexpected live shape can return `{}`), not a hypothetical
one.

Predicate types: `config_key_exists` / `config_value_equals` / `config_value_matches` (path missing → `'no'`), `feature_enabled`, `port_exposed` / `admin_access_from_zone` (not found → `'unknown'`). Conditions for an advisory are ANDed: any `'no'` → `'no'`; else any `'unknown'` → `'unknown'`; else `'yes'`. `evaluatePredicate()` never throws — internal errors resolve to `'unknown'`. A third predicate type, `ruleset_property`, exists only in the Compliance Engine. Conditions are DATA (new CVE conditions are new DB rows via `/advisories/[cveId]/conditions`), not code.

### ⛔ Stored configs are REDACTED — do not "fix" this

See Critical Rules above for the requirement; full per-vendor redacted-field list, the universal
keyword pattern (and its per-file duplication convention), and the database-level exclusions are in
`.ai-codex/gotchas.md`'s Redaction rules section — read that before touching any adapter's config
retrieval or `configDiff.js`.

Rule analysis (**12** finding types — this said 10; count the distinct `finding_type` literals in `ruleAnalysis.js`), the risk-scoring dashboard, cleanup/optimization/reorder tabs, risk trend history, and config-diff classification/redaction internals are documented in `.ai-codex/cve-pipeline.md` / `lib.md` / `gotchas.md` — read those before touching `lib/engines/ruleAnalysis.js`, `riskScore.js`, or `configDiff.js`.

---

## Compliance Engine (Phase 7 — `/compliance`)

Full stage-by-stage mechanics (seed library, all three predicate-evaluation shapes, write/trigger/
score flow) live in `.ai-codex/compliance-pipeline.md` — this section keeps only what must not
drift without updating this file first.

Reuses `applicability.js`'s predicate evaluator (`evaluatePredicate`/`hasUsableConfig`) — compliance checks and CVE-applicability conditions both "evaluate a predicate against `device_configs.config_parsed`," for different purposes. `evaluatePredicate()` only returns `yes`/`no`/`unknown` — a compliance check needs a fourth state (`pass`/`fail`/`warning`/`na`), and different checks need **opposite polarity** (a `feature_enabled` check on `logging.enabled` wants `yes`=PASS; `admin_access_from_zone` on the WAN zone wants `yes`=FAIL). Resolved via each check's `pass_when: 'yes'|'no'`: predicate `unknown` → `warning`; result `=== pass_when` → `pass`, else `fail`; no usable config at all → `na`; **`pass_when` missing or not exactly `yes`/`no`** → `warning`, never a silent default polarity (a curated-data bug, not a device problem).

A third predicate type, `ruleset_property` (**3 checks**, not 2 — see compliance-pipeline.md), is a positive existence question evaluated directly against `firewall_rules`, not one fixed config path. Check-library seed (`lib/auditChecksSeed.js`) is currently **85 checks** (v2.233.0, was 74 at v2.225.0, 45 before that) — recount via `grep -c "checkId:"` if you touch that file, it has drifted before. Vendor-scoped: `fortinet` 18 / `paloalto` 14 / `sophos` 11 / `checkpoint` 10 / `forcepoint` 10 / `sangfor` 9 / `cisco_asa` 3, plus 10 vendor-null. ⛔ **TOTAL IS NOT GRADEABLE.** Of the 29 added in v2.225.0, **27 are `not_evaluable_from_config`** — gradeable by vendor is `fortinet` 17 / `paloalto` 13 / `sophos` **7** / `cisco_asa` 2 / `checkpoint` **1** / `forcepoint` **1** / `sangfor` **0**, plus the 10 vendor-null. ⛔ Sophos's seven are REAL predicates — each path was resolved against a config captured from a live appliance BEFORE the check was written, and two already answer `no` on it, which is how we know they measure rather than pass vacuously. Its other four are refused for four DIFFERENT stated reasons, two of which are facts about SecVault rather than the firewall: the IPS signature version lives in a response ATTRIBUTE and not in `config_parsed`, and the SNMP community is blanked by our OWN redaction before the config is stored. A bigger library did not make those three vendors measurable; it made the gap VISIBLE and named, which is the honest outcome and the one `na` exists for.

`scorePct = round(100 * pass / (pass + fail + warning))`, **excluding `na` from the denominator**; `null` (rendered "—"), not `0`/`NaN`, when nothing is measurable.

### ⛔ A PER-STANDARD SCORE IS A SHARE OF **OUR OWN** CHECKS (v2.163.0)

`/compliance` printed **"NIST 42%"** as if it were that framework's posture. Measured on the live
fleet: the library was **45 checks** then (**74** since v2.225.0, mapped CIS_V8 73 / ISO_27001 64 /
PCI_DSS 28 / SANS 21 / NIST 11 — but ⛔ **the per-standard GRADEABLE counts on the reference fleet
are unchanged**, because 27 of the 29 added rows are `not_evaluable_from_config` and the only two
gradeable ones are scoped to `checkpoint` and `forcepoint`, neither of which is deployed there),
mapped CIS_V8 44 / ISO_27001 35 / PCI_DSS 21 / SANS 12 /
**NIST 7** — and of NIST's seven, three are vendor-scoped and four are generic firewall hygiene
(`rule-no-any-any-allow`, `rule-logging-enabled-on-rules`, `rule-has-explicit-deny-all`,
`rule-no-external-to-internal-access`) wearing a framework's name. On HRIS the figure was **17%
computed from six checks**. That was the one place this product overclaimed, and the fix is its own
denominator rule turned inward.

`lib/engines/complianceCoverage.js` is PURE and answers, per standard: mapped / applicable to this
fleet's vendors / evaluated / gradeable / `na`, plus an evidence grade on the **absolute gradeable
count** (`thin` <= 7, `moderate` 8-19, `broad` >= 20).

⛔ **NO FRAMEWORK TOTAL IS INVENTED, EVER.** Replacing "NIST 42%" with "7 of ~300 requirements"
would trade one overclaim for a fabricated denominator — this codebase holds no count of what any
framework publishes. The refusal is exported as `COVERAGE_CLAIM` and a test rejects both
`N requirements` and hedged forms (`about`/`roughly`/`~ N`) in every string the engine produces.

⛔ **TWO UNITS, KEPT APART.** A fleet finding is a (device, check) PAIR, so NIST's 91 finding rows
come from at most 7 distinct questions. The evidence grade is keyed on DISTINCT GRADEABLE CHECKS,
never on finding rows — grading on rows would make a 7-check standard look broad on a large fleet.

⛔ **THE SCORE ARITHMETIC IS UNCHANGED** and `scorePct` is carried through verbatim, pinned by a
test. This changed PRESENTATION only. `unknown` (the coverage read failed) is a distinct state from
`none` (nothing ran).

### ⛔ A PER-DEVICE SCORE IS A SHARE OF THE CHECKS THAT VENDOR HAS (v2.225.0)

v2.163.0 fixed this axis for a STANDARD and left it open for a DEVICE: `coverageEvidence()` was
keyed per standard only, while `scorePct` is computed from bare per-device counts. Measured on the
mock fleet (all six vendors): **a Check Point scoring 78% on 9 gradeable checks rendered identically
to a Fortinet's 78% on 25, and ranked ABOVE a Palo Alto's 38% on 21** — the vendor the library covers
least came out best. `buildDeviceCoverage()` / `buildDeviceCoverageSet()` / `deviceCoverageEvidence()`
carry the gradeable count and a grade beside every per-device score, on `/compliance` (both views)
and `/compliance/[deviceId]`, which previously carried no coverage statement at all.

⛔ **THE SCORE ARITHMETIC IS AGAIN UNCHANGED.** `scorePct` is the pre-existing function, reused, and
the engine never recomputes it; `tests/complianceScoreFormula.test.js` is unmodified and still pins
it. PRESENTATION only, exactly as v2.163.0 was.

⛔ **THE BANDS ARE SEPARATE FROM THE STANDARD-GRAIN ONES, AND THAT WAS MEASURED, NOT ASSUMED.**
`gradeFor(9)` is `moderate`, so reusing the standard bands would have graded the three
least-measured firewalls on the fleet "moderately evidenced" — **the defect wearing the fix's
clothes**. `DEVICE_GRADE_THIN_MAX` is therefore **13**, which is not a taste: it is `cisco_asa`'s
FULL applicable count (3 vendor checks + 10 shared), i.e. the most the library can ever put to a
firewall of the vendor it covers least, so a device at or below it cannot have been broadly measured
by construction. That derivation survived the library going 45 → 74 → **85** checks — re-measured at v2.233.0 when Sophos landed: its applicable ceiling is **21** (11 vendor + 10 shared), so `cisco_asa`'s 13 is STILL the lowest and the band did not move. ⛔ That is a measurement, not an assumption; the next vendor may not be so convenient. This is why the REASON
is recorded rather than the number.

⛔ **`broad` STAYS AT 20 AND IS DELIBERATELY UNREACHABLE FOR TWO VENDORS.** Raising it to 25 would
make a fully assessed Palo Alto (ceiling 24) permanently `moderate`. At 20, `cisco_asa` (ceiling 13)
can never read better than `thin` and `sangfor` (19) never better than `moderate` — **honest, not a
bug**: the library genuinely covers them least, and lowering the threshold to flatter them would
re-admit the 9-check firewall grading moderate. A test pins both ceilings against the LIVE seed, so
expanding a vendor's coverage fails the build and forces the bands to be re-derived deliberately.

⛔ **AN ABSOLUTE COUNT, NEVER A RATIO.** The ratio favours the thin firewall (9/10 beats 21/24),
which is precisely the reading being prevented, and a test proves the ratio inverts while the grades
do not.

⛔ **TWO UNITS, STILL KEPT APART — AND HARDER HERE.** On a single device the finding ROWS and the
distinct CHECKS coincide, so the two only diverge on aggregation; a distinct-check count exceeding
`applicable` is reported `inconsistent` → grade `unknown` → cell `—`, and the impossible number is
never printed. It degrades toward unknown, never toward a grade.

⛔ **COUNTS AND A HUELESS GRADE, NEVER A RIVAL PERCENTAGE** — the same rule
`compliance_exceptions` follows. A test walks every firewall asserting the only `%` printed is the
headline score.

### ⛔ THE FLEET `overall` IS A COUNT OF (device, check) PAIRS, COUNTED ONCE (v2.228.12)

`computeFleetComplianceScores`' `overall` built itself by summing the five per-standard buckets,
which got the unit wrong in both directions at once — this file's own "TWO UNITS, KEPT APART" rule,
one grain below where v2.163.0 and v2.225.0 found it.

⛔ **A check mapped to five frameworks counted FIVE TIMES.** Measured against the live 74-check
library the expansion is **2.642×** (197 mappings over 74 checks), and it is **not uniform** — 4
checks carry 1 standard, 38 carry 2, 6 carry 5 — so the skew does not cancel. On a 16-device fleet
built from the real mapping, **51% standard-expanded against 45% per finding**. On the reference
fleet the two happen to sit ONE point apart (479/1016 = 47% against 175/365 = 48%), which is exactly
why nothing looked wrong: **the skew is a function of how many frameworks CURATION maps a check to,
so it moves when the library changes and not when the fleet does** — and it feeds
`computeSecurityScore`'s 30%-weighted compliance component and every `fleet_dashboard_snapshots` row.

⛔ **AND A CHECK MAPPED TO NO SCORED STANDARD WAS DISCARDED ENTIRELY, which is the worse half,
because a real measurement was thrown away.** `audit_checks.standards` is `TEXT[] NOT NULL` — which
permits `'{}'` — and `schema.sql` names `'CUSTOM'` as a legitimate value outside the five scored
frameworks. Either made the finding contribute to zero buckets and vanish. Measured on the old code:
one `pass` mapped to PCI_DSS beside one **`fail`** mapped to `{CUSTOM}` reported **`overall = 100%`**.
Latent in today's seed (0 of 74) and **structural in the schema**, so it was fixed rather than
waited for.

⛔ **THE FIX IS THE PER-DEVICE PAGE'S OWN ARITHMETIC, LIFTED — NOT A THIRD DEFINITION.** One
increment per finding ROW, taken BEFORE `standards` is read. Duplicate (device, check) pairs are NOT
deduped, because `audit_findings` carries no `UNIQUE(device_id, check_id)` and the page counts rows.
`na` is tallied and excluded from the denominator; an unrecognised status enters no bucket and above
all is never a `fail`. **`scorePct`'s arithmetic and operand order are carried through verbatim** —
only the denominator's UNIT moved, and no weight or polarity changed.

⛔ **THE PER-STANDARD FIGURES KEEP THE STANDARD-EXPANDED COUNTING AND MUST NOT BE "SIMPLIFIED" WITH
IT.** There it is correct by construction: a check mapped to PCI_DSS and NIST is evidence about both.
A test pins it and the flattening mutation is RED.

⛔ **TWO CALLERS RE-DERIVED THE OLD DEFINITION AND WERE FIXED IN THE SAME COMMIT, because one of
them contradicted itself on screen.** `lib/evidence.js`'s `complianceScoreEvidence` sums whatever
counts map it is handed — deliberately, so "the arithmetic in the drawer matches the arithmetic that
produced the number" — so after the unit moved it would have rendered `479 ÷ 1016` and then `→ 48%`
in the one place an operator opens to check where a figure came from. `fleetHeadline.js` now hands it
the pair-unit counts wrapped in a one-key object, so that function is UNCHANGED and its
null-not-zero discipline (an empty object is not three zeros) is untouched. And
`complianceReport.js`'s `summaryFromPerDevice` reproduced the old sum **on purpose**, arguing that "a
score that changes meaning with the scope it was asked at is worse than one with a debatable
definition" — the principle is right and is precisely why it had to change, since the fleet PDF and
the device PDF would otherwise print `overall` in different units. ⛔ It also already disagreed with
the device PAGE, which has always counted once; that was pre-existing and is closed too. ⛔ **An
absent pair tally yields `overall: null`, never a fallback to the per-standard sum** — a fallback
would answer silently in the other unit, which is the whole defect.

### ⛔ THERE ARE **TWO** PER-DEVICE COMPLIANCE PERCENTAGES, AND THEY SIT ON ONE SCREEN (v2.244.31)

v2.228.12 fixed the pair-vs-expanded unit at FLEET grain and left the same split live one grain
down, on the tab an operator opens first. Both of these render on a firewall's Overview:

| surface | figure | unit |
|---|---|---|
| `DeviceContextHeader` (from `lib/deviceContext.js`'s `compliance_pct`) | pass rate over every check answered on this firewall | (device, check) PAIRS, **counted once** |
| `OverviewComplianceCard` (from `lib/engines/complianceBlend.js`) | mean of the five framework scores | **STANDARD-EXPANDED** — a check counts once per framework it is mapped to |

⛔ **THE GAP GOES BOTH WAYS, WHICH IS WHY NOBODY SPOTTED A PATTERN.** Measured on PRODUCTION
2026-12-29, 16 active firewalls: the gap spans **−18 to +8 points and 15 of the 16 disagree** (only
ITC-SK agrees, at 0). Vietnam-YCC reads header **72** / card **54**; TSR_EKM **52** / **35**; and
**TSR_EKC reads 59 / 55 — the exact pair the defect was reported with, on the device it was reported
about.** ⛔ The mock fleet understated it by half (worst gap 9 points: MOCK-SANGFOR-Branch-06 header
**78** / card **87**, the other two header **70** / card **68**), so do not size this defect from
`secvault_mock`. The library is 85 checks at an expansion factor of
**2.729** (2.642 at 74 checks) and is NON-UNIFORM — 4 checks carry 1 standard, 41 carry 2, 22 carry
3, 10 carry 4, 8 carry 5 — so the skew cannot cancel, and it moves when CURATION changes rather
than when the fleet does.

⛔ **LABELLED, NOT UNIFIED, AND THAT IS THE USER'S CALL RATHER THAN A JUDGEMENT IN THE CODE.** The
blended average was a deliberate product request (2026-07-21) and is not ours to delete. **The
arithmetic is UNCHANGED** — lifted verbatim into `blendStandards`, compared by test against a copy
of the inline function it replaced, and re-derived independently against the mock fleet (87/68/68
before and after). What changed is that the card's label now names what the figure is an average
OF, and `BLEND_CLAIM` states the unit as VISIBLE TEXT.

⛔ **THE REFUSAL RECORDED AGAINST THIS CARD STILL STANDS: NO SECOND PERCENTAGE BESIDE THE BLENDED
DONUT.** The device-wide figure is NOT rendered here, and a test asserts it does not appear. So
reconciling the two on screen is deliberately not offered — `blendDisagreement()` exists, is
tested, and has no caller for exactly that reason.

⛔ **A GRADEABLE FINDING OUTSIDE ALL FIVE SCORED FRAMEWORKS ENTERS NO BUCKET AND VANISHES FROM THE
AVERAGE.** 0 of 85 checks today — latent — and structural in the schema, since `audit_checks.standards`
is `TEXT[] NOT NULL` (which permits `'{}'`) and `schema.sql` names `'CUSTOM'` as legitimate. It is
now COUNTED and named; `excludedGradeable` is TRI-STATE, where `null` is "the basis could not be
read" and prints a different sentence, and **0 prints nothing**.

### ⛔ The compliance history was written nightly and never read (v2.227.0)

`lib/engines/complianceTrend.js` + `components/compliance/ComplianceTrendChart.js`, on
`/compliance?view=table`.

⛔ **THE DATA WAS ALWAYS THERE.** `fleet_dashboard_snapshots` carries
`compliance_overall_score` and `compliance_by_standard` and has been written every night since
the table existed. `ComplianceScoreWidget` reads it `LIMIT 1` — today's number — and nothing in
the product ever read it as a SERIES. A per-standard compliance history had been accumulating
and discarding itself on screen.

⛔ **FOUR DAY-STATES, AND BOTH KINDS OF ABSENCE BREAK THE LINE.** `measured` /
`unmeasurable` (a row exists, the score is NULL — the job ran and nothing was gradeable) /
`not_recorded` (NO ROW for that date — the four permanently lost cron days this file records
under the daily-tick section) / `unreadable`. An absent date is emitted as its own point, so a
categorical axis cannot stand the two surviving snapshots side by side and draw a straight line
across the hole — which would read as "no change over those days" on exactly the days the
engine was down. ⛔ **`connectNulls={false}` is load-bearing** and pinned by a test.

⛔ **THE TWO GAP CAUSES ARE NEVER SUMMED.** A lost nightly tick is an ENGINE fault; "nothing
gradeable" is a COVERAGE fault; they have different first steps, so the caption says "4 days
never recorded · 2 days nothing gradeable" and a test fails on any field named like a combined
total. Same call `capacityForecast.js` makes between `no_log_coverage` and
`bytes_not_summable`.

⛔ **A NULL SCORE IS NEVER PLOTTED AS 0.** The column is nullable by design and the schema says
so; a null drawn as zero is a catastrophic fall to 0% compliance on a day the fleet was merely
unmeasurable. ⛔ **`readScore([])` RETURNED A MEASURED 0% IN THE FIRST DRAFT** — `Number([])` is
0, finite and in range — which would have plotted an empty array as a confident zero. Its own
tests found it.

⛔ **A DELTA NEEDS TWO READABLE ENDPOINTS**, else null and never 0. ⛔ **The Y axis is pinned
`[0,100]`**, never auto-fit, which would draw a 71→73 fortnight as a dramatic climb.

⛔ **A pg `DATE` MUST BE FORMATTED FROM LOCAL PARTS, NEVER `toISOString()` — AND THIS REPO HAD
ALREADY LEARNED THAT ONE FILE OVER (fixed v2.228.2).** `node-postgres` parses a `date` column
(no time, no zone) into a JS Date at **LOCAL MIDNIGHT**, so on the reference deployment
(Asia/Bangkok, UTC+7) `2026-11-13` arrives as `2026-11-12T17:00:00Z` and the UTC date part is
**2026-11-12**. `isoDay` did exactly that, so EVERY day on the chart, and both ends of its
caption, were a day early — measured against production: all 100 snapshots, `2026-07-19 →
2026-11-13` printed as `2026-07-18 → 2026-11-12`, and the four permanently lost cron days named
as 10-10/-11/-12/-14 rather than 10-11/-12/-13/-15.
⛔ **LOCAL IS THE RIGHT ANSWER, not merely the opposite mistake**: the nightly job writes
`CURRENT_DATE`, which PostgreSQL evaluates in the server's local zone, and `node-cron` fires it
in that same zone — this file's own daily-tick section says the tick and the date agree precisely
because both are local. UTC formatting was the single step in that chain that disagreed.
⛔ **`lib/reports/executiveSummary.js` ALREADY CARRIED THE DIAGNOSIS, THE REASON AND THE FIX**
(`localDay()`, with a comment naming this deployment's UTC+7 shift), and the trend engine
re-made the mistake anyway. The two implementations are deliberately NOT yet shared — `fmtDay`
carries string handling that differs from `isoDay`'s, and unifying them would change the audit
PDF's date path for no fault of its own — so **a third reader of a `DATE` column must reuse one
of them rather than write a third.** The five true `DATE` columns are
`fleet_dashboard_snapshots.snapshot_date`, `device_licenses.expires_at`/`issued_at`,
`advisories.epss_score_date` and `vendor_recommended_releases.as_of_date`; the other four were
checked and no renderer formats them this way.
⛔ **49 PASSING TESTS SAID NOTHING ABOUT IT**, because every one fed `isoDay` a plain
`'YYYY-MM-DD'` STRING, which takes an early branch and never reaches the Date path — the guard
was in the same function, five lines above the line that walked into the trap.
⛔ **AND AN IN-PROCESS TEST COULD NOT CATCH IT EITHER**: under a UTC host local midnight IS UTC
midnight, so the broken code is correct there. ⛔ **A NEGATIVE OFFSET CANNOT EXPOSE IT** — local
midnight in UTC-5 is 05:00Z on the same day — so a suite built from UTC and a US zone passes on
the broken code. `tests/complianceTrendZone.test.js` forces the zone per child process and
includes `Asia/Bangkok` and `Pacific/Kiritimati` (UTC+14); mutation-verified, and the mutation
goes red in exactly those two.

### ⛔ A SURFACE THAT ASSERTS CALM FROM A READ IT NEVER CONSULTED (v2.228.12)

⛔ **ONE OF THE FOUR THREAT WIDGETS AWAITED `getThreatCoverage()` AND NEVER REFERENCED IT**,
rendering a flat `No named threats in the last 24 hours.` where its three siblings rendered
`<ThreatEmpty coverage={…}/>` — the exact string `lib/syslog/threatStats.js` names as what the
coverage read exists to prevent, and which it records as "the live state for the first minutes after
the rollup shipped". Production today is 24 of 24 hours swept, so the sentence is not live now; it
fires after a collector restart or a rollup deploy.

⛔ **AND `DeviceThreatTable` NEVER FETCHED COVERAGE AT ALL**, although `getDeviceThreatSummary()`'s
own comment delegates the no-coverage case to *"the widget, not … a NULL here"* — so over an unswept
rollup every device showed a dash under a fleet-wide `No device reported any threat events in this
window.` **A guard delegated in a comment to a caller that never implemented it is the
guard-that-cannot-fire pattern with the delegation written down.**

⛔ **BOTH COMPONENTS TAKE `evaluable === true`, NEVER TRUTHY, AND BOTH ARE EXPORTED.** The dangerous
input is an ABSENT coverage object — a caller that forgot the read — which no widget can be made to
produce, so direct render is the only way to assert that arm; a `coverage ? … : true` mutation
survives every test that goes through a widget.

⛔ **AND THE FIRST TAB OPENED FOR A FIREWALL CARRIED NO COVERAGE DENOMINATOR.**
`OverviewComplianceCard.js` drew a 96px blended donut plus six per-standard donuts calling neither
`buildDeviceCoverage()` nor `deviceCoverageEvidence()` — the machinery v2.225.0 added for exactly
this, live one route over. Measured on the six-vendor mock fleet: `MOCK-SANGFOR-Branch-06` scores on
**9 gradeable checks of 19 applicable and is the fleet's highest score**, and clicking through showed
the same assessment WITH a `thin` grade — two screens disagreeing about what the number was worth.
⛔ **The strip is handed the BLENDED average, not the device-wide pass rate**: those differ by **9
points** on that firewall (87 vs 78), so the device-wide figure would have been a SECOND compliance
percentage beside the headline donut, which this file forbids. The residual — that
`deviceCoverageEvidence()`'s formula line then under-describes a blended headline, and that
`scorePct: null` is unusable as "no single figure" because the engine reads it as "nothing
gradeable" — is `.ai-codex/roadmap.md` row 62, not a defect in the engine.

### ⛔ One control, every firewall's answer (`/compliance/controls/[slug]`, v2.227.0)

⛔ **A FIREWALL THE CONTROL APPLIES TO WITH NO FINDING ROW IS LISTED AS "NEVER ANSWERED",
never omitted and never as passing.** That row is the reason the page exists: `remediation_guidance`
was previously reachable only by opening a device and then a finding, so the question "which
firewalls has this control actually been put to?" had no surface at all. An absent measurement
is not a result.

⛔ **THE ROLL-UP IS `buildControl`'s, BYTE FOR BYTE**, and the findings query carries NO vendor
filter, mirroring `FINDINGS_SQL` — so the detail page and the Controls table can never report
different failure counts. A finding on an OUT-OF-SCOPE firewall is still shown and flagged,
because the roll-up counts it and dropping the row would leave the page claiming a failure with
no failing firewall in the list.

⛔ **AN UNKNOWN SLUG IS AN EmptyState NAMING THE LIBRARY GAP, NOT A 404.** A check can be
removed from the seed library while exceptions and links to it remain, so a link that worked
last month can legitimately land here — and that is a statement about SecVault's curated
library, not about the fleet.

### ⛔ `EmptyState` silently swallowed `title` for its whole life (fixed v2.227.0)

`components/ui/EmptyState.js` destructured `message` alone while FOUR call sites passed a
`title`. React does not warn about a prop a component ignores, `node --check` is a no-op on
JSX, and nothing rendered the panel — so the headings were dropped with no error anywhere.

⛔ **THE WORST OF THE FOUR WAS "Remediation velocity could not be measured"** — a statement
that SecVault FAILED TO READ something, which vanished and left a bare grey paragraph reading
as "nothing to report". This codebase's signature bug, produced not by any engine but by a prop
name nobody implemented.

⛔ **A GUARD SHIPPED WITH THE FIX, NOT FOUR EDITED CALL SITES.** Four independent authors
reached for `title`; the component was wrong. `tests/emptyState.test.js` scans every call site
and fails the build on a prop the component does not destructure, so the next `icon=` or
`action=` is a build failure instead of a silent omission. ⛔ It asserts the prop is RENDERED,
not merely destructured — the same defect one layer in.

⛔ **THE TITLE IS NOT A HEADING ELEMENT.** The panel mounts inside cards, inside tabs and
directly under a page's own `<h1>`, so an `<h2>` here would inject an outline entry whose LEVEL
depends on where the panel happens to be used.

⛔ **AND THE GUARD'S FIRST DRAFT FAILED ON CORRECT CODE, TWICE, IN BOTH CLASSIC WAYS.** It read
the component's own comment EXPLAINING why it must not emit an `<h2>` as the thing it forbids
(the `notificationChannels.js` prose trap), and a flat `/(\w+)\s*=/` over a JSX tag read
`statusFilter === 'all'` INSIDE a `message={...}` expression as a prop named `statusFilter`.
Comments are stripped and the prop scan is brace-depth aware; both fixes are themselves pinned,
because a guard that cries wolf gets waived and the check stops happening.

### ⛔ Compliance is a nav GROUP, and the refusal it replaced was retired on schedule (v2.227.0)

`/compliance` (**Scores**) · `/compliance/controls` (**Controls**) · `/compliance/exceptions`
(**Exceptions**).

⛔ **THE CONDITION FOR THIS WAS WRITTEN DOWN BEFORE IT WAS MET, AND THAT IS THE POINT.**
`lib/navRegistry.js` carried a refusal: a Compliance group would have held ONE real
destination and two entries that could not be opened — the framework comparison was a
`?view=` and exceptions were a panel inside a device's assessment — and "a disclosure
containing one real destination and two entries that cannot be opened is a menu that lies
about what the product does". The refusal named the thing that would make it stop applying,
so when all three became routes it was retired **in the same commit that made the third one
real**, rather than being left to rot into a sentence describing a product that no longer
exists. The five stale "PROPOSAL ONLY" entries at the top of this file are what happens
otherwise.

⛔ **THE LANDING PAGE WAS RENAMED "Scores", AND ONLY THE LABEL AND THE h1 MOVED.** A child
sharing its group's own label reads as a duplicate row rather than a destination (the Work
queue shape — group "Work queue" over leaf "Queue" — one level down). The HREF did not move,
so every bookmark, ticket link and already-sent notification still resolves.
`tests/pageTitles.test.js` requires the label and the page's h1 to match byte for byte, which
is what forced both halves into one commit.

⛔ **A SECOND TOP-LEVEL LEAF UNDER `/compliance/...` IS NOT AN OPTION, AND THE NAV MODEL SAID
SO BEFORE A HUMAN DID.** `isActive` matches by PREFIX, so `/compliance` and
`/compliance/controls` as sibling leaves both light up and the sidebar claims you are in two
places at once — `tests/navigation.test.js`'s "exactly one section is active" caught it on the
first run. Controls shipped off-nav for one release for exactly that reason. The fix was never
a flag; it was the shape.

⛔ **`IconClock` FOR EXCEPTIONS IS SEMANTIC.** The defining property of an exception here is
its MANDATORY EXPIRY, evaluated at read time. It is also distinct from every other item glyph,
which is what the icon-rail shape depends on.

⛔ **THE BREADCRUMB IS `PageHeader`'s EXISTING `eyebrow`, NOT A NEW COMPONENT.** It renders
above the h1, so the "exactly one h1 per page" rule is untouched — a breadcrumb built out of
headings would break the document outline it exists to clarify. It earns its place at drawer
width, where the sidebar carrying the same hierarchy is behind a toggle.

### ⛔ A fleet-wide exceptions register (`/compliance/exceptions`, v2.227.0)

`compliance_exceptions` has been complete since v2.163.0 — four states, a mandatory expiry
evaluated at READ time, an owner, a compensating control — and an exception was visible ONLY
on the device it sat on. "Two acceptances have lapsed somewhere on this fleet" was a real,
dated, actionable fact that cost sixteen page loads to discover. The JUDGEMENT is reused
unchanged (`describeExceptions`/`summariseExceptions`), so the fleet page and the device panel
can never disagree about whether an acceptance is live.

⛔ **AN EMPTY REGISTER IS NOT AN ALL-CLEAR AND IS WORDED SO IT CANNOT READ AS ONE.** Zero
exceptions over a fleet with failing checks means nobody has accepted anything — a statement
about the PAPERWORK, not about the firewalls — and the failing count is printed beside it.
⛔ **`ok` is unreachable in that sentence at all**: a live exception is accepted risk, not
resolved risk, which is the same reason an exception may not move the score.

⛔ **COUNTS, NEVER A SECOND PERCENTAGE** — the rule `complianceExceptions.js` already carried,
now also enforced on a page where a "compliance including accepted risk" figure would be an
easy and fatal addition.

⛔ **THE THREE STALE-COVER CASES ARE SURFACED, NOT TIDIED AWAY**: an acceptance over a check
that has started passing (withdraw it), one over a check not evaluated on that firewall at all
(it covers nothing measurable), and one whose expiry cannot be read (falls CLOSED to lapsed so
it can never count as cover, but says the date is unknown rather than inventing one).

⛔ **NO CREATE BUTTON HERE, AND THAT IS A REFUSAL.** An exception may only be recorded against
a check ACTUALLY FAILING on a specific device — otherwise someone could pre-accept a future
failure — so the form stays where that list exists. A fleet-wide button would have to ask for
a firewall first and would then be the device page with extra steps.

### ⛔ A CONTROL HAS NO SINGLE FLEET-WIDE STATUS (`/compliance/controls`, v2.227.0)

`lib/engines/complianceControls.js` (pure) + `complianceControlsData.js` (the four reads).
The check library read on the CHECK axis — "which control is failing on the most firewalls?" —
which no surface in this product could answer, although `audit_findings` has always held it.
Every other compliance view is DEVICE-FIRST: pick a firewall, read its 74 answers.

⛔ **THE UNIT IS THE WHOLE DANGER, AND IT IS THIS FILE'S OWN "TWO UNITS, KEPT APART" RULE ONE
GRAIN DOWN.** `audit_findings` rows are (device, check) PAIRS, so `rule-no-any-any-allow` is
failing on four firewalls and passing on eleven SIMULTANEOUSLY. A headline reading "74 checks:
45 passed, 29 failed" silently picks one answer per check and discards the rest — and the two
units do not even reconcile, because 45+29+6 counts PAIRS while 74 counts CHECKS. So every
figure on this page is a count of FIREWALLS, named as one, and `summariseControls` emits
`failingControls` and `failingPairs` as separate fields. `CONTROL_CLAIM` states the unit and a
test pins it.

⛔ **SEVEN STATES, BECAUSE THE FOUR WAYS OF NOT FAILING SEND AN OPERATOR TO FOUR DIFFERENT
PLACES**: `failing` / `warning` / `not_measured` (applies here, nothing has answered —
CLEARABLE) / `partial` / `clean` / `not_evaluable` (`predicate_type:
'not_evaluable_from_config'` — PERMANENT, nothing on a firewall makes it answerable) /
`not_applicable`. The clearable and the permanent gap are never summed, the same call
`capacityForecast.js` makes between `no_log_coverage` and `bytes_not_summable`.

⛔ **`partial` — "PASSING WHERE MEASURED" — IS THE STATE THIS VIEW EXISTS TO SURFACE.** A
control passing on 3 of 16 applicable firewalls is not a green tick, and in every other
compliance surface it is indistinguishable from one. `clean` therefore requires
`notEvaluated === 0` AND `unreadable === 0`; anything less is `partial`, toned `unmeasured`
and hatched. ⛔ **All four non-failure states carry NO HUE** — a gap in OUR reach is not a
severity of the customer's — and the gap is printed on FAILING rows too ("3 of 8 failing ·
5 never asked"), because the five unasked firewalls are where the next failure comes from.

⛔ **A MEASUREMENT OUTRANKS A DECLARATION**: `fail`/`warning` are tested BEFORE
`not_evaluable_from_config`, the rule v2.226.0's rule-scan guard already follows.
⛔ **A duplicated (device, check) pair collapses to the WORST status**, never the first —
`audit_findings` carries no `UNIQUE(device_id, check_id)`. ⛔ **An unrecognised
`audit_findings.status` is counted as `unreadable` and can never yield `clean`** (that column
has no CHECK constraint). ⛔ **An unreadable applicable count leaves the gap `null`**, which
also blocks `clean`: completeness nobody could prove is not claimed.

⛔ **NO PERCENTAGE ANYWHERE ON THE PAGE.** `scorePct` is the one compliance figure this
product publishes; a per-control "69% compliant" over a different denominator would sit on the
same screen disagreeing with it — what `compliance_exceptions` is barred from creating, for
the same reason. Counts of firewalls, and a state.

⛔ **`gatherControls` THROWS rather than returning an empty library.** `[]` renders in green
as "no control is failing". Only the EXCEPTIONS read fails soft, to `null` and never `0`, and
it classifies rows with `exceptionState()` in JS rather than re-expressing "is this live" as a
second SQL predicate that would drift from the device panel's answer at the 30-day boundary.

⛔ **THE SUMMARY IS COMPUTED BEFORE THE FILTER**, and the two empty states are WORDED apart,
not merely gated apart — `/work`'s rule. ⛔ **An unrecognised filter value matches NOTHING and
is named on screen**, never dropped.

⛔ **IT IS NOT IN THE SIDEBAR, AND THE NAV MODEL DECIDED THAT RATHER THAN TASTE.** A second
top-level leaf under `/compliance/...` makes `isActive` match BOTH entries by prefix, so two
sections light at once — caught by `tests/navigation.test.js` on the first run. It is reached
from the sidebar's Compliance group (it was the `ComplianceTabs` strip until v2.244.14 —
see ONE DESTINATION, ONE NAVIGATION below). **When fleet-wide
Exceptions becomes a route, promote Compliance from a leaf to a group over Dashboard /
Controls / Exceptions in the SAME commit** — the refusal recorded in `lib/navRegistry.js` was
written when four of six candidate children were not routes, and stops applying the moment
three of three are.

### ⛔ Compliance exceptions — accepted risk that CANNOT move the score (v2.163.0)

`compliance_exceptions` + `lib/engines/complianceExceptions.js` + `/api/compliance/[deviceId]/exceptions`.
An operator's recorded decision that a FAILING check is accepted on this device, with a
compensating control, an owner and a mandatory expiry. It exists because 151 checks fail fleet-wide
and there was nowhere to put "yes, and here is why that is mitigated" — without which the score is
un-actionable and people stop opening the page, the same dynamic that got `new_finding` pulled from
Alerts in July.

⛔ **AN EXCEPTION NEVER CHANGES A FINDING'S STATUS, AND THE HEADLINE SCORE IS COMPUTED WITHOUT
IT.** A failing check with an accepted exception is still `fail`: the firewall is still configured
that way, and letting a label somebody typed move a measurement is how a compliance score becomes a
number people MANAGE instead of a fact they ACT on. The UI shows COUNTS beside the score ("12
failing · 3 with a live exception"), deliberately **not a rival percentage** — a second figure
differing from the headline by a set of typed labels is exactly the artefact this rule exists to
prevent. A repo scan over the five files where the arithmetic lives pins it.

⛔ **GATED ON `OPERATE`, AND ONLY SAFE THERE BECAUSE OF THE RULE ABOVE.** `operate` already means
"acknowledge findings/alerts/diffs", and an exception is the same act one table over; segmentation
and application intent set the same precedent. ⛔ **If anyone ever makes an exception move a score,
this gate must be revisited in the SAME commit** — the authority that would justify escalating is
"can make the compliance number go up".

⛔ **KEYED ON `(device_id, check_slug)`, NEVER ON `audit_findings.id`** — findings are
DELETE+reinserted every run. And `check_slug` is `audit_checks.check_id` (the TEXT slug), while
`audit_findings.check_id` is a UUID FK to `audit_checks.id`: **two columns named `check_id`, two
tables, two types.** Every query routes through `audit_checks`, and a test pins the wrong forms
negatively.

⛔ **`expires_at` IS MANDATORY and expiry is evaluated at READ time** — no cron job, and a lapsed
row stops counting the moment it lapses. FOUR states, never two: `accepted` / `expiring` (30 days,
chosen because the scheduled report is monthly so a shorter window could open and close between two
reviews) / `expired` (DANGER tint — a positive actionable fact, not grey and not blank) /
`revoked` (history). A fifth, HUELESS state covers an unreadable expiry, which falls CLOSED to
expired and says why.

⛔ **`accepted_by` COMES FROM THE SESSION, NEVER THE BODY**, and an exception may only be recorded
against a check that is ACTUALLY FAILING on that device — otherwise someone could pre-accept a
future failure.

### ⛔ `warning` vs `na` — whose limitation is it? (changed 2026-08-25)

Both mean "not a pass and not a fail", but they answer different questions and only one belongs
in the score's denominator:

- **`warning` = a fact about THIS DEVICE.** We collected a config and asked a real question of it,
  and the answer came back indeterminate. That uncertainty is genuinely the device's (or the
  curated check definition's), so it counts against the score. Sources: a predicate resolving
  `unknown` against a config we DID collect, and an invalid/missing `pass_when`.
- **`na` = a fact about SECVAULT.** The question cannot be asked of this device at all — nothing
  the operator could change on the firewall would make it answerable. It is dropped from the
  denominator. Sources: no usable config at all, `ruleset_property` with no ruleset collected,
  — since 2026-08-25 — **`predicate_type: 'not_evaluable_from_config'`**, and — since
  **v2.226.0** — **no COMPLETED RULE ANALYSIS RUN behind a check that reads
  `rule_analysis_results`**.

⛔ **THE LAST ONE WAS NINE FREE PASSES, AND THE GUARD THAT PRECEDED IT NAMED THE BUG AND FIXED
ONLY HALF OF IT.** 8 `rule_scan` checks plus `rule-no-external-to-internal-access` decide from
`rule_analysis_results`, where ZERO ROWS has two causes — the pass ran and found nothing, or the
pass never ran. The 2026-09-09 guard wrote that sentence out and then tested only the O(n²) SIZE
CAP, so the WHOLE-RUN case stayed open at every ruleset size and a firewall whose ruleset was
collected but never analysed scored **pass** on all nine. **8 of the 9 are `vendor: null`**, i.e.
they apply to every firewall of every vendor, and only **10** vendor-null checks are gradeable at
all — so a never-analysed Sangfor (0 gradeable vendor checks) could not score below 80%. The same
shape as v2.94.0's OKF(F2) at 100/100, in the engine that writes the audit PDF.
⛔ **THE SIGNAL CANNOT BE `rule_analysis_results` ITSELF** — its zero-row state IS the ambiguity.
It is `device_risk_history`, one row per completed run, which is the signal `lib/deviceContext.js`
already uses to decide whether a device's posture figures were measured. One definition, not a
second opinion. ⛔ THREE states: ran / never / unreadable, and an unreadable one is `na` with its
OWN sentence ("could not determine", a SecVault fault) rather than the actionable one ("run an
analysis"). An omitted argument is `na`, never a pass. ⛔ The guard applies to the **ZERO case
only** — a present finding is a MEASUREMENT and still `fail`s, whatever the run state says — and
it sits AFTER the curated-data branch, so an empty `finding_types` list stays visible as a
`warning` on a fleet that has never been analysed.

`not_evaluable_from_config` used to land on `evaluatePredicate()`'s `default: return 'unknown'`
and so became a `warning`. That was the wrong bucket. These checks are declared unanswerable BY
CONSTRUCTION — either the fact is inherently per-rule and the predicate engine only supports one
fixed dot-path (`fortinet-ips-internet-facing-policies`), or it needs telemetry a static config
snapshot never contains (`fortinet-unused-interfaces-shutdown`). Scoring a device down for a
question SecVault cannot pose is the same error as `hit_count`'s old `DEFAULT 0`: **our inability
to measure, recorded as a negative fact about the device.** Measured live on the 16-device fleet:
43 of 61 warnings were this, and moving them to `na` took the fleet from 46% to 51%, every device
up 3-7 points. No check changed status from pass to fail or vice versa — only the denominator.

The findings are still WRITTEN and still shown, with their `reason` — `na` suppresses them from
the score, never from the operator, who still needs to know these are manual-verification items.

---

## Network Topology & Path Analysis (`/topology`, added 2026-08-02)

Two layers, built in this order — read `lib/engines/objectResolver.js` before `lib/engines/topology.js`,
the second reuses the first UNCHANGED as its per-hop evaluator:

1. **Per-device Access Path Query** (`/devices/[id]/analysis?tab=access-path`, shipped first) —
   `lib/engines/objectResolver.js`'s `queryAccessPath()` resolves a device's `firewall_rules`
   address/service fields (almost always OBJECT NAMES) down to real IP ranges/ports via
   `network_objects`, recursively expanding group membership, and walks enabled rules in
   `sequence_number` order. Tri-state throughout (`'match'|'no-match'|'unresolved'`) — an
   unresolved object (FQDN address, unmatched name) is never coerced to a non-match. The first rule
   not definitively excluded decides, including one whose match involved an unresolved object
   (flagged `hasCaveat:true`, not skipped past). No rule decides → `verdict:'unspecified'`, **never
   `'deny'`** — no default/implicit-policy data exists anywhere in this codebase, for any vendor.
   Single-device, config-only — has no idea what any other firewall does.
   ⛔ **AN UN-EXPANDED GROUP IS `unresolved`, NOT AN EMPTY ONE (v2.226.0).** The group branch had
   THREE exits and flagged none, so a definitive exclusion was built from an object nobody read:
   a true CYCLE (correct to skip — its members were already accumulated on the first visit, and
   the in-code comment justified the branch for that case alone), `MAX_GROUP_DEPTH` (members exist
   and were never expanded), and a `members` list that was never enumerated. The last two now
   report `unresolvedNames`. ⛔ **AND SO DOES AN EMPTY ARRAY, BECAUSE THE DISTINCTION IS DESTROYED
   UPSTREAM**: all six parsers build a group row with an array either way, so `[]` arrives meaning
   both "enumerated empty" and "never read", and the safe side is the one `exposure.js` names
   ("under-reporting exposure is the more dangerous error"). Recovering the real answer needs a
   change in the six PARSERS — live-verified vendor code, so its own piece of work, tracked in
   `.ai-codex/roadmap.md`. ⛔ This is the resolver `topology.js`, `exposure.js`,
   `applicationView.js` and `applicationRetire.js` all reuse UNCHANGED, so a wrong tri-state here
   is wrong in four engines at once — and the identical fix had already been made one file over in
   `ruleConsolidation`'s `dimensionOverlap` ("a zero-range non-wildcard extent is `unknown`, NOT
   `no`") and was never applied here.

2. **Fleet-wide multi-hop Path Query** (`/topology?view=query`, the default view) —
   `lib/engines/topology.js` adds ONE orchestration layer on top: infers which devices are adjacent
   (two DIFFERENT devices' interfaces whose `device_interfaces.ip_address` ranges overlap share a
   link), applies NAT translation between hops, and crosses devices via longest-prefix-match routing
   against `device_routes`. At each hop it calls `objectResolver.queryAccessPath()` unmodified — this
   file never re-implements or duplicates rule evaluation, only decides which device is next. Stops
   on a `deny`, a dead-end route, the fleet boundary (egress subnet not shared with any known
   device), or a defensive 25-hop cap (guards a routing loop between misconfigured devices) — each
   case returns an explanatory `note`, never silently upgrading an unresolved/trailing path to a
   confident verdict.
3. **Fleet Map** (`/topology?view=map`, added 2026-08-02) — `buildFleetTopologyGraph()` (same file)
   dedupes that same adjacency computation into one visual diagram: every active device as a node
   (hand-rolled inline SVG, circular layout — no diagramming library in this codebase), every
   inferred link as a line. Every active device appears as a node EVEN with zero
   `device_interfaces` rows (dashed/muted, `hasInterfaceData:false`) — the map stays honest about
   fleet coverage gaps instead of silently omitting uncollected devices. **Click-through** (added
   2026-08-03): a node with `hasInterfaceData:true` is wrapped in a plain SVG `<a>` to
   `/topology?view=query&srcIp=<ip>` — no client JS, the IP is that device's first interface
   (sorted by name) whose address parses cleanly, editable before submitting. **VPN-tunnel-peer
   edges** (added 2026-08-03): a SECOND, independent edge type (`type:'vpn'`, dashed) alongside the
   original shared-subnet edges (`type:'subnet'`, solid) — `buildVpnEdges()` matches each device's
   already-collected `vpn_ipsec_tunnels.peer` (the `getVpnTunnels()` adapter capability — ⛔ whose
   answer is **TRI-STATE since v2.225.3**: an ARRAY is a measurement (`[]` = genuinely no tunnels up,
   and `storeVpnTunnels()` clears the rows), `null`/`undefined` is NOT MEASURED and the DELETE is
   SKIPPED, any other shape THROWS. It was `Array.isArray(tunnels) ? tunnels : []`, so every
   unreadable answer became a WIPE — all **five** implementations (both Fortinet transports are separate
   files, and `fortinet/ssh.js` — the one carrying tunnels on the live fleet — was the one a
   hardcoded four-file test missed) degraded a parse failure to an empty list, and
   `undefined` is what a method returns when it falls off its own end, so one unexpected vendor shape
   deleted a firewall's whole tunnel set and `buildVpnEdges()` below then drew it with no tunnels at
   all. Keeping the rows lets `vpnTunnelHealth.classifyFreshness()` report the snapshot `stale` and
   collapse every status to `unmeasured`, which is what ALREADY happened when the pull THREW — the
   inconsistency between a parse failure and a transport failure was the defect. ⛔ Fortinet also
   refused its own PARTIAL VDOM result, which is the rule this file already states for `getRules()`
   ("collect every VDOM or fail") in a second method that rule never looked at — scheduled
   independently of the rule-version-pull job — see Feed Sources/Engine Worker) against every OTHER
   device's own interface IPs. Exists because several Fortinet branches use UNNUMBERED IPsec tunnel
   interfaces (`ip: 0.0.0.0`, confirmed live) — invisible to the subnet-overlap mechanism even
   though the devices are genuinely connected. Only `status:'up'` tunnels with a resolvable,
   non-`0.0.0.0` peer draw an edge. **Visual-only** — deliberately NOT fed into
   `simulateMultiHopPath()`'s own adjacency graph (Layer 2 above); a peer gateway IP alone doesn't
   say what's routable through that tunnel.

**Collection (vendor scope — deliberately incomplete, not a bug)**: three new OPTIONAL
adapter methods (`getInterfaces()`/`getRoutingTable()`/`getNatRules()`, see `lib/adapters/interface.js`),
implemented by `paloalto` on **both SSH and API transport** (API transport added 2026-08-03,
live-verified against ITC-SLY — its `getNatRules()` reuses `sshParser.parseNatPolicyOutput()`
directly since the API's NAT response is byte-identical in format to the SSH transport's plain
text) and `fortinet`'s **SSH transport only** — Fortinet's API transport and the other 4 vendors
are not yet wired (no live device to verify real command output against, for any of them, per
this file's own "verify against live responses before writing any parser" rule — add later
following the identical adapter-method pattern once a live device exists). Fortinet's
`getNatRules()` (added 2026-08-02, live-verified against TSR-TL) derives NAT
from `show firewall policy`/`vip`/`ippool` — FortiOS has no separate ordered NAT rulebase like Palo
Alto, NAT is a per-policy `set nat enable` flag plus VIP objects referenced from `dstaddr`.
Destination NAT via a VIP resolves cleanly (VIPs bind to a real physical interface). Source NAT
resolves to the egress interface's own IP only when the policy's `dstintf` names a real interface —
**every policy on the live device uses an SD-WAN virtual interface (`"virtual-wan-link"`) instead**,
which has no IP of its own, so that case reports the translation as unresolved rather than guessing
which physical WAN link the traffic actually egresses through. A device pair not covered by either
vendor's collection simply won't chain together in the adjacency graph — the query still returns a
result, just possibly ending earlier ("path continues beyond SecVault's managed fleet") than the real
network actually does. Collection runs inline inside the existing `rule-version-pull` job
(`CONFIG_PULL_INTERVAL_HOURS`, no new cron job, no new env var) — routing/interface data is
structural, slow-changing, not live session state.

Three new live-snapshot tables (`device_interfaces`/`device_routes`/`nat_rules`, DELETE+reinsert per
pull, same lifecycle as `network_objects`) — `nat_rules`' `original_*`/`translated_*` columns use the
EXACT SAME shape as `firewall_rules.src_addresses` (JSONB array of literal IPs or object names),
deliberately, so `objectResolver.js`'s address resolver works unchanged against NAT rows too.

**Not admin-gated** (`POST /api/devices/[id]/access-path`, `POST /api/topology/path-query`) — both
are pure read-only computations over already-collected data with no persistence. See the RBAC
section below for why a non-mutating POST is treated like a GET here.

---

## Device Lifecycle & Health (`/lifecycle`, added 2026-08-03)

Four facts SecVault could not previously answer, all collected from the management API/CLI it
already talks to. Optional adapter methods `getLicenses()`/`getHaStatus()`/`getDiskUsage()` plus a
`contentVersions` field on `getVersion()`. **Palo Alto: all four, both transports. Fortinet
(added 2026-08-04): licences + content versions over SSH** — via `diagnose autoupdate versions`,
`diagnose test update info` (its **System contracts** block is the only CLI source of the
SPRT/HDWR/ENHN/COMP support entitlements) and `get system fortiguard`. ⛔ An earlier note here said
Fortinet had no licence surface; that was wrong, and came from probing only `get system status` —
one command returning nothing does not prove a vendor lacks the data. ⛔ A second correction,
2026-09-15: this file also said **Fortinet HA was deferred**, and that was wrong too —
`lib/adapters/fortinet/ssh.js` implements `getHaStatus()` and all 5 live Fortinets carry
`device_ha_status` rows. Only **Fortinet disk** is genuinely still deferred. That is twice the
same sentence has under-stated a vendor's real coverage; a report that reads it and hardcodes a
vendor matrix inherits the error, so `lib/reports/fleetLifecycle.js` derives capability from the
ADAPTER REGISTRY (`typeof adapter.getX === 'function'`, nothing connected, nothing called) rather
than from prose here.

⛔ **Licence expiry is FOUR states, not three.** Besides a real date, perpetual (`expires_raw`
= `'Never'`) and unknown, `deviceHealth.licenseStatus()` returns **`not_licensed`** for FortiOS's
`'n/a'` — live, **44 of 305 entitlement rows**, every one on a Fortinet. It is an entitlement the
device does not hold, not one whose date failed to parse, and it must never enter a renewal table:
doing so would manufacture 44 renewals that do not exist. Tables: `device_licenses`, `device_ha_status`, `device_disk_usage`,
`device_content_versions` — all latest-snapshot, all detailed in `.ai-codex/schema.md`.

- **Licences / support expiry** — the fleet renewal-planning view. ⛔ `expires_at` is TRI-STATE
  with `expires_raw`: a NULL date means *perpetual* when raw is `'Never'` and *unknown* otherwise;
  never collapse those, because treating an unparsed expiry as "fine" is how a contract lapses.
- **HA state** — including peer identity, config-sync state, and PAN-OS's own Version Compatibility
  block. `version_compat_ok` is tri-state (NULL = the device reported no block; never default it to
  true). A `User requested` suspension is NOT a fault and is deliberately excluded from
  `last_nonfunctional_reason`.
- **Disk** — from `show system disk-space`, NOT SNMP, so it carries none of `snmp_metric_snapshots`'
  `lowConfidence` caveat. Sizes stay as the device's own `df -h` strings; only the percentage is
  numeric.
- **Content/signature versions** — extracted from the `show system info` response `getVersion()`
  already fetches. **No additional device command is issued.**

Derived status (`expiring`/`stale`/`degraded`/...) is computed at READ time by the pure
`lib/engines/deviceHealth.js`, never stored — the raw facts are what's persisted, and staleness is a
function of those plus the current time. Wiring these into `/alerts` and outbound notifications is a
deliberate follow-up, not an oversight.

**Command syntax was verified per-command against live devices and there is NO general rule** —
licences need the nested form while `show interface all` needs the value form, and each was
rejected live in the other shape. See `connectors.md` entry 11 before touching any of it.

### ⛔ A whole-config READ FAILURE must never be stored as a mass deletion (v2.226.0)

`detectAndStoreDiff` diffed the two newest `device_configs` rows with **no test of whether the
NEWER one is usable**, and `diffConfigs` treats a truncated or partially-parsed tree as a
legitimate config — so every section absent from a short snapshot came out as `removed`.
**Measured on production:** TSR_EKM, 2026-08-06 10:26 — `0 added, 142 removed` across six
unrelated top-level sections (ssl_vpn 65, fortiguard 45, snmp 12, log_syslogd 10, ntp 8,
autoupdate 2) — then `142 added, 0 removed` with an identical breakdown **54 minutes later**.
Nothing changed on the device. The operator was shown "somebody wiped the SSL-VPN, FortiGuard,
SNMP, NTP and syslog configuration of this firewall", and the false change also drove a CVE
re-match, an `auto` backup row and the `config_diff` outbound alert.

⛔ **THE LESSON HAD ALREADY BEEN LEARNED AND APPLIED TO ONE SUBTREE.**
`preserveSystemInfoOnReadFailure` and `cleanupSystemInfoReadFailureDiffs` cover `system_info` and
nothing else; `isSystemInfoPath` cannot touch any of those 142 rows.

⛔ **THE THRESHOLD IS DERIVED, NOT PICKED.** Across the whole retained history on the reference
fleet — **259 consecutive snapshot pairs, 16 firewalls, both vendors — ZERO pairs lose a top-level
section** (`max_sections_lost` is 0 for every device; Palo Alto carries 7–8 top-level keys,
Fortinet 12–13, and the sets are stable). So ONE wholly-vanished section is already outside
everything this fleet has ever done, and the guard needs no magic number beyond "any".

⛔ **IT SUPPRESSES THE DIFF AND NEVER DELETES THE SNAPSHOT** — the short row is still evidence
that a collection returned something at time T, and retention's protections still apply to it.
⛔ **AND THE SUPPRESSION IS REPORTED, NEVER SILENT**: `{suppressed, suppressedReason,
lostSections}`, pushed into `collectAndStore`'s `result.errors`. A guard that quietly swallowed
diffs would be indistinguishable from a device that stopped changing — this file's own
failed-read-as-a-fact rule aimed at its own fix. The reason NAMES the sections and says
truncation-or-scope, never "deleted".
⛔ **The asymmetry is the whole argument:** a SUPPRESSED diff is recovered by the next pull against
a good snapshot; a FABRICATED one has already fired an alert and cannot be unsent. Same call
`reportSchedule.js` makes about a late vs a duplicated report.
⛔ **The upstream cause is UNCONFIRMED and is deliberately not named.** Truncation is likeliest
(Fortinet's `looksLikeConfig` is `/^\s*config\s+\S+/im`, so ONE `config <word>` line anywhere
passes), but a VDOM-scoped pull or an access-profile change gives the same shape, and the source
snapshots are long past `CONFIG_RETENTION_DAYS`. The guard is keyed on the SHAPE of the result,
which holds whichever cause it was.

### Baseline config drift

`device_configs.is_baseline` (partial unique index — one baseline per device is a DB guarantee, so
setting a new one must CLEAR the old one first) marks an operator-designated known-good snapshot.
Drift is "latest vs baseline", which is a genuinely different question from `config_diffs`' "latest
vs previous pull" — a consecutive-pull comparison target may itself already be drifted. Both drift
and arbitrary version-A-vs-B comparison reuse `configDiff.js`'s already-pure
`diffConfigs`/`classifyDiff` **unchanged**; only the caller was ever hardwired. Computed on read, no
new table and no new cron job.

### Config-snapshot retention (`lib/engines/configRetention.js`, added 2026-08-25)

`device_configs` stores one full snapshot per device per pull whether or not anything changed —
measured at 449 MB of a 529 MB database (85%), ~9.5 MB/day, ~3.4 GB/year, with no retention of any
kind. The daily `[config-retention]` engine job bounds it. Safe to run because the CHANGE record
does not live here: `config_diffs` is append-only with its own stored JSONB payload and **no
reference to any `device_configs` row** (verified empirically — the only FK on/into
`device_configs`/`config_backups` is their own `device_id -> devices(id)`), and `config_backups`
holds a full copy at each *detected* change. Retention only removes the long tail of
near-identical snapshots.

⛔ **Four protections, none optional, each expressed TWICE (classify query + DELETE predicate):**
1. `is_baseline = true` is NEVER deleted at any age — it is the drift comparison target, and a
   silently-lost baseline reads as "no drift", the most dangerous wrong answer available here.
2. The NEWEST row per device is NEVER deleted at any age. A device that stopped being collected two
   years ago must still show its last known config; "retention deleted the only copy" is strictly
   worse than a large database.
3. A minimum COUNT per device survives regardless of age (`MIN_KEEP_CONFIGS`=10 /
   `MIN_KEEP_BACKUPS`=5) — **not env vars**, because they are safety floors, not tuning knobs.
   Precisely: they are the DEFAULTS for an in-process caller option, clamped to >= 1, and
   `services/engine-worker.js` passes only the two day counts, so nothing configurable can reach
   them. An in-process caller *can* lower this one to 1 — at which point protection 2 (never the
   newest row) is what still holds, which is why the clamp floor is 1 and not 0.
   ⚠️ This is the structurally weakest of the four: unlike 1, 2 and 4 it rests on a single clause
   inside the DELETE rather than being doubled within that statement. It degrades gracefully
   (losing it falls back to protection 2), but do not add a third caller to it casually.
4. `config_backups` rows whose `label` is not `'auto'` (`'manual'`/`'pre-change'`) are NEVER
   deleted — operator intent outranks a size budget.

`CONFIG_BACKUP_RETENTION_DAYS` (365) is deliberately far longer than `CONFIG_RETENTION_DAYS` (60):
every `config_backups` row is a distinct moment of real change at ~1.5% of the volume. Do not
"simplify" the two windows into one. `runConfigRetention()` NEVER THROWS (per-table errors are
returned in its summary) and is idempotent. Its log line reports what was KEPT and by which
protection alongside what was deleted, so an operator can tell retention from data loss.

Note a `DELETE` only frees space for REUSE (which bounds growth — the actual goal); it does not
shrink the file on disk. A one-time `VACUUM FULL`/`pg_repack` is needed to return space to the OS
and is deliberately NOT in the job (ACCESS EXCLUSIVE lock).

⛔ **The root cause is upstream and is NOT fixed by this job**: only 106 real changes produced
1,730 snapshots, 508 of which are byte-identical to their immediate predecessor (~161 MB of pure
duplicates). Deduping belongs in `collectAndStore` at WRITE time, not in a retention job — a
stored row is also evidence that a collection succeeded at time T, so skipping the write changes
that meaning and needs its own decision.

## Phase 8 — Syslog Ingestion (IN PROGRESS, started 2026-09-08)

Replaces ManageEngine Firewall Analyzer, which was removed after a failed service-pack
upgrade left it unrecoverable. FWA had been the fleet's syslog collector on the SAME host as
SecVault (192.168.7.69), taking **~1,083 datagrams/sec sustained (~93M events/day)** from 27
devices. Its 335 GB raw-log archive was preserved out of the install tree before uninstall.

Two reasons this belongs in SecVault rather than being left to LogVault, which also ingests
syslog: (1) CLAUDE.md's CVE priority tree already has `log_hit=true` as decision rule 2, and
that input has never had a data source; (2) `firewall_rules.hit_count` is NULL — genuinely
unmeasurable — for every vendor/transport whose API cannot report hits (Fortinet SSH, Sangfor,
Palo Alto SSH). Log evidence supplies both. **Neither is something a general log analyser can
do, because it does not know the rulebase, the CVE exposure or the compliance posture.** The
log storage itself is not the point; the fusion is.

**Retention decision (drives the schema), REVISED 2026-09-08 with live measurements:** raw
searchable events **30 days**, rolled up into per-rule / per-device / per-hour aggregates kept
indefinitely. Anything older than the raw window is answered from aggregates. Time-partitioned
tables, dropped by partition.

30 days was reachable only after the row itself got smaller. Measured on the live fleet, in
the same partition, either side of the `SYSLOG_RAW_MESSAGE=security` deploy:

| | before | after |
|---|---|---|
| rows keeping `message` | 100% | 11% |
| heap bytes/row | ~1,000 | **~311** |
| index bytes/row | ~75 | **~57** |

⛔ **RE-MEASURED 2026-11-15 AND BOTH COLUMNS WERE OFF: ~311 heap + ~57 index = ~368 bytes/row, not
415.** Taken exactly against real event counts (`pg_total_relation_size` / the day's
`syslog_rollup_hourly` sum) on five complete busy partitions, which agree to within 1%: 367.1,
367.9, 368.0, 369.4, 367.3. The index half was the worse estimate (75 → 57, 24% out). ⛔ **AND THE
ERROR WAS INVISIBLE BECAUSE IT CANCELLED ANOTHER ONE**: the fleet rate was recorded 10% LOW
(810/sec against a measured 903) while this was 13% HIGH, so the product — which is what every
capacity figure uses — came out 27.0 GiB/day against a true 26.7, **1.2% apart**.
`tests/sizingConsistency.test.js` was green throughout and correctly so: it checks that the derived
figure matches its inputs, and the table WAS self-consistent. A consistency check cannot catch two
inputs that are both wrong in a way that multiplies out — only measuring each separately does.

⛔ **A partition average mixes both eras and is NOT the steady-state figure.** The
`syslog_events_20260908` partition reads ~941 heap bytes/row, which is neither the old nor the
new number — it holds pre-change and post-change rows. Sizing off it over-states the footprint
by ~2.7x. Measure a window that starts after the deploy, or read the per-hour breakdown.

⛔ **RE-MEASURED 2026-11-14 OVER 14 DAYS AND ALL 24 HOURS, AND THE OLD PROJECTION IS SUPERSEDED.**
The fleet runs **810 events/sec, 70.0M events/day** (`syslog_rollup_hourly`), which at 415 bytes a
row is **~27 GiB/day and ~810 GiB for the 30-day window**, plus the compressed archive at a
**measured ~5.5 GiB/day** (`E:\SecVaultArchive`, 211.32 GB in 46 files).

⛔ **THE FIGURES THIS REPLACED WERE AN EXTRAPOLATION FROM A PARTIAL DAY, AND ITS OWN WARNING SAID SO
FOR TWO MONTHS WITHOUT ANYONE RE-MEASURING**: "~74M events/day … ~31 GB/day, ~920 GB … archive at
~8.4 GB/day", taken on 2026-09-16 when the collector had run for eight days. The events/day guess
was good (74M against 70.0M measured, 6% high); **the archive rate was 54% high**, and
`docs/SIZING-AND-BACKUP.md` had derived FIVE figures from it. ⛔ **A warning that a number is
provisional does not expire on its own** — it has to be someone's job to go back, which is why the
replacement above carries its measurement date and window in the sentence rather than beside it.

⛔ **AND THE TWO DOCUMENTS DISAGREED WITH EACH OTHER AND WITH THEMSELVES.** This paragraph said 74M
events/day while `SIZING-AND-BACKUP.md` said 55.2M two lines above a raw cost of ~31 GB/day — and
31 GiB/day at 415 bytes IS 80.2M events/day, so that document contradicted itself on one screen and
could have been caught with no new measurement at all. Full before/after table and the direction of
each error are in that file; the archive errors were over-cautious (nobody was under-provisioned),
the fleet rate was understated, which is the direction that matters.

⛔ **AND THE REFERENCE DEPLOYMENT HOLDS 52 DAYS OF RAW SYSLOG, NOT 30 (measured 2026-11-15).**
`syslog_events` has **52 daily partitions, 2026-09-25 to 2026-11-15, totalling 1,232 GiB**, so
`SYSLOG_RETENTION_DAYS` is set well above the code default of 30 in that box's own `.env.local` —
the same trap `SYSLOG_ARCHIVE_RETENTION_DAYS` already carries (default 60, box runs 45). The
arithmetic closes exactly, which is how we know nothing else is happening:
`1,232 raw + 8.0 rollups + 0.75 record = 1,241 GB`, the measured database size. ⛔ **So the 30-day
window every sizing figure in this file is computed over has NEVER been observed here** — read it as
the figure for the setting, not as a measurement of this fleet. ⛔ **At the box's real settings the
footprint is ~1.45 TiB, so `docs/SIZING-AND-BACKUP.md`'s "Provision 1.5 TB" is too tight for how
this installation is actually configured** (it is correct for the 30-day default, at ~1.03 TiB).
⛔ **The permanent rollups are now 8.0 GiB, ×4.2 since 2026-09-16** — they never expire, so they are
the one component that grows without bound and the one worth re-measuring on a schedule.

⛔ **This only fits because PostgreSQL lives on `E:`.** The data directory is
`E:PostgreSQLdata` (2 TB volume, 1,629 GB free at time of writing) and the archive is
`E:SecVaultArchive`. `C:` has ~159 GB free and could not hold even a third of the raw window.
A future rebuild that accepts the PostgreSQL installer default (`C:Program FilesPostgreSQLdata`)
silently gets a fifth of the capacity this retention assumes, and fills the SYSTEM volume doing
it. Check the data directory before changing `SYSLOG_RETENTION_DAYS` upward.

### Landed so far — the pure parsers only

⛔ **AND AN EIGHTH, `sonicwall` (v2.235.0), ON THE SAME TERMS** — `lib/syslog/sonicos.js` +
`sonicosCatalogue.js` + `parseSonicwall`, absent from all six managed-vendor registries, built from
Elastic's 220-line anonymised corpus. ⛔ **ITS SYNTAX IS UNUSUALLY WELL SETTLED**: our compound
address splitter and Elastic's independent implementation agree on **1,724 address facets across
220 events with zero mismatches**. ⛔ **TWO FINDINGS THAT MATTER BEYOND THIS VENDOR.** First,
SonicOS puts **real, small, plausible byte counts on connection-OPEN events** — 52/64, TCP SYN
sizes — so unlike Sophos's session-start zeros there is NO sentinel to notice, and the same socket
is counted THREE times across three message ids; a naive sum over-reports by **+4.8%, and not by a
constant**. Bytes are read on `m=537` only. Second, `fw_action=` is **`NA` on 37 of 45 Connection
Closed and 31 of 42 Connection Opened events**, so reading the enforcement field and stopping leaves
every SonicWall connection with a null action and `log_hit` could never fire for the vendor — the
message id supplies the verdict, exactly as Fortinet's `close` does. ⛔ **SEGMENTATION IS NOT
SUPPORTED HERE AND MUST NOT BE CLAIMED**: three zone vocabularies disagree on the same line, and
which matches the appliance's own `show zone` cannot be settled from a corpus. Full detail:
`.ai-codex/connectors.md` section 15.

⛔ **AND A SEVENTH VENDOR'S SYSLOG LANDED WITHOUT AN ADAPTER (v2.234.0): `juniper`.**
`lib/syslog/junos.js` + `parseJuniper`. **It is deliberately absent from `VENDOR_META`, `ADAPTERS`,
`VENDOR_CPES`, `VENDOR_PARSERS`, `auditChecksSeed.js` and `osBranch.js`** — a parser-only landing,
exactly the state the Sophos parser shipped in at v2.231.0, two releases ahead of its adapter.
⛔ **`tests/vendorRegistryParity.test.js` CANNOT SEE THIS**, because it iterates `VENDOR_META`; the
asymmetry is pinned by its own test instead of being left to be rediscovered.
⛔ **THE EVIDENCE IS A THIRD-PARTY ANONYMISED CORPUS, NOT A LIVE APPLIANCE** (Elastic's SRX
integration fixtures — 105 lines, 43 MSGIDs, 145 structured-data keys), which is the one place this
vendor differs from every other parser in this repo. It is far above documentation and it is not a
live capture, so where the corpus could not settle a question the answer is null and the gap is
named. A live SRX remains the thing to verify against before an adapter is written.
⛔ **THE TRAP THAT MATTERS MOST: RT_FLOW CARRIES NO `action` FIELD AT ALL** (0 of 24 lines), so the
MSGID is the only source of the verdict for this vendor's busiest family — a parser reading the
field and stopping leaves every traffic row null, and `log_hit` (decision rule 2, ABOVE CVSS 9.0)
could never fire for Juniper. Full trap table in `.ai-codex/connectors.md` section 14.
⛔ **BRIEF-FORMAT JUNOS IS CLAIMED AND NAMED, NEVER SILENTLY DROPPED.** `structured-data` is not the
Junos default, and RFC 3164 has five whitespace fields after the PRI exactly as RFC 5424 does — so
the 5424 header regex SUCCEEDS on a brief line and reports `hostname=19`. The guard runs first and
returns a field-free row saying which command to run.
⛔ **ADDING IT MADE A DEAD FALLBACK REACHABLE, AND THAT IS THE DURABLE LESSON.**
`DeviceForm` resolves `VENDOR_META[vendor] || VENDOR_META.forcepoint`, harmless for the product's
whole life only because every slug `detectVendor` could return also existed in `VENDOR_META`. With a
syslog-only vendor, "Add to inventory" on a detected Juniper rendered the **Forcepoint form with the
SRX's address prefilled**, nothing on screen saying so. Fixed at the LINK
(`DiscoveredDeviceActions.js` drops an unmanageable vendor and says why); the `DeviceForm` residual
is named by a test. **Adding a vendor to ONE registry is a change to every surface that assumed the
registries agreed.**

`lib/syslog/syslogParser.js` (RFC 3164/5424 frames) and `lib/syslog/vendorParsers.js` (Fortinet
key=value, Palo Alto positional CSV). Both pure, both unit-tested, neither wired to anything yet.

⛔ **Every vendor field mapping was read off REAL CAPTURED LOGS** from the preserved archive, not
from documentation, per this file's own "documentation lies" rule. The captured lines are the
test fixtures.

⛔ **At 93M events/day a wrong DEFAULT is not a rounding error, it is a fabricated dataset.**
Every parser field is nullable and stays null when the log did not carry it — no defaulting a
missing timestamp to "now", an unknown vendor to "generic", or an absent severity to info. This
is the same Critical Rule as `hit_count`; syslog is simply where it is easiest to get wrong and
hardest to notice.

### The collector (`services/collector.js`, built 2026-09-08)

NSSM service `SecVault-Collector`. UDP + TCP listeners (`SYSLOG_UDP_PORT`/`SYSLOG_TCP_PORT`,
both 514 by default and configurable so it can be exercised on 1514 first).

⛔ **Durable spool BEFORE the database**, per this file's own Reliability Rules. The cycle is
datagram → in-memory buffer → (every `SYSLOG_FLUSH_MS`) written and **fsync'd** to a `.tmp`
file, atomically renamed to `.ready`, parsed, batch-INSERTed, and **only then deleted**. Any
`.ready` files found at startup are replayed first. A crash between write and insert therefore
costs a duplicate replay, never a lost event — for firewall logs, storing evidence twice beats
losing it once.

⛔ **Overflow is COUNTED, never hidden.** If the buffer hits `SYSLOG_MAX_BUFFER` the collector
increments `dropped` and writes it to `syslog_ingest_stats`. A collector that silently loses
datagrams under load is indistinguishable from a quiet network — the same
failed-read-as-a-fact rule as `hit_count`, applied to ingest.

⛔ **An unmatched sender stores `device_id NULL` and is still stored.** A firewall SecVault does
not manage still produces evidence; dropping it would make the fleet look quieter than it is.
The IP→device map is refreshed every 5 minutes and a failed refresh KEEPS the previous map
rather than blanking it, so a DB blip cannot orphan every event.

### ⛔ A REJECTED CHUNK RE-INSERTED THE WHOLE SPOOL FILE ~900 TIMES (v2.228.16)

`insertEvents()` reported only an AGGREGATE `{stored, failedChunks}` with no record of WHICH
500-row chunks landed, so `processSpoolFile()` could do nothing but keep the WHOLE file and
re-insert every chunk next cycle — **including the ones that had already committed**. Quarantine
needs BOTH `MIN_SPOOL_ATTEMPTS` (5) AND `SPOOL_RETRY_MS` (30 min), which at a 2s flush is ~900
retries; the PK is `(received_at, id)` with `id BIGSERIAL`, so nothing dedupes them. The
time-based budget correctly fixed a ten-second stranding bug and multiplied this by ~180x.

⛔ **AND THE ARCHIVE AMPLIFIED IDENTICALLY, WHICH IS THE HALF THAT COSTS MOST.**
`archive.appendRecords()` runs BEFORE the insert, so each retry appended another full gzip member
of the same lines. At `SYSLOG_RAW_MESSAGE=security` that archive is the ONLY copy of the raw line
for ~89% of the fleet's traffic — the duplication lands in the one store that cannot be rebuilt.

⛔ **SHRINKING THE FILE DOES NOT FIX THE ARCHIVE, AND THE COMMON CASE IS WHY.** The ordinary
failure is the database being briefly away, where EVERY chunk fails and the surviving set IS the
whole file: nothing shrinks, and the ~900 appends would have continued. So a record carries an
`archived` marker once it is safely in a member, and a replay appends only what is not yet there.
⛔ **The marker is written ONLY after a successful append**, so the failure direction is a
duplicate (harmless) and never a gap (permanent).

⛔ **AN UNATTRIBUTABLE FAILURE KEEPS THE WHOLE FILE.** If the insert cannot say which records
failed, replaying all of them is the only safe answer: the amplification is a COST, dropping a
record the database never accepted is a LOSS. It degrades toward the old behaviour, never toward a
smaller file. ⛔ The rewrite is write-then-rename, so a throw leaves the original intact and
complete; and `rewrite` is false when the bytes would not change, so a stranded file costs no
write per cycle.

⛔ **THE DECISION MOVED INTO `lib/syslog/spoolFile.js` SO IT COULD BE EXERCISED.**
`services/collector.js` binds sockets at module load — `tests/moduleLoad.test.js` lists it
parse-only — so every durability guard left inside it can only be asserted against its SOURCE
TEXT, and this repo has twice watched that shape of assertion pass over an inverted guard. The
spool file is the one place where a wrong decision destroys evidence held nowhere else.

### ⛔ NOTHING EVER CHECKED THAT A LISTENER BOUND, AND `reuseAddr` MADE THE CHECK IMPOSSIBLE (v2.228.16)

`sock.bind`/`server.listen` reported failure only through an `'error'` handler that logged and
returned; `main()` never inspected the outcome and printed `collector ready.` regardless. A
process that bound NOTHING stayed alive looking healthy — and the only liveness signal in the
product, `max(recorded_at) FROM syslog_ingest_stats`, is written by `doFlush()` ONLY when there IS
a batch. **A deaf collector and a quiet fleet produced byte-identical evidence**, which is exactly
the pair `lib/syslog/collectorConfig.js`'s own header names: *"'we are listening and receiving
nothing' and 'we are not listening where they are sending' look identical from the inside"*. That
guard was built for the CONFIG half and had no counterpart for the BIND half.

⛔ **`reuseAddr: true` IS GONE, AND THE ROADMAP'S "UNCONFIRMED WINDOWS SUSPICION" WAS NEITHER
UNCONFIRMED NOR WINDOWS-ONLY.** Measured 2026-11-15 with two real processes on an unused port:

| | second process binds? | datagrams it receives |
|---|---|---|
| Windows 11 / Node 24 | **yes** | **0 of 10** (the FIRST holder kept them) |
| Linux / Node 22 | **yes** | **10 of 10** (it TOOK them; libuv maps `reuseAddr` to `SO_REUSEPORT`) |

Either way the bind SUCCEEDS and the datagrams silently go elsewhere, so **a bind check over a
`reuseAddr` socket certifies a collector that is deaf.** 514 is LogVault's collector port on the
shared staging box, so this is a live configuration. Without the flag the same probe returns
`EADDRINUSE` on both platforms. ⛔ **Removing it costs nothing, also measured**: close and
immediately rebind the same port succeeds on both (UDP has no TIME_WAIT), so a deploy is
unaffected. ⛔ **It does NOT stop somebody else hijacking our port** — a third party setting
`SO_REUSEADDR` can still bind on top of us, and from inside this process that is indistinguishable
from a quiet network. What changed is that WE can no longer be the silent second binder.

⛔ **FOUR STATES, AND `unknown` IS NOT `deaf`.** A bind reporting neither success nor failure
within its timeout is UNKNOWN: calling it deaf sends an operator to restart a service that may be
working, and calling it listening is the failed-read-as-a-fact bug inside the signal built to
prevent it. `deaf` requires that EVERY listener be a confirmed failure — **or that there be no
configured port at all**, since `parsePortList` can reject every entry and an empty set satisfies
"did everything bind?" vacuously.

⛔ **A BIND FAILURE AND A RUNTIME FAULT NEED OPPOSITE HANDLING, and getting that wrong would have
caused the outage this detects.** A socket emits `'error'` for both. A failed bind must release
the port or the retry can never take it; a fault on a LIVE listener must only be logged, exactly
as before. Closing there would answer one bad packet by going deaf. `bindTracker().failed()`
RETURNS that decision so it can be tested — its first draft was a bare `settleOnce()` whose
missing-latch mutation stayed GREEN, because a native promise already ignores a second resolve.

⛔ **A LOG LINE IS NOT A HEALTH SIGNAL**, so the verdict is recorded in `syslog_listener_state` and
read by `lib/serverHealth.js`. The ingest panel's empty-window banner used to say *"Check that
SecVault-Collector is running"* — the wrong first step for the worst cause, because a deaf
collector **is** running.

⛔ **IT RETRIES RATHER THAN EXITING.** The usual cause is a port held by something transient, so
the recoverable outcome is to keep trying; exiting so NSSM restarts the process would crash-loop
at the service throttle and write a health row per attempt. The timer stops itself once nothing is
pending, so a healthy collector pays nothing.

⛔ **`spool_backlog` IS NULLABLE NOW, WITH THE DEFAULT DROPPED.** It was `INTEGER NOT NULL DEFAULT
0`, so an unreadable spool directory was recorded as a CONFIRMED EMPTY QUEUE while the whole retry
mechanism was dead. `max()` skips NULLs, so one readable flush still reports a real number, and
`getIngestHealth` returns `backlogUnknownFlushes` beside it — without that count a reader cannot
tell a measured backlog from a mostly-guessed one.

### Storage (see `.ai-codex/schema.md` for the columns)

| table | lifetime | why |
|---|---|---|
| `syslog_events` | ~30 days, DAILY PARTITIONS | raw forensics |
| `syslog_rollup_hourly` | permanent | low-cardinality traffic/severity counts |
| `syslog_rule_hits_hourly` | permanent | per-rule usage evidence (Phase 8b input) |
| `syslog_ingest_stats` | permanent | received/parsed/stored/**dropped** per flush |

⛔ **Raw events are aged out by DROPPING A PARTITION, never by DELETE.** At ~93M rows/day a
DELETE would generate more WAL and vacuum work than the ingest itself and would not return the
space. `dropOldPartitions()` only ever drops names matching `^syslog_events_\d{8}$`.

⛔ The rollups use **`UNIQUE NULLS NOT DISTINCT`** (PostgreSQL 15+) so their grouping keys can
stay honestly nullable. Without it NULLs compare unequal and every flush inserts a duplicate
"unknown vendor" row instead of incrementing one — and the usual workaround, sentinel strings
like `'unknown'`, is precisely the fabricated-value pattern this file bans.

### Phase 8b — BUILT (this section was stale until 2026-09-09)

Rule-hit correlation to `firewall_rules` is DONE (`lib/engines/ruleHitCorrelation.js`, consumed
by `ruleAnalysis.js`), the rollup population job runs in the collector, and the dashboard Traffic
tab is live. Measured on the fleet: 8,803 rows in `syslog_rule_hits_hourly` across all 15 devices,
and `firewall_rules.hit_count` genuinely tri-state at 164 unmeasured / 466 measured-zero / 1,086
with hits — which is what makes the 185 `unused` findings evidence-backed rather than assumed.

⛔ This section previously said none of that was built, a full phase after it shipped. A stale
"not built yet" is worse than none: it sends a session off to rebuild something that works. If
you finish a phase, correct the sentence that says you have not. Forward-looking work now lives
in `.ai-codex/roadmap.md`, which exists so this file does not have to track it.

Both installer scripts now handle `SecVault-Collector`: `Install-SecVault.ps1` registers it
(NSSM, auto-start, depends on PostgreSQL), creates the spool directory from its `-SpoolDir`
parameter, and opens inbound firewall rules for every port in `-SyslogPorts`.
`Update-SecVault.ps1` stops it with the others and restarts it after the build.

⛔ **Inbound firewall rules are not optional.** Without them the collector binds, reports itself
healthy, and receives nothing — Windows drops the datagrams before they reach the socket, with
no error anywhere. Same failure shape as binding the wrong port: every health signal green, and
the system deaf.

⛔ **`-SpoolDir` must not default to a data volume that may not exist.** The env example briefly
hardcoded `E:\SecVaultSpool`, which is right for the reference deployment and wrong for any
machine without an E: drive. It now defaults under the install root and the installer creates it.

---

## Log-evidence window (`lib/engines/evidenceWindow.js`, v2.198.0)

How far back rule-usage evidence reaches. **ONE definition**, resolved at run time, shared by
`ruleAnalysis.js`, `ruleHitCorrelation.js`, `ruleChangeRequestReport.js`, `ruleHygiene.js`,
`coverageRegisterData.js`, `segmentationData.js` and `applicationViewData.js`.

**Any change to MIN, MAX or the margin must be documented here before the code changes** — the
same rule the security-score weights and the priority tree carry, and for the same reason: these
bounds decide whether a rule-deletion recommendation exists at all.

⛔ **IT WAS FOUR HARDCODED 30s, AND `coverageRegisterData.js` HAD ALREADY WRITTEN DOWN WHY THAT
WAS DANGEROUS** — "the register must agree with the pages it indexes: a register that graded
usage over a different window from /analysis would report a gap the rule-hygiene page does not
show, or hide one it does." It then named the three other files holding their own copy and
relied on all four being edited together, which is a hope, not an invariant.

⛔ **A WIDER WINDOW CAN DELETE THE EVIDENCE, AND THAT IS THE WHOLE REASON THIS IS ADAPTIVE
RATHER THAN A BIGGER LITERAL.** `ruleHitCorrelation.js` gates coverage on
`sufficientHistory = historyHours >= windowHours`, and `unused` requires a MEASURED zero, which
requires `covered`. Running the real gate against the live fleet's 41.1 days of
`syslog_rollup_hourly` (2026-10-19): **15 of 15 devices covered at 30, 39 and 41 days — 0 of 15
at 90.** A 30 → 90 bump reads as "more evidence" and silently produces none: all 185 `unused`
findings disappear, the rule-cleanup loop empties, nothing errors.

So the window is `clamp(floor(availableDays) - 1, 30, 90)`:
- ⛔ **FLOORED AT 30, which is the no-regression guarantee** — exactly the literal every consumer
  used before, so the resolved window can never be narrower than the behaviour it replaced. Below
  30 days of history the window stays 30 and `sufficientHistory` correctly reports false, which is
  what already happened.
- ⛔ **CAPPED AT 90** — beyond a quarter, "this rule is unused" rests on traffic patterns too old
  to act on, and the rollups are permanent so the window would otherwise grow for ever.
- ⛔ **ONE DAY INSIDE the available history**, because the gate compares exact inclusive
  hour-bucket counts and a window equal to the history passes by a single bucket.
- ⛔ **AN UNREADABLE HISTORY FALLS BACK TO THE FLOOR, NEVER THE CAP.** The cap is the fallback
  that empties the rule-cleanup loop on precisely the runs whose read failed — a failed read
  recorded as a confident answer, this codebase's signature bug aimed at its own evidence.
- ⛔ **KEYED ON THE YOUNGEST LOG SOURCE.** Not because `sufficientHistory` is per-device — it is
  deliberately fleet-wide, from the GLOBAL first bucket — but because the per-device test is
  `ratio >= 0.9`, and that 10% budget exists to absorb collector restarts and network blips
  (this fleet's own deploys produce exactly those). Spending it on a device's late onboarding
  leaves nothing for a real outage. Costs 2 days today (39 rather than 41), measured.
- ⛔ **Onboarding a new firewall returns the fleet to the 30-day floor** until that device has 31
  days of its own history. Stated rather than hidden; never worse than the old literal.

⛔ **RESOLVED INSIDE THE FUNCTIONS THAT ALREADY HOLD A `pool`**, never threaded from call sites.
`app/(dashboard)/devices/[id]/rules/page.js` passes no window at all and was previously taking
`clampDays`' default of 30 — correct while everything used 30, a silent disagreement the moment
the other surfaces became adaptive. It now picks up the resolved value untouched, and a future
caller cannot reintroduce the split by omitting the argument. An EXPLICIT window still wins
everywhere (`?days=`, a test pinning a number), and `resolveWindowDays`' pure `[7, 400]` clamp
is unchanged — only the no-request default moved.

⛔ **It costs ONE extra fleet-wide aggregate per pass** (~50 ms warm, ~330 ms cold against a
50 MB / 158,890-row table), and that claim is only true because it is **CACHED PER POOL** with a
60-second TTL. It first shipped resolving inside `loadOptionsFromSettings`, which
`runAnalysisForDevice` calls PER DEVICE — so the nightly pass issued one aggregate per firewall
and four interactive pages each gained one per load. ⛔ The correctness half mattered more than
the cost: each device resolved independently, so two firewalls in one pass could get different
windows if `floor(availableDays)` ticked mid-run, and that number is written into the STORED
finding text. ⛔ The cache is keyed on the POOL OBJECT, which is what keeps it safe in tests —
production holds one singleton pool, every test builds a fresh stub and therefore always queries;
a time-keyed cache would have made query-count assertions depend on how fast the suite runs.
`tests/coverageRegisterData.test.js` counts the statement rather than waiving it.

⛔ **AN UNMEASURABLE HISTORY WARNS.** `reason` is returned and nothing in the product renders it,
so "we measured 30 days" and "the read failed" print the same number on every page, PDF and CSV.
If that query ever breaks the feature silently reverts to the floor for ever — a guard that cannot
fire — so it logs once per cache fill. ⛔ An explicit `now` BYPASSES the cache and is threaded into
the read; it was previously ignored while the caller handed its own pinned clock to
`getDeviceLogCoverage`, and with one day of margin a caller pinning `now` a few days back resolved
a window WIDER than its own clock could justify, making `sufficientHistory` false fleet-wide.

## VPN Traffic Attribution (`/vpn?vtab=traffic`, added 2026-09-10, v2.101.0)

Joins `vpn_sessions.assigned_ip` against the `syslog_talker_hourly` rollup to say what a NAMED VPN
user actually did. Read-time, no table, no cron job. Detail in `.ai-codex/lib.md`; the rules:

⛔ **IP REUSE IS THE WHOLE PROBLEM.** An hour is attributed ONLY if it falls entirely inside exactly
one session's tenure on that address. Partial hour, overlap, or an hour no known session held are
each UNATTRIBUTED with their own reason and counts. Measured live: **two-thirds of pool-address
traffic (3,023 buckets / 550,722 events) belongs to no retained session** — "most recent holder wins"
would have filed one employee's activity under another's name.

⛔ **Coverage is clipped PER GATEWAY, never fleet-wide.** A fleet-wide bound lets a device added later
claim weeks its sessions could not be enumerated in, so an hour reads unambiguous while an invisible
second session held the address. Filters are applied AFTER attribution, so narrowing can never make
an ambiguous address look clean. Both pinned by tests.

⛔ **`syslog_events` IS REFUSED and a test enforces it** — no `src_ip` index, 27 GB/day partitions,
~1,000 inserts/sec. Adding an index is not the answer: at 28M rows/day the write cost lands on the
collector. Per-user destinations/applications are therefore NOT POSSIBLE (no `src_ip` in
`syslog_app_hourly`/`syslog_blocked_dst_hourly` grain) and are not approximated. Closing that gap
needs a rollup schema change, not a query change.

⛔ **`src_user` (PAN User-ID) is populated and is a genuinely better source for some questions** —
cheaper, independent, no IP-reuse hazard — but it measures a DIFFERENT fact (all traffic under that
identity, including on-LAN). Deliberately not shown beside session-derived numbers, because
presenting both invites conflation. Revisit as its own view, not as a column here.

## VPN Detections (`/vpn?vtab=detections`, added 2026-09-10, v2.100.0)

Six named detections over `syslog_vpn_auth_hourly`, computed at READ time — no table, no cron job,
no env var. Full detail in `.ai-codex/lib.md`; the rules that must not drift:

⛔ **A THIN BASELINE IS NOT A CLEAN BASELINE.** Each detection reports
`measured` / `insufficient_baseline` / `no_data` with the baseline it needed and the baseline that
exists. Two of the six are gated today (history is ~1 day; new-country needs 7, off-hours 14) and
render as a HATCHED, HUELESS panel — never a green all-clear. "We have never seen this user" and
"this user has never done this" are separate code paths, because rendering them the same way is this
file's own failed-read-as-a-fact bug in detection form.

⛔ **An unjudgeable observation is COUNTED, never dropped** (`unverifiable[]` + an always-exact
`unverifiableTotal`). Dropping it makes a coverage gap look like a clean result.

⛔ **A device that logs failures but not successes is excluded from every success-dependent
detection, and the cost is accepted.** The fleet's strongest brute-force candidate (Panama, ≥57
attempts, breadth 1) is reported UNVERIFIABLE rather than asserted, because only success-blind
devices saw it. Asserting it would mean concluding "everyone fails here" from a reporting gap.

⛔ **`country_change` IS NOT IMPOSSIBLE TRAVEL.** No city and no lat/lon exists anywhere in this
codebase (`syslog_events` carries `src_country` only), so there is no distance/velocity model to
build and none may be implied. Do not rename it, and do not invent coordinates for a country.

⛔ **Thailand stays unflagged because of the SUCCESS GATE, not a country allowlist** — Thai NAT
gateways do reach spray-shaped username counts but also have successes. Never add a geographic
allowlist; it breaks the moment an attacker uses a local host.

⛔ **`credential_spray` reuses `vpnAuthStats.findUsernameSprayers()` UNCHANGED.** Two files deciding
"is this a sprayer" independently would eventually disagree.

## VPN Session History (`vpn_sessions`, added 2026-09-10, v2.99.0)

Every VPN poll already returned username, `assigned_ip`, `login_time` and `client` for each connected
user — measured live, **187 of 187 rows populated** — and `storeVpnSessions()` DELETE+reinserted
`vpn_active_sessions` on every poll, so all of it was DISCARDED every `VPN_POLL_INTERVAL_MINUTES`.
Only a bare count survived, in `vpn_session_snapshots`. Every question an operator actually asks about
VPN — who was connected, when, for how long, from where — was unanswerable not because SecVault could
not see it, but because it threw it away.

`vpn_active_sessions` keeps its meaning UNCHANGED: exactly who is connected RIGHT NOW. `vpn_sessions`
is the history beside it, written in the SAME transaction.

⛔ **The natural key is `(device_id, username, login_time)`, not a per-poll row.** `login_time` is the
DEVICE'S OWN report of when the session began, so it is stable across polls: the same triple seen in
ten consecutive polls is ONE session upserted ten times, not ten rows. That is ~180 rows/day instead
of ~8,640, and it is what makes a year of history affordable.

⛔ **A FAILED poll must never end anything.** End-detection runs only after `getVpnSessionSummary()`
has already resolved, inside the same `try` — a throw jumps to the per-device catch and cannot reach
it. Otherwise one unreachable firewall would fabricate a mass disconnection of every user on it. The
placement is load-bearing and pinned by two tests (a source-property test, plus a repo scan asserting
`SET ended_at =` against `vpn_sessions` appears in exactly one file).

⛔ **`ended_at = last_seen_at`, never `now()`**, and `ended_at IS NULL` means STILL CONNECTED AS OF
`last_seen_at` — never "ended at an unknown time". A session listed again by a successful poll has
`ended_at` cleared unconditionally: it never really ended, our sampling did.

⛔ **Upsert uses `COALESCE(EXCLUDED.x, vpn_sessions.x)`, not bare `EXCLUDED.x`** — a field the device
omits on one poll must not erase one it reported earlier.

⛔ **DURATION IS A LOWER BOUND WITH A KNOWN ERROR BAR, and every consumer is told so.** The START is
exact (the device reported it); the END is only known to within one poll interval. Rows carry
`duration_is_lower_bound: true` and `duration_precision_seconds` (the interval in force when that row
was written, or NULL when it was unknown — an unknown error bar reads as unknown). True duration lies
in `[duration_seconds, duration_seconds + duration_precision_seconds]`. **A session shorter than the
poll interval may never be observed at all** — this is a SAMPLE of connections, not a complete
register, and no UI may report "total connected time" without saying so.

⛔ **A negative duration is not a number and not a zero.** It becomes `duration_seconds: null` with
reason `clock_mismatch` — it is proof the device's clock/zone disagrees with the server's, not a
measurement.

⛔ **The device's OWN epoch wins over parsing its display string.** PAN-OS reports BOTH on every
session — `"login-time":"Sep.10 09:03:53"` and `"login-time-utc":"1789005833"` — and
`resolveLoginTime()` prefers the epoch (verified live: that value is `2026-09-10T02:03:53Z`, exactly
the displayed time at +07). Inferring a year and a zone that the source already stated verbatim is
the same mistake as recording a failed read as a fact, in a quieter register; the epoch is also the
only thing that stops a firewall in a different timezone from the host skewing a duration.

⛔ **The string fallback still exists and still matters** — no other vendor supplies an epoch today.
When it is used: the live format is `Sep.09 01:31:51` — no year, no timezone. The year is inferred
as the most recent one in which that month/day/time is not in the future (a session cannot start in
the future), stable across a New Year boundary so the key never splits one session in two. The zone
assumed is the SERVER'S local zone — the same assumption the fixed-HH:MM cron jobs already make.
Anything missing, empty or unparseable is **counted, never guessed**: the job logs
`N not sessionizable (no usable login_time — connected, but absent from history)`. Live today that
count is **0 of 187**.

⛔ **This is a PALO ALTO history today.** Only Palo Alto's `getVpnSessionSummary()` returns a
per-session array; Fortinet returns a count with no per-user detail and the other four vendors have no
VPN capability wired. Nothing in the engine assumes otherwise — but a UI must not present it as
fleet-wide VPN history.

## Work Queue (`/work`, Phase 3, v2.115.0)

ONE ranked list of outstanding work, gathered from **THIRTEEN** sources at READ time (the tenth,
`application`, landed with the application view in v2.124.0; the eleventh, `coverage`, with the
blind-spot register in v2.188.0; the twelfth, `os_lifecycle`, with the OS branch feed in v2.229.0).
⛔ **This said TEN for forty versions, was corrected to ELEVEN in v2.228.5, was stale again ONE
RELEASE LATER at v2.229.0, and the correction then WROTE DOWN what to do about a thirteenth** —
which v2.236.0 added (`monitoring_only`) and which is why this sentence now says THIRTEEN. The
prose only kept up because `tests/workQueue.test.js` pins the list of source keys and FAILED THE
BUILD on the new one; a number in prose cannot be made to agree with an array by resolving to be
careful. Count them in `gatherWorkQueue`'s own `Promise.all`, and if a fourteenth is ever added,
this is the sentence.
Count them in `gatherWorkQueue`'s own `Promise.all`, which is the only place that cannot drift.
`lib/engines/workQueue.js` is pure (banding + ranking, no pool);
`lib/engines/workQueueData.js` holds the gathers. No table, no cron job — a stored queue goes stale
against the data it indexes, and people WORK a stale to-do list.

⛔ **AN ITEM IS A DECISION, NOT A FINDING.** 1,132 rule-analysis findings exist on this fleet. They
appear as ONE item per firewall, with the count travelling alongside, linking to the tab where that
work is done. A list whose length grows with the fleet rather than with the outstanding work is a
database dump, not a queue.

⛔ **URGENCY IS A CLAIM ABOUT EVIDENCE.** Each item carries `evidence: measured | reported |
unmeasured`, and that field — not the source's opinion — decides the band. **`unmeasured` can NEVER
reach `act_now`**, and an unrecognised/missing value fails CLOSED to `verify`. This is the
`log_hit` lesson applied structurally: a queue where everything is urgent has no prioritisation left.

⛔ **THE THIRD BAND IS THE POINT.** `verify` ("Needs a human") holds what SecVault cannot measure —
the 44 licences whose expiry string will not parse, the firewall that cannot be collected from. It is
a VISIBLE, COUNTED, HUELESS band, never a collapsed footer and never the tail of `scheduled`. A
firewall nothing can be collected from contributes no CVEs, no failing checks and no rule findings,
which makes it look like the healthiest device on the fleet everywhere else in this product.

⛔ **AND `rule_cleanup` WAS GRADING ITS BEST INPUT RATHER THAN ITS OWN CLAIM (fixed v2.244.2).**
It reported `evidence: 'measured'` unconditionally, so a STALE-RULESET item sat in `scheduled` —
which this engine defines as real, CONFIRMED, not urgent — while its own two other fields said the
opposite on the same screen: `action` "a change request raised now cannot be verified", `done`
"nothing here can be confirmed until a rules pull succeeds". The item's claim is "these N rules exist
on this firewall and should be removed", and on a stale ruleset the SUBJECT of that claim is unread.
It is now `unmeasured` → `verify`, which is exactly what its own `action` asks for: restore
collection, then re-run. ⛔ **`urgency` is UNCHANGED at `soon`**, so the item still cannot reach
`act_now` under either grade — the band moved between two bands `notification_dispatch` already
ignores, so no `work_act_now` row is resolved or re-raised. ⛔ **The `key` is byte-identical in both
branches and a test pins that**, because a changed `natural_key` would make reconcile clear the old
alert as RESOLVED and raise the next as fresh. ⛔ **The FRESH branch was deliberately NOT demoted**:
`shadow`/`redundant` consult no traffic but ARE a real computation over a rulebase SecVault actually
read, so fresh shadow-only stays `measured` — pinned from that end too, so the fix cannot drift into
"no hit counts means unmeasured".
⛔ **ITS STALE SENTENCE ALSO CLAIMED CURRENCY FOR EVIDENCE IT DID NOT HAVE.** "The hit counts are
current; the rulebase they were matched against is not" was unconditional, and only `unused` rests
on a MEASURED zero hit count — `shadow` and `redundant` are derived from rule ordering and overlap,
from no traffic at all. Live on this fleet: **TSR-TL has 2 shadowed rules and 0 unused ones**, so the
sentence asserted hit-count currency about a set with no hit counts in it. The `why` field one line
below had ALREADY been made conditional for exactly this reason, with the reason written out; this
was the same sentence pattern, missed. The `unused === 0` branch is not silence — the honest
statement there is stronger: nothing in the item rests on current data.

⛔ **A SHORT QUEUE MUST NEVER READ AS A CLEAN ONE.** Two separate mechanisms, both pinned by tests:
1. Every source is isolated; a throw reports `{ok:false, error}` and is banner'd. It must never
   contribute zero items silently — the page would look best when least trustworthy. (Caught
   `rule_cleanup` on the first live run: the ack join must route through `firewall_rules`, because
   `rule_analysis_results.rule_id` is a UUID FK while `finding_acknowledgements.rule_id_vendor` is
   the vendor's own text id.)
2. `PER_SOURCE_CAP` (50) discloses `shown of total` when it bites. A truncated list looks COMPLETE,
   which is the more insidious failure — the operator works to the bottom and believes they are
   finished. Live: compliance returned 50 of 74.
   `buildWorkQueueAnswer` refuses `tone:'ok'` while ANY of failed / truncated / verify is non-zero.

⛔ **Deliberately excluded**: compliance `warning`/`na`, and CVEs banded `scheduled`/`monitor`.
Neither is confirmed work a person can action, and padding the queue with items whose first step is
"find out whether this is even a problem" is how a queue stops being used.

⛔ Every item states **how SecVault will independently observe that it is done** — a re-assessed
version, a re-collected ruleset, a re-evaluated check. There is no "mark as done" (the unreviewed
config diff is the one exception, where acknowledgement IS the action). Same rule as the rule-cleanup
loop: listing the work is what the competition does; confirming it happened is what they cannot.

### ⛔ OWNERSHIP IS A DECISION, NOT A MEASUREMENT (v2.244.15, roadmap 89e)

`work_item_state` + `lib/engines/workOwnership.js` (pure) + `workOwnershipData.js` +
`lib/workItemAck.js` (ZERO imports, so a client bundle loads the same policy) +
`PUT /api/work/ownership` + `POST /api/work/acknowledge`, both **`operate`**.

⛔ **THIS RETIRED A RECORDED REFUSAL, WHICH IS THE MOMENT TO BE STRICTEST.** This file and
`tests/workQueueFilter.test.js` both used to fail the build on an owner/due-date/comment control,
because none was persisted and a control backed by component state forgets what was typed on the
screen used to decide what to do next. The refusal was right; what changed is the FACTS, not the
standard. So **`status` and `comment` are still refused on the unchanged reasoning**, and the test
now asserts the absent CONTROL *and* the absent COLUMN — adding either column fails the build and
forces the UI decision to be revisited rather than going stale.

⛔ **THREE PROPERTIES, AND EVERY ONE OF THEM WAS A THING THAT COULD NOT HAPPEN BEFORE:**

1. **It never moves a BAND.** An overdue due date does NOT promote into `act_now`, and a park does
   not demote out of it. `act_now` is a claim about EVIDENCE; a date somebody typed is evidence
   about a plan. Promoting on it would put the whole backlog in `act_now` the moment a few dates
   slipped — the "a queue where everything is urgent has no prioritisation left" failure this file
   already records from the rejected `log_hit` definition. `applyOwnership` adds exactly one key
   and a test compares every other field before and after, byte for byte.
2. **A park never REMOVES an item.** It sorts the row down and dims it. That is all. The page's own
   all-clear is gated on the queue being EMPTY, so a park that shortened the list would walk the
   product's strongest claim into being false.
3. ⛔ **THE DISPATCHER STRUCTURALLY CANNOT SEE IT.** `notification_dispatch_log.natural_key` for
   `work_act_now` is literally `'work:'` + the item's own key, so a key absent from
   `gatherWorkQueue()`'s output makes the reconcile step read it as RESOLVED — clearing a live
   security alert and re-raising it on wake. **Somebody parking a task would silently resolve a
   security alert.** The layer is therefore applied by `app/(dashboard)/work/page.js`, never inside
   `workQueueData.js`, and `tests/workOwnership.test.js` asserts that from BOTH ends (the gather
   must not import it; the page must).

⛔ **`sortByOwnership` TAKES THE BAND AS ITS PRIMARY SORT KEY, AND THE FIRST DRAFT DID NOT.**
Without it the comparator sorted globally by ownership tier, so a **parked `act_now` item sank
below an overdue `verify` one** — an operator could push measured, live exposure below work
SecVault had explicitly said it could not measure. `rankItems` having already ordered by band is
not enough, because this sort is free to reorder across that order. Its own test caught it on the
first run.

⛔ **BULK ACKNOWLEDGE IS `config_diff` AND NOTHING ELSE.** The external review asked for it across
the queue; granting that literally would let an operator tick away a live `patch_now` CVE with
nothing having changed on the firewall. ⛔ `rule_cleanup` is refused **although
`finding_acknowledgements` exists**: the item is an AGGREGATE ("clean up 31 rules"), so one tick
would acknowledge 31 findings from a control that names one, and its own `done` promises a
RE-COLLECTED RULESET. ⛔ An unsupported type in the selection refuses the WHOLE request (400) — a
partial success reported as a success is how an operator comes to believe a CVE was signed off.
⛔ The control is rendered DISABLED with the reason and the reason is also TEXT on screen, never
only a `title`. ⛔ **ONE acknowledger** (`lib/engines/configDiffAck.js`), shared with
`app/api/devices/[id]/diffs/[diffId]`, whose inline UPDATE it replaced.

⛔ **`owner` IS TEXT, NOT AN FK.** An FK cannot name an LDAP or Entra account — the
`user_device_scopes` defect this file already records, where it meant a directory account "could
not have been restricted even deliberately". A directory-authenticated install is the common case
here. The cost is named: nothing validates an owner exists, and deleting a user does not clear
their assignments.

⛔ **A FAILED STATE READ IS `null`, NEVER AN EMPTY MAP, AND IT WITHHOLDS THE CONTROLS.** An empty
Map means nobody has assigned anything; null means we do not know, and rendering it as the former
would be a failed read presented as a fact. A bulk assign made over state nobody can see would
silently overwrite somebody else's, with no undo — so selection and the form both disappear and the
board says so. The QUEUE is unaffected either way.

⛔ **A PARK WITHOUT A REASON IS REFUSED TWICE** (a CHECK and `normalisePatch`) — six months on, an
item parked for no recorded reason is one nobody dares un-park, so the queue rots quietly. The
CHECK puts the NULL test FIRST because **a CHECK is SATISFIED by NULL**, the `array_length('{}',1)`
trap one table over. The 90-day ceiling is API-side only: Postgres requires an IMMUTABLE expression
and `CURRENT_DATE` is not one.

⛔ **`due_on`/`snooze_until` ARE READ ONLY THROUGH `complianceTrend.js`'s EXPORTED `isoDay()`** —
this file's own rule that a third reader of a DATE column reuses one of the two existing ones.

⛔ **ROOT-CAUSE GROUPING SHIPPED IN v2.244.16, AND THE MIGRATION IT WAS DEFERRED FOR WAS A
MIGRATION OF NOTHING.** Splitting it was still right — the key really is both the ownership
key and `work_act_now`'s dispatch dedup key — but measured on production first:
`notification_dispatch_log` holds ZERO rows for EVERY alert type and `work_item_state` zero,
because outbound alerting is unconfigured. There were no keys to migrate.

### ⛔ GROUPING MAY NOT MOVE A BAND EITHER, AND THE PARTITION IS HOW (v2.244.16, roadmap 89e)

`lib/engines/workGrouping.js` (pure) + `mapCapped` in `workQueueData.js`.

⛔ **ONLY THE TWO LICENCE SOURCES GROUP, AND THAT IS MEASURED RATHER THAN CHOSEN.** The live
queue held 72 items; five types LOOKED fragmented and two were. `rule_cleanup` is
one-per-firewall by this file's own decision ("one item per firewall, linking to the tab
where that work is done") — a ruleset is cleaned up ON that firewall, so the work does not
merge. `compliance` is already grouped by CHECK. `coverage_gap` carries DIFFERENT FIRST
STEPS behind one type (stale analysis vs missing collection) and is already keyed apart for
exactly that reason; a merged item could only carry a vague action line, which is how a
queue stops being used. **Result: 72 → 60 items, `act_now` 16 → 8.**

⛔ **ITEMS GROUP ONLY WITHIN A SHARED `(urgency, evidence)`.** Those are the two fields
`bandFor()` reads, so grouping CANNOT move anything between bands — the same property the
ownership half holds, reached from the other direction. Both naive alternatives are worse:
the WEAKEST evidence across a mixed set demotes eight measured-urgent items into `verify`,
hiding real work behind a presentation change; the STRONGEST promotes a guess into
`act_now`. Severity may differ and is taken at its WORST, because severity only ranks
WITHIN a band.

⛔ **THE GROUP KEY IS STABLE ACROSS MEMBERSHIP CHANGES** and carries the partition, so an
ownership row and an outbound alert both persist while the condition does, and two bands'
groups cannot collide on one key and resolve each other.

⛔ **CAP BEFORE GROUP.** `withCap` decides truncation against a COUNT of DEVICE rows;
grouping first would compare a two-item list with a sixteen-device count and the banner
would read "showing 2 of 16" over a complete queue. A group built from a capped set says
**"at least"**.

⛔ **THE THREE REFUSALS ARE EXPORTED DATA (`GROUPING_REFUSED`), NOT COMMENTS, AND THE TEST
FORCED THAT** — it strips comments before scanning, so it could not see reasons living in
prose, and it was right not to. A comment cannot be checked.

### ⛔ THE SHELL FLUSHES BEFORE THE DATA (v2.244.16, roadmap 89c)

`components/ui/PendingRegion.js` + a synchronous page component wrapping an async child in
`<Suspense>`, on `/work`, `/devices`, `/compliance` and `/analysis`.

⛔ **AN `async` PAGE COMPONENT CANNOT FLUSH ANYTHING**, so no amount of Suspense inside one
helps. Each page component is now synchronous and renders its header immediately.
⛔ **MEASURED, NOT ASSUMED** — probed with a 4s delay in the data region: the `<h1>` at
**54ms**, the data at **4,123ms**. v2.244.10 is why: its sibling feature shipped a
server-component implementation that read as correct, passed its own guard, and measured as
a complete no-op.
⛔ **TWO OF 89c's THREE ASKS WERE UNAVAILABLE RATHER THAN UNBUILT.** A row skeleton is
already a recorded refusal (`loading.js`: "a fake table of grey bars implies a shape the
answer may not have"), and "stream counts ahead of rows" is arithmetically impossible —
`summarise()` computes the band totals over the WHOLE list the rows come from.
⛔ **`/work` HAS EXACTLY ONE SUSPENSE BOUNDARY, NEVER ONE PER SOURCE.** A first paint over
11 of 13 sources would render "Nothing is outstanding across any engine" over an incomplete
read — the filter-becoming-an-all-clear bug reached through streaming. A test pins the count.
⛔ **A FALLBACK HEADER CARRIES THE PAGE NAME AND NOTHING ELSE**, because a name is known
before the first query runs and is not a claim about the answer. The first draft carried
invented subtitles that would also have changed when the real ones arrived.

Segmentation is computed by the PAGE and passed in, not gathered inside `workQueueData.js` — it loads
the whole fleet's rules with traffic evidence and is by far the most expensive source; hiding that
cost behind the gather list would misrepresent what the page does.

⛔ The `application` source (v2.124.0) carries the SAME cost and resolves it differently, because
it must also work when no caller has pre-computed anything: it accepts an already-computed
`opts.applications` exactly as segmentation does, and otherwise puts a single COUNT on
`application_flows` in front of the whole-fleet load — nothing declared, no load. ⛔ That probe
FAILS OPEN: an unreadable count falls THROUGH to the evaluation, because "we could not read the
count" is not "nothing is declared", and that substitution would switch a whole source off in
silence.

## Application Intent — Phase 2 (v2.129.0)

Two inversions of the declared-flow model, both reusing `applicationView`'s evaluator UNCHANGED.

⛔ **IMPACT MAKES EXACTLY ONE CLAIM**, exported as `IMPACT_CLAIM` and pinned by a test that rejects
the words *safe*, *reachable*, *unused* and *guarantee*: "Removing this rule would leave N declared
flows with nothing permitting them." ⛔ **A rule no declared application uses is NOT proven safe to
remove** — with nothing declared, every rule serves nothing, and rendering that as safe would turn an
empty declaration into a fleet-wide deletion licence.

⛔ **UNKNOWN IS NOT ZERO, AND THE THREE ZEROES NEVER LOOK ALIKE.** `breaks` / `shared` / `unknown` /
`none`, with `null` counts (never 0) on an unavailable index. An unverified walk applies only a
rule's RESOLVED extent, so other permitters may be invisible — which is why unverified never becomes
"only support" even at a support count of 1.

⛔ **RETIRING PROPOSES; IT NEVER DELETES.** It produces a request through the existing
`ruleChangeRequests` loop, which already proves removal against the re-collected ruleset and already
refuses to verify while collection is failing. There is deliberately no second verifier and no "mark
as done".

⛔ **"ONLY THIS APPLICATION CLAIMS IT" IS THE SAFETY PROPERTY.** Other claimants include every other
application's flows in BOTH expectations and **including retired ones** — a status is a label someone
typed, not evidence traffic stopped. An unmeasured `hit_count` is REFUSED, not warned about. Both
lists always return together: a response carrying only `proposed` is a shorter list that looks
complete, with a delete button attached.

⛔ **NEITHER FEATURE CAN CONCLUDE ON THIS FLEET TODAY, AND THAT IS CORRECT.** 14 of 16 firewalls carry
rules referencing an address or service the device never reported, so impact reads "cannot tell" for
all 29 touched rules and retirement proposes 0 of 29. The fix is collecting the missing objects, NOT
loosening either engine — an engine that concluded anyway would be guessing about a firewall change.

### ⛔ The work queue is DISPATCHED OUTBOUND (`work_act_now`, v2.154.0)

`notificationDispatch.js` gains one alert type fed by `bandFor(item) === 'act_now'` — **not one
per source, and not the whole queue**. Twelve source types already carry severity, urgency and an
evidence grade; dispatching each as its own type would invent a FOURTH vocabulary beside the three
that were found disagreeing with each other in v2.153.0, and mailing `scheduled` or `verify` would
send work that is by definition not urgent.

⛔ **IT IS THE ANSWER TO THE NOISE PROBLEM THAT GOT AN ALERT REMOVED.** `new_finding` was taken
out of the Alerts feed on 2026-07-20 on direct user feedback. `act_now` cannot repeat it: an item is
a DECISION not a finding (1,132 rule findings are one item per firewall), and `bandFor()` refuses
anything `unmeasured` however urgent its source declared itself.

⛔ **AN INCOMPLETE QUEUE THROWS, AND THAT IS THE WHOLE SAFETY PROPERTY.** `gatherWorkQueue`
isolates each source, so a failure contributes zero items and reports `{ok:false}`. Returning that
shorter list would let the dispatcher's reconcile step read every missing `natural_key` as RESOLVED
and clear real, still-open security work — then re-notify on recovery. Throwing makes the loop
`continue` BEFORE the reconcile, so nothing changes. **Truncation (`PER_SOURCE_CAP` = 50, which has
bitten live) throws for the identical reason.** Silence for one cycle is recoverable; a false
all-clear is not.

⛔ **ONE DEVICE OR NONE.** An item spanning three firewalls names no `device_id` rather than the
first — the same fabricated-attribution rule `fetchOpenIngestDrop` follows. `affects` states who is
involved in words.

⛔ **IT IS CALLED WITH NO PRECOMPUTED RESULTS, AND FOR `segmentation` THAT USED TO MEAN THE SOURCE
SILENTLY CONTRIBUTED NOTHING — A LIVE HOLE IN THIS ALERT TYPE (fixed v2.228.5).** This line read
"Called with **no opts**, so `segmentation` and `application` (the two expensive sources) stay cheap:
a 15-minute background poll must not pay a cost the page pays because a person is waiting." The cost
argument was right about `application`, which has always put a COUNT on `application_flows` in front
of the fleet load and then evaluated. It was **wrong about `segmentation`**, which opened with
`if (!segmentationResult) return []` — so the one source whose subject is a DECLARED SECURITY
BOUNDARY reported `{ok: true, count: 0}` on every single poll. ⛔ **Both guards above passed it,
because an incomplete source that claims to be complete is exactly what they cannot see**: `ok` was
true and `truncatedFrom` was unset. Measured on the reference deployment 2026-11-14, same data, same
dispatch options: **`segmentation ok=true count=0` before, `count=1` after.** `violation_active` is
the ONLY segmentation verdict that reaches `act_now` (it is `urgency: 'now'` + `evidence: 'measured'`;
`violation_permitted` is `scheduled`, the other two are `unmeasured` and land in `verify`), so the
most urgent item this type can carry could sit on `/work` as Act now indefinitely and reach no
channel.

⛔ **NEITHER OF THE TWO OBVIOUS FIXES WAS AVAILABLE, AND THAT IS WHY IT HAD TO EVALUATE.** Adding it
to `omitSources` is structurally refused — the reconcile step clears any `natural_key` absent from
the returned list, so omitting a source that CAN produce an `act_now` item clears real work as
resolved, which is why `NEVER_ACT_NOW_SOURCES` holds `coverage` alone. And making the gather THROW
without a precomputed result would fire the incompleteness guard on EVERY poll, permanently silencing
all `work_act_now` alerting — the same structural dead end the coverage source produced above ~50
firewalls. A guard that can only ever fire is as useless as one that can never fire.

⛔ **THE FIX MIRRORS `gatherApplications` EXACTLY**: an already-computed result is used as-is,
otherwise one COUNT on `segmentation_intents` decides whether to evaluate, and that probe **fails
open** (an unreadable count is not "no boundary is declared"). With nothing declared a poll costs
two counts.

⛔ **THE COST WAS MIS-MEASURED FIRST, AND THE CORRECTED FIGURE IS MUCH SMALLER.** The first number
recorded here was "the dispatch gather goes from 3.8s to 10.3s", from one run before the fix and
one after — but those two runs had DIFFERENT PostgreSQL cache states, so the 6.5s was mostly a
cold read, not the fix. Re-measured properly in ONE process, alternating the two paths three times
over the same warm pool (a precomputed empty result makes the source free, which is the pre-fix
cost): **median 2,906ms free vs 3,018ms self-evaluating — a marginal cost of ~112ms.** ⛔ The
reason it is nearly free is structural: `gatherWorkQueue` runs its eleven sources under one
`Promise.all`, so segmentation's ~20 queries OVERLAP with the other ten sources and rarely decide
the wall clock. A cold standalone `evaluateSegmentation()` is **9.8s over 1,803 rules, 16
firewalls and a 65-day evidence window** — that is what `/work` pays on a cold render, not what
the poll adds. Both figures were taken from the dev box over the VPN, so each of the ~65 queries
carries a round trip the server itself does not pay. And the cost could not have been avoided
anyway, because the verdict that
matters is the expensive one: `violation_active` is DEFINED by a measured non-zero hit count on a
permitting rule, so the per-device traffic evidence IS the answer and a rules-only pass could never
produce it.

⛔ **A result handed in without an `intents` array now THROWS** rather than returning `[]` — a
malformed result is not a fleet with no violations — and `/work`'s own duplicate error channel for
this source was REMOVED in the same commit, because once the gather retries, overriding its verdict
from the page could mark a source failed on a render where the retry succeeded.

## Segmentation Intent (`/segmentation`, Phase 3, v2.113.0)

Declared zone-to-zone policy, tested TWO WAYS: **CAN** (the rulebase) and **DID** (the traffic).
`lib/engines/segmentation.js` is pure (zone matching + verdicts, no pool);
`lib/engines/segmentationData.js` is the plumbing. The split is what makes the judgement testable.

⛔ **WHAT "CAN" CLAIMS, PRECISELY:** at least one ENABLED allow rule matches the zone pair. It does
NOT claim a packet would pass — addresses, services, profiles and rule order all still apply and are
deliberately NOT modelled. The UI says "a rule permits this", never "this is reachable". Overclaiming
here would be worse than useless: an operator who trusts "reachable" and finds it was a guess stops
trusting the honest answers too.

⛔ **`any` IS A WILDCARD** (114 occurrences on the live fleet) and an EMPTY zone list is
unconstrained. Matching either literally would UNDERSTATE reachability — and on a segmentation
report that is the dangerous direction: a hole reported as closed is a false assurance, not a missed
finding.

⛔ **"DID" IS TRI-STATE AND `null` WINS OVER `false`.** If even ONE permitting rule cannot report
usage, the whole pair is UNKNOWN — that one rule might be the one carrying the traffic. Fortinet over
SSH reports no hit counts at all (0 of 180 rules live), so this is the common case, not a corner.
Evidence comes from `ruleHitCorrelation.js` UNCHANGED (it already separates `measured-zero` from
`no-coverage`); two implementations of that distinction would eventually disagree and the wrong one
would be recommending rule deletions.

⛔ **NO RULES COLLECTED IS `unknown`, NOT "blocked".** Otherwise a fleet whose rulesets were never
pulled reports every deny-intent as satisfied — a perfect segmentation score computed entirely from
missing data.

⛔ **Zones are DERIVED from the rules**, never hand-entered: a typed axis drifts the moment someone
renames a zone, and every cell referencing the old name would silently evaluate against nothing.

⛔ **No stored verdict column.** A verdict is a function of the current rulebase and traffic window;
storing one lets it go stale and be read as fact.

Verdicts (`VERDICTS` in segmentation.js): `violation_active` / `violation_permitted` /
`violation_unverified` / `ok_blocked` / `ok_in_use` / `unused_permission` / `ok_unverified` /
`expected_allow_missing` / `unknown`. ⛔ `violation_permitted` and `violation_unverified` must never
share a colour — the first is a safe deletion candidate, the second must be assumed live.

⛔ **AND THE THREE VIOLATION COLOURS MUST RANK IN THE SAME ORDER AS THE ACTION LIST**
(`violation_active` > `violation_unverified` > `violation_permitted`), on screen and in print.
Corrected 2026-09-15, v2.122.0: `SegmentationBoard.js` had given `violation_permitted` the full
danger tint and `violation_unverified` only a warning tint — the reverse of its own
`ACTION_ORDER` and the reverse of its own hover text, which says of unverified "assume it is live"
and of permitted "the safest kind to close". The rule above was satisfied to the letter (they did
not share a colour) while the louder of the two was the wrong one. `violation_active` and
`violation_permitted` ALSO both sat on `--sev-crit`, so "happening now" and "a standing hole" were
indistinguishable. Since Fortinet over SSH reports no hit counts at all, "cannot tell" is the
COMMON verdict on this fleet, not a corner — under-colouring it was the expensive half of the
mistake. Pinned by `tests/segmentation.test.js`, which reads the component source and asserts the
tint ranking against `ACTION_ORDER` rather than against a hardcoded list, so the two cannot
disagree again.

Mutating routes are gated on `OPERATE`, not `MANAGE_DEVICES`: declaring intent changes no device, no
rule and no score. Pinned by `tests/segmentation.test.js` (28 cases).

## Application Intent (`/applications`, Phase 1, v2.124.0)

A business application declared as a set of FLOWS — (src, dst, protocol, ports, `allow`|`deny`) —
and every flow re-checked against the COLLECTED rulebase. `lib/engines/applicationView.js` is pure
(flow -> verdict, given rules and objects); `applicationViewData.js` is the plumbing. Same split,
same reason, as segmentation: the judgement is the value, so the judgement has to be testable.

This is `/segmentation` moved from ZONE grain to FLOW grain. The competitive claim is the same one
this product makes everywhere: **Tufin's and AlgoSec's application maps are declared and never
re-verified — accurate the day they are typed, decaying silently after, with no statement of what
could not be checked.** Everything below exists to keep our half of that claim true.

⛔ **WHAT "PERMITTED" CLAIMS, PRECISELY:** at least one ENABLED allow rule on one device matches the
flow. It does NOT claim a packet would pass — rule order ACROSS devices, routing, NAT and security
profiles are deliberately not modelled, and no multi-hop path is simulated. The UI says "a rule
permits this", never "this is reachable". Overclaiming here would be worse than useless: an operator
who trusts "reachable" and finds it was a guess stops trusting the honest answers too. ⛔ And
`unspecified` is NEVER rendered as denied — no default/implicit-policy data exists in this codebase,
for any vendor.

⛔ **EXACT RANGE DECOMPOSITION, NOT A SAMPLED ADDRESS AND NOT PER-DIMENSION COMPARISON.**
`objectResolver.queryAccessPath()` — the evaluator `topology.js` and `exposure.js` both reuse
unchanged — requires `srcIp`/`dstIp` to be SINGLE /32 ADDRESSES and throws otherwise. A declared
flow is almost never a point ("the app subnet reaches the database subnet on 1521"), and answering
it by picking one address out of each /24 is the fabricated-measurement bug: the sample might be the
one address a rule covers, or the one it misses, and nothing in the output would show which. The
cheap alternative — compare src, dst and port separately and report the worst — is wrong in a way
that matters: given `deny 10.1.0.5 -> any:443` above `allow 10.1.0.0/24 -> any:443`, it reports the
flow BLOCKED when 254 of its 255 addresses are permitted. On a segmentation-shaped report that is a
hole reported as CLOSED, the dangerous direction. So the engine walks the rules in
`sequence_number` order carrying a set of undecided (src x dst x port) boxes, splitting each box as
rules claim parts of it, and reports exact permitted/blocked/unspecified volumes. ⛔ The genuinely
hard part is NOT reimplemented: group expansion, FQDNs and vendor service grammars come from
`objectResolver`'s own `buildObjectMap`/`resolveAddressField`/`resolveServiceField`, unchanged.
⛔ `MAX_UNDECIDED_BOXES` makes a pathological rulebase `unverified` — a refusal to answer, never a
partial answer dressed as a whole one.

⛔ **VOLUMES ARE NEVER UNIONED ACROSS DEVICES.** Two firewalls each permitting half a flow do not add
up to a permitted flow: they are different firewalls on (probably) different paths, and summing them
invents a reachability that exists on neither. The fleet answer is the BEST SINGLE DEVICE's answer.
⛔ A device with NO collected ruleset makes every flow `unverified`, never "blocked" — otherwise a
fleet whose rulesets were never pulled reports every application as safely contained, a perfect
result computed entirely from missing data.

⛔ **PER-FLOW TRAFFIC USAGE IS NOT ANSWERABLE, AND MAY NOT BE APPROXIMATED.** Every syslog rollup in
this product is source-keyed or destination-keyed; **none carries both ends of a flow**. So "did this
src -> dst:port carry traffic" cannot be asked of stored data at all. What IS answerable is whether
the RULE permitting it has seen traffic, which is strictly weaker and must be worded as one — the UI
prints "a rule permitting this flow is in use", never "this flow is in use". ⛔ `syslog_events` is
REFUSED as the fallback, for the same reasons VPN traffic attribution refuses it (no `src_ip` index,
~28M rows/day, and adding one puts the write cost on the collector). ⛔ The tri-state comes from
`ruleHitCorrelation.js` UNCHANGED, and one permitting rule with no usable hit count makes the whole
answer `unknown` — that rule might be the one carrying the traffic. Fortinet over SSH reports no hit
counts at all, so this is the COMMON case, not a corner. ⛔ Closing this gap needs a
`syslog_flow_hourly` rollup — a schema change argued on measured cardinality, not a query change.

⛔ **ORPHAN RULES ARE COVERAGE, NEVER A FINDING, AND NEVER "UNUSED".** `orphanCoverage()` reports how
much of the fleet's enabled allow rulebase no declared application claims. With nothing declared that
is ~1,095 of 1,095 rules on this fleet — accurate, and completely useless as a to-do list; as a
"finding" it would be an alarming number that means nothing on the feature's first screenshot, and
it is excluded from the work queue for exactly that reason. ⛔ And "unclaimed" is not "unused":
`unused` is `ruleAnalysis.js`'s word and it requires a MEASURED zero hit count. A rule nobody has
declared an application for is a gap in the DECLARATION, not evidence about the rule. Conflating them
manufactures deletion candidates out of an incomplete map — this codebase's signature bug wearing a
new hat.

⛔ **NO STORED VERDICT, NO CACHED RULE LIST**, same rule as segmentation: a verdict is a function of
the current rulebase and traffic window, and a stored one goes stale and is then read as fact —
precisely the defect this feature exists to beat the competition on. ⛔ `src`/`dst` are LITERAL
addresses, never vendor object names: `network_objects` is per-device, so a flow declared against one
device's object name would silently evaluate against nothing on every other device.

⛔ **AN APPLICATION IS AS UNVERIFIED AS ITS LEAST-VERIFIED FLOW**, and an all-clear is forbidden while
anything is unverified — the rule `lib/evidence.js` already enforces product-wide.

**Work queue (source #10).** ⛔ ONE ITEM PER APPLICATION, never per flow: a declaration is written to
be exhaustive, so an item per flow would grow the queue with the SIZE OF THE DECLARATION rather than
with the outstanding work. Work states are `violation`/`broken`/`partial`/`invalid`;
`unspecified` and `ok_unverified` are EXCLUDED as unconfirmed work. ⛔ ONE unverified flow makes the
whole item `unmeasured` and therefore `verify` — `act_now` is a claim about evidence, not about
importance — and a fully-verified violation is `reported` AT MOST, never `measured`, because
SecVault read the rulebase and did not observe a packet. ⛔ It is the only gather that runs an ENGINE
rather than a query, so a COUNT on `application_flows` stands in front of the whole-fleet load, and
that probe FAILS OPEN.

Mutating routes are gated on `OPERATE`, not `MANAGE_DEVICES`: declaring intent changes no device, no
rule and no score — the same call segmentation makes. ⛔ `applications.name` is a BUSINESS
application and must never share a label, column or table name with `syslog_app_hourly.application`
or `firewall_rules.applications`, which are the vendor L7 app-ID (`ssl`, `dns-base`) — a protocol
fingerprint, not an application.

## Role-Based Access Control

**THREE roles** (v2.110.0, was two): `super_admin`, `admin`, `operator`. `viewer` is retired and
is no longer assignable.

| Capability | super_admin | admin | operator |
|---|:--:|:--:|:--:|
| `manage_users` | ✓ | — | — |
| `manage_credential_profiles` | ✓ | — | — |
| `manage_devices` | ✓ | ✓ | — |
| `manage_settings` | ✓ | ✓ | — |
| `run_update` | ✓ | ✓ | — |
| `operate` | ✓ | ✓ | ✓ |
| `view_identity` | ✓ | ✓ | — |
| `view_log_search` | ✓ | ✓ | — |

`operate` = acknowledge findings/alerts/diffs, run analyses and collections, raise and verify rule
change requests. Changing YOUR OWN password is open to every role and is not a capability.

⛔ **`admin` cannot manage users AT ALL — not merely "cannot create" them.** The requirement was
phrased as create-only; that would be a hole rather than a boundary, because editing another
user's role or password achieves exactly what creating one does, and editing a credential profile
lets you replace and therefore control its stored secret. The capability covers create, update and
delete together.

⛔ **Grants are listed EXPLICITLY per role in `ROLE_CAPABILITIES`, never derived by subtraction.**
"Everything except X" computed at runtime means the next capability added leaks into `admin` by
default. `tests/rbac.test.js` asserts the matrix as a complete literal table.

⛔ **Fails closed everywhere.** No session, no user, a null role (what `jwt()` sets when the
database is unreachable), an unknown role, or a legacy `viewer` row all resolve to NO capabilities.
An unrecognised capability STRING also denies — a typo must never match.

⛔ **The last `super_admin` cannot be deleted or demoted.** Only that role holds `manage_users`, so
losing the last one leaves an installation where nobody can ever create or change an account again,
recoverable only by a direct database edit. The guard in `app/api/users/[id]/route.js` counts
super_admins, not the word "admin".

⛔ **Migration promotes the OLDEST admin to super_admin, once.** `migrateRolesToThreeTier()` in
`lib/migrate.js` runs only when NO super_admin exists, so it never re-promotes an account a Super
Admin deliberately demoted. It promotes ONE account, not every admin — granting user-management
authority to every existing admin would be a silent privilege escalation. ⛔ `viewer` rows are NOT
mapped to `operator` (operator can write, viewer could not); they are counted and reported instead.

`users` table holds `username`, `password_hash`, `role` (no CHECK constraint, validated in app
code against `ASSIGNABLE_ROLES`); `password_hash` is `REVOKE`d from base grants, exposed only via a
`users_readonly` view.

`lib/rbac.js` — pure, dependency-free CommonJS. The one check is `can(session, CAPABILITY)`;
`capabilitiesOf(session)` returns the whole object for handing to the UI. Does NOT resolve its own
session — every route calls `getServerSession(authOptions)` itself, then
`if (!can(session, X)) return forbiddenResponse(X);`. The 403 body names the missing capability,
because "admin role required" became actively misleading with three roles.

⛔ **`isAdmin(session)` survives as a LEGACY ALIAS meaning `manage_devices`**, and roughly twenty
routes still use it. That is deliberate: it makes introducing `operator` a pure restriction —
every un-migrated route denies operators by default and is opened up only by a deliberate edit.
Prefer `can()` in new code.

⛔ **A UI gate must never be STRICTER than the API it fronts.** If a button is hidden while its
route would have accepted the call, the operator concludes the product is broken rather than that
they lack access. `/alerts`, `/compliance/[deviceId]`, `/devices/[id]/analysis` and
`/vulnerability` therefore gate on `OPERATE`, matching their routes.

Applied to every mutating (POST/PUT/DELETE/PATCH) route; GET routes are never gated **with THREE
documented exceptions** — two about personal data rather than mutation: **`view_log_search`** (raw
syslog carries usernames, internal addresses and URLs) and the VPN identity tabs
(**`view_identity`**); and ⛔ **the third, added v2.225.0, is about CONFIGURATION rather
than data**: `GET /api/reports/schedules` and `GET /api/reports/schedules/[id]` are gated on
`manage_settings`, the same as their mutating verbs. A schedule names the recipients of fleet-wide
security documents, so reading the list discloses who receives the estate's posture and on what
cadence — that is installation configuration, not a personal bookmark like a saved view. ⛔ This
sentence said "two documented exceptions" while a third was live; if a fourth is ever added, correct
this count in the SAME commit, because a reader checking whether a GET may be gated will stop at the
number.

⛔ **THE COUNT IS OF REASONS, NOT OF ROUTES, AND THAT WAS CHECKED RATHER THAN ASSUMED (v2.241.0).**
`GET /api/indicators` is gated on `view_log_search`, and the
question "is that a FOURTH exception" has a measurable answer:
⛔ **THIS SENTENCE ALSO NAMED A `GET /api/indicators/[id]` THAT HAS NEVER EXISTED** (corrected
2026-12-02): `app/api/indicators/[id]/route.js` exports `PATCH` and `DELETE` and no GET at all —
the per-indicator drill-down is a PAGE that reads the data layer directly, so there is no route
there to gate. `.ai-codex/routes.md` and `scripts/apiSweep.js` both had it right and this file was
the odd one out, which is the direction that matters: a reader counting the gated-GET exceptions
would have gone looking for a route that is not there. The count was never affected — one route,
one reason, one capability. **`GET /api/logs/export` has been
gated on `view_log_search` since it was written and has never been counted as its own exception**,
nor has either VPN identity tab individually, nor the second reports-schedules route — so each of
the three has always covered more than one route and the number counts the *reason plus the
capability*. ⛔ **So the count STAYS THREE**, and the indicator routes are instances of the first:
`indicator_hits` carries `src_user`, `src_ip`, `dst_ip` and the observed hostname, i.e. a narrow,
pre-filtered slice of exactly the personal data `/logs` is gated for — the same reason under the
same capability, not a new kind of exception. Gating it any lower would let an Operator read through
the watchlist what they may not read through the search. ⛔ **The sentence above used to name
`/api/logs/search` alone**, which is precisely how `/api/logs/export` became invisible to a reader
counting routes; it now names the CAPABILITY, so adding a sixth or seventh route under one of the
three cannot look like a fourth exception. **A genuinely new reason or a new capability on a GET is
still a fourth, and still needs this number corrected in the SAME commit.** ⛔ The VPN guard is TWO-PART: `visibleVpnTabs()` hides the tab so
it cannot be discovered, AND `app/(dashboard)/vpn/page.js` refuses to render an identity tab body
however the URL was reached. A hidden tab whose URL still works is decoration, not a boundary. **A non-mutating POST that only computes over already-collected data and persists nothing is treated like a GET, not gated** — e.g. `POST /api/devices/[id]/access-path` (query-only, no DB write) — the "mutating" test is about persistence, not HTTP verb; don't read the rule as "every POST needs isAdmin." **The JWT's role is re-validated on every token use, not just at sign-in** — `jwt()` re-queries `SELECT role FROM users WHERE id=$1` for local-provider tokens, failing closed on a DB error, so a role change/demotion takes effect immediately rather than waiting for a stale JWT to expire.

**Saved views are the second documented exception to the mutating-route rule** (after "change your
own password"). `POST`/`DELETE /api/saved-views` are NOT admin-gated: a saved view is this user’s
own bookmark and changes no device, no assessment and no score, and a read-only operator who cannot
save the filter they use every morning is being denied the feature for no security benefit. The
rule gates mutations of SHARED SYSTEM STATE. What does the security work is that `user_id` comes
from the SESSION and never the request body, and that the DELETE is owner-scoped inside the SQL
rather than in the route.

`session.user.id` and `session.user.provider` are exposed for this. ⛔ The two providers do NOT
return the same kind of id — local gives a UUID with a `users` row, LDAP gives the bare username
with no row at all — so per-user storage works only for local accounts, and callers check the
SHAPE of the id rather than trusting the provider name.

**LDAP roles come from directory groups since v2.134.0** — see the Commercial Licensing section's neighbour below. The old hardcoded `role: 'admin'` for any successful bind is gone. UI-level hiding of write-action buttons is defense-in-depth only; real enforcement is always the server-side guard.

### LDAP group-to-role mapping (v2.134.0) — replaces the hardcoded `admin`

`lib/ldapRoles.js` (pure `resolveRole`, plus three pool-taking storage functions),
`ldap_role_mappings`, `GET/POST/DELETE /api/ldap-mappings` (**`manage_users`** — super_admin
only), Settings → Users → Directory group access.

⛔ **THE UPGRADE IS THE DANGEROUS PART, AND "NO MAPPINGS CONFIGURED" ≠ "NO MAPPING MATCHED".**
The obvious fix — no mapping, no access — locks every existing LDAP install out of its own platform
on the deploy that delivers it, for customers who did nothing wrong. So:
**ZERO mappings = LEGACY MODE**, grant `admin` exactly as before; **≥1 mapping** means an
administrator has expressed an intent and a user in no mapped group is REFUSED. Same distinction the
vendor-PSIRT gate draws between an empty inventory and an unreadable one.
⛔ **Legacy mode is a ramp, not a resting state**: it warns on EVERY login and renders a full-danger
panel in Settings saying every directory user is currently an Administrator. An insecure default
that nothing complains about is one nobody ever fixes.

⛔ **UNREADABLE GROUPS IS NOT "NO GROUPS".** `groups === null` refuses the login with its own
outcome. This is an AUTHORISATION check and fails CLOSED — the opposite call from the licence guard
one section up, which fails open because it is only a billing one.
⛔ **`loadMappings` THROWS rather than returning `[]`** for the same reason: an empty array is an
INSTRUCTION here, so returning one for a database blip would grant Administrator to the whole
directory.

⛔ **THE MOST PRIVILEGED MATCH WINS.** A user in both "Firewall Admins" and "Helpdesk" is a firewall
admin; resolving down would make adding someone to a second group silently REMOVE access.

⛔ **DNs COMPARE CASE- AND SPACING-INSENSITIVELY** (around the commas only — `CN=Help Desk` is a
real group name). `group_dn_normalised` carries the UNIQUE constraint while `group_dn` keeps the
operator's own spelling for display; without that split the same group could be mapped twice to two
roles and row order would decide.

⛔ **A MAPPING CHANGE APPLIES IMMEDIATELY; A GROUP-MEMBERSHIP CHANGE APPLIES AT NEXT SIGN-IN.**
`jwt()` now re-resolves LDAP roles on every token use from groups captured at sign-in against the
CURRENT mapping table — LDAP users were previously exempt from the re-check local users have always
had, so a revoked mapping kept working for the life of the JWT. It deliberately re-reads the
MAPPINGS, not the directory: an LDAP round-trip on every request is not acceptable on the
authorisation path. The panel states both timings rather than hiding the asymmetry.

### ⛔ The LDAP bind was BROKEN, and the live probe is what found it

`ldapAuthenticate` built `cn=${username},${baseDn}`. Probed against the customer's own directory
(thaiunion.co.th, 2026-09-16) that DN **does not exist and could not have**:

- the account's real DN is `CN=Service MFA,OU=Hybrid Joined Device,OU=Windows Update Delivery
  Optimization,OU=TUF HQ,OU=TUF,DC=thaiunion,DC=co,DC=th` — **the CN is the DISPLAY NAME, not the
  login**, and the account sits four OUs below the base;
- `userPrincipalName` is `FIRMANS0@thaiunion.com` while the directory is `DC=thaiunion,DC=co,DC=th`
  — **the UPN suffix is not the DNS domain** and cannot be derived from the base DN;
- `memberOf` IS populated with full group DNs; groups live in mixed containers
  (`OU=Microsoft Exchange Security Groups`, `CN=Users`, `CN=Builtin`) and contain spaces.

So it is now **search-then-bind**: bind as the service account, search
`(|(sAMAccountName=…)(userPrincipalName=…))`, then bind as the DN the directory returned.
⛔ `LDAP_BIND_DN`/`LDAP_BIND_PASSWORD` have been in `.env.local.example` since the beginning and
were **never read by any code** — documented configuration that did nothing.
⛔ **The old direct-bind path is KEPT** as the fallback when no service account is configured: a flat
OpenLDAP tree where `cn=<login>,<base>` really is the DN is a real shape, and removing it would
break an install that works to fix one that does not. That path cannot SEARCH, so it reports
`groups: null` — and the panel warns that no mapping can ever match without a service account.

### Per-user device scoping (v2.168.0) — DEFAULT-DENY, partially covered ON PURPOSE

`user_device_scopes` + `lib/deviceScope.js` (pure, plus one loader) +
`lib/deviceScopeCoverage.js` (the register) + `GET/PUT /api/users/[id]/device-scope`
(**`manage_users`** — super_admin only, the same call `manage_license` makes: whoever can widen an
account's device scope decides who sees which customer's firewalls).

⛔ **ZERO ROWS IS UNSCOPED, NOT "NO DEVICES".** An account nobody has scoped sees the whole fleet,
exactly as this product has always behaved. The same asymmetry `ldapRoles.js` draws between "no
mappings configured" and "no mapping matched" — and for the same reason: making an empty table mean
deny would lock every existing installation out of its own platform on the deploy that delivers it.
⛔ Consequently **clearing a scope WIDENS access**, and the API says so in its response rather than
leaving it to be discovered. To revoke access, disable the account.

⛔ **THE DANGEROUS FAILURE IS "LOOKS SCOPED, LEAKS ANYWAY."** 104 non-test files read device data
with no chokepoint between them, so this cannot be retrofitted everywhere in one change. A half
retrofit would let an administrator restrict an account to two firewalls, watch the device list
obey, and never learn that a report still shows the other fourteen. **A boundary somebody believes
in and that is not there is worse than no boundary.**

⛔ **SO ENFORCEMENT IS DEFAULT-DENY: a SCOPED account is REFUSED by any surface that is not
scope-aware yet.** Partial coverage therefore degrades to LESS access, never more. `blocked` is a
real product state, not a TODO — a scoped user gets a smaller product, honestly described. Unscoped
accounts (every account that exists today) are completely unaffected.

⛔ **THE REGISTER IS ENFORCED IN `middleware.js`, AND IN v2.168.0 IT WAS NOT.** Every surface was
classified and a test failed the build on an unclassified one — and nothing called any of it at
runtime, so a scoped account would still have been served the whole fleet on `/compliance`. The
default-deny property the design rests on was documented, completeness-tested and unenforced: a
guard that cannot fire, which is the defect this codebase names most often. `lib/deviceScopePaths.js`
compiles the register into URL matchers and middleware refuses a `blocked` path when the token says
the account is scoped. ⛔ The token carries **only the boolean**, never the granted ids — a JWT is
client-held and long-lived, so the list would both leak which firewalls exist and let a stale copy
decide access. WHICH devices are visible is re-read from the database by every aware surface.
⛔ **AND MIDDLEWARE READS A CLAIM THAT CAN BE 30 DAYS OLD — IT IS A FAST PATH, NOT THE BOUNDARY
(corrected v2.174.0).** This file previously said the flag "is re-read from the database on every
token use". The `jwt()` callback does re-read it; **middleware never calls `jwt()`**. `getToken()`
from `next-auth/jwt` only DECRYPTS the cookie (verified: zero references to `callbacks` in that
package), so middleware sees whatever was written the last time NextAuth RE-ISSUED it — with
`SESSION_IDLE_MINUTES=0` that is NextAuth's own 30 days. The staleness is ASYMMETRIC and only one
direction matters: a REVOKED scope still claiming `true` merely refuses a surface the account may
now use, while a **GRANTED scope still claiming `false` would be served the whole fleet**.
⛔ So **pages are decided AGAIN in `app/(dashboard)/layout.js`** — which every dashboard page
renders through — against a live `loadScopeForSession` read. middleware sets the pathname on the
FORWARDED REQUEST headers (`PATHNAME_HEADER`, set never appended, so a client copy cannot claim a
path) because Next 14 hands a server component no pathname. The verdict itself is the pure
`pageRefusal()`, so it is tested by BEHAVIOUR rather than by a test that reads the layout looking
for the right words. ⛔ **AND IT COVERS A HARD LOAD, NOT A SOFT NAVIGATION** — Next preserves a
shared layout across a client-side link click, so a nav inside an already-open session is still
decided from the cookie claim (middleware runs on the RSC fetch either way). Stated rather than
implied; closing it means a `template.js`, which remounts every page subtree on every navigation,
and that is not worth doing before a customer actually scopes an account. ⛔ Probe the running
server before acting on this — the `/_next/image` note in `middleware.js` is what happens when
Next's internal behaviour is reasoned about instead of measured. ⛔ **API ROUTES HAVE NO SUCH
WRAPPER and are covered by the cookie claim alone**
— that residual is stated in the PUT response (`appliesTo`), which tells the administrator to sign
the account out to apply a new restriction at once. ⛔ It still **fails closed to `true`** on a read
error. ⛔ **First match wins, most specific first** — a dynamic segment
otherwise shadows its literal sibling, and an `aware` literal under a `blocked` dynamic neighbour
would be refused for a reason nobody could find. That rule cannot be exercised by the live register
today, so a test pins it against a synthetic one.

⛔ **`lib/deviceScopeCoverage.js` CLASSIFIES EVERY ROUTE AND PAGE** as `aware` / `blocked` /
`no-device-data`, and `tests/deviceScopeCoverage.test.js` fails the build when a surface is on none
of them — so a new route is a deliberate decision, never a default. It also re-derives the
device-touching set from SOURCE, catching a file that grew a device query after being classified
`no-device-data`. The aware count has a FLOOR that may not fall. Shipped at 4 aware / 71 blocked /
39 no-device-data; measured 2026-11-02 at 6 aware / 91 blocked / 25 no-device-data, and
**re-measured 2026-11-14 at 6 aware / 99 blocked / 26 no-device-data** (131 surfaces) — the aware
count held while the product grew, which is the number that matters, but note the other two move
on their own every time a surface is added. ⛔ **v2.241.0: 6 aware / 102 blocked / 26
no-device-data** (134 surfaces), the three new `/indicators` surfaces being the whole difference —
again the aware count held, and again that is the only one of the three that is a claim about
coverage rather than about how much product exists. ⛔ **v2.243.0: 6 aware / 103 blocked / 26
no-device-data** (135 surfaces), measured 2026-12-02 — the one new surface is
`/indicators/[id]`, classified `blocked`, and `AWARE_FLOOR` holds at 6.
⛔ **THE FLOOR IS NOW THE REAL FIGURE (6), AND FOR THREE RELEASES IT WAS NOT.** `AWARE_FLOOR` in
`tests/deviceScopeCoverage.test.js` sat at the SHIPPED 4 while the real count was 6, so this very
paragraph claimed the count may never fall while two surfaces could be demoted without failing a
build — and the named-surface assertion beside it covered only the ORIGINAL four, so demoting
`/conformance` or `/coverage` was caught by NOTHING AT ALL. Measured by mutation: demoting
`/conformance` under the old floor left `aware = 5 >= 4` and the suite stayed GREEN. Both halves are
fixed together — the floor is 6 and all six are NAMED — because a count alone cannot say WHICH six,
and six other surfaces going aware while these regressed would satisfy it.
⛔ Raising this floor is a CODE change, which is exactly why writing the gap down did not close it.
When a seventh surface becomes `aware`, move the floor AND name it in the SAME commit.

⛔ **THE SOURCE CHECK READ ONLY THE SURFACE FILE, AND THAT IS WHERE IT LEAKED (v2.174.0).** A route
whose device query lives one import away was invisible to it. Six were: every `/api/applications`
route imports `applicationViewData`, which evaluates declared flows against each device's collected
rulebase, **while the PAGE those routes back was already `blocked`** — and
`credential-profiles/[id]` sat open beside its own already-blocked collection route. Blocking a page
and leaving its API open is the exact hole this register exists to prevent, and only a TRANSITIVE
check could see it. ⛔ The check does **not** follow the modules every authenticated surface imports
by construction (`authOptions` -> `lib/mfa.js` -> `lib/credStore.js` reaches `device_id` from all 88
of them); following them reports everything and therefore reports nothing. ⛔ **Comments are
stripped first** — `lib/notificationChannels.js` says in prose that it holds no device data, and the
raw-source check read that sentence as evidence that it does. ⛔ What remains is a NAMED
`TRANSITIVE_ALLOWED` with a REASON each, never a silent suppression, and a test fails on an
exemption that is no longer needed. The one accepted residual is the licence `deviceCount`: a scoped
account learns how many firewalls exist beyond its scope, because `GET /api/license` is deliberately
open to every signed-in user and blocking it would remove the subscription banner to hide an
integer. ⛔ A `blocked` surface that compiles to NO URL pattern is an unenforceable refusal — route
groups are therefore stripped GENERICALLY, and `UNMAPPABLE_BLOCKED` is asserted empty.

⛔ **A FAILED SCOPE READ IS `unknown`, WHICH DENIES** — never `unscoped`. Its SQL clause is
`AND FALSE`, never an absent clause. It is a distinct state from "scoped and not granted" because
the two send an operator to different places, and the refusal text says which.

⛔ **AN OUT-OF-SCOPE DEVICE ANSWERS 404, NOT 403**, on both the route and the page. A 403 on a
specific id confirms that id exists, so a restricted account could enumerate the estate by walking
ids and reading the difference. ⛔ The EXISTENCE SIGNAL is what is withheld, so **no per-device
explanation may be given** — a comment in `devices/[id]/page.js` claimed "the refusal reason is
still shown", which was untrue of the code beneath it and the opposite of the paragraph above it.
⛔ The ONE exception is a FAILED scope read: `unknown` does not depend on the device, so saying "your
access could not be determined" leaks nothing and stops the operator requesting access to a firewall
they may already hold.

⛔ **ONLY LOCAL ACCOUNTS CAN BE SCOPED.** LDAP gives the bare username with no `users` row to hang
a scope on, so `loadScopeForSession` checks the SHAPE of `session.user.id` rather than trusting the
provider name — the call saved views already make. An LDAP account is UNSCOPED. ⛔ **THREE CASES,
NOT TWO (v2.174.0):** a session carrying NO id took the same branch as an LDAP one and was reported
UNSCOPED, i.e. handed the fleet. "This provider cannot be scoped" and "we do not know who this is"
are different facts, and the second is `unknown`.

⛔ **DELETING A FIREWALL CAN SILENTLY WIDEN SOMEBODY ELSE'S ACCESS (v2.174.0).**
`user_device_scopes.device_id` is `ON DELETE CASCADE` and zero rows means UNSCOPED, so removing the
LAST firewall in an account's scope does not narrow that account to nothing — it hands it every
remaining firewall, with no error and nothing on screen. An administrator retiring one device would
have granted an outside contractor the rest of the estate. ⛔ `ON DELETE RESTRICT` is NOT the fix: it
fails an ordinary deletion with a foreign-key error naming an internal table. The guard is
`scopesEmptiedByDeviceDeletion()`, called by every delete path — ⛔ **and this read "BOTH delete
paths (the API route and the `/devices` Server Action, which does its own `DELETE`)" until v2.244.3,
by which point there were THREE and the only one still deleting inline was the executor.** It
REFUSES and names the accounts rather than repairing
a scope it cannot guess, and it **THROWS rather than returning `[]`** on a failed read, because
`[]` here means "go ahead". Only the EMPTYING case is refused — shrinking three firewalls to two is
correct.

⛔ **THE THIRD DELETE PATH ARRIVED, UNGUARDED END TO END, AND THIS SENTENCE PREDICTED IT IN THESE
WORDS (fixed v2.244.2).** It read "A THIRD delete path would need the same call, and a test asserts
both existing ones make it" — and the test asserted it by HARDCODING THE TWO FILENAMES, so the
`/devices/[id]` Manage-tab delete, which enqueues a `device_delete` job rather than running its own
`DELETE`, was invisible to it. Nothing downstream checked either: not `deviceDeletion.js`, not
`backgroundJobs.js`, not `engine-worker.js`. ⛔ **A PREDICTION IN PROSE IS NOT A GUARD** — the
sentence was right, was read, and still could not fail a build, which is this file's own
guard-that-cannot-fire pattern aimed at its own prediction. The filename list is now DERIVED by
scanning for the delete and enqueue shapes, so a FOURTH path fails the build; `scripts/` is excluded
as a directory with a stated reason (a script needs a shell on the host, strictly more access than
any SecVault account confers — the same argument `lib/mfa-reset.js` already carries) rather than by
naming a file, which would reinstate the hardcoded list.
⛔ **BOTH THE ENQUEUE AND THE EXECUTOR CHECK, AND THE EXECUTOR'S POSITION IS THE SAFETY.** They are
separated in time — a queued job waits for the worker's tick, and much longer across a deploy — so a
scope granted in that gap is invisible to the enqueue-time answer, and the executor is where the
CASCADE actually fires. It refuses at **stage 0, before stage 1**, because stages 1 and 2 permanently
delete the rollups and unlink the raw events: refusing after either would leave a half-deleted
firewall in order to protest a scope problem, which is worse than the widening.
⛔ **ONE SHARED VERDICT AND ONE SHARED SENTENCE** (`deviceDeleteScopeRefusal`), never a third copy of
the query — and it NEVER THROWS, unlike the helper beneath it, because a throw from a Server Action
lands in the framework's generic error boundary and a throw in the worker is an unexplained job
failure. ⛔ **The same fix closed a second hole in that one function**: it took `deviceId` from the
FORM BODY and never re-resolved it, so a scoped admin could queue the delete of a firewall never
granted to them. Both other paths re-check; what does the security work is that the identity comes
from the SESSION and the target is re-resolved server-side, never that the form was rendered with
the right value. ⛔ **Residual, stated rather than closed**: a scope granted DURING the delete still
slips through, and an `if (false)` neutralisation of the page's own refusal branch is invisible to
every available guard, because a Server Action cannot be required into `npm test` and the smoke
sweep has no scoped account to sign in as. The VERDICT is behaviourally tested; the page's branch is
source-order only, and the test says so rather than implying coverage it lacks.

⛔ **AND THE FLEET-LIST ACTION WAS STILL DELETING INLINE UNTIL v2.244.3 — THREE MONTHS AFTER THE
ENGINE BUILT TO REPLACE IT SHIPPED (v2.94.0), AND ONE RELEASE AFTER THE SCOPE WORK ABOVE TOUCHED
THE SAME FUNCTION.** The two defects look unrelated — one is authorisation, one is a `pool.query` —
so migrating `/devices/[id]` and leaving `/devices` alone read as a deliberately narrow change.
⛔ **WHAT KEPT IT ALIVE WAS A COMMENT.** The fleet page's own NOTE block said delete was "a single
fast DB delete, not a network call to a firewall", so each reader concluded there was nothing to
move; the identical sentence one file over had ALREADY been corrected, with the measurement, when
`/devices/[id]` was migrated. On production this action therefore could not delete ANY firewall that
had ever sent syslog — four minutes of hang, a stalled collector, then a 23505 — and the operator's
only clue was that it kept failing. ⛔ **`DELETE FROM devices` NOW EXISTS IN EXACTLY ONE PLACE**
(`lib/engines/deviceDeletion.js`), which is also why
`tests/deviceScopeEnforcement.test.js` asserts that BOTH its shapes are still represented: with the
last inline caller gone from `app/`, an `INLINE_DELETE` that silently stopped matching anything
would leave half its derivation dead and nothing would say so. ⛔ **A WRONG COMMENT OUTLIVES THE
CODE IT DESCRIBES**, so it is corrected in place rather than deleted — the same call the sibling
page made about the same sentence.

⛔ **AN ACCOUNT THAT CAN MANAGE USERS MAY NOT BE SCOPED (v2.174.0).** `/api/users/[id]/device-scope`
is itself a `blocked` surface, so a Super Admin who scoped themselves — or scoped the last other one
— would be refused by the only endpoint that can undo it, from every account able to reach it,
recoverable only by a direct database edit. Same failure the last-super_admin guard prevents, same
authority. ⛔ Decided on the CAPABILITY, never the word "admin": `admin` does not hold
`manage_users` and IS scopable, which is the common case. ⛔ CLEARING a scope stays allowed for every
role — it can only widen.

⛔ **THE PUT REPORTS A POST-COMMIT FAILURE AS A SUCCESS WITH A CAVEAT, NOT A 500.** The audit line
and the read-back both run after `COMMIT`; reporting a throw there as a failure would tell an
administrator their restriction was rejected when it had already been applied, and they would
believe an account is unrestricted when it is not.

---

## Commercial Licensing (v2.131.0)

30-day trial by default, then a **per-firewall yearly subscription** (subscription + maintenance).
`lib/productLicense.js` is pure (validation, status, entitlement — no pool, no clock it does not
take as an argument); `lib/productLicenseData.js` is the plumbing and the route guards. Settings →
Subscription; banner in `app/(dashboard)/layout.js`.

⛔ **NAMED `productLicense`, NOT `license`.** `device_licenses`, `getLicenses()` and `/lifecycle`
already exist and are about the FIREWALL VENDOR's entitlements (FortiGuard contracts, PAN-OS
support). Those answer "is the customer's firewall still entitled to signatures"; this answers "is
the customer entitled to SecVault". One word apart is how a session edits the wrong one.

### How the suite does it, and why SecVault does it differently

**NetVault is the hub and validates locally. LogVault/DDIVault/SpanVault validate NOTHING** — each
HTTP-GETs NetVault's `/api/license`, caches the verdict for 5 minutes, and fails open on any network
problem (`<app>/api/licenseCheck.js`). That is correct for a suite module sold with the hub.

⛔ **SecVault CANNOT use the satellite model** — it is a separate product with no runtime dependency
on any sibling app, and it is sold on its own. It follows NetVault's shape: validate locally.

The **key format is byte-compatible with the existing NocVault generator** so one generator issues
keys for the whole range — `base64(ivHex + ':' + aes-256-cbc-hex)`, cipher key `sha256(secret)`,
payload `{customer, serverId, expiry, modules, maxDevices, issuedAt}`. Do not change it.

⛔ **`maxDevices` HAS ALWAYS BEEN IN THE PAYLOAD AND NETVAULT NEVER ENFORCED IT** — it appears there
only in the type, the API echo and the settings display. SecVault is the first product in the range
to make it mean something, so there is no prior art to copy and no sibling behaviour to match.

### Three independent boundaries — keep them separate

| boundary | field | rule |
|---|---|---|
| WHICH MACHINE | `serverId` | the 32-hex hash must match; **the prefix is ignored** |
| WHICH PRODUCT | `modules` | must contain `secvault`; **fails CLOSED** |
| WHEN | `expiry` | yearly; 14-day grace, 60-day renewal notice |
| HOW MANY | `maxDevices` | `active = true` devices; absent ⇒ **unlimited** |

⛔ **BOTH `SCV-` AND `NCV-` PREFIXES ARE ACCEPTED for the same machine hash.** Which one the
generator emits depends on a tool this repo does not contain, and rejecting the other would refuse
every legitimately-issued key for a reason no error message could explain. This loosens nothing:
the hash still has to match, and the PRODUCT boundary is `modules`, checked separately and strictly.

⛔ **`modules` FAILS CLOSED ON AN EMPTY LIST — the deliberate OPPOSITE of the siblings.** They treat
empty as "allow" so legacy suite keys are never bricked. SecVault has never shipped a licence, so
there are no legacy keys to protect, and failing open would turn every NocVault key already in the
field into a free SecVault licence.

⛔ **FIVE STATUSES, NOT FOUR — `invalid` IS ITS OWN STATE.** NetVault's rejected key falls through
to the trial branch, so a customer who pasted a key for the wrong server is told "trial, 12 days
remaining" and never learns their key did nothing. The key was READ AND REJECTED; reporting that as
"no key" is this file's own failed-read-as-a-fact rule wearing a commercial hat. Each rejection
carries one of four reasons — unreadable / wrong_server / wrong_product / expired — because the
customer's next action differs in each case.

### ⛔ THE LINE THE PRODUCT WILL NOT CROSS

**Collection, CVE assessment, compliance evaluation, rule analysis, syslog ingestion, alerting and
reporting run in EVERY licence state, including fully expired.** `monitoringAllowed()` returns a
literal `true` and a test pins the source shape.

This is not generosity. A firewall that silently stopped being assessed shows no CVEs, no failing
checks and no rule findings — **it renders as the healthiest device on the fleet.** That is this
codebase's most-repeated bug class with a commercial motive attached, aimed at exactly the customer
least likely to be watching. An unpaid invoice is a commercial problem; a security blind spot the
customer cannot see is a breach waiting to be attributed to us.

Expiry withholds **growth and administration** — adding a firewall, changing settings, creating an
account. All three are visible, actionable, and harmless to the customer's security posture.

⛔ **The device limit ONLY refuses a NEW firewall** (`canAddDevice`, enforced once, in
`POST /api/devices`). Nothing re-checks it against a device already in the inventory, ever.

⛔ **CHANGING YOUR OWN PASSWORD AND EDITING AN EXISTING ACCOUNT ARE NEVER GATED.** The settings
guard sits INSIDE the admin-field branch, not at the top of the handler. An expired subscription
that could strand an organisation with an account whose password cannot be reset turns a billing
lapse into a lockout from a security platform.

⛔ **THE LICENCE GUARD FAILS OPEN; THE RBAC GUARD FAILS CLOSED.** They sit one line apart in every
route that uses both, and the order is deliberate: RBAC first, because "you may not do this"
outranks "this costs more". A database blip must never lock a paying customer out of their own
platform, but it must also never let anyone past an authorisation check.

⛔ **AN UNCOUNTABLE FLEET IS UNKNOWN, NOT ZERO AND NOT OVER.** `deviceCount === null` leaves
`withinDeviceLimit` null and `canAddDevice` returns `uncountable` — try again. A failed `COUNT`
read as 0 reads as "plenty of headroom"; read as "over" it locks out a paying customer.
(`Number(null)` is 0 and 0 is finite, so a bare `Number.isFinite` guard on `maxDevices` would turn
"this licence does not state a count" into "this licence covers no firewalls".)

### Trial

⛔ **UNLIMITED FIREWALLS FOR 30 DAYS.** The thing being evaluated is whether SecVault can see a
whole estate; a trial capped at a handful demonstrates the opposite of the product.

⛔ **`install_date` IS SEEDED BY `schema.sql` WITH `ON CONFLICT DO NOTHING`**, which is what stops
every deploy restarting the clock. On an install that predates licensing this dates the trial to the
deploy that introduced it, and **that is correct** — deriving it from the oldest row would expire a
running customer the moment they upgraded, on the strength of a rule that did not exist when they
installed.

⛔ **DELETING THAT ROW DOES NOT BUY A FRESH 30 DAYS.** `resolveInstallDate` then re-derives it from
the first user account (falling back to the oldest device) and writes it back. NetVault reports the
full trial length when the row is missing, which makes one `DELETE` an unlimited extension.

### Machine identity

`SCV-` + first 32 hex of `sha256(hostname + '-' + MachineGuid)`. ⛔ **A failed registry read falls
back to a MAC address, not to the empty string.** NetVault's returns `''`, so every machine that
fails the same way AND shares a hostname gets the SAME server id and one key unlocks all of them. A
fallback identity is reported as `weak` in the panel rather than presented as a confident one.

### The secret, honestly

The shared symmetric literal is carried over from NetVault so one generator serves the range.
Anyone who can read the source can forge a key; there is no licence server and no revocation. It
raises the cost of casual copying and nothing more, which is the accepted trade for an on-premises
product with no call-home. ⛔ **The real fix, if this becomes worth attacking, is asymmetric signing
— ship only a public key. Rotating the literal is NOT that fix**: it re-issues every key in the
field for the same weakness.

`product_license_key` is excluded from `GET /api/settings` (`HIDDEN_KEYS`) and from the
`settings_readonly` view — nothing needs it back, and the verdict route never returns it.

### RBAC

New capability `manage_license`, **super_admin only** — the ninth. ⛔ Separate from
`manage_settings`, which `admin` holds: whoever can swap the key decides how many firewalls the
organisation may monitor and when the subscription lapses. That belongs with whoever can also create
accounts. `GET /api/license` is open to any signed-in user (the banner needs it, and an operator who
cannot see "lapses in nine days" is the person most likely to still be using it on day ten); the
Settings tab is visible to every role because the **Server ID** lives there and is the one thing a
customer must read off the server to buy or renew anything.

---

## Feed Sources

| Feed | URL | Schedule | Notes |
|---|---|---|---|
| **Central CVE hub** | `nocvault-eol` `/api/v1/cve-feed` | 6h, **FIRST** | Signed Ed25519 corpus. ⛔ Runs BEFORE NVD — `cve_id` is UNIQUE with one vendor, so feed ORDER IS the attribution rule. **DISCOVERY feed (it inserts), not enrichment.** See its own section below. |
| NVD API 2.0 | `services.nvd.nist.gov/rest/json/cves/2.0` | 6h | ⛔ **5 requests / rolling 30s WITHOUT a key, 50 / 30s WITH one** (verified 2026-09-17 — this table said `5 req/30s w/ NVD_API_KEY`, which is the UNKEYED rate and understates a key by 10x). So ~6.2s between requests unkeyed, ~0.7s keyed. Key goes in an `apiKey` REQUEST HEADER, not the query string (that was the 1.0 API). Always `virtualMatchString`, never `cpeName`. |
| Palo Alto PSIRT | `security.paloaltonetworks.com/api/v1/products/PAN-OS/advisories` | 6h, after NVD | Bulk beta API, ~346 advisories/call, CVE Record Format 5.x. |
| Fortinet FortiGuard | `fortiguard.com/rss/ir.xml` → CSAF 2.0 JSON | 6h, after PA | RSS discovery-only; CSAF is the real data source. |
| CISA KEV | `cisa.gov/.../known_exploited_vulnerabilities.json` | 6h | Full download, cross-referenced by cve_id |
| CVE.org | `cveawg.mitre.org/api/cve/{id}` | 6h, after KEV | **ENRICHMENT-ONLY**, never inserts. CVE Record 5.2. Bounded: ~150 gap rows/run, 13 hash buckets. |
| FIRST EPSS | `epss.empiricalsecurity.com/epss_scores-current.csv.gz` | 6h, last | **ENRICHMENT-ONLY**, never inserts. Bulk CSV; `api.first.org` fallback. |

| Cloud catalogue | M365 `endpoints.office.com` · AWS `ip-ranges.json` · Google `cloud.json` · Cloudflare `ips-v4` | 6h, LAST | **NOT a CVE feed.** Published cloud address space, so a rule referencing `outlook.office365.com` is readable. Live: 11,766 rows in 2.1s. |
| **OS branch lifecycle** | `nocvault-eol` `/api/v1/os-feed` | 6h, **LAST of all** | **NOT a CVE feed.** Which BRANCH of a vendor OS is still supported, so an advisory can be read against a branch that will never get a fix. Signed with the SAME Ed25519 key as the CVE feed and metered by the SAME `CVE_HUB_LICENSE_KEY`. Live: 54 cycles, ~23 KB. See its own section below. |

⛔ **The cloud catalogue names a PROVIDER, never an application.** An address inside AWS's ranges is
AWS — not Salesforce or anything else a customer runs there. Only some feeds publish a service
breakdown (M365 by serviceArea, AWS by `service`); where a feed gives none, `service` stays NULL and
the label is the provider alone. ⛔ **The feed's granularity is the granularity we may report**: 125
of the 144 live matches fall in Microsoft's own catch-all, so Teams can be said and Word cannot.

⛔ **AN EMPTY CATALOGUE MEANS UNKNOWN, NEVER "NOT A CLOUD APP".** This product installs on segmented
and air-gapped networks — the target customer, not an edge case — where these feeds cannot be
fetched at all. `unavailable` is a distinct state from `no_match` and a test pins them apart. A
**plausibility floor per source** guards the prune so a 200 with a truncated body cannot empty the
catalogue; below it nothing is written or deleted and the sync reports failed. Full rules and the
measured wildcard/apex trade-off: `.ai-codex/lib.md`.

⛔ **A VENDOR PSIRT RUNS ONLY IF THAT VENDOR IS IN THE INVENTORY** (v2.130.0,
`lib/feeds/vendorPsirt.js`). A vendor's own feed is a bespoke integration whose advisories can only
ever match that vendor's devices, so carrying one for a vendor nobody owns is pure cost. ⛔ The
GENERAL databases are deliberately NOT gated — NVD and CIRCL are queried for every supported vendor
whether or not one is deployed, so a firewall added next month already has history behind it.

⛔ **THE GATE FAILS OPEN.** An inventory read that FAILS runs every feed, because a database hiccup
that silently switched off CVE discovery would leave the product not doing its main job while every
signal still looked healthy. ⛔ An EMPTY inventory and an UNREADABLE one are opposite instructions
and must never be collapsed: the first says "skip every vendor feed", the second says "we do not
know". ⛔ A skip is WRITTEN to `feed_sync_log` with status `skipped` and a reason — a feed that simply
stops appearing is indistinguishable from one that silently broke — and `skipped` renders MUTED, not
amber: a permanent warning chip for the system working correctly teaches an operator to ignore the
chip that matters. ⛔ Nothing is deleted; advisories already collected for a departed vendor are
history and stay.

⛔ **Registering a vendor requires a VERIFIED machine-readable source**, same rule as a device parser.
Both obvious additions are still REFUSED, but **the recorded reason for Check Point was wrong and is
corrected here (re-probed 2026-09-18 from three hosts)**:

- **Check Point** — this file said `advisories.checkpoint.com` and its `/feed/` answer **202
  text/html, a bot challenge**. That is NO LONGER TRUE and may never have been the whole story: it now
  answers **200 with 147 KB of ordinary HTML and no challenge markers**, from the SecVault box, an
  office connection and Netlify alike. `/feed/` answers **404**. It is still refused — HTML is not a
  machine-readable source — but the refusal rests on *there being no feed*, not on a bot wall.
  ⛔ A stale reason is worse than none: it sent a session looking for a proxy/UA workaround for a
  problem that had gone away, for a source that was never going to qualify anyway.
- **Cisco** — PSIRT RSS still works (**200, `application/xml`, 146 KB**, reachable from all three
  hosts) and is still a rolling window with no history. `api.cisco.com/security/advisories/v2/all`
  answers **403 "Developer Inactive"** — registered credentials, not merely a missing header.

### ⛔ `blocked` is a FEED STATUS in its own right (v2.152.0)

A feed that RAN and was REFUSED BY ITS PUBLISHER reports `blocked` — not `partial`, which painted a
permanent amber chip for a condition SecVault cannot act on, and **not `skipped`, which means
SecVault DECIDED not to run it**. Collapsing the two would claim we chose not to collect.

⛔ **Excluded from the pill's verdict, never from its evidence**: every title NAMES the blocked feed
and says its advisories come from the other feeds. ⛔ **Every feed blocked still reports
`FEEDS BLOCKED`, never green** — excluding it from the reduction must not let a fleet collecting
nothing read as an all-clear.

⛔ **SOME REFUSED AND SOME SKIPPED IS A THIRD STATE, AND IT USED TO REPORT THE SKIP CAUSE FOR BOTH
(fixed v2.228.6).** The all-blocked branch was gated `blockedFeeds.length > 0 &&
skippedFeeds.length === 0`, so ONE skipped feed beside any number of refused ones fell through to
the skip sentence — *"Every advisory feed was deliberately skipped on its most recent cycle (…)"* —
which **claims SecVault chose not to collect**, the one thing the paragraph above exists to prevent,
and names only the skipped feeds. Measured on a synthetic full-coverage cycle (4 blocked, 3
skipped): `FEEDS SKIPPED`, the three skips named, **the four publisher refusals neither counted nor
named anywhere on screen.** `uncollected` (`NO ADVISORIES`, hueless like either half alone) names
both groups in separate sentences. ⛔ **The two causes are never summed** — a refusal is not ours to
fix and cannot be retried, a skip is a decision with a recorded reason, and they send an operator to
different places; the same call `capacityForecast.js` makes between `bytes_not_summable` and
`no_log_coverage`. ⛔ Reachable only when EVERY known feed is missing, skipped or blocked; one rated
feed still outranks both.

⛔ **AND A FEED STATE THE BUILD CANNOT INTERPRET REPORTED `FEEDS OK` (fixed v2.228.6).**
`severityOf()` ranks an unlisted state at **-1, worse than `error`**, and `lib/feedStatus.js`'s own
comment claimed that meant "the pill goes loud instead of green". It did not. The unlisted state won
the reduce, matched no `worst === ...` branch, and control arrived at the final `return` —
`{state:'ok', ok:true, label:'FEEDS OK'}`. Measured by injecting one synthetic state into
`feedState()` and calling the real function: green beside a clean feed, and green when the unlisted
feed was the **only** one. ⛔ **The test that existed asserted `severityOf()` and passed** — the
mechanism was correct and the verdict it was supposed to protect was wrong, one function apart,
which is why "verify the outcome, not the mechanism" is a rule here. The guard is now a terminal
`if (worst !== 'ok')` → state `unknown`, so the green return is unreachable for anything but a
literal `ok`, and it enumerates no state names, so it cannot drift out of step with `feedState()`
the way `STATE_SEVERITY` and the `rated` filter did. ⛔ **The verdict logic was split into the pure
`summarisePill(feeds)` to make either defect testable at all**: no `feed_sync_log.status` string can
produce an unhandled state, because `feedStatusRank` funnels every unrecognised status into rank 1
and so into `degraded` — a test that cannot construct the input cannot pin the outcome. ⛔ **Narrow and SELF-CLEARING** (`isPublisherBlocked`): true only when
every advisory-page failure was the challenge, NOTHING resolved, no upsert failed and the RSS
itself worked. One resolved page or one upsert error takes the feed straight back out, so no code
change is needed the day the challenge lifts.

⛔ **The exclusion is only right while ANOTHER feed covers that vendor**, and that is measured, not
assumed: Fortinet sits at **282/287 advisories (98%) with usable ranges**, and **all 10 FortiOS CVEs
NVD published in the last 120 days are held and matched** (2026-09-20). If FortiGuard ever became
the only source for a vendor, a block WOULD be a coverage loss and green would be the wrong colour.

⛔ **THE FORTINET BOT CHALLENGE IS ON THE ADVISORY PAGE, NOT THE FEED, AND MOVING HOSTS CANNOT FIX
IT.** Measured 2026-09-18 from the SecVault server, an office connection and a Netlify function:
`fortiguard.com/rss/ir.xml` returns **200 `text/xml`, 38 KB** everywhere (it redirects to
`filestore.fortinet.com`, which answers in ~46 ms and is not fronted by Cloudflare), while
`fortiguard.com/psirt/<id>` returns a **byte-identical 19,751-byte Cloudflare "Just a moment"
interstitial** from all three. It is a JAVASCRIPT challenge: **not IP-dependent and not UA-dependent**
— a Chrome user-agent gets the same page as a bot one. ⛔ **So relocating this fetch to the central
hub would move the failure, not fix it**, and a datacenter IP is typically treated more harshly, not
less. There is also no alternative path: `filestore.../psirt/*.json`, `/psirt/csaf/`, `psirt-csaf/`
and `fortinet.com/.well-known/csaf/provider-metadata.json` all **404** — Fortinet publishes no CSAF
provider endpoint. The cost is bounded: FortiOS is covered via NVD at **282 of 287 advisories with
usable ranges (98%)**; what is missing is Fortinet's own earlier-than-NVD disclosure timing.

⛔ **A VENDOR'S CPE PRODUCT LIST IS COVERAGE, AND UNDER-ASKING IS SILENT** (v2.132.0). Check Point
collected **7 advisories** for a firewall with a thirty-year CVE history, and nothing reported a
problem: the feed ran, the dashboard was green, and `/vulnerability` was simply almost empty. NVD
files the Check Point gateway under ~15 product names accumulated across three rebrands (FireWall-1
→ VPN-1 → Security Gateway → Quantum) and `VENDOR_CPES` asked for four. Expanded to **22 strings,
~107 CVEs**, each probed against the live NVD API with the `totalResults` it returned recorded
beside it. ⛔ **That number is true and misleading and must never travel alone**: only **12 of the
73 newly-reachable CVEs are from 2015 onward** (`firewall-1`'s 43 stop at 2006), so for a fleet on
Gaia R80+ the honest gain is about **7 → 20**. Legacy strings are kept because version matching makes
them incapable of producing a false finding — not because they are worth much. ⛔ And on a site where
NVD is unreachable the gain is **currently zero**: CIRCL returns the same records but without
parseable version bounds, so they are correctly refused as `unmatchable`. The remaining bottleneck
there is CIRCL version extraction, not the CPE list. Forcepoint likewise gained its SMC and the Stonesoft-era `stonegate`.

⛔ **THE VENDOR-LEVEL WILDCARD WAS TESTED, WORKS, AND WAS REFUSED.** `cpe:2.3:a:checkpoint` returns
129 more CVEs — ZoneAlarm, Harmony, Capsule, SmartConsole, the identity and VPN *clients*. None runs
on the firewall and the adapter talks to none of them. Filing an endpoint-agent CVE against a
firewall manufactures urgent work that is not real, which on an evidence-backed product is worse
than the gap it closes. `tests/vendorCpeCoverage.test.js` names those products and fails if one is
ever queried. **Do not "simplify" the list into a wildcard.**

⛔ **The MANAGEMENT plane is deliberately included** (`provider-1`, multi-domain, management/log
server for Check Point; the SMC for Forcepoint) — both adapters authenticate to the management
server, never the gateway, so a management-server CVE is a CVE in something SecVault talks to.

⛔ **A string that returns 0 is KEPT if the product is real.** `forcepoint:flexedge_secure_sd-wan`
answers 0 from both NVD and CIRCL today; the rebrand exists, and a removed string costs the first
advisory ever filed under it. A string that returns 0 because the SPELLING is wrong
(`sangfor:next_gen_application_firewall`) is not listed at all.

Sync order is deliberately **sequential**: NVD → Palo Alto → Fortinet → KEV → CVE.org → EPSS → cloud catalogue (last, so a slow publisher can never delay the advisory feeds).

⛔ **The last two are ENRICHMENT-ONLY and run LAST for that reason** — they add facts to advisories the
discovery feeds just landed. Neither may ever INSERT an advisory row. `advisories.cve_id` is UNIQUE and
carries exactly ONE vendor, so an inserting feed can permanently claim a CVE for the wrong vendor (live
proof: CVE-2022-0778 is an OpenSSL bug Fortinet republishes, and here it belongs to `paloalto` WITH 6 real
version ranges). `inserted` is a structural 0 for both. EPSS alone covers ~371,000 CVEs against the ~1,000
this product tracks. See `.ai-codex/roadmap.md` for the schema-level risk that remains.

⛔ **EPSS DOES NOT FEED THE PRIORITY DECISION TREE**, and that is a deliberate, measured decision, not an
oversight. Measured on the live fleet: 0 advisories are high-EPSS but banded low; the single `patch_now`
is ALSO the highest EPSS (0.861/99.7th pct); all 26 `scheduled` sit at ≤0.0167. So EPSS would only ever
*de*-prioritise here. It also disagrees with KEV in BOTH directions — 8 KEV-listed advisories score below
0.1 (lowest 0.00873) and 56 non-KEV score above 0.1 — so an EPSS gate would have demoted 8 known-exploited
CVEs. Changing the tree requires documenting it HERE first. Each feed's failure is isolated (its own try/catch) and never blocks the next; each gets its own `feed_sync_log` row.

**NVD → CIRCL fallback** (`vulnerability.circl.lu`) triggers ONLY on a true network-level failure (`err.status == null` — timeout/DNS/connection refused), never on an NVD HTTP error response. `FETCH_TIMEOUT_MS = 20000` on every feed call. Full triggering condition, endpoint, and per-vendor fetch quirks (Palo Alto's beta-bulk-endpoint-only rule, Fortinet's CSAF-over-RSS + 1-second inter-fetch delay): `.ai-codex/cve-pipeline.md`, stages 1-2.


## Central CVE feed (`cve_hub`, v2.137.0) — `lib/feeds/cveHub.js`

⛔ **THIS EXISTS BECAUSE THIS SERVER CANNOT REACH NVD AT ALL, AND NO FIREWALL RULE
CAN FIX THAT.** The sites use internal public IP ranges that **overlap NVD's own
address space**, so traffic to `services.nvd.nist.gov` routes to an internal
host. You cannot permit egress to a range your own network claims. Every NVD call
fails at the network level, every CPE string falls through to the CIRCL fallback,
and CIRCL's records carry no parseable version bounds — which `nvd.js` correctly
refuses as `unmatchable`.

Measured 2026-09-18 on the live fleet, both columns scored with **this repo's own
extractor**, so the only variable is the data source:

| vendor | usable ranges via CIRCL | usable from NVD |
|---|---|---|
| `cisco_asa` | 70 / 353 (20%) | **332 / 369 (90%)** |
| `checkpoint` | 0 / 7 (0%) | **68 / 80 (85%)** |

Fleet-wide, **439 of 1,006 advisories could never match a device**. Vendors with a
working PSIRT are healthy (`paloalto` 98%, `fortinet` 67%); the ones that depend on
NVD are gutted. ⛔ **The CPE list and the extractor were never the problem** — both
were fixed correctly in v2.132.0. Only the data reaching the box was wrong.

⛔ **THE TRANSPORT WAS PROVEN BEFORE THIS WAS BUILT**: `eol_catalogue` pulled 2,770
rows from that same hub into this same server on schedule while every NVD call
failed. The address overlap does not touch that path.

### Verification — fails CLOSED

Ed25519 detached signature over the exact received bytes, plus a `sha256` header,
identical in shape to the EOL feed so no new crypto was written. ⛔ **A feed whose
signature does not verify is REFUSED, not imported with a warning** — it is not the
publisher's feed, and applying it would write unverified data into the table that
drives the priority decision tree. ⛔ **Bytes are verified BEFORE `JSON.parse`**;
verifying a re-serialised object would check our own `stringify` output, which
differs from the publisher's for identical data. ⛔ **A verified-but-EMPTY feed is
refused** — a publisher bug emitting zero rows is otherwise a correctly-signed
instruction to change nothing, reported as a clean success.

⛔ **The public key is PINNED IN SOURCE.** The hub also serves it at
`/api/v1/cve-feed/pubkey`, and fetching it from there at verification time would
verify nothing — whoever could swap the feed could swap the key with it. The
repository is the trusted channel. `CVE_HUB_PUBLIC_KEY` overrides it only for a
customer running their own hub.

### The five apply rules — each decided by measurement, not judgement

From the collision report against the live fleet (909 distinct CVEs in the feed):
**74 absent, 835 present with the SAME vendor, 0 with a different vendor, 365
repairable, 1 that would degrade.**

1. **INSERT when the CVE is absent** (74).
2. **REPAIR ranges only when ours are empty and the hub's are real** (365).
3. ⛔ **NEVER replace a non-empty range with an empty one.** Not a preference —
   there is exactly **1** live case, and one is enough: it turns a matched advisory
   into an unmatchable one and the device silently stops being flagged. **The guard
   is expressed TWICE** (JS predicate + a `WHERE` clause on the `UPDATE`), the same
   doubling config retention uses for its delete protections.
4. ⛔ **NEVER change an existing row's vendor.** `advisories.cve_id` is UNIQUE with
   a single vendor, so a re-attribution is permanent and silent.
5. **A CVE the hub holds under TWO vendors** (1 case: CVE-2004-0112,
   checkpoint+forcepoint) keeps whichever we already hold; holding neither, it takes
   the **alphabetically first**, so the choice cannot depend on row order.

⛔ **`matchability` MUST BE `'matched'`, NOT MERELY A NON-EMPTY ARRAY.** An
`unmatchable` hub row with an incidentally-populated array would otherwise overwrite
a good local one — importing a known-bad extraction over a known-good gap, which is
worse than not running at all. Pinned by `tests/cveHub.test.js` (18 cases, 6
mutations verified).

⛔ **ORDER: FIRST, BEFORE NVD.** `cve_id` is UNIQUE with one vendor, so whichever
feed lands a CVE first owns it permanently, and the hub is the only source here with
usable ranges. ⛔ **It is a DISCOVERY feed — it INSERTS**, the opposite of
`cveorg`/`epss`, which is why it does not run last with them. ⛔ **Its failure is
isolated**: if the hub is unreachable the local NVD path still runs immediately
after and CIRCL still backs it up. A central feed that could block local discovery
would be worse than not having one.

### ⛔ The local NVD sync is SKIPPED when the hub delivered (v2.138.0)

On a site whose egress cannot reach NVD, `runNvdSync` can never succeed: it spends
~2 minutes on requests guaranteed to time out and then reports `partial` for ever.
**A permanent amber chip for a system working exactly as designed teaches an
operator to ignore the chip that matters** — the same reason the vendor-PSIRT gate
writes `skipped` rather than letting a feed quietly stop appearing.

⛔ **THE CONDITION IS THE WHOLE SAFETY OF IT.** The skip requires `hubDelivered` —
a VERIFIED, NON-EMPTY corpus **from this cycle**, never a config flag saying "we
use the hub now". If the hub is unconfigured, unreachable, or returned errors, NVD
runs exactly as before with CIRCL behind it. Otherwise the day the hub breaks,
discovery stops silently while every signal stays green.

⛔ **IT ALSO SKIPS CIRCL**, which only runs inside `runNvdSync` as NVD's
network-failure fallback. Those advisories are almost all `unmatchable` (CIRCL
publishes no parseable version bounds), so the loss is small — but it IS a loss,
and it is why the gate is on the hub having DELIVERED rather than on the hub being
configured.

⛔ **THE OTHER FEEDS ARE NOT FALLBACKS AND MUST NEVER BE TREATED AS ONE.** The hub
carries version ranges and nothing else. **CISA KEV is branch 1 of the priority
tree** and the hub does not carry it; Palo Alto PSIRT is vendor-authoritative and
better than NVD for that vendor; EPSS and CVE.org are enrichment the hub has no
column for. Suppressing them while the hub is healthy would stop the product
learning which CVEs are known-exploited — this codebase's signature bug aimed at
its own strongest signal.

### ⛔ `skipped` had no rank, and rendered DEGRADED (fixed v2.138.0)

`FEED_STATUS_ORDER` carried no `skipped` entry, so `feedStatusRank('skipped')` fell
through to the unknown-status rank (1) and `feedState` returned `degraded` — the
exact opposite of what this file has documented since the vendor-PSIRT gate
shipped. **It was latent only because nothing had ever been skipped**: both PSIRT
vendors are in the reference inventory, so `planVendorPsirts` never skipped either.
`skipped` is now its own state, excluded from the pill's worst-state reduction
alongside `missing` — and ⛔ **a fleet where EVERY feed is skipped reports `none`,
never `ok`**, because excluding them all would otherwise leave the reduce seed and
render a product collecting nothing as green. Pinned by `tests/feedSkipped.test.js`.

### ⛔ A frozen hub must be VISIBLE (v2.139.0)

Without this the feed that fixed the blind spot becomes one: a hub that stopped
publishing would be invisible here — the same `feed_version` fetched every six
hours, signature verifying perfectly, nothing applied, `success` logged for ever.
A green light over a corpus that stopped moving.

⛔ **IT READS `checked_at`, NOT `generated_at`, AND THE DIFFERENCE IS THE WHOLE
POINT.** The hub's publish is idempotent — an unchanged corpus republishes nothing
and keeps its version — so `generated_at` only advances when the CONTENT changes.
On a quiet week at NVD a dead hub and a healthy one are indistinguishable by that
field. `checked_at` is `MAX(cve_ingest_state.last_success_at)` on the hub: when it
last completed an ingest target. It advances every healthy run and stops when the
hub does. It arrives in the `X-Feed-Checked-At` header rather than the signed body,
because putting it in the body would change the bytes every run and defeat the
idempotent publish it exists to compensate for.

⛔ **STALE REPORTS; IT NEVER REFUSES.** A stale feed is still VALID data — the
advisories did not become wrong because the hub stopped collecting new ones — so
the feed is APPLIED and the verdict is pushed into `errors`, which is what turns
the sync `partial` and puts it on the banner. Refusing would throw away good
information to protest a different problem.

⛔ **MISSING, UNPARSEABLE, OR IN THE FUTURE ARE ALL `unknown`, NEVER `fresh`.** An
absent header is exactly what an older hub build serves. A `checked_at` in the
future is a clock disagreement, not freshness — the same call `vpn_sessions` makes
on a negative duration. ⛔ And an ABSENT VERDICT contributes an error too: the
defensive branch is where "default it to fine" survives review.

⛔ **A STALE HUB MAKES `hubDelivered` FALSE**, so the local NVD path runs again
with CIRCL behind it. On this site that attempt still fails — but loudly, and
CIRCL may still land something, which beats quietly trusting a frozen central feed
because it happened to verify.

Threshold `STALE_AFTER_MS` = 24h: the hub publishes 6-hourly, so that is four
missed runs. Pinned by `tests/cveHub.test.js` (29 cases, freshness mutations
verified — including one that initially ESCAPED because the test asserted the
`errors.push` LINE existed rather than that it ran; the logic was extracted into
`freshnessErrors()` so it could be tested by behaviour instead of by shape).

### ⛔ `checked_at` CANNOT CARRY CONTENT — a live INGEST hid a dead CORPUS for three weeks (v2.228.13)

The section above is right that `generated_at` cannot carry LIVENESS, and it says so in
`feedFreshness`' own docblock: an idempotent republish leaves that field still on a quiet week, so
a dead hub and a healthy one are indistinguishable by it. **The converse is just as true and was
never guarded.** `checked_at` says the hub is still ingesting; it says nothing about whether the
corpus is still GROWING, and this consumer read a hub in that state as `fresh`.

⛔ **MEASURED ON THE LIVE HUB, 2026-11-15, from its own public pointer and its own Neon database**
(`nocvault-eol.netlify.app/api/v1/cve-feed/latest`, project `square-leaf-46669543`):

| field | value | age |
|---|---|---|
| `generated_at` (last publish) | `2026-10-02T14:45:15Z` | 44 days |
| `checked_at` (last successful ingest) | `2026-10-23T15:10:27Z` | 23 days |
| newest CVE **publication date** in the corpus | `2026-09-22` | **54 days** |

So for the three weeks between 10-02 and 10-23 the hub ingested on schedule, `checked_at` advanced
hourly, this feed reported FRESH — and **no CVE published after 2026-09-22 had ever reached it.**
A green signal over a corpus that stopped moving, which is the exact sentence the v2.139.0 guard
was written to prevent, one field across.

⛔ **THE HUB WAS NEVER UNREACHABLE, AND "FROZEN" WAS THE WRONG WORD FOR IT.** It answers 200 on its
pointer and its pubkey and a correct 401 on the feed without a licence key; its hourly ingest runs
on schedule. What failed is narrower: **all 32 ingest targets erroring, 16 of them on NVD's
`HTTP 404` — which is what NVD returns for an INVALID API KEY, not 401 and not 403.** Serving,
ingesting and publishing are three different things and only the middle one broke. ⛔ The publish
side shows no fault at all: 5 feed versions ever and none since 10-02 is exactly what an idempotent
publish does over a corpus whose content stopped changing. **Do not read a still `generated_at` as
a broken publisher.**

⛔ **AND IT RECOVERED ON 2026-11-16, WHICH IS RECORDED HERE BECAUSE THE DIAGNOSIS ABOVE WOULD
OTHERWISE READ AS THE CURRENT STATE.** A corrected NVD API key on the hub cleared it: **32 of 32
targets now carry `last_error IS NULL` with `consecutive_failures = 0`**, `last_success_at` moved
2026-10-23 → 2026-11-15T22:10:42Z, and the publisher followed — `feed_version`
**2026-10-02.1 → 2026-11-15.4**, 955 → **960** rows, newest CVE `published_at`
2026-09-22 → **2026-10-28**. Production's `cve_hub` went `partial` → **`success`** on the
next two cycles. ⛔ **The two guards are what made the recovery legible rather than invisible**:
the staleness error named the fault for three weeks, and `corpusAdvance()` is what would have
caught it had the ingest stayed alive. ⛔ Both remain armed; a corpus 19 days behind the
calendar is a backlog being worked off, not a second fault.

⛔ **`corpusAdvance()` IS THE SECOND SIGNAL, AND IT READS THE SIGNED BODY.** `generated_at` travels
inside the Ed25519-signed payload (`checked_at` is a header), so it cannot be set independently of
the feed it describes. Threshold **14 days**, and that is **a STATED CADENCE, not a derivation** —
labelled as such for the same reason A6's `reviewOverdue` is: the hub's own design note says it
"converges on a corpus that changes a few times a week", so a fortnight with no new version is
outside what that design anticipates and a week is not. Deliberately far looser than
`STALE_AFTER_MS`, because a publish gap is normal and an ingest gap never is.

⛔ **`superseded` IS NOT A PASS, AND THE FUNCTION ENFORCES THE ORDERING RATHER THAN DOCUMENTING
IT.** When freshness is already `stale`/`unknown`, the corpus verdict returns `superseded` and
contributes nothing: a stale ingest is the more specific fault and owns the sentence. Two errors for
one cause would send an operator to two places — the call `capacityForecast.js` makes between
`no_log_coverage` and `bytes_not_summable`, and the one `feedStatus` makes between a publisher
refusal and a deliberate skip. A caller must not have to remember that ordering.

⛔ **IT REPORTS AND NEVER REFUSES**, like the staleness guard: the advisories already held did not
become wrong. But it DOES push into `errors`, which makes `hubDelivered` false and therefore
re-enables the local NVD sync — deliberately, and for a stronger reason than the stale branch has:
if the central corpus has stopped gaining CVEs, local discovery is the only remaining chance of
finding one, however poor its odds on a site that cannot reach NVD.

⛔ **ONE SKEW TOLERANCE, SHARED.** `feedFreshness` carried a bare `-5 * 60 * 1000`; both age checks
now read `CLOCK_SKEW_TOLERANCE_MS`. A bare `ageMs < 0` would make a one-second clock difference
contribute an error and switch the hub-delivered skip off while the hub was perfectly healthy — and
a guard that cries wolf gets waived.

⛔ **THE WIRING WAS THE UNGUARDED PART, AND THAT WAS MEASURED RATHER THAN ASSUMED.** With the error
list composed inline, deleting the `...corpusAdvanceErrors(advance)` line left **all 44 tests
GREEN**: every arm of the verdict was pinned and nothing asserted that anybody consulted it — the
same shape as `getThreatCoverage` awaited into a variable a widget never referenced. It matters more
here because `hubDelivered` turns on `errors.length === 0`, so one lost line would silently restore
the blind spot *and* re-suppress local discovery, with every signal green. The composition is now
the pure, exported `syncErrors()`, and dropping either contributor goes red.

### ⛔ AND `fixed_in_versions` HAD THE SAME HOLE, IN THREE WRITERS (v2.228.15)

The column beside it — the one that names what to UPGRADE TO — was guarded in `cveHub.js` **alone**.
`fortinet.js` protected it only behind `$17::boolean` (`degraded`); `paloalto.js` and `nvd.js` did not
protect it at all. So any record that simply does not state a fixed release erased an advisory's only
remediation target.

⛔ **AND `[]` IS THE ORDINARY OUTCOME, NOT AN EDGE CASE** — `fortinet.js` records the CSAF
"Upgrade to X.Y.Z" instruction as "a bonus (not required)", so a perfectly healthy NON-degraded
`advisory_page` record routinely carries an empty list and fell straight through to `ELSE EXCLUDED`.
Reachable on every sync.

⛔ **PROVEN BY EXECUTING THE REAL STATEMENT, WITH THE PRE-FIX ARM AS A NEGATIVE CONTROL** (extracted
from the shipping source, `PREPARE`d, run against a live `advisories` table):

| | non-degraded record carrying `[]` | record naming a release |
|---|---|---|
| old (`degraded`-only gate) | `["7.4.11"]` → **`[]`** | `["7.4.12"]` |
| new | **`["7.4.11"]` held** | `["7.4.12"]` |

One direction only, so a vendor keeps authority wherever it has the better data.

⛔ **ONE PREDICATE, `hasFixedVersionsSql`, SHARED BY ALL FOUR WRITERS** — `cveHub.js`'s inline copy
was migrated too, so "names a real release" cannot mean two things in two files. It WALKS the array
rather than trusting `jsonb_array_length > 0`, because a list of empty strings names no release
either; that is the reasoning `max: null` already carries for a boundary. ⛔ **SQL-only, deliberately**:
the boundary predicate needs a JS half because `hubIsBetter()` decides in JS and the UPDATE restates
it in SQL — two halves that were once found disagreeing. Nothing decides `fixed_in_versions` in JS, so
a JS twin would be an unused definition free to drift from the one that runs.

⛔ **THE GUARD FOR THE NEXT WRITER WAS SATISFIED BY A MENTION ON ITS FIRST DRAFT.**
`tests/fixBoundary.test.js` scans every `lib/feeds/*.js` setting this column — but
`code.includes('hasFixedVersionsSql')` is satisfied by the IMPORT LINE, so deleting the guard from
`paloalto.js`'s CASE left the suite GREEN (verified by mutation). It now requires the predicate inside
the `fixed_in_versions = CASE ... END` arm, with a companion assertion that at least four writers are
found so the scan cannot go vacuous. Same defect as a `useFocusTrap` check passing on a file that
imports it and never calls it.

### ⛔ `nvd.js` WAS THE LAST FEED WRITER THAT COULD TRADE A FIX BOUNDARY FOR NONE (v2.228.13)

Three of the four advisory writers refuse a fix-boundary downgrade through the shared
`lib/feeds/fixBoundary.js` — `cveHub.js`, `fortinet.js` and `paloalto.js`. **`nvd.js` did not import
that module at all**, and its arm was a bare
`CASE WHEN advisories.vendor = EXCLUDED.vendor THEN EXCLUDED.affected_version_ranges`. So an NVD or
CIRCL record whose ranges name no first-fixed release could erase a remediation target the hub had
just supplied.

⛔ **THE SAME DEFECT, FOUND FOR THE THIRD TIME.** `paloalto.js` got this guard on 2026-09-27 after
`cve_hub` logged `updated=20` on **twelve consecutive runs** while not one advisory row carried an
`updated_at` inside a hub window — that feed runs ~8 seconds after the hub and reverted every repair
in the same cycle, for ever. ⛔ **And this writer is the one a STALE HUB TURNS BACK ON**, so the two
faults compose: the hub reports stale, `hubDelivered` goes false, `runNvdSync` resumes, and the
repairs it undoes are the only usable version ranges on a site that cannot reach NVD.

⛔ **VERIFIED BY EXECUTION AGAINST A REAL POSTGRES, WITH A NEGATIVE CONTROL** — the statement text
extracted from the shipping source and `PREPARE`d, then both arms run against a live `advisories`
table. Old code: an incoming rangeset with no boundary moved `max` **7.4.11 → 7.4.10** and cleared
`exclude_fixed`. New code: `7.4.11` held. Both: an incoming rangeset carrying a **better** boundary
still wins (`7.4.12`), so NVD keeps authority wherever it has the better data and only the strict
downgrade is refused.

⛔ **THE REVERT LOOP WAS CONFIRMED ON 2026-11-16 — BY WATCHING `nvd`, NOT BY READING IT — AND
IT HAD TWO STAGES, WHICH IS WHY IT NEVER CONVERGED.** Production logged
`[central CVE feed repairs not converging] … (58, 58, 58)`, and `stats.repaired` is a true
`rowCount` delta, so those were 58 real writes per cycle. The overwriter now names itself: while the
hub was stale, `runNvdSync` ran every cycle at **`partial, updated 437`**; the moment the hub
recovered it reports **`skipped` — "central CVE feed supplied the corpus this cycle"** and
`cve_hub` fell to **`success, repaired 0`**. ⛔ **The second stage is the one worth remembering:
`hubDelivered` turns on `errors.length === 0`, so the not-converging error KEPT ITSELF TRUE** — it
forced the local NVD path to run, which produced the reverts that produced the error. A guard that
reports a fault can perpetuate it when a skip decision reads the same error list.
⛔ **ATTRIBUTION STOPS SHORT OF THIS GUARD, DELIBERATELY.** It was deployed at 00:09:47 +07 and the
00:10 `nvd` run under it still updated 437 rows; the next `cve_hub` run repaired 0, which is strong
evidence it held — but the hub also published a fresh corpus at 05:45 +07 in the same window, so
the two cannot be separated from this data. The guard is correct on its own merits either way, and a
healthy hub suppressing `runNvdSync` is a CONDITION, not a fix: it is what stands between the next
stale hub and the same loop.

⛔ **NOT touched: `fixed_in_versions` in `nvd.js` and `paloalto.js`**, which remain unguarded. That
is roadmap row 61's territory (`fortinet.js`'s own `fixed_in_versions` arm is gated on the
`degraded` flag, so a non-degraded record carrying `[]` erases a real list) and was left out
deliberately rather than widened mid-change.

⛔ **NOT CONFIGURED IS NOT AN ERROR.** Without `CVE_HUB_LICENSE_KEY` the feed returns
`notRun` and is logged `skipped` **with a reason** — a feed that simply stops
appearing is indistinguishable from one that silently broke.

⛔ **`accept-encoding: gzip` IS SENT EXPLICITLY** — node's `fetch` does not negotiate
compression. Measured: 3.3 MB raw, **173 KB gzipped (5%)**. Omitting it costs a 20x
download on a link this product often shares with a syslog stream.

## OS branch lifecycle (`os_hub`, v2.229.0) — `lib/feeds/osHub.js` + `lib/osBranch.js`

⛔ **WHAT IT ADDS, AND WHY THE CVE PIPELINE COULD NOT SAY IT.** SecVault already knows every
firewall's running version and already matches advisories against it, so it can say "this firewall
is affected by CVE-X". It could not say that the BRANCH that version belongs to left vendor support
in 2022 — so the advisory's own `fixed_in` instruction names a release on a branch the vendor no
longer commits to, and the real remediation is a branch upgrade: a different size of job with a
different approval path. **A chassis under hardware support until 2029 running an OS branch that
died in 2022 is the combination nothing in this suite could see.**

⛔ **NO NEW CLIENT AND NO NEW ENVIRONMENT VARIABLES.** `lib/feeds/hubFeed.js` holds the pinned key,
the verifier and the transport for BOTH hub feeds; `cveHub.js` no longer declares a key of its own
and a test asserts it does not. A second copy of "is this feed genuine" is the one duplication this
product cannot afford: two implementations drift, and the one that drifts LOOSE writes unverified
data into the tables behind the priority decision tree.

⛔ **ONE KEY SIGNS BOTH FEEDS, AND THAT WAS MEASURED RATHER THAN ASSUMED (2026-11-16).** The OS
feed's REAL published signature over its real 23,538-byte body verifies against the constant already
pinned in SecVault's source, and a one-bit flip of that body is rejected. Before that check it was a
claim; a wrong key would have made every pull refuse with a correct-looking error.
`tests/fixtures/osFeedSigned.js` keeps the proof offline and permanent — an Ed25519 signature over
those exact bytes stays valid for as long as the key does, so the fixture does not go stale in the
way that matters.

### ⛔ `extended_end_date` IS A SEPARATE DATE — FOUR STATES, NEVER THREE

`supported` / `extended_only` / `eol` / `unknown`. PAN-OS 10.1 is standard-supported to 2024-12-01
and extended to 2026-03-31. Reporting extended-only as "supported" hides that the customer needs a
contract they may not hold; reporting it as "eol" is wrong for the customers who do. The support-end
comparison is INCLUSIVE — the vendor publishes the last supported day, and an exclusive test calls a
branch dead a day early, which on this axis is the whole answer on exactly the day somebody checks.

⛔ **AND IT NEEDS ITS OWN CLAIM, NOT A MILDER VERSION OF THE OTHER ONE.** `BRANCH_CLAIM` says a
branch past support "no longer carries a vendor commitment to fixes" — never "no fix will ever
ship", which a vendor can still do under enough pressure, and an overclaim an operator catches us in
once is how they stop trusting the honest statements beside it. `EXTENDED_CLAIM` says extended
support still receives fixes FOR A CONTRACT HOLDER. **The first draft used the end-of-life wording
for both and titled an extended-support firewall "cannot be fixed on PAN-OS 10.1"; a test caught
it.** A test rejects *never*, *guarantee*, *unpatchable*, *impossible* and *cannot be fixed* in
either string.

### ⛔ CONFIDENCE IS SURFACED EVERYWHERE THE DATE IS, AND IT DECIDES THE BAND

PAN-OS is `high` — Palo Alto's own end-of-life summary table. **Every FortiOS and every Cisco IOS-XE
row in the live corpus is `low`** — endoflife.date, an aggregator. Rendering an aggregator's date as
though the vendor had confirmed it is this codebase's signature bug wearing a lifecycle hat: a
confident, plausible, possibly wrong date, on the strength of which somebody schedules or defers an
upgrade. The sentence carries the qualifier, the table carries the word "Aggregator" and a link to
the official page the row cites, and an unrecognised confidence is read as the WEAKEST, never the
strongest.

⛔ **SO THE WORK-QUEUE BAND TURNS ON THE DATE'S SOURCE, NOT ON HOW BAD THE FINDING LOOKS.** A
vendor-confirmed dead branch with an open `patch_now` advisory is `reported` and reaches `act_now`;
an aggregator-dated one is `unmeasured` and lands in `verify`, however many KEV-listed advisories
sit on it. That is not timidity — `act_now` is a claim about EVIDENCE, and an upgrade scheduled or
deferred on an aggregator's date needs a human to confirm the date first. The same call
`gatherLicences` makes between a vendor-reported expiry and one that would not parse.

### ⛔ IT CHANGES NO PRIORITY BAND

The branch state is a SECOND AXIS beside `device_cve_assessments.priority_band` — the shape
`approval_state` takes beside `rule_change_requests.status` — and nothing in this feature writes to
an assessment. The priority decision tree is documented-before-changed by contract and was not
touched; what is added is the statement that a patch on this branch is not the remediation. A test
asserts the source issues no write at all.

⛔ **BOTH HALVES ARE REQUIRED FOR URGENCY.** A branch that died last week on a firewall with nothing
outstanding is a planning item, and ranking it urgent would put the fleet's whole upgrade backlog in
`act_now` on the day this shipped.

### ⛔ A BRANCH ABSENT FROM THE FEED IS UNKNOWN — NOT SUPPORTED AND NOT EOL

Only PAN-OS, FortiOS and Cisco IOS-XE are covered, because those are the platforms with a
machine-readable source — the same bar `vendorPsirt.js` sets before registering a vendor feed.
⛔ **`cisco_asa` IS DELIBERATELY NOT MAPPED TO Cisco IOS-XE, AND DOING SO WOULD BE WRONG RATHER THAN
APPROXIMATE.** An ASA runs ASA Software (`9.18(4)15`); IOS-XE is the Catalyst/ISR operating system
and its cycles run 16.12–17.18. The corpus covers IOS-XE because the hub found a source for it, not
because it covers the firewall this product manages. Today the two version spaces happen not to
overlap, so the refusal looks cosmetic — it is the only thing standing between this feature and a
confident lifecycle verdict for the wrong operating system the day either side ships a colliding
branch number.

⛔ **FIVE WAYS OF BEING UNKNOWN, COUNTED SEPARATELY AND NEVER SUMMED**: `no_version`,
`unreadable_version`, `product_not_covered`, `branch_absent`, `cycle_unreadable`. Fix collection,
fix the parser, accept that a vendor is not covered, ask the publisher for a branch, or look at a
corpus row that cannot be read — four different next steps. An unknown verdict carries NO date and
NO confidence, because a date beside "unknown" is a date for nothing.

### ⛔ THE MATCHING CONTRACT LIVES ON BOTH SIDES OF A NETWORK

`branchOf()` reduces a running version to its branch (`10.1.2-h3` → `10.1`) and the hub keys its
corpus on its own copy of the same function. Disagree by one character and the join MISSES
SILENTLY: every firewall reads "branch unknown", a whole feature degrading to nothing with no error
anywhere. **Leading zeros are stripped on purpose** — Cisco writes both `17.9.1` and `17.09.01a` for
ONE branch. An unreadable version is `null`, never a fabricated `0.0` (which is what
`parseVersion()` returns, and CLAUDE.md records what that cost on the CVE path). `OS_BRANCH_VERSION`
tracks the hub's own pin: **if the hub ever bumps it, this must change in the same breath.**

⛔ **The join is on (vendor, product, cycle) — ALL THREE.** `7.4` is a FortiOS branch and also a
PAN-OS branch with different dates.

### ⛔ TWO OF cveHub's HEALTH SIGNALS ARE INVERTED HERE, DELIBERATELY

Copying them unchanged would make this feed permanently amber for a hub working exactly as designed
— which this file already records as the thing that teaches an operator to ignore the chip that
matters.

1. **No corpus-advance check.** `cveHub` reports `not_advancing` after 14 days without a new
   version, because its corpus is machine-ingested hourly. THIS corpus is refreshed by a person
   against vendor EOL pages that change a few times a YEAR, so a still `generated_at` is the resting
   state. Its absence is a decision, recorded, not an omission.
2. **A missing `checked_at` is `unknown` and contributes NO error.** On the CVE feed an absent header
   means an old hub build and is pushed into `errors`. Here it is the KNOWN CURRENT STATE — the
   hub's daily source watch has not had a first run, so `/latest` reports `"checked_at": null`
   (verified 2026-11-16). ⛔ It is NOT read as healthy either: the state is `unknown`, it is carried
   in the result and the log summary, and it never claims freshness. The blind spot it leaves is
   narrow and named — a watch that has NEVER produced a stamp is indistinguishable from one about to
   — and once ANY stamp exists, ageing works and a stopped watch reports `stale`. Threshold 7 days
   (seven missed runs of a daily watch), a STATED CADENCE rather than a derivation.

### ⛔ ROWS ABSENT FROM A VERIFIED, NON-EMPTY FEED ARE DELETED

The publisher fully regenerates the corpus every time, so a branch that disappears upstream must
disappear here; a retained row would go on telling an operator that a long-dead branch is the
vendor's current statement. That is safe ONLY because the signature must verify and a
verified-but-empty corpus is refused — otherwise a publisher bug emitting zero rows would be a
correctly-signed instruction to empty the table, reported as a clean success.

⛔ **A ROW WE CANNOT READ IS ALSO DROPPED, AND THE ALTERNATIVE WAS CONSIDERED.** Keeping our previous
copy would preserve a statement that was valid when stored — but we would then be rendering a date
the publisher has just contradicted, with nothing on screen saying so. Dropping it degrades that
branch to `unknown`, a stated gap, and the refusal is pushed into `errors` so the feed reads
`partial` rather than quietly losing coverage. **Degrade toward "we do not know", never toward a
confident answer nobody stands behind.** ⛔ **AN ALL-REFUSED CORPUS THROWS AND CHANGES NOTHING**:
applying it would delete every row on the strength of a disagreement between two validators, taking
the feature down with no vendor data having changed.

⛔ **`lts` IS TRI-STATE.** It is NULL for every PAN-OS row because Palo Alto's table does not state
it; coercing that to `false` would assert "this is not a long-term-support branch" from a field
nobody published — the `hit_count DEFAULT 0` bug in a column nobody would think to check.

⛔ **MEASURED ON PRODUCTION 2026-11-17, WHICH IS WHAT CLOSED THE ONE STEP v2.229.0 SHIPPED
UNVERIFIED.** Everything either side of it had been exercised offline — the signature against the
real published body, the apply path against a real Postgres — but the AUTHENTICATED HTTP PULL from
the deployed server, using that box's own `CVE_HUB_LICENSE_KEY`, had never once run. It does:
**four consecutive `os_hub` cycles, all `success`** (22:10:10 on the deploy itself, then 00:02,
06:01 and 12:02), each `stored 54 · refused 0 · removed 0` in 1.3-3.1s, with `os_branch_cycles`
holding **54 rows at `feed_version 2026-11-16.1`** — 27 PAN-OS `high`, 19 Cisco IOS-XE and 8
FortiOS `low`, 20 carrying an `extended_end_date`, and **26 with `lts` NULL**, so the tri-state
above survived a real round trip instead of being flattened by the writer. `npm run dbcheck` over
the VPN went **123 ok / 4 failed → 127 ok / 0 failed / 0 grant problems**, those four having been
nothing but the absent table.

⛔ **`inserted 54, updated 0` ON EVERY CYCLE IS THE FULL RE-APPLY, NOT 54 NEW BRANCHES — AND NOT A
STALLED FEED EITHER.** The publisher regenerates the whole corpus, so each pull re-applies all 54
rows; `feed_version` is unchanged because the vendor dates have not moved since 2026-11-16.1, which
on a corpus a person refreshes a few times a YEAR is the resting state this feed deliberately does
not report as `not_advancing`. Read `feed_version` for liveness here, never the row count.

### ⛔ THE PILL'S SCOPE WIDENED, AND THAT IS THE RIGHT SCOPE

`os_hub` is in `KNOWN_FEEDS`, so the header pill now means "is the vulnerability picture current"
rather than only "is the advisory corpus current". A dead lifecycle feed does not make a CVE wrong;
it makes the REMEDIATION wrong, which is the half an operator acts on. ⛔ `cloud_apps` is still
deliberately absent: it names published cloud address space and nothing about a vulnerability.

---

## Engine Worker (`services/engine-worker.js`)

Runs as `SecVault-Engine` NSSM service. CommonJS only (not ES modules).

### Scheduled Jobs

| Job | Default interval | Config key |
|---|---|---|
| Feed sync (NVD + KEV) | 6 hours | `FEED_POLL_INTERVAL_HOURS` |
| CVE match + prioritization | After each feed sync | (triggered) |
| Rule + version pull (all devices) | 24 hours | `CONFIG_PULL_INTERVAL_HOURS` |
| Rule analysis (Phase 5) | After each rule pull | (inside `collectAndStore`) |
| Config diff + auto backup (Phase 6) | After each config pull | (inside `collectAndStore`) |
| CVE re-match on config change (Phase 6) | Only when a pull detects a config diff | (triggered by rule-version-pull job) |
| VPN session poll (vendors with `getVpnSessionSummary()`) | 5-59 min | `VPN_POLL_INTERVAL_MINUTES` |
| Device metric poll (job name `snmp-poll`) — `getPerformanceMetrics()` on every active device, else `getSnmpMetrics()` on `snmp_enabled` devices | 5-59 min | `SNMP_POLL_INTERVAL_MINUTES` |
| Fleet dashboard snapshot | Daily, fixed **01:10 server-local**, plus a guarded catch-up at **:41, hours 2-23** | (not configurable) |
| Snapshot retention (`vpn_session_snapshots`/`snmp_metric_snapshots`) | Daily, fixed 00:30 **server-local** | `SNMP_VPN_RETENTION_DAYS` |
| VPN session-history retention (`vpn_sessions`) | inside the same 00:30 job, **own window** | `VPN_SESSION_RETENTION_DAYS` |
| Indicator-hit retention (`indicator_hits`) | inside the same 00:30 job, **own window** | `INDICATOR_HIT_RETENTION_DAYS` |
| Config retention (`device_configs`/`config_backups`) | Daily, fixed 00:45 **server-local** | `CONFIG_RETENTION_DAYS` / `CONFIG_BACKUP_RETENTION_DAYS` |
| Outbound alerting (`notification-dispatch`) | 5-59 min | `NOTIFICATIONS_POLL_INTERVAL_MINUTES` |
| `log_hit` correlation (`log-hit`) | Hourly, fixed `20 * * * *` | `LOG_HIT_LOOKBACK_DAYS` |
| Compliance report (`compliance-report`) | Monthly, fixed `0 6 1 * *` | (not configurable) |
| Scheduled report delivery (`report-schedule`) | Hourly, fixed `5 * * * *`, plus once at startup | per-row in `report_schedules` |

### ⛔ A DAILY CRON TICK IS ONE BLOCKED SECOND FROM LOSING A DAY (fixed 2026-10-19)

`[dashboard-snapshot]` sat at `10 0 * * *` — **inside `rule-version-pull`'s run window**, which
starts at 00:00 and takes **12.8–15.8 minutes** on the reference fleet (measured 769–950s over 12
consecutive days). So the tick fell inside a collection pass EVERY day, and `node-cron` matches on
the SECOND: a tick whose second passes while the event loop is busy is **not deferred, it is lost**.

Measured over 30 live days: **4 days have no snapshot at all** (2026-10-11, -12, -13, -15 local).
The engine was healthy throughout — 32 feed syncs on each of those days and `[snapshot-retention]`
at 00:30 never missed once. The two cases side by side, 20 minutes apart, same two devices:

```
10-13 HIT : TSR_EKC 17:09:50Z -> snapshot fires 17:10:00Z -> next device 17:11:40Z
10-14 MISS: TSR_EKC 17:09:27Z -> 108 SECONDS OF NOTHING    -> next device 17:11:15Z
```

⛔ **A LOST SNAPSHOT IS UNRECOVERABLE.** It is a point-in-time measurement; nothing can reconstruct
what the fleet looked like that day. Those four days are gone, and they are four missing points in
every day-over-day delta drawn from the table.

⛔ **AND IT WAS MISDIAGNOSED ONCE ALREADY, WHICH IS WHY THE CAUSE IS WRITTEN OUT ABOVE.** A startup
catch-up was added blaming *"deploy restarts"* for exactly this symptom ("21 snapshots across the
last 28 days, with no weekly pattern"). The engine was provably never down on any of the four days,
so that catch-up could not fire and the gap simply continued after it shipped. A fix aimed at the
wrong cause reads as a fix and changes nothing.

Two halves, and the second is the one that matters:
1. The tick moved to **01:10**, clear of `rule-version-pull` (ends ~00:16), `[snapshot-retention]`
   (00:30) and `[config-retention]` (00:45). It is also better on the merits — 00:10 measured a
   fleet half-updated by that night's own pull.
2. ⛔ **Moving a time is not a fix, it is a better guess.** Any single-tick daily job stays one
   blocked second from losing a day, so a **guarded pass** (`41 2-23 * * *`) now writes only
   when the day has no row — `ON CONFLICT (snapshot_date) DO NOTHING`, against the table's own
   UNIQUE constraint. It can never overwrite a recorded day, so the 01:10 reading stays that day's
   reading, and a catch-up row is an honest later reading of the same day rather than a hole.

⛔ **AND THE LOSS WAS NEVER UNAVOIDABLE — node-cron HAS A RECOVERY OPTION AND NOTHING EVER SET IT
(v2.225.3).** This section, and `engine-worker.js`'s own comments, state the exposure as a property
of the library: "a tick whose second passes while the event loop is busy is **not deferred, it is
lost**". The library disagrees. node-cron 3.0.3's scheduler already computes
`missedExecutions = floor(elapsedMs / 1000)` and loops back over the skipped seconds; it fires them
only when `(i === 0 || this.autorecover)`, and `autorecover` comes from `recoverMissedExecutions`,
which **defaults to false**. That option appeared NOWHERE in this repository — not in the code, the
tests, this file or `gotchas.md` — so the root cause of four permanently lost snapshot days was a
one-option opt-in, and three sessions reasoned about scheduling around a constraint that did not
exist. Reproduced both ways against the vendored library: blocking the event loop across the
matching second gives `default fired=0, recoverMissedExecutions fired=1`.

⛔ **IT IS ENABLED ON FOUR JOBS ONLY, AND THE SCOPE IS THE SAFETY ARGUMENT.** Recovery re-fires a
tick as soon as the loop frees up, so it is only safe where a double run is harmless:
`[dashboard-snapshot]` (upserts on its own UNIQUE constraint), `[snapshot-retention]` and
`[config-retention]` (idempotent), and `[compliance-report]` (a partial unique index already allows
one success per calendar month). It is deliberately NOT enabled on the minute-scale schedules —
above all `[notification-dispatch]`, whose dedup decision is a check-then-act straddling its
outbound calls, so a recovered tick there could mail a duplicate alert. (That job gained an
in-flight guard in the same release, for the same reason.)

⛔ **IT DOES NOT BACKFILL ACROSS A RESTART** (`start()` resets the scheduler's own clock), so it
replaces neither the 01:10 move nor the guarded catch-up pass. It closes the blocked-event-loop
case those two could not — which is the case that was actually measured.

`tests/engineSchedules.test.js` pins the RELATIONS, not the numbers: the daily tick may not land
inside the collection window, the catch-up must run more often than daily, it must call the
`ifAbsent` path and never the upserting one, neither snapshot job may share a tick with ANY other
job, the catch-up may not fire at or before the daily tick's hour, and every `cron.schedule` must
be registered for shutdown. Mutations verified, including restoring `10 0 * * *` and `37 * * * *`.

⛔ **THE CATCH-UP FIRST SHIPPED AT `37 * * * *`, AND BOTH HALVES WERE WRONG.** It collided with
`[snmp-poll]`'s computed `7,22,37,52` on the shipped defaults — the justification only checked the
`*/n` schedules and missed the one job with a minute OFFSET — and at 00:37 it PRE-EMPTED the 01:10
daily tick every day, computing the fleet snapshot twice nightly with the catch-up as the de-facto
primary writer. ⛔ The test could not see either: it skipped every `hour === '*'` schedule promising
a comparison that was never written, and it scraped only quoted literals so the five COMPUTED
schedules were invisible. `lib/cronPlan.js` exists so that guard can see them. Detail in
`gotchas.md`.

⛔ **These "fixed HH:MM" cron jobs run in the SERVER’S LOCAL ZONE, not UTC.** `node-cron` is
registered with no `timezone` option, so `10 0 * * *` fires at 00:10 **Asia/Bangkok** on the
reference deployment (UTC+7). This table said UTC for a long time and was simply wrong.

It is harmless TODAY only because the value written alongside it is `CURRENT_DATE`, which
PostgreSQL also evaluates in that same local zone — the tick and the date agree. ⛔ Change either
one ALONE — add a `timezone` to the cron, or move the database to UTC — and every `snapshot_date`
shifts by a day while nothing errors and nothing looks broken. If you touch one, touch both.

### ⛔ A JOB REAPER MUST MEASURE FROM THE LAST SIGN OF LIFE (v2.228.12)

`reapStaleJobs` selected `WHERE status = 'running' AND started_at < now() - 30 min` and never looked
at progress, so **a job that was working perfectly and reporting every batch was declared FAILED on
a fixed clock from the moment it began** — and the threshold was guaranteed to be crossed:
`unlinkSyslogEvents` runs 20,000-row batches with a 200 ms pause, which on production's busiest
firewall (**TUM(TUTH1), measured 2026-11-15 at 1,127,384,476 events = 56,370 batches**) is ~3.1
HOURS of pure sleep. `background_jobs` gained `progress_at`, `reportProgress` stamps it, and the
reaper keys on `COALESCE(progress_at, started_at)` — the fallback being the one case where the start
IS the last sign of life. ⛔ Never defaulted to `now()`, which would make an abandoned job look
alive for ever.

⛔ **THREE THINGS THEN WENT WRONG AFTER A WRONG REAP, AND ALL THREE ARE FIXED.** `reportProgress`'s
`AND status = 'running'` silently discarded every later update, so the UI froze on a `failed` row
while the work carried on — the guard is right and a write that did not land must not report
success, so it now returns `{applied}`. `finishJob` had **no terminal-status guard**, so a later
`succeeded` overwrote the reaped verdict with nothing to say the row had ever been declared dead,
erasing the only trace that the reaper fired wrongly. ⛔ **It still writes the new status, and
refusing would be the worse bug**: the reap says the outcome is unknown, and a worker reporting a
real result IS the evidence it lacked — so the result wins and the earlier verdict is appended to
`detail`, captured in the same statement by a CTE so there is no check-then-act window.

⛔ **THE BATCH CAP WAS 336× TOO SMALL AND THE THROW WAS A CORRECT GUARD ON AN INCORRECT BOUND.**
`maxBatchesPerTable` was 5,000, justified in its own comment as "Generous: 3.35M events / 20k = 168
iterations" — 3.35M being the busiest device in 2026-09. At 5,000 the loop threw after 8.9% of the
work on **four live firewalls** (TUM 1.127B, ITC-SK 1.008B, SMT 935M, OKF(F2) 509M). Re-derived to
2.7× the busiest measured device. ⛔ **A cap is a backstop against a loop that is not progressing,
not a budget** — what ends a healthy loop is the short-batch early return. ⛔ **`eventBatchSize` and
`eventPauseMs` were deliberately NOT touched**: both trade directly against the collector's disk —
the pause exists so its inserts and the rollup sweep get it to themselves — and that trade cannot be
measured without rewriting a billion live rows. ⛔ The unlink itself is unavoidable by design:
`syslog_events.device_id` is `ON DELETE SET NULL`, so the batching exists to pay that cost in small
committed transactions instead of one catastrophic cascade inside the delete transaction. Do not
"optimise" it away by relying on the FK.

### Reliability Rules (learned from LogVault collector)

- Each job runs in `try/catch` — **one failed job must never crash the service**. Log start/end/duration/error to `C:\Apps\SecVault\logs\engine.log`.
- On startup: run an immediate feed sync + CVE match before starting scheduled cycles.
- On `SIGTERM`/`SIGINT`: finish current job then exit cleanly (don't kill mid-write).
- Spool pattern for a future log collector: durable write-to-disk before DB insert, replay on restart.

---

## Installer Scripts

`Install-SecVault.ps1` bundles its own prerequisite installers under `installer/dependencies/`
(node/postgres/nssm/git/vcredist + `secvault_deploy`, an ed25519 SSH deploy key for the private
repo) — it doesn't assume any are already on the target server. Gitignored except `README.txt`;
copy from the existing NocVault-Suite distribution package. NSSM is extracted to
`C:\Apps\SecVault\nssm\nssm-2.24\win64\nssm.exe` — always this exact path, never assumed on `PATH`.
`secvault_deploy` is copied to **both** `%USERPROFILE%\.ssh\` (the installing admin's own profile —
pinned via SSH config, `known_hosts` pre-seeded, auth-tested before `git clone`) **and**
`C:\ProgramData\SecVault\ssh\` machine-wide, since the SYSTEM-scheduled update task (below) runs
under a different profile than whoever installed. Both copies must exist — see `gotchas.md`'s Deploy
section.

### ⛔ INTERNET ACCESS IS MANDATORY, AND THE SOURCE IS NOT BUNDLED (decided 2026-09-23)

The prerequisites above install offline; the APPLICATION does not. `Install-SecVault.ps1` clones
from `github.com:22` and runs `npm ci` against `registry.npmjs.org:443`, and it PROBES BOTH WITH A
RAW TCP CONNECT BEFORE IT INSTALLS ANYTHING — so an air-gapped server is refused with nothing
changed on it, rather than after PostgreSQL, Node, Git and NSSM are already on the box. The probe
is raw TCP because none of the tools exist yet at that point: git is one of the prerequisites it
runs ahead of. `-SkipConnectivityCheck` skips the PROBE, never the requirement — a proxy can
make a raw connect fail while git and npm work, and that is the only reason it exists.

⛔ **A PACKAGE THAT SHIPPED THE SOURCE WAS BUILT, TESTED AND WITHDRAWN.** It bundled the tree
and `node_modules` into the installer so a fresh install needed no network at all. It was dropped
because a copied tree carries no `.git`: `Update-SecVault.ps1` and Settings → Update had nothing
to pull into, so that installation could **never update itself** — silently, the update button
simply doing nothing. On a firewall-security product "cannot ever update" is a worse property than
"needs internet once", and it is the kind of failure this codebase names most often: every signal
green, the thing itself not happening. Do not reintroduce it without solving the `.git` problem.

⛔ **`secvault_deploy` IS THEREFORE REQUIRED AGAIN, AND THE PACKAGE FOLDER IS A CREDENTIAL.**
The repo is private, so the clone cannot work without the key, and anyone holding a copy of the
distribution folder has permanent read access to the whole repository. Internal distribution only.

### The distribution folder (`installer\Build-SecVaultPackage.ps1`)

Produces `dist\SecVault-Installer-v<version>\`: a self-elevating `Install-SecVault.cmd`, a small
`SecVault-Setup.exe` that only STARTS the .cmd (no payload), a generated `README.txt`, the
checklist, `installer\*.ps1` and `installer\dependencies\`. ⛔ **The version in the folder name
is the INSTALLER'S.** The application comes from `origin/main` at install time, so a server built
later gets whatever main holds then — which is the point of cloning, and is stated in the README
so nobody reads the folder name as the version they will be running.

⛔ **A BUILD THAT CANNOT NAME ITS COMMIT REFUSES TO RUN** unless `-AllowDirty` is passed: an
artifact nobody can tie back to a commit cannot be supported when a customer reports a fault. git
is RESOLVED, never invoked as a bare name — `& git` raises CommandNotFoundException and once
aborted a whole build at step 1 on a machine that HAD git, in the machine PATH but not in the
already-open shell's copy of it, which is the normal state of any console opened before a
provisioning run.

⛔ **The packager REFUSES TO SHIP a folder missing a required prerequisite, or missing the
deploy key**, and scans the result for stray `.env*`/`.pem`/`.pfx`/`.key` files. A package missing
a prerequisite is worse than no package: it ships, it runs, and it fails partway through
provisioning a customer's server.

### Backup and restore (v2.133.0)

`installer\Backup-SecVault.ps1` (daily `SecVaultBackup` SYSTEM task, 02:30) and
`installer\Restore-SecVault.ps1`. Sizing figures and the full operator guide live in
`docs/SIZING-AND-BACKUP.md`; the rules that must not drift:

⛔ **RAW SYSLOG IS EXCLUDED BY `--exclude-table-data`, NEVER `--exclude-table`.** Measured
2026-09-16: raw syslog is **197 GB of a 199 GB database (99%)** and SecVault deletes all of it
within 30 days; the irreplaceable part — system of record 902 MB plus permanent rollups 1.9 GB — is
under 1%. But the dump must still carry the `CREATE TABLE` and every partition definition:
`--exclude-table` restores an installation with no partitioned `syslog_events`, the collector
starts, every INSERT fails, and the only symptom is a syslog pipeline that is quietly dead.

⛔ **`.env.local` IS PART OF THE BACKUP.** `device_credentials` is AES-256-GCM keyed on
`CREDENTIAL_KEY`, which exists nowhere else. A dump without it restores an installation that looks
completely healthy and cannot reach a single firewall — collection fails device by device with
authentication errors that read as though the firewalls changed their passwords. The restore
**compares the two keys and ABORTS on a mismatch** (`-SkipKeyCheck` to override deliberately).
⛔ The consequence is that the backup directory is as sensitive as the database — it holds the
encryption key beside the encrypted credentials. ACL it.

⛔ **AND "ACL IT" WAS A DOCUMENTED REQUIREMENT WITH NO CODE BEHIND IT FOR ITS WHOLE LIFE — NOW
FIXED (v2.225.3).** The sentence above shipped with v2.133.0 and nothing ever did it. Measured on the
reference deployment 2026-11-13: `E:\SecVaultBackup` carried `BUILTIN\Users:(I)(OI)(CI)(RX)`
INHERITED from the volume root, across **14 `.env` copies and 28 `.pem` files** — so any non-admin
local account could read `CREDENTIAL_KEY` (which decrypts every row of `device_credentials`, i.e. the
whole fleet's firewall passwords), `PG_ADMIN_PASSWORD` (the cluster superuser, shared with five
sibling apps) and the console's TLS private key. ⛔ **The sentence reading as though it were handled
is exactly what kept anyone from checking** — a requirement in prose cannot fail a build, which is
this repo's guard-that-cannot-fire pattern aimed at its own worst secret. `Backup-SecVault.ps1` now
runs `icacls /inheritance:r` granting only SYSTEM and Administrators `(OI)(CI)F`, **on every backup
rather than only at creation** (every deployed server already HAS the directory, so a create-time fix
would reach fresh installs only — the `CREATE TABLE IF NOT EXISTS` trap), **before the dump** (the
exposure is created by writing the key there), and it VERIFIES the resulting ACL rather than trusting
icacls' exit code. ⛔ It WARNS and continues rather than refusing, because skipping the backup trades
a conditional read exposure for a CERTAIN loss of recoverability — but it clears `$backupComplete`,
so the closing banner cannot report success and the scheduled task shows non-zero. Pinned by
`tests/backupScripts.test.js` (brace-depth assertion for the unconditional property, ordering
assertions against the dump and the key copy; six mutations verified).

⛔ **AND THAT FIX REACHED ONE OF THREE SECVAULT-CREATED DATA DIRECTORIES, SO THE SENTENCE ABOVE
BECAME TRUE AGAIN FOR THE OTHER TWO (v2.228.14).** After v2.225.3, `icacls` appeared in exactly one
installer script. The **syslog spool** and the **compressed archive** are created with a bare
`New-Item` and had never been restricted at all. Measured read-only on production 2026-11-15,
before anything was changed:

| path | state |
|---|---|
| `E:\` (volume root) | `BUILTIN\Users:(OI)(CI)(RX)` + `(CI)(AD)` + `(CI)(WD)`, `Everyone:(RX)` |
| `E:\SecVaultBackup` | inheritance broken — v2.225.3 — **OK** |
| `E:\SecVault_Backups` | inheritance broken — **OK** (so row 20's original claim is STALE) |
| `E:\PostgreSQL\16\data` | inheritance broken by the PostgreSQL installer — **OK** |
| `E:\SecVaultArchive` | `BUILTIN\Users:(I)(OI)(CI)(RX)` — **EXPOSED** |
| `E:\SecVaultSpool` | the same, **plus `(AD)`/`(WD)`** — **EXPOSED AND WRITABLE** |

Confirmed on a real file rather than the container:
`E:\SecVaultArchive\syslog-20261001.log.gz` → `BUILTIN\Users:(I)(RX)`.

⛔ **THE ARCHIVE IS NOT A CACHE, IT IS THE ONLY COPY.** At `SYSLOG_RAW_MESSAGE=security` the
database keeps the raw line for ~11% of rows, so the archive is the sole remaining copy of the
rest — the threat/vpn/utm/denied events specifically, i.e. the ones carrying usernames, internal
addresses and URLs. ~211 GB of the fleet's security telemetry, readable by every local non-admin.

⛔ **AND THE SPOOL IS A WRITE VECTOR, WHICH IS WORSE THAN A READ.** The root's `(CI)(AD)`/`(CI)(WD)`
reach it, and `services/collector.js` REPLAYS any `.ready` file it finds there at startup — so a
non-admin could inject arbitrary rows into `syslog_events`, and therefore into `log_hit` (decision
rule **2** of the CVE priority tree, which sits ABOVE CVSS 9.0), `hit_count`, and every rule-usage
finding. **Fabricated evidence is a worse outcome than leaked evidence**, and this is the only
instance of this class in the product that can produce it.

⛔ **IT IS THE WINDOWS DEFAULT FOR A NON-SYSTEM VOLUME ROOT, WHICH IS PRECISELY WHY IT NEEDS CODE.**
Nothing misconfigured that server: `New-Item` on `E:\` inherits that ACL and SecVault never narrowed
it. The same will happen on every customer volume that is not `C:`. ⛔ `C:` would have hidden this
entirely — the system volume's root is not permissive — so the one deployment that exposed it is the
one that followed CLAUDE.md's own advice about not putting the data directory on `C:`.

⛔ **`installer/SecVault-Acl.ps1` IS ONE DEFINITION, DOT-SOURCED BY BOTH INSTALLERS**, same contract
as `SecVault-Tls.ps1`. ⛔ **The call site that matters is `Update-SecVault.ps1`, not the installer**:
every deployed server already HAS these directories, so hardening only at creation reaches fresh
installs only — the `CREATE TABLE IF NOT EXISTS` trap. The backup directory got away with a
create-time fix because a nightly job re-applies it; these two have no such job, so the update IS
their repair vehicle. ⛔ **Non-fatal, deliberately**: refusing would stop the collector, and while it
is down datagrams are GONE rather than queued.

⛔ **`/inheritance:r` DOES THE WORK AND `/grant:r` DOES NOT, AND THE DIFFERENCE IS A REAL LIMIT.**
`/grant:r` only replaces grants for the principals it names, so a non-admin ACE set DIRECTLY on the
directory survives both. Production's exposure is entirely inherited, which this fixes; an explicit
grant is **reported with the principal named and the `icacls /remove:g` remedy, never stripped** —
removing every unrecognised principal would be determinate but could silently cut off a customer's
backup agent. ⛔ **Found by EXERCISING the function on Windows, not by reading it**: the first draft
of its test granted `BUILTIN\Users` explicitly, the lockdown reported FAIL, and the verify step was
the only reason that was visible.

⛔ **VERIFIED BEHAVIOURALLY ON THE AUTHORITATIVE PLATFORM** (staging, PowerShell **5.1.26100.9818**):
18 assertions — the production-faithful INHERITED case, that an already-present file loses the ACE
too, that **SYSTEM can still write afterwards** (the property the collector depends on), idempotency,
that a missing path is reported and **not created** (creating one would make a wrong
`SYSLOG_SPOOL_DIR` look healthy), and that an explicit ACE fails closed. Plus the real
`[Parser]::ParseFile` gate over all three scripts: 0 errors, 0 keywords-parsed-as-commands.
⛔ `tests/dataDirAcl.test.js` is the durable guard and is TEXT-BASED, which is a stated limitation
rather than an oversight — it cannot execute PowerShell off Windows, so what it pins is that the
call sites do not quietly disappear. **Every code-shaped assertion reads comment-stripped source**,
because its own first draft asserted `/New-Item/` and `'/inheritance:r'` against the raw text and
was satisfiable by the helper's own prose — the third time that trap appeared in one day's work.

⛔ **`Backup-SecVault.ps1` KEEPS ITS INLINE COPY, DELIBERATELY, AND THE DUPLICATION IS NAMED RATHER
THAN HIDDEN.** `tests/backupScripts.test.js` pins that block by TEXT — `'/inheritance:r'` as a
literal, `$aclCheck = Invoke-Native`, and its ORDER relative to the `pg_dump` and the
`CREDENTIAL_KEY` copy. Routing it through the shared helper breaks those assertions, and weakening
a guard that protects `CREDENTIAL_KEY` to accommodate a refactor is the wrong trade. Unifying it
means converting that guard to a behavioural one first — `.ai-codex/roadmap.md` row 68.

⛔ **A BACKUP VERIFIES ITSELF WHILE A GOOD COPY STILL EXISTS.** Free space is checked before the
dump (a dump that fills its volume leaves a TRUNCATED file that looks complete); the finished
archive is read back with `pg_restore --list`; an archive with fewer than 20 entries is rejected
and deleted (an EMPTY archive passes `--list` cleanly); and old sets are pruned **only after** the
new one is verified. A corrupt file that looks like a backup is worse than no backup.

⛔ **THE RESTORE IS A DRY RUN UNTIL `-Force`**, stops services with `sc.exe`, re-runs
`migrate.js` (the dump predates any schema shipped since) and `schema-grants.sql` (dropped by
`--no-acl`), then probes `/api/health` — NSSM reports a crash-looping process as Running.
⛔ It uses the SHARED `Test-SecVaultResponding`; a hand-rolled probe here is how two production
outages happened (see that function's own comment). ⛔ `pg_restore` exits non-zero for benign
"does not exist, skipping" notices on `--clean`; the exit code is not the verdict, the probe is.

⛔ **SIZING IS BY EVENTS/SEC, NEVER BY DEVICE COUNT.** On the reference fleet the busiest firewall
produces **94x** the traffic of the quietest (12.8M vs 136K events/day), so a per-device model is
wrong for almost every customer. `events/sec x 86,400 x 415 bytes x SYSLOG_RETENTION_DAYS`, plus
~35% for the archive. ⛔ The 415 bytes/row holds only at `SYSLOG_RAW_MESSAGE=security`; at `all`
the window roughly triples.

### Update Script — Exact Order (do not change without testing)

```powershell
# installer/Update-SecVault.ps1
1. sc.exe stop SecVault-App
2. sc.exe stop SecVault-Engine
2b. sc.exe stop SecVault-Collector
3. git pull origin main
4. npm ci
5. node lib/migrate.js          ← schema migration BEFORE start
5b. lib/schema-grants.sql       ← readonly grants, best-effort (never fails the update)
5c. sc.exe start SecVault-Collector   ← BEFORE the build: while it is down, UDP syslog is LOST
6. npm run build
7. sc.exe start SecVault-Engine
8. sc.exe start SecVault-App
```

⛔ **THE COLLECTOR STARTS AT 5c, BEFORE THE BUILD, AND THAT REVERSES AN EARLIER
DELIBERATE CHOICE (2026-10-19).** It used to start at 7b, after `npm run build`, with the stated
reasoning that it "does not depend on npm run build … but is gated on it anyway rather than being
the one service that comes up after a failed update — a half-started system is harder to reason
about than a stopped one." That is a real argument and it loses to a measurement.

Collector downtime over three consecutive real deploys: **144s, 178s, 182s**. Of that ~170s, ~47s
was spent waiting for a Next.js build it takes no part in. ⛔ **While it is down the datagrams are
not queued, they are gone** — nothing is listening on 514, so the OS discards them before any
socket sees them, and UDP has no retry. At the measured **381 events/sec in the quietest hour and
1,280 in the busiest**, the build alone cost 18,000–60,000 permanently lost security events per
deploy.

⛔ **The migration gate STAYS and is the one that matters** — the collector INSERTs into
`syslog_events` on its first flush, so starting it against a failed migration yields nothing but
insert errors. The build was never a real dependency. A failed build now leaves **capture running
and the console down**: a half-started system on purpose, because the half that cannot catch up
later is the half that keeps running. It is the same trade this product makes when a broken
certificate degrades to HTTP and when collection runs in every licence state.

⛔ **Deploy OUTSIDE 07:00-17:00. It is a PLATEAU, NOT A TROUGH, and reading it as a trough cost
real deferrals.** The rule here used to be "deploy at night", justified by two anchor points
(381/sec at 05:00, 1,280/sec at 08:00, so 3.4×). The ratio was right and the SHAPE was never
measured, so two sessions read "at night" as "wait for pre-dawn" and deferred deploys by hours to
save almost nothing. Measured 2026-11-14 over 14 days, all 24 hours, from
`syslog_rollup_hourly` (avg events/sec, server-local):

| hour | /sec | | hour | /sec | | hour | /sec |
|---|---:|---|---|---:|---|---|---:|
| 00 | 461 | | 08 | **1,349** | | 16 | 1,253 |
| 01 | 477 | | 09 | 1,290 | | 17 | 1,040 |
| 02 | 479 | | 10 | 1,297 | | 18 | 658 |
| 03 | 457 | | 11 | 1,247 | | 19 | 553 |
| 04 | 409 | | 12 | 1,017 | | 20 | 478 |
| 05 | **386** | | 13 | 1,326 | | 21 | 445 |
| 06 | 426 | | 14 | 1,285 | | 22 | 458 |
| 07 | 917 | | 15 | 1,280 | | 23 | 458 |

⛔ **THE WHOLE 18:00-06:00 BAND IS WITHIN 1.2-1.7× OF THE 05:00 FLOOR** (445-658/sec against 386),
while 07:00-17:00 is **2.4-3.5×** it. So the decision is binary — inside or outside working hours —
and there is no useful gain from holding a ready deploy at 20:00 to catch 05:00: at the measured
~145s collector gap that is ~69,000 events against ~56,000, a saving of ~13,000 for an eight-hour
wait, which is worth less than shipping a security fix sooner. The 3.4× claim survives intact for
the hours it was really about. ⛔ Note 07:00 (917/sec) is already half-way up the ramp, so the
morning boundary is 06:00, not 07:00; and the real peak hour is **08:00**, not the 15:00 the old
1,280 figure actually came from. Two night deploys still cost less than one daytime deploy.

⛔ **THE UPDATER UPDATES ITSELF, SO A FIX TO IT LANDS ONE DEPLOY LATE.** Step 3's `git pull`
replaces `Update-SecVault.ps1` while that very script is running — and PowerShell parsed the OLD
copy into memory before step 1. So the run that DELIVERS a fix to the updater still EXECUTES the
unfixed version, and the fix takes effect on the NEXT deploy.

Measured 2026-09-22: v2.164.0 fixed the page-sweep step reporting a false failure, and its own
deploy reported that same false failure — which reads exactly like "the fix did not work". Proven
on the server afterwards that the new code was correct (a bare native call under
`$ErrorActionPreference = 'Stop'` threw; the same call through `Invoke-Native` returned cleanly with
the sweep passing 28/28).

⛔ So when changing this script, VERIFY THE NEW LOGIC DIRECTLY on the server rather than inferring
it from the deploy that shipped it, and expect one more deploy before the behaviour changes. The
same applies to anything else `git pull` replaces mid-run.

Step 5b re-runs `schema-grants.sql` unconditionally (idempotent) using `PG_ADMIN_PASSWORD` read back out of the deployed `.env.local`; missing/empty value or a `psql` failure only logs a warning, never fails the update.

### One-shot backfill ledger (v2.116.0) — why updates are no longer 15 minutes

Measured: `node lib/migrate.js` was **601-823s of a 740-980s deploy (84%)**, and almost none of it
was schema work. It was seven retroactive DATA REPAIRS re-scanning converged tables on every deploy
forever — their own logs read `rewrote 0`, `0 labels written`, `deleted 0, updated 0`.

⛔ **THE COST WAS NOT WHERE IT LOOKED.** The obvious suspect was the PAN-OS config redaction, since
`device_configs` is 776 MB and a candidate scan over it measures 39s. Instrumenting the run showed
otherwise:

| backfill | first run |
|---|---|
| `fortinet-ipsec-auth-repair` | **283.1s (89%)** |
| `palo-alto-config-redaction` | 35.3s |
| the other five combined | <1s |

The FortiOS repair issues `UPDATE syslog_events ... WHERE message LIKE %tunneltype=%ipsec%` with
**no `received_at` bound**, so it scans every daily partition across the whole retention window
(~28M rows/day) to reclassify zero rows. ⛔ That violates this files own rule — never touch
`syslog_events` without a narrow `received_at` window. Do not reinstate it unbounded; if it ever
needs a rerun, bound it and bump its revision. Guess-then-optimise would have fixed the wrong
thing here: measure first, which is why migrate now prints per-step durations.

`lib/backfillLedger.js` records each completed repair in `data_backfills` and skips it thereafter.

⛔ **THE SCHEMA MIGRATION IS NEVER GATED.** `schema.sql` runs unconditionally every deploy — that is
how a new table or column reaches an existing install. Only retroactive DATA repairs pass the gate.
Pinned by `tests/backfillLedger.test.js`.

⛔ **THE REVISION IS THE SAFETY MECHANISM.** Markers are keyed `(name, revision)`. If a repair's
LOGIC is corrected, BUMP ITS REVISION IN THE SAME COMMIT or every install still holding the broken
data will never run the fix. Precedent: the PAN-OS re-redaction shipped TWICE (the first pass was
XML-only and missed 343 rows in CLI brace grammar) — it is gated at revision 2 for that reason.

⛔ **ONLY A CLEAN RUN IS RECORDED.** These repairs are deliberately non-fatal, so silent failure is
possible; marking a failed repair complete is the failed-read-as-a-fact bug applied to this file's
own maintenance. ⛔ An UNREADABLE ledger **fails OPEN** — the one place in this codebase where that
is right, because re-running is idempotent and costs minutes while skipping wrongly leaves
plaintext secrets in the database.

⛔ **The FIRST update after this change still runs everything** (empty ledger) and is slow; the one
after it is fast.

⛔ **RESOLVED, AND THIS PARAGRAPH SAID OTHERWISE UNTIL 2026-11-14.** It read "Unexplained, left
gated but flagged: `backfillPaloAltoVersionRanges` reported `cleaned up 302` on EVERY run … it was
rewriting rows to identical values, which also explains 18.6% dead tuples on `advisories`." It no
longer does either. TWO independent fixes landed and neither updated this sentence: the
already-clean guard moved off `JSON.stringify` to `jsonEquivalent()` (v2.116.1 — the jsonb
key-order trap recorded two sections above), and the repair itself went behind the backfill
ledger at revision 2, so it runs ONCE per install rather than every deploy. ⛔ Verified against
production's own deploy log on 2026-11-14 (`update-20261113-222055.log`): `palo-alto-version-ranges:
already done (rev 2) — skipped`, with no `cleaned up` line anywhere in the run. Stored ranges look
correct and this remains a sensible first place to look if advisory version matching ever
regresses — but it is no longer doing anything on a deploy.

### ⛔ jsonb DOES NOT PRESERVE KEY ORDER — never compare it with JSON.stringify

`jsonb` is a parsed binary form: keys come back sorted by LENGTH then bytes, not as written. So
`JSON.stringify(valueFromDb) === JSON.stringify(valueBuiltInJs)` is **false for identical data**,
always. Live cost: `backfillPaloAltoVersionRanges` used exactly that as its "already clean" guard,
so the guard could never fire once — it rewrote the same 302 advisory rows with byte-identical data
every deploy for months, logged `cleaned up 302` each time, and left `advisories` at 18.6% dead
tuples. ⛔ **The data was never wrong; the comparison was** — which is why nobody looked. A guard
that cannot fire is worse than no guard: the code reads as handled and the log reads as success.

Use `lib/canonicalJson.js` (`jsonEquivalent`) for any has-this-changed check against a jsonb column.
⛔ Object keys are order-insensitive, ARRAYS ARE NOT — array order carries meaning and sorting one
would make genuinely different rangesets compare equal, suppressing a real repair.

### NSSM registration

```powershell
& $NssmExe install SecVault-App node
& $NssmExe set SecVault-App AppParameters "node_modules\next\dist\bin\next start -p 3010"
& $NssmExe set SecVault-App AppDirectory "C:\Apps\SecVault"
& $NssmExe set SecVault-App AppEnvironmentExtra "NODE_ENV=production"
```

**⚠️ `AppEnvironmentExtra` casing and `AppParameters` target are both load-bearing** — wrong path casing causes duplicate React instances and silent rendering failures; pointing at `node_modules\.bin\next` (npm's POSIX shell wrapper, not JS) crashes on every start while `sc.exe start` still reports success. Full explanation of both: `gotchas.md`'s Services section. Always use `node_modules\next\dist\bin\next`.

Uninstall removes services via `sc.exe delete` — no NSSM path needed.

---

## In-App Updater

Detection is **live, no DB caching**, via git's own transport — NOT the GitHub REST API (tried and
abandoned suite-wide after rate-limiting under a shared corporate egress IP). `lib/updateCheck.js`:
`git rev-parse HEAD` (local) vs `git ls-remote origin main` (remote); `git fetch --quiet origin
main` + `git show FETCH_HEAD:package.json` for remote version, only once a commit diff is known.
`update_available` = hashes differ — independent of `package.json` version.

Two routes: `GET /api/system/update-status` (full live check, any git/network failure degrades to
safe defaults, never a false-positive; `release_notes` hand-maintained per version) and `GET
/api/system/update-available` (lightweight, cached, polled by the banner every 6h).

**Trigger is a one-time SYSTEM scheduled task, not `child_process.spawn`** — a spawned child
could not survive its own parent service being restarted by the very script it is running.
⛔ **CORRECTED 2026-10-19: this said the API "runs as a limited service account". It does not.**
`sc.exe qc` reports `SERVICE_START_NAME : LocalSystem` for all three of `SecVault-App`,
`SecVault-Engine` and `SecVault-Collector`. The scheduled task is still right, for the second
reason alone. The privilege claim mattered because it was used to reason about file ACLs: every
service already runs as SYSTEM, which is why removing `BUILTIN\Users` read from `.env.local`
costs nothing (see `gotchas.md`):
```powershell
# ONCE, by Install-SecVault.ps1 AND Update-SecVault.ps1 (both-paths rule):
schtasks /create /tn "SecVaultUpdate" /tr "powershell.exe -NonInteractive -ExecutionPolicy Bypass -File \"<repoRoot>\installer\Update-SecVault.ps1\"" /sc once /st 00:00 /f /ru SYSTEM
# EVERY DEPLOY, and this is all the route does:
schtasks /run /tn "SecVaultUpdate"
```

⛔ **THE TASK IS REGISTERED ONCE AND THE ROUTE ONLY RUNS IT (v2.244.17). IT USED TO DELETE AND
RE-CREATE IT ON EVERY SINGLE DEPLOY, AND THAT WAS TWO DEFECTS WEARING ONE LINE.**

⛔ **The visible one was a security signature.** A SYSTEM task being registered, run and then
discarded is the highest-signal event in any lateral-movement playbook, and remote encoded
PowerShell driving it is the rest of the pattern — so the normal shape of a SecVault deploy was
indistinguishable from an intrusion. The reference deployment's SOC raised it on **2026-12-04
(INC-390775)** against a host whose asset record still named ManageEngine Firewall Analyzer, and
they were right to. Registered once, the recurring event is a task **RUN**, which a SOC can
allowlist by name. ⛔ This is the FIRST time a change in this repo has been driven by how our own
telemetry reads to somebody else's detection, and the rule generalises: a deploy mechanism is also
an observable, and "it is authorized" does not make it legible.

⛔ **The hidden one was worse, and it was not the `/delete` being redundant.** `schtasks /create
/f` already overwrites, so for the REGISTRATION the delete bought nothing — but it also reset a
task that was still **Running**, so a second press of Settings → Update started a CONCURRENT
`Update-SecVault.ps1` over the first: two `git pull`s, two `npm ci`s and two `npm run build`s
against one tree, and **concurrent builds corrupt `.next`**. The documented alternative —
`gotchas.md`'s "`schtasks /run` on an already-running task is a SILENT NO-OP" — is strictly the
safer of the two outcomes, which is why dropping the delete makes the unparseable case harmless by
itself rather than needing a guard to be correct.

⛔ **AND v2.244.17's OWN STATE READ WAS WRONG, IN THE DIRECTION THAT BRICKS THE DEPLOY PATH
(fixed v2.244.18).** It decided "is this task running" with `/\bRunning\b/` over the whole
`schtasks /query /v` blob. **That output always carries a field NAMED `Repeat: Stop If Still
Running`** — on every task, in every state — so an IDLE task read as running and this route
answered a false **409 to every press of Settings → Update, permanently.** Measured on staging
against a real `Status: Ready` listing. ⛔ **IT IS A ONE-WAY DOOR**: production is deployed only
from the console now, and recovery would need `schtasks /delete` on the box — the shell access that
decision removed. ⛔ **Broken on ENGLISH Windows and accidentally correct on a localised one**,
the exact inverse of the fail-safe this file claimed. ⛔ `\bDisabled\b` matched `Idle Time:
Disabled` the same way, so both arms were constants. The parse is now
`lib/scheduledTaskState.js`, pure and exported, anchored to the **`Status:` FIELD** and exercised
against REAL captured output in `tests/fixtures/schtasksQuery.js` — whose READY blob contains the
word *Running*, which is what makes it a trap worth keeping.

⛔ **THE TESTS COULD NOT SEE IT, AND THAT IS THE REUSABLE LESSON.** Four assertions were
satisfied by text that survives deleting the thing they describe — above all the 409 one, which
asserted that `alreadyRunning` and `status: 409` appeared SOMEWHERE. **A route that refuses every
press satisfies that exactly as well as one that refuses correctly.** Mechanism, not outcome, on
the guard whose failure mode was "refuses always". A route cannot be `require`d into `npm test`
(next-auth), so the decision was assertable only as source text — which is why the parse was
EXTRACTED rather than fixed in place.

⛔ **TWO THINGS ABOUT `schtasks` AND A RUNNING TASK, BOTH MEASURED ON STAGING 2026-12-08, because
one of them was a claim this file made without measuring it:**
1. **`/create /f` over a RUNNING task: exit 0, the task stays `Running`, and the running instance
   SURVIVES.** So `Update-SecVault.ps1` re-registering `SecVaultUpdate` while executing UNDER it is
   harmless, and the 409 guard stays live for the whole deploy.
2. **`/delete /f` over a RUNNING task: exit 0, the registration is GONE, and the running instance
   SURVIVES.** ⛔ This file said the old delete "reset a task that was still Running". That was
   imprecise and is corrected here: the delete **ORPHANS** the live instance and clears the
   registration, so the `/run` that followed had nothing left to no-op against and started a
   **second `Update-SecVault.ps1` beside the first**. The harm claimed was real; the mechanism
   stated was not the measured one.

⛔ **A RUNNING UPDATE IS REFUSED BY NAME (409 + `alreadyRunning`), NOT SILENTLY NO-OPPED.**
Otherwise the route answers `{started:true}`, the progress UI waits for a restart that already
happened, and the operator reads *"verify failed"* about an update running perfectly. ⛔ The state
read is BEST EFFORT and fails toward the harmless side on purpose: the `Status` field of
`schtasks /query /v` is **localised**, so on a non-English Windows it answers `unknown` and
proceeds to `/run`. Do not make that guard load-bearing without a locale-independent parse.

⛔ **THE SELF-HEAL IS WHAT MAKES THIS SAFE TO DEPLOY AT ALL.** Registering only in the installers
would reach fresh installs only — the `CREATE TABLE IF NOT EXISTS` trap — and the reference
deployment upgrades and never reinstalls. So the updater registers it every run (idempotent, never
fatal), AND the route creates it when absent. An existing server therefore creates the task
**exactly once more**: that update registers the permanent copy, and every press after it is a bare
`/run`.

⛔ **VERIFIED END TO END ON STAGING, 2026-12-08, AND THE TWO-DEPLOY LAG BEHAVED EXACTLY AS THIS
SECTION PREDICTS.** Staging was at v2.226.0. Deploy 1 ran the OLD updater (it is already parsed and
running when `git pull` replaces it), so `SecVaultUpdate` was still **NOT REGISTERED** afterwards —
the self-update lag, observed rather than assumed. Deploy 2 ran the new one and logged
`[OK] SecVaultUpdate registered as an on-demand task (no trigger)`. ⛔ **The property the design
rests on was then measured on a real box: `NextRunTime` is EMPTY** (1 trigger, spent), runAs SYSTEM,
action pointing at `C:\Apps\SecVault\installer\Update-SecVault.ps1`. ⛔ **And no `[WARN]` appeared**,
which is the `Invoke-Native` + `2>&1` guard working: the past-time warning went to stderr without
raising a NativeCommandError under `$ErrorActionPreference = 'Stop'`. ⛔ **The PowerShell 5.1
structural gate also ran there for the first time** — it SKIPS on Linux — against
`powershell 5.1.26100.9818`: `installer scripts are structurally sound, not merely parseable` PASSED,
53 pass / 0 fail / 2 skipped (the two off-Windows-only assertions, correctly skipping ON Windows).

⛔ **STAGING'S `.env.local` CARRIED THE DEAD `.10` IN *TWO* KEYS, NOT ONE** (fixed 2026-12-08):
`NEXTAUTH_URL` **and `SERVER_IP`**. A wrong `NEXTAUTH_URL` is the silent sign-in bounce this file
already documents for the scheme — the cookie is issued for an origin the browser is not on, with no
error anywhere — and it reached a browser rather than the harness because the smoke sweep signs in
over **loopback** (`https://127.0.0.1:3020`) and so never touches the host in that URL. ⛔ A gate
that passes over a broken console is worth knowing about: 33/33 pages rendered while browser sign-in
from `.9` would have bounced. Edited as BYTES with the key count verified before and after, never a
text read-modify-write (the 2.2 GB `.env.local` incident above), backup at `.env.local.bak-*`.

⛔ **`/sc once /st 00:00` IS NOW LOAD-BEARING RATHER THAN INCIDENTAL**, because the task is
permanent: it must sit `Ready` and fire NOTHING. ⛔ **A recurring trigger here would be an
unattended deploy** — all three services restarted, and every syslog datagram lost while the
collector is down, because they are NOT queued. Do not "fix" the past-time warning by giving it a
future time. ⛔ The registration goes through `Invoke-Native` with `2>&1`: that warning is on
STDERR, and a bare native call writing stderr under the installers' `$ErrorActionPreference =
'Stop'` raises a NativeCommandError — which would report "could not register" about a task that had
just been registered.
⛔ **`/st 00:00` IS SAFE EVEN WHEN CREATED LATE IN THE DAY, AND THAT IS MEASURED
RATHER THAN ASSUMED (2026-12-04).** The obvious worry is that a one-time trigger
whose time has already passed rolls forward to the NEXT midnight and fires a
SECOND, unattended deploy hours later. It does not. Probed on production at
**11:33 local** with a no-op `/tr`: schtasks prints
`WARNING: Task may not run because /ST is earlier than current time.` and the
task is created with **`NextRunTime` EMPTY** — the trigger is spent, so only the
explicit `/run` (or `Start-ScheduledTask`) ever executes it. ⛔ A session
reasoned the opposite way round first and nearly wrote the inverse warning into
this file; the probe is two lines and settles it, which is the whole argument for
measuring a claim before recording it as a rule.
Returns `{started:true}` immediately. The progress UI polls `GET /api/health` every 2s through a
`starting → down → back_up` state machine (a probe must be observed failing before success counts
as "recovered"; 3 consecutive healthy probes required), then compares `current_commit` to declare
success vs. `verify_failed`.

**Past silent-no-op git pull, root cause**: `core.sshCommand` is interpreted by git's bundled MSYS2
shell, which silently eats Windows path backslashes — build it with forward slashes only. Testing
`ssh` by hand does NOT exercise this (bypasses `core.sshCommand`). Full detail: `gotchas.md`'s Deploy
section.

---

## Environment Variables

Complete list of all `.env.local` variables. Every variable referenced in code must be here.

```bash
# Server
SERVER_IP=
# â THE CONSOLE PORT, AND IT IS CONFIGURABLE â 3010 is only the default.
# `Install-SecVault.ps1 -AppPort` writes it, `lib/tlsConfig.js` resolves it at
# every startup, and `Update-SecVault.ps1` reads it back out of `.env.local` for
# BOTH its health probe and its page sweep. Moving it on an existing install
# takes three things in one sitting: this key, NEXTAUTH_URL (scheme AND port
# must match what the browser uses), and an inbound firewall rule for the new
# port. Then `sc.exe stop/start SecVault-App`.
# â A TAKEN PORT DOES NOT FAIL LOUDLY. Measured on the dev box: the process
# printed its startup line and exited while the OTHER app kept answering, so
# NSSM still reported Running and the API sweep reported
# `/api/auth/csrf returned 426` â a 426 from a SecVault URL means you are
# talking to the wrong server. Verify by `/api/health`, never by service state.
APP_PORT=3010

# Database
DATABASE_URL=postgresql://secvault_user:PASSWORD@SERVER_IP:5432/secvault
# ⛔ DATABASE_URL's HOST IS NOT -ServerIp. It is the LOOPBACK address, because
# a default pg_hba.conf admits 127.0.0.1/32 and ::1/128 ONLY, and nothing in
# this repo ever widens it. All three services run on the box, so loopback is
# also the correct answer. Writing the LAN address here makes node's first
# connection fail with "no pg_hba.conf entry for host ..." -- verified: the
# reference deployment's own DATABASE_URL carries NO host at all.
# SERVER_IP / NEXTAUTH_URL keep the LAN address: that is the CONSOLE's address,
# which is a different question.
#
# The postgres SUPERUSER password, generated at install. NOT used by the app --
# only by the installer and Update-SecVault.ps1 to re-apply schema-grants.sql,
# which needs CREATEROLE. Kept here because it exists nowhere else.
PG_ADMIN_PASSWORD=

# Auth (standalone — not shared with NocVault suite)
NEXTAUTH_URL=http://SERVER_IP:3010
NEXTAUTH_SECRET=                           # Generate: openssl rand -base64 32
# Sign out after inactivity. 30 by default; 0 switches it off. Accepted range
# 2-1440 minutes, and anything unparseable (including a NEGATIVE) falls back to
# 30 rather than to off -- a typo must never silently remove the control.
# Settable from Settings -> Security, which writes it here; NextAuth reads it
# ONCE at startup, so a change needs a SecVault-App restart and the panel says so.
SESSION_IDLE_MINUTES=30

# TLS transport (v2.112.0). ⛔ THESE ARE WHAT MAKE THE CONSOLE SPEAK HTTPS, and
# they were absent from this list entirely -- a session reading only CLAUDE.md
# would not know the transport is configurable from this file. server.js reads
# them ONCE at startup. Three states, never two: active / disabled (no certs,
# how this product shipped for its whole life) / failed (certs configured,
# could not be loaded) -- and `failed` must never look like `disabled`.
ENABLE_TLS=true
TLS_CERT_PATH=                             # PEM. Blank + ENABLE_TLS=true => disabled, not failed
TLS_KEY_PATH=                              # PEM private key; pairs with the cert
HTTP_REDIRECT_PORT=3080                    # plain HTTP, redirect only
# â READ BY `lib/tlsConfig.js` AND ABSENT FROM THIS LIST UNTIL v2.224.1,
# against this section's own rule that every variable referenced in code must
# be here. It WINS OVER `APP_PORT` for the HTTPS listener â and NOTHING ELSE
# FOLLOWS IT: the installer's firewall rule, the updater's health probe and the
# page sweep all still use APP_PORT, so setting this alone moves the console
# while every check keeps looking at the old port and a healthy deploy reports
# a dead console. Prefer changing APP_PORT. Listed because the code reads it,
# not because it is the way to move the port.
HTTPS_PORT=                                # blank = use APP_PORT (what every install does)

# Credentials encryption (SEPARATE from NEXTAUTH_SECRET)
CREDENTIAL_KEY=                            # 32-byte hex — generate at install

# LDAP/AD (optional — leave blank for local admin only)
LDAP_URL=
LDAP_BASE_DN=
LDAP_BIND_DN=
LDAP_BIND_PASSWORD=

# Microsoft Entra ID SSO (optional — v2.206.0, Phase 1 of
# .ai-codex/entra-sso-proposal.md). ⛔ THESE WERE ABSENT FROM THIS LIST
# ENTIRELY for seven versions, so a session reading only CLAUDE.md would not
# know which directory this console trusts to issue identities, or that it is
# configurable at all.
#
# ⛔ ALL THREE ARE REQUIRED TOGETHER. With any one blank, isEntraConfigured()
# is false, the AzureAD provider is never appended to NextAuth's provider
# array, NO SIGN-IN BUTTON RENDERS and nothing is logged as a fault — that is
# the normal state for an installation that does not use SSO, the same contract
# CVE_HUB_LICENSE_KEY has. A half-configured tenant would render a "Sign in
# with Microsoft" button that cannot complete, and an operator meeting a button
# that fails concludes the product is broken rather than unfinished.
#
# ⛔ READ ONCE AT STARTUP, like ENABLE_TLS and SESSION_IDLE_MINUTES: NextAuth
# builds its provider array at module load, so nothing here takes effect until
# SecVault-App restarts. That is WHY the tenant lives here rather than in a
# settings table — a row in a table is not available at the moment the
# provider array is built.
#
# ⛔ SETTABLE FROM SETTINGS -> SINGLE SIGN-ON (v2.209.0), which writes them
# through lib/envFile.js; hand-editing this file is the fallback, not the
# instruction. Gated on manage_users (super_admin only), deliberately STRICTER
# than the manage_settings of the console-address panel it is modelled on:
# whoever sets the tenant decides which directory is trusted to issue
# identities for this platform.
#
# ⛔ THE SECRET IS WRITE-ONLY. GET /api/system/entra reports only WHETHER one
# is set, never the value — the same contract product_license_key has via
# HIDDEN_KEYS. Leaving the field blank in the panel KEEPS the stored secret;
# only clearing all three fields turns SSO off.
#
# ⛔ Entra accounts are governed by ldap_role_mappings rows with
# provider='entra', and ZERO such rows DENY every Entra sign-in — the
# deliberate opposite of LDAP, where zero rows grant legacy `admin`. See the
# "LDAP group-to-role mapping" section above for why the two differ.
ENTRA_TENANT_ID=                           # Directory (tenant) ID, a GUID
ENTRA_CLIENT_ID=                           # Application (client) ID, a GUID — not the Object ID
ENTRA_CLIENT_SECRET=                       # the secret VALUE, not its ID. Note its expiry date:
                                           # sign-in stops working when it lapses.

# SMC
ALLOW_SELF_SIGNED_SSL=true                 # Accept self-signed certs from SMC
# Forcepoint SMC REST client (v2.245.0). Both OPTIONAL, both CLAMPED, so a typo
# degrades to the default rather than to a flood or a hang.
SMC_MAX_CONCURRENCY=4                      # max concurrent requests to ONE SMC; ceiling 16.
                                           # The Management Server is a single JVM that also
                                           # serves the Management Client -- not a load-balanced
                                           # API tier -- so an unbounded fan-out is a
                                           # self-inflicted DoS on the console an operator may
                                           # be using at the time.
SMC_REQUEST_TIMEOUT_MS=15000               # per-request, covers connect AND body read.
                                           # Floor 100, ceiling 120000. Exists so the TIMEOUT
                                           # PATH is exercisable in a test without a
                                           # fifteen-second test, and so a large estate's slow
                                           # element listing can be accommodated deliberately.

# Feeds
FEED_POLL_INTERVAL_HOURS=6
CONFIG_PULL_INTERVAL_HOURS=24
NVD_API_KEY=                               # Optional — increases NVD rate limit
# Central CVE feed (v2.137.0). ⛔ WITHOUT CVE_HUB_LICENSE_KEY THE FEED IS NOT AN
# ERROR -- it returns notRun and is logged `skipped` WITH A REASON, because a
# feed that simply stops appearing is indistinguishable from one that silently
# broke. On a site whose egress cannot reach NVD this feed is the ONLY source
# with usable version ranges, so leaving it unset there means 439 of 1,006
# advisories can never match a device.
CVE_HUB_LICENSE_KEY=                       # blank = feed not configured (skipped, with a reason)
CVE_HUB_URL=                               # blank = the built-in nocvault-eol endpoint
CVE_HUB_PUBLIC_KEY=                        # ⛔ overrides the key PINNED IN SOURCE. Only for a
                                           # customer running their own hub: fetching the key
                                           # from the feed's own host would verify nothing.
# ⛔ ALL THREE OF THE ABOVE GOVERN **TWO** FEEDS SINCE v2.229.0 — the central
# CVE corpus and the OS BRANCH LIFECYCLE corpus. There is deliberately no
# OS_HUB_* trio: they describe ONE publisher, one host and one commercial
# relationship (the hub meters both corpora off the same key list), so a second
# set would be three more things to configure before a customer can pull, with
# the same answer in all three. ⛔ The consequence is that CVE_HUB_LICENSE_KEY
# now gates both: unset it and BOTH feeds log `skipped` with a reason, and every
# firewall reads "branch unknown".
# ⛔ And CVE_HUB_PUBLIC_KEY is the ONLY key override. A deployment trusting two
# different publishers for two feeds from one host is a configuration nobody
# could reason about.
VPN_POLL_INTERVAL_MINUTES=30               # 5-59
SNMP_POLL_INTERVAL_MINUTES=15              # 5-59
SNMP_VPN_RETENTION_DAYS=180                # vpn_session_snapshots + snmp_metric_snapshots cleanup
VPN_SESSION_RETENTION_DAYS=365              # vpn_sessions history. Ages on last_seen_at, NOT login_time,
                                           # so a session still being observed is never deleted however
                                           # long it has been up. Deliberately longer than both
                                           # neighbours: one row per CONNECTION (~180/day), and these
                                           # rows are the durable index into evidence that is itself
                                           # short-lived (SYSLOG_RETENTION_DAYS is 30).
CONFIG_RETENTION_DAYS=60                   # device_configs snapshot retention
CONFIG_BACKUP_RETENTION_DAYS=365           # config_backups ('auto' label only)
NOTIFICATIONS_POLL_INTERVAL_MINUTES=15     # 5-59

# Syslog ingestion (Phase 8 — SecVault-Collector)
SYSLOG_UDP_PORT=514,1514                   # comma-separated; FWA held 514 during migration
SYSLOG_TCP_PORT=514,1514
SYSLOG_FLUSH_MS=2000                       # spool+insert cycle
SYSLOG_MAX_BUFFER=400000                   # in-memory datagrams; overflow is COUNTED, not hidden.
                                           # Raised from 200000 on 2026-09-12: at the measured
                                           # ~1,000 datagrams/sec this is ~400s of headroom, and
                                           # the incident that dropped 324,875 events stalled for
                                           # ~290s. NOT the fix (see the rollup deferral below) --
                                           # margin, so the next unknown stall is survivable.
                                           # ~340 bytes/datagram => ~136 MB worst case, on a box
                                           # where the collector normally holds well under 200 MB.
SYSLOG_RETENTION_DAYS=30                   # raw events; enforced by DROPPING partitions
SYSLOG_RAW_MESSAGE=security                # all|security|none -- which events keep the raw text.
                                           # `security` is what makes 30 days fit: it drops the
                                           # raw line for ordinary allowed traffic (~89% of rows)
                                           # and KEEPS it for threat/vpn/utm/denied. Junk value
                                           # falls back to `security`, never to `all`.
SYSLOG_SPOOL_RETRY_MINUTES=30              # how long a spool file keeps being retried before
                                           # quarantine. ⛔ TIME-based, not attempt-based: the old
                                           # 5-attempt budget expired in ~10 SECONDS at a 2s flush,
                                           # and nothing ever re-read a quarantined `.failed` file,
                                           # so a one-minute DB blip stranded ~78,000 events for
                                           # good. Startup now re-arms `.failed` back to `.ready`.
SYSLOG_SPOOL_DIR=                          # durable spool, fsync'd before the DB insert;
                                           # blank = <install dir>\spool. Installer sets it.
SYSLOG_DETAIL_RETENTION_DAYS=30            # per-host/app/blocked-dst rollups (high cardinality)
# indicator_hits, the watchlist's evidence table (roadmap row 74). ⛔ NOTHING
# IS WRITTEN UNLESS AN INDICATOR MATCHES, so a clean fleet pays zero. The window
# is DELIBERATELY 12x SYSLOG_RETENTION_DAYS and that is the feature, not a
# generous default: `url_hostname` dies with its partition, so the hit row is the
# only thing that can still answer "has anything in the estate contacted this"
# after 30 days. A window at or below the raw window deletes exactly what makes
# the watchlist worth having. ⛔ It is bounded AT ALL because the table had no
# bound of any kind and the proposed `cidr` type measures ~5.4M rows/day against
# ~4 MB/day for the whole hostname axis -- the bound makes that a known constant
# to budget against. ⛔ WHATEVER THIS SAYS, THE NEWEST ROW PER
# (indicator, firewall) PAIR IS NEVER DELETED AT ANY AGE, and a too-small value
# is CLAMPED UP by a safety floor in the engine, never honoured downward.
INDICATOR_HIT_RETENTION_DAYS=365
SYSLOG_ARCHIVE_ENABLED=true                # compressed raw-log archive (FWA storage model)
SYSLOG_ARCHIVE_DIR=                        # blank = <install dir>archive
SYSLOG_ARCHIVE_RETENTION_DAYS=60           # ⛔ 8.4 GB/day was an EXTRAPOLATION FROM A PARTIAL
                                           # DAY and is wrong. Re-measured on production
                                           # 2026-11-14: E:\SecVaultArchive holds 211.32 GB in 46
                                           # files => ~4.7 GiB/day averaged, ~5.5 GiB/day on recent
                                           # complete days. ⛔ FIVE figures were derived from the
                                           # bad rate and all five are now corrected in
                                           # docs/SIZING-AND-BACKUP.md and
                                           # docs/FRESH-INSTALL-CHECKLIST.md (45-day archive
                                           # ~245 GiB not ~380; 60-day ~330 GiB not ~500; "add
                                           # ~20%" not ~35%; ~23% of total footprint not ~35%;
                                           # =all projection ~2.4 TiB not ~2.7 TB). "Provision
                                           # 1.5 TB" SURVIVES, now with ~45% headroom.
                                           # ⛔ At this box's real 45-day retention the archive is
                                           # ~245 GiB -- note the earlier "~210 GB" in this comment
                                           # used the WINDOW average (4.7) where provisioning wants
                                           # the RECENT rate (5.5).
                                           # ⛔ The reference deployment actually runs 45, set
                                           # explicitly in its own .env.local. This 60 is the CODE
                                           # default, which that box never uses -- see gotchas.md
                                           # ("Raising a CODE DEFAULT does nothing...") before
                                           # assuming any value in this list is what is running.
SYSLOG_ROLLUP_RECENT_HOURS=1               # frequent narrow re-aggregation (+1h; was 3, overran the cycle)
SYSLOG_ROLLUP_LOOKBACK_HOURS=24            # hourly WIDE sweep, SLICED 6h/pass; catches late-arriving events
SYSLOG_ROLLUP_INTERVAL_MINUTES=5
LOG_HIT_LOOKBACK_DAYS=7                    # [log-hit] window; SHORTER than retention on purpose
DISCOVERY_LOOKBACK_HOURS=48                 # window for "firewalls sending syslog that are not in
                                            # the inventory" (/devices/discovered).
                                            # ⛔ THIS LINE SAID 24 AND THE CODE HAS ALWAYS SAID 48
                                            # (services/engine-worker.js's `fallback`), as does
                                            # .env.local.example. Two of three agreed and this file
                                            # -- the contract document -- was the odd one out, which
                                            # is the direction that matters: a session trusting it
                                            # would halve the window in its head.

# Log retention
LOG_RETENTION_HOT_DAYS=90
LOG_RETENTION_WARM_DAYS=365

# Page-render smoke sweep (scripts/smoke.js). Optional; blank = the update logs a
# SKIP with its reason rather than reporting a pass. Use a dedicated local account
# WITHOUT MFA - the harness cannot supply a second factor.
SMOKE_USER=
SMOKE_PASS=
# ⛔ THE OTHER THREE THIS HARNESS READS, which were absent from this list and
# are still absent from .env.local.example. They are normally passed on the
# command line rather than stored, but they ARE environment variables this repo
# reads, and this section's own rule is "every variable referenced in code must
# be here".
SMOKE_URL=                                 # blank = https://127.0.0.1:3010
SMOKE_INSECURE=                            # `1` accepts an unverified certificate. Implied for a
                                           # loopback host; a REMOTE host needs it typed by a human
                                           # who meant it, because the sweep signs in with real
                                           # credentials and an unverified TLS connection is a
                                           # convenient way to talk to an impostor.
SMOKE_TIMEOUT_MS=                          # blank = 30000 for `npm run smoke`, 60000 for
                                           # `npm run apisweep` — two defaults, one variable


# Commercial licence (optional — leave BLANK on every normal install)
# SECVAULT_LICENSE_SECRET is a per-install ROTATION HOOK, not a setting to fill in.
# The shared NocVault secret is compiled in, which is what lets ONE generator issue
# keys for the whole product range. Setting this means keys minted with the shared
# secret stop working on THIS server and every key for it must be re-issued against
# the value you chose. No installer provisions it. Leave it blank unless you are
# deliberately isolating one deployment.
SECVAULT_LICENSE_SECRET=
# ⛔ AND THE PRODUCT ALSO HONOURS **NETVAULT_LICENSE_SECRET** AS A FALLBACK
# (lib/productLicense.js: SECVAULT_ || NETVAULT_ || the compiled-in literal).
# That is deliberate -- one generator serves the whole range -- and it is a
# TRAP ON A CO-HOSTED SERVER: NSSM passes the machine environment through, so a
# machine-wide NETVAULT_LICENSE_SECRET set for a sibling suite app is silently
# inherited here, and every legitimately-issued SecVault key is then refused as
# `unreadable` with nothing naming the cause. ⛔ Adding a BLANK line for it below
# does NOT clear it: both the Next env loader and dotenv skip a key already
# present in process.env.
NETVAULT_LICENSE_SECRET=

# Suite integration (optional — leave blank for standalone)
NETVAULT_URL=
```

---

## Design System — SecVault's own (rewritten 2026-09-09, v2.87.0)

⛔ **No longer aligned with the NocVault suite.** Until 2026-09-09 `app/globals.css` was a port of
the shared suite token file (NetVault/LogVault/DDIVault/SpanVault are byte-for-byte identical on
tokens) plus one `--accent-teal` addition. It now carries SecVault's own palette, type scale and
spacing scale. **Do not resync this file with the siblings, and do not copy changes from it into
them.** The cost of the divergence is two token sets to maintain; it was accepted because SecVault
is a separate product with its own auth, DB and server, and because the shared palette contained a
defect this product could not carry (below).

- **No Tailwind** — unchanged and still load-bearing. Plain CSS custom properties + inline
  `style={{}}` + a shared hand-written utility-class set, all in `app/globals.css`. Do not
  reintroduce a CSS framework.

### ⛔ Colour means RISK — the rule the palette exists to enforce

`--primary` was `#C8102E`, the shared suite red, and drove every button, link, focus ring and
active state — while `--red` (`#dc2626`) meant "this firewall is critically exposed". One hue
family doing both jobs, so the product's most urgent signal competed with its own Save button.
**Red is now reserved for danger and nothing else**; every interactive affordance uses `--primary`,
which is SecVault's own teal.

⛔ **That separation only holds because `--sev-low` is SLATE, not blue.** Dropping blue out of the
severity ramp is what keeps the brand hue unambiguous. Putting blue back into severity collapses
the whole scheme — do not.

⛔ **EVIDENCE IS A SEPARATE AXIS AND OWNS VIOLET** (`--evidence` / `--evidence-wash`, aliased
onto the purple tints, v2.107.0). Severity answers "how bad is this"; evidence answers "how well do
we know it", and a fully-proven critical and a poorly-evidenced one are both critical. So the proof
affordance may not borrow from the severity ramp at all. **Nothing else in the app is violet** — the
moment a second thing uses it, the mark stops being learnable at a glance and the operator has to
read every one to find out what it does. Used only by `.ev-*` and `EvidenceMark`.

⛔ **NOT MEASURED is a first-class visual state with NO HUE**: `--unmeasured` for the text/em-dash,
`--hatch` for a bar segment or swatch. This is CLAUDE.md's own failed-read-as-a-fact rule made
visible on screen. A null hit count, a device with no ruleset, a compliance check SecVault cannot
ask — none of these may be drawn as a zero, a pass, or a reassuring grey that reads as fine.

⛔ **…AND ON A STAT TILE THAT STATE IS A DASHED BORDER (v2.200.0), BECAUSE GREY WAS NOT ENOUGH.**
`--unmeasured` (`#8592A3`) and `--text-muted` (`#8494A8`) are four hex digits apart and
indistinguishable on screen, so once the tile border went neutral (below) the only thing separating
"we could not measure this" from "we measured this and it was unremarkable" was gone.
`ChangeOutcomeBoard.js` ranks its four unjudgeable verdicts **above** `indistinguishable` and
`tests/changeOutcomeBoard.test.js` fails the build if that inverts. `StatCard` marks the tile with
`data-unmeasured` and `app/globals.css` dashes it — hueless by construction, because a gap in OUR
evidence is not a severity and must never be ranked on the severity ramp.

### ⛔ "WAS THIS MEASURED" IS NOT "WHAT COLOUR IS THE NUMBER" (v2.228.12)

`StatCard` armed its dashed `[data-unmeasured]` border **only** from `color === 'var(--unmeasured)'`
— the fact encoded in a colour string — so a caller that stated it any other way got a tile that
looked measured. Three did, each already rendering a `NotMeasured` em-dash **as the tile's value**:
`ConformanceBoard` passed `textColor` and no `color`, `VpnDetections` passed **neither**, and
`ConsolidationTab` armed it only from a standing declaration so a `value === null` tile drew the
em-dash inside a SOLID border. The em-dash said "not measured" inside a tile drawn exactly like the
measured ones beside it — on the component v2.200.0 added that border to *because grey alone was
judged insufficient*.

⛔ **`tests/cardSurfaces.test.js` PINNED THE CSS RULE FROM BOTH ENDS AND NEVER ASKED WHETHER A CALLER
COULD ARM IT**, so it stayed green and would have stayed green with zero tiles setting the attribute.

⛔ **THE FIX IS AN EXPLICIT `unmeasured` PROP, AND KEYING IT ON THE TONE — THE OBVIOUS ONE-LINER —
WOULD HAVE BEEN WRONG.** `ConformanceBoard`'s "Firewalls not compared" tile is *toned* `--unmeasured`
because it COUNTS unmeasured firewalls; that count is a real measurement, and dashing it would claim
SecVault could not read the number it is printing. Its real condition is `value === null`. No colour
string carries both readings. ⛔ Additive and THREE-state: `undefined` keeps the legacy colour
inference that ~40 sites rely on, explicit `true`/`false` is the caller's word — removing the
inference would have traded two missing borders for forty.

### ⛔ A SCORE BAND IS NEVER THE BRAND HUE, AND NEVER A SECOND OPINION (v2.228.12)

`ComplianceStandardsBreakdown.toneFor` returned `var(--accent-teal)` for 75–89, and
`--accent-teal: var(--primary)` **byte-identically in both themes** (#098294 / #22C1D6), so an 82%
score was drawn in the colour reserved for "this is interactive" — the same hue as the
"Compare devices" link on the same card.

⛔ **THE DEEPER FAULT WAS THE LOCAL COPY.** `ComplianceMatrix.scoreColor` is the canonical banding
(`>80` / `>=60`), exported "so the per-device page can reuse the same bands instead of re-deriving
the cut points", and used by the matrix, the donut, the compliance PDF, the print page **and
`ComplianceScoreWidget` — which `app/(dashboard)/page.js` renders as a SIBLING OF THIS CARD IN ONE
GRID, over the same five standards.** So **55% was a RED badge in one widget and a YELLOW bar in the
other, side by side on one screen.** That file's own header already forbade this one function up
("STANDARDS is imported… never redeclared. A local copy is how the matrix ended up with 7 `<col>`
elements for 8 columns").

⛔ **A FILL AND A LABEL HAVE DIFFERENT FLOORS.** `toneFor` drove both the bar and a **16px/700
number**, and `--yellow` measures **3.64:1** on `--bg-card` in the default light theme — 16px bold is
not large text. Split: raw ramp on the fill (1.4.11, 3:1), `--tint-*-fg` on the text (1.4.3, 4.5:1).
⛔ **That failure slipped past v2.228.7's own ramp-on-text guard**, which matches the tokens as
LITERALS and so cannot see `color: toneFor(pct)` — recorded as roadmap row 63 rather than left
implying coverage the guard does not have.

⛔ **THE EVIDENCE AXIS BORROWS NO SEVERITY HUE.** `VpnDetections.STATUS_BADGE.measured` was
`'success'` — badge green, the ramp's good end — on a chip saying only that SecVault had enough
baseline to LOOK, rendered immediately **left** of a `danger` findings count, so a credential-spray
panel opened with a green chip read first. ⛔ Violet was REFUSED: `--evidence`/`.ev-*` own it and
nothing else in the app may be violet, and this chip opens no drawer. All three statuses are hueless;
the **labels** and the hatched panel carry the distinction, which was already doing the work — the two
gap states shared `muted`, so the chip had two appearances for three states and spent its colour on
the one needing it least.

⛔ **THE RETIRED SUITE RED IS NOW GUARDED REPO-WIDE.** `UserMenu.js` drew the avatar
`background: 'var(--primary)'` with `boxShadow: 'rgba(200,16,46,0.4)'` — #C8102E, the red `--primary`
used to be — so a teal circle sat in a red halo on **every authenticated page**.
`tests/loginPage.test.js` has asserted that exact literal since v2.87.0 and its scope was the login
page, so a half-done migration (fill moved, shadow left) passed **with the rule written down AND a
test for it in the repo**. The generalisation is the fix; the narrow pair is kept, and a test asserts
the repo-wide guard still exists and still walks every source file.

### ⛔ A STAT TILE'S BORDER IS NEUTRAL ON ALL FOUR SIDES (v2.200.0)

The 4px coloured left edge every `.kpi-card`/`.kpi-card-compact` carried is gone. It was this
section's own "Colour means RISK" rule being broken by the component that states it most often: a
teal edge on "Devices", blue on "Total Rules", red permanently on "Denied Rules" and on "CPU" —
about twenty coloured edges competing on the Overview page, most encoding nothing.

⛔ **NO RISK SIGNAL WAS LOST, AND THAT IS THE ONLY REASON IT WAS SAFE.** `StatCard`'s `color` prop
always drove **two** things — the border *and* the headline number, through its `TEXT_SAFE_VALUE`
map. Every severity, band and threshold hue still shows, on the number, in the contrast-safe
`--tint-*-fg` form. That is also where a severity belongs: the raw `--sev-*` ramp measures ~3.6:1,
which clears WCAG 1.4.11's 3:1 for a graphic and **fails** 1.4.3's 4.5:1 for text.

⛔ **THE HUE WAS SET INLINE, NOT IN THE STYLESHEET.** Dropping `border-left-width` in
`globals.css` alone would have left a 1px box with one coloured edge and three neutral ones on
every deliberate call site, because an inline style wins. Three files set it; all three were fixed
together. If a fourth ever appears, it must be fixed in the same commit.

### ⛔ FOUR CONTROLS THAT WERE THE ONLY WAY TO DO SOMETHING (v2.228.8)

Not cosmetic accessibility debt — in each case there was no second route to the thing.

⛔ **`aria-modal` IS A PROMISE, AND `IdleTimeout` MADE IT WITH NOTHING BEHIND IT.** It set
`role="alertdialog" aria-modal="true"` and `grep -c focus` returned **0** — no focus moved in, no
Tab confinement, no restore. `aria-modal` tells assistive technology that everything outside the
dialog is inert, so declaring it without managing focus is worse than not declaring it: the user's
focus point is still out in a page the screen reader has been told to ignore, and **"Stay signed
in" — the only control that saves the session — was unreachable while the countdown ran.**
`components/ui/Modal.js` had all four mechanisms and documented them.

⛔ **ONE TRAP, EXTRACTED RATHER THAN COPIED** (`components/ui/useFocusTrap.js`), for the reason this
file gives every time it reuses an evaluator: two implementations of one question eventually
disagree, and here the disagreement is somebody signed out of a firewall console mid-sentence.
⛔ **`onEscape` IS OPT-IN AND THE ASYMMETRY IS THE POINT.** `Modal` closes on Escape because its
dialogs are things you opened and may abandon. `IdleTimeout` passes NO handler: there is nothing to
close, the dialog reports a server-side expiry it does not own, and dismissing it would hide the
warning while the session still ended. A dialog with no dismissal is the right shape for a deadline.
⛔ **The role and `aria-modal` moved to the PANEL**, with the trap anchored there — they were on the
backdrop, which declared the backdrop part of the dialog and gave a trap the wrong subtree.

⛔ **`aria-modal` NEEDS FOUR MECHANISMS, AND ONE DIALOG LEGITIMATELY OWNS ONLY THREE (v2.228.12).**
`components/ui/useFocusTrap.js` gained `confineOnly`, an opt-in taking **Tab confinement alone**. Its
one caller is the evidence drawer, which already had the other three — in `EvidenceProvider`, not the
panel, because the provider owns the open/close state and the identity of the mark that opened it
across every page. Dropping the full hook into the panel would have left **two focus restores on
every close** (the hook's captured `document.activeElement` against the provider's `openerRef`), with
the winner decided by effect-cleanup order — a question only a browser can answer, and one that
changes silently when React changes that order. Confine-only removes the race **by construction**
rather than reasoning about it. ⛔ **The default is unchanged and a test pins both other call sites**:
`Modal` and `IdleTimeout` implement none of the other three themselves, so confinement alone there
would leave `aria-modal` promising an inert page with focus still outside the dialog.

⛔ **THE SHARPEST HAZARD WAS THE CLOSED DRAWER, NOT THE OPEN ONE.** The drawer is never unmounted —
it is pushed off-screen with a transform plus `aria-hidden`/`inert` — so a trap armed while closed
would swallow Tab on all 30 dashboard pages, strictly worse than the defect being fixed. It is safe
on four pieces of evidence, not one: `open = !!payload` is the ONLY gate and drives `active`,
`data-open`, `aria-hidden` and `inert` alike; the effect bails before installing any listener while
inactive; and both `active: true` and deleting that bail go red under mutation.

⛔ **THE TRAP IS NOW EXERCISED, NOT READ.** `installFocusTrap(getPanel, {win, doc})` is the imperative
half with no React in it, driven against a stand-in document with real key events; what stood there
before was five regexes over the hook's own source — the shape of guard this repo has twice seen
satisfied by a mention. `getPanel` stays a GETTER so the live re-read of the panel on every key is
preserved.

⛔ **AND CONFINEMENT MADE A PRE-EXISTING GAP INTOLERABLE.** `.ev-body` is the drawer's scroll
container while the close button sits outside it in `.ev-head`, so with focus where the provider puts
it there was **no scrollable ancestor for the browser to act on**: measured in Chromium against the
real stylesheet, **PageDown and ArrowDown both left `scrollTop` at 0 with 1,870px of evidence below
the fold, including "What could not be measured"**. Before the trap a keyboard user could at least
Tab out; shipping confinement alone would have pinned them in front of unreadable content. Fixed with
`tabIndex={0}` + `role="region"` (scrollTop 0 → 348 on one PageDown). ⛔ Only `.ev-*` was swept —
other `overflow-y: auto` containers whose focusable controls sit outside the scroller are roadmap
row 64.

⛔ **A NAVIGATION IS A LINK.** `NotificationBell` rendered every notification row as a bare
`<div onClick>` with no role, no `tabIndex` and no key handler, so the per-alert deep links were
**MOUSE-ONLY (WCAG 2.1.1, Level A) on all 30 dashboard pages** — the bell is in the shared header.
The trigger also had no `aria-expanded`/`aria-haspopup`, so it announced as a plain button that gave
no hint it opened anything. ⛔ **The fix is the right ELEMENT, not `role="button"` + `tabIndex` +
`onKeyDown`**: an anchor brings keyboard activation, a focus ring, the announced role, the href in
the status bar and open-in-new-tab with nothing to maintain, and three attributes on a div
reimplement half of that and still cannot be opened in a new tab. `JobCentre`, the button beside it
in the same header, was already correct — house convention, not a judgement call.

⛔ **A FLAGGED SEGMENTATION CELL MUST NOT RELY ON COLOUR (WCAG 1.4.1).** `ReachabilityTab` signalled
its risk tier with the cell OUTLINE COLOUR alone and put the reason in a `title` on a
**non-focusable `<td>`** — hover-only, so keyboard and touch never reached it. The `Badge` inside
reads "Allow" on a flagged cell and an ordinary one alike, so with the hue gone they are identical,
and the flagged one is an External zone reaching Internal directly. The tier is now in the cell's
CONTENT (`⚠ Ext→Int` / `⚠ DMZ→Int`), which fixes both halves at once: visible, in the accessibility
tree, and the `title` stays as the longer sentence. ⛔ The glyph is `aria-hidden` and the WORDS carry
the meaning — a bare ⚠ announced as "warning" says no more than the colour did.

⛔ **A VISIBLE LABEL THAT IS MERELY ADJACENT NAMES NOTHING.** `LdapRolesPanel`'s three fields had
labels as siblings with no `htmlFor`/`id`, so each announced as "edit text, blank" — **including the
group-DN box that decides which directory group becomes an Administrator.** `UsersPanel`'s per-row
role `<select>` had no accessible name at all, on the one control that grants or revokes
`manage_users`. ⛔ Its `aria-label` names the **USER**, not just "Role": the same two words on every
row tell a screen-reader user nothing about whose privileges they are changing, and there is no
undo. A `<th>Role</th>` is not a substitute — a column header scopes a cell for a table reader, it
does not name a control inside it. `EntraRolesPanel`, written later over the same route, does it
correctly, so the older panel simply predates the convention.

⛔ **THE GUARDS FOUND FOUR MORE INSTANCES THAN THE ROADMAP ROW LISTED** — `Evidence.js` plus three
fields in `ConditionsManager.js`. The row was compiled by reading; a scan reads every file. That is
the argument for writing the guard BEFORE the fix. ⛔ **`Evidence.js` is a named, reasoned exemption
rather than a waiver** (roadmap row 58): it has 3 of the 4 mechanisms and is missing only Tab
confinement, and its other three live in the PROVIDER rather than the panel, so dropping the
panel-level hook in would leave two focus restores racing — unjudgeable without rendering the drawer.

⛔ **AND TWO OF THE FIRST-DRAFT GUARDS WERE SATISFIED BY A MENTION, WHICH MUTATION TESTING CAUGHT.**
`!/useFocusTrap/` stayed green when `IdleTimeout`'s IMPORT was deleted, because the identifier still
appeared in the call below it and in a comment; it now requires an import AND a call.
`/RISK_MARK\[tier\]/` stayed green when the conditional render was disabled, because the same
identifier appears again as the marker's own text. **Prose read as code, inside the suite written to
catch guards that cannot fire** — the same defect as the device-scope check believing
`notificationChannels.js` held no device data because a comment said so.

### ⛔ A HEADING, A TABLE HEADER AND A TAB ARE THREE SEPARATE CONTRACTS (v2.244.11-.12)

Roadmap 89i, from an outside review of the running console. Three rules that must not
drift, and one refusal that must not be "fixed".

⛔ **A CARD TITLE IS A HEADING ELEMENT.** `components/ui/Card.js`'s `CardTitle` takes
`titleAs`, default **`h2`**, set `{h2,h3,h4}` with **no `h1`** — the page owns the only
`h1` and `tests/pageHeading.test.js` fails the build on a second heading source. An
unrecognised value falls back to a HEADING, never a `div`: the div was the defect, so the
failure direction must be a debatable LEVEL rather than no heading at all. Same contract
as `PageHeader`'s own `titleAs`, one level down.
⛔ **THE LEVEL IS DECIDED BY HEADING DEPTH, NEVER BY WHETHER THE FIREWALL IS NAMED.** `h3`
is correct only on the six routes that mount `DeviceContextHeader` (whose `h1` IS the
firewall and whose `PageHeader` is already demoted to `h2`). `/compliance/[deviceId]` is
titled *"Compliance — <firewall>"* and does **NOT** mount it — its `PageHeader` is a plain
`h1` — so a card there is `h2`, and the first attempt's `h3` produced **h1 → h3, a skipped
level**. `tests/cardHeadings.test.js` DERIVES the set by scanning for that component
rather than carrying a list.
⛔ A panel with two hosts at different depths (`WebActivityPanel`: the Overview and a
device page) **threads** the level and does not hardcode one.

⛔ **EVERY `<th>` CARRIES `scope`.** `col` in a `<thead>`, `row` for a `<tbody>` row
header. Held at **zero** by `tests/tableScope.test.js`, which also asserts its own scan
still finds 400+ headers so it cannot go vacuous. 430 of 453 had none before v2.244.12;
the reason it matters here is `/devices/[id]/rules`, where one firewall carries **706
rules** across ten columns and a cell twenty rows down is otherwise read out with nothing
naming its column.
⛔ **A TEST THAT MATCHES A BARE `<th>` WILL BREAK, AND THREE DID — ONE DANGEROUSLY.**
`cvssScaleDisplay` counted `/<th>/g` to prove its `colgroup` had one `<col>` per header;
with attributes present that count is **0**, so the guard would have passed over any
mismatch. Match `/<th\b/g` (which does not match `<thead`), and tolerate attributes
between `<th` and whatever you are asserting.

⛔ **`role="tab"` IS FOR AN IN-PAGE PANEL, AND THIS PRODUCT'S TAB STRIPS ARE MOSTLY
NAVIGATION — DO NOT "FIX" THEM.** `TabRows`, `ComplianceViewToggle` and `IntentTabs` are
`<Link>`s: each tab is a URL. `role="tab"` there promises a `tabpanel` in the same
document when the page actually navigates, overrides the link role so assistive tech stops
announcing "link", and under arrow-key activation would fire a page load per keypress.
They carry the correct pattern already: a labelled `<nav>` plus `aria-current="page"`.
⛔ **`components/compliance/StandardTabs.js` IS THE ONE REAL TABLIST** — `useState` swaps
the panel with no route change — and it has the full pattern: `role="tablist"`/`tab`,
`aria-selected`, a roving tabindex (ONE tab stop), Arrow/Home/End with wrapping, and a
`role="tabpanel"` that `aria-controls` actually resolves to. ⛔ **AUTOMATIC ACTIVATION
(arrow moves selection) is correct ONLY because revealing the panel is pure client state.
If that panel ever fetches, this must become MANUAL activation in the same commit** or
every arrow press issues a request.
⛔ Its status filters are a **toggle group**: `aria-pressed`, never `role="tab"` — marking
them as tabs would claim nine panels where there are five.

⛔ **A LIVE REGION ONLY ANNOUNCES A MUTATION OF AN EXISTING NODE.** `FilterBar`'s
*"Showing N of M"* is the live region; the copy was already there and was NOT changed, so
it cannot drift from the visible text the way a separate hidden announcer would. ⛔ These
filters are SERVER navigations, so the region surviving the change is a fact about
reconciliation and was MEASURED (same DOM node, stamp intact, text changed in 300 ms) —
not assumed. A region that remounts holding its text announces nothing.

⛔ **`aria-sort` OUTSIDE `/devices` IS A NON-DEFECT.** Only `/devices` sorts by clicking a
column header, and it has carried `aria-sort` since v2.219.0. Everything else sorts from a
labelled `<select>`, which already announces it. Marking the matching column would need a
sort-key → column mapping, and a wrong one announces a sort the table is not in — worse
than silence.

### ⛔ FOUR TOKEN SCALES, AND A LITERAL OPTS OUT OF A SWITCH (v2.244.14)

Roadmap 89j. `tests/designTokenScale.test.js` is the guard — 12 assertions, all
mutation-verified.

⛔ **A HARDCODED VALUE DOES NOT JUST LOOK DIFFERENT, IT LEAVES A SWITCH.** This file
already records it for a table cell (`padding: 12px 16px` opts out of density) and for
a hex (opts out of the palette). The same is true of a radius: `--radius`,
`--radius-sm`, `--radius-pill`, `--radius-lg` and `--radius-bar` all flatten to 0 under
`[data-corners="square"]` and a literal never does. ~45 small graphics hardcoded
1/2/3/4px, so the corners switch was silently defeated on every one. ⛔ **`--radius-bar`
(3px) is the named step for a 4-10px tall graphic** — a progress track, a legend swatch,
a heatmap cell. `--radius-sm` (6px) is the wrong answer, not a stricter one: 6px on a
4px-tall track renders as a full pill, so the track would change SHAPE to gain a token.
⛔ **`--radius-lg` was outside that switch for its whole life** and nobody noticed
because it has exactly one caller. The test asserts the two sets are EQUAL, from both
ends, which is the only form that catches a token nobody thought about.

⛔ **`--text-2xs` (10px) IS THE FLOOR OF THE TYPE SCALE AND NOTHING MAY BE SMALLER.** It
was an unnamed step at 23 sites. Naming it was the smaller of the two fixes: raising
them to `--text-xs` would make `.stat-sub-compact` byte-identical to `.stat-label`,
which is the EXACT pair v2.203.0 records the production minifier MERGING the last time
those two converged. ⛔ **The only literal font-size in the product is the `@media print`
base**, which is off the ramp on purpose — the ramp is a SCREEN ramp (v2.203.0 raised
`--text-base` for on-screen readability) and a printed document's constraint is
pagination. ⛔ The test fails a component literal **including one that equals a token**:
22 and 40 were exact duplicates of `--text-xl` and `--text-3xl`, which is the drift that
is hardest to see because it renders correctly.

⛔ **SERIES COLOUR IS A SEPARATE AXIS FROM SEVERITY, AND A COMMENT IS NOT A FIX.** The
device page drew CPU in `var(--red)` under a source comment reading *"--red/--blue here
are SERIES colours, not severity"*. The comment was TRUE and reached nobody: a reader
meets a healthy CPU at 7.9% in the hue this palette reserves for danger and reads
danger. `--series-1/2/3` alias `--blue`/`--purple`/`--teal`, and the **membership rule is
that a series token may only alias a hue with NO `--sev-*` alias**. ⛔ There is no
`--series-4`: `--teal` already sits within a hair of `--primary`, so a fourth series
needs a new colour picked and measured, not a fifth alias. ⛔ **A raw series hue as TEXT
must go through `StatCard`'s `TEXT_SAFE_VALUE`** — those four tiles pass `color`, so the
FIGURE printed in danger ink too, and that map has already been caught with a hole in it
once (`--sev-low`, v2.200.0).

⛔ **THE ON-DARK TEXT FAMILY IS THREE STEPS AND 0.5 IS A MEASURED FLOOR.**
`--shell-fg` / `--shell-fg-dim` (0.72) / `--shell-fg-muted` (0.5). Fourteen distinct
white alphas had accumulated across 19 `color:` declarations on the non-flipping
grounds, and **EIGHT were text under WCAG 1.4.3**: every alpha below 0.5 fails 4.5:1 on
`--navy` in both themes AND on the login card, and the login placeholder at 0.3 was
2.60:1 — under even the 3:1 graphic floor. ⛔ **There is deliberately NO fainter token**,
because a token that cannot be used for text is a trap, and this file's own precedent
proves the point: `.login-chrome-bottom` records being "lifted from 0.32, which was not
legible", and it was lifted to 0.44, which still fails. ⛔ **The hierarchy survives the
collapse** — `.sv-nav-group` was "brighter than a leaf link (0.5) because this is the
heading layer", and group→dim / leaf→muted keeps that gap and widens it.

⛔ **`--shell-edge` (0.45) IS A CONTROL BOUNDARY, NOT A TEXT COLOUR.** The login input's
border was 1.30:1 against its own fill and 1.55:1 against the card, and the fill cannot
carry the boundary either (1.19:1) — so on the one page every user meets, the field had
no perceivable edge in either direction. ⛔ It is for CONTROLS only: a decorative rule or
a hover wash is not a UI component and 1.4.11 does not reach it, so the ~30 surface
alphas in that file are deliberately NOT swept onto it.

⛔ **THE BREAKPOINTS WERE REFUSED, AND THE REGISTRY IS IN `app/globals.css`.** 14
distinct numbers are ~12 per-widget DECISIONS, four carrying their measurement in the
stylesheet; the apparent duplicates are one breakpoint used by two rules of one widget.
Consolidating would re-break layouts this file records probing. ⛔ The one rule that
binds: **no width query may name 1024 or 1280** — `lib/navLayout.js`'s rail breakpoints,
stamped as `html[data-nav]`, which a `@media` would fork into a third language that also
measures the viewport differently by a scrollbar.

⛔ **ALL 66 `<select>` IN THIS CODEBASE ARE NATIVE; THERE IS NO CUSTOM DROPDOWN.** What
`.select` does is `appearance: none` plus the house chevron plus a focus ring, so a
select without it renders the raw OS control. 30 of 66 carry the class. `/topology` and
`/devices/[id]/analysis?tab=access-path` carried a byte-identical copy-pasted
`INPUT_STYLE` disagreeing with `.input` on padding, radius token, background and font
size, and setting no focus style — both converted. The other 36 are a filed per-file
judgement, because two of them have RECORDED REASONS.

### ⛔ ONE DESTINATION, ONE NAVIGATION (v2.244.14)

Roadmap 89d. `tests/navigationOverlap.test.js` is the guard — 9 assertions, 9 mutations.

⛔ **A ROUTE MAY APPEAR IN EXACTLY ONE NAVIGATION.** On `/compliance/controls` the
sidebar lit Compliance → **Controls** and the page's own strip lit **Controls** as well:
two controls for one route, each claiming to be the thing that got you there. The strip
is now a two-item VIEW TOGGLE over the `?view=` renderings of `/compliance` alone
(`ComplianceViewToggle`), and the sidebar group is the navigation. ⛔ **The other
direction was refused**: collapsing the group back to a leaf reverses v2.227.0, which
promoted it precisely BECAUSE all three children became real routes.

⛔ **NOTHING IN THIS REPO COULD SEE THE COLLISION, WHICH IS WHY IT NEEDED A TEST RATHER
THAN A FIX.** `tests/navigation.test.js` knows the sidebar, `tests/dashboardTabs.test.js`
knows the tab model, and neither knows the other exists — so a shared LABEL was invisible
to both by construction and accumulated through three restructures.

⛔ **A LABEL MAY NOT EQUAL, OR END IN THE SAME NOUN AS, A SIDEBAR DESTINATION.** The
Overview's `Rules` and `Fleet Health` became `Ruleset` and `Fleet`; the KEYS did not
move, because `lib/dashboardTabs.js`'s own contract is that a key is a URL value.
⛔ **A GROUP HEADER IS EXCLUDED FROM THAT RULE ON PURPOSE** — it navigates nowhere, so
it is a CATEGORY, and a dashboard section named after its domain is not two routes
competing. ⛔ The final-noun rule is why `Fleet health` and `Device health` were both
rejected: the first ends like `Lifecycle & health`, the second like `Data health`, which
is about SecVault's COLLECTION rather than the firewalls.

⛔ **"PINNED" MEANS OUTSIDE THE ELEMENT THAT SCROLLS.** `.sv-nav` was both the scroller
and Settings' parent, held down by `margin-top: auto` — and an auto margin has no slack
once its box overflows. Measured: four groups open at 1440x900 put Settings **248px
below the fold**, and at rail width 21 flat rows overflow a 760px window by 135px with no
group open at all. The scroller is now an inner `.sv-nav-scroll`; Settings stays inside
the `<nav>` landmark because it is a destination. ⛔ **That fix then broke its own
neighbour**: `.sv-nav-group + .sv-nav-group-pinned` stopped matching, because the pinned
row is no longer a `.sv-nav-group`'s sibling. Second time one rule has been broken by a
selector describing a DOM shape that moved, and it was caught by LOOKING at the rendered
sidebar, not by reading the file.

### ⛔ THE RAMP ON `color:` IS ALWAYS TEXT, AND 24 SITES FAILED 1.4.3 (v2.228.7)

`color` is the one CSS property that paints text and nothing else, so a raw ramp token on `color:`
is small body text in a hue that measures **3.29–3.64:1 in the DEFAULT light theme**. `fill`,
`stroke` and `background` are graphical objects, where 1.4.11's 3:1 applies and the same tokens
pass — which is why `RuleHygieneDonut`'s segments and swatches, `VulnerabilityTrendChart`'s strokes
and `ServerHealthWidgets`' `STATE_COLOR` dot are all correctly out of scope, and why `StatCard`'s
`color=` **prop** is too (it already remaps through `TEXT_SAFE_VALUE`).

⛔ **THE RECORDED FIGURES WERE THE BEST CASE.** The roadmap row quoted `--orange` 3.63 and
`--yellow` 3.64 on WHITE. On `--bg-primary` they are **3.45/3.44** and on `--surface-subtle`
**3.30/3.29** — and most of these sites sit inside a card on one of those.

⛔ **TWO MAPPINGS, AND WHICH ONE APPLIES IS A QUESTION ABOUT THE SENTENCE, NOT THE HUE.**
- A genuine warning takes the contrast-safe counterpart `StatCard` already maps to:
  `--yellow`/`--sev-med` → **`--tint-warn-fg`** (5.26–5.80:1), `--orange`/`--sev-high` →
  **`--tint-orange-fg`** (4.88–5.39:1). 13 sites, including the four `cvssStyle()` helpers.
- A sentence saying SecVault **could not measure or verify something** takes **`--unmeasured`**
  (4.62–5.09:1), which is hueless by construction. 11 sites.

⛔ **THE SECOND GROUP IS THE REAL DEFECT AND THE CONTRAST MISS WAS THE SMALLER HALF OF IT.**
`components/ui/NotMeasured.js` states the rule in its own header — *"NEVER give this a colour from
the severity ramp"* — and `ServerHealthWidgets.js` broke it **seven times in one file**, printing
`These figures are NOT MEASURED, not zero` in amber while the panels those sentences explain used
`--unmeasured` for their values. The mark was unlearnable: the same card used two vocabularies for
one state. `devices/[id]/page.js` printed *"The size of this delete could not be measured"* in
`--sev-high` **on the irreversible delete confirmation**. ⛔ Going hueless makes these MORE legible,
not less — 3.63 → 5.09 on a card — so there is no trade here to weigh.

⛔ **A GUARD, NOT A SWEEP, BECAUSE THE FIRST ENUMERATION MISSED TWO BY GREPPING FOR A LITERAL.**
`color: 'var(--yellow)'` does not find
`color: h.ingest.backlog > 0 ? 'var(--yellow)' : undefined`, which is the same failure behind a
ternary. `tests/designSystemRamp.test.js` case 7 reads the whole value expression and the enclosing
object, so a hue reached by any branch counts. ⛔ It is scoped to **a CSS-shaped object**, not a
`style={{...}}` attribute: the four `cvssStyle()` helpers RETURN `{ color, fontWeight }` and are
applied as `style={cvssStyle(x)}`, so an attribute-scoped scan finds none of them — and they paint
the CVSS score for the whole **7.0–8.9 HIGH band**, where the band boundary IS a contrast boundary
because `>= 9` gets the passing `--red`. A config row (`{ key, label, color }`) carries no CSS
property and is skipped, which separates legend data from styles mechanically rather than by a
filename list. Large text keeps the raw hue at 3:1 (`UpdatePanel`'s 40px ⚠ glyph).

⛔ **THE REPLACEMENT TOKENS ARE NOW PINNED ON A PLAIN SURFACE, WHICH NOTHING CHECKED.** The existing
pair test measures each `--tint-*-fg` on its own `--tint-*` WASH — the tinted chip. These 24 sites
put those tokens on an ordinary card or page ground with no wash behind them, so the property the
fix depends on was unguarded: lightening `--tint-warn-fg` to suit its wash would have dropped every
one of these sentences back under 4.5:1 with the pair test still green.

⛔ **VERIFIED BY RENDERING, NOT ONLY BY THE SOURCE SCAN** — the real `globals.css`, computed
`color`, and the composited background walked up the ancestor chain. All 10 representative sites
pass in BOTH themes; worst case **4.62:1 light** (`--unmeasured` on `--surface-subtle`) and
**5.52:1 dark**. ⛔ The first render pass reported two dark-theme FAILURES at 3.16 and 1.59 and both
were artefacts of the harness, not the product: it set no `body` background and did not composite
alpha, and `--surface-subtle` is `rgba(255,255,255,0.045)` in dark — translucent over a ground the
harness never painted. A measurement whose preconditions are wrong is not a measurement, which is
this file's own rule about the VPN probe, met again in a stylesheet.

⛔ **`--text-muted` ALSO FAILS (4.27 on `--bg-primary`, 4.08 on `--surface-subtle`) AND IS
DELIBERATELY NOT IN SCOPE.** It is already ratcheted by its own test with a palette decision
outstanding — darkening it collides with `--unmeasured` (#666F7B). Do not fold the two together.

⛔ **`font-weight: 800` ON `.stat-value` HAD NO FONT FILE.** Only 400/500/600/700 are vendored in
`public/fonts/`, so the browser was synthesising or snapping to 700 — the number never rendered at
the weight the rule asked for. It is 600 now, which is a real face.

### ⛔ HOW MANY HEADLINE FIGURES, AND IN WHAT ORDER (v2.218.0, re-laid out v2.224.0)

**Three questions, not six equal tiles.** The Overview opened with six headline figures in one
`repeat(auto-fit, minmax(190px, 1fr))` grid — every one the same size and the same weight, so a
firewall COUNT sat beside a patch-now count with nothing on the page saying which was the reason to
still be reading. They are grouped under the three questions an operator actually arrives with, in
the order they ask them:

1. **What needs attention** — Critical Alerts, High Risks. Links to `/work`; it never acts here.
2. **Fleet posture** — Security Score, Compliance Score, Devices, Total Rules.
3. **Can these numbers be trusted?** — coverage, as a plain list. Links to `/coverage`.

⛔ **THE THREE QUESTIONS ARE RIGHT; THREE STACKED FULL-WIDTH SECTIONS WERE NOT (v2.224.0).** The
grouping was paid for in VERTICAL SPACE on the one page every session lands on. Measured at
1440x900: the answer sentence began at y=133 and the first dashboard widget at **y=711** — the
headline alone spent 504px, **56% of the viewport**, so the tab bar and every widget were below the
fold on arrival. Reported by the user, who could not see their own dashboard without scrolling.
1 and 2 are now GROUPS inside one `.ov-band`, side by side with a 1px rule between them, and 3 is
one inline run. Re-measured: first widget at **y=574** (1440), **619** (1280), **638** (1024).
⛔ All three are still real `<h2>`s — the document outline did not change, only the geometry.

⛔ **THE BLOCKER LOOKED LIKE WIDTH AND WAS ONE CSS PROPERTY, AND THE FIRST DIAGNOSIS WAS A
MEASUREMENT THAT WAS SIMPLY WRONG.** Six tiles abreast rendered `Complianc/e Score` split mid-word,
so the band was first gated at a probed 1660px — the width where that one label stops wrapping —
and the comment justified it with *"at 1440 one row is 167px against ~170px for two rows"*. The
stacked band is **244px** at 1440. One row was **77px shorter the whole time**; what was being
designed around was a wrapped LABEL, not a wrapped layout. `.kpi-head-row` sets
`overflow-wrap: anywhere`, which splits a word that would have fitted on the next line;
`break-word` does not. Scoped to the band, **no mid-word break at any of nine probed widths**, and
one row beats the stack everywhere — 88px at 1600, 77px at 1440, 61px at 1280, 119px at 1100. The
gate dropped from 1660 to **900**, where the attention group's two tiles stop having room.
⛔ It is scoped, not global: ~40 other call sites were sized against `anywhere`.
⛔ **A LAYOUT CONCLUSION DRAWN FROM A HEIGHT NOBODY MEASURED IS THIS FILE'S OWN failed-read-as-a-fact
RULE AIMED AT A STYLESHEET** — probe the running page for both arms of a comparison, not one.

⛔ **900 IS THE BAND'S OWN NUMBER AND MAY NEVER BECOME 1024 OR 1280.** Those are
`lib/navLayout.js`'s rail breakpoints and `globals.css` carries no copy of either on purpose. A
test asserts the band's query is neither.

⛔ **2fr / 1px / 4fr, WEIGHTED BY TILE COUNT**, so all six tiles come out the same width. Equal
tracks would draw the 2-tile group at twice the tile size of the 4-tile one and make the left half
read as more important by AREA — which it is, but it already says so by position, by its group
label and by the hue on its numbers.

⛔ **A DIVIDER IS MADE OF SPACE, NOT INK.** The rule is 1px `--border`, the same pair every tile
edge is drawn with (sampled: `#DDE3EB` on `#F7F9FB`), so at a 16px gutter the eye met three
identical hairlines 16px apart and read them as one odd card boundary. The GUTTER grew to `--s5`
rather than the line darkening: a hairline pushed off `--border` would be a fourth neutral on a
page the design system holds to three.

⛔ **NOTHING WAS REMOVED.** All six figures survive with their evidence marks, their deltas and
their coverage caveats. `tests/overviewSections.test.js` fails the build if a tile, a drawer or a
delta disappears in a future layout change.

⛔ **EXPLICIT COLUMN COUNTS, NEVER `auto-fit`.** Measured at 1440 with the rail expanded, the old
grid rendered FIVE ACROSS AND ORPHANED THE SIXTH — which reads as a layout fault rather than as a
group. `auto-fit` cannot be fixed by tuning the minmax, because it does not know how many tiles
there are: any width that fits five will orphan a sixth. Each section now declares a column count
its tile count divides into, and the responsive steps divide too (**4 → 2 → 1, never through 3**, or
a four-tile section orphans its fourth on the way down). A future three-tile section needs its own
step (3 → 1, skipping 2) rather than joining this rule.

⛔ **THE TRUST RUN IS NOT TILES, NOT A PERCENTAGE, AND NO LONGER A SECTION.** Everything above it
is a measurement; this is a QUALIFIER on those measurements. As tiles it would read as the seventh
and eighth headline figures — the complaint the grouping exists to answer. ⛔ **And given a
full-width heading row of its own it carried the same weight as "What needs attention"**, spending
84px plus that row, on the landing page, to say something only read once a number is doubted. It is
one inline run since v2.224.0 — the question is still an `<h2>`, reading as the lead-in to its own
answer. ⛔ **It stays BELOW the band**, which is the opposite of the rule `PageHeader`'s `meta`
follows, because the before-position is already taken: `AnswerHeader`'s `.answer-coverage` states
what could not be measured directly under the sentence, and `lib/answers.js` forbids an all-clear
while coverage is incomplete. This run is the DETAIL behind that line. ⛔ **`flex: 1 1 0` on the
list, never `auto`** — with an auto basis the list's min-content width exceeded the space beside
the question, so the strip wrapped the list onto its own line and the link onto a third: **111px
for a run that exists to be shorter than the 84px section it replaced.** And "62% coverage" would be one number
covering three different problems with three different first steps, so each figure keeps its own
denominator and its own sentence. ⛔ **"Never collected from" and "last collected over N days ago"
stay TWO counts**: the first is a credential or reachability problem, the second is a job that
stopped running, and folding them loses which one you have. ⛔ **A coverage figure short of the
fleet is PARTIAL COVERAGE and renders amber with a ⚠ glyph** — never by colour alone, and never on
the danger end of the ramp, because a gap in OUR collection is not a severity of the customer's.
⛔ The two counts ride on the `devices` scan `getDeviceCounts` was already doing (no new query), and
`STALE_AFTER_DAYS` is IMPORTED from `coverageRegister.js` — a summary calling a device stale on a
different threshold from the register it links to would send the operator to a page that disagrees
with the line they clicked.

### ⛔ A FILTER MUST NEVER BECOME AN ALL-CLEAR (v2.218.0)

`/work` gained filters (search, band, severity, source, plus firewall and evidence behind a
disclosure). The dangerous part is not the filtering, it is the summary:

⛔ **`summarise()` IS COMPUTED ON THE UNFILTERED LIST, ALWAYS.** It carries the band counts, the
failed-source list and the truncation disclosure, and `buildWorkQueueAnswer` is forbidden from
claiming an empty queue while any of those is non-zero. Summarising the filtered list instead would
make `?severity=critical` with no matches render the page's own headline as "nothing outstanding"
over a queue with thirty items in it — a filter silently becoming an all-clear, on the one screen
whose entire job is to say what is outstanding.

⛔ **THE ALL-CLAIM IS GATED ON THE UNFILTERED TOTAL, AND "FILTERED TO NOTHING" HAS ITS OWN
SENTENCE.** The two are worded apart, not merely gated apart: "No items match these filters" says
nothing about the fleet, while the all-clear says everything about it, and a reader must never have
to check the filter chips to work out which one they are looking at. Both incompleteness banners
read the summary, so a filter cannot silence them either.

⛔ **AN UNRECOGNISED FILTER VALUE MATCHES NOTHING, NEVER EVERYTHING.** Returning the whole queue
would look like the filter had been applied and matched everything — the operator reads a full list
as "all of these are critical".

⛔ **NOTHING EXPANDS BY DEFAULT.** The first item of each band used to, on the argument that a page
of uniformly closed rows teaches nobody there is anything underneath them. With three bands that
expanded THREE items on arrival, pushing the part being triaged below the fold on every load and
every AutoRefresh. The chevron on every row carries the affordance instead.

⛔ **NO OWNER, STATUS, DUE DATE OR COMMENT CONTROL** — a refusal, not an omission. None is persisted
anywhere in this product. Rendering them backed by local component state would give an operator a
control that forgets what they typed the moment they navigate, on the screen they use to decide
what to do next. `tests/workQueueFilter.test.js` fails the build if one appears.

### ⛔ A DEVICE-LEVEL FACT REPEATED PER ROW BECOMES A PER-ROW CLAIM (v2.222.0)

`OverviewExposureCard` printed, under EVERY exposure finding, *"Correlated
with N open patch-now CVE(s) on this device: CVE-… CVSS … KEV"*. `cves` is
the SAME device-level set on every correlation, so that block rendered once
per finding — measured on the live fleet, **IDC FW has 167 high/critical
exposure findings against ONE patch-now CVE**, so the identical three lines
rendered 167 times inside an overview widget.

⛔ **AND THE REPETITION OVERCLAIMED AGAINST ITS OWN ENGINE.**
`exposureCorrelation.js` states that this is *"a DEVICE-LEVEL correlation,
not a claim that a specific rule and a specific CVE target the identical
service/port — no such mapping exists anywhere in this codebase's data
model"*. Printed under each rule, it read as exactly that per-rule claim. The
fix is therefore not only shorter, it is more honest: the correlation is
stated ONCE above the list, in the engine's own terms, and each rule is one
line. ⛔ **If this ever stops being a device-level correlation, the layout has
to change with it** — a test asserts the engine still carries that disclaimer.

⛔ **CAPPED AT FIVE WITH THE REMAINDER COUNTED.** An overview widget shows the
worst few and a way through to the rest; a truncated list that looks complete
is the more insidious failure.

⛔ **AND THE GRID STOPPED STRETCHING.** A CSS grid sizes every item to its
row's height, so the two four-figure cards beside this one were padded with
several hundred pixels of nothing to match it. `align-items: start`. **A
ragged bottom edge is the correct outcome, not a defect to tidy away** —
these cards answer unrelated questions and have genuinely different amounts
to say, and equal heights were buying tidiness with empty space.

### ⛔ EVERY PAGE HAS EXACTLY ONE h1, AND THE PAGE TITLE IS IT (v2.223.1)

`PageHeader` rendered its title as `<div className="page-title">`, so the document outline of the
whole console was empty above card level on **thirty pages**: a screen-reader user listing a
page's headings got the widget names and never the page name, and "jump to the main heading" had
nothing to land on. ⛔ **Invisible by construction** — the rendered pixels are identical either
way, which is the same property that let the MFA field ship with `hidden=""` and fully visible,
so only reading the MARKUP finds it.

⛔ **`titleAs` DEFAULTS TO `h1` AND ONLY HEADING LEVELS ARE ACCEPTED**, falling back to `h1` rather
than to a div — the default is the whole point, because thirty call sites pass nothing.

⛔ **THE FIVE PER-DEVICE PAGES PASS `titleAs="h2"`, AND THAT IS NOT A STYLE CHOICE.** They mount
`DeviceContextHeader`, whose `<h1>` is the FIREWALL'S NAME; globals.css calls it "a REAL <h1>, and
the only one on the page", written when the device name and a PageHeader title last competed as
headings. On those routes the firewall is the subject and "Policy"/"Changes"/"Metrics" is a
section of it, so the outline is `h1 <device>` > `h2 <view>`. Defaulting to h1 and demoting those
five by hand is the safe direction: a new page gets a correct h1 for free.

⛔ **`/` IS THE ONE ROUTE WITH NO VISIBLE TITLE AND CARRIES AN `sr-only` h1.** v2.218.0
deliberately opens the Overview with its three questions rather than a name, and
`tests/pageTitles.test.js` already exempts the route for that reason — but a page with no h1 at
all has no outline root, and this is where every session lands. The text must match the sidebar
label. ⛔ `sr-only`, never `display: none`: a hidden heading is not in the accessibility tree
either, which would be decorative markup that looks like a fix.

⛔ `tests/pageHeading.test.js` pins BOTH ENDS — no heading source and two heading sources are
different defects with the same invisible symptom, and a blanket `titleAs="h2"` would silence a
one-ended guard while leaving every fleet page headless.

### ⛔ THE HEADER CLIPPED ITS OWN SIGN-OUT BUTTON BELOW ~950px (v2.223.1)

`.sv-shell` is `overflow: hidden` and `.sv-topbar-right` is `flex: none`, so once the bar's
content exceeded the viewport the right-hand cluster — last in DOM order — was pushed off the
edge with no scrollbar. Measured at 390px: **448px of overflow**, the account menu starting at
x=838 on a 390px screen. Sign-out was unreachable, not merely ugly.

⛔ **NO WIDTH MEDIA QUERY MAY TOUCH THE SHELL**, which `tests/navLayout.test.js` enforces:
`lib/navLayout.js` is the single definition of 1024/1280 and a `@media` would also measure the
viewport a scrollbar differently from the `innerWidth` the script reads. So the bar tapers with
`clamp()` (no threshold at all) and the decorative/duplicated items are dropped on
`html[data-nav="drawer"]`. ⛔ A WIDGET may still carry its own width query keyed on its own class
— `.hdr-search` at 540, `.sv-wordmark` at 640, as `.dh-pill` already does at 900 — because those
numbers are not the rail breakpoints and cannot fork them.

⛔ **WHAT IS DROPPED IS DECORATION OR DUPLICATION, NEVER A CAPABILITY**: the tagline, the divider,
the user-menu's name/role (both repeated inside the panel it opens), and the sync pill. ⛔ **The
pill goes WHOLE, never label-only** — a 7px coloured dot as the sole carrier of a four-state
verdict is status by colour alone. It is the one header element whose entire explanation lives in
a `title`, which touch cannot reach, so the drawer shape loses nothing it could already use; if it
ever becomes a link with a glyph like `.dh-pill`, revisit that in the SAME commit.

⛔ **Measured after: 0px overflow at 390/640/1023/1024/1440, every control reachable, and the
1440 bar pixel-identical to before.** The irreducible floor is ~381px — below that something must
give, because five controls at 38px plus the drawer toggle cannot shrink without becoming
untappable.

### ⛔ A GROUP LABEL IN A HORIZONTAL ROW READS AS A DISABLED TAB (v2.221.0)

Settings' three groups were labels sitting inline in the tab row. The CSS
comment asserted they "never read as a disabled tab". They did — reported by
the user: *"seems like an unfinished non-clickable menu."*

⛔ **THE CAUSE IS POSITIONAL, NOT STYLISTIC.** A label BEFORE items on one
baseline is read as a PEER of them, whatever its size, tracking or colour: the
eye groups by position first and by type treatment second. Above a vertical
list the list's own left edge makes the hierarchy explicit and the same words
read as a heading. **No amount of restyling fixes the horizontal case** —
which is why settings UIs that group are vertical. Settings now uses a left
rail (`.settings-rail`), and the group label is a real `<h2>` with the list
`aria-labelledby` it.

⛔ **IT ALSO REMOVED A WRAP.** Eleven tabs plus three labels wrapped into two
ragged lines at narrow widths, and the second line carried no heading at all —
the grouping silently stopped existing exactly where the row was hardest to
read.

⛔ **AND THE SETTINGS TAB IS NOW THE URL.** It was `useState('general')` plus a
mount-only `?tab=` read, so a link INTO a tab worked only if you were not
already on Settings — which the command palette made load-bearing the moment
it started offering all eleven tabs. It also means Back works and a tab is
linkable, matching `?tab=` on the device pages and `?vtab=` on VPN.

### ⛔ THE JOB CENTRE IS ALLOWED BECAUSE THE JOB STATE IS REAL (v2.221.0)

§9 permits one "only if real async job state exists". `background_jobs` has
two real types (`device_collect`, `device_delete`), real statuses, progress
counters, an error column and a reaper that marks an abandoned job **failed**
rather than assuming it worked.

⛔ **WHAT WAS MISSING WAS ANY WAY TO SEE A JOB YOU DID NOT JUST START.** The
only reads were by job id or by device id, so a collect was visible on exactly
the page that launched it; navigate away and it continued with nothing able to
say how it ended — **including when it failed**. `listRecentJobs` + `GET
/api/jobs` + the header panel close that.

⛔ **ONE QUERY, LIVE FIRST.** Two queries can disagree: a job finishing between
them appears in neither list, and "in neither" is a job that vanishes from the
panel whose purpose is not losing track of it. ⛔ The device name is
LEFT-joined — a finished DELETE is precisely the case where the device is gone.
⛔ A failed read is **503, never `{jobs: []}`**. ⛔ The panel starts at `null`,
not `[]`. ⛔ `/api/jobs` is classified **blocked** in the device-scope register:
it lists device names fleet-wide, and default-deny means partial coverage
degrades to less access.

### ⛔ COLLECTION FRESHNESS IS NOT FEED FRESHNESS (v2.221.0)

`lib/dataHealth.js` adds a second header indicator. The existing sync pill says
whether the **advisory corpus** is current; this says whether SecVault has
pulled from the **firewalls** recently. They fail independently and are fixed
in different places, so they are never merged into one score.

⛔ **IT RENDERS ONLY WHEN THERE IS SOMETHING TO SAY** — a permanent chip for
correct behaviour teaches an operator to ignore the chip that matters. ⛔ An
unreadable count is `unknown` and **hueless**, never `ok`: our failed read is
not the customer's severity. ⛔ "Never collected" and "collected over N days
ago" stay separate counts. ⛔ It is a **link** to Data health, not a
`title`-only div like the pill beside it — which is unreachable by keyboard and
invisible on touch.

### ⛔ A COLUMN SELECTION BELONGS IN THE URL (v2.221.0)

`lib/tableColumns.js` + `ColumnChooser`, adopted by `/devices`.

⛔ **NOT localStorage**, although that is the theme/density/corners family.
Three reasons, and the second decides it: the tables are server-rendered (a
client value means a layout shift on every load); **`/devices` already has
saved views, which store the query string verbatim** — in localStorage a
column choice would be state a saved view silently does not capture, restoring
the wrong table; and a URL is linkable.

⛔ **THE PARAMETER NAMES WHAT IS HIDDEN, NOT WHAT IS SHOWN.** If it named the
visible set, a column added later would be absent from every saved view and
every pasted URL — silently. Naming the hidden set means a new column appears
for everyone by default, the safe direction on a security product.

⛔ **A REQUIRED COLUMN CANNOT BE HIDDEN**, and the guard is in the resolver
rather than only the menu, because the URL can be typed. It is shown
**disabled** in the menu rather than omitted.

⛔ **PRIORITY IS NOT ORDER.** A column sits where it reads best and drops when
it is least load-bearing. Priority 1 never drops. ⛔ This hides columns, which
**DENSITY MAY NOT DO** — density changes row geometry only. The difference is
that the alternative at 900px is not "all ten columns" but "ten columns you
must scroll sideways to read", and the chooser brings any of them back
deliberately.

⛔ **THE HEADER AND THE BODY MUST BE GATED THE SAME NUMBER OF TIMES.** A gate on
the `<th>` but not the `<td>` shifts every cell one column left — a table that
is wrong rather than narrow. Pinned by a test.

### ⛔ THE PAGE YOU LAND ON IS NAMED THE SAME AS THE LINK YOU CLICKED (v2.220.0)

Measured: **nine of seventeen** nav destinations opened with a title that did
not match the entry leading there. "Intent" opened a page headed
"Segmentation" — two words sharing nothing, so an operator had no way to tell
they had arrived. Also "Data coverage"/"Coverage", "Exposure"/"Internet
Exposure", "Topology & paths"/"Topology", "Rule hygiene"/"Rule hygiene —
Fleet", "Lifecycle"/"Lifecycle & Health".

⛔ **`tests/pageTitles.test.js` CHECKS BOTH DIRECTIONS AT ONCE**, which is the
point: either side failing fails the build, so the registry and the page can
never be edited apart. It decodes HTML entities first (`&amp;` in JSX against a
literal `&` in the registry) and carries exactly two named exemptions.

⛔ **IT ALSO CHECKS A PAGE'S SECOND HEADER BRANCH.** `/coverage` and
`/conformance` each render a different `PageHeader` on their no-data path;
renaming one and not the other makes a page's NAME depend on whether the fleet
has data.

⛔ **COVERAGE IS "DATA HEALTH" NOW AND THE ROUTE IS STILL `/coverage`.** Do not
"finish the job" by renaming the route — it would break every bookmark and the
`deviceScopeCoverage` register that classifies it. The fourth restructure to
say this.

### ⛔ ONE KPI-ROW RULE, NOT TWENTY (v2.220.0)

`components/ui/KpiRow.js` + `.kpi-row[data-cols]`. v2.218.0 established
explicit column counts on the Overview and left every other page
re-implementing the broken version: ~20 `repeat(auto-fit, minmax(Npx, 1fr))`
grids with hand-picked minmaxes.

⛔ **EVERY RESPONSIVE STEP DIVIDES: 6→3→2→1, 4→2→1, 3→1, 2→1.** Five drops
straight to one because **nothing divides five** — an awkward tile count is
surfaced, never smoothed over with a ragged 3+2.

⛔ **FOUR PRIMARY INDICATORS MAXIMUM, and three pages were at five.** In each
case the fifth was not a peer: `/analysis`'s "Total Findings" was the SUM of
the other four, `CoverageRegister`'s "Firewalls in this register" was the
DENOMINATOR, and `/lifecycle`'s "Not collected" was a COVERAGE figure. Each
moved to a caption or an eyebrow; none was deleted, and a test pins that each
is still reported.

⛔ **`cols` IS DECLARED AND THE COMPONENT NEVER COUNTS ITS OWN CHILDREN.** A
tile rendered only when a count is non-zero would change the column count with
the DATA — right in development, ragged in production. ⛔ A bad `cols` falls
back to ONE column, never auto-fit: one column is obviously wrong, which gets
it fixed.

⛔ **`.ov-grid` WAS RETIRED BECAUSE IT WAS THIS RULE WRITTEN TWICE**, including
two `@media (max-width: 1100px)` blocks four hundred lines apart. A test
scanning for "the 1100px kpi-row step" found the OTHER copy and reported that
no step existed — what duplicated CSS costs before the copies even drift.

### ⛔ LOG SEARCH: ESSENTIAL FIRST, AND A PARAM WITH NO FIELD IS A BUG (v2.220.0)

`lib/logSearchFields.js` holds the fields as DATA. Nineteen controls used to be
on screen before any result.

⛔ **THE REGISTRY EXISTS FOR THE COMPLETENESS GUARD, NOT THE LAYOUT.** The form
is the whole query and carries no hidden inputs, so anything `/logs` accepts
but the form cannot render **disappears on the first re-submit, silently
WIDENING the search while looking unchanged**. That had happened twice
(`srcCountry`, then `authOutcome`) and the warning lived in a comment, which
cannot fail a build. Measured: **six more** accepted params had no control
(`vendor`, `logSubtype`, `protocol`, `sourceIp`, `urlCategory`, `srcPort`).
They are carried as hidden inputs and shown as chips.

⛔ **TWO MECHANISMS, BOTH REQUIRED, because §8's hard half is "do not hide an
active advanced filter without an indicator".** The `<details>` is rendered
`open` SERVER-SIDE when anything inside is applied (no client state — React
state would be shut on first paint over an applied filter), AND every applied
filter is a removable chip. The disclosure is invisible once scrolled past;
chips alone leave the operator hunting for the control.

⛔ **A FIELD WITH NO CONTROL OPENS THE PANEL TOO.** Those matter more, not
less: with nothing on screen for them, a shut panel leaves nothing at all
between the operator and a filter narrowing their results.

### ⛔ SETTINGS: WHOSE SETTING IS THIS (v2.220.0)

`lib/settingsTabs.js`. Ten flat tabs became **My preferences / Administration /
System** — and the defect was INSIDE two tabs, not only between them: the two
an Operator can open both mixed personal with installation-wide (Appearance +
your password + **Feed Sync**; MFA + the **idle timeout**).

⛔ **A GROUP WITH NO VISIBLE TABS IS NOT RENDERED** — a heading over nothing
reads as a loading failure.

⛔ **THE SESSION TIMEOUT STAYED IN "MY ACCOUNT", REVERSING THIS WORK'S OWN
FIRST DRAFT.** An admin-gated Sessions tab would have REMOVED a deliberate
behaviour: `SessionTimeoutPanel` is shown to every role and editable only with
`manage_settings`, because every role is subject to the timeout and someone
signed out who cannot find out why concludes the product is broken. Gating it
would hide the explanation from exactly the people who need it, for a tidier
grouping. **Feed Sync** is what genuinely had no personal aspect, and that is
what moved.

⛔ **`general` AND `security` KEPT THEIR KEYS** although their contents moved,
so every `?tab=` link already written down still lands on the control it did.

### ⛔ `dHours` IS A WINDOW, NOT A FILTER (v2.220.0)

Adopting the shared `FilterBar` on `/vpn` — the fourth and last hand-rolled
filter bar — made "Clear filters" drop `dHours=168`, **silently returning a
7-day investigation to the 24-hour default and changing every number on the
page** while appearing only to remove a chip. Every detection in
`vpnDetections.js` is computed over that window and its baseline gates are in
days, so "clear" cannot mean "all of time". It is in `NON_FILTER_PARAMS` with
`limit` and `tab`.

### ⛔ A FIREWALL'S PAGES CARRY THE FIREWALL (v2.219.0)

`lib/deviceContext.js` (pure facts + one loader), `lib/deviceNav.js` (the
registry, as DATA) and `components/devices/DeviceContextHeader.js` (the
renderer). Mounted by all six per-device routes: `/devices/[id]`, `/rules`,
`/changes`, `/vpn`, `/snmp`, `/analysis`.

⛔ **A FIREWALL'S DESTINATIONS WERE SPLIT ACROSS THREE NAVIGATIONS AND FOUR
ORPHANS.** `/devices/[id]` had a 7-tab query-param row; `/analysis` had its own
14-tab row; `/rules`, `/changes`, `/vpn` and `/snmp` had NO tab row at all and
were reachable only from a link elsewhere, offering "← Back to <name>" as
the only way out. So from the ruleset page there was no route to the same
device's compliance assessment, its config history or its VPN sessions. The
destinations existed; the navigation between them did not.

⛔ **COMPLIANCE IS IN THE DEVICE NAV EVEN THOUGH IT LIVES UNDER
`/compliance/[deviceId]`.** An operator asking "is this firewall compliant" is
asking about THIS firewall; a nav organised by URL prefix would have omitted
the one destination that answers it.

⛔ **ACTIVITY IS DELIBERATELY NOT A DEVICE-LEVEL DESTINATION.** It is one of
fourteen leaves inside `/analysis` (`?tab=tracking`), and promoting it to a peer
of "Compliance" would have the nav claim it is a destination of the same weight.
VPN, Metrics, Admins and Manage ARE in the nav, because dropping a real route to
match a seven-item list would be removing a capability to simplify.

⛔ **REACHABILITY IS POLL HEALTH, NEVER `devices.last_connectivity_ok`.** That
column is a single LATEST BOOLEAN where poll health is a success RATE over
history, and only the second can tell a firewall that is answering from one that
answered once. It showed TSR_EKC green while every scheduled poll had failed for
19 days. `/devices` already learned this; a header on six more pages must not
reintroduce it on all of them.
⛔ **TWO SENTENCES THAT USED TO SIT HERE WERE BOTH FALSE, and both are corrected
rather than deleted.** (1) The column is NOT "written only by the manual Test
connectivity button" — `lib/adapters/index.js` writes it on EVERY
`collectAndStore` pass and says so in its own comment; the conclusion above now
rests on the boolean-vs-rate distinction, which cannot expire. (2) "The manual
result is still shown, labelled as what it is" described code that did not
exist: `lastManualOk`/`lastManualAt` were carried on the context object and read
by NO surface, so they were dead fields propped up by a documented claim. They
are gone; reachability in the header is the dot **plus `PollHealthNote`**, which
is what stops the `degraded` band being carried by colour alone on six pages.
The latest-probe boolean is still shown on `/devices`, where the fleet
comparison lives.

⛔ **EVERY POSTURE FIGURE IS TRI-STATE AND `measured` IS PASSED IN, NEVER
DERIVED FROM `n > 0`.** Deriving it makes every genuine zero indistinguishable
from an absent measurement. Findings require BOTH a collected ruleset AND a
completed analysis run (`device_risk_history`) — a device analysed and found
clean holds zero finding rows, exactly like one never analysed. Drift requires
TWO config snapshots, because a diff needs a predecessor. A future timestamp is
`unknown`, not fresh: it is a clock disagreement, the same call `vpn_sessions`
makes on a negative duration.

⛔ **`loadDeviceContext` NEVER THROWS AND HAS NO `active = true` FILTER.** It is
chrome on somebody else's page, so a failed aggregate costs the posture strip
and not the ruleset they came to read; and a DEACTIVATED firewall's pages are
still reachable, so filtering on `active` would make the header vanish on
exactly the devices whose history somebody is most likely to be reading. It is
its own query rather than `getDeviceRows` filtered, which would load the whole
fleet with eleven lateral joins to describe one device, on six routes.

⛔ **COVERAGE GAPS ARE NAMED, NEVER SUMMED.** Five different problems with five
different first steps; "62% coverage" would cover all of them.

### ⛔ FOUR TASKS, NOT FOURTEEN ENGINES (v2.219.0)

`lib/analysisTabs.js` groups `/devices/[id]/analysis`'s fourteen views into
**Overview / Findings / Rules & Objects / Policy Simulation**, rendered by
`components/ui/TabRows.js`.

⛔ **THE FOURTEEN WERE NOT FOURTEEN TASKS.** Cleanup, Optimization, Reorder and
Consolidation are four finding-type filters over one findings table; Risk and
Risky Rules are the same score at two grains; Reachability and Access Path are
the same question at two resolutions. The row named the IMPLEMENTATION and left
the operator to work out which of four tabs held what they came for.

⛔ **THE GROUP IS DERIVED FROM THE LEAF, NEVER STORED IN THE URL.** Every
`?tab=` value is unchanged, so no bookmark, no URL in a ticket and none of the
internal links (the summary tiles link into `?tab=findings&finding_type=…`,
the work queue links into `?tab=cleanup`) needed rewriting. The obvious
alternative — `?tab=findings&sub=cleanup` — would have required a remap table,
and a remap table is a thing that can disagree with itself. A derivation cannot.
`tests/analysisTabs.test.js` pins all fourteen historical values and fails the
build if a `sub`/`group`/`section`/`view` parameter ever appears.

⛔ **THE PAGE'S OWN FOURTEEN-ELEMENT VALIDATION ARRAY IS GONE.** It was a second
copy of the tab list maintained beside the fourteen `<Link>`s, so adding a view
meant editing two places and forgetting the second fell through to `summary`
silently.

⛔ **THE TWO ROWS MUST NOT LOOK ALIKE AND NEITHER MAY WRAP.** Drawn with the
same treatment they read as one wrapped row of twenty tabs — the thing the
grouping replaced. The primary row owns the underline and the weight; the
secondary row is a pill strip. Both scroll, because a wrapped tab row changes the
page's height by an amount nothing in the markup predicts.

⛔ **A TEST THAT PINNED THE OLD SOURCE SHAPE FAILED ON CORRECT CODE, FOR THE
SECOND TIME IN THIS WORK.** `tests/consolidationTab.test.js` asserted
`tabLink(device.id, tab, 'consolidation'` and the literal `'consolidation',` from
the page's validation array — both source shape, neither the invariant. The same
thing happened to the sidebar glyph guard in v2.216.0. Both now assert against
the registry: the slug is a registered leaf, it belongs to exactly one group, and
the page renders it.

### ⛔ AN INVENTORY PAGE'S HEADLINE IS ITS TABLE (v2.219.0)

`/devices` opened with seven `StatCard`s in a `repeat(auto-fit, minmax(180px,
1fr))` grid. Measured at 1440 with the nav expanded it wrapped **6+1**,
orphaning Config Drift, and the coverage notes under the two CVE tiles pushed
the block to four text lines — so the table did not begin until roughly
**y=760**, one visible row of firewalls on a 900px viewport, on the page whose
entire job is listing them. It is now `components/devices/InventorySummaryStrip.js`:
one scrolling row of facts.

⛔ **A STRIP RATHER THAN "FOUR TILES INSTEAD OF SEVEN".** Tiles state "these are
the page's headline figures", and on an inventory page they are not. The same
seven numbers answer "what is wrong across the fleet", which is what `/work` and
the Overview are for. Cutting to four would have discarded three real facts to
keep a presentation that was wrong for this page.

⛔ **NO FIGURE AND NO CAVEAT WAS DROPPED.** Each tile's sub-line was a QUALIFIER
on its number. The ones that qualify a figure's TRUSTWORTHINESS are stated
INLINE with a ⚠ glyph — a coverage caveat behind a hover is one most readers
never meet — and the rest are on hover.

⛔ **AND A ZERO OVER AN UNASSESSED FLEET IS AN EM-DASH.** On the mock fleet 0 of
8 firewalls have a completed CVE assessment, so "0 Critical CVEs" and "0 Patch
Now" were two confident zeroes computed from nothing. Both now render hueless
with the reason on hover, gated on the SAME coverage test — stating the gap on
only one of two sums invites the reader to treat the other as complete.

⛔ **SORTING MOVED INTO THE COLUMN HEADINGS, AND `aria-sort` MUST STATE THE REAL
DIRECTION.** There was a "Sort by: Name | Security Score | …" row whose five
link names had to be matched by eye to five of the ten headings beneath them.
`SORT_DIRECTION` in `lib/engines/deviceInventory.js` is exported for this and has
to be RIGHT rather than plausible, because a screen reader announces it verbatim.
⛔ **THERE IS NO DIRECTION TOGGLE**, which is unchanged behaviour: each key has
one deliberate direction (worst score first, most rules first), and a toggle
would let somebody sort the fleet BEST first. An active header is therefore
plain text, not a link that appears to do something.

⛔ **THE FIRST DRAFT WIRED `Support` TO THE `site` SORT KEY.** `site` is a real
sort key and Support is a real column, so the fleet would have reordered by site
while the header announced — on screen and to a screen reader — that it had
sorted by support expiry. `tests/inventorySummary.test.js` now asserts every
`sortKey` is a real engine key, has a declared direction, and carries the label
that matches it. Support is not sortable: support state is three different facts
with no single ordering, so that header stays plain rather than being faked.

### ⛔ HOW MANY SURFACES A PAGE MAY DRAW (v2.215.0)

**Three in the content column, plus the header. Not seven.**

Measured against ExDomainVault's dashboard — same viewport, both sidebars cropped, the image
median-filtered twice so text and icons drop out and only real surfaces remain:

| | ExDomainVault | SecVault (before) |
|---|---:|---:|
| distinct surface levels in the content area | **2** | **7** |
| long edges drawn (>=120px horizontal / >=60px vertical) | **28** | **57** |
| saturated pixels | 4.15% | 2.25% |
| share of that colour in its dominant hue family | **85%** | 38% |
| first content begins at | y=209 (23% of viewport) | y=331 (**36%**) |

⛔ **THE TOKENS WERE NEVER THE PROBLEM — USAGE HAD DRIFTED OFF THEM.** `--bg-primary`,
`--bg-card` and `--surface-subtle` are three, which is right. The other four levels were
components inventing their own ground: the update banner (`#192639`, L 36.6, **5.2% of all
content pixels**), the licence banner (`#2C281C`, L 40.0, **4.1%, and the only WARM surface
anywhere on the page**), the header (`#0E1622`, L 21.2) and a table header row. Five cool greys
within 22 luminance points of each other, two of them 3-7 L apart. The eye builds a page model
from a SMALL NUMBER OF CLEARLY SEPARATED LAYERS; at seven it stops trying and reads the borders
instead — which is why more borders kept being added.

⛔ **A BORDER INSIDE A BORDER IS THE SECOND HALF OF THE SAME MISTAKE.** CVE Severity was a
bordered card holding four bordered tiles; Ruleset Overview a bordered card holding seven. That
is four extra edges per tile carrying nothing the outer card had not already said.
`app/globals.css` now flattens `.card .kpi-card-compact` with a DESCENDANT RULE rather than an
opt-in prop — there are ~10 call sites and the next one added would otherwise be wrong by
default. ⛔ **`[data-unmeasured]` IS EXCLUDED, AND THAT EXCLUSION IS LOAD-BEARING**: the dashed
border is the only carrier of "we could not measure this" on a tile (this file's own v2.200.0
note records that grey was not enough, because `--unmeasured` and `--text-muted` are four hex
digits apart). Clearing `border-color` there would have made an unmeasured tile identical to a
measured one — this codebase's signature bug aimed at the signal that exists to prevent it.

⛔ **THE HEADING LAYER EXISTED AND WAS BEING BYPASSED.** `.card-title` (18px/600/`--text-primary`)
and `.card-title-compact` (14px/600/`--text-primary`) were both already in `globals.css` and both
are correct. Every dashboard widget ignored them for a hand-rolled `headingStyle` — 12px,
UPPERCASE, `.06em` tracked, on `--text-muted` — i.e. a LABEL treatment applied to a HEADING, so
the card title rendered SMALLER AND FAINTER THAN THE BODY TEXT BENEATH IT. It was not even a
shared object: the same literal was copy-pasted into four widget files, each with a `fontSize: 10`
off the type scale. ⛔ A page with no title layer has to be parsed from its boxes, so the two
defects fed each other. `CardTitle` takes `compact`; new widgets use it.

⛔ **COLOUR: THE PROBLEM WAS NEVER VOLUME, IT WAS CONCENTRATION.** EDV spends nearly TWICE the
saturated pixels we do and puts **85% of them in one blue/cyan family**, so it reads as "a blue
product" and a red thing means something. SecVault spent less colour across five families with no
dominant — teal icon chips on headings, amber pills, a red donut, orange and green numbers. The
icon chip on a card heading is gone for that reason: this file's own "Colour means RISK" rule, and
a heading is not a risk.

⛔ **TONE BELONGS ON A MARK, NOT ON A FULL-BLEED GROUND — WITH ONE EXCEPTION.** The subscription
and update notices are one `NoticeBar` strip of `.notice-row`s on `--bg-card`, tone carried by a
7px dot. **`bad` keeps its coloured ground**, because a lapsed subscription genuinely is risk; a
renewal still weeks away is an action to schedule, and a full-width amber band for it was the
chrome breaking the rule the palette keeps.

⛔ **AND THE NOTICE ESCALATES, BECAUSE A COUNTDOWN THAT NEVER CHANGES IS NOT A COUNTDOWN
(v2.215.2).** `renewalDue` flipped once at **60 days** and nothing moved again until the licence
had ALREADY lapsed, so the entire two-month notice period rendered in one flat tone and the day
before expiry was indistinguishable from the day the notice first appeared. Inside
`RENEWAL_URGENT_DAYS` (**14**) an `active` licence now goes `bad`.

⛔ **THE OBVIOUS VERSION OF THAT FIX CONTAINED AN INVERSION.** Escalating `active` while leaving
`grace` on `warn` would have made an **already-lapsed** subscription render QUIETER than a live
one. Every individual rule would have been defensible and the RANKING still wrong — which is
exactly how `SegmentationBoard` shipped three violation tints in the reverse order of its own
`ACTION_ORDER`. `grace` is now `bad` too. ⛔ `tests/productLicense.test.js` therefore asserts the
PROPERTY, walking one licence from 200 days out to 90 days expired and requiring that the tone
rank **never decreases** — not a table of per-state colours, which is the shape of test that
passed while that bug was live.

⛔ **LOUDNESS AND UNDISMISSABILITY ARE SEPARATE DECISIONS.** A licence three days from expiry is
red and still dismissible: nothing has been withheld yet, and `licenceBanner.js`'s own rule is
that "a reminder you cannot silence is just noise". Only `expired`/`invalid` — the point where
the product actually refuses writes — cannot be dismissed.

⛔ **ONE DEFINITION, TWO SURFACES.** `renewalTone()` lives in `lib/licenceBanner.js` (the
zero-import file a client bundle can load) and is used by BOTH `bannerFor` (the strip) and
`licenceSentence` (Settings → Subscription). They computed it separately before, so the panel
could have escalated on a different day from the banner directly above it.

⛔ **WHEN THE GROUND STOPS SHOUTING, THE SENTENCE HAS TO SAY IT — AND THAT EXPOSED A COPY BUG THE
BAND HAD BEEN COVERING.** The banner read *"Licensed to … until 2026-11-30 — renews in 31 days"*,
reported by the customer reading their own console. It describes a subscription that renews
ITSELF, so the one sentence whose entire job is to prompt an action read as confirmation that no
action was needed. **Nothing in this product can auto-renew** — there is no licence server, no
call-home and no billing integration anywhere in this codebase (see "The secret, honestly" above);
renewal means a NEW KEY minted against this server's id and activated by a person in Settings →
Subscription. It now reads *"expires in 31 days. It does not renew automatically: a new licence
key must be activated."* ⛔ Both halves are required and `tests/productLicense.test.js` pins the
second NEGATIVELY: "expires" alone still leaves a reader who has met a hundred auto-renewing SaaS
subscriptions assuming this is one. Each notice stays independently conditional and independently dismissible —
nothing about WHEN a notice shows changed. ⛔ The strip's border sits on the LAST ROW, never on the
container: both notices are usually absent, and a border on the container is a 1px banner nobody
can dismiss.

⛔ **`.answer-header` HAS NO BOX.** It was a bordered `--bg-card` panel padded 24px on four sides,
sitting directly above a row of bordered tiles, so every answer-first page opened with two stacked
boxes before the first number and the most important sentence on the page wore the same chrome as
a widget. It is now plain type on the canvas. The dot, the coverage line and the actions are
unchanged.

⛔ **A MEASURED ZERO IS A GLYPH, NOT A SENTENCE, AND NOT NOTHING.** `DeltaBadge` printed "No change
since yesterday" under five of six Overview tiles — 23px per tile of identical prose, which reads
as texture rather than information. It now shows `▬ 0` with the phrase intact for screen readers.
⛔ **DELETING THE BRANCH WAS CONSIDERED AND REFUSED**: rule 1 (no prior value) renders NOTHING and
rule 2 (measured and unchanged) must stay visibly distinct from it, or "we have no baseline"
collapses into "it did not move". ⛔ `tests/deltaBadge.test.js` could not see the difference,
because it stripped every tag and so could not tell a sentence on screen from the same sentence in
an `.sr-only` span — it pinned the MECHANISM, not the OUTCOME. Split into `visibleText()` and
`assistiveText()`; three mutations verified red.

⛔ **`.stat-label` IS 12px AND ITS COLOUR MUST NOT FOLLOW.** The tile's value:label size ratio was
22:14 = 1.57 against EDV's 24:12 = 2.0, and at 1.57 the label competes with the number instead of
describing it; 22:12 = 1.83 is as close as this ramp reaches (24px is off-scale — see the ramp
under Tokens). ⛔ The COLOUR step is the one that must not be taken, and v2.203.0 records why: it
moved size and colour together, which made `.stat-label` byte-identical to `.stat-sub` and the
production minifier MERGED the two selectors. Label and caption separate on WEIGHT and COLOUR
(500/`--text-secondary` vs 400/`--text-muted`), not on size — which is how EDV separates its own
label from its hint.

⛔ **WHAT WAS RULED OUT FIRST, so nobody re-litigates it.** The font (both antialias; Inter would
not have fixed this), resting shadows (both have them — `--shadow-sm` at rest, `--shadow-md` on
hover), translucent vs opaque tints (both translucent), and total colour volume (ours was already
lower). The gap was surfaces, edges, the heading layer and colour concentration — nothing the
token file was getting wrong.

### Themes

- **Dual theme, light default**: `localStorage['secvault-theme']`, applied as `data-theme="dark"` on
  `<html>` (not a class, not `prefers-color-scheme` alone) by a blocking inline `<script>` in
  `app/layout.js`'s `<head>` before first paint; a `secvault:theme` window event keeps every
  `ThemeToggle` in sync.
- ⛔ **CHANGED: brand and status hues now flip between themes.** The old file froze them across both
  themes deliberately. That is affordable for a saturated red and wrong for anything else —
  `#0A8FA3` teal is correct on white and goes muddy on a near-black ground; `#17825A` green reads
  almost black. Each dark value is re-picked for that ground, not algorithmically inverted.
- **Any tinted surface behind text MUST use a `--tint-*`/`--tint-*-fg` pair**, never a hardcoded hex.
- ⛔ **EXCEPT on the shell.** The header and sidebar are dark in BOTH themes, so `--tint-*-fg` is
  wrong there — it flips, and in light mode a flipped fg is a dark colour on a dark bar, i.e.
  invisible. Text and icons sitting on `--navy` use `--shell-fg` / `--shell-fg-ok` /
  `--shell-fg-bad`, which do not flip.

### Table density (v2.88.0)

A third member of the theme/corners family: `lib/density.js` stamps `data-density` on `<html>`,
with a no-flash inline script in `app/layout.js` and a control in Settings -> Appearance. Three
values, `comfortable` (default) / `compact` / `dense`.

It exists because one row height cannot serve this product: a device on the reference fleet has
**706 firewall rules**, and the analyst auditing that ruleset and the manager reading a compliance
score want opposite things. `comfortable` is the default because it reads best to someone seeing
the product for the first time, who has not found the switch yet.

⛔ Row geometry resolves through `--row-pad-y` / `--row-pad-x` / `--row-font`. A cell that
hardcodes `padding: 12px 16px` opts ITSELF out silently and sits at one height while the table
around it changes — the same failure mode as a hardcoded `border-radius` under the corners switch.

⛔ **Density changes ROW GEOMETRY ONLY.** It must never hide a column, truncate a value or drop a
badge. A denser table shows the same facts in less space, not fewer facts — otherwise the control
becomes a data-integrity setting an operator can get wrong from a dropdown.

### Navigation (v2.88.0, restructured v2.216.0)

⛔ **SEVEN COLLAPSIBLE SECTIONS, NOT FIFTEEN PEER LINKS — AND THE PREVIOUS SENTENCE HERE WAS
ALREADY DESCRIBING SOMETHING THAT NO LONGER EXISTED.** It read "Twelve flat destinations became
four groups — Monitor / Inventory / Risk / Access", which was true of v2.88.0 and had drifted to
fifteen destinations by v2.216.0. The four clusters were real and the labels were right, but a
label with no DISCLOSURE is a caption, not a structure: all fifteen destinations were on screen at
once, which is what pushed the rail to the bottom of a 900px viewport and made the vertical-space
tuning in `globals.css` necessary in the first place.

The seven are **Overview / Work queue / Assets / Investigate / Risk / Compliance / Reports**, plus a
pinned Settings. The registry is DATA in `lib/navRegistry.js`; `components/layout/Sidebar.js` is
only the renderer. Labels are the operator's language, not the engine's: Dashboard->Overview,
Devices->Firewalls, Rule Analysis->Rule hygiene, Vulnerability->Vulnerabilities, VPN->VPN & identity,
Coverage->**Data health** (this said "Data coverage", which is not the label the registry carries
and not the h1 `tests/pageTitles.test.js` matches it against), Topology->Topology & paths.

⛔ **TWO ENTRIES CARRY A CAPABILITY REQUIREMENT, NOT ONE (v2.241.0).** `/logs` and `/indicators`,
both `view_log_search`, both inside Investigate, and `lib/navRegistry.js`'s comment above `/logs`
said "the only nav entry with a capability requirement today" until the second one landed. In both
cases the gate only stops DISCOVERY — the page itself is what refuses, because a hidden entry whose
URL still works is decoration rather than a boundary.

⛔ **HREFS ARE UNCHANGED.** Only labels and grouping moved, so every bookmark, every link inside an
already-sent notification and every URL pasted into a ticket still resolves. Do not "finish the job"
by renaming the routes. Three successive restructures have now said this; `tests/navigation.test.js`
asserts every historical destination is still in the registry and still has a page file behind it.

⛔ **A SECTION HEADER IS A BUTTON AND NAVIGATES NOWHERE.** "Clicking it navigates AND expands" has
two outcomes for one gesture, no single accessible name and no explainable keyboard behaviour. The
section's landing page is its FIRST CHILD (Assets -> Firewalls, Work queue -> Queue), so nothing
sits further away than its own label. The active section opens itself; a stored collapse is honoured
even for the active section, which is only safe BECAUSE a shut-but-active header draws its own
accent bar — remove that bar and collapsing the current section hides the page you are on with no
"you are here" left anywhere.

⛔ **COMPLIANCE AND REPORTS ARE LEAVES, AND THAT IS A REFUSAL RATHER THAN AN OMISSION.** They would
read naturally as groups over Assessments / Framework comparison / Exceptions and Catalog /
Generated / Schedules. Four of those six ARE NOT ROUTES — the framework comparison is a `?view=`,
exceptions are a panel inside a device's assessment, and neither generated-report history nor
schedules exist anywhere in this product. A disclosure holding one real destination and two entries
that cannot be opened is a menu that lies about what the product does.

⛔ **THREE RAIL SHAPES, AND NO BREAKPOINT IN THE STYLESHEET.** `lib/navLayout.js` owns the two
widths (1024, 1280); a blocking inline script in `app/layout.js` stamps `html[data-nav]` before
first paint and keeps it current on resize — the fourth member of the THEME/CORNERS/DENSITY family,
and the only one that also LISTENS, because unlike a theme the right answer changes while the page
is open. `app/globals.css` keys purely on that attribute and carries NO rail width at all: a
`@media (max-width: 1280px)` there would be a third copy of a number in a third language, and it
would also measure the viewport differently from `innerWidth` (they disagree by a scrollbar),
putting the boundary in two places a few pixels apart. ⛔ **If the script never runs, nothing
applies and the rail stays full width with every label** — a navigation's failure mode must be "too
much room taken", never "no way to get anywhere".

- **wide** (>=1280px) full labels; the collapse button is a preference and applies only here.
- **rail** (1024-1279px) icons only, and ⛔ the section headers are HIDDEN while every item shows
  FLAT. At 64px there is no room for a label, so a disclosure would be an unlabelled chevron opening
  unlabelled icons, and a hover flyout would make a whole section reachable only by pointing at it.
  Flattening keeps EVERY destination exactly one click away. ⛔ The count is deliberately not
  restated — this sentence and `lib/navRegistry.js`'s own glyph comment both said "fifteen" while
  the registry held twenty, and `tests/navigation.test.js` asserts the property against the
  registry, which cannot go stale.
- **drawer** (<1024px) off-canvas, and it is the WIDE shape rather than the rail: a panel that takes
  over the screen has room for words. ⛔ No icon-rail selector mentions the drawer shape, so a
  stored `collapsed` preference cannot leak in and render a 64px strip over a phone. ⛔ The closed
  panel sets `visibility: hidden`, not just a transform — a panel held off-screen by a transform
  alone is still in the tab order and still read out, so a keyboard user would tab into a navigation
  they cannot see.

⛔ **TWO GLYPH LAYERS, TWO INVARIANTS.** Every nav entry must keep a DISTINCT GLYPH — that, not
colour, is the per-item wayfinding cue, and at rail width the icons are all there is. The seven
TOP-LEVEL glyphs must also differ from each other. But a section header MAY reuse one of ITS OWN
children's (Assets and Firewalls are both `IconDevices`) and may NOT borrow an unrelated section's,
which is why Investigate takes `IconActivity` rather than the `IconSearch` that reads better —
`IconSearch` is Compliance's. ⛔ The old guard asserted "every icon named anywhere in `Sidebar.js`
is unique"; that stopped being the invariant the moment the registry gained a level, and then it
FAILED ON CORRECT CODE. All three rules are now asserted against the registry, not the source.

⛔ **HREFS ARE UNCHANGED.** Only labels moved, so every bookmark, every link inside an already-sent
notification and every URL pasted into a ticket still resolves. Do not "finish the job" by renaming
the routes.

⛔ Every nav entry must keep a DISTINCT GLYPH. That, not colour, is the per-item wayfinding cue —
the active chip is always the brand accent (see the note in `Sidebar.js` for why the old per-item
hues were wrong and why the comment defending them was factually incorrect).

⌘K/Ctrl+K opens the existing header search rather than a second overlay; it also matches PAGES
client-side off the nav list. ⛔ `PAGE_KEYWORDS` there carries the OLD names on purpose — someone
who has used this for a year will type "devices" long after the label became "Firewalls", and a
palette that answers "no results" to the product’s own former vocabulary is worse than none.

### Tokens (`app/globals.css` is authoritative)

Brand `--primary`/`--primary-dark`/`--primary-light`/`--focus-ring`/`--accent-teal` · shell
`--navy*`, `--shell-fg`/`--shell-fg-dim`(0.72)/`--shell-fg-muted`(0.5, the measured
FLOOR — nothing fainter clears 4.5:1 on any shell ground)/`--shell-fg-ok`/`--shell-fg-bad`,
plus `--shell-edge` for a CONTROL's boundary · surfaces `--bg-primary`/`--bg-card`/`--surface-subtle`/`--border`/
`--border-light` · text `--text-primary`/`--text-secondary`/`--text-muted` · status
`--red`/`--orange`/`--yellow`/`--green`/`--blue`/`--purple`/`--teal` with semantic aliases
`--sev-crit`/`--sev-high`/`--sev-med`/`--sev-low`/`--sev-ok` (prefer the aliases in new code) ·
**series `--series-1`/`-2`/`-3`, which may only alias a hue with NO `--sev-*` alias —
a chart of CPU against Memory has no severity in it** · unmeasured `--unmeasured`/`--hatch` · **sticky table heading `--table-head-bg`, OPAQUE in
both themes** (a `position: sticky` th paints over the rows scrolling beneath it, and the plain `th`
ground is `rgba(255,255,255,0.03)` in dark — never alias this onto `--surface-subtle`, which is
also rgba there; `tests/stickyHeaderOpaque.test.js`, and the incident in `gotchas.md`) · tints
`--tint-{info,success,warn,danger,purple,teal,orange}`
and `-fg` · **space `--s1`(4px) … `--s9`(96px)** · radius `--radius-bar`/`--radius-sm`/
`--radius`/`--radius-lg`/`--radius-pill` — ⛔ **ALL FIVE flatten to 0 under
`[data-corners="square"]`, and `--radius-bar` (3px) is the step for a 4-10px tall
graphic; a literal leaves the switch** · type `--text-2xs`(10px, the FLOOR) … `--text-3xl`,
`--font-sans`, `--font-mono`.

Density adds `--row-pad-y` / `--row-pad-x` / `--row-font`.

⛔ **THE NON-FLIPPING SHELL FAMILY IS NOW SIX TOKENS, AND IT KEEPS GROWING BECAUSE THE TRAP KEEPS
BEING WALKED INTO.** Besides `--shell-fg*` and `--shell-accent`/`-soft`/`-fade` there are now
`--shell-accent-ring`/`-glow`/`-chip` (the active nav item, which had the same three rgba literals
hardcoded beside the tokens created for them) and **`--shell-focus-ring`** (the login card's focus
rings, which were on the flipping `--focus-ring` at **1.33:1** in light theme — an invisible
keyboard focus, three lines under a comment saying a surface that does not flip needs colours that
do not flip). Measured after: **4.65:1 light / 4.76:1 dark**, identical across themes. The header
wordmark was on `--accent-teal` at 3.92:1 light while the nav glow inches below it sat at 8.19:1 —
two brand hues on one non-flipping ground. ⛔ **The test is never which element it is, it is WHAT
GROUND IT SITS ON**: `--navy`, the login card and the sidebar are dark in BOTH themes, so any
theme-flipping token placed on them is wrong in one theme by construction.

⛔ **`--row-font` NO LONGER TRACKS `--text-base`, and that is deliberate.** v2.203.0 raised the
ramp (`--text-base` 13.5px → 16px) for readability, and because `--row-font` resolved from it every
`table-layout: fixed` cell silently lost ~18% of its character budget: a 29-character device FQDN
that fitted at 13.5px clipped to ~25 characters plus an ellipsis, and switching to `dense` became
the only way to READ a value `comfortable` hid — which is the one thing the density control is
forbidden from doing ("never hide a column, truncate a value or drop a badge"). Row geometry is now
its own axis: comfortable/compact resolve `--text-sm`, dense `--text-xs`. Measured slack on that
string, 4×225px columns: comfortable **+28.1px clipped → +0.4px**, dense **−39.2px**. The residual
0.4px is honest and recorded in the stylesheet — no ramp step closes it, and an off-scale 13px
would opt the token out of the scale it belongs to.

⛔ **Spacing is a token scale now.** Before the rewrite there was none: 14 distinct inline gap
values (including 1, 3, 5, 7 and 14px) and five near-identical paddings doing the same job. A
component that invents its own 7px gap opts itself out of every future spacing change silently,
exactly the way a hardcoded hex opts out of the palette.

### Fonts — SELF-HOSTED, never a CDN

⛔ `globals.css` used to open with `@import url('https://fonts.googleapis.com/…Inter…')`. SecVault
installs on an on-premises firewall-management server, frequently segmented or air-gapped, where
that request **fails silently** and the whole product renders in the browser default — for exactly
the customers most likely to buy it, with no error anywhere. IBM Plex Sans/Mono (OFL) are vendored
into `public/fonts/` and declared with `@font-face`. Do not reintroduce a font CDN and do not add a
font npm package: `Update-SecVault.ps1` runs `npm ci`, and a font is a static asset, not a
dependency.

### The rest

- **Icons**: hand-rolled in `components/icons.js`, Feather-compatible convention. Never add an icon
  library. ⛔ Every sidebar entry must keep a DISTINCT GLYPH — that, not colour, is the per-item
  wayfinding cue (the active nav chip is always the brand accent; see the note in `Sidebar.js`).
- Shared `components/ui/`: `Badge`(forwards `title`)/`Button`/`Card`(+sub-parts)/`Table`(enforces
  `tableLayout: 'fixed'`)/`Modal`/`StatusDot`/`EmptyState`/`LoadingSpinner`/`StatCard`(opt-in
  `compact`)/`PageHeader`/`IconChip`/`TimeAgo`.
- Priority band colors: `patch_now`→red "Patch Now", `scheduled`→yellow "Scheduled", `monitor`→muted
  "Monitor". KEV badge is a hand-rolled solid-red span, deliberately not a tinted `<Badge>`.

---

## Versioning Policy

- Version tracked in `package.json`
- **Bump patch** on any push that touches UI or logic
- **Bump minor** on new feature or phase completion
- **Bump major** on breaking schema changes or major architectural shifts
- Update detection uses git's own transport (`git ls-remote`/`git fetch`), **not** the GitHub REST
  API — see In-App Updater above. When bumping the version, also add 3-5 bullets to the
  `releaseNotes` object in `app/api/system/update-status/route.js` — no separate CHANGELOG.md.

---

## Other Features (brief reference)

Full component-level detail is in `.ai-codex/components.md` / `pages.md` — kept short here since
none of these carry Critical-Rules-level footguns.

- **Evidence drawer + answer-first headers** (v2.107.0, Phase 1 of the evidence-grade rework):
  every headline figure carries a violet mark that opens one global drawer showing the formula, the
  inputs, and **what could not be measured**. Descriptors are built by the pure `lib/evidence.js`;
  the dashboard sentence by the pure `lib/answers.js`. ⛔ The rule that makes it honest rather than
  decorative: **an all-clear is forbidden while coverage is incomplete** — a clean result over a
  partially-assessed fleet renders hueless as `unknown`, never green as `ok`. Pinned by
  `tests/evidence.test.js` + `tests/evidencePages.test.js`. **Phase 1 complete at v2.109.0** —
  wired on the dashboard, `/vulnerability`, `/compliance`, `/analysis`, `/lifecycle`, `/devices`
  and `/exposure`. ⛔ The drawer footer is CUSTOMER-FACING: it names a PRODUCT engine and a
  SecVault POLICY, never a source path and never this file — `tests/noInternalRefs.test.js`
  fails the build if `CLAUDE.md` appears in any string literal under `app/`, `components/` or
  `lib/` (comments are fine and encouraged). `/analysis` adds one read-time
  grouped count of `firewall_rules.hit_count`'s three states so the page can lead with how many
  rules have NO usage data — no schema change and no new job. Full detail in
  `.ai-codex/lib.md` / `components.md`.
- **Fleet Alerts** (`/alerts`): cross-entity feed of finding/CVE/diff alerts, filterable via query params (`AlertsFilters`), per-row ack (`AlertAckControl`).
- **Outbound Alerting** (`Settings` → `Notifications`, admin-only): Slack/Teams/email/generic-webhook
  notifications for patch_now CVEs, critical compliance failures, and unacknowledged config diffs.
  Named channels (`notification_channels`, mirrors `credential_profiles`' secret-storage shape) each
  filter to a subset of the three alert types (`alert_types TEXT[]`). Dispatched by
  `lib/engines/notificationDispatch.js`, polled by `services/engine-worker.js`'s
  `notification-dispatch` job — decoupled from feed-sync/rule-version-pull (unrelated cadences; a
  slow/dead webhook must never stall real data collection). `notification_dispatch_log` dedupes by a
  per-alert-type stable natural key with a `cleared_at` column (not a one-time row) so a genuine
  re-occurrence (a fixed compliance check failing again, a CVE re-entering `patch_now`) can re-notify
  — critical compliance failures have no acknowledgement mechanism today (see `audit_findings`'s own
  gap, above), so "open" there is simply every currently-failing critical check. A 4th alert type,
  `compliance_report`, routes the monthly fleet compliance PDF (see below) — `email`-only, gated in
  `NotificationsPanel.js` (a Slack/webhook channel opted into it would just be silently skipped by the
  job forever, with no error surfaced).
- ⛔ **`POST /api/compliance/report/generate` IS `manage_settings`, NOT `operate` (v2.226.0), and
  its own comment called it "admin-gated" while it was open to every role.** `operate` means
  acknowledge findings, run analyses and collections, raise and verify rule change requests — all
  of which act INSIDE the product. This one MAILS a fleet-wide compliance PDF to a recipient list
  only `manage_settings` can read or configure, and this file gates `GET /api/reports/schedules` on
  exactly that capability for exactly that reason. **If merely READING the recipient list needs
  `manage_settings`, triggering a SEND to it cannot need less.** It also settles the slot question
  without a schema change: a manual run CONSUMES the calendar month (the partial unique index
  allows one success per month), which is a coherent trade when the person pressing it configured
  the recipients and the cadence, and was not when it was anyone with a login. Splitting the slot
  into scheduled-vs-manual was REFUSED — it means a column plus a rebuilt partial unique index on a
  live table, so that recipients could get the audit PDF twice, and a late report is fixed by the
  next tick while a duplicated audit PDF cannot be unsent. No UI calls the route, so nothing on
  screen became stricter than its API.
- **Compliance Reports** (`/compliance` download link, admin `Settings` → `Notifications` for the
  monthly email list): a fleet-wide PDF (fleet summary + per-device scores + a fail/warning findings
  appendix across PCI DSS/ISO 27001/CIS v8/NIST/SANS) — on-demand via `GET /api/compliance/report/pdf`
  (ungated, same as every other compliance GET route) or scheduled via `services/engine-worker.js`'s
  fixed-monthly `compliance-report` job. Rendered by `lib/engines/complianceReport.js` via **`pdfkit`**
  — pure-JS vector PDF drawing, no browser/native process spawned at all — the same convention already
  used successfully by every sibling NocVault suite app (LogVault/DDIVault/SpanVault). This replaced an
  earlier `puppeteer-core` + headless-Edge implementation (v2.41.0-v2.41.3) that worked in every manual
  test but consistently failed to launch specifically when spawned from inside the `SecVault-App`/
  `SecVault-Engine` NSSM Windows services (`LocalSystem`, Session 0) — root cause never conclusively
  identified; pdfkit sidesteps the whole class of "can a browser launch under this service account"
  problems by not needing a browser at all. Cover page/tables/headers-footers are hand-drawn helpers
  (`drawCover`/`drawTable`/`stampHeadersFooters`/`sectionTitle`) ported from `spanvault/api/reportsPdf.js`
  — read-only reference on this dev machine, never a runtime dependency (SecVault has no import/require
  on any sibling suite app's code, per this file's "SEPARATE PRODUCT" rule above). `generateReportPdf(pool)`
  returns a `Buffer` (collected from `doc.on('data'/'end'/'error')`), used identically by the on-demand
  download route and the email-attachment scheduler. `compliance_report_log` tracks one `'success'` per
  calendar month via a **partial unique index** (`WHERE status='success'`), not just app logic — the job
  runs both on cron and once at every service startup, so a real DB constraint is what prevents a
  double-send if a deploy lands near the monthly tick; failed attempts don't block a retry.
- **Scheduled report delivery** (`lib/engines/reportSchedule.js` pure + `reportScheduleData.js`,
  `report_schedules` / `report_delivery_log`, `/reports`, `report-schedule` job, v2.225.0):
  generalises the monthly compliance report to EVERY entry in `lib/reports/catalogue.js` — daily,
  weekly or monthly, to a named email `notification_channels` row, `manage_settings` on every verb
  **including GET** (a schedule names recipients for fleet-wide security data; that is installation
  configuration, not a personal bookmark).
  ⛔ **The monthly compliance job is deliberately NOT rewritten to route through it.** It has its own
  log table, its own partial unique index and its own `compliance_report` alert type, all live on
  deployed servers; porting it would risk a double-send or a silent stop on the one report customers
  already receive, for no new capability.
  ⛔ **THERE IS NO `next_run_at`, AND THAT IS THE CENTRAL DECISION** — see `.ai-codex/schema.md`.
  Due-ness is DERIVED every tick from the definition plus the last SUCCESSFUL period, both facts; a
  stored next-run goes stale on an edit, a clock change or a mid-tick restart and then either
  double-sends or silently stops. ⛔ It is also what makes the hourly tick's one daily collision with
  `rule-version-pull` harmless: a lost sweep costs latency, never a delivery, because the slot simply
  stays unrecorded and the next hour delivers it. A `next_run_at` would have consumed it.
  ⛔ **An UNREADABLE last-delivery SKIPS, and the asymmetry is the argument**: a late report is fixed
  by the next healthy tick; a duplicated audit PDF cannot be unsent. The skip is pushed into the
  summary's `errors` and logged per schedule, so it can never become a silently stuck schedule.
  ⛔ **A withdrawn `report_id` is a NAMED FAILURE in `report_delivery_log`, never a silent skip** —
  `report_id` is a catalogue id and the catalogue is code, so a schedule can outlive its report, and
  one that stops producing anything with nothing saying why is indistinguishable from one never due.
  ⛔ **Only the CURRENT period is ever delivered**; a missed month is not back-filled, because last
  month's document built from today's data under last month's slot is a mislabelled artefact.
  ⛔ **Refused rather than half-supported**: an `entity`-scoped report (produced from one record, with
  no column to name it — "whichever is newest" is a document whose subject changes with nobody
  asking), and absolute `from`/`to` range params (two fixed timestamps never move, so a weekly
  delivery would mail the same week for ever under a cover page claiming "the last 7 days"). The
  panel STATES both instead of rendering a control that cannot work.
- **Custom report builder** (`lib/reports/customReport.js` pure + `customReportData.js`,
  `custom_reports`, `/reports`, v2.225.0): a NAMED, SAVED SELECTION OF SECTIONS that already exist
  in shipped reports, rendered through the same pdfkit pipeline and served by the existing
  catalogue-resolved download route. 9 sections over 6 datasets, and each section's dataset IS that
  report's own `buildXData`/`gather…` — nothing is recomputed.
  ⛔ **IT IS NOT A QUERY BUILDER AND MUST NOT BECOME ONE.** Arbitrary predicates over the schema
  would produce documents whose numbers no engine stands behind, and every figure in this product is
  supposed to carry an engine and a measurement.
  ⛔ **A SECTION'S CAVEATS TRAVEL WITH IT, STRUCTURALLY.** Each entry declares `caveats(data)` and
  the FRAMEWORK renders them unconditionally — a section cannot omit them, and `validateRegistry()`
  refuses a section that lacks the function. A `caveats()` that THROWS yields an explicit "read this
  section as unqualified", never `[]`: an empty array means "nothing to qualify", which is the
  opposite claim. This is the whole reason the feature is safe — a user-chosen layout must not be
  able to strip the sentence that makes a figure honest.
  ⛔ **A WITHDRAWN SECTION IS NAMED THREE TIMES AND NEVER DROPPED** (cover accounting, in place
  keeping its number, and the closing gaps), because a section id is CODE and a saved report can
  outlive it. All sections withdrawn throws BEFORE a byte is buffered — no cover page over nothing.
  An empty selection is refused at the API and in the database (`CHECK (cardinality(sections) >= 1)`
  — ⛔ `cardinality`, NOT `array_length`, because `array_length('{}',1)` is NULL and `NULL >= 1`
  SATISFIES a CHECK).
  ⛔ **INSTALLATION-WIDE, NOT PER-USER.** It is a template for an audit artefact that leaves the
  building: two people holding different definitions under the name "Quarterly Board Pack" means one
  title and two documents, and the cover page cannot say whose. Mutation is `manage_settings`;
  READING and DOWNLOADING stay `operate`, so every role can use what an administrator defined. The
  opposite call from saved views, which are a private filter changing no shared meaning.
  ⛔ **CAPABILITY IS THE STRICTEST SECTION'S, AND IT FAILS CLOSED.** `CUSTOM_REPORT_CAPABILITY` is
  ONE constant shared by the registry and the catalogue entry so they cannot drift;
  `requiredCapability()` ranks and an UNRANKED capability wins (`Infinity`), so a typo escalates
  rather than slips; `assertCapabilityFloor()` refuses to render by name if any section exceeds the
  entry's declared capability; and save enforces the same, so you cannot store what you could not
  download. **No registered section is identity-bearing today** — adding a VPN or log section
  without raising the floor fails the build.
  ⛔ **IT IS NOT SCHEDULABLE, AND NO PARALLEL SCHEDULER WAS BUILT.** Its scope is `entity` (it is
  produced from a stored record), `validateSchedule` already refuses entity scope by name, and
  `ReportSchedulesPanel` already filters it out — so there is no fake control. Making it schedulable
  requires `report_schedules` to carry a RECORD ID, which `params` cannot express because that is a
  static `choices` allow-list. That is a deliberate follow-up, not an oversight.
- **Bandwidth trend** (`lib/engines/capacityForecast.js` pure + `capacityForecastData.js`,
  `/capacity`, v2.225.0 — roadmap Tier 2 "capacity planning"): per-device daily traffic volume, the
  trend across the measured window, and a projection ONLY where the trend can be separated from the
  device's own day-to-day variation. Read-time, **no schema change and no cron job** — a stored
  forecast goes stale and is then read as fact.
  ⛔ **LABELLED "Bandwidth trend", NOT "Capacity planning", AND THE LABEL IS THE HONEST ONE.**
  Measured on the live fleet: **8 of the 10 forecastable firewalls report `no_detectable_trend`**.
  The slope and the growth figure are still shown; only the PROJECTION is withheld. A nav label is a
  promise the page has to keep.
  ⛔ **ONLY `bytes_summable` VENDORS, AND THAT IS 10 OF 16 DEVICES.** Measured: every device with
  byte history is `paloalto`; **zero Fortinet**, because FortiOS reports CUMULATIVE counters that
  must not be summed. ⛔ **The 6 that cannot be forecast are TWO reasons kept apart** —
  `bytes_not_summable` (5, PERMANENT, a property of the vendor) and `no_log_coverage` (1, CLEARABLE,
  a collection gap) — with separate states, sentences, counts and named device lists, and a test
  asserting no combined "6 unavailable" total exists. They send an operator to different places.
  ⛔ **THE MINIMUM-HISTORY GATE IS DERIVED, NOT PICKED: 13 DAYS.** Theil–Sen for magnitude,
  Mann–Kendall for direction, Sen's interval for uncertainty — so the interval excludes zero exactly
  when MK rejects, and the engine cannot print a direction its own interval contradicts. The gate
  solves `minObservationsFor(0.9) = 20` slopes beneath the interval's lower order statistic for the
  smallest n: n=12 gives 18 ✗, **n=13 gives 22 ✓**. ⛔ It counts DAYS, not PAIRS — 20 pairwise slopes
  are reached at n=7, so counting pairs would arm the model at a week while appearing to satisfy a
  20-observation gate.
  ⛔ **THE FALSE-POSITIVE RATE WAS MEASURED, NOT INHERITED FROM MK's NOMINAL 5%.** Each device's own
  daily values shuffled (trend destroyed, distribution kept), 40 reps: the control fires 4.1–6.1%
  at every window length, so no inflation factor is warranted — the same instinct as A6's harness,
  which exists because a robust estimator was already falsified once on this data.
  ⛔ **A ROBUST BAND WAS TRIED AND REFUSED**: the 10th–90th percentile of pairwise slopes straddles
  zero on ALL TEN forecastable firewalls, i.e. a detector that cannot fire on any device in the
  fleet it was measured against, while looking careful.
  ⛔ **A DAY COUNTS ONLY WITH 24 BYTE-BEARING HOURS.** Partials are counted and EXCLUDED, missing
  days are absent rather than zero, and the slope is fitted on real day indices. Measured cost of
  getting this wrong: counting partials flips TFM-RN's trend SIGN (+0.0141 → −0.0625 GB/day) because
  one 3-hour day holds 13.3 GB against a ~180 GB typical day. ⛔ This is also why a deploy gap
  cannot read as a traffic drop.
  ⛔ **NO CHART, DELIBERATELY.** A sparkline per row would invite the reader to trace a direction in
  exactly the eight series the engine refuses to assert one for. The condition for revisiting it is
  recorded in the component: plot the fitted interval, not the raw daily series.
- ⛔ **A CHART'S CAPTION IS ITS DENOMINATOR, SO IT IS PART OF THE CHART'S HEIGHT (v2.228.12).** All
  three chart helpers in `lib/reports/chassis.js` reserved space for their ink and drew the caption
  afterwards, OUTSIDE the reservation — so the sentence stating what a percentage is a share OF could
  be orphaned onto the next page or torn in half, in documents that leave the building as audit
  evidence. Reserved for now in `drawBarChart`, `drawDonut` AND `drawTimeSeries` (the third had the
  same defect and was not in the roadmap row — leaving one of three wrong is the trap this file's own
  header is about). ⛔ **Measured through `pdfSafe`**, because `installPdfSafeText` wraps `doc.text`
  and NOT `heightOfString`: a `⚠` measures **0 width** raw and prints as `'!'`, so a raw measurement
  measures a string nobody draws. That guard is load-bearing on the donut (exact reservation) and
  belt-and-braces on the bar chart, whose 10px of slack absorbs one line — measured, so the test
  lives on the donut rather than being a guard that cannot fire.
- ⛔ **`ensureSpace` CAN ONLY ADD ONE PAGE, AND IT USED TO RETURN NOTHING.** A block taller than a
  page got a break, still did not fit, and was shredded one fragment at a time with nothing saying
  so: measured, **45 bar rows produced 17 pages — 38 bars on one, then one bar per page fourteen
  times, caption on page 16 of 17**. It now returns `{broke, fits, measured, needed, available,
  pageAvailable}`, and **`fits` is TRI-STATE: `null` means the need could not be measured, never
  `false`**, because a caller must not drop content on the strength of a number nobody read. ⛔ Its
  own test caught `Number(null) === 0` reporting a null height as "fits, needs no space" — the
  `maxDevices` trap this file already records, reproduced in page layout. A chart that bounds itself
  **discloses the count** and never silently shortens.
- **Rule cleanup loop** (`lib/engines/ruleChangeRequests.js`, `/devices/[id]/analysis?tab=cleanup`,
  v2.93.0): select evidence-backed `unused`/`redundant`/`shadow` rules → a change request → CSV/PDF
  for whoever edits the firewall → **SecVault verifies against the re-collected ruleset whether they
  actually went**. ⛔ The verify half is the reason this exists — listing unused rules is what
  ManageEngine Firewall Analyzer already does; stating whether the change was made is what it
  cannot. There is deliberately no manual "mark as done": a request reaches `verified` only because
  a later `firewall_rules` pull no longer contains the rules. ⛔ An unmeasured `hit_count` is
  REFUSED from a request server-side, never warned about — "we cannot tell whether this rule is
  used" is not a reason to delete it, and `getCleanupCandidates` returns `{eligible, withheld}` so
  the UI cannot silently show a shorter list. ⛔ Verification requires
  `devices.last_rules_collected_at` (stamped ONLY when `getRules()` succeeded) to be STRICTLY newer
  than `submitted_at`; without that, a device whose rule collection is failing would report every
  requested rule as removed, turning a collection outage into a fabricated cleanup. Full detail:
  `.ai-codex/lib.md` + `schema.md`.
  ⛔ **APPROVAL AND NON-DELETION REQUEST TYPES (v2.225.0), AND NEITHER WEAKENS THE SENTENCE ABOVE.**
  `approval_state` (`not_required`|`pending`|`approved`|`rejected`) is a SECOND AXIS beside
  `status`, never a status: `approveRequest()` writes `approval_state`, `approved_by` and
  `approved_at` **and nothing else**, so an approval can never produce a `verified`. Approval gates
  SUBMISSION, and it is refused in TWO places that a test pins against each other — the pure
  `submissionBlock()` the route and UI both read, and the
  `WHERE status='draft' AND approval_state IN ('not_required','approved')` that is the actual
  guarantee. An unrecognised state refuses. ⛔ **`not_required` is the default** because every
  request on every deployed server predates this feature; defaulting to `pending` would mark the
  whole existing history as awaiting an approval nobody can give for changes already made — the
  same asymmetry `ldapRoles.js` draws between "no mappings configured" and "no mapping matched".
  ⛔ **Approve/reject are gated on `manage_devices`, NOT `operate`** — `operate` means "raise and
  verify", and raising changes no device, so gating approval there would let every account that can
  raise a request approve it: a control that gates nothing while still reading as one on screen and
  in the exported PDF. **Self-approval is refused server-side**, doubled in JS and in the SQL
  (`created_by IS NOT NULL AND lower(created_by) <> lower($2)`), fails closed when either identity
  is unknown, and answers **409, not 403** — the caller holds the capability; this is a conflict
  about this resource. The UI renders Approve DISABLED with that exact reason, never hidden, so the
  gate is not stricter than the API.
  ⛔ **`request_type` DOES NOT GENERALISE THE VERIFIER.** Deletion is verified by ABSENCE from the
  re-collected ruleset — a complete, checkable claim. A modification or addition is present either
  way and the question is whether its CONTENT matches the ask, which this product cannot answer, so
  those reach `submitted` and stop at `outcome='not_supported'` with `verified_at` NULL, counted in
  its own `notSupported` field. ⛔ **`not_supported` is NEVER folded into `unverifiable`**: one is
  SecVault's collection gap that clears itself on the next pull, the other is a capability this
  product does not have. ⛔ **Do NOT point the verifier at `config_diffs`** to cover them — refused
  in `.ai-codex/roadmap.md`. ⛔ **An ABSENT/NULL `request_type` is a DELETION** (the column's own
  DEFAULT, and what a projection that forgot the column yields) while an UNRECOGNISED STRING is
  `not_supported`; those are opposite instructions and must not be collapsed, because
  `not_supported` is terminal and failing closed on an absent value would silently kill verification
  fleet-wide. ⛔ A `rule_addition` has no rule to key on, so its `rule_id_vendor` is the requester's
  own LABEL, stamped `evidence.subjectKind = 'proposed_rule_label'` so nothing can read it as a
  vendor id, and its `hit_count_at_request` is NULL — never a fabricated 0. The hit-count refusal
  still applies to deletions and only to deletions.
- **VPN Summary**: per-device active session count + trend chart, `VPN_POLL_INTERVAL_MINUTES`. Live-polling and per-vendor gaps (Sangfor/Check Point) are tracked in `.ai-codex/connectors.md`'s cross-vendor table, not here.
- **Network Object Catalog**: per-device address/service/group objects from adapter `getObjects()`; the standalone analysis-tab `ObjectsTab` view is flagged unused/duplicate in `components.md` — check before extending.
- **Device Admins tab** (`lib/engines/adminAccountSummary.js` — the FIREWALL's own local admins, NOT SecVault's own users below): per-vendor coverage in `.ai-codex/connectors.md`.
- **Admin Account Summary**: RBAC user list + CRUD, admin-only (`UsersPanel`) — SecVault's own users.
- **Credential Profiles**: reusable named credential bundles, separate from per-device rotation, excluded from readonly grants same as `device_credentials`.
- **SNMP Monitoring**: per-vendor CPU/memory/session metrics, `lowConfidence:true` when only generic MIB-II/HOST-RESOURCES-MIB support exists (no vendor MIB).
- **Rule Reorder Recommendation**: `reorder_candidate` finding type, CSV export via `ReorderTab`.
- **Access Path Query / Network Topology**: see the dedicated "Network Topology & Path Analysis"
  section above — covers both the per-device tool and its fleet-wide multi-hop successor.

---

## Operational Notes

- **NVD CPE matching**: CPE strings are approximate — verify via NVD's own CPE dictionary endpoint. `versionEndIncluding` = up to AND including; `versionEndExcluding` = up to BUT NOT including — reversed, patched devices get marked vulnerable. **A CPE `criteria` version field can carry a wildcard** (e.g. `"10.0.*"`), not just whole-field `*`/`-` sentinels — `branchRangeFromWildcardCriteria` expands it into a bounded range rather than collapsing to a point (which under-reported real vulnerable devices). A code fix doesn't retroactively fix already-persisted values — see `backfillPaloAltoVersionRanges()` (paloalto vendor, both its PSIRT-CVE-Record and NVD-native rows) and `backfillNvdNativeVersionRanges()` (the other five vendors' NVD-native rows only — those vendors have no PSIRT/CSAF feed of their own).
- **Next.js API routes**: every DB-touching route must export `dynamic = 'force-dynamic'`, or `npm run build`'s prerendering step crashes hitting the DB at build time.
- **Schema files**: two files, two privilege levels — never merge `schema-grants.sql` back into `schema.sql`. Every new table needs both a `CREATE TABLE IF NOT EXISTS` entry AND a `GRANT SELECT` entry; both installer scripts apply grants automatically.
- **Rule shadow analysis** is O(n²) against rule count — capped at 1000 rules (warning above threshold, not silently truncated), run off-hours for 500+ rulesets. Address/service object resolution needs all elements loaded before analysis — cache per device per session.
- **Windows Server tool paths and `psql` exit-code quirks**: see `gotchas.md`'s Deploy section.

### ⛔ Log search has THREE bounds, and the third was missing until v2.144.0

`lib/syslog/logSearch.js` bounded the WINDOW and the ROW COUNT. Neither prevents
the thing its own header warns about — "a careless query would evict the buffer
cache out from under an ingest running at ~1,500 rows/second" — because a legal
24h window on a busy firewall is still millions of rows, and
`ORDER BY received_at DESC LIMIT n` only exits early **if enough rows MATCH**.

Measured on OKF(F2) (~406,000 events/hour), same device, same 24h window:

| filter | time |
|---|---|
| common `src_ip` | **23ms** (fills the LIMIT at once) |
| busy `dst_ip` | **32ms** |
| **indexed** `threat_name`, 0 matches here | **10,969ms** |
| rare `application` | **never returned** |

⛔ **COST TRACKS HOW RARE THE VALUE IS, NOT WHICH COLUMN IS INDEXED** — the
indexed column was the slow one, because an index does not help when there is
nothing to find. And the rarest value is usually the one worth investigating, so
the worst case is the useful case.

⛔ **`STATEMENT_TIMEOUT_MS` (10s) is now the third bound**, applied with
`SET LOCAL` inside a transaction on a DEDICATED CLIENT — `pool.query` hands back
an arbitrary connection, so a timeout set that way leaks onto unrelated queries
or applies to none.

⛔ **A TIMED-OUT SEARCH IS ITS OWN STATE, NEVER AN EMPTY RESULT.** It returns
`timedOut: true` with a reason, and `LogResults` renders a distinct panel saying
so. Returning `[]` would render as "nothing matched" and an investigator would
conclude a host never connected when the question was simply never answered —
the failed-read-as-a-fact rule at its most dangerous, on a forensics page.

⛔ **INDEXING `src_ip`/`dst_ip` IS STILL REFUSED.** The write cost lands on the
collector at ~1,000 inserts/sec, and the measurement above shows an index would
not even fix the slow case.

---

## Testing (`tests/`, added 2026-08-25)

`npm test` — Node's **built-in** test runner, driven by `scripts/runTests.js`. Read
`tests/README.md` before adding any.

⛔ **`node --test tests/` WAS NODE-20-ONLY AND BROKE THE WHOLE SUITE ON THE DEV BOX.** Measured
2026-10-01: on Node 22 **and** Node 24 the DIRECTORY form is resolved as a MODULE, so the run dies
with `Error: Cannot find module '<repo>/tests'` and reports `# fail 1` — zero tests executed, and a
summary that reads like one ordinary failure rather than a suite that never started. The dev box
runs Node 22 and the server runs Node 20, so a command that only works on one of them is not a gate.
⛔ The shell-glob fix is not portable either: `tests/*.test.js` relies on the SHELL expanding it,
and npm runs scripts through `cmd.exe` on Windows, which does not glob. `scripts/runTests.js`
enumerates the files in JS — no shell, no Node-version dependence.
⛔ **It EXITS NON-ZERO on finding fewer than `MIN_EXPECTED_FILES` test files.** `node --test` with
no files exits 0, so a wrong directory or a renamed suffix would turn this repo's main gate into a
green tick over nothing.

⛔ **UNDER A NON-TTY THE RUNNER PRINTS TAP** — read the `# pass` / `# fail` / `# skipped` lines, not
the `ℹ` spec summary, which is not emitted in that mode. A grep for the wrong one reports nothing
and reads as success.

⛔ **`package.json` has NO `devDependencies`, and that is deliberate — keep it that way.** The
production server installs with `npm ci` in `Update-SecVault.ps1`, so every devDependency would
ship to a firewall-management box for no runtime benefit. `node:test` + `node:assert/strict` are
already in the runtime this app requires, so there is no config file to drift and no transform
between the source and what actually runs in production. Do not add Jest or Vitest without a
concrete reason that outweighs this.

Scope is **the pure engines only** — `ruleAnalysis`, `configAuditor`, `securityScore`,
`riskScore`, `configRetention`. They take data in and return data out, which is exactly what is
cheap to pin and what has actually broken. There is NO route/component/browser test harness, and
nothing here talks to a database: an engine that takes a `pool` gets a STUB that returns canned
rows and records the SQL it was handed. Live verification against the real fleet is still a
separate, required step for anything touching a device — these tests replace neither that nor the
"verify against live responses before writing any parser" rule.

### ⛔ The three gates OUTSIDE `npm test`, and why none of them is in it

`npm test` is pure engines with stub pools. That is deliberate and cheap, and it means the suite
can never see a route, a page, or a real schema. Three scripts cover those, each needing a built
app and/or a database, each FAILING LOUDLY rather than skipping (a gate that skips is the
guard-that-cannot-fire pattern), and each behind its own script:

| script | what it proves | scale |
|---|---|---|
| `npm run smoke` | every PAGE renders with a real session and a per-page content marker | `STATIC_ROUTES` + the per-device pages it discovers (42 on production 2026-12-04) |
| `npm run apisweep` (v2.163.0) | every API route is auth-gated, refuses bad params, and does not 500 | 82 route files, 375 assertions |
| `npm run dbcheck` (v2.163.0) | every READ function's SQL executes against the real schema | 104 functions, 537 statements |

⛔ **`apisweep` FOUND A LIVE 500 ON ITS FIRST RUN** — `findGitRoot()` called with no argument
threw, so `GET /api/system/console-url` answered 500 and the PUT on both it and
`/api/system/session-policy` was DEAD: neither the console address nor the idle timeout could be
saved from Settings. `|| process.cwd()` after it was a fallback that could never fire. Nothing in
`npm test` calls a route, which is exactly why it was invisible.

⛔ **`dbcheck` CALLS THE REAL EXPORTED FUNCTIONS, never a copy of their SQL** — a second copy
drifts from what ships and then only proves things about itself. It also HARVESTS SWALLOWED ERRORS
(`gatherWorkQueue`'s per-source `{ok:false}`, the report builders' `failures[]`), because those
RESOLVE on a broken query: a checker that only asked "did it throw" would go green over a page
rendering a named gap. ⛔ Read-only is enforced THREE ways — the role, a name guard, and a
statement guard that inspects every query before it leaves the process. The third is not redundant:
`resolveInstallDate` begins with a READ verb and INSERTs, so the name guard passes it.
⛔ It exits non-zero when `schema.sql` declares something the live database lacks, which is the
`CREATE TABLE IF NOT EXISTS` trap in `.ai-codex/gotchas.md` made visible.

⛔ **`DBCHECK_URL` IS REQUIRED AND HAS NO DEFAULT — IT USED TO CARRY A PRODUCTION CREDENTIAL IN
GIT (fixed v2.225.0).** `scripts/dbCheck.js`'s `READONLY_URL` fell back to a literal
`postgresql://claude_readonly:<password>@192.168.7.69:5432/secvault`, i.e. the reference
deployment's readonly password, committed to the repository and readable by anyone holding a
checkout or the distribution folder (which is itself a credential — see the installer section).
⛔ **This is the SAME defect this file records as fixed in `lib/schema-grants.sql` on 2026-10-16**
("it used to carry a hardcoded literal, so every installation in the field was created with the
same password and that password was in git"), surviving in a second file that fix never looked at.
⛔ **The convenience default is what hid it, not the string.** Because `npm run dbcheck` worked
with no argument, nobody ever had to supply a credential, so nobody ever noticed one was baked in —
and the default aimed the sweep at PRODUCTION, so a casual run on any dev box hit the live fleet.
There is now no default: `process.env.DBCHECK_URL || null`, and a null is **REFUSED** rather than
passed to `pg` — `new Pool({ connectionString: null })` is not an error, libpq falls back to
`PGHOST`/`PGUSER` and then the OS user against loopback, which on the dev box is a role that can
WRITE, so an unset variable would have run 100+ functions as an owner-privileged role while guard 1
was asked to catch a connection it should never have been handed.
⛔ **`scripts/dbcheckUrl.sh` is the blessed way to supply it**, reusing `devdb.sh`'s guards (mode
600/400 enforced BEFORE the file is parsed, a copy inside the repo refused, `python3 -I`) and adding
one of its own: it **REFUSES a target not marked `readonly`**, so a write credential is never even
assembled. Pass it through the ENVIRONMENT, never argv — `/proc/<pid>/cmdline` is world-readable:
```bash
DBCHECK_URL="$(scripts/dbcheckUrl.sh production)" npm run dbcheck
```
⛔ `tests/noHardcodedCredentials.test.js` now fails the build on any inline database credential
anywhere under `lib/`, `app/`, `services/`, `scripts/` or `installer/`, AND pins this specific
regression by asserting the declaration is exactly `process.env.DBCHECK_URL || null` with the
null-refusal wired. A class scan alone would pass the day someone reintroduces the default in a
shape the regex misses; a named assertion alone would pass the day a credential appears elsewhere —
the same both-ends reasoning `tests/deviceScopeCoverage.test.js` applies to its floor and its names.

⛔ **NEITHER COVERS A MUTATING ROUTE.** `apisweep` refuses any verb outside a two-entry allow-list
because it runs against the production fleet, and `dbcheck`'s role cannot write. Every
400-on-bad-body and 409-on-conflict path is still unverified, and so is role-specific denial — only
a super_admin test account exists, so a genuine 403 cannot be produced live. Both are stated in
those files' headers rather than left implied.

### ⛔ The page-render smoke sweep (`npm run smoke`, v2.150.0) — the one gate that loads a page

**Nothing in `npm test` renders a page, and the four guards that sound like they do each stop
short by design**: `jsxSyntax` parses (syntax only), `moduleLoad` deliberately EXCLUDES `app/` and
`components/`, `importIntegrity` scans for a mentioned-but-unimported name, and `reportRoute`
regex-asserts `clientSafe()` on `/reports` alone. Every dashboard page is `force-dynamic`, so
`next build` never evaluates one either.

That is how **v2.120.0 shipped a blank `/reports`**: a `builder` FUNCTION passed from a server
component to a client one, which React refuses to serialise. 2,399 tests passed, the build was
clean, the deploy verified, and because a production build withholds the message "to avoid leaking
sensitive details" the only symptom was a digest on an empty page. The same blindness produced the
v2.86.1 outage (a wrong column name), where "the only real gate was loading the page".

`scripts/smoke.js` signs in and loads every one of them, asserting a per-page CONTENT MARKER.
⛔ **THE COUNT IS NOT FIXED AND IS DELIBERATELY NOT RESTATED HERE — THIS SENTENCE SAID "all 28 of
them" WHILE THE SWEEP WAS LOADING 42.** `STATIC_ROUTES` holds 33 entries and `discoverRoutes()`
appends the per-device pages for whatever the fleet actually holds, so the total is a function of
the fleet and moves without anyone editing a line. Count `STATIC_ROUTES` if you need the static
half; read the run's own `N/N pages rendered` for the real one.
⛔ **A marker may never be a NAV LABEL** — the sidebar renders those into every page from the
shared layout, so such a marker is satisfied by a working shell around a dead page, which is the
exact failure being hunted. Pinned by `tests/smokeHarness.test.js`, which also feeds the verdict
logic the v2.120.0 shape directly: a live sweep only ever exercises the green path, and a harness
that has never gone red proves nothing.

⛔ **IT IS NOT IN `npm test` AND MUST NOT BE.** It needs a built app, a running server and a
database. A test that skips when it cannot reach one is the guard-that-cannot-fire pattern; this
FAILS LOUDLY instead and lives behind its own script. `Update-SecVault.ps1` runs it after the HTTPS
verify, **non-fatally** — a broken page is not a reason to roll a deploy back (the rollback there
restores a TLS entry point, which would not fix it) — but it sets `hadFailure`, so the closing
banner cannot say "completed successfully" over a page that did not render.

⛔ **A TEST THAT READS A FILE'S TEXT IS NOT TESTING THE STATEMENT THAT RUNS.**
`tests/fixedVersionFromRanges.test.js` section 3 regex-matched the call-site spelling of the Fortinet
downgrade guard and was **measured inert** (2026-11-15) against `THEN advisories.…` →
`THEN EXCLUDED.…` and `AND NOT` → `AND NOT NOT`: one token each, valid SQL each, and each PERFORMS
the strict downgrade that on 2026-09-25 cost 80 hub-repaired rows nine seconds after they were
written. The same assertions **FAILED on hoisting two expression strings into constants**, which
changed not one byte of the emitted SQL — so it both could not fire and cried wolf. **Where a
decision lives in SQL that `npm test` cannot execute, get the statement by calling the real exported
function with a stub pool, strip SQL comments FIRST, and assert a predicate GENERATED from the
shared definition — never the source's spelling of the call.** The fourth direction a source-shape
test has failed on correct code in this repo, and the second time one passed over an inverted guard.

**What a test here is FOR.** Nearly every bug these cover is one class: a failed read recorded as
an affirmative value (`hit_count` defaulting to 0, `getRules()` returning `[]`, an unanswerable
compliance check scored as a `warning`). So a new test must include the **"we could not measure
this"** case, not just the pass and fail cases. That is the one that regresses silently, because
the wrong answer is a plausible number rather than a crash.

These also make CLAUDE.md's own "document before you change it" rules enforceable rather than
advisory: the security-score weights, the risk-score polarity, and retention's four delete
protections are each pinned by a test, so weakening one fails a build instead of silently
shipping.

---

## Claude Code Workflow

### Starting a Session
1. Read CLAUDE.md (this file) completely
2. Run `git log --oneline -5` — know the current state
3. Run `ls -la` — confirm working directory
4. For changes touching vendor adapters: read the relevant adapter files before editing
5. For DB changes: read `lib/schema.sql` before adding new tables

### Parallel Sub-Agents
- Fan out only after foundation work is complete and committed
- Each agent owns specific files — **no file written by more than one agent**
- Provide each agent with a frozen contract (exact file list + exact function signatures)
- Verify agent diffs before integrating — especially adapter parser changes
- High-risk refactors (engine core, credStore, schema changes) done by primary agent, not sub-agents

### Before Committing
```bash
# ⛔ node --check IS A NO-OP ON ESM. Measured 2026-09-19: an unterminated string, an
# unclosed paren, a double comma and a broken function signature ALL exit 0 in a file
# with a top-level `import`, and all exit 1 without one. It is a real check for the
# CommonJS half of the repo and worth nothing for app/** -- which is how a syntax
# error in an API route reached main. `npm test` is what actually catches this.
node --check lib/**/*.js services/**/*.js                 # CommonJS only -- see above
# On the Linux dev box, load nvm first -- a non-interactive shell does NOT have it,
# and bare `node` there resolves to a DIFFERENT version than the one Amrin set up:
#   export NVM_DIR="$HOME/.nvm"; . "$NVM_DIR/nvm.sh"; nvm use 22
npm test                                                  # must be zero failures; the REAL syntax gate
npm run build                                             # must be zero errors
# ⛔ `# skipped` is NOT `# pass`. Off Windows the installer PowerShell gate SKIPS with
# "could not measure here" -- run it for real on the Windows staging server before
# shipping any installer/*.ps1 change. See the PowerShell section above.
# If a PAGE or a server->client prop changed, also sweep a running instance:
#   SMOKE_URL=https://<server>:3010 SMOKE_USER=… SMOKE_PASS=… SMOKE_INSECURE=1 npm run smoke
# Nothing in `npm test` renders a page -- see the smoke-sweep note under Testing.
# If schema.sql changed: verify all new tables have per-table grants for readonly users
# If new env vars added: add to .env.local.example
# Update CLAUDE.md if architectural decisions were made
```

### Deploy After Commit

⛔ **DECIDED 2026-12-08 BY AMRIN, AND IT REPLACES EVERY EARLIER DEPLOY INSTRUCTION IN THIS FILE:
FULL TESTING HAPPENS ON STAGING, AND PRODUCTION IS DEPLOYED FROM THE APP.**

| | staging (`192.168.31.9`) | production (`192.168.7.69`) |
|---|---|---|
| full test runs, gates, probes, experiments | **YES — here and nowhere else** | no |
| how a release reaches it | SSH / installer scripts, as now | **Settings → Update, in the console** |
| `scripts/devwinrm.py` driving a deploy | n/a | ⛔ **NO** |

⛔ **WHY, AND IT IS NOT ONLY TIDINESS.** Driving `Update-SecVault.ps1` onto production over WinRM
produced, every single time, the exact signature of lateral movement: remote PowerShell, a
gzip+base64 payload (the WinRM command line has a length limit), and a SYSTEM scheduled task
created, run and discarded. The reference deployment's SOC raised it as a security incident on
**2026-12-04**, against a host whose asset record still named ManageEngine Firewall Analyzer, and
they were right to. Deploying from the console makes the whole chain LOCAL and authenticated: an
admin presses a button over HTTPS, and the only artefact is a run of a task that is already
registered. ⛔ The v2.244.17 work is what makes this the better mechanism rather than merely the
quieter one — see the In-App Updater section.

⛔ **STANDING AUTHORISATION, GIVEN BY AMRIN 2026-12-08 — ON STAGING, TEST ANYTHING AND UPDATE
WHENEVER, WITHOUT ASKING, UNTIL THE BUILD IS FIXED OR COMPLETE.** A session does NOT need to ask
before deploying SecVault to staging, running any gate there, changing SecVault's own config or
schema there, or breaking it and putting it back. That is what staging is for, and asking each time
was costing more than it protected. ⛔ **PRODUCTION IS THE OPPOSITE DEFAULT: it is deployed from
Settings → Update, and only once the change is CONFIRMED on staging and there is actual confidence
in it.** "It passed `npm test`" is not that confidence; "it was exercised on staging" is.

⛔ **AND THE OTHER HALF OF THE SAME INSTRUCTION, GIVEN 2026-12-08: NO VPN FROM THE DEV BOX TO
PRODUCTION — "UNLESS REALLY REALLY REQUIRED OR I NEED HELP".** The VPN is what gave this box reach
to production's 3010, 5432 and 5985 at all, so taking it down by default is what actually retires
the remote-access path the SOC flagged; moving deploys into the console was only half of it.
**Do not bring `tun0` up to answer a question you could answer on staging, and do not bring it up
to re-measure something out of tidiness. ASK, and expect the answer to be no.**

⛔ **WHAT THIS COSTS, STATED RATHER THAN DISCOVERED LATER — AND IT IS NOT SMALL, BECAUSE THIS
FILE IS BUILT ON PRODUCTION MEASUREMENTS.** Dozens of rules here cite a dated figure taken from the
reference fleet, and this file already records that *"a dated measurement in prose is a liability
with a fuse on it"*. **A session can no longer refresh one on its own.** So: prefer a staging
measurement and SAY it came from staging; where only production can answer, state the gap and the
date of the last known figure rather than quietly re-using a stale number as though it were
current; and never present a staging figure as a production one — a 0-device database and a
16-firewall fleet are different subjects, which is exactly what roadmap row 90 turns on.

⛔ **THREE TOOLS GO QUIET WITH IT, and none of them is broken.** `scripts/devdb.sh production`
(readonly psql), `npm run dbcheck` pointed at production, and `scripts/devwinrm.py production` all
require the VPN. ⛔ `dbcheck`'s routine target is now **staging** — which is only true because
5432 was opened there the same day; before that there was no target at all.

⛔ **WHAT THE AUTHORISATION DOES NOT COVER, because it is not SecVault's to spend: THE OTHER FIVE
APPS.** That box runs CertVault, NetVault, LogVault, DDIVault and SpanVault beside SecVault, on ONE
shared PostgreSQL cluster. So **still ask** before restarting or reconfiguring the shared
`postgresql-x64-16` service (a restart drops all six — a `pg_ctl reload` does not and is fine),
before installing new software or taking a new port, and before anything that touches a sibling
app's data or services. ⛔ And `sshd` on that box is NEVER to be restarted or reconfigured, which
this changes not at all.

⛔ **THIS IS NOT "DEPLOY BLIND".** The point of the split is that everything that WANTS a live box
— `npm run smoke`, `npm run apisweep`, the PowerShell 5.1 structural gate, any probe of real
behaviour — moves to staging, which exists to be experimented on and hosts SecVault on **3020**.
What reaches production is a release those gates already passed.

⛔ **TWO CONSEQUENCES, STATED RATHER THAN DISCOVERED LATER.**
1. ⛔ **The PowerShell 5.1 gate becomes blocking, not advisory.** `tests/installerKeywordsAsCommands.test.js`
   SKIPS on Linux with "could not measure here", and `pwsh` 7.6 on the dev box is not a substitute
   (it accepts `&&`, `||`, `??`, `?:`, `?.` which 5.1 rejects). With production no longer touched by
   hand, a broken installer script is found by staging or not at all — so **any `installer/*.ps1`
   change now has to be run on staging before it ships.**
2. ⛔ **`npm run dbcheck` NOW RUNS AGAINST STAGING — opened 2026-12-08, and this paragraph said
   the opposite earlier the same day.** It read "CANNOT run against staging today... there is no
   inbound Windows firewall rule for 5432", which was true when written and was fixed hours later,
   which is exactly the half-life this file keeps recording. `DBCHECK_URL="$(scripts/dbcheckUrl.sh
   staging)" npm run dbcheck`.
   ⛔ **AND STAGING IS NOW THE ONLY ROUTINE TARGET**: pointing this sweep at production needs the
   VPN, which since 2026-12-08 is normally DOWN by instruction, so that is the exceptional path and
   no longer the fallback. The two changes landed the same day, which is luck rather than planning
   — had 5432 stayed shut, this gate would have had no target at all.
   ⛔ **IT NEEDED TWO CHANGES, AND THE FIREWALL WAS THE OBVIOUS HALF, NOT THE DECIDING ONE.**
   `pg_hba.conf` on that box admitted **loopback only** (`127.0.0.1/32`, `::1/128`) — the stock
   default, and this file's own env-var comment says "nothing in this repo ever widens it". So the
   port alone would have let a connection through and had Postgres refuse it with *no pg_hba.conf
   entry for host*, which is the same two-layer distinction recorded for production under
   "Machines". Both are scoped as narrowly as they go: the inbound rule
   `SecVault-Postgres-5432-DevBox` permits **one remote address** (`192.168.31.230`), and the
   pg_hba line is scoped to **database `secvault` + role `claude_readonly` + that `/32`**. A blanket
   `host all all` there would have exposed all six apps' databases.
   ⛔ **APPLIED WITH `pg_ctl reload`, NEVER A RESTART**, and that is not a style choice: a restart of
   that cluster drops CertVault, NetVault, LogVault, DDIVault, SpanVault and SecVault together. The
   previous `pg_hba.conf` is kept at `pg_hba.conf.bak-20261208-225111`.
   ⛔ **MEASURED, AND THE DEPLOY THAT FOLLOWED CONFIRMED THE DIAGNOSIS: 119 ok · 9 failed before,
   126 ok · 2 failed after.** Not one failure was about access. Seven were declared schema items
   missing because staging sat at its 2026-11-11 install (`work_item_state`,
   `syslog_listener_state`, `syslog_indicator_state`, `os_branch_cycles`, `threat_indicators`,
   `indicator_hits`, plus the column `background_jobs.progress_at` — the
   `CREATE TABLE IF NOT EXISTS` trap, caught by the guard written for it). Deploying staging to
   v2.244.17 cleared all seven plus two reads, because `Update-SecVault.ps1` runs `lib/migrate.js`.
   ⛔ **THE TWO THAT REMAIN ARE A REAL, PRE-EXISTING FINDING THAT PRODUCTION CAN NEVER SHOW US, AND
   THEY ARE THE ARGUMENT FOR THIS WHOLE POLICY.** `lib/reports/ruleHygiene.js`'s
   `buildRuleHygieneData` and `lib/reports/fleetLifecycle.js`'s `buildFleetLifecycleData` return
   **`null` when `deviceRows.length === 0`** — an EMPTY FLEET — and their consumer is
   `customReportData.js`'s section registry (`gather:`). dbcheck reports "returned null, which no
   caller handles" because neither spec declares `nullable`, and `scripts/dbCheck.js` says in terms
   that adding `nullable` to quieten a red run turns the entry into a guard that cannot fire.
   **A fresh install IS an empty fleet**, so this is the state every new customer starts in; the
   reference deployment's 16 devices mean the null branch is unreachable there. ⛔ The page smoke
   sweep does NOT contradict it — `/lifecycle` and `/analysis` both render, because these are
   REPORT-SECTION builders and no page calls them. Not yet fixed, and tracked as its own piece of
   work rather than folded into the deploy that found it.
   ⛔ **AND THE 17 `blocked` ARE THE REAL LIMIT ON "TEST ONLY ON STAGING": that database has NO
   DEVICES** — unchanged by the deploy, and the same reason the smoke sweep reports
   *"no device id could be discovered, so no per-device page was checked"* and marks eight pages as
   an alternative empty state whose populated view was NOT exercised — so every per-device read — exposure, rule-change requests, per-device traffic and
   threats, change outcome — cannot be exercised there at all. The mock fleet lives on the DEV box
   (`secvault_mock`), not on staging. Until staging's `secvault` has devices, it cannot stand in for
   production on anything device-shaped, and that gap is stated here rather than discovered when a
   per-device defect ships.

⛔ **Read-only diagnostics on production are a SEPARATE question and are not settled by this
line.** `scripts/devdb.sh` (readonly psql) involves no PowerShell at all. `scripts/devwinrm.py
--probe`/`--cmd` does, and is therefore the other half of what the SOC flagged, even when the
command only reads. Ask before using it on production.

```powershell
# Production: from the console. Settings -> Update. Nothing else.
# (It runs the already-registered SecVaultUpdate task; see In-App Updater.)
```
```powershell
# Staging only -- this is where a release and any installer change get exercised:
& "C:\Apps\SecVault\installer\Update-SecVault.ps1"
```
⛔ **AND THE SENTENCE THAT USED TO BE HERE WAS WRONG ANYWAY.** It read "This cannot be driven from
the Linux dev box — production is on a different network and does not answer (measured
2026-10-01)", which is the failed-read-as-a-fact trap this file records at length under "Machines":
that probe was taken with the VPN DOWN. With `tun0` up, production answers on 3010 and 5432. It
could be driven from here; the decision above is that it is not.
