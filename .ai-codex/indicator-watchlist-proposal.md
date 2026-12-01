# Indicator watchlist — match at INGEST, not at hunt time

⛔ **STATUS: PHASES 1, 2 AND 3 ARE BUILT. 1 AND 2 ARE VERIFIED ON PRODUCTION (v2.238.0 and v2.239.1, 2026-11-30); PHASE 3 IS BUILT AND PENDING DEPLOY (v2.241.0, 2026-12-01) AND IS **NOT** VERIFIED ON PRODUCTION. `cidr` IS MEASURED AND DEFERRED — roadmap row 75. PHASES 4-5 ARE PROPOSAL ONLY.**
⛔ **BUILT IS NOT VERIFIED, AND SAYING SO IS THIS FEATURE’S OWN LESSON APPLIED TO ITS SURFACE.** Phase 1 records that a passing test proves the matcher COMPUTES and only a live hit proves it is WIRED. Phase 3 has never been opened against production, production holds **0 indicators and 0 hits**, so the first operator to add an indicator is also the first acceptance check. Do not upgrade this line to "verified" without a measurement and a date beside it.
⛔ **THIS LINE SAID "PHASES 2-5 ARE PROPOSAL ONLY" FOR TWO RELEASES AFTER PHASE 2 SHIPPED, AND SO DID ITS ENTRY IN CLAUDE.md'S INDEX — the seventh time that phrase has gone stale in that list, and the second time in a file that asks for the correction in the same commit as the ship. Corrected 2026-12-01 alongside roadmap row 74.**
⛔ **AND THE EIGHTH DID NOT HAPPEN: Phase 3 shipped with this status line, CLAUDE.md’s index entry, roadmap row 71 and the Phase 3 section below all corrected in the SAME commit** (v2.241.0). That is evidence about the RULE and not about anybody’s diligence — the rule is "same commit", because a sentence that needs editing by whoever ships the NEXT phase has nothing enforcing it. **When Phase 4 ships, correct all four again, together.**
⛔ **RETENTION NOW EXISTS** (`lib/engines/indicatorHitRetention.js`, roadmap row 74): `indicator_hits` was permanent and appeared in no retention job. It is bounded by `INDICATOR_HIT_RETENTION_DAYS` inside the daily 00:30 job, and the newest row per (indicator_id, device_id) pair is never deleted at any age.
⛔ **PHASE 1 IS BUILT AND VERIFIED ON PRODUCTION (v2.238.0, 2026-11-30).** Deployed at 14:55 +07; both plants fired within one refresh tick (first hit 15:02:44, the tick itself). Measured over ~90 seconds: **`www.bing.com` → `url_hostname`, 84 rows / 1,438 matches / 84 distinct sources / 1 firewall**, and **`23.215.7.18` → `dst_ip`, 25 rows / 137 matches / 25 sources / 3 firewalls**. ⛔ **THE TWO MATCHERS' COVERAGE DIFFERS BY 3x ON THE SAME FLEET IN THE SAME WINDOW**, which is the measured case for never averaging them into one number. Path stripping worked on live PAN `host/path` values (`observed_value` came back bare). 0 unattributed rows. The `ON DELETE RESTRICT` evidence guard was exercised too: deleting a plant while hits existed was refused with **23503**, and the message named only `indicator_hits_indicator_id_fkey`, confirming the app-level named refusal is genuinely owed in Phase 3 — ⛔ **and it is now DELIVERED (v2.241.0): `deleteIndicator` catches that constraint BY NAME and answers 409 with a sentence saying the recorded matches are evidence that cannot be rebuilt once the raw logs expire, offering `is_enabled = false` instead. A DIFFERENT 23503 is not this case and is not dressed up as one.** Plants and all 128 hit rows removed; production holds 0 indicators and 0 hits. **When a phase ships, correct this line AND the entry in CLAUDE.md's index list in the
SAME commit** — that phrase has gone stale five times in that list, and every one of those entries
records what it cost.

Raised 2026-11-30, out of the SleeperWidget IOC assessment of 2026-11-27 (whose measurements are
quoted throughout, with dates). Adapted from LogVault's `collector/correlationEngine.js` +
`alert_rules` — the ARCHITECTURE (match where the event is already in memory, write a durable row),
not its regex-on-message matcher. See "What is NOT ported" below.

## The gap, measured

Asked "has anything on this fleet contacted `viewpoint3dearth.com`", SecVault's only answer was a
hand-run SQL sweep of `syslog_events.url_hostname`, which has **no index and no rollup**:

| | measured 2026-11-27 |
|---|---|
| cost per day of history | **4m15s – 10m+** (an unavoidable heap read of ~2.3M non-traffic rows) |
| days completed before the sweep was abandoned | **2 of 51** |
| extrapolated cost of the full window | **3.4 – 8.5 hours**, off-peak only |
| days that can never be answered | **everything before 2026-10-08** — no hostname data survives, raw or archived |

⛔ **The second row is the real finding.** `url_hostname` dies with the partitions and has no
rollup, so the question gets *more* expensive and then permanently unanswerable. A hit row is
~150 bytes and permanent, so history accumulates from the day the list exists.

## Cost

**Per-event, DERIVED (not measured — Phase 1 measures it):**

- IP: 2 set lookups per traffic event. **70.0M events/day** (measured 2026-11-14, 14 days × all
  24 hours, from `syslog_rollup_hourly`; 810/sec average, 1,349/sec in the 08:00 peak hour) →
  ~140M lookups/day.
- Hostname: 1 lookup on the **1.3%** of events carrying `url_hostname` (measured 2026-09-21,
  18,723 of 1,405,000 in a 20-minute sample — the figure `lib/reports/trafficWindow.js:285-302`
  already records) → ~910k/day.
- At a conservative 200 ns per normalise-plus-lookup: **~28 seconds of CPU per day**, ~0.03% of one
  core. At 10× pessimism, 0.3%. Production is 4 vCPU at 9–13% CPU for 903 events/sec, so this is
  inside the noise — but **the 200 ns is an estimate and must not be quoted as a measurement.**
  Phase 1's acceptance check reads the real added per-flush latency out of `syslog_ingest_stats`,
  which already records it.

**Write cost is ZERO on a clean fleet.** Nothing is written unless an indicator matches. That is the
property that makes this different from the rollups, which write continuously whatever happens.

**Storage:** ~150 bytes/row. 1,000 hits/day — which would be a live incident, not a normal day — is
55 MB/year against a 1,220 GB database.

## Tables (Phase 1 shape)

⛔ Order is load-bearing in `schema.sql` and `IF NOT EXISTS` does not save you: these must come
**after** `devices`, whose id they reference. `tests/schemaOrder.test.js` fails the build otherwise.
⛔ Both tables need an explicit per-table `GRANT SELECT` in `lib/schema-grants.sql` for
`claude_readonly` AND `nocvault_readonly` — never a blanket grant. Neither holds a secret, so
neither needs the `device_credentials` treatment.

```sql
CREATE TABLE IF NOT EXISTS threat_indicators (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    indicator_type    TEXT NOT NULL,   -- Phase 1: 'domain' | 'ip'. Phase 2 adds the inexact types.
    value             TEXT NOT NULL,   -- the operator's own spelling, kept for display
    value_normalised  TEXT NOT NULL,   -- THE MATCH KEY: lowercased, port and path stripped
    label             TEXT,            -- 'SleeperWidget C2'
    source            TEXT,            -- 'operator' or a feed name. NULL = provenance unknown.
    reference         TEXT,            -- the advisory this came from
    severity          TEXT,            -- NULL = UNRATED. Never defaulted: nobody published one.
    is_enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at        TIMESTAMPTZ,     -- NULL = no expiry. Evaluated at LOAD time, no cron job.
    created_by        TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (indicator_type, value_normalised)
);
```

⛔ **`value` and `value_normalised` are split for the reason `ldap_role_mappings` splits
`group_dn` from `group_dn_normalised`**: the operator's spelling is what they recognise on screen,
the normalised form is the only thing that may be compared. One column doing both means the same
indicator can be entered twice and row order decides which one matches.

```sql
CREATE TABLE IF NOT EXISTS indicator_hits (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    indicator_id   UUID NOT NULL REFERENCES threat_indicators(id) ON DELETE RESTRICT,
    device_id      UUID REFERENCES devices(id) ON DELETE SET NULL,
    matched_field  TEXT NOT NULL,   -- 'url_hostname' | 'dst_ip' | 'src_ip'
    observed_value TEXT NOT NULL,   -- what was ACTUALLY seen, never the indicator's own text
    src_ip         INET,
    src_user       TEXT,            -- NULL = the vendor reported none, NOT "no user"
    dst_ip         INET,
    action         TEXT,
    log_class      TEXT,
    log_subtype    TEXT,
    hit_date       DATE NOT NULL,
    hit_count      BIGINT NOT NULL,
    first_seen_at  TIMESTAMPTZ NOT NULL,
    last_seen_at   TIMESTAMPTZ NOT NULL,
    CONSTRAINT indicator_hits_grain UNIQUE NULLS NOT DISTINCT
      (indicator_id, device_id, src_ip, matched_field, observed_value, hit_date)
);
```

⛔ **`UNIQUE NULLS NOT DISTINCT`, for the reason the rollups use it**: `device_id` is legitimately
NULL for an unmatched sender ("Never invent one") and `src_ip` can be absent. With plain NULLS
DISTINCT every flush inserts another "unknown device" row instead of incrementing one — and the
usual workaround, a `'unknown'` sentinel, is the fabricated-value pattern this codebase bans.

⛔ **`ON DELETE RESTRICT` on `indicator_id`, deliberately, and it needs an app-level guard.**
CASCADE would destroy the evidence an indicator found when somebody tidies the list — the
`config_retention` rule ("retention deleted the only copy" is strictly worse than a large
database). But CLAUDE.md records that RESTRICT surfaces as an FK error naming an internal table, so
the delete path must refuse by name and offer `is_enabled = false` instead — the same shape as
`scopesEmptiedByDeviceDeletion()`.

⛔ **`hit_date` is derived in the SERVER'S LOCAL ZONE**, because the nightly jobs write
`CURRENT_DATE`, which PostgreSQL evaluates locally, and every other DATE column in this database
follows it. A UTC-derived date puts every hit on the wrong day for 7 hours out of 24 — the exact bug
`complianceTrend.js` shipped and v2.228.2 fixed. **Reuse `complianceTrend.js`'s `isoDay`** — it is a
zero-dependency module, verified, so the collector can require it; `executiveSummary.js`'s
`localDay()` drags in pdfkit and a dozen engines and must never reach the ingest path.

⛔ **AN EARLIER DRAFT ARGUED THIS FROM THE PARTITIONS AND WAS WRONG.** Measured 2026-11-30: the
partition NAME is UTC-derived while the bound is a zone-less literal resolved in the session
TimeZone (`Asia/Bangkok`), so `syslog_events_20261130` covers `2026-11-30 00:00:00+07` onward. A
local `hit_date` agrees with that — but the decision rests on `CURRENT_DATE`, which cannot expire.
See `roadmap.md` row 72.

### The upsert

```sql
INSERT INTO indicator_hits (...) VALUES (...)
ON CONFLICT ON CONSTRAINT indicator_hits_grain DO UPDATE SET
  hit_count     = indicator_hits.hit_count + EXCLUDED.hit_count,
  first_seen_at = LEAST(indicator_hits.first_seen_at, EXCLUDED.first_seen_at),
  last_seen_at  = GREATEST(indicator_hits.last_seen_at, EXCLUDED.last_seen_at),
  src_user      = COALESCE(EXCLUDED.src_user, indicator_hits.src_user),
  action        = COALESCE(EXCLUDED.action, indicator_hits.action),
  dst_ip        = COALESCE(EXCLUDED.dst_ip, indicator_hits.dst_ip);
```

⛔ **`COALESCE(EXCLUDED.x, existing)`, never a bare `EXCLUDED.x`** — the `vpn_sessions` rule: a
field one event omits must not erase one an earlier event reported.
⛔ `first_seen_at`/`last_seen_at` are **idempotent** under `LEAST`/`GREATEST`, so a spool replay
cannot move them. `hit_count` is **not** idempotent and can over-count on a replay — by exactly as
much as the replay duplicates rows in `syslog_events` itself, which is already the documented
behaviour there ("storing evidence twice beats losing it once"). Say so in the column comment;
do not present the count as exact.

## The collector hook

One insertion point, in `doFlush()` in `services/collector.js`, **after** `store.insertEvents`:

```js
const { stored, failedChunks, failedIndexes } = await store.insertEvents(pool, events);

// ⛔ AFTER the insert, and only over the records the insert CONFIRMED. A hit
// row is permanent and the event it describes is not, so a hit for a record
// that never landed would outlive the only thing that could corroborate it.
// `failedIndexes` already exists for exactly this attribution (v2.228.16).
// ⛔ IT IS AN ARRAY, NOT A SET — an earlier draft of this sketch called
// `.has()` on it, and `.includes()` per event would be O(n²) on a 400k batch.
if (!indicatorIndex.isEmpty()) {
  const skip = failedIndexes.length ? new Set(failedIndexes) : null;
  const raw = [];
  for (let i = 0; i < events.length; i += 1) {
    if (skip && skip.has(i)) continue;
    const hits = matchEvent(events[i], indicatorIndex);
    for (const h of hits) raw.push(h);
  }
  const { rows, undatable } = aggregateHits(raw);
  if (undatable) log(`WARN ${undatable} indicator hit(s) had no readable timestamp - DROPPED, not dated`);
  if (rows.length) await persistHits(pool, rows);
}
```

⛔ **The match decision lives in a pure `lib/syslog/indicatorMatch.js`, not inline.**
`services/collector.js` binds sockets at module load — `tests/moduleLoad.test.js` lists it
parse-only — so any guard left inside it can only be asserted against its SOURCE TEXT, and this
repo has twice watched that shape of assertion pass over an inverted guard. Same reason
`spoolFile.js` was extracted.

⛔ **The loader follows `buildDeviceMap`: refreshed on the same 5-minute cadence, and a FAILED
refresh KEEPS THE PREVIOUS LIST rather than blanking it.** An empty list from a transient read
error would silently switch the whole feature off with every signal still green. `[]` is an
INSTRUCTION here, not an absence — the `ldapRoles.loadMappings` lesson, which THROWS for the same
reason.

⛔ **An expired indicator is dropped at LOAD time**, like `compliance_exceptions`' expiry, so no
cron job can forget to run. An **unreadable** `expires_at` falls closed to expired and says why.

## What is NOT ported from LogVault

| | |
|---|---|
| **regex-per-message as the indicator matcher** | Indicators are set membership — a Map lookup. At ~1,000 events/sec a regex list per message is the wrong cost shape, and LogVault's `collector/safeRegex.js` exists *because* it learned that on the same hot path. The cheapest way to honour that lesson is not to put a regex there. |
| **`safeRegex.js` itself** | Port it verbatim, and only, if operator free-text patterns are ever offered (not in any phase here). It is the hard-won file in LogVault — ReDoS write-gate, static screen, ramped empirical probe, compile cache, per-message budget, quarantine. ⛔ Never rewrite it; and note its own rule that a `skipped` pattern means NOT EVALUATED, never a non-match. |
| **MITRE ATT&CK mapping** | LogVault's `mitreMapper.js` works and **matched 1 event in 1,556,353 over 7 days** there. Its ownership is also an unresolved contradiction on record (`logvault/memory/secvault-division-of-labor.md` assigns it to SecVault; LogVault built it anyway). Decide the owner before either product invests further. |
| **UEBA entity baselines** | SecVault already has seasonal baselines and three registered detectors at device grain. A second definition of "is this anomalous" in one product is the duplication this codebase keeps finding; two implementations of one question eventually disagree and the wrong one is believed. |

## Coverage — the caveat that must ship ON SCREEN, not in a comment

⛔ **A clean watchlist is NOT proof of absence, and the surface must say so in words.** Measured
2026-11-27:

- **7 of 17 firewalls** send hostname-bearing logs with usable volume. 5 send nothing at all
  (HRIS, IDC FW and ITC-SLY are healthy managed Palo Altos with no log-forwarding profile; PAKFood
  has never sent syslog; StarUnion's format does not parse).
- Palo Alto writes a URL row only for **`block-url` and `alert`** — 146,167 and 21,186 per 2 hours,
  and **no plain-allow row exists**. So a hostname watchlist sees blocked and alerted requests, not
  all web traffic.
- ⛔ **State the two indicator types' coverage SEPARATELY, never averaged.** IP indicators read
  `src_ip`/`dst_ip`, which every traffic row carries, so they reach materially more of the fleet
  than the seven with hostname coverage. **Confirm the exact figure from `syslog_rollup_hourly`
  before publishing it** — it is not yet measured, and one reassuring blended number covering two
  very different coverage levels is the failure this paragraph exists to prevent.

**Cheapest force multiplier, and it is not code:** the log-forwarding profile on HRIS, IDC FW and
ITC-SLY. Three healthy managed Palo Altos forwarding no threat logs; fixing them roughly doubles
the reach of everything below.

## Phases

### Phase 1 — one sitting. Startable immediately; no UI, no feeds, no sweep.

`domain` and `ip` only, so `observed_value` always equals `value_normalised` and there is **no
cardinality risk at all** — that is the whole reason the inexact types are Phase 2.

1. The two tables in `lib/schema.sql` (after `devices`) + both grants in `lib/schema-grants.sql`.
2. `lib/syslog/indicatorMatch.js` — pure. `normaliseHost()`, `normaliseIp()`, `matchIndicators()`.
3. `lib/syslog/indicatorStore.js` — the loader (keep-previous-on-failure) and the upsert.
4. The hook above in `doFlush()`.
5. `tests/indicatorMatch.test.js`, and ⛔ **it must include the "could not measure" case**, not
   only hit and miss: an event with a NULL `url_hostname`, an unparseable host, and an empty
   indicator list must each produce **no hit and no fabricated zero**. That is the case that
   regresses silently.
6. `.ai-codex/schema.md` + `lib.md` + this file's status line, **in the same commit**.

⛔ **Acceptance is an OUTCOME, not a passing test — and it needs two plants, because the two
matchers can fail independently.** A test proves the matcher computes; only a live hit proves it is
WIRED, which is the defect this repo names most often.
- **IP:** plant an indicator for an address the fleet certainly talks to (a public DNS resolver, the
  fleet's NTP target). `dst_ip` is on every traffic row, so a hit should appear within one flush.
- **Hostname:** read ONE hostname out of a recent `block-url` row first (narrow `received_at`
  window, `LIMIT 1`) and plant that. ⛔ A benign *allowed* domain would produce no hit however
  correct the code is, because Palo Alto logs no plain-allow URL row — so picking the obvious test
  value would certify a broken matcher as working.
- Remove both plants afterwards; record the measured per-flush latency delta from
  `syslog_ingest_stats`.

### Phase 2 — the inexact HOSTNAME types only (re-scoped 2026-11-30 after measurement)
`domain_suffix` (apex included; apex-first walk bounded by `maxSuffixLabels`, so cost is bounded by
the INDICATOR LIST and not the hostname) and `hostname_prefix` (minimum 3 characters; the real
SleeperWidget set included bare prefixes `etailers.` `prompt.` `raceway.`), plus IPv6
canonicalisation in `normaliseIp`, which closes a hole in the SHIPPED exact matcher.

⛔ **NO CAP, AND NO OVERFLOW TABLE. BOTH WERE DESIGNED, BUILT INTO FOUR FILES, MEASURED AND
REVERTED ON THE SAME DAY** — `roadmap.md` row 73 has the three faults in full. The two numbers that
decided it: the ENTIRE hostname axis, every suffix and prefix indicator matching every hostname
event on the fleet, is **~27,000 grains/day ≈ 4 MB/day**; and the cap's seed counted ROWS while the
cap counted DISTINCT VALUES, which differ by **up to 12,856× (measured distinct `src_ip` per
device-day)** — enough that it would have declared the already-verified `www.bing.com` plant, an
indicator with exactly ONE distinct value, to be overflowing after 54 seconds.

⛔ **`cidr` IS DEFERRED TO PHASE 2b** (`roadmap.md` row 75), not because it is hard but because
`cidr` on `dst_ip` measures **~5.4M rows/day ≈ 816 MB/day** against ~50,313 on `src_ip` — a 100×
split inside one indicator, because `matched_field` is in the grain. Refusing `/0` alone is
decorative: `0.0.0.0/1` plus `128.0.0.0/1` covers all of IPv4. It needs a row budget and
`roadmap.md` row 74 (retention) closed first. The originating use case never needed it — the
SleeperWidget indicators published no IP addresses at all.

⛔ **AND TWO BUGS IN THE SHIPPED PHASE 1 MATCHER MAKE A PHASE 2-ONLY WATCHLIST SILENTLY INERT**, so
they are the priority of this phase rather than a tidy-up. `buildIndicatorIndex`'s
`type === DOMAIN ? domains : ips` files every non-`domain` type into the EXACT IP map, where it can
never match — while `size` still increments, so the collector's `skipped` disclosure reports it as
ARMED. Worse, `INDICATOR_SELECT_SQL` orders by `indicator_type` and the builder is first-row-wins,
and `cidr` < `domain` < `domain_suffix` < `hostname_prefix` < `ip` alphabetically, so a mis-filed
row is inserted BEFORE a genuine `ip` row and silently EVICTS it — then blames the wrong row in the
skipped count. And `matchEvent` carries a SECOND independent gate, so fixing `isEmpty()` alone
leaves it returning `[]`: a fix applied to one of two gates is the v2.228.10 trap.

### Phase 3 — the operator surface — ⛔ **BUILT v2.241.0, PENDING DEPLOY, NOT VERIFIED ON PRODUCTION**

What was proposed: a hit list, per-indicator and per-firewall, with the coverage sentence above
rendered rather than implied.

⛔ **WHAT WAS BUILT IS WIDER THAN "a read surface", AND IT HAD TO BE.** Phases 1 and 2 are shipped
and production-verified, and **no operator could use any of it**: nothing under `app/` or
`components/` touched `threat_indicators` or `indicator_hits`, so an indicator could only be armed
by hand-written SQL. A read surface over a list nobody can add to is a page that renders the
`ABSENCE_CLAIM` for ever. So Phase 3 is the read surface **plus the minimum entry path** — add,
edit, enable/disable, delete — which is also what makes the shipped matcher exercisable from the
GUI at all.

**What exists:**

| | |
|---|---|
| `/indicators` | `app/(dashboard)/indicators/page.js`, nav label and `<PageHeader>` title both **`Indicators`** (byte-equal, and `tests/pageTitles.test.js` checks both directions) |
| `app/api/indicators/route.js` | `GET` (list), `POST` (create) |
| `app/api/indicators/[id]/route.js` | `PATCH` (enable/disable/edit), `DELETE` |
| `lib/engines/indicatorWatchlist.js` | PURE — no pool, no clock it is not handed. `INDICATOR_TYPE_META`, `SEVERITIES`, `WATCHLIST_CLAIM`, `ABSENCE_CLAIM`, `validateIndicatorInput`, `describeArmedState`, `summariseHits`, `coverageNote`, `deleteRefusal` |
| `lib/engines/indicatorWatchlistData.js` | the reads and writes, `pool` last. `listIndicators`, `listRecentHits`, `getIndicatorCounts`, `getHitCoverage`, `createIndicator`, `updateIndicator`, `deleteIndicator` |
| `components/indicators/` | the panels; `lib/navRegistry.js` carries the entry under **Investigate** |

**The decisions that must not drift:**

⛔ **`INDICATOR_TYPE_META` IS DERIVED BY ITERATING `INDICATOR_TYPES` in `lib/syslog/indicatorMatch.js`,
never hand-typed.** A hand-typed subset is what caused bug B1 — every non-`domain` type filed into
the exact-IP map where it could never match, while `size` still incremented, so the collector
reported it as ARMED. A form offering a subset of the types the matcher supports is the same defect
one layer up. ⛔ `cidr` MUST NOT appear: measured and refused, roadmap row 75.

⛔ **`validateIndicatorInput` REUSES `normaliseIndicatorValue`, never a second normaliser.** A value
the matcher cannot normalise must be REFUSED at the form, because otherwise it is stored, counted as
armed, and never matches — armed-but-inert, which is exactly the state B1 produced.
`hostname_prefix` under `MIN_PREFIX_CHARS` is refused. An unknown type is refused BY NAME; an
unknown severity is refused, never defaulted (`NULL` means UNRATED — nobody published one).

⛔ **`coverageNote().blended` IS ALWAYS `null`, AND A TEST PINS IT.** Measured on production
2026-11-30 in ONE window: hostname matching reached **1** firewall and IP matching **3** — a 3x
difference inside one feature. One reassuring averaged number covering two very different coverage
levels is the failure this whole section exists to prevent. The two figures are reported
separately, each with its own denominator.

⛔ **`ABSENCE_CLAIM` MAY NOT READ AS AN ALL-CLEAR**, and a test rejects *no threats*, *clean*,
*all clear*, *secure*, *none found*, *not present* and *safe*. Only 7 of 17 firewalls send
hostname-bearing logs, and Palo Alto writes a URL row only for `block-url`/`alert` — there is no
plain-allow row — so zero hits is a statement about what SecVault could see, not about the estate.

⛔ **`describeArmedState({total: null})` IS `'unknown'`, NEVER `'empty'`.** "Nobody has added an
indicator" and "we could not read the list" are opposite facts with opposite first steps, and
`collector.js` already draws that distinction for the same table.

⛔ **DELETE IS A NAMED 409, NEVER A 500 AND NEVER A CASCADE.** `indicator_hits.indicator_id` is
`ON DELETE RESTRICT`, so deleting an indicator with hits raises 23503 naming
`indicator_hits_indicator_id_fkey` — exercised live on 2026-11-30, which is why the refusal was
owed. The recorded matches are evidence that **cannot be rebuilt**, because the raw logs expire;
the refusal says so and offers `is_enabled = false` instead. ⛔ A different 23503 is NOT this case.
A duplicate value hits `uq_threat_indicators` and is also a 409 naming the indicator that already
holds it.

⛔ **`created_by` COMES FROM THE SESSION, NEVER THE BODY** — the saved-views and
compliance-exceptions rule.

⛔ **`listRecentHits` HAS A `LIMIT` AND REPORTS `truncated` WHEN IT BITES.** A truncated list that
looks complete is the more insidious failure; `PER_SOURCE_CAP` is the precedent.

⛔ **A `device_id IS NULL` HIT IS A REAL GRAIN MEMBER**, not a bug — an unmanaged firewall logging
to us. It is rendered as "not attributed to a managed firewall", never dropped and never assigned a
guessed device.

**RBAC.** READ (page + `GET`) is **`view_log_search`**, the same capability as `/logs` and for the
same reason rather than by analogy: `indicator_hits` carries `src_user`, `src_ip`, `dst_ip` and the
observed hostname. WRITE (`POST`/`PATCH`/`DELETE`) is **`manage_devices`** via `can()`, following
`app/api/advisories/[cveId]/conditions/route.js`, the closest curation surface. RBAC guard FIRST,
licence guard after — RBAC fails closed, licence fails open. ⛔ The PAGE refuses on its own as well
as the nav hiding the entry: a hidden entry whose URL still works is decoration, not a boundary.
⛔ This is NOT a fourth documented GET exception — see CLAUDE.md's RBAC section, where the count is
of REASONS and `GET /api/logs/export` has always sat under this same one.

**Device scope.** ⛔ All three surfaces are **`blocked`** in `lib/deviceScopeCoverage.js`, which is
the default-deny answer rather than a TODO, and `AWARE_FLOOR` is untouched at 6. Making this
`aware` is a real piece of design, not one `WHERE` clause: a hit whose `device_id` is NULL may have
come from a firewall outside the account's scope, so a scoped account cannot be shown unattributed
hits either.

**No schema change.** Phase 3 reads the three indexes that already exist —
`idx_indicator_hits_recent (last_seen_at DESC)`,
`idx_indicator_hits_indicator (indicator_id, hit_date DESC)` and
`idx_indicator_hits_device (device_id, hit_date DESC) WHERE device_id IS NOT NULL` — and added
none. The index roadmap row 75 still owes (`(indicator_id, device_id, hit_date DESC)`, for the
retention protection) is unaffected by this phase and is still owed.

**What Phase 3 deliberately did NOT do**, so nobody reads its absence as an oversight:

- **No work-queue source.** That would be the FOURTEENTH, and CLAUDE.md's Work Queue section names
  the sentence to correct. A hit is `measured` evidence and so MAY reach `act_now`, which makes it
  worth doing properly rather than in the same change as a page.
- **No outbound alert type.** It needs a stable natural key and a `cleared_at` in
  `notificationDispatch.js` so a re-occurrence can re-notify — and production has zero notification
  channels, so it could not be verified end to end today (roadmap row 0).
- **No retro sweep.** That is Phase 4, and the sweep is where "49 of 51 days are unmeasured" has to
  be said out loud.
- **No scope-awareness.** Stated above; `blocked` is the honest intermediate state.

### Phase 4 — the retro sweep, as a real job
What was hand-run and abandoned on 2026-11-27 becomes a `background_jobs` type (that table already
has progress, `progress_at` and a reaper). One day per batch, bounded by a statement timeout.
⛔ **Each day is recorded `measured` or `unmeasured`, and a timed-out day is NEVER summed as
clean** — 49 of 51 days are unmeasured today and the sweep's whole value is that it says so.

### Phase 5 — free feeds (optional)
abuse.ch URLhaus/Feodo, Spamhaus DROP — no paid dependency.

⛔ **MEASURED FROM PRODUCTION 2026-12-01 AND ALL THREE ARE UNUSABLE AS WRITTEN ABOVE. Read
`.ai-codex/roadmap.md` row 81 before building any of this.** URLhaus's unauthenticated downloads
answer **HTTP 410 Gone** (an Auth-Key is now required); Feodo's `ipblocklist.txt` answers **200 with
565 bytes whose own header reads `Last updated: 2026-03-04`** — nine months frozen, a correct-looking
200 over a dead feed, which is the `checked_at`-vs-`generated_at` trap sitting upstream of us; only
Spamhaus DROP is live and fresh, and it is **100% CIDR**, so it is blocked on **row 75** whatever
transport carries it. **A 200 is not freshness** — a consumer here must read the feed's own
last-updated line and report on it, the way `corpusAdvance()` does for the CVE corpus.

⛔ **"NOT SIGNED" IS NO LONGER A PROPERTY OF THE DESIGN, ONLY OF THE DIRECT ROUTE.** Routed through
`nocvault-eol` these feeds are signed by the same pinned Ed25519 key as the CVE and OS corpora, which
also solves the Auth-Key problem (one key held by the publisher, nothing new in a customer's
`.env.local`) — and reachability is **not** the argument, because all three publishers answer
production's own egress perfectly well. The blocker is **redistribution rights**, a legal question to
settle before any code. Row 81 carries the full measurement, the three arguments and the refusals.

⛔ The `cloud_apps` catalogue pattern still applies as a **second** line of defence, not the only
one: a **per-source plausibility floor**, below which nothing is written or deleted and the sync
reports failed. A truncated 200 must not be able to empty the watchlist. ⛔ An empty catalogue means
UNKNOWN, never "no indicators".

### Obligations triggered by the later phases
- An `indicator_hit` work-queue source would be the **fourteenth**, and CLAUDE.md's Work Queue
  section says in terms that the "THIRTEEN" sentence is the one to correct — in the same commit.
  `tests/workQueue.test.js` pins the source keys and will fail the build on the new one.
- An outbound alert type goes in `notificationDispatch.js`'s `ALERT_TYPES` with a stable natural
  key and a `cleared_at`, so a re-occurrence can re-notify.
- ⛔ A hit is `measured` evidence, so it MAY reach `act_now` — unlike almost everything else added
  recently. That is correct: an observed contact with a known indicator is an observation, not an
  inference. But the coverage caveat means the ABSENCE of hits may never render as an all-clear.
