# SecVault Database Schema — Lookup Index

Source of truth: `lib/schema.sql` (CREATE TABLE IF NOT EXISTS bodies) + `lib/migrate.js` (JS-level
migrations for columns/constraints/indexes that CREATE TABLE IF NOT EXISTS can't retroactively add to
an already-deployed table) + `lib/schema-grants.sql` (readonly roles, applied separately as superuser).
PostgreSQL 16. All PKs are `UUID DEFAULT gen_random_uuid()` except `settings` (TEXT key-value PK).
No `SERIAL` anywhere — a deliberate choice, see "Known schema debt" below.

77 tables total in `lib/schema.sql` (`grep -c "^CREATE TABLE IF NOT EXISTS"` — recount rather than
trusting this line; it read 36 for a long stretch while the file held far more, and `segmentation_intents`
is still not written up below). Dense format per table:
```
col_name          TYPE  CONSTRAINTS                    -- notes / FK target
```

---

## ⛔ ORDER IN `schema.sql` IS LOAD-BEARING, AND NOTHING ON A DEPLOYED SERVER CAN SHOW YOU THAT

`lib/migrate.js` sends the whole file to PostgreSQL as ONE multi-statement batch, so a statement
naming a table declared LATER aborts the entire migration and the installer stops with
`[FATAL] Schema migration failed`. Found 2026-09-24 by the first genuine fresh-install test — after
months of clean deploys:

```
cve_assessment_acknowledgements  REFERENCES advisories(id)      declared 430 lines early
ALTER TABLE snmp_metric_snapshots ADD COLUMN ...                declared 140 lines early
  relation "advisories" does not exist            (SQLSTATE 42P01)
  relation "snmp_metric_snapshots" does not exist (SQLSTATE 42P01)
```

⛔ **`CREATE TABLE IF NOT EXISTS` GUARDS CREATION AND SAYS NOTHING ABOUT ORDER**, and
`ADD COLUMN IF NOT EXISTS` tolerates a missing COLUMN, never a missing TABLE. Wherever the table
already existed both ran clean, so **the defect could only ever appear on a database that had never
been migrated** — i.e. on a customer's first install, and never on ours. This is the mirror image of
the trap CLAUDE.md already records (a new column needs its own `ALTER`, because the `CREATE` body is
a no-op on a deployed server): both are cases where the file that looks correct in the diff behaves
differently on a fresh database than on an established one.

⛔ **`npm run dbcheck` CANNOT CATCH IT** — it executes SQL against an ESTABLISHED database, which is
exactly the condition under which both statements succeed. `tests/schemaOrder.test.js` is the guard:
it lexes the file into statements (handling `''` escapes, dollar-quoting, quoted identifiers and
block comments) and fails the build on a forward dependency.

⛔ **That guard has been too narrow TWICE, the same way both times** — first checking only
`REFERENCES` (the next live migration then failed on the `ALTER`), then matching one PHYSICAL LINE at
a time, which saw only ~72% of `CREATE INDEX` statements because 30 of 109 wrap their `ON <table>`
onto a second line. **Widen it, never narrow it**, and when adding a statement kind, add it to
`DEPENDS_ON_TABLE`.

**So: a new table goes AFTER everything it references, and any `ALTER TABLE`/`CREATE INDEX`/
`INSERT INTO` goes AFTER the `CREATE TABLE` it names.** Run `npm test` — that one file is the only
thing standing between a reordering and an un-installable product.

⛔ `data_backfills` is a related trap: `lib/schema-grants.sql` GRANTs on it but `schema.sql` never
CREATEs it — `lib/backfillLedger.js` does, at runtime. Safe only because both installers run
`migrate.js` before the grants file, and invisible to the order test, which reads `schema.sql` alone.

---

## Application intent (v2.124.0)

### applications
```
id                UUID PK
name              TEXT NOT NULL                   -- UNIQUE
owner             TEXT                            -- BUSINESS owner, free text
criticality       TEXT NOT NULL DEFAULT 'normal'  -- 'critical' | 'normal'
status            TEXT NOT NULL DEFAULT 'active'  -- 'active' | 'retiring' | 'retired'
note              TEXT
created_by        TEXT
created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
```
⛔ `owner` is deliberately NOT a `users(id)` FK — the person accountable for an application is
usually not a SecVault account holder, and making it one would force the wrong people into the user
table. ⛔ NOT to be confused with `syslog_app_hourly.application`, which is the VENDOR L7 APP-ID
(`ssl`, `dns-base`, `ping`) — a protocol fingerprint, not a business application. The two must
never share a label in the UI. Same trap as `firewall_rules.applications`.

### application_flows
```
id                UUID PK
application_id    UUID NOT NULL                   -- FK -> applications(id) ON DELETE CASCADE
src               TEXT NOT NULL                   -- LITERAL CIDR/IP, never a vendor object name
dst               TEXT NOT NULL
protocol          TEXT NOT NULL DEFAULT 'tcp'
port_start        INTEGER                         -- NULL/NULL = every port of this protocol
port_end          INTEGER
expectation       TEXT NOT NULL DEFAULT 'allow'   -- 'allow' | 'deny'
note              TEXT
created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
```
Index: `idx_application_flows_app(application_id)`.
⛔ `src`/`dst` are LITERAL addresses, NOT object names. `network_objects` is keyed BY DEVICE, so the
same object name means different things on different firewalls and a flow declared against one would
silently evaluate against nothing on the others — the failure `zone_classifications` had when it was
briefly global. ⛔ `expectation` is both-ways, exactly like `segmentation_intents`: a declared
`allow` nothing permits is a BROKEN APPLICATION, a declared `deny` something permits is a VIOLATION,
and neither is the absence of the other. ⛔ **NO STORED VERDICT COLUMN and no cached rule list** — a
verdict is a function of the current rulebase and traffic window, computed at read time by
`lib/engines/applicationViewData.js`. Storing one lets it go stale and be read as fact, which is
precisely the defect this feature exists to beat the competition on.

Readonly grants: both tables carry `GRANT SELECT` to `claude_readonly`/`nocvault_readonly` — they
hold no secrets, only the operator's declaration.

### segmentation_intents (v2.113.0)
```
id            UUID PK
source_zone   TEXT NOT NULL
dest_zone     TEXT NOT NULL
expectation   TEXT NOT NULL DEFAULT 'deny'   -- 'deny' | 'allow'
note          TEXT
created_by    TEXT
created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
UNIQUE (source_zone, dest_zone)
```
Index: `idx_segmentation_intents_src(source_zone)`. Readonly grants: both roles.

⛔ **Documented here 2026-09-15, having shipped in v2.113.0 without an entry** — found while adding
the two tables above, which is exactly how a stale index compounds: the application tables were
written up against a neighbour that was not itself described. The same table-count line above read
36 for months while the file held 65.

The ZONE-granularity predecessor of `application_flows`, and the proof the declared-intent pattern
works. ⛔ Keyed on zone NAMES alone, not on a device: an intent is a statement about the NETWORK
("branch must not reach cardholder") and is evaluated against every device with a rule touching
those zones. ⛔ No stored verdict column, same rule as the application tables. ⛔ `expectation` is
both-ways for the same reason.

## Core / device management

### settings
```
key               TEXT PK
value             TEXT
updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
```
Key-value store. `key='admin_password_hash'` holds the bcrypt hash — secret-bearing, see Privilege notes.

### users
```
id                UUID PK DEFAULT gen_random_uuid()
username          TEXT NOT NULL UNIQUE
password_hash     TEXT NOT NULL
role              TEXT NOT NULL DEFAULT 'viewer'        -- 'admin' | 'viewer', no CHECK constraint (app-validated)
created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
```
RBAC identity table, replaces legacy `settings.admin_username`/`admin_password_hash` pair.
`password_hash` is secret-bearing, see Privilege notes.

### devices
```
id                     UUID PK DEFAULT gen_random_uuid()
name                   TEXT NOT NULL
vendor                 TEXT NOT NULL DEFAULT 'forcepoint'
mgmt_method            TEXT NOT NULL DEFAULT 'smc'       -- 'api' | 'ssh' | 'smc' | 'file' (comment lists 'file' — not seen used anywhere in CLAUDE.md's vendor table)
mgmt_ip                TEXT
mgmt_port              INTEGER                            -- ALTER'd in; NULL = per-adapter default (443 api/22 ssh/8082 smc)
smc_host               TEXT
smc_port               INTEGER DEFAULT 8082
last_rules_partial     BOOLEAN                            -- ALTER'd in (v2.247.0). TRI-STATE: NULL = no ruleset has
                                                          -- ever been collected so completeness was never measured;
                                                          -- false = the adapter collected every rule (or threw);
                                                          -- true = it collected a SHORT ruleset and said so.
                                                          -- /!\ ONLY AN EXPLICIT false PERMITS AN ABSENCE-BASED
                                                          -- CONCLUSION. Read by rule-change verification (which
                                                          -- decides a rule was REMOVED by its absence, so a short
                                                          -- pull would turn a collection gap into a fabricated
                                                          -- cleanup success), by configAuditor's three rule-reading
                                                          -- predicate types, and by the work queue's rule_cleanup
                                                          -- item. Written in the SAME statement as
                                                          -- last_rules_collected_at so the two cannot diverge.
                                                          -- See lib/engines/ruleCollectionCompleteness.js.
last_rules_partial_reason TEXT                             -- why, capped at 500 chars. NULL when complete.
last_rules_skipped_count  INTEGER                          -- elements skipped on that pull; 0 when complete.
smc_domain             TEXT                               -- ALTER'd in (v2.245.0). Forcepoint SMC administrative
                                                          -- domain for this device's API client. NULL means NONE WAS
                                                          -- CONFIGURED, which is NOT "Shared Domain": the adapter sends
                                                          -- that literal as a fallback (matching Forcepoint's own client,
                                                          -- which always sends the key) but REPORTS the fallback on screen
                                                          -- rather than applying it silently. An API client that belongs to
                                                          -- a named domain and logs in to Shared Domain sees a different set
                                                          -- of engines, or none. No grant entry needed -- `devices` is
                                                          -- granted at TABLE level.
allow_self_signed_ssl  BOOLEAN NOT NULL DEFAULT true
site                   TEXT
asset_criticality      TEXT NOT NULL DEFAULT 'medium'    -- 'low'|'medium'|'high'|'critical'
active                 BOOLEAN NOT NULL DEFAULT true
last_connectivity_ok        BOOLEAN
last_connectivity_checked_at TIMESTAMPTZ
last_collected_at      TIMESTAMPTZ
snmp_enabled           BOOLEAN NOT NULL DEFAULT false    -- ALTER'd in (SNMP Phase 1)
snmp_host              TEXT                               -- ALTER'd in; REQUIRED override for forcepoint (smc_host is the SMC, not the engine)
snmp_port              INTEGER NOT NULL DEFAULT 161       -- ALTER'd in
created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
updated_at             TIMESTAMPTZ NOT NULL DEFAULT now()
```
No indexes beyond PK.

### device_versions
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
version_string    TEXT NOT NULL
version_tuple     JSONB NOT NULL
build             TEXT
model             TEXT
serial            TEXT                                    -- ALTER'd in 2026-07-19 (Fortinet/Palo Alto SSH parse it, was dropped before storage)
hostname          TEXT                                    -- ALTER'd in 2026-07-23 (device's own reported hostname, distinct from devices.name)
collected_at      TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_device_versions_device_id(device_id)`, `idx_device_versions_collected_at(collected_at)`.
One row per collect (history, not upsert) — "latest" = `ORDER BY collected_at DESC LIMIT 1`.

### device_credentials  ⛔ EXCLUDED from readonly roles (no view either)
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
credential_type   TEXT NOT NULL                          -- 'ssh' | 'rest_api' | 'smc_api' | 'snmp'
encrypted_data    TEXT NOT NULL                            -- AES-256-GCM, credStore.js
iv                TEXT NOT NULL
created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
UNIQUE (device_id, credential_type)                        -- added via DO $$ block, dedup DELETE run first
```
Indexes: `idx_device_credentials_device_id(device_id)`.
`setCredential()` is `INSERT ... ON CONFLICT (device_id, credential_type) DO UPDATE` — atomic under concurrency.

### credential_profiles  ⛔ EXCLUDED from readonly roles (no view either)
```
id                UUID PK DEFAULT gen_random_uuid()
name              TEXT NOT NULL UNIQUE
credential_type   TEXT NOT NULL                           -- 'ssh' | 'rest_api' | 'smc_api' | 'snmp'
username          TEXT                                     -- unencrypted, display-only, NULL for api-key-only profiles
encrypted_data    TEXT NOT NULL
iv                TEXT NOT NULL
created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
```
**No FK to devices/device_credentials** — deliberate. Applying a profile COPIES plaintext into the
target device's `device_credentials` row at that moment (one-time stamp, not a live reference).
credential_type-scoped, NOT vendor-scoped (shared plaintext parsers across vendors sharing a type).

---

## **Config-snapshot tables**

### device_configs
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
config_raw        TEXT                                     -- REDACTED before storage (secrets stripped)
config_parsed     JSONB
collected_at      TIMESTAMPTZ NOT NULL DEFAULT now()
is_baseline       BOOLEAN NOT NULL DEFAULT false           -- added 2026-08-03
```
Indexes: `idx_device_configs_device_id`, `idx_device_configs_collected_at`, and
`idx_device_configs_one_baseline_per_device` — a **partial unique index**
(`ON device_configs(device_id) WHERE is_baseline`) making "at most one baseline per device" a real
DB guarantee rather than app logic (same technique as `idx_compliance_report_log_period_success`).
Setting a baseline must therefore CLEAR the previous one before setting the new one, or the index
rejects the write.
One row per collect (history). "Latest" via `getLatestConfigParsed()` (applicability.js), which
normalizes vendor-specific root shapes (Palo Alto `.tree`, `devices.entry.deviceconfig`) before use.
`is_baseline` marks an operator-designated known-good snapshot; drift ("latest vs baseline") is a
genuinely different question from `config_diffs` ("latest vs previous pull"), because a
consecutive-pull comparison target may itself already be drifted. Drift is computed ON READ from
this flag, not stored — see `pages.md`'s device changes page.
⚠️ Baseline flags a `device_configs` row and NOT a `config_backups` row, because only this table
carries `config_parsed`; `config_backups` stores raw text that would need vendor-specific
re-parsing to diff.

### config_diffs
```
id                   UUID PK DEFAULT gen_random_uuid()
device_id            UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
diff                 JSONB NOT NULL                        -- {added:[{path,value}], removed:[...], modified:[{path,old,new}]}
change_summary       TEXT                                   -- cached one-liner, sanitized (path/value length caps, secret redaction)
detected_at          TIMESTAMPTZ NOT NULL DEFAULT now()
acknowledged_at      TIMESTAMPTZ
acknowledged_by      TEXT                                    -- derived from real session (actor), not client-supplied
acknowledged_note    TEXT                                    -- ALTER'd in 2026-07-20
```
Indexes: `idx_config_diffs_device_id`, `idx_config_diffs_detected_at`.
Secret redaction (`SECRET_PATH_PATTERN`/`deepRedactSecrets()`) + volatile-noise filtering
(`MEANINGFUL_SUBTREE_FIELDS_BY_VENDOR`) applied in `configDiff.js`, both at write time AND via a
retroactive migrate-time cleanup (`cleanupVolatileConfigDiffs`).

**Retention (added 2026-08-25)**: daily `[config-retention]` engine job, `CONFIG_RETENTION_DAYS`
(default 60). At 449 MB of a 529 MB DB this was 85% of the database and had no retention of any
kind. ⛔ NEVER deleted at any age: `is_baseline` rows, the newest row per device, and the 10 most
recent per device (`MIN_KEEP_CONFIGS`, a constant not an env var). No other table references these
rows by id — `config_diffs` stores its own JSONB payload and no config id — so a retention delete
can never orphan a diff. See `lib/engines/configRetention.js`.

### syslog_events   (Phase 8, added 2026-09-08)
```
id             BIGSERIAL              -- PK is (received_at, id): the partition key must be in it
received_at    TIMESTAMPTZ NOT NULL   -- when WE saw it; always known, so it is the PARTITION KEY
event_at       TIMESTAMPTZ            -- the DEVICE's time. NULLABLE: RFC 3164 has no year/timezone,
                                      -- and an unresolvable one stays NULL rather than defaulting to
                                      -- received_at, which would fake a precise fact
tz_assumed     BOOLEAN NOT NULL       -- event_at came from a format with no offset
source_ip      INET NOT NULL
device_id      UUID -> devices(id)    -- NULL = sender not matched to a device; still stored
vendor         TEXT                   -- NULL = not confidently identified; there is NO 'generic' bucket
facility/severity SMALLINT            -- NULL when the frame carried no PRI
hostname, program, action, protocol, application, src_zone, dst_zone TEXT
src_ip, dst_ip INET   src_port, dst_port INTEGER
rule_id, rule_uuid, rule_name TEXT    -- as the DEVICE reported it, NOT yet resolved to firewall_rules
bytes_sent, bytes_received BIGINT
message        TEXT NOT NULL          -- the raw line, always kept even when nothing else parsed
```
**Columns added 2026-09-08**: `log_subtype`, `src_user`, `src_country`, `dst_country`, `url_category`, `url_hostname`, `threat_name`, `threat_severity` — all nullable, all extracted from logs both vendors were already sending. ⛔ Each needed its own `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`: the `CREATE TABLE IF NOT EXISTS` guards the TABLE only, so a deployed server would otherwise keep the old shape while the diff still looked correct. ⛔ They populate GOING FORWARD ONLY — rows stored before the deploy keep NULL and must not be backfilled with a guess; the raw `message` is still there for anyone who wants to re-derive them deliberately.

PARTITIONED BY RANGE (received_at), one partition per day — ⛔ **UTC-NAMED BUT LOCALLY BOUNDED**, measured 2026-11-30: `syslog_events_20261130` is `FOR VALUES FROM ('2026-11-30 00:00:00+07')`. This line said "per UTC day"; see the indicator-watchlist entry below and `roadmap.md` row 72. ~7 days retained.
⛔ Aged out by **DROPPING the partition**, never DELETE — at ~93M rows/day a DELETE costs more WAL
and vacuum than the ingest and does not reclaim space. See `lib/syslog/eventStore.js`.

### syslog_rollup_hourly / syslog_rule_hits_hourly   (Phase 8, permanent)
Hourly device/vendor/action/severity counts, and hourly per-rule usage. ⛔ The per-rule rollup was
DAILY for a few hours on 2026-09-08 and that was WRONG: the recompute window is a timestamp range, so
instead of 24x that). `syslog_rule_hits_daily` is the Phase 8b input that will give real hit counts
was caught within a minute of going live) or wiped a day the INSERT only partly rebuilt (a silent under-count). It now shares the traffic rollup's proven hourly window semantics and aggregates to days at READ time.  is the Phase 8b input that will give real hit counts to the vendors/transports whose APIs cannot report them.
⛔ Both use `UNIQUE NULLS NOT DISTINCT` (PG15+) so grouping keys stay nullable — without it every
flush inserts a duplicate "unknown vendor" row instead of incrementing one, and the usual
workaround (sentinel strings) is the fabricated-value pattern this codebase bans.

### syslog_talker_hourly / syslog_app_hourly / syslog_blocked_dst_hourly   (Phase 8b, 30-day)
The three DETAIL rollups behind the Traffic tab's ranking widgets: hourly totals per SOURCE HOST,
per APPLICATION+PROTOCOL, and per BLOCKED DESTINATION (`bucket_hour, device_id, <key>` -> events,
summable bytes; the talker table also carries `denied_count`).
⛔ **Narrow on purpose.** These are NOT extra dimensions on `syslog_rollup_hourly`: crossing a
high-cardinality key with the full severity/action/vendor dimension set explodes row counts for no
benefit, since the widgets only ever need a total per key. LogVault's schema carries the same
warning for the same reason.
⛔ **Own, SHORTER retention** (`SYSLOG_DETAIL_RETENTION_DAYS`, default 30) unlike the two permanent
rollups above — enforced by `rollups.js`'s `trimDetailRollups()`, which DELETEs (correct here: tens
of thousands of rows a day, not ~93M; only the raw partitioned table must never be DELETEd from).
⛔ **`syslog_blocked_dst_hourly` stores ONLY denied traffic**, and no widget may be relabelled to
imply otherwise. Measured cardinality over ten minutes on this fleet: 5,717 distinct source hosts,
986 applications, **15,546 destinations** — sources and applications are bounded by the size of the
estate, destinations are an unbounded internet long tail. Storing every destination would have made
it the largest table in the database to answer a question nobody asks.
⛔ Byte columns are populated only from rows where `bytes_summable` — NULL means "these counters
cannot be summed", never zero traffic. All three use `UNIQUE NULLS NOT DISTINCT`, same as above.

### syslog_country_hourly / syslog_user_hourly / syslog_urlcat_hourly   (Phase 8b, 30-day)
Hourly totals per DESTINATION COUNTRY, per USER, and per URL/APPLICATION CATEGORY. Same narrow shape and same `SYSLOG_DETAIL_RETENTION_DAYS` retention as the three detail rollups above. Cardinality is small and bounded (~200 countries, a few thousand users, ~100 categories).
⛔ **Country needs NO GeoIP database** — both Palo Alto and FortiOS put it in every traffic log; SecVault simply was not reading it until 2026-09-08.
⛔ Countries are stored EXACTLY as the device said, which includes FortiOS `"Reserved"` and PAN-OS literal ranges (`"192.168.0.0-192.168.255.255"`) for private space. Those are real answers meaning "stayed internal", not missing ones. `isInternalCountry()` groups them for DISPLAY only; nothing rewrites the stored value.
⛔ `syslog_user_hourly` stores only rows that NAME a user — an unattributed session is the normal case here, so a NULL-user bucket would dwarf every real user and say nothing. `getTopUsers()` returns its own `coveragePct` instead.

### syslog_ingest_stats   (Phase 8, permanent)
One row per flush: received / parsed / stored / **dropped** / unknown_vendor / unknown_source /
spool_backlog / batch_ms. ⛔ `dropped` is the number that matters — a collector silently losing
datagrams under load looks exactly like a quiet network.

⛔ **`spool_backlog` IS NULLABLE SINCE v2.228.16, AND THE NULL MEANS "COULD NOT BE READ"**
(roadmap row 36). It was `INTEGER NOT NULL DEFAULT 0`, so when the collector's `readdir` on the
spool directory failed — a permission change, a remounted volume — there was no value available to
mean *unknown*, and the failure was recorded as a **confirmed empty queue** in the one durable
record of collector health, while the retry mechanism behind it was dead. The failed-read-as-a-fact
rule, inside the table that exists to make ingest loss visible. ⛔ The DEFAULT was dropped with the
NOT NULL: left in place, a writer that OMITS the column would still get a confident 0.
⛔ **`max(spool_backlog)` skips NULLs**, so a window holding one real reading still reports it and a
window holding none reports NULL — which both consumers (`lib/serverHealth.js`,
`lib/syslog/trafficStats.js`) already render as not-measured. `getIngestHealth` additionally returns
`backlogUnknownFlushes`, because without it a reader cannot tell a measured backlog from a
mostly-guessed one.
⛔ **The CREATE reaches fresh installs only**, so the change is restated as two idempotent
`ALTER TABLE … ALTER COLUMN` statements — the `CREATE TABLE IF NOT EXISTS` trap this file's own
header names.

### syslog_ingest_gaps   (added 2026-10-19, permanent)
```
id            BIGSERIAL PK
detected_at   TIMESTAMPTZ NOT NULL DEFAULT now()   -- when this collector process started
last_stat_at  TIMESTAMPTZ                          -- last successful flush before it; NULL if none
gap_seconds   INTEGER                              -- UPPER BOUND; NULL = not determinable, never 0
reason        TEXT NOT NULL                        -- measured | first_start | unreadable | clock_mismatch
```
Indexes: `idx_syslog_ingest_gaps_time`. One row per collector START.

⛔ **This is the loss `syslog_ingest_stats.dropped` CANNOT see.** That counter is honest about
buffer overflow, but it can only count datagrams that REACHED the process. While
`SecVault-Collector` is stopped nothing is listening on 514, so the OS discards every datagram
before any socket sees it, UDP does not retry, and no counter anywhere moves — a loss
indistinguishable from a quiet network, which is exactly what the note above refuses to allow.
Measured: **144–182s per deploy** at **381–1,280 events/sec**.

⛔ **It records a WINDOW and never an EVENT COUNT.** How many arrived while nothing listened is
unknowable — they were never received, parsed or stored — and multiplying a neighbouring rate by
the gap would manufacture a measurement out of an absence. A test rejects any key on the read
function matching `event|lost|estimat|received|count`.

⛔ **`gap_seconds` is an UPPER BOUND.** It is measured from the last successful flush and the
previous process may have kept listening for up to one `SYSLOG_FLUSH_MS` after it, so the true
deaf window is `gap_seconds` minus at most that. Overstating is the safe direction.

⛔ **NULL is "could not be determined", never zero**, and `reason` keeps the four cases apart — a
first-ever start is not an outage. Surfaced on the dashboard Server tab beside `Dropped`.
Written by `recordIngestGap()` in `services/collector.js` AFTER connectivity and BEFORE the
listeners bind, so it reads the PREVIOUS process's last flush rather than racing this one's.


### syslog_indicator_state   (added 2026-12-04, v2.244.4, permanent)
```
id          BIGSERIAL PK
recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
state       TEXT NOT NULL   -- loaded | never_loaded | refresh_failed
armed       INTEGER         -- NULL = never successfully read (NEVER 0)
rejected    INTEGER         -- rows read but NOT armed
duplicates  INTEGER         -- harmless duplicate spellings
loaded_at   TIMESTAMPTZ     -- NULL = the list has NEVER been read
detail      TEXT            -- 'startup' | 'recovered' | the error text
```
Indexes: `idx_syslog_indicator_state_time`. Written by `services/collector.js`'s
`recordIndicatorState()` on TRANSITION, read by
`lib/engines/indicatorWatchlistData.js`'s `getIndicatorIngestState()` and judged by
`indicatorWatchlist.js`'s pure `indicatorIngestVerdict()`.

⛔ **IS THE WATCHLIST ACTUALLY ARMED AT INGEST? Nothing could answer that** (roadmap row 86c).
`services/collector.js` has tracked `indicatorsLoadedAt` since the watchlist shipped and its own
comment claimed *"this is where the distinction is kept"* for the Phase 3 surface — but it reached
**LOG LINES ONLY**, with no reader anywhere in `services/`, `lib/`, `app/` or `components/`. The
collector SKIPS its whole per-event hook while the index is empty, so a collector that started
against an unreachable database matched nothing while `/indicators` reported every row as armed:
the watchlist inert with every surface green, which is the shape that feature's design is written
against.

⛔ **`armed` IS NULLABLE AND THAT IS THE POINT.** Until a load SUCCEEDS there is no armed count,
and writing 0 would assert "the watchlist is empty" — a fabricated measurement of exactly the
figure in doubt. `Number(null)` is 0 and 0 is finite, so a bare `isFinite` guard reintroduces it.

⛔ **ONE ROW PER TRANSITION, NOT PER REFRESH.** The refresh runs every 5 minutes; a row per run
is ~105,000 rows a year of identical facts. STALENESS is derived at READ time from `loaded_at`
(`INGEST_STALE_AFTER_MS`, 1h — a stated cadence, twelve missed refreshes), never stored.

⛔ **FIVE READ-TIME STATES AND `unknown` IS NEITHER HEALTHY NOR BROKEN.** No row means a
collector that predates this table or has not restarted yet; claiming either "matching" or "inert"
there would be a failed read recorded as a fact, on the signal built to prevent that. An
UNREADABLE table is a separate sentence again (`{ok:false}`), because "the collector has not told
us" and "we could not ask" send a reader to different places.

### syslog_listener_state   (added 2026-11-15, permanent)
```
id          BIGSERIAL PK
recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
state       TEXT NOT NULL          -- listening | partial | deaf | unknown
bound       TEXT[] NOT NULL '{}'   -- {'udp/514','tcp/514'}
failed      TEXT[] NOT NULL '{}'   -- {'udp/514: bind EADDRINUSE 0.0.0.0:514'}
detail      TEXT                   -- 'startup' | 'rebound'
```
Indexes: `idx_syslog_listener_state_time`. One row per OBSERVATION — a start writes one, and a
later rebind writes another — so the newest row is the current state. Written by
`services/collector.js`, read by `lib/serverHealth.js`'s `getListenerState()`.

⛔ **IS THE COLLECTOR ACTUALLY LISTENING? Nothing in this product could answer that**
(roadmap row 36). `sock.bind`/`server.listen` reported failure only through an `'error'` handler
that logged and returned; `main()` never inspected the outcome and printed `collector ready.`
regardless. A process that bound NOTHING stayed alive looking healthy — and the only liveness
signal in the product, `max(recorded_at) FROM syslog_ingest_stats`, is written by `doFlush()` ONLY
when there IS a batch. **A deaf collector and a quiet fleet produced byte-identical evidence**,
which is the pair `lib/syslog/collectorConfig.js`'s own header names as looking "identical from the
inside"; its guard was built for the CONFIG half and had no counterpart for the BIND half.

⛔ **A LOG LINE IS NOT A HEALTH SIGNAL**, which is why this is a table. `engine.log` is not a
product surface, and the operator who needs this is on the dashboard after a deploy. The ingest
panel's banner used to say *"Check that SecVault-Collector is running"* — the wrong first step for
the worst cause, because a deaf collector **is** running.

⛔ **FOUR STATES, AND `unknown` IS NOT `deaf`.** A bind reporting neither success nor failure
within its timeout is UNKNOWN: calling it deaf sends an operator to restart a service that may be
working, and calling it listening is the failed-read-as-a-fact bug inside the signal built to
prevent it. `deaf` requires that EVERY listener be a confirmed failure — **or that there be no
configured port at all**, since an empty set satisfies "did everything bind?" vacuously.

⛔ **An unrecognised `state` reads as `unknown`, never as listening** — the column has no CHECK
constraint, and "listening" is the one verdict that may never be manufactured here.

⛔ **`bound` and `failed` are never summed.** They are different facts with different first steps,
and the failure string carries the reason (`udp/514: bind EADDRINUSE 0.0.0.0:514`) that names what
to go and look at.

⛔ **No retention.** Restarts are a handful per year, so this stays in the low hundreds of rows.

### threat_indicators / indicator_hits   (indicator watchlist, added 2026-11-30)

The IOC watchlist, and the permanent hit rows it produces, matched **AT INGEST** instead of by a
hunt-time sweep. Roadmap row 71 carries the measured justification; the full design is in
`.ai-codex/indicator-watchlist-proposal.md`. The decision is `lib/syslog/indicatorMatch.js` (pure);
the reads and the writes are `lib/syslog/indicatorStore.js`.

**Phase 1** (v2.238.0, deployed and verified on production) is these two tables, those two modules
and the collector hook — `domain` and `ip`, exact match only. **Phase 2** adds TWO inexact types
(`domain_suffix`, `hostname_prefix`) and an IPv6 canonicalisation fix, and **adds no table**:
`cidr` is deferred to Phase 2b, and the distinct-value cap designed for the inexact types was
measured and REFUSED (both below).
⛔ **So this feature is TWO tables, not three.** An `indicator_hit_overflow` table was built and
reverted on the same day; if you are looking for it because something referenced it, it never
shipped.

⛔ **THERE IS STILL NO SURFACE OF ANY KIND.** No UI, no API route, no work-queue source, no alert
type, no feed. A reader looking for the page that renders these rows will not find one — today they
are reachable only by SQL, which is why the coverage caveat near the bottom of this entry matters
here and not only on a future page.

```
threat_indicators
id                UUID PK DEFAULT gen_random_uuid()
indicator_type    TEXT NOT NULL      -- FOUR types: 'domain' | 'ip' (exact, Phase 1) +
                                     -- 'domain_suffix' | 'hostname_prefix' (inexact, Phase 2).
                                     -- 'cidr' is Phase 2b and is NOT accepted. No CHECK
                                     -- constraint: the vocabulary is INDICATOR_TYPES in
                                     -- indicatorMatch.js, and an unrecognised type must match
                                     -- NOTHING rather than fall through to a default
value             TEXT NOT NULL      -- the operator's own spelling, kept for display
value_normalised  TEXT NOT NULL      -- THE MATCH KEY: lowercased, port and path stripped
label             TEXT               -- 'SleeperWidget C2'
source            TEXT               -- 'operator' or a feed name; NULL = provenance unknown
reference         TEXT               -- the advisory this came from
severity          TEXT               -- ⛔ NULL = UNRATED, never defaulted: nobody published one
is_enabled        BOOLEAN NOT NULL DEFAULT TRUE
expires_at        TIMESTAMPTZ        -- NULL = no expiry. Evaluated at LOAD time; there is no cron job
created_by        TEXT
created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
CONSTRAINT uq_threat_indicators UNIQUE (indicator_type, value_normalised)
```
Index: `idx_threat_indicators_enabled ON (indicator_type) WHERE is_enabled`.

⛔ **`value` and `value_normalised` ARE SPLIT for the reason `ldap_role_mappings` splits `group_dn`
from `group_dn_normalised`**: the operator's spelling is what they recognise on screen, and the
normalised form is the only thing that may ever be compared. One column doing both jobs means the
same indicator can be stored twice and row order decides which copy matches.

```
indicator_hits        -- it OUTLIVES the partitions, which is the whole point; bounded since row 74
id             UUID PK DEFAULT gen_random_uuid()
indicator_id   UUID NOT NULL -> threat_indicators(id) ON DELETE RESTRICT
device_id      UUID -> devices(id) ON DELETE SET NULL  -- NULL = unmatched sender. NEVER invent one
matched_field  TEXT NOT NULL      -- 'url_hostname' | 'dst_ip' | 'src_ip'
observed_value TEXT NOT NULL      -- what was ACTUALLY seen, never the indicator's own text
src_ip, dst_ip INET
src_user       TEXT               -- NULL = the vendor reported none, NOT "no user"
action, log_class, log_subtype TEXT
hit_date       DATE NOT NULL      -- the SERVER'S LOCAL day -- see the two notes below
hit_count      BIGINT NOT NULL
first_seen_at  TIMESTAMPTZ NOT NULL
last_seen_at   TIMESTAMPTZ NOT NULL
CONSTRAINT indicator_hits_grain UNIQUE NULLS NOT DISTINCT
  (indicator_id, device_id, src_ip, matched_field, observed_value, hit_date)
```
Indexes: `idx_indicator_hits_recent (last_seen_at DESC)`, `idx_indicator_hits_indicator
(indicator_id, hit_date DESC)`, `idx_indicator_hits_device (device_id, hit_date DESC) WHERE
device_id IS NOT NULL` — the two reads a surface will make ("what is new", "everything for this
indicator").

⛔ **PHASE 3 (v2.241.0) MADE NO SCHEMA CHANGE AT ALL, AND THAT WAS A CONSTRAINT ON THE PHASE RATHER
THAN A HAPPY ACCIDENT.** `/indicators` and `app/api/indicators/**` read these three indexes and
added none: "what is new" is `idx_indicator_hits_recent`, per-indicator is
`idx_indicator_hits_indicator`, per-firewall is `idx_indicator_hits_device`. So the sentence above
("the two reads a surface will make") is now a measured description of a surface that exists, not a
prediction. ⛔ **The `(indicator_id, device_id, hit_date DESC)` index roadmap row 75 owes is for the
RETENTION protection's window function and is STILL OWED** — nothing in Phase 3 needs it, and
nothing in Phase 3 discharges it. ⛔ `idx_indicator_hits_device` is PARTIAL
(`WHERE device_id IS NOT NULL`), so a read that must include unattributed hits — which the hit list
does, because a NULL `device_id` is a real grain member — does not use it. That is correct at the
shipped volume and is the thing to re-derive, not work around, if `cidr` ever lands.

⛔ **"SIZED BY FINDINGS, NOT BY TRAFFIC" IS TRUE AT THE SHIPPED SCOPE AND IS NOT A PROPERTY OF THE
TABLE.** `schema.sql` justifies both of those indexes with that sentence, and it holds for `domain`,
`ip`, `domain_suffix` and `hostname_prefix` — the whole hostname axis is ~4 MB/day. It **breaks the
day `cidr` lands**: `~5.4M rows/day ≈ 816 MB/day` on `dst_ip` is sized by TRAFFIC, and at that scale
these are indexes on a high-volume table rather than on a findings table.
⛔ **RETENTION EXISTS SINCE ROW 74 (closed 2026-12-01) — `lib/engines/indicatorHitRetention.js`,
`INDICATOR_HIT_RETENTION_DAYS` (365), inside the daily 00:30 `[snapshot-retention]` job on its own
window, the third one in that job.** Before it the table was permanent and appeared in no retention
job anywhere; harmless at the shipped scope and **298 GB/year at the `cidr` scope**, which is why row
75 required this one closed first. The bound's purpose is to turn an open liability into a known
constant the `cidr` work can budget against — it does not make `cidr` affordable by itself.
⛔ **THE NEWEST ROW PER `(indicator_id, device_id)` PAIR IS NEVER DELETED, AT ANY AGE.** This is the
design, not a nicety: the question the feature exists to answer is *"has anything in the estate ever
contacted this indicator"*, and an ABSENCE OF ROWS reads as "never seen". Ageing out the only
surviving row for an indicator that hit once 400 days ago silently flips a YES into a NO — the
failed-read-as-a-fact bug aimed at this feature's single output. Keyed on the PAIR rather than on
`indicator_id` alone so both questions survive ("has anything", and "has THIS firewall"), at a cost
bounded by indicators x devices. It is the direct analogue of `configRetention`'s protection 2, and
like all four of those it is expressed TWICE — in the candidate query and again in the DELETE's own
predicate.
⛔ **`device_id IS NULL` IS A REAL PAIR MEMBER THERE, NOT AN ABSENCE** — the grain is NULLS NOT
DISTINCT, so an unmanaged sender, and every hit folded in by `deviceDeletion.js` when a firewall was
removed, accumulates under NULL. PostgreSQL's `PARTITION BY` treats NULLs as equal, which is what
makes the protection cover that group for free; a `device_id IS NOT NULL` filter added there would
make the last row of every unattributed indicator deletable.
⛔ **The index justification above must still be re-derived in the SAME COMMIT as the first inexact
IP type** — the trap row 74 records: a sentence that is true when written and silently false after an
unrelated feature ships.

⛔ **WRITE COST IS ZERO ON A CLEAN FLEET.** Nothing is written unless an indicator matches, which is
what makes this unlike every rollup beside it: those write continuously whatever happens. The
footprint scales with findings, so an empty table is the expected steady state and is not evidence
that the matcher is broken — see the acceptance note in `lib.md`.

⛔ **`UNIQUE NULLS NOT DISTINCT`, for the reason the rollups above use it.** `device_id` is
legitimately NULL for an unmatched sender and `src_ip` can be absent, and under plain NULLS DISTINCT
every flush inserts another "unknown device" row instead of incrementing one. The usual workaround —
an `'unknown'` sentinel — is the fabricated-value pattern this schema bans everywhere else.

⛔ **AND `SET NULL` + `NULLS NOT DISTINCT` IS WHY DELETING A FIREWALL RAISES 23505 HERE, AND WHY
THESE ROWS ARE *FOLDED* RATHER THAN DELETED.** When a device goes, the FK sets `device_id` to NULL —
which, under NULLS NOT DISTINCT, can now EQUAL an already-unattributed row at the same grain and
violate `indicator_hits_grain`. `lib/engines/deviceDeletion.js` handles that club of tables, and for
the rollups its mop-up is a DELETE; `FOLDING_HIT_TABLE` exists because that answer is wrong here.
A hit row is the permanent record that an internal host contacted a known indicator on a given day
and `syslog_events` has long aged out, so there is nothing left to reconstruct it from —
**decommissioning a firewall must not erase what it saw.** The colliding row's counts and timestamps
are merged into the surviving unattributed row and only the duplicate is removed, which is
semantically honest and not merely convenient: once the device row is gone, this firewall's hits and
an unmanaged sender's hits mean the same thing, which is exactly what a NULL `device_id` already
means. The non-colliding majority is left to the FK's own `SET NULL`.
⛔ **`deviceDeletion.js` SIZES ITS FOLD BATCHES ON "hundreds to tens of thousands of rows per
device", AND THAT IS THE SAME CONDITIONAL CLAIM.** True at the shipped scope, false once `cidr` can
put millions of rows a day in here — so it joins the index justification above as something to
re-derive in the SAME commit as the first inexact IP type, not afterwards.

⛔ **`ON DELETE RESTRICT` ON `indicator_id` IS DELIBERATE, AND IT OWES AN APP-LEVEL REFUSAL.**
CASCADE would destroy the evidence an indicator found the moment somebody tidies the watchlist —
`configRetention`'s rule that "retention deleted the only copy" is strictly worse than a large
database. But CLAUDE.md records that a bare RESTRICT surfaces as a raw FK error naming an internal
table, so the delete path must refuse BY NAME and offer `is_enabled = false` instead, the same shape
as `scopesEmptiedByDeviceDeletion()`. Phase 1 ships no delete path, so that guard is owed by
whoever writes the first one.

⛔ **`hit_date` IS THE SERVER'S LOCAL DAY, DERIVED VIA THE SHARED `isoDay()` FROM
`lib/engines/complianceTrend.js` — never `toISOString()`, and never a third implementation.** This
is the bug `complianceTrend.js` shipped and v2.228.2 fixed, and CLAUDE.md requires a third reader of
a DATE column to reuse one of the two existing local-day functions rather than write another. The
reason it must be LOCAL is that every other DATE in this database is: the nightly jobs write
`CURRENT_DATE`, which PostgreSQL evaluates in the server's own zone, and `node-cron` fires them in
that same zone. On the reference deployment (UTC+7) a UTC-derived key misfiles every hit between
local 00:00 and 07:00 — **7 hours out of every 24** — onto the previous day, where it silently
disagrees with `fleet_dashboard_snapshots.snapshot_date` and with the hit's own `first_seen_at`.

⛔ **AND THE PARTITION CLAIM EITHER SIDE OF THIS WAS WRONG IN BOTH DIRECTIONS — MEASURED ON
PRODUCTION 2026-11-30 AND NOW SETTLED.** The proposal and `schema.sql` justified the local day by
saying the partitions are "bounded at local midnight (+07)"; a review of `eventStore.js` then
corrected that to "partitioned per **UTC** day" on the strength of `partitionNameFor()` being
`getUTCFullYear/Month/Date`. **Both halves were half right, and the catalog settles it:**

```
SHOW TimeZone;                                    -> Asia/Bangkok
pg_get_expr(relpartbound) on syslog_events_20261130
  -> FOR VALUES FROM ('2026-11-30 00:00:00+07') TO ('2026-12-01 00:00:00+07')
```

— the partition **NAME** is built from UTC date parts, and the partition **BOUND** is
**local midnight (+07)**. `buildPartitionSql` emits a **zone-less** literal
(`FOR VALUES FROM ('2026-11-30')`), which PostgreSQL resolves in the session's `TimeZone`, and this
server's is `Asia/Bangkok`. So the name says one day and the range covers another, offset by 7
hours.

⛔ **THE CONSEQUENCE FOR `hit_date` IS THE OPPOSITE OF WHAT THE CORRECTION SAID**: a local
`hit_date` AGREES with the partition bounds rather than disagreeing with them by 7 hours. It is
still chosen for the `CURRENT_DATE` reason above — that reason is independent of the partitions and
cannot expire — but nothing here is an argument for converting it to UTC, and doing so would
reintroduce v2.228.2 across this whole table.

⛔ **`lib.md`'s STATED SAFETY PROPERTY DOES NOT HOLD, AND THAT IS NOT THIS FEATURE'S BUG TO
FIX.** It says the partitions are "**UTC** so a boundary is the same instant everywhere and does not
move under DST". As deployed, the boundary is whatever the database's `TimeZone` makes it, so it is
NOT the same instant everywhere and WOULD move under DST in a zone that observes it. **Not a live
defect**: `ensurePartitions` keeps a rolling yesterday/today/tomorrow window around `now`, so the
partition an arriving event needs always exists, and the 7-hour skew is masked by that window rather
than being absent. Recorded as `roadmap.md` row 72 — the fix is one explicit zone in the DDL, and
choosing WHICH zone changes where every existing boundary falls, so it is its own decision and not a
drive-by.

⛔ **THE TIMESTAMPS ARE IDEMPOTENT AND `hit_count` IS NOT.** `first_seen_at`/`last_seen_at` are
merged with `LEAST`/`GREATEST`, so a spool replay cannot move them. `hit_count` is summed, so a
replay over-counts it by exactly as much as the replay duplicates rows in `syslog_events` itself,
which is already that table's documented behaviour ("storing evidence twice beats losing it once").
Read the timestamps as exact and the count as approximate IN THAT ONE DIRECTION; no consumer may
present it as a precise number of requests.

⛔ **The upsert sets the non-grouping fields with `COALESCE(EXCLUDED.x, indicator_hits.x)`, never a
bare `EXCLUDED.x`** — the `vpn_sessions` rule: a field one event omits must not erase one an earlier
event reported.

⛔ **THE INEXACT TYPES ADD NO CARDINALITY RISK AT THE SHIPPED SCOPE, WHICH IS WHY NOTHING BOUNDS
THEM.** Under `domain`/`ip` alone, `observed_value` always equalled the indicator's
`value_normalised`, so one indicator on one firewall produced at most one row per day. A type that
matches a SET looks like the end of that property — but the whole HOSTNAME axis, every suffix and
prefix indicator against every hostname event on the fleet, measures **~27,000 grains/day ≈ 4 MB/day**
(576 distinct hostnames/hour; `com` matches only 2.7% of hostname events). There is nothing there
worth bounding.

⛔ **A PER-DAY DISTINCT-VALUE CAP AND AN `indicator_hit_overflow` TABLE WERE DESIGNED, BUILT,
MEASURED AND REFUSED — AND THIS NOTE USED TO PRESCRIBE THEM.** It read "whose overflow is DISCLOSED
on a sentinel row", and was then briefly rewritten to describe the table that replaced the sentinel.
**Neither shipped.** `roadmap.md` row 73 holds the measurement; the three faults, each fatal on its
own:
- **The seed and the cap measured different units.** The seed was `count(*)` — ROWS — while the cap
  counted DISTINCT VALUES, and `indicator_hits_grain` also carries `src_ip` and `matched_field`, so
  the seed over-stated by the distinct-source multiplier, **measured at up to 12,856 per
  device-day**. Against the Phase 1 plant verified an hour earlier (`www.bing.com`: 84 rows, **ONE**
  distinct value, 84 sources) `count(*) = 84 > 50`, so it declared an EXACT-type indicator
  overflowing after ~54 seconds. ⛔ **The cap fired hardest on precisely the two types that have no
  cardinality risk at all.**
- **It protected the wrong axis by 201×** — it bounded that 4 MB/day hostname axis and left `cidr`
  on `dst_ip`, **~5.4M rows/day ≈ 816 MB/day**, unbounded.
- **`suppressed_distinct NOT NULL` was unfillable.** A count-based cap cannot tell a new suppressed
  value from a repeat, so the only available number double-counts — up to **43,200×/day** — i.e. a
  fabricated figure in the column whose entire job was honest disclosure.

⛔ **DO NOT RE-PROPOSE A CAP WITHOUT READING ROW 73 FIRST; measured-and-refused is a RESULT here**,
and this entry has now prescribed the same wrong mechanism twice. ⛔ **The sentinel-row ban stands on
its own terms** and is why a future cap may not take the cheap route: `observed_value` records what
was ACTUALLY seen, and a fabricated `'(overflow)'` is indistinguishable from a real observation to
every reader and every query — the same ban that keeps an `'unknown'` sentinel out of the rollups'
grouping keys.

⛔ **`cidr` IS DEFERRED TO PHASE 2b, AND A `/0`-ONLY REFUSAL IS THE WRONG SHAPE OF GUARD** —
`roadmap.md` row 75. The property degrades CONTINUOUSLY (`0.0.0.0/1` alone catches `10.x`, `100.64.x`
and `127.x`), so refusing one value is decorative; what it needs is a BUDGET keyed on
`matched_field`, not a floor, because `dst_ip` and `src_ip` differ by **100× within one indicator**.
Row 74 must be closed first.

⛔ **ZERO ROWS IS NOT PROOF OF ABSENCE, AND A READER QUERYING THESE TABLES DIRECTLY GETS NO
COVERAGE STATEMENT.** Measured 2026-11-27: only **7 of 17 firewalls** send hostname-bearing logs
with usable volume, and Palo Alto writes a URL row only for `block-url` and `alert` — **no
plain-allow row exists** — so a hostname watchlist sees blocked and alerted requests, not all web
traffic. ⛔ **The coverage axis is the MATCHED FIELD, not the indicator type**, and Phase 2 is what
makes that worth saying: `domain`, `domain_suffix` and `hostname_prefix` all read `url_hostname` and
inherit that 7-of-17 limit, while `ip` and `cidr` read `src_ip`/`dst_ip`, which every traffic row
carries, so they reach materially more of the fleet. ⛔ **State the two FIELDS' coverage separately
and never average them** into one reassuring number. Any future surface must render that in words.

⛔ **PRODUCTION HOLDS 0 INDICATORS AND 0 HITS (2026-11-30), THE ACCEPTANCE PLANTS HAVING BEEN
REMOVED — AN EMPTY TABLE IS THE EXPECTED STEADY STATE, NOT EVIDENCE OF A BROKEN MATCHER.** Because
nothing is written unless something matches, "no rows" and "not wired" are indistinguishable from
SQL alone. What tells them apart is the live plant recorded in `lib.md`, never the row count.

Both tables are granted `SELECT` to `claude_readonly` AND `nocvault_readonly` in
`lib/schema-grants.sql` — per-table, never a blanket grant. Neither holds a SECRET, so neither needs
the `device_credentials` exclusion treatment.

⛔ **BUT `indicator_hits` DOES CARRY PERSONAL DATA** — `src_user`, `src_ip` and the observed hostname
— **and it is granted on PRECEDENT, not on a judgement that the data is harmless**: `syslog_events`
is already granted to both roles and already carries exactly those three fields, so a hit row is a
derived SUBSET of what these roles can read today and introduces no new class of exposure.
⛔ **THE HTTP SURFACE IS A SEPARATE DECISION AND IS STRICTER — DONE AS SPECIFIED (v2.241.0).** This
paragraph used to say "when the Phase 3 read surface lands, gate it on `view_log_search`". It landed
and it is: `GET /api/indicators` and `GET /api/indicators/[id]`'s page are gated on
**`view_log_search`**, like `/logs`, which CLAUDE.md gates for precisely this data ("raw syslog
carries usernames, internal addresses and URLs") — and NEVER on the fact that a diagnostics role can
read the table. A readonly database role is reachable only by someone holding the credential; an API
route is reachable by every signed-in operator. Writes are `manage_devices`.
⛔ **AND THE CLASSIFICATION WAS WRITTEN IN THE SAME COMMIT, AS THIS PARAGRAPH REQUIRED**: all three
surfaces (`app/api/indicators/route.js`, `app/api/indicators/[id]/route.js`,
`app/(dashboard)/indicators/page.js`) are **`blocked`** in `lib/deviceScopeCoverage.js`, which is the
default-deny answer rather than a TODO, and `AWARE_FLOOR` is untouched at 6. ⛔ Making them `aware`
is a genuine design question and not one `WHERE` clause: a hit whose `device_id` is NULL may have
come from a firewall outside the account's scope, so a scoped account may not be shown unattributed
hits either.

### config_backups
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
config_raw        TEXT                                      -- REDACTED (copied verbatim from device_configs)
label             TEXT NOT NULL DEFAULT 'auto'              -- 'auto' | 'manual' | 'pre-change'
backed_up_at      TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_config_backups_device_id`. 'auto' backups only written when a diff is detected.
**Retention (added 2026-08-25)**: same daily `[config-retention]` job but its OWN, much longer
window — `CONFIG_BACKUP_RETENTION_DAYS` (default 365) — because a row here is only written when a
diff was actually detected, so each is a distinct moment of real change at ~1.5% of
`device_configs`' volume. ⛔ Only `label='auto'` rows are ever deleted; `'manual'`/`'pre-change'`
(operator-created) are kept forever, as is the newest row per device and the 5 most recent per
device (`MIN_KEEP_BACKUPS`).
**Redacted → not restore-to-device capable, diff/audit/reference only.**

---

## Firewall rules / rule-hygiene analysis

### firewall_rules
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
rule_name         TEXT
rule_id_vendor    TEXT                                      -- vendor-native id, nullable, stable across recollects (unlike id)
sequence_number   INTEGER
enabled           BOOLEAN NOT NULL DEFAULT true
action            TEXT                                       -- 'allow'|'deny'|'drop'|'reject' (comment; code also treats 'block' as deny-family)
src_zones         JSONB
dst_zones         JSONB
src_addresses     JSONB
dst_addresses     JSONB
services          JSONB
applications      JSONB
schedule          TEXT
expiry_date       TIMESTAMPTZ
log_enabled       BOOLEAN NOT NULL DEFAULT true
nat_enabled       BOOLEAN NOT NULL DEFAULT false
comment           TEXT
tags              JSONB
hit_count         BIGINT                                     -- TRI-STATE since 2026-08-25: a real count / 0 = device genuinely reported zero / NULL = NOT MEASURED. Was NOT NULL DEFAULT 0, which made every vendor+transport that cannot read hit counts assert "zero hits" and made ruleAnalysis fabricate `unused` findings. Render NULL as "--", never coerce to 0. Sort with NULLS LAST.
last_hit_at       TIMESTAMPTZ                                -- NEVER populated by any adapter (dead column, ruleAnalysis.js's `unused` check simplified past it 2026-07-19)
bytes_transferred BIGINT NOT NULL DEFAULT 0
collected_at      TIMESTAMPTZ NOT NULL DEFAULT now()
raw_rule          JSONB
vdom              TEXT                                       -- NULL except Fortinet (added 2026-07-30, both transports). See ruleAnalysis.js's isStrictlyEarlier().
```
Indexes: `idx_firewall_rules_device_id`, `idx_firewall_rules_device_seq(device_id, sequence_number)`.
**FULLY DELETE+reinserted on every collect (every 24h by default)** — every downstream table keying
on `firewall_rules.id` inherits this churn (see rule_analysis_results/object_analysis_results below).

### zone_classifications
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
zone_name         TEXT NOT NULL                             -- normalized (lowercase, trimmed) by the writer
role              TEXT NOT NULL                              -- 'internal' | 'external' | 'dmz'
created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
UNIQUE (device_id, zone_name)
```
Indexes: `idx_zone_classifications_device_id` — **created only in `migrate.js`, deliberately NOT in
schema.sql** (a bare CREATE INDEX there broke every upgrading server 2026-07-22 by running before an
upgrading table had `device_id` — see Known schema debt). Operator-supplied only, never auto-inferred;
"no row" = unclassified, never assumed. **PER-DEVICE as of 2026-07-22** — was global (`zone_name TEXT
UNIQUE`, no device_id) for a few hours the same day it first shipped, rebuilt after being reported
unusable (real zone names are per-device VPN/tunnel identifiers, not shared role names).

### network_objects
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
object_type       TEXT NOT NULL                             -- 'address' | 'address_group' | 'service' | 'service_group'
name              TEXT NOT NULL
value             TEXT                                        -- leaf objects only (CIDR/range/fqdn/proto:port); NULL for groups
members           JSONB                                       -- groups only: JSON array of member name strings; NULL for leaf
collected_at      TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_network_objects_device_id`, `idx_network_objects_type(object_type)`.
Optional per-adapter (`getObjects()`) — Sangfor deliberately unimplemented (returns empty catalog).
DELETE+reinsert per device per pull, same lifecycle as `firewall_rules`. No VDOM column (Fortinet:
same-named object across VDOMs collapses to whichever collected last — accepted, documented gap).

### device_interfaces
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
interface_name    TEXT NOT NULL
ip_address        TEXT                                        -- CIDR, e.g. "10.1.1.1/24" -- the interface's OWN address+mask
zone              TEXT
vdom              TEXT                                        -- NULL except Fortinet, same convention as firewall_rules.vdom
enabled           BOOLEAN NOT NULL DEFAULT true
collected_at      TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_device_interfaces_device_id`. Added 2026-08-02 for `lib/engines/topology.js`'s
multi-hop path simulation. Live-snapshot (DELETE+reinsert per pull), optional per-adapter
(`getInterfaces()`) — Phase 1: paloalto/fortinet only, SSH transport only.

### device_routes
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
destination_cidr  TEXT NOT NULL
next_hop_ip       TEXT                                        -- NULL means directly-connected/local -- topology.js's resolveRoute() treats this as "path ends here successfully", never collapse to a real IP
interface_name    TEXT
protocol          TEXT                                        -- 'connected' | 'static' | 'ospf' | 'bgp' | 'rip' | 'other'
metric            INTEGER
vdom              TEXT
collected_at      TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_device_routes_device_id`. Same lifecycle/scope as `device_interfaces`
(`getRoutingTable()`). Host (`/32`, PAN-OS flag `H`) routes are deliberately excluded by the Palo
Alto parser — a route to an interface's own address adds no path-decision value and would
wrongly out-rank real routes as the most-specific longest-prefix match.

### nat_rules
```
id                       UUID PK DEFAULT gen_random_uuid()
device_id                UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
sequence_number          INTEGER
enabled                  BOOLEAN NOT NULL DEFAULT true
nat_type                 TEXT NOT NULL                        -- 'source' | 'destination' | 'static'
original_src_addresses   JSONB
original_dst_addresses   JSONB
original_services        JSONB
translated_src_addresses JSONB
translated_dst_addresses JSONB
translated_services      JSONB
collected_at             TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_nat_rules_device_id`. `original_*`/`translated_*` columns use the EXACT SAME shape as
`firewall_rules.src_addresses` etc (JSONB array of literal IPs or object names) — deliberate, so
`lib/engines/objectResolver.js`'s `resolveAddressField()`/`matchesAddress()` work UNCHANGED against
these rows, zero new address-matching logic for NAT. `firewall_rules.nat_enabled` has ALWAYS been a
hardcoded schema default (`DEFAULT false`, never vendor-derived) until this table — real NAT data.
Optional per-adapter (`getNatRules()`) — implemented for both Palo Alto (separate ordered NAT
rulebase) and Fortinet (added 2026-08-02, derived from per-policy `nat enable` + VIP objects — see
`lib.md`'s `topology.js` entry for the SD-WAN-interface `natUnresolved` case).

---

### device_licenses
```
id           UUID PK DEFAULT gen_random_uuid()
device_id    UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
feature      TEXT NOT NULL                          -- 'Threat Prevention', 'Premium', 'Standard', ...
description  TEXT
serial       TEXT
issued_at    DATE
expires_at   DATE                                   -- see tri-state note below
expires_raw  TEXT                                   -- the vendor's own string, verbatim
expired      BOOLEAN                                -- the DEVICE's own verdict; NULL = not reported
authcode     TEXT
raw          JSONB
collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_device_licenses_device_id`, `idx_device_licenses_expires_at`. Added 2026-08-03.
Latest-snapshot (DELETE+reinsert per device, same lifecycle as `device_interfaces`), 1-to-many —
a real PA-440 reports ~11 entitlements including the SUPPORT contract ('Premium' = 24x7
advance-replacement, 'Standard' = 10x5), which is the fleet renewal-planning input.
⛔ **`expires_at` is TRI-STATE with `expires_raw`**: non-null date = real expiry; NULL +
`expires_raw='Never'` = genuinely perpetual; NULL + any other raw = the vendor string did not parse
and expiry is UNKNOWN. Never collapse the last two — `lib/engines/deviceHealth.js`'s
`licenseStatus()` depends on the distinction, and treating an unparsed expiry as "fine" is exactly
how a support contract lapses unnoticed. Optional per-adapter (`getLicenses()`), Palo Alto both
transports only.

### device_ha_status
```
id                        UUID PK DEFAULT gen_random_uuid()
device_id                 UUID NOT NULL UNIQUE — FK -> devices(id) ON DELETE CASCADE
enabled                   BOOLEAN NOT NULL
mode                      TEXT                     -- 'Active-Passive'
group_id                  TEXT
local_state               TEXT                     -- 'active' | 'passive' | vendor string
peer_state                TEXT
peer_mgmt_ip              TEXT                     -- bare IP, mask stripped
peer_serial               TEXT
peer_connection_status    TEXT                     -- 'up' | 'down' | ...
config_sync_state         TEXT                     -- 'synchronized' | ...
last_nonfunctional_reason TEXT                     -- fault reasons ONLY (see note)
version_compat_ok         BOOLEAN                  -- tri-state, see note
version_compat            JSONB                    -- per-component Match/Mismatch map
raw                       JSONB
collected_at              TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_device_ha_status_device_id`. Added 2026-08-03. **UNIQUE(device_id) — exactly one row
per device, written via UPSERT** (not DELETE+reinsert like its siblings). A standalone device gets
`enabled=false` stored, so "standalone" is a positively-collected fact rather than being
indistinguishable from "never collected" — the adapter returns `null` (and nothing is written) only
when the command could not run at all.
⛔ `version_compat_ok` is TRI-STATE: `true` = every component the device compared reported Match;
`false` = at least one Mismatch; `NULL` = the device reported no compatibility block at all. Never
default NULL to true.
⛔ `last_nonfunctional_reason` holds only GENUINE fault reasons (live: `'Link down'`). PAN-OS also
reports `Last suspended state reason: User requested` — a deliberate admin action on an otherwise
healthy pair — which the parser deliberately keeps OUT of this column (it goes to `raw`) so it can
never read as a fault. Live fleet: 6 of 11 Palo Altos are Active-Passive pairs.

### device_disk_usage
```
id           UUID PK DEFAULT gen_random_uuid()
device_id    UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
filesystem   TEXT NOT NULL                          -- '/dev/mmcblk0p8'
mounted_on   TEXT                                   -- '/opt/panlogs'
size_raw     TEXT                                   -- '22G' — the device's own human string
used_raw     TEXT
avail_raw    TEXT
use_percent  INTEGER                                -- 0-100, NULL when unparseable
collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_device_disk_usage_device_id`. Added 2026-08-03. Latest-snapshot, 1-to-many (7-9
filesystems per device). Sizes are deliberately NOT parsed to bytes: `df -h`'s rounded units would
make a byte figure falsely precise, while `use_percent` — which is what the UI bands on — is
already exact. Sourced from the management API/CLI (`show system disk-space`), NOT SNMP, so it
carries none of `snmp_metric_snapshots`' `lowConfidence` caveat.

### device_content_versions
```
id           UUID PK DEFAULT gen_random_uuid()
device_id    UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
component    TEXT NOT NULL   -- 'app'|'av'|'threat'|'wildfire'|'url_filtering'|'device_dictionary'
version      TEXT
released_at  TIMESTAMPTZ     -- NULL when the device reports none/unparseable
raw          JSONB
collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_device_content_versions_device_id`. Added 2026-08-03. **No extra device command is
issued** — these come from the `show system info` response `getVersion()` already fetches, via
`getVersion()`'s new `contentVersions` return field. Previously these landed only as opaque keys
inside `device_configs.config_parsed.system_info` and were never queryable. `url_filtering` has a
version but no release-date field on PAN-OS; its `released_at` stays NULL rather than being
inferred from the date-looking version string.

---

## **Rule-analysis / finding tables**

### rule_analysis_results
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
rule_id           UUID NOT NULL — FK -> firewall_rules(id) ON DELETE CASCADE
finding_type      TEXT NOT NULL   -- 'unused'|'shadow'|'redundant'|'correlation'|'generalization'|'any_any'|
                                   -- 'risky_service'|'reorder_candidate'|'expiring_soon'|'log_disabled'|
                                   -- 'overly_permissive'|'external_exposure'  (12 types)
severity          TEXT NOT NULL DEFAULT 'info'               -- 'critical'|'high'|'medium'|'info'
detail            TEXT
affected_rule_ids JSONB NOT NULL DEFAULT '[]'::jsonb          -- NOT a real FK array (Postgres has none) — names OTHER rule ids
remediation       TEXT
analyzed_at       TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_rar_device_id`, `idx_rar_finding_type`, `idx_rar_severity`.
DELETE+reinsert per device per analysis run (inside a transaction, `pg_advisory_xact_lock` guarded
against concurrent runs for the same device). `rule_id` cascades from `firewall_rules`, which itself
rewrites every 24h — analysis always reruns immediately after, so this stays consistent.

### finding_acknowledgements
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
rule_id_vendor    TEXT NOT NULL                              -- NOT firewall_rules.id — see below
finding_type      TEXT NOT NULL
status            TEXT NOT NULL DEFAULT 'new'                -- 'new'|'acknowledged'|'dismissed'|'actioned'
note              TEXT
updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
UNIQUE (device_id, rule_id_vendor, finding_type)
```
Indexes: `idx_fa_device_id`.
**Deliberately keyed on `rule_id_vendor` (vendor-native id), NOT `firewall_rules.id`/
`rule_analysis_results.id`** — both are fully DELETE+reinserted every pull/run, so a UUID FK would
silently lose every ack on the next scheduled collect. Rows with NULL `rule_id_vendor` (degraded/
unparseable rules on some adapters) simply have no ack UI — Postgres treats multiple NULLs as distinct
under UNIQUE, so this can't be relied on anyway.

### object_analysis_results
```
id                  UUID PK DEFAULT gen_random_uuid()
device_id           UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
object_id           UUID NOT NULL — FK -> network_objects(id) ON DELETE CASCADE
finding_type        TEXT NOT NULL                            -- 'unused' | 'duplicate'
detail              TEXT
related_object_ids  JSONB NOT NULL DEFAULT '[]'::jsonb         -- 'duplicate': other object id(s) sharing the same value; not a real FK array
analyzed_at         TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_oar_device_id`, `idx_oar_finding_type`. Mirrors `rule_analysis_results`' lifecycle exactly.

### audit_findings (compliance — Phase 7)
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
check_id          UUID NOT NULL — FK -> audit_checks(id) ON DELETE CASCADE
status            TEXT NOT NULL                              -- 'pass' | 'fail' | 'warning' | 'na'
detail            TEXT
matched_rule_ids  UUID[]                                       -- ALTER'd in 2026-07-18 (see Known schema debt); rule_scan checks only, NULL otherwise; not FK-on-array-element
detected_at       TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_audit_findings_device_id`, `idx_audit_findings_check_id`, `idx_audit_findings_status`.
DELETE+reinsert per device per compliance run (scheduled after config pull, or on-demand). Unlike
`rule_analysis_results.rule_id`, `check_id` FK is safe as a stable UUID — `audit_checks` is curated
library data, not rewritten per pull.

### audit_checks (compliance check library — curated, not per-device)
```
id                     UUID PK DEFAULT gen_random_uuid()
check_id               TEXT NOT NULL UNIQUE                   -- stable slug e.g. 'fortinet-ssl-vpn-not-internet-exposed'
name                   TEXT NOT NULL
description            TEXT
standards              TEXT[] NOT NULL                         -- subset of 'PCI_DSS'|'ISO_27001'|'CIS_V8'|'NIST'|'SANS'|'CUSTOM'
vendor                 TEXT                                     -- NULL = all vendors
severity               TEXT NOT NULL DEFAULT 'medium'          -- 'critical'|'high'|'medium'|'low'|'info'
predicate_config       JSONB NOT NULL                           -- {predicate_type, ...}; predicate_type='rule_scan' is evaluated by configAuditor.js directly against rule_analysis_results, not applicability.js
remediation_guidance   TEXT
created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
updated_at             TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_audit_checks_vendor`, `idx_audit_checks_standards` (GIN on `standards`).
Seeded via `lib/auditChecksSeed.js`'s `seedAuditChecks()`, called UNGUARDED from `migrate.js` `main()`
(a seed failure fails the whole migrate run loudly — unlike every other best-effort migration below it).

---

## **CVE / advisory tables**

### advisories
```
id                       UUID PK DEFAULT gen_random_uuid()
cve_id                   TEXT NOT NULL UNIQUE
vendor                   TEXT NOT NULL                        -- ownership guard: cross-vendor cve_id collisions keep whichever vendor ingested first
title                    TEXT
description              TEXT
cvss_score               NUMERIC(3,1)
cvss_vector              TEXT
kev_listed               BOOLEAN NOT NULL DEFAULT false
kev_date                 TIMESTAMPTZ
published_at             TIMESTAMPTZ
affected_version_ranges  JSONB NOT NULL DEFAULT '[]'::jsonb     -- vendor-owned column, CASE-guarded on upsert
fixed_in_versions        JSONB NOT NULL DEFAULT '[]'::jsonb     -- vendor-owned column, CASE-guarded on upsert
advisory_url             TEXT
raw_data                 JSONB
cwe_ids                  TEXT[]                                 -- ALTER'd in (Dashboard Rebuild); CWE ids e.g. 'CWE-78'
vulnerability_category   TEXT                                    -- ALTER'd in; derived coarse category (RCE/PRIV_ESC/INFO_DISCLOSURE/DOS/Other)
created_at               TIMESTAMPTZ NOT NULL DEFAULT now()
updated_at               TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_advisories_vendor`, `idx_advisories_kev_listed`, `idx_advisories_cvss_score`,
`idx_advisories_published_at`, `idx_advisories_vulnerability_category`.
⚠️ Comment drift: no CHECK/comment on `vendor`, but note the 2026-07-19 fix made EVERY non-neutral
column (not just title/ranges) vendor-ownership-guarded via `CASE WHEN advisories.vendor = EXCLUDED.vendor`.

### advisory_conditions
```
id                     UUID PK DEFAULT gen_random_uuid()
advisory_id            UUID NOT NULL — FK -> advisories(id) ON DELETE CASCADE
vendor                 TEXT NOT NULL
condition_description  TEXT
predicate_type         TEXT       -- 'config_key_exists'|'config_value_equals'|'config_value_matches'|'feature_enabled'|'port_exposed'|'admin_access_from_zone'
predicate_config       JSONB
created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_advisory_conditions_advisory_id`. Curated data (admin UI CRUD), not code — no
`config_applies` tri-state row here for an advisory means `'unknown'`, never `'no'`.

### device_cve_assessments
```
id                    UUID PK DEFAULT gen_random_uuid()
device_id             UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
advisory_id           UUID NOT NULL — FK -> advisories(id) ON DELETE CASCADE
version_affected      BOOLEAN NOT NULL DEFAULT false
config_applies        VARCHAR(10) NOT NULL DEFAULT 'unknown'    -- 'yes'|'no'|'unknown'
kev_listed             BOOLEAN NOT NULL DEFAULT false
log_hit                BOOLEAN NOT NULL DEFAULT false
priority_band          VARCHAR(20) NOT NULL DEFAULT 'monitor'    -- 'patch_now'|'scheduled'|'monitor'
fixed_in                TEXT
is_fixed_recommended   BOOLEAN NOT NULL DEFAULT false
assessed_at            TIMESTAMPTZ NOT NULL DEFAULT now()
next_check_at          TIMESTAMPTZ
UNIQUE (device_id, advisory_id)
```
Indexes: `idx_dca_device_id`, `idx_dca_advisory_id`, `idx_dca_priority_band`.
UPSERT (`ON CONFLICT DO UPDATE`), not delete+reinsert — write phase wrapped in
`pg_advisory_xact_lock(hashtext(device_id))` to prevent concurrent-run staleness resurrecting a
patched CVE (3 independent call sites can race: Assess Now, scheduled sync, config-change re-match).
No ack column of its own — see `cve_assessment_acknowledgements` below.

### cve_assessment_acknowledgements
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
advisory_id       UUID NOT NULL — FK -> advisories(id) ON DELETE CASCADE
status            TEXT NOT NULL DEFAULT 'new'                  -- 'new'|'acknowledged'|'dismissed'|'actioned'
note              TEXT
updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
UNIQUE (device_id, advisory_id)
```
Indexes: `idx_caa_device_id`. Mirrors `finding_acknowledgements` but keyed on real FK pair (safe here
since `device_cve_assessments` UPSERTs on the identical `(device_id, advisory_id)` natural key rather
than delete+reinsert).

### vendor_recommended_releases
```
id                UUID PK DEFAULT gen_random_uuid()
vendor            TEXT NOT NULL
product_line      TEXT
version           TEXT NOT NULL
version_tuple     JSONB NOT NULL
is_recommended    BOOLEAN NOT NULL DEFAULT false
is_stable         BOOLEAN NOT NULL DEFAULT false
as_of_date        DATE
notes             TEXT
created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_vrr_vendor`. Manually-maintained curated table (no adapter/feed writes here).

---

## Fleet dashboard / trend / monitoring / audit-trail tables

### device_risk_history
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
score             INTEGER NOT NULL
band              TEXT NOT NULL                               -- 'low'|'medium'|'high'|'critical'
recorded_at       TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_drh_device_id`, `idx_drh_recorded_at`. Snapshotted from inside
`runAnalysisForDevice()` (covers both scheduled collect and manual "Run Analysis").

### fleet_dashboard_snapshots
`device_connectivity_history` — append-only fleet reachability log (added 2026-08-05, v2.54.0): device_id, reachable, latency_ms, source ('test'|'collect'|'metrics'), message, checked_at. ⛔ Replaces nothing — `devices.last_connectivity_ok` remains, but it is a SINGLE value overwritten in place and written only by the manual test button, so it carries no history. ⛔ No new device load: rows come only from work that already contacted the device. Retention via the daily [snapshot-retention] job (SNMP_VPN_RETENTION_DAYS). Readonly grants present. Written by `lib/engines/connectivityHistory.js`.
`fleet_dashboard_snapshots` gained headline columns in v2.53.0 (device_count, devices_online, rules_total, rules_enabled, patch_now_count, high_risk_count, security_score) — all NULLABLE with NO default, added via ALTER TABLE ... ADD COLUMN IF NOT EXISTS; a 0 default would render as a confident "0 devices yesterday" delta.
```
id                          UUID PK DEFAULT gen_random_uuid()
snapshot_date               DATE NOT NULL UNIQUE
cve_critical                INTEGER NOT NULL DEFAULT 0
cve_high                    INTEGER NOT NULL DEFAULT 0
cve_medium                  INTEGER NOT NULL DEFAULT 0
cve_low                     INTEGER NOT NULL DEFAULT 0
compliance_overall_score    INTEGER                             -- nullable; null = nothing measurable, never coerced to 0
compliance_by_standard      JSONB NOT NULL DEFAULT '{}'::jsonb    -- {STANDARD_KEY: scorePct|null}
recorded_at                 TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_fds_snapshot_date`. One row/calendar day, `ON CONFLICT (snapshot_date) DO UPDATE`
(idempotent same-day reruns). Populated by daily engine-worker cron job (`10 0 * * *`).

### vpn_session_snapshots
```
id                      UUID PK DEFAULT gen_random_uuid()
device_id               UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
active_session_count    INTEGER NOT NULL                        -- only successful polls insert a row
raw                     JSONB
sampled_at              TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_vss_device_id`, `idx_vss_sampled_at`. Daily `[snapshot-retention]` cron job (`30 0 * * *`,
`runSnapshotRetentionJob()` in `services/engine-worker.js`) deletes rows older than
`SNMP_VPN_RETENTION_DAYS` (default 180d).

### vpn_active_sessions
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
username          TEXT
tunnel_type       TEXT
source_ip         TEXT
assigned_ip       TEXT
login_time        TEXT        -- device's raw string, not parsed to timestamptz (per-vendor tz fragility)
duration_seconds  BIGINT
bytes_in          BIGINT
bytes_out         BIGINT
client            TEXT
gateway           TEXT
raw               JSONB
collected_at      TIMESTAMPTZ NOT NULL DEFAULT now()
```
Index: `idx_vas_device_id`. LIVE per-user snapshot (one row per connected VPN user), DELETE+reinsert per successful poll — NO history, no retention. Added 2026-07-31. The per-user detail the management-plane commands already return (Palo Alto `show global-protect-gateway current-user`, Fortinet `get vpn ssl monitor`, Cisco ASA `show vpn-sessiondb anyconnect`), NOT syslog. Written by `lib/engines/vpnSessions.js` `storeVpnSessions()` from `getVpnSessionSummary().sessions`. GRANT SELECT to both readonly roles (no secrets — session metadata).

### vpn_ipsec_tunnels
```
id           UUID PK DEFAULT gen_random_uuid()
device_id    UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
name         TEXT
peer         TEXT
status       TEXT        -- normalized 'up'/'down' where derivable, else raw
ike_version  TEXT        -- 'IKEv1'/'IKEv2'/null
bytes_in     BIGINT
bytes_out    BIGINT
raw          JSONB
collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
```
Index: `idx_vit_device_id`. LIVE IPSec site-to-site tunnel snapshot (DELETE+reinsert per successful poll, no history). Added 2026-07-31. From the NEW optional adapter method `getVpnTunnels()`: Palo Alto `show vpn ipsec-sa`, Fortinet `diagnose vpn tunnel list` / `/api/v2/monitor/vpn/ipsec`, Cisco ASA `show vpn-sessiondb l2l`. Written by `lib/engines/vpnTunnels.js` `storeVpnTunnels()`. GRANT SELECT to both readonly roles.

### snmp_metric_snapshots
```
id                UUID PK DEFAULT gen_random_uuid()
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
cpu_percent       NUMERIC(5,2)                                  -- nullable, unlike vpn's NOT NULL — partial polls keep what they got
memory_percent    NUMERIC(5,2)
session_count     INTEGER
uptime_seconds    BIGINT
raw               JSONB
sampled_at        TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_sms_device_id`, `idx_sms_sampled_at`. All six Tier-1 vendors implement `getSnmpMetrics`
(generic MIB-II/HOST-RESOURCES-MIB only, no vendor MIB) — see `.ai-codex/connectors.md`'s per-vendor
entries for confidence-level caveats. Same daily `[snapshot-retention]` cron job as
`vpn_session_snapshots` above (`30 0 * * *`), deletes rows older than `SNMP_VPN_RETENTION_DAYS`
(default 180d).

### activity_log
```
id                UUID PK DEFAULT gen_random_uuid()
actor             TEXT NOT NULL DEFAULT 'unknown'
action            TEXT NOT NULL
device_id         UUID — FK -> devices(id) ON DELETE CASCADE     -- nullable: not every action is device-scoped
detail            TEXT
occurred_at       TIMESTAMPTZ NOT NULL DEFAULT now()
```
Indexes: `idx_al_device_id`, `idx_al_occurred_at`. NOT a general app log — only HTTP-route-triggered
operator actions via `lib/activityLog.js`'s `logActivity()` (never throws).

### feed_sync_log
```
id                UUID PK DEFAULT gen_random_uuid()
feed_name         TEXT NOT NULL              -- comment says 'nvd'|'kev' ONLY — STALE, see CLAUDE.md contradictions below
status            TEXT NOT NULL              -- 'success'|'error'|'partial'
inserted          INTEGER NOT NULL DEFAULT 0
updated           INTEGER NOT NULL DEFAULT 0
errors            JSONB
duration_ms       INTEGER
started_at        TIMESTAMPTZ NOT NULL DEFAULT now()
finished_at       TIMESTAMPTZ
```
Indexes: `idx_feed_sync_log_feed_name`, `idx_feed_sync_log_started_at`.

### notification_channels  ⛔ EXCLUDED from readonly roles (no view either)
```
id                UUID PK DEFAULT gen_random_uuid()
name              TEXT NOT NULL UNIQUE
channel_type      TEXT NOT NULL                           -- 'slack_webhook' | 'teams_webhook' | 'email' | 'generic_webhook'
enabled           BOOLEAN NOT NULL DEFAULT true
alert_types       TEXT[] NOT NULL DEFAULT ARRAY['patch_now_cve','compliance_critical','config_diff']
config            JSONB NOT NULL DEFAULT '{}'::jsonb      -- non-secret target info (email host/port/from/to); {} for webhook types
encrypted_data    TEXT NOT NULL                            -- webhook URL, or SMTP password for email
iv                TEXT NOT NULL
last_success_at   TIMESTAMPTZ
last_error        TEXT
last_error_at     TIMESTAMPTZ
created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
```
Added 2026-08-01. Mirrors `credential_profiles` above (not device-scoped, same encrypted_data/iv
shape via `credStore.js`'s exported `encrypt`/`decrypt`). `alert_types` is a routing filter (array,
not a join table — same tradeoff `audit_checks.standards` makes). `last_success_at`/`last_error`/
`last_error_at` are populated by `lib/notificationChannels.js`'s `recordChannelSuccess`/
`recordChannelError` on every dispatch attempt (see `notification_dispatch_log` below) — a silently-
failing channel would defeat this feature's purpose, so failures are visible, not just logged.

### notification_dispatch_log
```
id                UUID PK DEFAULT gen_random_uuid()
alert_type        TEXT NOT NULL              -- 'patch_now_cve' | 'compliance_critical' | 'config_diff'
natural_key       TEXT NOT NULL              -- 'device_id:advisory_id' | 'device_id:check_id' | config_diffs.id
device_id         UUID NOT NULL — FK -> devices(id) ON DELETE CASCADE
dispatched_at     TIMESTAMPTZ NOT NULL DEFAULT now()
cleared_at        TIMESTAMPTZ                -- NULL = currently open + already notified; set = eligible to re-notify
```
Added 2026-08-01. Indexes: `idx_ndl_device_id`, `idx_ndl_alert_type_cleared`. `UNIQUE(alert_type,
natural_key)`. Dedup ledger for `lib/engines/notificationDispatch.js`'s poll job. `cleared_at` (rows
are never deleted) is the load-bearing design choice here: a plain one-time row would permanently
suppress a genuine re-occurrence (a compliance check failing, getting fixed, then failing again) —
see that file's own header comment for the full reconcile-then-claim algorithm. `natural_key`'s
shape differs per alert_type specifically because each source table has different churn semantics:
`device_cve_assessments` is upserted in place, `audit_findings` is fully DELETE+reinserted every
compliance run (`check_id` is the only stable identity across that churn), `config_diffs` is
append-only (its own `id` is already stable).

### compliance_report_log
```
id                UUID PK DEFAULT gen_random_uuid()
period            TEXT NOT NULL              -- 'YYYY-MM'
status            TEXT NOT NULL              -- 'success' | 'error'
recipient_count   INTEGER NOT NULL DEFAULT 0
error             TEXT
started_at        TIMESTAMPTZ NOT NULL DEFAULT now()
finished_at       TIMESTAMPTZ
```
Added 2026-08-02. Indexes: `idx_compliance_report_log_period` (plain), plus a **partial unique
index** `idx_compliance_report_log_period_success` on `(period) WHERE status='success'` — the
load-bearing constraint, not the plain index. Only one `'success'` row can ever exist per
calendar month, but unlimited `'error'` rows can accumulate — a transient SMTP failure must be
retryable within the same month, never a permanent block, but a real DB constraint is required
(not just an app-level check) because `runComplianceReportJob()` runs both on its monthly cron
tick AND once immediately at every `SecVault-Engine` startup, and the service restarts on every
deploy. Written by `lib/engines/complianceReport.js`'s `dispatchMonthlyReport()` — the single
shared code path both the scheduled job and `POST /api/compliance/report/generate` call, so
`status='success'` requires at least one `notification_channels` row to have actually received
the report (if every matching channel's send fails, this logs `'error'` with
`recipient_count=0` instead, specifically so the unique index doesn't block a same-month retry).

### report_schedules
```
id            UUID PK DEFAULT gen_random_uuid()
report_id     TEXT NOT NULL              -- lib/reports/catalogue.js entry id
params        JSONB NOT NULL DEFAULT '{}'
device_id     UUID REFERENCES devices(id) ON DELETE CASCADE   -- NULL = fleet scope
frequency     TEXT NOT NULL              -- 'daily' | 'weekly' | 'monthly'
hour          SMALLINT NOT NULL DEFAULT 6                     -- SERVER-LOCAL, 0-23
day_of_week   SMALLINT                   -- weekly only, 0=Sunday..6=Saturday
day_of_month  SMALLINT                   -- monthly only, 1-28
channel_id    UUID NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE
enabled       BOOLEAN NOT NULL DEFAULT TRUE
created_by    TEXT
created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
```
Added v2.225.0. Generalises `compliance_report_log`'s monthly job to EVERY report in
`lib/reports/catalogue.js`. ⛔ **The compliance job is deliberately left alone** — it has its own
log table, its own partial unique index and its own `compliance_report` alert type, all live on
deployed servers; rewriting it to route through here would risk a double-send or a silent stop on
the one report customers already receive, for no new capability.

⛔ **THERE IS NO `next_run_at` COLUMN, AND THAT IS THE CENTRAL DECISION.** A stored next-run
timestamp is a verdict about the future: it goes stale the moment the schedule is edited, the clock
shifts or a deploy restarts the engine mid-tick, and a scheduler trusting a stale one either
double-sends or silently stops. Due-ness is DERIVED at every tick from the schedule definition plus
the last SUCCESSFUL delivery period, both of which are facts. Same rule as segmentation's "no stored
verdict column" and read-time config drift.

⛔ **`report_id` IS A CATALOGUE ID, NOT AN FK**, because the catalogue is code. A schedule naming a
report that no longer exists is therefore possible, and resolves to a NAMED FAILURE in
`report_delivery_log` rather than a silent skip — a schedule that stops producing anything with
nothing saying why is indistinguishable from one that was never due.

⛔ **Delivery targets a named `notification_channels` row, never an address list on this table.**
SMTP config, secret storage and the readonly-grant exclusion all already live there. It must be an
EMAIL channel: Slack and webhook channels cannot carry a PDF attachment, so the route refuses one
rather than queueing a delivery that can never succeed — the same gate `NotificationsPanel.js`
already applies to `compliance_report`.

⛔ **`hour` IS SERVER-LOCAL**, matching every fixed-HH:MM cron job in `services/engine-worker.js`,
which CLAUDE.md records as running in the server's own zone rather than UTC. Storing this in UTC
beside jobs that are not would drift by the offset with nothing looking broken.

⛔ **`day_of_month` IS CAPPED AT 28 BY A CHECK, not 31**: a schedule set to the 30th would silently
never fire in February — a schedule that looks configured and is not. ⛔ And
`report_schedules_grain_chk` requires the grain field the frequency NEEDS and forbids the one that
is meaningless for it, **in the database rather than only the route**, because a weekly schedule
with a NULL `day_of_week` has no defined firing day: it would either never fire or fire every day,
and which one depends on how the resolver happens to be written. Indexes:
`idx_report_schedules_enabled` on `(enabled, frequency)`, plus `channel_id` and `device_id`.

### report_delivery_log
```
id              UUID PK DEFAULT gen_random_uuid()
schedule_id     UUID NOT NULL REFERENCES report_schedules(id) ON DELETE CASCADE
period          TEXT NOT NULL    -- the FIRING SLOT, not a timestamp
status          TEXT NOT NULL    -- 'success' | 'error'
recipient_count INTEGER NOT NULL DEFAULT 0
byte_count      INTEGER
error           TEXT
started_at      TIMESTAMPTZ NOT NULL DEFAULT now()
finished_at     TIMESTAMPTZ
```
Added v2.225.0. ⛔ **The partial unique index `idx_report_delivery_log_slot_success` on
`(schedule_id, period) WHERE status='success'` is the double-send guarantee**, copied deliberately
from `idx_compliance_report_log_period_success` for the identical reason: the dispatch job runs on a
cron tick AND once at every engine startup, and `SecVault-Engine` restarts on every deploy, so a
deploy landing near a tick is a real double-send window without a hard constraint. Unlimited
`'error'` rows may accumulate so a transient SMTP failure is retried on the next tick rather than
permanently consuming that slot.

⛔ **`period` IS THE FIRING SLOT**: `'YYYY-MM-DD'` daily, `'YYYY-Www'` (ISO week) weekly,
`'YYYY-MM'` monthly. A timestamp would make every retry a new slot and the unique index would then
guarantee nothing.

### custom_reports
```
id          UUID PK DEFAULT gen_random_uuid()
name        TEXT NOT NULL     -- CHECK (btrim(name) <> '')
subtitle    TEXT
sections    TEXT[] NOT NULL   -- CHECK (cardinality(sections) >= 1)
created_by  TEXT              -- provenance only, NOT ownership
created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
```
Added v2.225.0. A named, saved SELECTION OF SECTIONS that already exist in shipped reports.
Unique index on `lower(btrim(name))`.

⛔ **`cardinality`, NOT `array_length`.** `array_length('{}', 1)` is **NULL**, and `NULL >= 1`
SATISFIES a CHECK — so an `array_length` guard would have admitted the empty selection it was
written to refuse. Proven live: the empty insert is now rejected by
`custom_reports_sections_chk`.

⛔ **`TEXT[]`, not `jsonb`.** The selection is ORDERED and homogeneous, and `jsonb` does not preserve
key order and cannot be compared with `JSON.stringify` (see the jsonb note in CLAUDE.md) — a
has-this-changed check against a jsonb column needs `lib/canonicalJson.js`. An array sidesteps all
of it.

⛔ **IT STORES SECTION IDS, NEVER RENDERED CONTENT AND NEVER SQL.** A stored document goes stale and
is then read as fact; a stored query is the query builder this feature explicitly refuses to be.

⛔ **NO `device_id` COLUMN, AND THAT IS A DELIBERATE OMISSION.** `ON DELETE SET NULL` would silently
widen a report from ONE firewall to the WHOLE FLEET the day that firewall is retired — the
`user_device_scopes`-emptying trap with a PDF on the end — and `CASCADE` would delete an operator's
definition as a side effect of retiring unrelated hardware.

⛔ **INSTALLATION-WIDE, NOT PER-USER**, so there is no `user_id`: it is a template for an audit
artefact that leaves the building, and two people holding different definitions under one name means
one title and two documents with no way for the cover page to say whose. Mutation is
`manage_settings`; reading and downloading stay `operate`.

---

## Known schema debt

- **`CREATE TABLE IF NOT EXISTS` is a no-op on an existing table — it never adds a column.** This
  codebase has been bitten by this repeatedly and now treats it as a standing discipline, not a
  one-time fix: every column added to an already-shipped table needs a companion
  `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` (schema.sql keeps both the CREATE TABLE body version AND
  the ALTER, for fresh installs vs. upgrades respectively). Confirmed past incidents still visible in
  the current schema.sql comments: `audit_findings.matched_rule_ids` (2026-07-18, crashed the
  per-device Compliance page on every already-deployed server), `device_versions.serial` (2026-07-19),
  `advisories.cwe_ids`/`vulnerability_category`, `config_diffs.acknowledged_note`,
  `devices.mgmt_port`/`snmp_enabled`/`snmp_host`/`snmp_port`. This is a live, ongoing risk for any
  future column addition, not fully-closed history.
- **A companion `CREATE INDEX`/constraint change for a column added to an EXISTING table must live in
  the JS migration, not schema.sql.** `zone_classifications` is the concrete incident: a bare
  `CREATE INDEX ... (device_id)` in schema.sql ran (via `runSchema()`) BEFORE `migrate.js`'s
  `migrateZoneClassificationsToPerDevice()` ever got a chance to add that column to an
  already-deployed table — aborted the ENTIRE `runSchema()` call (not just this one table) on every
  server that had installed the table's original global shape. Fixed by moving the index creation into
  the JS migration itself, sequenced after the `ALTER TABLE ADD COLUMN`. `zone_classifications` also
  carries a second, narrower incident: an earlier revision of the same migration function checked for
  the wrong auto-generated UNIQUE-constraint name (`zone_classifications_device_zone_key` instead of
  Postgres's real default, `zone_classifications_device_id_zone_name_key`), leaving a redundant,
  wrongly-named duplicate constraint on any server that installed during roughly a 23-minute window —
  `migrate.js` now `DROP CONSTRAINT IF EXISTS`s both names defensively.
- **`zone_classifications` global → per-device migration history.** Shipped global (`zone_name TEXT
  UNIQUE`) first, found unusable within hours (real fleet zone names are per-device VPN/tunnel
  identifiers, not shared role names — a flat fleet-wide list mixed every device's zones with no way
  to tell which firewall each belonged to), rebuilt per-device the same day. Any pre-existing
  global-scoped row is unconditionally discarded (`device_id IS NULL` rows deleted) rather than
  migrated — there's no way to attribute a legacy zone_name row to a specific device, and every row on
  the one deployment checked was still "Unclassified" at the time.
- **`firewall_rules.vdom` fixed 2026-07-30; `network_objects` still has the identical gap, not
  fixed.** `ruleAnalysis.js`'s shadow/redundant/correlation/generalization/reorder_candidate analysis
  now partitions by `(device_id, vdom)` via `isStrictlyEarlier()`, closing the false-positive-
  across-Fortinet-VDOMs bug. `network_objects` has no `vdom` column and no equivalent engine fix — a
  same-named object collected from two different VDOMs on the same device still silently collapses
  to whichever was inserted last. Real, separate, still-open debt — fixing it needs both a schema
  change AND fixing whatever downstream name-based object resolution (`objectUsage.js`,
  `reachabilityMatrix.js`) currently assumes one name = one object per device.
- **`finding_acknowledgements` is keyed on `(device_id, rule_id_vendor, finding_type)`, a natural key,
  not a UUID FK to `firewall_rules.id`/`rule_analysis_results.id`.** Deliberate: both parent tables are
  fully DELETE+reinserted on every pull/run (`firewall_rules` every 24h collect, `rule_analysis_results`
  every analysis run) — a UUID FK would silently orphan/lose every acknowledgement on the very next
  scheduled collect. Rows with `rule_id_vendor IS NULL` (a handful of degraded/unparseable rule shapes
  across adapters) simply can't be acknowledged — the UI omits the control rather than accept an
  ambiguous NULL-keyed row (Postgres UNIQUE treats multiple NULLs as distinct, so it wouldn't even
  enforce uniqueness there anyway).
- **`credential_profiles` has no FK to `devices`/`device_credentials`, by design.** Applying a profile
  COPIES its decrypted plaintext into the target device's own `device_credentials` row at that moment —
  a one-time stamp, not a live reference. Renaming/rotating/deleting a profile afterward never touches
  any device that already used it. Worth knowing before assuming a rename would cascade anywhere — it
  won't, on purpose.
- **Several JSONB "id array" columns are not real foreign keys** (Postgres has no FK-on-array-element):
  `rule_analysis_results.affected_rule_ids`, `object_analysis_results.related_object_ids`,
  `audit_findings.matched_rule_ids`. Safe in practice only because every table these reference into is
  itself fully DELETE+reinserted on the same cadence, so a stale id just resolves to zero rows on the
  next JOIN rather than a dangling/broken reference — this safety property would NOT hold if any of
  these referenced tables' rewrite lifecycle ever changed to incremental upsert.
- **No enum/CHECK constraints anywhere on the many text "enum-like" columns** (`devices.vendor`,
  `mgmt_method`, `asset_criticality`; `users.role`; `firewall_rules.action`;
  `rule_analysis_results.finding_type`/`severity`; `audit_findings.status`;
  `finding_acknowledgements.status`; `device_cve_assessments.config_applies`/`priority_band`;
  `credential_profiles`/`device_credentials.credential_type`, etc.) — every one is validated in
  application code only, by deliberate, stated convention. A hand-edited or buggy-migration row can
  silently carry an unrecognized value with the DB raising nothing.
- **SERIAL vs UUID was never a SecVault problem** — every table uses `UUID DEFAULT gen_random_uuid()`
  PKs from the start (the one exception, `settings.key TEXT PK`, is a deliberate key-value design, not
  an oversight). CLAUDE.md references this as a NetVault schema-debt issue this codebase intentionally
  avoided repeating — not itself current SecVault debt, included here only for context since it's the
  kind of thing this file's own history flags prominently.
- **`devices.mgmt_method` comment lists `'file'` as a valid value** alongside `'api'|'ssh'|'smc'`, but
  no vendor/adapter dispatch table anywhere in CLAUDE.md's "Supported Vendors" section references a
  `'file'` method — likely vestigial from an early design, not confirmed dead code but worth a second
  look before assuming it's reachable.

## Privilege notes

Applied by `lib/schema-grants.sql`, run separately under the `postgres` superuser (never by
`secvault_user`/`migrate.js` — `CREATE ROLE` needs `CREATEROLE`/superuser, which `secvault_user`
lacks). Two roles: `claude_readonly`, `nocvault_readonly` — always granted identically, in lockstep.

**Excluded entirely — no `GRANT SELECT`, no readonly view either:**
- `device_credentials` — the original, foundational exclusion (encrypted SSH/API/SMC/SNMP secrets).
- `credential_profiles` — same encrypted `encrypted_data`/`iv` shape as `device_credentials`; the one
  non-secret column (`username`) isn't judged worth carving a view out for.

**Base table REVOKE'd + a readonly VIEW granted instead** (secret-bearing column(s) excluded from the
view; `REVOKE` issued explicitly every run, not just an omitted `GRANT`, since this file re-applies on
every update and only `REVOKE` undoes a privilege a previous run already granted on a live DB):
- `settings` → `settings_readonly` view (`SELECT key, value, updated_at ... WHERE key <> 'admin_password_hash'`)
- `users` → `users_readonly` view (`SELECT id, username, role, created_at, updated_at` — omits `password_hash`)

**Directly `GRANT SELECT`'d on the base table** (24 tables — everything else): `devices`,
`device_versions`, `device_configs`, `firewall_rules`, `network_objects`, `zone_classifications`,
`object_analysis_results`, `advisories`, `advisory_conditions`, `device_cve_assessments`,
`vendor_recommended_releases`, `feed_sync_log`, `config_diffs`, `config_backups`,
`rule_analysis_results`, `finding_acknowledgements`, `cve_assessment_acknowledgements`,
`audit_checks`, `audit_findings`, `device_risk_history`, `fleet_dashboard_snapshots`, `activity_log`,
`vpn_session_snapshots`, `snmp_metric_snapshots`.

Note: `device_configs`/`config_backups` carry full config text/trees and ARE granted — safe only
because every adapter redacts secrets before storage (see CLAUDE.md's "Stored configs are REDACTED"
section) — this grant would be a real secret leak if any adapter's redaction pass regressed.
`config_diffs` similarly relies on its own separate value-level `SECRET_PATH_PATTERN` redaction pass.

Every new table added to `schema.sql` needs its own `GRANT SELECT` line added here — both
`Install-SecVault.ps1` and `Update-SecVault.ps1` re-apply this file unconditionally on every run
(idempotent, best-effort — a failure here logs a warning and never fails the install/update, since
these roles are diagnostic-only).

### saved_views (v2.88.0, UI redesign Phase 3)

Named filter/column/sort states per user per table. `user_id` -> `users(id)`, `scope` is the table
(`devices`, `rules`, ...) as free TEXT so a new page needs no migration, `name`, `query`, `shared`,
`is_default`.

⛔ `query` stores the URL QUERY STRING verbatim, not a parsed filter structure. Every table in this
app already encodes filter/sort/page state in the URL, so the query string IS the state. A parsed
shape would need a migration every time a page adds a filter, and until someone remembered, a saved
view would silently restore a DIFFERENT row set than the one saved — on a security product that is
how a critical finding stops being on screen.

⛔ `uq_saved_views_one_default` is a PARTIAL unique index (`WHERE is_default`), so one default per
user per scope is a DATABASE guarantee. Setting a new default must CLEAR the old one first, in the
same transaction — the other order fails the insert rather than moving the default. Same shape and
same rule as `device_configs.is_baseline`.

⛔ Only reachable for LOCAL accounts. The LDAP provider returns a bare username and creates no
`users` row, so an LDAP session has no UUID to own a view; the API reports `canSave:false` instead
of failing. A shadow `users` row on first LDAP bind is the fix and belongs with the unresolved LDAP
group-to-role mapping.

### syslog_threat_hourly (v2.89.0)

Hourly threat aggregates feeding every widget on the dashboard Security tab. Grain:
(bucket_hour, device_id, src_ip, dst_ip, threat_name, threat_severity, src_country, log_subtype)
with event_count / first_seen_at / last_seen_at.

⛔ WHY, given rollup_src deliberately excludes threat columns. That exclusion was right about the
HOUR and wrong about the DAY: one hour of threat events is 59,129 rows and reads in 256 ms through
the partial index, but the Security tab asks for 24 HOURS across SIX widgets — ~1.4M rows scanned
six times per page load, and the tab was visibly slow.

⛔ Populated by its OWN pass reading syslog_events directly, NOT from rollup_src. Adding
threat_name/threat_severity to that temp table copies two extra columns for ALL ~10M rows in the
window to serve the 1.3% that are threats. This is the ONE documented exception to the one-scan
rule, and both rollup tests assert it stays the only one.

⛔ dst_ip is IN THE GRAIN and that is what makes the rollup usable. Top Attackers reports distinct
TARGETS per source, and a per-hour COUNT(DISTINCT) is not additive — summing 24 of them
over-counts. With dst_ip as a grouping key, count(DISTINCT dst_ip) over any span is exact. Cost:
5,058 rows/hour with dst_ip vs 1,555 without. Verified numerically identical to the raw query for
attackers, severity, threats and per-device before deploy.

⛔ Scope is Palo Alto threat events PLUS Fortinet webfilter BLOCKS (v2.90.1). The two vendors use
different words for the same thing: PAN files every detection under log_class=threat (including
URL filtering, ~49k/hour); FortiOS has no such class and files its equivalents under log_class=utm.
Filtering on threat alone counted one vendor's URL blocks and not the other's, so every Fortinet
device read as a dash while actively blocking traffic — INCONSISTENT rather than merely incomplete.

⛔ ONLY webfilter blocks are added, and the exclusions matter as much. Measured over 24h, FortiOS utm
also carries 92,102 virus/analytics rows ("File submitted to Sandbox" — no verdict), ~35,000
informational ssl-anomaly rows, and app-ctrl/ftgd_allow rows for traffic explicitly ALLOWED.
Counting those would have added ~135k non-events per day and made the fleet look under attack. The
rule is parity: a BLOCK by a security profile counts, for both vendors, nothing else does.

⛔ ZERO eventtype=infected rows and no ips subtype exist in 24h, so this fleet has no FortiGate virus
or IPS detections at all — either genuinely none or those log types are not enabled. A coverage fact
about the devices, not something the query can fix.

⛔ The predicate leads with log_class IN (threat, utm) so the PARTIAL index stays usable, and that is a
oversight. getTopThreats() filters on threat_name only, so the wider
`OR threat_name IS NOT NULL` looks safer — but it makes the PARTIAL index
`(log_class, received_at DESC) WHERE log_class <> 'traffic'` unusable. Measured over a 6h slice:
narrow = 334k cost, Index Scan; widened = 630k cost, Bitmap Heap Scan. Verified on the live fleet
that every threat_name sits under `log_class = 'threat'`, so the narrow predicate loses nothing
today. Re-measure before assuming that holds for a new vendor.

⛔ An earlier version of this note claimed the wider scope was implemented. It was not — the
documentation described an intention the code never carried. Corrected 2026-09-09.

log_subtype adds ZERO extra grain rows and is carried free — though it was missing from the
INSERT column list on first ship, so it stored NULL until v2.89.2.

### devices.last_cve_assessed_at (v2.91.0)

Stamped by `versionMatcher.js` inside the per-device transaction, AFTER prioritisation and
immediately before COMMIT. It records that a CVE match RAN, which is the one thing the output
could never express: `matchDeviceToAdvisories()` writes rows only for advisories that still
apply and the reconciliation DELETE removes the rest, so a genuinely clean device ends with zero
rows and no `assessed_at` anywhere — indistinguishable from a device nobody ever assessed.

⛔ Persist the RUN, not its output. Stamping on entry would record "assessed" for a run that then
threw; the stamp is inside the transaction so a ROLLBACK discards it with the writes it claims.

⛔ NOT backfilled from `MAX(assessed_at)`. That timestamp exists only for devices that HAVE rows —
precisely the ones that were never ambiguous — so a backfill would leave the real case untouched
while making the column look populated.

⛔ A device the matcher skips (`no version row - skipped`) never enters the transaction and keeps
a NULL stamp. That is the point.

### device_configs write-time dedupe (v2.92.0)

New columns: `first_collected_at`, `observation_count`, `content_hash`. An unchanged pull now
UPDATEs the surviving row instead of inserting, so **a ROW is a distinct CONFIGURATION, not a
COLLECTION**.

⛔ The dedupe key is `isEmptyDiff(diffConfigs(prev, incoming, vendor))` — SecVault’s own
definition of "nothing changed" — NOT the content hash. Measured: byte-identical catches 2.8% of
consecutive pairs, the semantic key catches 93.3%. The hash fails in OPPOSITE directions per
vendor (Fortinet: volatile `config_raw`, stable `config_parsed`; Palo Alto: the reverse), so no
single hash column could have worked. `content_hash` is kept as an auditable fingerprint.

⛔ `collected_at` KEEPS ITS MEANING — "the most recent moment this configuration was observed" —
and is refreshed on a deduped pull. Freezing it and putting last-seen in a new column would have
made a live device render as "last collected 60 days ago" across the whole app: the evidence of
collection destroyed in a different way. `first_collected_at` + `observation_count` say what N
duplicate rows never said out loud: observed from T_first to T_last, N times.

⛔ `device_versions` still gets one row per pull, so the per-pull collection audit trail keeps
full granularity regardless of dedupe.

⛔ Change detection is unaffected BY CONSTRUCTION: the dedupe condition IS
`detectAndStoreDiff`’s no-change condition. Every failure direction falls toward STORING — a diff
that throws inserts, because an uncomputable comparison is not "no change".

⛔ Anything counting collections must use `SUM(observation_count)`, never `COUNT(*)`. Two call
sites used `COUNT(*) < 2` as "no predecessor to diff against" and would have reported a
well-collected device as a coverage gap.

### rule_change_requests + rule_change_request_items (v2.93.0, Tier 1 item 1)

The rule-cleanup loop. `rule_change_requests` is the campaign (`draft` -> `submitted` ->
`verified`|`partial`, or `abandoned`); `rule_change_request_items` is one row per proposed rule,
keyed `UNIQUE (request_id, rule_id_vendor)`.

⛔ **Items key on `rule_id_vendor`, never on `firewall_rules.id`.** That UUID is regenerated on
every pull — `collectAndStore` DELETEs and reinserts the whole ruleset — so a request keyed on it
could never be matched against a later ruleset, which is the entire point of the table. Same reason
`finding_acknowledgements` keys the same way.

⛔ **`hit_count_at_request` is a SNAPSHOT and is TRI-STATE.** It is written at request time and
never re-derived: the next pull may find hits, and the request must still show what it was
justified by, or the reason a change was asked for gets silently rewritten. NULL still means NOT
MEASURED — though `lib/engines/ruleChangeRequests.js` refuses to admit an unmeasured rule to a
request at all, so a NULL here should only ever appear on legacy or hand-inserted rows.

⛔ **`outcome` = `pending`|`removed`|`still_present`|`unverifiable`, and `unverifiable` is neither
a failure nor a `still_present`.** It means no rules pull has succeeded for this device since
`submitted_at`, so nothing can be concluded. Collapsing it into `still_present` would report
SecVault's own collection gap as the operator's inaction; collapsing it into `removed` would report
a collection outage as a completed cleanup. `verified_at` stays NULL for it — "we have not looked
yet" must not carry a timestamp that reads as "we looked at this time".

⛔ **No status means "the operator says it is done".** A request reaches `verified` only because a
re-collected ruleset no longer contains the rules. If a manual-completion path is ever added, the
feature has degraded into an export button and has lost the only thing it does that ManageEngine
Firewall Analyzer cannot.

#### Approval step and non-deletion request types (v2.225.0)

New on `rule_change_requests`: `approval_state` (`not_required`|`pending`|`approved`|`rejected`,
CHECK-constrained), `approved_by`, `approved_at`, `rejected_reason`, and `request_type`
(`rule_deletion`|`rule_modification`|`rule_addition`|`object_change`, CHECK-constrained). New on
`rule_change_request_items`: `requested_change` (TEXT, NULL on a deletion request, where the ask IS
the absence).

⛔ **APPROVAL GATES SUBMISSION AND CAN NEVER PRODUCE A `verified`.** This is the whole safety
property and it is the paragraph above restated at a new column: `verified` is MEASURED — a later
`firewall_rules` pull no longer contains the rules. An approval is a human saying "go ahead and make
this change"; it is not evidence the change was made. The moment an approval can advance a request
past `submitted`, this product loses the one claim its competition cannot make.

⛔ **`not_required` IS THE DEFAULT, AND THAT ASYMMETRY IS DELIBERATE.** Every request on every
deployed server was raised and submitted before an approval step existed, so defaulting to `pending`
would retroactively mark the entire existing history as awaiting an approval nobody can give, for
changes that already happened. Same call `ldap_role_mappings` makes between "no mappings configured"
and "no mapping matched": an absent value means the feature was never switched on, not that the
check failed. Requiring approval is an explicit per-request choice, never a silent upgrade.

⛔ **THE VERIFIER IS NOT GENERALISED BY `request_type`.** Deletion is verified by ABSENCE from the
re-collected ruleset — a complete, checkable claim. A modification or an addition is NOT verifiable
that way: the rule is present either way and the real question is whether its CONTENT matches what
was asked for. Those types therefore reach `submitted` and stop, carrying an explicit
`not_supported` verification state — which is a distinct fact from `unverifiable`. `unverifiable`
means "no successful pull since submission" (SecVault's collection gap); `not_supported` means "this
product cannot verify this KIND of change" (a capability gap). Collapsing them would report a
capability gap as a collection gap. ⛔ `.ai-codex/roadmap.md` explicitly REFUSES the obvious
shortcut of pointing the existing verifier at `config_diffs` to cover them.

⛔ **`approved_by` comes from the SESSION, never the request body** — the same rule
`compliance_exceptions.accepted_by` follows.

⛔ **`rejected_reason` is kept separate from both `note` and `abandon_reason`.** `note` is the
INSTRUCTION for whoever edits the firewall; `abandon_reason` is why the request was dropped; a
rejected request may well be re-raised with a better justification. Collapsing the three would lose
which of them actually happened.

### devices.last_rules_collected_at (v2.93.0)

Stamped by `collectAndStore` **only when `getRules()` returned successfully**. It exists because
`devices.last_collected_at` cannot answer the question verification turns on: that column is
stamped when ANY capability succeeded (version, config, interfaces...), so a device whose *rule*
pull has been failing for a week still looks freshly collected. Verification compares
`last_rules_collected_at > submitted_at` **strictly** — a pull in the same instant cannot have
observed the operator's change.

⛔ Never stamp it on a failed pull. `getRules()` throws rather than returning `[]` precisely so a
failed pull cannot be mistaken for an empty ruleset; stamping on failure would resurrect that bug
one level up, and in the direction that fabricates success.

⛔ **AND IT SHIPPED WITH NO BACKFILL, SO ON EVERY PRE-2026-09-09 INSTALL IT WAS NULL WHILE THE
RULES SAT IN THE TABLE (closed v2.244.30).** Being stamped only by a successful pull is the whole
point of the column AND the trap: a firewall whose rule collection is already broken never gets
that pull, so the NULL is permanent. Measured on production 2026-12-29 — the TSR firewalls' last
good rules pull was **2026-08-07, a month before the column existed**, with their complete
collected ruleset in `firewall_rules`. The cost was not cosmetic: `ruleConsolidationData.js`
reports `rulesCollected: false` from it (so the product says the ruleset was never collected while
displaying it) and verification can never conclude, because NULL fails the strictly-newer test for
ever.

⛔ **`lib/migrate.js`'s `backfillRulesCollectedAt` FILLS IT FROM `max(firewall_rules.collected_at)`,
WHICH IS EVIDENCE RATHER THAN AN ESTIMATE** — `collectAndStore` DELETEs and reinserts a device's
rules on every successful pull, so that timestamp IS the moment of the last successful pull,
recorded in another table. ⛔ **It can only ever fill a NULL, and `now()` is forbidden**: a
fabricated stamp newer than a request's `submitted_at` makes the verifier report every requested
rule as REMOVED with no pull having happened. An OLD stamp is the safe direction — it fails the
strictly-newer test, which is exactly what a device with no recent pull should do. Guard doubled
(join + `WHERE ... IS NULL`), one statement so no real pull can land in a read-then-write window,
and it writes neither `last_collected_at` nor `last_connectivity_ok`. Ledger-gated, revision 1.

⛔ **AND ON THE REFERENCE FLEET IT STAMPED ZERO, BECAUSE THE DEFECT SELF-RESOLVED HOURS BEFORE THE
FIX SHIPPED (measured post-deploy 2026-12-29).** The TSR firewalls recovered the same day, and a
successful pull is this column's only writer, so recovery filled in precisely the rows the backfill
was written for. Pre-deploy: **zero NULLs with rules behind them** — all 16 active firewalls stamped
2026-12-29, the one NULL (`StarUnion`) holding 0 rules and excluded by design. **The repair is
latent insurance for installations that have not recovered**, and can never become active here,
since a stamp once written is never moved. The defect was real and measured; do not read this
paragraph as saying it was not.

### devices.last_collected_at — a RUN stamp, and six surfaces read it as evidence (v2.244.31)

⛔ **IT IS ADVANCED BY A VERSION-ONLY PULL, WHICH IS CORRECT AND IS ALSO THE PROBLEM.**
`lib/engines/collectionOutcome.js` owns the predicate, and counting a version-only success as a
collection is right — SSH was up and something came back. But `device_configs` gains nothing on
such a pull, so the stamp and the newest artefact part company exactly when collection is
half-broken, which is when somebody is reading the device header.

⛔ **Measured on production 2026-12-29: `last_collected_at` 2026-08-25 11:41:43 (126 days) against
`max(device_configs.collected_at)` of 2026-08-07 (144 days)** — the one staleness signal every
surface renders was **18 days NEWER than any artefact it describes**, and newer in the reassuring
direction. The 08-25 stamp is the last UNCONDITIONAL one, written nine minutes before the guard
commit that stopped stamping it on a failed pull.

⛔ **This is Priority 1's run-age-vs-evidence-age defect in the other timestamp**, and it is closed
the same way: `lib/deviceContext.js` projects `config_collected_at` and computes
`configEvidence` + `collectOverstated` through the SAME `evidenceAge`/`runOverstatesEvidence`, and
`DeviceContextHeader`'s Collected row renders the config date as VISIBLE TEXT when the run
overstates it. ⛔ **The run figure STAYS** — it answers "when did SecVault last get anything from
this firewall", which the collection-failure note is built on; what was missing was the second
date. ⛔ When BOTH are stale `collectOverstated` is false, because a second warning for one fault
sends an operator looking for a second problem.

⛔ **ALSO CLOSED ON THE REFERENCE FLEET BY THE SAME RECOVERY (measured post-deploy 2026-12-29).**
All 16 active devices read run stamp = newest config = 2026-12-29, **gap 0 days**, so
`collectOverstated` is false everywhere today. The 126-against-144 measurement above was true when
taken and was overtaken within hours. The guard fires the next time a pull half-succeeds.

### advisories.matchability + device_cve_assessments.log_hit tri-state (v2.98.0)

**`advisories.matchability`** — `matched` | `other_product` | `unmatchable` | NULL.
⛔ It exists because an empty `affected_version_ranges` was AMBIGUOUS: `versionMatcher`’s
`if (!versionAffected) continue;` could not tell "the source declared no affected version" from
"we could not extract the ranges at all", so a failed extraction was stored, and later read, as an
affirmative "this device is not affected". Partial index on the non-`matched` values.

**`device_cve_assessments.log_hit` is now `BOOLEAN` with NO NOT NULL and NO DEFAULT.**
⛔ Dropping the DEFAULT matters as much as dropping NOT NULL — with it in place a new row is born
`false` and `logHit.js`’s documented skip stays unrepresentable. The three states:
`true` = the vulnerable service was REACHED (all four conditions in CLAUDE.md’s log_hit rule);
`false` = MEASURED, not reached; `NULL` = NOT MEASURED (no syslog coverage in the window, or no
collected `device_interfaces` rows, without which traffic TO the device cannot be told from traffic
THROUGH it).

⛔ Existing `false` rows are deliberately NOT rewritten. Nothing recorded which of them were
genuinely measured, so rewriting them all to NULL would discard real measurements alongside the
fabricated ones — the same error in reverse. They correct themselves on the next `[log-hit]` run.

⛔ An unmeasured device now WRITES NULL rather than writing nothing. "Write nothing" left a
previous run’s conclusion standing as if it were still current; an explicit NULL withdraws it, and
the device is re-banded so a `true → NULL` withdrawal de-escalates.

### vpn_sessions (v2.99.0)

VPN session history — the durable counterpart to `vpn_active_sessions`, which remains a
DELETE+reinserted snapshot of who is connected right now. Natural key
`UNIQUE (device_id, username, login_time)`; `ON DELETE CASCADE` from `devices`.

⛔ `ended_at IS NULL` means STILL CONNECTED AS OF `last_seen_at`, never "ended at an unknown time".
⛔ `first_seen_at` (when SecVault first OBSERVED it) is kept distinct from `login_time` (the device's
own report) on purpose — one is our fact, the other is the device's.
⛔ `poll_interval_seconds` is the error bar on duration and is stored PER ROW, at the cadence
actually in force when it was written — not read from config at query time, which would misreport
history collected under a different interval.
⛔ `assigned_ip` is the Phase C join key: a VPN user's traffic appears in `syslog_events` under the
address the gateway ASSIGNED, not their public `source_ip`. Without retaining it there is no way to
attribute bandwidth, destinations or applications to a person. Indexed partially
(`WHERE assigned_ip IS NOT NULL`).

Four indexes: `(device_id, login_time DESC)`, `(username, login_time DESC)`, partial
`(device_id) WHERE ended_at IS NULL` (end-detection sweep + "who is connected now"), and the
`assigned_ip` one above. Granted SELECT to both readonly roles in `schema-grants.sql`.

### cloud_app_ranges (v2.125.0)
```
id              UUID PK
provider        TEXT NOT NULL          -- 'microsoft_365' | 'aws' | 'google_cloud' | 'cloudflare'
service         TEXT                   -- the feed's OWN label, NULL when it publishes none
service_display TEXT
kind            TEXT NOT NULL          -- 'ip' | 'host'
value           TEXT NOT NULL          -- a CIDR, or a (possibly wildcard) hostname
range_start     BIGINT                 -- inclusive bounds for kind='ip'; NULL for hosts
range_end       BIGINT
category        TEXT                   -- M365 Optimize/Allow/Default; AWS region; Google scope
source_version  TEXT                   -- M365 'latest', AWS/Google syncToken
first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now()
last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now()
UNIQUE NULLS NOT DISTINCT (provider, kind, value, service)
```
Indexes: `idx_cloud_app_ranges_ip(range_start, range_end) WHERE kind='ip'`,
`idx_cloud_app_ranges_host(value) WHERE kind='host'`. Readonly grants: both roles — this is
published public address space, no customer data and no secrets.

Live after the first sync: **11,766 rows** — aws 10,517 · google_cloud 1,008 · microsoft_365 226
(192 host + 34 ip) · cloudflare 15.

⛔ `NULLS NOT DISTINCT` is load-bearing: Cloudflare publishes no service breakdown, so `service` is
legitimately NULL, and without it every sync would insert a duplicate rather than refresh one. The
usual workaround — a sentinel string like `'unknown'` — is exactly the fabricated-value pattern this
schema bans. ⛔ `last_seen_at` is what the prune keys on, so it is a liveness marker, not decoration.

## Licensing keys in `settings` (v2.131.0)

- `install_date` — seeded by schema.sql, `now()::text`, **ON CONFLICT DO NOTHING** (that clause is
  what stops every deploy restarting the trial clock). Re-derived from the first user account if the
  row is ever removed.
- `product_license_key` — the stored subscription key. ⛔ Excluded from `GET /api/settings`
  (`HIDDEN_KEYS`) and from the `settings_readonly` view. Nothing needs it back; the verdict route
  never returns it.

No new tables — the verdict is computed at read time from the key, the install date and a live count
of `devices WHERE active = true`. A stored licence verdict would go stale against the fleet it
describes.

## ldap_role_mappings (v2.134.0; `provider`/`display_name` v2.206.0)

`id | group_dn | group_dn_normalised | role | description | provider | display_name | created_at |
updated_at`, UNIQUE on **`(provider, group_dn_normalised)`** via `uq_directory_mapping`.

⛔ **THE NAME IS NOW A MISNOMER AND THAT IS A DELIBERATE TRADE.** This table holds mappings for
EVERY directory provider; `provider` says which. `.ai-codex/entra-sso-proposal.md` proposed
renaming it to `directory_role_mappings` with a compatibility view, and that was REJECTED during
implementation: a rename needs a non-idempotent `ALTER TABLE ... RENAME`, which must then be
guarded by a DO block against `pg_class`, plus a view and duplicate grants — and `lib/migrate.js`
sends the whole file as ONE multi-statement batch where any error aborts the entire migration. A
misleading table name is cosmetic; a migration that aborts half-way on a live firewall platform is
not. Columns are additive and idempotent, so that is what this does.

⛔ **`provider` IS `NOT NULL DEFAULT 'ldap'`, which is what makes it safe on an existing install**
— every row already in the table WAS an LDAP mapping, so the default states a fact rather than
guessing one.

⛔ **`display_name` IS DISPLAY ONLY AND IS NEVER MATCHED.** An Entra group id is a GUID and
unreadable, so the panel is unadministrable without a name beside it — but a display name is
mutable in Entra and two groups may share one, so matching on it would be both unstable and
ambiguous.

⛔ **UNIQUENESS MOVED FROM THE COLUMN TO THE PAIR.** The column-level `UNIQUE` on
`group_dn_normalised` alone would let an LDAP DN and an Entra GUID collide in one index and —
worse — would stop the same group key being mapped under two providers where that is legitimate.
`schema.sql` drops the old generated constraint name `IF EXISTS` so this is re-runnable, then
creates `uq_directory_mapping`. The base `CREATE TABLE` still declares the old column-level
`UNIQUE`, so on a FRESH install it is created and immediately dropped three statements later —
harmless, and `ON CONFLICT (provider, group_dn_normalised)` in `ldapRoles.upsertMapping` targets
the index either way.

⛔ An EMPTY table is an INSTRUCTION, not an absence — **and it means OPPOSITE things per
provider**: zero `ldap` rows is legacy mode (grant `admin`, as every release before mappings
existed), zero `entra` rows REFUSES every Entra sign-in. Emptiness must therefore always be
measured per provider; a mixed table once let an Entra deletion report LDAP legacy mode reopening.
No CHECK on `role` — validated in app code against `ASSIGNABLE_ROLES`, same convention as
`users.role`. Granted to both readonly roles: a group DN is not a secret.

## user_device_scopes (v2.168.0)

`(user_id -> users, device_id -> devices)`, unique on the pair, both ON DELETE CASCADE.
Which firewalls a LOCAL account may see.

⛔ **Zero rows for a user means UNSCOPED (sees everything), not "no devices".** Clearing a scope
WIDENS access. Full rules in CLAUDE.md's "Per-user device scoping"; the engine is
`lib/deviceScope.js` and the coverage register is `lib/deviceScopeCoverage.js`.

/!\ **`device_id ... ON DELETE CASCADE` IS A LATENT ACCESS WIDENING, and the FK is not what
guards it** (v2.174.0). Combined with the rule above, deleting the LAST firewall in an account's
scope promotes that account from "one firewall" to "every firewall" -- silently, as a side effect
of retiring an unrelated device. `ON DELETE RESTRICT` is NOT the fix (it fails an ordinary
deletion with a foreign-key error naming an internal table); the guard is
`scopesEmptiedByDeviceDeletion()` at BOTH deletion points -- `app/api/devices/[id]/route.js` and
the delete Server Action in `app/(dashboard)/devices/page.js`. A THIRD delete path needs the same
call, and `tests/deviceScopeEnforcement.test.js` asserts both existing ones make it.

## os_branch_cycles (v2.229.0)

WHICH BRANCH OF A VENDOR OS IS STILL SUPPORTED. Written only by `lib/feeds/osHub.js` from the hub's
third signed feed; read by `lib/osBranchData.js`. 54 rows today (PAN-OS 27, Cisco IOS-XE 19,
FortiOS 8).

| column | notes |
|---|---|
| `vendor` | ⛔ the FEED's display name (`'Palo Alto'`), NOT a SecVault slug (`'paloalto'`). This is the publisher's corpus stored as published; `lib/osBranch.js`'s `PRODUCT_FOR_VENDOR` owns the single translation. |
| `product` | `'PAN-OS'` / `'FortiOS'` / `'Cisco IOS-XE'` |
| `cycle` | the branch key, `'11.1'` — what `branchOf()` returns for a running version |
| `release_date` / `support_end_date` / `extended_end_date` | all NULLABLE `date` |
| `latest_version` | the vendor's named latest release on that branch, usually NULL |
| `lts` | ⛔ TRI-STATE. NULL for every PAN-OS row, because Palo Alto's table does not state it. A `NOT NULL DEFAULT false` would assert "this is not a long-term-support branch" from a field nobody published — the `hit_count DEFAULT 0` bug in a column nobody would check. |
| `confidence` | `NOT NULL`. `high` = the vendor's own published table (PAN-OS); `low` = endoflife.date, an aggregator (FortiOS, Cisco IOS-XE). |
| `source` / `vendor_link` | the URL the row came from, and the official page an aggregator row cites |
| `feed_version` | the corpus version each row was last applied from |

⛔ **UNIQUE (vendor, product, cycle) — ALL THREE.** `'7.4'` is a FortiOS branch and also a PAN-OS
branch, with different support dates; keying on the cycle alone would let one vendor's lifecycle
answer for another's firewall. The same mistake `advisories.cve_id` made by carrying one vendor,
which CLAUDE.md records as permanent once made. The unique INDEX is the upsert's `ON CONFLICT`
target, so a plain index would not serve it.

⛔ **`extended_end_date` IS A SEPARATE COLUMN, NOT A LONGER `support_end_date`.** PAN-OS 10.1 is
standard-supported to 2024-12-01 and extended to 2026-03-31. One column tells a customer with no
extended contract that their branch lives 16 months longer than it does, and one who holds the
contract that it is already dead. Four states, never three — see `branchState()`.

⛔ **FULLY REGENERATED, NOT ACCUMULATED.** Rows absent from a verified, non-empty feed are DELETED,
because a retained row would go on telling an operator that a long-dead branch is the vendor's
current statement. That is safe only because the signature must verify and an empty corpus is
refused.

⛔ **NOT per-device and NOT partitioned.** It holds the PUBLISHER's corpus; the join to a firewall is
computed at read time in JS (`branchOf` on the collected version) because the key cannot be expressed
in SQL without re-implementing the matching contract a second time.

Granted `SELECT` to `claude_readonly` and `nocvault_readonly` — public vendor lifecycle dates, no
secret, no device data.

## `devices.mgmt_method = 'syslog'` — the monitoring-only device kind (v2.236.0)

Not a new table or column: a new VALUE of the existing `devices.mgmt_method`, meaning **SecVault
reads this firewall's logs and never opens a management connection to it**. `lib/monitoringOnly.js`
is the single definition (pure CJS, like `lib/rbac.js`, because the CJS adapter registry and the ESM
`vendorMeta.js` both need it and neither may own it).

⛔ **IT IS A METHOD, NOT A VENDOR FLAG.** Modelling it per-vendor would be untrue the day somebody
owns a Fortinet they have no credentials for — the common case this unlocks next, and strictly
better than leaving that firewall out of the inventory so its syslog lands unattributed.

⛔ **`last_collected_at` STAYS NULL FOR EVER AND THAT IS CORRECT.** `collectAndStore` returns
`{skipped: true, skippedReason: 'monitoring_only'}` before touching the database. Stamping it would
make the device read as freshly collected on every dashboard — the failed-read-as-a-fact rule aimed
at the one field that decides whether anybody looks at it again. `last_connectivity_ok` is left
alone rather than set false: we did not try.

⛔ **`mgmt_ip` IS REQUIRED and is not a leftover from the managed vendors.** The collector's
IP→device map is vendor-agnostic (`SELECT id, mgmt_ip, snmp_host, smc_host FROM devices WHERE
active = true`, plus `device_syslog_sources`), so for a log-only firewall `mgmt_ip` IS the address
its syslog arrives from. It is the one field that makes attribution work.

⛔ **NO CREDENTIAL ROW IS EVER WRITTEN.** `credentialShape: 'none'` makes
`buildCredentialPlaintext` return null; without it the function falls through to its userpass branch
and stores `{"username":"","password":""}`, which reads as "credentials were supplied and are blank".

---

## work_item_state (v2.244.15, roadmap 89e)

The work queue's **ownership layer**: who owns an outstanding item, when they said it
is due, and whether they have deliberately parked it.

```
id             UUID PK
item_key       TEXT NOT NULL UNIQUE   -- the queue item's own stable key
owner          TEXT                   -- NOT an FK. See below.
due_on         DATE
snooze_until   DATE
snooze_reason  TEXT
assigned_by    TEXT                   -- from the SESSION, never the request body
updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
CONSTRAINT work_item_state_snooze_needs_reason
  CHECK (snooze_until IS NULL
         OR (snooze_reason IS NOT NULL AND length(btrim(snooze_reason)) > 0))
```
Index: `idx_wis_owner`. Granted SELECT to both readonly roles.

⛔ **THE QUEUE ITSELF STILL HAS NO TABLE AND MUST NOT GAIN ONE.** Every item on `/work`
is computed at READ TIME from facts other engines already collected, because a stored
to-do list goes stale against the data it indexes and people then WORK the stale list.
This table stores **only what SecVault cannot derive** — no title, no severity, no band,
no count. A stored copy of any of those would be a second opinion free to drift from the
engine that computes it.

⛔ **`item_key` IS ALREADY LOAD-BEARING ELSEWHERE, WHICH IS THE CENTRAL HAZARD.**
`notification_dispatch_log.natural_key` for the `work_act_now` alert type is literally
`'work:'` + this same string. So a source that changes how it builds a key orphans BOTH
the ownership row here AND the outbound alert's dedup identity — the dispatcher's
reconcile step would read the vanished key as RESOLVED, clear a live security alert, and
raise the next one as fresh. ⛔ **That is why roadmap 89e's root-cause GROUPING half was
deliberately NOT shipped in the same commit**: merging ten licence rows into one item
changes keys, and it needs a migration here and in `notification_dispatch_log` together.

⛔ **NO FOREIGN KEY TO `devices`, BY CONSTRUCTION.** An item may span the whole fleet — a
`cve:` item names no device at all, per the queue's one-device-or-none rule — so there is
no single device to reference. An orphaned row (one whose item no longer appears because
the work was done) is harmless and is never joined to anything: `loadWorkItemState()`
reads only the keys the current queue holds.

⛔ **`owner` IS TEXT AND DELIBERATELY NOT AN FK TO `users(id)`.** An FK cannot name an
LDAP or Entra account, because neither has a `users` row — which is exactly the defect
CLAUDE.md records for `user_device_scopes`, where the FK meant a directory account "could
not have been restricted even deliberately". A directory-authenticated install is the
common case for this product, and an FK here would make assignment unusable on one. The
cost is accepted and named: nothing validates that an owner exists, and deleting a user
does not clear their assignments.

⛔ **`due_on` AND `snooze_until` ARE `DATE`, READ BACK ONLY THROUGH
`complianceTrend.js`'s EXPORTED `isoDay()`.** `pg` parses a `date` column into a JS Date
at LOCAL midnight, so `toISOString()` hands back the PREVIOUS day east of UTC — the trap
that mislabelled all 100 compliance snapshots before v2.228.2. CLAUDE.md's rule is that a
third reader of a DATE column reuses one of the two existing ones rather than writing a
third, and this is that reuse.

⛔ **NEITHER COLUMN MAY MOVE A BAND, A SCORE OR AN ALERT.** An overdue due date does NOT
promote an item into `act_now`: that band is a claim about EVIDENCE, and a date somebody
typed is evidence about a plan. Same contract `compliance_exceptions` carries ("an
exception may never move a score"), for the same reason — a number people can manage
stops being a fact they act on.

⛔ **A SNOOZE NEVER REMOVES AN ITEM** from the queue, the band counts or the outbound
alerting. It sorts the row down and dims it, and that is all. Hiding it would put the
page's own all-clear one park away from being false, and a key missing from
`gatherWorkQueue()`'s output would resolve a real alert. The ownership layer is applied by
the PAGE (`app/(dashboard)/work/page.js`), never inside `workQueueData.js`, so the
dispatcher structurally cannot see it — asserted from both ends by
`tests/workOwnership.test.js`.

⛔ **A FAILED READ IS `null`, NEVER AN EMPTY MAP.** `loadWorkItemState` returns null on a
query failure and `applyOwnership` turns that into an explicit `ownership: null` the page
states on screen, which also withholds the assignment controls — a bulk assign made over
state nobody can see would silently overwrite somebody else's, with no undo. An empty Map
is the ordinary "nobody has assigned anything" answer and is a different thing.

⛔ **A SNOOZE WITHOUT A REASON IS REFUSED TWICE** — by the CHECK above and by
`normalisePatch`. Six months on, an item parked for no recorded reason is one nobody dares
un-park, so the queue rots quietly. ⛔ The CHECK puts the NULL test FIRST and explicitly:
`length(btrim(NULL)) > 0` is NULL, and **a CHECK is SATISFIED by NULL** — the same trap
`custom_reports`' `array_length('{}',1) >= 1` already records. ⛔ The 90-day ceiling is
enforced in `normalisePatch` and **cannot** be a CHECK: Postgres requires an IMMUTABLE
expression and `CURRENT_DATE` is not one.

⛔ **A FULLY CLEARED ROW IS DELETED**, as a second statement in the same transaction — a
CTE cannot see its sibling INSERT's effect, so `WITH up AS (INSERT…), gone AS (DELETE…)`
would delete against the pre-insert snapshot and quietly keep the husks.

⛔ **NO `status` AND NO `comment` COLUMN, AND THAT IS STILL A REFUSAL.** The UI refusal
for those two controls is unchanged and `tests/workQueueFilter.test.js` asserts BOTH the
absent control and the absent column, so adding either column fails the build and forces
the UI decision to be revisited deliberately rather than going stale.

## device_connectivity_history — `error_class` / `tcp_connected` (v2.244.26)

Two additive, nullable columns, plus companion `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`
(the `CREATE TABLE IF NOT EXISTS` guards creation only, so a deployed server needs them).

⛔ **`error_class` NULL means NOT CLASSIFIED, never `'unknown'`.** Every row written before
v2.244.26 is NULL — on production 2026-12-29 that was **33,801 failure rows for two
firewalls alone**, reaching back to 2026-08-07, and this table has **no retention job**. A
reader must not treat those as unclassifiable; they are unclassifiED.

⛔ **No CHECK constraint, deliberately.** A vendor-specific class added later must not require
a migration on a live table; an unrecognised value is handled by the reader.

⛔ **`tcp_connected` is TRI-STATE and the NULL is the point.** ssh2 arms `readyTimeout`
BEFORE `sock.connect` (verified in the vendored `client.js:1130-1131`), so the window spans
connect + banner + kex + auth and genuinely cannot say whether TCP connected — a firewall
DROPPING a SYN and a reachable one with a wedged sshd produce the identical error. It must
never render as `false`.

Values come from `lib/adapters/sshErrorClass.js`'s `CLASSES`. Grants are unchanged — the
existing table-level `GRANT SELECT` covers new columns.
