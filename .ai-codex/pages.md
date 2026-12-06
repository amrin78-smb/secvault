# SecVault Page Index

Dense lookup table of every `page.js` route under `app/`. Format per line:
`[client|server] /route — ComponentName — purpose`

"client"/"server" = presence/absence of a `'use client'` directive as the first line of the file.
Route paths omit route groups `(auth)`/`(dashboard)` per Next.js App Router convention.
Query-param tab state (`?tab=...`) is noted inline rather than as separate route lines — this app
uses that pattern extensively (mostly server-driven `?tab=`, one client-driven exception noted below).

---

## Auth

[client] /login — LoginPage — local-admin username/password form; calls `signIn('local', ...)`, redirects to `/` on success. No LDAP option in the UI (LDAP auth works server-side but has no login-page entry point — known gap, see CLAUDE.md). Redesigned v2.184.0 against `netvault/app/(auth)/login/page.tsx` as an explicit benchmark: one continuous `--navy` ground (it used to be a navy panel welded to a `--bg-primary` one, i.e. a hard navy/white seam in light theme) + `components/auth/LoginBackdrop.js` + a glass card. ⛔ **FOUR things in the sibling were deliberately NOT taken, and `tests/loginPage.test.js` fails the build on each**: the suite red (red means danger here), a hardcoded "Platform Status: Operational" badge that measures nothing, the version + build number in the footer (pre-auth, it maps a visitor onto this build's exact advisory set — it once read "SecVault v2.61.2"), and the two-step MFA precheck that reveals which accounts have MFA. ⛔ Still statically prerendered (`○` in the build output) — it reads the query string from `window.location` in an effect, never `useSearchParams()`.

## Dashboard

[server] / — DashboardPage — **TABBED since v2.66.0** (`?tab=overview|security|rules|compliance|fleet`, default `overview`). Twelve widgets in one grid had become a wall. `HeadlineStats` and the last-feed-sync footer sit OUTSIDE the tabs so fleet posture and feed freshness are never a tab away; everything else is per-tab. `AutoRefresh` polls every 60s.
  - Tab list + URL whitelist live in `lib/dashboardTabs.js` (pure CJS, unit-tested) — NOT inline here. Adding a tab = one array entry + one case in `page.js`.
  - `overview` = CVE Severity, ComplianceScoreWidget, RulesetOverview, TopRiskyDevices, RecentCriticalAlerts, QuickActions.
  - `security` = CVE Severity, VulnerabilityTrends, TopRiskyDevices, RecentCriticalAlerts, RiskByCategory.
  - `rules` = RulesetOverview, RiskByCategory, TopRiskyDevices.
  - `compliance` = ComplianceScoreWidget, ComplianceStandardsBreakdown.
  - `fleet` = DeviceStatusSummary, VendorDistribution, FleetSystemHealth, LicenceExpiryWidget, ConfigChangesWidget, + full-width RecentActivityFeed.
  - ⛔ Only the ACTIVE tab renders, so each 60s refresh now runs one tab's queries instead of all twelve widgets'. A widget appearing on two tabs is deliberate (Overview answers "what needs attention now" across domains; the specialised tab answers depth), not duplication to factor out.
  - ⛔ No Live Traffic tab: it needs the Phase 8 syslog collector (`services/collector.js`), which does not exist. See `lib/dashboardTabs.js` for the one-line addition and `tests/dashboardTabs.test.js` for the test that must be deleted alongside it.

## Devices

[server] /devices — DevicesPage — fleet device inventory table (name/vendor/address/version/patch-now-scheduled-monitor counts/last collected/connectivity status), sortable via `?sort=name|cve_count|last_collected`; Add Device link + per-row Collect Now/Test/Delete (all `canWrite`-gated); delete confirm via `?confirmDelete=<id>` + Server Action `deleteDeviceAction` (admin-gated, redirects `?error=forbidden` for non-admin). ⛔ Since v2.244.3 that action ENQUEUES a `device_delete` job and redirects to `/devices/[id]?tab=manage&deleteJob=<id>` — it held the product's last inline `DELETE FROM devices`, which could never succeed on a firewall with syslog history. It also carries `?error=delete_gone` (the row vanished between the list render and the submit — info-toned, not a failure) and `?error=delete_lookup_failed`, beside the pre-existing `scope_last_device`/`scope_check_failed` refusals.
[client] /devices/new — NewDevicePage — blank Add Device form (`DeviceForm`); POSTs `/api/devices`, redirects to the new device's detail page on success.
[server] /devices/[id] — DeviceDetailPage — per-device shell: identity strip (status dot/name/vendor badge) + tab bar at top (`?tab=overview|cve|rules|config|admins|manage`, `manage` admin-only both as link and content). `overview` (default) = Device Details card (mgmt IP/hostname/version/model/build/serial) + always-fetched SNMP Monitoring card (stat tiles + `SnmpTrendMini` 30-point trend, "Detected in config" nudge) + `OverviewCveCard`/`OverviewExposureCard`/`OverviewRuleHygieneCard`/`OverviewConfigChangesCard`/`OverviewComplianceCard`. `cve` = `CVETable`. `rules` = top-20-by-sequence table + links to full Rules/Analysis/VPN pages. `config` = link out to `/devices/[id]/changes`. `admins` = `summarizeAdminAccounts()` table (username/privilege/2FA/source-restricted). `manage` (admin-only) = Device Actions (`DeviceActions` Collect/Test + Delete), Rotate Credentials (`CredentialForm`), Zone Classification (`ZoneClassificationPanel`, zones fetched server-side and passed as prop so Collect Now's `router.refresh()` updates it).
[server] /devices/[id]/rules — DeviceRulesPage — full paginated (50/page) `firewall_rules` table for one device; filters: search (name/IP/port ILIKE), action (comma-list via `= ANY`), enabled, nat, zone (jsonb `@>`), sort (sequence|hits); CSV export link.
[server] /devices/[id]/changes — DeviceChangesPage — `config_diffs` timeline (each row: `DiffViewer` + `AcknowledgeButton`/ack badge+note, admin-gated) and `config_backups` table (label/size/download link) + `BackupActions` (admin-gated, create manual backup).
[server] /devices/[id]/snmp — DeviceSnmpPage — full unlimited-history SNMP page: stat tiles + `SnmpMetricsCharts` (CPU/Memory + Sessions, two charts) + `SnmpConfigForm` (admin-gated: enable toggle, host/port, saved-profile picker, manual v1/v2c/v3 entry w/ cleartext-ack gate) + "detected in config" nudge + CSV export.

## Vulnerability / CVE

[server] /vulnerability — VulnerabilityPage — tabbed shell, FOUR tabs (`?tab=posture|advisories|upgrade|velocity`, default `posture`, list in `VULN_TABS`); renders `CvePostureTab`, `AdvisoriesTab`, `UpgradePlan` or `RemediationVelocity`; "Assess Now" button (admin-gated, `AssessNowButton`) shown only on `posture` tab.
[server] /vulnerability/cve/[cveId] — CveDetailPage — one advisory's fleet view: CVSS/published/vendor + description + table of affected devices (current version/fixed-in/priority band/is-fixed-recommended) sourced from `device_cve_assessments`.
[server] /vulnerability/advisories — AdvisoryCurationPage — the applicability CURATION WORKLIST (added 2026-09-08): every advisory with >=1 assessment, sorted KEV-first then LEAST-curated then CVSS, with a per-row "not curated" vs "N conditions" badge, CISA SSVC exploitation badge, and the affected-product list read out of the stored CVE record. Exists because `advisory_conditions` was empty fleet-wide, which parks every advisory at `config_applies=unknown` -> rule 5 -> `scheduled`. Backed by `lib/engines/advisoryCuration.js`; states published facts only, never a recommendation.
[server] /vulnerability/advisories/[cveId] — AdvisoryDetailPage — advisory record detail: KEV badge+date, CVSS score/vector, description, affected-version-ranges table, fixed-in-versions badges, applicability-condition count + link to conditions page, affected-devices list, external NVD link.
[server] /vulnerability/advisories/[cveId]/conditions — AdvisoryConditionsPage — CRUD UI (`ConditionsManager`, admin-gated) for this one advisory's `advisory_conditions` applicability predicates (config_key_exists/config_value_equals/config_value_matches/feature_enabled/port_exposed/admin_access_from_zone), with per-device test capability. Since 2026-09-08 also renders `recordPanel()` above the editor — the published description/affected products/CWE/solution/SSVC pulled from `advisories.raw_data` via `extractCveRecord()` — so the curation judgement can be made here instead of in three browser tabs. ⛔ `recordPanel` is a plain function returning JSX called imperatively, NOT a nested component.

## Rule Analysis

[server] /analysis — FleetAnalysisPage — fleet-wide "Rule Health" table: one row per active device with per-severity (`rule_analysis_results`) finding counts + `computeRiskScoreFromCounts()` risk band/score badge, links into each device's `/devices/[id]/analysis`.
[server] /devices/[id]/analysis — DeviceAnalysisPage — 14-tab rule-analysis workspace for one device via `?tab=summary|rules|findings|cleanup|optimization|reorder|consolidation|risk|risky-rules|objects|tracking|reachability|access-path|relationships` (default `summary`). ⛔ `consolidation` (A4, v2.190.0) was INSERTED after `reorder` in the tab BAR — the visual order is free, the tab KEY is a URL contract and nothing was renamed. `summary` = clickable StatCard grid (Total/Allowed/Denied/Inactive/NAT/Any-to-Any/Logging-Disabled, most linking into filtered `/rules` or `?tab=findings`) + severity StatCards + `RuleStatsBarChart`/`FindingsBarChart`. `findings` = filterable (severity/finding_type, 12 types) findings table. Other tabs render one dedicated component each (`CleanupTab`, `OptimizationTab`, `ReorderTab`, `ConsolidationTab` — A4, v2.190.0, async server component doing its own `getDeviceConsolidation()` read — `RiskTab`, `RiskyRulesTab`, `ObjectsTab`, `TrackingTab`, `ReachabilityTab`, `AccessPathTab` — added 2026-08-02, object/IP/port-resolved query tool, see `lib.md`'s `objectResolver.js` entry — `RuleRelationshipTab`). "Run Analysis" button admin-gated; CSV export always available.

## Compliance

[server] /compliance — CompliancePage — `?view=cards|table` toggle (default `cards`). `cards` = ONE selected device's `StandardCard` donut grid (PCI-DSS/ISO 27001/CIS v8/NIST/SANS) via `?device=<id>` + `DeviceSelect` dropdown (defaults to first active device alphabetically, never a fleet aggregate), plus Network Details (device's collected rule zones) and `ZoneClassificationBanner` when the zone-dependent check is `na`. `table` = fleet-wide device×standard `ComplianceMatrix` comparison ("Compare Devices"); actions: Export CSV, **Download PDF Report** (added 2026-08-02, `<a href="/api/compliance/report/pdf">`, fleet-wide — the `cards` view's own per-device Export CSV/Print Report stay separate, that view already has `/compliance/[deviceId]/print` for a single device).
[server] app/not-found.js — NotFound (v2.244.6) — the 404, which until now was the RAW FRAMEWORK DEFAULT: a plain white page reading "404", no shell, no theme, no way back (roadmap 89k). ⛔ It renders from the ROOT layout, OUTSIDE `(dashboard)`, so it inherits `globals.css` and the blocking theme script — every colour is a token that exists in BOTH themes, because this is the one page nobody checks by eye. ⛔ **It deliberately renders NO sidebar**: it is reachable signed in and signed out, and the nav is built from a session's capabilities, so drawing it here means inventing a session or showing an empty rail. Two links out is a way back; a fake navigation is not. ⛔ **It makes no claim about WHY**, and that is a leak decision rather than vagueness: an out-of-scope device answers 404 ON PURPOSE so a restricted account cannot enumerate the estate by walking ids, so "it may have been mistyped, or it may point at something this account cannot see" is both the only honest sentence and the only one that discloses nothing.
[server] /compliance/controls/[slug] — ComplianceControlDetailPage (v2.227.0) — one control: its description, its `remediation_guidance` IN FULL (previously reachable only by opening a device, then a finding), EVERY applicable firewall's answer, and any live exception over it. ⛔ A firewall the control applies to with no finding row is listed as **never answered**, never omitted and never as passing — an absent measurement is not a result, and that row is the point of the page. ⛔ The roll-up is `buildControl`'s, byte for byte, so the detail page and the table can never report different counts. ⛔ An unknown slug renders an EmptyState naming the library gap (a check CAN leave the seed library), not a 404.
[server] /compliance/exceptions — ComplianceExceptionsPage (v2.227.0) — every recorded acceptance of risk across the ACTIVE fleet: control, firewall, owner, compensating control, expiry and state. `compliance_exceptions` has been complete since v2.163.0 and an exception was visible only on the device it sat on, so "two have lapsed somewhere" needed sixteen page loads. ⛔ Counts only, never a percentage — the headline score is computed as if no exception existed. ⛔ An empty register is worded so it cannot read as a clean fleet ("a gap in the paperwork, not a result about the firewalls") and carries the failing count beside it. ⛔ No create button: an exception may only be recorded against a check ACTUALLY failing on a device, so the form stays on that device's assessment.
[server] /compliance/controls — ComplianceControlsPage (v2.227.0) — the check library across the whole fleet: one row per CONTROL with its framework mappings, severity, roll-up state and the FIREWALL COUNTS behind it, answering "which control is failing on the most firewalls?" — which no device-first surface could. ⛔ **Reached from the SIDEBAR (Compliance → Controls) and from nowhere else since v2.244.14, roadmap 89d.** It used to ALSO carry the `ComplianceTabs` strip, which listed Controls too — so the sidebar entry and the strip both lit, two navigations claiming one route. The strip is now `ComplianceViewToggle`, two `?view=` renderings of `/compliance` alone, and this page's way back is its `PageHeader` eyebrow breadcrumb. (See `lib/navRegistry.js` for why a second top-level `/compliance/...` LEAF would light two sections at once — that refusal is about leaves, and is why the group shape stands.) Filters `?status|standard|severity|q` via the shared `FilterBar`; ⛔ the headline summary is computed on the UNFILTERED library, and an unrecognised filter value matches NOTHING and is named on screen. No percentage anywhere — `scorePct` stays the single compliance figure.
[server] /compliance/[deviceId] — DeviceCompliancePage — one device's `StandardCard` donut-grid summary (same 5 standards) + Network Details card + `ZoneClassificationBanner`; actions: View All Checks, Export CSV, Print Report, Run Audit (admin-gated).
[server] /compliance/[deviceId]/standards — ComplianceStandardsPage — full browsable per-standard tabbed table (`StandardTabs`) of every `audit_findings` row for one device, with `matched_rule_ids` resolved to real rule rows for rule_scan-backed checks.
[server] /compliance/[deviceId]/checks/[findingId] — ComplianceCheckDetailPage — single compliance check detail page (description/result/remediation + `RuleEvidenceTable` if rule_scan-backed); a stale `findingId` from a superseded audit run renders a friendly "recomputed since" EmptyState instead of a raw 404.
[server] /compliance/[deviceId]/print — CompliancePrintPage — chrome-free printable report: all 4(5) standards' full findings in one continuous scroll (no tabs, unlike the live page), plain-text status/severity coloring; `PrintReportButton` triggers `window.print()`.

## VPN

[server] /vpn — VpnFleetPage — fleet table of VPN status per active device (`summarizeVpnConfig()`, config-derived from latest `device_configs.config_parsed`) + latest polled active-session count/timestamp (Fortinet-only capability) + CSV export.
[server] /devices/[id]/vpn — DeviceVpnPage — one device's VPN config summary card (SSL-VPN/remote-access: source interface/port/idle-timeout/min-TLS, enabled/disabled/unknown badge, low-confidence badge for doc-derived vendors) + `VpnSessionTrendChart` (session-count history) + CSV export.

## Dashboard tabs (Phase 8b additions)

The **Security** tab now carries both halves of the same question, which never used to meet: what the fleet is EXPOSED to (CVE posture, from configuration and version data) and what is actually being ATTEMPTED against it (threat events, from log evidence). Firewall Analyzer only ever had the second.
The **Traffic** tab gained geography, users and web/application categories.

## Log Search

`/logs` — `app/(dashboard)/logs/page.js`, the forensic view. Server-rendered from the URL query string (no client JS, no `useState`), so a search is linkable, pasteable into a ticket and survives a refresh — same server-driven convention as the dashboard `?tab=` and `/topology?view=`. Components: `logs/LogSearchForm` (plain GET `<form>`), `logs/LogResults`.
Filter dropdowns are populated from what the fleet ACTUALLY sends (`getFilterOptions`), so an action or log class no device produces never appears as a choice that silently returns nothing.
⛔ Landing on `/logs` with no parameters shows the FORM, not an arbitrary slice of the last hour presented as a result.
Closed the largest gap in the 2026-09-08 Firewall Analyzer decommission review: before it, "what did this address do at 03:00 last Tuesday" had no answer anywhere in SecVault. Added 2026-09-08.

## Topology

[server] /topology — TopologyPage — top-level nav entry (added 2026-08-02, between VPN and Settings). `?view=query|map` toggle (same pattern as `/compliance`'s `?view=cards|table`), default `query` renders `<PathQueryTab />` (fleet-wide, no props); `map` (added 2026-08-02) renders `<FleetMap />`, a visual diagram of every active device + inferred link. See `components.md`'s `topology/` entry and `lib.md`'s `topology.js` engine entry.

[server] /lifecycle — LifecyclePage — top-level nav entry (added 2026-08-03, between Topology and Settings). Fleet-wide device lifecycle & health: support/licence expiry sorted soonest-first (the renewal-planning view), HA state across every pair, and signature freshness. Reads `device_licenses`/`device_ha_status`/`device_disk_usage`/`device_content_versions` and bands them via `lib/engines/deviceHealth.js` at render time (status is never stored). Devices with no collected data are listed as "Not collected" rather than omitted — the same fleet-coverage honesty as the Fleet Map. Palo Alto only as of this add; Fortinet devices legitimately show no data.

## Alerts

[server] /alerts — AlertsPage — fleet-wide chronological event feed merging open `patch_now` CVE assessments + unacknowledged `config_diffs` (⛔ `new_finding`/rule-level findings deliberately removed 2026-07-20 — those live in Rule Analysis's Cleanup/Optimization/Reorder tabs instead). Filters: `type` (patch_now|config_diff), `status` (open|all), `device_id`; paginated 25/page; inline `AlertAckControl` (admin-gated) per row.

## Settings

[client] /settings — SettingsPage — client-side-tabbed shell. `TABS` in `app/(dashboard)/settings/page.js` is authoritative and currently: `General | Security | Users | Single sign-on | Credential Profiles | Notifications | Certificate | Subscription | Updates | About` (`?tab=` read once on mount as a deep-link convenience only, then pure client state — a deliberate, documented exception to this app's usual server-driven `?tab=` convention). Each tab carries its own `requires` capability and the list is filtered client-side so an Operator is not shown doors that all refuse to open; every tab is backed by a route that checks the same capability server-side. `General` = feed-poll-interval + appearance + change-password. `Security` = `SessionTimeoutPanel`. `Users` = `UsersPanel`. `Single sign-on` (v2.210.0, `manage_users`) = `EntraSsoPanel` then `EntraRolesPanel` then `LdapRolesPanel`. `Certificate` = certificate install + `ConsoleAddressPanel`. `Subscription` = `LicensePanel`, ⛔ visible to EVERY role because the Server ID lives there (only the activation controls are gated, by `manage_license`). `About` = static product/version/port/runtime/database table.
  ⛔ **`Single sign-on` WAS SPLIT OUT OF `Users` IN v2.210.0, SAME CAPABILITY** — nothing became reachable that was not before. That tab had grown to carry local accounts, LDAP mappings, the Entra tenant and Entra mappings: five screens of scrolling with the thing an administrator opens it for (adding a person) at the top and everything else buried. They are also different jobs — who has an account here, versus which directory is trusted to issue them.

---

## Notes / CLAUDE.md contradictions found

- **CLAUDE.md's top-level File Structure tree** (under "File Structure") still lists `cve/` and
  `advisories/` as separate directories directly under `app/(dashboard)/`. The real routes were
  merged into `app/(dashboard)/vulnerability/` (with `vulnerability/cve/[cveId]`,
  `vulnerability/advisories/[cveId]`, and `vulnerability/advisories/[cveId]/conditions`) — CLAUDE.md
  itself acknowledges this merge in prose (the 2026-07-19 "sixth pass" bug-sweep entry references
  "the brand-new Vulnerability page merge"), but the file-structure tree diagram was never updated
  to match, and the earlier "UI vendor-scoping gap" Known Issues entry still cites the old
  `app/(dashboard)/advisories/page.js` / `app/(dashboard)/cve/page.js` paths by name.
- No other contradictions found — the device-detail tab list (`overview|cve|rules|config|admins|manage`),
  the 12-tab `devices/[id]/analysis` list, the Compliance page's cards-as-default view, and the
  Settings page's client-side-tab mechanism all match CLAUDE.md's documentation exactly.
[server] /exposure — ExposurePage — Internet Exposure & Attack Surface (added 2026-09-08): fleet table of every internet-reachable path (public address, service, internal NAT target, permitting rule) with explainable severity and a three-state observed/not-seen/UNMEASURED badge, plus a "why these scored as they did" reasons panel. Backed by `lib/engines/exposureQuery.js`. ⛔ `not_observed` ("watched, saw nothing — still open") and `unmeasured` ("no syslog coverage") are rendered differently ON PURPOSE and must never be merged; quiet paths are never filtered out. Devices that failed to compute are listed explicitly rather than silently omitted. Linked from the sidebar as "Exposure".
[server] /devices/discovered — DiscoveredDevicesPage — syslog senders matching no device (added 2026-09-09). TWO deliberately separate groups: "Unmanaged firewalls" (promote via the normal Add Device form, prefilled only with OBSERVED fields) and "Already part of a managed device" (link only, with the matching EVIDENCE shown — peer address and/or peer serial). ⛔ The header count on /devices excludes the second group: presenting 5 known HA peers as "devices to add" is how an operator creates duplicate firewalls. Backed by `lib/engines/deviceDiscovery.js`; actions in `components/devices/DiscoveredDeviceActions.js`.
[server] /vpn?vtab=locations — VpnLoginLocations — where VPN logins come from and which fail (added 2026-09-09). ⛔ A RANKED COUNTRY TABLE, deliberately NOT a world map: recharts has no geographic component, a world outline is 80-150 KB of inlined SVG to render ~21 dots, and a map structurally cannot show the success/failure ratio per country that is the actual question. Per-vendor coverage is stated before any number; a vendor reporting no successes renders "not reported", never 0. Two attack rules with their arithmetic shown and no score. Backed by `lib/syslog/vpnAuthStats.js` reading `syslog_vpn_auth_hourly`.

### /devices/discovered — THREE groups since v2.94.0 (was two)

1. **Unmanaged firewalls** — addresses matching nothing SecVault knows. Real work.
2. **Since added to the inventory** (new) — addresses that were unmanaged when discovered and are
   now a device's `mgmt_ip`/`snmp_host`. Shows which device, and why. ⛔ These are listed rather
   than removed on purpose: an address an operator remembers reviewing must not simply vanish.
   There is no primary action, only Dismiss — their logs have been filed under that device since
   the moment it was added, so there is nothing to do.
3. **Already decided** — operator-ignored/promoted rows. If one is now managed, that fact is
   appended; the decision itself is never overwritten.

The "Discovered senders" chip on `/devices` filters on `kind === 'unmanaged'`, so it reflects group
1 only. Cells take `var(--row-pad-y)/var(--row-pad-x)/var(--row-font)` — they previously hardcoded
`10px 12px` and were silently opting out of the density switch.

### /vpn — presence + detections tabs (added 2026-09-10)

Fourth tab, `?vtab=presence` — the per-user activity heatmap (see
`components/vpn/VpnUserHeatmap.js`). Carries a device filter ("choose which firewall"), defaulting
to the whole fleet.

⛔ Its tab entry is appended locally in `page.js` rather than in `lib/vpnTabs.js`'s `FLEET_VPN_TABS`
because parallel work held that file; fold it back in when convenient — the local append carries a
comment saying so.

`tunnels` is the seventh tab (`?vtab=tunnels`). `detections` is the sixth tab (`?vtab=detections`). Both `presence` and `detections` are now proper
entries in `lib/vpnTabs.js`'s `FLEET_VPN_TABS` — the temporary local shim in `page.js` is gone.
⛔ APPENDED, never inserted: `status` stays first so a bare `/vpn` bookmark still lands on it, and
`key` is a URL contract — add and deprecate, never rename.

**`detections` rebuilt as a threat page, v2.185.0** — benchmarked against a mockup, and three of its
panels turned out to be SecVault's own text verbatim (the mockup's threshold sentences match
`MIN_USERNAMES_FOR_SPRAY` = 5, `MIN_BRUTE_FORCE_ATTEMPTS` = 10, `MIN_TARGETED_SOURCES` = 10 exactly),
so it was a RESTYLE, not a new feature. Added: a four-figure headline strip with per-window deltas,
`VpnThreatFilters` (search / country / severity / window), and a per-detection CSV export.
⛔ **Params: `dHours` (default 24, engine allows 192), `dq`, `dCountry`, `dSeverity`.** The window
was hardcoded at this call site even though the engine always accepted more.
⛔ **THE MOCKUP'S TWO WORLD MAPS WERE REFUSED** — see the `/vpn?vtab=locations` entry above; that
decision is recorded in three places and its strongest reason is structural, not size: a dot has one
position and one colour and cannot express "247 failures, success count not reported by this vendor,
so no ratio may be drawn". Three of eight VPN-reporting firewalls are success-blind.
⛔ **FILTERS NARROW WHAT IS LISTED, NEVER WHAT WAS MEASURED**, and each panel prints "showing N of M"
when one bites. The reporting-gap banner stays ABOVE the panels and no filter may move it — it
bounds every claim below it.

**`/vulnerability?tab=upgrade` — Upgrade plan (v2.187.0).** Turns 246 open assessments into 16
upgrade decisions. ⛔ Tab key APPENDED, never inserted — it is a URL contract. Backed by
`lib/engines/upgradePlan.js`; see lib.md for the branch-jump rule, which is the whole point of the
feature.

**`/vulnerability?tab=velocity` — Remediation velocity (v2.192.0).** A8, the FOURTH tab. Fully
server-rendered inside `components/vulnerability/RemediationVelocity.js`, which calls
`getRemediationVelocity(pool, {})` itself — no API route, no stored verdict, no cron job. Judgement
in the pure `lib/engines/remediationVelocity.js` (Kaplan–Meier with right-censoring, ~30 lines of
estimator), plumbing in `remediationVelocityData.js`; see lib.md. Live 2026-09-28: **246 open
exposures, 0 remediated, median time-to-remediate NOT REACHED in 74 observed days**; 0 of 16
firewalls have ever changed version (3,954 version rows, 16 distinct (device, version) pairs);
3 KEV-listed exposures open at least 69 days; 794 advisories testable, 0 reconstructed remediation
events; 638 ms.

⛔ **`survivingPct` IS NEVER RENDERED, AND THAT IS THE WHOLE RISK OF THIS VIEW.** Kaplan–Meier
"survival" is the probability the event has NOT happened — here the event is being patched, so
S(t)=100% means EVERY EXPOSURE IS STILL OPEN: the worst available result wearing the number a
dashboard tints green and puts a tick beside. The view renders `remediatedPct`, which the engine
supplies ALREADY INVERTED so no component does the inversion itself (the call `securityScore.js`
makes about `riskScore`'s polarity, for the same reason). ⛔ A 0% is tinted DANGER, never the
hueless `--unmeasured` treatment — it was measured, so it is a finding, not a gap.

⛔ **TWO CLOCKS, BOTH ALWAYS SHOWN, NEITHER BLENDED.** `daysSinceKnown` (from when SecVault could
first have told you — what an operator is accountable for) beside `daysSincePublished` (from vendor
disclosure — how long the firewall was actually exposed). Live they disagree by months: 59 of 246
exposures were published more than 30 days before SecVault held them, mean 27, **max 276**;
CVE-2025-31514 reads 69 days by our clock and 350 by the vendor's. A single blended figure would be
wrong in both directions at once. ⛔ Every age is a LOWER BOUND — both clocks are left-censored,
the same contract as `vpn_sessions.duration_is_lower_bound`.

⛔ **A FAILED READ RENDERS A REFUSAL, NOT AN EMPTY FLEET.** Nothing numeric appears while a source
failed: a shorter exposure list on this page reads as a fleet that patches better than it does. The
`getRemediationVelocity` throw is caught IN the component rather than left to the page — an
uncaught error in a server component blanks the whole tab, which is the v2.120.0 shape.

⛔ Tab key APPENDED, never inserted — URL contract, `VULN_TABS` is append-only and its FIRST entry
is also the fallback for an unrecognised `?tab=`. ⛔ Inherits `/vulnerability`'s `blocked`
classification in `lib/deviceScopeCoverage.js`: a SCOPED account is refused the whole page, tab
included.

Smoke markers: `How long a vulnerability SecVault knows about stays open` / `Remediation velocity
could not be measured` — an OR because BOTH are successful renders. The purpose line sits AFTER the
failed-read early return, so a refusal can never satisfy the first marker, and neither marker is a
nav label.

## app/(dashboard)/applications/page.js  -> `/applications`  (v2.124.0)

`server` — `ApplicationsPage` — declared business applications, each flow re-checked against the
collected rulebase. Server-renders `evaluateAllApplications(pool)` into
`components/applications/ApplicationBoard.js`; `?days=N` sets the traffic window.

⛔ PERMITTED and USED are SEPARATE COLUMNS and must never be collapsed into one status. PERMITTED
claims "at least one enabled allow rule matches" — never "a packet would pass". USED speaks about the
permitting RULES, never about the flow: no stored rollup carries both flow endpoints, so per-flow
traffic is not answerable at all.
⛔ The orphan figure renders as COVERAGE ("N of M allow rules are claimed by a declared
application"), never as a to-do list, and never using the word "unused" — that is
`ruleAnalysis.js`'s word and it requires a measured zero.
⛔ An all-clear is forbidden while any flow is unverified; the page's answer sentence
(`components/applications/applicationsAnswer.js`) enforces it, the same rule `lib/evidence.js`
applies product-wide.

## app/(dashboard)/work/page.js  -> `/work`  (v2.115.0)

The Work queue. ⛔ **THIS SAID "Fully SERVER-rendered, no client fetch" AND v2.244.15 MADE THAT
HALF FALSE — corrected in the same commit.** The page and the honesty layer are still server-only:
the answer sentence, the ownership strip, the failed-source banner, the truncation banner and the
methodology disclosure all render without JS, which is the property that matters (those banners ARE
the page's honesty layer, and this page is its own headline with nothing else to read while JS
loads). What crossed the boundary is the BAND LIST — `components/work/WorkQueueList.js`, a client
component — because roadmap 89e's row multi-select is inherently stateful. ⛔ Only plain data
crosses it: items are plain engine objects and the band config is declared inside the client file
rather than handed in, because CLAUDE.md records the v2.120.0 outage where a `builder` FUNCTION
passed server→client shipped `/reports` blank past 2,399 passing tests and a clean build.

⛔ **IT NOW ALSO READS `work_item_state` (89e)**, via `loadWorkItemState` + `applyOwnership` +
`sortByOwnership`, and does so HERE rather than inside `gatherWorkQueue` — that separation is what
keeps an owner or a park out of the `work_act_now` dispatcher, whose dedup key is `'work:'` + the
item's own key. ⛔ A failed state read is `null`, never an empty Map, and the board says so while
withholding the assignment controls. ⛔ The summary is still computed on the UNFILTERED list.

Computes segmentation itself and passes it into
`gatherWorkQueue` (most expensive source, kept visible rather than hidden behind the gather list);
a segmentation failure is injected as a failed SOURCE so the queue reports itself incomplete.
⛔ A structural failure renders an explicit "this is not a statement that nothing is outstanding"
empty state, never a reassuring blank page.

⛔ The TENTH source, `application` (v2.124.0), is NOT computed here — unlike segmentation it guards
its own cost inside `gatherApplications`, with a COUNT on `application_flows` standing in front of
the whole-fleet load. If this page ever gains an `evaluateAllApplications()` call of its own, pass
the result in as `opts.applications` rather than letting both run.

## app/(dashboard)/devices/[id]/rules/page.js — usage column (changed v2.189.0)

The `Hits` column became **`Usage`** and now calls `correlateDeviceRules`, so a rule whose device
cannot report a counter shows a log-derived figure with its GRADE instead of a bare em-dash. Before
this, neither `log-id` nor `log-name` appeared anywhere in the product. ⛔ A failed correlation
falls back to hand-built `device`-grade fields — a read failure of OURS must never render as a gap
in the firewall. ⛔ `?sort=hits` is relabelled "(device counter only)": the ORDER BY cannot reach
the rollup, and a sort quietly meaning less than the column it names is the same class of mistake.

## app/(dashboard)/conformance/page.js  -> `/conformance`  (v2.190.0)

A5, the odd-one-out lens. Server-rendered, no API route, no stored verdict. Sidebar: **Risk ->
Conformance** (`IconOddOneOut`).

⛔ **SCOPE-AWARE, AND SCOPE CHANGES THE COHORTS rather than just filtering rows.** An account
granted 2 of the 5 Fortinets gets a cohort of 2, which the engine reports as `insufficient_cohort`
and refuses to draw a majority from. That is the correct answer, not a degraded one: you cannot say
which firewall is the odd one out of a group you cannot see. An UNKNOWN scope renders an explicit
refusal.

⛔ **A DIFFERENCE IS NOT A FAULT** and the subtitle says so. See `lib.md` for the live proof
(`admin-ssh-port`: the minority firewall is the hardened one).

Smoke markers: `In the smaller group` / `Conformance could not be shown` — column headers, not the
nav label the shared shell renders into every page.

## app/(dashboard)/coverage/page.js  -> `/coverage`  (v2.188.0)

The blind-spot register — A2. Fully SERVER-rendered, no client fetch and no API route: reads
`getCoverageRegister(pool, {deviceIds})` and hands the result straight to
`components/devices/CoverageRegister.js`. Sidebar: **Monitor → Coverage** (`IconEyeOff`).

⛔ **SCOPE-AWARE** — one of only five, and `lib/deviceScopeCoverage.js` classifies it `aware`.
The page's whole subject is what is MISSING, so a fleet-wide register shown to a scoped account
would disclose the existence AND the collection health of every firewall outside that scope. It
narrows in SQL via `deviceIds`, never by filtering the returned entries (which would leave the
summary computed over devices the operator cannot see).

⛔ **AN UNKNOWN SCOPE RENDERS AN EXPLICIT REFUSAL, not an empty register.** On this page an empty
result reads as "no blind spots" — the single most misleading thing this product could print — so
the refusal is a distinct branch and says the fleet has not been measured.

⛔ **NOT A SECURITY VERDICT.** "Fully visible" means SecVault can see the firewall and says
nothing about whether it is configured safely. On the reference fleet **0 of 16 devices are fully
covered**, which is why the engine ranks by CONSEQUENCE rather than gap count.

Smoke markers: `Gaps by evidence source` / `Coverage could not be shown` — deliberately NOT the nav
label, which the shared shell renders into every page.

## app/(dashboard)/devices/[id]/changes/page.js — "What Followed These Changes" (A7)

⛔ **RELEASED IN v2.191.0.** This entry read "BUILT, NOT YET RELEASED — `package.json` still
reads 2.190.0" for a whole release AFTER the one that carried it; `releaseNotes['2.191.0']` has
always described it. Corrected 2026-09-28 — a stale "not released" is the same defect as a stale
"not built", and this file records the rule it broke.

A7, change → traffic outcome. Not a new page and **not a new tab**: a section rendered by
`components/analysis/ChangeOutcomeBoard.js` on the EXISTING config-change timeline, from
`getDeviceChangeOutcome(pool, deviceId, ...)` (`lib/engines/changeOutcomeData.js`) over the pure
`lib/engines/changeOutcome.js`. No API route, no stored verdict, no cron job — read-time, the rule
`/segmentation` and `/applications` already follow.

⛔ **ABOVE THE CHANGE LIST, DELIBERATELY.** It is the same set of changes the list underneath
enumerates, seen from the other side. A reader who scrolls the diffs first has already decided
which changes mattered, and the board's most common answer is that it cannot tell them apart from
an ordinary day.

⛔ **THE CONTROL IS THE FEATURE, AND IT IS WHY THIS IS A BOARD AND NOT A PERCENTAGE.** Measured
2026-09-27: 24h either side of a real config change averaged **+13.6%** (61 changes), while 24h
either side of an ORDINARY day averaged **+17.6%** (284 pairs) — *the change-adjacent delta is
smaller than the noise*. A naive version of this feature would have printed 61 plausible
percentages and an operator would have read causation into every one. So every verdict is stated
against that firewall's own measured variability, and the page prints no bare delta.

⛔ **ONE FIREWALL, PASSED AS A ONE-ELEMENT LIST.** The board is fleet-shaped so it can be dropped
on a fleet page later, and `getChangeOutcomes()` (the fleet entry point) exists — but **nothing
calls it outside the tests today**. There is no fleet A7 surface; do not document one.

⛔ **SIX VERDICTS, EACH ITS OWN VISIBLE STATE** (`VERDICTS` in the engine):
`indistinguishable` (the common answer, and NOT "no effect") · `exceeded_normal_variation` ·
`no_traffic_window` · `insufficient_baseline` · `baseline_degenerate` · **`window_incomplete`**.
The last one exists because of the first live run: four changes dated 2026-09-08 — the rollup's own
first day — reported **+814%**, +691% and +239% and cleared every band, because their "before"
window lay in the hours the collector had only just started. It was tested before there was traffic
to test it against.

⛔ **`exceeded` IS NOT "significant" AND NOTHING HERE SAYS "caused".** `OUTCOME_CLAIM` is exported
from the engine and `tests/changeOutcomeBoard.test.js` rejects the causal vocabulary from every
string in the view.

⛔ **A FAILED READ IS NOT AN EMPTY BOARD.** `failures` non-empty suppresses every verdict and count
rather than printing a quiet fleet — zero changes assessed otherwise reads exactly like a fleet
whose changes were all uneventful.

Smoke marker unchanged: the page's marker is still `Configuration Changes` (`scripts/smoke.js`), i.e.
**the sweep does not yet assert that this board rendered.** Worth adding when it gets its version.

## app/(dashboard)/capacity/page.js  -> `/capacity`  (v2.225.0)

Nav label and `PageHeader` title are both **"Bandwidth trend"** (in BOTH header branches, since
`tests/pageTitles.test.js` checks a page's second branch too — a page whose NAME depends on whether
the fleet has data is its own defect). Roadmap Tier 2 "capacity planning", and the label is
deliberately narrower than that: **8 of the 10 forecastable firewalls report no detectable trend**,
so a page promising planning would be promising what the data usually cannot support.

Server component, no client JS, no API route. Reads `lib/engines/capacityForecastData.js` and
renders `components/capacity/BandwidthTrendBoard.js`.

⛔ Classified **`blocked`** in `lib/deviceScopeCoverage.js` even though the page passes
`scope.deviceIds` and handles `SCOPE_STATES.UNKNOWN` in code. Promoting it to `aware` means raising
`AWARE_FLOOR` 6 → 7 **and naming it in the same commit**, which is a deliberate verification step,
not a classification choice — and default-deny means partial coverage must degrade to LESS access.
Worth doing; not done here.

## app/(dashboard)/reports/page.js  -> `/reports`  (v2.120.0, rebuilt v2.121.0)

`server` — `ReportsPage` — the report catalogue. Lists via `visibleReports(caps).map(clientSafe)`
(⛔ never its own array — the page, the route and the registry must not drift) and attaches
`tilesFor(r.id, stats)` per entry, then renders `components/reports/ReportWorkspace.js`.

Two reads in one `Promise.all`: active devices for the firewall picker, and `getReportStats(pool)` —
ONE query for all five reports' headline figures (172ms live), not one per report.

⛔ **Rebuilt in v2.121.0 and the reason was structural, not cosmetic.** It rendered one card per
report — name, paragraph, Download button — which DESCRIBED the reports rather than showing them.
You could not tell whether a report was worth running or whether the fleet had anything for it to
say. Now: a rail of entries with distinct glyphs, and a panel carrying the selected report's live
figures, contents, scope controls and download. The old `components/reports/ReportCard.js` was
deleted, not left in place.

⛔ `clientSafe()` is applied ONCE here, at the list, not per call site. A catalogue entry carries a
lazy `builder` FUNCTION and React refuses to send a function to a client component — in a production
build that failure is a bare digest on a blank page, which is exactly how v2.120.0 shipped.

## `/lifecycle` — OS Branch Support section (v2.229.0)

A fifth section between Support & Licence Renewals and High Availability, rendered by
`components/lifecycle/OsBranchSupport.js` from `loadDeviceBranchSupport()`. One row per active
firewall: branch, four-state support verdict, standard and extended end dates kept in SEPARATE
columns, and whether the date is the vendor's or an aggregator's. ⛔ Its read has its OWN try/catch
outside `getLifecycleData()`'s `Promise.all`, so a server mid-deploy without `os_branch_cycles`
loses the section rather than the page — and the failure is RENDERED, never swallowed into an empty
table.

## `app/(dashboard)/indicators/page.js` -> `/indicators` (indicator watchlist Phase 3, v2.241.0; paginated, filtered and collapsed by source in v2.242.0; charted and given a drill-down in v2.243.0; split into three `?tab=` views in v2.244.0)

Server component, `force-dynamic`. Nav: **Investigate → Indicators**, `requires: 'view_log_search'`.
⛔ The `<PageHeader title="Indicators">` is byte-equal to the nav label — `tests/pageTitles.test.js`
checks BOTH directions, so the two can never be edited apart.

**Why it exists.** The watchlist matcher shipped and was production-verified in v2.238.0/v2.239.1,
and **no operator could use it**: nothing under `app/` or `components/` touched `threat_indicators`
or `indicator_hits`, so an indicator could only be armed by hand-written SQL. This is the read
surface *plus* the minimum entry path, because a read surface over a list nobody can add to renders
the `ABSENCE_CLAIM` for ever. ⛔ **THIS PARAGRAPH SAID "production holds 0 indicators / 0 hits" AND
IT WAS STALE WITHIN A DAY** — measured 2026-12-02: **1,267 indicators in three sources, 405 hit
rows**, which is what made v2.242.0's two defects measurable in the first place.

Layout, **in this order and the order is the argument** (v2.242.0): `PageHeader`, the error banner,
`KpiRow cols={4}` (**Armed**, **Indicators that matched**, **Firewalls with a match**, **Matches
recorded**), the armed-state sentence, `IndicatorCoverageNote`, then **`IndicatorSources`** under
*"Where these indicators came from"*, then *"The watchlist"* — `IndicatorFilters`, the stale-page
note, the filtered note, `IndicatorTable` (with `IndicatorForm` behind it) — then *"Recorded
matches"* with `IndicatorHitList`.

⛔ **AND v2.244.0 SPLIT THE WHOLE THING INTO THREE `?tab=` VIEWS, BECAUSE v2.243.0 LEFT IT
UNREADABLE.** Reported by the user within hours of the deploy: *"Honestly i think the indicator page
is poorly presented. Too much text. Too much scrolling down."* Measured in Chromium against the real
markup and the real `globals.css` at a 1200px container, with production-shaped fixtures (1,266
indicators / 5 matched / 15 matches):

| | px | screens @900 | visible paragraphs |
|---|---:|---:|---:|
| **before** — one stack | 6,167 | **6.9** | 21 |
| **Overview** (default) | 2,017 | **2.24** | 12 (+6 collapsed) |
| Watchlist | 3,666 | 4.07 | 5 |
| Matches | 925 | 1.03 | 2 (+1 collapsed) |

⛔ **THE TEXT WAS THE SYMPTOM; THE ORDERING WAS THE DISEASE.** 75% of all the page's text was
explanatory prose, but the sharper finding was positional: **the page is called "Indicators" and the
list of indicators did not start until y=2,832 — the fourth screen** — behind five analytical
blocks; and **the sources panel, built in v2.242.0 to make 1,266 rows readable, sat at position 8**,
below the charts, 2,349px down. A collapse nobody reaches is not a collapse.

⛔ **THE SPLIT, AND WHAT STAYS ABOVE IT.** `PageHeader`, the **error banner**, the four tiles and
the armed-state sentence render above the strip on EVERY tab. **Overview** (default): the trend, the
two breakdown axes, the drill-down, and the coverage panel. **Watchlist**: the sources panel,
filters, the stale-page note, the filtered note, the table and the form. **Matches**: the hit list.

⛔ **THE BANNER AND THE READS ARE NOT TAB-LOCAL, AND THAT IS THE ONE NEW HAZARD TABS CREATE.** All
eleven reads run on every tab — which is exactly what the page already did, so it is not a new cost
— and every read's failure is reported above the strip whichever tab is active. A banner that
rendered only on the tab owning the broken widget would be a failure invisible from the other two:
this codebase's signature bug wearing a tab. `tests/indicatorTabs.test.js` loops the nine
banner-able reads × three tabs and names the tabs a sentence was missing from; **verified
independently by rendering all three tabs with each read broken in turn.** The mutation that moves
the banner inside the overview fragment fails 10 tests.

⛔ **AN UNRECOGNISED `?tab=` RESOLVES TO THE DEFAULT AND IS NAMED ON SCREEN**, never silently —
`lib/analysisTabs.js` records what silent fall-through cost there. `indicatorTabHref` **MERGES** into
the existing query and changes only `tab`, so a tab click cannot drop a reader's filters or page
number (the `/exposure` rows-per-page defect). `tab` was ALREADY in `NON_FILTER_PARAMS` and gets no
filter def: it narrows no result set, so a removable "tab: overview ×" chip would be meaningless.

⛔ **THE TWO BREAKDOWN AXES NOW SIT ABREAST, AND THE REFUSAL HAD TO BECOME VISIBLE TO ALLOW IT.**
Measured: **both axes total 15 — the same 15 hit rows**, because every row carries both a
`device_id` and a `matched_field`, so adding them gives 30 (twice the truth) and lining up `src_ip`
at 93% against `TSR_EKM` at 47% compares two different questions. Side by side invites exactly that,
so `PARTITION_NOTE` states the CAUSE above the pair and renders only when both axes are present;
each column keeps its own title and its own total; there is **no shared frame, no shared max, no
stretch** (`align-items: flex-start`, so the ragged bottom edge is correct — the v2.222.0 call) and
the gutter is `--s6`, deliberately wider than the rhythm inside a column, because a narrow gutter is
what reads as one chart in two halves. A guard bans `30 matches`, "across both" and "combined total"
from the render and the hover text. **Worth 335px; refused if it could not be made safe.**

⛔ **NO BREAKPOINT AT ALL FOR THAT PAIR** — a flex basis of 380px, so there is no number to fork
with `lib/navLayout.js`'s 1024/1280 and nothing measuring the viewport differently from the nav
script's `innerWidth`. **380 is derived**: the field axis (the worse case) is 402px tall from
380→500px and *grows* as it narrows (420 at 370, 480 at 300), so two columns below that knee cost
more height than standing them abreast saves. Abreast to an 800px container, stacking at 790.

⛔ **`scripts/smoke.js` HAS ONE ENTRY PER TAB, AND WITHOUT THEM THE SWEEP WOULD HAVE PASSED OVER A
DEAD TAB.** Measured on the real render: `'being matched at ingest'` is **ABSENT from the default
tab**, because `IndicatorSources` moved to `?tab=watchlist`. A sweep that only requests `/indicators`
proves one of three views renders and says nothing about the other two. ⛔ Every marker comes from
server-computed props and **none is a page `<h2>`** — "Matches per day", "Where these matches were
recorded" and "Recorded matches" are page-written and would each pass over a widget rendering
nothing. ⛔ **The watchlist tab has NO second required marker for the table, and that gap is stated
rather than papered over**: `IndicatorTable` offers no stable server-computed string (its pager label
is the bare word "indicators", its range moves with the Tor feed, its headers survive an empty
tbody, its Add control is `canWrite`-gated), and a marker that cries wolf gets waived.

⛔ **v2.243.0 INSERTS THREE SECTIONS BETWEEN THE TABLE AND *"Recorded matches"***, in this order:
*"Matches per day"* (`IndicatorMatchTrend`), *"Where these matches were recorded"*
(`IndicatorMatchBreakdown`, the two axes side by side) and *"Indicators that have matched"* — the
drill-down. ⛔ **THE DRILL-DOWN IS THE ONLY ROUTE INTO `/indicators/[id]`.** `IndicatorTable`'s
rows do not link (that component is untouched in this release), so without this section the detail
page would be a capability nobody can reach — the exact sentence this entry's own "Why it exists"
paragraph uses about the matcher before v2.241.0. ⛔ It is the **`matched` filter, not a slice of
the list**: on production that is 5 rows of 1,266, bounded at `MATCHED_DRILLDOWN_LIMIT` (25) with
the bound disclosed. The value cell of the main table is where the link eventually belongs; the
follow-up is recorded rather than half-built.

⛔ **THE TREND WINDOW IS THE ENGINE'S DEFAULT (30 DAYS) AND IS DELIBERATELY NOT A URL PARAMETER.**
Every parameter this page reads has to be a declared filter or a declared non-filter
(`tests/urlFilters.test.js` walks exactly those), and a `days` that narrows nothing in the table
beneath it is neither. The caption states the window it drew, so a fixed 30 days cannot be mistaken
for all of history.

⛔ **ALL FOUR VISUALISATION READS ARE BANNERED LIKE EVERY OTHER READ.** Each widget also renders
its own local gap, which is the honest statement about that figure — but a chart whose only symptom
is a hueless hatched strip is a failure an operator scrolls past, so `getMatchSeries`,
`getArmedCounts`, `getMatchesByFirewall` and `getMatchesByField` each push their `error` into the
page's banner too.

⛔ **ONE READ FAILING MUST NOT SUPPRESS ANOTHER READ'S MEASUREMENT, AND THAT IS NOW PINNED FROM
BOTH SIDES.** Since v2.243.0 TWO places can state a measured absence of matches, fed by two separate
statements: `listRecentHits` behind *"Recorded matches"*, and `listIndicators({matched:'matched'})`
behind the drill-down. The drill-down's absence is gated on its OWN `ok`, so a failed hit-list read
is bannered while the drill-down still states what it measured — dashing it instead would claim
SecVault could not read something it read perfectly, which is the defect v2.242.0 fixed for the four
tiles. `tests/indicatorSurface.test.js` carries both cases (all-failed → no absence sentence
anywhere; mixed → the banner AND the drill-down's own measurement), and both mutations are verified
red. ⛔ Its stub therefore has to **tell the two `listIndicators` calls apart, and it discriminates
on `offset` rather than on `matched`**: `resolveIndicatorWindow` always passes an offset and the
drill-down never does, so keying on the filter value would misroute the TABLE's read the moment a
test exercises `?matched=matched`.
⛔ **THE SOURCES PANEL IS ABOVE THE TABLE AND THAT IS THE WHOLE POINT.** 1,266 indicators render as
TWO rows at the grain curation actually happens at; below the table it would be one more thing to
scroll past, which is the complaint it answers.

⛔ **SEVEN READS SINCE v2.242.0** (`resolveIndicatorWindow` wrapping `listIndicators`,
`listRecentHits`, `getIndicatorCounts`, **`getHitTotals`**, `getHitCoverage`,
**`listIndicatorSources`**), all under one `Promise.all` and each carrying its own failure into the
banner. ⛔ Both new reads are in the error list: a read whose failure is invisible renders as an
em-dash and passes every gate in the repo.

⛔ **THE THREE HIT TILES READ `getHitTotals`, NOT `summariseHits`, AND THAT IS DEFECT 2 OF v2.242.0.**
They were whole-table questions answered from the newest 200 of 405 hit rows and printed as totals;
the true figures were 6 indicators / 9 firewalls / 5,512 matches. `summariseHits` now feeds ONLY
`IndicatorHitList`, which words its summary as being about the rows listed below it.
⛔ **THE TWO READS ARE DECOUPLED AND A TEST PINS IT**: dashing the exact tiles because the 200-row
hit LIST failed would claim SecVault could not read a total it read perfectly.

⛔ **PAGINATED AT 25 WITH AN EXACT TOTAL, WHICH IS DEFECT 1.** The table was silently truncated at
500 of 1,267 — `listIndicators` had always MEASURED `truncated` and the page never read it. Window
resolution is `lib/engines/indicatorWindow.js`'s, because `count(*) OVER ()` rides on a ROW: a
bookmarked `?page=60` past the end returns `{rows: [], total: null}` and would have rendered *"No
indicator has been added"* over 1,266 armed indicators. It clamps to the last page and NAMES both
pages on screen. ⛔ **`searchParams` IS READ PARAMETER BY PARAMETER** (`?.q`, `?.type`, `?.state`,
`?.source`, `?.matched`, `?.page`, `?.limit`) rather than forwarded whole, because
`tests/urlFilters.test.js` walks exactly those reads and a page that resolves them through a helper
is invisible to it.

⛔ **EVERY SUMMARY FIGURE IS COMPUTED OVER THE UNFILTERED SET** — the four reads behind the tiles,
the sentence and the sources panel take no filter at all — **and the page says so on screen when a
filter is narrowing the table beneath them.** There is no default filter: one hiding the 1,265-row
bulk feed would be a filter reading as an all-clear.

⛔ **EVERY TILE PASSES `unmeasured` EXPLICITLY, NOT A GREY COLOUR.** `StatCard` arms its dashed
border from the `unmeasured` prop; v2.228.12 records three callers that rendered a `NotMeasured`
em-dash inside a SOLID border because they encoded the fact in a colour string instead. Each tile's
condition is `=== null`, so a GENUINE ZERO — which on this page is the ordinary healthy state —
renders as a measured 0 and an unreadable count renders dashed with its own reason
(`COUNT_UNREADABLE_REASON` / `HITS_UNREADABLE_REASON`).

⛔ **RBAC FIRST AND IT FAILS CLOSED.** No session, an unknown role and a legacy `viewer` row all
resolve to no capabilities and all three land on `NoAccess`. ⛔ **The page refuses on its own; the
hidden nav entry only stops discovery** — a hidden entry whose URL still works is decoration, not a
boundary (the VPN identity-tab rule). ⛔ The refusal NAMES the data rather than the capability
string: a match record carries the source address, the user the firewall reported and the hostname
contacted, which is the same unredacted log data `/logs` is gated for.

⛔ **`canWrite` IS `can(session, MANAGE_DEVICES)`, COMPUTED HERE AND PASSED DOWN.** It matches the
POST/PATCH/DELETE routes exactly, so the UI gate is never STRICTER than the API it fronts — and
`IndicatorTable` defaults it to `false`, so a future caller that forgets the prop gets the read-only
table rather than a button whose call will 403.

⛔ **ONE `now` FOR THE WHOLE RENDER**, threaded into every row's `indicatorExpiry()` and into
`describeArmedState()`. Two clocks one component apart is how an indicator renders armed in the
table and lapsed in the summary above it.

⛔ **EVERY READ SHARES A `Promise.all` AND EACH CARRIES ITS OWN FAILURE** rather than failing the
page. `armed` is `'unknown'` — never `'empty'` — when a count is null: "nobody has added an
indicator" and "we could not read the list" are opposite facts with opposite first steps.

⛔ **THE PROPS OBJECT IS DEFAULTED (`{ searchParams } = {}`)**, because a bare destructure THROWS on
`undefined` and that is how the surface harness calls it — a page that cannot render without a query
string cannot be rendered by anything that does not know it needs one.

⛔ **AN EMPTY HIT LIST IS NOT AN ALL-CLEAR AND THE PAGE SAYS SO IN WORDS.** `ABSENCE_CLAIM` is
rendered, not implied, and a test rejects *no threats*, *clean*, *all clear*, *secure*, *none found*,
*not present* and *safe*. Only 7 of 17 firewalls send hostname-bearing logs, and Palo Alto writes a
URL row only for `block-url`/`alert` — there is no plain-allow row.

⛔ **HOSTNAME AND IP COVERAGE ARE TWO FIGURES, NEVER AN AVERAGE** — measured 3x apart on production
in ONE window — which is why `coverageNote().blended` is a hard `null` with a test behind it.

⛔ **`blocked` IN `lib/deviceScopeCoverage.js`, WITH BOTH ITS API ROUTES.** The default-deny answer,
not a TODO: it renders hits per firewall and does not narrow by scope. Scope-awareness here is a
design question rather than one `WHERE` clause, because a hit with a NULL `device_id` may have come
from a firewall outside the account's scope.

---

## `app/(dashboard)/indicators/[id]/page.js` -> `/indicators/[id]` (indicator detail + drill-down, v2.243.0)

Server component, `force-dynamic`. **Not in the nav** and reached only from *"Indicators that have
matched"* on `/indicators`. Read `view_log_search`, write `manage_devices`.

**Why it exists.** v2.241.0 gave the watchlist a surface and v2.242.0 made that surface honest at
fleet scale; neither let anybody look at a SINGLE indicator. On production the list is 1,266 rows of
which **five have ever matched**, so the only screen that existed was 1,261 rows of noise around the
five that mattered, with no way into any of them. ⛔ **Visualisation and a drill-down were never in
ANY phase of the proposal** — Phase 4 is the retro sweep, Phase 5 the free feeds, and Phase 3's own
"deliberately did NOT do" list names a work-queue source, an outbound alert type and the sweep, and
says nothing about either. Recorded as `.ai-codex/roadmap.md` **row 83** rather than dressed up as a
deferral.

⛔ **RBAC IS FIRST AND NOTHING IS READ ABOVE IT** — not `params`, not the database. This page
renders MORE unredacted log data than the list does: every distinct value the indicator matched and
every firewall that saw it, on top of the hit rows' `src_user`/`src_ip`/`dst_ip`. The refusal copy is
the list page's **word for word**, because an operator refused on one and not the other would read
the difference as a bug.

⛔ **THREE ANSWERS AN ID CAN GIVE, AND THEY ARE THREE DIFFERENT FACTS.** `getIndicatorById` returns
`{ok: true, row}` for one on the watchlist, `{ok: true, row: null}` for a well-formed id that is not,
and `{ok: false, error}` when it could not look — **which includes a MALFORMED id**, because
`$2::uuid` raises 22P02 and that lands in the catch, and the data layer deliberately refuses to
pre-judge uuid shape in JS rather than manufacture a verdict it did not measure. So:
* `row: null` → an `EmptyState` saying the indicator is **not on the watchlist**. The precedent is
  `/compliance/controls/[slug]`: a curated list legitimately loses entries while links to them
  survive, and a 404 or a throw would make a removed indicator indistinguishable from a broken
  product. **Not a 404 and not a crash.**
* `ok: false` → a read-failure panel. Telling an operator an indicator had been **removed** because a
  query timed out is this codebase's signature bug with a URL attached.

⛔ **SIX SEPARATE READS, NONE DERIVED FROM ANOTHER**: `getIndicatorById`, `getMatchSeries`,
`getArmedCounts`, `getMatchesByFirewall`, `getMatchesByField`, `getObservedValues`, plus the hit
list. Each answers a different question at a different grain, reports its own failure, and renders
that failure as its own gap rather than as a page-wide error — a page that collapsed them would show
one broken query as five em-dashes and pass every gate in this repository.

⛔ **EVERY READ GOES INTO THE ENGINE AS THE WHOLE RESULT OBJECT, NEVER `.rows`.** `{ok: false,
rows: []}` is what a failed read looks like here, so `buildMatchSeries({rows: read.rows, …})` over a
window that WAS watched yields a run of `watched: 0` cells — fabricated measured zeros drawn as
columns standing on the axis — where the whole object yields `unreadable`.

⛔ **THE SAME AGGREGATES THE FLEET PAGE USES, TAKING AN `indicatorId`.** That is what keeps the two
surfaces arithmetically identical rather than two implementations of one question; `getObservedValues`
is the one read that **refuses outright without an id** (it returns `ok: false` before composing any
SQL, because dropping the filter would answer a fleet-wide question under a heading naming one
indicator).

⛔ **`blocked` IN `lib/deviceScopeCoverage.js`**, with its parent and both API routes — the
default-deny ANSWER, not a TODO. A hit whose `device_id` is NULL is a real grain member (an unmanaged
sender), so a scoped account may not be shown unattributed hits either: the sender may be a firewall
outside its scope. ⛔ A dynamic segment still has to compile to a URL pattern, and
`lib/deviceScopePaths.js` asserts `UNMAPPABLE_BLOCKED` is empty at module load, so this entry is
covered by that assertion like every other `[id]`.

⛔ **`scripts/smoke.js` DISCOVERS THE ID, NEVER PINS ONE.** The watchlist here is a 1,265-entry Tor
exit feed whose rows turn over with the feed, so a hardcoded uuid would rot within days and the sweep
would then report the detail page as broken because its fixture went away. It prefers an indicator
that **has matched**, because that is the populated render path.
