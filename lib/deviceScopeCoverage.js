'use strict';
//
// lib/deviceScopeCoverage.js — the register that stops a half-enforced
// boundary from looking like a whole one.
//
// ⛔ THIS FILE EXISTS BECAUSE THE DANGEROUS FAILURE IS SILENT COVERAGE.
// 104 non-test files read device data and there is no chokepoint they share,
// so per-device scoping cannot be retrofitted everywhere in one change. The
// failure mode that would create is not "too little access": it is an
// administrator restricting an account to two firewalls, watching the device
// list obey, and never learning that a report still shows the other fourteen.
// A boundary somebody believes in and that is not there is worse than no
// boundary at all.
//
// So every reachable surface carries one of three classifications, and
// tests/deviceScopeCoverage.test.js fails the build when a route or page
// exists that is on none of them. A new surface is therefore a DELIBERATE
// decision, never a default.
//
//   'aware'          — reads the session's scope and narrows what it returns.
//   'blocked'        — reads device data and does NOT scope it, so a SCOPED
//                      account is refused outright. Unscoped accounts (every
//                      account that exists today) are unaffected.
//   'no-device-data' — nothing here is per-firewall, so scoping does not apply.
//
// ⛔ THE LIST MAY ONLY MOVE ONE WAY. 'blocked' -> 'aware' is the work; the
// reverse is a regression and a test asserts the count never falls. Marking
// something 'aware' without actually narrowing its query is the one mistake
// this register cannot catch by itself, which is why each promotion needs its
// own test alongside.
//
// ⛔ 'blocked' IS A REAL PRODUCT STATE, NOT A TODO. A scoped user meeting one
// gets a clear refusal naming why. That is a smaller product, honestly
// described — the trade this design makes on purpose.

const COVERAGE = Object.freeze({
  'app/api/advisories/[cveId]/conditions/[conditionId]/route.js': 'no-device-data',
  'app/api/advisories/[cveId]/conditions/route.js': 'no-device-data',
  'app/api/advisories/[cveId]/conditions/test/route.js': 'blocked',
  'app/api/analysis/fleet/route.js': 'blocked',
  'app/api/analysis/run/route.js': 'blocked',
  'app/api/applications/[id]/flows/[flowId]/route.js': 'blocked',
  'app/api/applications/[id]/flows/route.js': 'blocked',
  'app/api/applications/[id]/retire/route.js': 'blocked',
  'app/api/applications/[id]/route.js': 'blocked',
  'app/api/applications/from-cloud/route.js': 'blocked',
  'app/api/applications/impact/route.js': 'blocked',
  'app/api/applications/route.js': 'blocked',
  'app/api/auth/[...nextauth]/route.js': 'no-device-data',
  // Reads `users` and `user_mfa` to decide whether the login form shows a
  // code field. Touches no device table, and runs before any session exists,
  // so there is no scope to apply.
  'app/api/auth/mfa/precheck/route.js': 'no-device-data',
  'app/api/compliance/[deviceId]/exceptions/[exceptionId]/route.js': 'blocked',
  'app/api/compliance/[deviceId]/exceptions/route.js': 'blocked',
  'app/api/compliance/[deviceId]/route.js': 'blocked',
  'app/api/compliance/[deviceId]/run/route.js': 'blocked',
  'app/api/compliance/fleet/route.js': 'blocked',
  'app/api/compliance/report/generate/route.js': 'blocked',
  'app/api/compliance/report/pdf/route.js': 'blocked',
  'app/api/credential-profiles/[id]/route.js': 'blocked',
  'app/api/credential-profiles/route.js': 'blocked',
  'app/api/cve/assess/route.js': 'blocked',
  'app/api/cve/fleet/route.js': 'blocked',
  'app/api/devices/[id]/access-path/route.js': 'blocked',
  'app/api/devices/[id]/acknowledgements/route.js': 'blocked',
  'app/api/devices/[id]/analysis/route.js': 'blocked',
  'app/api/devices/[id]/backups/[backupId]/route.js': 'blocked',
  'app/api/devices/[id]/backups/route.js': 'blocked',
  'app/api/devices/[id]/collect/route.js': 'blocked',
  'app/api/devices/[id]/configs/[configId]/baseline/route.js': 'blocked',
  'app/api/devices/[id]/cve-acknowledgements/route.js': 'blocked',
  'app/api/devices/[id]/cve/route.js': 'blocked',
  'app/api/devices/[id]/diffs/[diffId]/route.js': 'blocked',
  'app/api/devices/[id]/diffs/route.js': 'blocked',
  'app/api/devices/[id]/reorder-recommendation/route.js': 'blocked',
  'app/api/devices/[id]/route.js': 'aware',
  'app/api/devices/[id]/rule-change-requests/route.js': 'blocked',
  'app/api/devices/[id]/rules/route.js': 'blocked',
  'app/api/devices/[id]/snmp/route.js': 'blocked',
  'app/api/devices/[id]/snmp/test/route.js': 'blocked',
  'app/api/devices/[id]/test/route.js': 'blocked',
  'app/api/devices/[id]/vpn/route.js': 'blocked',
  'app/api/devices/[id]/zone-classifications/route.js': 'blocked',
  'app/api/devices/route.js': 'aware',
  'app/api/devices/test-smc/route.js': 'blocked',
  'app/api/discovered-devices/[id]/ignore/route.js': 'no-device-data',
  'app/api/discovered-devices/[id]/link/route.js': 'blocked',
  'app/api/discovered-devices/route.js': 'blocked',
  'app/api/events/route.js': 'blocked',
  'app/api/feeds/status/route.js': 'no-device-data',
  'app/api/feeds/sync/route.js': 'no-device-data',
  'app/api/health/route.js': 'no-device-data',
  // ⛔ BLOCKED, AND THAT IS THE DEFAULT-DENY ANSWER RATHER THAN A TODO.
  // `indicator_hits.device_id` names the firewall that saw a match, the list
  // route resolves device NAMES fleet-wide, and neither route narrows by the
  // session's scope — so a scoped account must be refused outright rather than
  // shown which firewalls exist outside its scope. The PAGE is blocked with
  // them: blocking a page and leaving its API open is the exact shape of hole
  // this register exists to prevent.
  // ⛔ A hit whose `device_id` IS NULL is a real grain member (an unmanaged
  // sender), which makes scope-awareness here a genuine design question rather
  // than a `WHERE device_id = ANY($1)` away: a scoped account may not be shown
  // unattributed hits either, since the sender may be a firewall outside its
  // scope. Deliberately not answered in this phase.
  'app/api/indicators/route.js': 'blocked',
  'app/api/indicators/[id]/route.js': 'blocked',
  // ⛔ BLOCKED, NOT AWARE. It lists recent jobs across the WHOLE fleet with
  // device names attached, so a scoped account would learn the names of
  // firewalls outside its scope. Making it scope-aware is possible and is
  // deliberately not done yet: default-deny means partial coverage degrades
  // to LESS access, and a scoped account simply does not get the job panel.
  'app/api/jobs/route.js': 'blocked',
  'app/api/jobs/[id]/route.js': 'blocked',
  'app/api/ldap-mappings/route.js': 'no-device-data',
  'app/api/license/route.js': 'no-device-data',
  // Same reading as its sibling: it reads syslog_events, which carries
  // device_id, so a scoped account must not reach it until the query is
  // scope-aware. ⛔ Blocking the page and leaving its export open is exactly
  // the hole this register exists to prevent.
  'app/api/logs/export/route.js': 'blocked',
  'app/api/logs/search/route.js': 'blocked',
  'app/api/mfa/route.js': 'no-device-data',
  'app/api/notification-channels/[id]/route.js': 'no-device-data',
  'app/api/notification-channels/[id]/test/route.js': 'no-device-data',
  'app/api/notification-channels/route.js': 'no-device-data',
  'app/api/notifications/summary/route.js': 'blocked',
  'app/api/reports/[id]/pdf/route.js': 'blocked',
  // ⛔ BLOCKED, the same call /api/jobs makes: a schedule may carry a
  // device_id and the listing resolves device NAMES fleet-wide, so a scoped
  // account would learn which firewalls exist outside its scope. Neither
  // route is scope-aware, and default-deny means partial coverage must
  // degrade to LESS access, never more.
  // ⛔ BLOCKED. `customReportData` transitively reaches every device's rulesets and
  // assessments to build its sections, and `/reports` plus every other
  // `/api/reports*` surface is already blocked. Default-deny means partial coverage
  // degrades to LESS access, never more.
  'app/api/custom-reports/route.js': 'blocked',
  'app/api/custom-reports/[id]/route.js': 'blocked',
  'app/api/reports/schedules/route.js': 'blocked',
  'app/api/reports/schedules/[id]/route.js': 'blocked',
  'app/api/rule-change-requests/[id]/export/route.js': 'blocked',
  'app/api/rule-change-requests/[id]/route.js': 'blocked',
  'app/api/saved-views/[id]/route.js': 'no-device-data',
  'app/api/saved-views/route.js': 'blocked',
  'app/api/search/route.js': 'blocked',
  'app/api/segmentation/route.js': 'blocked',
  'app/api/settings/password/route.js': 'no-device-data',
  'app/api/settings/route.js': 'no-device-data',
  'app/api/system/console-url/route.js': 'no-device-data',
  // Entra tenant configuration: writes three values to .env.local and
  // reads none of them back. It touches no device table at all.
  'app/api/system/entra/route.js': 'no-device-data',
  'app/api/system/session-policy/route.js': 'no-device-data',
  'app/api/system/tls/route.js': 'no-device-data',
  'app/api/system/update-available/route.js': 'no-device-data',
  'app/api/system/update-status/route.js': 'blocked',
  'app/api/system/update/route.js': 'blocked',
  'app/api/topology/graph/route.js': 'blocked',
  'app/api/topology/path-query/route.js': 'blocked',
  'app/api/users/[id]/mfa/route.js': 'no-device-data',
  // Reads `devices` only to validate that the ids being granted exist. Blocked
  // rather than aware: a SCOPED super_admin granting scopes outside their own
  // is an edge nobody has asked for, and guessing at it would be inventing a
  // policy rather than implementing one.
  'app/api/users/[id]/device-scope/route.js': 'blocked',
  'app/api/users/[id]/route.js': 'no-device-data',
  'app/api/users/route.js': 'no-device-data',
  'app/api/vpn/detections/export/route.js': 'blocked',
  'app/api/vpn/fleet/route.js': 'blocked',
  // ⛔ BOTH 'blocked', AND IT IS NOT A FORMALITY HERE. A work-queue item key
  // EMBEDS A DEVICE ID for most sources ('licence:<uuid>',
  // 'coverage-stale:<uuid>', 'collection:<uuid>'), so a scoped account could
  // learn which firewalls exist by assigning keys and reading which ones come
  // back — and the acknowledge route writes to config_diffs on a named
  // firewall. Default-deny means partial coverage degrades to LESS access.
  'app/api/work/acknowledge/route.js': 'blocked',
  'app/api/work/ownership/route.js': 'blocked',
  'app/(dashboard)/alerts/page.js': 'blocked',
  'app/(dashboard)/analysis/page.js': 'blocked',
  'app/(dashboard)/applications/page.js': 'blocked',
  'app/(dashboard)/compliance/[deviceId]/checks/[findingId]/page.js': 'blocked',
  'app/(dashboard)/compliance/[deviceId]/page.js': 'blocked',
  'app/(dashboard)/compliance/[deviceId]/print/page.js': 'blocked',
  'app/(dashboard)/compliance/[deviceId]/standards/page.js': 'blocked',
  // ⛔ BLOCKED, not aware. The bandwidth forecast is PER DEVICE, so a scoped account
  // would learn the traffic volume and growth of firewalls outside its scope. Making
  // it `aware` is a deliberate piece of work (re-read the scope on every query and
  // raise AWARE_FLOOR in the same commit), not a classification choice — and
  // default-deny means partial coverage degrades to LESS access, never more.
  'app/(dashboard)/capacity/page.js': 'blocked',
  // ⛔ BLOCKED, like every other compliance surface. It names firewalls
  // fleet-wide (the failing list under each control) and counts them in
  // every cell, so a scoped account must not be served it until the page
  // learns to narrow its gather. Default-deny: partial coverage degrades
  // to LESS access, never more.
  'app/(dashboard)/compliance/exceptions/page.js': 'blocked',
  'app/(dashboard)/compliance/controls/page.js': 'blocked',
  'app/(dashboard)/compliance/controls/[slug]/page.js': 'blocked',
  'app/(dashboard)/compliance/page.js': 'blocked',
  // ⛔ AWARE. The register's whole subject is what is MISSING, so a fleet-wide
  // one shown to a scoped account would disclose both the existence and the
  // collection health of every firewall outside that scope. It narrows in
  // SQL via getCoverageRegister's `deviceIds`, and an UNKNOWN scope renders
  // an explicit refusal rather than an empty register -- on this page an
  // empty result would read as 'no blind spots'.
  // ⛔ AWARE, AND SCOPE CHANGES THE COHORTS RATHER THAN JUST FILTERING ROWS.
  // An account granted 2 of the 5 Fortinets gets a cohort of 2, which the
  // engine reports as `insufficient_cohort` and refuses to draw a majority
  // from. That is the correct answer: you cannot say which firewall is the
  // odd one out of a group you cannot see.
  'app/(dashboard)/conformance/page.js': 'aware',
  'app/(dashboard)/coverage/page.js': 'aware',
  'app/(dashboard)/devices/[id]/analysis/page.js': 'blocked',
  'app/(dashboard)/devices/[id]/changes/page.js': 'blocked',
  'app/(dashboard)/devices/[id]/page.js': 'aware',
  'app/(dashboard)/devices/[id]/rules/page.js': 'blocked',
  'app/(dashboard)/devices/[id]/snmp/page.js': 'blocked',
  'app/(dashboard)/devices/[id]/vpn/page.js': 'blocked',
  'app/(dashboard)/devices/discovered/page.js': 'blocked',
  'app/(dashboard)/devices/new/page.js': 'blocked',
  'app/(dashboard)/devices/page.js': 'aware',
  'app/(dashboard)/exposure/page.js': 'blocked',
  // ⛔ BLOCKED with its two API routes above, for the reason stated there. It
  // renders the hit list per firewall, so an unscoped gather would name the
  // whole fleet to a scoped account.
  'app/(dashboard)/indicators/page.js': 'blocked',
  // ⛔ BLOCKED WITH ITS PARENT, AND IT RENDERS STRICTLY MORE OF THE SAME DATA:
  // every distinct value one indicator matched, every firewall that saw it, and
  // the hit rows themselves. Same reasoning as the three surfaces above, same
  // default-deny ANSWER rather than a TODO.
  // ⛔ A DYNAMIC SEGMENT STILL HAS TO COMPILE TO A URL PATTERN. A `blocked`
  // surface that maps to no pattern is an unenforceable refusal, which is why
  // `lib/deviceScopePaths.js` asserts `UNMAPPABLE_BLOCKED` is empty at module
  // load — this entry is covered by that assertion like every other `[id]`.
  'app/(dashboard)/indicators/[id]/page.js': 'blocked',
  'app/(dashboard)/lifecycle/page.js': 'blocked',
  'app/(dashboard)/logs/page.js': 'blocked',
  'app/(dashboard)/page.js': 'blocked',
  'app/(dashboard)/reports/page.js': 'blocked',
  'app/(dashboard)/segmentation/page.js': 'blocked',
  'app/(dashboard)/settings/page.js': 'no-device-data',
  'app/(dashboard)/topology/page.js': 'blocked',
  'app/(dashboard)/vpn/page.js': 'blocked',
  'app/(dashboard)/vulnerability/advisories/[cveId]/conditions/page.js': 'blocked',
  'app/(dashboard)/vulnerability/advisories/[cveId]/page.js': 'blocked',
  'app/(dashboard)/vulnerability/advisories/page.js': 'blocked',
  'app/(dashboard)/vulnerability/cve/[cveId]/page.js': 'blocked',
  'app/(dashboard)/vulnerability/page.js': 'blocked',
  'app/(dashboard)/work/page.js': 'blocked',
});

// ⛔ TEN SURFACES WERE RECLASSIFIED 'no-device-data' -> 'blocked' AFTER REVIEW.
// Each serves fleet-wide per-device data — names, UUIDs, management addresses —
// from an IMPORTED engine rather than from a query written in the surface file.
// The completeness test only ever grepped the surface file itself, so every one
// of them scored zero matches and passed while leaking. That is the
// guard-that-cannot-fire pattern aimed at the one test standing between a
// scoped account and the rest of the fleet, and it is why the test now follows
// imports.
const CLASSIFICATIONS = Object.freeze(['aware', 'blocked', 'no-device-data']);

/** Surfaces a SCOPED session may reach. Unscoped sessions reach everything. */
function isScopeAware(surface) {
  return COVERAGE[surface] === 'aware';
}

/** Does this surface deal in per-firewall data at all? */
// ⛔ SURFACES THAT REACH DEVICE DATA THROUGH AN IMPORT, AND ARE STILL
// CLASSIFIED 'no-device-data' — ON PURPOSE, WITH A REASON EACH.
//
// The register's own check reads only the surface FILE. A route whose device
// query lives one import away was invisible to it, and six were: every
// /api/applications route imported applicationViewData (which evaluates
// declared flows against each device's collected rulebase) while the PAGE those
// routes back was already `blocked`, and credential-profiles/[id] was open
// while its own collection route beside it was blocked. Blocking a page and
// leaving its API open is the exact shape of hole this register exists to
// prevent, and only a transitive check could see it.
//
// What remains is listed here rather than suppressed, because "the checker
// reports nothing" and "the checker was told to ignore these" must not look
// alike. Each entry states what the import actually carries.
const TRANSITIVE_ALLOWED = Object.freeze({
  // Writes an audit line that may name a device; returns none to the caller.
  'app/api/mfa/route.js': 'writes activity_log only',
  'app/api/system/tls/route.js': 'writes activity_log only',
  // Entra tenant configuration. Writes an audit line with no device, and
  // SELECTs actor/detail/occurred_at from activity_log to list refused
  // sign-ins — never device_id, and never joined to a device table. The only
  // reason it trips the transitive check is that activityLog CAN name a device
  // for other callers.
  'app/api/system/entra/route.js': 'activity_log only, no device columns',
  // The auth route records a refused Entra sign-in. Passes no deviceId at all,
  // and reads nothing device-shaped.
  'app/api/auth/[...nextauth]/route.js': 'writes activity_log only',
  'app/api/users/[id]/mfa/route.js': 'writes activity_log only',
  // Reads a COUNT of active devices for the licence limit. ⛔ This is a real,
  // accepted residual: a scoped account learns how many firewalls exist beyond
  // its scope. GET /api/license is deliberately open to every signed-in user
  // (the subscription banner needs it, and an operator who cannot see "lapses
  // in nine days" is the one still using it on day ten). Blocking it would
  // remove that banner for scoped accounts to hide an integer.
  'app/api/license/route.js': 'device COUNT only, for the licence limit',
  'app/api/settings/route.js': 'device COUNT only, for the licence limit',
  'app/api/users/route.js': 'device COUNT only, for the licence limit',
  // Feed sync status. The cloud-catalogue engine it reaches can match rules to
  // providers, but these two routes return per-FEED status rows and no
  // per-firewall result.
  'app/api/feeds/status/route.js': 'feed sync status, no per-device rows',
  'app/api/feeds/sync/route.js': 'feed sync status, no per-device rows',
});

function touchesDeviceData(surface) {
  return COVERAGE[surface] === 'aware' || COVERAGE[surface] === 'blocked';
}

function countByClassification() {
  const out = { aware: 0, blocked: 0, 'no-device-data': 0 };
  for (const v of Object.values(COVERAGE)) out[v] += 1;
  return out;
}

module.exports = {
  COVERAGE,
  CLASSIFICATIONS,
  TRANSITIVE_ALLOWED,
  isScopeAware,
  touchesDeviceData,
  countByClassification,
};
