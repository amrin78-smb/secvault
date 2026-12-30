// lib/adapters/forcepoint/index.js
// CommonJS ONLY — required (via lib/adapters/index.js) by services/engine-worker.js
// under plain node.
//
// This module implements ONLY the FirewallAdapter interface. The shared collect
// pipeline (device_versions / firewall_rules / device_configs persistence plus
// the Phase 5/6 hooks) lives in lib/adapters/index.js — do not add storage
// logic here.
//
// See CLAUDE.md "Forcepoint SMC Integration" — in particular the Pool Warning:
// testConnectivity() and any function touching credStore/DB must always receive and
// use the `pool` parameter, even though it looks like a pure connectivity check.

const { FirewallAdapter } = require('../interface');
const credStore = require('../../credStore');
const smc = require('./smc');
const proto = require('./smcProtocol');
const sessionRegistry = require('./smcSessionRegistry');
const parser = require('./parser');
const ruleModel = require('./smcRuleModel');
const { parseSnmpCredential } = require('../snmpCredential');
const { createSession, getMetrics, walkSubtree, closeSession } = require('../../snmpClient');

// SNMP OIDs for getSnmpMetrics() — a DELIBERATE, explicitly-approved exception
// to this file's own "never SSH/never talk to the engine directly, only the
// SMC" rule (see CLAUDE.md's "SNMP Monitoring" section): Forcepoint NGFW SNMP
// agents run per-engine, not on the SMC, so this one method polls
// this.device.snmp_host directly. Every OTHER method in this file
// (testConnectivity/getVersion/getRules/getConfig/getObjects) is completely
// untouched and still goes exclusively through smc.js — do not change that.
//
// Unlike cisco_asa/index.js's SNMP OIDs (confirmed against Cisco's own
// current MIB reference), FORCEPOINT-NGFW-ENGINE-MIB (the modern MIB name,
// 6.11+) was searched for during this feature's build and only its TRAP
// definitions were found documented publicly — no polled-metric OID catalog
// for that MIB. What WAS found, and is used below: the older
// STONESOFT-FIREWALL-MIB (Forcepoint NGFW was formerly "Stonesoft" — NGFW
// engines still ship/support this MIB per Forcepoint's own SNMP docs), via
// two independent third-party MIB-browser sites (mibbrowser.online and
// mibs.observium.org) that parsed the real MIB file and agreed exactly on
// every numeric OID below — not a single uncorroborated guess, but still
// NOT confirmed against a live engine's actual SNMP responses, which is
// exactly why lowConfidence is forced true unconditionally for this vendor
// regardless of source quality (see the method comment below).
//
// - sysUpTime.0 (MIB-II, RFC 1213) — universal, no vendor-specific doc needed.
// - fwCpuTotal (STONESOFT-FIREWALL-MIB), table column
//   1.3.6.1.4.1.1369.5.2.1.11.1.1.3 under fwCpuStatsTable, indexed by
//   fwCpuStatsId — per the MIB's own object description, index/id "0" is
//   "designed for total values" (i.e. the whole-engine aggregate, not one
//   core). Walked rather than GET'd at a guessed ".0" instance suffix,
//   picking the row whose OID ends in ".0" if present, else the first row —
//   "search deep, don't assume the exact instance," the same posture this
//   codebase already applies to doc-derived Palo Alto/Fortinet paths.
// - fwMemBytesTotal / fwMemBytesUsed (STONESOFT-FIREWALL-MIB),
//   1.3.6.1.4.1.1369.5.2.1.11.2.4 / .11.2.5 under fwMemoryInfo — walked (not
//   GET'd at a bare ".0") for the same "don't assume, confirm the shape via
//   the raw response" reason; both sources describe these as scalar-like,
//   but neither had the formal INDEX clause to confirm with certainty.
// - fwConnNumber (STONESOFT-FIREWALL-MIB), 1.3.6.1.4.1.1369.5.2.1.4 — "Number
//   of current connections," used for sessionCount. Same walk-not-guess
//   treatment.
//
// Sources: https://mibbrowser.online/mibdb_search.php?mib=STONESOFT-FIREWALL-MIB
// and https://mibs.observium.org/mib/STONESOFT-FIREWALL-MIB/ (independently
// agreeing), cross-checked against Forcepoint's own SNMP docs confirming NGFW
// engines still carry Stonesoft-era MIBs
// (https://help.forcepoint.com/ngfw/en-us/6.10.100/GUID-6D0B949F-CA4E-4EEF-BAB4-AF7C248D9EB7.html).
const FORCEPOINT_SNMP_OID = {
  sysUpTime: '1.3.6.1.2.1.1.3.0',
};
const FW_CPU_TOTAL_TABLE_BASE = '1.3.6.1.4.1.1369.5.2.1.11.1.1.3'; // fwCpuTotal
const FW_MEM_TOTAL_BASE = '1.3.6.1.4.1.1369.5.2.1.11.2.4'; // fwMemBytesTotal
const FW_MEM_USED_BASE = '1.3.6.1.4.1.1369.5.2.1.11.2.5'; // fwMemBytesUsed
const FW_CONN_NUMBER_BASE = '1.3.6.1.4.1.1369.5.2.1.4'; // fwConnNumber

let forcepointSnmpDebugLogged = false;

// Picks the "total" row from a walked table: the row whose OID ends in the
// literal index 0 (per fwCpuStatsId's own description, "designed for total
// values"), falling back to the first row returned when no such index is
// present — never guesses a value when the rows array is empty.
function pickTotalRow(rows) {
  if (!Array.isArray(rows) || rows.length === 0) return null;
  const totalRow = rows.find((r) => typeof r.oid === 'string' && r.oid.endsWith('.0'));
  return totalRow || rows[0];
}

function numericOrNull(value) {
  if (value === null || value === undefined) return null;
  const n = Number(value);
  return Number.isNaN(n) ? null : n;
}

class ForcepointAdapter extends FirewallAdapter {
  constructor({ device, pool }) {
    super({ device, pool });
  }

  // Builds the SMC connection descriptor, decrypting the stored API key via credStore.
  // Always uses this.pool — never omit it (CLAUDE.md Pool Warning).
  async _getConn() {
    const apiKey = await credStore.getCredential(this.device.id, 'smc_api', this.pool);
    if (!apiKey) {
      throw new Error(
        `No SMC API key credential found for device ${this.device.id} — save credentials before connecting.`
      );
    }

    return {
      smcHost: this.device.smc_host,
      smcPort: this.device.smc_port || 8082,
      apiKey,
      // ⛔ NEVER DEFAULTED SILENTLY (F6). Carried through as whatever the device
      // row holds — including null — so smcProtocol.buildLoginBody() can report
      // whether the "Shared Domain" fallback was used rather than hiding it.
      domain: this.device.smc_domain || null,
      allowSelfSignedSsl: this.device.allow_self_signed_ssl !== false,
    };
  }

  // Runs `fn` against a session SHARED BY EVERY ENGINE ON THIS SMC, releasing the
  // lease (and logging out when it is the last one) whatever happens.
  //
  // ⛔ THE SESSION IS KEYED ON THE SMC, NOT THIS DEVICE (AMENDMENT 2). One SMC
  // fronts many engines, each its own device row, and collectAndStore() runs per
  // device — so a per-device session means one logon per engine per method, none
  // closed. See smcSessionRegistry.js.
  async _withSession(fn) {
    const conn = await this._getConn();
    return sessionRegistry.withSession(conn, fn);
  }

  // → { ok, latency_ms, message, ... } — must never throw.
  //
  // ⛔ THIS NOW PROVES THE API KEY WORKS (F5). It used to call GET /api, which
  // the guide's own logon sequence reads BEFORE authenticating — so it answered
  // "Connected" for a wrong key, a revoked API client, or a client with no
  // permissions. It now performs the full documented exchange: log in, read one
  // harmless element, log out.
  //
  // ⛔ EVERY FAILURE IS NAMED. A connectivity check that says only "failed" sends
  // the operator to guess between a closed port, a routing problem, a
  // certificate, a key and a role — which are five different fixes.
  async testConnectivity() {
    const startedAt = Date.now();
    let conn;
    try {
      conn = await this._getConn();
    } catch (err) {
      // A missing credential is not a connectivity result; say so plainly.
      return { ok: false, latency_ms: null, message: err.message, category: 'no_credential' };
    }

    try {
      return await sessionRegistry.withSession(conn, async (session) => {
        const probe = await smc.probeAuthorizedRead(session);
        if (!probe.ok) {
          return {
            ok: false,
            latency_ms: Date.now() - startedAt,
            category: probe.reason,
            message: `${probe.message} ${proto.describeDomain(session)}`,
            domainUsed: session.domainUsed,
            domainConfigured: session.domainConfigured,
            apiVersion: session.version,
          };
        }

        return {
          ok: true,
          latency_ms: Date.now() - startedAt,
          message:
            `Connected — logged in to the SMC API (version ${session.version}), read one element ` +
            `and logged out. ${proto.describeDomain(session)}`,
          apiVersion: session.version,
          offeredVersions: session.offeredVersions,
          domainUsed: session.domainUsed,
          domainConfigured: session.domainConfigured,
        };
      });
    } catch (err) {
      return {
        ok: false,
        latency_ms: Date.now() - startedAt,
        category: err.category || 'other',
        // Already classified and already scrubbed of the API key by smc.js.
        message: proto.scrubSecret(err.message, conn.apiKey),
      };
    }
  }

  // Resolves the ONE engine element on this SMC server that IS this device — see
  // CLAUDE.md Bug 1 / parser.findEngineByIdentity. smc.getEngines(conn) returns EVERY
  // engine on the whole SMC server unfiltered; a positional engines[0] pick silently
  // collapses every device pointed at this smc_host onto whichever engine happens to be
  // first in the listing. THROWS (naming the candidate engine names found on the
  // server) rather than falling back to any positional pick — mirrors
  // lib/adapters/checkpoint/index.js's gateway-identity resolution: storing nothing is
  // recoverable, storing the wrong engine's data silently is not.
  async _resolveEngine(session) {
    const listing = await smc.getEngines(session);
    const engines = listing.engines;
    const engine = parser.findEngineByIdentity(engines, this.device);
    if (!engine) {
      // ⛔ A TRUNCATED OR PARTLY-REFUSED LISTING MUST NOT READ AS "WRONG NAME"
      // (F10/F12). The old message said only "no engine matches by name", which
      // sends the operator to rename a device when the real cause may be that
      // the listing was capped, or that their Viewer role was refused one engine
      // type. Those are different fixes, so the reason is named.
      const caveats = [];
      if (listing.partial) {
        caveats.push(
          `⚠ this engine listing is INCOMPLETE (${listing.partialReasons.join(', ')}), so the ` +
            'engine may exist and simply not be visible here'
        );
      }
      if (listing.absentTypes.length) {
        caveats.push(`engine types this SMC does not publish: ${listing.absentTypes.join(', ')}`);
      }
      throw new Error(
        `No engine on SMC ${session.conn.smcHost} matches device "${this.device.name}" by name ` +
          `(candidates found on the server: ${parser.describeEngineCandidates(engines)}). Refusing ` +
          'to guess — collecting another engine\'s version/rules/config would silently report the ' +
          'wrong physical firewall\'s data for this device. Fix: make the SecVault device name ' +
          'exactly match the engine element\'s name on the SMC server, then re-run the collection.' +
          (caveats.length ? ` — ${caveats.join('; ')}.` : '')
      );
    }
    return engine;
  }

  // → { version_string, version_tuple, model }
  async getVersion() {
    return this._withSession(async (session) => {
      const engine = await this._resolveEngine(session);
      return parser.parseEngineVersion(engine);
    });
  }

  // → NormalizedRule[]
  // → NormalizedRule[]
  //
  // ⛔ REBUILT AGAINST THE REAL RULE MODEL (v2.246.0). Access and NAT rules are
  // SUB-RESOURCES of the policy: fw_ipv4_access_rules / fw_ipv6_access_rules /
  // fw_ipv4_nat_rules / fw_ipv6_nat_rules are links, each resolving to a list of
  // {href,name,type} stubs with every rule body behind its own GET. The previous
  // implementation expected an inline array and threw on every real policy.
  async getRules() {
    return this._withSession(async (session) => {
      const engine = await this._resolveEngine(session);

      // Policy resolution stays identity-based: the matched engine's OWN policy
      // reference, never a positionally-picked policy from the server's full
      // list. Storing another firewall's ruleset silently is not recoverable.
      let policyHref =
        (engine.fw_policy && (engine.fw_policy.href || engine.fw_policy)) ||
        (engine.policy && (engine.policy.href || engine.policy)) ||
        null;
      if (policyHref && typeof policyHref !== 'string') policyHref = null;

      if (!policyHref) {
        throw new Error(
          `Forcepoint rule collection failed for device ${this.device.id} ("${this.device.name}") — ` +
            'no policy reference (checked fw_policy, policy) was found on the matched engine ' +
            `element (raw keys present: ${JSON.stringify(Object.keys(engine || {}))}). Refusing to ` +
            "fall back to a positionally-picked policy from the server's full policy list — that " +
            "could silently store an unrelated device's ruleset."
        );
      }

      const policyElement = await smc.getElement(session, policyHref, { rel: 'fw_policy' });
      if (!policyElement || typeof policyElement !== 'object' || Array.isArray(policyElement)) {
        throw new Error(
          `Forcepoint rule collection failed for device ${this.device.id} ("${this.device.name}") — ` +
            'the assigned policy href resolved but returned no usable policy element. Refusing to ' +
            'treat that as "this device has zero rules" — the stored ruleset is left untouched.'
        );
      }

      const { collections, policyHref: selfHref, hasTemplate } =
        await smc.getPolicyRuleCollections(session, policyElement);

      const assembled = ruleModel.assembleRuleset(collections, {
        policyHref: selfHref || policyHref,
        hasTemplate,
      });

      const [networkElements, serviceElements] = await Promise.all([
        this._fetchCatalog(session, 'network_elements', 5000),
        this._fetchCatalog(session, 'service_elements', 5000),
      ]);

      const { rules, fieldGaps } = parser.parseRuleRecords(
        assembled.rules,
        networkElements || [],
        serviceElements || []
      );

      // ⛔ A RULESET THAT COULD MAKE THE ANALYSIS LIE IS NOT STORED (AMENDMENT 5).
      // collectAndStore() DELETEs firewall_rules and reinserts, and every engine
      // downstream reads the result as the complete, ordered rulebase. There is
      // no column yet to carry "this is partial", so until the shared pipeline
      // can honour one (the collectAndStore/diff/analysis change raised
      // separately), the only honest enforcement is to refuse the write.
      //
      // ⛔ TWO DISTINCT CAUSES, NEVER SUMMED, because they are different faults:
      //   · MISSING      — a rule that exists could not be read (403, cap,
      //     unrecognised paging, unreadable body, unreadable match field). The
      //     ruleset would be SHORTER than the real one, so every absence-based
      //     finding is unsound: "no any-any rule here" may mean we never saw it.
      //   · ORDER UNKNOWN — every rule was read, but the evaluation order across
      //     a policy and its template could not be established. Nothing is
      //     hidden; what is wrong is the SEQUENCE, which is precisely what
      //     shadow / redundant / reorder_candidate are computed from.
      const reasons = [...assembled.partialReasons, ...fieldGaps.map((g) => `missing:${g}`)];
      if (reasons.length > 0) {
        const skipped = assembled.skipped + (session.skipped ? session.skipped.length : 0);
        throw new Error(
          `Forcepoint rule collection for device ${this.device.id} ("${this.device.name}") read ` +
            `${rules.length} rule(s) and ${assembled.sections.length} rule section(s), but the ` +
            'ruleset is INCOMPLETE and has not been stored. Reasons: ' +
            `${reasons.join('; ')}. Skipped elements: ${skipped}. ` +
            (assembled.orderUnknown
              ? 'This policy is based on a template policy, and neither the SMC API guide nor ' +
                "Forcepoint's own client exposes where the template's insert point places this " +
                "policy's own rules — so the combined evaluation order cannot be established. " +
                'Shadow, redundancy and reorder findings are computed from that order, so a ' +
                'guessed sequence would produce confident wrong answers. '
              : '') +
            'The previously stored ruleset is left untouched.'
        );
      }

      return rules;
    });
  }

  // Shared by getRules() and getObjects(): resolve a server-wide catalog from the
  // entry-point list, capped, with a 403 recorded and skipped rather than thrown.
  // Returns null when the catalog could not be read at all, which the caller
  // treats as "no names to resolve against" rather than as an empty catalog.
  async _fetchCatalog(session, rel, cap) {
    const resolved = proto.resolveEntryPoint(session.entryPoints, rel);
    if (!resolved.ok) {
      console.warn(`[Forcepoint] this SMC publishes no \`${rel}\` entry point.`);
      return null;
    }
    try {
      const listing = await smc.fetchList(session, resolved.href, { rel, cap, allow403: true });
      if (listing.forbidden) {
        console.warn(`[Forcepoint] the API client is not permitted to read \`${rel}\`.`);
        return null;
      }
      return listing.items;
    } catch (err) {
      console.warn(`[Forcepoint] failed to fetch \`${rel}\`: ${err.message}`);
      return null;
    }
  }

  // → { raw: string, parsed: object }
  async getConfig() {
    return this._withSession((session) => this._getConfigInSession(session));
  }

  async _getConfigInSession(session) {
    const engine = await this._resolveEngine(session);

    // Re-fetch the engine's full element via its own href to make sure we have the
    // complete, current element (getEngines() may already have done this, but the
    // href is always authoritative per HATEOAS — never assume the cached copy is fresh).
    let fullEngineElement = engine;
    if (engine.href) {
      try {
        const refetched = await smc.getElement(session, engine.href, { rel: engine.__rel });
        if (refetched) fullEngineElement = refetched;
      } catch (err) {
        console.warn(
          `[Forcepoint] Failed to re-fetch full engine element for device ${this.device.id}: ${err.message}`
        );
        fullEngineElement = engine;
      }
    }

    // ⛔ Redact before storing — see CLAUDE.md Bug 3. device_configs.config_raw/
    // config_parsed are GRANT SELECT'd to claude_readonly/nocvault_readonly, the same
    // roles CLAUDE.md bars from device_credentials; every other adapter in this
    // codebase redacts before persisting, this one previously didn't at all.
    const redactedElement = parser.redactEngineElement(fullEngineElement);
    const { raw, parsed } = parser.parseConfig(redactedElement);

    // Task 2 (2026-07-30, doc-derived — see parser.js:detectVpnGatewayConfigured):
    // tri-state "does this engine have an SMC VPN gateway identity configured"
    // signal, computed from data already in hand (no extra SMC call). Reads
    // from the already-redacted element — internal_gateway is a href/id field,
    // not secret-shaped, so redaction never removes it.
    const vpnGatewayConfigured = parser.detectVpnGatewayConfigured(redactedElement);

    // Task 3 (2026-07-30, doc-derived — resolved from the server's own
    // `admin_user` entry point since the 2026-12-30 rewrite, see
    // parser.js:summarizeAdministrators): SMC-managed administrator account
    // listing. Server-wide, not per-engine (see summarizeAdministrators'
    // comment). Best-effort: a failure here must never break config
    // collection — getConfig()'s overall success still gates Phase 6
    // diff/backup and Phase 7 compliance, neither of which depends on this
    // field existing. Redacted through the SAME redactEngineElement pass as
    // the engine element itself before any field is read off it, per
    // CLAUDE.md's "any new raw element data added to config_parsed must flow
    // through the same redaction path" rule.
    //
    // ⛔ THE `admin_user` ELEMENT TYPE IS UNVERIFIED. A full-text search of the
    // 7.4 API User Guide does not mention it; it comes from Forcepoint's own
    // Python client's element naming. So it is resolved from the SERVER'S OWN
    // ENTRY-POINT LIST (F2) and simply skipped when this SMC does not publish
    // it — never requested at a guessed path, and never reported as "no
    // administrators" when the truth is "we could not ask".
    let smcAdministrators = null;
    const adminRel = proto.resolveEntryPoint(session.entryPoints, 'admin_user');
    if (!adminRel.ok) {
      console.warn(
        '[Forcepoint] getConfig(): this SMC publishes no `admin_user` entry point, so the ' +
          'administrator listing was not collected. Reported as unknown, not as zero accounts.'
      );
    } else {
      try {
        const listing = await smc.fetchList(session, adminRel.href, {
          rel: 'admin_user',
          cap: 500,
          allow403: true, // a Viewer may legitimately not see administrator accounts
        });
        if (listing.forbidden) {
          console.warn(
            '[Forcepoint] getConfig(): the API client is not permitted to read administrator ' +
              'accounts. Reported as unknown, not as zero accounts.'
          );
        } else {
          const redactedAdminElements = parser.redactEngineElement(listing.items);
          smcAdministrators = parser.summarizeAdministrators(redactedAdminElements);
        }
      } catch (err) {
        console.warn(
          `[Forcepoint] getConfig(): failed to fetch SMC administrator accounts for device ${this.device.id}: ${err.message}`
        );
        smcAdministrators = null;
      }
    }

    // `raw` stays exactly what parser.parseConfig() built (JSON of the
    // redacted engine element only) — the two fields below are SecVault-
    // computed/separately-fetched additions that don't exist as part of the
    // engine element itself, so folding them into `raw` would misrepresent
    // it as "the engine's own raw data". Spread into a NEW object (never
    // mutate `parsed`/`redactedElement` in place) and use `smc_`-prefixed
    // key names specifically to avoid any chance of colliding with a real,
    // unprefixed SMC field name already present on the spread engine element.
    return {
      raw,
      parsed: {
        ...parsed,
        smc_vpn_gateway_configured: vpnGatewayConfigured,
        smc_administrators: smcAdministrators,
      },
    };
  }

  // getVpnSessionSummary() — INTENTIONALLY NOT IMPLEMENTED (Task 1, researched
  // 2026-07-30).
  //
  // FirewallAdapter's optional getVpnSessionSummary() contract (see
  // lib/adapters/interface.js and lib/adapters/fortinet/index.js's own
  // implementation for the reference shape: { active_session_count, raw })
  // needs a real-time "how many VPN/SSL-VPN sessions are active right now"
  // count. Every OTHER capability in this file reaches the SMC through the
  // SAME simple, generic pattern: GET a /api/elements/<type> listing or
  // follow an element's own `href` — exercised five times over in this file
  // (engines, fw_policy, network_elements, service_elements, admin_user).
  //
  // SMC's actual mechanism for anything resembling live session/connection
  // state is a fundamentally DIFFERENT API surface — the Monitoring/Log
  // Server query API, an async "submit a query definition, then poll a fetch
  // endpoint for results" flow, not a simple GET. Its exact schema (query
  // field IDs, filter syntax, endpoint path, and whether it even models "VPN
  // session" as its own queryable entity distinct from raw connection/log
  // records) is not something this build could confirm with reasonable
  // confidence without a live SMC instance or its official API reference —
  // inventing that schema would be exactly the guessed-vendor-endpoint risk
  // CLAUDE.md's "verify all field names against live responses before
  // writing any parser" rule warns against. Unlike every other doc-derived
  // field in this file (which degrades safely to null/a warning on a wrong
  // guess), a fabricated query-submission endpoint would either silently
  // 404 on every poll or — worse — appear to partially "work" against some
  // unrelated endpoint that happens to accept the payload shape.
  //
  // Skipped. If a live SMC instance or its official (non-public) Monitoring
  // API reference ever becomes available, re-research this against
  // Forcepoint's actual documented VPN SA / session monitoring query type
  // before attempting an implementation — do not guess the schema from this
  // comment alone.

  // OPTIONAL — see lib/adapters/interface.js's getObjects() contract comment.
  // → { addresses, addressGroups, services, serviceGroups }
  //
  // Deliberately does NOT call _resolveEngine() — unlike getVersion()/getRules()/
  // getConfig(), SMC's object catalog (network_elements/service_elements) is
  // SERVER-WIDE, not scoped to one engine, so there is no per-engine identity to
  // resolve here (see CLAUDE.md's Forcepoint bug-sweep paragraph for why identity
  // matching matters for the other three methods).
  //
  // Also deliberately different from getRules()'s fail-loud philosophy: a partial
  // object catalog (e.g. addresses collected, service objects failed) still feeds
  // lib/engines/objectUsage.js's unused/duplicate-object matching usefully — there
  // is no destructive DELETE-then-nothing consequence here the way an empty
  // getRules() result has for firewall_rules. Each of the two underlying SMC
  // fetches (network_elements / service_elements) is isolated in its own
  // try/catch, degrading its pair of output arrays to [] independently rather
  // than throwing the whole method.
  async getObjects() {
    return this._withSession(async (session) => {
      let addresses = [];
      let addressGroups = [];
      try {
        const networkElements = await this._fetchCatalog(session, 'network_elements', 5000);
        if (networkElements) {
          ({ addresses, addressGroups } = parser.parseAddressObjects(networkElements));
        }
      } catch (err) {
        console.warn(
          `[Forcepoint] getObjects: failed to fetch/parse network elements for device ${this.device.id}: ${err.message}`
        );
      }

      let services = [];
      let serviceGroups = [];
      try {
        const serviceElements = await this._fetchCatalog(session, 'service_elements', 5000);
        if (serviceElements) {
          ({ services, serviceGroups } = parser.parseServiceObjectCatalog(serviceElements));
        }
      } catch (err) {
        console.warn(
          `[Forcepoint] getObjects: failed to fetch/parse service elements for device ${this.device.id}: ${err.message}`
        );
      }

      return { addresses, addressGroups, services, serviceGroups };
    });
  }

  // OPTIONAL — see lib/adapters/interface.js's getSnmpMetrics() contract
  // comment. DELIBERATE EXCEPTION to this file's "never talk to the engine
  // directly, only the SMC" rule — SNMP agents run per-engine on Forcepoint
  // NGFW, not on the SMC (see CLAUDE.md's "SNMP Monitoring" section). Uses a
  // SEPARATE credential (credential_type='snmp') from this adapter's own SMC
  // API key — never gated on / mixed with testConnectivity()/getRules()'s
  // auth, and does NOT go through _getConn()/smc.js/_resolveEngine() at all.
  //
  // Target host resolution is DIFFERENT from every other vendor in this
  // codebase: this.device.mgmt_ip does not exist for Forcepoint rows (this
  // vendor uses the `smc` connection type, storing smc_host — the SMC
  // server's own address — never the individual engine's IP). Falling back
  // to smc_host would silently SNMP-poll the management console instead of a
  // firewall engine, producing misleading data (or nonsense, if it responds
  // to SNMP at all) with no indication anything was wrong — so snmp_host is
  // REQUIRED for this vendor, not an optional override the way it is
  // everywhere else, and this throws a clear, actionable error rather than
  // guessing when it's unset.
  //
  // MAY throw (missing credential, snmp_host unset, timeout, auth failure) —
  // engine-worker's snmp-poll job already treats that like any other
  // per-device polling failure: logged and skipped, never fatal to the job
  // or other devices.
  async getSnmpMetrics() {
    const plaintext = await credStore.getCredential(this.device.id, 'snmp', this.pool);
    if (!plaintext) {
      throw new Error(
        `No SNMP credential found for device ${this.device.id} — configure one under the device SNMP tab before polling.`
      );
    }
    const credential = parseSnmpCredential(plaintext);

    const targetHost = this.device.snmp_host;
    if (!targetHost) {
      throw new Error(
        `Device ${this.device.id} ("${this.device.name}") has no snmp_host configured. Forcepoint SNMP ` +
          'polling talks directly to the individual NGFW engine, not the SMC — set snmp_host to that ' +
          "engine's own management IP under the device SNMP tab (this device's smc_host is the SMC " +
          'server, not the engine, and is deliberately never used as a fallback here).'
      );
    }
    const targetPort = this.device.snmp_port || 161;

    const session = createSession(credential, targetHost, targetPort);
    try {
      const scalarResult = await getMetrics(session, FORCEPOINT_SNMP_OID, undefined, targetHost);

      // Each table walk is independently try/catched — these OIDs are
      // doc-derived and NOT yet live-verified (see the class comment above),
      // so one table failing/timing out on a real engine is an expected
      // first-contact outcome, not a hypothetical. A single failed subtree
      // must only null that one field, never discard the scalar/other
      // subtree results already obtained in this same poll.
      let cpuRows = [];
      let cpuRowsError = null;
      try {
        cpuRows = await walkSubtree(session, FW_CPU_TOTAL_TABLE_BASE, undefined, targetHost);
      } catch (err) {
        cpuRowsError = err.message;
        console.warn(
          `[Forcepoint] getSnmpMetrics(): CPU table walk failed for device ${this.device.id}: ${err.message}`
        );
      }

      let memTotalRows = [];
      let memTotalRowsError = null;
      try {
        memTotalRows = await walkSubtree(session, FW_MEM_TOTAL_BASE, undefined, targetHost);
      } catch (err) {
        memTotalRowsError = err.message;
        console.warn(
          `[Forcepoint] getSnmpMetrics(): memory-total table walk failed for device ${this.device.id}: ${err.message}`
        );
      }

      let memUsedRows = [];
      let memUsedRowsError = null;
      try {
        memUsedRows = await walkSubtree(session, FW_MEM_USED_BASE, undefined, targetHost);
      } catch (err) {
        memUsedRowsError = err.message;
        console.warn(
          `[Forcepoint] getSnmpMetrics(): memory-used table walk failed for device ${this.device.id}: ${err.message}`
        );
      }

      let connRows = [];
      let connRowsError = null;
      try {
        connRows = await walkSubtree(session, FW_CONN_NUMBER_BASE, undefined, targetHost);
      } catch (err) {
        connRowsError = err.message;
        console.warn(
          `[Forcepoint] getSnmpMetrics(): connection-count table walk failed for device ${this.device.id}: ${err.message}`
        );
      }

      if (!forcepointSnmpDebugLogged) {
        forcepointSnmpDebugLogged = true;
        console.log(
          '[Forcepoint SNMP Debug] raw responses:',
          JSON.stringify({
            scalarResult,
            cpuRows,
            memTotalRows,
            memUsedRows,
            connRows,
            cpuRowsError,
            memTotalRowsError,
            memUsedRowsError,
            connRowsError,
          })
        );
      }

      const uptimeTicks = scalarResult.sysUpTime;
      const uptimeSeconds =
        uptimeTicks !== null && uptimeTicks !== undefined && !Number.isNaN(Number(uptimeTicks))
          ? Math.round(Number(uptimeTicks) / 100)
          : null;

      const cpuTotalRow = pickTotalRow(cpuRows);
      const cpuPercent = cpuTotalRow ? numericOrNull(cpuTotalRow.value) : null;

      const memTotalRow = pickTotalRow(memTotalRows);
      const memUsedRow = pickTotalRow(memUsedRows);
      const memTotalBytes = memTotalRow ? numericOrNull(memTotalRow.value) : null;
      const memUsedBytes = memUsedRow ? numericOrNull(memUsedRow.value) : null;
      let memoryPercent = null;
      if (memTotalBytes !== null && memUsedBytes !== null && memTotalBytes > 0) {
        memoryPercent = Math.round((memUsedBytes / memTotalBytes) * 10000) / 100;
      }

      const connRow = pickTotalRow(connRows);
      const sessionCount = connRow ? numericOrNull(connRow.value) : null;

      return {
        cpuPercent,
        memoryPercent,
        sessionCount,
        uptimeSeconds,
        raw: {
          scalarResult,
          cpuRows,
          memTotalRows,
          memUsedRows,
          connRows,
          cpuRowsError,
          memTotalRowsError,
          memUsedRowsError,
          connRowsError,
        },
        // Always true for Forcepoint — see the OID comment block above this
        // class: even though these OIDs are corroborated by two independent
        // sources against a real MIB, they are not yet confirmed against a
        // live engine's actual SNMP response, unlike e.g. cisco_asa's
        // equivalent (confirmed against Cisco's current MIB reference).
        lowConfidence: true,
        targetHost,
      };
    } finally {
      closeSession(session);
    }
  }
}

module.exports = { ForcepointAdapter };
