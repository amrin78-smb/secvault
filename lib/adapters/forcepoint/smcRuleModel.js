// lib/adapters/forcepoint/smcRuleModel.js
// CommonJS ONLY. PURE — no network, no pool, no node builtins beyond none at all.
//
// The Forcepoint SMC rule model: which rule families exist, how a rule's match
// fields are shaped, how a rule section is told from a rule, and how a ruleset is
// assembled in evaluation order with its completeness recorded.
//
// ⛔ SOURCES, AND WHICH FACTS ARE CONFIRMED BY WHICH. Both read 2026-12-30.
//   [G] SMC 7.4.0 API User Guide (Revision A).
//   [P] github.com/Forcepoint/fp-NGFW-SMC-python, master (rule.py, rule_elements.py,
//       rule_nat.py, layer3.py, policy.py, base/collection.py, base/model.py).
//
// ⛔ THE RETRIEVAL MODEL IS THE THING THE OLD CODE GOT WRONG. parser.parsePolicy()
// required `policyElement.rules` or `.fw_ipv4_access_rules` to be an ARRAY OF RULE
// OBJECTS. It is neither. [G] documents these as LINKS hanging off the policy
// element, each resolving to a list of {href,name,type} STUBS, with every rule's
// body behind its own GET:
//
//     ■ fw_ipv4_access_rules — Retrieves all Engine IPv4 Access rules
//     ■ fw_ipv6_access_rules — Retrieves all Engine IPv6 Access rules
//     ■ fw_ipv4_nat_rules    — Retrieves all Engine IPv4 NAT rules
//     ■ fw_ipv6_nat_rules    — Retrieves all Engine IPv6 NAT rules
//
// All four link names above are quoted VERBATIM from [G]. So is the per-rule GET
// (`/7.4/elements/fw_policy/56/fw_ipv4_access_rule/514`) and the rule body it
// returns.
//
// ⛔ AND THE PER-RULE FIELD MAPPING parser.js ALREADY HAD WAS LARGELY RIGHT, which
// is worth recording because it changes what this rebuild is: `sources.src`,
// `destinations.dst`, `services.service`, `action.action`, `is_disabled`, `key`,
// `comment` and `options.log_level` are all confirmed against [P]. The defect was
// the container, not the fields. Two field-level bugs did fall out of checking,
// and both are fixed here — see normaliseAction and matchField.

'use strict';

// ── rule families ───────────────────────────────────────────────────────────

// ⛔ THE `rel` STRINGS ARE QUOTED FROM [G]; the `elementType` strings are the
// per-rule element types from [P]'s `typeof` class attributes, read verbatim.
//
// ⛔ IPv6 IS NOT OPTIONAL DECORATION. A policy's IPv6 access rules are a separate
// collection from its IPv4 ones, so collecting only IPv4 and calling the result
// "the ruleset" reports a firewall as having no IPv6 exposure when it may have a
// great deal — the failed-read-as-a-fact bug, scoped to an address family.
const RULE_FAMILIES = Object.freeze([
  { rel: 'fw_ipv4_access_rules', elementType: 'fw_ipv4_access_rule', kind: 'access', family: 'ipv4' },
  { rel: 'fw_ipv6_access_rules', elementType: 'fw_ipv6_access_rule', kind: 'access', family: 'ipv6' },
  { rel: 'fw_ipv4_nat_rules', elementType: 'fw_ipv4_nat_rule', kind: 'nat', family: 'ipv4' },
  { rel: 'fw_ipv6_nat_rules', elementType: 'fw_ipv6_nat_rule', kind: 'nat', family: 'ipv6' },
]);

// ── match fields: three states, not two ─────────────────────────────────────

// ⛔ A MATCH FIELD HAS THREE SHAPES AND THE THIRD WAS NOT HANDLED AT ALL.
// From [P] rule_elements.py, the base class writes exactly these:
//     set_any()  -> {"any": true}
//     set_none() -> {"none": true}
//     add_many() -> {"src": [...]} / {"dst": [...]} / {"service": [...]}
// (`Source.typeof = "src"`, `Destination.typeof = "dst"`,
//  `Service.typeof = "service"` — quoted.)
//
// The old parser read only the list form and `{any:true}`. `{none:true}` fell
// through to an empty list, which `ruleAnalysis.js` cannot distinguish from "no
// addresses were resolved" — so a rule matching NOTHING and a rule whose objects
// we failed to resolve looked identical. They are opposite facts: `none` is a
// rule that can never fire, and an unresolved list is a rule we cannot judge.
const MATCH_ANY = 'any';
const MATCH_NONE = 'none';

// Returns { state, refs } where state is 'any' | 'none' | 'list' | 'unknown'.
// ⛔ `unknown` is NOT `none`. An absent field on a rule body we did read is a
// shape we do not recognise, and widening it to "matches nothing" would quietly
// make the rule unanalysable while looking decided.
function matchField(value, listKey) {
  if (value === null || value === undefined) {
    return { state: 'unknown', refs: [] };
  }
  if (typeof value !== 'object' || Array.isArray(value)) {
    // Some shapes in the wild put a bare string here; [P]'s update_targets
    // tolerates the literal 'any'. Anything else is unrecognised.
    if (typeof value === 'string' && value.trim().toLowerCase() === MATCH_ANY) {
      return { state: 'any', refs: [] };
    }
    return { state: 'unknown', refs: [] };
  }
  if (value.any === true) return { state: MATCH_ANY, refs: [] };
  if (value.none === true) return { state: MATCH_NONE, refs: [] };
  if (Array.isArray(value[listKey])) {
    return { state: 'list', refs: value[listKey] };
  }
  return { state: 'unknown', refs: [] };
}

// ── action ──────────────────────────────────────────────────────────────────

// ⛔ ON THE VERSIONS THIS ADAPTER TARGETS, `action` IS A LIST. From [P]
// rule_elements.py's ActionMixin:
//     API <= 6.5 : action = dict(action="allow")
//     otherwise  : action = dict(action=["allow"])
// and rule.py states "SMC version >= 6.6.0 requires the use of a list of strings
// for rule actions". SecVault speaks 7.3/7.4, so the list form is the NORMAL one
// — and the old parser passed `rule.action.action` straight into mapAction(),
// which would have been handed `["allow"]` and matched no known verb. A rule
// whose action cannot be read is not analysable: `any_any`,
// `overly_permissive` and every shadow/redundancy finding turn on whether a rule
// ALLOWS.
//
// ⛔ Both forms are accepted rather than only the new one: an SMC on an older API
// version is a real deployment, and the string form is what it sends.
//
// ⛔ A NAT RULE HAS NO ACTION AT ALL — [P] rule_nat.py defines
// `def action(self) -> None: pass`. So an absent action on a NAT rule is CORRECT
// and must not be reported as unreadable; on an access rule it is a real gap.
function normaliseAction(actionValue) {
  if (actionValue === null || actionValue === undefined) {
    return { verb: null, verbs: [], readable: false };
  }
  if (typeof actionValue === 'string') {
    const v = actionValue.trim();
    return v ? { verb: v, verbs: [v], readable: true } : { verb: null, verbs: [], readable: false };
  }
  if (typeof actionValue !== 'object' || Array.isArray(actionValue)) {
    return { verb: null, verbs: [], readable: false };
  }

  const inner = actionValue.action;
  if (typeof inner === 'string' && inner.trim()) {
    const v = inner.trim();
    return { verb: v, verbs: [v], readable: true };
  }
  if (Array.isArray(inner)) {
    const verbs = inner.filter((x) => typeof x === 'string' && x.trim()).map((x) => x.trim());
    // ⛔ The FIRST verb is the rule's action; the rest are modifiers [P] carries
    // alongside it. Reporting a joined string would invent a verb no vendor
    // documents and that mapAction() could never match.
    return verbs.length
      ? { verb: verbs[0], verbs, readable: true }
      : { verb: null, verbs: [], readable: false };
  }
  return { verb: null, verbs: [], readable: false };
}

// ── rule sections ───────────────────────────────────────────────────────────

// ⛔ A SECTION IS A HEADING, NOT A RULE, AND THERE IS NO TYPE DISCRIMINATOR FOR
// ONE. Confirmed against [P]: there is no RuleSection class and no section
// `typeof`; `create_rule_section` posts `{"comment": name}` through the SAME rule
// class, and `ElementCreator` stamps the type client-side as the ordinary rule
// type. The library's own and only test is a heuristic on the body:
//     is_rule_section: not any(field for field in ("sources","destinations")
//                              if field in self.data)
//
// ⛔ AND [G]'s ONE AND ONLY RULE EXAMPLE IS A SECTION, WHICH IS WHY IT LOOKED
// LIKE A RULE WITH NO SOURCE OR DESTINATION. The guide prints rule @514.0 as
// {comment, is_disabled, key, link, parent_policy, rank, read_only, system, tag}
// and remarks "This rule seems to be a comment rule (no source/destination/service
// attributes are defined)". So the guide's only worked example documents the
// shape of a HEADING, not of a firewall rule — which is exactly why no
// source/destination/service field name appears anywhere in it.
//
// ⛔ A SECTION MUST NOT BECOME A FIREWALL RULE ROW. Stored as one it would be a
// rule with no source, no destination, no service and no action — which
// `ruleAnalysis.js` would read as a rule matching nothing, and which would pad
// every rule count on every screen with headings.
function isRuleSection(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return false;
  const hasSources = Object.prototype.hasOwnProperty.call(body, 'sources');
  const hasDestinations = Object.prototype.hasOwnProperty.call(body, 'destinations');
  return !hasSources && !hasDestinations;
}

// ── NAT ─────────────────────────────────────────────────────────────────────

// ⛔ NAT LIVES INSIDE `options`, BESIDE THE LOG SETTINGS — there is no `nat` key.
// From [P] rule_nat.py: NATElement reads `rule.data.get("options")` and each NAT
// type is a key within it (`DynamicSourceNAT.typeof = "dynamic_src_nat"`,
// `StaticSourceNAT.typeof = "static_src_nat"`,
// `StaticDestNAT.typeof = "static_dst_nat"`), with `has_nat` testing
// `self.typeof in self`. So `options` is overloaded and a reader must look for
// the three keys rather than expecting a dedicated subtree.
const NAT_KEYS = Object.freeze(['dynamic_src_nat', 'static_src_nat', 'static_dst_nat']);

function natSummary(body) {
  const options = body && typeof body.options === 'object' && body.options ? body.options : null;
  if (!options) return { present: false, kinds: [] };
  const kinds = NAT_KEYS.filter((k) => options[k] && typeof options[k] === 'object');
  return { present: kinds.length > 0, kinds };
}

// ── completeness ────────────────────────────────────────────────────────────

// ⛔ TWO KINDS OF INCOMPLETENESS, AND THEY ARE NOT THE SAME FAULT.
//
//  - `missing`  — a rule that EXISTS could not be READ (403, a result cap, an
//    unrecognised paging field, an unreadable body). The stored ruleset would be
//    SHORTER than the real one, so every absence-based finding is unsound: "no
//    any-any rule on this firewall" may simply mean we never saw it.
//
//  - `order_unknown` — every rule was read, but their EVALUATION ORDER across a
//    policy and its template could not be established. The rules are all there;
//    what is uncertain is their sequence, which is what `shadow`, `redundant`
//    and `reorder_candidate` are computed from. A wrong order does not hide a
//    rule, it produces confident wrong findings about which rule wins.
//
// Both are reported separately and neither is summed into the other, the same
// call `capacityForecast.js` makes between `no_log_coverage` and
// `bytes_not_summable`.
const INCOMPLETENESS = Object.freeze({ MISSING: 'missing', ORDER_UNKNOWN: 'order_unknown' });

// ── assembly ────────────────────────────────────────────────────────────────

// Builds the ordered ruleset from the per-policy collections.
//
// `collections` is an array of:
//   { policyHref, policyName, isTemplate, family, kind, rel, entries:[{href, body}],
//     partialReasons:[] }
//
// ⛔ EVALUATION ORDER IS THE SERVER'S LIST ORDER, AND IT IS NOT INVENTED FROM A
// FIELD. [P] resolves a 1-based position by list index (`add_at_position`:
// `for position, entry in enumerate(rules): if position + 1 == pos`) and changes
// order through a `re_rank` call carrying ordered TAGS, never by writing a rank
// onto a rule. [G] does print `"rank": 4` on its example, so the server supplies
// one — it is read when present and the list index is used otherwise, and the
// two are never mixed within one collection.
//
// ⛔ A POLICY'S TEMPLATE RULES ARE A SEPARATE FETCH AND THE SERVER MAY OR MAY NOT
// ALREADY INCLUDE THEM. [P] does no merging: a policy carries a `template` href
// and the library's own example reaches template rules through
// `policy.template.fw_ipv4_access_rules`. Whether the SERVER's own
// `fw_ipv4_access_rules` listing also returns the template's rules is NOT stated
// anywhere in [G] or [P]. So both are collected and deduplicated on
// (parent_policy, tag) — if the server already included them, the duplicate
// collapses; if it did not, the template's rules are still present.
function assembleRuleset(collections, { policyHref = null, hasTemplate = false } = {}) {
  const list = Array.isArray(collections) ? collections : [];
  const rules = [];
  const sections = [];
  const seen = new Set();
  const reasons = new Set();
  let skipped = 0;

  // Template rules first, then the policy's own. ⛔ THIS ORDERING IS AN
  // ASSUMPTION AND IS DECLARED AS ONE rather than presented as read: a Forcepoint
  // policy is "based on" a template whose insert points decide where the policy's
  // own rules sit, and nothing in [G] or [P] exposes an insert point's position in
  // a rule listing. So whenever a template is involved the ruleset is marked
  // `order_unknown` and the caller refuses to store it, rather than storing a
  // plausible order that shadow analysis would then reason from.
  const ordered = [...list.filter((c) => c.isTemplate), ...list.filter((c) => !c.isTemplate)];

  for (const collection of ordered) {
    for (const reason of collection.partialReasons || []) reasons.add(reason);

    const entries = Array.isArray(collection.entries) ? collection.entries : [];
    entries.forEach((entry, index) => {
      const body = entry && entry.body;
      if (!body || typeof body !== 'object') {
        // A stub whose body could not be read is a rule we KNOW exists and could
        // not see — the dangerous kind of incompleteness.
        skipped += 1;
        reasons.add(`${INCOMPLETENESS.MISSING}:unreadable_rule_body`);
        return;
      }

      const parentPolicy =
        typeof body.parent_policy === 'string' ? body.parent_policy : collection.policyHref || null;
      const tag = typeof body.tag === 'string' ? body.tag : null;

      // Dedupe across the policy/template fetch. Keyed on the rule's OWN parent
      // policy rather than the collection it arrived in, so a template rule the
      // server included in the policy's listing collapses with the same rule
      // fetched from the template itself.
      const key = `${parentPolicy || collection.rel}|${tag || `idx${index}`}|${collection.rel}`;
      if (seen.has(key)) return;
      seen.add(key);

      const inherited = Boolean(
        collection.isTemplate || (policyHref && parentPolicy && parentPolicy !== policyHref)
      );

      const record = {
        body,
        href: entry.href || null,
        rel: collection.rel,
        kind: collection.kind,
        family: collection.family,
        inherited,
        sourcePolicy: collection.policyName || null,
        sourcePolicyHref: parentPolicy,
        // Server-supplied rank when present, else the position within this
        // collection. Never both.
        rank: typeof body.rank === 'number' ? body.rank : index + 1,
        rankFromListOrder: typeof body.rank !== 'number',
      };

      if (isRuleSection(body)) {
        sections.push(record);
        return;
      }
      rules.push(record);
    });
  }

  if (hasTemplate) {
    reasons.add(`${INCOMPLETENESS.ORDER_UNKNOWN}:template_insert_point_not_exposed`);
  }

  const reasonList = Array.from(reasons).sort();
  return {
    rules,
    sections,
    skipped,
    partial: reasonList.length > 0,
    partialReasons: reasonList,
    missing: reasonList.some((r) => r.startsWith(INCOMPLETENESS.MISSING)),
    orderUnknown: reasonList.some((r) => r.startsWith(INCOMPLETENESS.ORDER_UNKNOWN)),
  };
}

module.exports = {
  RULE_FAMILIES,
  MATCH_ANY,
  MATCH_NONE,
  NAT_KEYS,
  INCOMPLETENESS,
  matchField,
  normaliseAction,
  isRuleSection,
  natSummary,
  assembleRuleset,
};
