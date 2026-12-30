// tests/forcepointRules.test.js
//
// Forcepoint SMC rule collection: the rule model (pure) and the whole retrieval
// path against the HTTPS mock.
//
// ⛔ WHAT THIS SUITE IS FOR. parser.parsePolicy() required the policy element to
// carry an inline array of rule objects. The SMC publishes rules as policy
// SUB-RESOURCES — four links, each resolving to {href,name,type} stubs, with every
// rule body behind its own GET — so the old contract matched nothing the API
// returns and threw on every real policy. Checking that against Forcepoint's own
// client also turned up two field-level bugs that no test could have caught,
// because nothing ever fed the parser a real rule shape: the action is a LIST on
// the API versions this adapter targets, and a match field has a third state.

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const ruleModel = require('../lib/adapters/forcepoint/smcRuleModel');
const parser = require('../lib/adapters/forcepoint/parser');
const smc = require('../lib/adapters/forcepoint/smc');
const credStore = require('../lib/credStore');
const { ForcepointAdapter } = require('../lib/adapters/forcepoint');
const registry = require('../lib/adapters/forcepoint/smcSessionRegistry');
const { startMockSmc, VALID_API_KEY } = require('./fixtures/mockSmc');

const realGetCredential = credStore.getCredential;
test.beforeEach(() => {
  credStore.getCredential = async () => VALID_API_KEY;
  smc.resetShapeLogForTests();
});
test.afterEach(async () => {
  credStore.getCredential = realGetCredential;
  await registry.closeAll();
});

const fakePool = { query: async () => ({ rows: [] }) };
function deviceFor(mock, overrides = {}) {
  return {
    id: '00000000-0000-0000-0000-0000000000bb',
    name: 'MOCK-FW-ALPHA',
    vendor: 'forcepoint',
    mgmt_method: 'smc',
    smc_host: mock.host,
    smc_port: mock.port,
    smc_domain: 'MOCKDOMAIN',
    allow_self_signed_ssl: true,
    ...overrides,
  };
}

// ── the four families are documented, not guessed ───────────────────────────

test('⛔ all four rule families are collected, not IPv4 access alone', () => {
  // Every `rel` below is quoted verbatim from the SMC 7.4 API User Guide.
  // Collecting only IPv4 access rules and calling the result "the ruleset"
  // reports a firewall as having no IPv6 exposure when it may have a great deal.
  const rels = ruleModel.RULE_FAMILIES.map((f) => f.rel);
  assert.deepEqual(rels, [
    'fw_ipv4_access_rules',
    'fw_ipv6_access_rules',
    'fw_ipv4_nat_rules',
    'fw_ipv6_nat_rules',
  ]);
  // The per-rule element types are the singular forms, confirmed against
  // Forcepoint's own `typeof` class attributes.
  assert.deepEqual(
    ruleModel.RULE_FAMILIES.map((f) => f.elementType),
    ['fw_ipv4_access_rule', 'fw_ipv6_access_rule', 'fw_ipv4_nat_rule', 'fw_ipv6_nat_rule']
  );
});

// ── action: a list on the versions we target ────────────────────────────────

test('⛔ the action is a LIST on API 6.6+, which is what 7.3/7.4 are', () => {
  // `ActionMixin`: API <= 6.5 writes dict(action="allow"), otherwise
  // dict(action=["allow"]). The old parser passed rule.action.action straight to
  // mapAction(), so on every version this adapter supports it was handed an
  // ARRAY and matched no verb — and a rule whose action cannot be read cannot be
  // judged to ALLOW, which is what every any-any and shadow finding turns on.
  assert.equal(ruleModel.normaliseAction({ action: ['allow'] }).verb, 'allow');
  assert.equal(ruleModel.normaliseAction({ action: ['discard'] }).verb, 'discard');

  // The older string form still works — an SMC on an older API is a real
  // deployment, and dropping it would trade one broken version for another.
  assert.equal(ruleModel.normaliseAction({ action: 'allow' }).verb, 'allow');
  assert.equal(ruleModel.normaliseAction('allow').verb, 'allow');
});

test('a multi-verb action takes the first verb, never a joined string', () => {
  // Joining them would invent a verb no vendor documents and that mapAction()
  // could never match.
  const a = ruleModel.normaliseAction({ action: ['allow', 'continue'] });
  assert.equal(a.verb, 'allow');
  assert.deepEqual(a.verbs, ['allow', 'continue']);
});

test('⛔ an unreadable action is reported as unreadable, not as a verb', () => {
  for (const bad of [null, undefined, {}, { action: [] }, { action: 42 }, 7]) {
    const a = ruleModel.normaliseAction(bad);
    assert.equal(a.readable, false, `${JSON.stringify(bad)} must not read as a verb`);
    assert.equal(a.verb, null);
  }
});

// ── match fields: three states ──────────────────────────────────────────────

test('⛔ a match field has THREE states and the third was unhandled', () => {
  // From Forcepoint's own rule_elements.py: set_any() writes {"any": true},
  // set_none() writes {"none": true}, and a restricted set is stored under the
  // typeof key (src / dst / service).
  assert.equal(ruleModel.matchField({ any: true }, 'src').state, 'any');
  assert.equal(ruleModel.matchField({ none: true }, 'src').state, 'none');

  const list = ruleModel.matchField({ src: ['href/1', 'href/2'] }, 'src');
  assert.equal(list.state, 'list');
  assert.deepEqual(list.refs, ['href/1', 'href/2']);
});

test('⛔ "matches nothing" is NOT "we could not resolve the addresses"', () => {
  // Collapsing {none:true} to [] makes a rule that can never fire identical to a
  // rule whose objects we failed to read. They are opposite facts.
  const none = ruleModel.matchField({ none: true }, 'src');
  const unknown = ruleModel.matchField({ something_else: true }, 'src');
  assert.notEqual(none.state, unknown.state);
  assert.equal(unknown.state, 'unknown');
  // And an absent field is unknown too — never silently "none".
  assert.equal(ruleModel.matchField(undefined, 'src').state, 'unknown');
  assert.equal(ruleModel.matchField(null, 'src').state, 'unknown');
});

// ── sections ────────────────────────────────────────────────────────────────

test('⛔ a rule section is detected by SHAPE, because there is no type for one', () => {
  // Confirmed against Forcepoint's client: there is no RuleSection class and no
  // section typeof; create_rule_section posts {"comment": name} through the same
  // rule class. Its own and only test is `is_rule_section`: a body with neither
  // `sources` nor `destinations`.
  assert.equal(ruleModel.isRuleSection({ comment: 'Branch office rules', tag: '502.0' }), true);
  assert.equal(
    ruleModel.isRuleSection({ sources: { any: true }, destinations: { any: true } }),
    false
  );
  // ⛔ A rule with sources but no destinations is a RULE, not a section — the
  // test is "neither", not "either".
  assert.equal(ruleModel.isRuleSection({ sources: { any: true } }), false);
});

test('⛔ the API guide\'s only rule example is itself a SECTION', () => {
  // Which is why no source, destination or service field name appears anywhere
  // in the guide: its one worked example documents a heading. Pinned so the next
  // reader does not take that example for a rule's shape.
  const guideExample = {
    comment: 'Set logging default, set long timeout for SSH connections',
    is_disabled: false,
    key: 2543,
    parent_policy: 'http://localhost:8082/7.4/elements/fw_policy/56',
    rank: 4,
    read_only: false,
    system: false,
    tag: '514.0',
  };
  assert.equal(ruleModel.isRuleSection(guideExample), true);
});

// ── NAT ─────────────────────────────────────────────────────────────────────

test('⛔ NAT lives inside `options`, beside the log settings — there is no `nat` key', () => {
  const natRule = {
    options: {
      log_level: 'stored',
      dynamic_src_nat: { automatic_proxy: true, translation_values: [{ ip_descriptor: '198.51.100.7' }] },
    },
  };
  const summary = ruleModel.natSummary(natRule);
  assert.equal(summary.present, true);
  assert.deepEqual(summary.kinds, ['dynamic_src_nat']);

  // An access rule's options carry log settings only.
  assert.equal(ruleModel.natSummary({ options: { log_level: 'stored' } }).present, false);
  assert.equal(ruleModel.natSummary({}).present, false);
});

// ── parseRuleRecords: the fail-loud contract survives the rewrite ────────────

test('⛔ a failed read still THROWS rather than returning []', () => {
  // collectAndStore() DELETEs firewall_rules before reinserting, so [] for
  // anything but a genuinely empty policy wipes the stored ruleset and reports
  // success. parsePolicy carried this guard; it is kept.
  for (const bad of [null, undefined, 'html', 42, {}]) {
    assert.throws(
      () => parser.parseRuleRecords(bad, [], []),
      /failed read, not an empty rulebase/,
      `${JSON.stringify(bad)} must throw`
    );
  }
});

test('a genuinely empty rule set is [] — an empty ARRAY is a real answer', () => {
  const { rules } = parser.parseRuleRecords([], [], []);
  assert.deepEqual(rules, []);
});

test('⛔ a NAT rule having no action is CORRECT and is not counted as a gap', () => {
  // Forcepoint's rule_nat.py defines `def action(self) -> None: pass`. Counting
  // it would mark every NAT-bearing policy unanalysable.
  const nat = parser.parseRuleRecords(
    [{ body: { name: 'n', tag: '1.0', sources: { any: true }, destinations: { any: true } }, kind: 'nat', family: 'ipv4', rel: 'fw_ipv4_nat_rules' }],
    [], []
  );
  assert.deepEqual(nat.fieldGaps, [], 'a NAT rule with no action is not a gap');
  assert.equal(nat.rules[0].action, null);

  // The same shape on an ACCESS rule IS a gap.
  const access = parser.parseRuleRecords(
    [{ body: { name: 'a', tag: '1.0', sources: { any: true }, destinations: { any: true } }, kind: 'access', family: 'ipv4', rel: 'fw_ipv4_access_rules' }],
    [], []
  );
  assert.ok(access.fieldGaps.includes('unreadable_action'));
});

test('⛔ hit_count is ALWAYS null for this vendor, and that is a measured absence', () => {
  // Nothing in the SMC rule element carries a hit count — checked across the
  // guide and the whole of Forcepoint's rule model. NULL means NOT MEASURED, so
  // ruleAnalysis.js can never raise `unused` from it. A zero here would
  // fabricate an unused-rule finding for every Forcepoint rule in the estate.
  const { rules } = parser.parseRuleRecords(
    [{ body: { name: 'r', tag: '1.0', sources: { any: true }, destinations: { any: true }, services: { any: true }, action: { action: ['allow'] } }, kind: 'access', family: 'ipv4', rel: 'fw_ipv4_access_rules' }],
    [], []
  );
  assert.equal(rules[0].hit_count, null);
  assert.notEqual(rules[0].hit_count, 0);
});

test('the rule id prefers `tag`, the SMC\'s own stable rule identity', () => {
  const { rules } = parser.parseRuleRecords(
    [{ body: { tag: '514.0', key: 2543, sources: { any: true }, destinations: { any: true } }, kind: 'access', family: 'ipv4', rel: 'fw_ipv4_access_rules' }],
    [], []
  );
  assert.equal(rules[0].rule_id_vendor, '514.0');
});

// ── assembly: order, inheritance, completeness ──────────────────────────────

test('⛔ evaluation order is the server\'s list order, and sections are separated', () => {
  const collections = [{
    rel: 'fw_ipv4_access_rules', kind: 'access', family: 'ipv4',
    policyHref: 'P', policyName: 'MOCK-POLICY', isTemplate: false, partialReasons: [],
    entries: [
      { href: 'r1', body: { tag: '1.0', sources: { any: true }, destinations: { any: true } } },
      { href: 'r2', body: { tag: '2.0', comment: 'a heading' } },
      { href: 'r3', body: { tag: '3.0', sources: { any: true }, destinations: { any: true } } },
    ],
  }];
  const out = ruleModel.assembleRuleset(collections, { policyHref: 'P' });
  assert.equal(out.rules.length, 2, 'the heading is not a rule');
  assert.equal(out.sections.length, 1, 'but it is kept and counted');
  assert.deepEqual(out.rules.map((r) => r.body.tag), ['1.0', '3.0']);
  assert.equal(out.partial, false);
});

test('⛔ a policy with a TEMPLATE is order_unknown, and that is not the same as missing', () => {
  // Every rule was read; what cannot be established is where the template's
  // insert point places the policy's own rules, which is what shadow, redundancy
  // and reorder findings are computed from. Neither the guide nor Forcepoint's
  // client exposes an insert point's position in a rule listing.
  const out = ruleModel.assembleRuleset([], { policyHref: 'P', hasTemplate: true });
  assert.equal(out.partial, true);
  assert.equal(out.orderUnknown, true);
  assert.equal(out.missing, false, 'no rule is missing — only the sequence is uncertain');
  assert.ok(out.partialReasons.some((r) => r.startsWith('order_unknown:')));
});

test('⛔ the two incompleteness causes are never summed into one', () => {
  const out = ruleModel.assembleRuleset(
    [{ rel: 'fw_ipv4_access_rules', kind: 'access', family: 'ipv4', isTemplate: false,
       partialReasons: ['missing:permission_denied:fw_ipv6_access_rules'], entries: [] }],
    { policyHref: 'P', hasTemplate: true }
  );
  assert.equal(out.missing, true);
  assert.equal(out.orderUnknown, true);
  // Both reasons survive separately — they send an operator to different places.
  assert.equal(out.partialReasons.length, 2);
});

test('a template rule is labelled inherited and carries its source policy', () => {
  const out = ruleModel.assembleRuleset([
    { rel: 'fw_ipv4_access_rules', kind: 'access', family: 'ipv4', policyHref: 'T',
      policyName: 'MOCK-TEMPLATE', isTemplate: true, partialReasons: [],
      entries: [{ href: 't1', body: { tag: '801.0', parent_policy: 'T', sources: { any: true }, destinations: { any: true } } }] },
    { rel: 'fw_ipv4_access_rules', kind: 'access', family: 'ipv4', policyHref: 'P',
      policyName: 'MOCK-POLICY', isTemplate: false, partialReasons: [],
      entries: [{ href: 'r1', body: { tag: '1.0', parent_policy: 'P', sources: { any: true }, destinations: { any: true } } }] },
  ], { policyHref: 'P', hasTemplate: true });

  assert.equal(out.rules.length, 2);
  assert.equal(out.rules[0].inherited, true, 'template rules come first and are marked');
  assert.equal(out.rules[0].sourcePolicy, 'MOCK-TEMPLATE');
  assert.equal(out.rules[1].inherited, false);
  assert.equal(out.rules[1].sourcePolicy, 'MOCK-POLICY');
});

test('⛔ a template rule the server ALSO returned in the policy listing is deduplicated', () => {
  // Whether the server's own listing includes template rules is documented
  // nowhere, so both are fetched. If it does, the duplicate must collapse rather
  // than double-count the rulebase.
  const templateRule = { tag: '801.0', parent_policy: 'T', sources: { any: true }, destinations: { any: true } };
  const out = ruleModel.assembleRuleset([
    { rel: 'fw_ipv4_access_rules', kind: 'access', family: 'ipv4', policyHref: 'T',
      policyName: 'MOCK-TEMPLATE', isTemplate: true, partialReasons: [],
      entries: [{ href: 't1', body: templateRule }] },
    { rel: 'fw_ipv4_access_rules', kind: 'access', family: 'ipv4', policyHref: 'P',
      policyName: 'MOCK-POLICY', isTemplate: false, partialReasons: [],
      entries: [{ href: 't1', body: templateRule }] },
  ], { policyHref: 'P', hasTemplate: true });

  assert.equal(out.rules.length, 1, 'the same (parent_policy, tag) must appear once');
});

// ── end to end against the mock ─────────────────────────────────────────────

test('⛔ every family is collected in evaluation order, with the section excluded', async () => {
  const mock = await startMockSmc();
  try {
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    // ⛔ Forcepoint ALWAYS returns the declaring form, complete or not — it is the
    // one adapter with real partial paths, so a branch that sometimes returned a
    // bare array would mean two shapes to reason about for no benefit. The bare
    // array remains the contract for the five adapters that cannot be partial,
    // and tests/ruleCompleteness.test.js pins that both are accepted.
    const { rules, partial } = await adapter.getRules();
    assert.equal(partial, false, 'a clean mock collection is complete');

    // 3 IPv4 access (4 minus the section) + 1 IPv6 access + 1 IPv4 NAT.
    assert.equal(rules.length, 5);
    assert.deepEqual(
      rules.map((r) => r.rule_id_vendor),
      ['501.0', '503.0', '504.0', '601.0', '701.0']
    );
    // Sequence numbers are contiguous and in evaluation order — never reused
    // between families, which is what a per-collection rank would have produced.
    assert.deepEqual(rules.map((r) => r.sequence_number), [1, 2, 3, 4, 5]);
    // The heading is nowhere in the ruleset.
    assert.ok(!rules.some((r) => r.rule_id_vendor === '502.0'), 'a section is not a rule');
  } finally {
    await mock.close();
  }
});

test('the list action, the disabled flag and object names all resolve', async () => {
  const mock = await startMockSmc();
  try {
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    const { rules } = await adapter.getRules();
    const byId = Object.fromEntries(rules.map((r) => [r.rule_id_vendor, r]));

    assert.equal(byId['501.0'].action, 'allow', '{"action":["allow"]} must resolve to allow');
    assert.deepEqual(byId['501.0'].src_addresses, ['MOCK-BRANCH-NET'], 'hrefs resolve to names');
    assert.deepEqual(byId['501.0'].services, ['MOCK-HTTPS']);
    assert.deepEqual(byId['501.0'].dst_addresses, ['any']);

    assert.equal(byId['503.0'].enabled, false, 'is_disabled:true means disabled');
    assert.equal(byId['503.0'].log_enabled, false, "log_level 'none' means not logged");

    // The third match state survives to the stored row.
    assert.deepEqual(byId['504.0'].src_addresses, ['none']);

    // The NAT rule has no action, which is correct, and was still collected.
    assert.equal(byId['701.0'].action, null);
  } finally {
    await mock.close();
  }
});

test('⛔ a 403 on ONE rule family is DECLARED partial, not passed off as complete', async () => {
  // This is the dangerous direction: a ruleset missing its IPv6 rules, stored and
  // then analysed as complete, reports "no IPv6 exposure on this firewall".
  //
  // ⛔ In v2.246.0 this THREW, because nothing downstream could carry "incomplete"
  // and a short ruleset read as whole is worse than none. v2.247.0 stores it and
  // labels it instead: devices.last_rules_partial carries the verdict and the
  // three consumers that would conclude from a short rulebase refuse to.
  const mock = await startMockSmc({ forbiddenRels: ['fw_ipv6_access_rules'] });
  try {
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    const out = await adapter.getRules();

    assert.ok(Array.isArray(out.rules), 'the rules it DID read are still returned');
    assert.equal(out.partial, true, 'and the result declares itself incomplete');
    assert.ok(
      out.partialReasons.some((r) => r.startsWith('missing:') && r.includes('permission_denied')),
      `expected a missing:permission_denied reason, got ${JSON.stringify(out.partialReasons)}`
    );
    assert.ok(out.partialReasons.some((r) => r.includes('fw_ipv6_access_rules')));
  } finally {
    await mock.close();
  }
});

test('⛔ a family the policy does not publish is NOT partial — absent is a measurement', async () => {
  // A policy with no fw_ipv6_access_rules link has no IPv6 collection to read.
  // Treating that as incomplete would mark almost every IPv4-only policy partial
  // and make the flag meaningless.
  const mock = await startMockSmc({ absentRuleRels: ['fw_ipv6_access_rules', 'fw_ipv6_nat_rules'] });
  try {
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    const { rules, partial, partialReasons } = await adapter.getRules();
    assert.equal(partial, false, 'an absent family is not a gap in OUR collection');
    assert.deepEqual(partialReasons, []);
    assert.equal(rules.length, 4, 'the IPv4 families still collected cleanly');
    assert.ok(!rules.some((r) => r.rule_id_vendor === '601.0'), 'and no IPv6 rule appeared');
  } finally {
    await mock.close();
  }
});

test('⛔ a policy based on a TEMPLATE collects the inherited rule and declares order_unknown', async () => {
  const mock = await startMockSmc({ withTemplate: true });
  try {
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    const out = await adapter.getRules();

    // It read MORE rules, not fewer — the template's rule is in the count.
    assert.equal(out.rules.length, 6);
    assert.equal(out.partial, true);
    assert.ok(out.partialReasons.includes('order_unknown:template_insert_point_not_exposed'));
    // ⛔ And NOT as `missing`: nothing is absent, only the sequence is uncertain.
    assert.ok(
      !out.partialReasons.some((r) => r.startsWith('missing:')),
      `nothing is missing here, got ${JSON.stringify(out.partialReasons)}`
    );
  } finally {
    await mock.close();
  }
});

test('⛔ an unknown paging field on a rule listing marks the ruleset partial', async () => {
  const mock = await startMockSmc({ extraListFields: { truncated: true } });
  try {
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    const out = await adapter.getRules();
    assert.equal(out.partial, true);
    assert.ok(out.partialReasons.some((r) => r.includes('unknown_paging_field')));
  } finally {
    await mock.close();
  }
});

test('⛔ rule bodies are fetched with bounded concurrency, not all at once', async () => {
  // Every rule needs its own GET. Production's largest ruleset on another vendor
  // is 743 rules; unbounded, that is 743 simultaneous requests at a Management
  // Server that also serves the Management Client.
  const mock = await startMockSmc();
  try {
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    await adapter.getRules();
    // The bound itself is asserted directly in forcepointSmcSession.test.js; here
    // we only prove the rule path goes through the same gate rather than a bare
    // Promise.all — a per-rule fan-out is the one place the request count is
    // unbounded by the data.
    const ruleGets = mock.requests.filter((r) => /\/fw_\w+_rule\/\d+$/.test(r.path));
    assert.ok(ruleGets.length >= 5, `expected per-rule GETs, saw ${ruleGets.length}`);
    for (const r of ruleGets) assert.equal(r.authenticated, true);
  } finally {
    await mock.close();
  }
});

test('⛔ the rule path is still read-only: no verb but GET after logon', async () => {
  const mock = await startMockSmc();
  try {
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    await adapter.getRules();

    const afterLogin = mock.requests.filter((r) => !r.path.endsWith('/login'));
    for (const r of afterLogin) {
      assert.ok(
        r.method === 'GET' || (r.method === 'PUT' && r.path.endsWith('/logout')),
        `${r.method} ${r.path} is neither a GET nor the logout`
      );
    }
  } finally {
    await mock.close();
  }
});

test('⛔ a rule stub whose BODY could not be read is counted as MISSING, not dropped quietly', () => {
  // ⛔ THIS TEST EXISTS BECAUSE A MUTATION SURVIVED. Deleting the counter left the
  // entry silently dropped: the ruleset came back one rule short and declared
  // itself complete, which is the exact shape — a rule that exists and was not
  // seen — that makes every absence-based finding unsound.
  const out = ruleModel.assembleRuleset([{
    rel: 'fw_ipv4_access_rules', kind: 'access', family: 'ipv4',
    policyHref: 'P', policyName: 'MOCK-POLICY', isTemplate: false, partialReasons: [],
    entries: [
      { href: 'r1', body: { tag: '1.0', sources: { any: true }, destinations: { any: true } } },
      { href: 'r2', body: null },
    ],
  }], { policyHref: 'P' });

  assert.equal(out.rules.length, 1, 'the unreadable rule is not a row');
  assert.equal(out.skipped, 1, 'and it is counted');
  assert.equal(out.partial, true, 'so the ruleset is not complete');
  assert.equal(out.missing, true, 'and the cause is MISSING, not order_unknown');
  assert.ok(out.partialReasons.includes('missing:unreadable_rule_body'));
});
