'use strict';

// THE ACK POLICY FOR WORK-QUEUE ITEMS, plus the snooze ceiling.
//
// ⛔ ZERO IMPORTS, DELIBERATELY, SO A CLIENT BUNDLE CAN LOAD IT. The same call
// lib/licenceBanner.js makes and for the same reason: the bulk bar in
// components/work/WorkQueueList.js is a client component and needs this
// policy, while lib/engines/workOwnership.js requires complianceTrend.js for
// its DATE reader. Re-declaring these three values beside the UI would be a
// second copy of a security-relevant refusal free to drift from the route that
// enforces it — which is exactly how two copies of `scoreColor` came to draw
// 55% red in one widget and yellow in its neighbour.
//
// workOwnership.js re-exports everything here, so server code has one import.

// ⛔ THE ONE ITEM TYPE WHERE ACKNOWLEDGING IS THE ACTION. CLAUDE.md's /work
// section states the rule and names this exact exception: "There is no 'mark
// as done' (the unreviewed config diff is the one exception, where
// acknowledgement IS the action)." `config_diffs` carries real
// `acknowledged_at`/`acknowledged_by`/`acknowledged_note` columns, and that
// item's own `done` field says acknowledging removes it — so the tick box is
// not standing in for evidence, it IS the evidence.
//
// ⛔ `rule_cleanup` IS NOT HERE EVEN THOUGH finding_acknowledgements EXISTS,
// and that is a decision rather than an omission. The work item is an
// AGGREGATE ("clean up 31 never-used rules on TSR-EKM"), so acknowledging it
// would silently acknowledge 31 individual findings from a control that names
// one; and the item's own `done` promises something stronger — a RE-COLLECTED
// RULESET proving the rules actually went. Ticking a box would replace
// evidence with an assertion on the loop CLAUDE.md calls the product's
// differentiator: "listing unused rules is what the competition already does;
// stating whether the change actually went is what it cannot."
//
// ⛔ ADDING A TYPE HERE IS A PRODUCT DECISION, NOT A CONVENIENCE. It needs a
// real persisted acknowledgement whose presence genuinely removes the item,
// and the item's `done` field has to say so. Anything else makes /work a
// to-do list people tick, which is the thing it was built not to be.
const ACK_SUPPORTED_TYPES = ['config_diff'];

// ⛔ THE SENTENCE A DISABLED ACK CONTROL CARRIES. Shown DISABLED with this
// reason rather than hidden, following the Approve-button precedent in
// ruleChangeRequests: a control that silently is not there teaches nothing,
// and an operator who cannot find it concludes the product is broken.
const ACK_REFUSAL =
  'SecVault confirms this independently rather than by a tick box — see '
  + '"How you will know it is done". Only an unreviewed config change can be '
  + 'acknowledged here, because there acknowledging is the action.';

// ⛔ A CEILING ON A SNOOZE, because "parked until 2099" is an item deleted by a
// control that does not say delete. Enforced in the API: a CHECK constraint
// cannot reference CURRENT_DATE, because Postgres requires an IMMUTABLE
// expression. The number lives here so the route, the control and the test
// cannot disagree.
const MAX_SNOOZE_DAYS = 90;

/**
 * Is this item type acknowledgeable at all?
 *
 * @returns {{supported:boolean, reason:string|null}}
 */
function ackSupport(type) {
  const supported = ACK_SUPPORTED_TYPES.includes(String(type || ''));
  return { supported, reason: supported ? null : ACK_REFUSAL };
}

module.exports = { ACK_SUPPORTED_TYPES, ACK_REFUSAL, MAX_SNOOZE_DAYS, ackSupport };
