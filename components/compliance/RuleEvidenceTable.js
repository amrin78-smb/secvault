// Compact, presentational "offending rules" evidence table for a failed
// compliance check whose finding carries matched_rule_ids (see
// lib/engines/configAuditor.js's evaluateRuleScanCheck()). Mirrors
// app/(dashboard)/devices/[id]/rules/page.js's exact cell-formatting
// convention for the JSONB array fields (src_addresses/dst_addresses/
// services/src_zones/dst_zones) -- comma-joined, "—" fallback for
// empty/null/non-array -- rather than inventing a new one, per this task's
// own instruction to reuse that file's convention.
//
// Presentation note: the multi-value list columns render as a WRAPPED set of
// small pills so a rule with many addresses/services is fully readable inline.
// The app's global `td` rule (app/globals.css) forces every cell to
// `white-space:nowrap; overflow:hidden; text-overflow:ellipsis; max-width:220px`,
// which would otherwise show only the first value + "…" (full list only on
// hover). Because the shared Table enforces `tableLayout:'fixed'` with a
// <colgroup>, column widths come from the colgroup, NOT the td max-width --
// so overriding these td styles to wrap grows the row taller within its
// allocated column width and does not disturb the fixed layout.
//
// ⛔ THIS TABLE USED TO RENDER ONLY THE RULES IT COULD RESOLVE, AND RETURNED
// NULL WHEN THERE WERE NONE (fixed 2026-09-25). `firewall_rules` is fully
// DELETE+reinserted on every collection, so a matched rule id recorded in
// `audit_findings` at audit time may not be in the ruleset held now — and the
// `id = ANY($1)` lookups that feed this component simply return fewer rows for
// those ids. "This check matched three rules we can no longer name" therefore
// rendered IDENTICALLY to "this check matched no rules": nothing at all. The
// `unnamed` prop carries the count that used to be lost, and it is rendered
// even when `rules` is empty — see lib/matchedRuleEvidence.js for why the
// wording stops short of calling it a deletion.
import Table from '../ui/Table';
import NotMeasured from '../ui/NotMeasured';
import { matchedRulesNote, matchedRulesReason } from '../../lib/matchedRuleEvidence';

// Identical logic to devices/[id]/rules/page.js's joinArray() -- that file
// doesn't export it, so it's mirrored here rather than imported. Used for the
// cell `title` tooltip (accessibility / quick copy) alongside the pill render.
function joinArray(value) {
  if (!Array.isArray(value) || value.length === 0) return '—';
  return value.join(', ');
}

// td style override for the wrapping list columns: cancels the global
// single-line-ellipsis rule so the pill set wraps and shows every value.
const WRAP_CELL = {
  whiteSpace: 'normal',
  overflow: 'visible',
  textOverflow: 'clip',
  maxWidth: 'none',
  wordBreak: 'break-word',
  verticalAlign: 'top',
};

// Neutral pill for a single list value. Uses theme surface/text tokens (which
// flip in dark mode) + a border rather than a hardcoded hex, per the design
// system's adaptive-surface rule. `white-space:normal`/`wordBreak` let a long
// single value (e.g. a wide CIDR-list object name) wrap inside the pill too.
const PILL = {
  display: 'inline-block',
  padding: '2px 8px',
  background: 'var(--bg-primary)',
  color: 'var(--text-secondary)',
  border: '1px solid var(--border)',
  borderRadius: 'var(--radius-sm)',
  fontSize: 'var(--text-xs)',
  lineHeight: 1.4,
  whiteSpace: 'normal',
  wordBreak: 'break-word',
};

const PILL_WRAP = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: '4px',
};

// Module-level (never defined inside the row component) so it doesn't remount
// per keystroke/render. Renders a JSONB array field as a wrapped pill set,
// falling back to the shared "—" placeholder for empty/null/non-array.
function ListPills({ value }) {
  if (!Array.isArray(value) || value.length === 0) {
    // ⛔ An empty JSONB list on a collected rule is ambiguous in exactly the way
    // this codebase cares about: the vendor may not populate that field for this
    // rule type, or the pull may have stored nothing for it. It is NOT "this
    // rule matches nothing", which for a source/destination field would be the
    // opposite of the truth (an absent source usually means ANY). NotMeasured
    // says so rather than leaving a bare dash to be read either way.
    return (
      <NotMeasured reason="This field was not populated for this rule — not a statement that the rule matches nothing. An absent source or destination often means the vendor recorded 'any'." />
    );
  }
  return (
    <span style={PILL_WRAP}>
      {value.map((v, i) => (
        <span key={i} style={PILL}>{String(v)}</span>
      ))}
    </span>
  );
}

// Module-level, never nested inside RuleEvidenceTable (CLAUDE.md's React rule).
// The hueless NotMeasured vocabulary, deliberately: "we cannot name these" is
// neither good news nor bad news, and a severity hue either way would be the
// same lie in a different direction.
function UnnamedRuleNote({ unnamed }) {
  const note = matchedRulesNote(unnamed);
  if (!note) return null;
  return (
    <div style={{ marginTop: 8, fontSize: 'var(--text-sm)' }}>
      <NotMeasured reason={matchedRulesReason(unnamed)} text={note} />
    </div>
  );
}

export default function RuleEvidenceTable({ rules, unnamed }) {
  const hasRules = Array.isArray(rules) && rules.length > 0;
  const note = matchedRulesNote(unnamed);

  // ⛔ Only NOTHING RECORDED renders nothing. Previously an unresolvable id set
  // took this branch too, which is the whole defect.
  if (!hasRules && !note) return null;

  // Every recorded rule is unnameable: there is no table to draw, but there IS
  // something to say, and saying it is the point.
  if (!hasRules) return <UnnamedRuleNote unnamed={unnamed} />;

  return (
    <>
    <Table>
      <colgroup>
        <col style={{ width: '16%' }} />
        <col style={{ width: '9%' }} />
        <col style={{ width: '21%' }} />
        <col style={{ width: '21%' }} />
        <col style={{ width: '15%' }} />
        <col style={{ width: '9%' }} />
        <col style={{ width: '9%' }} />
      </colgroup>
      <thead>
        <tr>
          <th scope="col">Rule Name</th>
          <th scope="col">Action</th>
          <th scope="col">Source</th>
          <th scope="col">Destination</th>
          <th scope="col">Service</th>
          <th scope="col">Src Zone</th>
          <th scope="col">Dst Zone</th>
        </tr>
      </thead>
      <tbody>
        {rules.map((r) => (
          <tr key={r.id}>
            <td title={r.rule_name || ''}>
              {r.rule_name || (
                <NotMeasured reason="This rule was collected without a name — many vendors leave unnamed rules identified only by position." />
              )}
            </td>
            <td>
              {r.action || (
                <NotMeasured reason="No action was recorded for this rule. It is not an implicit allow or deny — SecVault does not know." />
              )}
            </td>
            <td style={WRAP_CELL} title={joinArray(r.src_addresses)}>
              <ListPills value={r.src_addresses} />
            </td>
            <td style={WRAP_CELL} title={joinArray(r.dst_addresses)}>
              <ListPills value={r.dst_addresses} />
            </td>
            <td style={WRAP_CELL} title={joinArray(r.services)}>
              <ListPills value={r.services} />
            </td>
            <td style={WRAP_CELL} title={joinArray(r.src_zones)}>
              <ListPills value={r.src_zones} />
            </td>
            <td style={WRAP_CELL} title={joinArray(r.dst_zones)}>
              <ListPills value={r.dst_zones} />
            </td>
          </tr>
        ))}
      </tbody>
    </Table>
    <UnnamedRuleNote unnamed={unnamed} />
    </>
  );
}
