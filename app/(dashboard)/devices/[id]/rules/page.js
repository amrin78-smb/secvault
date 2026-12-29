import Link from 'next/link';
import { pool } from '../../../../../lib/db';
import { correlateDeviceRules } from '../../../../../lib/engines/ruleHitCorrelation';
import Table from '../../../../../components/ui/Table';
import EmptyState from '../../../../../components/ui/EmptyState';
import DeviceContextHeader from '../../../../../components/devices/DeviceContextHeader';
import { loadDeviceContext } from '../../../../../lib/deviceContext';
import { visibleDeviceNav } from '../../../../../lib/deviceNav';
import PageHeader from '../../../../../components/ui/PageHeader';
import RuleUsageCell, { USAGE_CLAIM } from '../../../../../components/analysis/UsageGrade';
// ⛔ THE SHARED PAGINATION, AND THIS WAS THE ONE VIEW THAT NEVER ADOPTED IT.
// `pageWindow()` has clamped a past-the-end page for /changes, /alerts and /vpn
// since it was written; this page hand-rolled `offset = (page - 1) * PAGE_SIZE`
// with no clamp, so `?page=60` on a 706-rule device returned zero rows and
// rendered an empty panel reading "No rules match these filters." over a full
// policy. See lib/engines/rulePolicyQuery.js for the whole story.
import { pageWindow } from '../../../../../lib/pagination';
import {
  RULE_PAGE_SIZE,
  EMPTY_STATES,
  buildFilters,
  resolveSort,
  emptyReason,
  describeClampedPage,
} from '../../../../../lib/engines/rulePolicyQuery';

export const dynamic = 'force-dynamic';

function actionBorderColor(action) {
  if (action === 'allow') return 'var(--green)';
  if (action === 'deny' || action === 'drop' || action === 'reject' || action === 'block') return 'var(--red)';
  return 'var(--border)';
}

function joinArray(value) {
  if (!Array.isArray(value) || value.length === 0) return '—';
  return value.join(', ');
}

async function getDevice(dbPool, id) {
  const result = await dbPool.query('SELECT id, name FROM devices WHERE id = $1', [id]);
  return result.rows[0] || null;
}

// ⛔ COUNT FIRST, THEN CLAMP, THEN FETCH — AND THAT ORDER IS THE FIX.
// This used to issue the rows and the count as one `Promise.all`, which is one
// round trip fewer and CANNOT clamp: the offset has to be computed before the
// rows query is sent, and the clamp needs the total. So the two are now
// sequential, deliberately. The count is a single indexed aggregate over one
// device's rules (706 on the busiest firewall in the reference fleet), which is
// a cheap price for not rendering an empty policy over a full one.
//
// ⛔ THE UNFILTERED TOTAL IS READ AS WELL, and it is what separates the two
// empty states. Without it "this firewall has no ruleset collected" and "your
// filters match none of its rules" are indistinguishable — which is exactly the
// conflation an operator reported as a missing rule.
async function getRules(dbPool, deviceId, searchParams) {
  const { where, params } = buildFilters(deviceId, searchParams);
  const { sortKey, orderBy } = resolveSort(searchParams);

  const [filteredRes, totalRes] = await Promise.all([
    dbPool.query(`SELECT COUNT(*)::int AS total FROM firewall_rules ${where}`, params),
    dbPool.query('SELECT COUNT(*)::int AS total FROM firewall_rules WHERE device_id = $1', [deviceId]),
  ]);
  // ⛔ `?? null`, NEVER `?? 0`. A count the driver did not return is NOT a
  // measured zero, and `emptyReason` refuses to claim a collection gap from it.
  const filtered = filteredRes.rows[0]?.total ?? null;
  const deviceTotal = totalRes.rows[0]?.total ?? null;

  const requestedPage = Math.max(1, parseInt(searchParams?.page || '1', 10) || 1);
  const win = pageWindow(requestedPage, RULE_PAGE_SIZE, filtered ?? 0);

  const limitIdx = params.length + 1;
  const offsetIdx = params.length + 2;
  const rowsResult = await dbPool.query(
    `SELECT * FROM firewall_rules ${where} ORDER BY ${orderBy} LIMIT $${limitIdx} OFFSET $${offsetIdx}`,
    [...params, win.limit, win.offset]
  );

  return {
    rows: rowsResult.rows,
    total: filtered,
    deviceTotal,
    page: win.page,
    requestedPage,
    totalPages: win.totalPages,
    sortKey,
  };
}

function buildQueryString(searchParams, overrides) {
  const merged = { ...searchParams, ...overrides };
  const qs = new URLSearchParams();
  Object.entries(merged).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      qs.set(key, value);
    }
  });
  return qs.toString();
}

export default async function DeviceRulesPage({ params, searchParams }) {
  const device = await getDevice(pool, params.id);

  if (!device) {
    return (
      <div>
        <Link href="/devices" style={{ fontSize: 'var(--text-base)', color: 'var(--primary)', textDecoration: 'underline' }}>
          ← Back to firewalls
        </Link>
        <p style={{ marginTop: 16, color: 'var(--text-secondary)' }}>Device not found.</p>
      </div>
    );
  }

  const { rows, total, deviceTotal, page, requestedPage, totalPages, sortKey } =
    await getRules(pool, device.id, searchParams || {});

  // ⛔ WHY IS THIS EMPTY? Four answers, worded apart, because they send an
  // operator to four different places. One sentence used to serve the first two
  // and that conflation IS the reported symptom.
  const emptyKey = rows.length === 0
    ? (emptyReason({ total: deviceTotal, filtered: total, page, totalPages }) || 'unknown')
    : null;
  const emptyState = emptyKey ? EMPTY_STATES[emptyKey] : null;
  // ⛔ NAMES BOTH PAGE NUMBERS, and says nothing when no clamp happened.
  const clampNote = describeClampedPage({ requestedPage, shownPage: page });

  // ⛔ THE HIT COUNTER IS NOT THE ONLY SOURCE, AND THIS COLUMN USED TO PRETEND
  // IT WAS. `hit_count` is NULL for every vendor/transport that cannot report
  // one (Fortinet SSH, Palo Alto SSH, Sangfor), and this page drew every one of
  // those as a bare em-dash — while the firewall's own logs could answer 84 of
  // them on the live fleet. Correlating here is what lets the four grades
  // actually appear in the product.
  //
  // ⛔ AND IT MAY NOT TAKE THE PAGE DOWN. The correlation reads the syslog
  // rollups; on an installation with no collector, or one whose rollup read
  // fails, the honest outcome is the device counter alone — NOT a blank rule
  // list. A failure therefore falls back to the un-enriched rows, which render
  // exactly as they did before: a real count, or "not measured".
  //
  // ⛔ The fallback still has to produce the DEVICE-grade fields by hand. Left
  // as the raw rows, every rule with a perfectly good counter would render
  // "not measured" — a read failure of OURS shown as a gap in the FIREWALL,
  // which is the exact substitution this whole feature exists to refuse.
  const deviceGradeOnly = (r) => Object.assign({}, r, {
    effectiveHitCount: r.hit_count === null || r.hit_count === undefined ? null : Number(r.hit_count),
    usageGrade: r.hit_count === null || r.hit_count === undefined ? null : 'device',
    logEvidence: null,
  });
  let usageRows;
  try {
    usageRows = await correlateDeviceRules(pool, device.id, rows);
  } catch {
    usageRows = rows.map(deviceGradeOnly);
  }

  const csvHref = `/api/devices/${device.id}/rules?format=csv&${buildQueryString(searchParams || {}, { page: undefined })}`;

  // ⛔ THE SAME HEADER AS EVERY OTHER PER-DEVICE PAGE. This route used to
  // open with a "← Back to <name>" link and a title ending in the device
  // name, which was the only thing tying the content to an asset — and it
  // offered no way to reach any of this firewall's other pages.
  const deviceContext = await loadDeviceContext(pool, device.id);
  const deviceNav = visibleDeviceNav({
    deviceId: device.id,
    pathname: `/devices/${device.id}/rules`,
    // ⛔ Manage is HIDDEN rather than shown-and-refused: this route does not
    // resolve write capability, and a nav looser than the route behind it is
    // the one direction this product refuses. visibleDeviceNav() hides a
    // gated entry when no predicate is supplied, so omitting `can` is the
    // safe default rather than an oversight.
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <DeviceContextHeader
        context={deviceContext}
        nav={deviceNav}
        fallback={device}
      />

      {/* ⛔ TITLED FOR THE LINK THAT LEADS HERE. The device nav entry is
          "Policy" and this page was headed "Firewall rules" — two names sharing
          no word, which is exactly the Intent/Segmentation shape v2.220.0
          existed to remove: an operator has no way to tell they arrived. The
          descriptive words move to the subtitle rather than being lost, and
          tests/pageTitles.test.js now covers DEVICE_NAV so the pair cannot
          drift apart again. */}
      <PageHeader
        /* the firewall name is this page's h1 — see PageHeader's own note */
        titleAs="h2"
        title="Policy"
        subtitle="Firewall rules collected from this device."
        actions={
          <a href={csvHref} className="btn btn-secondary">
            Export CSV
          </a>
        }
      />

      <form method="GET" className="filter-row" style={{ alignItems: 'flex-end' }}>
        <div className="form-field">
          {/* ⛔ THE LABEL NAMES WHAT IS ACTUALLY SEARCHED. It advertised three
              fields and omitted the two an operator reads off the device — the
              vendor rule id and the sequence number — so somebody searching for
              a rule they could see got "no match" and concluded it was absent. */}
          <label htmlFor="search">Search (name / rule id / #seq / address / service / comment)</label>
          <input id="search" type="text" name="search" defaultValue={searchParams?.search || ''} className="input" />
        </div>
        <div className="form-field">
          <label htmlFor="action">Action</label>
          <select id="action" name="action" defaultValue={searchParams?.action || ''} className="input">
            <option value="">All actions</option>
            <option value="allow">Allow</option>
            <option value="deny,drop,reject,block">Denied (deny/drop/reject/block)</option>
            <option value="deny">Deny only</option>
            <option value="drop">Drop only</option>
            <option value="reject">Reject only</option>
          </select>
        </div>
        <div className="form-field">
          <label htmlFor="enabled">Enabled</label>
          <select id="enabled" name="enabled" defaultValue={searchParams?.enabled || ''} className="input">
            <option value="">All</option>
            <option value="true">Enabled</option>
            <option value="false">Disabled</option>
          </select>
        </div>
        <div className="form-field">
          <label htmlFor="nat">NAT</label>
          <select id="nat" name="nat" defaultValue={searchParams?.nat || ''} className="input">
            <option value="">All</option>
            <option value="true">NAT enabled</option>
            <option value="false">NAT disabled</option>
          </select>
        </div>
        <div className="form-field">
          <label htmlFor="zone">Zone</label>
          <input id="zone" type="text" name="zone" defaultValue={searchParams?.zone || ''} className="input" />
        </div>
        <div className="form-field">
          <label htmlFor="sort">Sort</label>
          <select id="sort" name="sort" defaultValue={sortKey} className="input">
            <option value="sequence">Sequence #</option>
            <option value="hits">Hit count (device counter only)</option>
          </select>
        </div>
        <button type="submit" className="btn btn-secondary">
          Filter
        </button>
      </form>

      {/* ⛔ THE CLAMP IS STATED, NOT SILENT. A page number silently corrected is
          indistinguishable from the list having changed under the reader. The
          sentence is about the PAGE NUMBER only and may not imply anything was
          removed from the firewall — same contract as indicatorWindow's. */}
      {clampNote && (
        <p style={{ margin: 0, fontSize: 'var(--text-sm)', color: 'var(--tint-warn-fg)' }}>
          {clampNote}
        </p>
      )}

      {emptyState ? (
        <EmptyState title={emptyState.title} message={emptyState.message} />
      ) : (
        <Table>
          <colgroup>
            <col style={{ width: '4%' }} />
            <col style={{ width: '12%' }} />
            <col style={{ width: '5%' }} />
            <col style={{ width: '5%' }} />
            <col style={{ width: '8%' }} />
            <col style={{ width: '8%' }} />
            <col style={{ width: '8%' }} />
            <col style={{ width: '8%' }} />
            <col style={{ width: '10%' }} />
            {/* Comment and Applications each give up 2% so Usage can carry a
                grade chip and, where it needs one, a visible caveat. */}
            <col style={{ width: '6%' }} />
            <col style={{ width: '7%' }} />
            <col style={{ width: '6%' }} />
            <col style={{ width: '5%' }} />
            <col style={{ width: '8%' }} />
          </colgroup>
          <thead>
            <tr>
              <th scope="col">#</th>
              <th scope="col">Name</th>
              <th scope="col">Enabled</th>
              <th scope="col">Action</th>
              <th scope="col">Src Zone</th>
              <th scope="col">Dst Zone</th>
              <th scope="col">Src Address</th>
              <th scope="col">Dst Address</th>
              <th scope="col">Services</th>
              <th scope="col">Comment</th>
              <th scope="col">Applications</th>
              <th scope="col">Schedule</th>
              <th scope="col">Log</th>
              <th scope="col" title={USAGE_CLAIM}>Usage</th>
            </tr>
          </thead>
          <tbody>
            {usageRows.map((r) => (
              <tr key={r.id} style={{ borderLeft: `4px solid ${actionBorderColor(r.action)}` }}>
                <td>{r.sequence_number ?? '—'}</td>
                <td title={r.rule_name || ''}>{r.rule_name || '—'}</td>
                <td>{r.enabled ? 'Yes' : 'No'}</td>
                <td>{r.action || '—'}</td>
                <td title={joinArray(r.src_zones)}>{joinArray(r.src_zones)}</td>
                <td title={joinArray(r.dst_zones)}>{joinArray(r.dst_zones)}</td>
                <td title={joinArray(r.src_addresses)}>{joinArray(r.src_addresses)}</td>
                <td title={joinArray(r.dst_addresses)}>{joinArray(r.dst_addresses)}</td>
                <td title={joinArray(r.services)}>{joinArray(r.services)}</td>
                <td title={r.comment || ''}>{r.comment || '—'}</td>
                <td title={joinArray(r.applications)}>{joinArray(r.applications)}</td>
                <td title={r.schedule || ''}>{r.schedule || '—'}</td>
                <td>{r.log_enabled ? 'Yes' : 'No'}</td>
                {/* ⛔ null = not measured, NOT zero hits — and the cell now also
                    says WHAT the figure rests on, because a log answer matched
                    by rule NAME is not the same kind of answer as the device's
                    own counter. See components/analysis/UsageGrade.js. */}
                <td><RuleUsageCell rule={r} /></td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}

      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
        <span>
          Page {page} of {totalPages} ({total} rules)
        </span>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          {page > 1 && (
            <Link
              href={`/devices/${device.id}/rules?${buildQueryString(searchParams || {}, { page: page - 1 })}`}
              style={{ color: 'var(--primary)', textDecoration: 'underline' }}
            >
              ← Prev
            </Link>
          )}
          {page < totalPages && (
            <Link
              href={`/devices/${device.id}/rules?${buildQueryString(searchParams || {}, { page: page + 1 })}`}
              style={{ color: 'var(--primary)', textDecoration: 'underline' }}
            >
              Next →
            </Link>
          )}
        </div>
      </div>
    </div>
  );
}
