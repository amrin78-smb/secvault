import { pool } from '../../lib/db';
import Card, { CardHeader, CardTitle, CardBody } from '../ui/Card';
import { getServerHealth, diskState, formatBytes } from '../../lib/serverHealth';

export const dynamic = 'force-dynamic';

// The health of the SERVER, not of the firewalls.
//
// ⛔ EVERY FIGURE IS NULLABLE AND NULL RENDERS AS AN EM-DASH, NEVER ZERO. On
// this tab that rule is not cosmetic: "0 GB free" is an emergency and "we could
// not read the volume" is a gap in our own instrumentation, and the two must
// never look alike. Same reason `hit_count` is tri-state.

// ⛔ THE DECISION LIVES IN lib/serverHealth.js, NOT HERE. What counts as a
// measurement and what counts as an absence is the distinction this whole tab
// exists to keep, and nothing in a JSX file is unit-testable in this repo (no
// devDependencies, so no transform) -- which is how this function shipped
// rendering a ZERO as "1 MB" and hid a live query defect behind it. Keep the
// judgement in the lib and the hue here.
function gb(bytes) {
  const { text, unmeasured } = formatBytes(bytes);
  if (unmeasured) return <span style={{ color: 'var(--unmeasured)' }}>{text}</span>;
  return <>{text}</>;
}

function num(v) {
  if (v === null || v === undefined || !Number.isFinite(Number(v))) {
    return <span style={{ color: 'var(--unmeasured)' }}>—</span>;
  }
  return <>{Number(v).toLocaleString()}</>;
}

function ago(seconds) {
  if (seconds === null || seconds === undefined) return <span style={{ color: 'var(--unmeasured)' }}>never</span>;
  if (seconds < 90) return <>{seconds}s ago</>;
  if (seconds < 5400) return <>{Math.round(seconds / 60)} min ago</>;
  return <>{Math.round(seconds / 3600)}h ago</>;
}

function Panel({ title, children }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle compact>{title}</CardTitle>
      </CardHeader>
      <CardBody>{children}</CardBody>
    </Card>
  );
}

const STATE_COLOR = { ok: 'var(--green)', warning: 'var(--yellow)', critical: 'var(--red)' };

// ⛔ Module top level, never inside a component — a component defined inside
// another remounts on every render and loses input focus (see CLAUDE.md).
// Deliberately coarse: this labels WHEN a gap was recorded, and minute
// precision on a weeks-old event would imply a freshness it does not have.
function agoText(ts) {
  const then = new Date(ts).getTime();
  if (!Number.isFinite(then)) return 'at an unknown time';
  const mins = Math.floor((Date.now() - then) / 60000);
  if (mins < 0) return 'timestamped in the future';
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function Row({ label, value, sub }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, padding: '5px 0' }}>
      <span style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
        {label}
        {sub ? (
          <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>{sub}</div>
        ) : null}
      </span>
      <span style={{ fontSize: 'var(--text-sm)', fontWeight: 600, textAlign: 'right' }}>{value}</span>
    </div>
  );
}

export default async function ServerHealthWidgets() {
  const h = await getServerHealth(pool);

  return (
    <>
      <Panel title="Disk">
        {h.disks.map((d) => {
          const state = diskState(d);
          return (
            <div key={d.volume} style={{ marginBottom: 'var(--s4)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, marginBottom: 4 }}>
                {/* 500: public/fonts/ vendors mono 400 and 500 only, so 600 was a
                    browser-synthesised bold. Same call .ev-close makes. */}
                <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 500 }}>{d.volume}</span>
                <span style={{ fontSize: 'var(--text-sm)' }}>
                  {gb(d.freeBytes)} free of {gb(d.totalBytes)}
                </span>
              </div>
              {/* ⛔ NO BAR WHEN THERE IS NO MEASUREMENT. A zero-width bar reads
                  as an empty disk and a full-width one as a full disk; both are
                  claims we cannot make. The hatch is this product's hueless
                  not-measured state. */}
              {d.totalBytes === null ? (
                <div
                  style={{
                    height: 8, borderRadius: 'var(--radius-bar)', background: 'var(--hatch)',
                    border: '1px dashed var(--border)',
                  }}
                  title="not measured"
                />
              ) : (
                <div style={{ height: 8, background: 'var(--surface-subtle)', borderRadius: 'var(--radius-bar)', overflow: 'hidden' }}>
                  <div
                    style={{
                      width: `${Math.min(100, Math.max(1, d.usedPct))}%`,
                      height: '100%',
                      background: STATE_COLOR[state] || 'var(--unmeasured)',
                    }}
                  />
                </div>
              )}
              <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 3 }}>
                {d.error ? (
                  <span style={{ color: 'var(--unmeasured)' }}>not measured — {d.error}</span>
                ) : (
                  <>{d.usedPct}% used · {d.roles.join(', ')}</>
                )}
              </div>
            </div>
          );
        })}
        {/* ⛔ SAYS WHAT WAS MEASURED, NOT WHAT WE WISH WE KNEW. The PostgreSQL
            data directory cannot be read by the application's database role
            (SHOW data_directory is superuser-only), so it is never claimed to be
            covered — it is only covered when it happens to share a volume with a
            path listed above. */}
        <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 'var(--s3)', lineHeight: 1.6 }}>
          Volumes are measured from the directories SecVault writes to. The PostgreSQL data
          directory is not listed separately — the database role cannot read its location — so it is
          only represented here when it shares a volume with one of these paths.
        </div>
      </Panel>

      <Panel title="Database">
        <div style={{ fontSize: 'var(--text-2xl)', fontWeight: 700, marginBottom: 'var(--s3)' }}>
          {gb(h.database.totalBytes)}
        </div>
        {h.database.error ? (
          <div style={{ color: 'var(--unmeasured)', fontSize: 'var(--text-sm)' }}>
            not measured — {h.database.error}
          </div>
        ) : null}
        {h.database.tablesError ? (
          <div style={{ color: 'var(--unmeasured)', fontSize: 'var(--text-sm)' }}>
            Largest relations not measured — {h.database.tablesError}
          </div>
        ) : null}
        {(h.database.tables || []).slice(0, 5).map((t) => (
          <Row key={t.name} label={<span style={{ fontFamily: 'var(--font-mono)' }}>{t.name}</span>} value={gb(t.bytes)} />
        ))}
        {/* A FAILED READ IS NOT AN ALL-CLEAR. This block used to render only when
            the array was non-empty, and the array was [] on failure — so a
            permission-denied pg_stat_user_tables was pixel-identical to "no table
            has significant dead tuples". */}
        {h.database.deadTuplesError ? (
          <div style={{ color: 'var(--unmeasured)', fontSize: 'var(--text-sm)', marginTop: 'var(--s3)' }}>
            Dead-tuple pressure not measured — {h.database.deadTuplesError}
          </div>
        ) : null}
        {h.database.deadTuples && h.database.deadTuples.length > 0 ? (
          <div style={{ marginTop: 'var(--s3)', paddingTop: 'var(--s3)', borderTop: '1px solid var(--border)' }}>
            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginBottom: 4 }}>
              {/* ⛔ Dead tuples are a real signal on this product, not trivia: a
                  backfill once rewrote 302 advisory rows to identical values on
                  every deploy and left that table 18.6% dead. */}
              Dead tuples — space held by deleted or updated rows, reclaimed by autovacuum
            </div>
            {(h.database.deadTuples || []).map((t) => (
              <Row
                key={t.name}
                label={<span style={{ fontFamily: 'var(--font-mono)' }}>{t.name}</span>}
                value={<>{num(t.dead)} {t.pct !== null ? <span style={{ color: 'var(--text-muted)' }}>({t.pct}%)</span> : null}</>}
              />
            ))}
          </div>
        ) : null}
      </Panel>

      <Panel title="Raw syslog retention">
        {h.retention.error ? (
          <div style={{ color: 'var(--unmeasured)', fontSize: 'var(--text-sm)', marginBottom: 'var(--s3)' }}>
            Partition catalogue not measured — {h.retention.error}
          </div>
        ) : null}
        <Row label="Daily partitions" value={num(h.retention.partitions)} />
        <Row label="Oldest day retained" value={h.retention.oldestDay || <span style={{ color: 'var(--unmeasured)' }}>—</span>} />
        <Row label="Newest day" value={h.retention.newestDay || <span style={{ color: 'var(--unmeasured)' }}>—</span>} />
        <Row label="Raw event storage" value={gb(h.retention.bytes)} />
        <Row
          label="Configured retention"
          value={h.retention.retentionDays ? <>{h.retention.retentionDays} days</> : <span style={{ color: 'var(--unmeasured)' }}>—</span>}
          sub="SYSLOG_RETENTION_DAYS"
        />
        <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 'var(--s3)', lineHeight: 1.6 }}>
          {/* ⛔ Counted from the partitions, never from a row count: SELECT
              count(*) over this table is a full scan of ~28M rows per day. */}
          Counted from the partition catalogue, not by counting rows. Raw events age out by dropping
          a whole partition, which is why this figure moves in day-sized steps.
        </div>
      </Panel>

      <Panel title={`Ingest (last ${h.ingest.windowMinutes} min)`}>
        {/* THE PANEL WHOSE JOB IS TO SAY INGEST IS BROKEN MUST SAY SO. Its error
            was never rendered at all, and because the error shape omitted
            `flushes`, the "no flushes recorded" banner below was ALSO suppressed
            (undefined === 0 is false) — so a database failure produced five
            em-dashes and no explanation whatsoever. */}
        {h.ingest.error ? (
          <div style={{ color: 'var(--unmeasured)', fontSize: 'var(--text-sm)', marginBottom: 'var(--s3)' }}>
            Ingest statistics could not be read — {h.ingest.error}. These figures are NOT MEASURED,
            not zero.
          </div>
        ) : null}
        <Row label="Events received" value={num(h.ingest.received)} />
        <Row label="Rate" value={h.ingest.eventsPerSec === null ? num(null) : <>{num(h.ingest.eventsPerSec)}/sec</>} />
        <Row
          label="Dropped"
          value={
            <span style={{ color: h.ingest.dropped > 0 ? 'var(--red)' : undefined }}>
              {num(h.ingest.dropped)}
            </span>
          }
          sub="overflow is counted, never hidden"
        />
        <Row
          label="Spool backlog"
          value={
            <span style={{ color: h.ingest.backlog > 0 ? 'var(--tint-warn-fg)' : undefined }}>
              {num(h.ingest.backlog)}
            </span>
          }
          /* ⛔ A BACKLOG READ FROM A DIRECTORY WE COULD NOT LIST IS NOT ZERO.
             The column was NOT NULL DEFAULT 0, so an unreadable spool recorded
             a confident empty queue while the retry mechanism behind it was
             dead. It is nullable now, max() skips the NULLs — so one readable
             flush still reports a real number — and this says how many of the
             window's flushes were blind, because otherwise the reader cannot
             tell a measured backlog from a mostly-guessed one. */
          sub={
            h.ingest.backlogUnknownFlushes > 0
              ? `files written but not yet inserted — ${h.ingest.backlogUnknownFlushes} flush(es) in this window could not list the spool directory at all`
              : 'files written but not yet inserted'
          }
        />
        {/* ⛔ IS IT LISTENING? Everything above counts what REACHED the
            process. Nothing here could ever say whether a socket was bound,
            and a collector that bound none produces byte-identical evidence to
            a fleet that went quiet. */}
        <Row
          label="Listening on"
          value={
            h.ingest.listeners === null || h.ingest.listeners === undefined ? (
              <span style={{ color: 'var(--unmeasured)' }}>—</span>
            ) : h.ingest.listeners.state === 'listening' ? (
              <>{h.ingest.listeners.bound.join(', ')}</>
            ) : h.ingest.listeners.state === 'partial' ? (
              <span style={{ color: 'var(--tint-warn-fg)' }}>
                {h.ingest.listeners.bound.join(', ')}
              </span>
            ) : h.ingest.listeners.state === 'deaf' ? (
              <span style={{ color: 'var(--red)' }}>nothing</span>
            ) : (
              <span style={{ color: 'var(--unmeasured)' }}>could not be determined</span>
            )
          }
          sub={
            h.ingest.listeners === null || h.ingest.listeners === undefined
              ? 'no listener state has been recorded — this collector predates the check, or has not restarted since'
              : h.ingest.listeners.failed.length > 0
                ? `did not bind: ${h.ingest.listeners.failed.join('; ')}`
                : 'recorded by the collector when it bound, not inferred'
          }
        />
        <Row label="Flushes in window" value={num(h.ingest.flushes)} />
        {/* ⛔ THE LOSS `Dropped` ABOVE CANNOT SEE. That counter is honest about
            overflow but only counts datagrams that reached the process. While
            the collector is stopped — every deploy — the OS discards them
            before any socket sees them, UDP does not retry, and no counter
            anywhere moves. Shown as a WINDOW, never an event count: what
            arrived while nothing listened is unknowable, and scaling a
            neighbouring rate by it would invent a measurement from an absence. */}
        <Row
          label="Last ingest gap"
          value={
            h.ingest.lastGap === null || h.ingest.lastGap === undefined ? (
              <span style={{ color: 'var(--unmeasured)' }}>—</span>
            ) : h.ingest.lastGap.gapSeconds === null ? (
              // first_start / unreadable / clock_mismatch — each a real state,
              // and none of them a zero-second gap.
              <span style={{ color: 'var(--unmeasured)' }}>
                not measured ({h.ingest.lastGap.reason})
              </span>
            ) : (
              <span style={{ color: h.ingest.lastGap.gapSeconds >= 60 ? 'var(--tint-warn-fg)' : undefined }}>
                {h.ingest.lastGap.gapSeconds}s
              </span>
            )
          }
          /* ⛔ THE AGE IS PART OF THE READING. This row sits inside a panel
             titled "Ingest (last N min)" with live counters beside it, so a
             bare "182s" three weeks after the last restart reads as current
             loss — and worse, a number that has sat there for weeks trains the
             operator to dismiss a genuine gap from two minutes ago. getLastIngestGap
             already fetches detected_at; it was being thrown away.
             ⛔ "at most" is not hedging: the span is measured from the last
             EVENT, not from the last proof of life, so on a quiet fleet it
             includes idle time. See recordIngestGap() in services/collector.js. */
          sub={
            h.ingest.lastGap && h.ingest.lastGap.gapSeconds !== null
              ? `at most, when the collector last restarted${
                  h.ingest.lastGap.detectedAt ? ` — ${agoText(h.ingest.lastGap.detectedAt)}` : ''
                }. Datagrams arriving while nothing was bound are counted nowhere`
              : 'time the collector was not listening (deploys, restarts)'
          }
        />
        {h.ingest.flushes === 0 ? (
          /* ⛔ NO FLUSHES IS NOT ZERO DROPS. An absent collector would otherwise
             render as a clean ingest — the most reassuring possible way to show
             that nothing is being collected at all.
             ⛔ AND "CHECK THAT IT IS RUNNING" WAS THE WRONG FIRST STEP FOR THE
             WORST CAUSE. A collector that bound no socket IS running: the
             service reports healthy, the process is up, and the one instruction
             on screen is the one thing already true. The listener state makes
             the two causes separable, so each gets its own sentence. */
          h.ingest.listeners && h.ingest.listeners.state === 'deaf' ? (
            <div style={{ color: 'var(--red)', fontSize: 'var(--text-sm)', marginTop: 'var(--s3)' }}>
              The collector is RUNNING but bound no syslog listener, so nothing can reach it:{' '}
              {h.ingest.listeners.failed.join('; ') || 'no valid syslog port is configured'}.
              Datagrams sent to it are discarded by the operating system and are counted nowhere.
            </div>
          ) : (
            <div style={{ color: 'var(--unmeasured)', fontSize: 'var(--text-sm)', marginTop: 'var(--s3)' }}>
              The collector recorded no flushes in this window, so these figures are NOT MEASURED
              rather than zero.{' '}
              {h.ingest.listeners && h.ingest.listeners.state === 'listening'
                ? `It is listening on ${h.ingest.listeners.bound.join(', ')}, so this is a silent fleet rather than a stopped collector.`
                : 'Check that SecVault-Collector is running.'}
            </div>
          )
        ) : null}
      </Panel>

      <Panel title="Services">
        {/* ⛔ INFERRED FROM WHAT EACH SERVICE WRITES, not from sc.exe. NSSM
            reports a crash-looping process as Running, so the service state
            would be LESS truthful than the evidence — and asking Windows would
            mean spawning a process from a web request. */}
        <Row label="App (this page)" value={<span style={{ color: 'var(--green)' }}>responding</span>} sub={`node ${h.process.nodeVersion}, up ${Math.round(h.process.uptimeSeconds / 60)} min`} />
        {h.services.map((s) => (
          <Row
            key={s.name}
            label={s.name}
            // "NEVER" IS A FACT; A FAILED READ IS NOT. Both produced ageSeconds
            // null and the value column printed "never" for both - asserting, on
            // the panel that decides whether the engine is alive, something
            // manufactured from a read that did not happen.
            value={
              s.error
                ? <span style={{ color: 'var(--unmeasured)' }}>not measured</span>
                : <span style={{ color: s.ageSeconds === null ? 'var(--unmeasured)' : undefined }}>{ago(s.ageSeconds)}</span>
            }
            sub={s.error ? `could not read its table — ${s.error}` : 'last write to its own tables'}
          />
        ))}
        <Row label="App memory (RSS)" value={gb(h.process.rssBytes)} />
        <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 'var(--s3)', lineHeight: 1.6 }}>
          Liveness is inferred from each service&apos;s own most recent database write, not from the
          Windows service state — a crash-looping process still reports as Running.
        </div>
      </Panel>
    </>
  );
}
