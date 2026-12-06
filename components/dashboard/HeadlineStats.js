import { pool } from '../../lib/db';
import KpiRow from '../ui/KpiRow';
import StatCard from '../ui/StatCard';
import { getFleetHeadline, getPreviousHeadline, getHeadlineHistory } from '../../lib/engines/fleetHeadline';
import Sparkline from '../ui/Sparkline';
import { buildSparkline } from '../../lib/engines/fleetSparkline';
import { securityScoreBand } from '../../lib/engines/securityScore';
import AnswerHeader from '../ui/AnswerHeader';
// ⛔ GOOD travels WITH the badge: it is the vocabulary of DeltaBadge's
// `goodDirection` prop, and a second copy here is how two pages end up
// disagreeing about whether a rising count is good news.
import DeltaBadge, { GOOD } from '../ui/DeltaBadge';
// ⛔ THREE METERS ON A SHARED BASELINE, NOT THE "three-segment contribution
// bar" roadmap 89g asked for. That form asserts a partition, and these three
// subscores are a WEIGHTED AVERAGE: drawn as segments of one bar they claim a
// total of 144 on a 0-100 axis, and drawn as weighted CONTRIBUTIONS (which do
// sum to the score) their lengths come out within ~1px of the weight table
// itself — so near-equal subscores would render visibly unequal, which is the
// opposite of the finding the item exists to surface. The full arithmetic is in
// the component's own header.
import ScoreComponentMeters from './ScoreComponentMeters';
import { buildFleetAnswer } from '../../lib/answers';
import {
  deviceCountEvidence,
  securityScoreEvidence,
  patchNowEvidence,
  highRiskEvidence,
  rulesEvidence,
  complianceScoreEvidence,
} from '../../lib/evidence';
import {
  IconDevices,
  IconShield,
  IconAlertTriangle,
  IconTrendingUp,
  IconActivity,
  IconChart,
} from '../icons';

export const dynamic = 'force-dynamic';

const BAND_COLOR = {
  excellent: 'var(--green)',
  good: 'var(--green)',
  fair: 'var(--yellow)',
  poor: 'var(--red)',
};

// ⛔ BOTH LOCAL TEXT-SAFE MAPS ARE GONE, AND THEIR COMMENTS WERE DESCRIBING A
// BORDER THAT NO LONGER EXISTS. They read "the band hue stays on the tile's
// LEFT BORDER (not text, no contrast floor)" and "colours the accent border and
// the value together" — true of v2.199, wrong since v2.200.0 removed the 4px
// accent edge. `color` now drives ONE thing, the headline number, through
// StatCard's own TEXT_SAFE_VALUE map. v2.200.0/v2.202.0 fixed exactly this
// class of stale comment in two other files and missed this one in the same
// sweep; a comment asserting an affordance the component does not have is how
// the next reader reintroduces it.
//
// ⛔ AND FOUR OF THE SIX RAW-HUE ENTRIES WERE ALREADY DEAD — --blue and
// --accent-teal lost their only consumers when v2.202.0 de-coloured "Total
// Rules" and "Devices", and --orange/--green never had one. The two live
// entries (--red, --yellow) were byte-identical to StatCard's own map, so this
// was a second copy of a lookup whose whole design note says it lives in ONE
// place: "Mapped HERE rather than at each call site on purpose... there are ~40
// call sites and the next one added would have been wrong again." Two maps that
// agree today are two maps that disagree later. Checked entry by entry before
// deleting: StatCard maps --green/--yellow/--red to --tint-success-fg/
// --tint-warn-fg/--tint-danger-fg, i.e. exactly what the band map held, and
// passes var(--unmeasured) through untouched, which is what the null-band
// fallback relied on. Behaviour is unchanged; the duplication is not.

const BAND_LABEL = {
  excellent: 'Excellent',
  good: 'Good',
  fair: 'Fair',
  poor: 'Needs attention',
};

// A nullable 0-100 score renders as "—", never 0 — the app-wide null-vs-zero
// rule (a score of 0 means "measured, and terrible"; null means "nothing to
// measure yet", and they must not look alike).
// ⛔ A null band is NOT "no accent given" — it is "nothing was measurable".
// These two tiles used to fall through to StatCard's var(--border) SENTINEL,
// which that component reads as "the caller passed no colour" and answers by
// rendering the value in ordinary body text. So the em-dash looked exactly
// like any other unstyled number rather than like a gap. --unmeasured says the
// true thing, and it now does TWO jobs rather than the "accent border and the
// value" this comment used to claim: StatCard reads this exact token as the
// signal to stamp data-unmeasured, which app/globals.css answers with a DASHED
// tile border (v2.200.0). Hueless by construction, and louder than the grey
// edge it replaced.
const UNMEASURED = 'var(--unmeasured)';

/**
 * The tile's `delta` slot: the day-over-day badge, and the 30-day line beside
 * it.
 *
 * ⛔ SIDE BY SIDE, NOT STACKED, AND THAT IS THE WHOLE REASON THIS FITS. The
 * Overview's vertical budget is a recorded problem — v2.224.0 cut its headline
 * from 504px to ~137px after the user reported they could not see their own
 * dashboard without scrolling, and tests/overviewSections.test.js guards that
 * work. A 16px line next to a 16px badge adds NOTHING to the tile's height.
 *
 * ⛔ THE TWO ANSWER DIFFERENT QUESTIONS AND BOTH STAY. The badge is "versus
 * yesterday" and the line is "across the month"; 89g's point is that the first
 * HIDES the second — measured on production, `security_score` moved 33 to 55
 * over 30 days while a day-over-day badge on it can legitimately read a flat
 * glyph. Removing the badge would trade one blind spot for another.
 */
function Trend({ badge, series, label }) {
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--s2)' }}>
      {badge}
      <Sparkline series={series} label={label} />
    </span>
  );
}

function scoreValue(score) {
  return score === null || score === undefined ? '—' : `${score}`;
}

export default async function HeadlineStats() {
  // ⛔ THE 30-DAY HISTORY IS ONE QUERY FOR EVERY TILE (roadmap 89g) and joins
  // the two reads already here, so the Overview gains no round trip it waits
  // on separately. Measured on production: 27ms for 14 metrics x 30 rows.
  const [h, prev, history] = await Promise.all([
    getFleetHeadline(pool), getPreviousHeadline(pool), getHeadlineHistory(pool, 30),
  ]);

  // ⛔ BUILT ONCE PER METRIC, PURELY. Every scale decision — pinning a 0-100
  // metric, anchoring a count at zero, breaking the line over an unrecorded
  // day — is made in lib/engines/fleetSparkline.js where a test can call it.
  const spark = (key) => buildSparkline(history, key);

  const secBand = securityScoreBand(h.securityScore);
  const compBand = securityScoreBand(h.complianceScore);

  // ⛔ ANSWER FIRST. The sentence is built in lib/answers.js, not assembled
  // here, because the rule that governs it — an all-clear is forbidden while
  // coverage is incomplete — is a correctness rule and belongs somewhere a
  // test can reach it. See tests/answers.test.js.
  const answer = buildFleetAnswer(h);

  // Every headline figure gets a descriptor. These are plain serializable
  // objects built from data already in `h` — no queries, nothing async.
  const ev = {
    devices: deviceCountEvidence(h),
    security: securityScoreEvidence(h),
    patchNow: patchNowEvidence(h),
    highRisk: highRiskEvidence(h),
    rules: rulesEvidence(h),
    compliance: complianceScoreEvidence(h),
  };

  // Shown under the Security Score tile so the number is decomposable at a
  // glance — an opaque composite nobody can explain gets ignored.
  // ⛔ Short forms exist ONLY to fit one line at the tile width. Every component
  // still appears with its own score -- nothing is dropped or merged. If a new
  // component is added and its first word is long, add it here rather than
  // letting the tile wrap and re-inflate all six.
  const SEC_SHORT = { Vulnerability: 'Vuln' };
  const secSub = h.securityComponents
    .map((c) => {
      const word = c.label.split(' ')[0];
      return `${SEC_SHORT[word] || word} ${c.score === null ? '—' : c.score}`;
    })
    .join(' · ');

  // ⛔ SAY WHAT WAS LEFT OUT. The vulnerability component is scored only over
  // devices a CVE assessment has actually run for, because counting a
  // never-assessed device as assessed-and-clean is "never measured" recorded as
  // "nothing found". Dropping them from the denominator is the correct fix, but
  // a fleet number quietly averaged over fewer devices than the fleet the
  // operator can see is its own kind of dishonesty — so the gap is stated.
  const cveGap =
    typeof h.devicesCveAssessed === 'number' && h.devicesCveAssessed < h.deviceCount
      ? h.deviceCount - h.devicesCveAssessed
      : 0;
  const coverageNote = cveGap
    ? `${cveGap} firewall${cveGap === 1 ? '' : 's'} not yet assessed for vulnerabilities and left out of this score`
    : null;

  // ⛔ THE TRUST LINE IS BUILT HERE, NOT IN JSX, so the arithmetic is readable
  // and so EVERY FIGURE CARRIES ITS DENOMINATOR. A bare "7 reachable" is a
  // true sentence that reads as a statement about the whole fleet.
  const staleCollected = Math.max(
    0,
    h.deviceCount - h.devicesCollectedFresh - h.devicesNeverCollected,
  );
  //
  // ⛔ A COVERAGE FIGURE SHORT OF THE FLEET IS PARTIAL COVERAGE, AND PARTIAL
  // COVERAGE IS AMBER. The first draft rendered "0 of 8 assessed for
  // vulnerabilities" in the same neutral ink as "8 of 8", so the one state
  // this section exists to expose looked exactly like the state it exists to
  // rule out. The design system's own table is explicit: measured zero is
  // neutral, PARTIAL coverage is amber WITH its numerator and denominator.
  //
  // ⛔ And it is marked with a glyph as well as a hue, because status is never
  // carried by colour alone — without the ⚠ a reader would have to compare two
  // greys to tell complete coverage from none.
  const partial = (n) => (n < h.deviceCount ? true : undefined);
  const trust = [
    { label: 'reachable at the last check', n: h.devicesOnline, bad: partial(h.devicesOnline) },
    { label: 'assessed for vulnerabilities', n: h.devicesCveAssessed, bad: partial(h.devicesCveAssessed) },
    {
      label: `collected from within ${h.collectionStaleAfterDays} days`,
      n: h.devicesCollectedFresh,
      bad: partial(h.devicesCollectedFresh),
    },
    // ⛔ THE TWO PROBLEM ENTRIES APPEAR ONLY WHEN NON-ZERO, and they are the
    // only ones phrased as a fault. "0 never collected" sitting beside three
    // coverage figures reads as a fourth thing going well, which spends a line
    // of the trust section on the absence of a problem.
    //
    // ⛔ AND THEY ARE TWO ENTRIES, NOT ONE. A device nothing has ever been
    // pulled from and a device whose last pull is eight days old send the
    // operator to different places — a credential or reachability problem
    // versus a job that stopped running. Folding them into one "not current"
    // figure loses which one you have.
    ...(h.devicesNeverCollected > 0
      ? [{ label: 'never collected from at all', n: h.devicesNeverCollected, bad: true }]
      : []),
    ...(staleCollected > 0
      ? [{ label: `last collected over ${h.collectionStaleAfterDays} days ago`, n: staleCollected, bad: true }]
      : []),
  ];

  return (
    <>
      <AnswerHeader
        answer={answer}
        evidence={ev.patchNow || ev.security}
        context={`Fleet of ${h.deviceCount} · ${h.devicesOnline} reachable`}
      />

      {/* ⛔ ONE BAND, TWO GROUPS, A RULE BETWEEN THEM (v2.224.0) — and this
          REPLACES the three stacked sections v2.218.0 introduced, without
          giving back what they bought.

          v2.218.0 was right that six identical tiles in one `auto-fit` row is
          not a dashboard: a firewall COUNT sat beside a patch-now count with
          nothing saying which was the reason to still be reading, and the row
          orphaned its sixth tile at 1440. But it paid for the grouping in
          VERTICAL SPACE, and the bill came due on the one page every session
          lands on. Measured at 1440x900 before this change: the answer
          sentence began at y=133 and the first widget row at **y=711** — the
          headline block alone spent 504px, 56% of the viewport, so the tab bar
          and every widget were below the fold on arrival. The page that exists
          to be read at a glance could not be.

          ⛔ THE GROUPING IS KEPT AND THE STACK IS NOT. Two groups side by side
          with a 1px rule between them says "these are two different kinds of
          number" at least as plainly as two headings forty pixels apart did —
          a divider is what the v2.218.0 row was actually missing. The headings
          survive as real <h2>s (the document outline is unchanged) at group
          scale rather than page scale.

          ⛔ AND THE ORPHAN CANNOT COME BACK. Each group still holds a <KpiRow>
          with an EXPLICIT column count its tile count divides into, so the
          band is 2 + 4 and never 5 + 1. `auto-fit` is still forbidden; it does
          not know how many tiles there are, which is why no amount of tuning
          ever fixed it.

          ⛔ NOTHING WAS REMOVED. All six figures are here with the same
          evidence marks, the same deltas and the same coverage caveats —
          including the Security Score tile's right to WRAP when a real
          unassessed-firewall caveat is present. A band that stayed one line
          by dropping a caveat would be buying tidiness with honesty.

          ⛔ THE THING THAT LOOKED LIKE "THE TILES ARE TOO NARROW" WAS ONE CSS
          PROPERTY. Six abreast rendered "Complianc/e Score" split mid-word, so
          a first draft gated the band at 1660px — the width where that label
          stops wrapping at all — and justified it with a measurement that was
          simply wrong ("at 1440 one row is 167px against ~170px for two"; the
          stacked band is 244px there). The global `.kpi-head-row` rule uses
          `overflow-wrap: anywhere`, which splits a word that would have fitted
          on the next line; `break-word` does not. With that one line scoped to
          the band there is no mid-word break at any width, and one row is
          shorter than two at every width probed — 88px at 1600, 77px at 1440,
          61px at 1280. The band now stacks only below 900px, where the
          attention group's two tiles stop having room. The widths, the probe
          and why that number may never be written as 1024 or 1280 are in
          app/globals.css beside the rule. */}

      <section className="ov-band" aria-label="Fleet headline figures">
        <div className="ov-band-group" aria-labelledby="ov-attention">
          <div className="ov-band-head">
            <h2 className="ov-band-title" id="ov-attention">What needs attention</h2>
            {/* ⛔ A LINK, AND IT GOES TO THE QUEUE RATHER THAN DOING ANYTHING
                HERE. The Overview's job is to say what is wrong; /work is
                where it gets worked, and duplicating the triage controls onto
                the landing page would give the operator two places to do one
                job. */}
            <a className="ov-link" href="/work">Work queue →</a>
          </div>
          <KpiRow cols={2}>
        <StatCard
          compact
          layout="row"
          label="Critical Alerts"
          evidence={ev.patchNow}
          value={h.patchNowCount}
          sub="Patch now"
          // ⛔ GATED ON THE COUNT. This was unconditional, so a CLEAN fleet
          // rendered a red 0 and (next tile) an amber 0 as the two loudest
          // figures on the Overview — "Colour means RISK" spent on the absence of
          // risk, which is worse than decoration: it trains the operator to read
          // red as furniture, and the first real patch_now then arrives in a hue
          // they have learned to skip. Zero falls to StatCard's var(--border)
          // sentinel and renders as --text-primary, exactly like "Devices" and
          // "Total Rules" beside it. The hue is kept for a non-zero count because
          // there it IS a risk signal — the same gate the /lifecycle tiles have
          // always had. textColor is omitted: StatCard's own TEXT_SAFE_VALUE maps
          // --red to --tint-danger-fg, which is what the deleted local map held.
          color={h.patchNowCount > 0 ? 'var(--red)' : undefined}
          icon={IconAlertTriangle}
          iconColor="var(--tint-danger-fg)"
          iconBg="var(--tint-danger)"
          delta={<Trend badge={<DeltaBadge current={h.patchNowCount} previous={prev?.patch_now_count} goodDirection={GOOD.down} />} series={spark('patch_now_count')} label="Patch-now CVEs over 30 days" />}
        />
        <StatCard
          compact
          layout="row"
          label="High Risks"
          evidence={ev.highRisk}
          value={h.highRiskCount}
          sub="Critical + high findings"
          // Gated on the count, same call as "Critical Alerts" above.
          color={h.highRiskCount > 0 ? 'var(--yellow)' : undefined}
          icon={IconTrendingUp}
          iconColor="var(--tint-warn-fg)"
          iconBg="var(--tint-warn)"
          delta={<Trend badge={<DeltaBadge current={h.highRiskCount} previous={prev?.high_risk_count} goodDirection={GOOD.down} />} series={spark('high_risk_count')} label="High risks over 30 days" />}
        />
          </KpiRow>
        </div>

        {/* The rule IS the grouping at this scale. aria-hidden because the two
            <h2>s already carry the structure for anyone not looking at it. */}
        <div className="ov-band-rule" aria-hidden="true" />

        <div className="ov-band-group" aria-labelledby="ov-posture">
          <div className="ov-band-head">
            <h2 className="ov-band-title" id="ov-posture">Fleet posture</h2>
          </div>
          <KpiRow cols={4}>
        <StatCard
          compact
          layout="row"
          label="Security Score"
          evidence={ev.security}
          value={<>{scoreValue(h.securityScore)}<span style={{ fontSize: '0.5em', color: 'var(--text-muted)' }}> / 100</span></>}
          sub={
            h.securityScore === null
              ? 'Not enough data yet'
              // ⛔ "Vuln" rather than "Vulnerability", and · rather than an em-dash,
              // purely so the COMMON case fits one line at this tile width. Measured:
              // the long form wrapped to 2 lines and, because the grid stretches every
              // tile to the tallest, that single wrap set the height of all six.
              // ⛔ Every fact is kept -- no score is dropped and nothing moves to a
              // tooltip. And when coverageNote IS present it is appended and the tile is
              // ALLOWED to wrap: a real caveat about unassessed firewalls outranks a
              // tidy row of equal heights.
              : (
                <>
                  {`${BAND_LABEL[secBand]} · ${secSub}${coverageNote ? ` · ${coverageNote}` : ''}`}
                  {/* ⛔ THE TEXT ABOVE IS UNCHANGED, BYTE FOR BYTE, AND THE BARS
                      ARE ADDED UNDER IT RATHER THAN REPLACING IT. Every
                      component still appears by name with its own score (and
                      its own em-dash when it is not measurable), so the bars
                      introduce no fact of their own — which is both why the row
                      can be aria-hidden and why losing it would cost a
                      comparison and no information. (The one fact the bars'
                      HOVER adds is each component's weight, which the evidence
                      drawer on this same tile already states; see the
                      component's note 10.) It also costs no text reflow: 12px
                      of new ink, on a page whose vertical budget v2.224.0
                      records as a measured problem. */}
                  <ScoreComponentMeters components={h.securityComponents} />
                </>
              )
          }
          color={BAND_COLOR[secBand] || UNMEASURED}
          icon={IconShield}
          iconColor="var(--tint-success-fg)"
          iconBg="var(--tint-success)"
          delta={<Trend badge={<DeltaBadge current={h.securityScore} previous={prev?.security_score} goodDirection={GOOD.up} />} series={spark('security_score')} label="Security score over 30 days" />}
        />
        <StatCard
          compact
          layout="row"
          label="Compliance Score"
          evidence={ev.compliance}
          value={<>{scoreValue(h.complianceScore)}<span style={{ fontSize: '0.5em', color: 'var(--text-muted)' }}> / 100</span></>}
          sub={h.complianceScore === null ? 'Nothing measurable yet' : BAND_LABEL[compBand]}
          color={BAND_COLOR[compBand] || UNMEASURED}
          icon={IconChart}
          iconColor="var(--tint-success-fg)"
          iconBg="var(--tint-success)"
          delta={
            <DeltaBadge
              current={h.complianceScore}
              previous={prev?.compliance_overall_score}
              goodDirection={GOOD.up}
            />
          }
        />
        <StatCard
          compact
          layout="row"
          label="Devices"
          evidence={ev.devices}
          value={h.deviceCount}
          sub={`Online ${h.devicesOnline}`}
          // ⛔ NO HUE (v2.202.0). A firewall count is not a risk, and teal here
          // was decoration -- "Colour means RISK". Since v2.200.0 removed the
          // accent border, `color` only tints the NUMBER, so this was the brand
          // hue on a neutral fact. Omitting it falls to StatCard's var(--border)
          // sentinel, which renders the value as --text-primary. The icon chip
          // keeps its tint: a chip is wayfinding, not severity.
          icon={IconDevices}
          iconColor="var(--tint-info-fg)"
          iconBg="var(--tint-info)"
          delta={<Trend badge={<DeltaBadge current={h.deviceCount} previous={prev?.device_count} goodDirection={GOOD.up} />} series={spark('device_count')} label="Firewall count over 30 days" />}
        />
        <StatCard
          compact
          layout="row"
          label="Total Rules"
          evidence={ev.rules}
          value={h.rulesTotal.toLocaleString()}
          sub={`${h.rulesEnabled.toLocaleString()} enabled`}
          // ⛔ NO HUE (v2.202.0), same call as "Devices" above. A rule COUNT is
          // not a severity -- the risk lives in the rule-hygiene findings, which
          // have their own tiles. --blue was doubly wrong here: it is a status
          // token, and v2.87.0 moved --primary onto teal precisely so blue and
          // the brand hue could not be confused for one another.
          icon={IconActivity}
          iconColor="var(--tint-info-fg)"
          iconBg="var(--tint-info)"
          delta={<DeltaBadge current={h.rulesTotal} previous={prev?.rules_total} goodDirection={GOOD.down} />}
        />
          </KpiRow>
        </div>
      </section>

      {/* ⛔ THE THIRD QUESTION, AND IT IS DELIBERATELY NOT TILES. Everything
          above is a measurement; this is a statement about how much of the
          fleet those measurements actually cover, which is a QUALIFIER on them
          rather than a seventh and eighth number competing with them. Rendered
          as tiles it would have read as more KPIs — the exact complaint the
          band above exists to answer — and it would have put "3 firewalls
          never collected from" in the same visual language as a compliance
          score.

          ⛔ IT IS NOT A PERCENTAGE, FOR THE SAME REASON. "62% coverage" is one
          number covering three different problems with three different first
          steps. Each figure here keeps its own denominator and its own
          sentence.

          ⛔ IT IS ONE INLINE RUN NOW, NOT A THIRD SECTION (v2.224.0), AND THE
          DEMOTION IS THE POINT. This is a qualifier on the figures above it;
          given a full-width section heading of its own it carried the same
          weight as "What needs attention", and the page then spent 84px — plus
          its own heading row — telling an operator at a glance something that
          is only ever read once they doubt a number. The question, every
          figure, every denominator and the ⚠ marks are unchanged; what went is
          the heading ROW, not the heading, which is still an <h2> and still in
          the outline, now reading inline as the lead-in to its own answer.

          ⛔ IT STAYS BELOW THE BAND RATHER THAN MOVING ABOVE IT, which is the
          opposite of the rule PageHeader's `meta` follows ("a freshness note
          placed after the numbers it qualifies has already been overtaken by
          the reader"). The reason is that the qualifier ALREADY precedes them:
          AnswerHeader's own `.answer-coverage` line states what could not be
          measured, directly under the sentence, and lib/answers.js forbids an
          all-clear while coverage is incomplete. So the before-position is
          taken and this run is the DETAIL behind it — putting the detail above
          the numbers too would push the thing the operator came for a further
          56px down the page to repeat a caveat they have just read. */}
      <section className="ov-trust-strip" aria-labelledby="ov-trust">
        <h2 className="ov-trust-q" id="ov-trust">Can these numbers be trusted?</h2>
        <ul className="ov-trust">
          {trust.map((t) => (
            <li key={t.label} className="ov-trust-item" data-bad={t.bad ? 'true' : undefined}>
              <span className="ov-trust-n">{t.n}</span>
              <span className="ov-trust-of"> of {h.deviceCount}</span>
              <span className="ov-trust-label"> {t.label}</span>
            </li>
          ))}
        </ul>
        <a className="ov-link" href="/coverage">Data coverage →</a>
      </section>
    </>
  );
}
