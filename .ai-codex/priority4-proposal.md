# Priority 4 — design, for approval

⛔ **PROPOSAL ONLY. NOTHING IN THIS FILE IS BUILT.** Items 13–16 of the 2026-12-29 stale-data
report. The report's own instruction: *"Do not build Priority 4 until I approve its design."*

⛔ **WHEN ANY ITEM SHIPS, CORRECT THIS LINE, THE ITEM'S OWN STATUS AND CLAUDE.md's INDEX ENTRY IN
THE SAME COMMIT.** The phrase "PROPOSAL ONLY (not built)" has gone stale **seven times** in
CLAUDE.md's index — central CVE feed, analytics, application view, Entra SSO, indicator watchlist
twice over — and the entries recording that are directly above each other. Same commit, not same
day.

Every figure below was measured on production on **2026-12-29**, read-only. Where a measurement
contradicts the report's premise or my own earlier note, it says so.

---

## Item 13 — config changes from FortiGate and Palo Alto syslog, including who

> *"so a change is recorded even if it breaks collection. Confirm field names against real log
> samples."*

### Measured

| | |
|---|---|
| FortiOS config-change events, 24h, fleet-wide | **6** |
| of those carrying `cfgpath` / `cfgobj` / `cfgattr` / `cfgtid` | **6 / 6 / 6 / 6** |
| `user=` present in FortiOS `system` events (5,626 in 24h) | 2,251 |
| **PAN-OS `config` or `audit` subtype in a 60-minute window** | **none at all** |

⛔ **THE FIELD NAMES ARE CONFIRMED AGAINST REAL SAMPLES, WHICH IS WHAT THE ITEM ASKED FOR** — all
four appear on all six events. Six a day is the real rate: this fleet is reconfigured rarely, which
makes the feature cheap and makes each event worth keeping.

⛔ **AND THE RAW LINE IS RETAINED FOR THEM, WHICH I FIRST READ THE WRONG WAY ROUND.** Six of 5,626
looked like 5,620 lost lines. It is not: `shouldKeepRawMessage` keeps **every non-traffic event**
(`if (event.logClass !== 'traffic') return true`), so a config event keeps its `message` even at
`SYSLOG_RAW_MESSAGE=security`. The other ~5,620 are ordinary FortiOS system events (link state,
DHCP and so on) that were never config changes. **So the fields are parseable both at ingest and,
within the retention window, from stored rows.**

⛔ **THE PAN-OS HALF IS A CUSTOMER CONFIGURATION QUESTION, NOT A PARSER QUESTION, AND IT IS THE
BIGGEST OPEN RISK IN THIS ITEM.** The top PAN-OS subtypes in one hour are `end` 975,206, `start`
508,556, `deny` 50,642, `spyware` 43,375, `url` 38,401 — and **no config/audit log at all**. Either
config logging is not enabled on those firewalls or it is not in the forwarding profile. **No amount
of parser work produces a PAN-OS config record until that is changed on the devices.**

### Design

**Parse at INGEST, in the collector, into a new permanent table — not from `syslog_events`.** The
item's own words are "recorded even if it breaks collection", and a row that dies with its partition
cannot do that. The ingest hook already exists (the indicator matcher runs at exactly this point)
and the write cost is ~6 rows/day.

The row asserts: *this firewall's own log says `<user>` changed `<cfgpath>` at `<time>`, via
`<ui>`.*

⛔ **IT MAY NEVER BE PRESENTED AS EQUIVALENT TO A `config_diffs` ROW, AND THAT IS THE WHOLE
HONESTY QUESTION IN THIS ITEM.** A diff is **SecVault's own before/after comparison of two
snapshots it collected**. A syslog-derived change is **an assertion by the device about itself**.
They are different evidence grades and must be rendered as such — a reader who cannot tell them
apart will take an attribution for a verified change. `cfgattr` is a partial attribute list, never a
diff, so the content of the change may not be claimed.

⛔ **IT IS THE ONLY CHANGE RECORD THAT SURVIVES A COLLECTION OUTAGE**, which is exactly why it is
worth building: TSR_EKC was uncollectable from 2026-08-07 to 2026-12-29 while its syslog flowed
normally the whole time. Had this existed, every configuration change made during those 144 days
would still be on record.

**Surface:** the device Changes tab, beside diffs, labelled as the device's own account.
**Absence must be visible:** "no config-change logs received from this firewall" is a real and
likely state (every Palo Alto today), and it must be said rather than rendered as an empty list.

### Risks

- The PAN-OS half may deliver nothing until the customer enables config logging. Ship with that
  state named per firewall.
- The event carries the **device's own clock**. Skew makes the attribution time wrong; reuse the
  existing `tzAssumed` handling rather than inventing a second one.
- `user=` on a FortiOS event can be an API token name, not a person. The row records what the log
  said; it may not upgrade that to an identity.

---

## Item 14 — keep key events longer than the 8-day log search limit

> *"config changes, admin logins, denies to management addresses, collection state changes … with a
> storage estimate."*

### Measured

⛔ **THE PREMISE IS CORRECT AND THE CAP IS DELIBERATE.** `lib/syslog/logSearch.js` carries
`MAX_WINDOW_DAYS = 8`, and its own comment is explicit: *"This is a SCAN-COST cap on window WIDTH,
not a retention figure … Raise it deliberately, with a measurement, not by matching retention."* It
also records that a previous editor's comment was *"wrong by 22 days"*. Raw retention is 30 days by
default and production holds **52 partitions / 1,232 GiB**.

**So the answer is NOT to raise the cap.** The cap exists because `syslog_events` carries ~86M
rows/day; it does not need to apply to a table holding thousands of rows a year.

| | |
|---|---|
| storage, narrow scenario | **2.91 GiB/year** |
| per-row basis | **283 bytes + the measured message length** |

⛔ **DO NOT SIZE THIS AT 368 BYTES/ROW.** That is `syslog_events`' measured average
(283 heap + 57 index + message) and it is wrong for a narrow table — CLAUDE.md records that figure
being wrong in both directions once already, with the two errors cancelling.

### Design

One permanent `key_events` table, written from two places: the **collector** (config changes, admin
logins, denies to management addresses — all at ingest, same hook as item 13) and the **engine**
(collection state changes, which are SecVault's own observations and never appear in syslog).

It is searchable without the 8-day cap **because it is small**, and that is the entire argument.

⛔ **IT IS A SECOND COPY OF FACTS THAT ARE ALSO IN `syslog_events` FOR THE FIRST 30 DAYS.** That
duplication is the point — surviving retention is the feature — but the two must never be presented
as two counts a reader could reconcile and find disagreeing. The key-event row is the **durable
record**; the raw event is the **full line**. State which is which.

⛔ **IT GROWS WITHOUT BOUND UNLESS GIVEN A WINDOW, AND IT IS THE SECOND TABLE IN THIS PRODUCT WITH
THAT PROPERTY** — `syslog_rollup_hourly` is the first, now at 8.0 GiB and ×4.2 since 2026-09-16.
2.91 GiB/year is affordable; "no retention at all" is still a decision, not a default.

### Open decisions for you

1. **All four classes, or fewer?** "Denies to management addresses" is by far the highest volume of
   the four and the least likely to be read one by one; the other three are tens of rows a day.
2. **Retention window.** My recommendation: **2 years, explicitly**, so it outlives an annual audit
   cycle and still has a stated bound.

---

## Item 15 — warn when the collection account has write access

> *"Read the profile only and never test by attempting a write. Document the least privilege setup
> per vendor."*

### Measured

**176 admin accounts are already readable from the newest stored config**, with no new collection
needed:

| vendor | devices with admin data | admin entries | where |
|---|---|---|---|
| fortinet | **5 of 5** | 56 | `config_parsed.admins` |
| paloalto | **10 of 11** (XML) + 1 (SSH) | 120 | `mgt-config.users.entry` / `tree.<mgt-config>.<users>` |

⛔ **I FIRST MEASURED PALO ALTO AT ZERO AND THAT WAS MY QUERY, NOT THE DATA** — I looked for an
`admins` key, which is Fortinet's shape. The 176 total matches the figure recorded during the
investigation, so it holds.

`lib/engines/adminAccountSummary.js` already parses all of this and already derives privilege
through `privilegeFromPermissions`. **The feature is a read over data in hand.**

### Design

A read-time check comparing the collection credential's **username** against the device's own admin
list, reporting the privilege **the device itself declares**.

⛔ **NEVER TEST BY ATTEMPTING A WRITE.** The item says so and it is right: a write test is a change
to a customer's firewall, made to find out whether we are able to change it.

⛔ **IT MUST RUN IN THE APP OR ENGINE PROCESS, NOT IN A READ-ONLY CONTEXT.** The username lives in
`device_credentials` under AES-256-GCM, so the comparison needs `CREDENTIAL_KEY`. `claude_readonly`
is barred from that table by design and `npm run dbcheck` therefore cannot exercise this check —
state that rather than discovering it.

⛔ **THREE STATES, AND `unknown` MAY NOT READ AS SAFE.** write / read-only / **unknown** — the last
covering an account absent from the local admin list and a vendor whose privilege SecVault does not
model. Cisco ASA models no privilege at all (`parser.js` captures usernames only, deliberately never
the password-hash tail), and Palo Alto's `twoFactorEnabled` / `sourceRestricted` are already `null`
by design. A gap in our modelling is not a pass.

### The risk that decides whether this is worth building

⛔ **A DIRECTORY-AUTHENTICATED COLLECTION ACCOUNT IS ABSENT FROM THE LOCAL ADMIN LIST, SO `unknown`
MAY BE THE COMMON CASE RATHER THAN THE CORNER.** If most firewalls answer "unknown", the warning is
noise and gets ignored — the dynamic that got `new_finding` pulled from Alerts on 2026-07-20.
**Before building, measure how many of the 16 collection accounts actually match a local admin
entry.** That is a decryption-side read I have not done, and it should gate the item.

"Document the least privilege setup per vendor" is a `docs/` page, not code, and is worth doing
whatever is decided about the warning.

---

## Item 16 — answer first, method behind an expander

> *"Shorten on-screen explanations."*

### Measured

**65–88% of the device pages' prose is honesty text** — failure, gap and absence claims — and is
immovable.

⛔ **THE PATTERN ALREADY EXISTS AND IS PROVEN.** v2.244.0 did exactly this for `/indicators` after
the verdict *"poorly presented. Too much text. Too much scrolling down."*: three `?tab=` views plus
the longer justification one click away, **6,167px → 2,017px**, with every failure, gap and absence
claim still rendered and a test asserting each sits outside a `<details>`.

⛔ **SO THE ITEM AND THIS REPO'S OWN RULE ARE IN TENSION, AND RESOLVING IT IS THE DESIGN.** "Method
behind an expander" is right; "caveat behind an expander" is forbidden — a coverage caveat behind a
hover or a fold is one most readers never meet, and CLAUDE.md bans it repeatedly. They are
compatible only if **method and caveat are separated sentence by sentence**, which is the actual
work in this item, not the expander.

⛔ **THE ACHIEVABLE REDUCTION IS THE 12–35% THAT IS NOT HONESTY TEXT, AND SETTING THAT EXPECTATION
IS PART OF THE DESIGN.** `/indicators` got a 3× reduction because much of its length was explanatory
prose (75% of its text). The device pages are not that, so **promising an /indicators-scale result
here would be a promise the measurement does not support.**

### Design

Extend v2.244.0's pattern to the six per-device pages, and **widen the existing guard**, which is
currently hardcoded to six indicator modules, to cover them — otherwise the rule that every absence
claim stays outside a `<details>` is unenforced exactly where this item moves text.

---

## Proposed order, if all four are approved

1. **15's measurement first** (how many collection accounts match a local admin entry) — it is cheap
   and it decides whether 15 is worth building at all.
2. **14's table, then 13's writer** — 13 needs somewhere durable to write, so the table comes first;
   building 13 against `syslog_events` and migrating later would mean two writers.
3. **13**, Fortinet half shipping useful on day one, Palo Alto half shipping *visible but empty*
   until config logging is enabled on those firewalls.
4. **16**, independent of the other three and safe to do in any gap.
5. **15's warning**, only if step 1 says it can answer for more than a handful of firewalls.

## What I would not do

- Raise `MAX_WINDOW_DAYS`. Its comment asks for a measurement and names the 8× scan cost; the narrow
  table is the better answer and needs no change to the cap.
- Present a syslog-derived change as a config diff, at any point, in any surface.
- Ship item 15 if the measurement in step 1 says most firewalls answer "unknown".
