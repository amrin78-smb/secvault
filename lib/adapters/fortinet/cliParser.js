// lib/adapters/fortinet/cliParser.js
// Pure text-parsing functions for FortiOS CLI output. CommonJS ONLY — required by
// lib/adapters/fortinet/ssh.js, which is required (indirectly) by
// services/engine-worker.js (plain node, CommonJS).
//
// No I/O, no network, no DB — every function takes raw CLI text and returns plain
// data. Nothing here may EVER throw on malformed input (only ssh.js's network calls
// throw): a single unexpected line must never abort a whole ruleset. Unparseable
// lines are skipped, and structural functions return null to mean "I could not find
// this at all" — which callers MUST distinguish from an empty result. See
// policiesFromConfigText().
//
// ⚠️ Written WITHOUT a live FortiGate. FortiOS config syntax is stable and
// well-established, but per CLAUDE.md ("Documentation lies") ssh.js logs raw output
// under '[Fortinet Debug]' on first connect so these assumptions can be checked
// against real hardware.
//
// FortiOS config grammar this parses:
//
//   config firewall policy
//       edit 1
//           set name "allow-web"
//           set srcintf "port1" "port2"
//           set action accept
//           config sub-block
//               ...
//           end
//       next
//   end

'use strict';

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

// Splits the value part of a `set` line into tokens, honouring FortiOS's
// double-quoted values (`set srcaddr "web servers" "all"` → two tokens) and
// backslash escapes. An unterminated quote consumes to end-of-string rather than
// throwing — the multi-line case is handled by the redactor, and by the block
// parser simply ignoring continuation lines.
function tokenize(str) {
  const tokens = [];
  const s = String(str === null || str === undefined ? '' : str);
  let i = 0;

  while (i < s.length) {
    const ch = s[i];

    if (ch === ' ' || ch === '\t') {
      i += 1;
      continue;
    }

    if (ch === '"') {
      i += 1;
      let buf = '';
      while (i < s.length) {
        if (s[i] === '\\' && i + 1 < s.length) {
          buf += s[i + 1];
          i += 2;
          continue;
        }
        if (s[i] === '"') {
          i += 1;
          break;
        }
        buf += s[i];
        i += 1;
      }
      tokens.push(buf);
      continue;
    }

    let buf = '';
    while (i < s.length && s[i] !== ' ' && s[i] !== '\t') {
      buf += s[i];
      i += 1;
    }
    tokens.push(buf);
  }

  return tokens;
}

// Counts double quotes that are not backslash-escaped. An ODD count means the line
// opens a quoted value it does not close — i.e. a multi-line value follows.
function countUnescapedQuotes(s) {
  let count = 0;
  const str = String(s);
  for (let i = 0; i < str.length; i++) {
    if (str[i] === '"' && (i === 0 || str[i - 1] !== '\\')) count += 1;
  }
  return count;
}

// ---------------------------------------------------------------------------
// Config block tree
// ---------------------------------------------------------------------------

function newNode(id) {
  const node = { settings: {}, blocks: {}, entries: [] };
  if (id !== undefined) node.id = id;
  return node;
}

/**
 * Parses FortiOS config syntax into a tree.
 *
 * Node shape: { settings: {key: string[]}, blocks: {name: Node}, entries: Node[] }
 * (entry nodes additionally carry `id`, the `edit <id>` value).
 *
 * Fully defensive: unmatched `end`/`next`, unknown lines and multi-line value
 * continuations are ignored. Never throws.
 *
 * @param {string} text
 * @returns {object} root node
 */
function parseConfigTree(text) {
  const root = newNode();
  if (typeof text !== 'string' || text.length === 0) return root;

  // stack entries: { node, kind: 'root'|'config'|'entry' }
  const stack = [{ node: root, kind: 'root' }];
  const current = () => stack[stack.length - 1];

  // GENERIC multi-line-quote state — not scoped to secret keys. Any `set <key> "..."`
  // whose value opens a double quote it does not close on the same line (PEM keys,
  // multi-line banners/replacemsg bodies, comment fields) is followed by raw
  // continuation lines that are NOT directives. Without suspending structural
  // matching here, a continuation line that happens to trim to `end`/`next`, or
  // start with `config `/`edit `, is misread as real structure and desyncs the
  // stack. Fails CLOSED: closing is only recognized on a line containing an
  // unescaped quote; anything ambiguous stays "still inside".
  let inMultilineValue = false;

  for (const rawLine of text.replace(/\r/g, '').split('\n')) {
    try {
      if (inMultilineValue) {
        if (countUnescapedQuotes(rawLine) >= 1) inMultilineValue = false;
        continue;
      }

      const line = rawLine.trim();
      if (line === '') continue;

      let m;

      if ((m = line.match(/^config\s+(.+)$/i))) {
        const name = m[1].trim().replace(/"/g, '');
        const parent = current().node;
        if (!parent.blocks[name]) parent.blocks[name] = newNode();
        stack.push({ node: parent.blocks[name], kind: 'config' });
        continue;
      }

      if ((m = line.match(/^edit\s+(.+)$/i))) {
        const id = m[1].trim().replace(/^"|"$/g, '');
        // A missing `next` before the following `edit` would otherwise nest entries.
        if (current().kind === 'entry') stack.pop();
        const parent = current().node;
        const entry = newNode(id);
        parent.entries.push(entry);
        stack.push({ node: entry, kind: 'entry' });
        continue;
      }

      if (/^next$/i.test(line)) {
        if (current().kind === 'entry') stack.pop();
        continue;
      }

      if (/^end$/i.test(line)) {
        // An `end` closes a config block — and implicitly any entry left open by a
        // missing `next`.
        if (current().kind === 'entry') stack.pop();
        if (current().kind === 'config') stack.pop();
        continue;
      }

      if ((m = line.match(/^set\s+(\S+)\s*(.*)$/i))) {
        current().node.settings[m[1]] = tokenize(m[2]);
        if (countUnescapedQuotes(m[2]) % 2 === 1) inMultilineValue = true;
        continue;
      }

      // `unset x`, comment/banner lines, multi-line value continuations (base64 key
      // material etc.) and anything else: ignored on purpose.
    } catch (_err) {
      // A single bad line must never abort the parse.
    }
  }

  return root;
}

// Looks up a top-level block by its `config <path>` name, e.g. 'firewall policy'.
// Returns null when absent.
function findBlock(tree, path) {
  if (!tree || typeof tree !== 'object' || !tree.blocks) return null;
  const node = tree.blocks[path];
  return node || null;
}

/**
 * Depth-first search for EVERY block with this `config <path>` name, at any nesting
 * depth, in document order.
 *
 * Needed because nesting depends on VDOM mode: on a single-VDOM box
 * `show full-configuration` puts `config system global` at the top level, but on a
 * multi-VDOM box the same dump wraps sections in `config global ... end` and
 * `config vdom / edit <name> ... end`. A top-level-only lookup would return nothing
 * there and quietly produce an empty parsed config — which the Phase 6 applicability
 * engine reads as 'unknown' (conservative, but a total loss of signal).
 *
 * @returns {object[]} matching nodes (empty when none)
 */
function findBlocksDeep(tree, path) {
  const found = [];
  const visit = (node) => {
    if (!node || typeof node !== 'object') return;
    for (const [name, child] of Object.entries(node.blocks || {})) {
      if (name === path) found.push(child);
      visit(child);
    }
    for (const entry of node.entries || []) visit(entry);
  };
  visit(tree);
  return found;
}

// First deep match, or null.
function findBlockDeep(tree, path) {
  const all = findBlocksDeep(tree, path);
  return all.length > 0 ? all[0] : null;
}

// settings {key: string[]} → {key: string|string[]} (single-token values unwrapped).
function flattenSettings(node) {
  const out = {};
  if (!node || typeof node !== 'object' || !node.settings) return out;
  for (const [key, tokens] of Object.entries(node.settings)) {
    if (!Array.isArray(tokens)) continue;
    if (tokens.length === 0) out[key] = '';
    else if (tokens.length === 1) out[key] = tokens[0];
    else out[key] = tokens.slice();
  }
  return out;
}

// entries → [{name: <edit id>, ...settings}]. Mirrors the cmdb table-endpoint shape
// (array of objects keyed by `name`) so the SSH and REST adapters produce
// interchangeable `parsed` structures for the Phase 6 predicate engine's dot-paths.
function flattenEntries(node) {
  if (!node || !Array.isArray(node.entries)) return [];
  return node.entries.map((entry) => ({ name: entry.id, ...flattenSettings(entry) }));
}

// ---------------------------------------------------------------------------
// get system status
// ---------------------------------------------------------------------------

// Parses `get system status` output:
//   Version: FortiGate-100F v7.4.3,build2573,240201 (GA.F)
//   Serial-Number: FG100FTK00000000
//   Virtual domain configuration: multiple
//   Hostname: FW01
// → { version_string, build, model, serial, hostname, vdom_mode }
// Every field is null when not found. Never throws.
function parseSystemStatus(text) {
  const result = {
    version_string: null,
    build: null,
    model: null,
    serial: null,
    hostname: null,
    vdom_mode: null,
  };
  if (typeof text !== 'string' || text.length === 0) {
    console.warn('[Fortinet cliParser] parseSystemStatus: empty or non-string input');
    return result;
  }

  const clean = text.replace(/\r/g, '');

  const versionLine = clean.match(/^\s*Version:\s*(.+)$/im);
  if (versionLine) {
    const value = versionLine[1].trim();
    // "FortiGate-100F v7.4.3,build2573,240201 (GA.F)" — the version token starts at
    // the first `v<digit>`; everything before it is the model.
    const versionToken = value.match(/\bv\d[^\s]*/);
    if (versionToken) {
      result.version_string = versionToken[0];
      const model = value.slice(0, versionToken.index).trim();
      if (model) result.model = model;
    } else {
      // Unexpected shape — keep the whole line rather than losing it. parseVersion()
      // tolerates junk (returns [0]), and getVersion() rejects an unusable value.
      result.version_string = value;
    }
    const build = value.match(/build(\d+)/i);
    if (build) result.build = build[1];
  } else {
    console.warn(
      '[Fortinet cliParser] parseSystemStatus: no "Version:" line found — check the raw ' +
        '[Fortinet Debug] `get system status` output and adjust these patterns.'
    );
  }

  const serial = clean.match(/^\s*Serial-Number:\s*(\S+)/im);
  if (serial) result.serial = serial[1];

  const hostname = clean.match(/^\s*Hostname:\s*(\S+)/im);
  if (hostname) result.hostname = hostname[1];

  // 'disable' | 'enable' | 'multiple' | 'split-task' — DOC-DERIVED wording.
  const vdomMode = clean.match(/^\s*Virtual domain configuration:\s*(\S+)/im);
  if (vdomMode) {
    result.vdom_mode = vdomMode[1].toLowerCase();
  } else {
    console.warn(
      '[Fortinet cliParser] parseSystemStatus: no "Virtual domain configuration:" line found ' +
        '— assuming a single implicit VDOM. Check the raw [Fortinet Debug] `get system status` ' +
        'output and adjust this pattern if this device is actually multi-VDOM.'
    );
  }

  return result;
}

// True when `get system status` says multi-VDOM is active. Unknown/absent → false
// (i.e. behave exactly as the single-VDOM box this adapter has always assumed).
function isMultiVdom(statusInfo) {
  if (!statusInfo || !statusInfo.vdom_mode) return false;
  return statusInfo.vdom_mode !== 'disable';
}

// ---------------------------------------------------------------------------
// get vpn ssl monitor
// ---------------------------------------------------------------------------

// ⛔ Bug fixed 2026-07-23, found live in production engine.log: the header
// regex used `SSL\s*VPN` (tolerating extra/zero SPACES only), but the real
// device (TUS, confirmed via the [Fortinet Debug] raw-output log this same
// function's caller already prints) sends the header as literally
// "SSL-VPN Login Users:" — a HYPHEN between SSL and VPN, which `\s*` never
// matches. This meant the header was NEVER found on this device, at every
// single poll, for as long as this feature has existed — countActiveVpnSessions()
// always returned null, and the job's own per-device warning fired on every
// tick with no visible fix path other than reading raw debug output by hand.
// Same real device's "SSL-VPN sessions:" next-section marker has the
// identical hyphen. Both patterns now tolerate a hyphen OR whitespace (or
// neither) between SSL and VPN — confirmed against this real captured
// output before shipping, not guessed a second time.
//
// `get vpn ssl monitor` is FortiOS's documented operational command for
// listing active SSL-VPN sessions, under a "SSL[-]VPN Login Users:" header,
// one numbered row per active session (index/user/auth-type/timeout/
// source-IP/...). Only the ROW COUNT is needed for this feature (a coarse
// "how many active sessions right now" signal, not full session detail), so
// this counts matching rows rather than parsing every field — a narrower,
// lower-risk surface than fully modeling the table.
//
// Returns null (NOT 0) when the "SSL[-]VPN Login Users:" header itself isn't
// found at all — the caller MUST treat that as "unrecognized output, don't
// trust a count", never as "confirmed zero active sessions". Finding the
// header IS the signal that this is the right output shape; zero numbered
// rows after a found header is a legitimate, real zero (as it genuinely was
// for TUS in the log that surfaced this bug — 0 active sessions, not an
// unparseable response).
//
// ⛔ ONE narrow exception, confirmed live 2026-07-31 (TSR_EKC/Vietnam-YCC —
// materially newer FortiOS than the fleet's other Fortinet devices, per
// their ssl_vpn config carrying post-quantum TLS groups no other device
// has): this firmware build prints a completely EMPTY response (zero bytes,
// not even the header) for `get vpn ssl monitor` when there are 0 active
// SSL-VPN sessions, instead of the header-plus-empty-table every other
// device in the fleet prints. An empty response is the one non-header shape
// with no other plausible reading — a real CLI rejection or a truncated/
// garbled capture would leave SOME text behind (see looksLikeCliError,
// checked by the caller before this function ever runs) — so treating ONLY
// a genuinely empty/whitespace response as a confirmed zero is narrow
// enough to not weaken the "never guess" rule above for any other
// unrecognized-but-non-empty shape, which still returns null.
function countActiveVpnSessions(text) {
  if (typeof text !== 'string') return null;
  if (text.trim() === '') return 0;
  const headerMatch = text.match(/SSL[\s-]*VPN\s*Login\s*Users:/i);
  if (!headerMatch) return null;

  const afterHeader = text.slice(headerMatch.index + headerMatch[0].length);
  // Stop at the next "SSL[-]VPN ...:" section header if present, so rows from
  // a DIFFERENT section (e.g. a raw "SSL-VPN sessions:" detail table) aren't
  // double-counted alongside the login-users rows.
  const nextSectionMatch = afterHeader.match(/\n\s*SSL[\s-]*VPN\s*[A-Za-z ]*:/i);
  const sectionText = nextSectionMatch ? afterHeader.slice(0, nextSectionMatch.index) : afterHeader;

  let count = 0;
  for (const line of sectionText.split('\n')) {
    // A numbered session row: starts with an integer index, followed by more
    // fields (username, etc.) — deliberately loose since the exact column
    // layout is unverified; a stray non-data line under the header (blank,
    // a re-printed column header) won't start with a bare integer.
    if (/^\s*\d+\s+\S+/.test(line)) count += 1;
  }
  return count;
}

// Per-user active SSL-VPN session DETAIL from `get vpn ssl monitor` (the same
// output countActiveVpnSessions() above counts). BEST-EFFORT and ADDITIVE: the
// count is the authoritative, already-shipped signal; this only enriches it with
// per-user rows for the vpn_active_sessions table (see lib/engines/vpnSessions.js).
// Returns [] on ANY doubt — a wrong or empty parse here must NEVER affect the
// count, so ssh.js calls this in a try/catch and treats a throw/empty as "no
// detail available".
//
// `get vpn ssl monitor` prints two column-aligned tables (both DOC-DERIVED — the
// exact column widths/labels are firmware-dependent; the [Fortinet Debug]
// raw-output log in ssh.js is what a real device is validated against):
//
//   SSL-VPN Login Users:
//    Index  User  Group  Auth Type  Timeout  From  HTTP in/out  HTTPS in/out
//   SSL-VPN sessions:
//    Index  User  Source IP  Duration  I/O Bytes  Tunnel/Dest IP
//
// The "Login Users" table is the one countActiveVpnSessions() counts, so it is the
// PRIMARY per-user set here (keeps the row set consistent with the count); the
// "sessions" detail table, when present, ENRICHES each row (matched by its Index
// cell) with the duration, the I/O byte counters, and the assigned tunnel IP.
// Columns are sliced by their HEADER-label character offsets rather than
// whitespace-tokenized, so a blank cell (e.g. an empty Group) does not shift every
// following field out of alignment.

// Extracts one "SSL[-]VPN <name>:" section body from `get vpn ssl monitor` output,
// bounded by the next "SSL[-]VPN ...:" section header (mirrors
// countActiveVpnSessions()'s own section slicing). Returns null when the header
// isn't present.
function sslVpnSectionBody(text, headerRe) {
  if (typeof text !== 'string') return null;
  const h = text.match(headerRe);
  if (!h) return null;
  const after = text.slice(h.index + h[0].length);
  const next = after.match(/\n\s*SSL[\s-]*VPN\s*[A-Za-z ]*:/i);
  return next ? after.slice(0, next.index) : after;
}

// Builds a fixed-column slicer from a header line. `anchors` is [{key,label}, ...]:
// each label is located (case-insensitively) in the header line, columns are sliced
// from one label's start offset to the next label's start offset. Returns null when
// ANY label is missing (an unrecognized/differently-shaped header — fail safe, the
// caller then yields [] for this table).
function buildColumnSlicer(headerLine, anchors) {
  if (typeof headerLine !== 'string') return null;
  const lc = headerLine.toLowerCase();
  const positions = [];
  for (const a of anchors) {
    const idx = lc.indexOf(String(a.label).toLowerCase());
    if (idx === -1) return null;
    positions.push({ key: a.key, start: idx });
  }
  positions.sort((x, y) => x.start - y.start);
  return function sliceRow(line) {
    const out = {};
    for (let i = 0; i < positions.length; i++) {
      const start = positions[i].start;
      const end = i + 1 < positions.length ? positions[i + 1].start : line.length;
      out[positions[i].key] = line.slice(start, end).trim();
    }
    return out;
  };
}

// Parses one column-aligned SSL-VPN table body into raw cell objects keyed by the
// anchor keys. The first line carrying both an "Index" and a "User" label (and not
// itself a numbered data row) is treated as the column header; every following line
// that starts with an integer index is sliced into a row. Returns [] when no
// recognizable header/data is found.
function parseSslVpnTable(body, anchors) {
  if (typeof body !== 'string' || body.length === 0) return [];
  let slicer = null;
  const rows = [];
  for (const line of body.split('\n')) {
    if (slicer === null) {
      if (/\bindex\b/i.test(line) && /\buser\b/i.test(line) && !/^\s*\d+\s/.test(line)) {
        slicer = buildColumnSlicer(line, anchors);
        // A recognized header we could not slice (missing anchor) → give up on this
        // table rather than mis-slice its rows.
        if (slicer === null) return [];
      }
      continue;
    }
    if (/^\s*\d+\s+\S/.test(line)) rows.push(slicer(line));
  }
  return rows;
}

function cleanCell(v) {
  if (v === undefined || v === null) return null;
  const s = String(v).trim();
  return s.length > 0 ? s : null;
}

// FortiOS prints the SSL-VPN session Duration as a plain integer number of seconds.
function durationToSeconds(v) {
  const s = cleanCell(v);
  if (s === null) return null;
  const n = parseInt(s, 10);
  return Number.isFinite(n) ? n : null;
}

// "I/O Bytes" is printed as "<in>/<out>" (e.g. "1024/2048"). Anything else → both null.
function parseIoBytes(v) {
  const s = cleanCell(v);
  if (s === null) return { bytes_in: null, bytes_out: null };
  const m = s.match(/^(\d+)\s*\/\s*(\d+)$/);
  if (!m) return { bytes_in: null, bytes_out: null };
  const bin = parseInt(m[1], 10);
  const bout = parseInt(m[2], 10);
  return {
    bytes_in: Number.isFinite(bin) ? bin : null,
    bytes_out: Number.isFinite(bout) ? bout : null,
  };
}

// Column anchors — intermediate columns are listed only to BOUND each used column's
// right edge (so a value can't bleed into the next column); only index/user/from
// (login) and index/user/source_ip/duration/io_bytes/tunnel_ip (sessions) are read.
const LOGIN_USERS_ANCHORS = [
  { key: 'index', label: 'Index' },
  { key: 'user', label: 'User' },
  { key: 'group', label: 'Group' },
  { key: 'auth', label: 'Auth' },
  { key: 'timeout', label: 'Timeout' },
  { key: 'from', label: 'From' },
  { key: 'http', label: 'HTTP' },
];
const SSL_SESSIONS_ANCHORS = [
  { key: 'index', label: 'Index' },
  { key: 'user', label: 'User' },
  { key: 'source_ip', label: 'Source' },
  { key: 'duration', label: 'Duration' },
  { key: 'io_bytes', label: 'I/O' },
  { key: 'tunnel_ip', label: 'Tunnel' },
];

// → normalized session[] (vendor-agnostic shape — see lib/engines/vpnSessions.js).
// NEVER throws; [] on any doubt.
function parseVpnSslMonitorSessions(text) {
  if (typeof text !== 'string' || text.length === 0) return [];
  try {
    const loginBody = sslVpnSectionBody(text, /SSL[\s-]*VPN\s*Login\s*Users:/i);
    const sessBody = sslVpnSectionBody(text, /SSL[\s-]*VPN\s*sessions:/i);

    const loginRows = loginBody ? parseSslVpnTable(loginBody, LOGIN_USERS_ANCHORS) : [];
    const sessRows = sessBody ? parseSslVpnTable(sessBody, SSL_SESSIONS_ANCHORS) : [];

    // Index the detail rows by their Index cell so a Login Users row can pull its
    // duration / byte counters / assigned tunnel IP.
    const detailByIndex = new Map();
    for (const r of sessRows) {
      const idx = r && cleanCell(r.index);
      if (idx !== null && !detailByIndex.has(idx)) detailByIndex.set(idx, r);
    }

    // Primary set = the Login Users rows (what countActiveVpnSessions() counts).
    // Fall back to the detail table when the Login Users table wasn't parseable, so
    // a device that prints only the detail table still yields per-user rows.
    const base = loginRows.length > 0 ? loginRows : sessRows;

    const out = [];
    for (const row of base) {
      if (!row) continue;
      const idx = cleanCell(row.index);
      const detail = idx !== null ? detailByIndex.get(idx) || null : null;

      const username = cleanCell(row.user) || (detail && cleanCell(detail.user)) || null;
      const sourceIp =
        cleanCell(row.from) ||
        cleanCell(row.source_ip) ||
        (detail && cleanCell(detail.source_ip)) ||
        null;
      const assignedIp = (detail && cleanCell(detail.tunnel_ip)) || cleanCell(row.tunnel_ip) || null;
      const duration = durationToSeconds(detail ? detail.duration : row.duration);
      const { bytes_in, bytes_out } = parseIoBytes(detail ? detail.io_bytes : row.io_bytes);

      // Skip a row with no usable identity at all (a stray line the numbered-row
      // heuristic let through).
      if (!username && !sourceIp && !assignedIp) continue;

      out.push({
        username,
        tunnel_type: 'SSL-VPN',
        source_ip: sourceIp,
        assigned_ip: assignedIp,
        // `get vpn ssl monitor` reports Duration/Timeout, not an absolute login time.
        login_time: null,
        duration_seconds: duration,
        bytes_in,
        bytes_out,
        client: null,
        gateway: null,
        raw: detail ? { login: row, session: detail } : { login: row },
      });
    }
    return out;
  } catch (_err) {
    return [];
  }
}

// ---------------------------------------------------------------------------
// diagnose vpn tunnel list  (IPSec site-to-site tunnel status)
// ---------------------------------------------------------------------------
//
// Parses `diagnose vpn tunnel list` output into normalized IPSec tunnel records for
// ssh.js's getVpnTunnels() (an OPTIONAL adapter capability — see
// lib/adapters/interface.js). BEST-EFFORT and DEFENSIVE: the verbose,
// firmware-dependent format is DOC-DERIVED (the raw output is logged once under
// '[Fortinet Debug]' in ssh.js so these assumptions can be corrected on the first
// live connect — CLAUDE.md "documentation lies"). NEVER throws — returns [] on any
// doubt, and an empty [] LEGITIMATELY means "this device has no IPSec tunnels", NOT
// an error (the caller decides separately, via looksLikeCliError, whether the command
// itself was rejected).
//
// Each phase1 tunnel is introduced by a header line carrying `name=<phase1>` together
// with `ver=<1|2>` and/or a remote-gateway hint (`rgwy=<peer>` or `<local>-><peer>`);
// every detail line that follows (proxyid / SA / stat blocks) belongs to that tunnel
// until the next header line. Normalized shape (matches the getVpnTunnels() contract):
//   { name, peer, status, ike_version, bytes_in, bytes_out, raw }
//   - name        ← header `name=`
//   - ike_version ← header `ver=1` → 'IKEv1', `ver=2` → 'IKEv2', else null
//   - peer        ← header `rgwy=<host>` (or the `->` arrow's right side), port stripped
//   - status      ← explicit `status=up|down` when present, else derived from an
//                   established SA (`sa=<n>` with n>0 → 'up', all sa=0 → 'down'), else null
//   - bytes_in/out← first `rxb=`/`txb=` stat counters (received=in, transmitted=out)
function parseIpsecTunnelList(text) {
  if (typeof text !== 'string' || text.length === 0) return [];
  try {
    const lines = text.split('\n');
    const isHeader = (line) =>
      /\bname=\S/.test(line) && (/\bver=/.test(line) || /\brgwy=/.test(line) || /->/.test(line));

    const blocks = [];
    let current = null;
    for (const line of lines) {
      if (isHeader(line)) {
        if (current) blocks.push(current);
        current = { header: line, body: [] };
      } else if (current) {
        current.body.push(line);
      }
    }
    if (current) blocks.push(current);

    const out = [];
    for (const block of blocks) {
      const tunnel = ipsecTunnelFromBlock(block);
      if (tunnel) out.push(tunnel);
    }
    return out;
  } catch (_err) {
    return [];
  }
}

// Strips a trailing ":<port>" from a "host:port" token (FortiOS prints rgwy / the
// `->` arrow endpoints as host:port). Leaves a bare IPv6 literal (multiple colons)
// untouched. Never throws.
function stripTunnelPort(v) {
  if (typeof v !== 'string') return null;
  const s = v.trim();
  if (s.length === 0) return null;
  const colonCount = (s.match(/:/g) || []).length;
  if (colonCount === 1) {
    const m = s.match(/^(.+):(\d+)$/);
    if (m) return m[1];
  }
  return s;
}

// First capture-group integer for `re` in `text`, or null. Never throws.
function firstIntMatch(text, re) {
  const m = typeof text === 'string' ? text.match(re) : null;
  if (!m) return null;
  const n = parseInt(m[1], 10);
  return Number.isFinite(n) ? n : null;
}

// Converts one { header, body[] } block from parseIpsecTunnelList() into a normalized
// tunnel record, or null when the block carries no usable identity at all (a stray
// header-like line). Pure; never throws.
function ipsecTunnelFromBlock(block) {
  const header = (block && block.header) || '';
  const bodyText = block && Array.isArray(block.body) ? block.body.join('\n') : '';
  const whole = `${header}\n${bodyText}`;

  const nameM = header.match(/\bname=(\S+)/);
  const name = nameM ? nameM[1] : null;

  const verM = header.match(/\bver=(\d+)/);
  let ike_version = null;
  if (verM) {
    if (verM[1] === '1') ike_version = 'IKEv1';
    else if (verM[1] === '2') ike_version = 'IKEv2';
  }

  let peer = null;
  const rgwyM = header.match(/\brgwy=(\S+)/);
  if (rgwyM) {
    peer = stripTunnelPort(rgwyM[1]);
  } else {
    const arrowM = header.match(/->\s*(\S+)/);
    if (arrowM) peer = stripTunnelPort(arrowM[1]);
  }

  let status = null;
  const statusM = whole.match(/\bstatus=(up|down)\b/i);
  if (statusM) {
    status = statusM[1].toLowerCase();
  } else {
    // Derive from the established-SA count. A phase2 SA line prints `sa=<n>`; any
    // n>0 means at least one SA is up. All-zero → down. None seen → leave null
    // rather than guess.
    let maxSa = null;
    const saMatches = whole.match(/\bsa=(\d+)/g) || [];
    for (const token of saMatches) {
      const n = firstIntMatch(token, /sa=(\d+)/);
      if (n !== null) maxSa = maxSa === null ? n : Math.max(maxSa, n);
    }
    if (maxSa !== null) status = maxSa > 0 ? 'up' : 'down';
  }

  const bytes_in = firstIntMatch(whole, /\brxb=(\d+)/);
  const bytes_out = firstIntMatch(whole, /\btxb=(\d+)/);

  if (!name && !peer) return null;

  return {
    name,
    peer,
    status,
    ike_version,
    bytes_in,
    bytes_out,
    raw: { name, ver: verM ? verM[1] : null, peer, status, bytes_in, bytes_out, header },
  };
}

// ---------------------------------------------------------------------------
// VDOM enumeration
// ---------------------------------------------------------------------------

// Parses `show system vdom` output → ['root', 'vd1', ...]. Returns null when the
// `config system vdom` block is absent entirely (command rejected / unsupported) —
// callers MUST read null as "could not enumerate", never as "no VDOMs".
function vdomNamesFromConfigText(text) {
  const block = findBlockDeep(parseConfigTree(text), 'system vdom');
  if (!block) return null;
  const names = block.entries
    .map((entry) => entry.id)
    .filter((name) => typeof name === 'string' && name.length > 0);
  return names.length > 0 ? names : null;
}

// FortiOS VDOM names are limited to letters/digits/underscore/hyphen. Anything else
// is either a parse artefact or an injection attempt against the `edit <name>` CLI
// command we build from this value — reject it rather than send it.
function isSafeVdomName(name) {
  return typeof name === 'string' && /^[A-Za-z0-9_.-]{1,64}$/.test(name);
}

// ---------------------------------------------------------------------------
// show firewall policy
// ---------------------------------------------------------------------------

// FortiOS reference fields hold one-or-more object names. The REST cmdb API returns
// them as [{name: "..."}]; the CLI prints them as bare/quoted tokens. Mapping them to
// the REST shape lets the EXISTING parser.js parsePolicies() consume CLI output
// unchanged — one normalization path for both transports.
const LIST_FIELDS = new Set([
  'srcintf',
  'dstintf',
  'srcaddr',
  'dstaddr',
  'srcaddr6',
  'dstaddr6',
  'service',
  'application',
  'app-category',
  'app-group',
  'url-category',
  'groups',
  'users',
  'poolname',
  'fsso-groups',
  'internet-service-name',
  'internet-service-src-name',
  'internet-service-group',
  'custom-log-fields',
  'ntlm-enabled-browsers',
  'devices',
]);

// One `edit <id>` entry of `config firewall policy` → an object shaped like a REST
// cmdb policy result, so parser.parsePolicies() can normalize it.
function entryToPolicyObject(entry) {
  const policy = {};

  for (const [key, tokens] of Object.entries(entry.settings || {})) {
    if (!Array.isArray(tokens)) continue;
    if (LIST_FIELDS.has(key)) {
      policy[key] = tokens.map((token) => ({ name: token }));
    } else if (tokens.length === 0) {
      policy[key] = '';
    } else if (tokens.length === 1) {
      policy[key] = tokens[0];
    } else {
      policy[key] = tokens.join(' ');
    }
  }

  // `edit <id>` IS the policyid. The REST API returns it as a number.
  const idNumber = Number.parseInt(entry.id, 10);
  policy.policyid = Number.isNaN(idNumber) ? entry.id : idNumber;

  // `show` (unlike `show full-configuration`) omits every field left at its default.
  // FortiOS's default policy action is DENY, so an absent `set action` means deny —
  // NOT "unknown". Leaving it null would make the rule-analysis engine miss both
  // any/any findings and deny rules. DOC-DERIVED (FortiOS default), flagged in the
  // adapter report; `show full-configuration` prints it explicitly and can be used to
  // confirm on the first live box.
  if (policy.action === undefined) policy.action = 'deny';

  return policy;
}

/**
 * Extracts policies from `show firewall policy` (or `show full-configuration`) text.
 *
 * @param {string} text
 * @returns {object[]|null} REST-cmdb-shaped policy objects, or NULL when no
 *   `config firewall policy` block is present at all. NULL vs [] is load-bearing:
 *   [] means "the device really has zero policies", NULL means "this output is not a
 *   policy dump" (command rejected, truncated session, wrong VDOM context). The
 *   caller MUST NOT treat NULL as an empty ruleset — collectAndStore would DELETE the
 *   device's real rules and report success.
 */
function policiesFromConfigText(text) {
  if (typeof text !== 'string' || text.length === 0) return null;

  const block = findBlockDeep(parseConfigTree(text), 'firewall policy');
  if (!block) return null;

  const policies = [];
  for (const entry of block.entries) {
    try {
      policies.push(entryToPolicyObject(entry));
    } catch (err) {
      // One malformed policy block must not lose the other 400.
      console.warn(
        `[Fortinet cliParser] Failed to convert policy "edit ${entry && entry.id}" — skipping it: ${err.message}`
      );
    }
  }
  return policies;
}

// True when text plausibly IS a FortiOS configuration dump. Used to refuse storing a
// CLI rejection ("Unknown action 0", "command parse error") as if it were a config.
function looksLikeConfig(text) {
  if (typeof text !== 'string' || text.trim().length === 0) return false;
  return /^\s*config\s+\S+/im.test(text);
}

// FortiOS CLI rejections. Anchored to line starts so a `set comments "command parse
// error"` value can never trigger a false positive.
// `entry not found` added for VDOM-switch validation (`edit <vdom>` under
// `config vdom`) — the standard FortiOS rejection when the named table entry does
// not exist (e.g. a VDOM renamed/deleted between listing and pull). See ssh.js
// _getRulesMultiVdom()'s edit-output check.
const CLI_ERROR_REGEX =
  /(?:^|\n)\s*(?:Unknown action \d+|command parse error|Command fail\b|-1: Permission denied|node_check_object fail|The CLI command is not|Invalid VDOM name|entry not found)/i;

function looksLikeCliError(text) {
  if (typeof text !== 'string' || text.length === 0) return false;
  return CLI_ERROR_REGEX.test(text);
}

// ---------------------------------------------------------------------------
// Named object catalog (getObjects() — optional FirewallAdapter capability)
// ---------------------------------------------------------------------------
//
// Pure mapping only — no I/O. Feeds lib/engines/objectUsage.js's unused/duplicate
// object detection via ssh.js's getObjects() (see lib/adapters/interface.js's
// getObjects() contract comment for the exact return shape). Unlike
// policiesFromConfigText()'s consumer (getRules(), fail-loud), every caller of the
// functions below treats a failure/absence as "skip this piece, keep going" — see
// ssh.js's getObjects().
//
// DOC-DERIVED / not yet live-verified against a real FortiGate — same standing
// caveat as the rest of this file (CLAUDE.md "documentation lies, verify against
// live systems"). A live Fortinet SSH device exists in this deployment — check
// [Fortinet Debug] output on the first real getObjects() call and correct these
// field-name assumptions if the real config differs.

// Converts a dotted-decimal netmask ("255.255.255.0") into its CIDR prefix length
// (24), or null when the mask isn't a valid contiguous netmask (or isn't
// dotted-decimal at all). Never throws.
function ipMaskToPrefixLength(mask) {
  if (typeof mask !== 'string') return null;
  const parts = mask.trim().split('.');
  if (parts.length !== 4) return null;
  const octets = parts.map((p) => Number(p));
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;

  let bits = 0;
  let seenZero = false;
  for (const octet of octets) {
    for (let i = 7; i >= 0; i--) {
      const bit = (octet >> i) & 1;
      if (bit === 1) {
        if (seenZero) return null; // non-contiguous mask — not representable as a prefix length
        bits += 1;
      } else {
        seenZero = true;
      }
    }
  }
  return bits;
}

// Generic version of policiesFromConfigText() for any single config block (firewall
// address / addrgrp / service custom / service group, ...). Returns the block's
// entries via flattenEntries(), or NULL when no block of this name is present
// anywhere in the text at all (command rejected, wrong VDOM context, unexpected
// output) — distinct from an empty array, which means "the block exists and is
// genuinely empty". Unlike policiesFromConfigText(), NULL here is not fatal to a
// destructive DELETE+reinsert table — callers just log and skip.
function entriesFromConfigText(text, blockPath) {
  if (typeof text !== 'string' || text.length === 0) return null;
  const block = findBlockDeep(parseConfigTree(text), blockPath);
  if (!block) return null;
  return flattenEntries(block);
}

// Unwraps a flattenSettings() value that may be a bare string OR an array of tokens
// (flattenSettings only unwraps single-token values) into one string, taking the
// first token for genuinely-scalar fields (fqdn, start-ip, end-ip, protocol) that
// could still arrive as a 1-element array on some firmware.
function scalarToken(value) {
  if (Array.isArray(value)) return value.length > 0 ? String(value[0]) : null;
  if (value === undefined || value === null || value === '') return null;
  return String(value);
}

// `config firewall address` entry (from entriesFromConfigText()) → NamedAddress
// { name, type?, value }. See lib/adapters/interface.js's getObjects() contract.
// `type`/`subnet`/`start-ip`/`end-ip`/`fqdn` are the documented FortiOS CLI field
// names — not yet live-verified.
function addressEntryToNamedAddress(entry) {
  const name = entry && entry.name;
  if (!name) return null;

  const type = scalarToken(entry.type) ? scalarToken(entry.type).toLowerCase() : null;
  let value = null;

  if (type === 'fqdn') {
    value = scalarToken(entry.fqdn);
  } else if (type === 'iprange') {
    const start = scalarToken(entry['start-ip']);
    const end = scalarToken(entry['end-ip']);
    if (start && end) value = `${start}-${end}`;
  } else if (entry.subnet !== undefined) {
    // `set subnet <ip> <mask>` is two tokens, so flattenSettings() leaves it as a
    // 2-element array. A single-token/string subnet (already CIDR, or a firmware
    // variant that prints it differently) is passed through as-is rather than
    // guessed at.
    if (Array.isArray(entry.subnet) && entry.subnet.length === 2) {
      const [ip, mask] = entry.subnet;
      const prefix = ipMaskToPrefixLength(mask);
      value = prefix !== null ? `${ip}/${prefix}` : `${ip} ${mask}`;
    } else {
      value = scalarToken(entry.subnet);
    }
  } else if (!type && entry.fqdn) {
    // No explicit `set type` line (left at a non-default?) but a fqdn field is
    // present — defensive fallback rather than silently dropping the value.
    value = scalarToken(entry.fqdn);
  }

  return { name: String(name), type: type || undefined, value: value || null };
}

// `config firewall addrgrp` / `config firewall service group` entry → NamedGroup
// { name, members }. `set member "a" "b"` — flattenSettings() already turns a
// multi-token value into a plain string[], which IS the member NAME list directly
// (no `{name}` unwrapping needed here, unlike the REST cmdb shape).
function groupEntryToNamedGroup(entry) {
  const name = entry && entry.name;
  if (!name) return null;
  const raw = entry.member;
  const members = Array.isArray(raw) ? raw.map((m) => String(m)) : raw ? [String(raw)] : [];
  return { name: String(name), members };
}

// `config firewall service custom` entry → NamedService { name, value }. Derives
// e.g. "tcp/443" from protocol + tcp-portrange/udp-portrange when present; falls
// back to the bare protocol name (ICMP, ALL, ...) when neither portrange is set,
// or null when nothing usable is present.
function serviceEntryToNamedService(entry) {
  const name = entry && entry.name;
  if (!name) return null;

  const protocol = scalarToken(entry.protocol);
  const tcpRange = entry['tcp-portrange'];
  const udpRange = entry['udp-portrange'];
  const parts = [];
  if (tcpRange !== undefined) {
    const t = Array.isArray(tcpRange) ? tcpRange.join(',') : String(tcpRange);
    parts.push(`tcp/${t}`);
  }
  if (udpRange !== undefined) {
    const u = Array.isArray(udpRange) ? udpRange.join(',') : String(udpRange);
    parts.push(`udp/${u}`);
  }

  let value = null;
  if (parts.length > 0) value = parts.join(',');
  else if (protocol) value = protocol.toLowerCase();

  return { name: String(name), value };
}

// ---------------------------------------------------------------------------
// Secret redaction
// ---------------------------------------------------------------------------
//
// SECURITY — MANDATORY, see CLAUDE.md "Stored configs are REDACTED" and "Any NEW
// adapter that returns a raw text config MUST redact before returning it from
// getConfig()". A FortiOS `show full-configuration` carries admin password hashes
// (`set passwd ENC ...`), IPsec pre-shared keys (`set psksecret`), RADIUS/TACACS+
// secrets, SNMP communities and PEM private keys. That text is persisted verbatim
// into device_configs.config_raw, copied into config_backups.config_raw, served by
// the backup download route — and BOTH tables are GRANT SELECT'd to claude_readonly /
// nocvault_readonly, the exact roles CLAUDE.md bars from device_credentials. Nothing
// downstream redacts. It must happen here.
//
// Redaction is a fixed token, so it is deterministic — two pulls of an unchanged
// config redact identically and change detection is unaffected (configDiff.js diffs
// config_parsed, never config_raw).
//
// Fails CLOSED everywhere: an unexpected error redacts the whole line rather than
// risking a secret passing through.

const REDACTED = '<redacted>';

// Exact `set` keys whose value is a secret.
const SECRET_SET_KEYS = new Set([
  'passwd',
  'password',
  'psksecret',
  'psksecret-remote',
  'secret',
  'key',
  'private-key',
  'passphrase',
  'community',
  'auth-pwd',
  'priv-pwd',
  'authpasswd',
  'privpasswd',
  'ppk-secret',
  'keytab',
  'ldap-password',
  'group-password',
  'enc-password',
  'old-password',
  'new-password',
  'client-secret',
  'api-key',
  'auth-token',
  'token',
  'radius-server-secret',
  'sae-password',
  'wpa-key',
  'pre-shared-key',
  'preshared-key',
  'auth-password-l1',
  'auth-password-l2',
  'secondary-secret',
  'tertiary-secret',
]);

// Deliberately broad — over-redaction is harmless here (backups are for diff/audit,
// never restore — CLAUDE.md), under-redaction is a credential disclosure.
function isSecretKey(key) {
  const k = String(key || '').toLowerCase();
  if (SECRET_SET_KEYS.has(k)) return true;
  if (/pass(wd|word|phrase)/.test(k)) return true; // password2, ldap-password, ...
  if (/secret/.test(k)) return true; // psksecret, client-secret, ...
  if (/psk/.test(k)) return true;
  if (/keytab/.test(k)) return true;
  if (/-pwd$/.test(k)) return true; // auth-pwd, priv-pwd
  if (/^(.*-)?key\d*$/.test(k)) return true; // key, private-key, wpa-key, ssh-public-key1
  return false;
}

// Context-sensitive secrets: fields that are only secret inside a particular block.
// The SNMP v1/v2c community string is stored as `set name` inside
// `config system snmp community` — a plain key-name rule cannot catch it without
// redacting every `set name` in the entire config.
function isSecretInContext(key, blockPath) {
  const last = blockPath.length > 0 ? String(blockPath[blockPath.length - 1]).toLowerCase() : '';
  if (last === 'system snmp community' && String(key).toLowerCase() === 'name') return true;
  return false;
}

// Redacts one `set` line.
// → { line, opensMultiline, isSecret } — opensMultiline is true whenever THIS line's
//   value opened a quote it did not close (PEM private keys span many lines, but so
//   can a non-secret banner/replacemsg/comment body). isSecret says whether the value
//   itself was redacted. Both are reported unconditionally — not just for keys this
//   file recognizes as secret-shaped — so the caller can suspend structural matching
//   for ANY multi-line value while only suppressing output for the secret ones.
function redactSetLine(rawLine, blockPath) {
  const m = rawLine.match(/^(\s*set\s+(\S+)\s+)([\s\S]*)$/i);
  if (!m) return { line: rawLine, opensMultiline: false, isSecret: false };

  const prefix = m[1];
  const key = m[2];
  const value = m[3];

  // FortiOS marks EVERY encrypted secret with an `ENC` prefix, whatever the key is
  // called. This catch-all covers secret fields this file does not know about yet.
  const encMatch = value.match(/^(ENC\s+)([\s\S]*)$/i);
  if (encMatch) {
    return {
      line: `${prefix}ENC ${REDACTED}`,
      opensMultiline: countUnescapedQuotes(encMatch[2]) % 2 === 1,
      isSecret: true,
    };
  }

  if (isSecretKey(key) || isSecretInContext(key, blockPath)) {
    return {
      line: `${prefix}${REDACTED}`,
      opensMultiline: countUnescapedQuotes(value) % 2 === 1,
      isSecret: true,
    };
  }

  return {
    line: rawLine,
    opensMultiline: countUnescapedQuotes(value) % 2 === 1,
    isSecret: false,
  };
}

/**
 * Redacts every secret in a FortiOS config dump. MUST be applied before the text
 * leaves the adapter — nothing downstream redacts.
 *
 * Handles multi-line values: a PEM private key is printed as
 *     set private-key "-----BEGIN RSA PRIVATE KEY-----
 *     MIIEow...
 *     -----END RSA PRIVATE KEY-----
 *     "
 * A per-line redactor would blank the first line and leak every base64 line after it.
 * Continuation lines of a secret value are dropped entirely, up to the closing quote.
 * Continuation lines of a NON-secret multi-line value (banners, replacemsg bodies,
 * comment fields) pass through unredacted, but still suspend `config`/`end`/`set`
 * recognition — otherwise a continuation line that happens to read `end` could pop
 * `blockPath` early and desync which block a LATER line is considered "inside".
 *
 * @param {string} text
 * @returns {string}
 */
function redactConfig(text) {
  if (typeof text !== 'string' || text.length === 0) return '';

  const out = [];
  const blockPath = [];
  // GENERIC multi-line-quote state — NOT scoped to keys this file recognizes as
  // secret. `inMultiline` suspends ALL structural matching (config/end/set
  // recognition, blockPath push/pop) for ANY unterminated multi-line quoted `set`
  // value; `inMultilineSecret` additionally suppresses emitted lines (the original
  // secret-redaction behaviour).
  //
  // Why this matters: a non-secret multi-line value (a `config system replacemsg`
  // body, a banner, a multi-line comment field) can contain a raw line that trims to
  // exactly `end`, or starts with `config `. Before this fix, only secret-shaped
  // values suspended blockPath tracking — a non-secret multi-line body could pop/push
  // blockPath at the wrong point, so a LATER, genuinely secret-bearing line (e.g. an
  // SNMP community, recognized only while blockPath's last entry is
  // 'system snmp community' — see isSecretInContext) could silently stop being
  // recognized as "inside a secret context" and pass through unredacted.
  //
  // Fails CLOSED: a line is only treated as closing the multi-line value when it
  // contains an unescaped quote; anything ambiguous keeps structural matching (and,
  // for secrets, output) suspended.
  let inMultiline = false;
  let inMultilineSecret = false;

  for (const rawLine of text.replace(/\r/g, '').split('\n')) {
    try {
      if (inMultiline) {
        // Non-secret multi-line values pass through untouched (nothing to redact);
        // secret ones emit nothing, as before.
        if (!inMultilineSecret) out.push(rawLine);
        if (countUnescapedQuotes(rawLine) >= 1) {
          inMultiline = false;
          inMultilineSecret = false;
        }
        continue;
      }

      const line = rawLine.trim();
      let m;

      if ((m = line.match(/^config\s+(.+)$/i))) {
        blockPath.push(m[1].trim().replace(/"/g, ''));
        out.push(rawLine);
        continue;
      }

      if (/^end$/i.test(line)) {
        blockPath.pop();
        out.push(rawLine);
        continue;
      }

      if (/^set\s+/i.test(line)) {
        const redacted = redactSetLine(rawLine, blockPath);
        out.push(redacted.line);
        if (redacted.opensMultiline) {
          inMultiline = true;
          inMultilineSecret = redacted.isSecret;
        }
        continue;
      }

      out.push(rawLine);
    } catch (_err) {
      // Fail CLOSED: never let an unexpected line through unredacted.
      out.push(REDACTED);
    }
  }

  return out.join('\n');
}

// ---------------------------------------------------------------------------
// show full-configuration → structured object
// ---------------------------------------------------------------------------

/**
 * Builds the `parsed` object for getConfig() from a FortiOS full configuration.
 *
 * The keys ({global, interfaces, ssl_vpn, snmp, admins, ntp, dns, log_syslogd,
 * password_policy, fortiguard, autoupdate_schedule}) and the FortiOS field names
 * beneath them deliberately mirror what the REST adapter's getConfig() produces from
 * the cmdb endpoints, so a Phase 6 advisory_conditions dot-path predicate written for
 * a FortiGate works whether that device is collected over the API or over SSH.
 *
 * `ntp`/`dns`/`log_syslogd`/`password_policy`/`fortiguard`/`autoupdate_schedule` were
 * added 2026-07-19 to unlock 5 previously-`not_evaluable_from_config` compliance
 * checks in `lib/auditChecksSeed.js` (fortinet-ntp-configured, fortinet-dns-configured,
 * fortinet-logging-enabled, fortinet-password-min-length,
 * fortinet-fortiguard-updates-enabled), which read `ntp.ntpsync`, `dns.primary`,
 * `log_syslogd.status`, `password_policy.minimum-length`, `autoupdate_schedule.status`
 * respectively off this exact object shape.
 *
 * All 6 new sections are FLAT-ONLY, same as ssl_vpn/snmp above — only each block's own
 * direct `set` lines, via settingsOfFirst(). None of them descend into a nested
 * `config` sub-block. Deliberate, not an oversight: e.g. `config system ntp`'s nested
 * `config ntpserver` table (the list of NTP server hosts) is intentionally NOT
 * collected here, because the one compliance check this unlocks only needs the flat
 * `ntpsync` enable/disable toggle, not the server list. If a future check needs the
 * server list, add a dedicated `entriesOfAll('...')`-based key rather than overloading
 * this one.
 *
 * MUST be given ALREADY-REDACTED text (ssh.js does this) — defence in depth, so no
 * parsed field can ever capture a live secret.
 *
 * @param {string} redactedText
 * @returns {object}
 */
// `systemStatus` (added 2026-08-25, v2.59.0) is parseSystemStatus()'s output,
// merged in under `system_info` so this vendor's parsed config carries the same
// model/serial/version/hostname facts the Palo Alto adapters already do. Before
// this, every Fortinet snapshot stored NO system_info at all -- 149/149 on TUS,
// 96/96 on TSR-TL, and so on -- even though getVersion() was already fetching
// exactly these fields from `get system status` on the same pull.
//
// ⛔ Optional on purpose. When it is absent or unreadable the key is OMITTED
// entirely rather than written as {}: an empty object is what caused the false
// "12 removed / 12 added" config-change alerts on the Palo Alto side (see
// preserveSystemInfoOnReadFailure in lib/adapters/index.js). Absent is honest;
// empty is an assertion the device reported nothing.
function parseFullConfiguration(redactedText, systemStatus) {
  const tree = parseConfigTree(redactedText);

  // Singleton sections: first deep match wins. Table sections: concatenate every
  // match, because in VDOM mode `config system interface` / `config system admin`
  // appear once per VDOM and taking only the first would hide the rest.
  const settingsOfFirst = (path) => flattenSettings(findBlockDeep(tree, path));
  const entriesOfAll = (path) =>
    findBlocksDeep(tree, path).reduce((acc, node) => acc.concat(flattenEntries(node)), []);

  return {
    global: settingsOfFirst('system global'),
    interfaces: entriesOfAll('system interface'),
    ssl_vpn: settingsOfFirst('vpn ssl settings'),
    snmp: settingsOfFirst('system snmp sysinfo'),
    admins: entriesOfAll('system admin'),
    // Added 2026-07-19 — flat-only, see the doc comment above for why the nested
    // `ntpserver` table under `system ntp` is deliberately not collected here.
    ntp: settingsOfFirst('system ntp'),
    dns: settingsOfFirst('system dns'),
    log_syslogd: settingsOfFirst('log syslogd setting'),
    password_policy: settingsOfFirst('system password-policy'),
    fortiguard: settingsOfFirst('system fortiguard'),
    autoupdate_schedule: settingsOfFirst('system autoupdate schedule'),
    collected_via: 'ssh',
    ...buildSystemInfo(systemStatus),
  };
}

// Returns `{ system_info: {...} }` when there is something real to report, or
// `{}` when there is not -- so the caller spreads in either a populated key or
// no key at all. Never an empty object (see parseFullConfiguration's note).
function buildSystemInfo(systemStatus) {
  if (!systemStatus || typeof systemStatus !== 'object') return {};
  const fields = {};
  for (const key of ['version_string', 'build', 'model', 'serial', 'hostname', 'vdom_mode']) {
    const value = systemStatus[key];
    if (value !== null && value !== undefined && value !== '') fields[key] = value;
  }
  return Object.keys(fields).length > 0 ? { system_info: fields } : {};
}

// ── Topology parsers (added 2026-08-02, for lib/engines/topology.js) ────────
// Built directly against a real captured sample from a live device
// (TSR-TL, FortiOS, this deployment) — `get system interface physical` /
// `get router info routing-table all` / `show firewall vip` / `show
// firewall ippool` / `show firewall policy` — per CLAUDE.md's "verify
// against live responses before writing any parser" rule.
//
// FortiOS's NAT model is structurally different from Palo Alto's separate
// ordered NAT rulebase (see parseFortinetNatRulesOutput() below): NAT is a
// per-POLICY flag, not its own rule list. Two live-confirmed shapes on
// this device:
//   - Destination NAT: a policy's `dstaddr` names a VIP object (`config
//     firewall vip`), which maps an external address to an internal
//     `mappedip`. VIPs bind to a real physical `extintf` -- cleanly
//     resolvable.
//   - Source NAT: `set nat enable` with `show firewall ippool` EMPTY on
//     this device means every policy uses FortiOS's default dynamic
//     overload -- translate to the EGRESS interface's own address. But a
//     policy's `dstintf` can be an SD-WAN virtual interface name (e.g.
//     `"virtual-wan-link"`, confirmed live -- every policy on this device
//     uses one), not a real device_interfaces entry: SecVault has no
//     visibility into which physical WAN link a given SD-WAN policy will
//     actually egress through at any moment, so that case resolves to
//     `translatedSrcAddresses: null` (topology.js's applyNat() already
//     treats a matched-but-untranslatable NAT rule as `natUnresolved`,
//     never a guessed wrong IP) rather than picking wan1 or wan2 and
//     hoping. An explicit ippool reference (`set ippool enable` + `set
//     poolname`) is parsed too, for a fleet where one is actually
//     configured (this device's `show firewall ippool` is empty).

// `get system interface physical` — one `==[<name>]` block per interface,
// with indented `key: value` lines inside. Unconfigured interfaces report
// `ip: 0.0.0.0 0.0.0.0` and are skipped (no usable address for topology).
function parseFortinetInterfacesOutput(text) {
  if (typeof text !== 'string' || text.length === 0) return [];
  const out = [];
  const blocks = text.split(/^\s*==\[/m).slice(1); // element 0 is the "== [onboard]" group header, not an interface
  for (const block of blocks) {
    const nameMatch = /^([^\]]+)\]/.exec(block);
    if (!nameMatch) continue;
    const name = nameMatch[1].trim();
    const ipMatch = /\bip:\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)/.exec(block);
    if (!ipMatch) continue;
    const [, ip, mask] = ipMatch;
    if (ip === '0.0.0.0') continue; // unconfigured
    const prefixLen = ipMaskToPrefixLength(mask);
    if (prefixLen === null) continue; // non-contiguous/unparseable mask
    const statusMatch = /\bstatus:\s*(\S+)/.exec(block);
    out.push({
      name,
      ipAddress: `${ip}/${prefixLen}`,
      zone: null, // FortiOS rules reference interface NAMES directly as their zone equivalent (srcintf/dstintf) -- a separate zone grouping (config system zone) is optional and not read here
      vdom: null, // Phase 1: no per-VDOM interface/route collection (see this file's header comment) -- single/root-vdom pull only
      enabled: statusMatch ? statusMatch[1] === 'up' : true,
    });
  }
  return out;
}

// `get router info routing-table all` — each PRIMARY route line starts at
// column 0 with a one-letter code (+ optional '*' for candidate-default);
// ECMP/backup continuation lines are indented and start with '[', which
// neither regex below matches at column 0 -- they're skipped naturally,
// keeping only the first (active/primary) path per destination.
const FORTINET_CONNECTED_ROUTE_RE = /^([A-Za-z])\*?\s+(\d+\.\d+\.\d+\.\d+\/\d+)\s+is directly connected,\s+(\S+)/;
const FORTINET_VIA_ROUTE_RE = /^([A-Za-z])\*?\s+(\d+\.\d+\.\d+\.\d+\/\d+)\s+\[\d+\/\d+\]\s+via\s+(\d+\.\d+\.\d+\.\d+),\s+([^\s,]+)/;
// ⛔ THE TUNNEL FORM, AND WITHOUT IT HALF A REAL ROUTING TABLE DISAPPEARS.
// An IPsec-routed destination is written with the TUNNEL NAME where the two
// regexes above expect a dotted quad followed by a comma:
//
//   S  192.168.7.0/24 [10/0] via TSR-To-IDC tunnel 27.254.21.130, [1/0]
//
// That matches neither, so until 2026-12-01 the line was skipped with no
// error, no warning and no counter. Measured on production that day against
// TSR_EKM: its live table is 37 routes and this function returned 18 -- the
// 19 missing were every tunnel-routed destination, including `192.168.7.0/24`,
// the subnet SecVault itself runs on. The stored count matching the
// non-tunnel count EXACTLY (18 = 18) is what identified the cause.
//
// ⛔ It cost a wrong conclusion before it was found: a session reading
// `device_routes` concluded "this firewall has no route back to the monitoring
// subnet" and built a theory on it. The firewall had three.
//
// ⛔ THE INTERFACE IS THE TUNNEL NAME AND THE NEXT HOP IS THE REMOTE GATEWAY,
// which is what FortiOS means by that line. Note this makes the route VISIBLE;
// it does not by itself let topology.js traverse the tunnel, because the
// gateway is the peer's PUBLIC address and matches no managed interface.
// Crossing a tunnel needs that peer matched against `vpn_ipsec_tunnels.peer`,
// which `buildVpnEdges()` already does for the map and the path query does not.
// Stated so the next reader does not assume this closed that too.
const FORTINET_TUNNEL_ROUTE_RE = /^([A-Za-z])\*?\s+(\d+\.\d+\.\d+\.\d+\/\d+)\s+\[\d+\/\d+\]\s+via\s+(\S+)\s+tunnel\s+(\d+\.\d+\.\d+\.\d+)/;
// Anything starting at column 0 with a route code and a CIDR is a PRIMARY route
// line and should have been understood by one of the three regexes above.
// Indented ECMP continuation lines start with '[' and are excluded by the `^`,
// so they are not counted as failures -- skipping them is deliberate.
const FORTINET_ROUTE_LINE_RE = /^[A-Za-z]\*?\s+\d+\.\d+\.\d+\.\d+\/\d+\s/;
const FORTINET_ROUTE_PROTOCOL_MAP = { S: 'static', C: 'connected', B: 'bgp', O: 'ospf', R: 'rip' };

/**
 * @param {string} text  raw `get router info routing-table all` output
 * @param {{onUnparsed?: (lines: string[]) => void}} [opts]
 *   ⛔ `onUnparsed` receives every route-shaped line no regex understood. It
 *   exists because the tunnel-route gap above was INVISIBLE for as long as it
 *   existed: the parse succeeded, returned half a table, and reported nothing.
 *   A guard against returning NOTHING does not cover returning HALF. Optional
 *   so the return contract is unchanged for every existing caller.
 */
function parseFortinetRoutingTableOutput(text, opts = {}) {
  if (typeof text !== 'string' || text.length === 0) return [];
  const out = [];
  const unparsed = [];
  const seenDest = new Set(); // keep only the first (primary) route per destination
  for (const line of text.split('\n')) {
    const connMatch = FORTINET_CONNECTED_ROUTE_RE.exec(line);
    if (connMatch) {
      const [, code, dest, iface] = connMatch;
      if (seenDest.has(dest)) continue;
      seenDest.add(dest);
      out.push({
        destinationCidr: dest,
        nextHopIp: null,
        interfaceName: iface,
        protocol: FORTINET_ROUTE_PROTOCOL_MAP[code.toUpperCase()] || 'other',
        metric: null,
        vdom: null,
      });
      continue;
    }
    const viaMatch = FORTINET_VIA_ROUTE_RE.exec(line);
    if (viaMatch) {
      const [, code, dest, nextHop, iface] = viaMatch;
      if (seenDest.has(dest)) continue;
      seenDest.add(dest);
      out.push({
        destinationCidr: dest,
        nextHopIp: nextHop,
        interfaceName: iface,
        protocol: FORTINET_ROUTE_PROTOCOL_MAP[code.toUpperCase()] || 'other',
        metric: null,
        vdom: null,
      });
      continue;
    }
    const tunnelMatch = FORTINET_TUNNEL_ROUTE_RE.exec(line);
    if (tunnelMatch) {
      const [, code, dest, tunnelName, peerIp] = tunnelMatch;
      if (seenDest.has(dest)) continue;
      seenDest.add(dest);
      out.push({
        destinationCidr: dest,
        nextHopIp: peerIp,
        interfaceName: tunnelName,
        protocol: FORTINET_ROUTE_PROTOCOL_MAP[code.toUpperCase()] || 'other',
        metric: null,
        vdom: null,
      });
      continue;
    }
    // Route-shaped and understood by nothing: the state this function used to
    // enter silently. A destination already seen is NOT a failure -- it is an
    // ECMP alternative deliberately skipped above.
    if (FORTINET_ROUTE_LINE_RE.test(line)) unparsed.push(line.trim());
  }
  if (unparsed.length > 0 && typeof opts.onUnparsed === 'function') {
    opts.onUnparsed(unparsed);
  }
  return out;
}

// Derives NAT translations from `show firewall policy` + `show firewall
// vip` + `show firewall ippool` + already-collected interface IPs.
// Reuses policiesFromConfigText()/entriesFromConfigText() UNCHANGED (same
// config-tree grammar as every other `config X / edit "name" / set k v /
// next / end` block this file already parses) -- no bespoke parsing for
// the policy/VIP/ippool text itself, only the cross-referencing logic is
// new. Never throws: a missing/unparseable block degrades to skipping
// that NAT source, matching this file's `null` (not thrown) contract on
// `policiesFromConfigText`/`entriesFromConfigText`.
//
// @param {string} policyOutput - `show firewall policy` raw text.
// @param {string} vipOutput - `show firewall vip` raw text.
// @param {string} ippoolOutput - `show firewall ippool` raw text.
// @param {Map<string,string>} interfaceIpByName - interface name -> bare IP
//   (no /prefix), built by the caller from this same pull's getInterfaces()
//   result.
// @returns {object[]} nat_rules-shaped entries (camelCase field names, per
//   the FirewallAdapter getNatRules() contract in lib/adapters/interface.js).
function parseFortinetNatRulesOutput(policyOutput, vipOutput, ippoolOutput, interfaceIpByName) {
  const rules = [];
  const policies = policiesFromConfigText(policyOutput);
  if (!policies) return rules; // not a policy dump -- nothing to derive NAT from

  // ⛔ Live-confirmed on TSR-TL: a policy's `dstaddr "qnap"` (lowercase)
  // referenced a VIP defined as `edit "Qnap"` (capitalized) -- FortiOS
  // resolves object names case-INSENSITIVELY even though `show` commands
  // echo back whatever case each context originally used. A case-sensitive
  // Map lookup here silently missed every VIP reference on this real
  // device (0 destination-NAT rows produced, should have been >=1) --
  // keyed lowercase on both sides to match FortiOS's actual behavior.
  const vipEntries = entriesFromConfigText(vipOutput, 'firewall vip') || [];
  const vipByName = new Map(vipEntries.map((v) => [String(v.name).toLowerCase(), v]));

  const ippoolEntries = entriesFromConfigText(ippoolOutput, 'firewall ippool') || [];
  const ippoolByName = new Map(ippoolEntries.map((p) => [String(p.name).toLowerCase(), p]));

  const ifaceIp = interfaceIpByName instanceof Map ? interfaceIpByName : new Map();

  const namesOf = (field) => (Array.isArray(field) ? field.map((f) => scalarToken(f.name)).filter(Boolean) : null);

  for (const policy of policies) {
    if (policy.status === 'disable') continue;
    const seq = Number.isInteger(policy.policyid) ? policy.policyid : null;
    const srcNames = namesOf(policy.srcaddr);
    const dstNames = namesOf(policy.dstaddr);

    // Destination NAT — any dstaddr entry that names a real VIP object.
    for (const dstName of dstNames || []) {
      const vip = vipByName.get(String(dstName).toLowerCase());
      if (!vip) continue;
      const extip = scalarToken(vip.extip);
      const extintf = scalarToken(vip.extintf);
      const mappedip = scalarToken(vip.mappedip);
      const externalAddress = extip || (extintf ? ifaceIp.get(extintf) : null) || null;
      rules.push({
        sequenceNumber: seq,
        enabled: true,
        natType: 'destination',
        originalSrcAddresses: srcNames,
        originalDstAddresses: externalAddress ? [externalAddress] : null,
        originalServices: null,
        translatedSrcAddresses: null,
        translatedDstAddresses: mappedip ? [mappedip] : null,
        translatedServices: null,
      });
    }

    // Source NAT — `set nat enable` on the policy.
    if (scalarToken(policy.nat) === 'enable') {
      let translatedSrc = null;
      if (scalarToken(policy.ippool) === 'enable') {
        const poolNames = namesOf(policy.poolname) || (policy.poolname ? [scalarToken(policy.poolname)] : []);
        const pool = poolNames.length > 0 ? ippoolByName.get(String(poolNames[0]).toLowerCase()) : null;
        const startip = pool ? scalarToken(pool.startip) : null;
        if (startip) translatedSrc = [startip];
        // else: explicit pool referenced but not resolvable -- leave
        // translatedSrc null (natUnresolved downstream), never guess.
      } else {
        const dstintfNames = namesOf(policy.dstintf);
        const egressIp = dstintfNames && dstintfNames.length > 0 ? ifaceIp.get(dstintfNames[0]) : null;
        // dstintf can be an SD-WAN virtual interface (e.g. "virtual-wan-link"),
        // which never appears in device_interfaces (no real IP of its own) --
        // ifaceIp.get() correctly returns undefined for that case, degrading
        // to unresolved rather than guessing which physical WAN link it maps to.
        if (egressIp) translatedSrc = [egressIp];
      }
      rules.push({
        sequenceNumber: seq,
        enabled: true,
        natType: 'source',
        originalSrcAddresses: srcNames,
        originalDstAddresses: dstNames,
        originalServices: null,
        translatedSrcAddresses: translatedSrc,
        translatedDstAddresses: null,
        translatedServices: null,
      });
    }
  }

  return rules;
}

// ---------------------------------------------------------------------------
// Licences / FortiGuard contracts (added 2026-08-04)
// ---------------------------------------------------------------------------
// `diagnose autoupdate versions` is Fortinet's OWN documented way to view
// licence info from the CLI, and its output was live-verified against TSR-TL
// (FortiOS 7.4.9) — the vendor doc's sample (a much older build) has the
// identical block structure, so this format is stable across firmware.
//
// Blocks look like:
//   Virus Definitions
//   ---------
//   Version: 93.07670 signed
//   Contract Expiry Date: Tue Jul 24 2029
//   Last Updated using scheduled update on Tue Aug  4 17:01:36 2026
//   Last Update Attempt: Tue Aug  4 17:01:39 2026
//   Result: Updates Installed
//
// ⛔ `Contract Expiry Date: n/a` is a REAL, distinct state meaning this
// component is NOT LICENSED (live: OT Threat / IoT Detect definitions). It is
// not "unknown" and must never surface as expiring — the raw string is kept so
// deviceHealth can tell the two apart, exactly like Palo Alto's 'Never'.

// FortiOS dates are 'Tue Jul 24 2029' / 'Sat Jan 16 2021' (Day Mon DD YYYY) —
// a different shape from Palo Alto's 'September 16, 2027', so it gets its own
// parser rather than reusing that one. Returns 'YYYY-MM-DD' or null; never a guess.
const FORTI_MONTHS = {
  jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6,
  jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12,
};

function parseFortiDate(raw) {
  if (typeof raw !== 'string') return null;
  const text = raw.trim();
  if (!text || /^n\/a$/i.test(text)) return null;
  // Optional leading weekday, then Mon DD YYYY (with optional time we ignore).
  const m = text.match(/^(?:[A-Za-z]{3}\s+)?([A-Za-z]{3})\s+(\d{1,2})\s+(?:[\d:]+\s+)?(\d{4})$/);
  if (!m) return null;
  const month = FORTI_MONTHS[m[1].toLowerCase()];
  if (!month) return null;
  const day = Number(m[2]);
  if (!Number.isInteger(day) || day < 1 || day > 31) return null;
  return `${m[3]}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
}

// Splits `diagnose autoupdate versions` into { name, fields } blocks.
function autoupdateBlocks(text) {
  if (typeof text !== 'string' || text.trim() === '') return [];
  const lines = text.split('\n');
  const blocks = [];
  let current = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/\r$/, '');
    // A component heading is a non-empty line whose NEXT line is a dashed rule.
    if (line.trim() && /^-{3,}$/.test((lines[i + 1] || '').trim())) {
      current = { name: line.trim(), fields: {} };
      blocks.push(current);
      i += 1;
      continue;
    }
    if (!current) continue;
    const kv = line.match(/^\s*([A-Za-z][A-Za-z ]*?)\s*:\s*(.*?)\s*$/);
    if (kv) {
      current.fields[kv[1].trim().toLowerCase()] = kv[2];
      continue;
    }
    // 'Last Updated using scheduled update on Tue Aug  4 17:01:36 2026' has no colon.
    const lu = line.match(/^\s*Last Updated using .*? on\s+(.+?)\s*$/i);
    if (lu) current.fields['last updated'] = lu[1];
  }
  return blocks;
}

// `diagnose test update info`'s "System contracts:" block — the ONLY source of
// the hardware/support entitlements (`diagnose autoupdate versions` covers just
// FortiGuard update contracts). Live-verified on TSR-TL and TSR_EKC; the vendor
// doc's sample has the same shape, minus the 4-space indent real devices emit.
//
//   System contracts:
//       HDWR,Tue Jul 24 2029
//       SPRT,Tue Jul 24 2029
//       ...
//       (blank line)
//       APDB,Tue Jul 24 2029      <- second group: signature DATABASE codes
//
// Only the first group's recognized SUPPORT/SERVICE codes are turned into
// licence rows. The database-code group (APDB/AVDB/ETDB/...) is deliberately
// skipped: `diagnose autoupdate versions` already reports those same contracts
// against readable component names ('Virus Definitions'), so emitting both
// would double-count 30+ rows per device for one contract.
const FORTI_CONTRACT_CODES = {
  HDWR: 'Hardware RMA',
  SPRT: 'Support',
  ENHN: 'Enhanced Support',
  COMP: 'Comprehensive Support',
  FMWR: 'Firmware & General Updates',
};

function parseFortinetSystemContracts(updateInfoText) {
  if (typeof updateInfoText !== 'string') return [];
  const start = updateInfoText.search(/System contracts:/i);
  if (start === -1) return [];
  const rest = updateInfoText.slice(start);
  const end = rest.search(/Account contracts:|Object versions:/i);
  const body = end === -1 ? rest : rest.slice(0, end);

  const out = [];
  const seen = new Set();
  for (const line of body.split('\n')) {
    const m = line.match(/^\s*([A-Z]{4})\s*,\s*(.+?)\s*$/);
    if (!m) continue;
    const code = m[1];
    const label = FORTI_CONTRACT_CODES[code];
    if (!label) continue; // database/unknown code — see note above
    if (seen.has(code)) continue;
    seen.add(code);
    out.push({ code, label, rawExpiry: m[2] });
  }
  return out;
}

// `diagnose autoupdate versions` + `get system fortiguard` +
// `diagnose test update info` -> device_licenses rows.
// Never throws; an unparseable block is skipped rather than guessed at.
function parseFortinetLicenseOutput(autoupdateText, fortiguardText, updateInfoText) {
  const licenses = [];
  const seen = new Set();

  // Support/hardware contracts first — these are the renewal-planning rows.
  for (const c of parseFortinetSystemContracts(updateInfoText)) {
    seen.add(`sc:${c.code}`);
    licenses.push({
      feature: c.label,
      description: `Fortinet ${c.code} contract`,
      serial: null,
      issuedAt: null,
      expiresAt: parseFortiDate(c.rawExpiry),
      expiresRaw: c.rawExpiry || null,
      expired: null,
      authcode: null,
    });
  }

  for (const block of autoupdateBlocks(autoupdateText)) {
    const rawExpiry = block.fields['contract expiry date'];
    if (rawExpiry === undefined) continue; // not a licence-bearing block
    const key = `au:${block.name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    licenses.push({
      feature: block.name,
      description: 'FortiGuard update contract',
      serial: null,
      issuedAt: null,
      expiresAt: parseFortiDate(rawExpiry),
      // Kept verbatim so 'n/a' (NOT licensed) stays distinguishable from an
      // unparseable date (genuinely unknown).
      expiresRaw: typeof rawExpiry === 'string' ? rawExpiry.trim() || null : null,
      // FortiOS reports no expired yes/no verdict of its own, unlike PAN-OS —
      // left null so deviceHealth derives it from the date rather than us
      // inventing a verdict the device never gave.
      expired: null,
      authcode: null,
    });
  }

  // `get system fortiguard` exposes per-SERVICE entitlements as
  // '<svc>-license: Contract' + '<svc>-expiration: Tue Jul 24 2029'.
  if (typeof fortiguardText === 'string' && fortiguardText.trim() !== '') {
    const fields = {};
    for (const line of fortiguardText.split('\n')) {
      const m = line.match(/^\s*([a-z0-9-]+)\s*:\s*(.*?)\s*$/i);
      if (m) fields[m[1].toLowerCase()] = m[2];
    }
    for (const key of Object.keys(fields)) {
      const svc = key.match(/^(.*)-expiration$/);
      if (!svc) continue;
      const name = svc[1];
      const rawExpiry = fields[key];
      const licenceType = fields[`${name}-license`] || null;
      const label = name.replace(/-/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
      const dedupeKey = `fg:${label}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      licenses.push({
        feature: label,
        description: licenceType ? `FortiGuard ${licenceType.trim()}` : 'FortiGuard service',
        serial: null,
        issuedAt: null,
        expiresAt: parseFortiDate(rawExpiry),
        expiresRaw: typeof rawExpiry === 'string' ? rawExpiry.trim() || null : null,
        expired: null,
        authcode: null,
      });
    }
  }

  return { licenses };
}

// The SAME `diagnose autoupdate versions` output also carries signature
// versions and their last-update timestamps, so content freshness comes free —
// no extra device command. Only components that map cleanly onto the canonical
// component names are emitted; the rest are already visible as licence rows.
const FORTI_CONTENT_COMPONENTS = {
  'virus definitions': 'av',
  'attack definitions': 'threat',
  'application definitions': 'app',
};

function parseFortinetContentVersions(autoupdateText) {
  const out = [];
  for (const block of autoupdateBlocks(autoupdateText)) {
    const component = FORTI_CONTENT_COMPONENTS[block.name.toLowerCase()];
    if (!component) continue;
    const version = (block.fields['version'] || '').replace(/\s+signed$/i, '').trim();
    // '0.00000' is FortiOS's "never installed" marker, same treatment as
    // PAN-OS's '0' — not a real version, so not stored as one.
    if (!version || /^0\.0+$/.test(version)) continue;
    const releasedAt = parseFortiDateTime(block.fields['last updated']);
    out.push({ component, version, releasedAt });
  }
  return out;
}

// 'Tue Aug  4 17:01:36 2026' -> ISO string, or null. Note the DOUBLE space
// before single-digit days, which is why this splits on \s+ rather than ' '.
function parseFortiDateTime(raw) {
  if (typeof raw !== 'string') return null;
  const m = raw.trim().match(/^(?:[A-Za-z]{3}\s+)?([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})$/);
  if (!m) return null;
  const month = FORTI_MONTHS[m[1].toLowerCase()];
  if (!month) return null;
  const iso = `${m[6]}-${String(month).padStart(2, '0')}-${String(Number(m[2])).padStart(2, '0')}T${m[3]}:${m[4]}:${m[5]}Z`;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

// ---------------------------------------------------------------------------
// HA status (added 2026-08-04)
// ---------------------------------------------------------------------------
// `get system ha status` — live-verified on all 5 FortiGates in this fleet,
// every one of which returns `Mode: Standalone`:
//
//   HA Health Status: OK
//   Model: FortiGate-60F
//   Mode: Standalone
//   Group Name:
//   Group ID: 0
//   ...
//   number of member: 0
//
// ⛔ SCOPE, deliberately asymmetric and it matters:
//   - STANDALONE detection is LIVE-VERIFIED. `Mode: Standalone` is recorded as
//     the positive fact { enabled: false }, exactly as a standalone PAN-OS box
//     is — so these devices stop reading as "Not collected", which wrongly
//     implied SecVault had never asked.
//   - CLUSTER parsing is NOT live-verified: no HA-enabled FortiGate exists in
//     this deployment. The cluster branch therefore records only what the
//     header lines state plainly (mode, group name/id, health) and leaves every
//     PEER field null rather than inventing a shape. `raw` keeps the whole
//     output so the first real cluster can be used to finish this properly,
//     the same log-and-confirm discipline the rest of this adapter follows.
//     A null peer_state makes deviceHealth report 'degraded' with an explicit
//     "No peer state reported" reason, which is honest — SecVault genuinely
//     cannot vouch for that pair yet — rather than a confident "healthy".
function parseFortinetHaStatus(text) {
  if (typeof text !== 'string' || text.trim() === '') return null;
  if (looksLikeCliError(text)) return null;

  const fields = {};
  for (const line of text.split('\n')) {
    const m = line.match(/^\s*([A-Za-z][A-Za-z0-9 #/_-]*?)\s*:\s*(.*?)\s*$/);
    if (m) fields[m[1].trim().toLowerCase()] = m[2];
  }

  const mode = (fields['mode'] || '').trim();
  if (!mode) return null; // no Mode line at all — unrecognized, don't guess

  const raw = { source: 'get system ha status', health: fields['ha health status'] || null };

  if (/^standalone$/i.test(mode)) {
    return {
      enabled: false, mode: null, groupId: null, localState: null, peerState: null,
      peerMgmtIp: null, peerSerial: null, peerConnectionStatus: null, configSyncState: null,
      lastNonfunctionalReason: null, versionCompatOk: null, versionCompat: null, raw,
    };
  }

  // Cluster — header facts only, peer detail deliberately left null (see above).
  raw.unverifiedClusterShape = true;
  raw.groupName = fields['group name'] || null;
  raw.memberCount = fields['number of member'] || null;
  raw.clusterUptime = fields['cluster uptime'] || null;
  raw.text = text.slice(0, 4000);
  return {
    enabled: true,
    mode,
    groupId: fields['group id'] || null,
    localState: null,
    peerState: null,
    peerMgmtIp: null,
    peerSerial: null,
    peerConnectionStatus: null,
    configSyncState: null,
    lastNonfunctionalReason: null,
    versionCompatOk: null,
    versionCompat: null,
    raw,
  };
}

// ---------------------------------------------------------------------------
// Performance metrics (added 2026-08-04)
// ---------------------------------------------------------------------------
// `get system performance status` — live-verified on TSR-TL and TUS. Gives CPU,
// memory, sessions and uptime in ONE command over the management SSH session
// SecVault already has, replacing SNMP for this vendor: no snmp credential, no
// `snmp_enabled` flag, and none of the doc-derived-OID uncertainty that forces
// `lowConfidence` elsewhere.
//
//   CPU states: 6% user 0% system 0% nice 94% idle 0% iowait 0% irq 0% softirq
//   CPU0 states: ...                          <- per-core lines, IGNORED
//   Memory: 1963828k total, 1386660k used (70.6%), 359888k free (18.3%), ...
//   Average sessions: 345 sessions in 1 minute, ...
//   Uptime: 16 days,  4 hours,  57 minutes
//
// ⛔ CPU is taken from the FIRST `CPU states:` line, which is the aggregate
// across all cores. The per-core `CPU0/CPU1/...` lines that follow must be
// skipped — averaging them would double-count, and picking one would be
// arbitrary (live: TSR-TL's aggregate read 6% while CPU1 alone read 44%).
// Derived as 100 - idle rather than summing user+system+nice, so any state
// category this firmware reports that we don't know about is still accounted
// for instead of silently dropped.
function parseFortinetPerformanceStatus(text) {
  const empty = { cpuPercent: null, memoryPercent: null, sessionCount: null, uptimeSeconds: null };
  if (typeof text !== 'string' || text.trim() === '') return empty;
  if (looksLikeCliError(text)) return empty;

  const out = { ...empty };

  // Aggregate CPU only: the first line is `CPU states:`, per-core lines are
  // `CPU<n> states:` and are deliberately excluded by the anchored regex.
  const cpu = text.match(/^\s*CPU states:\s*(.+)$/m);
  if (cpu) {
    const idle = cpu[1].match(/(\d+(?:\.\d+)?)%\s*idle/i);
    if (idle) {
      const v = 100 - Number(idle[1]);
      if (Number.isFinite(v) && v >= 0 && v <= 100) out.cpuPercent = Math.round(v * 100) / 100;
    }
  }

  // `Memory: 1963828k total, 1386660k used (70.6%), ...` — the device states
  // the percentage directly, so it is read rather than recomputed.
  const mem = text.match(/^\s*Memory:.*?used\s*\((\d+(?:\.\d+)?)%\)/m);
  if (mem) {
    const v = Number(mem[1]);
    if (Number.isFinite(v) && v >= 0 && v <= 100) out.memoryPercent = v;
  }

  // Session count: the 1-minute average is the closest equivalent to SNMP's
  // instantaneous gauge. `Maximal sessions` is a peak, not a current value, so
  // using it would consistently overstate load.
  const sess = text.match(/^\s*Average sessions:\s*(\d+)\s*sessions? in 1 minute/mi);
  if (sess) {
    const v = Number(sess[1]);
    if (Number.isInteger(v)) out.sessionCount = v;
  }

  // `Uptime: 16 days,  4 hours,  57 minutes` (note the irregular spacing).
  const up = text.match(/^\s*Uptime:\s*(?:(\d+)\s*days?)?[,\s]*(?:(\d+)\s*hours?)?[,\s]*(?:(\d+)\s*minutes?)?/mi);
  if (up && (up[1] || up[2] || up[3])) {
    out.uptimeSeconds = (Number(up[1] || 0) * 86400) + (Number(up[2] || 0) * 3600) + (Number(up[3] || 0) * 60);
  }

  return out;
}

module.exports = {
  parseFortinetHaStatus,
  parseFortinetPerformanceStatus,
  parseConfigTree,
  findBlock,
  findBlockDeep,
  findBlocksDeep,
  flattenSettings,
  flattenEntries,
  parseSystemStatus,
  isMultiVdom,
  countActiveVpnSessions,
  parseVpnSslMonitorSessions,
  parseIpsecTunnelList,
  vdomNamesFromConfigText,
  isSafeVdomName,
  policiesFromConfigText,
  parseFullConfiguration,
  redactConfig,
  looksLikeConfig,
  looksLikeCliError,
  // getObjects() support (named object catalog)
  ipMaskToPrefixLength,
  entriesFromConfigText,
  addressEntryToNamedAddress,
  groupEntryToNamedGroup,
  serviceEntryToNamedService,
  // exported for testing / reuse, not part of the documented contract
  tokenize,
  countUnescapedQuotes,
  entryToPolicyObject,
  isSecretKey,
  redactSetLine,
  scalarToken,
  sslVpnSectionBody,
  buildColumnSlicer,
  parseSslVpnTable,
  parseIoBytes,
  durationToSeconds,
  parseFortinetInterfacesOutput,
  parseFortinetRoutingTableOutput,
  parseFortinetNatRulesOutput,
  parseFortinetLicenseOutput,
  parseFortinetContentVersions,
  parseFortiDate,
};
