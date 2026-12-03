'use strict';

// tests/indicatorMatch.test.js
//
// lib/syslog/indicatorMatch.js runs per event inside the collector's flush, at
// ~810 events/sec, immediately after the insert that is the only thing between
// a datagram and permanent loss. So the properties worth pinning are not
// "does an obvious hit hit" — a live plant proves that, and the proposal's
// acceptance step is exactly that plant. They are the ones a live run can
// NEVER exercise on demand:
//
//   * every "we could not read this" branch. CLAUDE.md's Testing section says
//     in terms that this is what a test here is FOR, because a failed read
//     recorded as an affirmative value is the bug that regresses silently
//     while every signal stays green.
//   * that nothing throws. A throw here takes the flush and the spool file.
//   * that an ambiguous address is REFUSED rather than reinterpreted —
//     '192.168.010.1' silently became 192.168.8.1 once already in this
//     product, in the console-address validator.
//   * that the day key is derived from LOCAL parts, which is unfalsifiable in
//     a UTC process and so is driven through child processes with TZ set.
//   * that the group key cannot collide, including on values that contain the
//     separator itself — these values come off the wire.

const test = require('node:test');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const { stripComments } = require('./stripComments');

const MODULE_PATH = path.join(__dirname, '..', 'lib', 'syslog', 'indicatorMatch.js');

const {
  INDICATOR_TYPES,
  MATCHED_FIELDS,
  normaliseHost,
  normaliseIp,
  normaliseIndicatorValue,
  buildIndicatorIndex,
  matchEvent,
  aggregateHits,
} = require('../lib/syslog/indicatorMatch');

const UUID_A = '11111111-1111-4111-8111-111111111111';
const UUID_B = '22222222-2222-4222-8222-222222222222';
const DEV_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const DEV_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

// The event shape is buildEvent()'s output. Every field below is nullable
// there by design, which is the whole reason this file leans on the absent
// cases.
function evt(over) {
  return Object.assign({
    receivedAt: new Date('2026-11-30T10:00:00Z'),
    eventAt: null,
    sourceIp: '10.0.0.1',
    deviceId: DEV_A,
    vendor: 'paloalto',
    action: 'block-url',
    srcIp: null,
    dstIp: null,
    srcPort: null,
    dstPort: null,
    protocol: null,
    srcUser: null,
    logClass: 'threat',
    logSubtype: 'url',
    urlHostname: null,
    message: null,
  }, over);
}

function indexOf(...rows) {
  return buildIndicatorIndex(rows);
}

// ───────────────────────────────────────────────────────────── normaliseHost

describe('normaliseHost: the one comparable form, or null', () => {
  it('lowercases and keeps a bare name', () => {
    assert.equal(normaliseHost('Viewpoint3dEarth.com'), 'viewpoint3dearth.com');
    assert.equal(normaliseHost('  EVIL.example.COM  '), 'evil.example.com');
  });

  it('accepts a bare label — a hostname indicator need not look like a domain', () => {
    // Deliberate: an intranet host or a Windows name is a legitimate
    // indicator, and the Phase 2 indicator set contained bare prefixes.
    assert.equal(normaliseHost('fileserver'), 'fileserver');
  });

  it('takes everything before the FIRST slash — Palo Alto writes "host/path"', () => {
    assert.equal(normaliseHost('evil.com/a/b/c'), 'evil.com');
    assert.equal(normaliseHost('evil.com/'), 'evil.com');
    // PAN truncates the whole URL at 255 chars, so a half-eaten path is
    // routine rather than exceptional.
    assert.equal(normaliseHost('evil.com/download/payload.ex'), 'evil.com');
  });

  it('strips a trailing :port', () => {
    assert.equal(normaliseHost('evil.com:8080'), 'evil.com');
    assert.equal(normaliseHost('EVIL.com:443/x'), 'evil.com');
  });

  it('does NOT strip a port-looking tail from an IPv6 literal', () => {
    // What remains carries colons of its own, so there is nothing safe to cut.
    assert.equal(normaliseHost('::1'), '::1');
    assert.equal(normaliseHost('fe80::1:443'), 'fe80::1:443');
    assert.equal(normaliseHost('[::1]:443'), '[::1]:443');
  });

  it('strips exactly ONE trailing dot', () => {
    assert.equal(normaliseHost('evil.com.'), 'evil.com');
    // Two is not tidied into a match: the value is visibly odd and stays so.
    assert.equal(normaliseHost('evil.com..'), 'evil.com.');
  });

  it('port and path and trailing dot together', () => {
    assert.equal(normaliseHost('  EVIL.com.:8443/path/to/thing  '), 'evil.com');
  });

  // ── the "could not measure" cases ──────────────────────────────────────
  it('returns null — never the empty string — for an unreadable host', () => {
    for (const bad of ['', '   ', '\t\n', '/', '/path', '/path/to/x', '.', './']) {
      assert.equal(normaliseHost(bad), null, `expected null for ${JSON.stringify(bad)}`);
    }
  });

  it('a value that was only a path yields null, not an empty key', () => {
    const r = normaliseHost('/images/a.png');
    assert.equal(r, null);
    assert.notEqual(r, '', 'an empty string is a value; absence must be null');
  });

  it('a dots-only leftover is kept verbatim, not tidied into something plausible', () => {
    // '..' loses exactly one trailing dot and leaves '.', which is not a host
    // and matches nothing unless somebody literally entered '.' as an
    // indicator. Recorded rather than special-cased: the alternative is extra
    // domain validation, and a hostname indicator may legitimately be a bare
    // label, so there is no shape rule to lean on.
    assert.equal(normaliseHost('..'), '.');
    assert.equal(normaliseHost('.'), null);
  });

  it('refuses a host portion containing whitespace', () => {
    assert.equal(normaliseHost('trusted.com evil.com'), null);
    assert.equal(normaliseHost('trusted.com evil.com/x'), null);
    assert.equal(normaliseHost('a\tb'), null);
  });

  it('a path containing whitespace does not disqualify a readable host', () => {
    // The path half is junk by construction; the host half is what is matched.
    assert.equal(normaliseHost('evil.com/some path/x'), 'evil.com');
  });

  it('returns null for every non-string, rather than coercing one', () => {
    for (const bad of [null, undefined, 0, 1, 42, NaN, true, false, {}, [], ['evil.com'], () => {}, Symbol('x')]) {
      assert.equal(normaliseHost(bad), null, `expected null for ${String(bad)}`);
    }
  });

  it('never truncates — an over-long host matches nothing rather than colliding', () => {
    // Truncating to the column's 255 chars would let a 300-char hostname
    // collide with a 255-char indicator: a FABRICATED match, the one
    // direction this module may not fail in.
    const long = `${'a'.repeat(300)}.com`;
    assert.equal(normaliseHost(long), long);
    assert.equal(normaliseHost(long).length, 304);
  });
});

// ─────────────────────────────────────────────────────────────── normaliseIp

describe('normaliseIp: address-shaped or null', () => {
  it('⛔ a `::`-compressed address with an IPv4 tail canonicalises, and used not to', () => {
    // The quad is cut off and the remainder re-split. When the quad abutted the
    // compression the remainder IS `::`, and the code stripped one character
    // from it — leaving a lone `:`, an empty group, and `null`. So every
    // address in this spelling was refused on BOTH sides of the comparison: an
    // indicator typed this way was counted in `rejected` and never armed, and
    // an event logged this way normalised to null, missing the `ips` bucket and
    // storing a null address on any other indicator's hit row for that event.
    assert.equal(normaliseIp('::192.168.1.1'), '0:0:0:0:0:0:c0a8:101');
    assert.equal(normaliseIp('::13.1.68.3'), '0:0:0:0:0:0:d01:4403');
    // The RFC 6052 NAT64 well-known prefix, which is the realistic one.
    assert.equal(normaliseIp('64:ff9b::1.2.3.4'), '64:ff9b:0:0:0:0:102:304');
    // ⛔ THE TWO SPELLINGS OF ONE ADDRESS MUST AGREE. That they did not is the
    // defect; asserting equality rather than a literal is what keeps it fixed
    // if the canonical form is ever rendered differently.
    assert.equal(
      normaliseIp('::192.168.1.1'),
      normaliseIp('0:0:0:0:0:0:192.168.1.1'),
      'a compressed address and its expansion are the same address',
    );
    // ⛔ THE CASE THAT ALWAYS WORKED MUST KEEP WORKING — an explicit group sits
    // between the compression and the quad, which is why the bug survived: it
    // is the one spelling the docstring named.
    assert.equal(normaliseIp('::ffff:1.2.3.4'), '0:0:0:0:0:ffff:102:304');
    // And nothing malformed was let in by widening it.
    assert.equal(normaliseIp('::1.2.3'), null);
    assert.equal(normaliseIp('::999.1.1.1'), null);
    assert.equal(normaliseIp(':::1.2.3.4'), null);
    assert.equal(normaliseIp('::01.2.3.4'), null, 'a leading-zero octet is still refused');
  });

  it('accepts a dotted quad', () => {
    assert.equal(normaliseIp('8.8.8.8'), '8.8.8.8');
    assert.equal(normaliseIp(' 192.168.1.1 '), '192.168.1.1');
    assert.equal(normaliseIp('0.0.0.0'), '0.0.0.0');
    assert.equal(normaliseIp('255.255.255.255'), '255.255.255.255');
  });

  it('⛔ REFUSES a leading zero rather than reinterpreting it', () => {
    // CLAUDE.md: '192.168.010.1' was ACCEPTED by the console-address
    // validator and saved as 192.168.8.1, because a leading zero makes the
    // WHATWG URL parser read the octet as OCTAL. Two plausible readings, so
    // this module is entitled to neither.
    assert.equal(normaliseIp('192.168.010.1'), null);
    assert.equal(normaliseIp('0177.0.0.1'), null);
    assert.equal(normaliseIp('00.0.0.0'), null);
    assert.equal(normaliseIp('010.010.010.010'), null);
    assert.equal(normaliseIp('1.2.3.08'), null);
  });

  it('a leading-zero spelling can never become the address it resembles', () => {
    // The pair that matters: these must not collapse onto one key.
    assert.notEqual(normaliseIp('192.168.010.1'), normaliseIp('192.168.8.1'));
    assert.notEqual(normaliseIp('0177.0.0.1'), normaliseIp('127.0.0.1'));
  });

  it('refuses an out-of-range octet and a wrong shape', () => {
    for (const bad of ['256.1.1.1', '1.1.1.256', '999.1.1.1', '1.2.3', '1.2.3.4.5',
      '1.2.3.', '.1.2.3', '1..2.3', 'a.b.c.d', '1.2.3.-4', '3232235777', '0x7f000001']) {
      assert.equal(normaliseIp(bad), null, `expected null for ${bad}`);
    }
  });

  it('⛔ refuses CIDR — ranges are Phase 2b, and this is not one', () => {
    // Accepting the syntax here would silently treat 10.0.0.0/8 as one host
    // out of sixteen million and report that as range coverage.
    assert.equal(normaliseIp('10.0.0.0/8'), null);
    assert.equal(normaliseIp('192.168.1.0/24'), null);
    assert.equal(normaliseIp('2001:db8::/32'), null);
  });

  it('strips surrounding brackets and a %zone', () => {
    assert.equal(normaliseIp('[2001:db8::1]'), '2001:db8:0:0:0:0:0:1');
    assert.equal(normaliseIp('fe80::1%eth0'), 'fe80:0:0:0:0:0:0:1');
    assert.equal(normaliseIp('[fe80::1%eth0]'), 'fe80:0:0:0:0:0:0:1');
    // The zone names an interface, not an address: both links are one address.
    assert.equal(normaliseIp('fe80::1%eth0'), normaliseIp('fe80::1%eth1'));
  });

  it('⛔ CANONICALISES IPv6 — the Phase 1 hole, closed (v2.239.0)', () => {
    // These assertions are the INVERSE of the ones they replace. Phase 1
    // lowercased and stopped, so '2001:0db8::1' and '2001:db8::1' were two
    // keys and an indicator typed in one spelling missed an event written in
    // the other — a silent false negative, pinned at the time as a stated
    // under-report rather than left to be discovered.
    assert.equal(normaliseIp('2001:0db8::1'), normaliseIp('2001:db8::1'));
    assert.equal(normaliseIp('2001:DB8::1'), '2001:db8:0:0:0:0:0:1');
    assert.equal(normaliseIp('::1'), '0:0:0:0:0:0:0:1');
    assert.equal(normaliseIp('::'), '0:0:0:0:0:0:0:0');
    assert.equal(normaliseIp('0:0:0:0:0:0:0:1'), '0:0:0:0:0:0:0:1');
    // Every spelling of the loopback is ONE key.
    const loopback = new Set([normaliseIp('::1'), normaliseIp('0::1'),
      normaliseIp('0:0:0:0:0:0:0:1'), normaliseIp('[::1]'), normaliseIp('::0001')]);
    assert.equal(loopback.size, 1, `one address, ${loopback.size} keys`);
  });

  it('an embedded IPv4 tail is read, not refused', () => {
    // How a v4-mapped address is written everywhere; reading it as "not an
    // address" would refuse a real one. ffff:c0a8:0101 == 192.168.1.1.
    assert.equal(normaliseIp('::ffff:192.168.1.1'), '0:0:0:0:0:ffff:c0a8:101');
    assert.equal(normaliseIp('::ffff:192.168.1.1'), normaliseIp('::ffff:c0a8:101'));
    // And the embedded quad obeys the same leading-zero refusal.
    assert.equal(normaliseIp('::ffff:192.168.010.1'), null);
  });

  it('⛔ a MALFORMED IPv6 literal is now REFUSED, where Phase 1 armed a dead key', () => {
    // An unmatchable key and a refusal have the same effect on matching and
    // very different effects on what an operator can find out: a refusal is
    // counted by the collector's post-refresh warning, a dead key is not.
    for (const bad of ['1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7', '::1::2', '1:2:3:4:5:6:7::8',
      'g::1', '12345::1', '2001:db8:::1', ':::', '1:2:3:4:5:6:7:8:', '::ffff:1.2.3']) {
      assert.equal(normaliseIp(bad), null, `expected null for ${bad}`);
    }
  });

  it('⛔ a LONE bracket is refused — stripping one would FABRICATE an address', () => {
    // ⛔ THE BRACKET STRIP IS GUARDED BY `&&`, AND NOTHING PINNED IT. The old
    // fixtures were '[', ']' and '[]': two fail the length guard and '[]'
    // behaves identically either way, so none reaches the branch. Measured
    // with `&&` mutated to `||`:
    //     '[2001:db8::1'  null -> '2001:db8::'
    //     '2001:db8::1]'  null -> '001:db8::1'
    // Both mutants are DIFFERENT, WELL-FORMED keys that can collide with a
    // real indicator — a fabricated match, which `normaliseIp`'s own comment
    // names as the one direction this file may not fail in. A miss would have
    // been survivable; this is not.
    for (const bad of ['[2001:db8::1', '2001:db8::1]', '[8.8.8.8', '8.8.8.8]',
      '[fe80::1', 'fe80::1]', '[[::1]]']) {
      assert.equal(normaliseIp(bad), null, `expected null for ${bad}`);
    }
    // The control: BOTH brackets still strip, so the refusal above is a
    // refusal and not a broken parser.
    assert.equal(normaliseIp('[2001:db8::1]'), '2001:db8:0:0:0:0:0:1');
    assert.equal(normaliseIp('[8.8.8.8]'), '8.8.8.8');
  });

  it('returns null for an unreadable or empty value, never a sentinel', () => {
    for (const bad of ['', '   ', '[', ']', '[]', '%eth0', '[%eth0]', '1.2.3.4 5.6.7.8',
      'unknown', '-', 'g::1', 'evil.com']) {
      const r = normaliseIp(bad);
      assert.equal(r, null, `expected null for ${JSON.stringify(bad)}`);
    }
  });

  it('a trailing newline is whitespace and trims, not a refusal', () => {
    assert.equal(normaliseIp(' 8.8.8.8\n'), '8.8.8.8');
  });

  it('returns null for every non-string', () => {
    for (const bad of [null, undefined, 0, 134744072, true, {}, [], ['8.8.8.8'], () => {}]) {
      assert.equal(normaliseIp(bad), null, `expected null for ${String(bad)}`);
    }
  });
});

// ──────────────────────────────────────────── normaliseIndicatorValue

describe('normaliseIndicatorValue: dispatch, and no fallback', () => {
  it('dispatches on the declared type', () => {
    assert.equal(normaliseIndicatorValue(INDICATOR_TYPES.DOMAIN, 'EVIL.com:80/x'), 'evil.com');
    assert.equal(normaliseIndicatorValue(INDICATOR_TYPES.IP, ' 8.8.8.8 '), '8.8.8.8');
  });

  it('⛔ an unrecognised type matches NOTHING and does not fall back to a host', () => {
    // A fallback would quietly demote one type to another: a suffix read as
    // an exact domain matches almost nothing, a CIDR read as an exact address
    // matches nothing at all, so the watchlist would report itself as watching
    // something it was not. Note the case variants — the comparison is exact.
    for (const type of ['domain_prefix', 'hostname_suffix', 'url', 'regex', 'DOMAIN',
      'ip ', 'Domain_Suffix', '', null, undefined, 0, {}]) {
      assert.equal(
        normaliseIndicatorValue(type, 'evil.com'),
        null,
        `type ${JSON.stringify(type)} must not match`
      );
    }
  });

  it('a readable type with an unreadable value is still null', () => {
    assert.equal(normaliseIndicatorValue(INDICATOR_TYPES.DOMAIN, '/path'), null);
    assert.equal(normaliseIndicatorValue(INDICATOR_TYPES.IP, '192.168.010.1'), null);
  });
});

// ────────────────────────────────────────────────────── buildIndicatorIndex

describe('buildIndicatorIndex: a row it cannot read is skipped, never defaulted', () => {
  it('indexes both types and reports its size', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' },
      { id: UUID_B, indicatorType: 'ip', valueNormalised: '8.8.8.8' }
    );
    assert.equal(ix.size, 2);
    assert.equal(ix.isEmpty(), false);
    assert.equal(ix.domains.get('evil.com'), UUID_A);
    assert.equal(ix.ips.get('8.8.8.8'), UUID_B);
  });

  it('⛔ SKIPS a row whose valueNormalised is null, empty or absent', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'domain', valueNormalised: null },
      { id: UUID_A, indicatorType: 'domain', valueNormalised: '' },
      { id: UUID_A, indicatorType: 'domain', valueNormalised: '   ' },
      { id: UUID_A, indicatorType: 'domain' },
      { id: UUID_B, indicatorType: 'ip', valueNormalised: null },
      { id: UUID_B, indicatorType: 'ip', valueNormalised: '' }
    );
    assert.equal(ix.size, 0);
    assert.equal(ix.isEmpty(), true);
    // The dangerous shape: an empty-string key that an event with no hostname
    // could match. It must not exist.
    assert.equal(ix.domains.has(''), false);
    assert.equal(ix.ips.has(''), false);
  });

  it('an empty-key indicator cannot be matched by an event with no hostname', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'domain', valueNormalised: '' });
    assert.deepEqual(matchEvent(evt({ urlHostname: '' }), ix), []);
    assert.deepEqual(matchEvent(evt({ urlHostname: null }), ix), []);
  });

  it('skips a row with no usable id — a hit needs a real FK', () => {
    const ix = indexOf(
      { id: null, indicatorType: 'domain', valueNormalised: 'evil.com' },
      { id: '', indicatorType: 'domain', valueNormalised: 'evil2.com' },
      { id: '   ', indicatorType: 'domain', valueNormalised: 'evil3.com' },
      { indicatorType: 'domain', valueNormalised: 'evil4.com' },
      { id: 42, indicatorType: 'domain', valueNormalised: 'evil5.com' }
    );
    assert.equal(ix.size, 0);
  });

  it('skips a row whose type has no matcher at all', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'domain_prefix', valueNormalised: 'evil.com' },
      { id: UUID_B, indicatorType: 'url', valueNormalised: 'http://evil.com/x' },
      { id: UUID_A, indicatorType: 'regex', valueNormalised: '.*evil.*' },
      { id: UUID_B, indicatorType: 'Domain_Suffix', valueNormalised: 'evil.com' }
    );
    assert.equal(ix.size, 0);
  });

  it('re-normalises the stored key, so an unnormalised row is not a dead indicator', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'domain', valueNormalised: 'EVIL.com.:443/x' },
      { id: UUID_B, indicatorType: 'ip', valueNormalised: '[2001:DB8::1]' }
    );
    assert.equal(ix.domains.get('evil.com'), UUID_A);
    // ⛔ AND THIS IS ALSO THE PHASE 1 -> PHASE 2 MIGRATION. A key stored under
    // the old compressed form is re-normalised at every index build, so an
    // IPv6 indicator armed before v2.239.0 starts matching again rather than
    // sitting dead in the table — which is only a free migration because the
    // normaliser is idempotent and the index is rebuilt every 5 minutes.
    assert.equal(ix.ips.get('2001:db8:0:0:0:0:0:1'), UUID_B);
    assert.equal(ix.ips.get('2001:db8::1'), undefined);
  });

  it('re-normalising is idempotent over an already-normalised value', () => {
    const once = indexOf({ id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' });
    const twice = indexOf({ id: UUID_A, indicatorType: 'domain', valueNormalised: normaliseHost('evil.com') });
    assert.deepEqual([...once.domains.keys()], [...twice.domains.keys()]);
  });

  it('FIRST row wins on a duplicate key — row order never decides silently', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' },
      { id: UUID_B, indicatorType: 'domain', valueNormalised: 'EVIL.COM' }
    );
    assert.equal(ix.size, 1);
    assert.equal(ix.domains.get('evil.com'), UUID_A);
  });

  it('the two namespaces are separate: one value can be both a domain and an ip', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'domain', valueNormalised: '8.8.8.8' },
      { id: UUID_B, indicatorType: 'ip', valueNormalised: '8.8.8.8' }
    );
    assert.equal(ix.size, 2);
    assert.equal(ix.domains.get('8.8.8.8'), UUID_A);
    assert.equal(ix.ips.get('8.8.8.8'), UUID_B);
  });

  it('an unreadable rows argument yields an EMPTY index rather than throwing', () => {
    for (const bad of [null, undefined, 0, 'rows', {}, { length: 3 }, () => {}]) {
      const ix = buildIndicatorIndex(bad);
      assert.equal(ix.size, 0);
      assert.equal(ix.isEmpty(), true);
    }
  });

  it('tolerates non-object rows mixed in', () => {
    const ix = indexOf(null, undefined, 7, 'x', [], { id: UUID_A, indicatorType: 'ip', valueNormalised: '8.8.8.8' });
    assert.equal(ix.size, 1);
  });

  it('the index is frozen, so the hot path cannot have its shape rewritten', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'ip', valueNormalised: '8.8.8.8' });
    assert.equal(Object.isFrozen(ix), true);
  });
});

// ─────────────────────────────────────────────────────────────── matchEvent

describe('matchEvent: at most one hit per field', () => {
  it('matches a hostname, and reports what was SEEN', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' });
    const hits = matchEvent(evt({ urlHostname: 'EVIL.com:443/payload' }), ix);
    assert.equal(hits.length, 1);
    assert.equal(hits[0].indicatorId, UUID_A);
    assert.equal(hits[0].matchedField, MATCHED_FIELDS.URL_HOSTNAME);
    assert.equal(hits[0].observedValue, 'evil.com');
    assert.equal(hits[0].deviceId, DEV_A);
    assert.equal(hits[0].action, 'block-url');
    assert.equal(hits[0].logClass, 'threat');
    assert.equal(hits[0].logSubtype, 'url');
    assert.ok(hits[0].at instanceof Date);
  });

  it('matches dst_ip and src_ip', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'ip', valueNormalised: '8.8.8.8' });
    const dst = matchEvent(evt({ dstIp: '8.8.8.8' }), ix);
    assert.equal(dst.length, 1);
    assert.equal(dst[0].matchedField, MATCHED_FIELDS.DST_IP);
    const src = matchEvent(evt({ srcIp: '8.8.8.8' }), ix);
    assert.equal(src.length, 1);
    assert.equal(src[0].matchedField, MATCHED_FIELDS.SRC_IP);
  });

  it('⛔ ONE indicator on TWO fields is TWO hits — different observations', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'ip', valueNormalised: '8.8.8.8' });
    const hits = matchEvent(evt({ srcIp: '8.8.8.8', dstIp: '8.8.8.8' }), ix);
    assert.equal(hits.length, 2);
    assert.deepEqual(hits.map((h) => h.matchedField), [MATCHED_FIELDS.DST_IP, MATCHED_FIELDS.SRC_IP]);
    assert.deepEqual(new Set(hits.map((h) => h.indicatorId)), new Set([UUID_A]));
  });

  it('yields at most three hits, one per field', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' },
      { id: UUID_B, indicatorType: 'ip', valueNormalised: '8.8.8.8' }
    );
    const hits = matchEvent(evt({ urlHostname: 'evil.com', srcIp: '8.8.8.8', dstIp: '8.8.8.8' }), ix);
    assert.equal(hits.length, 3);
    assert.deepEqual(hits.map((h) => h.matchedField),
      [MATCHED_FIELDS.URL_HOSTNAME, MATCHED_FIELDS.DST_IP, MATCHED_FIELDS.SRC_IP]);
  });

  it('src_ip and dst_ip on the hit are the NORMALISED forms, or null', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' });
    const hits = matchEvent(evt({ urlHostname: 'evil.com', srcIp: ' 10.0.0.5 ', dstIp: '192.168.010.1' }), ix);
    assert.equal(hits[0].srcIp, '10.0.0.5');
    // Unreadable as an address => null. The column is INET; a wrong value is
    // worse than an honest absence.
    assert.equal(hits[0].dstIp, null);
  });

  // ── the "could not measure" cases ──────────────────────────────────────
  it('⛔ an empty index yields [] and no fabricated zero', () => {
    const empty = buildIndicatorIndex([]);
    assert.deepEqual(matchEvent(evt({ urlHostname: 'evil.com', dstIp: '8.8.8.8' }), empty), []);
  });

  it('an index whose Maps exist but are empty yields []', () => {
    const handBuilt = { domains: new Map(), ips: new Map(), size: 0, isEmpty: () => false };
    assert.deepEqual(matchEvent(evt({ urlHostname: 'evil.com', dstIp: '8.8.8.8' }), handBuilt), []);
  });

  it('⛔ an index that LIES about being empty still matches — the Maps decide', () => {
    // The dangerous direction. If the emptiness decision were taken from a
    // supplied isEmpty(), a wrong or stale one would silently switch the whole
    // feature off with every signal still green — and a MISSED hit is the one
    // failure this module cannot recover from, because the event it described
    // ages out of syslog_events within the retention window.
    const liar = {
      domains: new Map([['evil.com', UUID_A]]),
      ips: new Map([['8.8.8.8', UUID_B]]),
      size: 2,
      isEmpty: () => true,
    };
    assert.equal(matchEvent(evt({ urlHostname: 'evil.com' }), liar).length, 1);
    assert.equal(matchEvent(evt({ dstIp: '8.8.8.8' }), liar).length, 1);
  });

  it('an index whose isEmpty() THROWS still matches', () => {
    const hostileIsEmpty = {
      domains: new Map([['evil.com', UUID_A]]),
      ips: new Map(),
      size: 1,
      isEmpty() { throw new Error('hostile isEmpty'); },
    };
    let hits;
    assert.doesNotThrow(() => { hits = matchEvent(evt({ urlHostname: 'evil.com' }), hostileIsEmpty); });
    assert.equal(hits.length, 1);
  });

  it('a missing or unreadable index yields [] rather than throwing', () => {
    // ⛔ THE `{get, size}` IMPOSTOR IS THE ONE THAT MATTERS. Without it,
    // mutating `instanceof Map` to a duck-type test on `.get` stayed GREEN:
    // the Set fixture has no `.get` and is refused either way, so nothing
    // distinguished the two. An impostor that LOOKS like a Map and answers
    // every lookup would have matched every event against a fabricated id.
    for (const bad of [null, undefined, 0, 'index', {}, [], { domains: null, ips: null },
      { domains: {}, ips: {} }, { domains: new Set(['evil.com']), ips: new Set() },
      { domains: { get: () => 'id-a', size: 1 }, ips: { get: () => 'id-b', size: 1 } },
      { domains: { get: () => 'id-a', size: 1, has: () => true }, ips: new Map() },
      { suffixes: { get: () => 'id-c', size: 1 }, maxSuffixLabels: 2 },
      { prefixes: { size: 1, [Symbol.iterator]: () => [['e', 'id-d']][Symbol.iterator]() } }]) {
      assert.deepEqual(matchEvent(evt({ urlHostname: 'evil.com' }), bad), [], `index ${String(bad)}`);
    }
  });

  it('⛔ a null, absent or unreadable urlHostname yields no hit', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' });
    for (const host of [null, undefined, '', '   ', '/path', 'other.com', 0, {}, []]) {
      assert.deepEqual(
        matchEvent(evt({ urlHostname: host }), ix), [],
        `host ${JSON.stringify(host)} must not hit`
      );
    }
    // And the absent-field case, not merely the null one.
    const bare = evt({});
    delete bare.urlHostname;
    assert.deepEqual(matchEvent(bare, ix), []);
  });

  it('⛔ an ambiguous address does not match the address it resembles', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'ip', valueNormalised: '192.168.8.1' },
      { id: UUID_B, indicatorType: 'ip', valueNormalised: '127.0.0.1' }
    );
    assert.deepEqual(matchEvent(evt({ dstIp: '192.168.010.1' }), ix), []);
    assert.deepEqual(matchEvent(evt({ dstIp: '0177.0.0.1' }), ix), []);
    assert.deepEqual(matchEvent(evt({ srcIp: '192.168.010.1' }), ix), []);
    // The control: the real spelling still hits, so the refusal above is a
    // refusal and not a broken matcher.
    assert.equal(matchEvent(evt({ dstIp: '192.168.8.1' }), ix).length, 1);
  });

  it('a null event yields [] rather than throwing', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' });
    for (const bad of [null, undefined, 0, 'event', [], () => {}]) {
      assert.deepEqual(matchEvent(bad, ix), [], `event ${String(bad)}`);
    }
  });

  it('a null deviceId is carried through, never invented', () => {
    // An unmanaged firewall logging to us is a finding, not noise.
    const ix = indexOf({ id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' });
    const hits = matchEvent(evt({ urlHostname: 'evil.com', deviceId: null }), ix);
    assert.equal(hits.length, 1);
    assert.equal(hits[0].deviceId, null);
  });

  it('an empty-string srcUser/action is null, not an empty value', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' });
    const hits = matchEvent(evt({ urlHostname: 'evil.com', srcUser: '', action: '  ' }), ix);
    assert.equal(hits[0].srcUser, null);
    assert.equal(hits[0].action, null);
  });

  it('carries `at` through untouched, however bad it is', () => {
    // Validating it here would make aggregateHits' undatable count
    // permanently zero — the gap would stop being reportable.
    const ix = indexOf({ id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' });
    const bad = new Date('not a date');
    const hits = matchEvent(evt({ urlHostname: 'evil.com', receivedAt: bad }), ix);
    assert.ok(Number.isNaN(hits[0].at.getTime()));
  });
});

// ──────────────────────────────────────────────────────────── aggregateHits

function rawHit(over) {
  return Object.assign({
    indicatorId: UUID_A,
    deviceId: DEV_A,
    matchedField: MATCHED_FIELDS.DST_IP,
    observedValue: '8.8.8.8',
    srcIp: '10.0.0.5',
    srcUser: null,
    dstIp: '8.8.8.8',
    action: 'allow',
    logClass: 'traffic',
    logSubtype: null,
    at: new Date('2026-11-30T10:00:00Z'),
  }, over);
}

describe('aggregateHits: the database grain, counted once', () => {
  it('collapses repeats onto one row and sums the count', () => {
    const { rows, undatable } = aggregateHits([rawHit(), rawHit(), rawHit()]);
    assert.equal(undatable, 0);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].hitCount, 3);
  });

  it('takes min(firstSeenAt) and max(lastSeenAt), whatever order they arrive in', () => {
    const { rows } = aggregateHits([
      rawHit({ at: new Date('2026-11-30T12:00:00Z') }),
      rawHit({ at: new Date('2026-11-30T08:00:00Z') }),
      rawHit({ at: new Date('2026-11-30T10:00:00Z') }),
    ]);
    assert.equal(rows[0].firstSeenAt.toISOString(), '2026-11-30T08:00:00.000Z');
    assert.equal(rows[0].lastSeenAt.toISOString(), '2026-11-30T12:00:00.000Z');
    assert.ok(rows[0].firstSeenAt instanceof Date);
    assert.ok(rows[0].lastSeenAt instanceof Date);
  });

  it('each grain field splits the group', () => {
    const base = rawHit();
    const variants = [
      { indicatorId: UUID_B },
      { deviceId: DEV_B },
      { srcIp: '10.0.0.6' },
      { matchedField: MATCHED_FIELDS.SRC_IP },
      { observedValue: '1.1.1.1' },
      { at: new Date('2026-12-01T10:00:00Z') },
    ];
    for (const v of variants) {
      const { rows } = aggregateHits([base, rawHit(v)]);
      assert.equal(rows.length, 2, `${JSON.stringify(v)} must not merge`);
      assert.deepEqual(rows.map((r) => r.hitCount), [1, 1]);
    }
  });

  it('a non-grain field does NOT split the group', () => {
    const { rows } = aggregateHits([
      rawHit({ srcUser: 'alice' }),
      rawHit({ srcUser: 'bob' }),
    ]);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].hitCount, 2);
  });

  it('⛔ FIRST non-null wins, and a later null never erases a real value', () => {
    // The JS half of the upsert's COALESCE(EXCLUDED.x, indicator_hits.x).
    const { rows } = aggregateHits([
      rawHit({ srcUser: null, logSubtype: null, action: null }),
      rawHit({ srcUser: 'alice', logSubtype: 'forward', action: 'deny' }),
      rawHit({ srcUser: null, logSubtype: null, action: null }),
      rawHit({ srcUser: 'bob', logSubtype: 'local', action: 'allow' }),
    ]);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].srcUser, 'alice');
    assert.equal(rows[0].logSubtype, 'forward');
    assert.equal(rows[0].action, 'deny');
  });

  it('keeps the first non-null when it arrives first', () => {
    const { rows } = aggregateHits([
      rawHit({ srcUser: 'alice' }),
      rawHit({ srcUser: null }),
    ]);
    assert.equal(rows[0].srcUser, 'alice');
  });

  // ── the "could not measure" case ───────────────────────────────────────
  it('⛔ a hit whose date cannot be derived is DROPPED and COUNTED', () => {
    const { rows, undatable } = aggregateHits([
      rawHit(),
      rawHit({ at: new Date('nonsense') }),
      rawHit({ at: null }),
      rawHit({ at: undefined }),
      rawHit({ at: 'not a timestamp' }),
      rawHit({ at: {} }),
      rawHit({ at: NaN }),
      // ⛔ THE AWKWARD ONE: isoDay's string branch accepts this shape without a
      // Date round trip, so hit_date would be 'derivable' while the two
      // TIMESTAMPTZ columns could only hold an Invalid Date. Both are NOT NULL,
      // so a hit that can supply one and not the other is still a hit that
      // cannot be stored honestly.
      rawHit({ at: '2026-13-45' }),
    ]);
    assert.equal(rows.length, 1, 'only the datable hit becomes a row');
    assert.equal(rows[0].hitCount, 1, 'an undatable hit must not inflate a real row');
    assert.equal(undatable, 7);
    assert.ok(rows.every((r) => !Number.isNaN(r.firstSeenAt.getTime())),
      'no row may carry an Invalid Date as a measured timestamp');
  });

  it('⛔ an undatable hit is never dated to today', () => {
    // The two wrong answers were: lose the observation, or file it on a day it
    // did not happen — into a permanent table read as a timeline.
    const { rows, undatable } = aggregateHits([rawHit({ at: new Date('nonsense') })]);
    assert.deepEqual(rows, []);
    assert.equal(undatable, 1);
  });

  it('undatable is a COUNT, not a flag', () => {
    const many = Array.from({ length: 5 }, () => rawHit({ at: null }));
    assert.equal(aggregateHits(many).undatable, 5);
    assert.equal(aggregateHits([rawHit({ at: null })]).undatable, 1);
    assert.equal(aggregateHits([rawHit()]).undatable, 0);
    assert.equal(typeof aggregateHits([]).undatable, 'number');
  });

  it('an empty or unreadable input is {rows: [], undatable: 0}', () => {
    for (const bad of [[], null, undefined, 0, 'hits', {}, () => {}]) {
      const r = aggregateHits(bad);
      assert.deepEqual(r.rows, []);
      assert.equal(r.undatable, 0);
    }
  });

  it('a hit with no usable indicatorId is dropped and does NOT inflate undatable', () => {
    // Unreachable from matchEvent (whose id always comes from a validated Map
    // value). `undatable` means one specific thing and must stay readable.
    const { rows, undatable } = aggregateHits([
      rawHit({ indicatorId: null }),
      rawHit({ indicatorId: '' }),
      rawHit({ indicatorId: 42 }),
      null,
      'nonsense',
      rawHit(),
    ]);
    assert.equal(rows.length, 1);
    assert.equal(undatable, 0);
  });

  it('emits exactly the upsert row shape', () => {
    const { rows } = aggregateHits([rawHit()]);
    assert.deepEqual(Object.keys(rows[0]).sort(), [
      'action', 'deviceId', 'dstIp', 'firstSeenAt', 'hitCount', 'hitDate',
      'indicatorId', 'lastSeenAt', 'logClass', 'logSubtype', 'matchedField',
      'observedValue', 'srcIp', 'srcUser',
    ].sort());
    assert.match(rows[0].hitDate, /^\d{4}-\d{2}-\d{2}$/);
    assert.equal(typeof rows[0].hitCount, 'number');
  });
});

describe('aggregateHits: NULL-safe grouping, mirroring UNIQUE NULLS NOT DISTINCT', () => {
  it('⛔ two null deviceIds group TOGETHER', () => {
    // device_id is legitimately NULL for an unmatched sender. If these did not
    // group, every flush would write a separate row per occurrence for exactly
    // the senders we know least about.
    const { rows } = aggregateHits([
      rawHit({ deviceId: null }),
      rawHit({ deviceId: null }),
      rawHit({ deviceId: null }),
    ]);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].hitCount, 3);
    assert.equal(rows[0].deviceId, null);
  });

  it('a null deviceId does NOT group with a real uuid', () => {
    const { rows } = aggregateHits([
      rawHit({ deviceId: null }),
      rawHit({ deviceId: DEV_A }),
      rawHit({ deviceId: null }),
      rawHit({ deviceId: DEV_A }),
    ]);
    assert.equal(rows.length, 2);
    const byDevice = new Map(rows.map((r) => [r.deviceId, r.hitCount]));
    assert.equal(byDevice.get(null), 2);
    assert.equal(byDevice.get(DEV_A), 2);
  });

  it('⛔ a NULL deviceId does not group with an EMPTY-STRING one', () => {
    // The classic collision: with an empty-string null marker these two
    // tuples encode identically, so an unmatched sender's hits would be
    // merged with a row carrying a blank device id.
    const { rows } = aggregateHits([
      rawHit({ deviceId: null }),
      rawHit({ deviceId: '' }),
    ]);
    assert.equal(rows.length, 2);
    assert.deepEqual(rows.map((r) => r.hitCount), [1, 1]);
  });

  it('a null srcIp groups with other null srcIps and not with a real one', () => {
    const { rows } = aggregateHits([
      rawHit({ srcIp: null }), rawHit({ srcIp: null }), rawHit({ srcIp: '10.0.0.5' }),
    ]);
    assert.equal(rows.length, 2);
    const nullRow = rows.find((r) => r.srcIp === null);
    assert.equal(nullRow.hitCount, 2);
  });

  it('every grain field may be null at once and still group', () => {
    const allNull = { deviceId: null, srcIp: null, matchedField: null, observedValue: null };
    const { rows } = aggregateHits([rawHit(allNull), rawHit(allNull)]);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].hitCount, 2);
  });
});

describe('⛔ the grain key is injective ACROSS TYPES, and the row matches the key', () => {
  // ⛔ THE ONE DEFECT IN THIS FILE THAT COULD DESTROY EVIDENCE RATHER THAN MISS
  // IT. `encodePart` ran every value through `safeString` first, so the TYPE
  // was gone before the key was built: `42` and `'42'` both encoded `2:42`.
  // The object case was worse and asymmetrical — it keyed as NULL_PART,
  // pooling the hit with the UNATTRIBUTED-SENDER row, while the emitted row
  // still carried the object, which `$N::uuid` rejects, which loses the whole
  // 500-row chunk. Hit rows cannot be reconstructed: `syslog_events` has aged
  // out by the time anyone looks.
  // ⛔ Unreachable from a well-formed buildEvent() output (`deviceId` is
  // `string|null`), so this is the defence-in-depth register — but it is the
  // only place here where a CALLER's bug costs evidence instead of a miss.

  it('a primitive and its text are DIFFERENT grains', () => {
    for (const [a, b] of [[42, '42'], [true, 'true'], [false, 'false'], [0, '0'], [1n, '1']]) {
      const { rows } = aggregateHits([rawHit({ deviceId: a }), rawHit({ deviceId: b })]);
      assert.equal(rows.length, 2, `${String(a)} merged with ${JSON.stringify(b)}`);
      assert.deepEqual(rows.map((r) => r.hitCount), [1, 1]);
      // And each row keeps what it was handed, because the key kept it too.
      assert.equal(rows[0].deviceId, a);
      assert.equal(rows[1].deviceId, b);
    }
  });

  it('the same primitive twice is ONE grain', () => {
    for (const v of [42, true, 1n, 'x']) {
      const { rows } = aggregateHits([rawHit({ deviceId: v }), rawHit({ deviceId: v })]);
      assert.equal(rows.length, 1, String(v));
      assert.equal(rows[0].hitCount, 2);
    }
  });

  it('⛔ AN UNREADABLE GRAIN VALUE IS STORED AS null, MATCHING THE KEY IT GOT', () => {
    // The row the old code emitted disagreed with the key it was grouped
    // under, and that disagreement is what turned one bad field into a lost
    // chunk. `{a:1}` keys as null, so it must STORE null.
    for (const unreadable of [{ a: 1 }, [], [1, 2], Symbol('s'), () => {}, new Map(),
      { toString() { throw new Error('hostile'); } }]) {
      // ⛔ A SAFE LABEL, BECAUSE `String()` ON A HOSTILE toString THROWS AND
      // WOULD FAIL THIS TEST FOR THE OPPOSITE OF ITS OWN REASON — the same
      // trap already recorded in the hostile-input sweep below. Met twice now.
      let what; try { what = typeof unreadable; } catch { what = '<unprintable>'; }
      const { rows } = aggregateHits([
        rawHit({ deviceId: unreadable }),
        rawHit({ deviceId: null }),
      ]);
      assert.equal(rows.length, 1, `a ${what} must group with null`);
      assert.equal(rows[0].deviceId, null,
        'the stored row must be null, or $N::uuid loses the whole chunk');
      assert.equal(rows[0].hitCount, 2);
    }
  });

  it('⛔ a BENIGN object is nulled too — safeString must not stringify it', () => {
    // ⛔ THIS IS THE ASSERTION THE OLD SUITE LACKED. Every object fixture had a
    // THROWING toString, where `return null` and `return String(value)` both
    // answer null, so `safeString`'s object branch was inert. A plain `{a:1}`
    // against a real null is what tells them apart: stringified it would key
    // as `object:15:[object Object]` and the row would store null, which is
    // the key/row disagreement all over again.
    const { rows } = aggregateHits([
      rawHit({ deviceId: { a: 1 } }),
      rawHit({ deviceId: null }),
    ]);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].deviceId, null);
  });

  it('the same rule applies to srcIp, the other nullable grain field', () => {
    const { rows } = aggregateHits([
      rawHit({ srcIp: { a: 1 } }),
      rawHit({ srcIp: null }),
    ]);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].srcIp, null);
  });

  it('⛔ an unreadable matchedField/observedValue is DROPPED, never stored', () => {
    // Both columns are NOT NULL, so an unreadable one can neither be stored
    // nor nulled — the hit cannot become a row by either route. Dropped, like
    // a hit with no usable indicatorId, and NOT counted in `undatable`, which
    // means one specific thing.
    for (const field of ['matchedField', 'observedValue']) {
      const { rows, undatable } = aggregateHits([
        rawHit({ [field]: { a: 1 } }),
        rawHit({ [field]: Symbol('s') }),
        rawHit(),
      ]);
      assert.equal(rows.length, 1, field);
      assert.equal(undatable, 0, `${field} must not be reported as undatable`);
    }
  });

  it('a NULL matchedField/observedValue is still kept — only unreadable is dropped', () => {
    // The existing all-grain-fields-null behaviour must not be swept up by
    // that drop: null is a value this module carries.
    const { rows } = aggregateHits([
      rawHit({ matchedField: null, observedValue: null }),
      rawHit({ matchedField: null, observedValue: null }),
    ]);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].hitCount, 2);
  });

  it('⛔ VALUES THAT SANITISE ALIKE GROUP ALIKE — the key comes from the row', () => {
    // The structural invariant, stated as a property rather than per-input:
    // the key is built from the SANITISED locals, so anything that stores null
    // is keyed null and lands in one row. That is what makes a key/row
    // disagreement impossible instead of merely handled — and it is why
    // `encodePart`'s own unreadable branch is now belt and braces (giving it a
    // distinct key is an equivalent mutant, measured).
    const alike = [null, undefined, { a: 1 }, Symbol('s'), () => {}, [1], new Map()];
    const { rows, undatable } = aggregateHits(alike.map((v) => rawHit({ deviceId: v })));
    assert.equal(rows.length, 1, 'all seven sanitise to null, so all seven are one grain');
    assert.equal(rows[0].hitCount, alike.length);
    assert.equal(rows[0].deviceId, null);
    assert.equal(undatable, 0);
  });

  it('every emitted row carries only a string or null on the four grain fields', () => {
    // The property the store's bindings depend on, asserted over a hostile
    // mixture rather than argued for.
    const nasty = [{ a: 1 }, Symbol('s'), () => {}, [], new Map()];
    const hits = [];
    for (const v of nasty) {
      hits.push(rawHit({ deviceId: v }), rawHit({ srcIp: v }),
        rawHit({ matchedField: v }), rawHit({ observedValue: v }));
    }
    const { rows } = aggregateHits(hits);
    for (const r of rows) {
      for (const f of ['deviceId', 'srcIp', 'matchedField', 'observedValue']) {
        const t = typeof r[f];
        assert.ok(r[f] === null || t === 'string', `${f} came back as ${t}`);
      }
    }
  });
});

describe('aggregateHits: the group key cannot collide', () => {
  it('⛔ a value containing the separator cannot collide with a boundary', () => {
    // These two tuples join IDENTICALLY under a plain separator-only
    // encoding — the pieces [dev, x, y] can be split between deviceId and
    // srcIp in two different ways — so merging them would under-count one
    // observation out of existence. The values come off the wire
    // (observed_value is a hostname out of a Palo Alto URL field; src_user is
    // whatever the directory put there), so this is a reachable input, not a
    // thought experiment.
    const SEP = '\u0000';
    const a = rawHit({ deviceId: `dev${SEP}x`, srcIp: 'y' });
    const b = rawHit({ deviceId: 'dev', srcIp: `x${SEP}y` });
    const { rows } = aggregateHits([a, b]);
    assert.equal(rows.length, 2, 'a separator inside a value merged two distinct observations');
    assert.deepEqual(rows.map((r) => r.hitCount), [1, 1]);
  });

  it('⛔ a value containing the separator AND A TYPE TAG cannot collide either', () => {
    // ⛔ THIS FIXTURE EXISTS BECAUSE THE TYPE TAG MADE THE OLDER ONE
    // INSUFFICIENT. With the tag in the key, 'string:' appears right after
    // every separator, so the tag itself marks the boundary and the pair
    // above no longer defeats a tag-without-length encoding — dropping the
    // length prefix went from RED to GREEN when the tag was added. A value
    // carrying SEP + a tag restores the ambiguity, and it is reachable: these
    // are hostnames out of a Palo Alto URL field and whatever the directory
    // put in src_user.
    //   ['a\u0000string:b', 'c']  and  ['a', 'b\u0000string:c']
    // both render 'string:a\u0000string:b\u0000string:c' without a length.
    const SEP = '\u0000';
    const { rows } = aggregateHits([
      rawHit({ deviceId: `a${SEP}string:b`, srcIp: 'c' }),
      rawHit({ deviceId: 'a', srcIp: `b${SEP}string:c` }),
    ]);
    assert.equal(rows.length, 2, 'the length prefix is what separates these');
    assert.deepEqual(rows.map((r) => r.hitCount), [1, 1]);
  });

  it('the same ambiguity with every other type tag in the key', () => {
    // The tag is `typeof value`, so each of its words is a candidate boundary
    // marker and each needs the length prefix behind it.
    const SEP = '\u0000';
    for (const tag of ['string', 'number', 'boolean', 'bigint', 'object', 'undefined']) {
      const { rows } = aggregateHits([
        rawHit({ deviceId: `a${SEP}${tag}:b`, srcIp: 'c' }),
        rawHit({ deviceId: 'a', srcIp: `b${SEP}${tag}:c` }),
      ]);
      assert.equal(rows.length, 2, `collided on the ${tag} tag`);
    }
  });

  it('the same ambiguity in observedValue/matchedField stays two rows', () => {
    const SEP = '\u0000';
    const { rows } = aggregateHits([
      rawHit({ matchedField: `dst_ip${SEP}a`, observedValue: 'b' }),
      rawHit({ matchedField: 'dst_ip', observedValue: `a${SEP}b` }),
    ]);
    assert.equal(rows.length, 2);
  });

  it('a value containing the NULL marker is not read as a null', () => {
    const { rows } = aggregateHits([
      rawHit({ deviceId: '\u0001' }),
      rawHit({ deviceId: null }),
    ]);
    assert.equal(rows.length, 2);
  });

  it('a value shaped like the length prefix cannot forge a boundary', () => {
    const { rows } = aggregateHits([
      rawHit({ deviceId: '3:abc', srcIp: 'x' }),
      rawHit({ deviceId: '3', srcIp: 'abc' }),
      rawHit({ deviceId: '0:', srcIp: '0:' }),
      rawHit({ deviceId: '', srcIp: '0:0:' }),
    ]);
    assert.equal(rows.length, 4);
    assert.deepEqual(rows.map((r) => r.hitCount), [1, 1, 1, 1]);
  });

  it('other separators inside values are harmless too', () => {
    const { rows } = aggregateHits([
      rawHit({ deviceId: 'dev|x', srcIp: 'y' }),
      rawHit({ deviceId: 'dev', srcIp: 'x|y' }),
      rawHit({ deviceId: 'dev-x', srcIp: 'y' }),
      rawHit({ deviceId: 'dev', srcIp: 'x-y' }),
    ]);
    assert.equal(rows.length, 4);
  });

  it('identical adversarial tuples still group', () => {
    // The other half: an encoding that is injective but unstable would split
    // one observation into two rows, over-counting the rows and under-counting
    // each one's hitCount.
    const odd = { deviceId: 'dev\u0000x\u0001|:5', srcIp: '2:ab\u0000' };
    const { rows } = aggregateHits([rawHit(odd), rawHit(odd), rawHit(odd)]);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].hitCount, 3);
  });
});

// ──────────────────────────────────────────── end to end, and hostile input

describe('matchEvent + aggregateHits together', () => {
  it('two events on one indicator and device collapse to one row', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' });
    const hits = [
      ...matchEvent(evt({ urlHostname: 'evil.com/a', receivedAt: new Date('2026-11-30T09:00:00Z') }), ix),
      ...matchEvent(evt({ urlHostname: 'EVIL.COM:443/b', receivedAt: new Date('2026-11-30T11:00:00Z') }), ix),
    ];
    assert.equal(hits.length, 2);
    const { rows, undatable } = aggregateHits(hits);
    assert.equal(undatable, 0);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].hitCount, 2);
    assert.equal(rows[0].observedValue, 'evil.com');
    assert.equal(rows[0].matchedField, MATCHED_FIELDS.URL_HOSTNAME);
  });

  it('src and dst on one indicator stay two rows through aggregation', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'ip', valueNormalised: '8.8.8.8' });
    const { rows } = aggregateHits(matchEvent(evt({ srcIp: '8.8.8.8', dstIp: '8.8.8.8' }), ix));
    assert.equal(rows.length, 2);
    assert.deepEqual(new Set(rows.map((r) => r.matchedField)),
      new Set([MATCHED_FIELDS.DST_IP, MATCHED_FIELDS.SRC_IP]));
  });

  it('an event with an invalid receivedAt produces a hit that aggregates to undatable', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' });
    const hits = matchEvent(evt({ urlHostname: 'evil.com', receivedAt: new Date('nope') }), ix);
    assert.equal(hits.length, 1, 'the match is still made — only the dating fails');
    const { rows, undatable } = aggregateHits(hits);
    assert.deepEqual(rows, []);
    assert.equal(undatable, 1);
  });

  it('a clean fleet writes nothing at all', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' });
    const hits = [];
    for (const e of [evt({ urlHostname: 'good.com' }), evt({ dstIp: '1.1.1.1' }), evt({})]) {
      hits.push(...matchEvent(e, ix));
    }
    const { rows, undatable } = aggregateHits(hits);
    assert.deepEqual(rows, []);
    assert.equal(undatable, 0);
  });
});

// ═══════════════════════════════════════════════ PHASE 2: the inexact types

const SUFFIX = INDICATOR_TYPES.DOMAIN_SUFFIX;
const PREFIX = INDICATOR_TYPES.HOSTNAME_PREFIX;
const UUID_C = '33333333-3333-4333-8333-333333333333';
const UUID_D = '44444444-4444-4444-8444-444444444444';

describe('domain_suffix normalisation', () => {
  const norm = (v) => normaliseIndicatorValue(SUFFIX, v);

  it('keeps an ordinary apex', () => {
    assert.equal(norm('viewpoint3dearth.com'), 'viewpoint3dearth.com');
    assert.equal(norm('  VIEWPOINT3DEARTH.com  '), 'viewpoint3dearth.com');
  });

  it('⛔ strips a LEADING dot — how half the industry writes "any subdomain of"', () => {
    assert.equal(norm('.viewpoint3dearth.com'), 'viewpoint3dearth.com');
    assert.equal(norm('...evil.com'), 'evil.com');
  });

  it('⛔ strips ALL trailing dots, unlike normaliseHost', () => {
    // A hostname's trailing dot is the root label and exactly one is dropped;
    // a suffix's carries nothing. Armed with one, 'evil.com.' could never
    // equal any normalised hostname — a dead indicator the operator believes
    // is live.
    assert.equal(norm('evil.com.'), 'evil.com');
    assert.equal(norm('evil.com..'), 'evil.com');
    assert.equal(normaliseHost('evil.com..'), 'evil.com.', 'the host rule is deliberately different');
  });

  it('allows a ONE-label suffix, which is an accepted risk rather than an oversight', () => {
    // 'corp' is a real internal domain; 'com' is a real entry too and would
    // match most of the fleet's web traffic. What bounds the damage is the
    // distinct-value cap, not a shape rule here — a shape rule cannot tell
    // the two apart.
    assert.equal(norm('corp'), 'corp');
    assert.equal(norm('com'), 'com');
  });

  it('cuts a pasted path', () => {
    assert.equal(norm('evil.com/some/path'), 'evil.com');
  });

  // ── the "could not measure" cases ──────────────────────────────────────
  it('⛔ a suffix with ZERO labels is refused', () => {
    for (const bad of ['', '   ', '.', '..', '....', '/', '/path', '\t']) {
      assert.equal(norm(bad), null, `expected null for ${JSON.stringify(bad)}`);
    }
  });

  it('⛔ an EMPTY INTERIOR LABEL is refused, not armed as a dead key', () => {
    // 'evil..com' cannot match any well-formed hostname, so arming it is an
    // indicator that is silently dead for ever; refusing makes the row show up
    // in the collector's count of rows it could not use.
    for (const bad of ['evil..com', 'a..b..c', '.evil..com.']) {
      assert.equal(norm(bad), null, bad);
    }
  });

  it('refuses whitespace inside, and every non-string', () => {
    assert.equal(norm('evil .com'), null);
    assert.equal(norm('a b'), null);
    for (const bad of [null, undefined, 0, 42, true, {}, [], ['evil.com'], () => {}]) {
      assert.equal(norm(bad), null, String(bad));
    }
  });

  it('is idempotent', () => {
    for (const v of ['.EVIL.com.', 'evil.com', 'corp']) {
      assert.equal(norm(norm(v)), norm(v), v);
    }
  });
});

describe('hostname_prefix normalisation', () => {
  const norm = (v) => normaliseIndicatorValue(PREFIX, v);

  it('⛔ PRESERVES THE TRAILING DOT — it is the label anchor, not noise', () => {
    // The real SleeperWidget indicators were bare prefixes: 'etailers.',
    // 'prompt.', 'raceway.'. Strip the dot and 'etailers' would also match
    // 'etailersupply.example.com', which is a different organisation.
    assert.equal(norm('etailers.'), 'etailers.');
    assert.equal(norm('PROMPT.'), 'prompt.');
    assert.equal(norm('  raceway.  '), 'raceway.');
  });

  it('takes a prefix literally, with no leading-dot handling', () => {
    // normaliseHost CAN return a value starting with '.', so '.etailers' is
    // not provably dead and this function is not entitled to guess at intent.
    assert.equal(norm('.etailers'), '.etailers');
  });

  // ── the "could not measure" cases ──────────────────────────────────────
  it('⛔ REFUSES a prefix shorter than 3 characters', () => {
    // A one-character prefix matches a large fraction of every hostname on the
    // fleet, so it would turn every flush into thousands of writes — and the
    // one property this feature sells is that it costs NOTHING when it finds
    // nothing.
    assert.equal(norm('a'), null, '1 char');
    assert.equal(norm('ab'), null, '2 chars');
    assert.equal(norm('a.'), null, '2 chars including the dot');
    assert.equal(norm('abc'), 'abc', 'exactly 3 is the boundary and is allowed');
    assert.equal(norm('ab.'), 'ab.', 'the dot counts toward the minimum');
  });

  it('measures the minimum AFTER normalisation, not before', () => {
    assert.equal(norm('  ab  '), null, 'whitespace does not count toward the minimum');
    assert.equal(norm('ab/xyz'), null, 'nor does a cut path');
  });

  it('refuses an empty, whitespace-bearing or non-string value', () => {
    for (const bad of ['', '    ', 'a b c', '/', '/path', null, undefined, 0, 12345, {}, [], () => {}]) {
      assert.equal(norm(bad), null, `expected null for ${JSON.stringify(bad)}`);
    }
  });

  it('is idempotent', () => {
    for (const v of ['ETAILERS.', 'etailers.', 'abc']) {
      assert.equal(norm(norm(v)), norm(v), v);
    }
  });
});

describe('the index, with five types', () => {
  it('⛔ B1: each type lands in ITS OWN bucket, and every one counts in size', () => {
    // ⛔ THE REGRESSION TEST FOR THE SHIPPED PHASE 1 BUG. The builder
    // dispatched `type === DOMAIN ? domains : ips`, which was harmless with
    // two types and became four silent faults with four: a suffix row filed
    // into `ips` could never match, `size` still counted it as ARMED, the
    // loader's `ORDER BY indicator_type` put it BEFORE a genuine `ip` row so
    // first-row-wins EVICTED the real IP indicator, and a normalised CIDR
    // network would have become a matchable exact IPv4 key.
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'domain', valueNormalised: 'exact.com' },
      { id: UUID_B, indicatorType: 'ip', valueNormalised: '8.8.8.8' },
      { id: UUID_C, indicatorType: SUFFIX, valueNormalised: 'evil.com' },
      { id: UUID_D, indicatorType: PREFIX, valueNormalised: 'etailers.' }
    );
    assert.equal(ix.size, 4);
    assert.equal(ix.isEmpty(), false);
    assert.equal(ix.domains.get('exact.com'), UUID_A);
    assert.equal(ix.ips.get('8.8.8.8'), UUID_B);
    assert.equal(ix.suffixes.get('evil.com'), UUID_C);
    assert.equal(ix.prefixes.get('etailers.'), UUID_D);
    // ⛔ AND NOTHING LEAKED INTO THE EXACT MAPS. This is the assertion the old
    // ternary fails: the suffix and prefix keys must not be reachable there.
    assert.equal(ix.ips.size, 1, 'only the genuine ip row may be in ips');
    assert.equal(ix.domains.size, 1);
    assert.equal(ix.ips.get('evil.com'), undefined);
    assert.equal(ix.ips.get('etailers.'), undefined);
  });

  it('⛔ B1: a domain_suffix row is NOT matchable as an exact address', () => {
    // The shape the ternary produced: a suffix value sitting in `ips`, where a
    // src/dst address lookup would find it. Here the value is address-shaped
    // on purpose, so a mis-filed row would be a live false positive rather
    // than merely a dead key.
    const ix = indexOf({ id: UUID_A, indicatorType: SUFFIX, valueNormalised: '10.0.0.0' });
    assert.equal(ix.size, 1);
    assert.equal(ix.ips.size, 0);
    assert.deepEqual(matchEvent(evt({ dstIp: '10.0.0.0', srcIp: '10.0.0.0' }), ix), [],
      'a suffix indicator must never fire on an address field');
    // And it is still armed for what it IS.
    assert.equal(matchEvent(evt({ urlHostname: 'x.10.0.0.0' }), ix).length, 1);
  });

  it('⛔ B1: a mis-filed row cannot EVICT a genuine ip indicator', () => {
    // INDICATOR_SELECT_SQL ends `ORDER BY indicator_type, value_normalised`,
    // and `domain_suffix` sorts BEFORE `ip`, so the builder sees the suffix
    // row first. With one shared map and first-row-wins, the real IP
    // indicator lost its key and the skip count blamed the wrong row.
    const ix = indexOf(
      { id: UUID_A, indicatorType: SUFFIX, valueNormalised: '8.8.8.8' },
      { id: UUID_B, indicatorType: 'ip', valueNormalised: '8.8.8.8' }
    );
    assert.equal(ix.size, 2, 'one spelling, two types, two indicators');
    assert.equal(ix.duplicates, 0, 'and it is not a duplicate either');
    assert.equal(ix.ips.get('8.8.8.8'), UUID_B);
    const hits = matchEvent(evt({ dstIp: '8.8.8.8' }), ix);
    assert.deepEqual(hits.map((h) => h.indicatorId), [UUID_B]);
  });

  it('⛔ B2: a suffix-only index still matches — the second gate', () => {
    // matchEvent had its OWN independent `haveDomains || haveIps` early
    // return, so fixing `isEmpty()` alone would have left it answering [] for
    // a watchlist made entirely of the new types. A fix applied to one of two
    // gates is the trap this repo records from v2.228.10.
    const suffixOnly = indexOf({ id: UUID_A, indicatorType: SUFFIX, valueNormalised: 'evil.com' });
    assert.equal(suffixOnly.isEmpty(), false);
    assert.equal(matchEvent(evt({ urlHostname: 'c2.evil.com' }), suffixOnly).length, 1);

    const prefixOnly = indexOf({ id: UUID_B, indicatorType: PREFIX, valueNormalised: 'etailers.' });
    assert.equal(prefixOnly.isEmpty(), false);
    assert.equal(matchEvent(evt({ urlHostname: 'etailers.evil.com' }), prefixOnly).length, 1);
  });

  it('⛔ the two gates cannot disagree: isEmpty() and matchEvent read one iteration', () => {
    // Every single-type index must agree with itself on both axes. Naming a
    // subset of the buckets in either place breaks exactly one row of this.
    const cases = [
      ['domain', 'exact.com', { urlHostname: 'exact.com' }],
      ['ip', '8.8.8.8', { dstIp: '8.8.8.8' }],
      [SUFFIX, 'evil.com', { urlHostname: 'c2.evil.com' }],
      [PREFIX, 'etailers.', { urlHostname: 'etailers.evil.com' }],
    ];
    for (const [type, value, over] of cases) {
      const ix = indexOf({ id: UUID_A, indicatorType: type, valueNormalised: value });
      assert.equal(ix.size, 1, type);
      assert.equal(ix.isEmpty(), false, `isEmpty disagrees for ${type}`);
      assert.equal(matchEvent(evt(over), ix).length, 1, `the match gate disagrees for ${type}`);
    }
  });

  it('⛔ EVERY declared type has a bucket — the parity guard', () => {
    // If a type is added to INDICATOR_TYPES and to a normaliser but not to
    // BUCKET_PROPERTY, it becomes a REJECTED row rather than a silent misfile
    // — and this test is what says so before it ships.
    const types = Object.values(INDICATOR_TYPES);
    const sample = {
      domain: 'exact.com', ip: '8.8.8.8',
      domain_suffix: 'evil.com', hostname_prefix: 'etailers.',
    };
    const rows = types.map((t, i) => {
      assert.ok(sample[t], `no fixture value for the new type ${t} — add one`);
      return { id: `id-${i}`, indicatorType: t, valueNormalised: sample[t] };
    });
    const ix = buildIndicatorIndex(rows);
    assert.equal(ix.size, types.length, 'a declared type with no bucket is not armed');
    assert.equal(ix.rejected, 0, 'and it would show up here');
  });

  it('⛔ size is SUMMED OVER EVERY BUCKET, so the collector disclosure stays honest', () => {
    // services/collector.js compares `size` against the row count it supplied.
    // A `size` that named two buckets would under-report by the number of
    // new-type indicators, and that is precisely what reported a mis-filed
    // suffix row as ARMED in the shipped Phase 1 build.
    const ix = indexOf(
      { id: UUID_A, indicatorType: SUFFIX, valueNormalised: 'a.com' },
      { id: UUID_B, indicatorType: SUFFIX, valueNormalised: 'b.com' },
      { id: UUID_C, indicatorType: PREFIX, valueNormalised: 'etailers.' }
    );
    assert.equal(ix.size, 3, 'no domain and no ip row, and size is still 3');
    assert.equal(ix.domains.size, 0);
    assert.equal(ix.ips.size, 0);
  });

  it('⛔ maxSuffixLabels is the LARGEST armed label count, exactly', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: SUFFIX, valueNormalised: 'com' },
      { id: UUID_B, indicatorType: SUFFIX, valueNormalised: 'evil.com' },
      { id: UUID_C, indicatorType: SUFFIX, valueNormalised: 'a.b.c.evil.com' }
    );
    assert.equal(ix.maxSuffixLabels, 5);
  });

  it('maxSuffixLabels is 0 when nothing suffix-shaped is armed', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'domain', valueNormalised: 'a.b.c.d.e.com' },
      { id: UUID_B, indicatorType: PREFIX, valueNormalised: 'a.b.c.d.' }
    );
    assert.equal(ix.maxSuffixLabels, 0, 'an exact domain is not a suffix, however many labels it has');
  });

  it('a REFUSED suffix does not raise maxSuffixLabels', () => {
    // The depth bound must describe what is armed, not what was offered: a
    // refused 6-label row would otherwise make every event pay six lookups
    // for an indicator that cannot match.
    const ix = indexOf(
      { id: UUID_A, indicatorType: SUFFIX, valueNormalised: 'evil.com' },
      { id: UUID_B, indicatorType: SUFFIX, valueNormalised: 'a.b..c.d.com' }
    );
    assert.equal(ix.size, 1);
    assert.equal(ix.maxSuffixLabels, 2);
  });

  it('⛔ skips every unarmable row of the three new types', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: SUFFIX, valueNormalised: '.' },
      { id: UUID_A, indicatorType: SUFFIX, valueNormalised: '' },
      { id: UUID_A, indicatorType: SUFFIX, valueNormalised: null },
      { id: UUID_B, indicatorType: PREFIX, valueNormalised: 'ab' },
      { id: UUID_B, indicatorType: PREFIX, valueNormalised: '' },
      { id: UUID_B, indicatorType: PREFIX, valueNormalised: undefined },
      { id: UUID_C, indicatorType: 'cidr', valueNormalised: '10.0.0.0/8' },
      { id: UUID_C, indicatorType: 'cidr', valueNormalised: '10.0.0.0' }
    );
    assert.equal(ix.size, 0);
    assert.equal(ix.isEmpty(), true);
    assert.equal(ix.maxSuffixLabels, 0);
    assert.equal(ix.rejected, 8, 'every one is counted, not silently gone');
    assert.equal(ix.duplicates, 0);
  });

  it('⛔ `cidr` IS REJECTED, NOT ARMED AND NOT MISFILED — it is Phase 2b', () => {
    // Measured ~200x the hostname axis (816 MB/day against 4 MB/day), so it
    // needs a row budget argued on its own cardinality. Until then a cidr row
    // must be a visible rejection: armed, it would match ONE host while being
    // reported as range coverage.
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'cidr', valueNormalised: '10.0.0.0/8' },
      { id: UUID_B, indicatorType: 'cidr', valueNormalised: '10.0.0.0' }
    );
    assert.equal(ix.size, 0);
    assert.equal(ix.rejected, 2);
    assert.equal(ix.ips.size, 0, 'and above all it is not an exact IPv4 key');
    assert.deepEqual(matchEvent(evt({ dstIp: '10.0.0.0' }), ix), []);
  });

  it('⛔ `rejected` and `duplicates` are SEPARATE counts that add up', () => {
    // Different facts with different first steps: a rejection is a curation
    // problem and an indicator the operator believes is armed; a duplicate is
    // two spellings of one indicator, working correctly. The caller could
    // previously only infer `rows.length - size` and would have blamed a
    // harmless collision on a rejection.
    const rows = [
      { id: UUID_A, indicatorType: SUFFIX, valueNormalised: 'evil.com' },
      { id: UUID_B, indicatorType: SUFFIX, valueNormalised: '.EVIL.COM.' },
      { id: UUID_C, indicatorType: 'cidr', valueNormalised: '10.0.0.0/8' },
      { id: null, indicatorType: SUFFIX, valueNormalised: 'other.com' },
      { id: UUID_D, indicatorType: PREFIX, valueNormalised: 'ab' },
    ];
    const ix = buildIndicatorIndex(rows);
    assert.equal(ix.size, 1);
    assert.equal(ix.duplicates, 1);
    assert.equal(ix.rejected, 3);
    assert.equal(ix.size + ix.rejected + ix.duplicates, rows.length,
      'the three must account for every row handed in');
  });

  it('re-normalises each new type, so an unnormalised stored row is not dead', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: SUFFIX, valueNormalised: '.EVIL.com.' },
      { id: UUID_B, indicatorType: PREFIX, valueNormalised: '  ETAILERS.  ' },
      { id: UUID_C, indicatorType: 'ip', valueNormalised: '[2001:DB8::1]' }
    );
    assert.equal(ix.suffixes.get('evil.com'), UUID_A);
    assert.equal(ix.prefixes.get('etailers.'), UUID_B);
    assert.equal(ix.ips.get('2001:db8:0:0:0:0:0:1'), UUID_C);
  });

  it('FIRST row wins on a duplicate key in each new structure', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: SUFFIX, valueNormalised: 'evil.com' },
      { id: UUID_B, indicatorType: SUFFIX, valueNormalised: '.EVIL.COM.' },
      { id: UUID_C, indicatorType: PREFIX, valueNormalised: 'etailers.' },
      { id: UUID_D, indicatorType: PREFIX, valueNormalised: '  ETAILERS.  ' }
    );
    assert.equal(ix.suffixes.get('evil.com'), UUID_A);
    assert.equal(ix.prefixes.get('etailers.'), UUID_C);
    assert.equal(ix.size, 2);
    assert.equal(ix.duplicates, 2, 'and both collisions are disclosed');
  });

  it('the four namespaces are separate: one spelling can be four indicators', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' },
      { id: UUID_B, indicatorType: SUFFIX, valueNormalised: 'evil.com' },
      { id: UUID_C, indicatorType: PREFIX, valueNormalised: 'evil.com' },
      { id: UUID_D, indicatorType: 'ip', valueNormalised: '10.0.0.0' }
    );
    assert.equal(ix.size, 4);
    assert.equal(ix.duplicates, 0);
  });

  it('⛔ a type word that resolves on Object.prototype is rejected, not routed', () => {
    // `BUCKET_PROPERTY['constructor']` resolves through the PROTOTYPE CHAIN, so
    // a bare lookup hands back `Object` — truthy — and the row is then routed
    // to a bucket name that is not a bucket. These values are
    // address/host-shaped on purpose, so a mis-route would be a live key
    // rather than merely a crash.
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'constructor', valueNormalised: 'evil.com' },
      { id: UUID_B, indicatorType: '__proto__', valueNormalised: '8.8.8.8' },
      { id: UUID_C, indicatorType: 'toString', valueNormalised: 'etailers.' },
      { id: UUID_D, indicatorType: 'valueOf', valueNormalised: 'evil.com' }
    );
    assert.equal(ix.size, 0);
    assert.equal(ix.rejected, 4);
    assert.equal(ix.domains.size, 0);
    assert.equal(ix.ips.size, 0);
    assert.deepEqual(matchEvent(evt({ urlHostname: 'evil.com', dstIp: '8.8.8.8' }), ix), []);
  });

  it('⛔ an unroutable type is COUNTED, not skipped silently and not filed anywhere', () => {
    // The branch exists for drift — a type that gains a normaliser and not a
    // bucket — and `buildIndicatorIndex` routes BEFORE it normalises so that
    // every unknown type flows through it and the guard is reachable at all.
    // With the other order it could not fire, and three mutations of it stayed
    // green.
    const rows = [
      { id: UUID_A, indicatorType: 'cidr', valueNormalised: '10.0.0.0/8' },
      { id: UUID_B, indicatorType: 'url', valueNormalised: 'http://evil.com/x' },
      { id: UUID_C, indicatorType: 'regex', valueNormalised: '.*evil.*' },
      { id: UUID_D, indicatorType: 'domain', valueNormalised: 'armed.com' },
    ];
    const ix = buildIndicatorIndex(rows);
    assert.equal(ix.size, 1, 'only the real one is armed');
    assert.equal(ix.rejected, 3, 'and the other three are DISCLOSED, not gone');
    assert.equal(ix.duplicates, 0);
    assert.equal(ix.size + ix.rejected + ix.duplicates, rows.length);
    // None of them leaked into a bucket where it could match something.
    assert.deepEqual([...ix.domains.keys()], ['armed.com']);
    assert.equal(ix.ips.size, 0);
    assert.equal(ix.suffixes.size, 0);
    assert.equal(ix.prefixes.size, 0);
  });
});

describe('matchEvent: domain_suffix', () => {
  const ix = indexOf({ id: UUID_A, indicatorType: SUFFIX, valueNormalised: 'viewpoint3dearth.com' });

  it('⛔ matches the APEX, deliberately', () => {
    // An analyst writing "any subdomain of X" means X too, and the safe
    // direction on a watchlist is WIDER: a false positive costs a minute, a
    // false negative is a missed compromise.
    const hits = matchEvent(evt({ urlHostname: 'viewpoint3dearth.com' }), ix);
    assert.equal(hits.length, 1);
    assert.equal(hits[0].indicatorId, UUID_A);
    assert.equal(hits[0].matchedField, MATCHED_FIELDS.URL_HOSTNAME);
    assert.equal(hits[0].observedValue, 'viewpoint3dearth.com');
  });

  it('matches a subdomain at any depth', () => {
    for (const host of ['etailers.viewpoint3dearth.com', 'a.b.viewpoint3dearth.com',
      'a.b.c.d.e.f.g.viewpoint3dearth.com']) {
      const hits = matchEvent(evt({ urlHostname: host }), ix);
      assert.equal(hits.length, 1, host);
      // ⛔ observedValue is WHAT WAS SEEN, not the indicator. This is where the
      // cardinality comes from, and why the cap exists.
      assert.equal(hits[0].observedValue, host);
    }
  });

  it('⛔ matches on the LABEL BOUNDARY, so a lookalike parent does not hit', () => {
    // Walking labels gives this for free; a `host.endsWith(suffix)` would
    // match every one of these and file another organisation's traffic as a
    // compromise.
    for (const host of ['notviewpoint3dearth.com', 'evilviewpoint3dearth.com',
      'xviewpoint3dearth.com', 'viewpoint3dearth.com.evil.net', 'viewpoint3dearth.community']) {
      assert.deepEqual(matchEvent(evt({ urlHostname: host }), ix), [], host);
    }
  });

  it('survives the URL forms the vendors actually write', () => {
    for (const host of ['ETAILERS.VIEWPOINT3DEARTH.COM', 'etailers.viewpoint3dearth.com/a/b',
      'etailers.viewpoint3dearth.com:443', 'etailers.viewpoint3dearth.com.']) {
      assert.equal(matchEvent(evt({ urlHostname: host }), ix).length, 1, host);
    }
  });

  it('a hostname with FEWER labels than the deepest indicator is simply a miss', () => {
    const deep = indexOf({ id: UUID_A, indicatorType: SUFFIX, valueNormalised: 'a.b.c.evil.com' });
    assert.deepEqual(matchEvent(evt({ urlHostname: 'evil.com' }), deep), []);
    assert.equal(matchEvent(evt({ urlHostname: 'x.a.b.c.evil.com' }), deep).length, 1);
  });

  it('⛔ a hostname with MORE labels than maxSuffixLabels still matches', () => {
    // The bound is on the WALK, not on what can match: a 2-label indicator is
    // reachable from a 50-label hostname by two candidates.
    const host = `${'x.'.repeat(48)}viewpoint3dearth.com`;
    assert.equal(host.split('.').length, 50);
    const hits = matchEvent(evt({ urlHostname: host }), ix);
    assert.equal(hits.length, 1);
    assert.equal(hits[0].observedValue, host);
  });

  it('two suffix indicators at different depths both report', () => {
    const two = indexOf(
      { id: UUID_A, indicatorType: SUFFIX, valueNormalised: 'evil.com' },
      { id: UUID_B, indicatorType: SUFFIX, valueNormalised: 'c2.evil.com' }
    );
    const hits = matchEvent(evt({ urlHostname: 'x.c2.evil.com' }), two);
    assert.equal(hits.length, 2, 'dropping one would be a silent false negative for that analyst');
    assert.deepEqual(new Set(hits.map((h) => h.indicatorId)), new Set([UUID_A, UUID_B]));
  });

  it('ONE indicator reachable by two candidates is ONE hit', () => {
    const dup = indexOf(
      { id: UUID_A, indicatorType: SUFFIX, valueNormalised: 'com' },
      { id: UUID_A, indicatorType: SUFFIX, valueNormalised: 'evil.com' }
    );
    assert.equal(dup.size, 2);
    const hits = matchEvent(evt({ urlHostname: 'x.evil.com' }), dup);
    assert.equal(hits.length, 1, 'the same indicator may not hit one field twice');
  });

  it('no hostname, no suffix hit', () => {
    for (const host of [null, undefined, '', '   ', '/path', 0, {}, []]) {
      assert.deepEqual(matchEvent(evt({ urlHostname: host }), ix), [], JSON.stringify(host));
    }
  });
});

describe('⛔ the suffix walk is bounded by the INDICATOR LIST, observably', () => {
  // ⛔ MEASURED, NOT ASSERTED IN A COMMENT. A Map subclass that counts get()
  // passes `instanceof Map`, so the real matcher runs against it and the
  // lookup count is an observation rather than a claim.
  class CountingMap extends Map {
    constructor(entries) { super(entries); this.gets = 0; this.iterations = 0; }
    get(k) { this.gets += 1; return super.get(k); }
    [Symbol.iterator]() { this.iterations += 1; return super[Symbol.iterator](); }
  }

  function indexWith(suffixEntries, maxSuffixLabels, prefixEntries) {
    const suffixes = new CountingMap(suffixEntries);
    const prefixes = new CountingMap(prefixEntries || []);
    return {
      index: {
        domains: new Map(), ips: new Map(),
        suffixes, prefixes, maxSuffixLabels,
        size: suffixes.size + prefixes.size,
      },
      suffixes,
      prefixes,
    };
  }

  const FIFTY_LABELS = `${'x.'.repeat(48)}evil.com`;

  it('a 2-label suffix list costs exactly 2 lookups against a 50-label hostname', () => {
    const { index, suffixes } = indexWith([['evil.com', UUID_A]], 2);
    assert.equal(FIFTY_LABELS.split('.').length, 50);
    const hits = matchEvent(evt({ urlHostname: FIFTY_LABELS }), index);
    assert.equal(hits.length, 1, 'and it still matches');
    assert.equal(suffixes.gets, 2, `expected 2 candidate lookups, saw ${suffixes.gets}`);
  });

  it('the count tracks the INDICATOR list, not the hostname', () => {
    for (const [depth, expected] of [[1, 1], [2, 2], [3, 3], [5, 5]]) {
      const { index, suffixes } = indexWith([['evil.com', UUID_A]], depth);
      matchEvent(evt({ urlHostname: FIFTY_LABELS }), index);
      assert.equal(suffixes.gets, expected, `maxSuffixLabels=${depth}`);
    }
  });

  it('the walk stops at the hostname when the hostname is the shorter of the two', () => {
    const { index, suffixes } = indexWith([['a.b.c.d.e.evil.com', UUID_A]], 7);
    matchEvent(evt({ urlHostname: 'evil.com' }), index);
    assert.equal(suffixes.gets, 2, 'a 2-label hostname cannot yield 7 candidates');
  });

  it('⛔ an UNREADABLE maxSuffixLabels is recomputed, never treated as zero', () => {
    // Zero would skip suffix matching altogether — a silent false negative,
    // the direction this module may not fail in. A hand-built or stale index
    // pays an O(suffixes) walk instead of losing its matches.
    for (const bad of [undefined, null, 0, -1, 1.5, NaN, 'two', {}]) {
      const { index, suffixes } = indexWith([['evil.com', UUID_A]], bad);
      const hits = matchEvent(evt({ urlHostname: FIFTY_LABELS }), index);
      assert.equal(hits.length, 1, `maxSuffixLabels=${String(bad)} must still match`);
      assert.equal(suffixes.gets, 2, `and must still be bounded (${String(bad)})`);
    }
  });

  it('⛔ neither hostname matcher is touched when the event carries no hostname', () => {
    // Measured at 1.3% of the stream. This is what makes the prefix loop — the
    // one matcher that is not a lookup — affordable at all.
    const { index, suffixes, prefixes } = indexWith([['evil.com', UUID_A]], 2, [['etailers.', UUID_B]]);
    matchEvent(evt({ urlHostname: null, dstIp: '8.8.8.8' }), index);
    assert.equal(suffixes.gets, 0);
    assert.equal(prefixes.iterations, 0, 'the prefix loop must not run on 98.7% of the stream');
  });

  it('the prefix loop runs once per hostname-bearing event, not once per candidate', () => {
    const { index, prefixes } = indexWith([['evil.com', UUID_A]], 2, [['etailers.', UUID_B]]);
    matchEvent(evt({ urlHostname: FIFTY_LABELS }), index);
    assert.equal(prefixes.iterations, 1);
  });
});

describe('matchEvent: hostname_prefix', () => {
  const ix = indexOf({ id: UUID_A, indicatorType: PREFIX, valueNormalised: 'etailers.' });

  it('matches a hostname that starts with it', () => {
    const hits = matchEvent(evt({ urlHostname: 'etailers.viewpoint3dearth.com' }), ix);
    assert.equal(hits.length, 1);
    assert.equal(hits[0].indicatorId, UUID_A);
    assert.equal(hits[0].matchedField, MATCHED_FIELDS.URL_HOSTNAME);
    assert.equal(hits[0].observedValue, 'etailers.viewpoint3dearth.com');
  });

  it('⛔ the trailing dot anchors it at a label boundary', () => {
    assert.deepEqual(matchEvent(evt({ urlHostname: 'etailersupply.example.com' }), ix), []);
    assert.deepEqual(matchEvent(evt({ urlHostname: 'etailers' }), ix), [],
      'a bare label does not start with "etailers."');
  });

  it('does not match in the middle or at the end', () => {
    for (const host of ['x.etailers.example.com', 'www.etailers.com', 'shop-etailers.com']) {
      assert.deepEqual(matchEvent(evt({ urlHostname: host }), ix), [], host);
    }
  });

  it('matches case-insensitively, through the host normaliser', () => {
    assert.equal(matchEvent(evt({ urlHostname: 'ETAILERS.VIEWPOINT3DEARTH.COM/x' }), ix).length, 1);
  });

  it('every matching prefix reports', () => {
    const many = indexOf(
      { id: UUID_A, indicatorType: PREFIX, valueNormalised: 'eta' },
      { id: UUID_B, indicatorType: PREFIX, valueNormalised: 'etailers.' },
      { id: UUID_C, indicatorType: PREFIX, valueNormalised: 'prompt.' }
    );
    const hits = matchEvent(evt({ urlHostname: 'etailers.evil.com' }), many);
    assert.equal(hits.length, 2);
    assert.deepEqual(new Set(hits.map((h) => h.indicatorId)), new Set([UUID_A, UUID_B]));
  });

  it('no hostname, no prefix hit', () => {
    for (const host of [null, undefined, '', '  ', '/path']) {
      assert.deepEqual(matchEvent(evt({ urlHostname: host }), ix), [], JSON.stringify(host));
    }
  });
});

describe('matchEvent: all four types on one event', () => {
  const ix = indexOf(
    { id: 'exact-domain', indicatorType: 'domain', valueNormalised: 'c2.evil.com' },
    { id: 'suffix', indicatorType: SUFFIX, valueNormalised: 'evil.com' },
    { id: 'prefix', indicatorType: PREFIX, valueNormalised: 'c2.' },
    { id: 'exact-ip', indicatorType: 'ip', valueNormalised: '10.1.2.3' }
  );

  it('reports every matching indicator, on the field it was seen on', () => {
    const hits = matchEvent(evt({
      urlHostname: 'c2.evil.com/payload', dstIp: '10.1.2.3', srcIp: '10.9.9.9',
    }), ix);
    // 3 on the hostname, 1 on dst, nothing on src.
    assert.equal(hits.length, 4);
    const byField = {};
    for (const h of hits) {
      byField[h.matchedField] = byField[h.matchedField] || [];
      byField[h.matchedField].push(h.indicatorId);
    }
    assert.deepEqual(byField[MATCHED_FIELDS.URL_HOSTNAME].sort(),
      ['exact-domain', 'prefix', 'suffix']);
    assert.deepEqual(byField[MATCHED_FIELDS.DST_IP], ['exact-ip']);
    assert.equal(byField[MATCHED_FIELDS.SRC_IP], undefined);
  });

  it('⛔ MORE THAN THREE HITS IS NOW POSSIBLE — a deliberate widening', () => {
    // Phase 1 documented "0..3 entries, at most one per field" because only
    // one exact match per field existed. With five types, two indicators can
    // legitimately match one field, and reporting only one of them would be a
    // silent false negative for the other analyst's indicator.
    const hits = matchEvent(evt({ urlHostname: 'c2.evil.com' }), ix);
    assert.equal(hits.length, 3, 'three different indicators, one field');
    assert.equal(new Set(hits.map((h) => h.matchedField)).size, 1);
  });

  it('every hit carries the same event context', () => {
    const hits = matchEvent(evt({
      urlHostname: 'c2.evil.com', dstIp: '10.1.2.3', srcUser: 'alice', action: 'block-url',
    }), ix);
    for (const h of hits) {
      assert.equal(h.deviceId, DEV_A);
      assert.equal(h.srcUser, 'alice');
      assert.equal(h.action, 'block-url');
      assert.equal(h.dstIp, '10.1.2.3');
      assert.ok(h.at instanceof Date);
    }
  });

  it('⛔ a PHASE 1 index — domains and ips only — still works', () => {
    // A caller that has not been redeployed loses the new types and keeps the
    // old ones, rather than throwing on the hot path.
    const phase1 = {
      domains: new Map([['c2.evil.com', 'exact-domain']]),
      ips: new Map([['10.1.2.3', 'exact-ip']]),
      size: 2,
      isEmpty: () => false,
    };
    const hits = matchEvent(evt({ urlHostname: 'c2.evil.com', dstIp: '10.1.2.3' }), phase1);
    assert.equal(hits.length, 2);
  });

  it('an index with the new keys present but not Maps contributes nothing and does not throw', () => {
    const junk = {
      domains: new Map([['c2.evil.com', 'exact-domain']]),
      ips: new Map(),
      suffixes: 'nope', prefixes: 42,
      maxSuffixLabels: 'two',
      size: 1,
    };
    let hits;
    assert.doesNotThrow(() => { hits = matchEvent(evt({ urlHostname: 'c2.evil.com' }), junk); });
    assert.equal(hits.length, 1);
  });

});

describe('hostile input: nothing in this module may throw', () => {
  // A throw inside doFlush() takes the flush and therefore the spool file.
  const HOSTILE = [
    null, undefined, 0, -1, NaN, Infinity, '', '   ', 'x', true, false,
    {}, [], [[]], [{}], () => {}, Symbol('s'), 0n,
    new Date('nope'), new Map(), new Set(), /re/,
    Object.create(null),
    { toString() { throw new Error('hostile toString'); } },
    { valueOf() { throw new Error('hostile valueOf'); } },
  ];

  // ⛔ String() ON A HOSTILE VALUE THROWS WHILE BUILDING THE MESSAGE, which
  // would fail these tests for the opposite of the reason they exist (and
  // String(Object.create(null)) throws too). The label has to be as defensive
  // as the module it is describing.
  function label(v) {
    try {
      if (typeof v === 'symbol') return 'Symbol';
      return String(v);
    } catch {
      return '<unprintable>';
    }
  }

  function hostileObject() {
    // Every field the module reads, as a throwing getter.
    const o = {};
    for (const k of ['receivedAt', 'deviceId', 'srcIp', 'dstIp', 'srcUser', 'action',
      'logClass', 'logSubtype', 'urlHostname', 'indicatorId', 'matchedField',
      'observedValue', 'at', 'id', 'indicatorType', 'valueNormalised', 'domains', 'ips']) {
      Object.defineProperty(o, k, {
        enumerable: true,
        get() { throw new Error(`hostile getter ${k}`); },
      });
    }
    return o;
  }

  it('the normalisers survive every hostile value', () => {
    for (const v of HOSTILE.concat([hostileObject()])) {
      assert.doesNotThrow(() => normaliseHost(v), `normaliseHost(${label(v)})`);
      assert.doesNotThrow(() => normaliseIp(v), `normaliseIp(${label(v)})`);
      for (const type of Object.values(INDICATOR_TYPES)) {
        assert.doesNotThrow(() => normaliseIndicatorValue(type, v), `${type}(${label(v)})`);
      }
      assert.doesNotThrow(() => normaliseIndicatorValue(v, 'evil.com'));
      assert.doesNotThrow(() => normaliseIndicatorValue(v, v));
    }
  });

  it('buildIndicatorIndex survives hostile rows and hostile row objects', () => {
    for (const v of HOSTILE) {
      assert.doesNotThrow(() => buildIndicatorIndex(v), `rows=${label(v)}`);
      assert.doesNotThrow(() => buildIndicatorIndex([v]), `rows=[${label(v)}]`);
    }
    assert.doesNotThrow(() => buildIndicatorIndex([hostileObject()]));
    assert.equal(buildIndicatorIndex([hostileObject()]).size, 0);
  });

  it('matchEvent survives a hostile index of every new shape', () => {
    // The three Phase 2 structures are read defensively, so a caller handing
    // over junk in any of them loses those matches and keeps the rest.
    const shapes = [
      { suffixes: new Map([[null, UUID_A]]), maxSuffixLabels: 2 },
      { suffixes: new Map([[{}, UUID_A]]), maxSuffixLabels: 2 },
      { prefixes: new Map([[null, UUID_A], ['', UUID_B], [7, UUID_C]]) },
      { prefixes: new Map([['etailers.', UUID_A]]), suffixes: 'nope' },
    ];
    for (const extra of shapes) {
      const ix = Object.assign({
        domains: new Map([['evil.com', 'exact']]), ips: new Map(),
        suffixes: new Map(), prefixes: new Map(),
        maxSuffixLabels: 0, size: 1,
      }, extra);
      let hits;
      assert.doesNotThrow(() => {
        hits = matchEvent(evt({ urlHostname: 'evil.com', dstIp: '10.1.2.3' }), ix);
      }, JSON.stringify(Object.keys(extra)));
      assert.ok(hits.some((h) => h.indicatorId === 'exact'),
        'the readable half still matches');
    }
  });

  it('matchEvent survives a hostile event and a hostile index', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'domain', valueNormalised: 'evil.com' });
    for (const v of HOSTILE.concat([hostileObject()])) {
      assert.doesNotThrow(() => matchEvent(v, ix), `event=${label(v)}`);
      assert.doesNotThrow(() => matchEvent(evt({ urlHostname: 'evil.com' }), v), `index=${label(v)}`);
      assert.doesNotThrow(() => matchEvent(v, v));
    }
    assert.deepEqual(matchEvent(hostileObject(), ix), []);
  });

  it('a hostile event field does not stop a readable one matching', () => {
    const ix = indexOf({ id: UUID_A, indicatorType: 'ip', valueNormalised: '8.8.8.8' });
    const e = { dstIp: '8.8.8.8', receivedAt: new Date('2026-11-30T10:00:00Z') };
    Object.defineProperty(e, 'srcUser', { enumerable: true, get() { throw new Error('boom'); } });
    Object.defineProperty(e, 'urlHostname', { enumerable: true, get() { throw new Error('boom'); } });
    let hits;
    assert.doesNotThrow(() => { hits = matchEvent(e, ix); });
    assert.equal(hits.length, 1);
    assert.equal(hits[0].srcUser, null);
  });

  it('aggregateHits survives hostile hits, and an ignored extra argument', () => {
    for (const v of HOSTILE) {
      assert.doesNotThrow(() => aggregateHits(v), `hits=${label(v)}`);
      assert.doesNotThrow(() => aggregateHits([v]), `hits=[${label(v)}]`);
      // ⛔ A SECOND ARGUMENT IS IGNORED, NOT READ. `aggregateHits` carried an
      // `opts` for one unshipped revision of Phase 2 (a distinct-value cap)
      // and the signature was reverted; a caller still passing one must not be
      // able to change anything, and must not be able to throw.
      assert.doesNotThrow(() => aggregateHits([rawHit()], v), `extra arg=${label(v)}`);
    }
    assert.doesNotThrow(() => aggregateHits([rawHit()], hostileObject()));
    assert.doesNotThrow(() => aggregateHits([hostileObject()]));
    assert.doesNotThrow(() => aggregateHits([rawHit({ deviceId: { toString() { throw new Error('x'); } } })]));
  });

  it('a hostile grain value is treated as unreadable, not guessed at', () => {
    const hostile = { toString() { throw new Error('x'); } };
    const { rows } = aggregateHits([rawHit({ deviceId: hostile }), rawHit({ deviceId: hostile })]);
    assert.equal(rows.length, 1, 'two unreadable device ids group as one unreadable');
  });
});

// ───────────────────────────────────────────────── the hot path's own limits

describe('what may reach the collector hot path', () => {
  // ⛔ COMMENTS STRIPPED THROUGH THE SHARED HELPER, NOT A LOCAL PAIR OF
  // REPLACES. The reasoning in this module's comments routinely quotes the
  // thing being forbidden, so a scan over raw text reads the prose as the code
  // — the trap this repo has hit three times. And the stripping ORDER is its
  // own trap: tests/stripOrder.test.js records that block-before-line lets a
  // '/*' inside a '//' comment eat everything to the next '*/', and fails the
  // build on any test file that rolls that order itself.
  const code = stripComments(fs.readFileSync(MODULE_PATH, 'utf8'));

  it('⛔ requires NOTHING but complianceTrend — pdfkit must never reach the collector', () => {
    const requires = [...code.matchAll(/require\(\s*['"]([^'"]+)['"]\s*\)/g)].map((m) => m[1]);
    assert.deepEqual(requires, ['../engines/complianceTrend'],
      'a second require here is a new dependency on the ingest hot path');
  });

  it('⛔ has no clock of its own — a hit is dated from the EVENT, never from now', () => {
    // The behavioural proof is the undatable suite above: with a fallback
    // clock, `undatable` could never be non-zero. This is the belt-and-braces
    // half.
    assert.equal(/new Date\(\s*\)/.test(code), false, 'new Date() found');
    assert.equal(/Date\.now\s*\(/.test(code), false, 'Date.now() found');
  });

  it('⛔ implements NO CIDR AT ALL — v4 or v6 — and refuses it by name', () => {
    // Behavioural, not a source scan. v4 ranges are Phase 2b: measured at
    // ~816 MB/day against the whole hostname axis's ~4 MB/day, so they need a
    // row budget argued on their own cardinality. v6 ranges carry a second
    // refusal that outlives 2b, because a 128-bit mask needs BigInt or a
    // four-word split and a matcher that is subtly wrong on a watchlist
    // UNDER-reports.
    for (const range of ['10.0.0.0/8', '192.168.1.0/24', '1.2.3.4/32',
      '2001:db8::/32', '::/0', 'fe80::/10', '::1/128']) {
      assert.equal(normaliseIndicatorValue('cidr', range), null, range);
    }
    // The exact types keep working, including for v6.
    assert.equal(normaliseIndicatorValue(INDICATOR_TYPES.IP, '2001:db8::1'), '2001:db8:0:0:0:0:0:1');
    assert.equal(normaliseIndicatorValue(INDICATOR_TYPES.IP, '10.0.0.0'), '10.0.0.0');

    // ⛔ WHAT CLOSES THIS GAP IS THE VOCABULARY ASSERTION BELOW, NOT THESE
    // NAMES. A banned-name list is weak by construction: `ipInCidr` is RED
    // and `function matchSuffix` is GREEN, so it only catches a reimplementation
    // that happens to reuse one of the spellings somebody thought of. The real
    // guard is that `INDICATOR_TYPES` has exactly four members and
    // `normaliseIndicatorValue` returns null for `cidr` — a fifth type cannot
    // be ARMED without failing the parity test in the index suite, whatever
    // its helpers are called. These two lines are kept only because the
    // v2.239.0 deletion is recent enough that a half-reverted merge is a real
    // risk; they are not the thing doing the work and should be dropped once
    // Phase 2b lands its own matcher.
    assert.equal(/BigInt/.test(code), false);
    assert.equal(/maskIpv4|intToIpv4|normaliseCidr/.test(code), false);
  });

  it('⛔ no distinct-value cap machinery survives, reachable or not', () => {
    // It was designed and deleted UNBUILT. Dead-but-present cap code would be
    // a guard that cannot fire, which is the shape this repo names most often.
    for (const gone of ['DISTINCT_CAP', 'distinctSoFar', 'suppressed',
      'resolveCap', 'readSoFar', 'overflowKeyFor', 'distinctCap']) {
      assert.equal(code.includes(gone), false, `${gone} should have been deleted`);
    }
    assert.deepEqual(Object.keys(aggregateHits([rawHit()])).sort(), ['rows', 'undatable']);
    assert.equal(aggregateHits.length, 1, 'and the signature takes one argument');
  });

  it('the exported vocabulary is frozen and is exactly the four types', () => {
    assert.equal(Object.isFrozen(INDICATOR_TYPES), true);
    assert.equal(Object.isFrozen(MATCHED_FIELDS), true);
    assert.deepEqual(Object.values(INDICATOR_TYPES).sort(),
      ['domain', 'domain_suffix', 'hostname_prefix', 'ip']);
    // ⛔ THREE FIELDS, STILL — a suffix hit on a hostname is `url_hostname`,
    // exactly as an exact one is. The column records WHERE it was seen; which
    // indicator matched is already carried by indicator_id.
    assert.deepEqual(Object.values(MATCHED_FIELDS).sort(), ['dst_ip', 'src_ip', 'url_hostname']);
  });
});

// ─────────────────────────────────────────────────────────── the day key, by zone

// ⛔ WHY CHILD PROCESSES. `hit_date` must be the LOCAL day: the syslog
// partitions are bounded at local midnight (+07 on the reference deployment)
// and every nightly job writes CURRENT_DATE, which PostgreSQL also evaluates
// locally. A UTC-derived key puts every hit on the wrong day for 7 hours out
// of 24 — the exact bug complianceTrend.js shipped, in the very function this
// module imports. An IN-PROCESS test cannot fail on it: under a UTC host local
// midnight IS UTC midnight. V8 caches the zone per process, so each zone runs
// in its own child.
//
// ⛔ THE ZONE LIST IS CHOSEN, NOT DECORATIVE. A NEGATIVE offset cannot expose
// this — 01:00 local in UTC-5 is 06:00Z on the SAME day — so a suite built
// from UTC and a US zone passes on the broken code. Asia/Bangkok is what
// production runs; Pacific/Kiritimati (UTC+14) is the largest offset there is.
const ZONES = ['UTC', 'Asia/Bangkok', 'Pacific/Kiritimati', 'America/New_York'];

// Local wall-clock moments whose UTC date is the PREVIOUS day in every
// positive-offset zone, which is what makes the two formattings disagree.
const LOCAL_MOMENTS = [
  [2026, 11, 30, 1, 0],
  [2026, 11, 30, 0, 1],
  [2026, 12, 1, 2, 30],
  [2027, 1, 1, 0, 30],
  [2026, 3, 1, 1, 0],
];

function hitDatesUnder(zone) {
  const script = `
    const { aggregateHits } = require(${JSON.stringify(MODULE_PATH)});
    const moments = ${JSON.stringify(LOCAL_MOMENTS)};
    // new Date(y, m-1, d, hh, mm) is LOCAL wall-clock time, which is the shape
    // a receivedAt taken on the server has.
    const hits = moments.map(([y, m, d, hh, mm]) => ({
      indicatorId: 'id-' + y + m + d + hh + mm,
      deviceId: null,
      matchedField: 'dst_ip',
      observedValue: '8.8.8.8',
      srcIp: null,
      srcUser: null,
      dstIp: '8.8.8.8',
      action: 'allow',
      logClass: 'traffic',
      logSubtype: null,
      at: new Date(y, m - 1, d, hh, mm),
    }));
    const { rows, undatable } = aggregateHits(hits);
    console.log(JSON.stringify({
      days: rows.map((r) => r.hitDate),
      undatable,
      firstSeen: rows.map((r) => r.firstSeenAt.getTime()),
    }));
  `;
  const out = execFileSync(process.execPath, ['-e', script], {
    env: { ...process.env, TZ: zone },
    encoding: 'utf8',
  });
  return JSON.parse(out);
}

const EXPECTED_DAYS = LOCAL_MOMENTS.map(
  ([y, m, d]) => `${y}-${String(m).padStart(2, '0')}-${String(d).padStart(2, '0')}`
);

for (const zone of ZONES) {
  test(`hitDate is the LOCAL day under TZ=${zone}`, () => {
    const got = hitDatesUnder(zone);
    assert.equal(got.undatable, 0, `a real local moment was reported undatable under TZ=${zone}`);
    assert.deepEqual(
      got.days,
      EXPECTED_DAYS,
      `under TZ=${zone} a hit was filed on a different calendar day than it happened`
    );
  });
}

test('the two seen-at timestamps are the same INSTANT in every zone', () => {
  // The day key is local; the timestamps are absolute. Both must be true at
  // once, or a hit's date and its own first_seen_at would disagree.
  const perZone = ZONES.map((z) => hitDatesUnder(z).firstSeen);
  for (const [i, zone] of ZONES.entries()) {
    assert.equal(perZone[i].length, LOCAL_MOMENTS.length, `TZ=${zone}`);
    assert.ok(perZone[i].every((t) => Number.isFinite(t)), `TZ=${zone} produced a non-instant`);
  }
  // Each zone's local wall-clock moment is a DIFFERENT absolute instant, which
  // is the point: the local day is preserved, not the epoch value.
  assert.notDeepEqual(perZone[ZONES.indexOf('UTC')], perZone[ZONES.indexOf('Asia/Bangkok')]);
});
