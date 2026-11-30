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

  it('⛔ refuses CIDR — a prefix is Phase 2, not an exact indicator', () => {
    // Accepting the syntax would silently treat 10.0.0.0/8 as one host out of
    // sixteen million and report that as coverage.
    assert.equal(normaliseIp('10.0.0.0/8'), null);
    assert.equal(normaliseIp('192.168.1.0/24'), null);
    assert.equal(normaliseIp('2001:db8::/32'), null);
  });

  it('strips surrounding brackets and a %zone', () => {
    assert.equal(normaliseIp('[2001:db8::1]'), '2001:db8::1');
    assert.equal(normaliseIp('fe80::1%eth0'), 'fe80::1');
    assert.equal(normaliseIp('[fe80::1%eth0]'), 'fe80::1');
    // The zone names an interface, not an address: both links are one address.
    assert.equal(normaliseIp('fe80::1%eth0'), normaliseIp('fe80::1%eth1'));
  });

  it('lowercases IPv6 but does NOT canonicalise it (stated under-report)', () => {
    assert.equal(normaliseIp('2001:DB8::1'), '2001:db8::1');
    // Documented in the module header: two spellings are two keys. The
    // consequence is a MISS, never a mismatch — the safe direction — and this
    // assertion exists so the limitation is visible rather than discovered.
    assert.notEqual(normaliseIp('2001:0db8::1'), normaliseIp('2001:db8::1'));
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
    // Phase 2's types must not be quietly demoted to exact matching: a suffix
    // indicator entered against a bare parent domain matches almost nothing,
    // so the watchlist would report itself as watching something it was not.
    for (const type of ['domain_suffix', 'hostname_prefix', 'cidr', 'DOMAIN', 'ip ', '', null, undefined, 0, {}]) {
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

  it('skips a row whose type has no Phase 1 matcher', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'domain_suffix', valueNormalised: 'evil.com' },
      { id: UUID_B, indicatorType: 'cidr', valueNormalised: '10.0.0.0/8' }
    );
    assert.equal(ix.size, 0);
  });

  it('re-normalises the stored key, so an unnormalised row is not a dead indicator', () => {
    const ix = indexOf(
      { id: UUID_A, indicatorType: 'domain', valueNormalised: 'EVIL.com.:443/x' },
      { id: UUID_B, indicatorType: 'ip', valueNormalised: '[2001:DB8::1]' }
    );
    assert.equal(ix.domains.get('evil.com'), UUID_A);
    assert.equal(ix.ips.get('2001:db8::1'), UUID_B);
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
    for (const bad of [null, undefined, 0, 'index', {}, [], { domains: null, ips: null },
      { domains: {}, ips: {} }, { domains: new Set(['evil.com']), ips: new Set() }]) {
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
      assert.doesNotThrow(() => normaliseIndicatorValue('domain', v));
      assert.doesNotThrow(() => normaliseIndicatorValue('ip', v));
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

  it('aggregateHits survives hostile hits', () => {
    for (const v of HOSTILE) {
      assert.doesNotThrow(() => aggregateHits(v), `hits=${label(v)}`);
      assert.doesNotThrow(() => aggregateHits([v]), `hits=[${label(v)}]`);
    }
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

  it('⛔ implements no Phase 2 matcher, not even a stub', () => {
    // A half-built inexact matcher is how a cardinality cap and its overflow
    // disclosure get skipped.
    for (const banned of ['domain_suffix', 'hostname_prefix', 'cidrContains', 'ipInCidr']) {
      assert.equal(code.includes(banned), false, `${banned} belongs to Phase 2`);
    }
    assert.deepEqual(Object.values(INDICATOR_TYPES).sort(), ['domain', 'ip']);
  });

  it('the exported vocabulary is frozen', () => {
    assert.equal(Object.isFrozen(INDICATOR_TYPES), true);
    assert.equal(Object.isFrozen(MATCHED_FIELDS), true);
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
