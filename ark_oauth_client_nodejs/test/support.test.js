import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as root from '../src/index.js';
import * as support from '../src/support/index.js';
import { format, haystack, match, percentDecode, standaloneNumber } from '../src/support/matcher.js';
import { hintLine, supportHint } from '../src/support/hint.js';
import { ArkOAuthClient } from '../src/client.js';
import { ArkCallbackError, ArkError, ArkNetworkError } from '../src/errors.js';

/**
 * Ark Support: the matcher against the rules of agents/agent-002-support/MATCHING.md, and the
 * lexicon that ships with the package against the cases every implementation passes.
 *
 * The lexicon and the cases are generated copies that grow with every release, so nothing here
 * names a skill of theirs. The rules are tested on small lexicons written in the test.
 */

const CASES = JSON.parse(readFileSync(new URL('./support-cases.json', import.meta.url), 'utf8')).cases;

/** A skill with the fields the schema requires, around the signals a test is about. */
const skillOf = (id, signals, extra = {}) => ({
  id,
  title: `Title of ${id}`,
  area: 'sign-in',
  libraries: ['*'],
  side: 'client',
  severity: 'blocker',
  looks_like: `What ${id} looks like.`,
  symptoms: ['A symptom.'],
  signals,
  cause: `The cause of ${id}.`,
  confirm: [{ do: 'Look.' }],
  fix: [{ who: 'developer', do: 'Fix it.' }],
  avoid: [],
  ...extra
});
const lexiconOf = (...skills) => ({ lexicon: 'ark-support', version: 7, updated: '2026-01-01', skills });
const idsOf = (report) => report.matches.map((m) => m.id);

describe('the shared cases', () => {
  test('the file holds cases', () => {
    assert.ok(Array.isArray(CASES) && CASES.length > 0);
  });

  for (const [index, c] of CASES.entries()) {
    test(`case ${index + 1}: ${c.name}`, () => {
      const report = support.diagnose(c.text, { status: c.status, library: c.library });
      const got = report.matches[0]?.id ?? null;
      const then = report.matches.slice(1).map((m) => `${m.id}:${m.score}`).join(', ');
      assert.equal(got, c.expect ?? null, `expected ${c.expect ?? 'no match'}, got ${got ?? 'no match'}${then ? ` (then ${then})` : ''}`);
      if ((c.expect ?? null) === null) assert.equal(report.matches.length, 0);
    });
  }

  test('every skill a case expects is in the lexicon', () => {
    for (const c of CASES) if (c.expect) assert.ok(support.skill(c.expect), `case '${c.name}' expects '${c.expect}'`);
  });
});

describe('percent-decoding', () => {
  test('ASCII escapes are decoded, in either case of hex digit', () => {
    assert.equal(percentDecode('https%3A%2F%2Fidp.example.com%2ft'), 'https://idp.example.com/t');
    assert.equal(percentDecode('%41%7e%20%00'), 'A~ \u0000');
    assert.equal(percentDecode('ends%41'), 'endsA');
  });

  test('anything from 0x80 up is left as it is', () => {
    assert.equal(percentDecode('caf%C3%A9 %80 %ff %7F'), 'caf%C3%A9 %80 %ff \u007f');
  });

  test('malformed sequences are left alone', () => {
    for (const text of ['100%', '%', '%4', '%zz', '%g1', '%1g', '% 41', '%%', 'a%2']) assert.equal(percentDecode(text), text);
    assert.equal(percentDecode('%%41'), '%A');
  });

  test('one pass only, and + stays +', () => {
    assert.equal(percentDecode('%2541'), '%41');
    assert.equal(percentDecode('a+b%2Bc'), 'a+b+c');
  });

  test('the haystack is the text, a newline and the decoded text, lower-cased', () => {
    assert.equal(haystack('ISS=https%3A%2F%2FIdp'), 'iss=https%3a%2f%2fidp\niss=https://idp');
    assert.equal(haystack(''), '\n');
    assert.equal(haystack(null), '\n');
    assert.equal(haystack(undefined), '\n');
  });

  test('a term is found in the text as it was written and as it decodes', () => {
    const lexicon = lexiconOf(skillOf('decoded', [{ all: ['iss=https://'] }]), skillOf('raw', [{ all: ['%3a%2f%2f'] }]));
    assert.deepEqual(idsOf(match(lexicon, '/cb?iss=https%3A%2F%2Fidp.example.com')), ['decoded', 'raw']);
    assert.deepEqual(idsOf(match(lexicon, '/cb?iss=https://idp.example.com')), ['decoded']);
  });
});

describe('a status', () => {
  const lexicon = lexiconOf(skillOf('forbidden', [{ status: 403 }]));

  test('without one given, its digits must stand alone in the text', () => {
    assert.equal(standaloneNumber('403', '403'), true);
    assert.equal(standaloneNumber('http 403 forbidden', '403'), true);
    assert.equal(standaloneNumber('x403y', '403'), true);
    assert.equal(standaloneNumber('status=403.', '403'), true);
    assert.equal(standaloneNumber('4031', '403'), false);
    assert.equal(standaloneNumber('1403', '403'), false);
    assert.equal(standaloneNumber('14031', '403'), false);
    // A later standing-alone occurrence counts after one that does not.
    assert.equal(standaloneNumber('port 14031, status 403', '403'), true);
    assert.equal(standaloneNumber('nothing', '403'), false);

    assert.deepEqual(idsOf(match(lexicon, 'GET /signin-oidc -> 403 Forbidden')), ['forbidden']);
    assert.deepEqual(idsOf(match(lexicon, 'took 4031 ms')), []);
    // Decoded text counts too: %34 is "4".
    assert.deepEqual(idsOf(match(lexicon, 'status %3403')), ['forbidden']);
  });

  test('one that is given is the status, whatever the text says', () => {
    assert.deepEqual(idsOf(match(lexicon, 'no number here', { status: 403 })), ['forbidden']);
    assert.deepEqual(idsOf(match(lexicon, '403 Forbidden', { status: 500 })), []);
    assert.deepEqual(idsOf(match(lexicon, '403 Forbidden', { status: null })), ['forbidden']);
    assert.deepEqual(idsOf(match(lexicon, '403 Forbidden', { status: undefined })), ['forbidden']);
  });

  test('a status beside terms needs both', () => {
    const both = lexiconOf(skillOf('callback', [{ all: ['signin-oidc'], status: 403 }]));
    assert.deepEqual(idsOf(match(both, '/signin-oidc', { status: 403 })), ['callback']);
    assert.deepEqual(idsOf(match(both, '/signin-oidc 403')), ['callback']);
    assert.deepEqual(idsOf(match(both, '/signin-oidc', { status: 200 })), []);
    assert.deepEqual(idsOf(match(both, '/elsewhere', { status: 403 })), []);
  });
});

describe('a signal', () => {
  test('all, any and none each do what they say', () => {
    const lexicon = lexiconOf(skillOf('s', [{ all: ['alpha', 'beta'], any: ['gamma', 'delta'], none: ['omega'] }]));
    assert.deepEqual(idsOf(match(lexicon, 'alpha beta gamma')), ['s']);
    assert.deepEqual(idsOf(match(lexicon, 'ALPHA Beta DELTA')), ['s']);
    assert.deepEqual(idsOf(match(lexicon, 'alpha gamma')), [], 'every all term');
    assert.deepEqual(idsOf(match(lexicon, 'alpha beta')), [], 'one any term');
    assert.deepEqual(idsOf(match(lexicon, 'alpha beta gamma omega')), [], 'no none term');
  });

  test('a term is matched whatever case it was written in', () => {
    const lexicon = lexiconOf(skillOf('s', [{ all: ['Invalid_Request'] }]));
    assert.deepEqual(idsOf(match(lexicon, 'error=INVALID_REQUEST')), ['s']);
  });

  test('one with neither all, any nor status never matches', () => {
    const lexicon = lexiconOf(skillOf('empty', [{}]), skillOf('none-only', [{ none: ['zzz'] }]), skillOf('blank-lists', [{ all: [], any: [] }]));
    assert.deepEqual(idsOf(match(lexicon, 'anything at all')), []);
  });
});

describe('score, confidence and order', () => {
  test('the best weight, plus one for each further matching signal, at most three', () => {
    const lexicon = lexiconOf(
      skillOf('one', [{ all: ['x'], weight: 7 }]),
      skillOf('two', [{ all: ['x'], weight: 7 }, { all: ['x'], weight: 2 }]),
      skillOf('five', [{ all: ['x'] }, { all: ['x'] }, { all: ['x'] }, { all: ['x'] }, { all: ['x'] }]),
      skillOf('part', [{ all: ['x'], weight: 4 }, { all: ['never'], weight: 10 }])
    );
    const scores = Object.fromEntries(match(lexicon, 'x', { max: 10 }).matches.map((m) => [m.id, m.score]));
    assert.deepEqual(scores, { one: 7, two: 8, five: 8, part: 4 });
  });

  test('a signal that names no weight weighs 5', () => {
    assert.equal(match(lexiconOf(skillOf('s', [{ all: ['x'] }])), 'x').matches[0].score, 5);
  });

  test('high from 8, medium from 5, otherwise low', () => {
    const lexicon = lexiconOf(...[10, 8, 7, 5, 4, 1].map((weight) => skillOf(`w${String(weight).padStart(2, '0')}`, [{ all: ['x'], weight }])));
    const confidence = Object.fromEntries(match(lexicon, 'x', { max: 10 }).matches.map((m) => [m.score, m.confidence]));
    assert.deepEqual(confidence, { 10: 'high', 8: 'high', 7: 'medium', 5: 'medium', 4: 'low', 1: 'low' });
  });

  test('higher score first, then id in ordinal order', () => {
    const lexicon = lexiconOf(
      skillOf('b', [{ all: ['x'], weight: 6 }]),
      skillOf('a-b', [{ all: ['x'], weight: 6 }]),
      skillOf('a', [{ all: ['x'], weight: 6 }]),
      skillOf('z', [{ all: ['x'], weight: 9 }]),
      skillOf('a1', [{ all: ['x'], weight: 6 }]),
      skillOf('B', [{ all: ['x'], weight: 6 }])
    );
    // Ordinal: "B" (0x42) before "a" (0x61), and "-" (0x2d) before "1" (0x31).
    assert.deepEqual(idsOf(match(lexicon, 'x', { max: 10 })), ['z', 'B', 'a', 'a-b', 'a1', 'b']);
  });

  test('a skill with no matching signal is not a match', () => {
    assert.deepEqual(match(lexiconOf(skillOf('s', [{ all: ['x'] }])), 'y'), { lexicon_version: 7, matches: [] });
  });
});

describe('the library', () => {
  const lexicon = lexiconOf(
    skillOf('everywhere', [{ all: ['x'] }], { libraries: ['*'] }),
    skillOf('node-only', [{ all: ['x'] }], { libraries: ['node'] }),
    skillOf('python-rust', [{ all: ['x'] }], { libraries: ['python', 'rust'] })
  );

  test('a skill is skipped when the library named is not one of its own', () => {
    assert.deepEqual(idsOf(match(lexicon, 'x', { library: 'node' })), ['everywhere', 'node-only']);
    assert.deepEqual(idsOf(match(lexicon, 'x', { library: 'rust' })), ['everywhere', 'python-rust']);
    assert.deepEqual(idsOf(match(lexicon, 'x', { library: 'server' })), ['everywhere']);
  });

  test('with none named, nothing is skipped: the library is never assumed', () => {
    assert.deepEqual(idsOf(match(lexicon, 'x')), ['everywhere', 'node-only', 'python-rust']);
    assert.deepEqual(idsOf(match(lexicon, 'x', { library: null })), ['everywhere', 'node-only', 'python-rust']);
    assert.deepEqual(idsOf(match(lexicon, 'x', { library: '  ' })), ['everywhere', 'node-only', 'python-rust']);
  });

  test('the name is trimmed and its case ignored', () => {
    assert.deepEqual(idsOf(match(lexicon, 'x', { library: ' Node ' })), ['everywhere', 'node-only']);
  });
});

describe('max', () => {
  const lexicon = lexiconOf(...['a', 'b', 'c', 'd', 'e', 'f', 'g'].map((id) => skillOf(id, [{ all: ['x'] }])));

  test('the first five are returned unless another number is asked for', () => {
    assert.deepEqual(idsOf(match(lexicon, 'x')), ['a', 'b', 'c', 'd', 'e']);
    assert.deepEqual(idsOf(match(lexicon, 'x', { max: 1 })), ['a']);
    assert.deepEqual(idsOf(match(lexicon, 'x', { max: 7 })), ['a', 'b', 'c', 'd', 'e', 'f', 'g']);
    assert.deepEqual(idsOf(match(lexicon, 'x', { max: 100 })), ['a', 'b', 'c', 'd', 'e', 'f', 'g']);
    assert.deepEqual(idsOf(match(lexicon, 'x', { max: 0 })), []);
    assert.deepEqual(idsOf(match(lexicon, 'x', { max: -3 })), []);
  });
});

describe('the report', () => {
  const full = skillOf('full', [{ all: ['x'], weight: 9 }], {
    confirm: [{ do: 'Ask the host.', run: 'curl -i https://{app}/', expect: '403' }, { do: 'Read the log.' }],
    probe: 'callback-query-url',
    fix: [
      { who: 'operator', do: 'Change the client.', settings: { server: 'Console: Clients', python: 'response_mode="form_post"', node: "responseMode: 'form_post'" } },
      { who: 'hosting', do: 'Switch the rule off.' }
    ],
    avoid: ['Turning the firewall off.'],
    standards: ['RFC 9207'],
    docs: ['a/README.md', 'b/README.md'],
    since: '2.1.2'
  });
  const bare = skillOf('bare', [{ all: ['x'], weight: 6 }]);
  const lexicon = lexiconOf(full, bare);

  test('has exactly the fields of MATCHING.md, under their own names', () => {
    const report = match(lexicon, 'x');
    assert.deepEqual(Object.keys(report), ['lexicon_version', 'matches']);
    assert.equal(report.lexicon_version, 7);
    assert.deepEqual(Object.keys(report.matches[0]), [
      'id', 'title', 'confidence', 'score', 'area', 'side', 'severity', 'looks_like', 'cause', 'confirm', 'probe', 'fix', 'avoid', 'standards', 'docs'
    ]);
    assert.deepEqual(report.matches[0], {
      id: 'full',
      title: 'Title of full',
      confidence: 'high',
      score: 9,
      area: 'sign-in',
      side: 'client',
      severity: 'blocker',
      looks_like: 'What full looks like.',
      cause: 'The cause of full.',
      confirm: full.confirm,
      probe: 'callback-query-url',
      fix: full.fix,
      avoid: ['Turning the firewall off.'],
      standards: ['RFC 9207'],
      docs: ['a/README.md', 'b/README.md']
    });
    // What a skill leaves out is still there, empty.
    const second = report.matches[1];
    assert.equal(second.probe, null);
    assert.deepEqual([second.standards, second.docs], [[], []]);
    // It is JSON: it survives the trip.
    assert.deepEqual(JSON.parse(JSON.stringify(report)), report);
  });

  test('as text with a library named: that library\'s setting and the server\'s', () => {
    assert.equal(
      format(match(lexicon, 'x'), 'node'),
      [
        '1. Title of full [high] (full)',
        '   Looks like: What full looks like.',
        '   Cause: The cause of full.',
        '   Confirm: Ask the host. Run: curl -i https://{app}/ Expect: 403',
        '   Confirm: Read the log.',
        '   Fix (operator): Change the client.',
        "      node: responseMode: 'form_post'",
        '      server: Console: Clients',
        '   Fix (hosting): Switch the rule off.',
        '   Avoid: Turning the firewall off.',
        '   Docs: a/README.md, b/README.md',
        '',
        '2. Title of bare [medium] (bare)',
        '   Looks like: What bare looks like.',
        '   Cause: The cause of bare.',
        '   Confirm: Look.',
        '   Fix (developer): Fix it.'
      ].join('\n')
    );
    assert.equal(format(match(lexicon, 'x'), ' NODE '), format(match(lexicon, 'x'), 'node'));
  });

  test('as text with no library named: every library\'s setting, in order of name', () => {
    const text = format(match(lexicon, 'x', { max: 1 }));
    assert.deepEqual(text.split('\n').slice(5, 9), [
      '   Fix (operator): Change the client.',
      "      node: responseMode: 'form_post'",
      '      python: response_mode="form_post"',
      '      server: Console: Clients'
    ]);
    // A library the fix has no setting for shows the server's alone.
    assert.deepEqual(format(match(lexicon, 'x', { max: 1 }), 'rust').split('\n').slice(5, 8), [
      '   Fix (operator): Change the client.',
      '      server: Console: Clients',
      '   Fix (hosting): Switch the rule off.'
    ]);
  });

  test('an empty report says so and points at the full list, and never guesses', () => {
    const text = support.formatReport(support.diagnose(''));
    assert.match(text, /^No known issue matched\. /);
    assert.match(text, /ark-doctor --list/);
    assert.equal(support.formatReport({ lexicon_version: 1, matches: [] }, 'node'), text);
  });
});

describe('the lexicon that ships', () => {
  test('is exported from the package root and as its own module', () => {
    assert.equal(root.support.diagnose, support.diagnose);
    for (const name of ['diagnose', 'skills', 'skill', 'formatReport', 'lexiconVersion', 'probeCallback']) {
      assert.equal(typeof root.support[name], 'function', name);
    }
  });

  test('says which lexicon it is', () => {
    const { version, updated } = support.lexiconVersion();
    assert.ok(Number.isInteger(version) && version >= 1);
    assert.equal(/^\d{4}-\d{2}-\d{2}$/.test(updated), true);
    assert.equal(support.LEXICON_VERSION, version);
    assert.equal(support.LEXICON_UPDATED, updated);
    assert.equal(support.diagnose('anything').lexicon_version, version);
    assert.equal(support.LIBRARY, 'node');
  });

  test('every skill is found by its id, and an unknown id is null', () => {
    const all = support.skills();
    assert.ok(all.length > 0);
    assert.equal(new Set(all.map((s) => s.id)).size, all.length);
    for (const s of all) assert.equal(support.skill(s.id), s);
    assert.equal(support.skill('no-such-skill-in-any-lexicon'), null);
    assert.equal(support.skill(undefined), null);
  });

  test('cannot be changed by a caller', () => {
    const first = support.skills()[0];
    assert.throws(() => {
      first.title = 'changed';
    }, TypeError);
    assert.throws(() => support.skills().push({}), TypeError);
    assert.throws(() => first.signals.push({}), TypeError);
  });

  test('a skill in full, as text, shows this library\'s settings when asked', () => {
    for (const s of support.skills()) {
      const text = support.formatSkill(s, 'node');
      assert.ok(text.startsWith(`${s.title} (${s.id})`));
      assert.ok(text.includes(`   Cause: ${s.cause}`));
      assert.equal(text.includes('      python: '), false, s.id);
    }
  });

  test('diagnose takes its text as it comes', () => {
    for (const text of [null, undefined, '', 42, {}]) assert.deepEqual(support.diagnose(text).matches, support.diagnose(String(text ?? '')).matches);
  });
});

describe('the hint where the library reports a failure', () => {
  const high = { id: 'known-issue', title: 'A known issue', confidence: 'high', score: 9 };
  const answering = (matches, calls = []) => (text, options) => {
    calls.push({ text, options });
    return { lexicon_version: 1, matches };
  };
  const recorder = () => {
    const lines = [];
    return { lines, warn: (line) => lines.push(line) };
  };

  test('a high match is left on the error and named in the log, in one line', () => {
    const logger = recorder();
    const calls = [];
    const error = new ArkCallbackError('the callback failed.');
    assert.equal(supportHint(error, { logger, diagnose: answering([high], calls) }), high);
    assert.equal(error.support, high);
    assert.deepEqual(logger.lines, ['ark-support: known-issue: A known issue. Run: ark-doctor --skill known-issue']);
    assert.equal(hintLine(high), logger.lines[0]);
    // The failure's own text, with this library's name and no more than the best match.
    assert.deepEqual(calls, [{ text: 'ArkCallbackError: the callback failed.', options: { status: null, library: 'node', max: 1 } }]);
    // Nothing else about the error changed.
    assert.equal(error.message, 'the callback failed.');
    assert.equal(error.name, 'ArkCallbackError');
  });

  test('anything less than high is null, and silent', () => {
    for (const confidence of ['medium', 'low']) {
      const logger = recorder();
      const error = new ArkError('x');
      assert.equal(supportHint(error, { logger, diagnose: answering([{ ...high, confidence }]) }), null);
      assert.equal(error.support, null);
      assert.deepEqual(logger.lines, []);
    }
    const logger = recorder();
    const error = new ArkError('x');
    assert.equal(supportHint(error, { logger, diagnose: answering([]) }), null);
    assert.equal(error.support, null);
    assert.deepEqual(logger.lines, []);
  });

  test('the status an endpoint answered with goes along', () => {
    const calls = [];
    supportHint(Object.assign(new ArkError('x'), { status: 403 }), { diagnose: answering([], calls) });
    supportHint(Object.assign(new ArkError('x'), { status: 0 }), { diagnose: answering([], calls) });
    assert.deepEqual(calls.map((c) => c.options.status), [403, null]);
  });

  test('an error is looked at once, however many layers it passes through', () => {
    const logger = recorder();
    const calls = [];
    const error = new ArkError('x');
    supportHint(error, { logger, diagnose: answering([high], calls) });
    assert.equal(supportHint(error, { logger, diagnose: answering([high], calls) }), high);
    assert.equal(calls.length, 1);
    assert.equal(logger.lines.length, 1);
  });

  test('the same issue is named at most once a minute per logger', () => {
    const logger = recorder();
    const other = recorder();
    const hint = (now, to = logger, match = high) => supportHint(new ArkError('x'), { logger: to, diagnose: answering([match]), now });
    hint(1_000_000);
    hint(1_030_000);
    assert.equal(logger.lines.length, 1);
    // Another issue, and another logger, are not held back by it.
    hint(1_030_000, logger, { ...high, id: 'another-issue' });
    hint(1_030_000, other);
    assert.equal(logger.lines.length, 2);
    assert.equal(other.lines.length, 1);
    hint(1_060_000);
    assert.equal(logger.lines.length, 3);
  });

  test('a failure in the hint never surfaces', () => {
    const broken = () => {
      throw new Error('the lexicon is broken');
    };
    const error = new ArkError('x');
    assert.equal(supportHint(error, { logger: recorder(), diagnose: broken }), null);
    assert.equal(error.support, null);

    const throwing = { warn: () => { throw new Error('the logger is broken'); } };
    assert.doesNotThrow(() => supportHint(new ArkError('x'), { logger: throwing, diagnose: answering([high]) }));
    assert.doesNotThrow(() => supportHint(Object.freeze(new Error('frozen')), { diagnose: answering([high]) }));
    for (const notAnError of [null, undefined, 'a string', 42]) assert.equal(supportHint(notAnError, { diagnose: answering([high]) }), null);
    // No logger at all is silence, with the match still on the error.
    const quiet = new ArkError('x');
    assert.equal(supportHint(quiet, { logger: null, diagnose: answering([high]) }), high);
    assert.equal(quiet.support, high);
  });

  test('every error of this library starts with support null', () => {
    assert.equal(new ArkError('x').support, null);
    assert.equal(new ArkCallbackError('x').support, null);
  });

  test('a failed discovery is the same error it always was, with support on it', async () => {
    const lines = [];
    const refuse = async () => {
      throw new TypeError('fetch failed', { cause: new Error('connect ECONNREFUSED 127.0.0.1:1') });
    };
    const client = new ArkOAuthClient({ authority: 'https://idp.example.com/t', clientId: 'app', fetch: refuse, logger: { warn: (line) => lines.push(line) } });
    const error = await client.metadata().then(
      () => assert.fail('discovery cannot have worked'),
      (e) => e
    );
    assert.ok(error instanceof ArkNetworkError);
    assert.equal(error.message, 'GET https://idp.example.com/t/.well-known/openid-configuration failed: fetch failed');

    // Whatever the lexicon in this build makes of that text is what the error carries.
    const top = support.diagnose(`${error.name}: ${error.message}`, { library: 'node', max: 1 }).matches[0] ?? null;
    const expected = top?.confidence === 'high' ? top : null;
    assert.deepEqual(error.support, expected);
    assert.deepEqual(lines, expected ? [hintLine(expected)] : []);
  });
});
