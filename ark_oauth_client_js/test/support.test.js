import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { diagnose, formatReport, skills, skill, lexiconVersion, LEXICON_VERSION, LEXICON_UPDATED } from '../src/support/index.js';
import { decodePercent, diagnoseWith, haystack } from '../src/support/matcher.js';
import { attachSupport } from '../src/support/hint.js';
import * as root from '../src/index.js';
import { ArkCallbackError, ArkError, ArkOAuthError } from '../src/errors.js';
import { MetadataResolver } from '../src/discovery.js';

// The cases every implementation of MATCHING.md passes: the server, .NET, Python, Node, Rust and
// this one. The file is a copy (scripts/support.sh sync) and grows with the lexicon, so nothing
// here names a skill.
const { cases } = JSON.parse(readFileSync(new URL('./support-cases.json', import.meta.url), 'utf8'));

describe('the shared cases', () => {
  assert.ok(cases.length > 0);
  cases.forEach((c, index) => {
    test(`${index + 1}. ${c.name}`, () => {
      const report = diagnose(c.text, c.status ?? null, c.library ?? null);
      if (c.expect === null) assert.deepEqual(report.matches, [], 'nothing may match');
      else assert.equal(report.matches[0]?.id ?? null, c.expect);
      // The same answer however the arguments are handed over.
      assert.deepEqual(diagnose(c.text, { status: c.status, library: c.library }), report);
    });
  });
});

describe('the lexicon that ships', () => {
  test('skills(), skill(id) and the version', () => {
    const all = skills();
    assert.ok(Array.isArray(all) && all.length > 0);
    for (const s of all) {
      assert.equal(typeof s.id, 'string');
      assert.equal(skill(s.id), s);
      assert.ok(s.signals.length > 0);
    }
    assert.equal(new Set(all.map((s) => s.id)).size, all.length);
    assert.equal(skill('no-such-skill'), null);
    assert.equal(skill(undefined), null);

    assert.ok(Number.isInteger(LEXICON_VERSION) && LEXICON_VERSION >= 1);
    assert.match(LEXICON_UPDATED, /^\d{4}-\d{2}-\d{2}$/);
    assert.deepEqual(lexiconVersion(), { version: LEXICON_VERSION, updated: LEXICON_UPDATED });
    assert.equal(diagnose('anything').lexicon_version, LEXICON_VERSION);
  });

  test('is frozen: a caller cannot change the next answer', () => {
    const first = skills()[0];
    assert.throws(() => skills().push({}), TypeError);
    assert.throws(() => {
      first.signals[0].weight = 1;
    }, TypeError);
  });

  test('is exported from the package root and from ark-oauth-client-js/support', async () => {
    const subpath = await import('ark-oauth-client-js/support');
    for (const name of ['diagnose', 'formatReport', 'skills', 'skill', 'lexiconVersion', 'LEXICON_VERSION', 'LEXICON_UPDATED']) {
      assert.equal(root[name], subpath[name], name);
      assert.notEqual(root[name], undefined, name);
    }
    assert.equal(root.diagnose, diagnose);
  });
});

describe('percent-decoding', () => {
  test('ASCII escapes are decoded, in either case of hex', () => {
    assert.equal(decodePercent('iss=https%3A%2F%2Fidp.example.com%2fark_idp'), 'iss=https://idp.example.com/ark_idp');
    assert.equal(decodePercent('%41%7a%20%7F'), 'Az \x7f');
    assert.equal(decodePercent('ends with %2F'), 'ends with /');
    assert.equal(decodePercent('%2541'), '%41', 'decoded once, not again');
  });

  test('anything else is left alone: bytes from 0x80, malformed escapes, +', () => {
    for (const same of ['%E2%80%A6', '%80', '%ff', '%zz', '%4', '%', '100%', '%%', '% 41', 'a+b', '%g1', '%1g', '']) {
      assert.equal(decodePercent(same), same, JSON.stringify(same));
    }
    assert.equal(decodePercent('%%41'), '%A');
    assert.equal(decodePercent('%E2%80%A6%2F'), '%E2%80%A6/');
  });

  test('the haystack is the text, a newline, the decoded text, lower-cased', () => {
    assert.equal(haystack('A%2FB'), 'a%2fb\na/b');
    assert.equal(haystack('plain'), 'plain\nplain');
    assert.equal(haystack(null), '\n');
    assert.equal(haystack(403), '403\n403');
  });
});

// A small lexicon, so the rules are tested apart from whatever the shipped one holds today.
const make = (id, signals, extra = {}) => ({
  id,
  title: `Title of ${id}`,
  area: 'sign-in',
  libraries: ['*'],
  side: 'client',
  severity: 'notice',
  looks_like: `looks like ${id}`,
  symptoms: ['a symptom'],
  signals,
  cause: `cause of ${id}`,
  confirm: [{ do: 'Look.' }],
  fix: [{ who: 'developer', do: 'Fix it.' }],
  avoid: [],
  ...extra
});
const ids = (report) => report.matches.map((m) => m.id);
const scores = (report) => Object.fromEntries(report.matches.map((m) => [m.id, m.score]));

describe('signals', () => {
  const lexicon = {
    version: 7,
    skills: [
      make('all-terms', [{ all: ['alpha', 'Beta'] }]),
      make('any-term', [{ any: ['gamma', 'delta'] }]),
      make('all-and-any', [{ all: ['alpha'], any: ['gamma', 'delta'] }]),
      make('none-blocks', [{ all: ['alpha'], none: ['omega'] }]),
      make('none-only', [{ none: ['omega'] }]),
      make('empty-lists', [{ all: [], any: [] }]),
      make('encoded-term', [{ all: ['iss=http'] }])
    ]
  };
  const found = (text, options) => ids(diagnoseWith(lexicon, text, { max: 99, ...options })).sort();

  test('every `all` term, one `any` term, no `none` term; case is ignored', () => {
    assert.deepEqual(found('ALPHA and beta'), ['all-terms', 'none-blocks']);
    assert.deepEqual(found('alpha'), ['none-blocks']);
    assert.deepEqual(found('alpha Delta'), ['all-and-any', 'any-term', 'none-blocks']);
    assert.deepEqual(found('alpha beta omega'), ['all-terms']);
    assert.deepEqual(found('gamma'), ['any-term']);
  });

  test('a signal with neither all, any nor status never matches', () => {
    assert.deepEqual(found('nothing to see'), []);
    assert.deepEqual(found(''), []);
  });

  test('a term may be met in the text as pasted or in its decoded form', () => {
    assert.deepEqual(found('/signin-oidc?iss=https%3A%2F%2Fidp.example.com'), ['encoded-term']);
    assert.deepEqual(found('/signin-oidc?iss=https://idp.example.com'), ['encoded-term']);
  });

  test('the lexicon version is reported', () => {
    assert.equal(diagnoseWith(lexicon, 'alpha').lexicon_version, 7);
  });
});

describe('the standalone-status rule', () => {
  const lexicon = {
    version: 1,
    skills: [make('forbidden', [{ status: 403 }]), make('forbidden-callback', [{ all: ['signin-oidc'], status: 403 }])]
  };
  const found = (text, status) => ids(diagnoseWith(lexicon, text, { status })).sort();

  test('a status that is given is compared as a number, and the text is not searched for it', () => {
    assert.deepEqual(found('whatever', 403), ['forbidden']);
    assert.deepEqual(found('/signin-oidc', 403), ['forbidden', 'forbidden-callback']);
    assert.deepEqual(found('403 Forbidden on /signin-oidc', 500), []);
    assert.deepEqual(found('whatever', '403'), ['forbidden'], 'a form field hands over a string');
  });

  test('with none given, its digits must stand alone in the text', () => {
    for (const yes of ['403', 'HTTP 403 Forbidden', 'status=403', 'x403y', '403.', 'got a 403', '1.403', '4031 then 403']) {
      assert.deepEqual(found(yes), ['forbidden'], yes);
    }
    for (const no of ['4031', '1403', '14031', '2403 4030', 'forbidden', '40 3', '']) {
      assert.deepEqual(found(no), [], no);
    }
    for (const unknown of [undefined, null, '', ' ', 'abc', 4.5, NaN]) {
      assert.deepEqual(found('HTTP 403', unknown), ['forbidden'], `status ${String(unknown)} is "not known"`);
    }
  });

  test('an escaped status in a URL counts once decoded', () => {
    assert.deepEqual(found('/error?message=%34%30%33'), ['forbidden']);
  });
});

describe('score, confidence and order', () => {
  const lexicon = {
    version: 1,
    skills: [
      make('unweighted', [{ all: ['one'] }]),
      make('weighted', [{ all: ['one'], weight: 9 }]),
      make('two-signals', [{ all: ['one'], weight: 6 }, { all: ['two'], weight: 2 }]),
      make('five-signals', [{ all: ['one'], weight: 4 }, { all: ['two'] }, { all: ['three'] }, { all: ['four'] }, { all: ['five'], weight: 1 }]),
      make('low', [{ all: ['one'], weight: 4 }]),
      make('ab0', [{ all: ['tie'], weight: 8 }]),
      make('ab-c', [{ all: ['tie'], weight: 8 }]),
      make('abc', [{ all: ['tie'], weight: 8 }]),
      make('later', [{ all: ['tie'], weight: 7 }])
    ]
  };

  test('the highest weight among the matching signals (5 where none is named), plus 1 for each further one, at most 3', () => {
    assert.deepEqual(scores(diagnoseWith(lexicon, 'one', { max: 99 })), { weighted: 9, 'two-signals': 6, unweighted: 5, 'five-signals': 4, low: 4 });
    assert.equal(scores(diagnoseWith(lexicon, 'one two', { max: 99 }))['two-signals'], 7);
    assert.equal(scores(diagnoseWith(lexicon, 'two', { max: 99 }))['two-signals'], 2);
    assert.equal(scores(diagnoseWith(lexicon, 'one two three', { max: 99 }))['five-signals'], 7);
    assert.equal(scores(diagnoseWith(lexicon, 'one two three four five', { max: 99 }))['five-signals'], 8, 'four further signals still add 3');
  });

  test('confidence: high from 8, medium from 5, otherwise low', () => {
    const confidence = Object.fromEntries(diagnoseWith(lexicon, 'one tie', { max: 99 }).matches.map((m) => [m.id, m.confidence]));
    assert.equal(confidence.weighted, 'high');
    assert.equal(confidence.ab0, 'high');
    assert.equal(confidence.later, 'medium');
    assert.equal(confidence['two-signals'], 'medium');
    assert.equal(confidence.unweighted, 'medium');
    assert.equal(confidence.low, 'low');
  });

  test('higher score first, then id in ordinal order', () => {
    assert.deepEqual(ids(diagnoseWith(lexicon, 'tie')), ['ab-c', 'ab0', 'abc', 'later']);
    assert.deepEqual(ids(diagnoseWith(lexicon, 'one', { max: 99 })), ['weighted', 'two-signals', 'unweighted', 'five-signals', 'low']);
  });

  test('max: the first 5 unless another number is asked for', () => {
    const text = 'one two three four five tie';
    assert.equal(diagnoseWith(lexicon, text).matches.length, 5);
    assert.equal(diagnoseWith(lexicon, text, { max: 99 }).matches.length, 9);
    assert.deepEqual(ids(diagnoseWith(lexicon, text, { max: 2 })), ['weighted', 'ab-c']);
    assert.deepEqual(diagnoseWith(lexicon, text, { max: 0 }).matches, []);
    assert.deepEqual(diagnoseWith(lexicon, text, { max: -3 }).matches, []);
    // The shipped lexicon, through both ways of passing max.
    const sample = cases.find((c) => c.expect !== null);
    assert.equal(diagnose(sample.text, sample.status ?? null, sample.library ?? null, 1).matches.length, 1);
    assert.equal(diagnose(sample.text, { status: sample.status, library: sample.library, max: 1 }).matches.length, 1);
    assert.deepEqual(diagnose(sample.text, { status: sample.status, library: sample.library, max: 0 }).matches, []);
  });
});

describe('the library filter', () => {
  const lexicon = {
    version: 1,
    skills: [
      make('everywhere', [{ all: ['boom'] }], { libraries: ['*'] }),
      make('browser-only', [{ all: ['boom'] }], { libraries: ['browser'] }),
      make('servers', [{ all: ['boom'] }], { libraries: ['node', 'python'] })
    ]
  };
  const found = (library) => ids(diagnoseWith(lexicon, 'boom', { library }));

  test('a skill is skipped when the observation names a library it does not list', () => {
    assert.deepEqual(found('browser'), ['browser-only', 'everywhere']);
    assert.deepEqual(found('node'), ['everywhere', 'servers']);
    assert.deepEqual(found('rust'), ['everywhere']);
  });

  test('no library named means every skill; the name is trimmed and lower-cased', () => {
    for (const none of [undefined, null, '', '   ']) assert.deepEqual(found(none), ['browser-only', 'everywhere', 'servers']);
    assert.deepEqual(found('  Browser '), ['browser-only', 'everywhere']);
  });

  test('diagnose() does not assume this library', () => {
    const elsewhere = skills().find((s) => !s.libraries.includes('*') && !s.libraries.includes('browser'));
    if (!elsewhere) return; // the shipped lexicon has no such skill today
    const sample = cases.find((c) => c.expect === elsewhere.id);
    if (sample) assert.equal(diagnose(sample.text, { status: sample.status }).matches.some((m) => m.id === elsewhere.id), true);
  });
});

describe('the report', () => {
  const lexicon = {
    version: 3,
    skills: [
      make(
        'first',
        [{ all: ['boom'], weight: 9 }],
        {
          confirm: [{ do: 'Ask the host.', run: 'curl -i https://{app}/', expect: 'a 403' }, { do: 'Read the log.' }],
          probe: 'callback-query-url',
          fix: [
            { who: 'operator', do: 'Change the registration.', settings: { server: 'Console → Clients', rust: 'r', browser: "responseMode: 'fragment'", node: 'n' } },
            { who: 'hosting', do: 'Switch the rule off.' }
          ],
          avoid: ['Removing iss.', 'Turning the firewall off.'],
          standards: ['RFC 9207'],
          docs: ['README.md', 'TROUBLESHOOTING.md']
        }
      ),
      make('second', [{ all: ['boom'] }])
    ]
  };

  test('has exactly the field names of MATCHING.md, snake_case', () => {
    const report = diagnoseWith(lexicon, 'boom');
    assert.deepEqual(Object.keys(report), ['lexicon_version', 'matches']);
    const fields = ['id', 'title', 'confidence', 'score', 'area', 'side', 'severity', 'looks_like', 'cause', 'confirm', 'probe', 'fix', 'avoid', 'standards', 'docs'];
    for (const match of report.matches) assert.deepEqual(Object.keys(match), fields);
    assert.equal(report.matches[0].probe, 'callback-query-url');
    // What a skill leaves out is still there, empty.
    assert.equal(report.matches[1].probe, null);
    assert.deepEqual(report.matches[1].standards, []);
    assert.deepEqual(report.matches[1].docs, []);
    assert.deepEqual(JSON.parse(JSON.stringify(report)), report, 'it is plain JSON');
  });

  test('formatReport with a library shows that library\'s setting and the server\'s', () => {
    assert.equal(
      formatReport(diagnoseWith(lexicon, 'boom', { max: 1 }), 'browser'),
      [
        '1. Title of first [high] (first)',
        '   Looks like: looks like first',
        '   Cause: cause of first',
        '   Confirm: Ask the host. Run: curl -i https://{app}/ Expect: a 403',
        '   Confirm: Read the log.',
        '   Fix (operator): Change the registration.',
        "      browser: responseMode: 'fragment'",
        '      server: Console → Clients',
        '   Fix (hosting): Switch the rule off.',
        '   Avoid: Removing iss.',
        '   Avoid: Turning the firewall off.',
        '   Docs: README.md, TROUBLESHOOTING.md'
      ].join('\n')
    );
    assert.equal(formatReport(diagnoseWith(lexicon, 'boom', { max: 1 }), { library: ' Browser ' }), formatReport(diagnoseWith(lexicon, 'boom', { max: 1 }), 'browser'));
  });

  test('formatReport without a library shows every library\'s setting, and numbers the matches', () => {
    assert.equal(
      formatReport(diagnoseWith(lexicon, 'boom')),
      [
        '1. Title of first [high] (first)',
        '   Looks like: looks like first',
        '   Cause: cause of first',
        '   Confirm: Ask the host. Run: curl -i https://{app}/ Expect: a 403',
        '   Confirm: Read the log.',
        '   Fix (operator): Change the registration.',
        "      browser: responseMode: 'fragment'",
        '      node: n',
        '      rust: r',
        '      server: Console → Clients',
        '   Fix (hosting): Switch the rule off.',
        '   Avoid: Removing iss.',
        '   Avoid: Turning the firewall off.',
        '   Docs: README.md, TROUBLESHOOTING.md',
        '',
        '2. Title of second [medium] (second)',
        '   Looks like: looks like second',
        '   Cause: cause of second',
        '   Confirm: Look.',
        '   Fix (developer): Fix it.'
      ].join('\n')
    );
  });

  test('formatReport says so when nothing matched, and never guesses', () => {
    const text = formatReport(diagnoseWith(lexicon, 'quiet'));
    assert.match(text, /^No known issue matched\./);
    assert.match(text, /skills\(\) lists everything that is known\.$/);
    assert.equal(formatReport({ lexicon_version: 1, matches: [] }, 'browser'), text);
  });

  test('formatReport reads a report made from the shipped lexicon', () => {
    const sample = cases.find((c) => c.expect !== null);
    const report = diagnose(sample.text, sample.status, sample.library);
    const text = formatReport(report, 'browser');
    assert.ok(text.startsWith(`1. ${report.matches[0].title} [${report.matches[0].confidence}] (${report.matches[0].id})`));
    assert.ok(text.includes(`   Cause: ${report.matches[0].cause}`));
  });
});

describe('the hint on an error', () => {
  const high = { id: 'known-issue', title: 'A known issue', confidence: 'high', score: 9 };
  /** A stand-in for the support module, so the hint is tested apart from the shipped lexicon. */
  function fake(match, calls = []) {
    return {
      calls,
      load: async () => ({
        diagnose(text, options) {
          calls.push({ text, options });
          return { lexicon_version: 1, matches: match ? [match] : [] };
        }
      })
    };
  }
  const collector = () => {
    const lines = [];
    return { lines, warn: (line) => lines.push(line) };
  };

  test('a high match is set on error.support and logged as one line', async () => {
    const support = fake(high);
    const log = collector();
    const error = new ArkCallbackError('the authorization response carried no `state`.');
    assert.equal(error.support, null);

    assert.equal(await attachSupport(error, { load: support.load, warn: log.warn }), error);
    assert.equal(error.support, high);
    assert.deepEqual(log.lines, ['ark-support: known-issue: A known issue.']);
    assert.deepEqual(support.calls, [{ text: 'the authorization response carried no `state`.', options: { status: null, library: 'browser', max: 1 } }]);
    // Nothing else about the error changed.
    assert.ok(error instanceof ArkCallbackError);
    assert.equal(error.name, 'ArkCallbackError');
    assert.equal(error.message, 'the authorization response carried no `state`.');
  });

  test('the HTTP status goes along when a response carried one', async () => {
    const support = fake(null);
    await attachSupport(new ArkOAuthError('server_error', 'the endpoint returned HTTP 404.', { status: 404 }), { load: support.load });
    await attachSupport(new ArkOAuthError('access_denied', 'refused.'), { load: support.load });
    assert.deepEqual(support.calls.map((c) => c.options.status), [404, null]);
    assert.equal(support.calls[0].text, 'server_error: the endpoint returned HTTP 404.');
  });

  test('anything less than high is not reported', async () => {
    for (const confidence of ['medium', 'low']) {
      const log = collector();
      const error = new ArkError('something');
      await attachSupport(error, { load: fake({ ...high, confidence }).load, warn: log.warn });
      assert.equal(error.support, null);
      assert.deepEqual(log.lines, []);
    }
    const log = collector();
    const error = new ArkError('something');
    await attachSupport(error, { load: fake(null).load, warn: log.warn });
    assert.equal(error.support, null);
    assert.deepEqual(log.lines, []);
  });

  test('one error is looked up once, however many callers see it fail', async () => {
    const support = fake(high);
    const log = collector();
    const error = new ArkError('boom');
    await Promise.all([attachSupport(error, { load: support.load, warn: log.warn }), attachSupport(error, { load: support.load, warn: log.warn })]);
    await attachSupport(error, { load: support.load, warn: log.warn });
    assert.equal(support.calls.length, 1);
    assert.equal(log.lines.length, 1);
  });

  test('a failure in the hint never surfaces', async () => {
    const log = collector();
    const failing = [
      { load: () => Promise.reject(new Error('chunk failed to load')) },
      { load: () => { throw new Error('no dynamic import'); } },
      { load: async () => ({ diagnose() { throw new Error('broken'); } }) },
      { load: async () => ({}) },
      { load: fake(high).load, warn: () => { throw new Error('no console'); } }
    ];
    for (const options of failing) {
      const error = new ArkError('boom');
      assert.equal(await attachSupport(error, { warn: log.warn, ...options }), error);
      assert.equal(error.message, 'boom');
    }
    assert.deepEqual(log.lines, []);

    // An error that cannot take a property still gets its line.
    const frozen = Object.freeze(new Error('frozen'));
    assert.equal(await attachSupport(frozen, { load: fake(high).load, warn: log.warn }), frozen);
    assert.deepEqual(log.lines, ['ark-support: known-issue: A known issue.']);

    // Not an object: nothing to attach to, nothing looked up.
    for (const thrown of ['a string', undefined, null, 42]) assert.equal(await attachSupport(thrown, { load: fake(high).load, warn: log.warn }), thrown);
    assert.equal(log.lines.length, 1);
  });

  test('the error does not wait for a lexicon that does not arrive', async () => {
    const log = collector();
    const error = new ArkError('boom');
    const started = Date.now();
    assert.equal(await attachSupport(error, { load: () => new Promise(() => {}), warn: log.warn, timeoutMs: 30 }), error);
    assert.ok(Date.now() - started < 1500);
    assert.equal(error.support, null);
    assert.deepEqual(log.lines, []);
  });

  test('with nothing injected it reads the shipped lexicon, as the client does', async (t) => {
    const warn = t.mock.method(console, 'warn', () => {});
    for (const c of cases) {
      const error = new ArkError(c.text);
      await attachSupport(error);
      const [first] = diagnose(c.text, { library: 'browser', max: 1 }).matches;
      assert.deepEqual(error.support, first?.confidence === 'high' ? first : null, c.name);
    }
    const expected = cases.filter((c) => diagnose(c.text, { library: 'browser', max: 1 }).matches[0]?.confidence === 'high').length;
    assert.equal(warn.mock.calls.filter((call) => String(call.arguments[0]).startsWith('ark-support: ')).length, expected);
  });

  test('a failed discovery carries it: MetadataResolver, on its own', async () => {
    const failing = async () => new Response('{"error":"not_found"}', { status: 404, headers: { 'content-type': 'application/json' } });
    const resolver = new MetadataResolver('https://idp.example.com/my_idp', { fetch: failing });
    const error = await resolver.get().then(
      () => assert.fail('discovery should have failed'),
      (e) => e
    );
    assert.ok(error instanceof ArkOAuthError);
    assert.equal(error.status, 404);
    const [first] = diagnose(error.message, { status: 404, library: 'browser', max: 1 }).matches;
    assert.deepEqual(error.support, first?.confidence === 'high' ? first : null);
  });
});
