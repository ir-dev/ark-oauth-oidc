import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Readable } from 'node:stream';
import { VERSION } from '../src/version.js';
import * as support from '../src/support/index.js';
import { EXIT_FOUND, EXIT_NOTHING, EXIT_USAGE, main } from '../src/support/doctor.js';
import { CALLBACK_PROBE, CALLBACK_PROBE_SKILL, probeCallback } from '../src/support/probe.js';

/**
 * `ark-doctor`, the command, and `probe-callback`, the one check it makes over the network.
 *
 * The command is run in this process through `main`, with streams of the test's own, and once as
 * the executable npm installs. Nothing here names a skill of the lexicon: the texts come from the
 * shared cases, which are replaced together with it.
 */

const CASES = JSON.parse(readFileSync(new URL('./support-cases.json', import.meta.url), 'utf8')).cases;
const BIN = fileURLToPath(new URL('../src/support/ark-doctor.js', import.meta.url));
const PACKAGE = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

/** A case that matches when the command is left to its own library, and one that matches nothing. */
const KNOWN = CASES.find((c) => c.expect && (!c.library || c.library === 'node'));
const UNKNOWN_TEXT = CASES.find((c) => c.expect === null && !c.library && c.status === undefined)?.text ?? 'zzzz qqqq xxxx';

const argsOf = (c) => [c.text, ...(c.status !== undefined ? ['--status', String(c.status)] : []), ...(c.library ? ['--library', c.library] : [])];

/** Runs the command in this process and returns what it wrote and its exit code. */
async function run(argv, { input = null, tty = false, fetch: fetchImpl } = {}) {
  let out = '';
  let err = '';
  const stdin = input === null ? Object.assign(Readable.from([]), { isTTY: tty }) : Readable.from([input]);
  const code = await main(argv, {
    stdin,
    stdout: { write: (text) => (out += text) },
    stderr: { write: (text) => (err += text) },
    fetch: fetchImpl
  });
  return { code, out, err };
}

/** Runs the installed executable. */
function runBin(argv, input = '') {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [BIN, ...argv], { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (chunk) => (out += chunk));
    child.stderr.on('data', (chunk) => (err += chunk));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, out, err }));
    child.stdin.end(input);
  });
}

describe('ark-doctor: what was seen', () => {
  test('a known observation is answered with the report as text, and exit code 0', async () => {
    assert.ok(KNOWN, 'the cases file holds a case this library can match');
    const result = await run(argsOf(KNOWN));
    const expected = support.diagnose(KNOWN.text, { status: KNOWN.status, library: KNOWN.library ?? 'node' });
    assert.equal(result.code, EXIT_FOUND);
    assert.equal(result.out, `${support.formatReport(expected, KNOWN.library ?? 'node')}\n`);
    assert.equal(result.err, '');
    assert.ok(result.out.startsWith(`1. ${expected.matches[0].title} [`));
  });

  test('--json prints the report and nothing else', async () => {
    const result = await run([...argsOf(KNOWN), '--json']);
    assert.equal(result.code, EXIT_FOUND);
    assert.equal(result.err, '');
    const report = JSON.parse(result.out);
    assert.deepEqual(report, JSON.parse(JSON.stringify(support.diagnose(KNOWN.text, { status: KNOWN.status, library: KNOWN.library ?? 'node' }))));
    assert.deepEqual(Object.keys(report), ['lexicon_version', 'matches']);
    assert.equal(report.matches[0].id, KNOWN.expect);
  });

  test('nothing matched is exit code 1, as text and as JSON', async () => {
    const text = await run([UNKNOWN_TEXT]);
    assert.equal(text.code, EXIT_NOTHING);
    assert.match(text.out, /^No known issue matched\./);

    const json = await run([UNKNOWN_TEXT, '--json']);
    assert.equal(json.code, EXIT_NOTHING);
    assert.deepEqual(JSON.parse(json.out).matches, []);
  });

  test('every case of the shared file gets the exit code its expectation implies', async () => {
    for (const c of CASES) {
      // The command defaults the library to its own; a case that names none is asked the same way.
      const expected = support.diagnose(c.text, { status: c.status, library: c.library ?? 'node' });
      const result = await run([...argsOf(c), '--json']);
      assert.equal(result.code, expected.matches.length > 0 ? EXIT_FOUND : EXIT_NOTHING, c.name);
      assert.equal(JSON.parse(result.out).matches[0]?.id ?? null, expected.matches[0]?.id ?? null, c.name);
    }
  });

  test('--library defaults to node and can be changed', async () => {
    for (const c of CASES.filter((k) => k.expect)) {
      const asNode = JSON.parse((await run([c.text, '--json', ...(c.status !== undefined ? ['--status', String(c.status)] : [])])).out);
      assert.deepEqual(asNode, JSON.parse(JSON.stringify(support.diagnose(c.text, { status: c.status, library: 'node' }))), c.name);
      const asServer = JSON.parse((await run([c.text, '--json', '--library=server', ...(c.status !== undefined ? ['--status', String(c.status)] : [])])).out);
      assert.deepEqual(asServer, JSON.parse(JSON.stringify(support.diagnose(c.text, { status: c.status, library: 'server' }))), c.name);
    }
  });

  test('the text may come from standard input', async () => {
    const piped = await run(['--json', ...argsOf(KNOWN).slice(1)], { input: KNOWN.text });
    assert.equal(piped.code, EXIT_FOUND);
    assert.equal(JSON.parse(piped.out).matches[0].id, KNOWN.expect);
  });

  test('several words are one observation, and -- ends the options', async () => {
    const words = await run(['two', 'words', '--json']);
    assert.deepEqual(JSON.parse(words.out), JSON.parse(JSON.stringify(support.diagnose('two words', { library: 'node' }))));
    const dashed = await run(['--json', '--', '--status', 'in', 'a', 'log', 'line']);
    assert.equal(dashed.code, EXIT_NOTHING);
    assert.deepEqual(JSON.parse(dashed.out).matches, []);
  });
});

describe('ark-doctor: the list and one skill', () => {
  test('--list prints every skill, id and title', async () => {
    const result = await run(['--list']);
    assert.equal(result.code, EXIT_FOUND);
    const lines = result.out.trimEnd().split('\n');
    assert.equal(lines.length, support.skills().length);
    for (const [index, s] of support.skills().entries()) {
      assert.ok(lines[index].startsWith(s.id), s.id);
      assert.ok(lines[index].endsWith(`  ${s.title}`), s.id);
    }
  });

  test('--list --json is the ids and titles, and nothing else', async () => {
    const result = await run(['--list', '--json']);
    assert.equal(result.code, EXIT_FOUND);
    assert.deepEqual(JSON.parse(result.out), support.skills().map(({ id, title }) => ({ id, title })));
  });

  test('--skill prints one skill in full', async () => {
    const first = support.skills()[0];
    const text = await run(['--skill', first.id]);
    assert.equal(text.code, EXIT_FOUND);
    assert.equal(text.out, `${support.formatSkill(first, 'node')}\n`);

    const json = await run([`--skill=${first.id}`, '--json']);
    assert.equal(json.code, EXIT_FOUND);
    assert.deepEqual(JSON.parse(json.out), JSON.parse(JSON.stringify(first)));
  });

  test('an unknown skill is exit code 1', async () => {
    const text = await run(['--skill', 'no-such-skill-in-any-lexicon']);
    assert.equal(text.code, EXIT_NOTHING);
    assert.equal(text.out, '');
    assert.match(text.err, /no known issue has the id 'no-such-skill-in-any-lexicon'/);

    const json = await run(['--skill', 'no-such-skill-in-any-lexicon', '--json']);
    assert.equal(json.code, EXIT_NOTHING);
    assert.equal(json.out, 'null\n');
    assert.equal(json.err, '');
  });
});

describe('ark-doctor: a command it cannot read', () => {
  const usage = [
    ['an unknown option', ['--bogus']],
    ['an unknown short option', ['-x', 'text']],
    ['a flag given a value', ['--json=yes', 'text']],
    ['--status with no value', ['text', '--status']],
    ['--status that is not a number', ['text', '--status', 'forbidden']],
    ['--status that is not a status', ['text', '--status', '99']],
    ['--status with a sign', ['text', '--status', '-403']],
    ['--library with no value', ['text', '--library']],
    ['--skill with no value', ['--skill']],
    ['--skill beside text', ['--skill', 'x', 'text']],
    ['--list beside text', ['--list', 'text']],
    ['probe-callback with one address', ['probe-callback', 'https://app.example.com/signin-oidc']],
    ['probe-callback with three', ['probe-callback', 'https://a.example.com/', 'https://b.example.com/t', 'https://c.example.com/']],
    ['probe-callback with a status', ['probe-callback', 'https://a.example.com/', 'https://b.example.com/t', '--status', '403']],
    ['probe-callback at something that is not the web', ['probe-callback', 'ftp://app.example.com/signin-oidc', 'https://idp.example.com/t']],
    ['probe-callback with a script for an address', ['probe-callback', 'javascript:alert(1)', 'https://idp.example.com/t']],
    ['probe-callback with a path for an address', ['probe-callback', '/signin-oidc', 'https://idp.example.com/t']],
    ['probe-callback with an issuer that is not the web', ['probe-callback', 'https://app.example.com/signin-oidc', 'file:///etc/hosts']]
  ];

  for (const [name, argv] of usage) {
    test(`${name} is exit code 2`, async () => {
      const refused = async () => assert.fail('a usage error must not reach the network');
      const result = await run(argv, { fetch: refused });
      assert.equal(result.code, EXIT_USAGE);
      assert.equal(result.out, '');
      assert.match(result.err, /^ark-doctor: .+\nTry: ark-doctor --help\n$/);
    });
  }

  test('no text, at a terminal or through an empty pipe, is exit code 2', async () => {
    assert.equal((await run([], { tty: true })).code, EXIT_USAGE);
    assert.equal((await run(['--json'], { tty: true })).code, EXIT_USAGE);
    assert.equal((await run([], { input: '  \n' })).code, EXIT_USAGE);
    assert.equal((await run([''], { tty: true })).code, EXIT_USAGE);
  });

  test('--help and --version are answered, with exit code 0', async () => {
    for (const flag of ['--help', '-h']) {
      const help = await run([flag]);
      assert.equal(help.code, EXIT_FOUND);
      assert.match(help.out, /ark-doctor "<what you saw>" \[--status N\] \[--library L\] \[--json\]/);
      assert.match(help.out, /probe-callback <redirect_uri> <issuer>/);
    }
    const version = await run(['--version']);
    assert.equal(version.code, EXIT_FOUND);
    assert.ok(version.out.startsWith(`ark-doctor ${VERSION} `));
  });
});

describe('ark-doctor: the executable', () => {
  test('package.json installs it', () => {
    assert.deepEqual(PACKAGE.bin, { 'ark-doctor': './src/support/ark-doctor.js' });
    assert.ok(readFileSync(BIN, 'utf8').startsWith('#!/usr/bin/env node\n'));
    // The lexicon and the command travel with the package.
    assert.ok(PACKAGE.files.includes('src'));
    assert.equal(PACKAGE.exports['./support'].default, './src/support/index.js');
  });

  test('runs as a process: arguments, standard input and each exit code', async () => {
    const found = await runBin([...argsOf(KNOWN), '--json']);
    assert.equal(found.code, 0, found.err);
    assert.equal(JSON.parse(found.out).matches[0].id, KNOWN.expect);

    const piped = await runBin(['--json', ...argsOf(KNOWN).slice(1)], KNOWN.text);
    assert.equal(piped.code, 0, piped.err);
    assert.equal(JSON.parse(piped.out).matches[0].id, KNOWN.expect);

    const nothing = await runBin([UNKNOWN_TEXT]);
    assert.equal(nothing.code, 1);
    assert.match(nothing.out, /^No known issue matched\./);

    const usage = await runBin(['--bogus']);
    assert.equal(usage.code, 2);
    assert.equal(usage.out, '');
  });
});

describe('probe-callback', () => {
  /** A host with a firewall in front: 403 for a query string that holds a link, 302 otherwise. */
  let firewalled;
  let origin;
  let requests;
  let answer;

  before(async () => {
    firewalled = createServer((req, res) => {
      requests.push({ method: req.method, url: req.url, userAgent: req.headers['user-agent'] });
      const [status, headers] = answer(req);
      res.writeHead(status, headers);
      res.end(status === 403 ? '403 - Forbidden: Access is denied.' : '');
    });
    await new Promise((resolve) => firewalled.listen(0, '127.0.0.1', resolve));
    origin = `http://127.0.0.1:${firewalled.address().port}`;
  });
  after(async () => {
    await new Promise((resolve) => firewalled.close(resolve));
  });

  const linkRule = (req) => {
    const query = decodeURIComponent(req.url.slice(req.url.indexOf('?') + 1));
    return query.includes('://') ? [403, {}] : [302, { Location: '/login-somewhere-else' }];
  };
  const reset = (rule = linkRule) => {
    requests = [];
    answer = rule;
  };

  const ISSUER = 'https://idp.example.com/ark_idp';

  test('a firewall that refuses the link is reported as blocked, with the skill that explains it', async () => {
    reset();
    const result = await probeCallback(`${origin}/signin-oidc`, ISSUER);
    assert.deepEqual(Object.keys(result), ['probe', 'blocked', 'with_link', 'without_link', 'skill', 'note']);
    assert.equal(result.probe, 'callback-query-url');
    assert.equal(result.probe, CALLBACK_PROBE);
    assert.equal(result.blocked, true);
    assert.equal(result.with_link, 403);
    assert.equal(result.without_link, 302);
    assert.equal(result.skill, CALLBACK_PROBE_SKILL);
    assert.match(result.note, /^Blocked: /);

    // Two GET requests, as the brief words them, and the redirect was not followed.
    assert.deepEqual(requests, [
      { method: 'GET', url: '/signin-oidc?ark_probe=1&iss=https%3A%2F%2Fidp.example.com%2Fark_idp', userAgent: `ark-doctor/${VERSION}` },
      { method: 'GET', url: '/signin-oidc?ark_probe=1&iss=idp.example.com%2Fark_idp', userAgent: `ark-doctor/${VERSION}` }
    ]);
  });

  test('the skill a blocked probe names is in the lexicon, and names this probe', () => {
    const settled = support.skill(CALLBACK_PROBE_SKILL);
    assert.ok(settled, 'the lexicon must hold the skill the probe settles');
    assert.equal(settled.probe, CALLBACK_PROBE);
  });

  test('406 is a refusal too', async () => {
    reset((req) => (decodeURIComponent(req.url).includes('://') ? [406, {}] : [200, {}]));
    const result = await probeCallback(`${origin}/signin-oidc`, ISSUER);
    assert.deepEqual([result.blocked, result.with_link, result.without_link, result.skill], [true, 406, 200, CALLBACK_PROBE_SKILL]);
  });

  test('a callback that answers the link like anything else is not blocked', async () => {
    for (const status of [302, 400, 200, 404, 500]) {
      reset(() => [status, {}]);
      const result = await probeCallback(`${origin}/signin-oidc`, ISSUER);
      assert.deepEqual([result.blocked, result.with_link, result.without_link, result.skill], [false, status, status, null]);
      assert.match(result.note, /^Not blocked: /);
    }
  });

  test('a callback that refuses both is not settled', async () => {
    reset(() => [403, {}]);
    const result = await probeCallback(`${origin}/signin-oidc`, ISSUER);
    assert.deepEqual([result.blocked, result.with_link, result.without_link, result.skill], [null, 403, 403, null]);
    assert.match(result.note, /^Inconclusive: /);
  });

  test('a request that fails is not settled, and the note says why', async () => {
    const closed = createServer();
    await new Promise((resolve) => closed.listen(0, '127.0.0.1', resolve));
    const port = closed.address().port;
    await new Promise((resolve) => closed.close(resolve));

    const result = await probeCallback(`http://127.0.0.1:${port}/signin-oidc`, ISSUER);
    assert.deepEqual([result.blocked, result.with_link, result.without_link, result.skill], [null, null, null, null]);
    assert.match(result.note, /^Inconclusive: the request with the link got no answer \(.+\)\.$/);
  });

  test('a host that does not answer in time is not settled', async () => {
    const pending = [];
    const silent = createServer((req, res) => pending.push(res));
    await new Promise((resolve) => silent.listen(0, '127.0.0.1', resolve));
    try {
      const result = await probeCallback(`http://127.0.0.1:${silent.address().port}/signin-oidc`, ISSUER, { timeoutMs: 100 });
      assert.equal(result.blocked, null);
      assert.match(result.note, /no answer within 100 ms/);
    } finally {
      for (const res of pending) res.destroy();
      silent.closeAllConnections?.();
      await new Promise((resolve) => silent.close(resolve));
    }
  });

  test('a redirect URI that has a query string keeps it, and a fragment is dropped', async () => {
    reset();
    await probeCallback(`${origin}/signin-oidc?tenant=a#frag`, ISSUER);
    assert.deepEqual(requests.map((r) => r.url), [
      '/signin-oidc?tenant=a&ark_probe=1&iss=https%3A%2F%2Fidp.example.com%2Fark_idp',
      '/signin-oidc?tenant=a&ark_probe=1&iss=idp.example.com%2Fark_idp'
    ]);
  });

  test('only http and https addresses are asked', async () => {
    reset();
    const refused = async () => assert.fail('nothing may be requested');
    for (const [redirectUri, issuer] of [
      ['ftp://app.example.com/cb', ISSUER],
      ['javascript:alert(1)', ISSUER],
      ['file:///etc/hosts', ISSUER],
      ['/signin-oidc', ISSUER],
      ['', ISSUER],
      [undefined, ISSUER],
      [`${origin}/signin-oidc`, 'idp.example.com/ark_idp'],
      [`${origin}/signin-oidc`, 'file:///etc/hosts'],
      [`${origin}/signin-oidc`, '']
    ]) {
      await assert.rejects(probeCallback(redirectUri, issuer, { fetch: refused }), TypeError, `${redirectUri} / ${issuer}`);
    }
    assert.deepEqual(requests, []);
  });

  test('the command prints the result as JSON and nothing else, with exit code 0 for a completed probe', async () => {
    reset();
    const result = await run(['probe-callback', `${origin}/signin-oidc`, ISSUER, '--json']);
    assert.equal(result.code, EXIT_FOUND);
    assert.equal(result.err, '');
    assert.deepEqual(JSON.parse(result.out), {
      probe: 'callback-query-url',
      blocked: true,
      with_link: 403,
      without_link: 302,
      skill: CALLBACK_PROBE_SKILL,
      note: JSON.parse(result.out).note
    });

    // Completed and not blocked is found as well: the probe answered the question.
    reset(() => [400, {}]);
    const clear = await run(['probe-callback', `${origin}/signin-oidc`, ISSUER, '--json']);
    assert.equal(clear.code, EXIT_FOUND);
    assert.equal(JSON.parse(clear.out).blocked, false);
  });

  test('the command prints the result for a person', async () => {
    reset();
    const result = await run(['probe-callback', `${origin}/signin-oidc`, ISSUER]);
    assert.equal(result.code, EXIT_FOUND);
    assert.deepEqual(result.out.split('\n').slice(0, 4), [
      'Probe callback-query-url',
      '   With a link in the query string: 403',
      '   Without one: 302',
      '   Blocked: yes'
    ]);
    assert.ok(result.out.includes(`Run: ark-doctor --skill ${CALLBACK_PROBE_SKILL}`));
  });

  test('a probe that could not be completed is exit code 1', async () => {
    const down = async () => {
      throw new TypeError('fetch failed', { cause: new Error('connect ECONNREFUSED') });
    };
    const result = await run(['probe-callback', 'https://app.example.com/signin-oidc', ISSUER, '--json'], { fetch: down });
    assert.equal(result.code, EXIT_NOTHING);
    const parsed = JSON.parse(result.out);
    assert.deepEqual([parsed.blocked, parsed.with_link, parsed.without_link], [null, null, null]);
    assert.match(parsed.note, /connect ECONNREFUSED/);
  });

  test('the executable runs the probe', async () => {
    reset();
    const result = await runBin(['probe-callback', `${origin}/signin-oidc`, ISSUER, '--json']);
    assert.equal(result.code, 0, result.err);
    assert.equal(JSON.parse(result.out).blocked, true);
    assert.equal(requests.length, 2);
  });
});
