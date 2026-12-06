import { VERSION } from '../version.js';
import { LIBRARY, diagnose, formatReport, formatSkill, lexiconVersion, skill, skills } from './index.js';
import { probeCallback } from './probe.js';

/**
 * `ark-doctor`: Ark Support from a shell.
 *
 *   ark-doctor "<what you saw>" [--status N] [--library L] [--json]     text may also come from stdin
 *   ark-doctor --list [--json]                                         every skill: id and title
 *   ark-doctor --skill <id> [--json]                                   one skill in full
 *   ark-doctor probe-callback <redirect_uri> <issuer> [--json]
 *
 * It exits with 0 when something was found (a match, the list, the skill, a completed probe), 1
 * when nothing matched or the skill is unknown, and 2 for a command it could not read. With
 * `--json` the report (or the skill, or the probe's result) is all that is printed, so the output
 * can be piped into another tool as it is.
 *
 * This file is the command without the process around it: `main` takes the arguments and the
 * streams and returns the exit code, which is what lets the tests run it. ./ark-doctor.js is the
 * few lines that npm installs as the executable.
 */

export const EXIT_FOUND = 0;
export const EXIT_NOTHING = 1;
export const EXIT_USAGE = 2;

const USAGE = `ark-doctor ${VERSION}: what a sign-in error means, and how to fix it

Usage:
  ark-doctor "<what you saw>" [--status N] [--library L] [--json]
      An error message, the address from the address bar, a log line, a response body.
      Several pasted together is fine. Without it, the text is read from standard input.
  ark-doctor --list [--json]
      Every known issue: id and title.
  ark-doctor --skill <id> [--json]
      One known issue in full.
  ark-doctor probe-callback <redirect_uri> <issuer> [--json]
      Asks the sign-in callback whether something in front of it refuses a query string
      that links to the identity server. Two GET requests; nothing is signed in.

Options:
  --status N     The HTTP status, when you know it.
  --library L    Where it was seen: server, dotnet, python, node, browser or rust.
                 Default: ${LIBRARY}.
  --json         Print the report as JSON and nothing else.
  --help, --version

Exit code: 0 found, 1 nothing matched or unknown skill, 2 the command could not be read.`;

class UsageError extends Error {}

/** Options that take a value, and those that do not. Anything else starting with `--` is refused. */
const VALUED = new Set(['--status', '--library', '--skill']);
const FLAGS = new Set(['--json', '--list', '--help', '-h', '--version']);

function parse(argv) {
  const options = { positional: [], json: false, list: false, help: false, version: false, status: null, library: null, skill: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    // Everything after a bare `--` is text, so an observation that starts with dashes can be given.
    if (arg === '--') {
      options.positional.push(...argv.slice(i + 1));
      break;
    }
    const equals = arg.startsWith('--') ? arg.indexOf('=') : -1;
    const name = equals > 0 ? arg.slice(0, equals) : arg;

    if (VALUED.has(name)) {
      const value = equals > 0 ? arg.slice(equals + 1) : argv[(i += 1)];
      if (value === undefined || value === '') throw new UsageError(`${name} needs a value.`);
      options[name.slice(2)] = value;
    } else if (FLAGS.has(name) && equals < 0) {
      options[name === '-h' ? 'help' : name.slice(2)] = true;
    } else if (arg.startsWith('--') || (arg.startsWith('-') && arg.length === 2 && arg !== '-')) {
      throw new UsageError(`unknown option ${arg}.`);
    } else {
      options.positional.push(arg);
    }
  }

  if (options.status !== null) {
    const digitsOnly = [...options.status].every((c) => c >= '0' && c <= '9');
    const status = digitsOnly ? Number(options.status) : NaN;
    if (!Number.isInteger(status) || status < 100 || status > 599) {
      throw new UsageError(`--status must be an HTTP status (100 to 599), but is '${options.status}'.`);
    }
    options.status = status;
  }
  return options;
}

async function readAll(stream) {
  const chunks = [];
  for await (const chunk of stream) chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
  return Buffer.concat(chunks).toString('utf8');
}

const yesNo = (blocked) => (blocked === true ? 'yes' : blocked === false ? 'no' : 'not settled');

/**
 * Runs the command.
 *
 * @param {string[]} argv the arguments after the command's own name
 * @param {{ stdin?: NodeJS.ReadableStream & { isTTY?: boolean }, stdout?: { write(text: string): unknown }, stderr?: { write(text: string): unknown }, fetch?: typeof fetch }} [io]
 * @returns {Promise<number>} the exit code
 */
export async function main(argv, { stdin = process.stdin, stdout = process.stdout, stderr = process.stderr, fetch: fetchImpl } = {}) {
  const out = (text) => stdout.write(`${text}\n`);
  const json = (value) => out(JSON.stringify(value, null, 2));

  try {
    const options = parse(argv);
    if (options.help) {
      out(USAGE);
      return EXIT_FOUND;
    }
    if (options.version) {
      const { version, updated } = lexiconVersion();
      out(`ark-doctor ${VERSION} (lexicon ${version}, ${updated}, ${skills().length} known issues)`);
      return EXIT_FOUND;
    }

    const library = options.library ?? LIBRARY;

    if (options.positional[0] === 'probe-callback') {
      if (options.list || options.skill !== null || options.status !== null) throw new UsageError('probe-callback takes a redirect URI, an issuer and --json only.');
      if (options.positional.length !== 3) throw new UsageError('probe-callback needs two addresses: the redirect URI and the issuer.');
      let result;
      try {
        result = await probeCallback(options.positional[1], options.positional[2], fetchImpl ? { fetch: fetchImpl } : {});
      } catch (error) {
        // Only an address that is not http or https gets here: the probe reports everything else.
        if (error instanceof TypeError) throw new UsageError(error.message);
        throw error;
      }
      if (options.json) json(result);
      else {
        out(`Probe ${result.probe}`);
        out(`   With a link in the query string: ${result.with_link ?? 'no answer'}`);
        out(`   Without one: ${result.without_link ?? 'no answer'}`);
        out(`   Blocked: ${yesNo(result.blocked)}`);
        out(`   ${result.note}`);
        if (result.skill) out(`   Known issue: ${result.skill}. Run: ark-doctor --skill ${result.skill}`);
      }
      // Completed means both requests were answered, whatever the answers say.
      return result.with_link !== null && result.without_link !== null ? EXIT_FOUND : EXIT_NOTHING;
    }

    if (options.list) {
      if (options.skill !== null || options.positional.length > 0) throw new UsageError('--list takes no text and no --skill.');
      const all = skills().map(({ id, title }) => ({ id, title }));
      if (options.json) json(all);
      else {
        const width = Math.max(...all.map((s) => s.id.length));
        for (const s of all) out(`${s.id.padEnd(width)}  ${s.title}`);
      }
      return EXIT_FOUND;
    }

    if (options.skill !== null) {
      if (options.positional.length > 0) throw new UsageError('--skill takes an id and no text.');
      const found = skill(options.skill);
      if (options.json) json(found);
      else if (found) out(formatSkill(found, library));
      else stderr.write(`ark-doctor: no known issue has the id '${options.skill}'. \`ark-doctor --list\` shows them all.\n`);
      return found ? EXIT_FOUND : EXIT_NOTHING;
    }

    let text = options.positional.join(' ');
    if (text.trim() === '') {
      // Nothing to read from a terminal: waiting for somebody to type would look like a hang.
      if (stdin.isTTY) throw new UsageError('say what you saw: ark-doctor "<error message, address or log line>", or pipe it in.');
      text = await readAll(stdin);
      if (text.trim() === '') throw new UsageError('nothing was given: neither as an argument nor on standard input.');
    }

    const report = diagnose(text, { status: options.status, library });
    if (options.json) json(report);
    else out(formatReport(report, library));
    return report.matches.length > 0 ? EXIT_FOUND : EXIT_NOTHING;
  } catch (error) {
    if (error instanceof UsageError) {
      stderr.write(`ark-doctor: ${error.message}\nTry: ark-doctor --help\n`);
      return EXIT_USAGE;
    }
    throw error;
  }
}
