// chieOS Photo notarization. Author: Chibitek. Date: 2026-12-04.
// Adapted from the verified chieOS PDF notarization wrapper.
// Usage: node packaging/macos/notarize.mjs <signed.app|signed.dmg|signed.zip> [--check]
// --check verifies the bundle without credentials or an Apple submission.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, chmodSync, rmSync, writeFileSync, statSync } from 'node:fs';
import { tmpdir, homedir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { pathToFileURL } from 'node:url';

let scratch;
let stage = 'preflight';
try {
  const [input, option, ...extra] = process.argv.slice(2);
  if (!input || (option && option !== '--check') || extra.length) {
    throw new Error('Usage: notarize.mjs <signed.app|signed.dmg|signed.zip> [--check]');
  }
  const app = resolve(input);
  const bundle = app.endsWith('.app') && statSync(app).isDirectory();
  const disk = app.endsWith('.dmg') && statSync(app).isFile();
  const zip = app.endsWith('.zip') && statSync(app).isFile();
  if (!bundle && !disk && !zip) throw new Error('Expected an app, DMG or ZIP');
  if (!zip) execFileSync('codesign', ['--verify', '--deep', '--strict', app], { stdio: 'pipe' });
  if (option === '--check') {
    if (zip) throw new Error('ZIP verification requires checking its extracted executable');
    console.log(`Signed bundle verified: ${app}`);
  } else {
    stage = 'credential access';
    const { OP_VAULT, opRead } = await import(pathToFileURL(join(homedir(), 'repos/atomic/scripts/release-secrets.mjs')));
    scratch = mkdtempSync(join(tmpdir(), 'chieos-notary-'));
    chmodSync(scratch, 0o700);
    const key = join(scratch, 'notary.p8');
    execFileSync('op', ['document', 'get', 'Atomic notary key', '--vault', OP_VAULT, '--out-file', key, '--force'], { stdio: ['ignore', 'pipe', 'pipe'] });
    chmodSync(key, 0o600);
    const keyID = opRead(`op://${OP_VAULT}/Atomic notary ids/key_id`).trim();
    const issuer = opRead(`op://${OP_VAULT}/Atomic notary ids/issuer_id`).trim();
    stage = 'archive creation';
    const archive = bundle ? join(scratch, 'submission.zip') : app;
    if (bundle) execFileSync('ditto', ['-c', '-k', '--keepParent', app, archive], { stdio: 'pipe' });
    stage = 'Apple submission';
    const output = execFileSync('xcrun', ['notarytool', 'submit', archive, '--key', key, '--key-id', keyID, '--issuer', issuer, '--wait', '--timeout', '30m', '--output-format', 'json'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 1900000 });
    const result = JSON.parse(output);
    const record = join(dirname(app), `notarization-${result.id}.json`);
    writeFileSync(record, output, { flag: 'wx' });
    console.log(JSON.stringify({ status: result.status, id: result.id, record }));
    if (result.status !== 'Accepted') throw new Error('Not accepted');
    stage = 'stapling and verification';
    if (!zip) {
      execFileSync('xcrun', ['stapler', 'staple', app], { stdio: 'pipe' });
      execFileSync('xcrun', ['stapler', 'validate', app], { stdio: 'pipe' });
      execFileSync('codesign', ['--verify', '--deep', '--strict', app], { stdio: 'pipe' });
      execFileSync('spctl', bundle ? ['--assess', '--type', 'execute', '--verbose=2', app] : ['--assess', '--type', 'open', '--context', 'context:primary-signature', '--verbose=2', app], { stdio: 'pipe' });
    }
    console.log(`Notarization accepted: ${app}`);
  }
} catch {
  console.error(`Notarization stopped during ${stage}. No completed artifact is claimed.`);
  process.exitCode = 1;
} finally {
  if (scratch) rmSync(scratch, { recursive: true, force: true });
}
