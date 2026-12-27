import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { transformArtifact } from '../scripts/artifact-crypto.mjs';
import {
  buildDesktop,
  checkoutPrivateSource,
  cleanup,
  collectArtifacts,
  preflight,
  prepareArtifact,
  resolveEffectiveSubdir,
} from '../scripts/builder.mjs';
import {
  NOTARY_PROFILE_NAME,
  TEMP_KEYCHAIN_NAME,
  cleanupMacSigning,
  parseDeveloperIdHash,
  parseKeychainList,
  resolveMacSigningConfig,
  setupMacSigning,
  verifyMacNotarization,
} from '../scripts/mac-signing.mjs';
import {
  childEnvironment,
  privateDirectory,
  quietRun,
  removeTree,
  resolveGitBash,
  resolveTarBinary,
  validateSourceRef,
  validateSourceRepo,
  validateSourceSubdir,
} from '../scripts/runtime.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const BUILDER_CLI = fileURLToPath(new URL('../scripts/builder.mjs', import.meta.url));
const CRYPTO_CLI = fileURLToPath(new URL('../scripts/artifact-crypto.mjs', import.meta.url));

async function makeTempDir(t, prefix) {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  t.after(() => removeTree(dir));
  return dir;
}

function createReadonlyGitTree(dir) {
  const pack = join(dir, '.git/objects/pack');
  mkdirSync(pack, { recursive: true });
  for (const suffix of ['idx', 'pack']) {
    const file = join(pack, `pack-fixture.${suffix}`);
    writeFileSync(file, 'fixture pack');
    chmodSync(file, 0o444);
  }
  for (const p of [pack, join(dir, '.git/objects'), join(dir, '.git'), dir]) {
    chmodSync(p, 0o500);
  }
}

function validBaseEnv(overrides = {}) {
  return {
    BUILD_TARGET: 'mac',
    SOURCE_REF: 'main',
    SOURCE_SUBDIR: '',
    MAC_SIGN_MODE: 'auto',
    DESKTOP_SOURCE_REPO: 'git@private.example.test:org/desktop-src.git',
    DESKTOP_SOURCE_DEPLOY_KEY: 'FIXTURE_DEPLOY_KEY_MATERIAL',
    DESKTOP_SOURCE_SUBDIR: 'apps/desktop',
    DESKTOP_ARTIFACT_PASSPHRASE: 'fixture-passphrase',
    ...overrides,
  };
}

test('preflight validates SSH repo URLs, source_ref, source_subdir and required secrets', () => {
  // Valid SSH URLs (scp-style and ssh://)
  for (const repo of [
    'git@private.example.test:org/repo.git',
    'ssh://git@private.example.test/org/repo.git',
    'ssh://git@private.example.test:2222/org/sub/repo.git',
  ]) {
    assert.equal(validateSourceRepo(repo), repo);
    const result = preflight(validBaseEnv({ DESKTOP_SOURCE_REPO: repo }));
    assert.equal(result.target, 'mac');
    assert.equal(result.sourceSubdir, 'apps/desktop');
  }

  // Reject non-SSH, local path, credentialed HTTPS, traversal, or flag-like repo values
  for (const badRepo of [
    '',
    '/local/repo.git',
    './relative/repo',
    'file:///tmp/repo',
    'https://private.example.test/org/repo.git',
    'https://token@private.example.test/org/repo.git',
    'git@private.example.test:org/../escape.git',
    '-oProxyCommand=id@host:repo.git',
    'git@host:org/repo with spaces.git',
  ]) {
    assert.throws(() => validateSourceRepo(badRepo));
    assert.throws(() => preflight(validBaseEnv({ DESKTOP_SOURCE_REPO: badRepo })));
  }

  // source_ref validation
  for (const goodRef of ['main', 'release/v2.0.3', 'a'.repeat(40), 'v2.0.3-rc.1']) {
    assert.equal(validateSourceRef(goodRef), goodRef);
  }
  for (const badRef of ['', '-main', '../main', 'a..b', '/main', 'main/', 'a//b', 'main.lock', 'a@{0}', '.', 'a'.repeat(121), 'main;id']) {
    assert.throws(() => validateSourceRef(badRef));
    assert.throws(() => preflight(validBaseEnv({ SOURCE_REF: badRef })));
  }

  // source_subdir validation + fallback precedence
  assert.equal(validateSourceSubdir(''), '');
  assert.equal(validateSourceSubdir('.'), '');
  assert.equal(validateSourceSubdir('apps/desktop/mac-app'), 'apps/desktop/mac-app');
  assert.equal(resolveEffectiveSubdir({ SOURCE_SUBDIR: 'override/dir', DESKTOP_SOURCE_SUBDIR: 'secret/dir' }), 'override/dir');
  assert.equal(resolveEffectiveSubdir({ SOURCE_SUBDIR: '', DESKTOP_SOURCE_SUBDIR: 'secret/dir' }), 'secret/dir');
  assert.equal(resolveEffectiveSubdir({ SOURCE_SUBDIR: '', DESKTOP_SOURCE_SUBDIR: '' }), '');

  for (const badSubdir of ['/abs/path', '../escape', 'a/../b', 'a/./b', 'C:\\win\\path', 'a\\b', '-dir', 'a//b', 'a/b/', 'dir;rm']) {
    assert.throws(() => validateSourceSubdir(badSubdir));
    assert.throws(() => preflight(validBaseEnv({ SOURCE_SUBDIR: badSubdir })));
  }

  // Missing mandatory secrets fail closed
  assert.throws(() => preflight(validBaseEnv({ BUILD_TARGET: 'linux' })));
  assert.throws(() => preflight(validBaseEnv({ DESKTOP_SOURCE_DEPLOY_KEY: '' })));
  assert.throws(() => preflight(validBaseEnv({ DESKTOP_ARTIFACT_PASSPHRASE: '' })));
});

test('mac_sign_mode enforces auto, unsigned and fail-closed require_notary rules', () => {
  const certEnv = {
    MAC_CERT_P12_BASE64: Buffer.from('fixture-p12').toString('base64'),
    MAC_CERT_PASSWORD: 'fixture-cert-password',
  };
  const apiKeyEnv = {
    APPLE_API_KEY_P8_BASE64: Buffer.from('fixture-p8').toString('base64'),
    APPLE_API_KEY_ID: 'KEY1234567',
    APPLE_API_ISSUER_ID: '00000000-0000-0000-0000-000000000000',
  };
  const appleIdEnv = {
    APPLE_ID: 'builder-fixture',
    APPLE_TEAM_ID: 'TEAM000001',
    APPLE_APP_PASSWORD: 'fixture-app-password',
  };

  assert.deepEqual(resolveMacSigningConfig({ MAC_SIGN_MODE: 'unsigned' }), {
    mode: 'unsigned',
    sign: false,
    notarize: false,
    notaryMethod: 'none',
  });
  assert.deepEqual(resolveMacSigningConfig({ MAC_SIGN_MODE: 'auto' }), {
    mode: 'auto',
    sign: false,
    notarize: false,
    notaryMethod: 'none',
  });
  assert.deepEqual(resolveMacSigningConfig({ MAC_SIGN_MODE: 'auto', ...certEnv }), {
    mode: 'auto',
    sign: true,
    notarize: false,
    notaryMethod: 'none',
  });
  assert.deepEqual(resolveMacSigningConfig({ MAC_SIGN_MODE: 'auto', ...certEnv, ...apiKeyEnv }), {
    mode: 'auto',
    sign: true,
    notarize: true,
    notaryMethod: 'api_key',
  });
  assert.deepEqual(resolveMacSigningConfig({ MAC_SIGN_MODE: 'auto', ...certEnv, ...appleIdEnv }), {
    mode: 'auto',
    sign: true,
    notarize: true,
    notaryMethod: 'apple_id',
  });

  // require_notary must fail closed when cert or notary secrets are missing
  assert.throws(() => preflight(validBaseEnv({ MAC_SIGN_MODE: 'require_notary' })));
  assert.throws(() => preflight(validBaseEnv({ MAC_SIGN_MODE: 'require_notary', ...certEnv })));
  assert.throws(() => preflight(validBaseEnv({ MAC_SIGN_MODE: 'require_notary', ...apiKeyEnv })));
  assert.equal(preflight(validBaseEnv({ MAC_SIGN_MODE: 'require_notary', ...certEnv, ...apiKeyEnv })).macSigning.notarize, true);
  assert.equal(preflight(validBaseEnv({ MAC_SIGN_MODE: 'require_notary', ...certEnv, ...appleIdEnv })).macSigning.notaryMethod, 'apple_id');

  // Half-configured credentials fail closed outside unsigned mode
  assert.throws(() => resolveMacSigningConfig({ MAC_SIGN_MODE: 'auto', MAC_CERT_P12_BASE64: certEnv.MAC_CERT_P12_BASE64 }));
  assert.throws(() => resolveMacSigningConfig({ MAC_SIGN_MODE: 'auto', ...certEnv, APPLE_API_KEY_ID: 'ONLY_ID' }));
  assert.throws(() => resolveMacSigningConfig({ MAC_SIGN_MODE: 'auto', ...certEnv, APPLE_ID: 'ONLY_APPLE_ID' }));
  assert.throws(() => resolveMacSigningConfig({ MAC_SIGN_MODE: 'invalid' }));
});

test('artifact-crypto round trips data, rejects tampering/truncation/wrong passphrases, and redacts CLI errors', async t => {
  for (const data of [Buffer.alloc(0), Buffer.from('Desktop payload \u2603'), randomBytes(4 * 1024 * 1024 + 19)]) {
    const dir = await makeTempDir(t, 'crypto-rt-');
    const input = join(dir, 'in.bin');
    const enc1 = join(dir, 'out1.enc');
    const enc2 = join(dir, 'out2.enc');
    const dec = join(dir, 'dec.bin');
    await writeFile(input, data);
    await transformArtifact('encrypt', input, enc1, 'fixture-passphrase');
    await transformArtifact('encrypt', input, enc2, 'fixture-passphrase');
    assert.notDeepEqual(await readFile(enc1), await readFile(enc2));
    await transformArtifact('decrypt', enc1, dec, 'fixture-passphrase');
    assert.deepEqual(await readFile(dec), data);
  }

  const dir = await makeTempDir(t, 'crypto-tamper-');
  const input = join(dir, 'in.bin');
  const enc = join(dir, 'out.enc');
  const dec = join(dir, 'dec.bin');
  await writeFile(input, randomBytes(64 * 1024));
  await transformArtifact('encrypt', input, enc, 'fixture-passphrase');

  await assert.rejects(transformArtifact('decrypt', enc, dec, 'wrong-passphrase'));
  assert.equal(existsSync(dec), false);

  const original = await readFile(enc);
  for (const index of [0, 8, 24, 36, original.length - 1]) {
    const mutated = Buffer.from(original);
    mutated[index] ^= 1;
    await writeFile(enc, mutated);
    await assert.rejects(transformArtifact('decrypt', enc, dec, 'fixture-passphrase'));
    assert.equal(existsSync(dec), false);
    assert.deepEqual((await readdir(dir)).sort(), ['in.bin', 'out.enc']);
  }

  for (const len of [0, 20, 51, original.length - 1]) {
    await writeFile(enc, original.subarray(0, len));
    await assert.rejects(transformArtifact('decrypt', enc, dec, 'fixture-passphrase'));
  }

  // Restore valid ciphertext and test CLI redaction
  await writeFile(enc, original);
  const failed = spawnSync(process.execPath, [CRYPTO_CLI, 'decrypt', enc, dec], {
    encoding: 'utf8',
    env: { ...process.env, DESKTOP_ARTIFACT_PASSPHRASE: 'wrong-secret-value' },
  });
  assert.equal(failed.status, 1);
  assert.equal(failed.stdout, '');
  assert.ok(!failed.stderr.includes('wrong-secret-value'));
  assert.ok(!failed.stderr.includes(enc));
  assert.equal(existsSync(dec), false);
});

test('childEnvironment strips sensitive variables and quietRun suppresses subprocess output', () => {
  const sanitized = childEnvironment(
    { WP_SIGN_ID: '-' },
    {
      PATH: '/usr/bin',
      HOME: '/tmp/home',
      DESKTOP_SOURCE_REPO: 'secret-repo',
      DESKTOP_SOURCE_DEPLOY_KEY: 'secret-key',
      DESKTOP_ARTIFACT_PASSPHRASE: 'secret-pass',
      MAC_CERT_P12_BASE64: 'secret-p12',
      MAC_CERT_PASSWORD: 'secret-cert-pass',
      APPLE_ID: 'secret-apple-id',
      APPLE_API_KEY_P8_BASE64: 'secret-p8',
      GIT_SSH_COMMAND: 'ssh -i /secret',
      MSYS_NO_PATHCONV: '1',
    },
  );

  assert.equal(sanitized.PATH, '/usr/bin');
  assert.equal(sanitized.HOME, '/tmp/home');
  assert.equal(sanitized.WP_SIGN_ID, '-');
  for (const stripped of [
    'DESKTOP_SOURCE_REPO',
    'DESKTOP_SOURCE_DEPLOY_KEY',
    'DESKTOP_ARTIFACT_PASSPHRASE',
    'MAC_CERT_P12_BASE64',
    'MAC_CERT_PASSWORD',
    'APPLE_ID',
    'APPLE_API_KEY_P8_BASE64',
    'GIT_SSH_COMMAND',
    'MSYS_NO_PATHCONV',
  ]) {
    assert.equal(sanitized[stripped], undefined);
  }

  assert.throws(
    () => quietRun(process.execPath, ['-e', 'console.error("SECRET_TOKEN_MARKER Permission denied"); process.exit(1);']),
    error => {
      assert.equal(error.message, 'Desktop subprocess failed');
      assert.equal(error.reason, 'PERMISSION_DENIED');
      assert.ok(!String(error.stack).includes('SECRET_TOKEN_MARKER'));
      return true;
    },
  );

  assert.equal(resolveGitBash('linux'), 'bash');
  assert.equal(
    resolveGitBash('win32', { ProgramFiles: 'C:\\Program Files' }, p => p.includes('Git\\bin\\bash.exe') || p.includes('Git/bin/bash.exe')),
    join('C:\\Program Files', 'Git', 'bin', 'bash.exe'),
  );
  assert.equal(resolveTarBinary('darwin'), 'tar');
  assert.equal(
    resolveTarBinary('win32', { SystemRoot: 'C:\\Windows' }, () => true),
    join('C:\\Windows', 'System32', 'tar.exe'),
  );
});

test('removeTree deletes read-only trees and dangling links without touching outside symlink targets', async t => {
  const base = await makeTempDir(t, 'remove-tree-');
  const tree = join(base, 'tree');
  const outside = join(base, 'outside');
  createReadonlyGitTree(outside);
  await mkdir(tree);
  const linkType = process.platform === 'win32' ? 'junction' : 'dir';
  await symlink(outside, join(tree, 'linked'), linkType);
  await symlink(join(base, 'does-not-exist'), join(tree, 'dangling'), linkType);
  createReadonlyGitTree(tree);

  const outsideFile = join(outside, '.git/objects/pack/pack-fixture.idx');
  const fileMode = statSync(outsideFile).mode;
  const dirMode = statSync(outside).mode;

  await removeTree(tree);
  await removeTree(tree);
  assert.equal(existsSync(tree), false);
  assert.equal(readFileSync(outsideFile, 'utf8'), 'fixture pack');
  assert.equal(statSync(outsideFile).mode, fileMode);
  assert.equal(statSync(outside).mode, dirMode);

  await removeTree(outside);
  assert.equal(existsSync(outside), false);
});

test('privateDirectory enforces absolute runner temp outside workspace', async t => {
  const base = await makeTempDir(t, 'priv-dir-');
  const workspace = join(base, 'workspace');
  await mkdir(workspace);

  assert.throws(() => privateDirectory(workspace, ''));
  assert.throws(() => privateDirectory(workspace, 'relative/temp'));
  assert.throws(() => privateDirectory(workspace, workspace));
  assert.throws(() => privateDirectory(workspace, join(workspace, 'nested')));
  assert.equal(privateDirectory(workspace, base), join(base, 'private-desktop-src'));
});

test('checkoutPrivateSource secures deploy key, removes it immediately, and rejects subdir symlink escape', async t => {
  const base = await makeTempDir(t, 'checkout-test-');
  const workspace = join(base, 'workspace');
  const runnerTemp = join(base, 'runner-temp');
  await mkdir(workspace);
  await mkdir(runnerTemp);
  const privateDir = privateDirectory(workspace, runnerTemp);

  const calls = [];
  const mockGit = (cmd, args, options) => {
    calls.push({ cmd, args, env: options.env });
    assert.equal(cmd, 'git');
    assert.equal(options.env.DESKTOP_SOURCE_DEPLOY_KEY, undefined);
    assert.equal(options.env.DESKTOP_SOURCE_REPO, undefined);
    assert.equal(options.env.GIT_TERMINAL_PROMPT, '0');
    for (const flag of ['StrictHostKeyChecking=accept-new', 'IdentitiesOnly=yes', 'BatchMode=yes', 'UserKnownHostsFile=']) {
      assert.ok(options.env.GIT_SSH_COMMAND.includes(flag));
    }
    const keyFile = join(privateDir, 'deploy-key');
    assert.equal(readFileSync(keyFile, 'utf8'), 'FIXTURE_DEPLOY_KEY_MATERIAL\n');
    if (process.platform !== 'win32') {
      assert.equal(statSync(privateDir).mode & 0o777, 0o700);
      assert.equal(statSync(keyFile).mode & 0o777, 0o600);
    }
    if (args[0] === 'init') {
      mkdirSync(join(args[2], 'apps/desktop'), { recursive: true });
      writeFileSync(join(args[2], 'apps/desktop/package.json'), '{"name":"fixture-app"}\n');
    }
    return Buffer.alloc(0);
  };

  const result = await checkoutPrivateSource(workspace, validBaseEnv(), runnerTemp, mockGit);
  assert.equal(calls.length, 4);
  assert.equal(existsSync(join(privateDir, 'deploy-key')), false);
  assert.equal(existsSync(join(privateDir, 'known-hosts')), false);
  assert.equal(existsSync(join(result.appDir, 'package.json')), true);

  // Symlink escaping checkout root must fail with SUBDIR_FAILED and wipe privateDir
  const outsideTarget = join(base, 'outside-app');
  await mkdir(outsideTarget);
  await writeFile(join(outsideTarget, 'package.json'), '{"name":"outside"}\n');
  const escapeGit = (cmd, args) => {
    if (args[0] === 'init') {
      mkdirSync(args[2], { recursive: true });
    }
    if (args.includes('checkout')) {
      const checkout = args[1];
      mkdirSync(join(checkout, 'apps'), { recursive: true });
    }
    return Buffer.alloc(0);
  };
  await assert.rejects(
    checkoutPrivateSource(workspace, validBaseEnv({ SOURCE_SUBDIR: 'apps/escape' }), runnerTemp, (cmd, args, opts) => {
      escapeGit(cmd, args, opts);
      if (args.includes('checkout')) {
        const linkPath = join(args[1], 'apps/escape');
        if (!existsSync(linkPath)) {
          execFileSync('ln', ['-s', outsideTarget, linkPath]);
        }
      }
      return Buffer.alloc(0);
    }),
    { message: 'SUBDIR_FAILED' },
  );
  assert.equal(existsSync(privateDir), false);

  // CLI preflight redacts repo URL and key material on error
  const cliResult = spawnSync(process.execPath, [BUILDER_CLI, 'preflight'], {
    cwd: workspace,
    encoding: 'utf8',
    env: {
      ...process.env,
      RUNNER_TEMP: runnerTemp,
      BUILD_TARGET: 'mac',
      DESKTOP_SOURCE_REPO: 'https://secret.example.test/private.git',
      DESKTOP_SOURCE_DEPLOY_KEY: 'SUPER_SECRET_DEPLOY_KEY',
      DESKTOP_ARTIFACT_PASSPHRASE: 'SUPER_SECRET_PASSPHRASE',
    },
  });
  assert.equal(cliResult.status, 1);
  assert.equal(cliResult.stdout, '');
  assert.ok(cliResult.stderr.includes('PREFLIGHT_FAILED'));
  for (const leaked of ['secret.example.test', 'SUPER_SECRET_DEPLOY_KEY', 'SUPER_SECRET_PASSPHRASE']) {
    assert.ok(!cliResult.stderr.includes(leaked));
  }
});

test('mac-signing sets up temporary keychain, cleans .p12/.p8 immediately, verifies stapling, and tears down keychain', async t => {
  const base = await makeTempDir(t, 'mac-sign-');
  const privateDir = join(base, 'private-desktop-src');
  await mkdir(privateDir, { mode: 0o700 });

  assert.deepEqual(
    parseKeychainList('    "/Users/runner/Library/Keychains/login.keychain-db"\n    "/Library/Keychains/System.keychain"\n'),
    ['/Users/runner/Library/Keychains/login.keychain-db', '/Library/Keychains/System.keychain'],
  );
  const fakeHash = 'A1B2C3D4E5F60718293A4B5C6D7E8F9012345678';
  assert.equal(
    parseDeveloperIdHash(`  1) ${fakeHash} "Developer ID Application: Example Org (TEAM000001)"\n`),
    fakeHash,
  );

  // unsigned mode
  const unsigned = await setupMacSigning(privateDir, { MAC_SIGN_MODE: 'unsigned' });
  assert.deepEqual(unsigned.signEnv, { WP_SIGN_ID: '-', WP_SKIP_NOTARY: '1' });

  // require_notary with API Key
  const commands = [];
  const mockRun = (cmd, args) => {
    commands.push([cmd, ...args]);
    if (cmd === 'security' && args[0] === 'create-keychain') {
      writeFileSync(args[3], 'fake-keychain');
    }
    if (cmd === 'security' && args[0] === 'list-keychains' && !args.includes('-s')) {
      return Buffer.from('    "/Users/runner/Library/Keychains/login.keychain-db"\n');
    }
    if (cmd === 'security' && args[0] === 'find-identity') {
      return Buffer.from(`  1) ${fakeHash} "Developer ID Application: Example Org (TEAM000001)"\n`);
    }
    if (cmd === 'security' && args[0] === 'import') {
      assert.equal(existsSync(args[1]), true);
    }
    if (cmd === 'xcrun' && args[0] === 'notarytool' && args[1] === 'store-credentials') {
      const keyIdx = args.indexOf('--key');
      if (keyIdx !== -1) assert.equal(existsSync(args[keyIdx + 1]), true);
    }
    return Buffer.alloc(0);
  };

  const env = {
    MAC_SIGN_MODE: 'require_notary',
    MAC_CERT_P12_BASE64: Buffer.from('fake-p12-bytes').toString('base64'),
    MAC_CERT_PASSWORD: 'fake-p12-password',
    APPLE_API_KEY_P8_BASE64: Buffer.from('fake-p8-bytes').toString('base64'),
    APPLE_API_KEY_ID: 'KEY1234567',
    APPLE_API_ISSUER_ID: '00000000-0000-0000-0000-000000000000',
  };

  const signed = await setupMacSigning(privateDir, env, mockRun);
  assert.equal(signed.signEnv.WP_SIGN_ID, fakeHash);
  assert.equal(signed.signEnv.WP_NOTARY_PROFILE, NOTARY_PROFILE_NAME);
  assert.equal(signed.signEnv.WP_NOTARY_KEYCHAIN, join(privateDir, 'signing', TEMP_KEYCHAIN_NAME));
  assert.equal(signed.signEnv.WP_SKIP_NOTARY, '0');
  // Temporary cert.p12 and auth-key.p8 must already be deleted after import/store-credentials
  assert.equal(existsSync(join(privateDir, 'signing', 'cert.p12')), false);
  assert.equal(existsSync(join(privateDir, 'signing', 'auth-key.p8')), false);
  assert.ok(commands.some(c => c[0] === 'security' && c[1] === 'set-key-partition-list'));
  assert.ok(commands.some(c => c[0] === 'xcrun' && c[1] === 'notarytool' && c[2] === 'history'));

  // Stapler verification
  const appDir = join(base, 'app');
  await mkdir(join(appDir, 'dist'), { recursive: true });
  await writeFile(join(appDir, 'dist', 'Desktop-1.0.0-arm64.dmg'), 'dmg-bytes');
  await verifyMacNotarization(appDir, mockRun);
  assert.ok(commands.some(c => c[0] === 'xcrun' && c[1] === 'stapler' && c[2] === 'validate'));

  // Cleanup on darwin invokes security delete-keychain and wipes signing dir
  const cleanupCalls = [];
  await cleanupMacSigning(privateDir, (cmd, args) => {
    cleanupCalls.push([cmd, ...args]);
    return Buffer.alloc(0);
  }, 'darwin');
  assert.ok(cleanupCalls.some(c => c[0] === 'security' && c[1] === 'delete-keychain'));
  assert.equal(existsSync(join(privateDir, 'signing')), false);
});

test('prepareArtifact packs, hashes, encrypts and removes plaintext for both mac and win targets', async t => {
  for (const target of ['mac', 'win']) {
    const base = await makeTempDir(t, `artifact-${target}-`);
    const workspace = join(base, 'workspace');
    const runnerTemp = join(base, 'runner-temp');
    await mkdir(workspace);
    await mkdir(runnerTemp);
    const privateDir = privateDirectory(workspace, runnerTemp);
    const appDir = join(privateDir, 'repo/apps/desktop');
    const distDir = join(appDir, 'dist');
    await mkdir(distDir, { recursive: true });
    await writeFile(join(appDir, 'package.json'), '{"name":"fixture"}\n');
    await writeFile(join(privateDir, '.state.json'), JSON.stringify({ subdir: 'apps/desktop' }));

    const files = target === 'mac'
      ? {
          'App-2.0.3-arm64.dmg': randomBytes(4096),
          'App-2.0.3-arm64.zip': randomBytes(2048),
        }
      : {
          'App-Setup-2.0.3-win-x64.exe': randomBytes(4096),
          'App-2.0.3-win-x64.zip': randomBytes(2048),
        };

    for (const [name, content] of Object.entries(files)) {
      await writeFile(join(distDir, name), content);
    }
    // Add noise files that must NOT be packaged
    await writeFile(join(distDir, 'App-Setup-2.0.3-win-x64.exe.blockmap'), 'ignore-me');
    await mkdir(join(distDir, 'mac-arm64'));

    const matched = await collectArtifacts(distDir, target);
    assert.deepEqual(matched, Object.keys(files).sort());

    const outputPath = await prepareArtifact(
      workspace,
      target,
      { DESKTOP_ARTIFACT_PASSPHRASE: 'artifact-secret-pass' },
      runnerTemp,
    );
    const expectedArchive = target === 'mac' ? 'desktop-mac-arm64.tar.enc' : 'desktop-win-x64.tar.enc';
    assert.equal(outputPath, join(workspace, 'upload', expectedArchive));
    assert.deepEqual(await readdir(join(workspace, 'upload')), [expectedArchive]);
    assert.equal(existsSync(distDir), false);
    assert.equal(existsSync(join(privateDir, 'artifact.tar')), false);

    // Decrypt and verify contents + SHA256SUMS.txt
    const decryptedTar = join(base, 'decrypted.tar');
    await transformArtifact('decrypt', outputPath, decryptedTar, 'artifact-secret-pass');
    const extracted = join(base, 'extracted');
    await mkdir(extracted);
    execFileSync('tar', ['-xf', decryptedTar, '-C', extracted]);

    const expectedNames = [...Object.keys(files), 'SHA256SUMS.txt'].sort();
    assert.deepEqual((await readdir(extracted)).sort(), expectedNames);

    const expectedChecksums = Object.keys(files)
      .sort()
      .map(name => `${createHash('sha256').update(files[name]).digest('hex')}  ${name}`)
      .join('\n') + '\n';
    assert.equal(await readFile(join(extracted, 'SHA256SUMS.txt'), 'utf8'), expectedChecksums);
    for (const [name, content] of Object.entries(files)) {
      assert.deepEqual(await readFile(join(extracted, name)), content);
    }

    // cleanup removes private checkout while preserving encrypted upload artifact
    createReadonlyGitTree(join(privateDir, 'repo'));
    await cleanup(workspace, runnerTemp);
    assert.equal(existsSync(privateDir), false);
    assert.deepEqual(await readdir(join(workspace, 'upload')), [expectedArchive]);
  }

  // Fail-closed checks: missing passphrase, missing zip, and symlinked installer
  const badBase = await makeTempDir(t, 'artifact-fail-');
  const badWs = join(badBase, 'workspace');
  const badTmp = join(badBase, 'runner-temp');
  await mkdir(badWs);
  await mkdir(badTmp);
  const badPriv = privateDirectory(badWs, badTmp);
  const badApp = join(badPriv, 'repo');
  const badDist = join(badApp, 'dist');
  await mkdir(badDist, { recursive: true });
  await writeFile(join(badApp, 'package.json'), '{"name":"fixture"}\n');
  await writeFile(join(badPriv, '.state.json'), JSON.stringify({ subdir: '' }));
  await writeFile(join(badDist, 'App-1.0-arm64.dmg'), 'dmg');

  await assert.rejects(
    prepareArtifact(badWs, 'mac', { DESKTOP_ARTIFACT_PASSPHRASE: '' }, badTmp),
    { message: 'PREFLIGHT_FAILED' },
  );
  await assert.rejects(
    prepareArtifact(badWs, 'mac', { DESKTOP_ARTIFACT_PASSPHRASE: 'pass' }, badTmp),
    { message: 'ARTIFACT_FAILED' },
  );
  assert.equal(existsSync(join(badWs, 'upload')), false);
  assert.equal(existsSync(badDist), false);

  await mkdir(badDist, { recursive: true });
  const outsideFile = join(badBase, 'outside.dmg');
  await writeFile(outsideFile, 'outside-dmg');
  await symlink(outsideFile, join(badDist, 'App-1.0-arm64.dmg'));
  await writeFile(join(badDist, 'App-1.0-arm64.zip'), 'zip');
  await assert.rejects(
    prepareArtifact(badWs, 'mac', { DESKTOP_ARTIFACT_PASSPHRASE: 'pass' }, badTmp),
    { message: 'ARTIFACT_FAILED' },
  );
  assert.equal(existsSync(join(badWs, 'upload')), false);
});

test('buildDesktop invokes platform package script with sanitized environment and no leaked secrets', async t => {
  const base = await makeTempDir(t, 'build-step-');
  const workspace = join(base, 'workspace');
  const runnerTemp = join(base, 'runner-temp');
  await mkdir(workspace);
  await mkdir(runnerTemp);
  const privateDir = privateDirectory(workspace, runnerTemp);
  const appDir = join(privateDir, 'repo/apps/desktop');
  await mkdir(appDir, { recursive: true });
  await writeFile(join(appDir, 'package.json'), '{"name":"fixture"}\n');
  await writeFile(join(privateDir, '.state.json'), JSON.stringify({ subdir: 'apps/desktop' }));

  const seen = [];
  const run = (cmd, args, options) => {
    seen.push({ cmd, args, cwd: options.cwd, env: options.env });
    return Buffer.alloc(0);
  };

  await buildDesktop(
    workspace,
    'mac',
    validBaseEnv({ MAC_SIGN_MODE: 'unsigned', APPLE_APP_PASSWORD: 'secret' }),
    runnerTemp,
    run,
  );
  assert.equal(seen[0].cmd, 'bash');
  assert.deepEqual(seen[0].args, ['scripts/package.sh']);
  assert.equal(seen[0].env.WP_SIGN_ID, '-');
  assert.equal(seen[0].env.WP_SKIP_NOTARY, '1');
  assert.equal(seen[0].env.APPLE_APP_PASSWORD, undefined);
  assert.equal(seen[0].env.DESKTOP_SOURCE_DEPLOY_KEY, undefined);

  await buildDesktop(
    workspace,
    'win',
    validBaseEnv({ BUILD_TARGET: 'win', MSYS_NO_PATHCONV: '1' }),
    runnerTemp,
    run,
  );
  assert.deepEqual(seen[1].args, ['scripts/package-win.sh']);
  assert.equal(seen[1].env.CSC_IDENTITY_AUTO_DISCOVERY, 'false');
  assert.equal(seen[1].env.MSYS_NO_PATHCONV, undefined);
  assert.equal(seen[1].env.DESKTOP_SOURCE_REPO, undefined);
});

test('workflow YAML enforces workflow_dispatch-only, environment release, SHA-40 pinning, always() cleanup, and zero leakage', async () => {
  const workflowPath = join(REPO_ROOT, '.github/workflows/desktop-build.yml');
  const workflowText = await readFile(workflowPath, 'utf8');

  // Trigger restrictions: strictly workflow_dispatch, never pull_request / push / schedule
  assert.match(workflowText, /^on:\n  workflow_dispatch:/m);
  assert.doesNotMatch(workflowText, /\bpull_request(_target)?\b/);
  assert.doesNotMatch(workflowText, /^  (push|schedule|workflow_call):/m);

  // Top-level read-only permissions
  assert.match(workflowText, /^permissions:\n  contents: read$/m);

  // Required inputs
  for (const inputName of ['target:', 'source_ref:', 'source_subdir:', 'mac_sign_mode:']) {
    assert.ok(workflowText.includes(`      ${inputName}`), `Missing workflow input ${inputName}`);
  }
  assert.match(workflowText, /mac_sign_mode:[\s\S]*?- auto[\s\S]*?- require_notary[\s\S]*?- unsigned/);

  // Both jobs exist, use protected release environment, expected runners, and timeout
  const macIdx = workflowText.indexOf('  build-mac:');
  const winIdx = workflowText.indexOf('  build-win:');
  assert.ok(macIdx > 0 && winIdx > macIdx);
  const macSection = workflowText.slice(macIdx, winIdx);
  const winSection = workflowText.slice(winIdx);

  for (const [label, section, expectedRunner, artifactName] of [
    ['build-mac', macSection, 'macos-15', 'desktop-mac-arm64'],
    ['build-win', winSection, 'windows-latest', 'desktop-win-x64'],
  ]) {
    assert.match(section, new RegExp(`runs-on: ${expectedRunner}`), `${label} runner mismatch`);
    assert.match(section, /environment: release/, `${label} must use release environment`);
    assert.match(section, /persist-credentials: false/, `${label} checkout must disable credential persistence`);
    assert.match(section, /node-version: '22'/, `${label} must pin Node 22`);
    assert.match(section, new RegExp(`name: ${artifactName}`), `${label} artifact name mismatch`);
    assert.match(section, /path: upload\//, `${label} must upload upload/`);
    assert.match(section, /if-no-files-found: error/, `${label} must error if artifact missing`);
    assert.match(section, /retention-days: 3/, `${label} must set 3-day retention`);
    assert.doesNotMatch(section, /continue-on-error:/, `${label} must not ignore failures`);

    const artifactPos = section.indexOf('node scripts/builder.mjs artifact');
    const cleanupPos = section.indexOf('if: always()\n        run: node scripts/builder.mjs cleanup');
    const uploadPos = section.indexOf('uses: actions/upload-artifact@');
    assert.ok(artifactPos > 0 && cleanupPos > artifactPos && uploadPos > cleanupPos, `${label} step order invalid`);
  }
  assert.match(winSection, /dotnet-version: '10\.0\.x'/);

  // Every third-party action MUST be pinned to an exact 40-char lowercase hex commit SHA
  const usesLines = workflowText
    .split('\n')
    .map(line => line.trim())
    .filter(line => line.startsWith('- uses:') || line.startsWith('uses:'));
  assert.ok(usesLines.length >= 7);
  for (const line of usesLines) {
    assert.match(
      line,
      /^-?\s*uses:\s+[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}(?:\s+#\s+v\d+\.\d+\.\d+)?$/,
      `Action not pinned to 40-char commit SHA: ${line}`,
    );
  }

  // Every step-level secret env value must come strictly from ${{ secrets.* }}
  for (const line of workflowText.split('\n')) {
    const match = line.match(/^          ([A-Z0-9_]+):\s*(.+)$/);
    if (match) {
      assert.equal(match[2].trim(), `\${{ secrets.${match[1]} }}`, `Unexpected step env literal: ${line}`);
    }
  }

  // Redaction check across workflow and all runtime scripts: no URLs, emails, SSH addresses, keys, or bundle IDs
  const filesToAudit = [
    workflowPath,
    join(REPO_ROOT, 'scripts/artifact-crypto.mjs'),
    join(REPO_ROOT, 'scripts/runtime.mjs'),
    join(REPO_ROOT, 'scripts/mac-signing.mjs'),
    join(REPO_ROOT, 'scripts/builder.mjs'),
    join(REPO_ROOT, 'README.md'),
  ];
  for (const filePath of filesToAudit) {
    const text = await readFile(filePath, 'utf8');
    assert.doesNotMatch(text, /https?:\/\//i, `Unexpected URL in ${filePath}`);
    assert.doesNotMatch(text, /git@|ssh:\/\//i, `Unexpected SSH address in ${filePath}`);
    assert.doesNotMatch(text, /BEGIN [A-Z ]*PRIVATE KEY/, `Unexpected private key header in ${filePath}`);
    assert.doesNotMatch(text, /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/, `Unexpected email in ${filePath}`);
    assert.doesNotMatch(text, /oss-[a-z0-9-]+/i, `Unexpected OSS bucket reference in ${filePath}`);
  }
});
