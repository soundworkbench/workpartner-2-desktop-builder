import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { chmod, copyFile, lstat, mkdir, readFile, readdir, realpath, writeFile } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { transformArtifact } from './artifact-crypto.mjs';
import { cleanupMacSigning, resolveMacSigningConfig, setupMacSigning, verifyMacNotarization } from './mac-signing.mjs';
import {
  childEnvironment,
  privateDirectory,
  quietRun,
  quotePosixPath,
  removeTree,
  resolveGitBash,
  resolveTarBinary,
  safeComponent,
  validateSourceRef,
  validateSourceRepo,
  validateSourceSubdir,
  windowsUser,
} from './runtime.mjs';

const TARGETS = {
  mac: { archiveName: 'desktop-mac-arm64.tar.enc' },
  win: { archiveName: 'desktop-win-x64.tar.enc' },
};

const KNOWN_PHASES = new Set([
  'PREFLIGHT_FAILED',
  'KEY_ACL_FAILED',
  'CLONE_FAILED',
  'SUBDIR_FAILED',
  'INSTALL_FAILED',
  'TEST_FAILED',
  'KEYCHAIN_FAILED',
  'CERT_IMPORT_FAILED',
  'NOTARY_PROFILE_FAILED',
  'BUILD_FAILED',
  'E2E_FAILED',
  'NOTARY_VERIFY_FAILED',
  'ARTIFACT_FAILED',
  'CLEANUP_FAILED',
]);

export function resolveEffectiveSubdir(env = process.env) {
  const raw = (env.SOURCE_SUBDIR || '').trim() || (env.DESKTOP_SOURCE_SUBDIR || '').trim();
  return validateSourceSubdir(raw);
}

export function preflight(env = process.env) {
  const target = (env.BUILD_TARGET || '').trim();
  if (!Object.hasOwn(TARGETS, target)) {
    throw new Error('Invalid build target');
  }
  validateSourceRepo(env.DESKTOP_SOURCE_REPO);
  if (!env.DESKTOP_SOURCE_DEPLOY_KEY) {
    throw new Error('Source deploy key is required');
  }
  if (!env.DESKTOP_ARTIFACT_PASSPHRASE) {
    throw new Error('Artifact passphrase is required');
  }
  const sourceRef = validateSourceRef((env.SOURCE_REF === undefined ? 'main' : env.SOURCE_REF).trim());
  const sourceSubdir = resolveEffectiveSubdir(env);
  const macSigning = target === 'mac' ? resolveMacSigningConfig(env) : null;
  return { target, sourceRef, sourceSubdir, macSigning };
}

async function resolveAppDirectory(privateDir, subdir) {
  const checkout = join(privateDir, 'repo');
  const checkoutReal = await realpath(checkout);
  const candidate = subdir ? join(checkout, subdir) : checkout;
  const candidateReal = await realpath(candidate);
  const rel = relative(checkoutReal, candidateReal);
  if (rel.startsWith('..' + sep) || rel === '..' || isAbsolute(rel)) {
    throw new Error('Subdir escapes checkout root');
  }
  const pkgInfo = await lstat(join(candidateReal, 'package.json'));
  if (!pkgInfo.isFile()) {
    throw new Error('package.json missing in source subdir');
  }
  return candidateReal;
}

async function readAppDirectory(privateDir) {
  const statePath = join(privateDir, '.state.json');
  const state = JSON.parse(await readFile(statePath, 'utf8'));
  const subdir = validateSourceSubdir(state?.subdir ?? '');
  return resolveAppDirectory(privateDir, subdir);
}

export async function checkoutPrivateSource(
  workspace,
  env = process.env,
  runnerTemp = env.RUNNER_TEMP ?? process.env.RUNNER_TEMP,
  run = quietRun,
) {
  let phase = 'PREFLIGHT_FAILED';
  let privateDir;
  let keyFile;
  let knownHosts;
  try {
    const repo = validateSourceRepo(env.DESKTOP_SOURCE_REPO);
    const key = env.DESKTOP_SOURCE_DEPLOY_KEY;
    if (!key) throw new Error('Source deploy key is required');
    const sourceRef = validateSourceRef((env.SOURCE_REF === undefined ? 'main' : env.SOURCE_REF).trim());
    const subdir = resolveEffectiveSubdir(env);

    privateDir = privateDirectory(workspace, runnerTemp);
    await removeTree(privateDir, run);
    await mkdir(privateDir, { mode: 0o700 });

    keyFile = join(privateDir, 'deploy-key');
    knownHosts = join(privateDir, 'known-hosts');
    phase = 'KEY_ACL_FAILED';
    await writeFile(keyFile, key.endsWith('\n') ? key : `${key}\n`, { mode: 0o600, flag: 'wx' });
    if (process.platform === 'win32') {
      const user = windowsUser(run);
      run('icacls.exe', [keyFile, '/inheritance:r', '/grant:r', `${user}:R`]);
    } else {
      await chmod(keyFile, 0o600);
    }

    const ssh = [
      'ssh',
      '-i', quotePosixPath(keyFile),
      '-o', 'StrictHostKeyChecking=accept-new',
      '-o', 'IdentitiesOnly=yes',
      '-o', 'BatchMode=yes',
      '-o', `UserKnownHostsFile=${quotePosixPath(knownHosts)}`,
    ].join(' ');
    const gitEnv = childEnvironment({ GIT_SSH_COMMAND: ssh, GIT_TERMINAL_PROMPT: '0' }, env);
    const checkout = join(privateDir, 'repo');

    phase = 'CLONE_FAILED';
    try {
      run('git', ['init', '--quiet', checkout], { env: gitEnv });
      run('git', ['-C', checkout, 'remote', 'add', 'origin', '--', repo], { env: gitEnv });
      run('git', ['-C', checkout, 'fetch', '--quiet', '--depth', '1', '--no-tags', 'origin', '--', sourceRef], { env: gitEnv });
      run('git', ['-C', checkout, '-c', 'core.autocrlf=false', 'checkout', '--quiet', '--detach', 'FETCH_HEAD'], { env: gitEnv });
    } finally {
      // Remove deploy key and known-hosts immediately after fetch/checkout.
      const cleanResults = await Promise.allSettled([
        removeTree(keyFile, run),
        removeTree(knownHosts, run),
      ]);
      if (cleanResults.some(result => result.status === 'rejected')) {
        phase = 'CLEANUP_FAILED';
        throw new Error('CLEANUP_FAILED');
      }
    }

    phase = 'SUBDIR_FAILED';
    const appDir = await resolveAppDirectory(privateDir, subdir);
    await writeFile(join(privateDir, '.state.json'), JSON.stringify({ subdir }) + '\n', { mode: 0o600 });
    return { privateDir, checkout, appDir, subdir };
  } catch (error) {
    if (privateDir) {
      try {
        await removeTree(privateDir, run);
      } catch {
        throw new Error('CLEANUP_FAILED');
      }
    }
    throw new Error(KNOWN_PHASES.has(error.message) ? error.message : phase);
  }
}

export async function installDependencies(
  workspace,
  runnerTemp = process.env.RUNNER_TEMP,
  run = quietRun,
) {
  const privateDir = privateDirectory(workspace, runnerTemp);
  let appDir;
  try {
    appDir = await readAppDirectory(privateDir);
  } catch {
    throw new Error('SUBDIR_FAILED');
  }
  const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  try {
    run(npm, ['ci', '--no-fund', '--no-audit'], {
      cwd: appDir,
      shell: process.platform === 'win32',
      env: childEnvironment(),
    });
  } catch {
    throw new Error('INSTALL_FAILED');
  }
}

export async function runSourceTests(
  workspace,
  runnerTemp = process.env.RUNNER_TEMP,
  run = quietRun,
) {
  const privateDir = privateDirectory(workspace, runnerTemp);
  let appDir;
  try {
    appDir = await readAppDirectory(privateDir);
  } catch {
    throw new Error('SUBDIR_FAILED');
  }
  const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  const testEnv = process.platform === 'win32'
    ? childEnvironment({ npm_config_script_shell: resolveGitBash() })
    : childEnvironment();
  try {
    run(npm, ['test'], {
      cwd: appDir,
      shell: process.platform === 'win32',
      env: testEnv,
    });
  } catch {
    throw new Error('TEST_FAILED');
  }
}

export async function buildDesktop(
  workspace,
  target,
  env = process.env,
  runnerTemp = env.RUNNER_TEMP ?? process.env.RUNNER_TEMP,
  run = quietRun,
) {
  if (!Object.hasOwn(TARGETS, target)) {
    throw new Error('PREFLIGHT_FAILED');
  }
  const privateDir = privateDirectory(workspace, runnerTemp);
  let appDir;
  try {
    appDir = await readAppDirectory(privateDir);
  } catch {
    throw new Error('SUBDIR_FAILED');
  }

  if (target === 'mac') {
    const signing = await setupMacSigning(privateDir, env, run);
    try {
      try {
        run('bash', ['scripts/package.sh'], {
          cwd: appDir,
          env: childEnvironment({
            CSC_IDENTITY_AUTO_DISCOVERY: 'false',
            ...signing.signEnv,
          }, env),
        });
      } catch {
        throw new Error('BUILD_FAILED');
      }

      if (signing.mode === 'require_notary') {
        await verifyMacNotarization(appDir, run);
      }
    } finally {
      await cleanupMacSigning(privateDir, run);
    }
    return;
  }

  // Windows target: invoke scripts/package-win.sh via Git Bash with sanitized env.
  const gitBash = resolveGitBash();
  try {
    run(gitBash, ['scripts/package-win.sh'], {
      cwd: appDir,
      env: childEnvironment({
        CSC_IDENTITY_AUTO_DISCOVERY: 'false',
        npm_config_script_shell: gitBash,
      }, env),
    });
  } catch {
    throw new Error('BUILD_FAILED');
  }
}

export async function runWindowsE2e(
  workspace,
  env = process.env,
  runnerTemp = env.RUNNER_TEMP ?? process.env.RUNNER_TEMP,
  run = quietRun,
) {
  const privateDir = privateDirectory(workspace, runnerTemp);
  let appDir;
  try {
    appDir = await readAppDirectory(privateDir);
  } catch {
    throw new Error('SUBDIR_FAILED');
  }
  const e2eScript = join(appDir, 'test', 'win-e2e-installer.mjs');
  try {
    const info = await lstat(e2eScript);
    if (info.isSymbolicLink() || !info.isFile()) {
      throw new Error('E2E_FAILED');
    }
  } catch {
    return;
  }
  try {
    run(process.execPath, ['test/win-e2e-installer.mjs'], {
      cwd: appDir,
      env: childEnvironment({}, env),
    });
  } catch (err) {
    const wrapped = new Error('E2E_FAILED');
    if (Number.isInteger(err?.status)) wrapped.exitCode = err.status;
    throw wrapped;
  }
}

export async function collectArtifacts(distDir, target) {
  if (!Object.hasOwn(TARGETS, target)) {
    throw new Error('Invalid build target');
  }
  const names = (await readdir(distDir)).sort();
  const matched = [];
  let hasPrimary = false;
  let hasZip = false;

  for (const name of names) {
    if (name.startsWith('.')) continue;
    const isMatch = target === 'mac'
      ? (name.endsWith('.dmg') || name.endsWith('.zip'))
      : (/win/i.test(name) && (name.endsWith('.exe') || name.endsWith('.zip')));
    if (!isMatch) continue;
    safeComponent(name);
    const full = join(distDir, name);
    const info = await lstat(full);
    if (info.isSymbolicLink() || !info.isFile() || info.size <= 0) {
      throw new Error('Invalid artifact file');
    }
    if (target === 'mac' && name.endsWith('.dmg')) hasPrimary = true;
    if (target === 'win' && name.endsWith('.exe')) hasPrimary = true;
    if (name.endsWith('.zip')) hasZip = true;
    matched.push(name);
  }

  if (!hasPrimary || !hasZip) {
    throw new Error('Expected installer and zip artifacts');
  }
  return matched;
}

async function sha256File(filePath) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(filePath)) {
    hash.update(chunk);
  }
  return hash.digest('hex');
}

export async function prepareArtifact(
  workspace,
  target,
  env = process.env,
  runnerTemp = env.RUNNER_TEMP ?? process.env.RUNNER_TEMP,
  run = quietRun,
) {
  if (!Object.hasOwn(TARGETS, target)) {
    throw new Error('PREFLIGHT_FAILED');
  }
  const passphrase = env.DESKTOP_ARTIFACT_PASSPHRASE;
  if (!passphrase) {
    throw new Error('PREFLIGHT_FAILED');
  }

  const privateDir = privateDirectory(workspace, runnerTemp);
  const uploadDir = join(workspace, 'upload');
  const stagingDir = join(privateDir, 'artifact-staging');
  const tarPath = join(privateDir, 'artifact.tar');
  let distDir;

  await removeTree(uploadDir, run);
  await removeTree(stagingDir, run);
  await removeTree(tarPath, run);

  try {
    const appDir = await readAppDirectory(privateDir);
    distDir = join(appDir, 'dist');
    const files = await collectArtifacts(distDir, target);

    await mkdir(stagingDir, { recursive: true, mode: 0o700 });
    const checksumLines = [];
    for (const file of files) {
      const src = join(distDir, file);
      await copyFile(src, join(stagingDir, file));
      const digest = await sha256File(src);
      checksumLines.push(`${digest}  ${file}`);
    }
    await writeFile(join(stagingDir, 'SHA256SUMS.txt'), `${checksumLines.join('\n')}\n`, { mode: 0o600 });

    run(resolveTarBinary(), ['-cf', tarPath, '-C', stagingDir, '--', ...files, 'SHA256SUMS.txt']);

    await mkdir(uploadDir, { recursive: true, mode: 0o700 });
    const outputFile = join(uploadDir, TARGETS[target].archiveName);
    await transformArtifact('encrypt', tarPath, outputFile, passphrase);

    // Delete plaintext dist, staging, and tar before returning to upload step.
    await removeTree(distDir, run);
    await removeTree(stagingDir, run);
    await removeTree(tarPath, run);
    return outputFile;
  } catch {
    await removeTree(uploadDir, run);
    throw new Error('ARTIFACT_FAILED');
  } finally {
    await Promise.allSettled([
      distDir ? removeTree(distDir, run) : Promise.resolve(),
      removeTree(stagingDir, run),
      removeTree(tarPath, run),
    ]);
  }
}

export async function cleanup(
  workspace,
  runnerTemp = process.env.RUNNER_TEMP,
  run = quietRun,
  platform = process.platform,
) {
  const privateDir = privateDirectory(workspace, runnerTemp);
  const results = await Promise.allSettled([
    cleanupMacSigning(privateDir, run, platform),
    removeTree(privateDir, run),
  ]);
  if (results.some(result => result.status === 'rejected')) {
    throw new Error('CLEANUP_FAILED');
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const workspace = process.cwd();
  const mode = process.argv[2];
  const target = (process.env.BUILD_TARGET || '').trim();
  try {
    if (mode === 'preflight') preflight();
    else if (mode === 'checkout') await checkoutPrivateSource(workspace);
    else if (mode === 'install') await installDependencies(workspace);
    else if (mode === 'test') await runSourceTests(workspace);
    else if (mode === 'build') await buildDesktop(workspace, target);
    else if (mode === 'e2e-win') await runWindowsE2e(workspace);
    else if (mode === 'artifact') await prepareArtifact(workspace, target);
    else if (mode === 'cleanup') await cleanup(workspace);
    else throw new Error('PREFLIGHT_FAILED');
  } catch (error) {
    const phase = KNOWN_PHASES.has(error.message) ? error.message : (mode === 'preflight' ? 'PREFLIGHT_FAILED' : 'FAILED');
    const codeTag = phase === 'E2E_FAILED' && Number.isInteger(error.exitCode) ? ` (code=${error.exitCode})` : '';
    console.error(`Desktop builder ${phase}${codeTag}; verify inputs, environment secrets and build prerequisites.`);
    process.exitCode = 1;
  }
}
