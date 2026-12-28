import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { chmod, lstat, readdir, rm } from 'node:fs/promises';
import { basename, isAbsolute, join, relative, resolve, sep } from 'node:path';

const SENSITIVE_PREFIXES = ['DESKTOP_', 'MAC_', 'APPLE_'];
const SENSITIVE_EXACT = new Set(['GIT_SSH_COMMAND', 'MSYS_NO_PATHCONV']);

const DIAGNOSTICS = [
  ['No such file or directory', 'FILE_NOT_FOUND'],
  ['File exists', 'FILE_EXISTS'],
  ['Resource temporarily unavailable', 'RESOURCE_UNAVAILABLE'],
  ['Resource busy', 'RESOURCE_BUSY'],
  ['Operation not permitted', 'NOT_PERMITTED'],
  ['Permission denied', 'PERMISSION_DENIED'],
  ['Invalid argument', 'INVALID_ARGUMENT'],
  ['not recognized', 'NOT_RECOGNIZED'],
  ['Device not configured', 'DEVICE_UNAVAILABLE'],
  ['No space left', 'NO_SPACE'],
];

export function childEnvironment(extra = {}, baseEnv = process.env) {
  const env = { ...baseEnv };
  for (const key of Object.keys(env)) {
    if (SENSITIVE_EXACT.has(key) || SENSITIVE_PREFIXES.some(prefix => key.startsWith(prefix))) {
      delete env[key];
    }
  }
  return { ...env, ...extra };
}

export function quietRun(command, args, options = {}) {
  try {
    return execFileSync(command, args, {
      env: childEnvironment(),
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 32 * 1024 * 1024,
      windowsHide: true,
      ...options,
    });
  } catch (failure) {
    // Classify only fixed OS diagnostics. Never propagate raw subprocess output.
    const stderr = String(failure?.stderr ?? '');
    const error = new Error('Desktop subprocess failed');
    error.reason = DIAGNOSTICS.find(([needle]) => stderr.includes(needle))?.[1] ?? 'UNKNOWN';
    if (Number.isInteger(failure?.status)) error.status = failure.status;
    throw error;
  }
}

export function windowsUser(run = quietRun) {
  return run('powershell.exe', [
    '-NoProfile',
    '-NonInteractive',
    '-Command',
    '[System.Security.Principal.WindowsIdentity]::GetCurrent().Name',
  ]).toString('utf8').trim();
}

export function resolveGitBash(platform = process.platform, env = process.env, fileExists = existsSync) {
  if (platform !== 'win32') return 'bash';
  const programFiles = env.ProgramFiles || env.PROGRAMFILES || 'C:\\Program Files';
  const programFilesX86 = env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
  const candidates = [
    join(programFiles, 'Git', 'bin', 'bash.exe'),
    join(programFiles, 'Git', 'usr', 'bin', 'bash.exe'),
    join(programFilesX86, 'Git', 'bin', 'bash.exe'),
  ];
  for (const candidate of candidates) {
    if (fileExists(candidate)) return candidate;
  }
  return 'bash';
}

export function resolveTarBinary(platform = process.platform, env = process.env, fileExists = existsSync) {
  if (platform !== 'win32') return 'tar';
  const systemRoot = env.SystemRoot || env.SYSTEMROOT || 'C:\\Windows';
  const systemTar = join(systemRoot, 'System32', 'tar.exe');
  return fileExists(systemTar) ? systemTar : 'tar';
}

export async function removeTree(targetPath, run = quietRun) {
  async function makeWritable(currentPath) {
    try {
      const info = await lstat(currentPath);
      // Never chmod or traverse links: their targets may live outside this tree.
      if (info.isSymbolicLink()) return;
      if (info.isDirectory()) {
        await chmod(currentPath, 0o700);
        for (const name of await readdir(currentPath)) {
          await makeWritable(join(currentPath, name));
        }
      } else if (info.isFile()) {
        if (process.platform === 'win32' && basename(currentPath) === 'deploy-key') {
          run('icacls.exe', [currentPath, '/grant:r', `${windowsUser(run)}:F`]);
        }
        await chmod(currentPath, 0o600);
      }
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
  await makeWritable(targetPath);
  await rm(targetPath, { recursive: true, force: true, maxRetries: 3 });
}

export function privateDirectory(workspace, runnerTemp = process.env.RUNNER_TEMP) {
  if (!runnerTemp || !isAbsolute(runnerTemp)) {
    throw new Error('Runner temporary directory must be an absolute path');
  }
  const temp = resolve(runnerTemp, 'private-desktop-src');
  const rel = relative(resolve(workspace), temp);
  if (!rel || (!rel.startsWith('..' + sep) && rel !== '..' && !isAbsolute(rel))) {
    throw new Error('Private checkout must be outside the workspace');
  }
  return temp;
}

export function validateSourceRepo(repo) {
  if (typeof repo !== 'string' || !repo || repo.startsWith('-') || /\s/.test(repo) || repo.includes('..')) {
    throw new Error('An SSH repository URL is required');
  }
  // Only SSH URLs are accepted; reject local paths and credential-bearing HTTP(S) URLs.
  if (!/^(?:[\w.-]+@[\w.-]+:[\w./-]+|ssh:\/\/[\w.-]+@[\w.-]+(?::\d+)?\/[\w./-]+)$/.test(repo)) {
    throw new Error('An SSH repository URL is required');
  }
  return repo;
}

export function validateSourceRef(ref) {
  if (typeof ref !== 'string' || !ref) {
    throw new Error('Invalid source ref');
  }
  if (
    !/^[A-Za-z0-9._/-]{1,120}$/.test(ref)
    || ref.startsWith('-')
    || ref.startsWith('/')
    || ref.endsWith('/')
    || ref === '.'
    || ref.includes('..')
    || ref.includes('//')
    || ref.includes('@{')
    || ref.endsWith('.lock')
  ) {
    throw new Error('Invalid source ref');
  }
  return ref;
}

export function validateSourceSubdir(subdir) {
  if (subdir === undefined || subdir === null) return '';
  if (typeof subdir !== 'string') throw new Error('Invalid source subdir');
  const trimmed = subdir.trim();
  if (!trimmed || trimmed === '.') return '';
  if (
    !/^[A-Za-z0-9._/-]{1,240}$/.test(trimmed)
    || trimmed.startsWith('-')
    || trimmed.startsWith('/')
    || trimmed.endsWith('/')
    || trimmed.includes('\\')
    || /^[A-Za-z]:/.test(trimmed)
  ) {
    throw new Error('Invalid source subdir');
  }
  const parts = trimmed.split('/');
  if (parts.some(part => !part || part === '.' || part === '..')) {
    throw new Error('Invalid source subdir');
  }
  return trimmed;
}

export function safeComponent(value) {
  if (
    typeof value !== 'string'
    || !value
    || /[\x00-\x1f<>:"/\\|?*]/.test(value)
    || /[. ]$/.test(value)
    || value.startsWith('-')
  ) {
    throw new Error('Invalid artifact filename');
  }
  return value;
}

export function quotePosixPath(value) {
  return "'" + value.replaceAll('\\', '/').replaceAll("'", "'\\''") + "'";
}
