import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { lstat, mkdir, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { quietRun, removeTree } from './runtime.mjs';

export const SIGN_MODES = ['auto', 'require_notary', 'unsigned'];
export const NOTARY_PROFILE_NAME = 'desktop-builder-notary';
export const TEMP_KEYCHAIN_NAME = 'build-signing.keychain-db';

export function resolveMacSigningConfig(env = process.env) {
  const mode = (env.MAC_SIGN_MODE || 'auto').trim();
  if (!SIGN_MODES.includes(mode)) {
    throw new Error('Invalid mac_sign_mode');
  }

  const hasCert = Boolean(env.MAC_CERT_P12_BASE64 && env.MAC_CERT_P12_BASE64.trim());
  const hasCertPass = Boolean(env.MAC_CERT_PASSWORD);
  const apiKeyCount = [
    env.APPLE_API_KEY_P8_BASE64?.trim(),
    env.APPLE_API_KEY_ID?.trim(),
    env.APPLE_API_ISSUER_ID?.trim(),
  ].filter(Boolean).length;
  const appleIdCount = [
    env.APPLE_ID?.trim(),
    env.APPLE_TEAM_ID?.trim(),
    env.APPLE_APP_PASSWORD,
  ].filter(Boolean).length;

  if (mode === 'unsigned') {
    return { mode, sign: false, notarize: false, notaryMethod: 'none' };
  }

  if (hasCert !== hasCertPass) {
    throw new Error('Incomplete macOS signing certificate secrets');
  }
  if (apiKeyCount > 0 && apiKeyCount < 3) {
    throw new Error('Incomplete Apple API key notarization secrets');
  }
  if (appleIdCount > 0 && appleIdCount < 3) {
    throw new Error('Incomplete Apple ID notarization secrets');
  }

  const signingReady = hasCert && hasCertPass;
  const notaryMethod = apiKeyCount === 3
    ? 'api_key'
    : (appleIdCount === 3 ? 'apple_id' : 'none');

  if (mode === 'require_notary') {
    if (!signingReady) {
      throw new Error('Signing certificate secrets are required for require_notary');
    }
    if (notaryMethod === 'none') {
      throw new Error('Notarization credentials are required for require_notary');
    }
    return { mode, sign: true, notarize: true, notaryMethod };
  }

  // auto mode: sign when certificate secrets are present; notarize when credentials are also present.
  if (!signingReady) {
    return { mode, sign: false, notarize: false, notaryMethod: 'none' };
  }
  return { mode, sign: true, notarize: notaryMethod !== 'none', notaryMethod };
}

export function decodeBase64Secret(raw) {
  if (typeof raw !== 'string') throw new Error('Invalid base64 secret');
  const compact = raw.replace(/\s+/g, '');
  if (!compact || compact.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) {
    throw new Error('Invalid base64 secret');
  }
  const buf = Buffer.from(compact, 'base64');
  if (!buf.length) throw new Error('Empty base64 secret');
  return buf;
}

export function parseKeychainList(raw) {
  const paths = [];
  for (const match of String(raw).matchAll(/"([^"]+)"/g)) {
    if (match[1]) paths.push(match[1]);
  }
  return paths;
}

export function parseDeveloperIdHash(raw) {
  const match = String(raw).match(/\b([0-9A-Fa-f]{40})\s+"Developer ID Application:/);
  return match ? match[1].toUpperCase() : null;
}

export function macSigningPaths(privateDir) {
  const signingDir = join(privateDir, 'signing');
  return {
    signingDir,
    keychainPath: join(signingDir, TEMP_KEYCHAIN_NAME),
    certPath: join(signingDir, 'cert.p12'),
    apiKeyPath: join(signingDir, 'auth-key.p8'),
  };
}

export async function setupMacSigning(privateDir, env = process.env, run = quietRun) {
  const config = resolveMacSigningConfig(env);
  if (!config.sign) {
    return {
      ...config,
      keychainPath: null,
      signEnv: {
        WP_SIGN_ID: '-',
        WP_SKIP_NOTARY: '1',
      },
    };
  }

  const { signingDir, keychainPath, certPath, apiKeyPath } = macSigningPaths(privateDir);
  const keychainPassword = randomBytes(24).toString('hex');
  await removeTree(signingDir, run);
  await mkdir(signingDir, { recursive: true, mode: 0o700 });

  try {
    try {
      run('security', ['create-keychain', '-p', keychainPassword, keychainPath]);
      run('security', ['set-keychain-settings', '-lut', '21600', keychainPath]);
      run('security', ['unlock-keychain', '-p', keychainPassword, keychainPath]);
    } catch {
      throw new Error('KEYCHAIN_FAILED');
    }

    let signId;
    try {
      const p12Bytes = decodeBase64Secret(env.MAC_CERT_P12_BASE64);
      await writeFile(certPath, p12Bytes, { mode: 0o600, flag: 'wx' });
      try {
        run('security', [
          'import',
          certPath,
          '-k',
          keychainPath,
          '-P',
          env.MAC_CERT_PASSWORD,
          '-T',
          '/usr/bin/codesign',
          '-T',
          '/usr/bin/security',
          '-A',
        ]);
      } finally {
        await removeTree(certPath, run);
      }

      run('security', [
        'set-key-partition-list',
        '-S',
        'apple-tool:,apple:,codesign:',
        '-s',
        '-k',
        keychainPassword,
        keychainPath,
      ]);

      const existing = parseKeychainList(run('security', ['list-keychains', '-d', 'user']).toString('utf8'));
      const searchList = [keychainPath, ...existing.filter(item => item !== keychainPath)];
      run('security', ['list-keychains', '-d', 'user', '-s', ...searchList]);

      const identities = run('security', ['find-identity', '-v', '-p', 'codesigning', keychainPath]).toString('utf8');
      signId = parseDeveloperIdHash(identities);
      if (!signId) throw new Error('Developer ID identity not found');
    } catch (error) {
      if (error.message === 'KEYCHAIN_FAILED') throw error;
      throw new Error('CERT_IMPORT_FAILED');
    }

    const signEnv = {
      WP_SIGN_ID: signId,
      WP_SKIP_NOTARY: config.notarize ? '0' : '1',
    };

    if (config.notarize) {
      try {
        if (config.notaryMethod === 'api_key') {
          const p8Bytes = decodeBase64Secret(env.APPLE_API_KEY_P8_BASE64);
          await writeFile(apiKeyPath, p8Bytes, { mode: 0o600, flag: 'wx' });
          try {
            run('xcrun', [
              'notarytool',
              'store-credentials',
              NOTARY_PROFILE_NAME,
              '--key',
              apiKeyPath,
              '--key-id',
              env.APPLE_API_KEY_ID.trim(),
              '--issuer',
              env.APPLE_API_ISSUER_ID.trim(),
              '--keychain',
              keychainPath,
            ]);
          } finally {
            await removeTree(apiKeyPath, run);
          }
        } else {
          run('xcrun', [
            'notarytool',
            'store-credentials',
            NOTARY_PROFILE_NAME,
            '--apple-id',
            env.APPLE_ID.trim(),
            '--team-id',
            env.APPLE_TEAM_ID.trim(),
            '--password',
            env.APPLE_APP_PASSWORD,
            '--keychain',
            keychainPath,
          ]);
        }

        if (config.mode === 'require_notary') {
          run('xcrun', [
            'notarytool',
            'history',
            '--keychain-profile',
            NOTARY_PROFILE_NAME,
            '--keychain',
            keychainPath,
          ]);
        }
      } catch {
        throw new Error('NOTARY_PROFILE_FAILED');
      }

      signEnv.WP_NOTARY_PROFILE = NOTARY_PROFILE_NAME;
      signEnv.WP_NOTARY_KEYCHAIN = keychainPath;
    }

    return {
      ...config,
      keychainPath,
      signEnv,
    };
  } catch (error) {
    await cleanupMacSigning(privateDir, run);
    throw error;
  }
}

export async function verifyMacNotarization(appDir, run = quietRun) {
  const distDir = join(appDir, 'dist');
  const dmgs = [];
  for (const name of await readdir(distDir)) {
    if (!name.endsWith('.dmg')) continue;
    const full = join(distDir, name);
    const info = await lstat(full);
    if (info.isFile() && info.size > 0) dmgs.push(full);
  }
  if (!dmgs.length) {
    throw new Error('NOTARY_VERIFY_FAILED');
  }
  try {
    for (const dmg of dmgs) {
      run('xcrun', ['stapler', 'validate', dmg]);
    }
  } catch {
    throw new Error('NOTARY_VERIFY_FAILED');
  }
}

export async function cleanupMacSigning(privateDir, run = quietRun, platform = process.platform) {
  const { signingDir, keychainPath } = macSigningPaths(privateDir);
  if (platform === 'darwin' && existsSync(keychainPath)) {
    try {
      run('security', ['delete-keychain', keychainPath]);
    } catch {
      // Fall through to removeTree so keychain files on disk are still removed.
    }
  }
  await removeTree(signingDir, run);
}
