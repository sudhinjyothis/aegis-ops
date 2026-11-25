import * as fs from 'fs';
import * as path from 'path';
import * as https from 'https';
import * as http from 'http';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { setSystemSetting, getSystemSetting } from '@aegisops/db';

const execFileAsync = promisify(execFile);

export interface EngineUpdateJobData {
  engineId: string;
  targetVersion: string;
  downloadUrl: string;
  binaryPath: string;
}

type UpdateStatus = 'idle' | 'checking' | 'downloading' | 'installing' | 'complete' | 'failed';

interface EngineUpdateState {
  status: UpdateStatus;
  startedAt?: string;
  completedAt?: string;
  installedVersion?: string;
  error?: string;
}

type EngineUpdateStatusMap = Record<string, EngineUpdateState>;

async function getUpdateStatusMap(): Promise<EngineUpdateStatusMap> {
  try {
    const raw = await getSystemSetting('engine_update_status');
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

async function setEngineStatus(engineId: string, state: EngineUpdateState): Promise<void> {
  const map = await getUpdateStatusMap();
  map[engineId] = state;
  await setSystemSetting('engine_update_status', JSON.stringify(map));
}

async function updateTelemetryVersion(engineId: string, version: string): Promise<void> {
  try {
    const rawTelemetry = await getSystemSetting('runner_telemetry');
    if (rawTelemetry) {
      const telemetry = JSON.parse(rawTelemetry);
      telemetry.scannerVersions = telemetry.scannerVersions || {};
      telemetry.scannerVersions[engineId] = version.startsWith('v') ? version : `v${version}`;
      telemetry.lastHeartbeat = new Date().toISOString();
      await setSystemSetting('runner_telemetry', JSON.stringify(telemetry));
    }
  } catch (err) {
    console.warn('[EngineUpdate] Failed to immediately update runner_telemetry:', err);
  }
}

function downloadFile(url: string, destPath: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const protocol = url.startsWith('https') ? https : http;
    const file = fs.createWriteStream(destPath);

    const request = protocol.get(url, (response) => {
      // Follow redirects (GitHub releases redirect to S3 / AWS CDN)
      if (response.statusCode === 301 || response.statusCode === 302 || response.statusCode === 307) {
        file.close();
        try { fs.unlinkSync(destPath); } catch {}
        downloadFile(response.headers.location!, destPath).then(resolve).catch(reject);
        return;
      }
      if (response.statusCode !== 200) {
        file.close();
        try { fs.unlinkSync(destPath); } catch {}
        reject(new Error(`Download failed with HTTP ${response.statusCode} from ${url}`));
        return;
      }
      response.pipe(file);
      file.on('finish', () => {
        file.close();
        resolve();
      });
    });

    request.on('error', (err) => {
      file.close();
      try { fs.unlinkSync(destPath); } catch {}
      reject(err);
    });

    file.on('error', (err) => {
      file.close();
      try { fs.unlinkSync(destPath); } catch {}
      reject(err);
    });
  });
}

async function verifyBinary(binaryPath: string, versionFlag: string): Promise<string | null> {
  try {
    const { stdout, stderr } = await execFileAsync(binaryPath, [versionFlag], { timeout: 20000 });
    const output = (stdout + stderr).trim();
    const match = output.match(/(\d+\.\d+\.\d+)/);
    return match ? match[1] : output.split('\n')[0].trim() || 'unknown';
  } catch {
    return null;
  }
}

const VERSION_FLAGS: Record<string, string> = {
  gitleaks: 'version',
  trivy:    '--version',
  opengrep: '--version',
  checkov:  '--version',
  nuclei:   '-version',
  katana:   '-version',
};

/** Recursively find an executable file with a given name in a directory */
function findBinaryInDir(dir: string, binaryName: string): string | null {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isFile() && entry.name === binaryName) {
      return fullPath;
    }
    if (entry.isDirectory()) {
      const nested = findBinaryInDir(fullPath, binaryName);
      if (nested) return nested;
    }
  }
  return null;
}

export async function handleEngineUpdateJob(data: EngineUpdateJobData): Promise<void> {
  const { engineId, targetVersion, downloadUrl, binaryPath } = data;
  const startedAt = new Date().toISOString();

  console.log(`[EngineUpdate] Starting update for ${engineId} -> ${targetVersion}`);

  const tmpBase = '/tmp/aegisops/updates';
  const tmpDir = path.join(tmpBase, `${engineId}-${Date.now()}`);
  const backupPath = `${binaryPath}.bak`;

  try {
    fs.mkdirSync(tmpDir, { recursive: true });
    const versionFlag = VERSION_FLAGS[engineId] ?? '--version';

    // Special case for Checkov (Python pip package)
    if (engineId === 'checkov') {
      await setEngineStatus(engineId, { status: 'downloading', startedAt });
      console.log(`[EngineUpdate] Upgrading Checkov via pip to ${targetVersion}...`);
      await setEngineStatus(engineId, { status: 'installing', startedAt });
      const cleanVer = targetVersion.replace(/^v/, '');
      await execFileAsync('pip', [
        'install',
        '--no-cache-dir',
        '--break-system-packages',
        `checkov==${cleanVer}`,
      ], { timeout: 300000 });

      // Verify
      const verifiedVersion = await verifyBinary(binaryPath, versionFlag);
      if (!verifiedVersion) {
        throw new Error('Checkov post-upgrade verification failed');
      }

      const completedAt = new Date().toISOString();
      await setEngineStatus(engineId, {
        status: 'complete',
        startedAt,
        completedAt,
        installedVersion: `v${verifiedVersion}`,
      });
      await updateTelemetryVersion(engineId, verifiedVersion);
      console.log(`[EngineUpdate] Successfully upgraded checkov to v${verifiedVersion}`);
      return;
    }

    // Binary download and install
    // 1. Downloading
    await setEngineStatus(engineId, { status: 'downloading', startedAt });
    console.log(`[EngineUpdate] Downloading ${engineId} from ${downloadUrl}`);

    const urlFilename = path.basename(new URL(downloadUrl).pathname);
    const downloadedFile = path.join(tmpDir, urlFilename);
    await downloadFile(downloadUrl, downloadedFile);
    console.log(`[EngineUpdate] Download complete: ${downloadedFile}`);

    // 2. Extract if archive or use directly
    let readyBinaryPath = downloadedFile;

    if (urlFilename.endsWith('.tar.gz') || urlFilename.endsWith('.tgz')) {
      const extractDir = path.join(tmpDir, 'extracted');
      fs.mkdirSync(extractDir, { recursive: true });
      await execFileAsync('tar', ['-xzf', downloadedFile, '-C', extractDir]);
      const found = findBinaryInDir(extractDir, engineId);
      if (!found) {
        throw new Error(`Binary "${engineId}" not found in extracted tarball`);
      }
      readyBinaryPath = found;
    } else if (urlFilename.endsWith('.zip')) {
      const extractDir = path.join(tmpDir, 'extracted');
      fs.mkdirSync(extractDir, { recursive: true });
      await execFileAsync('unzip', ['-o', downloadedFile, '-d', extractDir]);
      const found = findBinaryInDir(extractDir, engineId);
      if (!found) {
        throw new Error(`Binary "${engineId}" not found in extracted zip archive`);
      }
      readyBinaryPath = found;
    }

    // 3. Make executable & verify in temp location
    fs.chmodSync(readyBinaryPath, 0o755);
    const verifiedVersion = await verifyBinary(readyBinaryPath, versionFlag);
    if (!verifiedVersion) {
      throw new Error(`Downloaded binary for ${engineId} failed verification`);
    }
    console.log(`[EngineUpdate] Binary verified in sandbox: ${engineId} ${verifiedVersion}`);

    // 4. Installing (atomic swap)
    await setEngineStatus(engineId, { status: 'installing', startedAt });

    // Keep backup copy of current binary
    if (fs.existsSync(binaryPath)) {
      try { fs.copyFileSync(binaryPath, backupPath); } catch {}
    }

    // Atomic move
    fs.copyFileSync(readyBinaryPath, binaryPath);
    fs.chmodSync(binaryPath, 0o755);
    console.log(`[EngineUpdate] Binary installed to ${binaryPath}`);

    // 5. Final verification of installed binary
    const installedVersion = await verifyBinary(binaryPath, versionFlag);
    if (!installedVersion) {
      if (fs.existsSync(backupPath)) {
        fs.copyFileSync(backupPath, binaryPath);
      }
      throw new Error(`Installed binary for ${engineId} failed post-install verification. Rolled back.`);
    }

    // 6. Mark complete
    const completedAt = new Date().toISOString();
    await setEngineStatus(engineId, {
      status: 'complete',
      startedAt,
      completedAt,
      installedVersion: `v${installedVersion}`,
    });
    await updateTelemetryVersion(engineId, installedVersion);
    console.log(`[EngineUpdate] Successfully updated ${engineId} to v${installedVersion}`);

    // If Nuclei is updated, pre-cache & refresh vulnerability templates
    if (engineId === 'nuclei') {
      try {
        console.log('[EngineUpdate] Updating Nuclei vulnerability templates cache...');
        await execFileAsync(binaryPath, ['-update-templates'], { timeout: 120000 });
        console.log('[EngineUpdate] Nuclei vulnerability templates updated successfully.');
      } catch (tmplErr: any) {
        console.warn('[EngineUpdate] Warning: Nuclei template update encountered an issue:', tmplErr.message);
      }
    }

    // Clean up
    try { fs.unlinkSync(backupPath); } catch {}
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}

  } catch (err: any) {
    console.error(`[EngineUpdate] Failed to update ${engineId}:`, err.message);

    // Rollback if backup exists
    if (fs.existsSync(backupPath)) {
      try {
        fs.copyFileSync(backupPath, binaryPath);
        console.log(`[EngineUpdate] Rolled back ${engineId} from backup`);
      } catch (rollbackErr: any) {
        console.error(`[EngineUpdate] Rollback failed:`, rollbackErr.message);
      }
    }

    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}

    await setEngineStatus(engineId, {
      status: 'failed',
      startedAt,
      completedAt: new Date().toISOString(),
      error: err.message,
    });
  }
}
