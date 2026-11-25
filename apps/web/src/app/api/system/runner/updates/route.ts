import { NextResponse } from 'next/server';
import { getSystemSetting, setSystemSetting } from '@aegisops/db';

export const dynamic = 'force-dynamic';

interface GitHubRelease {
  tag_name: string;
  assets: Array<{ name: string; browser_download_url: string }>;
}

interface EngineUpdateInfo {
  key: string;
  name: string;
  installedVersion: string | null;
  latestVersion: string | null;
  updateAvailable: boolean;
  updateStatus: 'idle' | 'checking' | 'downloading' | 'installing' | 'complete' | 'failed';
  updateError?: string;
  downloadUrl?: string;
}

const ENGINES = [
  { key: 'gitleaks',  name: 'Gitleaks',  binaryPath: '/usr/local/bin/gitleaks',  githubRepo: 'gitleaks/gitleaks',           assetPattern: /gitleaks_.*_linux_x64\.tar\.gz$/ },
  { key: 'trivy',     name: 'Trivy',     binaryPath: '/usr/local/bin/trivy',     githubRepo: 'aquasecurity/trivy',          assetPattern: /trivy_.*_Linux-64bit\.tar\.gz$/ },
  { key: 'opengrep',  name: 'Opengrep',  binaryPath: '/usr/local/bin/opengrep',  githubRepo: 'opengrep/opengrep',           assetPattern: /opengrep_linux_x86$/ },
  { key: 'checkov',   name: 'Checkov',   binaryPath: '/usr/local/bin/checkov',   githubRepo: 'bridgecrewio/checkov',        assetPattern: null },
  { key: 'nuclei',    name: 'Nuclei',    binaryPath: '/usr/local/bin/nuclei',    githubRepo: 'projectdiscovery/nuclei',     assetPattern: /nuclei_.*_linux_amd64\.zip$/ },
  { key: 'katana',    name: 'Katana',    binaryPath: '/usr/local/bin/katana',    githubRepo: 'projectdiscovery/katana',     assetPattern: /katana_.*_linux_amd64\.zip$/ },
] as const;

const GITHUB_CACHE_KEY = 'github_release_cache';
const CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes

interface CacheEntry {
  fetchedAt: string;
  releases: Record<string, { tagName: string; downloadUrl?: string }>;
}

async function fetchLatestReleases(): Promise<CacheEntry['releases']> {
  const results: CacheEntry['releases'] = {};

  await Promise.allSettled(
    ENGINES.map(async (engine) => {
      try {
        const url = `https://api.github.com/repos/${engine.githubRepo}/releases/latest`;
        const res = await fetch(url, {
          headers: {
            'Accept': 'application/vnd.github+json',
            'User-Agent': 'AegisOps-Scanner/1.0',
          },
          signal: AbortSignal.timeout(10000),
        });

        if (!res.ok) return;

        const release: GitHubRelease = await res.json();
        const tagName = release.tag_name?.replace(/^v/, '') ?? null;

        let downloadUrl: string | undefined;
        if (engine.assetPattern && release.assets) {
          const asset = release.assets.find((a) => engine.assetPattern!.test(a.name));
          downloadUrl = asset?.browser_download_url;
        }

        if (tagName) {
          results[engine.key] = { tagName, downloadUrl };
        }
      } catch {
        // Rate limited or network error — skip this engine
      }
    })
  );

  return results;
}

function extractVersion(versionStr: string | null | undefined): string | null {
  if (!versionStr) return null;
  const match = versionStr.match(/(\d+\.\d+\.\d+)/);
  return match ? match[1] : null;
}

function isNewer(installed: string, latest: string): boolean {
  const toNum = (v: string) => v.split('.').map(Number);
  const [ia, ib, ic] = toNum(installed);
  const [la, lb, lc] = toNum(latest);
  if (la !== ia) return la > ia;
  if (lb !== ib) return lb > ib;
  return lc > ic;
}

export async function GET() {
  try {
    // Load runner telemetry for installed versions
    const rawTelemetry = await getSystemSetting('runner_telemetry');
    const telemetry = rawTelemetry ? JSON.parse(rawTelemetry) : {};
    const scannerVersions: Record<string, string | null> = telemetry.scannerVersions ?? {};

    // Load update status map
    const rawUpdateStatus = await getSystemSetting('engine_update_status');
    const updateStatusMap: Record<string, { status: string; error?: string; installedVersion?: string }> =
      rawUpdateStatus ? JSON.parse(rawUpdateStatus) : {};

    // Try cache first
    let releases: CacheEntry['releases'] = {};
    let cacheAgeSeconds = 0;
    let rateLimited = false;

    const rawCache = await getSystemSetting(GITHUB_CACHE_KEY);
    if (rawCache) {
      const cache: CacheEntry = JSON.parse(rawCache);
      const cacheAge = Date.now() - new Date(cache.fetchedAt).getTime();
      cacheAgeSeconds = Math.round(cacheAge / 1000);
      if (cacheAge < CACHE_TTL_MS) {
        releases = cache.releases;
      }
    }

    // Refresh cache if stale
    if (Object.keys(releases).length === 0) {
      try {
        releases = await fetchLatestReleases();
        const newCache: CacheEntry = { fetchedAt: new Date().toISOString(), releases };
        await setSystemSetting(GITHUB_CACHE_KEY, JSON.stringify(newCache));
        cacheAgeSeconds = 0;
      } catch {
        rateLimited = true;
      }
    }

    // Calculate heartbeat age for isOnline
    const lastHeartbeatTime = telemetry.lastHeartbeat
      ? new Date(telemetry.lastHeartbeat).getTime()
      : 0;
    const heartbeatAge = Math.round((Date.now() - lastHeartbeatTime) / 1000);
    const runnerOnline = telemetry.status === 'online' && heartbeatAge <= 45;

    // Build per-engine update info
    const engines: EngineUpdateInfo[] = ENGINES.map((engine) => {
      const engineStatus = updateStatusMap[engine.key];
      const updateStatus = (engineStatus?.status as EngineUpdateInfo['updateStatus']) ?? 'idle';

      const rawInstalled =
        engineStatus?.status === 'complete' && engineStatus.installedVersion
          ? engineStatus.installedVersion
          : scannerVersions[engine.key];

      const installedVersion = rawInstalled ? (rawInstalled.startsWith('v') ? rawInstalled : `v${rawInstalled}`) : null;
      const latestTag = releases[engine.key]?.tagName ?? null;
      const latestVersion = latestTag ? `v${latestTag}` : null;
      const downloadUrl = engine.key === 'checkov' ? 'pip' : releases[engine.key]?.downloadUrl;

      const installedNum = installedVersion ? extractVersion(installedVersion) : null;
      const latestNum = latestVersion ? extractVersion(latestVersion) : null;
      const updateAvailable =
        !!installedNum && !!latestNum && isNewer(installedNum, latestNum) && updateStatus !== 'complete';

      return {
        key: engine.key,
        name: engine.name,
        installedVersion,
        latestVersion,
        updateAvailable,
        updateStatus,
        updateError: engineStatus?.error,
        downloadUrl: updateAvailable ? downloadUrl : undefined,
      };
    });

    return NextResponse.json({
      engines,
      runnerOnline,
      checkedAt: new Date().toISOString(),
      cacheAgeSeconds,
      rateLimited,
    });
  } catch (err: any) {
    return NextResponse.json(
      { error: err.message, engines: [] },
      { status: 500 }
    );
  }
}

