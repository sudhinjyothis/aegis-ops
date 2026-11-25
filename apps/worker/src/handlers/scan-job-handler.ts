import { execFile } from 'child_process';
import { promisify } from 'util';
import * as fs from 'fs/promises';
import * as path from 'path';
import { db, schema, upsertScanFindings, upsertSbomComponents, getSystemSetting } from '@aegisops/db';
import { VulnerabilityEnricher } from '../jobs/enrichment';
import { eq, and } from 'drizzle-orm';
import { ScannerRegistry, LicenseEnricher } from '@aegisops/scanner-engine';
import type { ToolId } from '@aegisops/scanner-engine';

const execFileAsync = promisify(execFile);

export interface ScanJobPayload {
  scanJobId: string;
  projectId: string;
  toolId: ToolId;
  repoUrl: string;
  commitSha?: string;
  branch?: string;
}

export async function handleScanJob(payload: ScanJobPayload): Promise<void> {
  const { scanJobId, projectId, toolId, repoUrl, commitSha, branch } = payload;
  console.log(`[Worker] Starting scan job ${scanJobId} for project ${projectId} with tool ${toolId}`);

  const workDir = process.env.SCANNER_WORK_DIR || '/tmp/aegisops-scans';
  const targetDir = path.join(workDir, `job-${scanJobId}`);
  const startTime = Date.now();

  try {
    // 1. Verify project tool integration is enabled
    const integration = await db.query.projectIntegrations.findFirst({
      where: and(
        eq(schema.projectIntegrations.projectId, projectId),
        eq(schema.projectIntegrations.toolId, toolId)
      ),
    });

    if (integration && !integration.enabled) {
      console.warn(`[Worker] Tool ${toolId} is explicitly DISABLED for project ${projectId}. Cancelling job.`);
      await db
        .update(schema.scanJobs)
        .set({
          status: 'cancelled',
          errorMessage: `Scanner ${toolId} is disabled in project integration settings.`,
          updatedAt: new Date(),
        })
        .where(eq(schema.scanJobs.id, scanJobId));
      return;
    }

    // 2. Mark job as running
    await db
      .update(schema.scanJobs)
      .set({
        status: 'running',
        startedAt: new Date(),
        updatedAt: new Date(),
      })
      .where(eq(schema.scanJobs.id, scanJobId));

    // 3. Prepare clean checkout directory
    await fs.mkdir(targetDir, { recursive: true });

    let cloneUrl = repoUrl;
    try {
      const githubToken =
        (await getSystemSetting('github_token')) ||
        process.env.GITHUB_TOKEN ||
        process.env.GITHUB_PAT ||
        '';

      if (githubToken && repoUrl.includes('github.com') && !repoUrl.includes('@')) {
        cloneUrl = repoUrl.replace('https://github.com/', `https://x-access-token:${githubToken}@github.com/`);
      }
    } catch {
      // Ignore if DB not ready
    }

    const safeLoggedUrl = cloneUrl.replace(/x-access-token:[^@]+@/, 'x-access-token:***@');
    console.log(`[Worker] Cloning repository ${safeLoggedUrl} into ${targetDir}...`);
    // Shallow clone to optimize bandwidth and speed
    const cloneArgs = ['clone', '--depth', '1'];
    if (branch) {
      cloneArgs.push('--branch', branch);
    }
    cloneArgs.push(cloneUrl, targetDir);

    await execFileAsync('git', cloneArgs, { timeout: 120000 });

    // 3b. Pre-scan Dependency Manifest Normalization:
    // Trivy's SCA engine requires a lockfile (package-lock.json / yarn.lock / pnpm-lock.yaml)
    // to resolve exact dependency trees. If package.json exists without a lockfile,
    // generate package-lock.json in root and immediate submodules.
    if (toolId === 'trivy') {
      try {
        const checkAndGenerateLockfile = async (dir: string) => {
          const pkgJsonPath = path.join(dir, 'package.json');
          const hasPkg = await fs.stat(pkgJsonPath).then(() => true).catch(() => false);
          if (!hasPkg) return;

          const hasLock = await Promise.all([
            fs.stat(path.join(dir, 'package-lock.json')).then(() => true).catch(() => false),
            fs.stat(path.join(dir, 'yarn.lock')).then(() => true).catch(() => false),
            fs.stat(path.join(dir, 'pnpm-lock.yaml')).then(() => true).catch(() => false),
          ]).then((res) => res.some(Boolean));

          if (!hasLock) {
            const relPath = path.relative(targetDir, dir) || 'root';
            console.log(`[Worker] Detected package.json in ${relPath} without a lockfile. Generating package-lock.json for Trivy SCA...`);
            await execFileAsync(
              'npm',
              ['install', '--package-lock-only', '--legacy-peer-deps', '--ignore-scripts'],
              { cwd: dir, timeout: 180000 }
            );
            console.log(`[Worker] Generated package-lock.json successfully in ${relPath}.`);
          }
        };

        await checkAndGenerateLockfile(targetDir);

        const entries = await fs.readdir(targetDir, { withFileTypes: true }).catch(() => []);
        for (const entry of entries) {
          if (entry.isDirectory() && !entry.name.startsWith('.') && entry.name !== 'node_modules') {
            await checkAndGenerateLockfile(path.join(targetDir, entry.name));
          }
        }
      } catch (lockErr) {
        console.warn('[Worker] Pre-scan lockfile generation warning:', lockErr);
      }
    }

    // 3c. Pre-scan Container Image Resolution & Docker Build:
    // If scanning container images:
    // - If an image repository is specified (or source === 'registry'), skip local build and scan registry image directly.
    // - Else, check if the repository contains a container build file (Dockerfile), build it locally via Docker, and scan it.
    let localBuiltImageTag: string | null = null;
    let targetImageTag: string = '';

    if (toolId === 'container') {
      const containerConfig = ((integration?.config || {}) as Record<string, any>);
      const imageRepo = (containerConfig.imageRepo || containerConfig.imageTag || '').trim();
      const dockerfilePath = containerConfig.dockerfilePath || 'Dockerfile';
      const buildContext = containerConfig.buildContext || '.';
      const isRegistryExplicit = containerConfig.source === 'registry';

      if (imageRepo && (isRegistryExplicit || containerConfig.skipBuildIfRepoSet !== false)) {
        console.log(`[Worker] Container image repository specified: "${imageRepo}". Skipping local Docker build and scanning registry image directly...`);
        targetImageTag = imageRepo;
      } else {
        const fullDockerfilePath = path.join(targetDir, dockerfilePath);
        const hasDockerfile = await fs.stat(fullDockerfilePath).then(() => true).catch(() => false);

        if (hasDockerfile) {
          const generatedTag = `aegisops-scan-${scanJobId}:latest`;
          console.log(`[Worker] Detected container build file at "${dockerfilePath}". Building image "${generatedTag}"...`);
          const contextPath = path.join(targetDir, buildContext);
          await execFileAsync('docker', ['build', '-t', generatedTag, '-f', fullDockerfilePath, contextPath], {
            timeout: 300000,
          });
          console.log(`[Worker] Local Docker build completed successfully: ${generatedTag}`);
          targetImageTag = generatedTag;
          localBuiltImageTag = generatedTag;
        } else if (imageRepo) {
          console.log(`[Worker] No Dockerfile found at "${dockerfilePath}", falling back to registry image: "${imageRepo}"...`);
          targetImageTag = imageRepo;
        } else {
          throw new Error(
            `Container Image Scanning failed: No container build file found at "${dockerfilePath}", and no container image repository is configured in Repository Settings.`
          );
        }
      }
    }

    // 4. Resolve scanner plugin from registry
    const plugin = ScannerRegistry.get(toolId);
    if (!plugin) {
      throw new Error(`Unsupported security scanner tool: ${toolId}`);
    }

    // 5. Execute scanner plugin
    console.log(`[Worker] Executing scanner plugin: ${plugin.name}...`);
    const dastTargetUrl = toolId === 'nuclei' ? (integration?.config as any)?.targetUrl : undefined;
    if (toolId === 'nuclei' && !dastTargetUrl) {
      throw new Error(
        'DAST (Nuclei) scan failed: No Target Staging/Production URL is configured in Repository Settings.'
      );
    }

    const executionResult = await plugin.execute({
      projectId,
      scanJobId,
      repoDir: targetDir,
      targetUrl: dastTargetUrl,
      config: {
        ...(integration?.config || {}),
        targetImageTag,
      },
      timeoutMs: toolId === 'nuclei' ? 900000 : 300000,
    });

    if (!executionResult.success) {
      throw new Error(executionResult.error || 'Scanner execution failed with non-zero exit code.');
    }

    console.log(
      `[Worker] Scan completed in ${executionResult.durationMs}ms. Found ${executionResult.findings.length} findings.`
    );

    // 6. Deduplicate & upsert normalized findings into PostgreSQL
    await upsertScanFindings(
      projectId,
      scanJobId,
      executionResult.findings.map((f) => ({
        toolId: f.toolId,
        ruleId: f.ruleId,
        ruleName: f.ruleName,
        severity: f.severity,
        title: f.title,
        description: f.description,
        filePath: f.filePath,
        startLine: f.startLine,
        endLine: f.endLine,
        startColumn: f.startColumn,
        endColumn: f.endColumn,
        snippet: f.snippet,
        fingerprint: f.fingerprint,
        status: f.status,
        rawSarif: f.rawSarif,
        cveId: f.cveId,
        cvssScore: f.cvssScore ? String(f.cvssScore) : null,
        cvssVector: f.cvssVector,
        epssScore: f.epssScore ? String(f.epssScore) : null,
        epssPercentile: f.epssPercentile ? String(f.epssPercentile) : null,
        enrichedAt: f.enrichedAt,
      }))
    );

    // 6b. Automatically trigger threat intelligence enrichment for CVE findings
    try {
      await VulnerabilityEnricher.backfillFindings();
    } catch (enrichErr) {
      console.warn('[Worker] Post-scan vulnerability enrichment warning:', enrichErr);
    }

    // 6c. If Trivy and generateSbom is explicitly enabled, perform CycloneDX 1.5 SBOM scan
    const isSbomEnabled = Boolean((integration?.config as any)?.generateSbom);
    if (toolId === 'trivy') {
      if (isSbomEnabled) {
        console.log(`[Worker] CycloneDX SBOM generation is ENABLED for project ${projectId}. Running Trivy CycloneDX scan...`);
        const sbomOutputPath = path.join(workDir, `sbom-${scanJobId}.cdx.json`);
        try {
          const trivyBin = process.env.TRIVY_BINARY_PATH || '/usr/local/bin/trivy';
          await execFileAsync(
            trivyBin,
            ['fs', '--format', 'cyclonedx', '--include-dev-deps', '--output', sbomOutputPath, targetDir],
            { timeout: 300000, maxBuffer: 50 * 1024 * 1024 }
          );

          const sbomRaw = await fs.readFile(sbomOutputPath, 'utf-8');
          const cdx = JSON.parse(sbomRaw);
          const rawComponents = Array.isArray(cdx.components) ? cdx.components : [];

          // 1. Resolve directly declared package names from primary manifests (root and submodules)
          const directNames = new Set<string>();
          const parsePackageJsonDeps = async (filePath: string) => {
            try {
              const content = await fs.readFile(filePath, 'utf-8');
              const pkg = JSON.parse(content);
              if (pkg.dependencies && typeof pkg.dependencies === 'object') {
                Object.keys(pkg.dependencies).forEach((k) => directNames.add(k.toLowerCase()));
              }
              if (pkg.devDependencies && typeof pkg.devDependencies === 'object') {
                Object.keys(pkg.devDependencies).forEach((k) => directNames.add(k.toLowerCase()));
              }
            } catch {
              // Ignore invalid or missing file
            }
          };

          await parsePackageJsonDeps(path.join(targetDir, 'package.json'));

          try {
            const subEntries = await fs.readdir(targetDir, { withFileTypes: true }).catch(() => []);
            for (const sub of subEntries) {
              if (sub.isDirectory() && !sub.name.startsWith('.') && sub.name !== 'node_modules') {
                await parsePackageJsonDeps(path.join(targetDir, sub.name, 'package.json'));
              }
            }
          } catch {
            // Ignore
          }

          // Python requirements.txt, Pipfile, pyproject.toml
          try {
            const reqsPath = path.join(targetDir, 'requirements.txt');
            const reqsContent = await fs.readFile(reqsPath, 'utf-8');
            reqsContent.split('\n').forEach((line) => {
              const clean = line.trim().split(/[=><~;]/)[0]?.trim().toLowerCase();
              if (clean && !clean.startsWith('#')) directNames.add(clean);
            });
          } catch {
            // Not a Python requirements.txt project
          }

          try {
            const pipfilePath = path.join(targetDir, 'Pipfile');
            const pipfileContent = await fs.readFile(pipfilePath, 'utf-8');
            let inPackages = false;
            pipfileContent.split('\n').forEach((line) => {
              const trimmed = line.trim();
              if (trimmed.startsWith('[')) {
                inPackages = trimmed === '[packages]' || trimmed === '[dev-packages]';
              } else if (inPackages && trimmed && !trimmed.startsWith('#')) {
                const pkg = trimmed.split('=')[0]?.trim().toLowerCase();
                if (pkg) directNames.add(pkg);
              }
            });
          } catch {
            // Not a Pipfile project
          }

          // Go go.mod
          try {
            const goModPath = path.join(targetDir, 'go.mod');
            const goModContent = await fs.readFile(goModPath, 'utf-8');
            goModContent.split('\n').forEach((line) => {
              const trimmed = line.trim();
              if (trimmed && !trimmed.startsWith('//') && !trimmed.includes('// indirect')) {
                const parts = trimmed.split(/\s+/);
                const mod = parts[0] === 'require' ? parts[1] : parts[0];
                if (mod && mod.includes('/')) directNames.add(mod.toLowerCase());
              }
            });
          } catch {
            // Not a Go project
          }

          // Java Maven pom.xml
          try {
            const pomPath = path.join(targetDir, 'pom.xml');
            const pomContent = await fs.readFile(pomPath, 'utf-8');
            const artifactMatches = pomContent.matchAll(/<artifactId>([^<]+)<\/artifactId>/g);
            for (const match of artifactMatches) {
              if (match[1]) directNames.add(match[1].trim().toLowerCase());
            }
          } catch {
            // Not a Maven project
          }

          // Rust Cargo.toml
          try {
            const cargoPath = path.join(targetDir, 'Cargo.toml');
            const cargoContent = await fs.readFile(cargoPath, 'utf-8');
            let inDeps = false;
            cargoContent.split('\n').forEach((line) => {
              const trimmed = line.trim();
              if (trimmed.startsWith('[')) {
                inDeps = trimmed.startsWith('[dependencies') || trimmed.startsWith('[dev-dependencies');
              } else if (inDeps && trimmed && !trimmed.startsWith('#')) {
                const pkg = trimmed.split('=')[0]?.trim().toLowerCase();
                if (pkg) directNames.add(pkg);
              }
            });
          } catch {
            // Not a Cargo project
          }

          // PHP composer.json
          try {
            const composerPath = path.join(targetDir, 'composer.json');
            const composerContent = await fs.readFile(composerPath, 'utf-8');
            const compJson = JSON.parse(composerContent);
            if (compJson.require && typeof compJson.require === 'object') {
              Object.keys(compJson.require).forEach((k) => directNames.add(k.toLowerCase()));
            }
            if (compJson['require-dev'] && typeof compJson['require-dev'] === 'object') {
              Object.keys(compJson['require-dev']).forEach((k) => directNames.add(k.toLowerCase()));
            }
          } catch {
            // Not a Composer project
          }

          // 2. Collect direct dependency bom-refs from CycloneDX dependency tree
          const directRefs = new Set<string>();
          if (Array.isArray(cdx.dependencies)) {
            const rootBomRef = cdx.metadata?.component?.['bom-ref'];
            if (rootBomRef) {
              const rootNode = cdx.dependencies.find((d: any) => d.ref === rootBomRef);
              if (rootNode && Array.isArray(rootNode.dependsOn)) {
                rootNode.dependsOn.forEach((ref: string) => directRefs.add(ref));
              }
            } else if (cdx.dependencies.length > 0 && Array.isArray(cdx.dependencies[0]?.dependsOn)) {
              cdx.dependencies[0].dependsOn.forEach((ref: string) => directRefs.add(ref));
            }
          }

          const parsedComponents = rawComponents
            .filter((comp: any) => {
              const nameLower = (comp.name || '').toLowerCase();
              // Discard lockfiles and manifest filenames falsely ingested as components
              return !/package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|go\.sum|cargo\.lock|composer\.lock|pipfile\.lock|poetry\.lock|gemfile\.lock|packages\.lock\.json/i.test(nameLower);
            })
            .map((comp: any) => {
              const purl = comp.purl || comp['bom-ref'] || `pkg:generic/${comp.name}@${comp.version || '0.0.0'}`;

              let ecosystem = 'npm';
              const purlLower = purl.toLowerCase();
              if (purlLower.startsWith('pkg:npm/')) ecosystem = 'npm';
              else if (purlLower.startsWith('pkg:pypi/')) ecosystem = 'pypi';
              else if (purlLower.startsWith('pkg:golang/') || purlLower.startsWith('pkg:go/')) ecosystem = 'go';
              else if (purlLower.startsWith('pkg:maven/')) ecosystem = 'mvn';
              else if (purlLower.startsWith('pkg:cargo/')) ecosystem = 'cargo';
              else if (purlLower.startsWith('pkg:deb/')) ecosystem = 'deb';
              else if (purlLower.startsWith('pkg:composer/')) ecosystem = 'composer';
              else if (purlLower.startsWith('pkg:nuget/')) ecosystem = 'nuget';

              let compType = 'Library';
              if (comp.type === 'framework') compType = 'Framework';
              else if (comp.type === 'operating-system') compType = 'Container Base';

              let license = 'Unknown';
              if (Array.isArray(comp.licenses) && comp.licenses.length > 0) {
                license = comp.licenses
                  .map((l: any) => l.license?.id || l.license?.name || l.expression)
                  .filter(Boolean)
                  .join(' OR ') || 'Unknown';
              }

              let licenseRisk: 'permissive' | 'copyleft' | 'unknown' = 'unknown';
              if (license !== 'Unknown') {
                const licLower = license.toLowerCase();
                if (/gpl|agpl|lgpl|mpl|epl|cddl|sspl/i.test(licLower)) {
                  licenseRisk = 'copyleft';
                } else if (/mit|apache|bsd|isc|unlicense|cc0|python|zlib|artistic/i.test(licLower)) {
                  licenseRisk = 'permissive';
                }
              }

              const bomRef = comp['bom-ref'] || comp.purl || '';
              const compNameLower = (comp.name || '').toLowerCase();
              const isDirect =
                directNames.has(compNameLower) ||
                directRefs.has(bomRef) ||
                directRefs.has(comp.name);

              return {
                name: comp.name || 'unnamed-component',
                version: comp.version || '0.0.0',
                ecosystem,
                purl,
                type: compType,
                dependencyPath: isDirect
                  ? 'Direct Dependency (Declared in manifest)'
                  : 'Transitive Dependency (Resolved in lockfile)',
                isDirect,
                license,
                licenseRisk,
                rawComponent: comp,
              };
            });

          console.log(`[Worker] Resolving licenses & compliance risks for ${parsedComponents.length} CycloneDX components...`);
          try {
            await LicenseEnricher.enrichComponents(parsedComponents);
          } catch (licErr) {
            console.warn('[Worker] License enrichment non-blocking warning:', licErr);
          }

          console.log(`[Worker] Persisting ${parsedComponents.length} CycloneDX components to database...`);
          await upsertSbomComponents(projectId, scanJobId, parsedComponents);
          console.log(`[Worker] CycloneDX 1.5 SBOM indexed successfully with ${parsedComponents.length} components.`);
        } catch (sbomErr: any) {
          console.warn('[Worker] Trivy CycloneDX SBOM generation error:', sbomErr?.message || sbomErr);
        } finally {
          await fs.rm(sbomOutputPath, { force: true }).catch(() => {});
        }
      } else {
        console.log(`[Worker] CycloneDX SBOM generation is disabled for project ${projectId}. Skipping SBOM scan.`);
      }
    }

    // 7. Update scan job status to completed
    await db
      .update(schema.scanJobs)
      .set({
        status: 'completed',
        completedAt: new Date(),
        durationMs: Date.now() - startTime,
        findingsCount: executionResult.findings.length,
        rawReport: executionResult.rawSarifReport as Record<string, unknown>,
        updatedAt: new Date(),
      })
      .where(eq(schema.scanJobs.id, scanJobId));

    console.log(`[Worker] Scan job ${scanJobId} finished successfully.`);
  } catch (error: any) {
    const scrubbedError = (error?.message || 'Unknown scan worker error').replace(
      /x-access-token:[^@]+@/g,
      'x-access-token:***@'
    );
    console.error(`[Worker] Scan job ${scanJobId} failed:`, scrubbedError);
    await db
      .update(schema.scanJobs)
      .set({
        status: 'failed',
        completedAt: new Date(),
        durationMs: Date.now() - startTime,
        errorMessage: scrubbedError,
        updatedAt: new Date(),
      })
      .where(eq(schema.scanJobs.id, scanJobId));
  } finally {
    // 8. Clean up locally built temporary scan image
    if (localBuiltImageTag) {
      try {
        await execFileAsync('docker', ['rmi', '-f', localBuiltImageTag]);
      } catch {
        // non-blocking cleanup
      }
    }

    // 9. Always clean up cloned repository directory
    try {
      await fs.rm(targetDir, { recursive: true, force: true });
    } catch (cleanupErr) {
      console.error(`[Worker] Failed to cleanup temp directory ${targetDir}:`, cleanupErr);
    }
  }
}
