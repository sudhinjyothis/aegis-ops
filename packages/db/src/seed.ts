import { pool, db } from './index';
import * as schema from './schema';

async function seed() {
  console.log('Seeding initial AegisOps demonstration project and findings...');

  // 1. Insert Sample Project
  const [project] = await db
    .insert(schema.projects)
    .values({
      name: 'aegis-defense/auth-service',
      repoUrl: 'https://github.com/aegis-defense/auth-service',
      defaultBranch: 'main',
      description: 'Zero-trust authentication and identity microservice',
    })
    .returning();

  console.log(`Created project: ${project.name} (${project.id})`);

  // 2. Insert Tool Integrations (Gitleaks enabled, others disabled by default)
  await db.insert(schema.projectIntegrations).values([
    {
      projectId: project.id,
      toolId: 'gitleaks',
      enabled: true, // Milestone 1 Active
      config: { redactSecrets: true, depth: 50 },
    },
    {
      projectId: project.id,
      toolId: 'trivy',
      enabled: false, // Milestone 2 Stub
      config: { scanType: 'fs', severity: ['HIGH', 'CRITICAL'] },
    },
    {
      projectId: project.id,
      toolId: 'opengrep',
      enabled: false, // Milestone 3 Stub
      config: { ruleset: 'p/default' },
    },
    {
      projectId: project.id,
      toolId: 'checkov',
      enabled: false, // Milestone 4 Stub
      config: { framework: 'terraform' },
    },
    {
      projectId: project.id,
      toolId: 'nuclei',
      enabled: false, // Milestone 5 Stub
      config: { targetUrl: 'https://staging.internal.net' },
    },
  ]);

  // 3. Insert Initial Scan Job
  const [scanJob] = await db
    .insert(schema.scanJobs)
    .values({
      projectId: project.id,
      toolId: 'gitleaks',
      status: 'completed',
      trigger: 'manual',
      commitSha: '9a8b7c6d5e4f3a2b1c0d',
      branch: 'main',
      startedAt: new Date(Date.now() - 120000),
      completedAt: new Date(Date.now() - 115000),
      durationMs: 5120,
      findingsCount: 2,
    })
    .returning();

  // 4. Insert Normalized Findings with SARIF Fingerprints
  await db.insert(schema.findings).values([
    {
      projectId: project.id,
      scanJobId: scanJob.id,
      toolId: 'gitleaks',
      ruleId: 'aws-access-token',
      ruleName: 'AWS Access Token',
      severity: 'CRITICAL',
      title: 'AWS Secret Access Key exposed in backend config',
      description: 'Discovered an AWS Access Key ID / Secret pair committed in plaintext.',
      filePath: 'config/aws-credentials.json',
      startLine: 14,
      endLine: 14,
      startColumn: 18,
      endColumn: 58,
      snippet: '  "aws_secret_access_key": "AKIAIOSFODNN7EXAMPLE..."',
      fingerprint: 'gitleaks:aws-access-token:config/aws-credentials.json:14:sha256-7fa9b1',
      status: 'OPEN',
      rawSarif: {
        ruleId: 'aws-access-token',
        level: 'error',
        message: { text: 'Discovered potential AWS Access Key' },
      },
    },
    {
      projectId: project.id,
      scanJobId: scanJob.id,
      toolId: 'gitleaks',
      ruleId: 'slack-webhook-url',
      ruleName: 'Slack Webhook URL',
      severity: 'HIGH',
      title: 'Slack Webhook URL exposed in notification handler',
      description: 'Discovered an incoming Slack Webhook token URL in source file.',
      filePath: 'src/alerts/slack.ts',
      startLine: 32,
      endLine: 32,
      startColumn: 12,
      endColumn: 76,
      snippet: 'const HOOK = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX";',
      fingerprint: 'gitleaks:slack-webhook-url:src/alerts/slack.ts:32:sha256-4ec7d2',
      status: 'OPEN',
      rawSarif: {
        ruleId: 'slack-webhook-url',
        level: 'warning',
        message: { text: 'Slack Webhook URL found' },
      },
    },
  ]);

  console.log('Seeding completed successfully.');
  await pool.end();
}

seed().catch((err) => {
  console.error('Seeding error:', err);
  process.exit(1);
});
