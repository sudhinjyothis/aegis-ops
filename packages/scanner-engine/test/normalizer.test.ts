import { SarifNormalizer } from '../src/normalizer/sarif-normalizer';

// Realistic Gitleaks SARIF v2.1.0 output payload
const mockGitleaksSarif = {
  version: '2.1.0',
  $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
  runs: [
    {
      tool: {
        driver: {
          name: 'gitleaks',
          version: '8.18.2',
          rules: [
            {
              id: 'aws-access-token',
              name: 'AWS Access Token',
              shortDescription: { text: 'Identified AWS Access Token' },
              fullDescription: { text: 'AWS Access Token detected in source file.' },
              defaultConfiguration: { level: 'error' },
              properties: { tags: ['security', 'critical', 'secret'] },
            },
          ],
        },
      },
      results: [
        {
          ruleId: 'aws-access-token',
          ruleIndex: 0,
          level: 'error',
          message: { text: 'AWS Access Token identified' },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: 'server/config.ts' },
                region: {
                  startLine: 12,
                  endLine: 12,
                  startColumn: 15,
                  endColumn: 55,
                  snippet: { text: 'const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";' },
                },
              },
            },
          ],
          partialFingerprints: {
            'commitSha/secretHash': 'abc123def456-secret-hash',
          },
        },
      ],
    },
  ],
};

function runTest() {
  console.log('Testing SARIF Normalizer with Gitleaks sample...');
  const findings = SarifNormalizer.normalize('gitleaks', mockGitleaksSarif);

  if (findings.length !== 1) {
    throw new Error(`Expected 1 finding, got ${findings.length}`);
  }

  const finding = findings[0];
  console.log('Normalized Finding:', finding);

  if (finding.ruleId !== 'aws-access-token') throw new Error('Rule ID mismatch');
  if (finding.severity !== 'CRITICAL') throw new Error(`Expected CRITICAL severity, got ${finding.severity}`);
  if (finding.filePath !== 'server/config.ts') throw new Error('File path mismatch');
  if (finding.startLine !== 12) throw new Error('Start line mismatch');
  if (!finding.fingerprint.includes('commitSha/secretHash=abc123def456-secret-hash')) {
    throw new Error('SARIF partialFingerprint was not preserved in deduplication fingerprint');
  }

  console.log('SARIF Normalizer test passed successfully!');
}

runTest();
