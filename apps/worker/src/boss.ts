import PgBoss from 'pg-boss';
import * as dotenv from 'dotenv';
dotenv.config();

const connectionString =
  process.env.DATABASE_URL ||
  'postgresql://aegisops:aegisops_secret_dev_pass@localhost:5432/aegisops';

export const QUEUE_NAME = 'aegisops-scan-jobs';

export const boss = new PgBoss({
  connectionString,
  schema: 'pgboss',
  retentionHours: 72,
  archiveCompletedJobsEvery: '1 hour',
});
