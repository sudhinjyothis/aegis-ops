import type { Config } from 'drizzle-kit';
import * as dotenv from 'dotenv';
dotenv.config({ path: '../../.env' });

export default {
  schema: './src/schema/index.ts',
  out: './drizzle',
  driver: 'pg',
  dbCredentials: {
    connectionString: process.env.DATABASE_URL || 'postgresql://aegisops:aegisops_secret_dev_pass@localhost:5432/aegisops',
  },
  verbose: true,
  strict: true,
} satisfies Config;
