import PgBoss from 'pg-boss';

let bossInstance: PgBoss | null = null;

export async function getQueueBoss(): Promise<PgBoss> {
  if (!bossInstance) {
    const connectionString =
      process.env.DATABASE_URL ||
      'postgresql://aegisops:aegisops_secret_dev_pass@localhost:5432/aegisops';

    bossInstance = new PgBoss({
      connectionString,
      schema: 'pgboss',
    });

    await bossInstance.start();
  }
  return bossInstance;
}
