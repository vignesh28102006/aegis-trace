import pg from 'pg';
import 'dotenv/config';

export const isPostgresConfigured = Boolean(process.env.DATABASE_URL);

if (!isPostgresConfigured) {
  console.log('[AegisTrace] DATABASE_URL is not set. Operating in zero-setup in-memory storage mode.');
}

// bigint (byte counts) comes back as a string by default - our values fit in a JS number
if (isPostgresConfigured) {
  pg.types.setTypeParser(20, Number);
}

export const pool = isPostgresConfigured
  ? new pg.Pool({
      connectionString: process.env.DATABASE_URL,
      max: 5,
    })
  : null;

export const query = (text, params) => {
  if (!pool) throw new Error('PostgreSQL pool not initialized in in-memory mode');
  return pool.query(text, params);
};

// run fn inside a transaction, rollback on any error
export async function withTransaction(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}
