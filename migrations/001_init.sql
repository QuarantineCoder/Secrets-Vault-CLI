  CREATE TABLE IF NOT EXISTS vault_meta (
      id      SERIAL PRIMARY KEY,
      salt    BYTEA NOT NULL,
      fingerprint TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS secrets (
      id         SERIAL PRIMARY KEY,
      name       TEXT NOT NULL UNIQUE,
      value      BYTEA NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
  );

  CREATE TABLE IF NOT EXISTS audit_log (
      id         SERIAL PRIMARY KEY,
      action     TEXT NOT NULL,
      secret_name TEXT,
      performed_at TIMESTAMPTZ DEFAULT NOW()
  );
