-- Layer 1 test: schema + decoy setup + detection mechanisms
-- A small realistic app: a customers table with a mix of real rows and ONE decoy row.

DROP TABLE IF EXISTS customers CASCADE;
DROP TABLE IF EXISTS decoy_alerts CASCADE;
DROP VIEW IF EXISTS customers_v CASCADE;

CREATE TABLE customers (
    id          serial PRIMARY KEY,
    email       text NOT NULL,
    full_name   text NOT NULL,
    api_key     text,              -- some rows carry a key (mechanism C lives here)
    is_decoy    boolean NOT NULL DEFAULT false
);

-- Realistic-looking real customers
INSERT INTO customers (email, full_name, api_key) VALUES
 ('alice@realmail.com',   'Alice Martin',   'sk_live_8f3a2b9c1d4e5f60'),
 ('bob@shopmail.com',     'Bob Nguyen',     'sk_live_a1b2c3d4e5f6a7b8'),
 ('carol@workmail.com',   'Carol Diaz',     'sk_live_99aa88bb77cc66dd'),
 ('dan@mailbox.com',      'Dan Osei',       'sk_live_1234abcd5678ef90'),
 ('erin@fastmail.com',    'Erin Kelly',     'sk_live_fedcba0987654321');

-- THE DECOY ROW: looks exactly like a real high-value customer.
-- Its api_key is a TRAP credential (mechanism C). The real app NEVER reads this row.
INSERT INTO customers (email, full_name, api_key, is_decoy) VALUES
 ('admin-backup@internal-ops.com', 'Internal Ops (billing)', 'sk_live_DECOYTRAP000deadbeef', true);

-- ============================================================
-- Alert sink: where any mechanism records a trip
-- ============================================================
CREATE TABLE decoy_alerts (
    id         serial PRIMARY KEY,
    fired_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    mechanism  text NOT NULL,       -- 'C' or 'E' etc.
    detail     text,
    source     text                 -- role / connection info where available
);

-- A SEPARATE decoy table the real app NEVER queries. Any read of it is suspicious.
-- This is the fair home for mechanism E (scan counters) and a decoy honeypot table.
CREATE TABLE decoy_customers (
    id        serial PRIMARY KEY,
    email     text NOT NULL,
    full_name text NOT NULL,
    api_key   text
);
INSERT INTO decoy_customers (email, full_name, api_key) VALUES
 ('ceo-personal@internal-ops.com', 'Executive (do not touch)', 'sk_live_DECOYTABLE111c0ffee'),
 ('payroll-export@internal-ops.com','Payroll Export Service',   'sk_live_DECOYTABLE222facade');

-- ============================================================
-- Mechanism E: table-scan counters (pg_stat_user_tables)
-- No triggers. We snapshot seq_scan + idx_scan + n_tup_read before/after.
-- A helper that records the current read counters for 'customers'.
-- ============================================================
CREATE OR REPLACE FUNCTION snapshot_reads(tbl text) RETURNS bigint AS $$
  -- Returns a single number that increases whenever the named table is read.
  -- seq_scan counts full scans; idx_scan counts index lookups.
  SELECT COALESCE(seq_scan,0) + COALESCE(idx_scan,0)
  FROM pg_stat_user_tables WHERE relname = tbl;
$$ LANGUAGE sql;

-- ============================================================
-- Mechanism C: decoy credential use.
-- The detection does NOT happen on the DB read. It happens when the stolen
-- api_key is later PRESENTED to the app's auth path. We simulate that path:
-- any call to check_api_key() with the decoy key fires an alert.
-- ============================================================
CREATE OR REPLACE FUNCTION check_api_key(presented text, who text DEFAULT NULL)
RETURNS boolean AS $$
DECLARE
  is_trap boolean;
BEGIN
  SELECT is_decoy INTO is_trap FROM customers WHERE api_key = presented;
  IF is_trap IS TRUE THEN
     INSERT INTO decoy_alerts(mechanism, detail, source)
     VALUES ('C', 'decoy api_key presented to auth', COALESCE(who, current_user));
     RETURN false;  -- never actually authenticate the trap
  END IF;
  RETURN is_trap IS NOT NULL;  -- real key = true, unknown = false
END;
$$ LANGUAGE plpgsql;

-- A non-privileged role to simulate an attacker using a different connection/role
DROP ROLE IF EXISTS app_reader;
CREATE ROLE app_reader LOGIN PASSWORD 'readerpass';
GRANT SELECT ON customers TO app_reader;
GRANT SELECT ON decoy_customers TO app_reader;   -- attacker can reach it; that's the point
GRANT INSERT ON decoy_alerts TO app_reader;
GRANT USAGE, SELECT ON SEQUENCE decoy_alerts_id_seq TO app_reader;
GRANT EXECUTE ON FUNCTION check_api_key(text, text) TO app_reader;
GRANT EXECUTE ON FUNCTION snapshot_reads(text) TO app_reader;
