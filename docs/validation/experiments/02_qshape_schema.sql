-- Layer 2 schema: a small but realistic SaaS app (customers, orders, sessions)
DROP TABLE IF EXISTS orders CASCADE;
DROP TABLE IF EXISTS sessions CASCADE;
DROP TABLE IF EXISTS customers CASCADE;

CREATE TABLE customers (
    id        serial PRIMARY KEY,
    email     text UNIQUE NOT NULL,
    full_name text NOT NULL,
    plan      text NOT NULL DEFAULT 'free',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON customers(email);
CREATE INDEX ON customers(plan);

CREATE TABLE orders (
    id          serial PRIMARY KEY,
    customer_id int NOT NULL REFERENCES customers(id),
    amount_cents int NOT NULL,
    status      text NOT NULL DEFAULT 'pending',
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON orders(customer_id);
CREATE INDEX ON orders(status);

CREATE TABLE sessions (
    token      text PRIMARY KEY,
    customer_id int NOT NULL REFERENCES customers(id),
    expires_at timestamptz NOT NULL
);

-- Seed data
INSERT INTO customers (email, full_name, plan)
SELECT 'user'||g||'@example.com', 'User '||g,
       (ARRAY['free','pro','enterprise'])[1 + (g % 3)]
FROM generate_series(1,500) g;

INSERT INTO orders (customer_id, amount_cents, status)
SELECT 1 + (g % 500), 100 + (g*7 % 90000),
       (ARRAY['pending','paid','shipped','refunded'])[1 + (g % 4)]
FROM generate_series(1,3000) g;

INSERT INTO sessions (token, customer_id, expires_at)
SELECT 'tok_'||md5(g::text), 1 + (g % 500), now() + interval '1 day'
FROM generate_series(1,500) g;
