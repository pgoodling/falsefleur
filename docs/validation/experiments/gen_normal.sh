#!/usr/bin/env bash
# Emit N random-but-realistic app queries (14 templates) to stdout.
# Parameters vary every call; pg_stat_statements should normalize them to ~14 shapes.
N="${1:-200}"
names=(Smith Jones Lee Patel Garcia Kim Brown Davis Lopez Wang)
plans=(free pro enterprise)
statuses=(pending paid shipped refunded)
for ((i=0; i<N; i++)); do
  t=$((RANDOM % 14))
  cid=$((1 + RANDOM % 500))
  oid=$((1 + RANDOM % 3000))
  lim=$((5 + RANDOM % 45))
  off=$((RANDOM % 200))
  amt=$((100 + RANDOM % 90000))
  nm=${names[$((RANDOM % 10))]}
  pl=${plans[$((RANDOM % 3))]}
  st=${statuses[$((RANDOM % 4))]}
  case $t in
    0) echo "SELECT id, full_name, plan FROM customers WHERE email = 'user${cid}@example.com';";;
    1) echo "SELECT customer_id FROM sessions WHERE token = 'tok_abc${cid}' AND expires_at > now();";;
    2) echo "SELECT * FROM customers WHERE id = ${cid};";;
    3) echo "SELECT id, email FROM customers ORDER BY id LIMIT ${lim} OFFSET ${off};";;
    4) echo "SELECT id, full_name FROM customers WHERE full_name LIKE '${nm}%';";;
    5) echo "SELECT id, email FROM customers WHERE plan = '${pl}';";;
    6) echo "SELECT * FROM orders WHERE id = ${oid};";;
    7) echo "SELECT id, amount_cents, status FROM orders WHERE customer_id = ${cid} ORDER BY created_at DESC;";;
    8) echo "SELECT id FROM orders WHERE status = '${st}' LIMIT ${lim};";;
    9) echo "INSERT INTO orders(customer_id, amount_cents, status) VALUES (${cid}, ${amt}, 'pending');";;
    10) echo "UPDATE orders SET status = '${st}' WHERE id = ${oid};";;
    11) echo "SELECT status, count(*) FROM orders GROUP BY status;";;
    12) echo "SELECT sum(amount_cents) FROM orders WHERE customer_id = ${cid};";;
    13) echo "SELECT c.email, o.amount_cents FROM customers c JOIN orders o ON o.customer_id = c.id WHERE c.id = ${cid};";;
  esac
done
