# Runbook: checkout

Service: checkout, tier 1. Owner: Sophie Laurent (Checkout team). SLO: p95 1,000 ms, error rate 1%.
Alerts: p95 above 1,500 ms for 5 minutes; error rate above 2% for 5 minutes.

## What it does

Checkout places orders. For each order it takes the basket from cart, reserves stock in inventory and authorises the
card through payments.

| Calls | For | Timeout |
|---|---|---|
| cart | the basket and its prices | 2,000 ms |
| inventory | stock checks and reservations | 1,500 ms |
| payments | card authorisation | 3,000 ms |

Most checkout alerts are caused by one of these. Check them before you blame checkout.

## Checkout is slow (latency alert)

1. Look at checkout's p95 over the last 30 to 60 minutes and find when it started.
2. Look at the p95 and error rate of payments, inventory and cart over the same window. The one whose latency rose
   at the same time is usually the cause.
3. Search checkout's logs (WARN and above). Lines such as "payments authorise call took 2100 ms" name the slow
   dependency.
4. List the production deployments of all services for the last few hours. A deployment of the slow service a few
   minutes before the start is the likely cause.
5. Fix: roll back that deployment, with approval. Restarting checkout doesn't help when a dependency is slow.

## Checkout fails (error alert)

Same steps, with error rates. Checkout logs name the failing call, for example "basket pricing call to cart failed:
HTTP 500" or "payment authorisation failed: HTTP 503 from payments". Then look at that service's logs and
deployments.

## Restart: stale TLS sessions after a payments certificate change

When payments rotates its TLS certificate, checkout pods can keep a stale TLS session cache, and calls to payments
fail with "TLS session resumption rejected ... stale session cache". Fix: restart checkout in production, with
approval. Don't roll back the payments certificate change: the old certificate is being retired.

## Normal noise

"card declined by issuer" errors are normal: about 0.3% of orders. They don't need action.
