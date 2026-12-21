# Runbook: payments

Service: payments, tier 1. Owner: Elena Rossi (Payments team). SLO: p95 800 ms, error rate 1%.
Alerts: p95 above 1,200 ms for 5 minutes; error rate above 2% for 15 minutes (the card
provider has short blips, so this alert waits longer).

## What it does

Payments authorises cards through the external card provider, and handles refunds and settlement. Checkout is its
main caller, so a payments problem usually shows up first as a checkout alert, and the payments alert may not have
fired yet.

## Slow or failing after a release

1. Compare payments' p95 and error rate with the same time the day before.
2. List payments deployments for the last few hours. Logs from the card provider client ("connection pool
   exhausted", "duplicate retry rejected") usually point at the release that changed it.
3. Fix: roll back that deployment, with approval.

## Worker pool deadlock

Logs: "worker pool deadlock detected: 0 of 32 workers free". Payments stops taking requests and rejects them, so
checkout errors rise sharply. It can happen on any version, so a rollback doesn't help.
Fix: restart payments in production, with approval. If it comes back within an hour, page the payments owner.

## Card provider outage

Logs: "card provider unavailable (HTTP 503)" for most authorisations, with no recent deployment. There is nothing
to roll back and a restart doesn't help. Page the payments owner and keep the incident updated.

## Certificate rotation

Payments rotates its TLS certificate every 90 days, as a config deployment. Checkout may need a restart afterwards:
see the checkout runbook.
