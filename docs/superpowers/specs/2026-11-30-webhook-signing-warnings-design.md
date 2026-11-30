# Webhook signing and warning events — design

## Intent
Close the two webhook limitations the README names: a receiver cannot tell that an event came from this
Verdaccio, and warn-only decisions (provenance, signatures, typosquatting, age, author, CVE without autoBlock)
reach only the log.

## Goals / non-goals
- Goal: optional HMAC-SHA256 signature with a timestamp against replay; no new dependency.
- Goal: optional warning events in the webhook.
- Non-goal: warnings in the metrics file or `getSummary()` (metrics consumers see no change).
- Non-goal: secret rotation (several signatures per request).

## Approaches
- Signature: **Stripe/Slack style over `<timestamp>.<body>` (chosen)** vs GitHub style over the body only
  (no replay protection).
- Warnings: **webhook only, opt-in via `webhook.events` (chosen)** vs a `warn` event in the metrics output too
  (changes what existing metrics consumers read).

## Design
```yaml
webhook:
  secret: ${WEBHOOK_SECRET}   # optional, ${ENV} expansion
  events: [block, warn]       # default [block]
```
- Headers when `secret` is set: `X-Webhook-Timestamp: <unix seconds>`,
  `X-Webhook-Signature: sha256=<hex HMAC-SHA256 of "<timestamp>.<body>">`; every attempt is signed afresh.
  The secret never appears in logs; an unset variable disables the webhook like `url`.
- `MetricsData.event` gains `'warn'`. `MetricsCollector.recordWarning(packageName, reason, versions?)` hands
  the event to the webhook only (dry-run flag applied), version `'*'` or `metadata.versions`.
- `WebhookNotifier` drops events whose kind (`warn`, or `block` for `block`/`author_blocked`) is not in `events`.
  Unknown entries in `events` are logged and ignored.
- All eight warning sites in `src/index.ts` call `recordWarning`; repeat suppression is the webhook's.
- Slack line: `• warning \`pkg\`: reason` (`[DRY RUN] warning` in dry-run).
- README: options, header description, a Node verification snippet (timingSafeEqual, 5-minute window).
