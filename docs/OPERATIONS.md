# InfraPulse operations

## Lightweight Linux host

Run `python3 -m fleetguard serve --pulse-interval 15` on loopback. See [inventory settings](INFRAPULSE.md). Set pulse_group per host to label the local dashboard. Rates require two consecutive RX/TX counter readings. Counter resets, missed probes and expired baselines suppress the rate. Joint alarms suggest diagnostic steps, not proven causes.

Open /availability or /availability.csv for the latest 120 readings per service and collector. At 15 seconds this covers roughly 30 minutes. A failed connection records collector down and services unknown. Up % excludes unknowns and periods when polling stopped. Review sample counts and stale markers before interpreting the result. These are observations, not contractual SLA measurements.

## Separate API tokens

Generate a new private file outside the checkout on the serving host, once per deployment.

    python3 - <<'PY'
    import os, json, secrets
    with os.fdopen(os.open("roles.json", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
        json.dump({k: secrets.token_hex(32) for k in ("operator","viewer","scraper")}, f)
    PY
    python3 -m fleetguard serve --pulse-interval 15 --access-file roles.json

Use Authorization with Bearer and the corresponding token through a trusted client or TLS proxy. Never commit this file. Restart to rotate. Do not combine with FLEETGUARD_TOKEN or --token. Operator has all read-only HTTP routes, viewer gets availability HTML and CSV, scraper gets metrics. All have healthz. This does not govern CLI or Grafana accounts.

## Optional monitoring stack

On a separate Docker host with sufficient storage run `docker compose -f monitoring/docker-compose.yml up -d --build`. The demo monitors its container. It uses public demo credentials and anonymous local Grafana viewing. Keep it isolated. Replace credentials, disable anonymous access and protect all endpoints before shared use. Named volumes persist across ordinary restarts. Set retention and disk budgets before long runs.

* Grafana on localhost port 3000 includes eight new panels. Empty exporter panels are expected until [targets](../monitoring/targets/README.md) are configured. The 24h view weights available Prometheus scrapes, not individual polls.
* Prometheus on port 9090 evaluates a linear disk projection from up to six hours of samples. A warning needs at least 120 samples, current usage above 70%, a projection of 100% or more within a day and ten minutes of sustained risk. Sudden cleanups or bursts can change the result.
* Alertmanager on port 9093 groups alerts. To silence planned work, select New Silence, match the exact host and alert name, set an expiry and check the preview. Continuous critical pulse states escalate after 15 minutes. Both default receivers are intentionally local with no outgoing delivery.
* To opt into external delivery, copy monitoring/notify.example.yml outside Git. Replace addresses, chat ID and SMTP settings. Mount the copy instead of alertmanager.yml and mount read-only, service-readable secret files at /run/secrets/smtp_password and /run/secrets/telegram_token. Validate with amtool check-config and test firing and recovery against a staging mailbox and chat before relying on delivery.

## Verification

Run `python3 -m unittest discover -s tests`. In monitoring run `promtool check rules fleetguard-alerts.yml` and `promtool test rules alerts_test.yml`. Verify the stack on a test host, including /-/ready on ports 9090 and 9093, active targets, dashboard queries, silences and persistence after restart. The demo is single-node. High availability, tenant isolation and enterprise identity federation are outside this configuration.
