# InfraPulse host monitoring

Run as an ordinary user in a trusted checkout. Python 3.6+ must be installed on each Linux target. No remote install is needed. Use a trusted inventory and verified SSH host keys. Use one writer per private state directory.

```sh
python3 infrapulse_health.py --path / --path /var
python3 -m fleetguard serve -i examples/pulse.ini --pulse-interval 15
```

Open http://127.0.0.1:9877/ on the same machine. For a remote VM use SSH local forwarding. Do not publish the port. The optional FLEETGUARD_TOKEN environment variable protects all routes with a bearer token, which a standard browser won't supply automatically. The Compose file uses demo credentials for a disposable local lab only.

## Operating the monitor

- Start with the local profile. Edit examples/pulse.ini to list expected units and paths. Paths measure the containing filesystem, so two paths may report the same capacity. Missing paths are unknown. Space usage excludes reserved free blocks from the denominator. CPU is a 200 ms sample, not load average or a whole-interval average. In containers procfs may report host resources.
- Defaults apply to all inventory sections. Override a pair per host to tune warning and critical percentages (inclusive). Two successive observations at the same severity confirm a change. Healthy readings clear immediately. Pending readings are visible in the panel and JSON. Status codes in fleetguard_pulse_state are 0 OK, 1 warning, 2 critical, 3 unknown. Use equality, never a greater-than comparison for critical.
- Every round polls up to four hosts concurrently with a 12-second deadline per probe. The delay starts after the round. Set the interval to accommodate round time. Data ages out after three intervals or 30 seconds, whichever is longer. Stale hosts export only the stale flag. Retired hosts stay stale until their state is archived. A failed probe replaces resource series with a collector failure. Check connectivity before interpreting missing metrics.
- The dashboard refreshes every 15 seconds. /api/pulse returns the latest state and at most 120 samples per check. Use /timeline for state transitions and /metrics for Prometheus. Configure event log rotation for long-running installations. Use external monitoring for loss of the monitoring server itself.
- Security scans run independently with --scan-interval. The default is off. Audit counts reflect those scans. The health worker never invokes a remediation command. Do not enable sudo in the monitoring inventory.
- For a disk incident, identify the mount with df -hT, check inode usage with df -i and inspect large directories with du -xhd1 on the relevant mount. Confirm ownership and retention before cleanup. Verify recovery in the timeline.
- The Compose demo provisions three additional Grafana panels and Prometheus rules. Critical alerts wait one extra minute after confirmation. External delivery requires a separately configured Alertmanager and receiver.

## Design references

Original Python and configuration. Upstream files reviewed for concepts only.

- [Zabbix trigger state](https://github.com/zabbix/zabbix/blob/master/src/libs/zbxdbhigh/trigger.c) informed the per-check transitions and inventory thresholds.
- [Nagios service scheduling](https://github.com/NagiosEnterprises/nagioscore/blob/master/base/checks.c) informed independent service checks and retries.
- [Prometheus alert states](https://github.com/prometheus/prometheus/blob/main/rules/alerting.go) informed pending and firing behaviour.
- [Grafana time series](https://github.com/grafana/grafana/blob/main/public/app/plugins/panel/timeseries/TimeSeriesPanel.tsx) informed the historical panels.

## Verification

Run python3 -m unittest discover -s tests -p test_pulse.py -v. For rule evaluation run promtool test rules alerts_test.yml from monitoring/. On disposable Ubuntu and RHEL VMs check actual unit names and verify a test unit stop, detection, restart and recovery. Test SSH failure separately. No production scalability claim.
