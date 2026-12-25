# Optional exporter inventory

Use trusted, administrator-managed files only. Each file contains an array of Prometheus target groups. For example, docker-prod.json could contain

    [{"targets":["cadvisor.internal:8080"],"labels":{"environment":"prod"}}]

| Filename pattern | Target value | Required service |
|---|---|---|
| docker-*.json | cadvisor.internal:8080 | cAdvisor |
| kube-*.json | kube-state.internal:8080 | kube-state-metrics |
| http-*.json | https://app.example.org/health | blackbox-exporter:9115 with http_2xx |
| snmp-*.json | switch.internal | snmp-exporter:9116 with if_mib and fleet_v3 auth |

Supply reachable private endpoints or change the replacement addresses in prometheus.yml. These exporters are external to Compose. Restrict exporter egress to approved targets. Keep SNMPv3 credentials in the exporter, outside Git. Use a protected network for scrapes. File discovery watches matching JSON files. Check Prometheus Targets and the matching dashboard panels after each change.
