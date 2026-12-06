# Changelog

## [0.1.0]

First release.

- `brokr scan`: 18 live checks for MQTT brokers (TLS, authentication, authorization, hygiene),
  passive by default, active probes behind `--i-am-authorized`, at most 20 connections per scan,
  credentials withheld over plaintext or unverified TLS unless `--insecure`.
- `brokr lint`: offline rules for `mosquitto.conf`, Mosquitto ACL files, `emqx.conf`, EMQX
  `acl.conf` and `EMQX_*` environment overrides in `.env`, compose, Kubernetes and Helm files.
- Output as a terminal table, JSON, SARIF 2.1.0 or Markdown; `--write FORMAT=PATH` for several at
  once; exit codes 0 / 1 (`--fail-on`) / 2.
- Bundled NVD extract of Mosquitto and EMQX CVEs (`tools/nvd_sync.py`).
- Reusable GitHub Action that runs brokr and uploads SARIF to code scanning.
- Docker lab with bad and hardened Mosquitto and EMQX 5.8 plus HiveMQ CE, checked against golden
  finding ids in CI.
- Generated hardening guides for Mosquitto, EMQX and HiveMQ CE (`brokr docs`).
