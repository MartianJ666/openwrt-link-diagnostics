# OpenWrt Link Diagnostics

Small, opt-in diagnostics for collecting privacy-filtered evidence about OpenWrt network links. The package is intended to help compare link modes and capture symptoms around an outage; it does not diagnose or prove a driver, firmware, access-point, ISP, or routing root cause.

## What it collects

`collect` records interface counters, route/rule shape, selected wireless link metrics, and counts of a short allowlist of kernel/system log patterns. It discards raw command output. Interface names, addresses, gateways, host names, and routing-table names are replaced with per-report pseudonyms. SSIDs, BSSIDs, peer identities, credentials, and log text are not included.

`watch` periodically takes the same snapshots and retains a bounded set of frames around the first observed increase in selected error counters or event counts. It cannot guarantee that a brief outage is captured; increase the sample rate only with regard to device load.

`probe` and `bench` send network traffic only when both `--active` and `--interface` are supplied. Probes use an explicitly selected interface. A benchmark additionally requires an HTTPS URL and numeric IPv4 server address; curl is pinned to the interface and address, disables proxy use and redirects, verifies the returned local and remote addresses, and enforces a payload limit. It requires curl 8.9 or newer. Only test against a server you control or have permission to use.

`compare` reads benchmark ZIPs and applies an allowlist again before printing comparisons. Report mode labels are operator-supplied annotations, not discovered facts. Conditions such as target, radio state, signal, peer load, and time can confound comparisons.

Reports are created with mode 0600 and are never overwritten. Review a report before sharing it. Pseudonyms are stable only within one report; do not treat them as cross-report identity.

## Install

Download the IPK matching the target architecture from the GitHub Release and install it with `opkg install ./link-diagnostics_*.ipk`. The package is architecture independent and depends on OpenWrt's Python 3, curl, `ip-full`, and `iw-full` packages. Active benchmarks need curl 8.9 or newer, which may not be available in every OpenWrt feed.

## Examples

Read-only collection:

```sh
link-diagnostics collect --output /tmp/link-report.zip --mode ap-sta
```

Capture a short watch window:

```sh
link-diagnostics watch --output /tmp/link-watch.zip --samples 60 --interval 2 --window 10 --post 5
```

Explicit interface-bound ping and DNS checks:

```sh
link-diagnostics probe --active --interface wan --target 1.1.1.1 \
  --dns-server 1.1.1.1 --name example.com --output /tmp/link-probe.zip
```

Bound HTTPS download test (use a range-capable endpoint that you control):

```sh
link-diagnostics bench --active --interface wan --url https://speed.example/test.bin \
  --server-ip 203.0.113.10 --bytes 8388608 --parallel 1 \
  --output /tmp/link-bench.zip --mode ap-sta
```

Compare benchmark reports:

```sh
link-diagnostics compare --reports /tmp/ap-only.zip /tmp/ap-sta.zip \
  --output /tmp/comparison.zip
```

The output path must not already exist. `--mode` is a label only. This tool does not change network configuration, authenticate to captive portals, or switch uplinks.

## Build and test

Run unit tests with `python3 -m unittest discover -s tests -v`. The GitHub Actions workflow builds against the OpenWrt 24.10.8 x86/64 SDK and verifies the resulting IPK structure and metadata. To build locally on Linux, install `curl`, `tar`, `zstd`, `make`, and Python 3, then run:

```sh
tools/build-sdk.sh
```

## Limitations and privacy

The collector requires Linux/OpenWrt facilities such as `/sys/class/net`, `ip`, `iw`, and (for DNS probes) Linux `SO_BINDTODEVICE`. The tool is best-effort and may omit data when commands are unavailable or privileges are insufficient. Benchmark results measure only the particular endpoint, route, payload, and test interval. They are not a general line-speed certification. No root-cause conclusion is inferred from an event count or throughput result.

See [SECURITY.md](SECURITY.md) for responsible reporting and [LICENSE](LICENSE) for terms.
