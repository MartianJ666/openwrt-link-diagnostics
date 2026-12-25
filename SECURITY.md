# Security and privacy

Please report vulnerabilities privately to the repository owner through GitHub's security advisory feature. Do not include real credentials, public IP addresses, SSIDs, BSSIDs, or unreviewed diagnostic archives in public issues.

The CLI is read-only by default. `probe` and `bench` require explicit `--active` and `--interface` options. A benchmark requires an explicit HTTPS URL and IPv4 address and checks that curl used the selected interface and address. This reduces accidental traffic on another uplink; it is not a sandbox against a malicious operator-supplied URL or compromised endpoint.

Reports omit raw logs and use per-report pseudonyms, but still contain timing, counters, topology shape, radio metrics, and event counts that may be sensitive. Review the archive before sharing it. File permissions are restricted to the creating user on POSIX systems.

The tool does not alter firewall, routing, wireless, authentication, or modem state. Its results are observations, not proof of a specific root cause.
