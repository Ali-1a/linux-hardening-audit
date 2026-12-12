# Linux Security Hardening Audit

A lightweight, **read-only** auditing script that checks a Linux host against a set of
common security-hardening controls (aligned with CIS Benchmark themes) and prints a
clear **PASS / WARN / FAIL** report with a remediation hint for every finding.

It is meant as the fast first step of a server/website hardening engagement: run it,
read the report, fix the FAILs and WARNs, run it again.

> The script **changes nothing** on the system. It only reads configuration and state,
> so it is safe to run on production hosts.

## What it checks

| Section | Examples of controls |
|---------|----------------------|
| **SSH** | Root login disabled, key-only auth, protocol version |
| **Accounts** | Password aging policy, extra UID-0 accounts, empty passwords |
| **Firewall** | UFW / firewalld / nftables active and default-deny |
| **Kernel** | ICMP redirects, reverse-path filtering, ASLR |
| **Filesystem** | `/etc/shadow` permissions, world-writable files, unowned files |
| **Services / Updates** | Pending security updates, legacy services (telnet/rsh/rlogin) |

Each finding is scored, and the run ends with an overall hardening score.

## Usage

```bash
chmod +x harden-audit.sh

# full audit (run as root for complete coverage)
sudo ./harden-audit.sh

# plain output with no colors — good for saving to a file or a CI log
./harden-audit.sh --no-color > audit.txt

# also write a styled HTML report
sudo ./harden-audit.sh --html report.html
```

The script exits non-zero if any **FAIL** is found, so it can be dropped straight into a
cron job or CI pipeline as a tripwire.

## Example output

A run against an unhardened Ubuntu 24.04 host:

![CLI run](images/02-cli-run.png)

The same run as an HTML report:

![HTML report](images/01-hardening-report.png)

## Why I built it

Most small businesses never run a basic hardening pass on their servers. This tool makes
that first pass quick and repeatable, and turns a vague "is my server secure?" into a
concrete checklist of fixes. It's the same checklist I work through when auditing and
hardening a host.

## Roadmap

- Map each check to its exact CIS Benchmark ID
- JSON output for dashboards
- Optional `--fix` mode that prints (never auto-applies) the exact commands to remediate

## License

MIT
