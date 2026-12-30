# LEA Open Rules

An open library of host security and compliance checks for Linux, macOS and Windows, in the rule format used by the LEA Platform.

- Website: https://gsr-lea.com
- Repository: https://github.com/gsr-public/lea-rules

## About the LEA Platform

LEA is a self-hosted compliance monitoring platform by GSR. Lightweight agents on each host run read-only commands and send the raw output (file contents, `/proc` values, registry queries) to the LEA server. The agents do not decide whether a host is compliant; the server validates the raw output against each rule, so detection logic can be changed centrally without touching endpoints. Results are stored as HMAC-signed evidence records mapped to frameworks such as CIS Controls, ISO/IEC 27001, SOC 2, CMMC, PCI DSS, HIPAA and NIST CSF, and are summarised in PDF reports for auditors and other stakeholders.

The library also covers the move to post-quantum cryptography: what each host runs, what is ready and what is weak today. See [Post-quantum readiness](#post-quantum-readiness).

## What this repository contains

```
rules/<platform>/<category>/<rule-slug>.json   one rule per file
retired.json                                   rules withdrawn from the library (uid, name, reason)
frameworks/<id>.json                           report wording per compliance framework (one per std:<id>)
schema/rule.schema.json                        JSON Schema for a rule file
schema/framework.schema.json                   JSON Schema for a framework profile
tools/build_pack.py                            builds a signed LEA rule pack from rules/
tools/build_mappings.py                        rewrites the tables in MAPPINGS.md
tools/application_services/                    generator and tests for the application service rules
MAPPINGS.md                                    framework control -> rules
CHANGELOG.md                                   release notes, renames, fixes
.github/workflows/validate.yml                 schema and regex validation
```

Platforms are `linux`, `macos`, `windows`, and `multi` for rules that cover more than one operating system (for example SSH server checks that run on both Linux and macOS). Each file is a single flat JSON object in exactly the shape the LEA admin API accepts, so it can be posted without conversion.

## Rule format

```json
{
  "uid": "1b0e5d0c-6f7e-4a59-9a43-2c1f0d7b8e21",
  "name": "SSH Root Login Disabled",
  "description": "What is checked, why it matters, and the minimum privilege needed.",
  "active": true,
  "category": "access_control",
  "cycle": 3600,
  "cmd_info_key": null,
  "cmd": {
    "validation": [
      {"command": "cat /etc/ssh/sshd_config", "system": ["Linux"], "distribution": []}
    ],
    "expect": [
      {"system": ["Linux"], "distribution": [],
       "re": {"stdout": "(?mi)^[ \\t]*PermitRootLogin[ \\t]+no\\b"},
       "not_re": {"stdout": "(?mi)^[ \\t]*PermitRootLogin[ \\t]+(?!no\\b)\\S"},
       "unknown_re": {"stderr": "Permission denied|Operation not permitted"}}
    ],
    "_remedy": [],
    "system": []
  },
  "parameters": [],
  "tags": ["std:CIS", "std:CIS_Controls_v8:5.4", "std:SOC2:CC6.3", "cat:access_control", "env:linux", "env:host_level", "risk:high"]
}
```

| Field | Meaning |
|---|---|
| `uid` | Stable identity of the rule (UUID). It never changes, also when the rule is renamed; LEA deployments track versions and updates by it. |
| `name` | Unique, human-readable rule name. The file name is its kebab-case slug. |
| `former_names` | Optional: earlier names of the rule. A deployment that created the rule under such a name is matched to it on import. |
| `builtin` | Optional: platform rule (host name, MAC address, package inventory) that LEA creates and activates when the pack is imported. |
| `severity` | Optional: `informative`, `low`, `medium`, `high` or `critical`; otherwise LEA derives it from the `risk:` tag. |
| `description` | What the rule verifies and why. Rules that need elevated rights end with a `Required sudo rule` or `Required Windows permission` line naming the exact command to delegate. |
| `active` | Whether the rule is scheduled after import. |
| `category` | Functional group (also used to browse the library in the LEA console). |
| `cycle` | Seconds between evaluations (3600 by default; 43200 or 86400 for scans of many files and signature-age checks). |
| `schedule` | Optional: run the rule at set times in each host's local time instead of every `cycle` seconds. See [Rules that run at set times](#rules-that-run-at-set-times). |
| `cmd_info_key` | Key under which LEA stores the output in the host's metadata (`cmd_info`, used by dynamic groups); `null` except for the built-in platform rules. |
| `cmd_info_attr` | Optional, needs `cmd_info_key`: `owner`, `contact`, `criticality` or `label:<name>`. The first non-empty output line of a check that ends with exit code 0 also becomes that host attribute (owner and contact up to 200 characters, a label value up to 256, criticality only `low`, `medium`, `high` or `critical`), and the attribute is read-only on the host while the rule is active. LEA releases up to 2.2.1 ignore it. |
| `cmd.validation` | Commands the agent runs. Each block has a `command`, a `system` filter (`Linux`, `Darwin`, `Windows`, compared with the agent's `uname` system) and a `distribution` filter. Linux and macOS commands run through `sh -c`; Windows commands run through PowerShell. When several blocks apply, their outputs are concatenated with newlines. |
| `cmd.expect` | Server-side checks on the raw output. `re` must match, `not_re` must not match (per stream: `stdout`, `stderr`), `returncode` must equal the exit code, `md5` must equal the stdout hash, and `function` calls a built-in LEA server check. All applicable blocks must pass. `unknown_re` (per stream) marks output that means the check could not run, for example `Permission denied`: the result is recorded as *Could not check*, neither a pass nor a failure. An empty list (`[]`) makes an inventory rule: LEA stores the output as information and gives no pass or fail. |
| `cmd._remedy` | Remediation commands that correct the setting, shipped disabled (see [Remediation is disabled by default](#remediation-is-disabled-by-default)). Empty when no safe, idempotent, non-interactive fix exists. |
| `parameters` | Rule parameters: `%name%` placeholders in commands with default values (`[{"name", "value", "type": "internal"}]`); sites tune the values per rule in LEA without forking the definition. |
| `tags` | `std:` framework mappings, `cat:` category, `env:` operating systems, `risk:` `low`/`medium`/`high`, `priv:required` when the agent needs elevated rights, and `evidence:sample` / `evidence:simulated` for rules that do not read live system state (reports label their results as sample or simulated evidence). |

Conventions followed by every rule:

- Commands only read raw state (`cat /proc/...`, `cat` of configuration files, `stat`, `reg query`). There is no client-side `grep`, `awk`, `sed` or `cut` filtering and no `sudo` in commands unless a site turns it on through a rule parameter that is off by default; all interpretation happens on the server. There are two exceptions. A command may read a version text out of a program file, because the file itself is too large to send. The other is secrets: password hashes, passwords, keys and tokens never leave the host. Where an input contains them (`/etc/shadow`, Redis and 389 Directory Server configuration, GRUB password lines, proxy credentials), the command replaces only the secret values with `REDACTED` and keeps every line and key the expect block tests. Files found in directories other users can write (web roots, home directories) contribute only their version line, so a planted symlink cannot make the agent send another file.
- Regular expressions are Python `re` syntax and use inline flags such as `(?m)`, `(?i)`, `(?s)`.
- Checks for an optional service print `LEA_RULE_no_service` when the service is not present, and the expect pattern accepts that marker. For example, SSH configuration rules pass on Linux hosts where no `sshd` process runs. On Linux the guard first makes sure the agent can see other users' processes (`/proc/1/comm` is readable): when /proc is mounted with `hidepid`, it prints a `Permission denied` marker on stderr instead, so the rule reports *Could not check* rather than passing because the service looked absent.
- Rules that only use `not_re` also require some output (`re: \S`), so an empty output fails instead of passing silently.
- Commands keep their stderr (no `2>/dev/null`, except in the service-presence guard) and every expect block carries `unknown_re`: `Permission denied|Operation not permitted` on Linux and macOS, the PowerShell access-denied messages on Windows. A file the agent cannot read is reported as *Could not check* instead of a failure.
- Distribution filters use the exact `NAME` value from `/etc/os-release` (for example `Debian GNU/Linux`, `Red Hat Enterprise Linux`, `Rocky Linux`).

## Rules that run at set times

A rule can carry an optional `schedule`, for example to run an expensive scan at night instead of every few hours. With a schedule, LEA runs the rule at the listed times in each host's own local time and does not use `cycle` (keep `cycle` anyway: it is required, and LEA releases up to 2.2.1 ignore `schedule` and run the rule every `cycle` seconds).

```json
"schedule": {
  "slots": [{"days": [6], "at": "04:00"}, {"days": "daily", "at": "12:00"}],
  "fallback_tz": "UTC",
  "missed": "skip",
  "max_age_hours": 48,
  "on_time_minutes": 15
}
```

| Key | Meaning |
|---|---|
| `slots` | 1 to 20 times. `days` is `"daily"` or a list of weekdays, 0 = Monday to 6 = Sunday; `at` is `HH:MM` (24-hour). Two times at the same moment run once. |
| `fallback_tz` | Optional IANA zone (default `UTC`) for hosts whose agent does not report its timezone. |
| `missed` | Optional: `run` (default) runs a missed time at the host's next check-in; `skip` waits for the next time. |
| `max_age_hours` | Optional, with `skip`: still run when the last result is at least this many hours old (1 to 8760). |
| `on_time_minutes` | Optional (default 15, 1 to 1440): how long after a set time a check-in still counts as on time. Hosts pick up rules when they check in, so keep it longer than the check-in interval. |

The schedule in a pack is the default for deployments that add the rule. A deployment can change it per rule in the LEA console, and later pack versions never overwrite a deployment's own schedule; a changed schedule makes a new rule version. Use it only when the time of day matters (load, maintenance windows); most rules should keep running every `cycle`.

## How evaluation works

1. On each cycle the agent runs the `validation` commands that match its operating system and distribution and sends stdout, stderr and the exit code to the server.
2. The server selects the `expect` blocks for the same system and distribution. Blocks that name the host's distribution take precedence over blocks with an empty distribution list.
3. A block whose `re`, `not_re`, `returncode`, `md5` or `function` checks succeed passes, even when its `unknown_re` also matches. A block that does not pass, whose `unknown_re` matches and whose `not_re` finds no violation, is recorded as *Could not check* (unless another block fails): it never counts as a failure, never triggers a remedy and does not make the host non-compliant. A violation `not_re` does find still fails, even when part of the input was unreadable.
4. Every applicable `re`, `not_re`, `returncode`, `md5` or `function` check must succeed for the result to be recorded as passing. Each result, including the raw output and any failed pattern, is stored and signed as evidence.
5. If the result fails and the rule has an enabled `remedy` (see below), the server returns the remedy commands together with the validation commands. The agent runs the remedy, then the validation, and returns both outputs as one result (remedy output first), which the server evaluates with the same expect blocks. Remedies in this library therefore print nothing themselves (for example `sysctl -w kernel.kptr_restrict=1 >/dev/null`); extra output would be checked together with the validation output and could fail anchored patterns.
6. The next scheduled validation confirms the state independently.

Some remedies change only the running system (for example `sysctl -w` and `modprobe -r` do not persist across reboots); others write a configuration file or a drop-in. Each rule's description says which, and what else the remedy changes.

### Running remedies with sudo (`REMEDY_SUDO`)

The LEA agent runs as the unprivileged user `lea`, and most remedies need root. Every Linux remedy therefore starts with `case '%REMEDY_SUDO%' in yes) s='sudo -n';; *) s='';; esac;` and puts `$s` in front of each step that needs root, and the rule carries the parameter `REMEDY_SUDO` (type `internal`, default `no`):

- `no` (default): the remedy runs as the agent user, which works only when the agent runs as root.
- `yes`: each privileged step runs through `sudo -n`. The description's last line, `Required sudo rule (remedy only, with REMEDY_SUDO set to yes)`, lists the exact commands to allow in sudoers. Without a matching sudo rule, sudo refuses without asking for a password and the check keeps failing. Any other value counts as `no`. Ubuntu 25.10 and later ship `sudo-rs`, which refuses the backslash escapes in these lines: run the agent as root there, or switch the host to the classic sudo (`sudo.ws`).

A sudo rule that allows `tee` or `sed -i` on a fixed file still lets the agent write any content to that file. Where that file is run, sourced or trusted by root (sudoers, PAM, fstab, profile scripts and similar), the description says the entry amounts to root, and an agent running as root is the better choice. Where the remedy's arguments vary per host (accounts, files found at run time), the description names the commands per host instead of a wildcard: sudoers wildcards also match spaces and extra arguments.

### Remediation is disabled by default

Every rule stores its remediation commands under `cmd._remedy`, not `cmd.remedy`. The leading underscore keeps the commands in the rule (in this repository and in the rule stored by LEA after import) so they can be reviewed, while the LEA server only runs commands under a key named exactly `remedy`, so no remediation runs after import.

To enable remediation for a rule, rename `_remedy` to `remedy` in that rule before posting it (or edit the rule in LEA). Enable remedies deliberately, per rule and per group, after reviewing the commands for the hosts they will run on.

## Using the rules with LEA

The library ships to LEA deployments as a signed rule pack: `lea-rules-<version>.tgz` (the `rules/` tree plus a
`manifest.json` with every rule's uid, path and sha256, the retired uids and the framework profiles), a detached ed25519 signature
(`.tgz.sig`) and a `latest.json` feed. Every LEA release bundles the current pack; newer packs can be imported in the
console (Settings → Rule sources), with `lea rules import`, or with `./lea_rules.sh import` on air-gapped servers, and
connected servers can watch the feed. The server verifies the signature with GSR's public key before reading the pack.

Importing never changes running rules. New rules wait in the console's rule library (Rules → Add from library), changed
ones in Rules → Updates, where an administrator applies them to all hosts or to new hosts only (hosts already running a
rule keep their version until promoted). Built-in platform rules (`builtin`) are created and activated on import.

To run your own rules next to (or instead of) these, keep them in a repository with the same layout, build packs with
`python3 tools/build_pack.py --version 1.0.0 --key your-ed25519.key` (`openssl genpkey -algorithm ed25519 -out your-ed25519.key`)
and add a rule source with your public key in LEA (the `.sig` file prints it as `public_key`).

Review rule descriptions before you add rules to a group: some rules are intended only for a subset of hosts (for
example container-only rules, IPv6 forwarding on container hosts, SquashFS on Ubuntu hosts with snaps, UDF on Azure VMs,
Kernel FIPS Mode Enabled outside FIPS scope).

### Frameworks and evidence reports

A framework is any `<id>` used in `std:<id>` and `std:<id>:<control>` tags. The LEA compliance snapshot service builds a framework's evidence from the active rules that carry a tag equal to `std:<id>` or starting with `std:<id>:`; each `std:<id>:<control>` tag on a rule maps it to one requirement (`<id>-<control>`). A rule with only `std:<id>` is a technical check associated with the framework but not mapped to any requirement: its evidence records use the internal ID `<id>-cmd-<rule id>` and reports list it as an unmapped check, never as a requirement. New tags therefore need no LEA release: tag the rules and enable the framework in the console.

| Report | Tag form used here |
|---|---|
| CIS | `std:CIS` on every rule with a CIS Controls v8 safeguard (the safeguard tag `std:CIS_Controls_v8:<safeguard>` is its own framework) |
| ISO 27001 | `std:ISO27001:A.8.9` (2022 Annex A; some rules also keep 2013 IDs) |
| SOC 2 | `std:SOC2:CC6.1` |
| CMMC | `std:CMMC:AC.L2-3.1.1` |
| any other | `std:<id>:<control>`, for example `std:NIST_800-53:AC-6`, `std:PCI_DSS_4:2.2.1`, `std:HIPAA:164.312(b)` |

`frameworks/<id>.json` holds the wording LEA prints in PDF reports for a framework: full and short name, publisher, report title, a one-sentence description of which checks the report covers, the legal and commercial context, what a requirement is called and up to four optional extra evidence report columns (`schema/framework.schema.json`). Results are always printed as "Check passed" / "Check failed"; a passing automated check is never reported as an implemented or effective control. `id`, `display_name`, `short_label`, `description` and `report_title` are required. The profiles travel in the pack's `manifest.json`; LEA administrators can override any field, and LEA asks for the wording of a framework that has no profile before it makes its first PDF report.

## Coverage

Rules are grouped by platform folder (`linux`, `macos`, `windows`, `multi`) and by category: `access_control`, `application_security`, `application_services`, `audit`, `authentication`, `container_security`, `identity_management`, `integrity`, `inventory`, `kernel_security`, `metadata`, `network_security`, `password_policy` and `system_hardening` (the list is fixed by `schema/rule.schema.json`).

Each framework the rules are mapped to has a report profile in [`frameworks/`](frameworks/) (CIS Controls v8, NIST SP 800-53, ISO/IEC 27001, SOC 2, CMMC, PCI DSS, NIS2, DORA, HIPAA, NIST CSF and others). [MAPPINGS.md](MAPPINGS.md) lists, per framework and control, the rules that carry the tag.

The rule files are the source of truth for counts. For example, to count rules per platform:

```sh
for d in rules/*/; do printf '%s %s\n' "$(basename "$d")" "$(find "$d" -name '*.json' | wc -l)"; done
```

## Application service rules

Rules in the category `application_services` log in to a service (PostgreSQL, MariaDB, Redis, OpenBao, SQL Server, Oracle Database, GitLab, SAP HANA) with a least-privilege account and query the policy it enforces. The SAP HANA rules were not tested against a live server. Two optional groups try well-known default logins and list columns whose names suggest sensitive data. All ship inactive. [docs/application-services.md](docs/application-services.md) has the setup scripts, parameters and result meanings.

## Post-quantum readiness

A large quantum computer will break RSA, Diffie-Hellman and elliptic-curve cryptography, and traffic recorded today can be decrypted then ("harvest now, decrypt later"). Every current roadmap starts with the same step: find out what cryptography you run. The rules tagged `std:NIST_PQC:` do that on each Linux and Windows host, and for SSH and the OpenSSL cipher list on macOS. They answer six questions:

| Question | What the rules read |
|---|---|
| What cryptography is here? | Cryptographic packages and settings, SSH host key types and sizes, running programs that loaded a cryptographic library, TPM algorithms, Secure Boot keys. These rules do not judge what they list. |
| Can this host do post-quantum key exchange? | Versions of OpenSSH, OpenSSL, GnuTLS, Java, Bouncy Castle and Windows, and programs on Linux and Windows that bring their own TLS code (OpenSSL, Node.js, Go, Java), also in containers. |
| Is it switched on? | OpenSSL groups, group lists in nginx, Apache and HAProxy, system crypto policies, SSH server and client settings, the Windows Schannel group list, TLS 1.3 on Windows, ML-KEM in IPsec and OpenVPN, Windows VPN connections, preshared keys in WireGuard. |
| Is it used? | What the SSH server of a Linux or Windows host really offers, and a real TLS handshake with the services that listen on the host. |
| What is weak already? | Old SSL/TLS versions, weak SSH, TLS and Kerberos algorithms, RSA key transport, short RSA and Diffie-Hellman keys (certificates, SSH host and login keys, update signing keys, certificate authorities), SHA-1 certificate signatures, disk and SMB encryption below AES-256, FIPS settings. |
| What has to be replaced by 2030 and 2035? | Certificates with RSA or elliptic-curve keys that stay valid past these dates, and Windows certificate authorities that sign with such a key. |

The rules read the host itself, so they also cover what a network scan of TLS and SSH ports does not show: programs that ship their own TLS library, VPN configuration, disk encryption and firmware keys.

### Requirements and how the rules help

| Source | What it asks for | Rules that give evidence |
|---|---|---|
| [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM), [204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA), [205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA) | The post-quantum algorithms to migrate to | `std:NIST_PQC:FIPS-203`: rules that test for ML-KEM. `std:NIST_PQC:FIPS-204`: the OpenSSL 3.5 rule only. No rule tests for SLH-DSA. |
| [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) (final, October 2026) | Quantum-vulnerable public-key algorithms deprecated after 2030 and disallowed after 2035, at every key size | `std:NIST_PQC:transition`: all rules of this pack |
| US Executive Order 14412 and [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf) (federal agencies) | Automated cryptographic inventory; TLS 1.3 by January 2, 2030; for high value assets and high impact systems, post-quantum key establishment by the end of 2030 and signatures by the end of 2031 | `std:OMB_PQC` (Linux): M-23-02 for the inventory, M-26-15 for the migration. On Windows: Windows Cryptographic Inventory, Windows TLS 1.3 Not Disabled and the ML-KEM rules. |
| [UK NCSC timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) | Discovery and a plan by 2028, highest priorities by 2031, complete by 2035 | `std:NCSC:PQC_readiness` |
| [EU coordinated roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography) | Planning and pilots started by the end of 2026, high-risk use cases migrated by the end of 2030, medium-risk by the end of 2035 | No tag of its own. Most rules carry `std:NIS2:Art21.2(h)`, the NIS2 measure on cryptography. |
| [BIS Papers No 158](https://www.bis.org/publ/bppdf/bispap158.pdf) (financial sector) | Awareness and a cryptographic inventory first, then a phased, crypto-agile migration | `std:BIS:QuantumRoadmap` |
| [Bank of Israel letter 202501](https://boi.org.il/media/sm4f1ssu/202501en.pdf) (banks in Israel) | Prepare for quantum risks, including a map of the encryption in use | `std:BOI_202501` (Linux and Windows) |

Many of the rules also carry tags for PCI DSS, ISO/IEC 27001, DORA, HIPAA and NIST SP 800-53, so one result serves several reports. LEA has report wording for `NIST_PQC`, `OMB_PQC`, `NCSC`, `BIS` and `BOI_202501` in [`frameworks/`](frameworks/).

### Reading the results

- Rules that show a missing post-quantum capability have the severity `informative`: they fail on hosts that are not ready, which many current systems are not, and point to a migration gap instead of a vulnerability. Rules about algorithms that are weak today keep their normal severity.
- Some rules test a live service. `SSH Server Offers Hybrid Post-Quantum Key Exchange` (Linux) and the three `Windows SSH` rules are active by default; the hybrid checks accept sntrup761 as well as ML-KEM. The two `Local TLS Services Negotiate Hybrid Post-Quantum Key Exchange` rules (Linux and Windows) and `Local TLS Services Refuse RSA Key Transport` (Linux) ship inactive, because their connections appear in the logs of the services and may trigger intrusion detection. None of them needs OpenSSL on the host. On Ubuntu, set their parameter `TLS_SKIP_PORTS` to `53`: the local DNS service never answers TLS and gives *Could not check*. `PostgreSQL TLS Offers Post-Quantum Key Exchange` asks the database for its settings, ships inactive and needs a check account.
- All other rules show readiness. They read versions and settings and do not prove that a connection used a post-quantum algorithm.
- Several Linux rules need an LEA release that reads their output. Earlier releases report *Could not check*, not a pass. The rule descriptions say which.
- The remedies for post-quantum key exchange put the hybrid groups first and keep strong classical ones after them, so clients without post-quantum support still connect. Rules that need a newer operating system, library or program, a change on both ends of a connection, or a new certificate have no remedy: their description says what to do.

### What the rules do not cover

- **CNSA 2.0.** The TLS rules accept any hybrid ML-KEM group, including X25519MLKEM768. CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87, so a pass is not evidence of CNSA 2.0 compliance.
- **Post-quantum signatures.** Certificate rules look for short RSA keys, SHA-1 signatures and classical certificates that stay valid past 2030 or 2035. An RSA-3072 or P-256 certificate that expires earlier passes, although it needs a post-quantum replacement too. No rule tests for post-quantum SSH keys, which OpenSSH 10.4 introduced as an experiment.
- **Source code, HSMs, cloud key services and devices without an LEA agent**, such as most network equipment.
- **A CBOM file.** The rules collect the data but do not write the file. LEA 2.3.6 and later exports a CycloneDX 1.6 cryptographic bill of materials for Linux hosts from its **Cryptography** tab.

### Where to start

1. Add the inventory rules and `Trusted Root CA Inventory` to all hosts.
2. Add the capability and configuration rules, and start with hosts that handle data that must stay secret beyond 2030.
3. Fix what is weak today: old protocols, short keys, SHA-1 signatures.
4. Upgrade the libraries, switch on hybrid key exchange, then activate the TLS handshake rules on a few hosts to confirm it.

The `std:NIST_PQC` section of [MAPPINGS.md](MAPPINGS.md) lists the current rules.

## Trusted root CAs

`Trusted Root CA Inventory` lists the root CAs that Linux, macOS and Windows hosts trust, with the SHA-256 fingerprint of each. It ships without an expect block, because only you know which CAs your organization approves. The rule description explains step by step how to add an expect block that fails on any CA outside your approved list.

## Contributing

Contributions of new rules, fixes and mapping corrections are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). To report a security issue, see [SECURITY.md](SECURITY.md).

## Disclaimer

Framework mappings in this repository are informative. They are not an official CIS Benchmark, are not endorsed by the Center for Internet Security or any other standards body, and passing these rules is not an audit opinion or a certification under any framework. Validate the rules and mappings against your own requirements before relying on them.

"CIS" and "CIS Controls" are trademarks of the Center for Internet Security, Inc. Other framework names are the property of their respective owners.

## License

Apache License 2.0. See [LICENSE](LICENSE).
