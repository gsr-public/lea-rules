# Handoff: application service rules

Working notes for whoever continues the branch `application-services`. Delete this file before merging.

## Goal

Rules that log in to a service on the host with a least-privilege account and query the policy it enforces. All ship inactive. Every connection setting is a parameter, every password or token a secret parameter. User documentation: [application-services.md](application-services.md).

Engines, in this order: PostgreSQL, MariaDB, Redis, OpenBao, SQL Server, Oracle, GitLab, SAP HANA (all done).

## Done

- Category `application_services` in the schema, README and CONTRIBUTING.
- 50 rules in `rules/linux/application_services`: PostgreSQL 15, MariaDB 14, Redis 10, OpenBao 11.
- Setup scripts, parameters and result meanings for the three engines in `docs/application-services.md`.
- Tested against real servers in containers, on 2026-12-23 and 24: PostgreSQL 13, 16, 18; MariaDB 10.6, 11.8; Redis 8. 290 checks, 0 problems. Every rule was seen to pass, fail and report *Could not check*, and no planted password or hash appeared in the output.
- OpenBao, 11 rules (`bao.py`, `bao_setup.hcl`, `test_bao.py`), tested on 2026-12-24 against 2.5.0 and 2.7.4 with a restricted token.
- SQL Server, 13 rules (`mssql.py`, `mssql_setup.sql`, `test_mssql.py`): 12 in `rules/multi`, 1 in `rules/windows`. Tested on 2026-12-24 against 2017, 2022 and 2025 on Linux; the PowerShell commands ran in PowerShell 7 on Linux with a stand-in for `Get-Service`. Still open: a real Windows host, Windows PowerShell 5.1, integrated login, `-J`.
- Oracle, 14 rules (`oracle.py`, `oracle_setup.sql`, `test_oracle.py`), tested on 2026-12-24 against 26ai Free and 18c XE. Together they cover pass, fail and *Could not check* of every rule: 10G hashes and an unsupported release need 18c, a backup needs the regular image (the slim one has no `rman`). Still open: 19c, a database without containers, TCPS, wallet login.
- GitLab, 12 rules (`gitlab.py`, `test_gitlab.py`), tested on 2026-12-24 against 19.7.0 Community Edition. Still open: HTTPS with a CA file, an old GitLab release (the release rule failed only through its parameter).
- SAP HANA, 10 rules (`hana.py`, `hana_setup.sql`, `test_hana.py`). **Not tested against a live server.** View and column names, the ini parameters and the release dates come from SAP documents (SQL Reference 2.0 SPS07, Security Checklists 2.0 SPS07, Release and Maintenance Strategy). The `hdbsql` options are from memory and community pages. The test uses a stand-in for `hdbsql`.
- Default logins, 5 rules (`logins.py`), and column names, 5 rules (`columns.py`, `columns_setup.sql`). `test_optin.py` tests both on all engines; the SAP HANA one only with the stand-in.
- `origin/main` with the post-quantum rules is merged in.
- The `Validate rules` checks pass.

## How it is built

The rule files are generated. Edit the Python source, not the JSON:

- `tools/application_services/lib.py`: command template, expect blocks, tag sets, JSON output. `win=` adds a Windows block, `only=` limits a rule to one system.
- `pg.py`, `maria.py`, `redis.py`: one engine each. Generate from the repository root: `python3 tools/application_services/pg.py .`
- `uids.json`: rule name to uid. Keep it: losing it gives rules new uids. When renaming a rule, move its uid to the new name and add `former_names`.
- `pg_setup.sql`, `maria_setup.sql`: used by the tests and copied into the documentation. Change both together.
- `t.py`, `test_*.py`: run the rules as user `lea` in a container and judge the output with the same order as the LEA server (`not_re`, `re`, `unknown_re`).

Run the tests (images must be pulled first):

```sh
cd tools/application_services
python3 test_pg.py postgres:18-alpine    # also 16-alpine, 13-alpine
python3 test_maria.py mariadb:11         # also 10.6
python3 test_redis.py                    # redis:8-alpine
python3 test_bao.py openbao/openbao:latest    # also 2.5.0
python3 test_mssql.py mcr.microsoft.com/mssql/server:2022-latest powershell-linux-x64.tar.gz   # also 2017, 2025; amd64, runs under emulation on arm64
python3 test_oracle.py gvenzl/oracle-free:slim    # also gvenzl/oracle-free:latest and gvenzl/oracle-xe:18-slim (amd64)
python3 test_gitlab.py gitlab/gitlab-ce:latest      # --reuse keeps the server for the next run
python3 test_hana.py                            # stand-in for hdbsql, no server
python3 test_optin.py powershell-linux-x64.tar.gz    # all engines at once
```

"coverage gap" lines for version, checksum and TLS rules are expected: each needs another server version, and together the versions cover them.

## Decisions

- Missing client, refused login or missing right: *Could not check*. Service not running: pass.
- Checks that try anonymous or vendor-default logins, and the scan for sensitive column names: inactive; they need explicit activation.
- No rule per engine for the post-quantum handshake: Local TLS Services Negotiate Hybrid Post-Quantum Key Exchange already tests it. Only PostgreSQL has a rule for the configured groups.
- Approved accounts are `internal` parameters used as a regular expression in the expect block.

## Lessons

- A plain account cannot read some settings. Expose exactly those through a function or view with owner rights instead of granting a broad role.
- Servers print booleans as `ON/OFF` or `0/1` depending on the version: accept both.
- Read the output of passing checks too. A broken `pg_hba.conf` first passed, because PostgreSQL keeps the old rules in that case.

- Windows output ends lines with `\r\n`: a `$` in `not_re` then never matches and a violation passes. `lib.py` rewrites it to `\r?$` for rules with a Windows block, and the test runner feeds `\r\n`.
- Catalog views often hide rows instead of raising an error. Test the right first, then query.

## Next

8. Run all rules through a real LEA agent and server with the rule harness of the LEA repository. So far they ran only in the test runner here.
9. Regenerate `MAPPINGS.md`, add the `CHANGELOG.md` entry and update the rule count. Add `cat:application_services` to the tag catalog of the LEA repository.
10. Review: the tag sets in `lib.py` include controls no other rule uses yet (for example `CIS_Controls_v8:11.2`, `NIST_800-53:CP-9`, `DORA:Art12`, `SOC2:A1.2`), and the end-of-support dates in the version rules, above all MariaDB 12.x, were written from memory and need checking against the vendors' pages.

## Test machine

Test one large engine at a time and remove its image afterwards. Oracle, SQL Server and GitLab together filled the disk of the first machine and turned Docker's storage read-only. Plan for about 30 GB free and 16 GB of memory for Docker. An amd64 machine runs all available images without emulation.
