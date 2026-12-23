# Generator and tests for the application service rules

The rules in the category `application_services` are generated. Edit the Python source, not the JSON files. User documentation: [docs/application-services.md](../../docs/application-services.md).

## Files

- `lib.py`: command template, expect blocks, tag sets, JSON output. `win=` adds a Windows block, `only=` limits a rule to one system.
- `pg.py`, `maria.py`, `redis.py`, `bao.py`, `mssql.py`, `oracle.py`, `gitlab.py`, `hana.py`: one engine each. `logins.py`: default logins. `columns.py`: sensitive column names. Generate from the repository root, for example `python3 tools/application_services/pg.py .`, then run `python3 tools/build_mappings.py`.
- `uids.json`: rule name to uid. Keep it: losing it gives rules new uids. When you rename a rule, move its uid to the new name and add `former_names`.
- `*_setup.sql`, `bao_setup.hcl`: used by the tests and copied into the documentation. Change both together.
- `t.py`, `test_*.py`: run the rules as user `lea` in a container and judge the output in the same order as the LEA server (`not_re`, `re`, `unknown_re`). They create and remove containers named `lea-app-*`.

## Tests

Pull the images first.

```sh
cd tools/application_services
python3 test_shells.py oraclelinux:7-slim alpine:3 debian:12-slim   # shell errors on old and small shells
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

"coverage gap" lines for version, checksum and TLS rules are expected: each needs another server version, and together the versions cover them. SQL Server, Oracle and GitLab need about 30 GB of disk and 16 GB of memory for Docker: test one at a time. An amd64 machine runs all images without emulation.

## Decisions

- Missing client, refused login or missing right: *Could not check*. Service not running: pass.
- No rule per engine for the post-quantum handshake: Local TLS Services Negotiate Hybrid Post-Quantum Key Exchange already tests it.
- Approved accounts are `internal` parameters used as a regular expression in the expect block.

## Lessons

- Catalog views often hide rows instead of raising an error. Test the right first, then query.
- A plain account cannot read some settings. Expose exactly those through a function or view with owner rights instead of granting a broad role.
- Read the output of passing checks too. A broken `pg_hba.conf` first passed, because PostgreSQL keeps the old rules in that case.
- Servers print booleans as `ON/OFF` or `0/1` depending on the version: accept both.
- Windows ends lines with `\r\n`: a `$` in `not_re` then never matches and a violation passes. `lib.py` rewrites it to `\r?$` for rules with a Windows block.
- bash 4.2 (RHEL 7) can fail on `case` inside `$( )`, and only when the code runs. Write the patterns as `(a) ...;; (b) ...;;` when `test_shells.py` reports a syntax error.
