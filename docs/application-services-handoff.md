# Handoff: application service rules

Working notes for whoever continues the branch `application-services`. Delete this file before merging.

## Goal

Rules that log in to a service on the host with a least-privilege account and query the policy it enforces. All ship inactive. Every connection setting is a parameter, every password or token a secret parameter. User documentation: [application-services.md](application-services.md).

Engines, in this order: PostgreSQL, MariaDB, Redis (done), then OpenBao, SQL Server, Oracle, GitLab, SAP HANA.

## Done

- Category `application_services` in the schema, README and CONTRIBUTING.
- 39 rules in `rules/linux/application_services`: PostgreSQL 15, MariaDB 14, Redis 10.
- Setup scripts, parameters and result meanings for the three engines in `docs/application-services.md`.
- Tested against real servers in containers, on 2026-12-23 and 24: PostgreSQL 13, 16, 18; MariaDB 10.6, 11.8; Redis 8. 290 checks, 0 problems. Every rule was seen to pass, fail and report *Could not check*, and no planted password or hash appeared in the output.
- The `Validate rules` checks pass.

## How it is built

The rule files are generated. Edit the Python source, not the JSON:

- `tools/application_services/lib.py`: command template, expect blocks, tag sets, JSON output. It already has a hook for a Windows block (`win=`), not used or tested yet.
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
```

"coverage gap" lines for version, checksum and TLS rules are expected: each needs another server version, and together the versions cover them.

## Decisions

- Missing client, refused login or missing right: *Could not check*. Service not running: pass.
- Checks that try anonymous or vendor-default logins, and the scan for sensitive column names: wanted, inactive, not written yet.
- No rule per engine for the post-quantum handshake: Local TLS Services Negotiate Hybrid Post-Quantum Key Exchange already tests it. Only PostgreSQL has a rule for the configured groups.
- Approved accounts are `internal` parameters used as a regular expression in the expect block.

## Lessons

- A plain account cannot read some settings. Expose exactly those through a function or view with owner rights instead of granting a broad role.
- Servers print booleans as `ON/OFF` or `0/1` depending on the version: accept both.
- Read the output of passing checks too. A broken `pg_hba.conf` first passed, because PostgreSQL keeps the old rules in that case.

## Next

1. **Before merging:** this branch starts at `origin/main` (v1.9.2). The unreleased post-quantum work is a separate commit that was not on the remote when this was pushed. Merge after it: expect small conflicts in README, CONTRIBUTING and the schema's category list, and note that one PostgreSQL description refers to a rule from that commit.
2. **OpenBao** (`bao`, token as secret or token file): check token has no root policy, audit device enabled and not logging raw values, listener TLS, maximum token lifetime, unseal threshold or auto-unseal, no active root tokens, MFA for password logins. Never print token ids: read single fields of `lookup-self`.
3. **SQL Server** (`sqlcmd`, Linux and Windows, so `rules/multi`): check account rights, `sa` disabled, password policy on SQL logins, approved sysadmins, `xp_cmdshell` and similar options off, Windows authentication only, remote sessions encrypted, TRUSTWORTHY off, TDE, backup age, server audit, rights of `public`, supported version. Pass the password in `SQLCMDPASSWORD`; without a user, use integrated login. The image is amd64 only.
4. **Oracle** (`sqlplus`, login over stdin): check account rights, default passwords, approved DBA and SYSDBA accounts, profile limits, 10G password versions, PUBLIC execute rights, ANY privileges, unified auditing, security parameters, network encryption, TDE, backup age, unused accounts, supported version. sqlplus does not stop reliably on a failed connect, so rely on the `LEA_RULE_query_ok` marker, and check that the connect string never reaches the output. Test image: `gvenzl/oracle-free:slim`.
5. **GitLab** (REST API with `curl`, token over stdin): token scopes, sign-up, two-factor enforcement and administrators without it, public visibility, password length, SSH key types, requests to the local network, token expiry. The settings response contains secrets: print only the keys a rule needs.
6. **SAP HANA** (`hdbsql` with an `hdbuserstore` key, since `-p` would show the password in the process list): check account rights, `SYSTEM` deactivated, password policy, auditing, encryption of data, log and backup, enforced TLS, backup age, broad privileges, internal network interface. There is no test system: say "not tested against a live server" in the descriptions and the documentation.
7. The inactive login attempts and the column-name scan (see Decisions).
8. Run all rules through a real LEA agent and server with the rule harness of the LEA repository. So far they ran only in the test runner here.
9. Regenerate `MAPPINGS.md`, add the `CHANGELOG.md` entry and update the rule count. Add `cat:application_services` to the tag catalog of the LEA repository.
10. Review: the tag sets in `lib.py` include controls no other rule uses yet (for example `CIS_Controls_v8:11.2`, `NIST_800-53:CP-9`, `DORA:Art12`, `SOC2:A1.2`), and the end-of-support dates in the version rules, above all MariaDB 12.x, were written from memory and need checking against the vendors' pages.

## Test machine

Test one large engine at a time and remove its image afterwards. Oracle, SQL Server and GitLab together filled the disk of the first machine and turned Docker's storage read-only. Plan for about 30 GB free and 16 GB of memory for Docker. An amd64 machine runs all available images without emulation.
