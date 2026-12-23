# Application service rules

The rules in the category `application_services` log in to a service on the host and query the policy it enforces: accounts, privileges, authentication, encryption. They see what files and ports do not show, for example a role that still has an MD5 password hash.

All of them ship **inactive**, because each one needs a login that you create first. The rules in [Default logins](#default-logins) need none: they are inactive because they cause failed logins.

## What was tested

Each rule was run against a real server until it had passed, failed and reported *Could not check*, except where the table says otherwise.

| Engine | Tested with | Not tested |
|---|---|---|
| PostgreSQL | 13, 16, 18 | |
| MariaDB | 10.6, 11.8 | |
| Redis | 8 | Valkey |
| OpenBao | 2.5.0, 2.7.4 | HashiCorp Vault (not covered) |
| SQL Server | 2017, 2022, 2025 on Linux; the PowerShell commands with PowerShell 7 on Linux | A Windows host, Windows PowerShell 5.1, integrated login, a certificate file. The release rule was not seen to fail, the Windows authentication rule not seen to pass |
| Oracle Database | 18c XE, 26ai Free | 19c, 21c, a database without containers, TCPS, wallet login |
| GitLab | 19.7.0 Community Edition | HTTPS with a CA file, a release out of maintenance |
| SAP HANA | Nothing: only the shell code and patterns, with a stand-in for `hdbsql` | All of it |

All Linux commands also ran through a LEA server and its agents on Oracle Linux 7 to 9, Rocky Linux 8, openSUSE Leap 15.3, Ubuntu 22.04 and 24.04 and Alpine. Those hosts ran none of the services; three further hosts ran PostgreSQL, MariaDB and Redis.

## Setting up an engine

1. Create the check account on the service with the script below. It gets only the rights the rules need.
2. Set the connection parameters (next section).
3. Activate the rule *... Check Account Logs In With Least Privilege* on the hosts and wait for it to pass.
4. Activate the other rules of the engine.

## Parameters and secrets

Host, port, user, password, client path and similar settings are rule parameters of the type `environment`. You can set them in two places:

- **As LEA environment variables on a host or group** (recommended): enter the login once, and every rule of the engine uses it. Mark the password as secret. These values win over the rule's own.
- **On the rule**: applies to all hosts that run the rule.

Passwords and tokens are secret parameters: LEA hides them in the console, replaces them with `********` in stored output and does not send these rules to hosts in probation. The rules never put them in command arguments. Prefer a login without a password where the engine offers one.

## Results

| Situation | Result |
|---|---|
| The service does not run on the host | Pass (`LEA_RULE_no_service`) |
| Client program missing, login refused, grant missing, query failed | *Could not check* |
| The query ran and found a violation | Fail |

The rules run once a day (`cycle` 86400). Each rule logs in separately, so one wrong password causes one failed login per active rule and day. If the service locks accounts after failed logins, exempt the check account or allow for that number, and accept its login only from the host itself.

## PostgreSQL

Supported: PostgreSQL 10 and later. The host needs `psql`.

| Parameter | Default | Meaning |
|---|---|---|
| `APP_PG_BIN` | `psql` | Client program, name or full path |
| `APP_PG_HOST` | `/var/run/postgresql` | Socket directory or host name |
| `APP_PG_PORT` | `5432` | Port |
| `APP_PG_USER` | `lea` | Database role |
| `APP_PG_DATABASE` | `postgres` | Database to connect to; run the setup script in the same one |
| `APP_PG_SSLMODE` | `prefer` | libpq `sslmode` for TCP connections; use `verify-full` when the host is not local |
| `APP_PG_SSLROOTCERT` | empty | CA file for `verify-ca` and `verify-full` |
| `APP_PG_PASSWORD` (secret) | empty | Password; empty means peer login or the agent user's `.pgpass` |

Run as a superuser in the database named by `APP_PG_DATABASE`:

```sql
CREATE ROLE lea LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 5;
CREATE SCHEMA lea_check;
REVOKE ALL ON SCHEMA lea_check FROM PUBLIC;
GRANT USAGE ON SCHEMA lea_check TO lea;
CREATE FUNCTION lea_check.password_methods() RETURNS TABLE (rolname text, method text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT a.rolname::text, CASE WHEN a.rolpassword LIKE 'SCRAM-SHA-256$%' THEN 'scram-sha-256' WHEN a.rolpassword LIKE 'md5%' THEN 'md5' ELSE 'other' END
  FROM pg_authid a WHERE a.rolpassword IS NOT NULL $$;
REVOKE ALL ON FUNCTION lea_check.password_methods() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lea_check.password_methods() TO lea;
CREATE FUNCTION lea_check.settings() RETURNS TABLE (name text, value text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT s.name, s.setting FROM pg_settings s WHERE s.name IN ('ssl_min_protocol_version', 'ssl_groups', 'ssl_ecdh_curve', 'shared_preload_libraries') $$;
REVOKE ALL ON FUNCTION lea_check.settings() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lea_check.settings() TO lea;
GRANT SELECT ON pg_hba_file_rules TO lea;
GRANT EXECUTE ON FUNCTION pg_hba_file_rules() TO lea;
```

The two functions run with their owner's rights. `password_methods()` returns role names and hash types, never a hash; `settings()` returns four settings that ordinary roles cannot read. The rule parameter `PG_ALLOWED_SUPERUSERS` names approved superusers.

**Login without a password:** the agent runs as the operating system user `lea`, so a `peer` line in `pg_hba.conf` is enough. Put it above other `local` lines that match, then reload:

```
local   postgres   lea   peer
```

**Login with a password:** set one with `\password lea` in `psql`, then set `APP_PG_HOST` to `127.0.0.1` and `APP_PG_PASSWORD`.

## MariaDB

Tested with 10.6 and 11.8. The host needs the `mariadb` client. MySQL is not supported: its account tables differ.

| Parameter | Default | Meaning |
|---|---|---|
| `APP_MARIADB_BIN` | `mariadb` | Client program, name or full path (`mysql` on old releases) |
| `APP_MARIADB_SOCKET` | `/run/mysqld/mysqld.sock` | Socket file, used while `APP_MARIADB_HOST` is empty |
| `APP_MARIADB_HOST` | empty | Host name for a TCP connection |
| `APP_MARIADB_PORT` | `3306` | Port for TCP |
| `APP_MARIADB_USER` | `lea` | Database user |
| `APP_MARIADB_SSL_CA` | empty | CA file; when set, TLS and a valid certificate are required |
| `APP_MARIADB_PASSWORD` (secret) | empty | Password; empty means `unix_socket` login |

The rule parameters `MARIADB_ALLOWED_ADMINS` and `MARIADB_ALLOWED_REMOTE_ADMINS` name approved accounts. Run as root:

```sql
CREATE DATABASE lea_check;
CREATE SQL SECURITY DEFINER VIEW lea_check.accounts AS
SELECT User AS user, Host AS host,
  COALESCE(JSON_VALUE(Priv, '$.account_locked') IN ('true', '1'), 0) AS locked,
  COALESCE(JSON_VALUE(Priv, '$.plugin'), '') IN ('', 'mysql_native_password', 'mysql_old_password', 'ed25519', 'parsec')
    AND COALESCE(JSON_VALUE(Priv, '$.authentication_string'), '') = '' AS no_password,
  CONCAT_WS(' ', IF(COALESCE(JSON_VALUE(Priv, '$.authentication_string'), '') = 'invalid', NULL, JSON_VALUE(Priv, '$.plugin')),
    JSON_EXTRACT(Priv, '$.auth_or[*].plugin')) AS plugins,
  (CAST(COALESCE(JSON_VALUE(Priv, '$.access'), 0) AS UNSIGNED) & (128 | 512 | 1024 | 32768 | 33554432)) > 0 AS admin,
  COALESCE(JSON_VALUE(Priv, '$.ssl_type'), 0) > 0 AS tls_required
FROM mysql.global_priv WHERE COALESCE(JSON_VALUE(Priv, '$.is_role'), 'false') NOT IN ('true', '1');
CREATE SQL SECURITY DEFINER VIEW lea_check.`databases` AS SELECT SCHEMA_NAME AS name FROM information_schema.SCHEMATA;
CREATE USER lea@localhost IDENTIFIED VIA unix_socket WITH MAX_USER_CONNECTIONS 5;
GRANT SELECT ON lea_check.* TO lea@localhost;
```

The views run with their owner's rights and return account facts, never a hash. The account logs in through the socket as the operating system user `lea`. For a password login over TCP, create `lea@'127.0.0.1'` with a password and the same grant.

## Redis and Valkey

Tested with Redis 8. Needs `redis-cli` (or `valkey-cli`) and Redis 7 or Valkey; Redis 6 is untested.

| Parameter | Default | Meaning |
|---|---|---|
| `APP_REDIS_BIN` | `redis-cli` | Client program, name or full path |
| `APP_REDIS_HOST` | `127.0.0.1` | Host name |
| `APP_REDIS_PORT` | `6379` | Port |
| `APP_REDIS_SOCKET` | empty | Socket file; when set, host and port are not used |
| `APP_REDIS_TLS` | `no` | `yes` connects with TLS |
| `APP_REDIS_CACERT` | empty | CA file for TLS |
| `APP_REDIS_USER` | `lea` | ACL user, used together with a password |
| `APP_REDIS_PASSWORD` (secret) | empty | Password; empty connects as the default user |

The rule parameter `REDIS_ALLOWED_ADMINS` names approved administrators. Create the account in `redis-cli` with a password of your own, then `ACL SAVE` or add it to the configuration:

```
ACL SETUSER lea on >YOUR_PASSWORD resetkeys resetchannels -@all +config|get +acl|list +acl|whoami +info
```

`CONFIG GET` can also read `requirepass`, so protect this password like an administrator's. The rules replace password hashes with `REDACTED` on the host.

## OpenBao

Tested with 2.5 and 2.7. The host needs the `bao` client, which is the same program as the server. HashiCorp Vault is not covered. The rules look at one namespace.

| Parameter | Default | Meaning |
|---|---|---|
| `APP_BAO_BIN` | `bao` | Client program, name or full path |
| `APP_BAO_ADDR` | `https://127.0.0.1:8200` | Server URL |
| `APP_BAO_CACERT` | empty | CA file for the server certificate |
| `APP_BAO_TLS_SERVER_NAME` | empty | Host name expected in the certificate when it differs from the URL |
| `APP_BAO_NAMESPACE` | empty | Namespace; empty means root |
| `APP_BAO_TOKEN_FILE` | empty | File that holds the token; used while `APP_BAO_TOKEN` is empty |
| `APP_BAO_TOKEN` (secret) | empty | Token; empty means the token file, or `~/.vault-token` of the agent user |

| Rule parameter | Default | Meaning |
|---|---|---|
| `BAO_MAX_TOKEN_TTL` | `2764800` | Longest accepted token lifetime in seconds (32 days, the OpenBao default) |
| `BAO_MIN_UNSEAL_SHARES` | `3` | Lowest accepted number of key shares needed to unseal |
| `BAO_MAX_TOKENS` | `500` | Most tokens the root token rule looks up; above it the rule reports *Could not check* |

Save this policy as `lea-check.hcl`:

```hcl
path "sys/audit" { capabilities = ["read", "sudo"] }
path "sys/auth" { capabilities = ["read"] }
path "sys/config/state/sanitized" { capabilities = ["read"] }
path "auth/token/accessors" { capabilities = ["list", "sudo"] }
path "auth/token/lookup-accessor" { capabilities = ["update"] }
path "identity/mfa/login-enforcement" { capabilities = ["list"] }
path "identity/mfa/login-enforcement/+" { capabilities = ["read"] }
```

Then, as an administrator:

```sh
bao policy write lea-check lea-check.hcl
bao token create -policy=lea-check -orphan -period=48h -display-name=lea
```

The token can list token accessors and look up their details, but cannot read a secret, create a token or revoke one. The rules never print a token or an accessor.

A periodic token expires when nobody renews it. Either renew it from a timer (`bao token renew`), or let `bao agent` log in and write its token to a sink file that only the agent user can read, and name that file in `APP_BAO_TOKEN_FILE`. An expired token shows as *Could not check*, not as a pass.

## SQL Server

For SQL Server on Linux and Windows. Tested with 2017, 2022 and 2025 on Linux. **The Windows commands were tested only in PowerShell 7 on Linux against the same servers, not on a Windows host.** SQL Server Uses Windows Authentication Only runs on Windows hosts only, and was never seen to pass, because no server without mixed mode was available.

The host needs `sqlcmd` (17 or 18). On Linux it is usually `/opt/mssql-tools18/bin/sqlcmd`.

| Parameter | Default | Meaning |
|---|---|---|
| `APP_MSSQL_BIN` | `sqlcmd` | Client program, name or full path |
| `APP_MSSQL_SERVER` | `localhost` | Host name, with `\instance` for a named instance |
| `APP_MSSQL_PORT` | empty | TCP port; empty means the default port or instance name lookup |
| `APP_MSSQL_USER` | empty | SQL login; empty means integrated login as the agent account |
| `APP_MSSQL_TRUST_CERT` | `no` | `yes` accepts a server certificate that cannot be verified. New servers have a self-signed one: use `yes` only for a connection inside the host |
| `APP_MSSQL_SERVER_CERT` | empty | Server certificate file to compare with (`sqlcmd -J`, version 18; not tested) |
| `APP_MSSQL_PASSWORD` (secret) | empty | Password of the SQL login |

| Rule parameter | Default | Meaning |
|---|---|---|
| `MSSQL_ALLOWED_ADMINS` | `sa\|NT SERVICE\\[^ ]+` | Approved administrators as a regular expression; write a backslash twice |
| `MSSQL_UNENCRYPTED_DATABASES` | `none` | Databases that may stay unencrypted, as a regular expression |
| `MSSQL_MAX_BACKUP_HOURS` | `48` | Oldest accepted full or differential backup in hours |

Run as an administrator, with a password of your own:

```sql
USE master;
CREATE LOGIN lea WITH PASSWORD = 'YOUR_PASSWORD', CHECK_POLICY = ON;
IF CAST(SERVERPROPERTY('ProductMajorVersion') AS int) >= 16
  EXEC('GRANT VIEW ANY SECURITY DEFINITION, VIEW SERVER SECURITY STATE, VIEW SERVER PERFORMANCE STATE TO lea');
ELSE
  EXEC('GRANT VIEW ANY DEFINITION, VIEW SERVER STATE TO lea');
GO
USE msdb;
CREATE USER lea FOR LOGIN lea;
GRANT SELECT ON dbo.backupset TO lea;
GO
```

The rights let the login see definitions and server state, not table data. Each rule tests its rights first: SQL Server otherwise hides rows without an error, and a missing right would look like a pass.

**Integrated login on Windows:** leave `APP_MSSQL_USER` empty and create the login for the account the agent runs as instead: `CREATE LOGIN [NT AUTHORITY\SYSTEM] FROM WINDOWS`, with the same grants. An agent that runs as an administrator may already be a member of sysadmin; the least privilege rule then fails.

## Oracle Database

Tested with 18c (Express Edition) and 26ai (Free). Written for 12.2 and later; 19c and 21c were not tested. The host needs `sqlplus`.

| Parameter | Default | Meaning |
|---|---|---|
| `APP_ORACLE_BIN` | `sqlplus` | Client program, name or full path |
| `APP_ORACLE_HOME` | empty | Oracle home; when set, its `bin` and `lib` directories are used |
| `APP_ORACLE_HOST` | `localhost` | Host name |
| `APP_ORACLE_PORT` | `1521` | Listener port |
| `APP_ORACLE_SERVICE` | empty | Service name of the root container (or of a database without containers); empty means a local connection to `APP_ORACLE_SID` |
| `APP_ORACLE_SID` | empty | Instance name for a local connection |
| `APP_ORACLE_CONNECT` | empty | Connect identifier from `tnsnames.ora`, for TCPS or a wallet; used instead of host, port and service (not tested) |
| `APP_ORACLE_TNS_ADMIN` | empty | Directory with `tnsnames.ora` and `sqlnet.ora` |
| `APP_ORACLE_USER` | `c##lea` | Database user |
| `APP_ORACLE_PASSWORD` (secret) | empty | Password without double quotes; empty means an external login or a wallet |

| Rule parameter | Default | Meaning |
|---|---|---|
| `ORACLE_ALLOWED_ADMINS` | `SYS\|SYSTEM\|SYSBACKUP\|SYSDG\|SYSKM` | Approved administrators as a regular expression |
| `ORACLE_ALLOWED_PRIVILEGED` | `none` | Users and roles that may hold ANY and similar privileges |
| `ORACLE_MAX_FAILED_LOGINS` | `10` | Most failed logins a password profile may allow |
| `ORACLE_MAX_BACKUP_HOURS` | `48` | Oldest accepted RMAN backup in hours |
| `ORACLE_MAX_UNUSED_DAYS` | `90` | Days without login after which an account counts as unused |
| `ORACLE_ALLOWED_UNUSED` | `none` | Accounts that may stay unused |
| `ORACLE_UNENCRYPTED_TABLESPACES` | `none` | Tablespaces that may stay unencrypted |

Connect to the root container as SYSDBA and run, with a password of your own:

```sql
CREATE USER c##lea IDENTIFIED BY "YOUR_PASSWORD" CONTAINER = ALL;
GRANT CREATE SESSION TO c##lea CONTAINER = ALL;
BEGIN
  FOR v IN (SELECT column_value AS name FROM TABLE(sys.odcivarchar2list(
    'CDB_USERS', 'CDB_USERS_WITH_DEFPWD', 'CDB_ROLE_PRIVS', 'CDB_SYS_PRIVS', 'CDB_TAB_PRIVS', 'CDB_ROLES', 'CDB_PROFILES', 'CDB_TABLESPACES',
    'AUDIT_UNIFIED_POLICIES', 'AUDIT_UNIFIED_ENABLED_POLICIES', 'V_$CONTAINERS', 'V_$DATABASE', 'V_$INSTANCE', 'V_$PARAMETER', 'V_$PWFILE_USERS',
    'V_$RMAN_BACKUP_JOB_DETAILS', 'V_$SESSION', 'V_$SESSION_CONNECT_INFO'))) LOOP
    EXECUTE IMMEDIATE 'GRANT SELECT ON sys.' || v.name || ' TO c##lea CONTAINER = ALL';
  END LOOP;
END;
/
ALTER USER c##lea SET CONTAINER_DATA = ALL CONTAINER = CURRENT;
```

The user can read these dictionary views and nothing else. From the root container it covers all open pluggable databases. The last statement matters: without it Oracle shows only the root container and no error. The rules test for this and report *Could not check*.

For a database without containers, create the user as `lea` without the `CONTAINER` clauses, leave out the last statement and set `APP_ORACLE_USER` (not tested).

The rule for password profiles judges this user too, so give it a profile with a lockout and a verify function. sqlplus gets the login over standard input, never as an argument.

## GitLab

For self-managed GitLab. Tested with GitLab 19.7 (Community Edition, HTTP inside the host). The host needs `curl`; Linux packages bring one in `/opt/gitlab/embedded/bin/curl`.

| Parameter | Default | Meaning |
|---|---|---|
| `APP_GITLAB_CURL` | `curl` | curl program, name or full path |
| `APP_GITLAB_URL` | `https://localhost` | Base URL without a slash at the end; the name must match the certificate |
| `APP_GITLAB_CACERT` | empty | CA file for the server certificate |
| `APP_GITLAB_TOKEN_FILE` | empty | File that holds the token; used while `APP_GITLAB_TOKEN` is empty |
| `APP_GITLAB_TOKEN` (secret) | empty | Personal access token of an administrator with the scope `read_api` |

| Rule parameter | Default | Meaning |
|---|---|---|
| `GITLAB_ALLOWED_ADMINS` | `root\|lea` | Approved administrators as a regular expression |
| `GITLAB_2FA_EXCEPTIONS` | `none` | Administrators that may do without two-factor authentication |
| `GITLAB_MIN_PASSWORD_LENGTH` | `12` | Lowest accepted minimum password length |
| `GITLAB_MIN_RSA_BITS` | `3072` | Lowest accepted RSA key size for SSH keys |
| `GITLAB_MIN_RELEASE` | `19.5` | Oldest release that still gets security fixes. **Raise it every month**: GitLab patches the current release and the two before it |

GitLab shows its settings only to administrators, so there is no low-privilege login for these rules:

1. Create a user `lea` as an administrator, with a random password and two-factor authentication.
2. As this user, create a personal access token with the scope `read_api` and an expiry date. Add the scope `admin_mode` when Admin Mode is on.

**This token can read every project on the server, including private code.** It cannot change anything. Protect it like an administrator password, let it expire, and leave these rules out where that risk is too high. After the expiry date the rules report *Could not check*.

The settings contain secrets of other services. The rules print only the settings they judge, plus user names of administrators and numbers of tokens without an expiry date.

## SAP HANA

**Not tested against a live server.** The rules were written from SAP's SQL Reference Guide and Security Checklists for 2.0 SPS07. The shell part and the patterns were tested with a stand-in for `hdbsql`, the SQL and the `hdbsql` options were not. Read the output of every rule on one host before you rely on it.

The host needs `hdbsql` and a key in the secure user store. There is no password parameter: `hdbsql -p` would show the password in the process list.

| Parameter | Default | Meaning |
|---|---|---|
| `APP_HANA_BIN` | `hdbsql` | Client program, name or full path, for example `/usr/sap/SID/HDB00/exe/hdbsql` |
| `APP_HANA_KEY` | `LEA` | Key in the user store that holds host, port, user and password |
| `APP_HANA_HOME` | empty | Home directory that contains the user store (`.hdb`); empty means the home of the agent user |
| `APP_HANA_TLS` | `no` | `yes` connects with TLS |
| `APP_HANA_CACERT` | empty | CA file for TLS |

| Rule parameter | Default | Meaning |
|---|---|---|
| `HANA_ALLOWED_ADMINS` | `none` | Users and roles that may hold critical privileges, as a regular expression |
| `HANA_MIN_PASSWORD_LENGTH` | `12` | Lowest accepted minimum password length |
| `HANA_MAX_FAILED_LOGINS` | `10` | Most failed logins the policy may allow |
| `HANA_MAX_BACKUP_HOURS` | `48` | Oldest accepted data backup in hours |

As an administrator of the database, with a password of your own:

```sql
CREATE USER LEA PASSWORD "YOUR_PASSWORD" NO FORCE_FIRST_PASSWORD_CHANGE;
GRANT CATALOG READ TO LEA;
```

Then store the login as the operating system user the agent runs as; without a password on the command line, `hdbuserstore` asks for it:

```sh
hdbuserstore SET LEA "localhost:30015" LEA
```

`CATALOG READ` shows the system views unfiltered, but no table data. Without it SAP HANA hides rows and reports no error, so the rules test for it and report *Could not check*. One key covers one database: use the port of the tenant, or of the system database.

## Default logins

Five rules try anonymous and well-known default logins: Default Logins Refused by PostgreSQL, MariaDB, Redis and SQL Server, and Default Tokens Refused by OpenBao. Oracle Database has its own rule that needs no login attempt (Oracle Database Accounts Without Default Passwords). GitLab and SAP HANA are not covered.

- **They need no check account**, only the client program and the connection parameters of the engine. PostgreSQL and MariaDB use `APP_PG_LOGIN_HOST` and `APP_MARIADB_LOGIN_HOST` (default `127.0.0.1`) instead of the socket, because the agent could log in there as itself.
- **Every run causes up to four failed logins.** Tell the people who watch the server's log first. On Windows the account policy may lock `sa`.
- They stop at the first accepted login and print which attempt it was, never the password. The passwords they try are in the rule and are public knowledge.

## Sensitive column names

Five rules named Columns With Sensitive Names Reviewed in ... (PostgreSQL, MariaDB, SQL Server, Oracle Database, SAP HANA) list columns whose names suggest personal data, payment data or secrets. They read the catalog, never a table. A rule fails until every column found is on the reviewed list. The SAP HANA rule was not tested against a live server.

| Rule parameter | Meaning |
|---|---|
| `SENSITIVE_COLUMN_WORDS` | Words that match anywhere in a name, comma-separated, lower case; underscores are ignored |
| `SENSITIVE_COLUMN_PARTS` | Short words that match only a whole part between underscores: `ssn` finds `customer_ssn`, not `classname` |
| `SENSITIVE_COLUMNS_REVIEWED` | Reviewed columns as a regular expression on the full name in the output, for example `shop\.public\.users\..*` |

The check account of the engine needs one more right, except for PostgreSQL and SAP HANA. These rights show the names of all tables and columns, so grant them only when you use the rule:

```sql
-- MariaDB, as root
CREATE SQL SECURITY DEFINER VIEW lea_check.`columns` AS
  SELECT TABLE_SCHEMA AS table_schema, TABLE_NAME AS table_name, COLUMN_NAME AS column_name FROM information_schema.COLUMNS;

-- SQL Server, as an administrator
GRANT CONNECT ANY DATABASE, VIEW ANY DEFINITION TO lea;

-- Oracle Database, in the root container as SYSDBA
GRANT SELECT ON sys.cdb_tab_columns TO c##lea CONTAINER = ALL;
```

On SQL Server `CONNECT ANY DATABASE` lets the login enter every database but not read tables.
