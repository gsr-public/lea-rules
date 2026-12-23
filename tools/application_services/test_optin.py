"""Default logins and column names on all engines at once: python3 test_optin.py [POWERSHELL_TARBALL] [engine ...]
Uses its own throwaway containers (lea-app-x-*) and images that are already present; it pulls nothing."""
import t
from t import *
t.WIN_SHIM = "function Get-Service { [pscustomobject]@{Name='MSSQLSERVER';Status='Running'} }\n"
PS = next((a for a in sys.argv[1:] if a.endswith('gz')), None)
ONLY = [a for a in sys.argv[1:] if a.isalpha()]
L = rules('Default ')
K = rules('Columns With Sensitive Names Reviewed in ')
SETUP = {b.split('\n')[0].split(',')[0].strip(): b.split('\n', 1)[1] for b in (HERE / 'columns_setup.sql').read_text().split('-- ')[1:]}
TABLE = 'CREATE TABLE {}people (id int, customer_ssn varchar(20), Date_Of_Birth date, classname varchar(20))'

def param(rule, **kv):
    r = json.loads(json.dumps(rule))
    for p in r['parameters']: p['value'] = kv.get(p['name'], p['value'])
    return r

def expect(rule, want, title, c, env, osn='Linux', **kv):
    r = param(rule, **kv)
    o = run(r, c, env, osn)
    with LOCK: t._judge(title, osn, want, r, o, verdict(r, o, osn))
    return o['stdout']

def shared(k, c, env, osn='Linux'):
    """The table people has customer_ssn and Date_Of_Birth, which must be found, and classname, which must not."""
    o = expect(K[k], 'FAIL', k + ' columns', c, env, osn).lower()
    if not ('customer_ssn' in o and 'date_of_birth' in o and 'classname' not in o): raise AssertionError(o)
    expect(K[k], 'PASS', k + ' reviewed', c, env, osn, SENSITIVE_COLUMNS_REVIEWED=r'(?i:.*\.people\..*)')
    expect(K[k], 'PASS', k + ' empty lists', c, env, osn, SENSITIVE_COLUMN_WORDS='', SENSITIVE_COLUMN_PARTS=' ')
    expect(K[k], 'FAIL', k + ' own word', c, env, osn, SENSITIVE_COLUMN_WORDS='zzz, classname', SENSITIVE_COLUMN_PARTS='')

def pgsql():
    C, r = 'lea-app-x-pg', L['Logins Refused by PostgreSQL']
    up(C, '-e', 'POSTGRES_PASSWORD=' + PLANT, 'postgres:18-alpine')
    x(C, 'sh', '-c', ADDUSER)
    wait(lambda: sh('docker', 'exec', C, 'psql', '-h', '127.0.0.1', '-U', 'postgres', '-c', 'select 1').returncode == 0)
    def sql(q): return x(C, 'psql', '-X', '-q', '-v', 'ON_ERROR_STOP=1', user='postgres', input=q)
    def hba(method):
        x(C, 'sh', '-c', 'cat > "$PGDATA/pg_hba.conf"', user='postgres', input=f'local all all peer\nhost all all 127.0.0.1/32 {method}\n')
        sql('select pg_reload_conf();'); time.sleep(.5)
    hba('scram-sha-256')
    expect(K['PostgreSQL'], 'UNKNOWN', 'pg no role', C, {})
    sql((HERE / 'pg_setup.sql').read_text())
    expect(K['PostgreSQL'], 'PASS', 'pg no tables', C, {})
    expect(r, 'PASS', 'pg logins', C, {})
    expect(r, 'UNKNOWN', 'pg no server', C, {'APP_PG_PORT': '9'})
    expect(r, 'UNKNOWN', 'pg no client', C, {'APP_PG_BIN': '/nope'})
    sql("alter role postgres password 'password'"); expect(r, 'FAIL', 'pg default password', C, {})
    hba('trust'); expect(r, 'FAIL', 'pg trust', C, {})
    sql(TABLE.format('')); shared('PostgreSQL', C, {})
    sql("do $$ begin for i in 1..600 loop execute format('create table s%s (password text)', i); end loop; end $$")
    expect(K['PostgreSQL'], 'FAIL', 'pg more than 500, all reviewed', C, {}, SENSITIVE_COLUMNS_REVIEWED='.*')
    return C

def maria():
    C, r = 'lea-app-x-maria', L['Logins Refused by MariaDB']
    up(C, '-e', 'MARIADB_ROOT_PASSWORD=' + PLANT, 'mariadb:11')
    x(C, 'sh', '-c', ADDUSER)
    wait(lambda: sh('docker', 'exec', C, 'mariadb', '-h', '127.0.0.1', '--skip-ssl', '-uroot', '-p' + PLANT, '-e', 'select 1').returncode == 0)
    def sql(q): return x(C, 'mariadb', '-uroot', '-p' + PLANT, input=q)
    sql((HERE / 'maria_setup.sql').read_text())
    expect(K['MariaDB'], 'UNKNOWN', 'maria no view', C, {})
    sql(SETUP['MariaDB']); expect(K['MariaDB'], 'PASS', 'maria no tables', C, {})
    expect(r, 'PASS', 'maria logins', C, {})
    expect(r, 'UNKNOWN', 'maria no server', C, {'APP_MARIADB_PORT': '9'})
    sql("create user ''@'%'"); expect(r, 'FAIL', 'maria anonymous', C, {})
    sql("drop user ''@'%'; create user root@'127.0.0.1' identified by 'root'"); expect(r, 'FAIL', 'maria default password', C, {})
    sql('create database shop; ' + TABLE.format('shop.')); shared('MariaDB', C, {})
    return C

def redis():
    C, r = 'lea-app-x-redis', L['Logins Refused by Redis']
    for args, want in (([], 'FAIL'), (['--requirepass', 'redis'], 'FAIL'), (['--requirepass', PLANT], 'PASS')):
        up(C, 'redis:8-alpine', 'redis-server', *args); time.sleep(1.5)
        x(C, 'sh', '-c', ADDUSER); expect(r, want, 'redis', C, {})
    expect(r, 'UNKNOWN', 'redis no server', C, {'APP_REDIS_PORT': '9'})
    return C

def bao():
    C, r = 'lea-app-x-bao', L['Tokens Refused by OpenBao']
    for tok, want in (('root', 'FAIL'), (PLANT, 'PASS')):
        up(C, '--user', 'root', '--entrypoint', 'bao', 'openbao/openbao:latest', 'server', '-dev', '-dev-no-store-token', '-dev-root-token-id=' + tok); time.sleep(3)
        x(C, 'sh', '-c', ADDUSER); expect(r, want, 'bao token', C, {'APP_BAO_ADDR': 'http://127.0.0.1:8200'})
    expect(r, 'UNKNOWN', 'bao no server', C, {'APP_BAO_ADDR': 'http://127.0.0.1:9'})
    return C

def mssql():
    C, r, BIN = 'lea-app-x-mssql', L['Logins Refused by SQL Server'], '/opt/mssql-tools18/bin/sqlcmd'
    B = {'APP_MSSQL_BIN': BIN}; E = B | dict(APP_MSSQL_USER='lea', APP_MSSQL_PASSWORD=PLANT, APP_MSSQL_TRUST_CERT='yes')
    up(C, '--platform', 'linux/amd64', '-m', '4g', '-e', 'ACCEPT_EULA=Y', '-e', 'MSSQL_SA_PASSWORD=' + PLANT, 'mcr.microsoft.com/mssql/server:2022-latest')
    def sql(q, pw=PLANT, ok=True):
        o = sh('docker', 'exec', '-e', 'SQLCMDPASSWORD=' + pw, C, BIN, '-C', '-U', 'sa', '-b', '-Q', q)
        if ok: assert o.returncode == 0, o.stdout
        return o.returncode == 0
    wait(lambda: sql('select 1', ok=False), 120)
    x(C, 'sh', '-c', 'useradd -m lea; mkdir -p /opt/ps'); systems = ['Linux']
    if PS:
        sh('docker', 'cp', PS, f'{C}:/opt/ps/p.tgz'); systems.append('Windows')
        x(C, 'sh', '-c', "cd /opt/ps && tar xzf p.tgz && chmod +x pwsh && printf '#!/bin/sh\\nDOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 exec /opt/ps/pwsh \"$@\"\\n' > /usr/local/bin/pwsh && chmod +x /usr/local/bin/pwsh")
    for q in (HERE / 'mssql_setup.sql').read_text().replace('YOUR_PASSWORD', PLANT).split('\nGO'):
        if q.strip(): sql(q)
    for o in systems:
        expect(K['SQL Server'], 'UNKNOWN', 'mssql no right', C, E, o)
        expect(r, 'PASS', 'mssql logins', C, B, o)
        expect(r, 'UNKNOWN', 'mssql no server', C, B | {'APP_MSSQL_PORT': '9'}, o)
    sql(SETUP['SQL Server']); sql("CREATE DATABASE [sh'op]")
    for o in systems: expect(K['SQL Server'], 'PASS', 'mssql no tables', C, E, o)
    sql("USE [sh'op]; " + TABLE.format('dbo.'))
    for o in systems:
        shared('SQL Server', C, E, o)
        expect(rules('SQL Server ')['Check Login Has Least Privilege'], 'PASS', 'mssql least privilege with the extra right', C, E, o)
    sql("ALTER LOGIN sa WITH PASSWORD='yourStrong(!)Password'")
    for o in systems: expect(r, 'FAIL', 'mssql default password', C, B, o)
    return C

def oracle():
    C, E = 'lea-app-x-oracle', dict(APP_ORACLE_SERVICE='FREE', APP_ORACLE_PASSWORD=PLANT)
    up(C, '-m', '5g', '-e', 'ORACLE_PASSWORD=' + PLANT, 'gvenzl/oracle-free:slim')
    wait(lambda: 'READY TO USE' in sh('docker', 'logs', C).stdout, 240)
    x(C, 'bash', '-c', 'useradd -m lea')
    def sql(q):
        r = sh('docker', 'exec', '-i', C, 'sqlplus', '-S', '/', 'as', 'sysdba', input='whenever sqlerror exit 1\n' + q + '\nexit\n')
        assert r.returncode == 0, r.stdout
    sql((HERE / 'oracle_setup.sql').read_text().replace('YOUR_PASSWORD', PLANT))
    expect(K['Oracle Database'], 'UNKNOWN', 'oracle no grant', C, E)
    sql(SETUP['Oracle Database']); expect(K['Oracle Database'], 'PASS', 'oracle no tables', C, E)
    sql('alter session set container=FREEPDB1;\ncreate user shop identified by x;\n' + TABLE.format('shop.') + ';')
    shared('Oracle Database', C, E)
    return C

def job(f):
    try: sh('docker', 'rm', '-fv', f())
    except BaseException as e:
        t.bad += 1; print('BAD', f.__name__, repr(e)[:1500], flush=True)

together([(job, f) for f in (pgsql, maria, redis, bao, mssql, oracle) if not ONLY or f.__name__ in ONLY])
print(f'checks {t.n}, problems {t.bad}')
