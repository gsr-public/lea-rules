"""python3 test_mssql.py IMAGE POWERSHELL_TARBALL. The tarball (linux-x64) runs the Windows commands on Linux with a stand-in for Get-Service."""
import t
from t import *
IMG, PWSH = sys.argv[1:3]; TAG = re.sub(r'\W', '-', IMG)[-11:]; C, D = 'lea-app-mssql-' + TAG, 'lea-app-mssql-client-' + TAG; R = rules('SQL Server ')
t.WIN_SHIM = "function Get-Service { if ($env:NO_SVC) { return }; [pscustomobject]@{Name='MSSQL$TEST';Status='Running'} }\n"
OLD = '2017' in IMG; BIN = '/opt/mssql-tools/bin/sqlcmd' if OLD else '/opt/mssql-tools18/bin/sqlcmd'  # sqlcmd 17 does not encrypt by default
LEA = dict(APP_MSSQL_BIN=BIN, APP_MSSQL_USER='lea', APP_MSSQL_PASSWORD=PLANT, APP_MSSQL_TRUST_CERT='yes')
def sql(q, user='sa'):
    for part in re.split(r'(?m)^GO$', q):
        if part.strip(): r = sh('docker','exec','-e','SQLCMDPASSWORD='+PLANT,C,BIN,'-C','-U',user,'-b','-r1','-h','-1','-W','-Q',part); assert r.returncode == 0, (part, r.stdout, r.stderr)
    return r.stdout
def both(title, want, keys=None, **e):
    calls = []
    for k, r in R.items():
        if keys and not any(x.lower() in k.lower() for x in keys): continue
        w = want(k) if callable(want) else want
        for v in r['cmd']['validation']: calls.append((check, R, f"{title} [{v['system'][0]}]", k, w, C, LEA | e, v['system'][0]))
    together(calls)
def param(name, value):
    for r in R.values():
        for p in r['parameters']:
            if p['name'] == name: p['value'] = value
for name, extra in ((C, ['-e','ACCEPT_EULA=Y','-e','MSSQL_SA_PASSWORD='+PLANT,'-m','4g',IMG]), (D, ['--entrypoint','sleep',IMG,'900'])): up(name, '--platform', 'linux/amd64', *extra)
wait(lambda: sh('docker','exec','-e','SQLCMDPASSWORD='+PLANT,C,BIN,'-C','-U','sa','-Q','select 1','-b').returncode == 0, 120)
x(C, 'sh', '-c', 'useradd -m lea; mkdir -p /opt/ps'); sh('docker','cp',PWSH,f'{C}:/opt/ps/p.tgz')
x(C, 'sh', '-c', "cd /opt/ps && tar xzf p.tgz && rm p.tgz && chmod +x pwsh && printf '#!/bin/sh\\nDOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 POWERSHELL_TELEMETRY_OPTOUT=1 exec /opt/ps/pwsh \"$@\"\\n' > /usr/local/bin/pwsh && chmod +x /usr/local/bin/pwsh")
both('login refused', 'UNKNOWN')
both('no client', 'UNKNOWN', APP_MSSQL_BIN='/nope/sqlcmd')
sql(f"CREATE LOGIN bare WITH PASSWORD='{PLANT}'")
NORIGHT = ('Risky', 'Windows Auth', 'TRUSTWORTHY', 'Encrypted at Rest', 'Backed Up', 'Release')
both('login without rights', lambda k: 'UNKNOWN' if not any(a in k for a in NORIGHT) else {'Windows Auth': 'FAIL', 'Backed Up': 'FAIL', 'Risky': 'FAIL' if OLD else 'PASS'}.get(next(a for a in NORIGHT if a in k), 'PASS'), APP_MSSQL_USER='bare')
sql('REVOKE VIEW ANY DATABASE FROM public'); both('databases hidden', 'UNKNOWN', ['TRUSTWORTHY', 'at Rest', 'Backed'], APP_MSSQL_USER='bare'); sql('GRANT VIEW ANY DATABASE TO public')
sql((HERE/'mssql_setup.sql').read_text().replace('YOUR_PASSWORD', PLANT))
both('certificate not trusted', 'PASS' if OLD else 'UNKNOWN', ['Least'], APP_MSSQL_TRUST_CERT='no')
# weak
sql(f"""CREATE LOGIN bob WITH PASSWORD='{PLANT}', CHECK_POLICY=OFF; ALTER SERVER ROLE securityadmin ADD MEMBER bob;
CREATE DATABASE app; ALTER DATABASE app SET TRUSTWORTHY ON; EXEC sp_configure 'show advanced options',1; RECONFIGURE; EXEC sp_configure 'cross db ownership chaining',1; RECONFIGURE;
GRANT VIEW SERVER STATE TO public""")
ip = sh('docker','inspect','-f','{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',C).stdout.strip()
def remote(enc): return subprocess.Popen(['docker','exec','-e','SQLCMDPASSWORD='+PLANT,D,BIN,'-C',*([] if OLD else ['-N'+enc]),'-S',ip,'-U','sa','-Q',"WAITFOR DELAY '00:02:00'"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
remote('o'); time.sleep(3)
print(sql("SELECT client_net_address, encrypt_option FROM sys.dm_exec_connections"))
both('weak', lambda k: 'PASS' if 'Least' in k or 'Release' in k else 'FAIL')
both('excess', 'FAIL', ['Least'], APP_MSSQL_USER='bob')
sh('docker','kill',D)
# hardened
sql(f"""CREATE LOGIN dba WITH PASSWORD='{PLANT}'; ALTER SERVER ROLE sysadmin ADD MEMBER dba; DROP LOGIN bob; DROP LOGIN bare; REVOKE VIEW SERVER STATE FROM public;
ALTER DATABASE app SET TRUSTWORTHY OFF; EXEC sp_configure 'cross db ownership chaining',0; RECONFIGURE; ALTER SERVER ROLE sysadmin DROP MEMBER [BUILTIN\\Administrators]; ALTER LOGIN [NT AUTHORITY\\NETWORK SERVICE] DISABLE;
CREATE MASTER KEY ENCRYPTION BY PASSWORD='{PLANT}'; CREATE CERTIFICATE tde WITH SUBJECT='tde';
GO
USE app; CREATE DATABASE ENCRYPTION KEY WITH ALGORITHM=AES_256 ENCRYPTION BY SERVER CERTIFICATE tde; ALTER DATABASE app SET ENCRYPTION ON;
GO
CREATE SERVER AUDIT a TO FILE (FILEPATH='/var/opt/mssql/data'); ALTER SERVER AUDIT a WITH (STATE=ON);
CREATE SERVER AUDIT SPECIFICATION s FOR SERVER AUDIT a ADD (FAILED_LOGIN_GROUP) WITH (STATE=ON);
GO
BACKUP DATABASE app TO DISK='/var/opt/mssql/data/a.bak'; BACKUP DATABASE master TO DISK='/var/opt/mssql/data/m.bak'; BACKUP DATABASE msdb TO DISK='/var/opt/mssql/data/s.bak';
ALTER LOGIN sa DISABLE""")
param('MSSQL_ALLOWED_ADMINS', 'sa|dba')
both('hardened', lambda k: 'FAIL' if 'Windows Auth' in k else 'PASS')
sql("ALTER SERVER AUDIT a WITH (STATE=OFF)", 'dba'); both('audit stopped', 'FAIL', ['Audit'])
sql("UPDATE msdb.dbo.backupset SET backup_finish_date=DATEADD(day,-9,backup_finish_date) WHERE database_name='app'", 'dba'); both('old backup', 'FAIL', ['Backed'])
sh('docker','kill',C); sh('docker','start',D); x(D, 'sh', '-c', 'useradd -m lea')
together([(check, R, 'not running', k, 'PASS', D, LEA) for k, r in R.items() if len(r['cmd']['validation']) == 2])
sh('docker','rm','-fv',C); sh('docker','rm','-fv',D); done(R)
