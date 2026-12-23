"""python3 test_oracle.py IMAGE. The slim image has no rman: the backup rule is seen to pass only with the regular image."""
from t import *
IMG = sys.argv[1]; XE = 'oracle-xe' in IMG; SID, PDB = ('XE', 'XEPDB1') if XE else ('FREE', 'FREEPDB1'); TAG = re.sub(r'\W', '-', IMG)[-6:]; C, D = 'lea-app-oracle-' + TAG, 'lea-app-oracle-client-' + TAG; R = rules('Oracle Database ')
LEA = dict(APP_ORACLE_SERVICE=SID, APP_ORACLE_PASSWORD=PLANT, APP_ORACLE_HOME='')
def sql(q, pdb=False, ok=True, c=C):
    q = 'whenever sqlerror exit 1\nset feedback off define off\n' + ('alter session set container=' + PDB + ';\n' if pdb else '') + q + '\nexit\n'
    q = '\n'.join(l if l.startswith(('begin', '  ')) else re.sub(r'; +', ';\n', l) for l in q.split('\n'))  # one statement per line
    r = sh('docker', 'exec', '-i', c, 'sqlplus', '-S', '/', 'as', 'sysdba', input=q); assert r.returncode == 0 or not ok, (q, r.stdout, r.stderr); return r.stdout
def every(title, want, keys=None, c=C, **e):
    together([(check, R, title, k, want(k) if callable(want) else want, c, LEA | e) for k in R if not keys or any(a.lower() in k.lower() for a in keys)])
def param(name, value):
    for r in R.values():
        for p in r['parameters']:
            if p['name'] == name: p['value'] = value
up(C, '-m', '5g', '-e', 'ORACLE_PASSWORD=' + PLANT, IMG); up(D, '--entrypoint', 'sleep', IMG, '900')
wait(lambda: 'READY TO USE' in sh('docker', 'logs', C).stdout, 240)
for c in (C, D): x(c, 'bash', '-c', 'useradd -m lea')
every('login refused', 'UNKNOWN'); every('no client', 'UNKNOWN', APP_ORACLE_BIN='/nope/sqlplus'); every('no listener', 'UNKNOWN', ['Least', 'Release'], APP_ORACLE_PORT='9')
setup = (HERE / 'oracle_setup.sql').read_text().replace('YOUR_PASSWORD', PLANT)
sql(setup.rsplit('ALTER USER', 1)[0]); every('only root visible', 'UNKNOWN')
sql('ALTER USER' + setup.rsplit('ALTER USER', 1)[1])
sql(f'create user bare identified by "{PLANT}"; grant create session to bare;', pdb=True); every('user without grants', 'UNKNOWN', APP_ORACLE_SERVICE=PDB, APP_ORACLE_USER='bare')
# weak
if XE: sql('noaudit policy ora_logon_failures;', ok=False)
print('default password:', sql('create user scott identified by tiger; grant create session to scott;', pdb=True))
sql("create role helper; grant dba to helper; create user boss identified by x; grant helper to boss; grant select any table to scott;", pdb=True)
print('10G:', sql("create user oldy identified by x;\nupdate sys.user$ set password='0123456789ABCDEF' where name='OLDY';\ncommit;", pdb=True, ok=False))  # 23ai refuses to create one
sql('alter system set sec_max_failed_login_attempts=50 scope=spfile;\nshutdown immediate\nstartup'); wait(lambda: 'READ WRITE' in sql("select open_mode from v$pdbs where name='" + PDB + "';") and PDB.lower() in sh('docker','exec',C,'lsnrctl','status').stdout, 90); time.sleep(3)
param('ORACLE_MAX_UNUSED_DAYS', '0')
ip = sh('docker','inspect','-f','{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',C).stdout.strip()
def remote(enc): 
    x(D, 'sh', '-c', 'mkdir -p /tmp/n; chmod 755 /tmp/n; echo "SQLNET.ENCRYPTION_CLIENT = %s" > /tmp/n/sqlnet.ora' % enc)
    p = subprocess.Popen(['docker','exec','-i','-e','TNS_ADMIN=/tmp/n',D,'sqlplus','-S','-L',f'system/{PLANT}@//{ip}:1521/{SID}'], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True); p.stdin.write('select 1 from dual;\n'); p.stdin.flush(); time.sleep(4); return p
p = remote('REJECTED')
print(sql("select username, machine from v$session where type='USER'; select network_service_banner from v$session_connect_info where network_service_banner like '%ncrypt%';"))
every('weak', lambda k: 'PASS' if 'Least' in k or 'Release' in k and not XE or '10G' in k and not XE else 'FAIL')
p.stdin.close(); p.wait(); p = remote('REQUIRED'); every('encrypted session', 'PASS', ['Remote']); p.stdin.close(); p.wait()
sql('grant select any dictionary to c##lea container=all; grant dba to c##lea container=all;'); every('excess', 'FAIL', ['Least']); sql('revoke select any dictionary from c##lea container=all; revoke dba from c##lea container=all;')
# hardened
prof = 'site' if XE else 'ora_cis_profile'
if XE: sql('create profile site limit failed_login_attempts 5 password_verify_function ora12c_verify_function container=all;', ok=False)
sql('drop user scott; drop user oldy; drop user boss; drop role helper; drop user bare;', pdb=True, ok=False)
param('ORACLE_MAX_UNUSED_DAYS', '90')
sql(f"alter user system profile {prof} container=all; alter user c##lea profile {prof} container=all; alter user sys profile {prof} container=all;", ok=False)
sql("alter user pdbadmin account lock;", pdb=True)
sql('audit policy ora_logon_failures whenever not successful;')
for pdb in (False, True): sql('\n'.join(f'begin execute immediate \'revoke execute on sys.{k} from public\'; exception when others then null; end;\n/' for k in ('utl_file','utl_tcp','utl_http','utl_smtp','dbms_advisor','dbms_java','dbms_java_test')), pdb=pdb)
print(sql("alter system set sec_max_failed_login_attempts=3 scope=spfile;\nalter system set wallet_root='/opt/oracle/admin/" + SID + "/wallet' scope=spfile;\nshutdown immediate\nstartup\nalter system set tde_configuration='KEYSTORE_CONFIGURATION=FILE';"))
tde = f"""administer key management create keystore identified by "{PLANT}";
administer key management set keystore open identified by "{PLANT}" container=all;
administer key management set key identified by "{PLANT}" with backup container=all;
alter tablespace users encryption online encrypt;"""
print(sql(tde, ok=False), sql('alter tablespace users encryption online encrypt;', pdb=True, ok=False))
if XE: print(sql('select con_id, profile, resource_name, limit from cdb_profiles where profile=\'SITE\';'))
have_rman = sh('docker','exec',C,'bash','-c','command -v rman').returncode == 0
if have_rman: sql('shutdown immediate\nstartup mount'); print(sh('docker','exec',C,'bash','-c',"echo 'backup database;' | rman target / | tail -5").stdout); sql('alter database open;\nalter pluggable database all open;', ok=False)
time.sleep(8)
if XE: param('ORACLE_ALLOWED_UNUSED', r'OPS\$ORACLE')  # part of the image
every('hardened', lambda k: 'FAIL' if 'Backed' in k and not have_rman or ('Release' in k or 'Tablespaces' in k) and XE else 'PASS')  # TDE is tested on 23ai
if have_rman: param('ORACLE_MAX_BACKUP_HOURS', '0'); every('backup too old', 'FAIL', ['Backed'])
print(sql("select username from cdb_users where username like 'OPS%'; create user ops$lea identified externally;", ok=False)); every('external login without rights', 'UNKNOWN', ['Least'], APP_ORACLE_SERVICE='', APP_ORACLE_PASSWORD='', APP_ORACLE_SID=SID)
together([(check, R, 'not running', k, 'PASS', D, LEA) for k in R])
if '--keep' not in sys.argv: sh('docker','rm','-fv',C); sh('docker','rm','-fv',D)
done(R)
