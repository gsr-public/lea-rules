from t import *
IMG = sys.argv[1]; C = 'lea-app-maria-' + IMG[-2:].strip('.:'); old = '10.6' in IMG; R = rules('MariaDB ')
def sql(q): return x(C, 'mariadb', '-uroot', '-px', input=q)
def T(t, k, w, **e): check(R, t, k, w, C, e)
def start(*a):
    up(C, '-e', 'MARIADB_ROOT_PASSWORD=x', IMG, *a); wait(lambda: sh('docker','exec',C,'mariadb','-uroot','-px','-h127.0.0.1','-e','select 1').returncode == 0); x(C, 'sh', '-c', ADDUSER)
start()
for k in R: T('no account', k, 'UNKNOWN')
sql((HERE/'maria_setup.sql').read_text())
print(x(C, 'mariadb', '-uroot', '-px', '-e', 'select version(); select * from lea_check.accounts'))
fails = ['Accounts Use Strong', 'Log In Locally', 'Remote Logins', 'Audit', 'File Import', 'Password Policy', 'Encrypted at Rest', 'Binary Log']
for k in R: T('defaults', k, 'FAIL' if any(f in k for f in fails) or (old and ('Release' in k or 'Protocol 1.2' in k)) else 'PASS')
sql("CREATE USER ''@localhost; CREATE USER nopw@localhost;"); T('anonymous', 'Require Auth', 'FAIL'); sql("DROP USER ''@localhost, nopw@localhost;")
sql("CREATE USER lck@localhost ACCOUNT LOCK;"); T('locked empty', 'Require Auth', 'PASS')
sql("CREATE USER dba@localhost IDENTIFIED BY 'Pl4nted-Secret-77'; GRANT FILE ON *.* TO dba@localhost;"); T('dba', 'Limited to Approved', 'FAIL')
sql("GRANT PROCESS ON *.* TO lea@localhost;"); T('excess', 'Least', 'FAIL'); sql("REVOKE PROCESS ON *.* FROM lea@localhost;")
sql("CREATE DATABASE test;"); T('test db', 'Test Database', 'FAIL')
sql("CREATE USER lea@'127.0.0.1' IDENTIFIED BY 'Pl4nted-Secret-77'; GRANT SELECT ON lea_check.* TO lea@'127.0.0.1';")
T('tcp password', 'Least', 'PASS', APP_MARIADB_HOST='127.0.0.1', APP_MARIADB_PASSWORD=PLANT); T('tcp wrong', 'Least', 'UNKNOWN', APP_MARIADB_HOST='127.0.0.1', APP_MARIADB_PASSWORD='nope-nope')
start('--require-secure-transport=ON','--local-infile=0','--secure-file-priv=/tmp','--log-bin','--tls-version=TLSv1.1,TLSv1.2','--plugin-load-add=server_audit','--server-audit-logging=ON','--plugin-load-add=simple_password_check','--plugin-load-add=file_key_management','--file-key-management-filename=/etc/k','--innodb-encrypt-tables=ON','--innodb-encrypt-log=ON','--encrypt-tmp-files=ON','--encrypt-binlog=ON') if False else None
sh('docker','rm','-fv',C)
r = sh('docker','create','--pull','never','--name',C,'-e','MARIADB_ROOT_PASSWORD=Xx1!Xx1!xx',IMG,'--require-secure-transport=ON','--local-infile=0','--secure-file-priv=/tmp','--log-bin','--tls-version=TLSv1.1,TLSv1.2','--plugin-load-add=server_audit','--server-audit-logging=ON','--plugin-load-add=simple_password_check','--plugin-load-add=file_key_management','--file-key-management-filename=/etc/lea.key','--innodb-encrypt-tables=ON','--innodb-encrypt-log=ON','--encrypt-tmp-files=ON','--encrypt-binlog=ON'); assert r.returncode == 0, r.stderr
kf = TMP/'lea.key'; kf.write_text('1;' + 'a7' * 32 + '\n'); kf.chmod(0o644); sh('docker','cp',str(kf),C+':/etc/lea.key'); sh('docker','start',C)
wait(lambda: sh('docker','exec',C,'mariadb','-uroot','-pXx1!Xx1!xx','-e','select 1').returncode == 0 and 'port: 3306' in sh('docker','logs',C).stderr); time.sleep(1)
x(C, 'sh', '-c', ADDUSER); x(C, 'mariadb', '-uroot', '-pXx1!Xx1!xx', input=(HERE/'maria_setup.sql').read_text() + "INSTALL SONAME 'auth_ed25519'; ALTER USER root@localhost IDENTIFIED VIA ed25519 USING PASSWORD('Xx1!Xx1!xx'); DROP USER root@'%', healthcheck@localhost, healthcheck@'127.0.0.1', healthcheck@'::1';")
x(C, 'mariadb', '-uroot', '-pXx1!Xx1!xx', '-e', "CREATE USER app@'%' IDENTIFIED VIA ed25519 USING PASSWORD('Xx1!Xx1!yy')")
for k in R: T('hardened', k, 'FAIL' if 'Protocol 1.2' in k or (old and 'Release' in k) else 'PASS')
sh('docker','rm','-fv',C); done(R)
