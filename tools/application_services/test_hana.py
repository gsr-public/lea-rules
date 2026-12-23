"""There is no SAP HANA test system. This runs the commands against a stand-in for hdbsql with invented answers: it tests the shell code and the patterns, not the SQL."""
from t import *
C = 'lea-app-hana-stub'; R = rules('SAP HANA '); R['Column names'] = rules('Columns With Sensitive Names Reviewed in ')['SAP HANA']
STUB = r'''#!/bin/sh
for s; do :; done
[ "$MODE" = login ] && { echo '* 10: authentication failed SQLSTATE: 28000' >&2; exit 3; }
[ "$MODE" = sqlerror ] && case "$s" in *query_ok*) ;; *) echo '* 258: insufficient privilege: Not authorized SQLSTATE: HY000'; exit 0;; esac
[ "$MODE" = filtered ] && case "$s" in *query_ok*) exit 0;; esac
w() { if [ "$MODE" = weak ]; then echo "\"$1\""; elif [ -n "$2" ]; then echo "\"$2\""; fi; }
case "$s" in
*query_ok*) echo '"LEA_RULE_query_ok"';;
*account=*) echo '"account=LEA version=2.00.077.00.1700000000"';;
*excess=role*) w 'excess=role MONITORING';; *excess=*) w 'excess=DATA ADMIN';;
*'system_user deact'*) w 'system_user deactivated=FALSE last_login=2026-01-01' 'system_user deactivated=TRUE last_login=never';;
*M_PASSWORD_POLICY*) case "$s" in *'< 12 '*'> 10 '*) ;; *) exit 9;; esac; echo '"policy maximum_invalid_connect_attempts=6 ok"'; w 'policy minimal_password_length=8 weak' 'policy minimal_password_length=14 ok'; echo '"policy password_lock_for_system_user=true ok"';;
*connect_policy*) w 'connect_policy=p status=SUCCESSFUL EVENTS active=TRUE' 'connect_policy=p status=ALL EVENTS active=TRUE';;
*global_auditing_state*) echo '"global_auditing_state=true"';;
*M_ENCRYPTION*) echo '"encryption BACKUP=TRUE"'; w 'encryption LOG=FALSE' 'encryption LOG=TRUE';;
*sslEnforce*) w ssl_enforce=unset ssl_enforce=true;; *listeninterface*) w listeninterface=.global listeninterface=.local;;
*GRANTED_PRIVILEGES*) w 'critical=BOB type=USER privilege=DATA ADMIN';; *GRANTED_ROLES*) w 'critical=BOB type=USER role=CONTENT_ADMIN';;
*M_BACKUP*) case "$s" in *'* 48)'*) ;; *) exit 9;; esac; w 'last_backup=never too_old' 'last_backup=2026-12-24 01:00 ok';;
*too_many*) ;; *matches=*) echo '"matches=1"';; *column=*) w 'column=SHOP.PEOPLE.SSN';;
*server_version*) w server_version=2.00.059.03.1600000000 server_version=2.00.077.00.1700000000;;
*) echo "unknown query: $s" >&2; exit 9;; esac
'''
up(C, 'debian:12-slim', 'sh', '-c', 'cp /bin/sleep /tmp/hdbindexserver; /tmp/hdbindexserver 600'); time.sleep(1); x(C, 'sh', '-c', ADDUSER + '; cat > /usr/bin/hdbsql; chmod 755 /usr/bin/hdbsql', input=STUB)
for mode, want in (('ok', 'PASS'), ('weak', 'FAIL'), ('login', 'UNKNOWN'), ('sqlerror', 'UNKNOWN'), ('filtered', 'UNKNOWN')): together([(check, R, mode, k, want, C, {'MODE': mode}) for k in R])
together([(check, R, 'no client', k, 'UNKNOWN', C, {'APP_HANA_BIN': '/nope'}) for k in R]); sh('docker', 'rm', '-fv', C)
up(C, 'debian:12-slim', 'sleep', '60'); x(C, 'sh', '-c', ADDUSER); together([(check, R, 'not running', k, 'PASS', C, {}) for k in R]); sh('docker', 'rm', '-fv', C); done(R)
