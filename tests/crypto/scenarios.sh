# Runs inside a UBI container as root: plants fixtures and runs rule commands. /t/cmd/<uid>.sh, output in /t/out/<case>.
# The number of every case and its expected result is in the first line of <case>.meta: uid result
R=/t/out/$1; mkdir -p "$R"
dnf -y -q install openssl openssh-server openssh-clients httpd gnutls-utils nss crypto-policies-scripts iproute procps-ng util-linux >/dev/null 2>&1 || { echo "$1: packages missing" >&2; exit 1; }
dnf -y -q install krb5-pkinit >/dev/null 2>&1
useradd lea 2>/dev/null
NOLEGACY=b8ca2bf8-dd94-4208-b1a5-4f8cdff72b4d FUTURE=016f1561-56f0-4eaf-9a46-f2657d89b7ba GNUTLS=08a4ecbb-ac4f-42cf-8725-5e0075d0e48c
MATCH=309b57aa-78b4-43aa-8635-9cd32628cfe8 CERT=6ef7e289-e119-46b0-87ea-f1de985c30f0 BUNDLED=125d6385-ab70-4791-bd79-637cf577a9bd
JAVA=389ef5f8-a5b0-4cd3-98c4-6bab87f15419 RUNNING=a2fdd082-ff72-4628-bc6b-bdf4596461c0
run() { # CASE UID EXPECTED [USER]
  echo "$2 $3" >"$R/$1.meta"
  su "${4:-lea}" -s /bin/sh -c "sh -c \"\$(cat /t/cmd/$2.sh)\"" >"$R/$1.stdout" 2>"$R/$1.stderr" </dev/null
}
for p in DEFAULT FUTURE FIPS LEGACY; do
  update-crypto-policies --set $p >/dev/null 2>&1
  e=pass; [ $p = LEGACY ] && e=fail; run "not-legacy-$p" $NOLEGACY $e
  e=fail; case $p in FUTURE|FIPS) e=pass;; esac; run "future-or-fips-$p" $FUTURE $e
  e=pass; [ "$1$p" = 8LEGACY ] && e=fail; run "gnutls-$p" $GNUTLS $e
done
sh /t/remedy.sh; [ "$(cat /etc/crypto-policies/state/current)" = DEFAULT ] && echo "ok remedy LEGACY to DEFAULT" >>"$R/checks" || echo "BAD remedy did not change LEGACY" >>"$R/checks"
for p in FUTURE FIPS DEFAULT:NO-SHA1; do
  update-crypto-policies --set $p >/dev/null 2>&1; b=$(cat /etc/crypto-policies/state/current); sh /t/remedy.sh 2>/dev/null
  [ "$b" = "$(cat /etc/crypto-policies/state/current)" ] && echo "ok remedy leaves $b" >>"$R/checks" || echo "BAD remedy changed $b" >>"$R/checks"
done
update-crypto-policies --set DEFAULT >/dev/null 2>&1

cp /usr/bin/bash /tmp/sshd && { /tmp/sshd -c 'sleep 600; :' & }
printf 'PasswordAuthentication no\nMatch User sftp\n  PasswordAuthentication yes\n' >/etc/ssh/sshd_config; chmod 600 /etc/ssh/sshd_config
run match-unreadable $MATCH unknown
chmod 644 /etc/ssh/sshd_config; [ -d /etc/ssh/sshd_config.d ] && chmod 755 /etc/ssh/sshd_config.d && chmod 644 /etc/ssh/sshd_config.d/*
run match-violation $MATCH fail
printf 'PasswordAuthentication no\nMatch User sftp\n  X11Forwarding no' >/etc/ssh/sshd_config; run match-clean $MATCH pass
mkdir -p /etc/ssh/sshd_config.d; echo 'X11Forwarding no' >/etc/ssh/sshd_config.d/99-x.conf; chmod 600 /etc/ssh/sshd_config.d/99-x.conf; run match-dropin-unreadable $MATCH unknown
printf 'Match all\n  PermitRootLogin yes\n' >/etc/ssh/sshd_config; run match-violation-and-unreadable $MATCH fail

run cert-clean $CERT pass
mkdir -p /etc/pki/consumer /etc/pki/entitlement; echo x >/etc/pki/consumer/key.pem; echo x >/etc/pki/entitlement/1-key.pem; chmod 640 /etc/pki/consumer/key.pem /etc/pki/entitlement/1-key.pem
mkdir -p /etc/pki/rhui; cp /t/sha1.pem /etc/pki/rhui/cdn.redhat.com-chain.crt; chmod 600 /etc/pki/rhui/cdn.redhat.com-chain.crt
run cert-registered-host $CERT pass
C=/etc/pki/tls/certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /root/k -out $C/ec.pem -subj /CN=ec -days 30 2>/dev/null; chmod 644 $C/ec.pem; run cert-ec256 $CERT pass
openssl req -x509 -newkey rsa:1024 -sha256 -nodes -keyout /root/k -out $C/short.pem -subj /CN=short -days 30 2>/dev/null; chmod 644 $C/short.pem; run cert-rsa1024 $CERT fail; rm $C/short.pem
cp /t/sha1.pem $C/sha1.pem; chmod 644 $C/sha1.pem; run cert-sha1 $CERT fail; rm $C/sha1.pem
cp $C/ec.pem $C/closed.pem; chmod 600 $C/closed.pem; run cert-unreadable $CERT unknown; rm $C/closed.pem
mkdir -p /etc/letsencrypt/live/x; cp $C/ec.pem /etc/letsencrypt/live/x/cert.pem; run cert-letsencrypt $CERT pass
chmod 700 /etc/letsencrypt/live; run cert-letsencrypt-live-closed $CERT unknown
chmod 755 /etc/letsencrypt/live; chmod 700 /etc/letsencrypt; run cert-letsencrypt-closed $CERT unknown; rm -r /etc/letsencrypt

run bundled-none $BUNDLED pass; run java-none $JAVA pass
mkdir -p /opt/app/lib /opt/jdk/bin; echo 'OpenSSL 1.0.2k  26 Jan 2017' >/opt/app/lib/libcrypto.so.1.0; echo 'JAVA_VERSION="17.0.9"' >/opt/jdk/release; echo x >/opt/jdk/bin/java
run bundled-old $BUNDLED fail; run java-17 $JAVA fail
chmod 700 /opt/app /opt/jdk; run bundled-closed $BUNDLED unknown; run java-closed $JAVA unknown; rm -r /opt/app /opt/jdk

run running-as-lea $RUNNING unknown; run running-root $RUNNING pass root
cp /usr/bin/bash /srv/prog; printf '\0OpenSSL 1.0.2k  26 Jan 2017\0' >>/srv/prog; chmod 755 /srv/prog; /srv/prog -c 'sleep 600; :' & sleep 0.5
run running-old-root $RUNNING fail root
run inventory 1f35db6f-f9e7-482a-aa75-53bc1821ac99 info; run volumes "$(cat /t/volumes.uid)" fail
kill %1 %2 2>/dev/null; chmod -R a+rX "$R"
