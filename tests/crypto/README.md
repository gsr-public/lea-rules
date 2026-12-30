# Tests of the cryptography rules

- `python3 tests/crypto/test_rules.py`: recorded or written sample output for pass, fail and Could not check (`cases.json`), evaluated the way the LEA server does. A sample of a Windows rule carries `"system": "Windows"`. Runs in CI.
- `tests/crypto/hosts.sh`: runs the real rule commands in UBI 8, 9 and 10 containers as an unprivileged user, with planted certificates, OpenSSL and Java copies and closed folders. Needs Docker. `OUT=DIR` keeps the captured output. A container cannot prove boot, TPM, disk or systemd checks.
- Rules with a `format_function` are read by the LEA server; their parser and its tests are in the LEA repository (`test/crypto_inventory`).
