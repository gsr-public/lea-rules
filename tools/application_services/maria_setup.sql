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
