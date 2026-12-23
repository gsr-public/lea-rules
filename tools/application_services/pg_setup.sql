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
