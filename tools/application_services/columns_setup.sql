-- MariaDB, as root
CREATE SQL SECURITY DEFINER VIEW lea_check.`columns` AS
  SELECT TABLE_SCHEMA AS table_schema, TABLE_NAME AS table_name, COLUMN_NAME AS column_name FROM information_schema.COLUMNS;

-- SQL Server, as an administrator
GRANT CONNECT ANY DATABASE, VIEW ANY DEFINITION TO lea;

-- Oracle Database, in the root container as SYSDBA
GRANT SELECT ON sys.cdb_tab_columns TO c##lea CONTAINER = ALL;
