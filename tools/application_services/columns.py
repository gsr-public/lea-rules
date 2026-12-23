"""Rules that look for columns whose names suggest personal data or secrets. They read the catalog only, never a table."""
from lib import *
import copy, sys, pg, maria, mssql, oracle, hana
def clone(E): e = copy.copy(E); e.rules = []; return e
WORDS = 'password,passwd,secret,apikey,accesstoken,privatekey,creditcard,cardnumber,bankaccount,socialsecurity,nationalid,taxid,passport,birthdate,dateofbirth,birthday,salary,diagnosis,religion,ethnicity'
PARTS = 'ssn,iban,dob,cvv,pan,pin,pwd'
INTERNAL = [('SENSITIVE_COLUMN_WORDS', WORDS, 'comma-separated words in lower case that match anywhere in a column name, underscores ignored'),
 ('SENSITIVE_COLUMN_PARTS', PARTS, 'comma-separated short words that match only a whole part of the name between underscores, so ssn finds customer_ssn but not classname'),
 ('SENSITIVE_COLUMNS_REVIEWED', 'none', 'columns that are known and protected, as a regular expression on the full name shown in the output, for example shop\\.public\\.users\\..*|shop\\.hr\\..*')]
INTRO = (" Ships inactive: it needs the check account of the engine and, for MariaDB, SQL Server and Oracle Database, an extra right (scripts and parameters in docs/application-services.md). ")
def add(E, engine, query, scope, **k):
    e = clone(E)
    e.add(f"Columns With Sensitive Names Reviewed in {engine}", 'informative', 'data',
     f"Lists columns in {engine} whose names suggest personal data, payment data or secrets, and fails while one of them is not on the reviewed list. Use it to find out where such data lies, then decide on encryption, access and retention, and add the column to the list. It reads names from the catalog, never table contents, so it misses data in columns with other names and reports harmless columns with similar names. {scope} Prints at most 500 columns; more than 500 fail, so narrow the word list.",
     query, r"(?m)^column=(?!(?:%SENSITIVE_COLUMNS_REVIEWED%)$)|^too_many=", "Column name suggests sensitive data", need='(?:(?:column|too_many)=.*\\r?\\n)*matches=', internal=INTERNAL, intro=INTRO, **k)
    return e
# words and parts become alternations; an empty list matches nothing
def rx(p, ifnull):
    if ifnull == 'NVL': return f"REPLACE(NVL(REPLACE('%{p}%', ' ', ''), '#'), ',', '|')"  # Oracle: an empty string is NULL
    return f"REPLACE({ifnull}(NULLIF(REPLACE('%{p}%', ' ', ''), ''), '#'), ',', '|')"
ALL = []
ALL.append(add(pg.E, 'PostgreSQL', f"""WITH m AS (SELECT {pg.c("current_database() || '.' || n.nspname || '.' || c.relname || '.' || a.attname")} AS name FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p', 'f', 'm') AND a.attnum > 0 AND NOT a.attisdropped AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'
  AND ('_' || lower(a.attname) || '_' ~ ('_(' || {rx('SENSITIVE_COLUMN_PARTS', 'coalesce')} || ')_') OR replace(lower(a.attname), '_', '') ~ ('(' || {rx('SENSITIVE_COLUMN_WORDS', 'coalesce')} || ')')))
(SELECT 'column=' || name FROM m ORDER BY 1 LIMIT 500) UNION ALL SELECT 'too_many=' || count(*) FROM m HAVING count(*) > 500 UNION ALL SELECT 'matches=' || count(*) FROM m;""", 'Checks only the database in APP_PG_DATABASE.'))
ALL.append(add(maria.E, 'MariaDB', f"""SELECT x FROM (WITH m AS (SELECT REPLACE(REPLACE(CONCAT(table_schema, '.', table_name, '.', column_name), CHAR(10), ' '), CHAR(13), ' ') AS name FROM lea_check.`columns`
  WHERE table_schema NOT IN ('mysql', 'sys', 'information_schema', 'performance_schema', 'lea_check')
  AND (CONCAT('_', LOWER(column_name), '_') REGEXP CONCAT('_(', {rx('SENSITIVE_COLUMN_PARTS', 'COALESCE')}, ')_') OR REPLACE(LOWER(column_name), '_', '') REGEXP CONCAT('(', {rx('SENSITIVE_COLUMN_WORDS', 'COALESCE')}, ')')))
(SELECT CONCAT('column=', name) AS x, 1 AS o FROM m ORDER BY 1 LIMIT 500) UNION ALL SELECT CONCAT('too_many=', COUNT(*)), 2 FROM m HAVING COUNT(*) > 500 UNION ALL SELECT CONCAT('matches=', COUNT(*)), 3 FROM m) r ORDER BY o, x;""", 'Checks all databases.'))
ALL.append(add(mssql.E, 'SQL Server', mssql.need(*[f"COALESCE(HAS_PERMS_BY_NAME(NULL, NULL, '{r}'), 0) = 0" for r in ('VIEW ANY DEFINITION', 'CONNECT ANY DATABASE')]) + f"""CREATE TABLE #c (name nvarchar(600) COLLATE Latin1_General_BIN2, col nvarchar(128) COLLATE Latin1_General_BIN2);
DECLARE @s nvarchar(max) = N'';
SELECT @s = @s + N'INSERT #c SELECT CONCAT(N''' + REPLACE(name, '''', '''''') + N''', ''.'', s.name, ''.'', t.name, ''.'', c.name), LOWER(c.name) FROM ' + QUOTENAME(name) + N'.sys.columns c JOIN ' + QUOTENAME(name) + N'.sys.tables t ON t.object_id = c.object_id JOIN ' + QUOTENAME(name) + N'.sys.schemas s ON s.schema_id = t.schema_id WHERE t.is_ms_shipped = 0;'
FROM sys.databases WHERE database_id > 4 AND state = 0;
EXEC sp_executesql @s;
SELECT DISTINCT {mssql.c('c.name')} AS name INTO #m FROM #c c WHERE EXISTS (SELECT 1 FROM STRING_SPLIT('%SENSITIVE_COLUMN_WORDS%', ',') w WHERE LTRIM(RTRIM(w.value)) <> '' AND CHARINDEX(LTRIM(RTRIM(w.value)) COLLATE Latin1_General_BIN2, REPLACE(c.col, '_', '')) > 0)
  OR EXISTS (SELECT 1 FROM STRING_SPLIT('%SENSITIVE_COLUMN_PARTS%', ',') w WHERE LTRIM(RTRIM(w.value)) <> '' AND CHARINDEX('_' + LTRIM(RTRIM(w.value)) COLLATE Latin1_General_BIN2 + '_', '_' + c.col + '_') > 0);
SELECT TOP 500 CONCAT('column=', name) FROM #m ORDER BY 1;
SELECT CONCAT('too_many=', COUNT(*)) FROM #m HAVING COUNT(*) > 500;
SELECT CONCAT('matches=', COUNT(*)) FROM #m;""", 'Checks all online user databases; needs SQL Server 2016 or later.'))
ALL.append(add(oracle.E, 'Oracle Database', oracle.SCOPE + f"""WITH m AS (SELECT /*+ MATERIALIZE */ DISTINCT {oracle.c("t.con_id || '.' || t.owner || '.' || t.table_name || '.' || t.column_name")} AS name FROM cdb_tab_columns t JOIN cdb_users u ON u.con_id = t.con_id AND u.username = t.owner AND u.oracle_maintained = 'N'
  WHERE REGEXP_LIKE('_' || LOWER(t.column_name) || '_', '_(' || {rx('SENSITIVE_COLUMN_PARTS', 'NVL')} || ')_') OR REGEXP_LIKE(REPLACE(LOWER(t.column_name), '_', ''), '(' || {rx('SENSITIVE_COLUMN_WORDS', 'NVL')} || ')'))
SELECT x FROM (SELECT 'column=' || name AS x, 1 AS o FROM (SELECT name FROM m ORDER BY name) WHERE ROWNUM <= 500 UNION ALL SELECT 'too_many=' || COUNT(*), 2 FROM m HAVING COUNT(*) > 500 UNION ALL SELECT 'matches=' || COUNT(*), 3 FROM m) ORDER BY o, x;""", 'Checks tables and views of all accounts that Oracle does not maintain; the first part of a name is the container number.'))
HM = f"""FROM TABLE_COLUMNS WHERE SCHEMA_NAME <> 'SYS' AND LEFT(SCHEMA_NAME, 5) <> '_SYS_' AND ('_' || LOWER(COLUMN_NAME) || '_' LIKE_REGEXPR '_(' || {rx('SENSITIVE_COLUMN_PARTS', 'IFNULL')} || ')_' OR REPLACE(LOWER(COLUMN_NAME), '_', '') LIKE_REGEXPR '(' || {rx('SENSITIVE_COLUMN_WORDS', 'IFNULL')} || ')')"""
ALL.append(add(hana.E, 'SAP HANA', hana.Q(f"SELECT TOP 500 'column=' || {hana.c('''SCHEMA_NAME || '.' || TABLE_NAME || '.' || COLUMN_NAME''')} {HM} ORDER BY 1") + hana.Q(f"SELECT 'too_many=' || COUNT(*) {HM} HAVING COUNT(*) > 500") + hana.Q(f"SELECT 'matches=' || COUNT(*) {HM}"), 'Checks all tables of the connected database outside the SYS schemas. SAP application schemas have very many columns: expect to adjust the words.'))
if __name__ == '__main__':
    for e in ALL: e.write(sys.argv[1])
