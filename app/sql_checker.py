"""SQL injection analyzer for raw SQL queries and embedded SQL in source code."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
import sqlparse

SQL_VERBS = r"(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|EXEC|UNION|MERGE)"

RAW_SQL_RULES: list[tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "SQLI-001",
        "HIGH",
        "Boolean tautology / authentication bypass pattern",
        re.compile(
            r"(?i)(?:\b(?:OR|AND)\b\s+(?:'[^']*'\s*=\s*'[^']*'|\"[^\"]*\"\s*=\s*\"[^\"]*\"|\d+\s*=\s*\d+|true\b))"
        ),
        "Never interpolate user input into WHERE clauses; use parameterized placeholders (? or %s).",
    ),
    (
        "SQLI-002",
        "HIGH",
        "UNION-based SQL injection probe",
        re.compile(r"(?i)\bUNION\s+(?:ALL\s+)?SELECT\b"),
        "Reject untrusted UNION clauses and bind query values strictly via prepared statements.",
    ),
    (
        "SQLI-003",
        "HIGH",
        "Comment-based query truncation",
        re.compile(r"(?i)(?:'|\"|\d|\))\s*(?:--|#|/\*)"),
        "Escape or bind string literals with parameterized queries so comment tokens cannot truncate SQL.",
    ),
    (
        "SQLI-004",
        "HIGH",
        "Dangerous time-delay, file, or OS command SQL function",
        re.compile(
            r"(?i)\b(?:SLEEP|BENCHMARK|PG_SLEEP|WAITFOR\s+DELAY|XP_CMDSHELL|LOAD_FILE|INTO\s+(?:OUTFILE|DUMPFILE))\b"
        ),
        "Disable privileged DB procedures, enforce least-privilege DB accounts, and parameterize inputs.",
    ),
]

CODE_SQL_RULES: list[tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "SQLI-CODE-001",
        "HIGH",
        "Python f-string used to build SQL query",
        re.compile(rf"(?is)\bf(['\"])(?:(?!\1).)*\b{SQL_VERBS}\b(?:(?!\1).)*\{{[^}}]+\}}"),
        "Replace f-strings with parameterized execution: cursor.execute('SELECT ... WHERE id = ?', (user_id,)).",
    ),
    (
        "SQLI-CODE-002",
        "HIGH",
        "String formatting (.format or %) used in SQL query",
        re.compile(
            rf"(?is)(['\"])(?:(?!\1).)*\b{SQL_VERBS}\b(?:(?!\1).)*\1\s*(?:\.format\s*\(|%\s*(?:\(|[A-Za-z_]))"
        ),
        "Pass parameters as the second argument to execute() instead of formatting the SQL string.",
    ),
    (
        "SQLI-CODE-003",
        "HIGH",
        "String concatenation (+) used in SQL query",
        re.compile(
            rf"(?is)(['\"])(?:(?!\1).)*\b{SQL_VERBS}\b(?:(?!\1).)*\1\s*\+\s*[A-Za-z_][A-Za-z0-9_.]*"
        ),
        "Avoid concatenating variables into SQL strings; use prepared statements with bind parameters.",
    ),
    (
        "SQLI-CODE-004",
        "HIGH",
        "C/C++ formatted buffer (sprintf/snprintf/strcat) building SQL",
        re.compile(
            rf"(?is)\b(?:s?n?printf|strcat|strncat)\s*\([^;]*\b{SQL_VERBS}\b[^;]*\)"
        ),
        "Use sqlite3_prepare_v2() + sqlite3_bind_*() or libpq PQexecParams() instead of formatting SQL buffers.",
    ),
    (
        "SQLI-CODE-005",
        "MEDIUM",
        "Direct C/C++ SQL execution on non-literal buffer",
        re.compile(
            r"(?is)\b(?:sqlite3_exec|mysql_query|PQexec)\s*\(\s*[^,]+,\s*[A-Za-z_][A-Za-z0-9_]*\s*(?:,|\))"
        ),
        "Verify the query variable is a static constant or switch to a prepared statement API.",
    ),
]

SEVERITY_ORDER = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}


@dataclass
class SqlFinding:
    rule_id: str
    severity: str
    title: str
    line: int
    snippet: str
    remediation: str

    def to_dict(self) -> dict:
        return asdict(self)


def _overall_risk(findings: list[SqlFinding]) -> str:
    if not findings:
        return "NONE"
    return max(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 0)).severity


def analyze_raw_sql(query: str) -> dict:
    """Analyze a raw SQL query or input payload for SQL injection indicators."""
    cleaned = query.strip()
    if not cleaned:
        return {
            "mode": "sql",
            "vulnerable": False,
            "risk_level": "NONE",
            "statement_count": 0,
            "findings": [],
            "summary": "No SQL input provided.",
        }

    findings: list[SqlFinding] = []
    statements = [s.strip() for s in sqlparse.split(cleaned) if s.strip()]
    parsed = sqlparse.parse(cleaned)

    stacked_pattern = re.compile(
        r"(?i);\s*(?:DROP|DELETE|ALTER|TRUNCATE|INSERT|UPDATE|CREATE|EXEC)\b"
    )
    if len(statements) > 1 or stacked_pattern.search(cleaned):
        snippet = statements[1][:120] if len(statements) > 1 else cleaned[:120]
        findings.append(
            SqlFinding(
                rule_id="SQLI-STACKED",
                severity="HIGH",
                title=f"Stacked SQL statements detected ({max(len(statements), 2)} statements)",
                line=1,
                snippet=snippet,
                remediation="Disallow multi-statement execution and use parameterized queries.",
            )
        )

    lines = cleaned.splitlines()
    for line_no, line_text in enumerate(lines, start=1):
        for rule_id, severity, title, pattern, remediation in RAW_SQL_RULES:
            if pattern.search(line_text):
                findings.append(
                    SqlFinding(
                        rule_id=rule_id,
                        severity=severity,
                        title=title,
                        line=line_no,
                        snippet=line_text.strip()[:120],
                        remediation=remediation,
                    )
                )

    # Check sqlparse AST tokens for suspicious SQL comments or DDL keywords after DML
    for stmt in parsed:
        tokens = [t for t in stmt.flatten() if not t.is_whitespace]
        for idx, tok in enumerate(tokens):
            if tok.ttype in sqlparse.tokens.Comment and idx > 0:
                prev = tokens[idx - 1].value
                if prev in ("'", '"', ")", ";") or tok.value.startswith(("--", "#")):
                    if not any(f.rule_id == "SQLI-003" for f in findings):
                        findings.append(
                            SqlFinding(
                                rule_id="SQLI-COMMENT-AST",
                                severity="MEDIUM",
                                title="Inline SQL comment token detected",
                                line=1,
                                snippet=tok.value[:120],
                                remediation="Strip or bind untrusted input so SQL comments cannot alter query logic.",
                            )
                        )
                    break

    risk = _overall_risk(findings)
    return {
        "mode": "sql",
        "vulnerable": bool(findings),
        "risk_level": risk,
        "statement_count": len(statements),
        "findings": [f.to_dict() for f in findings],
        "summary": (
            f"Detected {len(findings)} SQL injection indicator(s) (max severity: {risk})."
            if findings
            else "No SQL injection patterns detected in query."
        ),
    }


def analyze_code_sqli(code: str) -> dict:
    """Analyze source code (Python / C / C++) for SQL injection-prone query construction."""
    if not code.strip():
        return {
            "mode": "code_sqli",
            "vulnerable": False,
            "risk_level": "NONE",
            "findings": [],
            "summary": "No source code provided.",
        }

    findings: list[SqlFinding] = []
    seen: set[tuple[str, int]] = set()

    for line_no, line_text in enumerate(code.splitlines(), start=1):
        for rule_id, severity, title, pattern, remediation in CODE_SQL_RULES:
            if pattern.search(line_text):
                key = (rule_id, line_no)
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        SqlFinding(
                            rule_id=rule_id,
                            severity=severity,
                            title=title,
                            line=line_no,
                            snippet=line_text.strip()[:120],
                            remediation=remediation,
                        )
                    )

    # Multi-line check for formatted SQL queries spanning lines
    for rule_id, severity, title, pattern, remediation in CODE_SQL_RULES[:4]:
        for match in pattern.finditer(code):
            line_no = code[: match.start()].count("\n") + 1
            key = (rule_id, line_no)
            if key not in seen:
                seen.add(key)
                snippet = match.group(0).replace("\n", " ").strip()[:120]
                findings.append(
                    SqlFinding(
                        rule_id=rule_id,
                        severity=severity,
                        title=title,
                        line=line_no,
                        snippet=snippet,
                        remediation=remediation,
                    )
                )

    risk = _overall_risk(findings)
    return {
        "mode": "code_sqli",
        "vulnerable": bool(findings),
        "risk_level": risk,
        "findings": [f.to_dict() for f in sorted(findings, key=lambda x: x.line)],
        "summary": (
            f"Found {len(findings)} SQL injection risk(s) in code (max severity: {risk})."
            if findings
            else "No unsafe dynamic SQL construction patterns found."
        ),
    }
