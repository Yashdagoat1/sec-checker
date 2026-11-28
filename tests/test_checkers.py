"""Pytest suite for SQLi checker, vulnerability scanner, C/C++ runner, and FastAPI routes."""

from __future__ import annotations

import shutil
from fastapi.testclient import TestClient

from app.cpp_runner import check_cpp_runtime, check_cpp_syntax
from app.main import app
from app.sql_checker import analyze_code_sqli, analyze_raw_sql
from app.vuln_checker import scan_code_vulnerabilities

client = TestClient(app)


def test_health_endpoint() -> None:
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok"}


def test_raw_sql_injection_detected() -> None:
    payload = "SELECT * FROM users WHERE username = 'admin' OR '1'='1' --'; DROP TABLE users;"
    result = analyze_raw_sql(payload)
    assert result["vulnerable"] is True
    assert result["risk_level"] == "HIGH"
    rule_ids = {f["rule_id"] for f in result["findings"]}
    assert "SQLI-STACKED" in rule_ids
    assert "SQLI-001" in rule_ids


def test_safe_raw_sql_clean() -> None:
    result = analyze_raw_sql("SELECT id, email FROM users WHERE id = 42;")
    assert result["vulnerable"] is False
    assert result["risk_level"] == "NONE"


def test_code_sqli_python_and_c_detected() -> None:
    py_code = 'query = f"SELECT * FROM accounts WHERE id = {uid}"\ncursor.execute(query)\n'
    py_res = analyze_code_sqli(py_code)
    assert py_res["vulnerable"] is True
    assert py_res["findings"][0]["rule_id"] == "SQLI-CODE-001"

    c_code = 'sprintf(sql, "SELECT * FROM users WHERE name=\'%s\'", input);\nsqlite3_exec(db, sql, 0, 0, 0);\n'
    c_res = analyze_code_sqli(c_code)
    assert c_res["vulnerable"] is True
    assert any(f["rule_id"] == "SQLI-CODE-004" for f in c_res["findings"])


def test_safe_parameterized_python_not_flagged() -> None:
    safe_py = 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))\n'
    res = analyze_code_sqli(safe_py)
    assert res["vulnerable"] is False


def test_c_vulnerability_detection() -> None:
    c_code = """
    #include <stdio.h>
    #include <string.h>
    int main() {
        char buf[10];
        gets(buf);
        strcpy(buf, "hello world overflow");
        return 0;
    }
    """
    res = scan_code_vulnerabilities(c_code, "c")
    assert res["vulnerable"] is True
    assert res["risk_level"] == "HIGH"
    assert "flawfinder" in res["engines_used"]


def test_python_vulnerability_detection() -> None:
    py_code = 'import subprocess\nsubprocess.run("ls", shell=True)\n'
    res = scan_code_vulnerabilities(py_code, "python")
    assert res["vulnerable"] is True
    assert "bandit" in res["engines_used"]
    assert any(f["rule_id"] == "B602" for f in res["findings"])


def test_cpp_syntax_and_runtime_when_compiler_available() -> None:
    if not shutil.which("g++"):
        return

    bad_syntax = "#include <iostream>\nint main() { int x = 1\n return 0; }\n"
    syn_err = check_cpp_syntax(bad_syntax, "cpp")
    assert syn_err["valid_syntax"] is False
    assert len(syn_err["diagnostics"]) >= 1

    good_code = '#include <iostream>\nint main() { std::cout << "ok"; return 0; }\n'
    syn_ok = check_cpp_syntax(good_code, "cpp")
    assert syn_ok["valid_syntax"] is True

    rt_ok = check_cpp_runtime(good_code, "cpp")
    assert rt_ok["compiled"] is True
    assert rt_ok["runtime_ok"] is True
    assert rt_ok["stdout"] == "ok"

    oob_code = """
    #include <vector>
    int main() {
        std::vector<int> v(2, 1);
        return v[10];
    }
    """
    rt_bad = check_cpp_runtime(oob_code, "cpp")
    assert rt_bad["compiled"] is True
    if rt_bad["sanitizers_enabled"]:
        assert rt_bad["runtime_ok"] is False
        assert len(rt_bad["runtime_issues"]) >= 1


def test_api_endpoints() -> None:
    r1 = client.post("/api/scan/sql", json={"input": "SELECT * FROM users WHERE id = 1 UNION SELECT 1,2", "mode": "raw"})
    assert r1.status_code == 200
    assert r1.json()["vulnerable"] is True

    r2 = client.post("/api/scan/code", json={"code": "char b[8]; gets(b);", "language": "c"})
    assert r2.status_code == 200
    assert r2.json()["vulnerable"] is True
