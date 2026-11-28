"""FastAPI entrypoint and minimal UI for SQLShield + C/C++ Guard."""

from __future__ import annotations

import re
from typing import Literal

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from app.cpp_runner import check_cpp_runtime, check_cpp_syntax
from app.sql_checker import analyze_code_sqli, analyze_raw_sql
from app.vuln_checker import scan_code_vulnerabilities

app = FastAPI(
    title="SecChecker: Code, SQLi & C/C++ Guard",
    version="1.0.0",
    description="Lightweight vulnerability, SQL injection, and C/C++ syntax/runtime checker.",
)


class SqlScanRequest(BaseModel):
    input: str = Field(..., min_length=1, max_length=50000)
    mode: Literal["auto", "raw", "code"] = "auto"


class CodeScanRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=50000)
    language: Literal["auto", "python", "c", "cpp"] = "auto"


class CppCheckRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=50000)
    language: Literal["c", "cpp"] = "cpp"
    stdin: str = Field(default="", max_length=10000)
    check_runtime: bool = True
    check_vulnerabilities: bool = True


def _looks_like_code(text: str) -> bool:
    return bool(
        re.search(
            r"(?:#\s*include|\bdef\s+\w+|\bimport\s+|\bexecute\s*\(|\bsprintf\s*\(|\bsqlite3_exec\b|\bf['\"])",
            text,
        )
    )


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness endpoint for Docker and AWS health checks."""
    return {"status": "ok"}


@app.post("/api/scan/sql")
def scan_sql(payload: SqlScanRequest) -> dict:
    """Analyze raw SQL query or source code containing SQL statements."""
    mode = payload.mode
    if mode == "auto":
        mode = "code" if _looks_like_code(payload.input) else "raw"

    if mode == "code":
        return analyze_code_sqli(payload.input)
    return analyze_raw_sql(payload.input)


@app.post("/api/scan/code")
def scan_code(payload: CodeScanRequest) -> dict:
    """Run static vulnerability scan plus embedded SQLi checks on code."""
    vuln_result = scan_code_vulnerabilities(payload.code, payload.language)
    sqli_result = analyze_code_sqli(payload.code)
    return {
        "language": vuln_result["language"],
        "vulnerable": vuln_result["vulnerable"] or sqli_result["vulnerable"],
        "vulnerability_scan": vuln_result,
        "sqli_scan": sqli_result,
    }


@app.post("/api/cpp/check")
def cpp_check(payload: CppCheckRequest) -> dict:
    """Run C/C++ syntax check, optional vulnerability scan, and ASan/UBSan runtime check."""
    syntax_result = check_cpp_syntax(payload.code, payload.language)

    runtime_result = None
    if payload.check_runtime:
        if syntax_result.get("available") and syntax_result.get("valid_syntax"):
            runtime_result = check_cpp_runtime(payload.code, payload.language, payload.stdin)
        elif not syntax_result.get("available"):
            runtime_result = {
                "available": False,
                "compiled": False,
                "runtime_ok": False,
                "stderr": syntax_result.get("raw_output", "Compiler unavailable."),
                "runtime_issues": [],
            }
        else:
            runtime_result = {
                "available": True,
                "compiled": False,
                "runtime_ok": False,
                "stderr": "Skipped runtime execution because syntax check failed.",
                "runtime_issues": [],
            }

    vuln_result = None
    sqli_result = None
    if payload.check_vulnerabilities:
        vuln_result = scan_code_vulnerabilities(payload.code, payload.language)
        sqli_result = analyze_code_sqli(payload.code)

    return {
        "language": payload.language,
        "syntax": syntax_result,
        "runtime": runtime_result,
        "vulnerabilities": vuln_result,
        "sqli": sqli_result,
    }


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SecChecker — Code, SQLi & C/C++ Security Guard</title>
  <style>
    :root {
      --bg: #0f172a;
      --card: #1e293b;
      --border: #334155;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --danger: #f87171;
      --warn: #fbbf24;
      --ok: #34d399;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 24px;
    }
    .container { max-width: 980px; margin: 0 auto; }
    h1 { margin: 0 0 6px; font-size: 1.65rem; }
    .subtitle { color: var(--muted); margin: 0 0 20px; font-size: 0.95rem; }
    .tabs { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
    .tab-btn {
      background: var(--card);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 9px 15px;
      border-radius: 8px;
      cursor: pointer;
      font-weight: 600;
    }
    .tab-btn.active { background: var(--accent); color: #0f172a; border-color: var(--accent); }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px;
      margin-bottom: 18px;
    }
    .row { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
    select, input[type="text"], textarea {
      background: #0b1220;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 9px 12px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.9rem;
    }
    textarea { width: 100%; min-height: 210px; resize: vertical; line-height: 1.45; }
    .stdin-box { width: 100%; min-height: 60px; margin-top: 8px; }
    .actions { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 12px; align-items: center; }
    .primary-btn {
      background: var(--accent);
      color: #0f172a;
      border: none;
      padding: 10px 18px;
      border-radius: 8px;
      font-weight: 700;
      cursor: pointer;
    }
    .sample-btn {
      background: transparent;
      color: var(--muted);
      border: 1px solid var(--border);
      padding: 6px 10px;
      border-radius: 6px;
      cursor: pointer;
      font-size: 0.82rem;
    }
    .sample-btn:hover { color: var(--text); border-color: var(--accent); }
    .badge {
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 700;
    }
    .badge-HIGH { background: rgba(248, 113, 113, 0.2); color: var(--danger); }
    .badge-MEDIUM { background: rgba(251, 191, 36, 0.2); color: var(--warn); }
    .badge-LOW { background: rgba(56, 189, 248, 0.2); color: var(--accent); }
    .badge-OK { background: rgba(52, 211, 153, 0.2); color: var(--ok); }
    .finding {
      border-left: 3px solid var(--border);
      padding: 8px 12px;
      margin: 10px 0;
      background: #0b1220;
      border-radius: 0 8px 8px 0;
    }
    .finding.HIGH { border-left-color: var(--danger); }
    .finding.MEDIUM { border-left-color: var(--warn); }
    .finding.LOW { border-left-color: var(--accent); }
    pre {
      background: #0b1220;
      padding: 10px;
      border-radius: 8px;
      overflow-x: auto;
      font-size: 0.85rem;
      white-space: pre-wrap;
    }
    .hidden { display: none; }
    label { font-size: 0.88rem; color: var(--muted); }
  </style>
</head>
<body>
  <div class="container">
    <h1>SecChecker</h1>
    <p class="subtitle">SQL Injection Analyzer, Code Vulnerability Scanner &amp; C/C++ Syntax + Sanitizer Runtime Checker</p>

    <div class="tabs">
      <button class="tab-btn active" onclick="switchTab('sql', this)">1. SQL Injection Check</button>
      <button class="tab-btn" onclick="switchTab('code', this)">2. Code Vulnerability Scan</button>
      <button class="tab-btn" onclick="switchTab('cpp', this)">3. C/C++ Syntax &amp; Runtime</button>
    </div>

    <div class="card">
      <div class="row" id="sql-controls">
        <label>Mode:
          <select id="sql-mode">
            <option value="auto">Auto-detect (Raw SQL or Code)</option>
            <option value="raw">Raw SQL Query / Input</option>
            <option value="code">SQL Inside Source Code</option>
          </select>
        </label>
      </div>

      <div class="row hidden" id="code-controls">
        <label>Language:
          <select id="code-lang">
            <option value="auto">Auto-detect</option>
            <option value="c">C</option>
            <option value="cpp">C++</option>
            <option value="python">Python</option>
          </select>
        </label>
      </div>

      <div class="row hidden" id="cpp-controls">
        <label>Language:
          <select id="cpp-lang">
            <option value="cpp">C++ (g++)</option>
            <option value="c">C (gcc)</option>
          </select>
        </label>
        <label><input type="checkbox" id="cpp-runtime" checked /> Run ASan/UBSan Runtime Check</label>
        <label><input type="checkbox" id="cpp-vuln" checked /> Also Run Static Vuln &amp; SQLi Scan</label>
      </div>

      <textarea id="input-code" placeholder="Paste SQL query, Python code, or C/C++ code here..."></textarea>

      <div id="stdin-wrap" class="hidden">
        <label for="cpp-stdin">Optional stdin for C/C++ runtime check:</label>
        <textarea id="cpp-stdin" class="stdin-box" placeholder="Optional program input..."></textarea>
      </div>

      <div class="actions">
        <button class="primary-btn" onclick="runCheck()">Run Check</button>
        <button class="sample-btn" onclick="loadSample('sqli_raw')">Sample: SQLi Payload</button>
        <button class="sample-btn" onclick="loadSample('sqli_py')">Sample: Python SQLi</button>
        <button class="sample-btn" onclick="loadSample('c_vuln')">Sample: C Buffer Overflow</button>
        <button class="sample-btn" onclick="loadSample('cpp_runtime')">Sample: C++ Runtime Crash</button>
        <button class="sample-btn" onclick="loadSample('cpp_syntax')">Sample: C++ Syntax Error</button>
      </div>
    </div>

    <div id="output" class="card hidden"></div>
  </div>

  <script>
    let currentTab = 'sql';

    const SAMPLES = {
      sqli_raw: {
        tab: 'sql',
        code: "SELECT * FROM users WHERE username = 'admin' OR '1'='1' --' AND active = 1; DROP TABLE users;"
      },
      sqli_py: {
        tab: 'sql',
        code: 'def get_user(cursor, user_id):\n    query = f"SELECT * FROM users WHERE id = {user_id}"\n    cursor.execute(query)\n    return cursor.fetchall()\n'
      },
      c_vuln: {
        tab: 'code',
        code: '#include <stdio.h>\n#include <string.h>\n\nint main() {\n    char buf[16];\n    char query[128];\n    gets(buf);\n    sprintf(query, "SELECT * FROM users WHERE name = \'%s\'", buf);\n    printf(buf);\n    return 0;\n}\n'
      },
      cpp_runtime: {
        tab: 'cpp',
        code: '#include <iostream>\n#include <vector>\n\nint main() {\n    std::vector<int> v = {1, 2, 3};\n    std::cout << v[5] << std::endl; // Out-of-bounds read caught by ASan\n    return 0;\n}\n'
      },
      cpp_syntax: {
        tab: 'cpp',
        code: '#include <iostream>\nint main() {\n    int x = 10\n    std::cout << x << std::endl;\n    return 0;\n}\n'
      }
    };

    function switchTab(tab, btn) {
      currentTab = tab;
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      if (btn) btn.classList.add('active');
      document.getElementById('sql-controls').classList.toggle('hidden', tab !== 'sql');
      document.getElementById('code-controls').classList.toggle('hidden', tab !== 'code');
      document.getElementById('cpp-controls').classList.toggle('hidden', tab !== 'cpp');
      document.getElementById('stdin-wrap').classList.toggle('hidden', tab !== 'cpp');
    }

    function loadSample(key) {
      const s = SAMPLES[key];
      const idx = { sql: 0, code: 1, cpp: 2 }[s.tab];
      const btn = document.querySelectorAll('.tab-btn')[idx];
      switchTab(s.tab, btn);
      document.getElementById('input-code').value = s.code;
    }

    function esc(str) {
      return String(str ?? '')
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;');
    }

    function renderFindings(title, findings) {
      if (!findings || findings.length === 0) {
        return `<h3>${esc(title)} <span class="badge badge-OK">CLEAN</span></h3>`;
      }
      const items = findings.map(f => `
        <div class="finding ${esc(f.severity)}">
          <div><span class="badge badge-${esc(f.severity)}">${esc(f.severity)}</span>
          <strong>${esc(f.rule_id)}</strong> (Line ${esc(f.line)}) — ${esc(f.title)}</div>
          ${f.snippet ? `<pre>${esc(f.snippet)}</pre>` : ''}
          <div style="color: var(--muted); font-size: 0.86rem;">Fix: ${esc(f.remediation)}</div>
        </div>
      `).join('');
      return `<h3>${esc(title)} (${findings.length})</h3>${items}`;
    }

    async function runCheck() {
      const code = document.getElementById('input-code').value;
      const out = document.getElementById('output');
      if (!code.trim()) {
        out.classList.remove('hidden');
        out.innerHTML = '<p>Please enter SQL or code first.</p>';
        return;
      }

      out.classList.remove('hidden');
      out.innerHTML = '<p>Running analysis...</p>';

      let url = '/api/scan/sql';
      let body = { input: code, mode: document.getElementById('sql-mode').value };

      if (currentTab === 'code') {
        url = '/api/scan/code';
        body = { code, language: document.getElementById('code-lang').value };
      } else if (currentTab === 'cpp') {
        url = '/api/cpp/check';
        body = {
          code,
          language: document.getElementById('cpp-lang').value,
          stdin: document.getElementById('cpp-stdin').value,
          check_runtime: document.getElementById('cpp-runtime').checked,
          check_vulnerabilities: document.getElementById('cpp-vuln').checked
        };
      }

      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      const data = await res.json();

      if (currentTab === 'sql') {
        out.innerHTML = `<p><strong>Summary:</strong> ${esc(data.summary)}</p>` +
          renderFindings('SQL Injection Findings', data.findings);
      } else if (currentTab === 'code') {
        out.innerHTML = `<p><strong>Detected Language:</strong> ${esc(data.language.toUpperCase())}</p>` +
          renderFindings('Code Vulnerability Findings', data.vulnerability_scan.findings) +
          renderFindings('Embedded SQL Injection Findings', data.sqli_scan.findings);
      } else {
        const syn = data.syntax;
        const synBadge = syn.valid_syntax ? '<span class="badge badge-OK">VALID SYNTAX</span>' : '<span class="badge badge-HIGH">SYNTAX ERROR</span>';
        let html = `<h3>Syntax Check ${synBadge}</h3><pre>${esc(syn.raw_output)}</pre>`;

        if (data.runtime) {
          const rt = data.runtime;
          const rtBadge = rt.runtime_ok ? '<span class="badge badge-OK">RUNTIME OK</span>' : '<span class="badge badge-HIGH">RUNTIME ISSUE</span>';
          html += `<h3>Runtime Check (Sanitizers: ${rt.sanitizers_enabled ? 'ON' : 'OFF'}) ${rtBadge}</h3>`;
          if (rt.runtime_issues && rt.runtime_issues.length) {
            html += rt.runtime_issues.map(i => `<div class="finding HIGH">${esc(i)}</div>`).join('');
          }
          if (rt.stdout) html += `<div><strong>Stdout:</strong><pre>${esc(rt.stdout)}</pre></div>`;
          if (rt.stderr) html += `<div><strong>Stderr:</strong><pre>${esc(rt.stderr)}</pre></div>`;
        }
        if (data.vulnerabilities) {
          html += renderFindings('Static C/C++ Vulnerabilities', data.vulnerabilities.findings);
        }
        if (data.sqli) {
          html += renderFindings('Embedded SQL Injection Findings', data.sqli.findings);
        }
        out.innerHTML = html;
      }
    }
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    """Serve single-page security checker dashboard."""
    return INDEX_HTML
