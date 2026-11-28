"""C/C++ syntax checker and sandboxed sanitizer runtime checker."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass

MAX_OUTPUT_CHARS = 8000
RUN_TIMEOUT_SECONDS = 2.5

DIAG_PATTERN = re.compile(
    r"^[^:\n]+:(?P<line>\d+):(?P<col>\d+):\s+(?P<level>fatal error|error|warning|note):\s+(?P<msg>.+)$"
)
ASAN_PATTERN = re.compile(r"ERROR:\s+AddressSanitizer:\s+([^\n]+)")
UBSAN_PATTERN = re.compile(r"runtime error:\s+([^\n]+)")


@dataclass
class CompilerDiagnostic:
    level: str
    line: int
    column: int
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


def _select_compiler(language: str) -> tuple[str | None, str]:
    lang = "cpp" if language == "cpp" else "c"
    compiler = shutil.which("g++" if lang == "cpp" else "gcc")
    if not compiler and lang == "c":
        compiler = shutil.which("g++")
    return compiler, lang


def _parse_diagnostics(stderr_text: str) -> list[CompilerDiagnostic]:
    diags: list[CompilerDiagnostic] = []
    for line in stderr_text.splitlines():
        match = DIAG_PATTERN.match(line.strip())
        if match:
            diags.append(
                CompilerDiagnostic(
                    level=match.group("level"),
                    line=int(match.group("line")),
                    column=int(match.group("col")),
                    message=match.group("msg").strip(),
                )
            )
    return diags


def _posix_limits() -> None:
    """Apply CPU, file-size, and core-dump limits on POSIX (leave RLIMIT_AS open for ASan)."""
    import resource

    resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def check_cpp_syntax(code: str, language: str = "cpp") -> dict:
    """Check C/C++ syntax and compiler warnings using gcc/g++ -fsyntax-only."""
    if not code.strip():
        return {
            "available": True,
            "valid_syntax": False,
            "language": language,
            "diagnostics": [],
            "raw_output": "No C/C++ code provided.",
        }

    compiler, lang = _select_compiler(language)
    if not compiler:
        return {
            "available": False,
            "valid_syntax": False,
            "language": lang,
            "diagnostics": [],
            "raw_output": "gcc/g++ compiler not installed on this host (available inside Docker).",
        }

    ext = ".cpp" if lang == "cpp" else ".c"
    with tempfile.TemporaryDirectory(prefix="cpp_syntax_") as tmpdir:
        src_path = os.path.join(tmpdir, f"main{ext}")
        with open(src_path, "w", encoding="utf-8") as fh:
            fh.write(code)

        proc = subprocess.run(
            [compiler, "-fsyntax-only", "-Wall", "-Wextra", src_path],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    raw = (proc.stderr or proc.stdout or "").strip()[:MAX_OUTPUT_CHARS]
    diagnostics = _parse_diagnostics(raw)
    return {
        "available": True,
        "valid_syntax": proc.returncode == 0,
        "language": lang,
        "compiler": os.path.basename(compiler),
        "diagnostics": [d.to_dict() for d in diagnostics],
        "raw_output": raw or "Syntax check passed with no errors or warnings.",
    }


def check_cpp_runtime(code: str, language: str = "cpp", stdin_data: str = "") -> dict:
    """Compile C/C++ code with ASan/UBSan (when supported) and execute in a bounded temp sandbox."""
    if not code.strip():
        return {
            "available": True,
            "compiled": False,
            "runtime_ok": False,
            "language": language,
            "sanitizers_enabled": False,
            "runtime_issues": [],
            "stdout": "",
            "stderr": "No C/C++ code provided.",
        }

    compiler, lang = _select_compiler(language)
    if not compiler:
        return {
            "available": False,
            "compiled": False,
            "runtime_ok": False,
            "language": lang,
            "sanitizers_enabled": False,
            "runtime_issues": [],
            "stdout": "",
            "stderr": "gcc/g++ compiler not installed on this host (available inside Docker).",
        }

    ext = ".cpp" if lang == "cpp" else ".c"
    exe_name = "prog.exe" if os.name == "nt" else "prog"

    with tempfile.TemporaryDirectory(prefix="cpp_run_") as tmpdir:
        src_path = os.path.join(tmpdir, f"main{ext}")
        bin_path = os.path.join(tmpdir, exe_name)
        with open(src_path, "w", encoding="utf-8") as fh:
            fh.write(code)

        sanitizers_enabled = True
        compile_cmd = [
            compiler,
            "-O1",
            "-g",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            src_path,
            "-o",
            bin_path,
        ]
        comp_proc = subprocess.run(compile_cmd, capture_output=True, text=True, timeout=15, check=False)

        # Fallback if host compiler lacks libasan/libubsan (common on some MinGW setups)
        if comp_proc.returncode != 0 and ("sanitize" in comp_proc.stderr.lower() or "libasan" in comp_proc.stderr.lower()):
            sanitizers_enabled = False
            comp_proc = subprocess.run(
                [compiler, "-O1", "-g", src_path, "-o", bin_path],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )

        if comp_proc.returncode != 0:
            raw_err = (comp_proc.stderr or comp_proc.stdout).strip()[:MAX_OUTPUT_CHARS]
            return {
                "available": True,
                "compiled": False,
                "runtime_ok": False,
                "language": lang,
                "sanitizers_enabled": sanitizers_enabled,
                "compile_diagnostics": [d.to_dict() for d in _parse_diagnostics(raw_err)],
                "runtime_issues": [],
                "stdout": "",
                "stderr": raw_err,
            }

        run_env = {"ASAN_OPTIONS": "detect_leaks=0", "UBSAN_OPTIONS": "print_stacktrace=1"}
        preexec = _posix_limits if os.name == "posix" else None

        try:
            run_proc = subprocess.run(
                [bin_path],
                input=stdin_data,
                capture_output=True,
                text=True,
                timeout=RUN_TIMEOUT_SECONDS,
                cwd=tmpdir,
                env=run_env,
                preexec_fn=preexec,
                check=False,
            )
            timed_out = False
            returncode = run_proc.returncode
            stdout_text = run_proc.stdout[:MAX_OUTPUT_CHARS]
            stderr_text = run_proc.stderr[:MAX_OUTPUT_CHARS]
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            returncode = -1
            stdout_text = (exc.stdout or "")[:MAX_OUTPUT_CHARS] if isinstance(exc.stdout, str) else ""
            stderr_text = f"Execution timed out after {RUN_TIMEOUT_SECONDS}s (possible infinite loop)."

    runtime_issues: list[str] = []
    if timed_out:
        runtime_issues.append(f"Timeout exceeded ({RUN_TIMEOUT_SECONDS}s)")
    for match in ASAN_PATTERN.finditer(stderr_text):
        runtime_issues.append(f"AddressSanitizer: {match.group(1).strip()}")
    for match in UBSAN_PATTERN.finditer(stderr_text):
        runtime_issues.append(f"UndefinedBehaviorSanitizer: {match.group(1).strip()}")
    if returncode != 0 and not runtime_issues:
        runtime_issues.append(f"Process exited abnormally with code {returncode}")

    return {
        "available": True,
        "compiled": True,
        "runtime_ok": returncode == 0 and not timed_out and not runtime_issues,
        "exit_code": returncode,
        "timed_out": timed_out,
        "language": lang,
        "sanitizers_enabled": sanitizers_enabled,
        "runtime_issues": runtime_issues,
        "stdout": stdout_text,
        "stderr": stderr_text,
    }
