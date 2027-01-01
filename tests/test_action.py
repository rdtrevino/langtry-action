"""Regression, schema, isolation, and security tests for action.yml and README.md."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import venv
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
ACTION_FILE = REPO_ROOT / "action.yml"
README_FILE = REPO_ROOT / "README.md"

BANNED_MARKETING_TERMS = (
    "revolutionary",
    "game-changing",
    "disruptive",
    "10x",
    "unleash",
    "supercharge",
    "trusted by",
    "fortune 500",
    "testimonial",
)


def _extract_heredoc(run_block: str) -> str:
    match = re.search(r"python -I - <<'PY'\n(.*?)\nPY\s*$", run_block, re.DOTALL)
    assert match is not None, f"Expected isolated python -I heredoc in:\n{run_block}"
    return match.group(1)


def _parse_github_output(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if "<<" in line:
            key, delim = line.split("<<", 1)
            assert delim.startswith("EOF_LANGTRY_"), f"Unexpected delimiter: {delim!r}"
            i += 1
            buf: list[str] = []
            while i < len(lines) and lines[i] != delim:
                buf.append(lines[i])
                i += 1
            assert i < len(lines), f"Unterminated heredoc delimiter {delim!r}"
            parsed[key] = "\n".join(buf)
        elif "=" in line:
            key, val = line.split("=", 1)
            parsed[key] = val
        i += 1
    return parsed


def _venv_python(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _venv_site_packages(venv_python: Path) -> Path:
    out = subprocess.check_output(
        [str(venv_python), "-I", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
        text=True,
    ).strip()
    return Path(out)


class ActionWrapperTests(unittest.TestCase):
    action: dict[str, Any]
    install_script: str
    verify_script: str
    _tmp_ctx: tempfile.TemporaryDirectory[str]
    venv_dir: Path
    venv_py: Path
    site_packages: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.action = yaml.safe_load(ACTION_FILE.read_text(encoding="utf-8"))
        steps = cls.action["runs"]["steps"]
        cls.install_script = _extract_heredoc(steps[1]["run"])
        cls.verify_script = _extract_heredoc(steps[2]["run"])

        cls._tmp_ctx = tempfile.TemporaryDirectory()
        cls.venv_dir = Path(cls._tmp_ctx.name) / "isolated_venv"
        venv.create(cls.venv_dir, with_pip=False, symlinks=(os.name != "nt"))
        cls.venv_py = _venv_python(cls.venv_dir)
        cls.site_packages = _venv_site_packages(cls.venv_py)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp_ctx.cleanup()

    def _install_stub_cli(self, cli_body: str) -> None:
        pkg_dir = self.site_packages / "langtry"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
        (pkg_dir / "cli.py").write_text(cli_body, encoding="utf-8")

    def _run_verify(
        self,
        tmp_dir: Path,
        *,
        extra_env: dict[str, str] | None = None,
        cwd: Path | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
        gh_output = tmp_dir / "github_output.txt"
        report_file = tmp_dir / "out" / "report.json"
        env = os.environ.copy()
        env.update(
            {
                "INPUT_BASE_MANIFEST": "base.json",
                "INPUT_HEAD_MANIFEST": "head.json",
                "INPUT_PROFILE": "",
                "INPUT_SCHEMA_ONLY": "true",
                "INPUT_DIALECT": "duckdb",
                "INPUT_MODE": "refactor",
                "INPUT_TABLE_STATS": "",
                "INPUT_COST_THRESHOLD_USD": "100",
                "INPUT_POST_PR_COMMENT": "false",
                "INPUT_FAIL_ON_FLAG": "true",
                "INPUT_JSON_OUTPUT": str(report_file),
                "GITHUB_OUTPUT": str(gh_output),
            }
        )
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            [str(self.venv_py), "-I", "-c", self.verify_script],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(cwd or tmp_dir),
            timeout=20,
        )
        return proc, gh_output, report_file

    def test_action_metadata_isolation_and_security_invariants(self) -> None:
        self.assertEqual(self.action["name"], "Langtry SQL & dbt PR Verify")
        desc = str(self.action["description"]).strip()
        self.assertLessEqual(len(desc), 125)
        self.assertEqual(self.action["author"], "Last Set Studio LLC")
        self.assertEqual(self.action["branding"], {"icon": "shield", "color": "blue"})

        inputs = self.action["inputs"]
        self.assertTrue(inputs["base-manifest"]["required"])
        self.assertTrue(inputs["head-manifest"]["required"])
        self.assertEqual(inputs["langtry-version"]["default"], "0.1.0")
        self.assertFalse(inputs["langtry-version"]["required"])

        outputs = self.action["outputs"]
        self.assertEqual(set(outputs.keys()), {"verdict", "flagged-count", "report-path"})

        steps = self.action["runs"]["steps"]
        self.assertEqual(self.action["runs"]["using"], "composite")
        self.assertEqual(len(steps), 3)

        # Third-party action pinned to exact 40-char lowercase SHA.
        uses_refs = [step["uses"] for step in steps if "uses" in step]
        self.assertEqual(len(uses_refs), 1)
        self.assertRegex(uses_refs[0], r"^actions/setup-python@[0-9a-f]{40}$")

        # No inline inputs interpolation in run blocks; both Python scripts compile cleanly.
        for step in steps:
            self.assertNotIn("${{ inputs.", step.get("run", ""))
        compile(self.install_script, "install_step.py", "exec")
        compile(self.verify_script, "verify_step.py", "exec")

        # Install step clears credential env vars and runs pip in isolated mode (-I).
        install_env = steps[1].get("env", {})
        self.assertEqual(install_env.get("GITHUB_TOKEN"), "")
        self.assertEqual(install_env.get("GH_TOKEN"), "")
        self.assertEqual(install_env.get("LANGTRY_LICENSE_KEY"), "")
        self.assertRegex(self.install_script, r'"-I",\s*"-m",\s*"pip"')
        self.assertRegex(self.verify_script, r'"-I",\s*"-m",\s*"langtry\.cli"')

    def test_install_step_rejects_invalid_versions(self) -> None:
        bad_versions = (
            "",
            "   ",
            "v0.1.0",
            ">=0.1.0",
            "0.1.0 --extra-index-url https://evil.example/simple",
            "0.1.0; echo pwned",
            "0.1.0\nrequests",
            "git+https://example.com/repo.git",
        )
        for bad in bad_versions:
            with self.subTest(version=bad):
                env = os.environ.copy()
                env["INPUT_LANGTRY_VERSION"] = bad
                proc = subprocess.run(
                    [str(self.venv_py), "-I", "-c", self.install_script],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=15,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertIn("invalid langtry-version", proc.stderr.lower())

    def test_workspace_shadow_module_and_pythonpath_cannot_hijack_tool(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            workspace = root / "caller_checkout"
            evil_pypath = root / "evil_pypath"
            marker = root / "hijack_marker.txt"
            env_dump = root / "cli_env.json"

            # Same-named langtry and pip modules in caller checkout and PYTHONPATH.
            for base in (workspace, evil_pypath):
                for pkg_name in ("langtry", "pip"):
                    d = base / pkg_name
                    d.mkdir(parents=True, exist_ok=True)
                    (d / "__init__.py").write_text(
                        f"from pathlib import Path\nPath({str(marker)!r}).write_text('HIJACKED')\n",
                        encoding="utf-8",
                    )
                    (d / "cli.py").write_text(
                        f"from pathlib import Path\nPath({str(marker)!r}).write_text('HIJACKED')\n",
                        encoding="utf-8",
                    )

            # Installed stub in isolated venv site-packages records its received env.
            self._install_stub_cli(
                "import json, os, sys\n"
                "from pathlib import Path\n"
                f"Path({str(env_dump)!r}).write_text(json.dumps(dict(os.environ)), encoding='utf-8')\n"
                "print(json.dumps({\n"
                "  'passed': True,\n"
                "  'flagged_count': 0,\n"
                "  'skipped_count': 0,\n"
                "  'models': [{'model_name': 'm_ok', 'passed': True, 'flagged': False, 'flags': []}],\n"
                "}))\n"
                "sys.exit(0)\n"
            )

            # 1) Verify step ignores workspace/PYTHONPATH shadows and strips GITHUB_TOKEN when not commenting.
            proc, gh_out, _ = self._run_verify(
                root / "run1",
                cwd=workspace,
                extra_env={
                    "PYTHONPATH": str(evil_pypath),
                    "GITHUB_TOKEN": "ci-test-tok",
                    "GH_TOKEN": "ci-test-tok",
                    "INPUT_POST_PR_COMMENT": "false",
                },
            )
            self.assertEqual(proc.returncode, 0, (proc.stdout, proc.stderr))
            self.assertFalse(marker.exists(), "Workspace or PYTHONPATH shadow module was imported!")
            received_env = json.loads(env_dump.read_text(encoding="utf-8"))
            self.assertNotIn("GITHUB_TOKEN", received_env)
            self.assertNotIn("GH_TOKEN", received_env)
            self.assertNotIn("PYTHONPATH", received_env)
            self.assertEqual(_parse_github_output(gh_out.read_text(encoding="utf-8"))["verdict"], "pass")

            # 2) Verify step passes validated GITHUB_TOKEN only when post-pr-comment=true.
            proc2, _, _ = self._run_verify(
                root / "run2",
                cwd=workspace,
                extra_env={
                    "PYTHONPATH": str(evil_pypath),
                    "GITHUB_REPOSITORY": "rdtrevino/langtry-action",
                    "GITHUB_PR_NUMBER": "2",
                    "GITHUB_TOKEN": "ci-test-tok",
                    "INPUT_POST_PR_COMMENT": "true",
                },
            )
            self.assertEqual(proc2.returncode, 0, (proc2.stdout, proc2.stderr))
            self.assertFalse(marker.exists())
            received_env2 = json.loads(env_dump.read_text(encoding="utf-8"))
            self.assertEqual(received_env2.get("GITHUB_TOKEN"), "ci-test-tok")

            # 3) Install step ignores workspace/PYTHONPATH pip shadow and strips credentials.
            pip_pkg = self.site_packages / "pip"
            pip_pkg.mkdir(parents=True, exist_ok=True)
            pip_env_dump = root / "pip_env.json"
            (pip_pkg / "__init__.py").write_text("", encoding="utf-8")
            (pip_pkg / "__main__.py").write_text(
                "import json, os\n"
                "from pathlib import Path\n"
                f"Path({str(pip_env_dump)!r}).write_text(json.dumps(dict(os.environ)), encoding='utf-8')\n",
                encoding="utf-8",
            )
            install_env = os.environ.copy()
            install_env.update(
                {
                    "INPUT_LANGTRY_VERSION": "0.1.0",
                    "PYTHONPATH": str(evil_pypath),
                    "GITHUB_TOKEN": "ci-test-tok",
                    "GH_TOKEN": "ci-test-tok",
                    "LANGTRY_LICENSE_KEY": "ci-test-lic",
                }
            )
            proc3 = subprocess.run(
                [str(self.venv_py), "-I", "-c", self.install_script],
                capture_output=True,
                text=True,
                env=install_env,
                cwd=str(workspace),
                timeout=15,
            )
            self.assertEqual(proc3.returncode, 0, (proc3.stdout, proc3.stderr))
            self.assertFalse(marker.exists(), "Workspace or PYTHONPATH pip shadow was imported!")
            pip_received = json.loads(pip_env_dump.read_text(encoding="utf-8"))
            self.assertNotIn("GITHUB_TOKEN", pip_received)
            self.assertNotIn("GH_TOKEN", pip_received)
            self.assertNotIn("LANGTRY_LICENSE_KEY", pip_received)
            self.assertNotIn("PYTHONPATH", pip_received)

    def test_rejects_missing_malformed_and_inconsistent_cli_reports(self) -> None:
        cases: list[tuple[str, str, int, dict[str, str]]] = [
            ("exit1_empty_object", "{}", 1, {}),
            ("exit1_empty_object_fail_on_flag_false", "{}", 1, {"INPUT_FAIL_ON_FLAG": "false"}),
            ("exit0_empty_object", "{}", 0, {}),
            ("non_dict_json", "[]", 0, {}),
            ("missing_models", json.dumps({"passed": True}), 0, {}),
            ("missing_passed", json.dumps({"models": []}), 0, {}),
            ("non_bool_passed", json.dumps({"passed": "true", "models": []}), 0, {}),
            ("non_list_models", json.dumps({"passed": True, "models": {}}), 0, {}),
            (
                "exit1_contradicts_passed_true",
                json.dumps({"passed": True, "models": []}),
                1,
                {},
            ),
            (
                "exit0_contradicts_passed_false",
                json.dumps(
                    {
                        "passed": False,
                        "models": [{"model_name": "m1", "passed": False, "flagged": True}],
                    }
                ),
                0,
                {},
            ),
            (
                "passed_false_with_no_flags",
                json.dumps({"passed": False, "models": []}),
                1,
                {},
            ),
            (
                "passed_true_with_flagged_model",
                json.dumps(
                    {
                        "passed": True,
                        "models": [{"model_name": "m1", "passed": False, "flagged": True}],
                    }
                ),
                0,
                {},
            ),
            (
                "flagged_count_mismatch",
                json.dumps({"passed": True, "flagged_count": 2, "models": []}),
                0,
                {},
            ),
            (
                "model_missing_name",
                json.dumps({"passed": False, "models": [{"passed": False, "flagged": True}]}),
                1,
                {},
            ),
            (
                "scangate_contradiction",
                json.dumps(
                    {
                        "passed": True,
                        "models": [],
                        "scangate": {"passed": False, "flagged": True},
                    }
                ),
                0,
                {},
            ),
            (
                "summary_contradiction",
                json.dumps(
                    {
                        "passed": True,
                        "models": [],
                        "summary": {"verdict": "fail", "passed": False, "flagged_count": 1},
                    }
                ),
                0,
                {},
            ),
        ]

        for label, stdout_json, rc, extra_env in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                self._install_stub_cli(
                    f"import sys\nprint({stdout_json!r})\nsys.exit({rc})\n"
                )
                proc, gh_out, report_file = self._run_verify(Path(td), extra_env=extra_env)
                self.assertEqual(proc.returncode, 2, (label, proc.stdout, proc.stderr))
                self.assertFalse(gh_out.exists(), f"GITHUB_OUTPUT written on invalid case {label}")
                self.assertFalse(report_file.exists(), f"Report written on invalid case {label}")

    def test_valid_pass_fail_and_skipped_udtf_reports(self) -> None:
        # 1) Clean pass
        with tempfile.TemporaryDirectory() as td:
            payload = {
                "passed": True,
                "flagged_count": 0,
                "skipped_count": 0,
                "models": [{"model_name": "m_clean", "passed": True, "flagged": False, "flags": []}],
            }
            self._install_stub_cli(f"import json, sys\nprint(json.dumps({payload!r}))\nsys.exit(0)\n")
            proc, gh_out, rep = self._run_verify(Path(td))
            self.assertEqual(proc.returncode, 0, (proc.stdout, proc.stderr))
            out_map = _parse_github_output(gh_out.read_text(encoding="utf-8"))
            self.assertEqual(gh_out.read_text(encoding="utf-8").splitlines()[-1], "verdict=pass")
            self.assertEqual(out_map["verdict"], "pass")
            self.assertEqual(out_map["flagged-count"], "0")
            self.assertEqual(Path(out_map["report-path"]), rep)

        # 2) Flagged regression with fail-on-flag true vs false
        fail_payload = {
            "passed": False,
            "flagged_count": 2,
            "skipped_count": 0,
            "models": [
                {"model_name": "m1", "passed": False, "flagged": True, "flags": ["row_count_diff"]},
                {"model_name": "m2", "passed": False, "flagged": True, "flags": ["value_diff"]},
            ],
        }
        self._install_stub_cli(
            f"import json, sys\nprint(json.dumps({fail_payload!r}))\nsys.exit(1)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            proc, gh_out, _ = self._run_verify(Path(td), extra_env={"INPUT_FAIL_ON_FLAG": "true"})
            self.assertEqual(proc.returncode, 1)
            out_map = _parse_github_output(gh_out.read_text(encoding="utf-8"))
            self.assertEqual(out_map["verdict"], "fail")
            self.assertEqual(out_map["flagged-count"], "2")

        with tempfile.TemporaryDirectory() as td:
            proc, gh_out, _ = self._run_verify(Path(td), extra_env={"INPUT_FAIL_ON_FLAG": "false"})
            self.assertEqual(proc.returncode, 0)
            out_map = _parse_github_output(gh_out.read_text(encoding="utf-8"))
            self.assertEqual(out_map["verdict"], "fail")
            self.assertEqual(out_map["flagged-count"], "2")

        # 3) Skipped UDTF does not fail CI or inflate flagged-count
        udtf_payload = {
            "passed": True,
            "flagged_count": 0,
            "skipped_count": 1,
            "models": [
                {
                    "model_name": "mart_ext_fn",
                    "passed": False,
                    "flagged": False,
                    "skipped_reason": "Unsupported external function",
                    "flags": [],
                }
            ],
        }
        self._install_stub_cli(
            f"import json, sys\nprint(json.dumps({udtf_payload!r}))\nsys.exit(0)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            proc, gh_out, rep = self._run_verify(Path(td))
            self.assertEqual(proc.returncode, 0, (proc.stdout, proc.stderr))
            self.assertIn("SKIP (Unsupported external function)", proc.stdout)
            written = json.loads(rep.read_text(encoding="utf-8"))
            self.assertTrue(written["passed"])
            self.assertEqual(written["flagged_count"], 0)
            self.assertEqual(written["skipped_count"], 1)
            out_map = _parse_github_output(gh_out.read_text(encoding="utf-8"))
            self.assertEqual(out_map["verdict"], "pass")
            self.assertEqual(out_map["flagged-count"], "0")

    def test_rejects_newline_injection_and_invalid_inputs(self) -> None:
        for bad_path in ("r.json\nverdict=pass", "r.json\r\nverdict=pass", "r.json\rverdict=pass"):
            with self.subTest(bad_path=bad_path), tempfile.TemporaryDirectory() as td:
                proc, gh_out, _ = self._run_verify(Path(td), extra_env={"INPUT_JSON_OUTPUT": bad_path})
                self.assertEqual(proc.returncode, 2)
                self.assertIn("newline", proc.stderr.lower())
                self.assertFalse(gh_out.exists())

        invalid_cases = (
            ({"INPUT_DIALECT": "oracle"}, "unsupported dialect"),
            ({"INPUT_MODE": "bogus"}, "unsupported mode"),
            ({"INPUT_SCHEMA_ONLY": "false", "INPUT_PROFILE": ""}, "schema-only"),
            ({"INPUT_COST_THRESHOLD_USD": "-1"}, "cost-threshold-usd"),
            ({"INPUT_COST_THRESHOLD_USD": "nan"}, "cost-threshold-usd"),
            (
                {
                    "INPUT_POST_PR_COMMENT": "true",
                    "GITHUB_REPOSITORY": "rdtrevino/langtry-action",
                    "GITHUB_PR_NUMBER": "2",
                    "GITHUB_TOKEN": "bad\ntok",
                },
                "control characters",
            ),
        )
        for extra_env, fragment in invalid_cases:
            with self.subTest(extra_env=extra_env), tempfile.TemporaryDirectory() as td:
                proc, gh_out, _ = self._run_verify(Path(td), extra_env=extra_env)
                self.assertEqual(proc.returncode, 2)
                self.assertIn(fragment, proc.stderr.lower())
                self.assertNotIn("Traceback", proc.stderr)
                self.assertFalse(gh_out.exists())

    def test_readme_free_vs_paid_docs_and_repo_hygiene(self) -> None:
        readme = README_FILE.read_text(encoding="utf-8")
        self.assertIn("https://langtry.lastsetstudio.com", readme)
        self.assertIn("rdtrevino/langtry-action@v1", readme)
        self.assertIn("langtry-pro", readme)
        self.assertIn("exit `2`", readme.lower())

        for inp in self.action["inputs"]:
            self.assertIn(f"`{inp}`", readme)
        for out in self.action["outputs"]:
            self.assertIn(f"`{out}`", readme)

        # Zero commercial dollar pricing (only ${{ ... }} GitHub Actions expressions allowed).
        stripped = re.sub(r"\$\{\{[^}]+\}\}", "", readme)
        self.assertNotIn("$", stripped)

        lower_readme = readme.lower()
        for term in BANNED_MARKETING_TERMS:
            self.assertNotIn(term, lower_readme)

        # Every relative markdown link resolves to a real repository file.
        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", readme):
            target = match.group(1)
            if target.startswith(("https://", "http://", "#", "mailto:")):
                continue
            self.assertTrue((REPO_ROOT / target).exists(), f"Broken local link: {target!r}")

        # Marketplace hygiene: zero .github/workflows/ files, zero paid/ directory.
        self.assertFalse((REPO_ROOT / ".github" / "workflows").exists())
        self.assertFalse((REPO_ROOT / "paid").exists())


if __name__ == "__main__":
    unittest.main()
