"""Strict offline check runner. Only the checked-in inventory authorizes dispatch."""

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict
from functools import lru_cache
from pathlib import Path

import runtime
from catalog import AREAS, HERE, ROOT, differences, inventory, suites

PY = sys.executable
GRADLE_HOME = Path(os.environ.get("GRADLE_USER_HOME", Path.home() / ".gradle")).resolve()
GO = os.environ.get("CHECK_GO", "go")
PATH = os.environ.get("PATH", "") + ":/usr/sbin:/sbin"


def fixture(name):
    return "P0_GUEST_OCI_TEST_DIR" if name == "OCI" else "CHECK_" + name


@lru_cache(None)
def missing(need):
    if need == "python":
        return False
    if need.startswith("fixture:"):
        directory = Path(os.getenv(fixture(need.split(":")[1]), ""))
        return not directory.is_absolute() or not directory.is_dir()
    if need.startswith("py:"):
        return importlib.util.find_spec(need[3:]) is None
    if need == "playwright":
        p = ROOT / "qualification/journeys/seafile"
        package = p / "node_modules/playwright-core/package.json"
        return (
            not package.is_file()
            or json.loads(package.read_text())["version"]
            != json.loads((p / "package.json").read_text())["dependencies"]["playwright-core"]
        )
    if need == "gradle":
        # Wrapper downloads precede Gradle's own --offline switch. Check the
        # exact URL cache key for both independent builds, not any Gradle ZIP.
        for base in (ROOT, ROOT / "qualification"):
            wrapper = base / "gradle/wrapper/gradle-wrapper.properties"
            url = next(
                line.split("=", 1)[1]
                for line in wrapper.read_text().splitlines()
                if line.startswith("distributionUrl=")
            ).replace("\\:", ":")
            dist = url.split("/")[-1].removesuffix(".zip")
            value = int.from_bytes(hashlib.md5(url.encode(), usedforsecurity=False).digest())
            key = ""
            while value:
                value, digit = divmod(value, 36)
                key = "0123456789abcdefghijklmnopqrstuvwxyz"[digit] + key
            folder = GRADLE_HOME / "wrapper/dists" / dist / key
            if (
                not (folder / (dist + ".zip.ok")).is_file()
                or not (folder / dist.removesuffix("-bin") / "bin/gradle").is_file()
            ):
                return True
        return not shutil.which("java", path=PATH)
    if need == "node":
        return (
            not shutil.which("node", path=PATH)
            or subprocess.run(
                ["node", "-e", 'process.exit(Number(process.versions.node.split(".")[0]) < 24 ? 1 : 0)'],
                env={"PATH": PATH},
                check=False,
                capture_output=True,
                timeout=10,
            ).returncode
            != 0
        )
    if need in ("go", "go>=1.25"):
        if not shutil.which(GO, path=PATH):
            return True
        if need == "go>=1.25":
            v = subprocess.run(
                [GO, "version"],
                check=False,
                env={"PATH": PATH, "GOTOOLCHAIN": "local", "GOENV": "off"},
                capture_output=True,
                text=True,
                timeout=10,
            )
            match = re.search(r"go(\d+)\.(\d+)", v.stdout)
            return not match or tuple(map(int, match.groups())) < (1, 25)
        return False
    return not shutil.which(need, path=PATH)


def command(s):
    if s.runtime:
        raise ValueError("guest cases must not execute on the host")
    if s.engine == "static":
        return [PY, "-IB", str(ROOT / "check"), "static", "--json"]
    if s.engine == "python":
        return [PY, "-IB", str(HERE / "python_cases.py"), str(ROOT / s.path), "{report}", *s.cases]
    if s.engine == "go":
        files = [s.path.replace("_test.go", ".go"), s.path] if s.area == "guest" else ["-mod=readonly", "."]
        return [GO, "test", "-json", "-count=1", *files]
    if s.engine == "node":
        return ["node", "--test", "--test-reporter=tap", s.path]
    if s.engine == "gradle":
        return [
            "./gradlew",
            "--offline",
            "--no-daemon",
            "--max-workers=2",
            "--no-build-cache",
            "-Dorg.gradle.jvmargs=-Xmx2g -XX:ActiveProcessorCount=4",
            "-Pkotlin.compiler.execution.strategy=in-process",
            "-I",
            str(HERE / "reports.gradle"),
            "check",
        ]
    if s.engine == "script":
        args = [
            os.getenv(fixture(n[8:]), "{" + fixture(n[8:]) + "}")
            for n in s.needs
            if n.startswith("fixture:")
        ]
        prefix = [PY, "-IB"] if s.needs[0] == "python" else [s.needs[0]]
        if "gradle" in s.needs:
            args += ["-I", str(HERE / "reports.gradle"), "--no-build-cache"]
        return [*prefix, str(ROOT / s.path), *args]
    raise ValueError("manual suite cannot be dispatched")


def cwd(s, tmp):
    if s.engine == "gradle" and s.area == "qualification":
        return ROOT / "qualification"
    if s.engine == "go" and s.area == "graph":
        return ROOT / s.path
    return ROOT


def environment(s, tmp):
    env = {
        "PATH": PATH,
        "HOME": str(tmp),
        "TMPDIR": str(tmp),
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if "gradle" in s.needs:
        env.update(GRADLE_USER_HOME=str(GRADLE_HOME), CHECK_XML=str(tmp / "xml"))
        if "JAVA_HOME" in os.environ:
            env["JAVA_HOME"] = os.environ["JAVA_HOME"]
    if s.engine == "static":
        env.update(CHECK_GO=GO, CHECK_TMPDIR=str(tmp))
    if s.engine in ("go", "static"):
        env.update(
            GOWORK="off",
            GOENV="off",
            GOPROXY="off",
            GOTOOLCHAIN="local",
            GOTELEMETRY="off",
            GOCACHE=os.getenv("GOCACHE", str(Path.home() / ".cache/go-build")),
            GOMODCACHE=os.getenv("GOMODCACHE", str(Path.home() / "go/pkg/mod")),
        )
    if "fixture:OCI" in s.needs:
        env["P0_GUEST_OCI_TEST_DIR"] = os.environ["P0_GUEST_OCI_TEST_DIR"]
    return env


def junit(folder):
    observed, failures = [], []
    for file in folder.rglob("TEST-*.xml"):
        suite = ET.parse(file).getroot()
        for case in suite.findall("testcase"):
            name = case.attrib["classname"].split(".")[-1] + "." + case.attrib["name"].removesuffix("()")
            observed.append(name)
            if any(case.find(key) is not None for key in ("skipped", "failure", "error")):
                failures.append(name)
    return {"observed": observed, "failures": failures}


def evidence(s, tmp, output):
    if s.engine == "static":
        data = json.loads(output)
        rows = data["checks"]
        if data["target"] != "static" or not rows or data.get("error"):
            raise ValueError(data.get("error", "missing static checks"))
        failures = [row["name"] for row in rows if row["status"] != "passed"]
        if (data["status"] == "ok") != (not failures):
            raise ValueError("inconsistent static report")
        return {"observed": ["static"], "failures": failures, "static": data}
    if s.engine == "python":
        return json.loads((tmp / "report").read_text())
    if "gradle" in s.needs:
        result = junit(tmp / "xml")
        if s.engine == "script":
            # The extension build also reruns two ordinary suites. Require
            # those controls but don't count them twice in the union.
            control = [case for case in result["observed"] if not case.startswith("ExtensionTest.")]
            baseline = json.loads((HERE / "cases.json").read_text())
            required = [
                Path(path).stem + "." + case
                for path, ids in baseline.items()
                if Path(path).stem in ("GuestBundleTest", "GuestAuthGraphTest")
                for case in ids
            ]
            if sorted(control) != sorted(required):
                raise ValueError("extension control set changed")
            result["observed"] = [case for case in result["observed"] if case.startswith("ExtensionTest.")]
            result["controls"] = control
        return result
    if s.engine == "node":
        observed = re.findall(r"^# Subtest: (.+)$", output, re.MULTILINE)
        totals = dict(
            re.findall(r"^# (tests|pass|skipped|fail|todo|cancelled) (\d+)$", output, re.MULTILINE)
        )
        if totals.get("tests") != str(len(observed)) or totals.get("pass") != str(len(observed)):
            raise ValueError("incomplete TAP run: " + str(totals))
        return {"observed": observed}
    if s.engine == "go":
        events = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
        return {
            "observed": [
                e["Test"] for e in events if e["Action"] == "pass" and "Test" in e and "/" not in e["Test"]
            ],
            "skipped": [e.get("Test", "package") for e in events if e["Action"] == "skip"],
        }
    return {"observed": ["script"]}


def reconcile(expected, result):
    if "blocked" in result:
        return "blocked"
    if not expected or sorted(result.get("observed", [])) != sorted(expected):
        return "mismatch"
    if result.get("failures"):
        return "failed"
    if result.get("skipped"):
        return "skipped"
    return "passed"


def run(s, verbose):
    with tempfile.TemporaryDirectory(prefix="p0c-", dir=os.getenv("CHECK_TMPDIR", "/var/tmp")) as folder:
        tmp = Path(folder).resolve()
        args = [a if a != "{report}" else str(tmp / "report") for a in command(s)]
        proc = subprocess.Popen(
            args,
            cwd=cwd(s, tmp),
            env=environment(s, tmp),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            raw, _ = proc.communicate(timeout=900 if "gradle" in s.needs else 180)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            raise
        output = raw.decode(errors="replace")
        try:
            result = evidence(s, tmp, output)
        except (OSError, ValueError, ET.ParseError, KeyError) as exc:
            result = {"error": str(exc)}
        status = reconcile(s.cases, result)
        if proc.returncode and status not in ("skipped", "blocked"):
            status = "failed"
        if verbose and status != "passed":
            print(output[-4000:], file=sys.stderr)
        return dict(result, status=status, exit=proc.returncode)


def select(s, target):
    if s.lane not in ("offline", "extended"):
        return False
    if target == "runtime":
        return bool(s.runtime)
    if target == "offline":
        return s.lane == "offline"
    return target in ("doctor", "all-offline", s.area)


def report(data, machine):
    if machine:
        print(json.dumps(data, indent=2))
    else:
        if data.get("drift"):
            print("Inventory drift:", json.dumps(data["drift"], indent=2))
        if data.get("error"):
            print(data["error"])
        print(data["status"], data.get("summary", ""))
    return int(data["status"] != "ok")


def registry_digest(index):
    digest = hashlib.sha256()
    paths = set(index) | {
        "check",
        "checks/catalog.py",
        "checks/runner.py",
        "checks/static_analysis.py",
        "checks/python_cases.py",
        "checks/runtime.py",
        "checks/in_guest.py",
        "checks/db-python",
        "checks/observe.sh",
        "image/ovmf_test.py",
        *[path for files in runtime.SUPPORT.values() for path in files],
        "checks/reports.gradle",
        "checks/cases.json",
        "checks/node.json",
    }
    for path in sorted(paths):
        digest.update(path.encode() + b"\0" + hashlib.sha256((ROOT / path).read_bytes()).digest())
    return digest.hexdigest()


def run_group(group):
    try:
        rows = runtime.execute(runtime.role(group[0]), group)
        for s in group:
            result = rows[s.path]
            if "error" in result:
                result["status"] = "error"
                continue
            status = reconcile(s.cases, result)
            if result["exit"] and status not in ("skipped", "blocked"):
                status = "failed"
            result["status"] = status
        return rows
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        return {s.path: {"status": "error", "error": str(exc)} for s in group}


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, epilog="Also: ./check static [--json] (blocking source checks), ./check matrix --help (evidence)."
    )
    parser.add_argument(
        "target", choices=["inventory", "list", "doctor", "offline", "all-offline", "runtime", *AREAS]
    )
    parser.add_argument("--json", action="store_true", help="one JSON document on stdout")
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="show failing command output on stderr"
    )
    args = parser.parse_args()
    os.umask(0o077)
    try:
        index = inventory()
        if args.target == "inventory":
            print(json.dumps(index, indent=2))
            return 0
        drift = differences(json.loads((HERE / "cases.json").read_text()), index)
        if drift:
            return report({"status": "drift", "drift": drift}, args.json)
        plan = list(suites(index))
        data = {
            "schema": 1,
            "target": args.target,
            "registrySha256": registry_digest(index),
            "revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
            "dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT)),
            "suites": [],
            "excluded": [],
        }
        if os.geteuid() == 0 and args.target not in ("list", "doctor"):
            raise ValueError("run checks as an unprivileged user")
        guests = {}
        for s in plan:
            if args.target != "list" and not select(s, args.target):
                data["excluded"].append({"path": s.path, "lane": s.lane, "cases": s.cases})
                continue
            row = asdict(s)
            row["expected"] = len(s.cases)
            if s.runtime:
                row.update(guest=runtime.role(s), dispatch="disposable-ovmf")
            elif select(s, "all-offline"):
                row.update(argv=command(s), cwd=str(cwd(s, "{scratch}")))
            if args.target == "list":
                row["status"] = "listed"
            else:
                started = time.monotonic()
                try:
                    absent = runtime.missing(s) if s.runtime else [n for n in s.needs if missing(n)]
                    if absent:
                        row.update(status="blocked", missing=absent)
                    elif args.target == "doctor":
                        if s.runtime:
                            row["imageSha256"] = runtime.preflight(runtime.role(s))
                        row.update(status="ready")
                    elif s.runtime:
                        if s.path not in guests:
                            group = [
                                g
                                for g in plan
                                if select(g, args.target)
                                and g.runtime
                                and runtime.role(g) == runtime.role(s)
                                and not runtime.missing(g)
                            ]
                            guests.update(run_group(group))
                        row.update(guests[s.path])
                    else:
                        row.update(run(s, args.verbose))
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    row.update(status="error", error=str(exc))
                row["seconds"] = (
                    row["guestMs"] / 1000 if "guestMs" in row else round(time.monotonic() - started, 3)
                )
            data["suites"].append(row)
            if not args.json:
                detail = (
                    row.get("missing")
                    or row.get("error")
                    or row.get("blocked")
                    or row.get("skipped")
                    or row.get("failures")
                    or ""
                )
                print(f"{row['status']:9} {s.lane:12} {len(s.cases):3} {s.path}", detail, flush=True)
        counts = {}
        for row in data["suites"]:
            status = row["status"]
            counts[status] = counts.get(status, 0) + 1
        data["summary"] = {
            "suites": counts,
            "selected": sum(r["expected"] for r in data["suites"]),
            "passed": sum(r["expected"] for r in data["suites"] if r["status"] == "passed"),
            "blocked": sum(r["expected"] for r in data["suites"] if r["status"] == "blocked"),
        }
        data["status"] = "ok" if counts and counts.keys() <= {"passed", "listed", "ready"} else "incomplete"
        if args.target not in ("list", "doctor") and registry_digest(index) != data["registrySha256"]:
            data.update(status="drift", error="registry or test sources changed during execution")
        return report(data, args.json)
    except (ValueError, OSError, subprocess.SubprocessError, SyntaxError, StopIteration) as exc:
        return report({"status": "error", "error": str(exc)}, args.json)
