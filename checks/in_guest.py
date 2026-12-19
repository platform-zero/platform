"""Runs only on a blank, networkless diagnostic boot. Never installed in a root."""

import json
import re
import shutil
import subprocess as sp
import sys
import termios
import time
from pathlib import Path

SRC = Path.cwd() / "src"
BASE = Path("/usr/share/p0")


def podman(*args):
    return sp.check_output(["podman", *args], timeout=120, text=True).strip()


def load(role, product):
    if role == "workplace":
        if product != "base":
            raise ValueError("wrong lane")
        podman("load", "-i", "/usr/share/workplace/base.oci")
        name = "localhost/p0-workplace-base:v1"
    else:
        if product not in ("firefly-importer", "postgres", "valkey"):
            raise ValueError("wrong product")
        unit = Path(f"/etc/containers/systemd/p0v3-vm-{product}.container")
        (name,) = re.findall(r"^Image=([0-9a-f]{64})$", unit.read_text(), re.MULTILINE)
        # The postgres unit can select postgres-timescale, not postgres.oci.
        (archive,) = [
            file
            for file, digest in (
                line.split("\t") for line in (BASE / "images.tsv").read_text().splitlines()
            )
            if digest == name
        ]
        if not re.fullmatch("[a-z0-9-]+[.]oci", archive):
            raise ValueError("invalid graph archive")
        podman("pull", "--quiet", f"oci-archive:{BASE}/images/{archive}")
    image = podman("image", "inspect", "--format", "{{.Id}}", name)
    if not re.fullmatch("[0-9a-f]{64}", image) or (role == "services" and image != name):
        raise ValueError("image mismatch")
    return image


def database_bundle():
    # Run the policy assertions on the installed graph, not an unrelated host bundle.
    target = Path.cwd() / "bundle"
    target.mkdir()
    target.chmod(0o755)
    for directory in [BASE / "release-inputs", *BASE.glob("site-*templates")]:
        shutil.copytree(directory, target / directory.name)
    shutil.copytree("/etc/containers/systemd", target / "units")
    return target


def run(row, product, image):
    args = [
        "podman",
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--image-volume=ignore",
        "--pids-limit=256",
        "--user=65534:65534",
        "--workdir=/tmp",
        "--env=HOME=/tmp",
        "--tmpfs=/tmp:rw,nodev,nosuid,mode=1777,size=512m",
        "-v",
        f"{SRC}:/check:ro,rprivate",
    ]
    source = "/check/" + row["path"]
    if product == "firefly-importer":
        program = ["php", source]
    else:
        python = "python3"
        if product in ("postgres", "valkey"):
            # The OCI runtime may use musl or a different glibc. Bring the guest's
            # interpreter with its own loader, without changing the service libraries.
            python = "/check/checks/db-python"
            for path in ("/usr/bin/python3.13", "/usr/lib/python3.13", "/usr/lib/x86_64-linux-gnu"):
                dest = "/check-libs" if path.endswith("linux-gnu") else path
                args += ["-v", f"{path}:{dest}:ro,rprivate"]
        if "age" in row["needs"]:
            for tool in ("age", "age-keygen"):
                args += ["-v", f"{SRC}/tools/{tool}:/usr/local/bin/{tool}:ro,rprivate"]
        if row["engine"] == "script":
            args += ["-v", f"{database_bundle()}:/bundle:ro,rprivate"]
            program = [python, "-IB", source, "/bundle"]
        else:
            program = [
                "/bin/sh",
                "-c",
                '"$@"; rc=$?; cat /tmp/report; exit "$rc"',
                "check",
                python,
                "-IB",
                "/check/checks/python_cases.py",
                source,
                "/tmp/report",
                *row["cases"],
            ]
    proc = sp.run(
        [*args, "--entrypoint", program[0], image, *program[1:]],
        stdin=sp.DEVNULL,
        capture_output=True,
        timeout=210,
        check=False,
    )
    result = {"exit": proc.returncode, "observed": []}
    if row["engine"] == "python" and proc.stdout:
        report = json.loads(proc.stdout.splitlines()[-1])
        result["observed"] = report.get("observed", [])
        for key in ("blocked", "skipped", "failures"):
            if report.get(key):
                result[key] = True
    elif row["engine"] == "script" and proc.returncode == 0:
        if product == "firefly-importer":
            witnessed = proc.stdout.startswith(b"PASS importer job publication:")
        else:
            databases = json.loads((SRC / "image/postgres-clients.json").read_text())
            reported = re.findall(
                rb"^([a-z0-9_]+) bootstrap and admission verified;", proc.stdout, re.MULTILINE
            )
            witnessed = sorted(reported) == sorted(r["database"].encode() for r in databases)
        if witnessed:
            result["observed"] = ["script"]
    if proc.returncode:
        # Never forward arbitrary guest output, credentials, or test data.
        frames = re.findall(rb'File "/check/[^"]*/([a-zA-Z0-9_.-]+)", line (\d+)', proc.stderr)
        if frames:
            result["location"] = ":".join(x.decode() for x in frames[-1])
        names = re.findall(rb"^(\w+(?:Error|Exception)):", proc.stderr, re.MULTILINE)
        if names:
            result["exception"] = names[-1].decode()
    return result


def main(role):
    images = {}
    for index, row in enumerate(json.loads((SRC / "plan.json").read_text())):
        started = time.monotonic()
        product = row["runtime"].split("/")[1]
        try:
            if product not in images:
                images[product] = load(role, product)
            result = run(row, product, images[product])
            result["image"] = images[product]
        except (ValueError, OSError, sp.SubprocessError) as exc:
            result = {"error": type(exc).__name__, "line": exc.__traceback__.tb_lineno}
        result["guestMs"] = int((time.monotonic() - started) * 1000)
        print("CHECK-ROW", index, json.dumps(result, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
    print("CHECK-DONE", sys.argv[2], flush=True)
    termios.tcdrain(sys.stdout.fileno())
