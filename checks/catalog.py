"""Side-effect-free discovery and reviewed execution policy. No test imports here."""

import ast
import json
import re
import subprocess
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "checks"
AREAS = ("compiler", "graph", "guest", "workplace", "qualification", "registry")
ALIAS = "scripts/test_openbao_principal_examples.py"

# These are inventory entries, never commands to execute. In particular the VM
# mode of the commission script is different from importing its WitnessTests.
MANUAL = {
    "image/test-ovmf-boot.sh": "vm",
    "image/tests/test-recorder-ovmf.py": "vm",
    "image/tests/test-base-metadata.sh": "namespace",
    "image/tests/test-assurance-coverage.sh": "namespace",
    "image/tests/test-owner-access.sh": "namespace",
    "qualification/journeys/openbao/test-commission.sh": "namespace",
    "qualification/proposals/ntfy/check-candidate.sh": "namespace",
    "qualification/journey_core/browser-contracts.cjs": "namespace",
    "qualification/journeys/jupyter-notebook/test-dialog.cjs": "namespace",
    "workplace/tests/test-oauth-return.cjs": "namespace",
    "workplace/tests/network_probe.py": "namespace",
    "graph/components/donetick/oci/sso/subject_test.go": "upstream-build",
    "graph/components/jellyfin/oci/sso/tests/IssuerChecks.cs": "namespace-build",
    "qualification/journeys/livekit/private-lan.sh": "privileged-vm",
    "qualification/journeys/searxng/run-real.py": "external-network",
    "image/domain/smoke.py": "external-network",
    "graph/components/kopia/r1/smoke.sh": "container",
    "graph/components/p0-postgres-timescale/r1/smoke.sh": "container",
    "graph/components/postgres-timescale/oci/smoke.sh": "container",
    "graph/components/mastodon-rss-publisher/r1/smoke.py": "container",
    "graph/components/mastodon-rss-publisher/r1/smoke-vm.py": "vm",
    "graph/components/mastodon-rss-publisher/r1/smoke-guest.sh": "vm",
}
for name in ("assurance", "canonical-pair", "kopia-manual", "sibling", "site-mount", "site-pki", "writable"):
    MANUAL[f"image/test-{name}-ovmf.py"] = "vm"

# Extra requirements are checked before dispatch; never provision or download.
PROGRAMS = {
    "compiler/src/test/extension/check.sh": ("bash", "gradle", "node"),
    "image/test-uefi-qcow2.sh": (
        "bash",
        "fakeroot",
        "qemu-img",
        "sfdisk",
        "jq",
        "mkfs.fat",
        "mcopy",
        "grub-file",
        "grub-mkimage",
        "mke2fs",
        "dumpe2fs",
        "debugfs",
        "e2fsck",
        "fixture:PAIR",
    ),
    "image/tests/test-postgres-policy.py": ("python", "initdb", "pg_ctl", "psql"),
    "image/tests/test-operator-projection.py": ("python", "fixture:FULL", "fixture:EXPORT"),
    "image/tests/test-operator-render.sh": ("bash", "fakeroot", "fixture:FULL", "fixture:EXPORT"),
    "image/tests/test-importer-job.php": ("php", "pcntl"),
    "image/tests/test-guest-ready.sh": ("bash",),
    "image/tests/test-site-pki.sh": ("bash", "fakeroot", "openssl", "fixture:FULL"),
    "qualification/full_stack/test-commission.sh": ("bash", "fakeroot", "cc", "fixture:FULL"),
}
for name in (
    "boot-media",
    "operator-selector",
    "site-commission",
    "site-identity",
    "site-pki-engine",
    "site-render",
    "site-vapid",
):
    PROGRAMS[f"image/tests/test-{name}.sh"] = ("bash", "fakeroot", "openssl")
for name in ("board-bindings", "board-init", "stock-readback"):
    PROGRAMS[f"qualification/full_stack/test-{name}.cjs"] = ("node",)

# A file can contain both baseline and dependency-backed or namespace tests.
EXTRAS = {
    "test-guest-oci-inputs.py": {"SelectedArchiveTest.": ("fixture:OCI",)},
    "test_chat.py": {"Chat.test_real_olm_no_login_or_store_writes": ("py:olm",)},
    "test_valkey.py": {"AppendOnly.": ("valkey-server", "valkey-cli")},
    "test_trial.py": {
        "TrialTest.test_partial_schema_commit_requires_explicit_reversal": ("initdb", "pg_ctl", "psql")
    },
    "test_actor.py": {"": ("py:cryptography", "py:jwt")},
    "test_admission.py": {"": ("py:cryptography", "py:jwt", "ssh-keygen")},
    "test_fresh.py": {"FreshTests.test_sibling_issuer_cycle_": ("ssh-keygen",),
                      "FreshTests.test_synthetic_edge_": ("openssl",)},
    "test_installed.py": {"Returning.test_lane_certificate_is_bound_before_inspection": ("ssh-keygen",),
                          "Returning.test_lane_inspection_stock_": ("ssh-keygen", "ssh", "sshd"),
                          "Returning.test_installed_inspection_": ("ssh-keygen",)},
    "test_media.py": {"Media.test_real_mp4": ("py:av",)},
    "test_organizer.py": {"": ("py:vobject",)},
    "test_messaging.py": {"": ("py:nio", "py:olm")},
    "test_clients.py": {
        "Clients.test_constrained_documents": ("py:markdown_it",),
        "Clients.test_scoped_publication": ("py:markdown_it",),
    },
    "test_diagnostic_controls.py": {"Controls.test_private_ext4_seed": ("namespace",),
                                    "Controls.test_sibling_mfa_seed_has_no_member_certificates_or_guest_signer": ("namespace", "ssh-keygen")},
    "test_repository.py": {"Git.test_private_transport": ("namespace",)},
}
TOOLS = {
    "test-cold-site.py": ("age", "age-keygen", "zstd", "mke2fs", "blkid"),
    "test-site-recovery-provision.py": ("age", "age-keygen", "zstd", "mke2fs", "blkid"),
    "test_prepare_storage.py": ("age", "age-keygen", "mke2fs"),
    "test_shipping.py": ("mksquashfs", "unsquashfs"),
    "test_archive.py": ("age", "age-keygen", "zstd"),
    "test_chat.py": ("age", "age-keygen"),
    "test_domain.py": ("openssl",),
    "test_providers.py": ("py:yaml",),
    "test_huly_bootstrap.py": ("node",),
    "test-commission-ovmf.py": ("bash",),
    "test-qualify-observability.py": ("bash",),
    "test_lane_tools.py": ("node",),
    "test_paired_board.py": ("node",),
    "test_database_probe.py": ("mke2fs", "debugfs"),
}


def python_cases(text):
    return [
        f"{cls.name}.{m.name}"
        for cls in ast.parse(text).body
        if isinstance(cls, ast.ClassDef)
        and any(ast.unparse(b).split(".")[-1] in ("TestCase", "IsolatedAsyncioTestCase") for b in cls.bases)
        for m in cls.body
        if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name.startswith("test")
    ]


def inventory():
    """Inspect tracked and nonignored new sources, never generated build outputs."""
    paths = (
        subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=ROOT)
        .decode()
        .split("\0")
    )
    result = {}
    for path in sorted(set(paths) - {""}):
        f = ROOT / path
        if not f.is_file():
            continue
        if path == ALIAS:
            if not f.is_symlink() or f.resolve() != ROOT / "graph/components/openbao/test_principals.py":
                raise ValueError("OpenBao test alias changed")
            continue
        named = (
            f.name.startswith(("test-", "test_", "smoke.", "smoke-"))
            or ".test." in f.name
            or ".spec." in f.name
            or f.name.endswith(("Test.kt", "_test.go"))
        )
        if path in PROGRAMS:
            ids = ["script"]
        elif f.suffix == ".py":
            ids = python_cases(f.read_bytes())
        elif f.suffix == ".kt" and "/src/test/" in path:
            ids = re.findall(r"^\s*@Test\s+fun\s+`?([^`(]+)`?\(", f.read_text(), re.MULTILINE)
        elif f.name.endswith("_test.go"):
            ids = re.findall(r"^func (Test\w+)\(", f.read_text(), re.MULTILINE)
        elif f.suffix in (".cjs", ".mjs", ".js") and "node:test" in f.read_text():
            # Node can generate many named cases from one declaration. Lock
            # the actual TAP names separately; never run JS during discovery.
            ids = ["node:test"]
        elif f.suffix in (".php", ".sh", ".cjs", ".mjs", ".js", ".cs"):
            ids = []
        else:
            continue
        if not ids and path in MANUAL:
            ids = ["manual"]
        if not ids and not named:
            continue
        if not ids or len(set(ids)) != len(ids) or f.is_symlink():
            raise ValueError(f"unclassified, duplicate or indirect test: {path}")
        result[path] = sorted(ids)
    return result


def differences(expected, actual):
    return {
        p: {
            "removed": sorted(set(expected.get(p, [])) - set(actual.get(p, []))),
            "added": sorted(set(actual.get(p, [])) - set(expected.get(p, []))),
        }
        for p in sorted(expected.keys() | actual.keys())
        if expected.get(p) != actual.get(p)
    }


@dataclass
class Suite:
    path: str
    area: str
    lane: str
    engine: str
    needs: tuple
    cases: list
    runtime: str = ""


# An exact path plus its dependency-backed partition owns a guest runtime.
# Other methods in those modules still run in the ordinary offline lane.
RUNTIMES = {
    "image/tests/test-postgres-policy.py": "services/postgres",
    "image/tests/test-importer-job.php": "services/firefly-importer",
    "qualification/integrity/test_trial.py": "services/postgres",
    "qualification/integrity/test_valkey.py": "services/valkey",
    "qualification/integrity/test_chat.py": "workplace/base",
    "workplace/tests/test_media.py": "workplace/base",
    "workplace/tests/test_organizer.py": "workplace/base",
    "workplace/tests/test_messaging.py": "workplace/base",
}


def suites(index):
    # One source gate, separate from product tests and runtime evidence.
    yield Suite("checks/static_analysis.py", "static", "offline", "static",
                ("ruff", "shellcheck", "yamllint", "eslint", "node", "tsc", "php",
                 "go>=1.25", "staticcheck", "gradle", "gitleaks"), ["static"])
    node = json.loads((HERE / "node.json").read_text())
    if set(node) != {p for p, ids in index.items() if ids == ["node:test"]}:
        raise ValueError("Node suite membership differs from checks/node.json")
    grouped = defaultdict(list)
    for path, ids in index.items():
        if path in node:
            ids = node[path]
            if not ids or len(set(ids)) != len(ids):
                raise ValueError(f"empty or duplicate TAP IDs: {path}")
        f = Path(path)
        area = {"image": "guest", "scripts": "guest", "checks": "registry"}.get(f.parts[0], f.parts[0])
        if path in MANUAL or path.startswith("qualification/proposals/ntfy/"):
            yield Suite(path, area, MANUAL.get(path, "namespace"), "manual", (), ids)
        elif path in PROGRAMS:
            tool, *needs = PROGRAMS[path]
            if path == "compiler/src/test/extension/check.sh":
                ids = [
                    f"ExtensionTest.{case}"
                    for case in index["compiler/src/test/extension/ExtensionTest.kt"]
                ]
            lane = "extended" if needs or tool == "php" else "offline"
            yield Suite(path, area, lane, "script", (tool, *needs), ids, RUNTIMES.get(path, ""))
        elif f.suffix == ".py":
            groups = defaultdict(list)
            for case in ids:
                extra = next(
                    (deps for prefix, deps in EXTRAS.get(f.name, {}).items() if case.startswith(prefix)), ()
                )
                groups[extra].append(case)
            for extra, cases in groups.items():
                lane = "namespace" if "namespace" in extra else "extended" if extra else "offline"
                runtime = RUNTIMES.get(path, "") if lane == "extended" else ""
                yield Suite(path, area, lane, "python", TOOLS.get(f.name, ()) + extra, cases, runtime)
        elif f.suffix == ".kt":
            if "/extension/" in path:
                # Executed by the separate scoped app build, not by root :test.
                continue
            grouped[area].extend(f"{f.stem}.{case}" for case in ids)
        elif f.suffix == ".go":
            if area == "guest":
                yield Suite(path, area, "offline", "go", ("go",), ids)
            else:
                grouped[str(f.parent)].extend(ids)
        else:
            needs = ("node", "playwright") if area == "qualification" else ("node",)
            yield Suite(path, area, "offline", "node", needs, ids)
    for group, ids in grouped.items():
        if group in ("compiler", "qualification"):
            yield Suite(group + ":check", group, "offline", "gradle", ("gradle",), sorted(ids))
        else:
            yield Suite(group, "graph", "extended", "go", ("go>=1.25",), sorted(ids))
    yield Suite("image/test-commission-ovmf.py (boot)", "guest", "vm", "manual", (), ["boot"])
