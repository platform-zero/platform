#!/usr/bin/env python3
"""Check the reviewed inventory, projection IDs and appliance coverage (not qualification)."""
import hashlib
import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def load(path):
    return yaml.safe_load((ROOT / path).read_text())


ledger = load("release/appliance-coverage.json")
review = load(ledger["reviewedManifest"])
index = load(Path(ledger["reviewedManifest"]).with_name("index.yaml"))
indexed = {entry["id"]: entry for entry in index["entries"]}
reviewed_graph = {row["id"]: row["revision"] for row in review["fragments"]}
modules = {module["id"]: {s["id"] for s in module["services"]} for module in review["integratedReference"]["modules"]}
rows = ledger["entries"]
products = {row["product"] for row in rows}
assert len(products) == len(rows)
assert set(load("graph/resources/products.json")["products"]) <= products
assert {row["graphId"]: row["revision"] for row in rows if "graphId" in row} == reviewed_graph
assert set(ledger["excluded"]) == {"worklane"} and "worklane" not in products
assert {row["product"] for row in rows if row.get("excluded")} == {"keykeeper"}
assert ledger["compatibilityIdentity"] == {"keykeeper": "private-openbao"}
sequence = ["selected", "compiled", "booted", "functional", "recoveryTested"]
profile_paths = ["release/p0-debian13-amd64.json", *sorted(str(p.relative_to(ROOT))
    for pattern in ("p0-appliance-wave*.json", "p0-*-fixture.json") for p in (ROOT / "release").glob(pattern))]
waves = [load(f"release/p0-appliance-wave{n}.json")["services"] for n in range(1, 11)]
assert all(before.keys() < after.keys() for before, after in zip(waves, waves[1:]))
assert waves[6] == waves[5] | load("release/p0-homeassistant-fixture.json")["services"]
assert waves[7].keys() - waves[6].keys() == {"openbao", "kopia"}
assert all(waves[7][name] == pin for name, pin in waves[6].items())
assert waves[8].keys() - waves[7].keys() == {"qbittorrent"}
assert all(waves[8][name] == pin for name, pin in waves[7].items())
assert set(load("release/p0-jupyter-notebook-fixture.json")["services"]) == {"jupyter-notebook"}
assert "jupyter-notebook" not in waves[8] and "jupyterhub" not in waves[9]
assert waves[9] == waves[8] | load("release/p0-jupyter-notebook-fixture.json")["services"]
assert set(load("release/p0-bookstack-cache-fixture.json")["services"]) == {"bookstack", "mariadb", "valkey", "valkey-app"}
covered = {row["applianceId"]: row.get("graphId", row.get("projectionGraphId")) for row in rows if "applianceId" in row}
supplemental = {p['id']: (row['product'], p['graphId']) for row in rows for p in row.get('supplementalProjections', [])}
assert supplemental == {"valkey-app": ("valkey", "appliance-valkey-consumers")}
assert not covered.keys() & supplemental.keys()
covered.update({name: graph for name, (_, graph) in supplemental.items()})
legacy = {"caddy": "private-caddy", "valkey": "shared-valkey-acl"}
oci_pins = {record["product"]: record for record in load("release/downloaded-candidate-inventory.json")["images"]}
for path in profile_paths:
    for name, pin in load(path)["services"].items():
        graph = Path("graph/appliance/p0-debian13-amd64") / name / f'r{pin["revision"]}'
        fragment = load(graph / "fragment.yaml")
        assert fragment["id"] == name and covered[name] == fragment.get("graphId", legacy.get(name))
        artifact = oci_pins[supplemental.get(name, (name, None))[0]]
        assert (pin["source"], pin["id"]) == (artifact["pinnedImage"], artifact["imageId"])
        assert hashlib.sha256((ROOT / graph / "fragment.yaml").read_bytes()).hexdigest() == pin["sha256"]
        assert all(hashlib.sha256((ROOT / graph / asset).read_bytes()).hexdigest() == expected
                   for asset, expected in fragment["files"].items())
for row in rows:
    if "graphId" in row:
        graph_id = row["graphId"]
        declaration = load(row["source"])
        assert (declaration["id"], declaration["revision"], declaration["product"]) == (graph_id, row["revision"], row["product"])
        assert row["processIds"] == [process["id"] for process in declaration["processes"]]
        assert row["artifacts"] == declaration["artifacts"] and row["providers"] == declaration.get("providers", [])
        if graph_id in indexed:
            pin = indexed[graph_id]
            expected = ROOT / "graph/resources/fragments/v3" / pin["resource"]
            assert expected == ROOT / row["source"]
            assert hashlib.sha256(expected.read_bytes()).hexdigest() == pin["sha256"]
    else:
        assert set(row["referenceProcesses"]) == modules[row["product"]]
        if "projectionGraphId" in row:
            assert row["projectionGraphId"] == f'reference-{row["product"]}' and row["applianceId"] in row["referenceProcesses"]
    if "diagnosticOnly" in row:
        assert row.get("blocked") and row["diagnosticOnly"] and not row.get("evidence")
    evidence = row.get("evidence", {})
    assert set(evidence) == set(sequence[:len(evidence)]) and all(evidence.values())
    if evidence:
        assert row["applianceId"] in load(evidence["selected"])["services"]
        assert not row.get("excluded")
        if row.get("blocked"):
            assert "recoveryTested" not in evidence and row["blocker"] and row["blockerKind"]
    else:
        assert row["blocker"] and bool(row.get("blocked")) != bool(row.get("excluded"))
        if row.get("blocked"):
            assert row["blockerKind"]
print(f"Reviewed appliance census: {len(products)} rows, {len(reviewed_graph)} graph revisions (no qualification claims)")
