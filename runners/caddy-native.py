#!/usr/bin/env python3
if not __debug__:
    raise SystemExit("Optimized Python refused before ingress effects")
"""Invocation-bound Caddy observations; never forces ACME renewal or edits shared trust.

A real renewal must occur within the requested observation window. A still-valid unchanged
certificate is NOT a renewal pass. Run against an owned due-for-renewal installation; this
adapter deliberately cannot turn a fresh 90-day certificate into immediate renewal evidence.
"""
import argparse
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import time

BASE = {"http01-per-host", "trusted-https", "renewal-per-host", "foreign-host-denial", "authorization-denial"}
RESTORE = {"source-oracle-readback", "restore-isolation", "bootstrap-not-replayed"}
HOST = re.compile(r"(?:[a-z0-9]+(?:[a-z0-9-]*[a-z0-9])?\.)+datamancy\.net")
HEX = re.compile(r"[a-f0-9]{64}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private_read(path, maximum=4 * 1024 * 1024):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path, "absolute no-link input required")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                and info.st_uid == os.getuid() and 0 < info.st_size <= maximum, "unsafe private input")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            return stream.read(maximum + 1)
    finally:
        os.close(descriptor)


def write_new(path, value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    return digest(data)


def inspect(container):
    require(re.fullmatch(r"p0v3-live-q-[a-f0-9]{12}-[a-z0-9-]+-caddy", container), "unowned container")
    result = subprocess.run(["/usr/bin/sudo", "-n", "/usr/bin/podman", "--remote=false",
                             "--module=/mnt/media/p0-v3/runtime-stores/canonical-v2/containers.conf",
                             "--root=/mnt/media/p0-v3/runtime-stores/canonical-v2/graph",
                             "--runroot=/run/p0-v3-canonical-v2/store",
                             "--network-config-dir=/mnt/media/p0-v3/runtime-stores/canonical-v2/networks",
                             "inspect", "--type", "container", container],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=30, check=True)
    require(len(result.stdout) <= 4 * 1024 * 1024, "oversized inspection")
    values = json.loads(result.stdout)
    require(isinstance(values, list) and len(values) == 1, "ambiguous inspection")
    return values[0]


def runtime(context, generation):
    raw = private_read(context["runtimeSpec"])
    spec = json.loads(raw)
    require(spec["name"].startswith(generation + "-") and re.fullmatch(r"q-[a-f0-9]{12}-[a-z0-9-]+", spec["name"]), "foreign runtime")
    require(spec.get("store") == "CANONICAL_V2", "qualified ingress requires the canonical-v2 store")
    processes = spec["processes"]
    caddy = next(p for p in processes if p["id"] == "caddy")
    require(not caddy.get("oneShot", False) and caddy["entrypoint"] == "/usr/bin/caddy" and caddy["command"][0] == "run", "not a Caddy daemon")
    names = sorted({p["environmentFile"] for p in processes if p.get("environmentFile")} |
                   {f["file"] for p in processes for f in p.get("files", [])})
    require(all(re.fullmatch(r"[a-z][a-z0-9.-]{0,79}", name) for name in names), "unsafe runtime input name")
    root = Path(context["runtimeSpec"]).parent / spec["name"]
    hashes = [name + ":" + digest(private_read(root / name)) for name in names]
    fingerprint = digest((raw.decode() + "\n" + "\n".join(hashes)).encode())
    container = "p0v3-live-" + spec["name"] + "-caddy"
    observed = inspect(container)
    labels = observed["Config"]["Labels"]
    require(labels.get("io.p0v3.private-deployment") == spec["name"] and
            labels.get("io.p0v3.runtime-fingerprint") == fingerprint, "live runtime binding mismatch")
    require(observed["State"]["Running"] and observed["Image"].removeprefix("sha256:") == caddy["imageId"], "wrong live Caddy image")
    args = observed.get("Args", [])
    require(args == caddy["command"] and observed.get("Path") == caddy["entrypoint"], "live command differs from sealed daemon")
    networks = observed["NetworkSettings"]["Networks"]
    addresses = {n.get("IPAddress") for n in networks.values()} | {n.get("GlobalIPv6Address") for n in networks.values()}
    require(context["address"] in addresses and ipaddress.ip_address(context["address"]).is_private, "probe address not owned by target")
    mounts = {m["Destination"]: m for m in observed["Mounts"]}
    for destination in ("/data", "/config"):
        require(mounts[destination]["Type"] == "volume" and mounts[destination]["Name"].startswith("p0v3-live-" + spec["name"] + "-"), "foreign Caddy state")
    return container, spec, observed, caddy


def request_http(host, address, port, path, token=None, tls_context=None):
    require(path.startswith("/") and not any(c in path for c in "\r\n"), "unsafe request path")
    connection = http.client.HTTPConnection(address, port, timeout=10)
    try:
        connection.connect()
        certificate = None
        if tls_context is not None:
            connection.sock = tls_context.wrap_socket(connection.sock, server_hostname=host)
            certificate = {"sha256": digest(connection.sock.getpeercert(binary_form=True)),
                           "expires": ssl.cert_time_to_seconds(connection.sock.getpeercert()["notAfter"]),
                           "serial": connection.sock.getpeercert()["serialNumber"]}
        headers = {"Host": host, "Connection": "close"}
        if token is not None:
            headers["Cookie"] = "__Host-p0v3_acceptance=" + token
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        body = response.read(65537)
        require(len(body) <= 65536, "oversized HTTP probe response")
        return response.status, body, certificate
    finally:
        connection.close()


def probe(request, clock=time.monotonic, pause=time.sleep):
    invocation = request["invocation"]
    context = request["context"]
    binding = invocation["binding"]
    phase = binding["phase"]
    required = set(invocation["requiredAssertions"])
    require(request["schemaVersion"] == 1 and invocation["serviceId"] == "caddy" and
            invocation["surface"] == "HEADLESS" and invocation["variant"] == "NATIVE" and
            phase in {"INSTALL", "RESTORE"} and required == BASE | (RESTORE if phase == "RESTORE" else set()), "unsupported Caddy invocation")
    hosts = context["hosts"]
    require(isinstance(hosts, dict) and 1 <= len(hosts) <= 64 and all(HOST.fullmatch(h) for h in hosts), "exact approved hosts required")
    require(HOST.fullmatch(context["foreignHost"]) and context["foreignHost"] not in hosts, "explicit unapproved comparison host required")
    if phase == "INSTALL":
        token = private_read(context["acceptanceTokenFile"], 65).decode().strip()
        require(HEX.fullmatch(token) and "bridge" not in context, "invalid scoped acceptance credential")
        wait = context["renewalWaitSeconds"]
        require(type(wait) is int and 1 <= wait <= 300, "bounded renewal observation window required")
    else:
        require("acceptanceTokenFile" not in context and "renewalWaitSeconds" not in context,
                "RESTORE cannot borrow public write or renewal authority")
        token, wait = None, 0
    tls_context = ssl.create_default_context()
    if "caFile" in context:
        ca = private_read(context["caFile"])
        require(digest(ca) == context["caSha256"], "trust bundle changed")
        tls_context = ssl.create_default_context(cadata=ca.decode())
    container, spec, observed, caddy = runtime(context, binding["generationId"])
    source = request["sourceOracle"]
    if phase == "RESTORE":
        require(isinstance(source, dict) and source["container"] != container and set(source["hosts"]) == set(hosts), "missing independent source oracle")
        original = inspect(source["container"])
        require(original["State"]["Running"] is False, "source ingress listener still running during restored client test")
        target_networks = set(observed["NetworkSettings"]["Networks"])
        require(spec.get("ingress") is None and source["networks"] and
                set(original["NetworkSettings"]["Networks"]) <= set(source["networks"]) and
                not (set(source["networks"]) & target_networks),
                "source and restored ingress share publication or an original network")
        bridge = context["bridge"]
        require(set(bridge) == {"originalHosts", "address", "clientNetwork", "sourceStoppedProofSha256", "targetPrivateReadinessSha256"}
                and set(bridge["originalHosts"]) == set(hosts)
                and bridge["address"] == context["address"]
                and bridge["clientNetwork"] in caddy["networks"]
                and all({"network": bridge["clientNetwork"], "host": host} in caddy.get("networkAliases", []) for host in hosts)
                and HEX.fullmatch(bridge["sourceStoppedProofSha256"])
                and HEX.fullmatch(bridge["targetPrivateReadinessSha256"]), "isolated original-hostname bridge binding required")
        source_volumes = {m["Name"] for m in original["Mounts"] if m["Type"] == "volume"}
        require(source_volumes == set(source["volumes"]) and source_volumes and
                not source_volumes.intersection(m["Name"] for m in observed["Mounts"] if m["Type"] == "volume"),
                "source and restored ingress share state or source volume identity changed")
        require("--resume" not in caddy["command"] and not any(p.get("oneShot", False) for p in spec["processes"]), "restore boot may replay source config or initialization")
    else:
        require(source is None, "install cannot borrow an oracle")
    baseline, bodies = {}, {}
    for host, fixture in sorted(hosts.items()):
        nonce = fixture["nonce"]
        require(re.fullmatch(r"[a-zA-Z0-9_-]{32,128}", nonce) and HEX.fullmatch(fixture["bodySha256"]), "invalid host fixture")
        if phase == "INSTALL":
            status, body, _ = request_http(host, host, 80, "/.well-known/acme-challenge/" + nonce)
            require(status == 200 and body == ("p0v3-http01-" + nonce).encode(), "HTTP-01 route failed")
            status, _, _ = request_http(host, context["address"], 443, fixture["path"], tls_context=tls_context)
            if host == "start.datamancy.net":
                require(fixture["path"] == "/" and status == 200,
                        "public onboarding entry must be accessible without acceptance cookie")
            else:
                require(status == 503, "unauthorized ingress was not denied")
        # INSTALL may use a scoped cookie for app routes, but start is intentionally public.
        # RESTORE uses the original hostname/cert without any cookie on the private client bridge.
        status, body, cert = request_http(host, context["address"], 443, fixture["path"],
                                          None if phase == "RESTORE" or host == "start.datamancy.net" else token, tls_context)
        require(status == 200 and digest(body) == fixture["bodySha256"], "HTTPS original-state fixture changed")
        baseline[host], bodies[host] = cert, digest(body)
        if source is not None:
            require(source["hosts"][host] == {"bodySha256": digest(body), "certificateSha256": cert["sha256"]},
                    "restored original certificate or fixture differs")
    try:
        request_http(context["foreignHost"], context["address"], 443, "/", tls_context=tls_context)
    except (ssl.SSLError, ConnectionResetError):
        pass
    else:
        raise ValueError("foreign SNI was not denied")
    renewed = {}
    deadline = clock() + wait
    while phase == "INSTALL" and clock() < deadline and len(renewed) != len(hosts):
        for host, fixture in sorted(hosts.items()):
            if host in renewed:
                continue
            status, body, cert = request_http(host, context["address"], 443, fixture["path"],
                                              None if host == "start.datamancy.net" else token, tls_context)
            require(status == 200 and digest(body) == bodies[host], "fixture changed during renewal")
            if cert["sha256"] != baseline[host]["sha256"]:
                require(cert["serial"] != baseline[host]["serial"] and cert["expires"] > baseline[host]["expires"], "replacement is not a renewed certificate")
                renewed[host] = cert
        if len(renewed) != len(hosts):
            pause(min(2, max(0, deadline - clock())))
    if phase == "INSTALL":
        require(set(renewed) == set(hosts), "renewal not observed for every host; unchanged certificates are not evidence")
    oracle = source if source is not None else {"container": container,
        "networks": sorted(observed["NetworkSettings"]["Networks"]),
        "volumes": sorted(m["Name"] for m in observed["Mounts"] if m["Type"] == "volume"), "hosts": {
        h: {"bodySha256": bodies[h], "certificateSha256": renewed[h]["sha256"]} for h in sorted(hosts)}}
    return {name: True for name in required}, oracle, {"baseline": baseline,
        "renewed": renewed if phase == "INSTALL" else {}, "restoredOriginal": baseline if phase == "RESTORE" else {},
        "targetContainer": container, "targetNetworks": sorted(observed["NetworkSettings"]["Networks"]), "phase": phase}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--request", required=True)
    parser.add_argument("--result", required=True)
    args = parser.parse_args()
    request = json.loads(private_read(args.request))
    root = Path(request["artifactDirectory"])
    require(root.is_absolute() and root.resolve() == root and root.is_dir() and
            stat.S_IMODE(root.stat().st_mode) == 0o700 and root.stat().st_uid == os.getuid(), "unsafe artifact directory")
    assertions, oracle, observation = probe(request)
    artifact = "caddy-observation.json"
    sha = write_new(root / artifact, observation)
    write_new(Path(args.result), {"schemaVersion": 1, "invocationId": request["invocation"]["invocationId"],
              "assertions": assertions, "artifacts": {artifact: sha}, "oracle": oracle})


if __name__ == "__main__":
    main()
