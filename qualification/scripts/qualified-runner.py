#!/usr/bin/python3
# No assertion-dependent effectful journey may silently run under python -O.
if not __debug__:
    raise SystemExit("Optimized Python refused")
"""Invocation-bound real adapter launcher. No simulated success or service-specific fallback.

Unit tests inject subprocess results. Production only accepts fresh, bounded, private,
invocation-matching adapter observations and independently retained restore oracles.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

MAX_FILE = 64 * 1024 * 1024
RSS_QUALIFICATION_PRODUCTS = {"mastodon-rss-publisher", "rss-jobs", "rss-pack-analysis", "rss-pack-aus",
                              "rss-pack-aus-state", "rss-pack-china", "rss-pack-china-state", "rss-pack-tas",
                              "rss-pack-us", "rss-pack-us-state", "rss-pack-world"}
RESERVED = {"intent.json", "result.json", "native-result.json", "runner.log", "context.json",
            "context.proposed.json", "case-closure.json", "qualification-case-gate.json",
            "adapter-request.json", "adapter-result.json",
            "oracle.json", "client-provenance.json", "installed-client.json"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def private(path, maximum=MAX_FILE):
    path = Path(path)
    st = path.lstat()
    require(path.is_absolute() and path == path.resolve() and stat.S_ISREG(st.st_mode)
            and stat.S_IMODE(st.st_mode) == 0o600 and st.st_uid == os.getuid()
            and st.st_nlink == 1 and st.st_size <= maximum, "unsafe private evidence")
    return path.read_bytes()


def load(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(private(path, 4 * 1024 * 1024), object_pairs_hook=unique)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    hasher = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def save(path, value):
    data = (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    require(len(data) <= 4 * 1024 * 1024, "oversized record")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return digest(data)


def artifacts(root, values, reserved=RESERVED, maximum=60):
    require(isinstance(values, dict) and 1 <= len(values) <= maximum, "artifact set required")
    total = 0
    for name, expected in values.items():
        relative = Path(name)
        require(name and not relative.is_absolute() and str(relative) == name
                and ".." not in relative.parts and name not in reserved
                and relative.parts[0] not in {'owner-proofs', 'control-requests', 'control-results'}
                and re.fullmatch(r"[a-f0-9]{64}", expected or ""), "unsafe artifact reference")
        path = root / relative
        require(path.resolve().is_relative_to(root), "artifact escaped root")
        data = private(path)
        total += len(data)
        require(total <= 256 * 1024 * 1024 and digest(data) == expected, "artifact bytes changed")


def portable_source_directory(root, generation, invocation_path, observation_path):
    """Refuse a foreign layout before opening original records; the adapter then verifies the site pin."""
    evidence = [p for p in root.parents if p.name == 'qualification-evidence' and
                p.parent.name == generation and p.parent.parent.name == 'releases']
    require(len(evidence) == 1 and re.fullmatch(r'q-[a-f0-9]{12}', generation) and
            root.name == 'openbao--workflow--headless--native', 'Foreign portable target evidence root')
    releases = evidence[0].parent.parent
    require(observation_path.is_relative_to(releases) and invocation_path == observation_path.parent / 'intent.json',
            'Portable original must share the selected releases base')
    parts = observation_path.relative_to(releases).parts
    require(len(parts) >= 5 and re.fullmatch(r'q-[a-f0-9]{12}', parts[0]) and parts[0] != generation and
            parts[1] == 'qualification-evidence' and '..' not in parts and
            parts[-2:] == (root.name, 'native-result.json'), 'Foreign portable original evidence slot')
    return parts[0]


def source_oracle(invocation, context, root=None):
    if invocation["binding"]["phase"] == "INSTALL":
        require("sourceObservation" not in context and "sourceInvocation" not in context, "install cannot use restore oracle")
        return None
    require(invocation["binding"]["phase"] == "RESTORE", "unknown phase")
    source_path = Path(context["sourceObservation"])
    invocation_path = Path(context["sourceInvocation"])
    portable = 'portableSite' in invocation['binding']
    if portable:
        require(root is not None and str(source_path) == context['sourceObservation'] and
                str(invocation_path) == context['sourceInvocation'], 'Noncanonical portable original references')
        original_generation = portable_source_directory(root, invocation['binding']['generationId'], invocation_path, source_path)
    source = load(source_path)
    original = load(invocation_path)
    require(invocation_path.parent == source_path.parent, "split source evidence")
    if portable:
        def site_identity(binding):
            return {key: value for key, value in binding['portableSite'].items() if key != 'pin'}
        require(original['binding']['generationId'] == original_generation and
                site_identity(original['binding']) == site_identity(invocation['binding']) and
                all(original[key] == invocation[key] for key in ('inventorySha256', 'manifestSha256', 'runnerSha256')),
                'Portable original changed site or installed suite bytes')
    for key in ("serviceId", "surface", "journey", "variant"):
        require(original[key] == invocation[key] == source[key], "foreign source case")
    require(source["schemaVersion"] == 2 and source["phase"] == "INSTALL"
            and original["binding"]["phase"] == "INSTALL"
            and source["generationId"] == original["binding"]["generationId"]
            and source["generationId"] != invocation["binding"]["generationId"]
            and original["binding"]["candidate"] == invocation["binding"]["candidate"]
            and original["binding"]["trialId"] == invocation["binding"]["trialId"]
            and source["invocationId"] == original["invocationId"], "foreign source invocation")
    require(set(source["assertions"]) == set(original["requiredAssertions"])
            and all(v is True for v in source["assertions"].values()), "failed source assertions")
    # The executor already verifies the whole INSTALL phase against its durable digest.
    artifacts(source_path.parent, source["artifacts"], reserved=RESERVED - {"oracle.json", "client-provenance.json", "installed-client.json"}, maximum=64)
    require("oracle.json" in source["artifacts"], "independent source oracle missing")
    return load(source_path.parent / "oracle.json")


def command(argv, timeout=30):
    result = subprocess.run(argv, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout, env=dict(os.environ), text=True)
    require(len(result.stdout) <= 1024 * 1024, "oversized client output")
    return result.stdout.strip()


def android_provenance(invocation, context):
    config = context["android"]
    api = {"API34": "34", "API36": "36"}[invocation["variant"]]
    for key in ("adb", "apksigner", "apk"):
        path = Path(config[key])
        require(path.is_absolute() and path == path.resolve() and path.is_file(), "unsafe Android tool/artifact")
    # Trust is anchored in the candidate-pinned APK catalog, never in caller-supplied digests.
    catalog_path = Path(__file__).resolve().parent.parent / "cases/android-apps.json"
    catalog = json.loads(catalog_path.read_text())
    require(catalog["schemaVersion"] == 1 and isinstance(catalog["apps"], list), "invalid pinned APK catalog")
    matches = [app for app in catalog["apps"] if invocation["serviceId"] in app["serviceIds"]]
    require(len(matches) == 1 and matches[0]["packageName"] == config["packageName"],
            "official client not pinned for target")
    app = matches[0]
    require(re.fullmatch(r"[a-f0-9]{64}", app["sha256"]) and
            re.fullmatch(r"[a-f0-9]{64}", app["signerSha256"]) and
            re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+", app["packageName"]),
            "missing or malformed official client pin")
    require(file_digest(config["apk"]) == app["sha256"], "APK digest mismatch")
    signer = command([config["apksigner"], "verify", "--print-certs", config["apk"]])
    certs = re.findall(r"Signer #\d+ certificate SHA-256 digest: ([a-fA-F0-9]+)", signer)
    require(len(certs) == 1 and certs[0].lower() == app["signerSha256"], "APK signer mismatch")
    serial = config["serial"]
    require(re.fullmatch(r"emulator-[0-9]+", serial or ""), "explicit emulator serial required")
    prefix = [config["adb"], "-s", serial]
    require(command(prefix + ["shell", "getprop", "ro.build.version.sdk"]) == api, "Android API mismatch")
    require(command(prefix + ["shell", "getprop", "ro.kernel.qemu"]) == "1" and
            command(prefix + ["shell", "getprop", "ro.boot.qemu.avd_name"]) == "p0v3-api" + api,
            "exact owned API-level emulator required")
    return {"api": int(api), "serial": serial, "packageName": app["packageName"],
            "apkSha256": app["sha256"], "signerSha256": app["signerSha256"]}


def installed_android(root, context, provenance):
    config = context["android"]
    prefix = [config["adb"], "-s", provenance["serial"]]
    paths = command(prefix + ["shell", "pm", "path", provenance["packageName"]]).splitlines()
    require(len(paths) == 1 and re.fullmatch(r"package:/data/app/[A-Za-z0-9_./=+~-]+/base\.apk", paths[0]),
            "single installed pinned APK required")
    temporary = root / "tmp"
    temporary.mkdir(mode=0o700, exist_ok=True)
    require(temporary == temporary.resolve(), "unsafe client temporary directory")
    destination = temporary / "installed-client.apk"
    require(not destination.exists(), "installed client evidence already exists")
    command(prefix + ["pull", paths[0][len("package:"):], str(destination)], timeout=60)
    metadata = destination.lstat()
    require(destination == destination.resolve() and stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
            and metadata.st_uid == os.getuid() and metadata.st_size <= 512 * 1024 * 1024, "unsafe installed APK copy")
    destination.chmod(0o600)
    require(file_digest(destination) == provenance["apkSha256"], "installed APK differs from pinned official client")
    destination.unlink()  # Our temporary APK copy only; never remove a device package or external fixture.
    record = dict(provenance, deviceApkPath=paths[0][len("package:"):])
    return {"installed-client.json": save(root / "installed-client.json", record)}


def selected_case_url(_root, invocation, context, env):
    """Dispatch only the owner-bound internal endpoint implemented by the portable adapter.

    The selected adapter verifies the original protected site bytes and custody before
    any request. A common historical launcher does not load a site's private reader.
    """
    if 'portableSite' not in invocation['binding']:
        require('portableCaseUrl' not in context, 'Portable route in historical invocation')
        return env.get('P0V3_CASE_URL')
    selected = context.get('portableCaseUrl')
    require('P0V3_CASE_URL' not in env, 'Ambient URL forbidden for a portable invocation')
    require(invocation['serviceId'] == 'openbao' and invocation['surface'] == 'HEADLESS' and
            ('portableCaseUrl' not in context or selected == 'https://bao:8200'),
            'Unsupported portable route or adapter')
    return selected


def post_start_gate(root, invocation, context, env):
    if env.get('P0V3_CASE_GATE_REQUIRED') != '1':
        return  # Legacy source-only fixture; production controller always sets the flag.
    gate = load(root / 'qualification-case-gate.json')
    require(set(gate) == {'schemaVersion', 'invocationId', 'mode', 'caseIntentSha256',
                          'contextSha256', 'client', 'ingress', 'sourceStopped', 'privateReadiness'}
            and gate['schemaVersion'] == 2 and gate['invocationId'] == invocation['invocationId']
            and gate['caseIntentSha256'] == file_digest(root / 'intent.json')
            and gate['contextSha256'] == file_digest(root / 'context.json'),
            'Original post-start case gate changed')
    mode = gate['mode']
    require(mode in {'HOST_NATIVE', 'HOST_NATIVE_WITH_DENIAL_PROBE', 'QCLIENT_RUNNER'} and
            ((mode == 'HOST_NATIVE' and gate['client'] is None) or
             (mode == 'HOST_NATIVE_WITH_DENIAL_PROBE' and isinstance(gate['client'], dict)) or
             (mode == 'QCLIENT_RUNNER' and isinstance(gate['client'], dict) and
              isinstance(gate['ingress'], dict))) and
            (invocation['binding']['phase'] == 'RESTORE') == (gate['sourceStopped'] is not None),
            'Foreign case start or original source proof')
    qclient = env.get('P0V3_QCLIENT_INVOCATION_ID') is not None
    require((mode == 'QCLIENT_RUNNER') == qclient and
            (not qclient or env['P0V3_QCLIENT_INVOCATION_ID'] == invocation['invocationId']),
            'Only the selected host or native client may launch the one runner')
    for field, name in (('ingress', 'ingress-intent'), ('sourceStopped', 'source-stopped'),
                        ('privateReadiness', 'private-readiness')):
        pin = gate[field]
        if pin is not None:
            directory = root / 'owner-proofs'
            info = directory.lstat()
            require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and
                    info.st_uid == os.getuid() and directory == directory.resolve(),
                    'Unowned case-only proof directory')
            expected = 'owner-proofs/' + name + '.json'
            require(isinstance(pin, dict) and set(pin) == {'path', 'sha256'} and pin['path'] == expected
                    and re.fullmatch(r'[a-f0-9]{64}', pin['sha256']) and
                    digest(private(root / expected, 4 * 1024 * 1024)) == pin['sha256'],
                    'Post-start original proof changed')
    return gate


def run(env):
    root = Path(env["P0V3_CASE_ARTIFACT_DIR"])
    require(root.is_absolute() and root == root.resolve() and stat.S_IMODE(root.stat().st_mode) == 0o700
            and root.stat().st_uid == os.getuid(), "unsafe artifact directory")
    invocation = load(root / "intent.json")
    for key, variable in (("invocationId", "P0V3_CASE_INVOCATION_ID"), ("serviceId", "P0V3_CASE_ID"),
                          ("surface", "P0V3_CASE_SURFACE"), ("journey", "P0V3_CASE_JOURNEY"),
                          ("variant", "P0V3_CASE_VARIANT")):
        require(invocation[key] == env[variable], "environment invocation mismatch")
    require(invocation["binding"]["phase"] == env["P0V3_CASE_PHASE"]
            and invocation["binding"]["generationId"] == env["P0V3_CASE_GENERATION"], "environment binding mismatch")
    require(Path(env["P0V3_CASE_NATIVE_RESULT"]) == root / "native-result.json", "foreign result path")
    context_path = Path(env["P0V3_CASE_CONTEXT"])
    require(context_path == root / "context.json", "foreign context path")
    context = load(context_path)
    if invocation.get("contextSha256") is not None:
        require(digest(private(context_path)) == invocation["contextSha256"], "context binding changed")
    require(isinstance(context, dict), "context object required")
    gate = post_start_gate(root, invocation, context, env)
    if 'portableSite' in invocation['binding']:
        require(gate is not None and gate['mode'] == 'HOST_NATIVE' and
                isinstance(invocation.get('contextSha256'), str) and
                (invocation['serviceId'], invocation['journey'], invocation['surface'], invocation['variant']) ==
                ('openbao', 'workflow', 'HEADLESS', 'NATIVE') and
                context.get('recipe') == 'private-native-bao-principals-v2',
                'Unsupported portable adapter or missing authenticated owner start gate')
    if gate is not None and gate['mode'] == 'QCLIENT_RUNNER' and invocation['serviceId'] in {
            'element', 'synapse', 'matrix-authentication-service', 'livekit', 'sogo'}:
        require('restrictedClientContainerId' not in context and
                isinstance(gate['client'], dict) and
                re.fullmatch(r'[a-f0-9]{64}', gate['client'].get('containerId', '')),
                'Selected Matrix/SOGo CID must come from the acknowledged post-start client gate')
        # This value cannot be known before the immutable C1 context is sealed.
        # It is derived only from C1's hash-bound, native-started case gate.
        context = dict(context, restrictedClientContainerId=gate['client']['containerId'])
    if invocation["serviceId"] in RSS_QUALIFICATION_PRODUCTS:
        require(invocation["surface"] == "HEADLESS" and invocation["variant"] == "NATIVE"
                and invocation["binding"]["phase"] in {"INSTALL", "RESTORE"}
                and isinstance(context.get("bundleSha256"), str)
                and re.fullmatch(r"[a-f0-9]{64}", context["bundleSha256"])
                and re.fullmatch(r"[a-f0-9]{64}", env.get("P0V3_RSS_QUALIFICATION_SHA256", ""))
                and re.fullmatch(r"[a-f0-9]{64}", env.get("P0V3_RSS_PHASE_CLAIM_SHA256", "")),
                "RSS adapter requires an admitted whole-case qualification claim")
    else:
        require("P0V3_RSS_QUALIFICATION_SHA256" not in env and "P0V3_RSS_PHASE_CLAIM_SHA256" not in env,
                "RSS claims cannot authorize another product")
    require(not (set(context) & {"sourceOracle", "invocation", "artifactDirectory", "requiredAssertions",
                                "adapter", "adapterResult", "result", "url", "portableSite"}), "executor-owned request field in context")
    original = source_oracle(invocation, context, root)
    adapter = Path(env["P0V3_CASE_ADAPTER"])
    require(adapter.is_absolute() and adapter == adapter.resolve() and adapter.is_file()
            and os.access(adapter, os.X_OK) and file_digest(adapter) == env["P0V3_CASE_ADAPTER_SHA256"], "adapter changed")
    if 'portableSite' in invocation['binding']:
        # This is an identity check on the already-declared adapter, not a second runner dependency.
        require(adapter.parent == Path(__file__).resolve().parent.parent / 'runners' and
                adapter.name == 'openbao-native.py',
                'Portable case must use the exact installed OpenBao adapter')
    client = android_provenance(invocation, context) if invocation["surface"] == "ANDROID" else None
    request = {"schemaVersion": 1, "invocation": invocation, "context": context,
               "url": selected_case_url(root, invocation, context, env), "artifactDirectory": str(root), "sourceOracle": original}
    save(root / "adapter-request.json", request)
    # Outer executor enforces suite timeout, owns process-tree cleanup, and persists uncertainty.
    subprocess.run([str(adapter), "--request", str(root / "adapter-request.json"),
                    "--result", str(root / "adapter-result.json")], check=True, env=env)
    require(file_digest(adapter) == env["P0V3_CASE_ADAPTER_SHA256"], "adapter changed during execution")
    result = load(root / "adapter-result.json")
    require(set(result) == {"schemaVersion", "invocationId", "assertions", "artifacts", "oracle"}
            and type(result["schemaVersion"]) is int and result["schemaVersion"] == 1
            and result["invocationId"] == invocation["invocationId"], "foreign adapter result")
    require(set(result["assertions"]) == set(invocation["requiredAssertions"])
            and all(v is True for v in result["assertions"].values()), "semantic assertions incomplete")
    require(isinstance(result["oracle"], dict) and result["oracle"], "nonempty source oracle required")
    if original is not None:
        require(json.dumps(result["oracle"], sort_keys=True, allow_nan=False) ==
                json.dumps(original, sort_keys=True, allow_nan=False), "restored data differs from original source oracle")
    artifacts(root, result["artifacts"])
    require(not (set(result["artifacts"]) & {"oracle.json", "client-provenance.json", "installed-client.json"}),
            "adapter cannot forge executor-owned evidence")
    hashes = dict(result["artifacts"])
    hashes["oracle.json"] = save(root / "oracle.json", result["oracle"])
    if client is not None:
        # The adapter must exercise this exact installed official UI. Recheck the device after
        # the journey, not only before it, and reject a switched APK, emulator or signer.
        require(android_provenance(invocation, context) == client, "Android client changed during journey")
        hashes.update(installed_android(root, context, client))
        hashes["client-provenance.json"] = save(root / "client-provenance.json", client)
    observation = {"schemaVersion": 2, "invocationId": invocation["invocationId"],
                   "serviceId": invocation["serviceId"], "surface": invocation["surface"],
                   "journey": invocation["journey"], "variant": invocation["variant"],
                   "generationId": invocation["binding"]["generationId"], "phase": invocation["binding"]["phase"],
                   "assertions": result["assertions"], "artifacts": hashes}
    save(root / "native-result.json", observation)


def appliance_browser(args):
    """Scoped guest execution, not a legacy C1 invocation or a whole-phase acceptance result."""
    import runpy
    import resource
    require(len(args) == 12, 'Expected one fixed appliance browser invocation')
    mode, key, manifest_pin, closure_pin, image, image_pin, new_dir, chromium, chromium_pin, pw, notice, consent = args
    selected = {'alertmanager--workflow--web--browser': ('alertmanager', 'alerts'), 'ntfy--workflow--web--browser': ('ntfy','ntfy'), 'keycloak--workflow--web--browser': ('keycloak', 'auth'),
                'searxng--workflow--web--browser': ('searxng', 'search'),
                'seafile--workflow--web--browser': ('seafile', 'files'),
                'forgejo--workflow--web--browser': ('forgejo', 'forgejo'),
                'sogo--workflow--web--browser': ('sogo', 'groupware'),
                'prometheus--workflow--web--browser': ('prometheus', 'prometheus'),
                'grafana--workflow--web--browser': ('grafana', 'grafana'),
                'qbittorrent--workflow--web--browser': ('qbittorrent', 'qbittorrent'),
                'erpnext--workflow--web--browser': ('erpnext', 'erp'),
                'matrix-authentication-service--workflow--web--browser': ('matrix-authentication-service', 'matrix-auth'),
                'element--workflow--web--browser': ('element', 'chat'),
                'wikijs--workflow--web--browser': ('wikijs', 'wiki')}
    native_review = key in ('forgejo--workflow--web--browser', 'sogo--workflow--web--browser')
    prometheus = key == 'prometheus--workflow--web--browser'
    grafana = key == 'grafana--workflow--web--browser'
    qbt = key == 'qbittorrent--workflow--web--browser'
    erp = key == 'erpnext--workflow--web--browser'
    mas = key == 'matrix-authentication-service--workflow--web--browser'
    element = key == 'element--workflow--web--browser'
    dedicated = prometheus or grafana or qbt or erp or mas or element
    require(not (key == 'sogo--workflow--web--browser' or dedicated) or mode == '--check-appliance-browser', 'Scoped browser live admission held')
    owner_only = notice == '-'
    files_v4 = key == 'seafile--workflow--web--browser'
    require(key in selected and (not files_v4 or owner_only) and mode in ('--check-appliance-browser', '--execute-appliance-browser') and
            (not owner_only or files_v4 or key in ('keycloak--workflow--web--browser', 'searxng--workflow--web--browser', 'wikijs--workflow--web--browser')) and
            consent == ('--no-effects' if mode.startswith('--check') else '--fresh-seafile-v4-no-notices' if files_v4 else
                        '--no-product-notices' if owner_only else
                        '--use-original-alertmanager1-policy' if key=='alertmanager--workflow--web--browser' else
                        '--use-original-ntfy1-policy' if key=='ntfy--workflow--web--browser' else
                        '--use-original-forgejo1-policy' if key=='forgejo--workflow--web--browser' else '--accept-disposable-qbt-notice'),
            'Unsupported case or missing disposable policy choice')
    service, selector = selected[key]
    require(not any(k.startswith(('P0V3_CASE_', 'P0V3_QCLIENT_', 'P0_BROWSER_')) for k in os.environ),
            'Mixed case authorities')
    suite = Path(__file__).resolve().parents[1]
    manifest = suite / 'cases/manifest.json'
    raw = manifest.read_bytes()
    require(digest(raw) == manifest_pin, 'Manifest changed')
    doc = json.loads(raw)
    pool = doc.get('applianceCases', []) if dedicated else doc['cases'] + doc.get('applianceCases', [])
    rows = [r for r in pool if (r['serviceId'], r['journey'], r['surface'], r['variant']) ==
            (service, 'workflow', 'WEB', 'BROWSER')]
    require(doc['schemaVersion'] == 2 and len(rows) == 1, 'Missing or ambiguous browser case')
    row = rows[0]
    base = {'browser-workflow', 'browser-authorization-denial'}
    adapter = 'guest_mas_case.py' if mas else f'guest_{service}_case.py' if dedicated else service + '-browser.py'
    origin = f'https://{selector}.p0.home.arpa/' if dedicated else (
        'https://wiki.p0.home.arpa/' if service == 'wikijs' else f'https://{selector}.datamancy.net/')
    require(row['runner'] == 'scripts/qualified-runner.py' and row['adapter'] == 'runners/' + adapter and
            row['url'] == origin and set(row['implementedPhases']) == {'INSTALL', 'RESTORE'} and
            set(row['assertions']) == base and set(row['restoreAssertions']) == base |
            {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}, 'Case contract changed')
    files = sorted({row['runner'], row['adapter'], *row['runnerFiles']})
    helpers = ['guest_keycloak_browser.py', 'appliance_keycloak_case.py', 'keykeeper-browser.py']
    if service=='ntfy':
        helpers+=['guest_ntfy_'+s+'.cjs' for s in ('context','driver','edge','identity','oracle','phase','publish','records','routes')]+['guest_ntfy_host.py','guest_https_relay.py','guest_multi_origin.cjs','guest_owner_mail.py','guest_searxng.cjs']
    if native_review:
        helpers += ['guest_owner_mail.py', 'guest_https_relay.py', 'guest_multi_origin.cjs']
        helpers += (['guest_forgejo_worker.py', 'guest_forgejo_ui.cjs'] if service == 'forgejo' else ['guest_sogo.py'])
        helpers += [f'guest_{service}_{name}.cjs' for name in ('driver', 'contract', 'phase')]
    if service == 'alertmanager':
        helpers += ['guest_alertmanager_native.sh','guest_alertmanager_host.py','guest_alertmanager_driver.cjs','guest_alertmanager_phase.cjs','guest_alertmanager_contract.cjs','guest_multi_origin.cjs','guest_searxng.cjs','guest_owner_mail.py','guest_https_relay.py']
    if service == 'wikijs':
        helpers += ['guest_owner_mail.py','guest_https_relay.py','guest_multi_origin.cjs','guest_wikijs_phase.cjs',
                    'guest_wikijs_driver.cjs','guest_wikijs_content.cjs','guest_wikijs_login.cjs','guest_wikijs_journal.cjs']
    if prometheus:
        helpers += ['guest_owner_mail.py', 'guest_https_relay.py', 'guest_multi_origin.cjs', 'guest_searxng.py', 'guest_searxng.cjs',
                    'guest_prometheus_broker.py', 'guest_prometheus_transport.py'] + [
            'guest_seafile_' + n + '.cjs' for n in ('ui','contract','identity','phase')] + [
            'guest_prometheus_' + n + '.cjs' for n in ('driver','contract','phase','history')]
    if grafana:
        helpers += ['guest_owner_mail.py','guest_https_relay.py','guest_multi_origin.cjs','guest_searxng.cjs',
                    'guest_grafana_supervisor.py','guest_grafana_policy.py','guest_grafana_host.py'] + [
            'guest_seafile_' + n + '.cjs' for n in ('ui','contract','identity','phase')] + [
            'guest_grafana_' + n + '.cjs' for n in ('driver','contract','phase','gate')]
    if element:
        helpers += ['guest_owner_mail.py','guest_https_relay.py','guest_multi_origin.cjs','guest_mas_fixture.py',
                    'guest_mas_links.sh','guest_mas_account.cjs','guest_mas_enrollment.cjs','guest_element_host.py'] + [
                        'guest_element_' + n + '.cjs' for n in ('driver','login','phase','ui','contract','writes')]
    if mas:
        helpers += ['guest_owner_mail.py','guest_https_relay.py','guest_multi_origin.cjs','guest_mas_host.py',
                    'guest_mas_fixture.py','guest_mas_links.sh'] + [
                        'guest_mas_' + n + '.cjs' for n in ('driver','phase','account','enrollment')]
    if erp:
        helpers += ['guest_owner_mail.py','guest_https_relay.py','guest_multi_origin.cjs','guest_searxng.cjs',
                    'guest_erpnext_host.py','guest_erpnext_worker.py'] + [
                        'guest_erpnext_' + n + '.cjs' for n in ('driver','phase','contract','signin')]
    if qbt:
        helpers += ['qbittorrent_host.py','qbittorrent_fixture.py','qbittorrent-native.py','a12_private.py',
                    'qbittorrent_guest_ui.py','qbittorrent_driver.cjs','guest_qbittorrent.cjs','guest_owner_mail.py',
                    'guest_https_relay.py','guest_multi_origin.cjs','guest_searxng.py','guest_searxng.cjs']
    if files_v4:
        helpers += ['guest_owner_mail.py','guest_https_relay.py','guest_multi_origin.cjs','guest_searxng.cjs',
                    'guest_seafile_host.py','guest_seafile_identity.py'] + ['guest_seafile_'+name+'.cjs' for name in
                    ('identity','contract','driver','journal','phase','ui')]
    if service == 'searxng':
        helpers += ['guest_owner_mail.py', 'guest_searxng.py', 'guest_searxng.cjs', 'guest_multi_origin.cjs', 'guest_https_relay.py']
    require(all('runners/' + name in files for name in helpers), 'Incomplete browser adapter closure')

    def verify():
        for name in files:
            path = suite / name
            require(re.fullmatch(r'(?:cases|scripts|runners)/[a-zA-Z0-9._-]+', name) and path == path.resolve() and
                    path.is_file() and path.stat().st_size <= 16777216, 'Foreign source closure')
        pins = ''.join(f'{name}\t{file_digest(suite / name)}\n' for name in files)
        require(file_digest(manifest) == manifest_pin and digest(pins.encode()) == closure_pin, 'Case closure changed')

    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    verify()
    binding = {'case': key, 'manifestSha256': manifest_pin, 'sourceClosureSha256': closure_pin,
               'imageSha256': image_pin, 'chromiumSha256': chromium_pin}
    # ntfy's historical adapter also imports its pinned sibling helpers. Isolated
    # Python does not put the manifest-selected adapter's directory on sys.path.
    if service == 'ntfy':
        sys.path.insert(0, str((suite / row['adapter']).parent))
    try:
        entry = runpy.run_path(str(suite / row['adapter']))['execute_appliance_browser']
    finally:
        if service == 'ntfy': sys.path.pop(0)
    entry(
        binding, row, tuple(map(Path, (image, new_dir, chromium, pw, notice))), verify, save,
        mode == '--check-appliance-browser')


if __name__ == "__main__":
    try:
        os.umask(0o077)
        if sys.argv[1:]:
            appliance_browser(sys.argv[1:])
        else:
            run(dict(os.environ))
    except Exception as error:
        # Never leak scoped credential material or endpoint responses into broad logs.
        print("Qualified runner refused: " + type(error).__name__, file=sys.stderr)
        sys.exit(1)
