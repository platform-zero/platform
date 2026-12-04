# Offline native client image. The caller verifies the immutable toolchain base.
ARG TOOLCHAIN_BASE
FROM ${TOOLCHAIN_BASE}
ARG ENTRY_SHA256
ARG PYTHON_SHA256
ARG OPENSSL_SHA256
ARG SEAF_CLI_SHA256
ARG SEAF_DAEMON_SHA256
ARG SEAFILE_INIT_SHA256
ARG SEAFILE_RPC_SHA256
ARG PYSEARPC_INIT_SHA256
ARG SEAF_CLOSURE_SHA256
ARG SEAF_PRODUCER_KEY_SHA256
ARG SEAF_PRODUCER_SIGNATURE_SHA256
COPY --chown=0:0 qualified-client-entry.py /opt/p0v3/qualified-client-entry.py
RUN /usr/bin/python3 - <<'PY'
import hashlib, os, re
seaf = '/opt/qualified-tools/seafile-v9.0.15/'
pins = {
    'ENTRY_SHA256': '/opt/p0v3/qualified-client-entry.py',
    'PYTHON_SHA256': '/usr/bin/python3',
    'OPENSSL_SHA256': '/usr/bin/openssl',
    'SEAF_CLI_SHA256': seaf + 'app/seaf-cli',
    'SEAF_DAEMON_SHA256': seaf + 'bin/seaf-daemon',
    'SEAFILE_INIT_SHA256': seaf + 'python/seafile/__init__.py',
    'SEAFILE_RPC_SHA256': seaf + 'python/seafile/rpcclient.py',
    'PYSEARPC_INIT_SHA256': seaf + 'python/pysearpc/__init__.py',
    'SEAF_CLOSURE_SHA256': seaf + 'signed-producer-closure.json',
    'SEAF_PRODUCER_KEY_SHA256': seaf + 'signed-producer-key.pem',
    'SEAF_PRODUCER_SIGNATURE_SHA256': seaf + 'signed-producer-closure.sig',
}
for name, path in pins.items():
    expected = os.environ.get(name, '')
    if not re.fullmatch('[a-f0-9]{64}', expected):
        raise SystemExit('Missing verified tool pin: ' + name)
    with open(path, 'rb') as source:
        if hashlib.file_digest(source, 'sha256').hexdigest() != expected:
            raise SystemExit('Tool differs from acquired pin: ' + name)
PY
ENV HOME=/tmp XDG_RUNTIME_DIR=/tmp TMPDIR=/tmp \
    PATH=/opt/qualified-tools/seafile-v9.0.15/bin:/usr/bin:/bin \
    LD_LIBRARY_PATH=/usr/lib/x86_64-linux-gnu PYTHONPATH=/opt/qualified-tools/seafile-v9.0.15/python
USER 1000:1000
WORKDIR /opt/p0v3/acceptance
ENTRYPOINT ["/usr/bin/python3", "/opt/p0v3/qualified-client-entry.py"]
