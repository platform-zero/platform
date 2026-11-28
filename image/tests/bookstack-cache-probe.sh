#!/bin/bash
# Signed local BookStack, per-schema MariaDB TLS, and independent networked Valkey ACL proof.
set -Eeuo pipefail
umask 077
trap 'printf "P0-WAVE diagnostic failed line=%s status=%s\n" "$LINENO" "$?" >&2' ERR
case $1 in book-origin|book-retained) ;; *) exit 2 ;; esac
book=p0-slice-bookstack
state=/var/lib/p0/state/bookstack
cache=/var/lib/p0/state/valkey-app
maria=72b6ab51626b71b6118295b90c9408e537ff1cfdaa0b35c9930e8c2ee49a47bf
valkey=acfb305644a8fa9c07cf6d3a304e8ef90457bdc14e693f341adf7e2ee459bdf3
for app in bookstack mariadb valkey valkey-app; do
    systemctl is-active --quiet "p0-slice-$app.service"
    [[ -z $(podman port "p0-slice-$app") ]]
done
[[ $(podman inspect --format '{{.HostConfig.NetworkMode}}' p0-slice-valkey) == none ]]
networks() { podman inspect --format '{{range $name, $_ := .NetworkSettings.Networks}}{{println $name}}{{end}}' "$1"; }
[[ $(networks "$book") == p0-slice-db ]]
[[ $(networks p0-slice-mariadb) == p0-slice-db ]]
[[ $(networks p0-slice-valkey-app) == p0-slice-cache ]]
for network in db cache; do [[ $(podman network inspect --format '{{.Internal}}' "p0-slice-$network") == true ]]; done
[[ -f $state/migrated ]]
work=$(mktemp -d /run/p0-book-proof.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
# Only in-guest tmpfs. No passwords in argv, receipts, test markers or Podman env.
for role in runtime migration; do
    password=$(grep '^DB_PASSWORD=' "$state/$role.env")
    password=${password#DB_PASSWORD=}
    [[ $password =~ ^[0-9a-f]{64}$ ]]
    principal=bookstack_runtime
    [[ $role != migration ]] || principal=bookstack_migrate
    printf '[client]\nuser=%s\npassword=%s\nprotocol=tcp\nconnect-timeout=3\nssl\nssl-ca=/p0/ca.pem\nssl-verify-server-cert\n' \
        "$principal" "$password" >"$work/$role.cnf"
    chown 10000:10000 "$work/$role.cnf"
done
# Use a TLS-free client config for the plaintext negative; do not fail on contradictory client flags.
grep -v '^ssl' "$work/runtime.cnf" >"$work/plain.cnf"
chown 10000:10000 "$work/plain.cnf"
unset password
mclient() {
    local role=$1; shift
    timeout 9 podman run --rm --pull=never --timeout=6 --network=p0-slice-db --user=10000:10000 --read-only \
        --cap-drop=all --security-opt=no-new-privileges --image-volume=ignore --unsetenv-all --memory=96m --memory-swap=96m \
        --pids-limit=64 --log-driver=none -v "$work/$role.cnf:/p0/client.cnf:ro" \
        -v /var/lib/p0/state/mariadb/tls/ca.pem:/p0/ca.pem:ro --entrypoint=/usr/bin/mariadb "$maria" \
        --defaults-file=/p0/client.cnf --batch --skip-column-names --database=bookstack "$@"
}
mclient runtime --host=mariadb --execute="SELECT CURRENT_USER(),DATABASE(); SHOW SESSION STATUS LIKE 'Ssl_cipher'; SELECT COUNT(*) FROM entities" >"$work/sql"
grep -qx $'bookstack_runtime@%\tbookstack' "$work/sql"
grep -qE $'^Ssl_cipher\t[A-Za-z0-9_-]+$' "$work/sql"
denied() {
    local code=$1; shift
    if mclient "$@" >"$work/deny" 2>&1; then
        printf 'P0-BOOK negative unexpectedly succeeded; expected SQL error %s\n' "$code" >&2
        return 1
    fi
    if ! grep -qE "ERROR ($code) " "$work/deny"; then
        printf 'P0-BOOK negative expected SQL error %s, observed ' "$code" >&2
        grep -oE 'ERROR [0-9]+' "$work/deny" >&2 || :
        return 1
    fi
}
ip=$(podman inspect --format '{{(index .NetworkSettings.Networks "p0-slice-db").IPAddress}}' p0-slice-mariadb)
[[ $ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && $ip != 127.0.0.1 ]]
denied 2026 runtime --host="$ip" --execute='SELECT 1'
denied '1045|3159' plain --host=mariadb --skip-ssl --execute='SELECT 1'
denied '1044|1142' runtime --host=mariadb --execute='SELECT * FROM p0_fixture.witness'
denied 1142 runtime --host=mariadb --execute='CREATE TABLE forbidden_ddl (n INT)'
denied 4151 migration --host=mariadb --execute='SELECT 1'
printf 'P0-BOOK-MARIA named TLS schema, wrong identity/plaintext/cross-schema/DDL/locked-migrator denials\n'

cache_client() {
    timeout 10 podman run --rm --pull=never -i --timeout=7 --network=p0-slice-cache --user=10000:10000 \
        --read-only --cap-drop=all --security-opt=no-new-privileges --image-volume=ignore --memory=48m --memory-swap=48m \
        --pids-limit=32 --log-driver=none --entrypoint=/usr/local/bin/valkey-cli "$valkey" -h valkey-app --raw
}
other=erpnext
for actor in seafile erpnext; do
    password=$(<"$cache/$actor.password")
    [[ $password =~ ^[0-9a-f]{64}$ ]]
    {
        printf 'PING\nAUTH %s %064d\n' "$actor" 0
        printf 'AUTH %s %s\n' "$actor" "$password"
        if [[ $1 == book-origin ]]; then printf 'SET app:%s:probe p0-%s-cache\n' "$actor" "$actor"; fi
        printf 'GET app:%s:probe\nGET app:%s:probe\nCONFIG GET dir\n' "$actor" "$other"
    } | cache_client >"$work/cache" 2>&1
    grep -q '^NOAUTH ' "$work/cache"
    grep -q '^WRONGPASS ' "$work/cache"
    grep -qx "p0-$actor-cache" "$work/cache"
    [[ $(grep -c '^NOPERM ' "$work/cache") == 2 ]]
    other=seafile
done
unset password
printf 'P0-BOOK-CACHE distinct ACL consumers, keys, peer and admin denials (synthetic clients, not Seafile/ERPNext)\n'

# Use the native HTML login + CSRF form. cURL keeps the Laravel session in memory.
read -r -d '' php <<'PHP' || :
function need($value, $step) {
    if (!$value) { echo "P0-BOOK-AUDIT step=$step\n"; exit(1); }
}
function client() {
    $ch = curl_init();
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER=>true, CURLOPT_FOLLOWLOCATION=>false,
        CURLOPT_CONNECTTIMEOUT=>3, CURLOPT_TIMEOUT=>5, CURLOPT_COOKIEFILE=>'', CURLOPT_PROXY=>'',
        CURLOPT_RESOLVE=>['localhost:8088:127.0.0.1']]);
    return $ch;
}
function request($ch, $path, $post=null) {
    curl_setopt($ch, CURLOPT_URL, 'http://localhost:8088' . $path);
    if ($post !== null) {
        curl_setopt($ch, CURLOPT_POST, true);
        curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($post));
    } else { curl_setopt($ch, CURLOPT_HTTPGET, true); }
    $body = curl_exec($ch);
    return [curl_getinfo($ch, CURLINFO_HTTP_CODE), $body ?: '', curl_getinfo($ch, CURLINFO_REDIRECT_URL)];
}
function csrf($ch, $path, $step) {
    [$status, $body] = request($ch, $path);
    need($status === 200 && preg_match('/name="_token"\s+value="([a-zA-Z0-9]{40})"/', $body, $matches), $step);
    return $matches[1];
}
function denied($ch, $path, $step) {
    [$status, $body, $redirect] = request($ch, $path);
    need($status === 302 && str_starts_with($redirect ?: '', 'http://localhost:8088/login') &&
        !str_contains($body, 'P0 closed schema witness'), $step);
}
require '/app/www/vendor/autoload.php';
$app = require '/app/www/bootstrap/app.php';
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
$db = Illuminate\Support\Facades\DB::connection();
$pdo = $db->getPdo();
$cipher = $pdo->query("SHOW SESSION STATUS LIKE 'Ssl_cipher'")->fetch(PDO::FETCH_NUM);
need(!empty($cipher[1]) && $pdo->query('SELECT CURRENT_USER()')->fetchColumn() === 'bookstack_runtime@%', 12);
$wrongDb = $db->getConfig();
$wrongDb['host'] = gethostbyname('mariadb');
need(filter_var($wrongDb['host'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && $wrongDb['host'] !== '127.0.0.1', 13);
// Same native driver and PDO options; only the peer's claimed hostname differs.
try {
    Illuminate\Support\Facades\DB::connectUsing('p0_wrong_peer', $wrongDb)->getPdo();
    need(false, 14);
} catch (PDOException $expected) {
    need(in_array((int)($expected->errorInfo[1] ?? $expected->getCode()), [2002, 2026], true), 15);
}
$phase = $argv[1];
$anonymous = client();
$path = '/books/local-boundary-fixture';
denied($anonymous, '/create-book', 1);
$wrong = client();
[$status] = request($wrong, '/login', ['_token'=>csrf($wrong, '/login', 2), 'email'=>'fixture@localhost.invalid', 'password'=>str_repeat('0',64)]);
need($status === 302, 3);
denied($wrong, '/create-book', 4);
$actor = client();
$password = stream_get_contents(STDIN);
need((bool)preg_match('/^[a-f0-9]{64}$/D', $password), 5);
[$status, , $redirect] = request($actor, '/login', ['_token'=>csrf($actor, '/login', 6), 'email'=>'fixture@localhost.invalid', 'password'=>$password]);
need($status === 302 && !str_contains($redirect ?: '/login', '/login'), 7);
if ($phase === 'book-origin') {
    [$status, , $redirect] = request($actor, '/books', ['_token'=>csrf($actor, '/create-book', 8),
        'name'=>'Local Boundary Fixture', 'description_html'=>'<p>P0 closed schema witness</p>']);
    need($status === 302 && $redirect === 'http://localhost:8088' . $path, 9);
}
[$status, $html] = request($actor, $path);
need($status === 200 && str_contains($html, 'Local Boundary Fixture') && str_contains($html, 'P0 closed schema witness'), 10);
denied($anonymous, $path, 11);
PHP
rc=0
timeout 32 podman exec -i "$book" /usr/bin/php -r "$php" "$1" <"$state/admin-password" >"$work/web" 2>&1 || rc=$?
if (( rc != 0 )); then
    grep -m1 -E '^P0-BOOK-AUDIT step=[0-9]+$' "$work/web" || :
    (exit "$rc")
fi
printf 'P0-BOOKSTACK %s native local login, private book, anonymous and wrong password denials\n' "$1"
