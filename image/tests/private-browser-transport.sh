#!/bin/bash
# Transient systemd credential for the disposable no-NIC VM only. No requests,
# credentials, or raw diagnostics go to console/journal. This is not installed.
set +ax
set -euo pipefail
umask 077
export LC_ALL=C
exec </dev/null >/dev/null 2>&1
ulimit -c 0
[[ $EUID == 0 && $# == 2 && $1 =~ ^[a-f0-9-]{36}$ && $2 =~ ^[0-9]{1,5}$ ]]
site=/var/lib/p0
mountpoint -q "$site"
[[ $(findmnt -n -o UUID --mountpoint "$site") == "$1" ]]
[[ $(lsblk -ndo RO "$(findfs LABEL=P0ROOT)") == 1 ]]
for nic in /sys/class/net/*; do [[ ! -e $nic/device ]]; done
# The observer only requires the mount, so prepare may still be in progress.
deadline=$((SECONDS + $2))
until [[ $(/usr/libexec/p0/site-commission value "$site" owner-login) == labowner &&
         $(/usr/libexec/p0/site-commission value "$site" owner-email) == labowner@p0.invalid ]]; do
    (( SECONDS < deadline )) || exit 1
    sleep 1
done
modprobe virtio_console
port=/dev/virtio-ports/p0.disposable.browser
host=auth.p0.home.arpa
ca=$site/inputs/identity-ca.pem
sub=$site/site-render/slots/site-owner-sub
private=$(mktemp -d /run/p0-browser.XXXXXXXX)
trap 'rm -rf -- "$private"' EXIT

# Readiness probes only the fixed Caddy container on its private identity network.
# Validate the actual TLS chain and hostname before accepting the one-time handoff.
ready() {
    local reply octet a b c d
    [[ -c $port && -f $ca && ! -L $ca && -s $ca && $(stat -c %s "$ca") -le 8192 ]] || return 1
    ip=$(timeout 5 podman --remote=false inspect --type container --format \
        '{{with index .NetworkSettings.Networks "p0v3-vm-net-identity-web"}}{{.IPAddress}}{{end}}' p0v3-vm-caddy) || return 1
    [[ $ip =~ ^(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3})$ ]] || return 1
    IFS=. read -r a b c d <<< "$ip"
    for octet in "$a" "$b" "$c" "$d"; do (( 10#$octet <= 255 )) || return 1; done
    reply=$(printf 'GET /realms/p0v3/.well-known/openid-configuration HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n' "$host" |
        timeout 10 openssl s_client -quiet -ignore_unexpected_eof -connect "$ip:443" -servername "$host" \
            -verify_hostname "$host" -verify_return_error -CAfile "$ca" -no-CApath -no-CAstore) || return 1
    [[ $reply =~ ^HTTP/1\.[01]\ 200 && $reply == *'"issuer":"https://auth.p0.home.arpa/realms/p0v3"'* ]]
}
until ready; do (( SECONDS < deadline )) || exit 1; sleep 1; done
chmod 0600 -- "$port"
/usr/libexec/p0/owner-access keycloak "$private/owner"
[[ -f $sub && ! -L $sub && $(stat -c '%u:%g:%a:%h:%s' "$sub") == 0:0:400:1:32 ]]
hex=$(od -An -tx1 -v -N16 "$sub" | tr -d '[:space:]')
[[ $hex =~ ^[a-f0-9]{32}$ ]]
variant=$(( (16#${hex:16:1} & 3) | 8 ))
printf -v subject '%s-%s-4%s-%x%s-%s' "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" "$variant" "${hex:17:3}" "${hex:20:12}"
{
    IFS= read -r login
    IFS= read -r password
    IFS= read -r extra && exit 1
    [[ -z $extra && $login == login=labowner && $password =~ ^initial-password=[a-f0-9]{64}$ ]]
    printf '%s\n%s\n' "${password#initial-password=}" "$subject"
    # Only the single explicitly named public CA, never a key, seed or directory.
    cat -- "$ca"
} < "$private/owner" > "$private/handoff"
unset password
rm -- "$private/owner"

# Debian essential perl-base; no guest package installs. Wire: !BII header
# (one ASCII opcode, stream ID, payload length); H once (ID 0), O open,
# D data, F half-close, R reset. The client cannot supply an address/command.
/usr/bin/perl - "$port" "$ip" "$private/handoff" <<'PERL'
use strict;
use warnings;
use Fcntl qw(F_GETFL F_SETFL O_NONBLOCK);
use Errno qw(EAGAIN EWOULDBLOCK EINTR);
use IO::Select;
use IO::Socket::INET;
use Socket qw(SHUT_WR);
$SIG{PIPE} = 'IGNORE';
my ($port, $ip, $handoff) = @ARGV;
open my $wire, '+<:raw', $port or die;
my $chunk = 16384;
sub emit {
    my ($op, $id, $payload) = @_;
    $payload //= '';
    my $msg = pack('aNN', $op, $id, length($payload)) . $payload;
    while (length $msg) {
        my $n = syswrite($wire, $msg);
        next if !defined($n) && $! == EINTR;
        die unless $n;
        substr($msg, 0, $n, '');
    }
}
sub take {
    my ($len) = @_;
    my $buf = '';
    while (length($buf) < $len) {
        my $n = sysread($wire, $buf, $len - length($buf), length($buf));
        next if !defined($n) && $! == EINTR;
        die unless $n;
    }
    return $buf;
}
{
    open my $in, '<:raw', $handoff or die;
    unlink $handoff or die;
    my $data = do {local $/; <$in>};
    die unless defined($data) && length($data) <= $chunk &&
        $data =~ /\A[0-9a-f]{64}\n[0-9a-f-]{36}\n-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+\/=\n]+-----END CERTIFICATE-----\n?\z/;
    emit('H', 0, $data);
}
my $read = IO::Select->new($wire);
my $write = IO::Select->new();
my (%stream, %by_fd);
my $last = 0;
sub drop {
    my ($id, $reset) = @_;
    my $s = delete $stream{$id} or return;
    my $sock = $s->{sock};
    $read->remove($sock);
    $write->remove($sock);
    delete $by_fd{fileno($sock)};
    close $sock;
    emit('R', $id) if $reset;
}
sub written {
    my ($id, $s) = @_;
    return if length($s->{out});
    $write->remove($s->{sock});
    return unless $s->{tx_eof};
    shutdown($s->{sock}, SHUT_WR);
    drop($id, 0) if $s->{rx_eof};
}
while (1) {
    my ($rs, $ws) = IO::Select->select($read, $write, undef);
    next unless defined $rs;
    # Process existing sockets before opening new ones, so recycled fd numbers
    # cannot be confused with dead sockets in this batch's select results.
    for my $sock (@$ws) {
        my $id = $by_fd{fileno($sock)};
        my $s = $stream{$id};
        my $n = syswrite($sock, $s->{out});
        next if !defined($n) && ($! == EINTR || $! == EAGAIN || $! == EWOULDBLOCK);
        if (!$n) { drop($id, 1); next }
        substr($s->{out}, 0, $n, '');
        written($id, $s);
    }
    my $wire_ready = 0;
    for my $sock (@$rs) {
        next unless defined fileno($sock);
        if (fileno($sock) == fileno($wire)) { $wire_ready = 1; next }
        my $id = $by_fd{fileno($sock)};
        my $n = sysread($sock, my $bytes, $chunk);
        if (!defined($n)) {
            next if $! == EINTR || $! == EAGAIN || $! == EWOULDBLOCK;
            drop($id, 1);
        } elsif (!$n) {
            my $s = $stream{$id};
            $read->remove($sock);
            $s->{rx_eof} = 1;
            emit('F', $id);
            drop($id, 0) if $s->{tx_eof} && !length($s->{out});
        } else { emit('D', $id, $bytes) }
    }
    next unless $wire_ready;
    my ($op, $id, $len) = unpack('aNN', take(9));
    die unless $id && $op =~ /\A[ODFR]\z/ && ($op eq 'D' ? ($len && $len <= $chunk) : !$len);
    my $bytes = take($len);
    if ($op eq 'O') {
        die unless $id > $last;
        $last = $id;
        my $sock = keys(%stream) < 24 && IO::Socket::INET->new(
            PeerAddr => $ip, PeerPort => 443, Proto => 'tcp', Timeout => 2);
        if (!$sock || !fcntl($sock, F_SETFL, fcntl($sock, F_GETFL, 0) | O_NONBLOCK)) {
            emit('R', $id);
            next;
        }
        $stream{$id} = {sock => $sock, out => '', tx_eof => 0, rx_eof => 0};
        $by_fd{fileno($sock)} = $id;
        $read->add($sock);
    } else {
        die if $id > $last;
        my $s = $stream{$id} or next; # late traffic crossing a reset
        if ($op eq 'R') { drop($id, 0) }
        elsif ($s->{tx_eof}) { drop($id, 1) }
        elsif ($op eq 'F') { $s->{tx_eof} = 1; written($id, $s) }
        else {
            if (length($s->{out}) + $len > 1048576) { drop($id, 1); next }
            $s->{out} .= $bytes;
            $write->add($s->{sock});
        }
    }
}
PERL
