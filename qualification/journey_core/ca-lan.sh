#!/bin/bash
# Explicit diagnostic boot only. The client gets loopback plus a point-to-point
# media peer, never a route onto a product network or the physical LAN.
set -euo pipefail
if [[ ${1:-} == rtc && ! -f ${CREDENTIALS_DIRECTORY:-}/p0-ca-disposable ]]; then exit 0; fi
ns=p0-ca
if [[ ${1:-} == returning-rtc ]]; then
    [[ ! -e /run/p0-ca-first-boot && ! -e ${CREDENTIALS_DIRECTORY:?}/p0-ca-disposable ]]
    [[ $(<"$CREDENTIALS_DIRECTORY/p0-ca-journey") =~ ^manual-call(-phone)?$ ]]
    cmp "$CREDENTIALS_DIRECTORY/p0-commission-v1" /var/lib/p0/commission.policy
    [[ -s $CREDENTIALS_DIRECTORY/p0-rtc-lan-v1 && ! -e /run/p0-rtc-media/policy ]]
    ns=p0-ca-rtc
else
    [[ $(<"${CREDENTIALS_DIRECTORY:?}/p0-ca-disposable") == fresh-v1 ]]
    [[ -f /run/p0-ca-first-boot ]]
    cmp /run/p0-ca-first-boot /var/lib/p0/site-id
fi
for dev in /sys/class/net/*; do [[ ! -e $dev/device ]]; done
ip netns add "$ns"
ip -n "$ns" link set lo up
if [[ ${1:-} == chore ]]; then
    # Same carrier as the small direct reader. With only loopback Chromium
    # reports offline and the native app queues a local write without a POST.
    # A dummy has no peer, no gateway and no path out of the namespace.
    ip -n p0-ca link add dev private0 type dummy
    ip -n p0-ca addr add 192.0.2.1/32 dev private0
    ip -n p0-ca link set private0 up
    [[ -z $(ip -n p0-ca -4 route show table all default) ]]
    [[ -z $(ip -n p0-ca -6 route show table all default) ]]
fi
if [[ ( ${1:-} == rtc || ${1:-} == returning-rtc ) && -s $CREDENTIALS_DIRECTORY/p0-rtc-lan-v1 ]]; then
    [[ $(<"$CREDENTIALS_DIRECTORY/p0-rtc-lan-v1") == 'v1 02:00:00:52:54:02 172.31.251.2/30' ]]
    ip link add ca-sfu address 02:00:00:52:54:02 type veth peer name rtcpeer netns "$ns"
    ip -n "$ns" addr add 172.31.251.1/30 dev rtcpeer
    ip netns exec "$ns" nft -f - <<'RULES'
table inet ca {
    # Emulator DNS is loopback-only. Keep the nonroot OCI listener above
    # the privileged port range without changing the host or granting caps.
    chain local_dns {
        type nat hook output priority dstnat; policy accept;
        oifname lo ip daddr 127.0.0.1 udp dport 53 redirect to :1053
        oifname lo ip daddr 127.0.0.1 tcp dport 53 redirect to :1053
    }
    chain output {
        type filter hook output priority 0; policy drop;
        oifname lo accept
        oifname rtcpeer ip daddr 172.31.251.2 udp dport 7882 accept
    }
    chain input {
        type filter hook input priority 0; policy drop;
        iifname lo accept
        iifname rtcpeer ip saddr 172.31.251.2 udp sport 7882 accept
    }
}
RULES
    ip -n "$ns" link set rtcpeer up
    if [[ $ns == p0-ca-rtc ]]; then exit 0; fi
fi
# The listeners are created in the client namespace. Only the fixed proxies
# enter the Services namespace; neither endpoint terminates TLS.
for port in 443 2993; do
    systemd-run --quiet --unit="p0-ca-loop-$port" -p NetworkNamespacePath=/run/netns/p0-ca \
        /usr/bin/systemd-socket-activate -l "127.0.0.1:$port" \
        /usr/bin/nsenter --net=/proc/1/ns/net /usr/lib/systemd/systemd-socket-proxyd "127.0.0.1:$port"
done
