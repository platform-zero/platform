#!/bin/sh
# udhcpc hook. Report the offer only, never run system DHCP/resolver hooks.
case "$1" in
    bound|renew) printf '%s %s %s %s %s\n' "${ip:?}" "${subnet:?}" "${router:?}" "${serverid:?}" "${lease:?}" ;;
esac
