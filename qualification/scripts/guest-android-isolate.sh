#!/bin/bash
# Internal bootstrap under fresh user/net/mount/PID namespaces; fail closed.
set -euo pipefail
umask 077
[[ $$ == 1 && $EUID == 0 && $# == 6 ]]
read -r inside outside count </proc/self/uid_map
[[ $inside == 0 && $outside != 0 && $count == 1 ]]
run=$1 api=$2 sdk=$3 apks=$4 cases=$5 scripts=$6
ip link set lo up
root=$run/root
mount -t tmpfs -o mode=0755,size=16m,nosuid,nodev tmpfs "$root"
mkdir -p "$root"/{usr,etc,dev,proc,sys,tmp,work,sdk,apks,suite/{scripts,cases},old}
chmod 1777 "$root/tmp"
ln -s usr/bin "$root/bin"
ln -s usr/lib "$root/lib"
ln -s usr/lib64 "$root/lib64"
ro() {
  local source=$1 dest=$root$2
  if [[ -d $source ]]; then mkdir -p "$dest"; else touch "$dest"; fi
  mount --bind "$source" "$dest"
  mount -o remount,bind,ro,nosuid,nodev "$dest"
}
# No host /home, /mnt, /run, /tmp, /sys, or broad /etc; nonrecursive binds.
ro /usr /usr
java=$(realpath -e -- "$(command -v java)")
[[ $java == /usr/*/bin/java ]]
java_home=${java%/bin/java}
java_security=$(readlink "$java_home/conf/security/java.security" || true)
java_config=
if [[ $java_security =~ ^(/etc/java-[a-zA-Z0-9.-]+)/security/java\.security$ ]]; then
  java_config=${BASH_REMATCH[1]}
fi
for source in "$java_config" /etc/fonts /etc/ssl/certs; do
  if [[ -d $source ]]; then ro "$source" "$source"; fi
done
ro "$sdk" /sdk
ro "$apks" /apks
for file in manifest.json android-apps.json official-clients.json; do ro "$cases/$file" "/suite/cases/$file"; done
for file in qualified-runner.py guest-android.py; do ro "$scripts/$file" "/suite/scripts/$file"; done
for dev in null zero random urandom kvm; do
  touch "$root/dev/$dev"
  mount --bind "/dev/$dev" "$root/dev/$dev"
done
ln -s /proc/self/fd "$root/dev/fd"
mkdir "$root/dev/shm"
mount -t tmpfs -o mode=1777,nosuid,nodev,size=256m tmpfs "$root/dev/shm"
mount -t proc -o nosuid,nodev,noexec proc "$root/proc"
mount --bind "$run" "$root/work"
cd "$root"
pivot_root . old
cd /
umount -l /old
rmdir /old
# A single file cannot consume the disk reserve. Emulator userdata is 6 GiB;
# only one emulator and one APK readback are live at a time.
ulimit -f 12582912
ulimit -c 0
export JAVA_HOME="$java_home" PATH="$java_home/bin:/usr/bin:/usr/sbin:/bin"
exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs \
  /usr/bin/python3 -B /suite/scripts/guest-android.py "$api"
