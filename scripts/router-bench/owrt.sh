#!/bin/sh
# OpenWrt (official x86-64 rootfs) as the router in the current network
# namespace: procd as PID 1 of a new PID namespace, chrooted into a fresh copy
# of the rootfs, with the namespace's /sys and a minimal /dev. The dataplane
# is this kernel's (nftables/fw4, conntrack, flowtable, pppoe), the control
# plane OpenWrt's own (procd, netifd, fw4, pppd 2.5, dnsmasq, odhcpd, uhttpd+LuCI, ...).
#
# usage: owrt.sh start <rootfs.tar.gz> <root dir> <uci-setup script>
#        owrt.sh stop <root dir>
#        owrt.sh pids <root dir>      (every process of the OpenWrt PID namespace)
#        owrt.sh exec <root dir> cmd... (run inside the chroot)
set -eu
cmd=$1; shift
case $cmd in
start)
	tgz=$1 root=$2 setup=$3
	rm -rf "$root"; mkdir -p "$root"
	# a mount point of its own: ujail (procd's jail for dnsmasq etc.) makes
	# "/" private, which fails on a plain directory
	mount --bind "$root" "$root"
	mount --make-private "$root"
	tar xzf "$tgz" -C "$root"
	# /dev: what procd would create itself outside a container
	mount -t tmpfs -o mode=0755,size=1M owrtdev "$root/dev"
	for n in null zero full random urandom tty console ppp net/tun; do
		[ -e "/dev/$n" ] || continue
		mkdir -p "$root/dev/$(dirname "$n")"
		touch "$root/dev/$n"; mount --bind "/dev/$n" "$root/dev/$n"
	done
	mkdir -p "$root/dev/pts" "$root/dev/shm"
	mount -t devpts -o newinstance,ptmxmode=0666 devpts "$root/dev/pts"
	ln -sf pts/ptmx "$root/dev/ptmx"
	mount --rbind /sys "$root/sys"
	mount -t tmpfs -o mode=1777 owrttmp "$root/tmp"
	# configuration before first boot (uci-defaults still run at boot)
	sh "$setup" "$root"
	# procd as PID 1; container=1 makes it skip its own /proc,/sys,/dev mounts.
	# Its own UTS namespace, and /proc/sys read-only but for /proc/sys/net
	# (LXC's proc:mixed): OpenWrt's boot writes the host name and global
	# sysctls (kernel.panic, kernel.core_pattern, fs.suid_dumpable,
	# vm.min_free_kbytes), which would otherwise change the host's.
	unshare --pid --uts --fork --mount-proc="$root/proc" sh -c '
		r=$1
		mount --bind "$r/proc/sys/net" "$r/proc/sys/net"
		mount --rbind "$r/proc/sys" "$r/proc/sys"
		mount -o remount,bind,ro "$r/proc/sys"
		exec env -i container=lxc PATH=/usr/sbin:/usr/bin:/sbin:/bin chroot "$r" /sbin/init' sh "$root" \
		>"$root.console" 2>&1 &
	echo $! >"$root.unshare.pid"
	;;
pids)
	root=$1
	init=$(pgrep -P "$(cat "$root.unshare.pid")" -x init 2>/dev/null || pgrep -P "$(cat "$root.unshare.pid")" | head -1)
	[ -n "$init" ] || exit 0
	ns=$(readlink /proc/$init/ns/pid)
	for p in /proc/[0-9]*; do
		[ "$(readlink "$p/ns/pid" 2>/dev/null)" = "$ns" ] && echo "${p#/proc/}"
	done
	;;
exec)
	root=$1; shift
	init=$(pgrep -P "$(cat "$root.unshare.pid")" | head -1)
	nsenter -t "$init" -p -m -r -w env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin "$@"
	;;
stop)
	root=$1
	if [ -f "$root.unshare.pid" ]; then
		u=$(cat "$root.unshare.pid")
		init=$(pgrep -P "$u" | head -1 || true)
		[ -z "$init" ] || kill -KILL "$init" 2>/dev/null || true   # PID 1 of the ns: all its processes die with it
		sleep 0.5; kill "$u" 2>/dev/null || true
	fi
	for m in $(awk -v r="$root" '$2 ~ "^"r {print $2}' /proc/mounts | sort -r); do umount -l "$m" 2>/dev/null || true; done
	rm -rf "$root" "$root.unshare.pid"
	;;
esac
