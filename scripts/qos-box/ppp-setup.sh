#!/bin/sh
# What a PPPoE run needs on a test machine (Debian 12, root), once per
# machine and again after a reboot; idempotent:
#
#   - the PPP modules, loaded; where the kernel has none (Debian's cloud
#     kernel has CONFIG_PPP unset) they are built from the sources of the
#     same stable release into /root/pppmod-<release>;
#   - accel-ppp, a kernel-mode PPPoE access concentrator, built into
#     /opt/accel-ppp. PPP_ACCEL_REV pins its commit.
#
# It installs the packages the builds need (build-essential, the kernel's
# headers, cmake, libpcre2-dev, libssl-dev, git, curl) and downloads the
# kernel's files from git.kernel.org and accel-ppp from GitHub.
#
# usage: ppp-setup.sh
set -eu
KV=$(uname -r)
PM=/root/pppmod-$KV
REV=${PPP_ACCEL_REV:-70542878}
export DEBIAN_FRONTEND=noninteractive

if ! modprobe -a ppp_generic pppoe 2>/dev/null; then
	if [ ! -f "$PM/pppoe.ko" ]; then
		apt-get install -y -q build-essential curl "linux-headers-$KV" >/dev/null
		mkdir -p "$PM"
		git=https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain
		# 6.12.57+deb12-cloud-amd64 names its stable release; 6.1.0-28-cloud-amd64
		# names an ABI, and the release stands in the version (Debian 6.1.119-1).
		case $KV in
		*+*) tag=v${KV%%+*} ;;
		*) tag=v$(uname -v | sed -n 's/.*Debian \([0-9.]*\)-.*/\1/p') ;;
		esac
		for f in ppp/ppp_generic.c ppp/ppp_async.c ppp/ppp_synctty.c ppp/pppox.c ppp/pppoe.c slip/slhc.c; do
			curl -fsS -m 60 -o "$PM/$(basename "$f")" "$git/drivers/net/$f?h=$tag"
		done
		cat >"$PM/Kbuild" <<'K'
ccflags-y += -DCONFIG_PPPOE_HASH_BITS=4
obj-m += slhc.o ppp_generic.o ppp_async.o ppp_synctty.o pppox.o pppoe.o
K
		make -s -C "/lib/modules/$KV/build" M="$PM" CONFIG_PPP=m CONFIG_PPPOE=m CONFIG_PPP_ASYNC=m \
			CONFIG_PPP_SYNC_TTY=m CONFIG_SLHC=m modules
	fi
	for m in slhc ppp_generic ppp_async ppp_synctty pppox pppoe; do
		[ -d "/sys/module/$m" ] || insmod "$PM/$m.ko"
	done
fi
echo "PPP modules loaded"

if [ ! -x /opt/accel-ppp/sbin/accel-pppd ]; then
	apt-get install -y -q build-essential cmake libpcre2-dev libssl-dev git >/dev/null
	B=$(mktemp -d /var/tmp/accel-ppp.XXXXXX)
	trap 'rm -rf "$B"' EXIT
	git clone -q https://github.com/accel-ppp/accel-ppp.git "$B/src"
	git -C "$B/src" checkout -q "$REV"
	mkdir "$B/build"
	cd "$B/build"
	cmake -DCMAKE_INSTALL_PREFIX=/opt/accel-ppp -DCMAKE_BUILD_TYPE=Release -DBUILD_IPOE_DRIVER=FALSE -DBUILD_VLAN_MON_DRIVER=FALSE \
		-DRADIUS=FALSE -DNETSNMP=FALSE -DLUA=FALSE -DSHAPER=FALSE -DLOG_PGSQL=FALSE "$B/src" >"$B/cmake.log" 2>&1 ||
		{ tail -30 "$B/cmake.log"; exit 1; }
	make -j"$(nproc)" >"$B/make.log" 2>&1 || { tail -40 "$B/make.log"; exit 1; }
	make install >/dev/null
	cd /
fi
/opt/accel-ppp/sbin/accel-pppd -V 2>&1 | head -1
