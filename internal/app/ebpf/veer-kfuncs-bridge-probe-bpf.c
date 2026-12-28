// SPDX-License-Identifier: GPL-2.0-only
#include "../../../plugins/include/veer_plugin_helpers.h"
#include "../../../plugins/include/veer_kfuncs.h"
/* ifindex 0 names no device: a module with the kfunc answers -ENODEV. */
SEC("tc") int veer_kfuncs_probe(struct __sk_buff *skb) {
 struct veer_bridge_path_v1 path = {};
 return veer_bridge_path_v1(skb, &path) == -19;
}
char SEC("license") LICENSE[] = "GPL";
