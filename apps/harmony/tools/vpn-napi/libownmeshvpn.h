// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef OWNMESH_VPN_H
#define OWNMESH_VPN_H

#ifdef __cplusplus
extern "C" {
#endif

/* Returns 0 on success, non-zero on failure. Caller retains ownership of tun_fd. */
int ownmesh_vpn_start(const char* config, int tun_fd, const char* work_dir,
                      const char* iface, const char* tun_name, int net_id);
/* 1 if the overlay is Running with a local IPv4 address, 0 otherwise or busy. */
int ownmesh_vpn_ready(void);
void ownmesh_vpn_stop(void);

#ifdef __cplusplus
}
#endif

#endif
