// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn;

/** One-way, fixed-width numeric state frame. */
oneway interface IVpnStateListener {
    void onSnapshot(in long[] fields);
}
