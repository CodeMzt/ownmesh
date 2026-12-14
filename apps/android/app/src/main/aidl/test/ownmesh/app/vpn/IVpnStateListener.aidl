// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn;

/** One-way state callback from the :vpn process to the UI process (JSON VpnSnapshot). */
oneway interface IVpnStateListener {
    void onSnapshot(String snapshotJson);
}
