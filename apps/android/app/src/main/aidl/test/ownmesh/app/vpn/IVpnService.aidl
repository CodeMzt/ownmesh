// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn;

import test.ownmesh.app.vpn.IVpnStateListener;

/** Same-UID service. Fixed numeric status frames only. No caller-provided paths or URLs. */
interface IVpnService {
    long[] getSnapshot();
    boolean connect(boolean userInitiated, long revision);
    void disconnect();
    void registerListener(IVpnStateListener listener);
    void unregisterListener(IVpnStateListener listener);
    int requestProfile(int purpose, long revision, long requestId);
    boolean finishProfile(long revision, long requestId);
    boolean setExit(boolean enabled, long revision);
}
