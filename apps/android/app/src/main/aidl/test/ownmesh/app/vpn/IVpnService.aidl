// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn;

import test.ownmesh.app.vpn.IVpnStateListener;

/**
 * Bound interface to OwnMeshVpnService in the :vpn process (docs/design/09 §4.3).
 * Cross-process payloads carry only state snapshots, profile revisions/phases and error
 * codes — never raw proxy credentials, tokens or SSH keys.
 */
interface IVpnService {
    String getSnapshot();
    void connect(boolean userInitiated);
    void disconnect();
    void refreshProfile();
    void registerListener(IVpnStateListener listener);
    void unregisterListener(IVpnStateListener listener);
    /**
     * Protected physical-network subscription fetch executed in :vpn (VpnService.protect).
     * Returns a JSON result: {status:"ok|not_modified|unavailable|consumed|rejected|rate_limited|failed",
     * body?, etag?, code?, retry_after?, error_key?}. The token in url is never logged.
     */
    String fetchSubscription(String url, String bootstrapHeader, String etag);
}
