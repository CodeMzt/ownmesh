// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app

import android.app.Application

class OwnMeshApplication : Application() {
    // Only the UI process uses the remote JNI stack, DataStore and view models.
    val container by lazy { AppContainer(this) }
}
