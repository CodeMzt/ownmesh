// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app

import android.app.Application

class OwnMeshApplication : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
    }
}
