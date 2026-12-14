// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject

/** Loads frozen contract vectors copied from contracts/ into test resources (provenance: README). */
object TestSupport {
    fun text(name: String): String =
        TestSupport::class.java.classLoader!!.getResourceAsStream("vectors/$name")!!.use {
            it.readBytes().toString(Charsets.UTF_8)
        }

    fun json(name: String): JsonObject = Json.parseToJsonElement(text(name)) as JsonObject
}
