// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

import java.io.File
import java.security.MessageDigest
import java.util.Base64
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject

/** Called only after validation against the encrypted record. No wire value is a filesystem path. */
internal fun kernelProfile(raw: String, instance: String, device: String, privateRoot: File): String {
    require(instance.isNotBlank() && device.isNotBlank())
    val root = Json.parseToJsonElement(raw).jsonObject
    val endpoint = root.getValue("endpoints").jsonArray.single().jsonObject
    require(root.getValue("profile").jsonObject["device_id"] == JsonPrimitive(device))
    require(endpoint["state_directory"] == JsonPrimitive("mesh/" + device))
    val binding = JsonArray(listOf(JsonPrimitive(instance), JsonPrimitive(device))).toString()
    val digest = MessageDigest.getInstance("SHA-256").digest(binding.toByteArray())
    val name = Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
    val base = File(privateRoot.canonicalFile, "mesh")
    val dir = File(base, name)
    check(dir.canonicalFile == dir && (dir.mkdirs() || dir.isDirectory))
    val local = JsonObject(endpoint + ("state_directory" to JsonPrimitive(dir.path)))
    return JsonObject(root - "profile" + ("endpoints" to JsonArray(listOf(local)))).toString()
}
