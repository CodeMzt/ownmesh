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
import kotlinx.serialization.json.jsonPrimitive
import test.ownmesh.app.domain.ProfilePhase
import test.ownmesh.app.domain.ValidatedProfile

/** One in-memory plan for both Builder and libbox. Never log or store the native JSON. */
internal class KernelProfile(val json: String, val routes: List<String>, val useExit: Boolean) {
    val allowPhysicalIpv6: Boolean get() = !useExit && routes.none { ':' in it }
}

/** Called only after validation against the encrypted record. No wire value is a filesystem path. */
internal fun kernelProfile(
    raw: String,
    instance: String,
    device: String,
    privateRoot: File,
    validated: ValidatedProfile,
    useExit: Boolean = false,
    physicalDns: Boolean = false,
): KernelProfile {
    require(instance.isNotBlank() && device.isNotBlank())
    require(!useExit || validated.phase == ProfilePhase.FINAL && validated.egressAvailable)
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
    val config = root.toMutableMap()
    config.remove("profile")
    config["endpoints"] = JsonArray(listOf(local))
    if (validated.phase == ProfilePhase.JOIN) return KernelProfile(JsonObject(config).toString(), emptyList(), false)

    // libbox only attaches AndroidPlatform's protect(fd) to upstream sockets in this mode.
    val route = root.getValue("route").jsonObject.toMutableMap()
    route["auto_detect_interface"] = JsonPrimitive(true)
    var routes = validated.routes
    if (!useExit) {
        // MobileProfileWire checked the exact rule order, address ranges and direct outbound.
        // Even a wire profile without an exit contains /0 routes. Never install those by default.
        val rules = route.getValue("rules").jsonArray
        val mesh = rules[1].jsonObject
        val dualStack = validated.tunAddresses.any { ':' in it }
        val cidrs = JsonArray(mesh.getValue("ip_cidr").jsonArray.filter { dualStack || ':' !in it.jsonPrimitive.content })
        routes = cidrs.map { it.jsonPrimitive.content }
        val tun = root.getValue("inbounds").jsonArray.single().jsonObject
        config["inbounds"] = JsonArray(listOf(JsonObject(tun + ("route_address" to cidrs))))
        config["outbounds"] = JsonArray(listOf(root.getValue("outbounds").jsonArray.first()))
        route["rules"] = JsonArray(rules.toMutableList().apply { this[1] = JsonObject(mesh + ("ip_cidr" to cidrs)) })
        route["final"] = JsonPrimitive("direct")
        route["default_domain_resolver"] = JsonPrimitive("bootstrap-dns")

        // Keep the verified overlay-hosts names and rules. Other queries follow the physical
        // network, or the verified bootstrap resolver if the OS has no usable underlay.
        val dns = root.getValue("dns").jsonObject
        val servers = dns.getValue("servers").jsonArray
        val resolver = if (physicalDns) JsonObject(mapOf(
            "type" to JsonPrimitive("local"), "tag" to JsonPrimitive("bootstrap-dns"),
        )) else servers.first()
        config["dns"] = JsonObject(dns + mapOf(
            "final" to JsonPrimitive("bootstrap-dns"),
            "servers" to JsonArray(listOf(resolver, servers[1])),
        ))
    }
    config["route"] = JsonObject(route)
    return KernelProfile(JsonObject(config).toString(), routes, useExit)
}
