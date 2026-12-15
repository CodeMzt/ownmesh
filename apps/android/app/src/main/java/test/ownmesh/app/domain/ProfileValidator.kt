// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import java.util.Base64
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Phase-specific validator for rendered sing-box subscription profiles
 * (docs/design/09 §2.3, §5.1; docs/design/03 §3.2-§3.5).
 *
 * During onboarding and again in :vpn the stored binding requires MobileProfileWire's exact
 * control-plane shape. Unbound parser callers (e.g. local model tests) cannot start the VPN.
 * Full builds also run libbox.checkConfig on the exact kernel JSON before creating a TUN.
 */
enum class ProfilePhase(val wire: String) {
    JOIN("join"), FINAL("final");

    companion object {
        fun fromWire(value: String?): ProfilePhase? = entries.firstOrNull { it.wire == value }
    }
}

data class TunSpec(
    val addresses: List<String>,
    val routes: List<String>,
    val mtu: Int?,
    val autoRoute: Boolean,
)

data class MeshEndpointSpec(
    val type: String,
    val controlUrl: String?,
    val authKeyPresent: Boolean,
    val stateDirectory: String?,
    val addressPresent: Boolean,
    val domainResolverPresent: Boolean,
)

data class OutboundSpec(val tag: String, val type: String, val members: List<String>)

data class ParsedProfile(
    val schemaVersion: Int,
    val kind: String?,
    val deviceId: String?,
    val phase: ProfilePhase?,
    val egressAvailable: Boolean?,
    val ipv4Cidrs: List<String>,
    val ipv6Cidrs: List<String>,
    val dns4: List<String>,
    val dns6: List<String>,
    val envelopeMtu: Int?,
    val refreshIntervalSeconds: Long?,
    val tun: TunSpec?,
    val meshEndpoints: List<MeshEndpointSpec>,
    val outbounds: List<OutboundSpec>,
    val routes: List<String>,
    val routeFinal: String?,
    val routeRuleOutbounds: List<String>,
    val hasEgressUpdatePolicy: Boolean,
    val hasDnsSection: Boolean,
    val tlsInsecure: Boolean,
    val invalidHy2Tls: Boolean,
    val rawJson: String,
    val body: JsonObject,
)

data class ProfileContext(
    val deviceKind: DeviceKind,
    val expectedPhase: ProfilePhase,
    val headscaleUrl: String?,
    val origin: String,
    val portalOrigin: String,
    val internalOrigin: String,
    val adoptedAddresses: List<String> = emptyList(),
    val expectedStateDirectory: String? = null,
    val binding: MobileBinding? = null,
)

data class ValidatedProfile(
    val phase: ProfilePhase,
    val egressAvailable: Boolean,
    /** True when the final profile is accepted overlay-only with egress_available=false. */
    val overlayOnly: Boolean,
    val tunAddresses: List<String>,
    val routes: List<String>,
    val dnsServers: List<String>,
    val mtu: Int,
    val stateDirectory: String?,
)

sealed interface ProfileValidation {
    data class Valid(val profile: ValidatedProfile) : ProfileValidation
    data class Invalid(val code: String) : ProfileValidation
}

object ProfileParser {
    const val MAX_PROFILE_BYTES = 8 * 1024 * 1024
    private val EGRESS_TAG = Regex("^egress($|[-_])")

    fun isEgressTag(tag: String): Boolean = EGRESS_TAG.containsMatchIn(tag)

    // Pin evidence belongs to this exact HY2 outbound, never a sibling or a global field.
    private fun validHy2Tls(outbound: JsonObject): Boolean {
        val tls = outbound["tls"] as? JsonObject ?: return false
        val server = outbound.text("server") ?: return false
        if (server.isBlank() || tls.text("server_name") != server || tls.bool("enabled") != true) return false
        if (tls.keys != setOf("enabled", "server_name", "certificate_public_key_sha256")) return false
        val pins = tls["certificate_public_key_sha256"] as? JsonArray ?: return false
        if (pins.size !in 1..2 || pins.distinct().size != pins.size) return false
        return pins.all { entry ->
            val pin = (entry as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return@all false
            if (pin.length != 44) return@all false
            val bytes = runCatching { Base64.getDecoder().decode(pin) }.getOrNull() ?: return@all false
            bytes.size == 32 && Base64.getEncoder().encodeToString(bytes) == pin
        }
    }

    fun parse(jsonText: String): ParsedProfile? {
        val root = try {
            StrictJson.parse(jsonText, MAX_PROFILE_BYTES) as? JsonObject ?: return null
        } catch (e: StrictJsonException) {
            return null
        }
        val env = root["profile"] as? JsonObject ?: root
        val schemaVersion = env.int("schema_version")?.toInt()
            ?: env.int("profile_version")?.toInt() ?: return null
        val phase = ProfilePhase.fromWire(env.text("phase"))
        val egressAvailable = env.bool("egress_available")
        val vpn = env["vpn"] as? JsonObject
        val ipv4 = vpn?.stringList("ipv4_cidr") ?: emptyList()
        val ipv6 = vpn?.stringList("ipv6_cidr") ?: emptyList()
        val dns4 = vpn?.stringList("dns4") ?: emptyList()
        val dns6 = vpn?.stringList("dns6") ?: emptyList()
        val envMtu = vpn?.int("mtu")?.toInt()

        // TUN inbound and explicit routes.
        var tunAddresses = ArrayList<String>()
        var tunRoutes = ArrayList<String>()
        var tunMtu: Int? = null
        var autoRoute = false
        var tunFound = false
        val inbounds = root["inbounds"] as? JsonArray
        if (inbounds != null) {
            for (entry in inbounds) {
                val inbound = entry as? JsonObject ?: continue
                if (inbound.text("type") != "tun") continue
                if (!tunFound) {
                    tunFound = true
                    inbound.stringList("address")?.let { tunAddresses.addAll(it) }
                    inbound.text("inet4_address")?.let { tunAddresses.add(it) }
                    inbound.text("inet6_address")?.let { tunAddresses.add(it) }
                    inbound.stringList("route_address")?.let { tunRoutes.addAll(it) }
                    inbound.stringList("inet4_route_address")?.let { tunRoutes.addAll(it) }
                    inbound.stringList("inet6_route_address")?.let { tunRoutes.addAll(it) }
                    tunMtu = inbound.int("mtu")?.toInt()
                    autoRoute = inbound.bool("auto_route") ?: false
                }
            }
        }
        val tun = if (tunFound) TunSpec(tunAddresses, tunRoutes, tunMtu, autoRoute) else null

        // Mesh endpoints (sing-box `endpoints` array, or a tailscale outbound for tolerance).
        val endpoints = ArrayList<MeshEndpointSpec>()
        val outbounds = ArrayList<OutboundSpec>()
        var invalidHy2Tls = false
        fun readEndpoint(obj: JsonObject, type: String, tag: String) {
            val control = obj.text("control_url")
                ?: (obj["settings"] as? JsonObject)?.text("control_url")
            val stateDir = obj.text("state_directory")
                ?: (obj["settings"] as? JsonObject)?.text("state_directory")
            val authKey = obj.text("auth_key")
                ?: (obj["settings"] as? JsonObject)?.text("auth_key")
            val resolver = obj.text("domain_resolver")
                ?: (obj["dns"] as? JsonObject)?.text("resolver")
            val hasAddress = obj.containsKey("address") || obj.containsKey("addresses")
            endpoints.add(
                MeshEndpointSpec(
                    type = type,
                    controlUrl = control,
                    authKeyPresent = !authKey.isNullOrEmpty(),
                    stateDirectory = stateDir,
                    addressPresent = hasAddress,
                    domainResolverPresent = !resolver.isNullOrEmpty(),
                ),
            )
            if (tag.isNotEmpty()) outbounds.add(OutboundSpec(tag, type, emptyList()))
        }
        (root["endpoints"] as? JsonArray)?.forEach { e ->
            val o = e as? JsonObject ?: return@forEach
            val type = o.text("type") ?: return@forEach
            if (type == "tailscale") readEndpoint(o, type, o.text("tag") ?: "")
        }
        (root["outbounds"] as? JsonArray)?.forEach { e ->
            val o = e as? JsonObject ?: return@forEach
            val type = o.text("type") ?: return@forEach
            val tag = o.text("tag") ?: ""
            if (type == "tailscale") {
                readEndpoint(o, type, tag)
            } else {
                if (type == "hysteria2" && !validHy2Tls(o)) invalidHy2Tls = true
                outbounds.add(OutboundSpec(tag, type, o.stringList("outbounds") ?: emptyList()))
            }
        }

        // Route section.
        val routeObj = root["route"] as? JsonObject
        val routeFinal = routeObj?.text("final")
        val ruleOutbounds = ArrayList<String>()
        (routeObj?.get("rules") as? JsonArray)?.forEach { r ->
            val o = r as? JsonObject ?: return@forEach
            o.text("outbound")?.let { ruleOutbounds.add(it) }
        }
        val allRoutes = ArrayList<String>()
        allRoutes.addAll(tunRoutes)
        routeObj?.stringList("route_address")?.let { allRoutes.addAll(it) }
        root.stringList("route_address")?.let { allRoutes.addAll(it) }

        var egressUpdatePolicy = root.containsKey("egress_update_policy") || root.containsKey("egress_update") ||
            env.containsKey("egress_update_policy") || env.containsKey("egress_update")
        var tlsInsecure = false
        fun scan(element: JsonElement) {
            when (element) {
                is JsonObject -> for ((k, v) in element) {
                    if (k == "egress_update_policy" || k == "egress_update") egressUpdatePolicy = true
                    if ((k == "insecure" || k == "disable_sni") && v != JsonPrimitive(false)) tlsInsecure = true
                    scan(v)
                }
                is JsonArray -> element.forEach { scan(it) }
                else -> Unit
            }
        }
        scan(root)

        val hasDns = (root["dns"] as? JsonObject)?.isNotEmpty() == true || env.containsKey("dns_rules")
        return ParsedProfile(
            schemaVersion = schemaVersion,
            kind = env.text("kind"),
            deviceId = env.text("device_id"),
            phase = phase,
            egressAvailable = egressAvailable,
            ipv4Cidrs = ipv4,
            ipv6Cidrs = ipv6,
            dns4 = dns4,
            dns6 = dns6,
            envelopeMtu = envMtu,
            refreshIntervalSeconds = env.int("refresh_interval_seconds"),
            tun = tun,
            meshEndpoints = endpoints,
            outbounds = outbounds,
            routes = allRoutes,
            routeFinal = routeFinal,
            routeRuleOutbounds = ruleOutbounds,
            hasEgressUpdatePolicy = egressUpdatePolicy,
            hasDnsSection = hasDns,
            tlsInsecure = tlsInsecure,
            invalidHy2Tls = invalidHy2Tls,
            rawJson = jsonText,
            body = root,
        )
    }

    private fun JsonObject.text(key: String): String? = (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content
    private fun JsonObject.int(key: String): Long? = (this[key] as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toLongOrNull()
    private fun JsonObject.bool(key: String): Boolean? = when ((this[key] as? JsonPrimitive)?.takeIf { !it.isString }?.content) {
        "true" -> true
        "false" -> false
        else -> null
    }

    private fun JsonObject.stringList(key: String): List<String>? {
        return when (val v = this[key]) {
            is JsonArray -> v.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
            is JsonPrimitive -> if (v.isString) listOf(v.content) else null
            else -> null
        }
    }
}

object ProfileValidator {
    const val MIN_MTU = 1280
    const val MAX_MTU = 1500
    const val MIN_REFRESH_SECONDS = 900L
    const val MAX_REFRESH_SECONDS = 86_400L
    const val DEFAULT_MTU = 1280

    fun validate(jsonText: String, ctx: ProfileContext): ProfileValidation {
        val p = ProfileParser.parse(jsonText) ?: return invalid("profile_malformed")
        val validated = validate(p, ctx)
        if (validated is ProfileValidation.Valid && ctx.binding != null && ctx.deviceKind.isOverlay &&
            !MobileProfileWire.matches(p, ctx)
        ) return invalid("mobile_profile_mismatch")
        return validated
    }

    fun validate(p: ParsedProfile, ctx: ProfileContext): ProfileValidation {
        if (p.schemaVersion != 1) return invalid("unsupported_profile_version")
        val phase = p.phase ?: return invalid("profile_phase_missing")
        if (ctx.deviceKind == DeviceKind.PROXY_ONLY && phase != ProfilePhase.FINAL) return invalid("proxy_only_requires_final")
        if (phase != ctx.expectedPhase) return invalid("profile_phase_mismatch")
        if (p.tlsInsecure) return invalid("tls_insecure_forbidden")
        val egress = p.egressAvailable ?: return invalid("egress_flag_missing")
        if (p.refreshIntervalSeconds != null && p.refreshIntervalSeconds !in MIN_REFRESH_SECONDS..MAX_REFRESH_SECONDS) {
            return invalid("refresh_interval_invalid")
        }
        val envAddresses = (p.ipv4Cidrs + p.ipv6Cidrs).map { Ip.parseCidr(it) ?: return invalid("address_malformed") }
        val envMtu = p.envelopeMtu
        if (envMtu != null && envMtu !in MIN_MTU..MAX_MTU) return invalid("mtu_out_of_range")

        val egressOutbounds = p.outbounds.filter {
            ProfileParser.isEgressTag(it.tag) && it.type !in NON_PROXY_TYPES && it.type !in SELECTOR_TYPES
        }
        val egressSelectors = p.outbounds.filter { it.type in SELECTOR_TYPES && it.members.any { m -> ProfileParser.isEgressTag(m) } }
        val egressRefs = p.routeRuleOutbounds.filter { ProfileParser.isEgressTag(it) } +
            listOfNotNull(p.routeFinal?.takeIf { ProfileParser.isEgressTag(it) })
        val egressPresent = p.outbounds.any {
            it.type !in NON_PROXY_TYPES || ProfileParser.isEgressTag(it.tag)
        } || egressRefs.isNotEmpty() || p.hasEgressUpdatePolicy
        if (!egress && egressPresent) return invalid("egress_present_when_unavailable")
        if (p.invalidHy2Tls) return invalid("final_tls_pin_missing")

        if (ctx.deviceKind == DeviceKind.PROXY_ONLY) {
            if (phase != ProfilePhase.FINAL) return invalid("proxy_only_requires_final")
            if (p.meshEndpoints.isNotEmpty()) return invalid("proxy_only_overlay_forbidden")
            if (!egress) {
                if (egressPresent) return invalid("egress_present_when_unavailable")
            } else if (egressOutbounds.isEmpty()) {
                return invalid("egress_missing_when_available")
            }
            val dns = p.dns4 + p.dns6
            return ProfileValidation.Valid(
                ValidatedProfile(
                    phase = phase,
                    egressAvailable = egress,
                    overlayOnly = !egress,
                    tunAddresses = emptyList(),
                    routes = emptyList(),
                    dnsServers = dns,
                    mtu = envMtu ?: p.tun?.mtu ?: DEFAULT_MTU,
                    stateDirectory = null,
                ),
            )
        }

        // ---- Overlay device (client / target / infrastructure) ----
        val tun = p.tun ?: return invalid("tun_missing")
        val tunAddresses = tun.addresses.map { Ip.parseCidr(it) ?: return invalid("address_malformed") }
        if (envAddresses.map { it.bytes.toList() }.toSet() != tunAddresses.map { it.bytes.toList() }.toSet()) {
            return invalid("tun_envelope_mismatch")
        }
        if (tun.mtu != null && tun.mtu !in MIN_MTU..MAX_MTU) return invalid("mtu_out_of_range")
        if (envMtu != null && tun.mtu != null && envMtu != tun.mtu) return invalid("tun_envelope_mismatch")
        val mtu = envMtu ?: tun.mtu ?: DEFAULT_MTU

        if (p.meshEndpoints.size != 1) return invalid("mesh_endpoint_count_invalid")
        val mesh = p.meshEndpoints.single()
        if (mesh.type != "tailscale") return invalid("mesh_endpoint_type_invalid")
        val expectedHeadscale = ctx.headscaleUrl ?: return invalid("headscale_expected_missing")
        if (mesh.controlUrl != expectedHeadscale) return invalid("control_url_mismatch")
        if (mesh.controlUrl == ctx.origin || mesh.controlUrl == ctx.portalOrigin) return invalid("control_url_mismatch")
        val stateDir = mesh.stateDirectory?.takeIf { it.isNotBlank() } ?: return invalid("state_directory_missing")
        if (ctx.expectedStateDirectory != null && stateDir != ctx.expectedStateDirectory) {
            return invalid("state_directory_changed")
        }

        if (phase == ProfilePhase.JOIN) {
            if (tun.autoRoute || p.routes.isNotEmpty()) return invalid("join_routes_forbidden")
            if (tun.routes.isNotEmpty()) return invalid("join_routes_forbidden")
            if (tunAddresses.isEmpty()) return invalid("join_address_missing")
            if (tunAddresses.any { it.family != Ip.FAMILY_V4 || !Ip.LINK_LOCAL_V4.contains(it.bytes) }) {
                return invalid("join_address_not_link_local")
            }
            if (envAddresses.any { it.family != Ip.FAMILY_V4 || !Ip.LINK_LOCAL_V4.contains(it.bytes) }) {
                return invalid("join_address_not_link_local")
            }
            // The link-only 169.254.0.0/16 range never overlaps overlay (100.64.0.0/10), LAN,
            // egress or managed ranges, and join carries no routes at all (checked above).
            if (!mesh.authKeyPresent) return invalid("join_auth_key_missing")
            if (mesh.addressPresent) return invalid("preallocated_address_forbidden")
            if (egress) return invalid("join_egress_forbidden")
            if (egressPresent) return invalid("egress_present_when_unavailable")
            if (!mesh.domainResolverPresent && !p.hasDnsSection) return invalid("join_resolver_missing")
            return ProfileValidation.Valid(
                ValidatedProfile(phase, egressAvailable = false, overlayOnly = true, tunAddresses = tun.addresses, routes = emptyList(), dnsServers = p.dns4 + p.dns6, mtu = mtu, stateDirectory = stateDir),
            )
        }

        // ---- FINAL overlay profile ----
        if (mesh.authKeyPresent) return invalid("final_auth_key_present")
        if (mesh.addressPresent) return invalid("preallocated_address_forbidden")
        val adopted = ctx.adoptedAddresses.mapNotNull { parseAdopted(it) }
        val tunBytes = tunAddresses.map { it.bytes.toList() }.toSet()
        if (tunAddresses.any { !Ip.isOverlayAddress(it.bytes) }) return invalid("final_address_out_of_prefix")
        if (adopted.isNotEmpty()) {
            if (adopted.none { it.size == 4 }) return invalid("adopted_addresses_missing")
            val adoptedBytes = adopted.map { it.toList() }.toSet()
            if (tunBytes != adoptedBytes) return invalid("final_address_mismatch")
        } else {
            // Onboarding bootstrap final: no adopted list exists before Headscale assigns the
            // node. The client accepts only in-prefix addresses from the validated final profile
            // (inside 100.64.0.0/10, IPv6 inside fd7a:115c:a1e0::/48) and records them as adopted;
            // after sign-in the signed inventory must agree. Addresses are never invented.
            if (tunAddresses.none { it.family == Ip.FAMILY_V4 }) return invalid("final_address_mismatch")
        }

        val hasIpv6 = tunAddresses.any { it.family == Ip.FAMILY_V6 }
        val parsedRoutes = p.routes.map { Ip.parseCidr(it) ?: return invalid("route_malformed") } + tun.routes.map { Ip.parseCidr(it) ?: return invalid("route_malformed") }
        val autoFullTunnel = tun.autoRoute && p.routeFinal != null
        val hasDefaultV4 = autoFullTunnel || parsedRoutes.any { it.family == Ip.FAMILY_V4 && it.isDefaultRoute }
        if (!hasDefaultV4) return invalid("final_routes_missing")
        if (hasIpv6) {
            val hasDefaultV6 = autoFullTunnel || parsedRoutes.any { it.family == Ip.FAMILY_V6 && it.isDefaultRoute }
            if (!hasDefaultV6) return invalid("final_routes_missing")
        }
        // Any 169.254/16 route is a join artefact and never valid in a final profile.
        // Reject explicit link-local routes (the default route 0.0.0.0/0 naturally covers every
        // range and is the required full-tunnel route, so it is not an overlap here).
        if (parsedRoutes.any { it.family == Ip.FAMILY_V4 && it.prefix > 0 && it.overlaps(Ip.LINK_LOCAL_V4) }) return invalid("final_routes_invalid")
        if (!p.hasDnsSection) return invalid("final_dns_missing")

        if (!egress) {
            if (egressPresent) return invalid("egress_present_when_unavailable")
        } else {
            if (egressOutbounds.isEmpty()) return invalid("egress_missing_when_available")
            if (egressSelectors.isEmpty() && egressRefs.isEmpty()) return invalid("egress_not_selected")
        }

        return ProfileValidation.Valid(
            ValidatedProfile(
                phase = phase,
                egressAvailable = egress,
                overlayOnly = !egress,
                tunAddresses = tun.addresses,
                routes = (p.routes + tun.routes).distinct(),
                dnsServers = p.dns4 + p.dns6,
                mtu = mtu,
                stateDirectory = stateDir,
            ),
        )
    }

    private fun invalid(code: String): ProfileValidation = ProfileValidation.Invalid(code)

    private val NON_PROXY_TYPES = setOf("direct", "block", "dns", "tailscale")
    private val SELECTOR_TYPES = setOf("selector", "urltest", "loadbalance")

    private fun parseAdopted(text: String): ByteArray? {
        val t = text.trim()
        val slash = t.indexOf('/')
        val addr = if (slash >= 0) t.substring(0, slash) else t
        return Ip.parseAddress(addr)
    }

    /**
     * Signed dns_rules from the bundle/inventory are installed only after signature
     * verification and only after the overlay is up: admin.<domain> and internal.<domain> must
     * map to adopted control-node addresses (never loopback, link-local or public resolvers).
     */
    fun validateDnsRules(rules: List<DnsRule>, origin: String, internalOrigin: String, adoptedAddresses: List<String>): Boolean {
        if (rules.isEmpty()) return true
        val adminHost = Origin.host(origin)
        val internalHost = Origin.host(internalOrigin)
        val adopted = adoptedAddresses.mapNotNull { parseAdopted(it)?.toList() }.toSet()
        val seen = HashSet<String>()
        for (rule in rules) {
            if (!seen.add(rule.name)) return false
            if (rule.name != adminHost && rule.name != internalHost) return false
            val addr = Ip.parseAddress(rule.address) ?: return false
            if (!Ip.isOverlayAddress(addr)) return false
            if (adopted.isNotEmpty() && addr.toList() !in adopted) return false
        }
        return true
    }
}
