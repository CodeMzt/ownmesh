// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import java.security.MessageDigest
import java.util.Base64
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

/** Values recovered from the verified, encrypted onboarding record. */
data class MobileBinding(
    val deviceId: String,
    val dnsRules: List<DnsRule>,
    val membershipDigest: String?,
) {
    companion object {
        fun digest(key: String): String =
            Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(key.toByteArray()))
    }
}

/** Exact mobile profile emitted by the control plane. No endpoint or policy is synthesized here. */
internal object MobileProfileWire {
    private val lan = listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
    private val reserved = listOf(
        "0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24",
        "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
        "240.0.0.0/4", "::/128", "::1/128", "2001:db8::/32", "fe80::/10", "ff00::/8",
    )
    private val nonPublic = (lan + reserved + "192.88.99.0/24").map { Ip.parseCidr(it)!! }
    private val hostLabel = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    private val credential = Regex("[A-Za-z0-9_-]{43}")

    private fun JsonObject.obj(name: String) = getValue(name).jsonObject
    private fun JsonObject.array(name: String) = getValue(name).jsonArray
    private fun JsonObject.text(name: String) = getValue(name).jsonPrimitive.also { require(it.isString) }.content
    private fun strings(items: List<String>) = JsonArray(items.map(::JsonPrimitive))
    private fun JsonObject.fields(vararg names: String) = require(keys == names.toSet())

    /** A keyless join poll only advances the polling timer. Never persist or start its body. */
    fun waiting(raw: String, ctx: ProfileContext): Boolean {
        val p = ProfileParser.parse(raw) ?: return false
        return p.phase == ProfilePhase.JOIN && p.schemaVersion == 1 && p.egressAvailable == false &&
            !p.tlsInsecure && matches(p, ctx, poll = true)
    }

    fun matches(p: ParsedProfile, ctx: ProfileContext, poll: Boolean = false): Boolean = try {
        val b = requireNotNull(ctx.binding)
        val root = p.body
        val final = p.phase == ProfilePhase.FINAL
        val exit = p.egressAvailable == true
        root.fields("profile", "dns", "endpoints", "inbounds", "outbounds", "route")
        val env = root.obj("profile")
        env.fields("kind", "phase", "device_id", "schema_version", "vpn", "egress_available", "refresh_interval_seconds")
        require(env["schema_version"] == JsonPrimitive(1))
        require(p.kind == "mobile" && p.deviceId == b.deviceId && requireNotNull(p.refreshIntervalSeconds) in 900L..86400L)
        val vpn = env.obj("vpn")
        vpn.fields("ipv4_cidr", "ipv6_cidr", "dns4", "dns6", "mtu")
        require(p.ipv4Cidrs.size == 1 && p.ipv6Cidrs.size <= 1)
        require(vpn.array("ipv4_cidr") == strings(p.ipv4Cidrs) && vpn.array("ipv6_cidr") == strings(p.ipv6Cidrs))
        require(Ip.parseIpv4(p.ipv4Cidrs.single().removeSuffix("/32")) != null && p.ipv4Cidrs.single().endsWith("/32"))
        require(p.ipv6Cidrs.all { it.endsWith("/128") && Ip.parseIpv6(it.removeSuffix("/128")) != null })
        val ep = root.array("endpoints").single().jsonObject
        val keyRequired = !final && !poll
        val base = setOf("type", "tag", "control_url", "state_directory", "domain_resolver")
        require(ep.keys == if (keyRequired) base + "auth_key" else base)
        require(ep.text("tag") == "overlay" && ep.text("type") == "tailscale")
        require(ep.text("control_url") == ctx.headscaleUrl && ep.text("state_directory") == "mesh/${b.deviceId}")
        require(ep.text("domain_resolver") == "bootstrap-dns")
        if (keyRequired) require(MobileBinding.digest(ep.text("auth_key")) == b.membershipDigest)

        val tun = root.array("inbounds").single().jsonObject
        val fields = setOf("type", "tag", "stack", "address", "mtu", "auto_route", "strict_route")
        require(tun.keys == if (final) fields + setOf("route_address", "dns_address") else fields)
        require(tun.text("type") == "tun" && tun.text("tag") == "tun")
        // sing-tun's default mixed/system stack requires an adjacent IP. Our /32 and
        // /128 addresses are host routes, so the server must explicitly select gVisor.
        require(tun.text("stack") == "gvisor")
        require(tun.array("address") == strings(p.ipv4Cidrs + p.ipv6Cidrs))
        require(requireNotNull(p.envelopeMtu) in 1280..1500 && tun["mtu"] == vpn["mtu"])
        require(vpn["mtu"] == JsonPrimitive(p.envelopeMtu))
        require(tun["auto_route"] == JsonPrimitive(final) && tun["strict_route"] == JsonPrimitive(final))
        require(vpn.array("dns6").isEmpty())
        if (final) {
            val defaults = if (p.ipv6Cidrs.isEmpty()) listOf("0.0.0.0/0") else listOf("0.0.0.0/0", "::/0")
            require(tun.array("route_address") == strings(defaults))
            require(tun.array("dns_address") == vpn.array("dns4"))
        } else {
            require(!exit && vpn.array("dns4").isEmpty() && p.ipv6Cidrs.isEmpty())
            require(Ip.LINK_LOCAL_V4.contains(Ip.parseCidr(p.ipv4Cidrs.single())!!.bytes))
        }
        checkDns(root.obj("dns"), vpn, b, ctx, final, exit)
        val mesh = checkRoute(root.obj("route"), p, final, exit)
        checkOutbounds(root.array("outbounds"), b, mesh, p.ipv4Cidrs.single(), exit)
        true
    } catch (_: RuntimeException) {
        false
    }

    private fun checkDns(dns: JsonObject, vpn: JsonObject, b: MobileBinding, ctx: ProfileContext, final: Boolean, exit: Boolean) {
        dns.fields("servers", "rules", "final")
        val servers = dns.array("servers")
        require(servers.size == if (exit) 3 else if (final) 2 else 1)
        val resolver = servers[0].jsonObject
        resolver.fields("type", "tag", "server", "server_port")
        require(resolver.text("type") == "udp" && resolver.text("tag") == "bootstrap-dns")
        val ip = Ip.parseIpv4(resolver.text("server"))!!
        require(resolver["server_port"] == JsonPrimitive(53) && nonPublic.none { it.contains(ip) })
        require(dns.text("final") == if (exit) "tunnel-dns" else "bootstrap-dns")
        if (!final) {
            require(dns.array("rules").isEmpty())
            return
        }
        val names = b.dnsRules.map { it.name }.sorted()
        require(names.size == 2 && ProfileValidator.validateDnsRules(b.dnsRules, ctx.origin, ctx.internalOrigin, emptyList()))
        val control = b.dnsRules.map { it.address }.distinct().single()
        require(vpn.array("dns4") == strings(listOf(control)))
        val hosts = servers[1].jsonObject
        hosts.fields("type", "tag", "predefined")
        require(hosts.text("type") == "hosts" && hosts.text("tag") == "overlay-hosts")
        require(hosts.obj("predefined") == JsonObject(names.associateWith { vpn.array("dns4") }))
        require(dns.array("rules").single() == buildJsonObject {
            put("domain", strings(names)); put("action", "route"); put("server", "overlay-hosts")
        })
        if (exit) {
            require(servers[2] == JsonObject(resolver + mapOf("tag" to JsonPrimitive("tunnel-dns"), "detour" to JsonPrimitive("egress"))))
        }
    }

    private fun checkRoute(route: JsonObject, p: ParsedProfile, final: Boolean, exit: Boolean): IpPrefix? {
        if (final) {
            route.fields("rules", "final", "default_domain_resolver")
            require(route.text("default_domain_resolver") == if (exit) "tunnel-dns" else "bootstrap-dns")
        } else {
            route.fields("rules", "final")
        }
        require(route.text("final") == if (exit) "egress" else "direct")
        val rules = route.array("rules")
        if (!final) {
            require(rules.isEmpty())
            return null
        }
        require(rules.size == 4 && rules[0] == buildJsonObject { put("port", 53); put("action", "hijack-dns") })
        val mesh = rules[1].jsonObject
        mesh.fields("action", "outbound", "ip_cidr")
        require(mesh.text("action") == "route" && mesh.text("outbound") == "overlay")
        val cidrs = mesh.array("ip_cidr").map { Ip.parseCidr(it.jsonPrimitive.content)!! }
        require(cidrs.size in 1..2 && cidrs.all { it.bytes.contentEquals(it.mask()) })
        val v4 = cidrs.first()
        require(Ip.OVERLAY_V4.containsPrefix(v4) && v4.prefix in 16..24)
        val self = p.ipv4Cidrs.single().substringBefore('/')
        require(self != p.dns4.single())
        require(v4.usable(self) && v4.usable(p.dns4.single()))
        if (cidrs.size == 2) {
            val v6 = cidrs.last()
            require(Ip.OVERLAY_V6.containsPrefix(v6) && v6.prefix in 48..64)
            require(p.ipv6Cidrs.all { v6.usable(it.substringBefore('/')) })
        } else require(p.ipv6Cidrs.isEmpty())
        require(rules[2] == buildJsonObject {
            put("ip_cidr", strings(lan)); put("action", "route"); put("outbound", "direct")
        })
        require(rules[3] == buildJsonObject { put("ip_cidr", strings(reserved)); put("action", "reject") })
        return v4
    }

    private fun IpPrefix.usable(text: String): Boolean {
        val addr = Ip.parseAddress(text) ?: return false
        if (!contains(addr) || text != Ip.format(addr) || bytes.contentEquals(addr)) return false
        if (family == Ip.FAMILY_V6) return true
        return (prefix until 32).any { bit -> addr[bit / 8].toInt() and (128 shr (bit % 8)) == 0 }
    }

    private fun checkOutbounds(items: JsonArray, b: MobileBinding, mesh: IpPrefix?, self: String, exit: Boolean) {
        val id = b.deviceId
        require(items[0] == buildJsonObject { put("type", "direct"); put("tag", "direct") })
        if (!exit) {
            require(items.size == 1)
            return
        }
        require(items.size in 3..4)
        val tags = items.drop(1).dropLast(1).map { entry ->
            val out = entry.jsonObject
            val server = out.text("server")
            val port = out.getValue("server_port").jsonPrimitive
            require(!port.isString && port.content.toInt() in 1..65535)
            when (out.text("type")) {
                "hysteria2" -> {
                    out.fields("type", "tag", "server", "server_port", "password", "domain_resolver", "tls")
                    require(out.text("tag") == "egress-hy2" && out.text("domain_resolver") == "bootstrap-dns")
                    require('.' in server && server.length <= 253 && server.split('.').all(hostLabel::matches))
                    require(server.substringAfterLast('.').any { !it.isDigit() } && b.dnsRules.none { it.name == server })
                    val password = out.text("password")
                    require(password.startsWith("$id:") && credential.matches(password.removePrefix("$id:")))
                }
                "socks" -> {
                    out.fields("type", "tag", "server", "server_port", "username", "password", "version", "detour")
                    require(out.text("tag") == "egress-socks" && out.text("version") == "5")
                    require(out.text("detour") == "overlay" && mesh?.usable(server) == true)
                    require(server != self.substringBefore('/'))
                    require(out.text("username") == id && credential.matches(out.text("password")))
                }
                else -> error("unsupported outbound")
            }
            out.text("tag")
        }
        val selector = items.last().jsonObject
        selector.fields("type", "tag", "outbounds", "default")
        require(selector.text("type") == "selector" && selector.text("tag") == "egress")
        require(tags.size == tags.distinct().size && selector.array("outbounds") == strings(tags) && selector.text("default") in tags)
    }
}
