// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Phase-specific profile validation (docs/design/09 §2.3, 03 §3.5). */
class ProfileValidatorTest {
    private val headscale = "https://hs.example.test"
    private val origin = "https://admin.example.test"
    private val portal = "https://mesh.example.test"
    private val internal = "https://internal.example.test"

    private fun overlayCtx(
        expected: ProfilePhase,
        adopted: List<String> = listOf("100.64.0.5"),
        stateDir: String? = "tailscale-state",
        kind: DeviceKind = DeviceKind.CLIENT,
    ) = ProfileContext(
        deviceKind = kind,
        expectedPhase = expected,
        headscaleUrl = headscale,
        origin = origin,
        portalOrigin = portal,
        internalOrigin = internal,
        adoptedAddresses = adopted,
        expectedStateDirectory = stateDir,
    )

    private fun joinProfile(
        tunAddress: String = "169.254.10.2/30",
        routes: String = "",
        autoRoute: Boolean = false,
        controlUrl: String = headscale,
        authKey: String = "\"hskey-auth-example-0001\"",
        egressAvailable: Boolean = false,
        outbounds: String = "[{\"type\":\"direct\",\"tag\":\"direct\"}]",
        extraEndpoint: String = "",
        route: String = "{\"auto_detect_interface\":true,\"final\":\"direct\",\"rules\":[]}",
        vpnIpv4: String = "[\"$tunAddress\"]",
        vpnIpv6: String = "[]",
        schemaVersion: Int = 1,
        mtu: Int = 1280,
        dns: String = "",
    ): String {
        val routesField = if (routes.isBlank()) "" else ",\"route_address\":[$routes]"
        val dnsField = if (dns.isBlank()) "" else ",\"dns\":$dns"
        return """
        {
          "profile": {
            "schema_version": $schemaVersion,
            "kind": "mobile",
            "device_id": "dev_client_1",
            "phase": "join",
            "vpn": {"ipv4_cidr": $vpnIpv4, "ipv6_cidr": $vpnIpv6, "dns4": ["1.1.1.1"], "mtu": $mtu},
            "refresh_interval_seconds": 3600,
            "egress_available": $egressAvailable
          },
          "inbounds": [{"type":"tun","tag":"tun-bootstrap","address":["$tunAddress"],"auto_route":$autoRoute,"mtu":$mtu$routesField}],
          "endpoints": [{"type":"tailscale","tag":"mesh","control_url":"$controlUrl","auth_key":$authKey,"state_directory":"tailscale-state","domain_resolver":"bootstrap-dns"}$extraEndpoint],
          "outbounds": $outbounds,
          "route": $route$dnsField
        }
        """.trimIndent()
    }

    private val pinnedHy2 = """{"type":"hysteria2","tag":"egress-hy2","server":"gw.example.test","tls":{"enabled":true,"server_name":"gw.example.test","certificate_public_key_sha256":["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]}}"""

    private fun finalProfile(
        tunAddresses: List<String> = listOf("100.64.0.5/32"),
        routes: String = "[\"0.0.0.0/0\"]",
        autoRoute: Boolean = false,
        egressAvailable: Boolean = false,
        outbounds: String = "[{\"type\":\"direct\",\"tag\":\"direct\"}]",
        routeFinal: String = "direct",
        rules: String = "[]",
        controlUrl: String = headscale,
        authKey: String? = null,
        stateDirectory: String = "tailscale-state",
        tls: String = "",
        phase: String = "final",
        dns: String = "\"dns\":{\"servers\":[{\"tag\":\"overlay-dns\",\"address\":\"100.64.0.5\"}]},",
        schemaVersion: Int = 1,
        tunMtu: Int = 1400,
        vpnMtu: Int = 1400,
        extraEndpoint: String = "",
        routeExtra: String = "",
        egressUpdatePolicy: Boolean = false,
    ): String {
        val v4 = tunAddresses.filter { !it.contains(':') }
        val v6 = tunAddresses.filter { it.contains(':') }
        val tunAddrJson = tunAddresses.joinToString(",") { "\"$it\"" }
        val v4Json = v4.joinToString(",") { "\"$it\"" }
        val v6Json = v6.joinToString(",") { "\"$it\"" }
        val auth = if (authKey == null) "" else ",\"auth_key\":\"$authKey\""
        val egressPolicy = if (egressUpdatePolicy) ",\"egress_update_policy\":{\"interval\":60}" else ""
        return """
        {
          "profile": {
            "schema_version": $schemaVersion,
            "kind": "mobile",
            "device_id": "dev_client_1",
            "phase": "$phase",
            "vpn": {"ipv4_cidr": [$v4Json], "ipv6_cidr": [$v6Json], "dns4": ["100.64.0.5"], "dns6": [], "mtu": $vpnMtu},
            "refresh_interval_seconds": 3600,
            "egress_available": $egressAvailable$egressPolicy
          },
          "inbounds": [{"type":"tun","tag":"tun-final","address":[$tunAddrJson],"auto_route":$autoRoute,"mtu":$tunMtu, "route_address": $routes}],
          "endpoints": [{"type":"tailscale","tag":"mesh","control_url":"$controlUrl"$auth,"state_directory":"$stateDirectory","domain_resolver":"overlay-dns"}$extraEndpoint],
          "outbounds": $outbounds,
          $tls
          $dns
          "route": {"auto_detect_interface":true,"final":"$routeFinal","rules":$rules$routeExtra}
        }
        """.trimIndent()
    }

    private fun assertInvalid(expected: String, json: String, ctx: ProfileContext) {
        val result = ProfileValidator.validate(json, ctx)
        assertEquals("expected $expected but got $result", ProfileValidation.Invalid(expected), result)
    }

    @Test
    fun joinProfileWithLinkLocalLinkOnlyAddressIsValid() {
        val result = ProfileValidator.validate(joinProfile(), overlayCtx(ProfilePhase.JOIN))
        assertTrue(result is ProfileValidation.Valid)
        val valid = (result as ProfileValidation.Valid).profile
        assertEquals(ProfilePhase.JOIN, valid.phase)
        assertEquals(false, valid.egressAvailable)
        assertTrue(valid.overlayOnly)
        assertEquals("tailscale-state", valid.stateDirectory)
        assertEquals(1280, valid.mtu)
    }

    @Test
    fun joinProfileRejectsOverlayAddressesAndRoutes() {
        val ctx = overlayCtx(ProfilePhase.JOIN)
        assertInvalid("join_address_not_link_local", joinProfile(tunAddress = "100.64.0.9/32"), ctx)
        assertInvalid("join_address_not_link_local", joinProfile(tunAddress = "fd7a:115c:a1e0::9/128", vpnIpv4 = "[]", vpnIpv6 = "[\"fd7a:115c:a1e0::9/128\"]"), ctx)
        assertInvalid("join_routes_forbidden", joinProfile(routes = "\"0.0.0.0/0\""), ctx)
        assertInvalid("join_routes_forbidden", joinProfile(autoRoute = true), ctx)
        assertInvalid(
            "join_address_not_link_local",
            joinProfile(tunAddress = "fe80::1/64", vpnIpv4 = "[]", vpnIpv6 = "[\"fe80::1/64\"]"),
            ctx,
        )
    }

    @Test
    fun joinProfileRequiresAuthKeyResolverAndNoEgress() {
        val ctx = overlayCtx(ProfilePhase.JOIN)
        assertInvalid("join_auth_key_missing", joinProfile(authKey = "null"), ctx)
        assertInvalid("join_egress_forbidden", joinProfile(egressAvailable = true), ctx)
        assertInvalid("egress_present_when_unavailable", joinProfile(outbounds = "[{\"type\":\"hysteria2\",\"tag\":\"egress-hy2\"}]"), ctx)
        assertInvalid("control_url_mismatch", joinProfile(controlUrl = origin), ctx)
        assertInvalid("control_url_mismatch", joinProfile(controlUrl = portal), ctx)
        assertInvalid(
            "preallocated_address_forbidden",
            joinProfile().replace(
                "\"domain_resolver\":\"bootstrap-dns\"}",
                "\"domain_resolver\":\"bootstrap-dns\",\"address\":[\"100.64.0.9/32\"]}",
            ),
            ctx,
        )
        assertInvalid("join_resolver_missing", joinProfile().replace("\"domain_resolver\":\"bootstrap-dns\"", "\"domain_resolver\":\"\""), ctx)
        assertInvalid("tun_envelope_mismatch", joinProfile(vpnIpv4 = "[\"169.254.10.3/30\"]"), ctx)
    }

    @Test
    fun finalProfileWithAdoptedIpv4IsValidOverlayOnlyWhenEgressPending() {
        val ctx = overlayCtx(ProfilePhase.FINAL)
        val result = ProfileValidator.validate(finalProfile(), ctx)
        assertTrue("$result", result is ProfileValidation.Valid)
        val valid = (result as ProfileValidation.Valid).profile
        assertEquals(ProfilePhase.FINAL, valid.phase)
        assertFalse(valid.egressAvailable)
        assertTrue(valid.overlayOnly)
        assertEquals(1400, valid.mtu)
        assertTrue(valid.tunAddresses.contains("100.64.0.5/32"))
    }

    @Test
    fun finalProfileAcceptsAdoptedIpv6InsideOwnMeshPrefix() {
        val ctx = overlayCtx(ProfilePhase.FINAL, adopted = listOf("100.64.0.5", "fd7a:115c:a1e0::5"))
        val result = ProfileValidator.validate(
            finalProfile(tunAddresses = listOf("100.64.0.5/32", "fd7a:115c:a1e0::5/128"), routes = "[\"0.0.0.0/0\",\"::/0\"]"),
            ctx,
        )
        assertTrue("$result", result is ProfileValidation.Valid)
        assertInvalid(
            "final_routes_missing",
            finalProfile(tunAddresses = listOf("100.64.0.5/32", "fd7a:115c:a1e0::5/128"), routes = "[\"0.0.0.0/0\"]"),
            ctx,
        )
    }

    @Test
    fun finalProfileRejectsAddressesOutsideOwnMeshPrefixesOrMismatched() {
        val ctx = overlayCtx(ProfilePhase.FINAL, adopted = listOf("100.64.0.5"))
        assertInvalid("final_address_out_of_prefix", finalProfile(tunAddresses = listOf("10.0.0.5/32")), ctx)
        val ctx6 = overlayCtx(ProfilePhase.FINAL, adopted = listOf("100.64.0.5", "fd00:64::5"), stateDir = "tailscale-state")
        assertInvalid("final_address_out_of_prefix", finalProfile(tunAddresses = listOf("100.64.0.5/32", "fd00:64::5/128"), routes = "[\"0.0.0.0/0\",\"::/0\"]"), ctx6)
        // Even when adopted agrees, an arbitrary ULA outside fd7a:115c:a1e0::/48 is rejected.
        val ctxBadV6 = overlayCtx(ProfilePhase.FINAL, adopted = listOf("100.64.0.5"))
        assertInvalid("final_address_out_of_prefix", finalProfile(tunAddresses = listOf("100.64.0.5/32", "fd00:64::5/128"), routes = "[\"0.0.0.0/0\",\"::/0\"]"), ctxBadV6)
        assertInvalid("final_address_mismatch", finalProfile(tunAddresses = listOf("100.64.0.6/32")), ctx)
        assertInvalid("final_address_mismatch", finalProfile(tunAddresses = listOf("100.64.0.5/32", "100.64.0.8/32")), ctx)
        assertInvalid("final_address_out_of_prefix", finalProfile(tunAddresses = listOf("100.64.0.5/32", "169.254.1.2/32")), ctx)
    }

    @Test
    fun finalProfileEgressPendingAndActiveHandling() {
        val ctx = overlayCtx(ProfilePhase.FINAL)
        assertInvalid("egress_present_when_unavailable", finalProfile(egressAvailable = false, outbounds = "[{\"type\":\"hysteria2\",\"tag\":\"egress-hy2\"}]"), ctx)
        assertInvalid("egress_present_when_unavailable", finalProfile(egressAvailable = false, routeFinal = "egress"), ctx)
        assertInvalid("egress_present_when_unavailable", finalProfile(egressAvailable = false, egressUpdatePolicy = true), ctx)

        assertInvalid("egress_missing_when_available", finalProfile(egressAvailable = true), ctx)
        val selector = "[{\"type\":\"selector\",\"tag\":\"egress\",\"outbounds\":[\"direct\"]},{\"type\":\"direct\",\"tag\":\"direct\"}]"
        assertInvalid("egress_missing_when_available", finalProfile(egressAvailable = true, outbounds = selector), ctx)
        val active = finalProfile(
            egressAvailable = true,
            outbounds = "[{\"type\":\"selector\",\"tag\":\"egress\",\"outbounds\":[\"egress-hy2\",\"egress-socks\"]},$pinnedHy2,{\"type\":\"socks\",\"tag\":\"egress-socks\"}]",
            routeFinal = "egress",
        )
        val result = ProfileValidator.validate(active, ctx)
        assertTrue("$result", result is ProfileValidation.Valid)
        val valid = (result as ProfileValidation.Valid).profile
        assertTrue(valid.egressAvailable)
        assertFalse(valid.overlayOnly)
    }

    @Test
    fun finalProfileRequiresNoAuthKeySameStateDirectoryDnsAndTlsPins() {
        val ctx = overlayCtx(ProfilePhase.FINAL)
        assertInvalid("final_auth_key_present", finalProfile(authKey = "hskey-still-here"), ctx)
        assertInvalid("state_directory_changed", finalProfile(stateDirectory = "other-state"), ctx)
        assertInvalid("final_dns_missing", finalProfile(dns = ""), ctx)
        assertTrue(ProfileValidator.validate(finalProfile(tls = ""), ctx) is ProfileValidation.Valid)
        for (bad in listOf(
            pinnedHy2.replace("AAA=", "AAA"),
            pinnedHy2.replace("true", "false"),
            pinnedHy2.replace("server_name", "other_name"),
            pinnedHy2.replace("certificate_public_key_sha256", "certificate"),
        )) {
            assertInvalid(
                "final_tls_pin_missing",
                finalProfile(egressAvailable = true, routeFinal = "egress-hy2", outbounds = "[$bad]"),
                ctx,
            )
        }
        assertInvalid("tls_insecure_forbidden", finalProfile(tls = "\"tls\":{\"enabled\":true,\"insecure\":true,\"certificate_public_key_sha256\":[\"AAAA\"]},"), ctx)
        assertInvalid("mtu_out_of_range", finalProfile(tunMtu = 1200, vpnMtu = 1200), ctx)
        assertInvalid("unsupported_profile_version", finalProfile(schemaVersion = 2), ctx)
        assertInvalid("profile_phase_mismatch", finalProfile(phase = "join"), ctx)
        assertInvalid("final_routes_missing", finalProfile(routes = "[]", autoRoute = false), ctx)
        // Auto-route + final outbound counts as full-tunnel when the kernel installs default routes.
        val auto = ProfileValidator.validate(finalProfile(routes = "[]", autoRoute = true, routeFinal = "direct"), ctx)
        assertTrue("$auto", auto is ProfileValidation.Valid)
        // A join-style 169.254 route is never valid in a final profile.
        assertInvalid("final_routes_invalid", finalProfile(routes = "[\"0.0.0.0/0\",\"169.254.0.0/16\"]"), ctx)
    }

    @Test
    fun proxyOnlyProfilesAreSinglePhaseFinalWithoutOverlayEndpoint() {
        val ctx = ProfileContext(
            deviceKind = DeviceKind.PROXY_ONLY,
            expectedPhase = ProfilePhase.FINAL,
            headscaleUrl = null,
            origin = origin,
            portalOrigin = portal,
            internalOrigin = internal,
        )
        val noTun = """
        {"profile":{"schema_version":1,"phase":"final","egress_available":false},"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct","rules":[]}}
        """.trimIndent()
        val valid = ProfileValidator.validate(noTun, ctx)
        assertTrue("$valid", valid is ProfileValidation.Valid)
        assertTrue((valid as ProfileValidation.Valid).profile.overlayOnly)

        val joinCtx = ctx.copy(expectedPhase = ProfilePhase.JOIN)
        assertInvalid("profile_phase_mismatch", noTun, joinCtx)
        assertInvalid("proxy_only_requires_final", noTun.replace("\"phase\":\"final\"", "\"phase\":\"join\""), ctx)
        assertInvalid("proxy_only_overlay_forbidden", noTun.replace("\"outbounds\"", "\"endpoints\":[{\"type\":\"tailscale\"}],\"outbounds\""), ctx)
        val withHy2 = noTun
            .replace("\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]", "\"outbounds\":[$pinnedHy2]")
            .replace("\"egress_available\":false", "\"egress_available\":true")
        assertTrue(ProfileValidator.validate(withHy2, ctx) is ProfileValidation.Valid)
        assertInvalid("egress_present_when_unavailable", withHy2.replace("\"egress_available\":true", "\"egress_available\":false"), ctx)
    }

    @Test
    fun dnsRulesOnlyMapManagementNamesToAdoptedControlAddresses() {
        val ok = listOf(DnsRule("admin.example.test", "100.64.0.3"), DnsRule("internal.example.test", "100.64.0.3"))
        assertTrue(ProfileValidator.validateDnsRules(ok, origin, internal, listOf("100.64.0.3", "100.64.0.5")))
        assertTrue(ProfileValidator.validateDnsRules(ok, origin, internal, emptyList()))
        assertFalse(ProfileValidator.validateDnsRules(ok, origin, internal, listOf("100.64.0.5")))
        assertFalse(ProfileValidator.validateDnsRules(listOf(DnsRule("evil.example.test", "100.64.0.3")), origin, internal, listOf("100.64.0.3")))
        assertFalse(ProfileValidator.validateDnsRules(listOf(DnsRule("admin.example.test", "1.1.1.1")), origin, internal, listOf("100.64.0.3")))
        assertFalse(ProfileValidator.validateDnsRules(listOf(DnsRule("admin.example.test", "169.254.1.2")), origin, internal, emptyList()))
    }

    @Test
    fun ipParsingAndPrefixes() {
        assertTrue(Ip.OVERLAY_V4.contains(Ip.parseAddress("100.64.0.1")!!))
        assertFalse(Ip.OVERLAY_V4.contains(Ip.parseAddress("100.128.0.1")!!))
        assertTrue(Ip.LINK_LOCAL_V4.contains(Ip.parseAddress("169.254.255.1")!!))
        assertFalse(Ip.LINK_LOCAL_V4.contains(Ip.parseAddress("169.253.0.1")!!))
        assertTrue(Ip.OVERLAY_V6.contains(Ip.parseAddress("fd7a:115c:a1e0::1")!!))
        assertFalse(Ip.OVERLAY_V6.contains(Ip.parseAddress("fd00:64::1")!!))
        assertEquals("fd7a:115c:a1e0::", Ip.format(Ip.parseAddress("fd7a:115c:a1e0:0:0:0:0:0")!!))
        assertEquals("100.64.0.5", Ip.format(Ip.parseAddress("100.64.0.5")!!))
        assertEquals(null, Ip.parseAddress("example.test"))
        assertEquals(null, Ip.parseCidr("100.64.0.0/33"))
    }
}
