// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.CancellationSignal
import android.system.OsConstants
import io.nekohasekai.libbox.*
import test.ownmesh.app.data.api.physicalNetwork
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface as SystemInterface
import java.net.UnknownHostException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** One adapter per native service. No remote control, shell, process lookup or package visibility. */
internal class AndroidPlatform(
    context: Context,
    private val tunFd: Int,
    private val protect: (Int) -> Boolean,
) : PlatformInterface {
    private val connectivity = requireNotNull(context.getSystemService(ConnectivityManager::class.java))
    private val opened = AtomicBoolean()
    val tunOpened get() = opened.get()

    override fun openTun(options: TunOptions): Int {
        check(!options.isHTTPProxyEnabled && opened.compareAndSet(false, true))
        // libbox/service.go duplicates this descriptor. The service retains and closes the original.
        return tunFd
    }

    override fun usePlatformAutoDetectInterfaceControl() = true
    override fun autoDetectInterfaceControl(fd: Int) = check(fd >= 0 && protect(fd))

    // Neither the current VPN nor an unrelated VPN is a physical upstream.
    private val request = NetworkRequest.Builder()
        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        .build()

    private data class Physical(
        val network: Network,
        val link: LinkProperties,
        val caps: NetworkCapabilities,
        val iface: SystemInterface,
    ) {
        val metered get() = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
    }

    @Suppress("DEPRECATION")
    private fun physicalNetworks(): List<Physical> = connectivity.allNetworks.mapNotNull { network ->
        val caps = connectivity.getNetworkCapabilities(network) ?: return@mapNotNull null
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        ) return@mapNotNull null
        val link = connectivity.getLinkProperties(network) ?: return@mapNotNull null
        val name = link.interfaceName ?: return@mapNotNull null
        val iface = runCatching { SystemInterface.getByName(name) }.getOrNull() ?: return@mapNotNull null
        if (iface.index <= 0) return@mapNotNull null
        Physical(network, link, caps, iface)
    }

    @Volatile private var listener: InterfaceUpdateListener? = null
    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = update()
        override fun onLost(network: Network) = update()
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = update()
        override fun onLinkPropertiesChanged(network: Network, props: LinkProperties) = update()
    }

    private fun update() {
        val target = listener ?: return
        val active = connectivity.activeNetwork
        val best = physicalNetworks().maxByOrNull {
            when {
                it.network == active -> 4
                !it.caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) -> 0
                it.metered -> 1
                else -> 2
            }
        }
        if (target !== listener) return
        if (best == null) {
            target.updateDefaultInterface("", -1, false, false)
        } else {
            target.updateDefaultInterface(best.iface.name, best.iface.index, best.metered, false)
        }
    }

    override fun startDefaultInterfaceMonitor(target: InterfaceUpdateListener) {
        check(listener == null)
        listener = target
        connectivity.registerNetworkCallback(request, callback)
        update()
    }

    override fun closeDefaultInterfaceMonitor(target: InterfaceUpdateListener?) = close()
    fun close() {
        if (listener == null) return
        listener = null
        runCatching { connectivity.unregisterNetworkCallback(callback) }
    }

    override fun getInterfaces(): NetworkInterfaceIterator {
        val items = physicalNetworks().map { entry ->
            val physical = entry.iface
            NetworkInterface().apply {
                name = physical.name
                index = physical.index
                setMTU(physical.mtu)
                flags = OsConstants.IFF_UP or OsConstants.IFF_RUNNING or
                    (if (physical.supportsMulticast()) OsConstants.IFF_MULTICAST else 0) or
                    (if (physical.isPointToPoint) OsConstants.IFF_POINTOPOINT else 0)
                type = when {
                    entry.caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    entry.caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    entry.caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                metered = entry.metered
                addresses = Strings(entry.link.linkAddresses.map { it.address.literal() + "/" + it.prefixLength })
                setDNSServer(Strings(entry.link.dnsServers.map { it.literal() }))
                gateway = Strings(entry.link.routes.mapNotNull { it.gateway?.takeUnless { a -> a.isAnyLocalAddress }?.literal() })
            }
        }.iterator()
        return object : NetworkInterfaceIterator {
            override fun hasNext() = items.hasNext()
            override fun next() = items.next()
        }
    }

    private fun InetAddress.literal() = requireNotNull(hostAddress).substringBefore('%')

    private class Strings(private val values: List<String>) : StringIterator {
        private val iterator = values.iterator()
        override fun len() = values.size
        override fun hasNext() = iterator.hasNext()
        override fun next() = iterator.next()
    }

    override fun registerMyInterface(name: String?) = Unit
    // Resolve on the current underlay for every query. A process-wide lookup would send
    // the request back through this VPN; a cached DNS address would break on Wi-Fi changes.
    override fun localDNSTransport() = object : LocalDNSTransport {
        override fun raw() = Build.VERSION.SDK_INT >= 29

        override fun exchange(ctx: ExchangeContext, message: ByteArray) {
            if (Build.VERSION.SDK_INT < 29) throw UnsupportedOperationException("raw DNS requires Android 10")
            val network = checkNotNull(connectivity.physicalNetwork(vpnOwner = true))
            val signal = CancellationSignal()
            val result = CompletableFuture<ByteArray>()
            ctx.onCancel { signal.cancel(); result.cancel(false) }
            try {
                DnsResolver.getInstance().rawQuery(network, message, DnsResolver.FLAG_EMPTY, { it.run() }, signal,
                    object : DnsResolver.Callback<ByteArray> {
                        override fun onAnswer(answer: ByteArray, rcode: Int) { result.complete(answer) }
                        override fun onError(error: DnsResolver.DnsException) { result.completeExceptionally(error) }
                    })
                // libbox calls this synchronously from a worker and may cancel before Android replies.
                ctx.rawSuccess(result.get(8, TimeUnit.SECONDS))
            } finally {
                signal.cancel()
            }
        }

        override fun lookup(ctx: ExchangeContext, network: String, domain: String) {
            val physical = checkNotNull(connectivity.physicalNetwork(vpnOwner = true))
            try {
                val matches = physical.getAllByName(domain).filter {
                    (network == "ip4" && it is Inet4Address) || (network == "ip6" && it is Inet6Address)
                }
                ctx.success(matches.joinToString("\n") { it.literal() })
            } catch (_: UnknownHostException) {
                ctx.errorCode(3) // NXDOMAIN on Android 8/9, where rawQuery is unavailable.
            }
        }
    }
    override fun clearDNSCache() = Unit
    override fun includeAllNetworks() = false
    override fun underNetworkExtension() = false
    override fun readWIFIState(): WIFIState? = null
    override fun tailscaleHostname() = ""
    override fun useProcFS() = false
    override fun usePlatformShell() = false
    override fun usePlatformBridge() = false
    override fun createBridge(options: BridgeOptions?): BridgeSession = unsupported()
    override fun lookupUser(username: String?): PlatformUser = unsupported()
    override fun checkPlatformShell(): Unit = unsupported()
    override fun openShellSession(user: PlatformUser?, command: String?, env: StringIterator?, term: String?,
                                  rows: Int, cols: Int): ShellSession = unsupported()
    override fun lookupSFTPServer(): String = unsupported()
    override fun readSystemSSHHostKey(): String = unsupported()
    override fun findConnectionOwner(protocol: Int, src: String?, srcPort: Int,
                                     dst: String?, dstPort: Int): ConnectionOwner = unsupported()
    override fun sendNotification(notification: Notification?): Unit = unsupported()
    override fun cancelNotification(id: String?, type: Int) = Unit
    override fun startNeighborMonitor(target: NeighborUpdateListener?): Unit = unsupported()
    override fun closeNeighborMonitor(target: NeighborUpdateListener?) = Unit
}
