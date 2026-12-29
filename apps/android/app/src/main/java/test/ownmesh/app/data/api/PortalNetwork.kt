// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.data.api

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import javax.net.SocketFactory
import okhttp3.Dns
import test.ownmesh.app.domain.TransportError

internal class PortalNetworkException(val code: TransportError) : IOException(code.code)

/** One physical Network per request. No fallback to a process-wide resolver or socket factory. */
internal class PortalNetwork(
    private val resolve: (String) -> List<InetAddress>,
    private val bind: (Socket) -> Unit,
    private val protect: ((Socket) -> Boolean)?,
    private val current: () -> Boolean,
) : Dns {
    fun checkRoute() {
        if (!current()) throw PortalNetworkException(TransportError.PHYSICAL_CHANGED)
    }

    override fun lookup(hostname: String): List<InetAddress> {
        checkRoute()
        val addresses = resolve(hostname)
        checkRoute()
        return addresses
    }

    val sockets = object : SocketFactory() {
        override fun createSocket(): Socket {
            checkRoute()
            val socket = Socket()
            try {
                // Network.bindSocket also ensures the descriptor exists before protect().
                bind(socket)
                if (protect != null && !runCatching { protect.invoke(socket) }.getOrDefault(false)) {
                    throw PortalNetworkException(TransportError.PROTECT_UNAVAILABLE)
                }
                checkRoute()
                return socket
            } catch (e: Exception) {
                runCatching { socket.close() }
                if (e is PortalNetworkException) throw e
                throw PortalNetworkException(TransportError.PHYSICAL_CHANGED)
            }
        }

        // OkHttp takes the unconnected socket and an IP from the bound DNS instance.
        private fun unsupported(): Socket = throw PortalNetworkException(TransportError.PROTECT_UNAVAILABLE)
        override fun createSocket(host: String?, port: Int) = unsupported()
        override fun createSocket(host: String?, port: Int, local: InetAddress?, localPort: Int) = unsupported()
        override fun createSocket(host: InetAddress?, port: Int) = unsupported()
        override fun createSocket(host: InetAddress?, port: Int, local: InetAddress?, localPort: Int) = unsupported()
    }
}

/** The resolver and protected subscription calls must agree about the physical network. */
@Suppress("DEPRECATION")
internal fun ConnectivityManager.physicalNetwork(vpnOwner: Boolean): Network? {
    fun physical(network: Network): Boolean {
        val caps = getNetworkCapabilities(network) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }

    val active = activeNetwork ?: return null
    if (physical(active)) return active
    // Only the owning service may select an underlay while a VPN is the default.
    if (!vpnOwner || getNetworkCapabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true) return null
    return allNetworks.filter(::physical).maxByOrNull { network ->
        val caps = getNetworkCapabilities(network)
        when {
            caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) != true -> 0
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) -> 2
            else -> 1
        }
    }
}

internal fun physicalPortalNetwork(context: Context, protect: ((Socket) -> Boolean)? = null): PortalNetwork {
    val cm = context.getSystemService(ConnectivityManager::class.java)
        ?: throw PortalNetworkException(TransportError.PHYSICAL_UNAVAILABLE)
    val network = cm.physicalNetwork(protect != null) ?: throw PortalNetworkException(TransportError.PHYSICAL_UNAVAILABLE)
    return PortalNetwork(
        resolve = { network.getAllByName(it).toList() },
        bind = { network.bindSocket(it) },
        protect = protect,
        current = { cm.physicalNetwork(protect != null) == network },
    )
}
