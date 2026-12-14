// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

/**
 * Minimal dependency-free IPv4/IPv6 address and prefix handling for profile phase validation
 * (docs/design/09 §2.3, §5.2; docs/design/03 §3.5). No name resolution is ever performed.
 */
class IpPrefix(val family: Int, val bytes: ByteArray, val prefix: Int) {
    fun mask(): ByteArray {
        val out = ByteArray(bytes.size)
        for (i in bytes.indices) {
            val bitsInByte = (prefix - i * 8).coerceIn(0, 8)
            val mask = if (bitsInByte == 0) 0 else (0xFF shl (8 - bitsInByte)) and 0xFF
            out[i] = (bytes[i].toInt() and mask).toByte()
        }
        return out
    }

    fun contains(address: ByteArray): Boolean {
        if (address.size != bytes.size) return false
        val m = mask()
        for (i in bytes.indices) {
            val bitsInByte = (prefix - i * 8).coerceIn(0, 8)
            val mask = if (bitsInByte == 0) 0 else (0xFF shl (8 - bitsInByte)) and 0xFF
            if ((address[i].toInt() and mask) != (m[i].toInt() and 0xFF)) return false
        }
        return true
    }

    fun containsPrefix(other: IpPrefix): Boolean = family == other.family && prefix <= other.prefix && contains(other.mask())

    fun overlaps(other: IpPrefix): Boolean = family == other.family && (contains(other.mask()) || other.contains(mask()))

    val isDefaultRoute: Boolean get() = prefix == 0

    companion object {
        fun of(text: String): IpPrefix? = Ip.parseCidr(text)
    }
}

object Ip {
    const val FAMILY_V4 = 4
    const val FAMILY_V6 = 6

    val OVERLAY_V4: IpPrefix = parseCidr("100.64.0.0/10")!!
    val OVERLAY_V6: IpPrefix = parseCidr("fd7a:115c:a1e0::/48")!!
    val LINK_LOCAL_V4: IpPrefix = parseCidr("169.254.0.0/16")!!
    val DEFAULT_V4: IpPrefix = parseCidr("0.0.0.0/0")!!
    val DEFAULT_V6: IpPrefix = parseCidr("::/0")!!
    val LAN_V4: List<IpPrefix> = listOf(
        parseCidr("10.0.0.0/8")!!, parseCidr("172.16.0.0/12")!!, parseCidr("192.168.0.0/16")!!,
    )
    val LOOPBACK_V4: IpPrefix = parseCidr("127.0.0.0/8")!!
    val LOOPBACK_V6: IpPrefix = parseCidr("::1/128")!!

    fun parseAddress(text: String): ByteArray? {
        val t = text.trim()
        if (t.isEmpty()) return null
        if (t.contains(':')) return parseIpv6(t)
        if (t.contains('/') || t.contains('%')) return null
        return parseIpv4(t)
    }

    fun parseCidr(text: String): IpPrefix? {
        val t = text.trim()
        val slash = t.indexOf('/')
        val addrPart = if (slash < 0) t else t.substring(0, slash)
        val addr = parseAddress(addrPart) ?: return null
        val maxBits = if (addr.size == 4) 32 else 128
        val prefix = if (slash < 0) {
            maxBits
        } else {
            val p = t.substring(slash + 1)
            if (p.isEmpty() || p.length > 3 || !p.all { it.isDigit() }) return null
            val v = p.toIntOrNull() ?: return null
            if (v !in 0..maxBits) return null
            v
        }
        return IpPrefix(if (addr.size == 4) FAMILY_V4 else FAMILY_V6, addr, prefix)
    }

    fun familyOf(address: ByteArray): Int = if (address.size == 4) FAMILY_V4 else FAMILY_V6

    fun sameAddress(a: ByteArray, b: ByteArray): Boolean = a.contentEquals(b)

    /** Parses with optional /prefix suffix; returns (address bytes, prefix length or null). */
    fun parseAddressOrCidr(text: String): Pair<ByteArray, Int?>? {
        val p = parseCidr(text) ?: return null
        return p.bytes to if (text.contains('/')) p.prefix else null
    }

    fun parseIpv4(text: String): ByteArray? {
        val parts = text.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0..3) {
            val p = parts[i]
            if (p.isEmpty() || p.length > 3 || !p.all { it.isDigit() }) return null
            if (p.length > 1 && p.startsWith("0")) return null
            val v = p.toIntOrNull() ?: return null
            if (v !in 0..255) return null
            out[i] = v.toByte()
        }
        return out
    }

    fun parseIpv6(text: String): ByteArray? {
        if (text.isEmpty() || text.contains('%')) return null
        val doubleColon = text.indexOf("::")
        if (doubleColon >= 0 && text.indexOf("::", doubleColon + 2) >= 0) return null
        val head: List<String>
        val tail: List<String>
        if (doubleColon >= 0) {
            val left = text.substring(0, doubleColon)
            val right = text.substring(doubleColon + 2)
            head = if (left.isEmpty()) emptyList() else left.split(':')
            tail = if (right.isEmpty()) emptyList() else right.split(':')
            if (head.size + tail.size > 7) return null
        } else {
            head = text.split(':')
            tail = emptyList()
            if (head.size != 8) return null
        }
        val values = ArrayList<Int>(8)
        for (g in head) {
            val v = parseHextet(g) ?: return null
            values.add(v)
        }
        if (doubleColon >= 0) {
            repeat(8 - head.size - tail.size) { values.add(0) }
        }
        for (g in tail) {
            val v = parseHextet(g) ?: return null
            values.add(v)
        }
        if (values.size != 8) return null
        val out = ByteArray(16)
        for (i in 0..7) {
            out[i * 2] = ((values[i] ushr 8) and 0xFF).toByte()
            out[i * 2 + 1] = (values[i] and 0xFF).toByte()
        }
        return out
    }

    private fun parseHextet(g: String): Int? {
        if (g.isEmpty() || g.length > 4) return null
        var v = 0
        for (c in g) {
            val d = when (c) {
                in '0'..'9' -> c - '0'
                in 'a'..'f' -> c - 'a' + 10
                in 'A'..'F' -> c - 'A' + 10
                else -> return null
            }
            v = v * 16 + d
        }
        return v
    }

    /** RFC 5952-style canonical text (used for diagnostics and display only). */
    fun format(address: ByteArray): String {
        if (address.size == 4) return address.joinToString(".") { (it.toInt() and 0xFF).toString() }
        if (address.size != 16) return ""
        val groups = IntArray(8) { ((address[it * 2].toInt() and 0xFF) shl 8) or (address[it * 2 + 1].toInt() and 0xFF) }
        var bestStart = -1
        var bestLen = 0
        var i = 0
        while (i < 8) {
            if (groups[i] == 0) {
                var j = i
                while (j < 8 && groups[j] == 0) j++
                if (j - i > bestLen && j - i >= 2) {
                    bestStart = i
                    bestLen = j - i
                }
                i = j
            } else i++
        }
        val sb = StringBuilder()
        i = 0
        while (i < 8) {
            if (i == bestStart) {
                sb.append("::")
                i += bestLen
                continue
            }
            if (sb.isNotEmpty() && !sb.endsWith(":")) sb.append(':')
            sb.append(groups[i].toString(16))
            i++
        }
        return sb.toString()
    }

    /** True when the address is a valid adopted overlay address inside the supported prefixes. */
    fun isOverlayAddress(address: ByteArray): Boolean = when (address.size) {
        4 -> OVERLAY_V4.contains(address)
        16 -> OVERLAY_V6.contains(address)
        else -> false
    }
}
