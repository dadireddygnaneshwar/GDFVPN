package com.netpulse.guard.monitor

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import com.netpulse.guard.model.NetworkKind
import com.netpulse.guard.model.NetworkSnapshot
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.Inet4Address
import java.net.Inet6Address

class NetworkStateMonitor(
    context: Context,
    private val onNetworkChanged: (NetworkSnapshot) -> Unit = {}
) {
    private val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    private val _snapshot = MutableStateFlow(readCurrentSnapshot())
    val snapshot: StateFlow<NetworkSnapshot> = _snapshot.asStateFlow()

    private var registered = false

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { refresh() }
        override fun onLost(network: Network) { refresh() }
        override fun onCapabilitiesChanged(network: Network, nc: NetworkCapabilities) { refresh() }
        override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) { refresh() }
    }

    fun start() {
        if (registered) return
        registered = runCatching {
            cm.registerDefaultNetworkCallback(callback)
            true
        }.getOrDefault(false)
        refresh()
    }

    fun stop() {
        if (!registered) return
        runCatching { cm.unregisterNetworkCallback(callback) }
        registered = false
    }

    fun refresh(): NetworkSnapshot {
        val snap = readCurrentSnapshot()
        _snapshot.value = snap
        onNetworkChanged(snap)
        return snap
    }

    private fun readCurrentSnapshot(): NetworkSnapshot {
        val activeNet = cm.activeNetwork
            ?: return NetworkSnapshot(kind = NetworkKind.OFFLINE, label = "Offline")
        val caps = cm.getNetworkCapabilities(activeNet)
        val lp = cm.getLinkProperties(activeNet)

        // Exclude our own VPN interface when inspecting physical transport & system DNS
        val underlying = findPhysicalNetwork(caps)
        val physicalNet = underlying ?: activeNet
        val pCaps = if (physicalNet != activeNet) cm.getNetworkCapabilities(physicalNet) else caps
        val pLp = if (physicalNet != activeNet) cm.getLinkProperties(physicalNet) else lp

        val kind = when {
            pCaps == null -> NetworkKind.OFFLINE
            pCaps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                pCaps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> NetworkKind.WIFI
            pCaps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetworkKind.CELLULAR
            else -> NetworkKind.WIFI
        }

        val isMetered = pCaps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
        val isRoaming = pCaps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING) == false
        val label = when (kind) {
            NetworkKind.OFFLINE -> "Offline"
            NetworkKind.WIFI -> if (isMetered) "Wi-Fi (Metered)" else "Wi-Fi"
            NetworkKind.CELLULAR -> if (isRoaming) "Mobile (Roaming)" else "Mobile Data"
        }

        val dnsV4 = ArrayList<String>(2)
        val dnsV6 = ArrayList<String>(2)
        pLp?.dnsServers?.forEach { addr ->
            val host = addr.hostAddress ?: return@forEach
            if (host == "10.111.222.2") return@forEach
            if (addr is Inet4Address) dnsV4.add(host)
            else if (addr is Inet6Address) dnsV6.add(host.substringBefore('%'))
        }

        val privateDnsActive = pLp?.isPrivateDnsActive == true
        val privateDnsHost = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pLp?.privateDnsServerName
        } else null

        return NetworkSnapshot(
            kind = kind,
            label = label,
            isMetered = isMetered,
            isRoaming = isRoaming,
            systemDnsV4 = dnsV4,
            systemDnsV6 = dnsV6,
            isPrivateDnsActive = privateDnsActive,
            privateDnsServerName = privateDnsHost,
            underlyingNetwork = if (physicalNet != activeNet || caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true) physicalNet else null
        )
    }

    @Suppress("DEPRECATION")
    private fun findPhysicalNetwork(activeCaps: NetworkCapabilities?): Network? {
        if (activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true) return null
        var best: Network? = null
        for (n in cm.allNetworks) {
            val nc = cm.getNetworkCapabilities(n) ?: continue
            if (nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            if (nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                return n
            }
            if (best == null && nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                best = n
            }
        }
        return best
    }
}
