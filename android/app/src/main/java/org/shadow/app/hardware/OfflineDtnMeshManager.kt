package org.shadow.app.hardware

import android.util.Base64
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.shadow.app.bridge.ShadowCoreBridge
import org.shadow.app.runBestEffort
import org.shadow.app.security.ShadowDebugTrace
import org.shadow.app.security.ShadowDispatchers
import org.shadow.app.security.VaultSessionManager
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.MulticastSocket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Off-Grid Blackout DTN Mesh Transport (`OfflineDtnMeshManager`):
 * Exchanges strictly encrypted `4,096 B` uniform wire bundles across nearby peers over
 * local LAN UDP Multicast (`239.255.77.88:47788`) or direct local-mesh unicast peer endpoints
 * with ZERO internet connectivity and ZERO cleartext metadata!
 */
object OfflineDtnMeshManager {
    private const val MULTICAST_GROUP = "239.255.77.88"
    private const val DEFAULT_MESH_PORT = 47788
    private val MAGIC = byteArrayOf('S'.code.toByte(), 'D'.code.toByte(), 'T'.code.toByte(), 'N'.code.toByte())

    private val running = AtomicBoolean(false)
    private val rxBundles = AtomicInteger(0)
    private val txBundles = AtomicInteger(0)
    private var listenerJob: Job? = null
    @Volatile
    private var activePort: Int = DEFAULT_MESH_PORT
    @Volatile
    private var peerUnicastTargets: List<Pair<String, Int>> = emptyList()

    fun isRunning(): Boolean = running.get()
    fun rxCount(): Int = rxBundles.get()
    fun txCount(): Int = txBundles.get()

    fun configurePeerTargets(endpointsCsv: String) {
        peerUnicastTargets = endpointsCsv.split(",")
            .map { it.trim() }
            .filter { it.contains(":") }
            .mapNotNull { ep ->
                val idx = ep.lastIndexOf(':')
                val host = ep.substring(0, idx).trim()
                val port = ep.substring(idx + 1).trim().toIntOrNull()
                if (host.isNotEmpty() && port != null && port in 1..65535) host to port else null
            }
        ShadowDebugTrace.net("DTN_MESH", "configurePeers", "count=${peerUnicastTargets.size}")
    }

    fun start(scope: CoroutineScope, listenPort: Int = DEFAULT_MESH_PORT) {
        if (!VaultSessionManager.isUnlocked()) return
        if (!running.compareAndSet(false, true)) return
        activePort = listenPort
        ShadowDebugTrace.net("DTN_MESH", "start", "port=$listenPort")

        listenerJob = scope.launch(Dispatchers.IO) {
            var socket: DatagramSocket? = null
            try {
                socket = runCatching {
                    MulticastSocket(listenPort).apply {
                        reuseAddress = true
                        runBestEffort("dtn_join_mcast") {
                            joinGroup(InetAddress.getByName(MULTICAST_GROUP))
                        }
                        soTimeout = 1500
                    }
                }.getOrElse {
                    DatagramSocket(listenPort).apply {
                        reuseAddress = true
                        soTimeout = 1500
                    }
                }
                val buf = ByteArray(8192)
                while (isActive && running.get() && VaultSessionManager.isUnlocked()) {
                    val pkt = DatagramPacket(buf, buf.size)
                    try {
                        socket.receive(pkt)
                        val len = pkt.length
                        if (len > MAGIC.size + 64 &&
                            buf[0] == MAGIC[0] && buf[1] == MAGIC[1] &&
                            buf[2] == MAGIC[2] && buf[3] == MAGIC[3]
                        ) {
                            val payload = buf.copyOfRange(MAGIC.size, len)
                            val b64 = Base64.encodeToString(payload, Base64.NO_WRAP)
                            val ingested = rxBundles.incrementAndGet()
                            ShadowDebugTrace.net("DTN_MESH", "rx_bundle", "bytes=${payload.size} total=$ingested")
                            scope.launch(ShadowDispatchers.CryptoIo) {
                                ShadowCoreBridge.ingestDtnMeshBundle(b64)
                            }
                        }
                    } catch (_: java.net.SocketTimeoutException) {
                        // Periodic loop tick
                    }
                }
            } catch (t: Throwable) {
                ShadowDebugTrace.bestEffortCatch("dtn_mesh_loop", t)
            } finally {
                runBestEffort("dtn_close_sock") { socket?.close() }
                running.set(false)
            }
        }
    }

    /** Broadcast one encrypted DTN bundle (Base64 from Rust `exportDtnMeshBundle`) over LAN multicast + unicast peers. */
    fun broadcastBundleBytes(bundleBytes: ByteArray): Boolean {
        if (!VaultSessionManager.isUnlocked() || bundleBytes.isEmpty() || bundleBytes.size > 7500) {
            return false
        }
        val framed = ByteArray(MAGIC.size + bundleBytes.size)
        System.arraycopy(MAGIC, 0, framed, 0, MAGIC.size)
        System.arraycopy(bundleBytes, 0, framed, MAGIC.size, bundleBytes.size)
        return try {
            DatagramSocket().use { sock ->
                sock.broadcast = true
                // 1. Send to local LAN multicast group
                runBestEffort("dtn_send_mcast") {
                    val mAddr = InetAddress.getByName(MULTICAST_GROUP)
                    sock.send(DatagramPacket(framed, framed.size, mAddr, activePort))
                }
                // 2. Send to any explicit peer mesh targets (e.g., sibling QEMU VM port-forwarded bridge)
                for ((host, port) in peerUnicastTargets) {
                    runBestEffort("dtn_send_unicast_$host:$port") {
                        val addr = InetAddress.getByName(host)
                        sock.send(DatagramPacket(framed, framed.size, addr, port))
                    }
                }
            }
            val n = txBundles.incrementAndGet()
            ShadowDebugTrace.net("DTN_MESH", "tx_bundle", "bytes=${bundleBytes.size} total=$n")
            true
        } catch (t: Throwable) {
            ShadowDebugTrace.bestEffortCatch("dtn_broadcast", t)
            false
        }
    }

    fun stop() {
        running.set(false)
        listenerJob?.cancel()
        listenerJob = null
        ShadowDebugTrace.net("DTN_MESH", "stop")
    }
}
