package org.shadow.app.hardware

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.WifiManager
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pManager
import android.os.Looper
import android.util.Base64
import androidx.core.content.ContextCompat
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
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Off-Grid Blackout DTN Mesh Transport (`OfflineDtnMeshManager` — Phase 4.4 `Y8` Hardened):
 *
 * 1. **Hardware Multicast (`WifiManager.MulticastLock`):** Explicitly acquires Android's Wi-Fi
 *    multicast hardware filter lock while listening (guaranteed `finally` release!).
 * 2. **Zero Static Fingerprint Wire Framing:** Replaces static plaintext `"SDTN"` header with an
 *    hourly-rotating keyed 8-byte HMAC-SHA256 tag (accepting `±1 hour` clock skew) + uniform
 *    `4,352 B` padded frames (`8 B tag || 2 B payload_len || payload || CSPRNG pad`)!
 * 3. **Real Router-Less Wi-Fi Direct (`WifiP2pManager`):** Discovers nearby peers, forms a P2P
 *    group without any Wi-Fi router or cellular tower, and exchanges framed encrypted DTN bundles
 *    over TCP (`192.168.49.1:47789`)!
 */
object OfflineDtnMeshManager {
    private const val MULTICAST_GROUP = "239.255.77.88"
    private const val DEFAULT_MESH_PORT = 47788
    private const val WIFI_DIRECT_TCP_PORT = 47789
    private const val TAG_LEN = 8
    private const val LEN_PREFIX_BYTES = 2
    private const val UNIFORM_FRAME_BYTES = 4352
    private const val MAX_PAYLOAD_BYTES = UNIFORM_FRAME_BYTES - TAG_LEN - LEN_PREFIX_BYTES
    private const val DEFAULT_MESH_KEY_HEX =
        "534841444f575f4f4d4547415f44544e5f4d4553485f4b45595f56325f32303237"

    private val rng = SecureRandom()
    private val running = AtomicBoolean(false)
    private val p2pActive = AtomicBoolean(false)
    private val rxBundles = AtomicInteger(0)
    private val txBundles = AtomicInteger(0)
    private var listenerJob: Job? = null
    private var p2pServerJob: Job? = null
    private var p2pManager: WifiP2pManager? = null
    private var p2pChannel: WifiP2pManager.Channel? = null
    private var p2pReceiver: BroadcastReceiver? = null
    private var p2pContextRef: java.lang.ref.WeakReference<Context>? = null
    @Volatile
    private var p2pGroupOwnerAddress: InetAddress? = null
    @Volatile
    private var p2pPeerCount: Int = 0
    @Volatile
    private var activePort: Int = DEFAULT_MESH_PORT
    @Volatile
    private var peerUnicastTargets: List<Pair<String, Int>> = emptyList()
    @Volatile
    private var channelKeyBytes: ByteArray = hexToBytes(DEFAULT_MESH_KEY_HEX)

    fun isRunning(): Boolean = running.get()
    fun isWifiDirectActive(): Boolean = p2pActive.get()
    fun wifiDirectPeerCount(): Int = p2pPeerCount
    fun rxCount(): Int = rxBundles.get()
    fun txCount(): Int = txBundles.get()

    fun configureChannelKeyHex(hex: String) {
        val parsed = hexToBytes(hex.trim())
        if (parsed.size >= 16) {
            channelKeyBytes = parsed
        }
    }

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

    /** Compute an hourly-rotating keyed 8-byte tag hiding `"SDTN"` from passive LAN observers. */
    internal fun computeHourlyTag(
        key: ByteArray,
        hourBucket: Long,
        nonceAndLen: ByteArray,
    ): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        mac.update("LOCALTOOLS-DTN-TAG-v2".toByteArray(Charsets.US_ASCII))
        for (shift in 56 downTo 0 step 8) {
            mac.update(((hourBucket ushr shift) and 0xFFL).toByte())
        }
        mac.update(nonceAndLen)
        return mac.doFinal().copyOf(TAG_LEN)
    }

    /** Pack an encrypted DTN bundle into a uniform `4,352 B` padded frame with hourly rotating keyed tag. */
    fun frameUniformBundle(
        bundleBytes: ByteArray,
        nowUnixSecs: Long = System.currentTimeMillis() / 1000L,
        key: ByteArray = channelKeyBytes,
    ): ByteArray? {
        if (bundleBytes.isEmpty() || bundleBytes.size > MAX_PAYLOAD_BYTES) return null
        val frame = ByteArray(UNIFORM_FRAME_BYTES)
        val lenHi = ((bundleBytes.size ushr 8) and 0xFF).toByte()
        val lenLo = (bundleBytes.size and 0xFF).toByte()
        frame[TAG_LEN] = lenHi
        frame[TAG_LEN + 1] = lenLo
        System.arraycopy(bundleBytes, 0, frame, TAG_LEN + LEN_PREFIX_BYTES, bundleBytes.size)
        val padStart = TAG_LEN + LEN_PREFIX_BYTES + bundleBytes.size
        if (padStart < frame.size) {
            val pad = ByteArray(frame.size - padStart)
            rng.nextBytes(pad)
            System.arraycopy(pad, 0, frame, padStart, pad.size)
        }
        val bodySlice = frame.copyOfRange(TAG_LEN, frame.size)
        val tag = computeHourlyTag(key, nowUnixSecs / 3600L, bodySlice)
        System.arraycopy(tag, 0, frame, 0, TAG_LEN)
        return frame
    }

    /** Verify hourly rotating keyed tag (`±1 hour` skew) and unpack the original encrypted DTN bundle. */
    fun unframeUniformBundle(
        frame: ByteArray,
        nowUnixSecs: Long = System.currentTimeMillis() / 1000L,
        key: ByteArray = channelKeyBytes,
    ): ByteArray? {
        if (frame.size != UNIFORM_FRAME_BYTES) return null
        val receivedTag = frame.copyOfRange(0, TAG_LEN)
        val bodySlice = frame.copyOfRange(TAG_LEN, frame.size)
        val currentHour = nowUnixSecs / 3600L
        var matched = false
        for (delta in -1L..1L) {
            val expected = computeHourlyTag(key, currentHour + delta, bodySlice)
            if (constantTimeEquals(receivedTag, expected)) {
                matched = true
                break
            }
        }
        if (!matched) return null
        val payloadLen = ((frame[TAG_LEN].toInt() and 0xFF) shl 8) or (frame[TAG_LEN + 1].toInt() and 0xFF)
        if (payloadLen <= 0 || payloadLen > MAX_PAYLOAD_BYTES) return null
        return frame.copyOfRange(TAG_LEN + LEN_PREFIX_BYTES, TAG_LEN + LEN_PREFIX_BYTES + payloadLen)
    }

    private fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }

    /** Start DTN UDP multicast listener (acquiring hardware `WifiManager.MulticastLock` when `context` is provided) + optional Wi-Fi Direct! */
    fun start(
        scope: CoroutineScope,
        listenPort: Int = DEFAULT_MESH_PORT,
        context: Context? = null,
        enableWifiDirect: Boolean = true,
    ) {
        if (!VaultSessionManager.isUnlocked()) return
        if (!running.compareAndSet(false, true)) return
        activePort = listenPort
        ShadowDebugTrace.net("DTN_MESH", "start", "port=$listenPort wifiDirect=$enableWifiDirect")

        if (context != null && enableWifiDirect) {
            startWifiDirectPeerMesh(context.applicationContext, scope)
        }

        listenerJob = scope.launch(Dispatchers.IO) {
            var socket: DatagramSocket? = null
            var multicastLock: WifiManager.MulticastLock? = null
            try {
                // Y8: Acquire hardware Wi-Fi MulticastLock so Android NIC actually delivers LAN multicast packets!
                if (context != null) {
                    runBestEffort("dtn_acquire_mlock") {
                        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                        multicastLock = wm?.createMulticastLock("localtools_dtn_mlock")?.apply {
                            setReferenceCounted(false)
                            acquire()
                        }
                    }
                }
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
                        if (len == UNIFORM_FRAME_BYTES) {
                            val frame = buf.copyOfRange(0, len)
                            val payload = unframeUniformBundle(frame)
                            if (payload != null) {
                                ingestValidatedDtnPayload(scope, payload, "udp_mcast")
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
                runBestEffort("dtn_release_mlock") {
                    val ml = multicastLock
                    if (ml != null && ml.isHeld) ml.release()
                }
                running.set(false)
            }
        }
    }

    private fun ingestValidatedDtnPayload(scope: CoroutineScope, payload: ByteArray, via: String) {
        val b64 = Base64.encodeToString(payload, Base64.NO_WRAP)
        val ingested = rxBundles.incrementAndGet()
        ShadowDebugTrace.net("DTN_MESH", "rx_bundle", "via=$via bytes=${payload.size} total=$ingested")
        scope.launch(ShadowDispatchers.NetworkSyncIo) {
            ShadowCoreBridge.ingestDtnMeshBundle(b64)
        }
    }

    /**
     * Real Router-Less Android Wi-Fi Direct (`WifiP2pManager`) Peer Mesh (`Y8`):
     * Discovers nearby Android phones with ZERO Wi-Fi router / cellular tower and exchanges uniform
     * keyed DTN bundles over Group Owner TCP (`192.168.49.1:47789`).
     */
    @SuppressLint("MissingPermission")
    private fun startWifiDirectPeerMesh(appCtx: Context, scope: CoroutineScope) {
        runBestEffort("dtn_p2p_init") {
            val mgr = appCtx.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager ?: return@runBestEffort
            val chan = mgr.initialize(appCtx, Looper.getMainLooper()) {
                p2pActive.set(false)
            }
            p2pManager = mgr
            p2pChannel = chan
            p2pContextRef = java.lang.ref.WeakReference(appCtx)

            val receiver = object : BroadcastReceiver() {
                override fun onReceive(ctx: Context?, intent: Intent?) {
                    if (!running.get() || !VaultSessionManager.isUnlocked()) return
                    when (intent?.action) {
                        WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION -> {
                            runBestEffort("dtn_p2p_req_peers") {
                                mgr.requestPeers(chan) { peerList ->
                                    val peers = peerList?.deviceList?.toList().orEmpty()
                                    p2pPeerCount = peers.size
                                    ShadowDebugTrace.net("DTN_P2P", "peers_found", "count=${peers.size}")
                                    val available = peers.firstOrNull { it.status == WifiP2pDevice.AVAILABLE }
                                    if (available != null && p2pGroupOwnerAddress == null) {
                                        val cfg = WifiP2pConfig().apply {
                                            deviceAddress = available.deviceAddress
                                        }
                                        runBestEffort("dtn_p2p_connect") {
                                            mgr.connect(chan, cfg, object : WifiP2pManager.ActionListener {
                                                override fun onSuccess() {
                                                    ShadowDebugTrace.net("DTN_P2P", "connect_initiated")
                                                }
                                                override fun onFailure(reason: Int) {
                                                    ShadowDebugTrace.net("DTN_P2P", "connect_fail", "reason=$reason")
                                                }
                                            })
                                        }
                                    }
                                }
                            }
                        }
                        WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION -> {
                            runBestEffort("dtn_p2p_conn_info") {
                                mgr.requestConnectionInfo(chan) { info ->
                                    if (info != null && info.groupFormed) {
                                        p2pGroupOwnerAddress = info.groupOwnerAddress
                                        ShadowDebugTrace.net(
                                            "DTN_P2P",
                                            "group_formed",
                                            "isGo=${info.isGroupOwner} go=${info.groupOwnerAddress?.hostAddress}"
                                        )
                                        if (info.isGroupOwner) {
                                            startWifiDirectTcpServer(scope)
                                        }
                                    } else {
                                        p2pGroupOwnerAddress = null
                                    }
                                }
                            }
                        }
                    }
                }
            }
            val filter = IntentFilter().apply {
                addAction(WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION)
                addAction(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION)
                addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)
            }
            ContextCompat.registerReceiver(appCtx, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
            p2pReceiver = receiver
            p2pActive.set(true)

            mgr.discoverPeers(chan, object : WifiP2pManager.ActionListener {
                override fun onSuccess() {
                    ShadowDebugTrace.net("DTN_P2P", "discover_ok")
                }
                override fun onFailure(reason: Int) {
                    ShadowDebugTrace.net("DTN_P2P", "discover_fail", "reason=$reason")
                }
            })
        }
    }

    private fun startWifiDirectTcpServer(scope: CoroutineScope) {
        if (p2pServerJob?.isActive == true) return
        p2pServerJob = scope.launch(Dispatchers.IO) {
            var server: ServerSocket? = null
            try {
                server = ServerSocket().apply {
                    reuseAddress = true
                    bind(InetSocketAddress(WIFI_DIRECT_TCP_PORT))
                    soTimeout = 2000
                }
                while (isActive && running.get() && VaultSessionManager.isUnlocked()) {
                    val client = try {
                        server.accept()
                    } catch (_: java.net.SocketTimeoutException) {
                        null
                    } ?: continue
                    runBestEffort("dtn_p2p_rx_client") {
                        client.use { sock ->
                            sock.soTimeout = 3000
                            val dis = DataInputStream(sock.getInputStream())
                            val frame = ByteArray(UNIFORM_FRAME_BYTES)
                            dis.readFully(frame)
                            val payload = unframeUniformBundle(frame)
                            if (payload != null) {
                                ingestValidatedDtnPayload(scope, payload, "wifi_direct_tcp")
                            }
                        }
                    }
                }
            } catch (t: Throwable) {
                ShadowDebugTrace.bestEffortCatch("dtn_p2p_tcp_server", t)
            } finally {
                runBestEffort("dtn_p2p_close_server") { server?.close() }
            }
        }
    }

    /**
     * Broadcast one encrypted DTN bundle over LAN multicast, explicit unicast peers, AND
     * active router-less Wi-Fi Direct Group Owner TCP (`192.168.49.1:47789`) using uniform keyed frames!
     */
    fun broadcastBundleBytes(bundleBytes: ByteArray): Boolean {
        if (!VaultSessionManager.isUnlocked()) return false
        val framed = frameUniformBundle(bundleBytes) ?: return false
        return try {
            DatagramSocket().use { sock ->
                sock.broadcast = true
                // 1. Local LAN multicast group
                runBestEffort("dtn_send_mcast") {
                    val mAddr = InetAddress.getByName(MULTICAST_GROUP)
                    sock.send(DatagramPacket(framed, framed.size, mAddr, activePort))
                }
                // 2. Explicit peer mesh targets (e.g., sibling QEMU VM bridge)
                for ((host, port) in peerUnicastTargets) {
                    runBestEffort("dtn_send_unicast_$host:$port") {
                        val addr = InetAddress.getByName(host)
                        sock.send(DatagramPacket(framed, framed.size, addr, port))
                    }
                }
            }
            // 3. Router-less Wi-Fi Direct Group Owner TCP delivery (when connected!)
            val goAddr = p2pGroupOwnerAddress
            if (goAddr != null) {
                runBestEffort("dtn_p2p_tx_tcp") {
                    Socket().use { s ->
                        s.connect(InetSocketAddress(goAddr, WIFI_DIRECT_TCP_PORT), 2500)
                        val dos = DataOutputStream(s.getOutputStream())
                        dos.write(framed)
                        dos.flush()
                    }
                }
            }
            val n = txBundles.incrementAndGet()
            ShadowDebugTrace.net("DTN_MESH", "tx_bundle", "bytes=${bundleBytes.size} uniform=${framed.size} total=$n")
            true
        } catch (t: Throwable) {
            ShadowDebugTrace.bestEffortCatch("dtn_broadcast", t)
            false
        }
    }

    fun stop() {
        running.set(false)
        p2pActive.set(false)
        p2pGroupOwnerAddress = null
        p2pPeerCount = 0
        listenerJob?.cancel()
        listenerJob = null
        p2pServerJob?.cancel()
        p2pServerJob = null
        val ctx = p2pContextRef?.get()
        val rec = p2pReceiver
        if (ctx != null && rec != null) {
            runBestEffort("dtn_p2p_unreg") { ctx.unregisterReceiver(rec) }
        }
        p2pReceiver = null
        p2pContextRef = null
        val mgr = p2pManager
        val chan = p2pChannel
        if (mgr != null && chan != null) {
            runBestEffort("dtn_p2p_stop_disc") { mgr.stopPeerDiscovery(chan, null) }
            runBestEffort("dtn_p2p_rm_grp") { mgr.removeGroup(chan, null) }
        }
        p2pManager = null
        p2pChannel = null
        ShadowDebugTrace.net("DTN_MESH", "stop")
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.filter { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
        if (clean.length < 2) return ByteArray(0)
        val len = clean.length / 2
        val out = ByteArray(len)
        for (i in 0 until len) {
            out[i] = clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }
}
