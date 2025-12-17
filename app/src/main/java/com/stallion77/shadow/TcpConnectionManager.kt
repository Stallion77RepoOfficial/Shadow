package com.stallion77.shadow

import android.net.VpnService
import android.util.Log
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue

/**
 * Manages TCP connections for the VPN
 * Handles connection tracking, packet forwarding, and response routing
 */
class TcpConnectionManager(private val vpnService: VpnService) {
    
    companion object {
        private const val TAG = "TcpConnectionManager"
        private const val CONNECT_TIMEOUT = 10000
        private const val READ_TIMEOUT = 30000
    }
    
    private val connections = ConcurrentHashMap<String, TcpConnection>()
    private val selector = Selector.open()
    private val pendingData = ConcurrentHashMap<String, LinkedBlockingQueue<ByteArray>>()
    
    @Volatile
    private var isRunning = false
    private var selectorThread: Thread? = null
    
    fun start() {
        isRunning = true
        selectorThread = Thread {
            runSelector()
        }.apply {
            name = "TcpSelectorThread"
            start()
        }
        Log.i(TAG, "TCP connection manager started")
    }
    
    fun stop() {
        isRunning = false
        
        // Close all connections
        connections.values.forEach { conn ->
            try {
                conn.channel.close()
            } catch (e: Exception) {
                // Ignore
            }
        }
        connections.clear()
        pendingData.clear()
        
        try {
            selector.wakeup()
            selector.close()
        } catch (e: Exception) {
            Log.e(TAG, "Error closing selector: ${e.message}")
        }
        
        selectorThread?.interrupt()
        selectorThread = null
        
        Log.i(TAG, "TCP connection manager stopped")
    }
    
    /**
     * Process an incoming TCP packet from VPN interface
     * Returns response packets to be written back to VPN interface
     */
    fun processPacket(packet: ByteArray, onResponse: (ByteArray) -> Unit): Boolean {
        try {
            val ipHeaderLen = (packet[0].toInt() and 0x0F) * 4
            if (packet.size < ipHeaderLen + 20) return false
            
            // Extract IP addresses
            val srcIp = extractIpAddress(packet, 12)
            val dstIp = extractIpAddress(packet, 16)
            
            // Extract TCP ports
            val srcPort = ((packet[ipHeaderLen].toInt() and 0xFF) shl 8) or (packet[ipHeaderLen + 1].toInt() and 0xFF)
            val dstPort = ((packet[ipHeaderLen + 2].toInt() and 0xFF) shl 8) or (packet[ipHeaderLen + 3].toInt() and 0xFF)
            
            // TCP flags
            val flags = packet[ipHeaderLen + 13].toInt() and 0xFF
            val isSyn = (flags and 0x02) != 0
            val isAck = (flags and 0x10) != 0
            val isFin = (flags and 0x01) != 0
            val isRst = (flags and 0x04) != 0
            
            val connectionKey = "$srcIp:$srcPort-$dstIp:$dstPort"
            
            // Handle connection lifecycle
            when {
                isSyn && !isAck -> {
                    // New connection request (SYN)
                    handleSyn(connectionKey, srcIp, srcPort, dstIp, dstPort, packet, ipHeaderLen, onResponse)
                }
                isFin || isRst -> {
                    // Connection termination
                    handleClose(connectionKey, srcIp, srcPort, dstIp, dstPort, isFin, onResponse)
                }
                else -> {
                    // Data or ACK
                    handleData(connectionKey, packet, ipHeaderLen, srcIp, srcPort, dstIp, dstPort, onResponse)
                }
            }
            
            return true
        } catch (e: Exception) {
            Log.e(TAG, "Error processing TCP packet: ${e.message}")
            return false
        }
    }
    
    private fun handleSyn(
        key: String, srcIp: String, srcPort: Int, dstIp: String, dstPort: Int,
        packet: ByteArray, ipHeaderLen: Int, onResponse: (ByteArray) -> Unit
    ) {
        Log.d(TAG, "SYN: $key -> $dstIp:$dstPort")
        
        // Create a protected socket channel
        try {
            val channel = SocketChannel.open()
            channel.configureBlocking(false)
            vpnService.protect(channel.socket())
            
            // Extract sequence number
            val seqNum = extractInt(packet, ipHeaderLen + 4)
            
            // Start connecting
            val address = InetSocketAddress(InetAddress.getByName(dstIp), dstPort)
            channel.connect(address)
            
            val connection = TcpConnection(
                channel = channel,
                srcIp = srcIp,
                srcPort = srcPort,
                dstIp = dstIp,
                dstPort = dstPort,
                clientSeq = seqNum + 1,
                serverSeq = (System.currentTimeMillis() and 0xFFFFFFFF).toInt(),
                onResponse = onResponse
            )
            
            connections[key] = connection
            pendingData[key] = LinkedBlockingQueue()
            
            // Register for connect completion
            selector.wakeup()
            channel.register(selector, SelectionKey.OP_CONNECT, key)
            
        } catch (e: Exception) {
            Log.e(TAG, "Error creating connection for $key: ${e.message}")
            // Send RST
            sendRst(srcIp, srcPort, dstIp, dstPort, 0, onResponse)
        }
    }
    
    private fun handleData(
        key: String, packet: ByteArray, ipHeaderLen: Int,
        srcIp: String, srcPort: Int, dstIp: String, dstPort: Int,
        onResponse: (ByteArray) -> Unit
    ) {
        val conn = connections[key]
        if (conn == null) {
            // Connection doesn't exist, send RST
            val seqNum = extractInt(packet, ipHeaderLen + 4)
            sendRst(srcIp, srcPort, dstIp, dstPort, seqNum, onResponse)
            return
        }
        
        val tcpHeaderLen = ((packet[ipHeaderLen + 12].toInt() shr 4) and 0x0F) * 4
        val payloadOffset = ipHeaderLen + tcpHeaderLen
        
        if (payloadOffset < packet.size) {
            // Has payload data
            val payload = packet.copyOfRange(payloadOffset, packet.size)
            
            if (payload.isNotEmpty()) {
                // Queue data for sending to remote
                pendingData[key]?.offer(payload)
                
                // Trigger selector to send data
                selector.wakeup()
                try {
                    conn.channel.register(selector, SelectionKey.OP_WRITE or SelectionKey.OP_READ, key)
                } catch (e: Exception) {
                    Log.e(TAG, "Error registering for write: ${e.message}")
                }
                
                // Send ACK for received data
                conn.clientSeq += payload.size
                sendAck(conn, onResponse)
            }
        }
    }
    
    private fun handleClose(
        key: String, srcIp: String, srcPort: Int, dstIp: String, dstPort: Int,
        isFin: Boolean, onResponse: (ByteArray) -> Unit
    ) {
        Log.d(TAG, "Connection close: $key (FIN=$isFin)")
        
        val conn = connections.remove(key)
        pendingData.remove(key)
        
        conn?.let {
            try {
                it.channel.close()
            } catch (e: Exception) {
                // Ignore
            }
            
            if (isFin) {
                // Send FIN-ACK
                it.clientSeq++
                sendFinAck(it, onResponse)
            }
        }
    }
    
    private fun runSelector() {
        val buffer = ByteBuffer.allocate(65536)
        
        while (isRunning) {
            try {
                val ready = selector.select(100)
                
                if (!isRunning) break
                
                if (ready > 0) {
                    val keys = selector.selectedKeys().iterator()
                    
                    while (keys.hasNext()) {
                        val key = keys.next()
                        keys.remove()
                        
                        if (!key.isValid) continue
                        
                        val connKey = key.attachment() as? String ?: continue
                        val conn = connections[connKey] ?: continue
                        
                        try {
                            when {
                                key.isConnectable -> handleConnect(connKey, conn, key)
                                key.isWritable -> handleWrite(connKey, conn, key)
                                key.isReadable -> handleRead(connKey, conn, buffer, key)
                            }
                        } catch (e: Exception) {
                            Log.e(TAG, "Error handling key for $connKey: ${e.message}")
                            closeConnection(connKey)
                        }
                    }
                }
                
            } catch (e: Exception) {
                if (isRunning) {
                    Log.e(TAG, "Selector error: ${e.message}")
                }
            }
        }
    }
    
    private fun handleConnect(key: String, conn: TcpConnection, selKey: SelectionKey) {
        try {
            if (conn.channel.finishConnect()) {
                Log.d(TAG, "Connected: $key")
                
                // Send SYN-ACK to client
                sendSynAck(conn, conn.onResponse)
                
                // Register for read
                conn.channel.register(selector, SelectionKey.OP_READ, key)
            }
        } catch (e: Exception) {
            Log.e(TAG, "Connect failed for $key: ${e.message}")
            sendRst(conn.srcIp, conn.srcPort, conn.dstIp, conn.dstPort, 0, conn.onResponse)
            closeConnection(key)
        }
    }
    
    private fun handleWrite(key: String, conn: TcpConnection, selKey: SelectionKey) {
        val queue = pendingData[key] ?: return
        
        try {
            while (queue.isNotEmpty()) {
                val data = queue.poll() ?: break
                val buffer = ByteBuffer.wrap(data)
                
                while (buffer.hasRemaining()) {
                    conn.channel.write(buffer)
                }
            }
            
            // Switch back to read mode
            conn.channel.register(selector, SelectionKey.OP_READ, key)
            
        } catch (e: Exception) {
            Log.e(TAG, "Write error for $key: ${e.message}")
            closeConnection(key)
        }
    }
    
    private fun handleRead(key: String, conn: TcpConnection, buffer: ByteBuffer, selKey: SelectionKey) {
        buffer.clear()
        
        try {
            val bytesRead = conn.channel.read(buffer)
            
            when {
                bytesRead > 0 -> {
                    buffer.flip()
                    val data = ByteArray(bytesRead)
                    buffer.get(data)
                    
                    // Build and send TCP packet to VPN interface
                    val responsePacket = buildTcpPacket(
                        srcIp = conn.dstIp,
                        dstIp = conn.srcIp,
                        srcPort = conn.dstPort,
                        dstPort = conn.srcPort,
                        seqNum = conn.serverSeq,
                        ackNum = conn.clientSeq,
                        flags = 0x18, // PSH + ACK
                        payload = data
                    )
                    
                    conn.serverSeq += bytesRead
                    conn.onResponse(responsePacket)
                }
                bytesRead < 0 -> {
                    // Connection closed by remote
                    Log.d(TAG, "Remote closed: $key")
                    sendFinAck(conn, conn.onResponse)
                    closeConnection(key)
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Read error for $key: ${e.message}")
            closeConnection(key)
        }
    }
    
    private fun closeConnection(key: String) {
        connections.remove(key)?.let { conn ->
            try {
                conn.channel.close()
            } catch (e: Exception) {
                // Ignore
            }
        }
        pendingData.remove(key)
    }
    
    private fun sendSynAck(conn: TcpConnection, onResponse: (ByteArray) -> Unit) {
        val packet = buildTcpPacket(
            srcIp = conn.dstIp,
            dstIp = conn.srcIp,
            srcPort = conn.dstPort,
            dstPort = conn.srcPort,
            seqNum = conn.serverSeq,
            ackNum = conn.clientSeq,
            flags = 0x12, // SYN + ACK
            payload = ByteArray(0)
        )
        conn.serverSeq++
        onResponse(packet)
    }
    
    private fun sendAck(conn: TcpConnection, onResponse: (ByteArray) -> Unit) {
        val packet = buildTcpPacket(
            srcIp = conn.dstIp,
            dstIp = conn.srcIp,
            srcPort = conn.dstPort,
            dstPort = conn.srcPort,
            seqNum = conn.serverSeq,
            ackNum = conn.clientSeq,
            flags = 0x10, // ACK
            payload = ByteArray(0)
        )
        onResponse(packet)
    }
    
    private fun sendFinAck(conn: TcpConnection, onResponse: (ByteArray) -> Unit) {
        val packet = buildTcpPacket(
            srcIp = conn.dstIp,
            dstIp = conn.srcIp,
            srcPort = conn.dstPort,
            dstPort = conn.srcPort,
            seqNum = conn.serverSeq,
            ackNum = conn.clientSeq,
            flags = 0x11, // FIN + ACK
            payload = ByteArray(0)
        )
        conn.serverSeq++
        onResponse(packet)
    }
    
    private fun sendRst(srcIp: String, srcPort: Int, dstIp: String, dstPort: Int, ackNum: Int, onResponse: (ByteArray) -> Unit) {
        val packet = buildTcpPacket(
            srcIp = dstIp,
            dstIp = srcIp,
            srcPort = dstPort,
            dstPort = srcPort,
            seqNum = 0,
            ackNum = ackNum,
            flags = 0x14, // RST + ACK
            payload = ByteArray(0)
        )
        onResponse(packet)
    }
    
    private fun buildTcpPacket(
        srcIp: String, dstIp: String,
        srcPort: Int, dstPort: Int,
        seqNum: Int, ackNum: Int,
        flags: Int, payload: ByteArray
    ): ByteArray {
        val ipHeaderLen = 20
        val tcpHeaderLen = 20
        val totalLen = ipHeaderLen + tcpHeaderLen + payload.size
        
        val packet = ByteArray(totalLen)
        
        // IP Header
        packet[0] = 0x45.toByte() // Version + IHL
        packet[1] = 0x00.toByte() // TOS
        packet[2] = ((totalLen shr 8) and 0xFF).toByte()
        packet[3] = (totalLen and 0xFF).toByte()
        packet[4] = 0x00.toByte() // ID
        packet[5] = 0x00.toByte()
        packet[6] = 0x40.toByte() // Flags (DF)
        packet[7] = 0x00.toByte()
        packet[8] = 64.toByte() // TTL
        packet[9] = 6.toByte() // Protocol (TCP)
        
        // Source IP
        val srcParts = srcIp.split(".")
        for (i in 0..3) {
            packet[12 + i] = srcParts[i].toInt().toByte()
        }
        
        // Dest IP
        val dstParts = dstIp.split(".")
        for (i in 0..3) {
            packet[16 + i] = dstParts[i].toInt().toByte()
        }
        
        // IP Checksum
        updateIpChecksum(packet)
        
        // TCP Header
        packet[20] = ((srcPort shr 8) and 0xFF).toByte()
        packet[21] = (srcPort and 0xFF).toByte()
        packet[22] = ((dstPort shr 8) and 0xFF).toByte()
        packet[23] = (dstPort and 0xFF).toByte()
        
        // Sequence number
        packet[24] = ((seqNum shr 24) and 0xFF).toByte()
        packet[25] = ((seqNum shr 16) and 0xFF).toByte()
        packet[26] = ((seqNum shr 8) and 0xFF).toByte()
        packet[27] = (seqNum and 0xFF).toByte()
        
        // ACK number
        packet[28] = ((ackNum shr 24) and 0xFF).toByte()
        packet[29] = ((ackNum shr 16) and 0xFF).toByte()
        packet[30] = ((ackNum shr 8) and 0xFF).toByte()
        packet[31] = (ackNum and 0xFF).toByte()
        
        // Data offset (5 words = 20 bytes) + reserved
        packet[32] = 0x50.toByte()
        
        // Flags
        packet[33] = flags.toByte()
        
        // Window size
        packet[34] = 0xFF.toByte()
        packet[35] = 0xFF.toByte()
        
        // Checksum (calculated later)
        packet[36] = 0x00.toByte()
        packet[37] = 0x00.toByte()
        
        // Urgent pointer
        packet[38] = 0x00.toByte()
        packet[39] = 0x00.toByte()
        
        // Payload
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, packet, 40, payload.size)
        }
        
        // Calculate TCP checksum with pseudo-header
        updateTcpChecksum(packet, srcIp, dstIp)
        
        return packet
    }
    
    private fun updateIpChecksum(packet: ByteArray) {
        packet[10] = 0
        packet[11] = 0
        
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)
        }
        
        while (sum shr 16 != 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        
        val checksum = sum.inv() and 0xFFFF
        packet[10] = (checksum shr 8).toByte()
        packet[11] = (checksum and 0xFF).toByte()
    }
    
    private fun updateTcpChecksum(packet: ByteArray, srcIp: String, dstIp: String) {
        // TCP checksum with pseudo-header
        val tcpLen = packet.size - 20
        
        var sum = 0
        
        // Pseudo-header
        val srcParts = srcIp.split(".")
        val dstParts = dstIp.split(".")
        
        sum += (srcParts[0].toInt() shl 8) + srcParts[1].toInt()
        sum += (srcParts[2].toInt() shl 8) + srcParts[3].toInt()
        sum += (dstParts[0].toInt() shl 8) + dstParts[1].toInt()
        sum += (dstParts[2].toInt() shl 8) + dstParts[3].toInt()
        sum += 6 // TCP protocol
        sum += tcpLen
        
        // TCP header + data
        packet[36] = 0
        packet[37] = 0
        
        for (i in 20 until packet.size step 2) {
            val word = if (i + 1 < packet.size) {
                ((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)
            } else {
                (packet[i].toInt() and 0xFF) shl 8
            }
            sum += word
        }
        
        while (sum shr 16 != 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        
        val checksum = sum.inv() and 0xFFFF
        packet[36] = (checksum shr 8).toByte()
        packet[37] = (checksum and 0xFF).toByte()
    }
    
    private fun extractIpAddress(packet: ByteArray, offset: Int): String {
        return "${packet[offset].toInt() and 0xFF}.${packet[offset + 1].toInt() and 0xFF}.${packet[offset + 2].toInt() and 0xFF}.${packet[offset + 3].toInt() and 0xFF}"
    }
    
    private fun extractInt(packet: ByteArray, offset: Int): Int {
        return ((packet[offset].toInt() and 0xFF) shl 24) or
               ((packet[offset + 1].toInt() and 0xFF) shl 16) or
               ((packet[offset + 2].toInt() and 0xFF) shl 8) or
               (packet[offset + 3].toInt() and 0xFF)
    }
    
    data class TcpConnection(
        val channel: SocketChannel,
        val srcIp: String,
        val srcPort: Int,
        val dstIp: String,
        val dstPort: Int,
        var clientSeq: Int,
        var serverSeq: Int,
        val onResponse: (ByteArray) -> Unit
    )
}
