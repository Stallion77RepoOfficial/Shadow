package com.stallion77.shadow

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

class ShadowVpnService : VpnService() {
    
    companion object {
        private const val TAG = "ShadowVpnService"
        private const val CHANNEL_ID = "shadow_vpn_channel"
        private const val NOTIFICATION_ID = 1
        private const val VPN_ADDRESS = "10.0.0.2"
        private const val VPN_ROUTE = "0.0.0.0"
        private const val VPN_MTU = 1500
        
        const val ACTION_STOP = "com.stallion77.shadow.STOP_VPN"
        
        @Volatile
        var isServiceRunning = false
            private set
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private val isRunning = AtomicBoolean(false)
    private val engine = ShadowEngine()
    private var vpnThread: Thread? = null
    private var tcpManager: TcpConnectionManager? = null
    private var vpnOutput: FileOutputStream? = null
    private val outputLock = Any()

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Log.d(TAG, "onStartCommand: action=${intent?.action}")
        
        // Check for stop action
        if (intent?.action == ACTION_STOP || intent?.action == "STOP") {
            Log.i(TAG, "Stop action received")
            stopVpn()
            return START_NOT_STICKY
        }
        
        if (isRunning.get()) {
            Log.w(TAG, "VPN already running")
            return START_STICKY
        }

        try {
            startForeground(NOTIFICATION_ID, createNotification())
            establishVpn()
            startTcpManager()
            startPacketLoop()
            isServiceRunning = true
            Log.i(TAG, "VPN service started successfully")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start VPN: ${e.message}", e)
            stopVpn()
        }

        return START_STICKY
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Shadow VPN Service",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Active VPN connection notification"
                setShowBadge(false)
            }
            
            val manager = getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(channel)
        }
    }

    private fun createNotification(): Notification {
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        
        // Stop action
        val stopIntent = Intent(this, ShadowVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Shadow VPN Active")
            .setContentText("Method: ${AppSettings.selectedMethod.name}")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setContentIntent(pendingIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Stop", stopPendingIntent)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun establishVpn() {
        val builder = Builder()
        
        vpnInterface = builder
            .setSession("Shadow VPN")
            .addAddress(VPN_ADDRESS, 24)
            .addRoute(VPN_ROUTE, 0)
            .addDnsServer(AppSettings.dnsServer)
            .setMtu(VPN_MTU)
            .setBlocking(true)
            .establish()

        if (vpnInterface == null) {
            throw IllegalStateException("Failed to establish VPN interface")
        }
        
        Log.i(TAG, "VPN interface established with DNS: ${AppSettings.dnsServer}")
    }
    
    private fun startTcpManager() {
        tcpManager = TcpConnectionManager(this)
        tcpManager?.start()
    }

    private fun startPacketLoop() {
        isRunning.set(true)
        
        vpnThread = Thread {
            val fd = vpnInterface?.fileDescriptor
            if (fd == null) {
                Log.e(TAG, "VPN file descriptor is null")
                return@Thread
            }
            
            val vpnInput = FileInputStream(fd)
            vpnOutput = FileOutputStream(fd)
            val packet = ByteBuffer.allocate(VPN_MTU)

            try {
                while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                    packet.clear()
                    
                    // Read from VPN interface
                    val length = vpnInput.read(packet.array())
                    
                    if (length > 0) {
                        packet.limit(length)
                        processPacket(packet, length)
                    } else if (length < 0) {
                        Log.w(TAG, "VPN read returned -1")
                        break
                    }
                }
            } catch (e: Exception) {
                if (isRunning.get()) {
                    Log.e(TAG, "Packet loop error: ${e.message}", e)
                }
            } finally {
                try {
                    vpnInput.close()
                    vpnOutput?.close()
                } catch (e: Exception) {
                    Log.e(TAG, "Error closing streams: ${e.message}")
                }
                Log.i(TAG, "Packet loop ended")
            }
        }.apply {
            name = "ShadowVpnThread"
            start()
        }
    }
    
    private fun processPacket(packet: ByteBuffer, length: Int) {
        try {
            val data = ByteArray(length)
            packet.get(data)
            
            // Check IP version
            val version = (data[0].toInt() shr 4) and 0x0F
            if (version != 4) {
                return // Skip non-IPv4
            }
            
            val protocol = data[9].toInt() and 0xFF
            val ipHeaderLen = (data[0].toInt() and 0x0F) * 4
            
            // Apply bypass modifications
            val modifiedData = engine.modifyPacket(data)
            
            when (protocol) {
                6 -> { // TCP
                    tcpManager?.processPacket(modifiedData) { response ->
                        writeToVpn(response)
                    }
                }
                17 -> { // UDP
                    forwardUdpPacket(modifiedData, ipHeaderLen)
                }
                1 -> { // ICMP
                    // Skip ICMP for now
                    Log.d(TAG, "ICMP packet skipped")
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error processing packet: ${e.message}")
        }
    }
    
    private fun writeToVpn(data: ByteArray) {
        synchronized(outputLock) {
            try {
                vpnOutput?.write(data)
                vpnOutput?.flush()
            } catch (e: Exception) {
                Log.e(TAG, "Error writing to VPN: ${e.message}")
            }
        }
    }
    
    private fun forwardUdpPacket(data: ByteArray, ipHeaderLen: Int) {
        Thread {
            try {
                // Extract addresses and ports
                val dstIp = "${data[16].toInt() and 0xFF}.${data[17].toInt() and 0xFF}.${data[18].toInt() and 0xFF}.${data[19].toInt() and 0xFF}"
                val srcPort = ((data[ipHeaderLen].toInt() and 0xFF) shl 8) or (data[ipHeaderLen + 1].toInt() and 0xFF)
                val dstPort = ((data[ipHeaderLen + 2].toInt() and 0xFF) shl 8) or (data[ipHeaderLen + 3].toInt() and 0xFF)
                
                val udpHeaderLen = 8
                val payloadOffset = ipHeaderLen + udpHeaderLen
                val payloadLength = data.size - payloadOffset
                
                if (payloadLength <= 0) return@Thread
                
                val payload = data.copyOfRange(payloadOffset, data.size)
                
                // Create a protected UDP socket
                val socket = DatagramSocket()
                protect(socket)
                
                try {
                    socket.soTimeout = 5000
                    
                    val address = InetAddress.getByName(dstIp)
                    val outPacket = DatagramPacket(payload, payload.size, address, dstPort)
                    socket.send(outPacket)
                    
                    // Receive response
                    val responseBuffer = ByteArray(VPN_MTU)
                    val responsePacket = DatagramPacket(responseBuffer, responseBuffer.size)
                    
                    try {
                        socket.receive(responsePacket)
                        
                        // Build response IP packet
                        val response = buildUdpResponse(
                            dstIp, VPN_ADDRESS,
                            dstPort, srcPort,
                            responsePacket.data.copyOf(responsePacket.length)
                        )
                        writeToVpn(response)
                    } catch (e: Exception) {
                        // Timeout, ok for UDP
                    }
                } finally {
                    socket.close()
                }
            } catch (e: Exception) {
                Log.e(TAG, "UDP forward error: ${e.message}")
            }
        }.start()
    }
    
    private fun buildUdpResponse(srcIp: String, dstIp: String, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val ipHeaderLen = 20
        val udpHeaderLen = 8
        val totalLen = ipHeaderLen + udpHeaderLen + payload.size
        
        val packet = ByteArray(totalLen)
        
        // IP Header
        packet[0] = 0x45.toByte()
        packet[1] = 0x00.toByte()
        packet[2] = ((totalLen shr 8) and 0xFF).toByte()
        packet[3] = (totalLen and 0xFF).toByte()
        packet[4] = 0x00.toByte()
        packet[5] = 0x00.toByte()
        packet[6] = 0x40.toByte()
        packet[7] = 0x00.toByte()
        packet[8] = 64.toByte()
        packet[9] = 17.toByte()
        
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
        
        // Calculate IP checksum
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
        
        // UDP Header
        packet[20] = ((srcPort shr 8) and 0xFF).toByte()
        packet[21] = (srcPort and 0xFF).toByte()
        packet[22] = ((dstPort shr 8) and 0xFF).toByte()
        packet[23] = (dstPort and 0xFF).toByte()
        
        val udpLen = udpHeaderLen + payload.size
        packet[24] = ((udpLen shr 8) and 0xFF).toByte()
        packet[25] = (udpLen and 0xFF).toByte()
        packet[26] = 0x00.toByte()
        packet[27] = 0x00.toByte()
        
        // Payload
        System.arraycopy(payload, 0, packet, 28, payload.size)
        
        return packet
    }
    
    private fun stopVpn() {
        Log.i(TAG, "Stopping VPN...")
        isRunning.set(false)
        isServiceRunning = false
        
        // Stop TCP manager
        tcpManager?.stop()
        tcpManager = null
        
        // Close VPN interface
        try {
            vpnInterface?.close()
        } catch (e: Exception) {
            Log.e(TAG, "Error closing VPN interface: ${e.message}")
        }
        vpnInterface = null
        
        // Wait for thread
        vpnThread?.let { thread ->
            thread.interrupt()
            try {
                thread.join(2000)
            } catch (e: InterruptedException) {
                Log.w(TAG, "Interrupted while waiting for VPN thread")
            }
        }
        vpnThread = null
        
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        
        Log.i(TAG, "VPN stopped")
    }

    override fun onDestroy() {
        Log.i(TAG, "onDestroy called")
        if (isRunning.get()) {
            stopVpn()
        }
        super.onDestroy()
    }

    override fun onRevoke() {
        Log.i(TAG, "VPN permission revoked")
        stopVpn()
    }
}
