package com.stallion77.shadow

import android.util.Log
import java.nio.ByteBuffer

class ShadowEngine {
    
    companion object {
        private const val TAG = "ShadowEngine"
        private const val IPV4_VERSION = 4
        private const val TCP_PROTOCOL = 6
        private const val UDP_PROTOCOL = 17
        private const val TLS_HANDSHAKE = 0x16
    }

    /**
     * Modify packet based on selected bypass method
     * Returns modified packet data
     */
    fun modifyPacket(data: ByteArray): ByteArray {
        try {
            // Check if IPv4 packet
            val version = (data[0].toInt() shr 4) and 0x0F
            if (version != IPV4_VERSION) {
                return data
            }

            return when (AppSettings.selectedMethod) {
                BypassMethod.TTL_MODIFICATION -> modifyTtl(data.copyOf())
                BypassMethod.FRAGMENTATION -> data // Fragmentation handled at send time
                BypassMethod.HOST_INJECTION -> modifyHostHeader(data.copyOf())
                BypassMethod.SNI_SPOOFING -> modifyTtl(data.copyOf()) // TTL + fragmentation
                BypassMethod.NONE -> data
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error modifying packet: ${e.message}")
            return data
        }
    }
    
    /**
     * Check if packet should be fragmented
     */
    fun shouldFragment(data: ByteArray): Boolean {
        if (AppSettings.selectedMethod != BypassMethod.FRAGMENTATION &&
            AppSettings.selectedMethod != BypassMethod.SNI_SPOOFING) {
            return false
        }
        
        try {
            val protocol = data[9].toInt() and 0xFF
            if (protocol != TCP_PROTOCOL) return false
            
            val ipHeaderLen = (data[0].toInt() and 0x0F) * 4
            if (data.size < ipHeaderLen + 20) return false
            
            val tcpHeaderLen = ((data[ipHeaderLen + 12].toInt() shr 4) and 0x0F) * 4
            val payloadOffset = ipHeaderLen + tcpHeaderLen
            
            // Check for TLS ClientHello
            if (data.size > payloadOffset + 5 && 
                data[payloadOffset] == TLS_HANDSHAKE.toByte()) {
                Log.d(TAG, "TLS ClientHello detected - should fragment")
                return true
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error checking fragmentation: ${e.message}")
        }
        
        return false
    }
    
    /**
     * Get fragment split point for TLS packets
     */
    fun getFragmentSplitPoint(data: ByteArray): Int {
        try {
            val ipHeaderLen = (data[0].toInt() and 0x0F) * 4
            val tcpHeaderLen = ((data[ipHeaderLen + 12].toInt() shr 4) and 0x0F) * 4
            return ipHeaderLen + tcpHeaderLen + 5 // Split after TLS record header
        } catch (e: Exception) {
            return data.size / 2
        }
    }

    private fun modifyTtl(data: ByteArray): ByteArray {
        // Set TTL to 65
        data[8] = 65.toByte()
        updateIpChecksum(data)
        Log.d(TAG, "TTL modified to 65")
        return data
    }

    private fun modifyHostHeader(data: ByteArray): ByteArray {
        try {
            val protocol = data[9].toInt() and 0xFF
            if (protocol != TCP_PROTOCOL) return data
            
            val ipHeaderLen = (data[0].toInt() and 0x0F) * 4
            if (data.size < ipHeaderLen + 20) return data
            
            val tcpHeaderLen = ((data[ipHeaderLen + 12].toInt() shr 4) and 0x0F) * 4
            val payloadOffset = ipHeaderLen + tcpHeaderLen
            
            if (payloadOffset >= data.size) return data
            
            val payload = data.copyOfRange(payloadOffset, data.size)
            val content = String(payload, Charsets.ISO_8859_1)
            
            if (content.contains("Host: ")) {
                val modified = content.replace(
                    "Host: ", 
                    "Host: ${AppSettings.fakeSni}\r\nX-Forwarded-Host: "
                )
                val modifiedPayload = modified.toByteArray(Charsets.ISO_8859_1)
                
                // Rebuild packet with new payload
                val newPacket = ByteArray(payloadOffset + modifiedPayload.size)
                System.arraycopy(data, 0, newPacket, 0, payloadOffset)
                System.arraycopy(modifiedPayload, 0, newPacket, payloadOffset, modifiedPayload.size)
                
                // Update IP total length
                val newTotalLen = newPacket.size
                newPacket[2] = ((newTotalLen shr 8) and 0xFF).toByte()
                newPacket[3] = (newTotalLen and 0xFF).toByte()
                
                updateIpChecksum(newPacket)
                Log.d(TAG, "Host header injected")
                return newPacket
            }
        } catch (e: Exception) {
            Log.e(TAG, "Host injection failed: ${e.message}")
        }
        return data
    }

    private fun updateIpChecksum(data: ByteArray) {
        // Clear existing checksum
        data[10] = 0
        data[11] = 0
        
        // Calculate new checksum
        val headerLen = (data[0].toInt() and 0x0F) * 4
        var sum = 0
        
        for (i in 0 until headerLen step 2) {
            val word = if (i + 1 < data.size) {
                ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            } else {
                (data[i].toInt() and 0xFF) shl 8
            }
            sum += word
        }
        
        // Fold 32-bit sum to 16 bits
        while (sum shr 16 != 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        
        val checksum = sum.inv() and 0xFFFF
        data[10] = (checksum shr 8).toByte()
        data[11] = (checksum and 0xFF).toByte()
    }
}
