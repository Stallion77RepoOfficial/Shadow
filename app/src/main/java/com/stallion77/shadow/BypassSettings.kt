package com.stallion77.shadow

enum class BypassMethod {
    NONE,
    FRAGMENTATION,
    SNI_SPOOFING,
    HOST_INJECTION,
    TTL_MODIFICATION
}

object AppSettings {
    var selectedMethod = BypassMethod.FRAGMENTATION
    var fakeSni = "v.whatsapp.net"
    var dnsServer = "8.8.8.8"
    
    val dnsOptions = listOf(
        "8.8.8.8" to "Google DNS",
        "1.1.1.1" to "Cloudflare DNS",
        "9.9.9.9" to "Quad9 DNS",
        "208.67.222.222" to "OpenDNS"
    )
}
