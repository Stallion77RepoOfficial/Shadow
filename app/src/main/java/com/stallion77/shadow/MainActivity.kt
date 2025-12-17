package com.stallion77.shadow

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.view.View
import android.widget.*
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {
    
    private lateinit var connectBtn: Button
    private lateinit var statusText: TextView
    private lateinit var methodSpinner: Spinner
    private lateinit var dnsSpinner: Spinner

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnService()
        } else {
            Toast.makeText(this, "VPN permission denied", Toast.LENGTH_SHORT).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        initViews()
        setupMethodSpinner()
        setupDnsSpinner()
        setupConnectButton()
    }
    
    override fun onResume() {
        super.onResume()
        // Update UI based on service state
        updateConnectionState(ShadowVpnService.isServiceRunning)
    }

    private fun initViews() {
        connectBtn = findViewById(R.id.connectBtn)
        statusText = findViewById(R.id.statusText)
        methodSpinner = findViewById(R.id.methodSpinner)
        dnsSpinner = findViewById(R.id.dnsSpinner)
    }

    private fun setupMethodSpinner() {
        val methods = BypassMethod.values().map { it.name.replace("_", " ") }
        val adapter = ArrayAdapter(this, R.layout.spinner_item, methods)
        adapter.setDropDownViewResource(R.layout.spinner_dropdown_item)
        methodSpinner.adapter = adapter
        
        // Set default selection
        methodSpinner.setSelection(BypassMethod.values().indexOf(AppSettings.selectedMethod))

        methodSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                AppSettings.selectedMethod = BypassMethod.values()[position]
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }
    }

    private fun setupDnsSpinner() {
        val dnsNames = AppSettings.dnsOptions.map { it.second }
        val adapter = ArrayAdapter(this, R.layout.spinner_item, dnsNames)
        adapter.setDropDownViewResource(R.layout.spinner_dropdown_item)
        dnsSpinner.adapter = adapter

        dnsSpinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                AppSettings.dnsServer = AppSettings.dnsOptions[position].first
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }
    }

    private fun setupConnectButton() {
        connectBtn.setOnClickListener {
            if (!ShadowVpnService.isServiceRunning) {
                requestVpnPermission()
            } else {
                stopVpnService()
            }
        }
    }

    private fun requestVpnPermission() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnPermissionLauncher.launch(intent)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val intent = Intent(this, ShadowVpnService::class.java)
        startService(intent)
        
        // Small delay to let service start
        connectBtn.postDelayed({
            updateConnectionState(ShadowVpnService.isServiceRunning)
        }, 500)
    }

    private fun stopVpnService() {
        val intent = Intent(this, ShadowVpnService::class.java).apply {
            action = "STOP"
        }
        startService(intent)
        
        // Small delay to let service stop
        connectBtn.postDelayed({
            updateConnectionState(ShadowVpnService.isServiceRunning)
        }, 500)
    }

    private fun updateConnectionState(connected: Boolean) {
        if (connected) {
            statusText.text = "STATUS: ACTIVE"
            statusText.setTextColor(getColor(R.color.status_active))
            connectBtn.text = "STOP\nENGINE"
            connectBtn.setBackgroundResource(R.drawable.round_button_active)
            
            // Disable spinners while connected
            methodSpinner.isEnabled = false
            dnsSpinner.isEnabled = false
        } else {
            statusText.text = "STATUS: DISCONNECTED"
            statusText.setTextColor(getColor(R.color.status_inactive))
            connectBtn.text = "START\nENGINE"
            connectBtn.setBackgroundResource(R.drawable.round_button)
            
            // Enable spinners when disconnected
            methodSpinner.isEnabled = true
            dnsSpinner.isEnabled = true
        }
    }
}
