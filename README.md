# Zeek Monitoring Lab

This workspace is set up to demonstrate the following Zeek use cases:

- Live network traffic monitoring from an interface
- Protocol-based logging for HTTP, DNS, TCP, UDP, SSL, and SSH activity
- Connection metadata analysis
- Security event detection and real-time alerting
- DNS traffic monitoring
- File extraction
- Log-based forensic analysis
- Correlated anomaly detection across multiple Zeek logs
- Custom Zeek policy scripting
- A quick comparison between Zeek and Wireshark

## Project Layout

- `scripts/site/local.zeek`: main Zeek policy entry point
- `scripts/site/monitoring.zeek`: connection-based detections and notices
- `scripts/site/dns_monitor.zeek`: DNS-focused detections and notices
- `scripts/site/file_extract.zeek`: file extraction settings
- `tools/Start-ZeekLive.ps1`: live interface capture helper
- `tools/Invoke-ZeekOffline.ps1`: offline `.pcap` processing helper
- `tools/Correlate-ZeekLogs.ps1`: log parser and correlation workflow
- `docs/Zeek-vs-Wireshark.md`: comparison notes

## What This Covers

1. Live Network Traffic Monitoring
   Run Zeek with `-i <interface>` using `tools/Start-ZeekLive.ps1`.

2. Protocol-Based Log Generation
   Zeek will generate logs such as `conn.log`, `dns.log`, `http.log`, `ssl.log`, `ssh.log`, `files.log`, and `notice.log` when the relevant traffic is observed.

3. Connection Metadata Analysis
   `conn.log` captures source and destination IPs, ports, service, protocol, duration, packet counts, and byte counts.

4. Security Event Detection
   Custom notices are generated for:
   - rapid port scanning
   - repeated rejected connections
   - unusually large transfers
   - long-lived connections
   - suspicious DNS queries
   - bursts of NXDOMAIN responses

5. Log-Based Forensic Analysis
   `tools/Correlate-ZeekLogs.ps1` correlates `conn.log`, `dns.log`, `http.log`, `ssl.log`, `files.log`, and `notice.log` to reconstruct activity.

6. DNS Traffic Monitoring
   DNS detections focus on unusually long queries, encoded-looking labels, and repeated NXDOMAIN responses.

7. Real-Time Alert Generation
   Alerts are emitted through Zeek's NOTICE framework and appear in `notice.log`.

8. File Extraction and Analysis
   Files observed on supported protocols are extracted into a local directory for inspection.

9. Custom Security Policy Scripting
   The `scripts/site/*.zeek` files are the custom policy layer for this lab.

10. Anomaly Detection Using Correlated Logs
    The PowerShell correlation helper highlights hosts that appear across suspicious DNS, unusual HTTP, SSL, and connection events.

11. Comparison with Traditional Packet Analyzers
    See `docs/Zeek-vs-Wireshark.md`.

## Live Capture

List interfaces:

```powershell
zeek -i
```

Start live monitoring:

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\Start-ZeekLive.ps1 -Interface 1
```

Start live monitoring with a custom output directory:

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\Start-ZeekLive.ps1 -Interface 1 -OutputRoot .\logs\live-demo
```

## Offline PCAP Analysis

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\Invoke-ZeekOffline.ps1 -PcapPath .\samples\traffic.pcap
```

## Correlate and Investigate Logs

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\Correlate-ZeekLogs.ps1 -LogRoot .\logs\live-demo
```

## Expected Log Files

Depending on the traffic you capture, Zeek commonly produces:

- `conn.log`
- `dns.log`
- `http.log`
- `ssl.log`
- `ssh.log`
- `files.log`
- `notice.log`

## Current Status

The Zeek project files and helper scripts are included in this workspace, but the `zeek` executable is not currently installed on this machine. Once Zeek is installed, the commands above can be run directly.
