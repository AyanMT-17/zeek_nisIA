param(
    [string]$LogRoot = ".\logs\live"
)

function Import-ZeekLog {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return @()
    }

    $rawLines = Get-Content -LiteralPath $Path
    if (-not $rawLines) {
        return @()
    }

    $fieldLine = $rawLines | Where-Object { $_ -like "#fields*" } | Select-Object -First 1
    if (-not $fieldLine) {
        return @()
    }

    $headers = $fieldLine -split "`t" | Select-Object -Skip 1
    $dataLines = $rawLines | Where-Object { $_ -and -not $_.StartsWith("#") }

    $records = foreach ($line in $dataLines) {
        $parts = $line -split "`t", $headers.Count
        $record = [ordered]@{}

        for ($i = 0; $i -lt $headers.Count; $i++) {
            $value = if ($i -lt $parts.Count) { $parts[$i] } else { "" }
            $record[$headers[$i]] = $value
        }

        [pscustomobject]$record
    }

    return $records
}

if (-not (Test-Path -LiteralPath $LogRoot)) {
    throw "Log directory not found: $LogRoot"
}

$connLog = Import-ZeekLog -Path (Join-Path $LogRoot "conn.log")
$dnsLog = Import-ZeekLog -Path (Join-Path $LogRoot "dns.log")
$httpLog = Import-ZeekLog -Path (Join-Path $LogRoot "http.log")
$sslLog = Import-ZeekLog -Path (Join-Path $LogRoot "ssl.log")
$filesLog = Import-ZeekLog -Path (Join-Path $LogRoot "files.log")
$noticeLog = Import-ZeekLog -Path (Join-Path $LogRoot "notice.log")

Write-Host ""
Write-Host "=== Zeek Forensic Summary ==="
Write-Host "Log root: $LogRoot"

if ($connLog.Count -gt 0) {
    Write-Host ""
    Write-Host "Top talkers by source IP"
    $connLog |
        Group-Object "id.orig_h" |
        Sort-Object Count -Descending |
        Select-Object -First 10 |
        ForEach-Object {
            Write-Host ("{0,-18} {1,6} connections" -f $_.Name, $_.Count)
        }
}

if ($dnsLog.Count -gt 0) {
    Write-Host ""
    Write-Host "Suspicious DNS queries"
    $dnsLog |
        Where-Object {
            ([string]$_.query).Length -ge 60 -or
            $_.rcode_name -eq "NXDOMAIN"
        } |
        Select-Object -First 20 id.orig_h, query, qtype_name, rcode_name |
        Format-Table -AutoSize
}

if ($httpLog.Count -gt 0) {
    Write-Host ""
    Write-Host "Observed HTTP requests"
    $httpLog |
        Select-Object -First 20 "id.orig_h", host, uri, user_agent, status_code |
        Format-Table -AutoSize
}

if ($sslLog.Count -gt 0) {
    Write-Host ""
    Write-Host "Observed SSL/TLS sessions"
    $sslLog |
        Select-Object -First 20 "id.orig_h", "id.resp_h", server_name, version, cipher |
        Format-Table -AutoSize
}

if ($filesLog.Count -gt 0) {
    Write-Host ""
    Write-Host "Transferred files"
    $filesLog |
        Select-Object -First 20 tx_hosts, rx_hosts, mime_type, filename, seen_bytes |
        Format-Table -AutoSize
}

if ($noticeLog.Count -gt 0) {
    Write-Host ""
    Write-Host "Zeek notices"
    $noticeLog |
        Select-Object ts, note, msg, src, dst |
        Format-Table -AutoSize
}

$suspiciousHosts = @{}

foreach ($record in $noticeLog) {
    if ($record.src) {
        $suspiciousHosts[$record.src] = $true
    }
}

foreach ($record in $dnsLog | Where-Object { $_.rcode_name -eq "NXDOMAIN" -or ([string]$_.query).Length -ge 60 }) {
    if ($record."id.orig_h") {
        $suspiciousHosts[$record."id.orig_h"] = $true
    }
}

if ($suspiciousHosts.Count -gt 0) {
    Write-Host ""
    Write-Host "Correlated suspicious hosts"
    $suspiciousHosts.Keys | Sort-Object | ForEach-Object { Write-Host $_ }
}
