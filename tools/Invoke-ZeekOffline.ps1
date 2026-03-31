param(
    [Parameter(Mandatory = $true)]
    [string]$PcapPath,

    [string]$OutputRoot = ".\logs\offline"
)

$zeek = Get-Command zeek -ErrorAction SilentlyContinue
if (-not $zeek) {
    throw "Zeek is not installed or not available in PATH."
}

if (-not (Test-Path -LiteralPath $PcapPath)) {
    throw "PCAP file not found: $PcapPath"
}

$outputPath = if ([System.IO.Path]::IsPathRooted($OutputRoot)) {
    [System.IO.Path]::GetFullPath($OutputRoot)
}
else {
    [System.IO.Path]::GetFullPath((Join-Path (Get-Location) $OutputRoot))
}

$zeekLogDir = $outputPath -replace "\\", "/"

New-Item -ItemType Directory -Force -Path $outputPath | Out-Null

Write-Host "Processing PCAP: $PcapPath"
Write-Host "Logs will be written to $outputPath"

& $zeek.Source "-r" $PcapPath ".\scripts\site\local.zeek" "Log::default_logdir=$zeekLogDir"
