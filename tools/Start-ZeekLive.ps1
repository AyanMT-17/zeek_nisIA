param(
    [Parameter(Mandatory = $true)]
    [string]$Interface,

    [string]$OutputRoot = ".\logs\live"
)

$zeek = Get-Command zeek -ErrorAction SilentlyContinue
if (-not $zeek) {
    throw "Zeek is not installed or not available in PATH."
}

$outputPath = if ([System.IO.Path]::IsPathRooted($OutputRoot)) {
    [System.IO.Path]::GetFullPath($OutputRoot)
}
else {
    [System.IO.Path]::GetFullPath((Join-Path (Get-Location) $OutputRoot))
}

$zeekLogDir = $outputPath -replace "\\", "/"

New-Item -ItemType Directory -Force -Path $outputPath | Out-Null

Write-Host "Starting Zeek live capture on interface $Interface"
Write-Host "Logs will be written to $outputPath"

& $zeek.Source -i $Interface ".\scripts\site\local.zeek" "Log::default_logdir=$zeekLogDir"
