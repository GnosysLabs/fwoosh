# Live TURN test against Cloudflare Realtime TURN.
#
# Reads a TURN key from an env file outside the repo (default
# $HOME\.fwoosh-cloudflare-turn.env) with these lines:
#   CF_TURN_KEY_ID=<Turn Token ID>
#   CF_TURN_API_TOKEN=<API Token>
# then asks Cloudflare for 1-hour credentials and runs the relay-only
# transfer test (src-tauri/src/commands/transfer/turn_live_test.rs).
# Credentials are never printed or written to disk.
param([string]$EnvFile = (Join-Path $HOME ".fwoosh-cloudflare-turn.env"))
$ErrorActionPreference = "Stop"

if (-not (Test-Path $EnvFile)) { throw "Missing $EnvFile" }
$cfg = @{}
foreach ($line in Get-Content $EnvFile) {
    if ($line -match '^\s*([A-Z_]+)\s*=\s*(.+?)\s*$') { $cfg[$Matches[1]] = $Matches[2].Trim('"') }
}
foreach ($k in "CF_TURN_KEY_ID", "CF_TURN_API_TOKEN") {
    if (-not $cfg[$k]) { throw "$k is missing from $EnvFile" }
}

$resp = Invoke-RestMethod -Method Post `
    -Uri "https://rtc.live.cloudflare.com/v1/turn/keys/$($cfg.CF_TURN_KEY_ID)/credentials/generate-ice-servers" `
    -Headers @{ Authorization = "Bearer $($cfg.CF_TURN_API_TOKEN)" } `
    -ContentType "application/json" -Body '{"ttl":3600}'

$turn = $resp.iceServers | Where-Object { $_.username } | Select-Object -First 1
if (-not $turn) { throw "Cloudflare returned no TURN server" }
# Fwoosh supports plain turn: over UDP only.
$udp = @($turn.urls | Where-Object { $_ -like "turn:*" -and $_ -notmatch "transport=tcp" })
if ($udp.Count -eq 0) { throw "Cloudflare returned no UDP turn: URLs" }
Write-Host "Cloudflare TURN URLs (UDP): $($udp -join ', ')"
Write-Host "Username length $($turn.username.Length), password length $($turn.credential.Length)"

$env:FWOOSH_TEST_TURN_URLS = $udp -join ","
$env:FWOOSH_TEST_TURN_USERNAME = $turn.username
$env:FWOOSH_TEST_TURN_CREDENTIAL = $turn.credential
try {
    Push-Location (Join-Path $PSScriptRoot "..\src-tauri")
    cargo test --lib turn_relay_only_transfer -- --ignored --nocapture
    $code = $LASTEXITCODE
} finally {
    Pop-Location
    Remove-Item Env:FWOOSH_TEST_TURN_URLS, Env:FWOOSH_TEST_TURN_USERNAME, Env:FWOOSH_TEST_TURN_CREDENTIAL -ErrorAction SilentlyContinue
}
exit $code
