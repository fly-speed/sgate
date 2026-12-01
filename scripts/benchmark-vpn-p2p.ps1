# Run from Windows after starting scripts/vpn-traffic on the peer. BareTarget
# must use the address family and physical address selected by the P2P path.
[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$BareTarget,
 [Parameter(Mandatory=$true)][string]$VpnTarget,
 [string]$BareSource = '',
 [string]$TrafficBinary = './sgate-traffic.exe',
 [string]$VpnProcess = 'sgate-lab',
 [string]$VpnLog = './client.log',
 [string]$Output = './p2p-benchmark.json',
 [ValidateRange(1,64)][int]$SizeMiB = 16,
 [ValidateRange(3,50)][int]$Runs = 5
)
$ErrorActionPreference = 'Stop'
$results = @()
function Read-Stats {
 if (-not (Test-Path $VpnLog)) { return $null }
 $last = Get-Content $VpnLog -Tail 8 | Select-String 'VPN stats' | Select-Object -Last 1
 if ($last) { $line = $last.Line; return ($line.Substring($line.IndexOf('{')) | ConvertFrom-Json) }
 return $null
}
for ($round=1; $round -le $Runs; $round++) {
 $modes = @('bare','vpn')
 if ($round % 2 -eq 0) { $modes = @('vpn','bare') }
 foreach ($mode in $modes) {
  $target = $BareTarget
  if ($mode -eq 'vpn') { $target = $VpnTarget }
  $before = Read-Stats
  $process = Get-Process $VpnProcess
  if (@($process).Count -ne 1) { throw 'Expected exactly one VPN process' }
  $pidBefore = $process.Id
  $cpuBefore = $process.CPU
  $trafficArgs = @('-target', $target, '-bytes', ($SizeMiB * 1048576))
  if ($mode -eq 'bare' -and $BareSource) { $trafficArgs += @('-source', $BareSource) }
  $result = & $TrafficBinary @trafficArgs
  if ($LASTEXITCODE -ne 0) { throw "Traffic test failed: $mode round $round" }
  $sample = $result | ConvertFrom-Json
  $process = Get-Process $VpnProcess
  if ($process.Id -ne $pidBefore) { throw 'VPN process restarted during measurement' }
  $sample | Add-Member mode $mode
  $sample | Add-Member round $round
  $sample | Add-Member vpn_cpu_seconds ($process.CPU - $cpuBefore)
  $sample | Add-Member before $before
  $sample | Add-Member after (Read-Stats)
  $results += $sample
  $results | ConvertTo-Json -Depth 12 | Set-Content -Encoding utf8 $Output
  Write-Host "$round $mode upload=$($sample.upload_mbps) download=$($sample.download_mbps) Mbps"
 }
}
