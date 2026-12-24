# Build a standalone Windows client bundle; never package an existing installation.
param(
    [ValidateSet('amd64','arm64')][string]$Architecture = 'amd64',
    [string]$Destination = (Join-Path $PSScriptRoot '../dist/windows-client')
)
$ErrorActionPreference = 'Stop'
$SourceRoot = Split-Path -Parent $PSScriptRoot
$Destination = [IO.Path]::GetFullPath($Destination)
if ($env:SGATE_MESH_CA_DIR -or $env:SGATE_ALLOW_PRIVATE_CA) { throw 'Private CA packaging is not supported.' }
if ((Test-Path -LiteralPath $Destination) -and (Get-ChildItem -LiteralPath $Destination -Force)) {
    throw 'Use an empty output directory. Existing installations may contain private keys.'
}
& git -C $SourceRoot diff HEAD --quiet -- samples/windows-client.cf sgate-proxies.json web/admin
if ($LASTEXITCODE -ne 0) { throw 'Refusing modified release templates.' }
New-Item -ItemType Directory -Force -Path $Destination | Out-Null
foreach ($Directory in @('bin','conf','scripts','web/admin','licenses','docs')) {
    New-Item -ItemType Directory -Force -Path (Join-Path $Destination $Directory) | Out-Null
}
$PreviousOS = $env:GOOS
$PreviousArch = $env:GOARCH
$PreviousCGO = $env:CGO_ENABLED
Push-Location $SourceRoot
try {
    $env:GOOS='windows'; $env:GOARCH=$Architecture; $env:CGO_ENABLED='0'
    $BuildTime = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    & go build -mod=readonly -trimpath "-ldflags=-X sgate/internal/buildinfo.BuildTime=$BuildTime" -o (Join-Path $Destination 'bin/sgate-client.exe') ./cmd/sgate-client
    if ($LASTEXITCODE -ne 0) { throw 'Windows client build failed' }
    & go build -mod=readonly -trimpath '-ldflags=-H=windowsgui' -o (Join-Path $Destination 'bin/sgate-control.exe') ./cmd/sgate-control
    if ($LASTEXITCODE -ne 0) { throw 'Windows controller build failed' }
} finally {
    Pop-Location
    $env:GOOS=$PreviousOS; $env:GOARCH=$PreviousArch; $env:CGO_ENABLED=$PreviousCGO
}
$Archive = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName()+'.zip')
$Extracted = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
try {
    Invoke-WebRequest -UseBasicParsing -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $Archive
    if ((Get-FileHash $Archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51') {
        throw 'Wintun download checksum mismatch'
    }
    Expand-Archive -Path $Archive -DestinationPath $Extracted
    Copy-Item (Join-Path $Extracted "wintun/bin/$Architecture/wintun.dll") (Join-Path $Destination 'bin/wintun.dll') -Force
    Copy-Item (Join-Path $Extracted 'wintun/LICENSE.txt') (Join-Path $Destination 'licenses/Wintun-LICENSE.txt') -Force
} finally {
    Remove-Item $Archive -ErrorAction SilentlyContinue
    Remove-Item $Extracted -Recurse -Force -ErrorAction SilentlyContinue
}
foreach ($Asset in @('app.css','app.js','index.html','i18n.js')) {
    Copy-Item -LiteralPath (Join-Path $SourceRoot "web/admin/$Asset") -Destination (Join-Path $Destination 'web/admin')
}
Copy-Item (Join-Path $SourceRoot 'docs/vpn.md') (Join-Path $Destination 'docs') -Force
Copy-Item (Join-Path $SourceRoot 'docs/vpn-udp.md') (Join-Path $Destination 'docs') -Force
Copy-Item (Join-Path $SourceRoot 'third_party/licenses/*.LICENSE') (Join-Path $Destination 'licenses') -Force
$ModuleCache = & go env GOMODCACHE
if ($LASTEXITCODE -ne 0) { throw 'Unable to locate the Go module cache' }
Copy-Item (Join-Path $ModuleCache 'golang.zx2c4.com/wintun@v0.0.0-20230126152724-0fa3db229ce2/LICENSE') (Join-Path $Destination 'licenses/wintun-go-LICENSE.txt') -Force
Copy-Item (Join-Path $SourceRoot 'scripts/start-windows-client.ps1') (Join-Path $Destination 'scripts') -Force
Copy-Item -LiteralPath (Join-Path $SourceRoot 'samples/windows-client.cf') -Destination (Join-Path $Destination 'conf/sgate-client.cf')
Copy-Item -LiteralPath (Join-Path $SourceRoot 'sgate-proxies.json') -Destination (Join-Path $Destination 'conf')
Copy-Item -LiteralPath (Join-Path $SourceRoot 'package/install.cmd') -Destination $Destination
Copy-Item -LiteralPath (Join-Path $SourceRoot 'LICENSE') -Destination (Join-Path $Destination 'licenses/sgate-LICENSE.txt')
& go -C $SourceRoot run ./tools/check-package $Destination
if ($LASTEXITCODE -ne 0) { throw 'Unsafe release bundle.' }

$Version = [regex]::Match((Get-Content -LiteralPath (Join-Path $SourceRoot 'internal/buildinfo/version.go') -Raw), '(?m)^const Version = "([0-9.]+)"').Groups[1].Value
if (!$Version) { throw 'Cannot determine release version.' }
$Name = "sgate-client-$Version-windows-$Architecture.zip"
$Zip = Join-Path (Split-Path -Parent $Destination) $Name
Compress-Archive -LiteralPath $Destination -DestinationPath $Zip -Force
$Hash = (Get-FileHash -LiteralPath $Zip -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath "$Zip.sha256" -Value "$Hash  $Name" -Encoding ASCII
Write-Host "Built $Zip. Extract to a new directory and run install.cmd before first use."
