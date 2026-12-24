# Run from a clean checkout on Windows. No elevation or service startup required.
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Temp = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $Temp | Out-Null
try {
    foreach ($Arch in 'amd64','arm64') {
        $Bundle = Join-Path $Temp "client-$Arch"
        & (Join-Path $Root 'package/build-windows.ps1') -Architecture $Arch -Destination $Bundle
        $Zip = Get-Item "$Temp/*-$Arch.zip"
        $Expected = (Get-Content -LiteralPath "$($Zip.FullName).sha256").Split(' ')[0]
        if ((Get-FileHash -LiteralPath $Zip.FullName -Algorithm SHA256).Hash -ne $Expected) { throw 'Bad ZIP checksum' }
        $First = $null
        foreach ($N in 1,2) {
            $Dir = Join-Path $Temp "clean install $Arch $N"
            Expand-Archive -LiteralPath $Zip.FullName -DestinationPath $Dir
            & go -C $Root run ./tools/check-package $Dir
            if ($LASTEXITCODE) { throw 'Unsafe ZIP' }
            $Setup = Join-Path $Dir "client-$Arch/install.cmd"
            $Key = Join-Path $Dir "client-$Arch/conf/sgate.key"
            & $Setup
            if ($LASTEXITCODE -or (Get-Content -LiteralPath $Key -Raw) -notmatch '^[a-f0-9]{64}$') { throw 'Invalid generated key' }
            $Hash = (Get-FileHash -LiteralPath $Key).Hash
            if ($Hash -eq $First) { throw 'Two installations reused one key' }
            $First = $Hash
            & $Setup
            if ($LASTEXITCODE -or (Get-FileHash -LiteralPath $Key).Hash -ne $Hash) { throw 'Existing key replaced' }
        }
    }
} finally {
    Remove-Item -LiteralPath $Temp -Recurse -Force
}
