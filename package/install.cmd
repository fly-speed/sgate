@echo off
setlocal
cd /d "%~dp0" || exit /b 1
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; if (Test-Path -LiteralPath 'conf\sgate.key' -PathType Leaf) {exit 0}; $bytes=New-Object byte[] 32; $rng=[Security.Cryptography.RandomNumberGenerator]::Create(); try {$rng.GetBytes($bytes)} finally {$rng.Dispose()}; $key=[BitConverter]::ToString($bytes).Replace('-','').ToLowerInvariant(); $stream=[IO.File]::Open('conf\sgate.key',[IO.FileMode]::CreateNew); try {$stream.Write([Text.Encoding]::ASCII.GetBytes($key),0,64)} finally {$stream.Dispose()}"
if errorlevel 1 exit /b 1
echo Ready. Open bin\sgate-control.exe and configure your server credentials.
