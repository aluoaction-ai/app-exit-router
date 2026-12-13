$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot
$work = Join-Path $root ("build\test-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work | Out-Null
$setup = (Get-ChildItem -LiteralPath "$root\dist" -Filter "*Setup*.exe" | Select-Object -First 1).FullName
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /platform:x64 "/out:$work\InstallSmoke.exe" "$PSScriptRoot\InstallSmoke.cs"
if ($LASTEXITCODE) { throw "Smoke compilation failed" }
& "$work\InstallSmoke.exe" $setup "$root\dist\app"
if ($LASTEXITCODE) { throw "Isolated installation failed" }
foreach ($file in "YamlDotNet.dll","mihomo.exe") {
    Copy-Item -LiteralPath "$work\isolated-install\$file" -Destination $work
}
Copy-Item -LiteralPath "$root\dist\app\data" -Destination $work -Recurse
$src = [IO.File]::ReadAllText("$root\src\AppState.cs").Replace("= 7891;", "= 27891;").Replace("= 19091;", "= 29091;").Replace("= 19092;", "= 29092;")
[IO.File]::WriteAllText("$work\AppState.cs",$src)
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /platform:x64 /r:System.Web.Extensions.dll "/r:$work\YamlDotNet.dll" "/out:$work\Regression.exe" "$work\AppState.cs" "$root\src\ProxyEngine.cs" "$root\src\ChannelRoutes.cs" "$root\src\ProxyGuard.cs" "$root\src\Tun.cs" "$root\src\CodexRepair.cs" "$root\src\ApiServer.cs" "$root\src\Updater.cs" "$PSScriptRoot\Regression.cs"
if ($LASTEXITCODE) { throw "Compilation failed" }
& "$work\Regression.exe"
if ($LASTEXITCODE) { throw "Test failed in $work" }
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /platform:x64 "/out:$work\Loopback.exe" "$PSScriptRoot\Loopback.cs"
if ($LASTEXITCODE) { throw "Loopback compilation failed" }
& "$work\Loopback.exe"
if ($LASTEXITCODE) { throw "Loopback failed" }
