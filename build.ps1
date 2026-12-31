<#
  build.ps1 - Builds IPExitStabilizer.exe (zero-dependency .NET 4.8 + WebView2)
  and packages a single-file self-extracting installer: dist\IP出口稳定器-Setup-v<Version>.exe
#>
param(
    [string]$Version = "1.10.0",
    [string]$PreserveCoreFrom = "",
    [switch]$CopyToDesktop
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Dist = Join-Path $Root "dist"
$AppOut = Join-Path $Dist "app"
$Csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"

if (-not (Test-Path $Csc)) { throw "csc.exe not found at $Csc" }

Write-Host "=== [1/4] Preparing dist\app ===" -ForegroundColor Cyan
if (Test-Path $Dist) {
    $old = Get-Item -LiteralPath $Dist -Force
    if ($old.Parent.FullName -ne $Root -or $old.Name -ne "dist" -or $old.LinkType) { throw "Unexpected dist path" }
    Remove-Item -LiteralPath $old.FullName -Recurse -Force
}
New-Item -ItemType Directory -Force -Path "$AppOut\ui", "$AppOut\data" | Out-Null

# Pin the net47 parser, shipped with the desktop app. No NuGet client needed.
$yamlZip = Join-Path $Root "build\YamlDotNet-16.3.0.zip"
New-Item -ItemType Directory -Force -Path (Split-Path $yamlZip) | Out-Null
if (!(Test-Path $yamlZip)) {
    Invoke-WebRequest -UseBasicParsing "https://api.nuget.org/v3-flatcontainer/yamldotnet/16.3.0/yamldotnet.16.3.0.nupkg" -OutFile $yamlZip
}
if ((Get-FileHash $yamlZip).Hash -ne 'E068BCC1243C46C8BFDFE2F27A026BFFF03CDE7C67D9F37C2CDD70BD24A9DFD4') { throw "YamlDotNet checksum mismatch" }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$pkg = [IO.Compression.ZipFile]::OpenRead($yamlZip)
try {
    [IO.Compression.ZipFileExtensions]::ExtractToFile($pkg.GetEntry("lib/net47/YamlDotNet.dll"), "$AppOut\YamlDotNet.dll")
} finally { $pkg.Dispose() }

Copy-Item -LiteralPath "$Root\YamlDotNet-LICENSE.txt" -Destination $AppOut

# Locate WebView2 DLLs (from vendor\, existing install, or installed Python pywebview)
$wvSearch = @(
    (Join-Path $Root "vendor"),
    "E:\IPExitStabilizer",
    "D:\IPExitStabilizer"
)
$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if ($pyCmd) {
    $pyDir = Split-Path -Parent $pyCmd.Source
    $wvSearch += (Join-Path $pyDir "Lib\site-packages\webview\lib")
}
function Copy-RequiredFile($fileName, $destDir, $extraPaths = @()) {
    foreach ($dir in ($wvSearch + $extraPaths)) {
        if (-not $dir) { continue }
        $p1 = Join-Path $dir $fileName
        if (Test-Path $p1) { Copy-Item $p1 $destDir -Force; return $p1 }
        $p2 = Join-Path $dir "runtimes\win-x64\native\$fileName"
        if (Test-Path $p2) { Copy-Item $p2 $destDir -Force; return $p2 }
    }
    throw "Required runtime file not found: $fileName (place it in vendor\ folder)"
}

Copy-RequiredFile "Microsoft.Web.WebView2.Core.dll" $AppOut | Out-Null
Copy-RequiredFile "Microsoft.Web.WebView2.WinForms.dll" $AppOut | Out-Null
Copy-RequiredFile "WebView2Loader.dll" $AppOut | Out-Null

# Bundle open-source Mihomo core so brand-new PCs work immediately out of the box!
$mihomoSearch = @(
    (Join-Path $Root "vendor"),
    "E:\IPExitStabilizer",
    "D:\IPExitStabilizer",
    "$env:ProgramFiles\Clash Verge",
    "D:\Clash Verge",
    "F:\Clash Verge"
)
if ($PreserveCoreFrom) {
    $installedCore = Join-Path $PreserveCoreFrom "mihomo.exe"
    if (!(Test-Path -LiteralPath $installedCore -PathType Leaf)) { throw "Installed core missing" }
    $mihomoSearch = @($PreserveCoreFrom)
}
$mihomoSrc = $null
foreach ($md in $mihomoSearch) {
    foreach ($mn in @("mihomo.exe", "verge-mihomo.exe")) {
        $cand = Join-Path $md $mn
        if (Test-Path $cand) { Copy-Item $cand (Join-Path $AppOut "mihomo.exe") -Force; $mihomoSrc = $cand; break }
    }
    if ($mihomoSrc) { break }
}
if (-not $mihomoSrc) { throw "mihomo.exe not found (place mihomo.exe in vendor\ folder)" }
if ($PreserveCoreFrom -and (Get-FileHash -LiteralPath $installedCore).Hash -ne (Get-FileHash -LiteralPath "$AppOut\mihomo.exe").Hash) {
    throw "Live handoff requires a byte-identical core"
}
Write-Host "Bundled mihomo.exe from $mihomoSrc"

# Bundle GeoIP / GeoSite data so China-direct rules work immediately on a brand-new PC!
$geoDirs = @(
    (Join-Path $Root "vendor"),
    "E:\IPExitStabilizer\data",
    "D:\IPExitStabilizer\data",
    "$env:APPDATA\io.github.clash-verge-rev.clash-verge-rev",
    "$env:APPDATA\com.qianmo\qianmo"
)
foreach ($gf in @("geoip.dat", "geosite.dat", "Country.mmdb")) {
    foreach ($gd in $geoDirs) {
        $gp = Join-Path $gd $gf
        if (Test-Path $gp) { Copy-Item $gp "$AppOut\data\$gf" -Force; break }
    }
}

# Copy UI & icons
Copy-Item (Join-Path $Root "src\ui\index.html") "$AppOut\ui\index.html" -Force
Copy-Item (Join-Path $Root "assets\app.ico") "$AppOut\app.ico" -Force
Copy-Item (Join-Path $Root "assets\app.png") "$AppOut\app.png" -Force

Write-Host "=== [2/4] Compiling IPExitStabilizer.exe ===" -ForegroundColor Cyan
$srcFiles = @(
    (Join-Path $Root "src\AppState.cs"),
    (Join-Path $Root "src\ProxyGuard.cs"),
    (Join-Path $Root "src\CoreRecovery.cs"),
    (Join-Path $Root "src\RouteMaintenance.cs"),
    (Join-Path $Root "src\ProbeExitCountry.cs"),
    (Join-Path $Root "src\Tun.cs"),
    (Join-Path $Root "src\CodexRepair.cs"),
    (Join-Path $Root "src\ProxyEngine.cs"),
    (Join-Path $Root "src\ChannelRoutes.cs"),
    (Join-Path $Root "src\Updater.cs"),
    (Join-Path $Root "src\ApiServer.cs"),
    (Join-Path $Root "src\MainForm.cs"),
    (Join-Path $Root "src\Program.cs")
)

$icoPath = Join-Path $Root "assets\app.ico"
$exeOut = Join-Path $AppOut "IPExitStabilizer.exe"
$wvCore = Join-Path $AppOut "Microsoft.Web.WebView2.Core.dll"
$wvForms = Join-Path $AppOut "Microsoft.Web.WebView2.WinForms.dll"

$cscArgs = @(
    "/nologo",
    "/target:winexe",
    "/platform:x64",
    "/optimize+",
    "/win32icon:$icoPath",
    "/out:$exeOut",
    "/r:System.dll",
    "/r:System.Core.dll",
    "/r:System.Drawing.dll",
    "/r:System.Windows.Forms.dll",
    "/r:System.Web.Extensions.dll",
    "/r:$AppOut\YamlDotNet.dll",
    "/r:$wvCore",
    "/r:$wvForms"
) + $srcFiles

& $Csc @cscArgs

if ($LASTEXITCODE -ne 0) { throw "IPExitStabilizer.exe compilation failed!" }
Write-Host "Built: $AppOut\IPExitStabilizer.exe" -ForegroundColor Green

Write-Host "=== [3/4] Packing payload.zip ===" -ForegroundColor Cyan
$payloadZip = Join-Path $Dist "payload.zip"
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($AppOut, $payloadZip, [System.IO.Compression.CompressionLevel]::Optimal, $false)
Write-Host ("Payload ZIP size: {0:N2} MB" -f ((Get-Item $payloadZip).Length / 1MB))

Write-Host "=== [4/4] Compiling standalone Setup installer ===" -ForegroundColor Cyan
$setupOut = Join-Path $Dist ("IP出口稳定器-Setup-v" + $Version + ".exe")
$setupSrc = Join-Path $Root "installer\SetupWizard.cs"
$setupArgs = @(
    "/nologo",
    "/target:winexe",
    "/platform:x64",
    "/optimize+",
    "/win32icon:$icoPath",
    "/resource:$payloadZip,payload.zip",
    "/out:$setupOut",
    "/r:System.dll",
    "/r:System.Drawing.dll",
    "/r:System.Windows.Forms.dll",
    "/r:System.IO.Compression.dll",
    $setupSrc
)
& $Csc @setupArgs

if ($LASTEXITCODE -ne 0) { throw "Setup installer compilation failed!" }
Write-Host ("Built Installer: {0} ({1:N2} MB)" -f $setupOut, ((Get-Item $setupOut).Length / 1MB)) -ForegroundColor Green

if ($CopyToDesktop) {
    $desk = [Environment]::GetFolderPath("Desktop")
    $deskDest = Join-Path $desk (Split-Path -Leaf $setupOut)
    Copy-Item $setupOut $deskDest -Force
    Write-Host "Copied installer to Desktop: $deskDest" -ForegroundColor Green
}
