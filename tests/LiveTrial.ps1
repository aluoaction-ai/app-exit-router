param([Parameter(Mandatory=$true)][string]$Installed, [switch]$BuildOnly)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$Installed = (Get-Item -LiteralPath $Installed).FullName.TrimEnd('\')
$app = Join-Path $root 'build\live1100'
if ($Installed -eq $app) { throw 'Select the existing Windows installation.' }
$exe = Join-Path $app 'IPExitStabilizerTrial.exe'
if (Get-Process -Name IPExitStabilizerTrial -ErrorAction SilentlyContinue) { throw 'Exit the trial from its tray first.' }
foreach ($endpoint in [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()) {
    if ($endpoint.Port -in 27891,29091,29092,27883) { throw "Trial port occupied $($endpoint.Port)" }
}
foreach ($dir in @("$root\build",$app,"$app\data","$app\ui")) {
    if (!(Test-Path -LiteralPath $dir)) { [void][IO.Directory]::CreateDirectory($dir) }
    $item = Get-Item -LiteralPath $dir
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe trial directory.' }
    if ($dir -eq $app) {
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true,$false)
        foreach ($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
        }
        if ($PSVersionTable.PSEdition -eq 'Core') { [IO.FileSystemAclExtensions]::SetAccessControl($item,$acl) }
        else { $item.SetAccessControl($acl) }
    }
}
# Production files are strictly read-only. Never import a generated YAML or controller key.
foreach ($file in @('mihomo.exe','Microsoft.Web.WebView2.Core.dll','Microsoft.Web.WebView2.WinForms.dll','WebView2Loader.dll','YamlDotNet.dll','YamlDotNet-LICENSE.txt','app.ico','app.png','data\geoip.dat','data\geosite.dat','data\Country.mmdb','data\ASN.mmdb','rules.json','settings.json')) {
    if (Test-Path -LiteralPath "$app\$file") { continue }
    if ($file.StartsWith('data\') -and !(Test-Path -LiteralPath "$Installed\$file")) { continue }
    [IO.File]::Copy("$Installed\$file","$app\$file",$false)
}
# Redirect saved subscription cache paths in the private snapshot. External VPN profiles remain read-only.
$rules = [IO.File]::ReadAllText("$app\rules.json")
$cache = "$Installed\data\subs"
if ($rules.Contains($cache.Replace('\','\\'))) {
    [void][IO.Directory]::CreateDirectory("$app\data\subs")
    foreach ($f in (Get-ChildItem -LiteralPath $cache -File)) {
        if (($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $f.Extension -notin '.yaml','.yml') { continue }
        if (!(Test-Path -LiteralPath "$app\data\subs\$($f.Name)")) { [IO.File]::Copy($f.FullName,"$app\data\subs\$($f.Name)",$false) }
    }
    [IO.File]::WriteAllText("$app\rules.json",$rules.Replace($cache.Replace('\','\\'),"$app\data\subs".Replace('\','\\')))
}
Copy-Item -LiteralPath "$root\src\ui\index.html" -Destination "$app\ui\index.html" -Force
$files = (Get-ChildItem -LiteralPath "$root\src" -Filter '*.cs' -File).FullName
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:winexe /platform:x64 /optimize+ /define:LIVE_TRIAL "/win32icon:$app\app.ico" "/out:$exe" /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Web.Extensions.dll "/r:$app\YamlDotNet.dll" "/r:$app\Microsoft.Web.WebView2.Core.dll" "/r:$app\Microsoft.Web.WebView2.WinForms.dll" $files
if ($LASTEXITCODE) { throw 'Trial build failed.' }
if (!$BuildOnly) {
    Start-Process -FilePath $exe -WorkingDirectory $app -WindowStyle Normal -PassThru | Select-Object Id,ProcessName
}
