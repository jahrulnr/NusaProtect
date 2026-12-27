# Pack NusaProtect for Windows into one installer. Run on Windows, after the
# backend and the GUI are built:
#   packaging\windows\build-installer.ps1 -Version 1.0.0 -Architecture x64 `
#     -NativePrefix C:\native -MsysRoot C:\msys64 -MsysSubsystem ucrt64 -Wintun C:\wintun
# router\packaging\windows holds the installer itself. SIGN_SCRIPT may name a
# script that signs the files it gets with -Files.
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
  [Parameter(Mandatory=$true)][ValidateSet('x64', 'arm64')][string]$Architecture,
  [Parameter(Mandatory=$true)][string]$NativePrefix,
  [Parameter(Mandatory=$true)][string]$MsysRoot,
  [Parameter(Mandatory=$true)][ValidateSet('ucrt64', 'clangarm64')][string]$MsysSubsystem,
  [Parameter(Mandatory=$true)][string]$Wintun,
  [string]$BackendDirectory,
  [string]$Gui,
  [string]$MakeNsis = (Join-Path ${env:ProgramFiles(x86)} 'NSIS\makensis.exe'),
  [string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
if (!$BackendDirectory) { $BackendDirectory = Join-Path $repo 'router\target\release' }
if (!$Gui) { $Gui = Join-Path $repo 'src-tauri\target\release\nusaprotect.exe' }
if (!$OutputDirectory) { $OutputDirectory = Join-Path $repo '.build' }
$payload = Join-Path $OutputDirectory "windows-$Architecture"
if (Test-Path $payload) { Remove-Item $payload -Recurse -Force }
$licenses = Join-Path $payload 'licenses'
$cli = Join-Path $payload 'cli'
New-Item -ItemType Directory -Force $licenses, $cli | Out-Null

Copy-Item $Gui (Join-Path $payload 'npgui.exe')
Copy-Item (Join-Path $BackendDirectory 'gpservice.exe') (Join-Path $payload 'npservice.exe')
Copy-Item (Join-Path $BackendDirectory 'gpauth.exe') (Join-Path $payload 'npauth.exe')
Copy-Item (Join-Path $BackendDirectory 'gpclient.exe') (Join-Path $cli 'npclient.exe')

$driver = if ($Architecture -eq 'arm64') { 'arm64' } else { 'amd64' }
Copy-Item (Join-Path $Wintun "bin\$driver\wintun.dll") $payload
Copy-Item (Join-Path $Wintun 'LICENSE.txt') (Join-Path $licenses 'Wintun.txt')
Copy-Item (Join-Path $NativePrefix 'bin\*.dll') $payload

# The packages that the libraries come from, with their licences.
$bash = Join-Path $MsysRoot 'usr\bin\bash.exe'
foreach ($dll in Get-ChildItem (Join-Path $NativePrefix 'bin') -Filter '*.dll') {
  if ($dll.Name -like 'libopenconnect*') { continue }
  $package = & $bash -lc "pacman -Qoq '/$MsysSubsystem/bin/$($dll.Name)'"
  if ($LASTEXITCODE -ne 0) { throw "No package owns $($dll.Name)." }
  $name = $package -replace '^mingw-w64-(ucrt-x86_64|clang-aarch64)-', ''
  $source = Join-Path $MsysRoot "$MsysSubsystem\share\licenses\$name"
  $target = Join-Path $licenses $name
  if (Test-Path $target) { continue }
  if (Test-Path $source) { Copy-Item $source $target -Recurse }
  else {
    New-Item -ItemType Directory $target | Out-Null
    & $bash -lc "pacman -Qi '$package'" | Set-Content (Join-Path $target 'package.txt') -Encoding utf8
  }
}
Copy-Item (Join-Path $repo 'LICENSE') (Join-Path $licenses 'NusaProtect.txt')
Copy-Item (Join-Path $repo 'router\crates\openconnect\deps\openconnect\COPYING.LGPL') (Join-Path $licenses 'OpenConnect.txt')
Copy-Item (Join-Path $repo 'router\packaging\windows\licenses\*') $licenses

@{ product = 'NusaProtect'; architecture = $Architecture; version = $Version } |
  ConvertTo-Json | Set-Content (Join-Path $payload 'build-info.json') -Encoding ascii

$sign = $env:SIGN_SCRIPT
if ($sign) {
  & $sign -Files (@(Get-ChildItem $payload -Filter '*.exe') + @(Get-ChildItem $payload -Filter 'libopenconnect*.dll') + @(Get-ChildItem $cli -Filter '*.exe')).FullName
}
Copy-Item (Join-Path $payload '*.dll') $cli

$installer = Join-Path $OutputDirectory "NusaProtect_${Version}_windows-$Architecture-setup.exe"
$arguments = @('/V2', "/DTARGET_ARCH=$Architecture", "/DPAYLOAD_DIR=$payload", "/DOUTPUT_FILE=$installer", "/DPRODUCT_VERSION=$Version")
if ($sign) { $arguments += "/DSIGN_SCRIPT=$sign" }
& $MakeNsis @arguments (Join-Path $repo 'router\packaging\windows\installer.nsi')
if ($LASTEXITCODE -ne 0) { throw 'Building the installer failed.' }
Write-Host $installer
