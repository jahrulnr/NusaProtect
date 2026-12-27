# Installs NusaProtect, connects to a fake gateway on this computer and removes
# it again. It changes the machine, so run it only on a disposable one.
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)][string]$Installer,
  [string]$Screenshots = 'screenshots',
  [int]$DebugPort = 9333
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$name = 'vpn.nusaprotect.test'
$program = Join-Path $env:ProgramFiles 'NusaProtect'
$work = Join-Path ([IO.Path]::GetTempPath()) ('nusaprotect-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $work, $Screenshots | Out-Null
$serverLog = Join-Path $work 'server.log'
$hip = Join-Path $work 'hip.xml'
if (Test-Path $program) { throw 'NusaProtect is already installed here.' }

function Ok([string]$Text) { Write-Host "ok: $Text" }
function Lookup([string]$Name) {
  try { (Resolve-DnsName $Name -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object IPAddress | Select-Object -First 1).IPAddress }
  catch { $null }
}
function Wait-Until([string]$What, [scriptblock]$Test, [int]$Seconds = 40) {
  $until = (Get-Date).AddSeconds($Seconds)
  while (!(& $Test)) {
    if ((Get-Date) -gt $until) { throw "Not within $Seconds seconds: $What" }
    Start-Sleep -Milliseconds 300
  }
}
function Get-NetworkState {
  # Everything the VPN could leave behind.
  @(
    Get-NetRoute -AddressFamily IPv4 | Where-Object DestinationPrefix -notmatch '^(224|255)\.' |
      ForEach-Object { "route $($_.DestinationPrefix) $($_.NextHop) $($_.InterfaceIndex)" }
    Get-DnsClientNrptRule | ForEach-Object { "nrpt $($_.Namespace) $($_.NameServers)" }
    Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -match 'NusaProtect|Wintun' | ForEach-Object { "adapter $($_.Name)" }
  ) | Sort-Object
}
function Assert-Clean([string]$When) {
  $script:left = $null
  try {
    Wait-Until $When { $script:left = Compare-Object $before @(Get-NetworkState); !$script:left } 30
  } catch {
    $script:left | Format-Table | Out-String | Write-Host
    throw "Something was left behind after $When."
  }
}
function Assert-Tunnel {
  Wait-Until 'the work name resolves' { (Lookup 'intranet.corp.test') -eq '10.77.1.10' }
  if (!(Test-Connection 10.77.1.10 -Count 2 -Quiet)) { throw 'The work address does not answer.' }
  Ok 'a work name and its address work'
  if ((Lookup 'outside.corp.test') -ne '198.51.100.77') { throw 'Work name outside the prefixes.' }
  if (!(Test-Connection 198.51.100.77 -Count 2 -Quiet)) { throw 'The work address outside the prefixes does not answer.' }
  Ok 'a work name outside the prefixes gets its own route'
  $public = Lookup 'github.com'
  if (!$public) { throw 'A public name does not resolve.' }
  $adapter = (Find-NetRoute -RemoteIPAddress $public | Select-Object -Last 1).InterfaceAlias
  if ($adapter -match 'NusaProtect|tun') { throw "Public traffic uses $adapter." }
  if ((Invoke-WebRequest 'https://github.com' -UseBasicParsing -TimeoutSec 30).StatusCode -ne 200) { throw 'The internet is out of reach.' }
  Ok 'a public name and its address stay outside the VPN'
}
function App([string[]]$Arguments) {
  & node (Join-Path $PSScriptRoot 'webview.mjs') $DebugPort @Arguments
  if ($LASTEXITCODE -ne 0) { throw "The app did not follow: $Arguments" }
}
function Start-Gateway([string[]]$Extra) {
  # Port 8443, because another program may own 443.
  $script:server = Start-Process python -PassThru -NoNewWindow -RedirectStandardOutput $serverLog -RedirectStandardError (Join-Path $work 'server.err') -ArgumentList (@(
    (Join-Path $PSScriptRoot 'fake_gp_server.py'), '--listen', $address, '--port', '8443', '--address', "${name}:8443",
    '--certificate', (Join-Path $work 'server.pem'), '--hip-file', $hip) + $Extra)
  Wait-Until 'the test gateway starts' { (Test-Path $serverLog) -and (Get-Content $serverLog -Raw) -match 'listening' } 20
}
function Show-Logs {
  foreach ($log in @($serverLog, (Join-Path $work 'server.err'), (Join-Path $work 'cli.log'), (Join-Path $work 'cli.err'), "$env:ProgramData\NusaProtect\installer.log", "$env:ProgramData\NusaProtect\gpservice.log") +
      @(Get-ChildItem "$env:LOCALAPPDATA" -Recurse -Filter 'npgui*.log' -ErrorAction SilentlyContinue | ForEach-Object FullName)) {
    if (Test-Path $log) { Write-Host "==> $log"; Get-Content $log -Tail 60 | Write-Host }
  }
  Get-NetworkState | Write-Host
  Get-CimInstance Win32_Process -Filter "Name='npgui.exe' OR Name='msedgewebview2.exe'" |
    ForEach-Object { "$($_.ProcessId) $($_.ExecutablePath)`n    $($_.CommandLine)" } | Write-Host
  # The whole screen, in case the app itself cannot be asked.
  Add-Type -AssemblyName System.Drawing, System.Windows.Forms
  $size = [Windows.Forms.SystemInformation]::VirtualScreen
  $picture = [Drawing.Bitmap]::new($size.Width, $size.Height)
  try {
    [Drawing.Graphics]::FromImage($picture).CopyFromScreen($size.Location, [Drawing.Point]::Empty, $size.Size)
    $picture.Save((Join-Path (Resolve-Path $Screenshots) 'failure.png'))
  } catch { Write-Host "No picture of the screen: $_" }
}

$outside = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).InterfaceIndex
$address = (Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $outside | Select-Object -First 1).IPAddress
$hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
Add-Content $hosts "`r`n$address $name"
$gitBash = Join-Path $env:ProgramFiles 'Git\bin\bash.exe'
& $gitBash (Join-Path $PSScriptRoot 'make-certificate.sh') $work.Replace('\', '/') $name
if ($LASTEXITCODE -ne 0) { throw 'No test certificate.' }
Import-Certificate (Join-Path $work 'ca.crt') -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
New-NetFirewallRule -DisplayName 'NusaProtect test gateway' -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow | Out-Null
$before = @(Get-NetworkState)

try {
  Start-Gateway
  $setup = Start-Process $Installer -ArgumentList '/S' -PassThru -Wait
  if ($setup.ExitCode -ne 0) { throw "The installer failed with $($setup.ExitCode)." }
  $service = Get-CimInstance Win32_Service -Filter "Name='NusaProtect'"
  if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or $service.StartName -ne 'LocalSystem') { throw 'The service is not running.' }
  $writable = (Get-Acl $program).Access | Where-Object { $_.IdentityReference -match 'Users|Everyone|Authenticated' -and $_.FileSystemRights -match 'Write|Modify|FullControl' }
  if ($writable) { throw 'Ordinary users can change the program folder.' }
  Ok 'installed, and the service runs from a protected folder'

  # Command line: one process does everything.
  Set-Content (Join-Path $work 'password') 'correct horse' -NoNewline
  $cli = Start-Process (Join-Path $program 'cli\npclient.exe') -PassThru -NoNewWindow `
    -RedirectStandardInput (Join-Path $work 'password') -RedirectStandardOutput (Join-Path $work 'cli.log') -RedirectStandardError (Join-Path $work 'cli.err') `
    -ArgumentList @('connect', "${name}:8443", '--user', 'tester', '--passwd-on-stdin', '--hip')
  Assert-Tunnel
  Ok 'the command line connects'
  if ((Get-Content $hip -Raw) -notmatch '<entry name="anti-malware">') { throw 'No device report.' }
  Copy-Item $hip (Join-Path $Screenshots 'device-report.xml')
  Ok 'the gateway got a device report'
  Stop-Process -Id $cli.Id -Force
  Restart-Service NusaProtect
  Assert-Clean 'a killed command line and a service restart'
  Ok 'the service cleans up after a killed command line'

  # The app, with the keyboard only.
  # A policy, because newer versions ignore the environment variable.
  $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments'
  New-Item $policy -Force | Out-Null
  Set-ItemProperty $policy 'npgui.exe' "--remote-debugging-port=$DebugPort --remote-allow-origins=*"
  $gui = Start-Process (Join-Path $program 'npgui.exe') -PassThru
  App 'wait', 'Not connected'
  App 'shot', (Join-Path $Screenshots 'app-1-start.png')
  App 'layout'
  App 'type', "${name}:8443"
  App 'key', 'Enter'
  App 'wait', 'Sign in'
  App 'shot', (Join-Path $Screenshots 'app-2-sign-in.png')
  App 'layout'
  App 'type', 'tester'
  App 'key', 'Tab'
  App 'type', 'correct horse'
  App 'key', 'Enter'
  App 'wait', 'Connected'
  App 'shot', (Join-Path $Screenshots 'app-3-connected.png')
  App 'layout'
  Assert-Tunnel
  Ok 'the app connects through the service'

  # A crash of the service: Windows restarts it, and it puts the network back.
  $old = (Get-CimInstance Win32_Service -Filter "Name='NusaProtect'").ProcessId
  Stop-Process -Id $old -Force
  Wait-Until 'the service restarts' { $now = Get-CimInstance Win32_Service -Filter "Name='NusaProtect'"; $now.State -eq 'Running' -and $now.ProcessId -ne $old }
  Assert-Clean 'a crash of the service'
  Ok 'a crash of the service restores routes and DNS'
  App 'wait', 'Not connected'
  App 'shot', (Join-Path $Screenshots 'app-4-after-crash.png')
  Ok 'the app finds the restarted service by itself'

  # The app kept the session, so it asks for no password this time.
  App 'key', 'Enter'
  App 'wait', 'Connected'
  App 'key', 'Tab'
  App 'key', 'Space'
  App 'wait', 'Not connected'
  Assert-Clean 'disconnecting'
  Ok 'disconnecting restores routes and DNS'

  # The new server knows nothing of the saved session, and wants a sign-in page.
  # It also speaks no TLS but the one that many portals settle on.
  Stop-Process -Id $server.Id -Force
  $server.WaitForExit()
  Start-Gateway '--saml', '--tls12'
  App 'key', 'Enter'
  App 'wait', 'Connected'
  if ((Get-Content $serverLog -Raw) -notmatch '/company/done') { throw 'The company page was not used.' }
  Ok 'the app signs in on a page of the company'
  App 'key', 'Tab'
  App 'key', 'Space'
  App 'wait', 'Not connected'
  Assert-Clean 'disconnecting again'
  Remove-ItemProperty $policy 'npgui.exe'
  $gui.Kill()
  $gui.WaitForExit()

  $remove = Start-Process (Join-Path $program 'uninstall.exe') -WorkingDirectory $env:TEMP -ArgumentList '/S' -PassThru -Wait
  if ($remove.ExitCode -ne 0) { throw "The uninstaller failed with $($remove.ExitCode)." }
  Wait-Until 'the uninstaller finishes' { !(Test-Path $program) } 60
  if (Get-Service NusaProtect -ErrorAction SilentlyContinue) { throw 'The service is still registered.' }
  Assert-Clean 'removing NusaProtect'
  Ok 'removed without a trace in the network settings'
  Write-Host 'all passed'
} catch {
  Show-Logs
  throw
} finally {
  if ($server) { Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue }
}
