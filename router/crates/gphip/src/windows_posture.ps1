# Facts about this computer's protection for the device report (HIP), as the
# JSON that windows_report.rs reads. $Mode and $After are set by the caller.
#   report   everything the report needs, with the last update search
#   status   when updates were last searched, or null
#   refresh  search again unless there is a result newer than $After
# A fact that Windows does not give stays null: the report must not guess.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
$microsoft = 'Microsoft Corporation'
$cache = Join-Path $env:ProgramData 'NusaProtect\Private\updates.json'
$unavailable = @()

function Read-Updates {
  try { [IO.File]::ReadAllText($cache) | ConvertFrom-Json } catch { $null }
}

function New-Product([string]$Name, [string]$Vendor, [string]$Version) {
  @{ name = $Name; vendor = $Vendor; version = $Version }
}

function Get-FileProduct([string]$Path, [string]$Name) {
  # Security products register the program that reports for them.
  $file = [Environment]::ExpandEnvironmentVariables($Path)
  try {
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($file)
    New-Product $Name $info.CompanyName $info.ProductVersion
  } catch { New-Product $Name '' '' }
}

function Get-SecurityCenter([string]$Class) {
  # Only Windows for desktops has the Security Center.
  if ((Get-CimInstance Win32_OperatingSystem).ProductType -ne 1) { return }
  Get-CimInstance -Namespace root/SecurityCenter2 -ClassName $Class
}

if ($Mode -eq 'status') {
  $updates = Read-Updates
  if ($updates) { [string]$updates.checked_at } else { 'null' }
  return
}

if ($Mode -eq 'refresh') {
  $updates = Read-Updates
  if ($After -and $updates -and $updates.checked_at -gt $After) {
    [string]$updates.checked_at
    return
  }
  $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  # Windows Update keeps this list current by itself; do not go online for it.
  $searcher.Online = $false
  $found = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'").Updates
  $missing = @(foreach ($update in $found) {
    $description = [string]$update.Description
    @{
      title = [string]$update.Title
      description = $description.Substring(0, [Math]::Min(300, $description.Length))
      kb = [string]($update.KBArticleIDs | Select-Object -First 1)
      category = [string]($update.Categories | Select-Object -First 1 -ExpandProperty Name)
      vendor = $microsoft
      msrc_severity = $update.MsrcSeverity
    }
  })
  $checked = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  $json = @{ checked_at = $checked; missing = @($missing | Select-Object -First 200) } | ConvertTo-Json -Depth 4 -Compress
  $next = $cache + '.new'
  [IO.File]::WriteAllText($next, $json)
  Move-Item -LiteralPath $next -Destination $cache -Force
  [string]$checked
  return
}

$antiMalware = @()
try {
  foreach ($item in Get-SecurityCenter 'AntiVirusProduct') {
    if ($item.displayName -match 'Defender') { continue }
    $antiMalware += @{
      product = Get-FileProduct $item.pathToSignedReportingExe $item.displayName
      # The second byte of the state says whether real-time protection runs.
      enabled = (($item.productState -band 0x1000) -ne 0)
    }
  }
} catch { $unavailable += 'anti-malware products' }
try {
  $defender = Get-MpComputerStatus
  $entry = @{
    product = New-Product 'Microsoft Defender Antivirus' $microsoft $defender.AMProductVersion
    enabled = [bool]$defender.RealTimeProtectionEnabled
    definition_version = [string]$defender.AntivirusSignatureVersion
    engine_version = [string]$defender.AMEngineVersion
  }
  if ($defender.AntivirusSignatureLastUpdated) {
    $entry.definition_date = $defender.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
  }
  if ($defender.FullScanEndTime) {
    $entry.last_scan = $defender.FullScanEndTime.ToString('MM/dd/yyyy HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
  }
  $antiMalware += $entry
} catch { $unavailable += 'Microsoft Defender' }

$system = [Diagnostics.FileVersionInfo]::GetVersionInfo("$env:SystemRoot\System32\kernel32.dll").ProductVersion
$firewall = @()
try {
  # The policy that applies, with group policy included.
  $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
  $firewall += @{
    product = New-Product 'Windows Firewall' $microsoft $system
    enabled = ($profiles.Count -gt 0 -and !($profiles | Where-Object { $_.Enabled -ne 'True' }))
  }
  foreach ($item in Get-SecurityCenter 'FirewallProduct') {
    $firewall += @{
      product = Get-FileProduct $item.pathToSignedReportingExe $item.displayName
      enabled = (($item.productState -band 0x1000) -ne 0)
    }
  }
} catch { $unavailable += 'firewall' }

$encryption = @()
try {
  $volumes = @(Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume)
  $encryption += @{
    product = New-Product 'BitLocker Drive Encryption' $microsoft $system
    drives = @($volumes | Where-Object { $_.DriveLetter } | ForEach-Object {
      @{ name = $_.DriveLetter + '\'; conversion_status = $_.ConversionStatus }
    })
  }
} catch { $unavailable += 'disk encryption' }

$patching = @()
try {
  $agent = [Diagnostics.FileVersionInfo]::GetVersionInfo("$env:SystemRoot\System32\wuaueng.dll").ProductVersion
  $patching += @{
    product = New-Product 'Windows Update Agent' $microsoft $agent
    enabled = ((Get-Service wuauserv).StartType -ne 'Disabled')
  }
} catch { $unavailable += 'patch management' }

$report = @{
  anti_malware = $antiMalware
  firewall = $firewall
  disk_encryption = $encryption
  disk_backup = @(@{ product = New-Product 'Windows Backup and Restore' $microsoft $system })
  patch_management = $patching
  missing_patches = $null
  patches_checked_at = $null
}
$updates = Read-Updates
if ($updates) {
  $report.patches_checked_at = $updates.checked_at
  # After a week the list says little about today, so leave it out.
  if ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $updates.checked_at -lt 604800) {
    $report.missing_patches = @($updates.missing)
  }
}
$report.unavailable = $unavailable
$report | ConvertTo-Json -Depth 6 -Compress
