<#
.SYNOPSIS
    Full audit of a Windows laptop: hardware, performance, storage, battery,
    network, security, software, services, and event logs.

.DESCRIPTION
    Self-contained PowerShell 5.1+ script. Run it on any Windows 10/11 laptop.
    No external modules, no network required (one optional public-IP lookup).

    Output: HTML report + JSON dump on the Desktop.
    Some checks (BitLocker, TPM, full Defender state) require Administrator.

.PARAMETER OutputDir
    Where to write the report. Default: user's Desktop.

.PARAMETER NoOpen
    Do not open the report in the default browser when finished.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Invoke-WindowsAudit.ps1

.EXAMPLE
    # As Administrator (right-click PowerShell -> Run as Administrator):
    .\Invoke-WindowsAudit.ps1
#>

[CmdletBinding()]
param(
    [string]$OutputDir = "$env:USERPROFILE\Desktop",
    [switch]$NoOpen,
    # Adds slow / specialty checks: thermal, USB/BT/monitor/PCI inventory, TCP connections,
    # HOSTS/proxy/routes, Wi-Fi signal, internet connectivity test, IP geolocation,
    # Defender threats / ASR rules / local admins / failed logons / stored creds /
    # RDP-SMB-WinRM / browser extensions / PS exec policy / startup folders,
    # WSL / Hyper-V / Docker / IDE extensions / winget upgrades,
    # shadow copies / recycle bin / WinSxS+temp sizes / ChkDsk / NTFS errors,
    # power lid+button actions / hibernation / fast startup,
    # pending reboot / activation / DISM CheckHealth / SFC / install events,
    # telemetry / activity history / location services.
    [switch]$Deep
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Try-Get {
    param([scriptblock]$Block, $Default = $null)
    try { & $Block } catch { $Default }
}

function HtmlEscape {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    $Text -replace '&','&amp;' -replace '<','&lt;' -replace '>','&gt;' `
          -replace '"','&quot;' -replace "'",'&#39;'
}

function Format-Bytes {
    param([double]$Bytes)
    if ($Bytes -ge 1TB) { return ('{0:N2} TB' -f ($Bytes / 1TB)) }
    if ($Bytes -ge 1GB) { return ('{0:N2} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N2} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N2} KB' -f ($Bytes / 1KB)) }
    "$Bytes B"
}

$script:stepCounter = 0
function Step {
    # Accepts either old form  Step '1/15' 'CPU'  or new form  Step 'CPU'.
    # Numeric label is ignored; we auto-number so adding sections doesn't
    # require renumbering every existing call.
    param([string]$LabelOrTitle, [string]$TitleOrEmpty)
    $script:stepCounter++
    $title = if ($TitleOrEmpty) { $TitleOrEmpty } else { $LabelOrTitle }
    Write-Host ("[step {0:D2}] {1}" -f $script:stepCounter, $title) -ForegroundColor Cyan
}

# Render an [ordered] hashtable as a key/value HTML table.
function Render-KV {
    param($Map)
    if (-not $Map -or $Map.Count -eq 0) {
        return "<p class='empty'>No data.</p>"
    }
    $rows = foreach ($k in $Map.Keys) {
        $v = $Map[$k]
        $cell =
            if ($null -eq $v -or $v -eq '') { "<em class='muted'>n/a</em>" }
            elseif ($v -is [bool]) {
                if ($v) { "<span class='ok'>Yes</span>" } else { "<span class='warn'>No</span>" }
            }
            elseif ($v -is [datetime]) { HtmlEscape ($v.ToString('yyyy-MM-dd HH:mm:ss')) }
            else { HtmlEscape ("$v") }
        "<tr><th>$(HtmlEscape $k)</th><td>$cell</td></tr>"
    }
    "<table class='kv'>$($rows -join '')</table>"
}

# Render an array of [ordered] hashtables (or PSObjects) as a grid.
function Render-Grid {
    param($Rows)
    if (-not $Rows -or @($Rows).Count -eq 0) {
        return "<p class='empty'>No data.</p>"
    }
    $first = @($Rows)[0]
    $headers =
        if ($first -is [System.Collections.IDictionary]) { @($first.Keys) }
        else { $first.PSObject.Properties.Name }

    $head = "<tr>$(($headers | ForEach-Object { '<th>' + (HtmlEscape $_) + '</th>' }) -join '')</tr>"
    $body = foreach ($row in $Rows) {
        $cells = foreach ($h in $headers) {
            $v =
                if ($row -is [System.Collections.IDictionary]) { $row[$h] }
                else { $row.$h }
            $enc =
                if ($null -eq $v) { '' }
                elseif ($v -is [bool]) {
                    if ($v) { "<span class='ok'>Yes</span>" } else { "<span class='warn'>No</span>" }
                }
                elseif ($v -is [datetime]) { HtmlEscape ($v.ToString('yyyy-MM-dd HH:mm:ss')) }
                else { HtmlEscape ("$v") }
            "<td>$enc</td>"
        }
        "<tr>$($cells -join '')</tr>"
    }
    "<table class='grid'>$head$($body -join '')</table>"
}

# ----------------------------------------------------------------------------
# Collection
# ----------------------------------------------------------------------------

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$audit = [ordered]@{}
$audit.RunAt    = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
$audit.IsAdmin  = Test-Admin
$audit.Hostname = $env:COMPUTERNAME
$audit.User     = "$env:USERDOMAIN\$env:USERNAME"
$audit.PsVersion = $PSVersionTable.PSVersion.ToString()

Write-Host ""
Write-Host "=== Windows Audit ===" -ForegroundColor Yellow
Write-Host ("Host: {0}    Admin: {1}" -f $audit.Hostname, $audit.IsAdmin)
Write-Host ""

# --- 1. System --------------------------------------------------------------
Step '1/15' 'System info'
$os  = Get-CimInstance Win32_OperatingSystem
$cs  = Get-CimInstance Win32_ComputerSystem
$bios = Try-Get { Get-CimInstance Win32_BIOS }
$audit.System = [ordered]@{
    OS              = $os.Caption
    Version         = $os.Version
    Build           = $os.BuildNumber
    Architecture    = $os.OSArchitecture
    InstallDate     = $os.InstallDate
    LastBoot        = $os.LastBootUpTime
    UptimeHours     = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
    Manufacturer    = $cs.Manufacturer
    Model           = $cs.Model
    SystemType      = $cs.SystemType
    Domain          = $cs.Domain
    PartOfDomain    = [bool]$cs.PartOfDomain
    SerialNumber    = $bios.SerialNumber
    BIOSVersion     = $bios.SMBIOSBIOSVersion
    BIOSReleaseDate = $bios.ReleaseDate
}

# --- 2. CPU -----------------------------------------------------------------
Step '2/15' 'CPU'
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$audit.CPU = [ordered]@{
    Name              = $cpu.Name
    Manufacturer      = $cpu.Manufacturer
    Cores             = $cpu.NumberOfCores
    LogicalProcessors = $cpu.NumberOfLogicalProcessors
    MaxClockMHz       = $cpu.MaxClockSpeed
    CurrentClockMHz   = $cpu.CurrentClockSpeed
    LoadPercent       = $cpu.LoadPercentage
    L2CacheKB         = $cpu.L2CacheSize
    L3CacheKB         = $cpu.L3CacheSize
    Socket            = $cpu.SocketDesignation
    Virtualization    = [bool]$cpu.VirtualizationFirmwareEnabled
}

# --- 3. Memory --------------------------------------------------------------
Step '3/15' 'Memory'
$modules = @(Get-CimInstance Win32_PhysicalMemory)
$totalRamBytes = ($modules | Measure-Object Capacity -Sum).Sum
$audit.MemorySummary = [ordered]@{
    TotalGB       = [math]::Round($totalRamBytes / 1GB, 2)
    UsedGB        = [math]::Round(($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1MB, 2)
    FreeGB        = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
    UsedPercent   = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1)
    PageFileGB    = [math]::Round($os.SizeStoredInPagingFiles / 1MB, 2)
    SlotsUsed     = $modules.Count
}
$audit.MemoryModules = @($modules | ForEach-Object {
    [ordered]@{
        Slot         = $_.DeviceLocator
        CapacityGB   = [math]::Round($_.Capacity / 1GB, 0)
        SpeedMHz     = $_.Speed
        Manufacturer = $_.Manufacturer
        PartNumber   = ("$($_.PartNumber)").Trim()
        Serial       = ("$($_.SerialNumber)").Trim()
    }
})

# --- 4. GPU & display -------------------------------------------------------
Step '4/15' 'GPU & display'
$audit.GPU = @(Get-CimInstance Win32_VideoController | ForEach-Object {
    [ordered]@{
        Name          = $_.Name
        DriverVersion = $_.DriverVersion
        DriverDate    = $_.DriverDate
        VRAMGB        = [math]::Round([double]$_.AdapterRAM / 1GB, 2)
        Resolution    = "$($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)"
        RefreshHz     = $_.CurrentRefreshRate
        Status        = $_.Status
    }
})

# --- 5. Storage -------------------------------------------------------------
Step '5/15' 'Storage'
$audit.PhysicalDisks = @(Try-Get {
    Get-PhysicalDisk | ForEach-Object {
        [ordered]@{
            FriendlyName      = $_.FriendlyName
            MediaType         = $_.MediaType
            BusType           = $_.BusType
            SizeGB            = [math]::Round($_.Size / 1GB, 0)
            HealthStatus      = $_.HealthStatus
            OperationalStatus = ($_.OperationalStatus -join ', ')
            Serial            = ("$($_.SerialNumber)").Trim()
        }
    }
} @())
$audit.Volumes = @(Try-Get {
    Get-Volume | Where-Object DriveLetter | Sort-Object DriveLetter | ForEach-Object {
        [ordered]@{
            Drive        = "$($_.DriveLetter):"
            Label        = $_.FileSystemLabel
            FileSystem   = $_.FileSystem
            SizeGB       = [math]::Round($_.Size / 1GB, 1)
            FreeGB       = [math]::Round($_.SizeRemaining / 1GB, 1)
            UsedPercent  = if ($_.Size) { [math]::Round((($_.Size - $_.SizeRemaining) / $_.Size) * 100, 1) } else { 0 }
            Health       = $_.HealthStatus
        }
    }
} @())

# Top 10 largest folders under user profile.
# Uses .NET DirectoryInfo.Enumerate*() (much faster than Get-ChildItem -Recurse)
# and prunes dev-junk dirs (node_modules / .git / target / etc.) at traversal
# time so they don't bog down the scan.
function Get-DirSizeFast {
    param([string]$Path)
    $skip = '(?i)^(node_modules|\.git|target|__pycache__|\.venv|venv|\.next|dist|build|\.cache)$'
    $sum  = [int64]0
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Path)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try {
            $di = New-Object System.IO.DirectoryInfo $dir
            foreach ($f in $di.EnumerateFiles()) {
                if (-not ($f.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                    $sum += $f.Length
                }
            }
            foreach ($d in $di.EnumerateDirectories()) {
                if (($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -or
                    $d.Name -match $skip) { continue }
                $stack.Push($d.FullName)
            }
        } catch { }
    }
    $sum
}
$audit.LargestUserFolders = @(Try-Get {
    Get-ChildItem -Path $env:USERPROFILE -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        [ordered]@{
            Path   = $_.FullName
            SizeGB = [math]::Round([double](Get-DirSizeFast $_.FullName) / 1GB, 2)
        }
    } | Sort-Object { $_.SizeGB } -Descending | Select-Object -First 10
} @())

# --- 6. Disk reliability (SMART-style counters) ----------------------------
Step '6/15' 'Disk reliability (SMART)'
$audit.DiskReliability = @(Try-Get {
    Get-PhysicalDisk | ForEach-Object {
        $disk = $_
        $r = Try-Get { $disk | Get-StorageReliabilityCounter -ErrorAction Stop }
        if ($r) {
            $poh   = $r.PowerOnHours
            $years = if ($poh) { [math]::Round($poh / 8760, 1) }
            [ordered]@{
                Disk            = $disk.FriendlyName
                Wear            = $r.Wear
                TemperatureC    = $r.Temperature
                TemperatureMaxC = $r.TemperatureMax
                ReadErrors      = $r.ReadErrorsTotal
                WriteErrors     = $r.WriteErrorsTotal
                PowerOnHours    = $poh
                PowerOnYears    = $years
                StartStopCycles = $r.StartStopCycleCount
            }
        } else {
            [ordered]@{
                Disk = $disk.FriendlyName
                Note = 'Reliability counters unavailable (drive does not expose them, or insufficient privilege)'
            }
        }
    }
} @())

# --- 7. Battery -------------------------------------------------------------
Step '7/15' 'Battery'
$bat = Try-Get { Get-CimInstance Win32_Battery -ErrorAction Stop }
if ($bat) {
    $statusName = switch ($bat.BatteryStatus) {
        1 { 'Discharging' } 2 { 'AC Power' } 3 { 'Fully Charged' }
        4 { 'Low' } 5 { 'Critical' } 6 { 'Charging' } 7 { 'Charging & High' }
        8 { 'Charging & Low' } 9 { 'Charging & Critical' } 10 { 'Undefined' }
        11 { 'Partially Charged' } default { "Status $($bat.BatteryStatus)" }
    }
    $audit.Battery = [ordered]@{
        Name                     = $bat.Name
        DeviceID                 = $bat.DeviceID
        ChargeRemainingPercent   = $bat.EstimatedChargeRemaining
        EstimatedRunTimeMinutes  = if ($bat.EstimatedRunTime -lt 71582788) { $bat.EstimatedRunTime } else { 'On AC' }
        Status                   = $statusName
        DesignCapacityMWh        = $null
        FullChargeCapacityMWh    = $null
        HealthPercent            = $null
        CycleCount               = $null
    }

    # Detailed battery report via powercfg (parses XML output)
    $batXml = Join-Path $env:TEMP "audit-battery-$([guid]::NewGuid()).xml"
    $batHtml = Join-Path $OutputDir "WindowsAudit-battery-report.html"
    Try-Get {
        powercfg /batteryreport /output $batXml /xml /duration 14 2>&1 | Out-Null
        powercfg /batteryreport /output $batHtml /duration 14 2>&1 | Out-Null
    }
    if (Test-Path $batXml) {
        Try-Get {
            [xml]$x = Get-Content $batXml
            $design = [int]$x.BatteryReport.Batteries.Battery.DesignCapacity
            $full   = [int]$x.BatteryReport.Batteries.Battery.FullChargeCapacity
            $cycles = Try-Get { [int]$x.BatteryReport.Batteries.Battery.CycleCount } 0
            if ($design -gt 0) {
                $audit.Battery.DesignCapacityMWh     = $design
                $audit.Battery.FullChargeCapacityMWh = $full
                $audit.Battery.HealthPercent         = [math]::Round(($full / $design) * 100, 1)
                $audit.Battery.CycleCount            = $cycles
            }
        }
        Remove-Item $batXml -Force -ErrorAction SilentlyContinue
    }
    $audit.Battery.DetailedReportPath = if (Test-Path $batHtml) { $batHtml } else { $null }
}
else {
    $audit.Battery = $null
}

# --- 8. Network -------------------------------------------------------------
Step '8/15' 'Network'
$audit.NetworkAdapters = @(Try-Get {
    Get-NetAdapter | Sort-Object Status, Name | ForEach-Object {
        $ip = (Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).IPAddress -join ', '
        [ordered]@{
            Name         = $_.Name
            Description  = $_.InterfaceDescription
            Status       = $_.Status
            MAC          = $_.MacAddress
            LinkSpeed    = $_.LinkSpeed
            IPv4         = $ip
        }
    }
} @())
$audit.DNS = @(Try-Get {
    Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object ServerAddresses | ForEach-Object {
            [ordered]@{ Interface = $_.InterfaceAlias; Servers = $_.ServerAddresses -join ', ' }
        }
} @())
$audit.PublicIP = Try-Get {
    (Invoke-RestMethod -Uri 'https://api.ipify.org?format=json' -TimeoutSec 5).ip
} 'unavailable'
$audit.WiFiProfiles = @(Try-Get {
    # Locale-resilient: any line containing "Profil" / "Profile" with a colon-separated value,
    # excluding the section header (lines mentioning interface/Wi-Fi) and the Group Policy line.
    netsh wlan show profiles 2>$null | ForEach-Object {
        if ($_ -match '(?i)profil' -and $_ -match ':\s' -and
            $_ -notmatch '(?i)group policy|stratégie de groupe|sur l''interface|on interface') {
            $parts = $_ -split ':\s*', 2
            if ($parts.Count -eq 2) {
                $name = $parts[1].Trim()
                if ($name -and $name -notmatch '^(<None>|Aucun|None)$') { $name }
            }
        }
    }
} @())

# --- 9. Security ------------------------------------------------------------
Step '9/15' 'Security'
$audit.Defender = Try-Get {
    $d = Get-MpComputerStatus -ErrorAction Stop
    $sigAge = $null
    if ($d.AntivirusSignatureLastUpdated) {
        $sigAge = [math]::Round(((Get-Date) - $d.AntivirusSignatureLastUpdated).TotalHours, 1)
    }
    [ordered]@{
        AntivirusEnabled       = [bool]$d.AntivirusEnabled
        RealTimeProtection     = [bool]$d.RealTimeProtectionEnabled
        TamperProtected        = [bool]$d.IsTamperProtected
        BehaviorMonitorEnabled = [bool]$d.BehaviorMonitorEnabled
        SignatureLastUpdated   = $d.AntivirusSignatureLastUpdated
        SignatureAgeHours      = $sigAge
        QuickScanLast          = $d.QuickScanEndTime
        FullScanLast           = $d.FullScanEndTime
    }
} ([ordered]@{ Note = 'Defender state unavailable (non-Defender AV, or insufficient privileges)' })

$audit.Firewall = @(Try-Get {
    Get-NetFirewallProfile | ForEach-Object {
        [ordered]@{ Profile = $_.Name; Enabled = [bool]$_.Enabled }
    }
} @())

$audit.BitLocker = @(Try-Get {
    Get-BitLockerVolume -ErrorAction Stop | ForEach-Object {
        [ordered]@{
            Drive            = $_.MountPoint
            Protection       = "$($_.ProtectionStatus)"
            EncryptPercent   = $_.EncryptionPercentage
            VolumeStatus     = "$($_.VolumeStatus)"
            EncryptionMethod = "$($_.EncryptionMethod)"
        }
    }
} @())

$audit.UAC = [ordered]@{
    Enabled = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA -eq 1
    Level   = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name ConsentPromptBehaviorAdmin -ErrorAction SilentlyContinue).ConsentPromptBehaviorAdmin
}
$audit.SecureBoot = Try-Get { [bool](Confirm-SecureBootUEFI) } 'unknown (legacy BIOS or no privilege)'
$audit.TPM = Try-Get {
    $t = Get-Tpm -ErrorAction Stop
    [ordered]@{
        Present = [bool]$t.TpmPresent
        Ready   = [bool]$t.TpmReady
        Enabled = [bool]$t.TpmEnabled
        Activated = [bool]$t.TpmActivated
        ManufacturerVersion = "$($t.ManufacturerVersion)"
    }
} ([ordered]@{ Note = 'TPM info unavailable (no privilege or no TPM module)' })

# --- 10. Performance snapshot ----------------------------------------------
Step '10/15' 'Performance snapshot'
# Use Win32_PerfFormattedData (locale-independent) instead of Get-Counter (localized paths).
$diskPerf = Try-Get { Get-CimInstance -ClassName Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'" -ErrorAction Stop }
$diskQueue = $null; $diskBusy = $null
if ($diskPerf) {
    $diskQueue = [math]::Round([double]$diskPerf.CurrentDiskQueueLength, 2)
    $diskBusy  = [math]::Round([double]$diskPerf.PercentDiskTime, 1)
}
$audit.Performance = [ordered]@{
    CPULoadPercent    = $cpu.LoadPercentage
    MemoryUsedPercent = $audit.MemorySummary.UsedPercent
    DiskQueueLength   = $diskQueue
    DiskBusyPercent   = $diskBusy
    ProcessCount      = (Get-Process).Count
    ThreadCount       = (Get-Process | ForEach-Object { $_.Threads.Count } | Measure-Object -Sum).Sum
    HandleCount       = (Get-Process | Measure-Object -Property HandleCount -Sum).Sum
}
$audit.TopByCPUTime = @(Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 | ForEach-Object {
    [ordered]@{
        Name      = $_.ProcessName
        PID       = $_.Id
        CPUSeconds = [math]::Round([double]$_.CPU, 1)
        MemoryMB  = [math]::Round($_.WorkingSet64 / 1MB, 1)
    }
})
$audit.TopByMemory = @(Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 10 | ForEach-Object {
    [ordered]@{
        Name     = $_.ProcessName
        PID      = $_.Id
        MemoryMB = [math]::Round($_.WorkingSet64 / 1MB, 1)
        Threads  = $_.Threads.Count
    }
})

# --- 11. Startup, services, scheduled tasks --------------------------------
Step '11/15' 'Startup, services, scheduled tasks'
$audit.StartupItems = @(Try-Get {
    Get-CimInstance Win32_StartupCommand | ForEach-Object {
        [ordered]@{
            Name     = $_.Name
            Command  = $_.Command
            Location = $_.Location
            User     = $_.User
        }
    }
} @())

$svcAll = Get-Service
$audit.Services = [ordered]@{
    Running       = ($svcAll | Where-Object Status -eq 'Running').Count
    Stopped       = ($svcAll | Where-Object Status -eq 'Stopped').Count
    Total         = $svcAll.Count
}
$audit.AutomaticServicesNotRunning = @(
    $svcAll | Where-Object { $_.StartType -eq 'Automatic' -and $_.Status -ne 'Running' } |
        ForEach-Object { [ordered]@{ Name = $_.Name; DisplayName = $_.DisplayName; Status = "$($_.Status)" } }
)

$audit.ScheduledTasksRecent = @(Try-Get {
    Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notmatch '^\\Microsoft\\' } |
        Select-Object -First 25 |
        ForEach-Object {
            $info = Try-Get { Get-ScheduledTaskInfo -TaskName $_.TaskName -TaskPath $_.TaskPath }
            [ordered]@{
                Name      = $_.TaskName
                Path      = $_.TaskPath
                State     = "$($_.State)"
                LastRun   = $info.LastRunTime
                LastResult = $info.LastTaskResult
                NextRun   = $info.NextRunTime
            }
        }
} @())

# --- 12. Software / updates ------------------------------------------------
Step '12/15' 'Software & Windows Update'
$installed = @(
    @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    ) | ForEach-Object { Get-ItemProperty $_ -ErrorAction SilentlyContinue }
) | Where-Object DisplayName |
    Select-Object DisplayName, DisplayVersion, Publisher, InstallDate |
    Sort-Object DisplayName -Unique
$audit.InstalledSoftwareCount = $installed.Count
$audit.InstalledSoftware = @($installed | ForEach-Object {
    [ordered]@{
        Name      = $_.DisplayName
        Version   = $_.DisplayVersion
        Publisher = $_.Publisher
        Installed = $_.InstallDate
    }
})

# Pending Windows Updates and last update history (this can take several seconds)
$audit.WindowsUpdate = Try-Get {
    $session  = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $pending  = Try-Get { $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0").Updates.Count } '?'
    $count    = $searcher.GetTotalHistoryCount()
    $last     = if ($count -gt 0) { ($searcher.QueryHistory(0, [Math]::Min($count, 1)))[0].Date }
    [ordered]@{
        PendingUpdates = $pending
        LastUpdateDate = $last
    }
} ([ordered]@{ Note = 'Update API unavailable' })

$audit.HotfixesRecent = @(Try-Get {
    Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15 |
        ForEach-Object {
            [ordered]@{
                HotfixID    = $_.HotFixID
                Description = $_.Description
                InstalledOn = $_.InstalledOn
            }
        }
} @())

# --- 13. Drivers ------------------------------------------------------------
Step '13/15' 'Drivers'
# Win32_PnPSignedDriver works without admin; can return ~1000 rows so we filter
# to non-Microsoft and rank by date so old/odd vendors surface.
$audit.DriversNonMicrosoft = @(Try-Get {
    Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop |
        Where-Object {
            $_.DeviceName -and $_.DriverVersion -and
            $_.Manufacturer -notmatch '^(Microsoft|\(Standard.*\))$'
        } |
        Sort-Object DriverDate -Descending |
        Select-Object -First 60 |
        ForEach-Object {
            [ordered]@{
                Device  = $_.DeviceName
                Vendor  = $_.Manufacturer
                Version = $_.DriverVersion
                Date    = $_.DriverDate
                Signed  = [bool]$_.IsSigned
            }
        }
} @())
$audit.DriverCount = (Try-Get { (Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop | Where-Object DeviceName).Count } 0)

# --- 14. Crash dumps, BSOD history, RAM diagnostics ------------------------
Step '14/15' 'Crash dumps, BSOD history, RAM diagnostics'

# Bug-check code -> human meaning. Common subset; full list:
# https://learn.microsoft.com/windows-hardware/drivers/debugger/bug-check-code-reference2
$bugcheckCodes = @{
    '0x1'   = 'APC_INDEX_MISMATCH'
    '0xA'   = 'IRQL_NOT_LESS_OR_EQUAL (driver, RAM)'
    '0x1A'  = 'MEMORY_MANAGEMENT (RAM or memory-corrupting driver)'
    '0x1E'  = 'KMODE_EXCEPTION_NOT_HANDLED (driver)'
    '0x3B'  = 'SYSTEM_SERVICE_EXCEPTION (driver)'
    '0x4E'  = 'PFN_LIST_CORRUPT (RAM corruption)'
    '0x50'  = 'PAGE_FAULT_IN_NONPAGED_AREA (RAM, driver, or disk)'
    '0x77'  = 'KERNEL_STACK_INPAGE_ERROR (disk read failure)'
    '0x7A'  = 'KERNEL_DATA_INPAGE_ERROR (disk read failure)'
    '0x7E'  = 'SYSTEM_THREAD_EXCEPTION_NOT_HANDLED (driver)'
    '0x9F'  = 'DRIVER_POWER_STATE_FAILURE'
    '0xC1'  = 'SPECIAL_POOL_DETECTED_MEMORY_CORRUPTION (driver)'
    '0xC2'  = 'BAD_POOL_CALLER (driver)'
    '0xC4'  = 'DRIVER_VERIFIER_DETECTED_VIOLATION'
    '0xC5'  = 'DRIVER_CORRUPTED_EXPOOL (driver corruption or RAM)'
    '0xCA'  = 'PNP_DETECTED_FATAL_ERROR'
    '0xD1'  = 'DRIVER_IRQL_NOT_LESS_OR_EQUAL'
    '0xE2'  = 'MANUALLY_INITIATED_CRASH'
    '0xEF'  = 'CRITICAL_PROCESS_DIED'
    '0xF4'  = 'CRITICAL_OBJECT_TERMINATION'
    '0x101' = 'CLOCK_WATCHDOG_TIMEOUT (CPU)'
    '0x124' = 'WHEA_UNCORRECTABLE_ERROR (hardware: CPU, RAM, motherboard)'
    '0x133' = 'DPC_WATCHDOG_VIOLATION (often storage driver)'
    '0x139' = 'KERNEL_SECURITY_CHECK_FAILURE'
}
function Decode-BugCheck {
    param([string]$Message)
    if (-not $Message) { return [ordered]@{ Code = $null; Meaning = $null } }
    if ($Message -match '0x0*([0-9a-fA-F]{1,8})') {
        $code = '0x' + $Matches[1].ToUpper()
        $meaning = if ($bugcheckCodes.ContainsKey($code)) { $bugcheckCodes[$code] } else { 'unknown - see Microsoft Bug Check Reference' }
        return [ordered]@{ Code = $code; Meaning = $meaning }
    }
    [ordered]@{ Code = $null; Meaning = $null }
}

$audit.CrashDumps = @(Try-Get {
    Get-ChildItem 'C:\Windows\Minidump\*.dmp' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 20 |
        ForEach-Object {
            [ordered]@{
                File   = $_.Name
                When   = $_.LastWriteTime
                SizeMB = [math]::Round($_.Length / 1MB, 2)
            }
        }
} @())
$audit.MemoryDumpFile = Try-Get {
    if (Test-Path 'C:\Windows\MEMORY.DMP') {
        $f = Get-Item 'C:\Windows\MEMORY.DMP'
        [ordered]@{
            Path   = $f.FullName
            When   = $f.LastWriteTime
            SizeMB = [math]::Round($f.Length / 1MB, 2)
        }
    }
}
# Kernel-Power 41 = unexpected shutdown / kernel panic; BugCheck 1001 = recorded BSOD.
$audit.UnexpectedShutdowns = @(Try-Get {
    Get-WinEvent -FilterHashtable @{
        LogName='System'
        ProviderName='Microsoft-Windows-Kernel-Power'
        Id=41
        StartTime=(Get-Date).AddDays(-90)
    } -ErrorAction Stop -MaxEvents 20 | ForEach-Object {
        [ordered]@{
            When     = $_.TimeCreated
            Provider = $_.ProviderName
            Id       = $_.Id
            Message  = (($_.Message -replace '\s+',' ').Trim())
        }
    }
} @())
$audit.BugCheckEvents = @(Try-Get {
    Get-WinEvent -FilterHashtable @{
        LogName='System'
        Id=1001
        StartTime=(Get-Date).AddDays(-90)
    } -ErrorAction Stop -MaxEvents 20 |
        Where-Object { $_.ProviderName -match 'BugCheck|WER-SystemErrorReporting' } |
        ForEach-Object {
            $msg = ($_.Message -replace '\s+',' ').Trim()
            $dec = Decode-BugCheck $msg
            $shortMsg = $msg
            if ($shortMsg.Length -gt 280) { $shortMsg = $shortMsg.Substring(0,280) + '...' }
            [ordered]@{
                When         = $_.TimeCreated
                BugCheckCode = $dec.Code
                Meaning      = $dec.Meaning
                Provider     = $_.ProviderName
                Message      = $shortMsg
            }
        }
} @())

# WHEA-Logger: hardware-detected errors before/around BSODs.
# IDs 17/18 = uncorrectable; 19/47 = corrected (still indicate marginal HW).
$audit.HardwareErrors = @(Try-Get {
    Get-WinEvent -FilterHashtable @{
        LogName='System'
        ProviderName='Microsoft-Windows-WHEA-Logger'
        StartTime=(Get-Date).AddDays(-90)
    } -ErrorAction Stop -MaxEvents 30 | ForEach-Object {
        $msg = ($_.Message -replace '\s+',' ').Trim()
        if ($msg.Length -gt 280) { $msg = $msg.Substring(0,280) + '...' }
        $sev = switch ($_.Id) {
            17 { 'Uncorrectable' }
            18 { 'Uncorrectable' }
            19 { 'Corrected' }
            47 { 'Corrected' }
            default { '' }
        }
        [ordered]@{
            When     = $_.TimeCreated
            Level    = $_.LevelDisplayName
            Id       = $_.Id
            Severity = $sev
            Message  = $msg
        }
    }
} @())

# Memory Diagnostic results from past mdsched.exe runs.
# 1201 = clean; 1101 = errors found.
$audit.MemoryDiagnosticResults = @(Try-Get {
    Get-WinEvent -FilterHashtable @{
        LogName='System'
        ProviderName='Microsoft-Windows-MemoryDiagnostics-Results'
    } -ErrorAction Stop -MaxEvents 10 | ForEach-Object {
        $resultText = if ($_.Id -eq 1201) { 'No errors found' }
                      elseif ($_.Id -eq 1101) { 'ERRORS FOUND' }
                      else { "Event $($_.Id)" }
        [ordered]@{
            When    = $_.TimeCreated
            Result  = $resultText
            Id      = $_.Id
            Message = ($_.Message -replace '\s+',' ').Trim()
        }
    }
} @(([ordered]@{ Note = 'No prior Windows Memory Diagnostic run found. To test RAM, run mdsched.exe and reboot.' })))

# --- 15. Event logs --------------------------------------------------------
Step '15/15' 'Event logs (last 7 days, errors/critical)'
$since = (Get-Date).AddDays(-7)
function Get-RecentEvents {
    param([string]$Log, [int]$Max = 25)
    Try-Get {
        Get-WinEvent -FilterHashtable @{ LogName=$Log; Level=1,2; StartTime=$since } -MaxEvents $Max -ErrorAction Stop |
            ForEach-Object {
                $msg = ($_.Message -replace '\s+',' ').Trim()
                if ($msg.Length -gt 240) { $msg = $msg.Substring(0,240) + '...' }
                [ordered]@{
                    When     = $_.TimeCreated
                    Level    = $_.LevelDisplayName
                    Id       = $_.Id
                    Provider = $_.ProviderName
                    Message  = $msg
                }
            }
    } @()
}
$audit.EventsSystem      = @(Get-RecentEvents -Log 'System')
$audit.EventsApplication = @(Get-RecentEvents -Log 'Application')

# ============================================================================
# DEFAULT-TIER EXTRAS -- always run
# ============================================================================

Step 'Audio devices'
$audit.AudioDevices = @(Try-Get {
    Get-CimInstance Win32_SoundDevice -ErrorAction Stop | ForEach-Object {
        [ordered]@{
            Name         = $_.Name
            Manufacturer = $_.Manufacturer
            Status       = $_.Status
            DeviceID     = $_.DeviceID
        }
    }
} @())

Step 'Boot time analysis'
$audit.BootTimes = @(Try-Get {
    Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'
        Id      = 100
    } -ErrorAction Stop -MaxEvents 10 | ForEach-Object {
        $evt = $_
        $data = @{}
        Try-Get {
            $xml = [xml]$evt.ToXml()
            foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
        }
        $secOrNull = { param($k) if ($data[$k]) { [math]::Round([double]$data[$k] / 1000, 1) } }
        [ordered]@{
            When            = $evt.TimeCreated
            BootDurationSec = & $secOrNull 'BootTime'
            MainPathSec     = & $secOrNull 'MainPathBootTime'
            PostBootSec     = & $secOrNull 'BootPostBootTime'
            DegradedFlag    = if ($data.BootIsDegraded) { $data.BootIsDegraded -ne '0' } else { $null }
        }
    }
} @())

Step 'Defender exclusions'
$audit.DefenderExclusions = Try-Get {
    $p = Get-MpPreference -ErrorAction Stop
    [ordered]@{
        Paths      = @($p.ExclusionPath)      | Where-Object { $_ }
        Processes  = @($p.ExclusionProcess)   | Where-Object { $_ }
        Extensions = @($p.ExclusionExtension) | Where-Object { $_ }
        IPs        = @($p.ExclusionIpAddress) | Where-Object { $_ }
    }
} ([ordered]@{ Note = 'Defender preferences unavailable (non-Defender AV or insufficient privilege)' })

Step 'Dev tool versions'
$audit.DevTools = [ordered]@{}
$devToolList = @(
    @{ Key='node';        Args=@('-v') }
    @{ Key='npm';         Args=@('-v') }
    @{ Key='pnpm';        Args=@('-v') }
    @{ Key='yarn';        Args=@('-v') }
    @{ Key='python';      Args=@('--version') }
    @{ Key='python3';     Args=@('--version') }
    @{ Key='pip';         Args=@('--version') }
    @{ Key='java';        Args=@('-version') }
    @{ Key='go';          Args=@('version') }
    @{ Key='rustc';       Args=@('--version') }
    @{ Key='cargo';       Args=@('--version') }
    @{ Key='git';         Args=@('--version') }
    @{ Key='gh';          Args=@('--version') }
    @{ Key='docker';      Args=@('--version') }
    @{ Key='kubectl';     Args=@('version','--client','--short') }
    @{ Key='dotnet';      Args=@('--version') }
    @{ Key='php';         Args=@('--version') }
    @{ Key='ruby';        Args=@('--version') }
    @{ Key='psql';        Args=@('--version') }
    @{ Key='pwsh';        Args=@('--version') }
    @{ Key='winget';      Args=@('--version') }
    @{ Key='choco';       Args=@('--version') }
    @{ Key='scoop';       Args=@('--version') }
    @{ Key='shopify';     Args=@('version') }
)
foreach ($t in $devToolList) {
    $val = Try-Get {
        $cmd = Get-Command $t.Key -ErrorAction Stop
        $out = & $cmd.Source @($t.Args) 2>&1 | Out-String
        $first = ($out -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 1)
        if ($first) { $first.Trim() }
    }
    $audit.DevTools[$t.Key] = if ($val) { $val } else { 'not installed' }
}

Step 'Power plan & timeouts'
# Use root\cimv2\power WMI namespace -- locale-independent (the previous
# powercfg /query parser broke on French Windows because the strings differ).
function Format-Min { param($Sec) if ($null -eq $Sec) { 'n/a' } elseif ($Sec -eq 0) { 'Never' } else { [math]::Round($Sec / 60, 1) } }

# Build a lookup table: setting-GUID (lowercase) -> @{ AC=<int sec>; DC=<int sec> }
$script:powerSettings = @{}
Try-Get {
    Get-CimInstance -Namespace root\cimv2\power -ClassName Win32_PowerSettingDataIndex -ErrorAction Stop |
        Where-Object { $_.InstanceID -like 'Microsoft:PowerSettingDataIndex\*' } | ForEach-Object {
            $parts = $_.InstanceID -split '\\'
            if ($parts.Count -ge 4) {
                $type = $parts[2]                                  # 'AC' or 'DC'
                $guid = ($parts[3] -replace '[\{\}]','').ToLower()
                if (-not $script:powerSettings.ContainsKey($guid)) { $script:powerSettings[$guid] = @{} }
                $script:powerSettings[$guid][$type] = [int]$_.SettingIndexValue
            }
        }
} | Out-Null
function Get-PowerAcDc {
    param([string]$SettingGuid)
    $g = $SettingGuid.ToLower()
    if ($script:powerSettings.ContainsKey($g)) { $script:powerSettings[$g] } else { @{} }
}

$audit.PowerPlan = Try-Get {
    $active = Try-Get {
        Get-CimInstance -Namespace root\cimv2\power -ClassName Win32_PowerPlan -Filter 'IsActive=True' -ErrorAction Stop |
            Select-Object -First 1
    }
    $name = 'Unknown'
    if ($active) {
        $name = $active.ElementName
    } else {
        # Fallback: powercfg /getactivescheme prints "<GUID>  (<Plan Name>)" in any locale
        $pc = (powercfg /getactivescheme 2>&1) -join "`n"
        if ($pc -match '\(([^)]+)\)') { $name = $Matches[1].Trim() }
    }

    $sleep = Get-PowerAcDc '29f6c1db-86da-48c5-9fdb-f2b67b1f44da'   # Sleep after
    $disp  = Get-PowerAcDc '3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e'   # Display off after
    $hib   = Get-PowerAcDc '9d7815a6-7ee4-497e-8888-515a05f02364'   # Hibernate after

    [ordered]@{
        ActivePlan          = $name
        SleepAfterMinAC     = Format-Min $sleep.AC
        SleepAfterMinDC     = Format-Min $sleep.DC
        DisplayOffMinAC     = Format-Min $disp.AC
        DisplayOffMinDC     = Format-Min $disp.DC
        HibernateAfterMinAC = Format-Min $hib.AC
        HibernateAfterMinDC = Format-Min $hib.DC
    }
} ([ordered]@{ Note = 'Power settings unavailable' })

Step 'Reliability index (last 14 days)'
# Win32_ReliabilityStabilityMetrics existed in Win10; removed in Win11 22H2+
$audit.ReliabilityScores = @(Try-Get {
    Get-CimInstance Win32_ReliabilityStabilityMetrics -ErrorAction Stop |
        Sort-Object TimeGenerated -Descending |
        Select-Object -First 14 |
        ForEach-Object {
            [ordered]@{
                Date           = $_.TimeGenerated
                StabilityIndex = [math]::Round([double]$_.SystemStabilityIndex, 2)
            }
        }
} @())

# ============================================================================
# DEEP-TIER CHECKS -- only run when -Deep is passed
# ============================================================================

if ($Deep) {

Write-Host ""
Write-Host "=== Deep checks (this may take 1-3 min) ===" -ForegroundColor Yellow
Write-Host ""

# --- Hardware deep ---------------------------------------------------------
Step 'Thermal sensors'
$audit.ThermalSensors = @(Try-Get {
    Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop |
        ForEach-Object {
            [ordered]@{
                Zone       = $_.InstanceName
                CurrentC   = [math]::Round(($_.CurrentTemperature - 2732) / 10, 1)
                CriticalC  = [math]::Round(($_.CriticalTripPoint - 2732) / 10, 1)
            }
        }
} @())

Step 'USB devices (present)'
$audit.USBDevices = @(Try-Get {
    Get-PnpDevice -Class USB -PresentOnly -ErrorAction Stop |
        ForEach-Object {
            [ordered]@{
                Name       = $_.FriendlyName
                Status     = "$($_.Status)"
                InstanceId = $_.InstanceId
            }
        }
} @())

Step 'Bluetooth devices'
$audit.BluetoothDevices = @(Try-Get {
    Get-PnpDevice -Class Bluetooth -ErrorAction Stop |
        Where-Object { $_.FriendlyName } |
        ForEach-Object {
            [ordered]@{ Name = $_.FriendlyName; Status = "$($_.Status)" }
        }
} @())

Step 'Monitor details (EDID)'
$audit.Monitors = @(Try-Get {
    Get-CimInstance -Namespace root/WMI -ClassName WmiMonitorID -ErrorAction Stop |
        ForEach-Object {
            $bytesToStr = { param($arr) ($arr | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ }) -join '' }
            [ordered]@{
                Manufacturer = & $bytesToStr $_.ManufacturerName
                Model        = & $bytesToStr $_.UserFriendlyName
                Serial       = & $bytesToStr $_.SerialNumberID
                YearOfMfg    = $_.YearOfManufacture
                WeekOfMfg    = $_.WeekOfManufacture
            }
        }
} @())

Step 'PCI devices (present)'
$audit.PCIDevices = @(Try-Get {
    Get-PnpDevice -PresentOnly -ErrorAction Stop |
        Where-Object { $_.InstanceId -like 'PCI\*' -and $_.FriendlyName } |
        Select-Object -First 80 |
        ForEach-Object {
            [ordered]@{ Name = $_.FriendlyName; Class = $_.Class; Status = "$($_.Status)" }
        }
} @())

# --- Performance / boot deep -----------------------------------------------
Step 'Slow shutdown / resume events'
$audit.SlowShutdowns = @(Try-Get {
    Get-WinEvent -FilterHashtable @{
        LogName='Microsoft-Windows-Diagnostics-Performance/Operational'
        Id=200,300
    } -ErrorAction Stop -MaxEvents 10 | ForEach-Object {
        $msg = ($_.Message -replace '\s+',' ').Trim()
        if ($msg.Length -gt 200) { $msg = $msg.Substring(0,200) + '...' }
        [ordered]@{ When = $_.TimeCreated; Id = $_.Id; Message = $msg }
    }
} @())

Step 'Memory pressure (page faults)'
$audit.MemoryPressure = Try-Get {
    $m = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Memory -ErrorAction Stop
    [ordered]@{
        PageFaultsPerSec        = [int]$m.PageFaultsPerSec
        PageReadsPerSec         = [int]$m.PageReadsPerSec
        AvailableMB             = [int]$m.AvailableMBytes
        CommittedBytesPercent   = [int]$m.PercentCommittedBytesInUse
        PoolPagedMB             = [math]::Round([double]$m.PoolPagedBytes / 1MB, 1)
        PoolNonPagedMB          = [math]::Round([double]$m.PoolNonpagedBytes / 1MB, 1)
    }
}

# --- Network deep ----------------------------------------------------------
Step 'Active TCP connections'
$audit.NetworkConnections = @(Try-Get {
    Get-NetTCPConnection -ErrorAction Stop |
        Where-Object { $_.State -in 'Listen','Established' } |
        Sort-Object State, LocalPort | Select-Object -First 60 |
        ForEach-Object {
            $proc = Try-Get { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName }
            [ordered]@{
                State     = "$($_.State)"
                LocalAddr = "$($_.LocalAddress):$($_.LocalPort)"
                Remote    = if ($_.RemotePort -gt 0) { "$($_.RemoteAddress):$($_.RemotePort)" } else { '*' }
                Process   = $proc
                PID       = $_.OwningProcess
            }
        }
} @())

Step 'HOSTS file'
$audit.HostsFile = Try-Get {
    $hp = "$env:windir\System32\drivers\etc\hosts"
    if (Test-Path $hp) {
        $lines = Get-Content $hp -ErrorAction Stop
        $live = $lines | Where-Object { $_ -and $_ -notmatch '^\s*#' -and $_ -notmatch '^\s*$' }
        if ($live) {
            [ordered]@{
                Modified = (Get-Item $hp).LastWriteTime
                LineCount = $live.Count
                Content  = ($live -join "`n")
            }
        } else {
            [ordered]@{ Note = 'HOSTS file is default (no overrides).' }
        }
    }
}

Step 'Proxy settings'
$audit.ProxySettings = [ordered]@{
    WinHTTP = ((netsh winhttp show proxy 2>&1) -join "`n").Trim()
    WinINET = Try-Get {
        $r = Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
        [ordered]@{
            Enabled    = [bool]$r.ProxyEnable
            Server     = $r.ProxyServer
            Override   = $r.ProxyOverride
            AutoConfig = $r.AutoConfigURL
        }
    }
}

Step 'Routing table (low-metric IPv4)'
$audit.Routes = @(Try-Get {
    Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop |
        Sort-Object RouteMetric | Select-Object -First 25 |
        ForEach-Object {
            [ordered]@{
                Destination = "$($_.DestinationPrefix)"
                NextHop     = "$($_.NextHop)"
                Metric      = $_.RouteMetric
                Interface   = "$($_.InterfaceAlias)"
            }
        }
} @())

Step 'Wi-Fi current connection'
# Match netsh fields by *substring* to dodge accent / locale issues. We
# scan line-by-line for any line containing the substring, then take the
# part after the last `:` separator on that line.
function Get-NetshField {
    param([string]$Text, [string[]]$Substrings)
    foreach ($needle in $Substrings) {
        $line = ($Text -split "`r?`n") | Where-Object { $_ -imatch $needle } | Select-Object -First 1
        if ($line -and $line -match ':\s*(.+)$') {
            return $Matches[1].Trim()
        }
    }
    $null
}
$audit.WiFiCurrent = Try-Get {
    $out = (netsh wlan show interfaces 2>&1) -join "`n"
    [ordered]@{
        SSID    = Get-NetshField $out @('^\s*SSID\s*:', '^\s*Nom du SSID')
        BSSID   = Get-NetshField $out @('^\s*BSSID\s*:')
        Signal  = Get-NetshField $out @('^\s*Signal\s*:')
        Radio   = Get-NetshField $out @('Radio type', 'Type de radio')
        Channel = Get-NetshField $out @('^\s*Channel\s*:', '^\s*Canal\s*:')
        Auth    = Get-NetshField $out @('Authentication', 'Authentification')
        RxRate  = Get-NetshField $out @('Receive rate', 'ception')   # 'réception'/'reception' both match
        TxRate  = Get-NetshField $out @('Transmit rate', 'transmission')
    }
}

Step 'Internet connectivity test'
$audit.Connectivity = [ordered]@{}
foreach ($target in '1.1.1.1','8.8.8.8','google.com') {
    $ms = Try-Get {
        $p = Test-Connection -ComputerName $target -Count 2 -ErrorAction Stop
        [int](($p | Measure-Object -Property ResponseTime -Average).Average)
    }
    $audit.Connectivity[$target] = if ($null -ne $ms) { "$ms ms avg" } else { 'unreachable' }
}
$audit.Connectivity['DNS resolve google.com'] = Try-Get {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Resolve-DnsName google.com -Type A -ErrorAction Stop | Select-Object -First 1
    $sw.Stop()
    "$($r.IPAddress) in $($sw.ElapsedMilliseconds) ms"
}

Step 'Public IP geolocation'
$audit.PublicIPGeo = Try-Get {
    $r = Invoke-RestMethod 'https://ipapi.co/json/' -TimeoutSec 6 -ErrorAction Stop
    [ordered]@{
        IP      = $r.ip
        City    = $r.city
        Region  = $r.region
        Country = $r.country_name
        ISP     = $r.org
        ASN     = $r.asn
    }
}

# --- Security deep ---------------------------------------------------------
Step 'Defender threat history'
$audit.DefenderThreats = @(Try-Get {
    Get-MpThreatDetection -ErrorAction Stop | Select-Object -First 30 |
        ForEach-Object {
            [ordered]@{
                When     = $_.InitialDetectionTime
                ThreatID = $_.ThreatID
                Resource = ($_.Resources -join '; ')
                Process  = $_.ProcessName
                Action   = "$($_.ActionSuccess)"
            }
        }
} @())

Step 'ASR (Attack Surface Reduction) rules'
$audit.ASRRules = @(Try-Get {
    $p = Get-MpPreference -ErrorAction Stop
    $ids = @($p.AttackSurfaceReductionRules_Ids)
    $acts = @($p.AttackSurfaceReductionRules_Actions)
    if ($ids.Count -gt 0) {
        for ($i = 0; $i -lt $ids.Count; $i++) {
            $action = switch ([int]$acts[$i]) {
                0 { 'Disabled' } 1 { 'Block' } 2 { 'Audit' } 6 { 'Warn' }
                default { "Action $($acts[$i])" }
            }
            [ordered]@{ RuleID = $ids[$i]; Action = $action }
        }
    }
} @())

Step 'Local Administrators group members'
$audit.LocalAdmins = @(Try-Get {
    $admins = Get-LocalGroup | Where-Object SID -like '*-544' | Select-Object -First 1
    if ($admins) {
        Get-LocalGroupMember -Group $admins.Name -ErrorAction Stop |
            ForEach-Object {
                [ordered]@{
                    Name   = $_.Name
                    Source = "$($_.PrincipalSource)"
                    Type   = "$($_.ObjectClass)"
                }
            }
    }
} @())

Step 'Failed logons (30 days)'
$audit.FailedLogons = @(Try-Get {
    Get-WinEvent -FilterHashtable @{
        LogName='Security'
        Id=4625
        StartTime=(Get-Date).AddDays(-30)
    } -ErrorAction Stop -MaxEvents 30 | ForEach-Object {
        $acct = Try-Get { $_.Properties[5].Value }
        $src  = Try-Get { $_.Properties[19].Value }
        [ordered]@{
            When    = $_.TimeCreated
            Account = $acct
            Source  = $src
            Id      = $_.Id
        }
    }
} @())

Step 'Stored Windows credentials (names only)'
$audit.StoredCredentials = @(Try-Get {
    $out = (cmdkey /list 2>&1) -join "`n"
    [regex]::Matches($out, '(?im)^\s*(?:Target|Cible)\s*:\s+(.+)$') | ForEach-Object {
        [ordered]@{ Target = $_.Groups[1].Value.Trim() }
    }
} @())

Step 'Remote access (RDP / SMB1 / WinRM / SSH)'
$audit.RemoteAccess = [ordered]@{
    RDPEnabled = Try-Get {
        (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction Stop).fDenyTSConnections -eq 0
    } $false
    SMB1Enabled = Try-Get {
        (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop).State -eq 'Enabled'
    } 'unknown (needs admin)'
    WinRMRunning = Try-Get { (Get-Service WinRM -ErrorAction Stop).Status -eq 'Running' } $false
    SSHRunning   = Try-Get { (Get-Service sshd -ErrorAction Stop).Status -eq 'Running' } $false
}

Step 'Browser extensions (Chrome / Brave / Edge)'
$audit.BrowserExtensions = [ordered]@{}
$browsers = [ordered]@{
    Chrome = "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Extensions"
    Brave  = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data\Default\Extensions"
    Edge   = "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Extensions"
}
foreach ($b in $browsers.Keys) {
    $audit.BrowserExtensions[$b] = @(Try-Get {
        $root = $browsers[$b]
        if (Test-Path $root) {
            Get-ChildItem $root -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $verDir = Get-ChildItem $_.FullName -Directory -ErrorAction SilentlyContinue |
                          Sort-Object Name -Descending | Select-Object -First 1
                if ($verDir) {
                    $mfPath = Join-Path $verDir.FullName 'manifest.json'
                    $m = Try-Get { Get-Content $mfPath -Raw -ErrorAction Stop | ConvertFrom-Json }
                    [ordered]@{
                        ID      = $_.Name
                        Name    = if ($m.name -and $m.name -notmatch '^__MSG_') { $m.name } else { '(localized)' }
                        Version = $m.version
                    }
                }
            }
        }
    } @())
}

Step 'PowerShell execution policy by scope'
$audit.PSExecutionPolicy = @(Get-ExecutionPolicy -List | ForEach-Object {
    [ordered]@{ Scope = "$($_.Scope)"; Policy = "$($_.ExecutionPolicy)" }
})

Step 'Startup folder items'
$audit.StartupFolderItems = @(
    @(
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"
    ) | ForEach-Object {
        if (Test-Path $_) {
            Get-ChildItem $_ -Force -ErrorAction SilentlyContinue | ForEach-Object {
                [ordered]@{
                    Name     = $_.Name
                    Path     = $_.FullName
                    Modified = $_.LastWriteTime
                    SizeKB   = [math]::Round($_.Length / 1KB, 1)
                }
            }
        }
    }
)

# --- Software / dev deep ---------------------------------------------------
Step 'WSL distros'
$audit.WSLDistros = @(Try-Get {
    $cmd = Get-Command wsl.exe -ErrorAction Stop
    $raw = & $cmd.Source --list --verbose 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $raw) { return }
    # WSL writes UTF-16 to its pipe; PowerShell often gets nulls between chars.
    $clean = ($raw -join "`n") -replace [char]0,''
    # If the table header isn't there, wsl printed help/error text instead --
    # treat as "no distros installed".
    if ($clean -notmatch '(?im)NAME\s+STATE\s+VERSION') { return }
    $lines = $clean -split "`r?`n" | Where-Object { $_.Trim() -and $_ -notmatch '(?im)^\s*\*?\s*NAME\s+STATE' }
    foreach ($line in $lines) {
        $isDefault = $line -match '^\s*\*'
        $stripped = ($line -replace '^\s*\*\s*','').Trim()
        $parts = $stripped -split '\s+'
        if ($parts.Count -ge 2) {
            $ver = $null
            if ($parts.Count -gt 2) { $ver = $parts[2] }
            [ordered]@{
                Default = $isDefault
                Name    = $parts[0]
                State   = $parts[1]
                Version = $ver
            }
        }
    }
} @())

Step 'Hyper-V VMs'
$audit.HyperVVMs = @(Try-Get {
    Get-VM -ErrorAction Stop | ForEach-Object {
        [ordered]@{
            Name     = $_.Name
            State    = "$($_.State)"
            CPU      = $_.ProcessorCount
            MemoryMB = [int]($_.MemoryAssigned / 1MB)
        }
    }
} @())

Step 'Docker containers'
$audit.DockerContainers = @(Try-Get {
    $cmd = Get-Command docker.exe -ErrorAction Stop
    $out = & $cmd.Source ps -a --format '{{.Names}}|{{.Image}}|{{.Status}}|{{.State}}' 2>$null
    if ($LASTEXITCODE -eq 0 -and $out) {
        $out | Where-Object { $_ } | ForEach-Object {
            $parts = $_ -split '\|'
            $st = $null
            if ($parts.Count -gt 3) { $st = $parts[3] }
            [ordered]@{
                Name   = $parts[0]
                Image  = $parts[1]
                Status = $parts[2]
                State  = $st
            }
        }
    }
} @())

Step 'IDE extensions (VS Code / Cursor / Zed)'
$ides = [ordered]@{
    'VS Code' = "$env:USERPROFILE\.vscode\extensions"
    'Cursor'  = "$env:USERPROFILE\.cursor\extensions"
    'Zed'     = "$env:APPDATA\Zed\extensions\installed"
}
$audit.IDEExtensions = [ordered]@{}
foreach ($k in $ides.Keys) {
    $audit.IDEExtensions[$k] = @(Try-Get {
        if (Test-Path $ides[$k]) {
            Get-ChildItem $ides[$k] -Directory -ErrorAction SilentlyContinue |
                ForEach-Object { [ordered]@{ Name = $_.Name } }
        }
    } @())
}

Step 'winget upgrades available (slow, ~10s)'
$audit.WingetUpgrades = @(Try-Get {
    $cmd = Get-Command winget.exe -ErrorAction Stop
    $out = & $cmd.Source upgrade --include-unknown 2>$null | Out-String
    if (-not $out) { return }
    $lines = $out -split "`r?`n" | ForEach-Object { $_.TrimEnd() } | Where-Object {
        # Drop blanks
        $_.Trim() -and
        # Drop progress-spinner-only lines (just \, |, /, -, or unicode block chars)
        $_ -notmatch '^\s*[\\\|/\-█░▒▓\s]+$' -and
        # Drop the dashed separator
        $_ -notmatch '^\s*-{3,}\s*$' -and
        # Drop the localized header row (Name/Nom + ID + Version + Available)
        $_ -notmatch '(?i)^(?:Name|Nom)\s+ID\s+Version'
    }
    # Real entries always start with a non-space and have at least 4 whitespace-separated columns
    $rows = $lines | Where-Object {
        $_ -match '^\S' -and (($_ -split '\s{2,}') | Where-Object { $_ }).Count -ge 4
    }
    $rows | Select-Object -First 30 | ForEach-Object { [ordered]@{ Line = $_ } }
} @())

# --- Storage deep ----------------------------------------------------------
Step 'Volume shadow copies (admin)'
$audit.ShadowCopyStorage = Try-Get {
    $out = (vssadmin list shadowstorage 2>&1) -join "`n"
    if ($out -match 'Used Shadow Copy Storage space:.*?\(([^)]+)\)') {
        [ordered]@{ UsedSpace = $Matches[1].Trim() }
    } elseif ($out -match '(?i)admin') {
        [ordered]@{ Note = 'vssadmin requires Administrator' }
    } else {
        [ordered]@{ Note = 'No shadow copies configured' }
    }
}

Step 'System folder sizes (Temp, Prefetch, Logs, Recycle bin)'
# Each folder gets a 30s budget via Start-Job; WinSxS is skipped because its
# hardlink layout makes recursive sizing wildly inaccurate AND extremely slow
# (often 10+ minutes). Use `dism /online /cleanup-image /AnalyzeComponentStore`
# as Administrator for the real WinSxS size.
function Get-FolderSizeGB {
    param([string]$Path, [int]$TimeoutSec = 30)
    if (-not (Test-Path $Path)) { return 0 }
    $job = Start-Job -ScriptBlock {
        param($p)
        $sum = 0
        Get-ChildItem $p -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
            ForEach-Object { $sum += $_.Length }
        $sum
    } -ArgumentList $Path
    if (Wait-Job $job -Timeout $TimeoutSec) {
        $bytes = Receive-Job $job
        Remove-Job $job -Force
        if ($bytes) { [math]::Round([double]$bytes / 1GB, 2) } else { 0 }
    } else {
        Stop-Job $job -PassThru | Remove-Job -Force -ErrorAction SilentlyContinue
        'timeout (>30s)'
    }
}
$audit.SystemFolderSizes = [ordered]@{
    SoftwareDistGB = Get-FolderSizeGB "$env:windir\SoftwareDistribution"
    SystemTempGB   = Get-FolderSizeGB "$env:windir\Temp"
    UserTempGB     = Get-FolderSizeGB "$env:TEMP"
    PrefetchGB     = Get-FolderSizeGB "$env:windir\Prefetch"
    LogsGB         = Get-FolderSizeGB "$env:windir\Logs"
    RecycleBinGB   = Get-FolderSizeGB 'C:\$Recycle.Bin'
    WinSxSGB       = 'skipped (run "dism /online /cleanup-image /AnalyzeComponentStore" as admin)'
}
# Keep legacy field name so HTML rendering still works
$audit.RecycleBinGB = $audit.SystemFolderSizes.RecycleBinGB

Step 'Top 50 largest files in user profile (max 90s, deep)'
$audit.LargestFiles = @(Try-Get {
    $skipPat = '(?i)(\\node_modules\\|\\\.git\\|\\target\\|\\__pycache__\\|\\\.venv\\|\\venv\\|\\\.next\\|\\dist\\|\\build\\|\\\.cache\\)'
    $job = Start-Job -ScriptBlock {
        param($home, $skip)
        Get-ChildItem -Path $home -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notmatch $skip } |
            Sort-Object Length -Descending | Select-Object -First 50 |
            Select-Object FullName, Length, LastWriteTime
    } -ArgumentList $env:USERPROFILE, $skipPat
    if (Wait-Job $job -Timeout 90) {
        $rows = Receive-Job $job
        Remove-Job $job -Force -ErrorAction SilentlyContinue
        $rows | ForEach-Object {
            [ordered]@{
                Path     = $_.FullName
                SizeMB   = [math]::Round($_.Length / 1MB, 2)
                Modified = $_.LastWriteTime
            }
        }
    } else {
        Stop-Job $job -ErrorAction SilentlyContinue | Out-Null
        Remove-Job $job -Force -ErrorAction SilentlyContinue
        [ordered]@{
            Path     = "(scan exceeded 90s and was stopped -- profile has too many files)"
            SizeMB   = 'n/a'
            Modified = ''
        }
    }
} @())

Step 'ChkDsk results (last boot)'
$audit.ChkDskResults = @(Try-Get {
    Get-WinEvent -FilterHashtable @{ LogName='Application'; ProviderName='Wininit' } -ErrorAction Stop -MaxEvents 5 |
        ForEach-Object {
            $msg = ($_.Message -replace '\s+',' ').Trim()
            if ($msg.Length -gt 400) { $msg = $msg.Substring(0,400) + '...' }
            [ordered]@{ When = $_.TimeCreated; Message = $msg }
        }
} @())

Step 'NTFS errors (30 days)'
$audit.NTFSErrors = @(Try-Get {
    Get-WinEvent -FilterHashtable @{
        LogName='System'
        ProviderName='Ntfs','Microsoft-Windows-Ntfs'
        Level=1,2,3
        StartTime=(Get-Date).AddDays(-30)
    } -ErrorAction Stop -MaxEvents 20 | ForEach-Object {
        $msg = ($_.Message -replace '\s+',' ').Trim()
        if ($msg.Length -gt 240) { $msg = $msg.Substring(0,240) + '...' }
        [ordered]@{
            When    = $_.TimeCreated
            Id      = $_.Id
            Level   = $_.LevelDisplayName
            Message = $msg
        }
    }
} @())

# --- Power deep ------------------------------------------------------------
Step 'Power button & lid actions'
$audit.PowerActions = Try-Get {
    $names = @{ 0='Do nothing'; 1='Sleep'; 2='Hibernate'; 3='Shutdown'; 4='Turn off display' }
    $lid = Get-PowerAcDc '5ca83367-6e45-459f-a27b-476b1d01c936'   # Lid close action
    $btn = Get-PowerAcDc '7648efa3-dd9c-4e3e-b566-50f929386280'   # Power button action
    $lidAC = $null; $lidDC = $null; $btnAC = $null; $btnDC = $null
    if ($null -ne $lid.AC) { $lidAC = $names[[int]$lid.AC] }
    if ($null -ne $lid.DC) { $lidDC = $names[[int]$lid.DC] }
    if ($null -ne $btn.AC) { $btnAC = $names[[int]$btn.AC] }
    if ($null -ne $btn.DC) { $btnDC = $names[[int]$btn.DC] }
    [ordered]@{
        LidCloseAC    = $lidAC
        LidCloseDC    = $lidDC
        PowerButtonAC = $btnAC
        PowerButtonDC = $btnDC
    }
}

Step 'Hibernation & Fast Startup'
$audit.HibernationAndFastStartup = [ordered]@{
    HiberfilSizeGB = Try-Get {
        if (Test-Path 'C:\hiberfil.sys') {
            [math]::Round((Get-Item 'C:\hiberfil.sys' -Force -ErrorAction Stop).Length / 1GB, 2)
        } else { 0 }
    } 0
    HibernateEnabled = Try-Get {
        (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -Name HibernateEnabledDefault -ErrorAction Stop).HibernateEnabledDefault -eq 1
    } $null
    FastStartupEnabled = Try-Get {
        (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name HiberbootEnabled -ErrorAction Stop).HiberbootEnabled -eq 1
    } $null
}

# --- Reliability / system-health deep --------------------------------------
Step 'Pending reboot indicators'
$audit.PendingReboot = [ordered]@{
    ComponentBasedServicing = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    WindowsUpdate           = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    PendingFileRename       = Try-Get {
        @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations).Count -gt 0
    } $false
}

Step 'Windows activation status'
$audit.WindowsActivation = Try-Get {
    $statusMap = @{ 0='Unlicensed'; 1='Licensed'; 2='OOB grace'; 3='OOT grace'; 4='Non-genuine grace'; 5='Notification'; 6='Extended grace' }
    $svc = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationId='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" -ErrorAction Stop |
           Select-Object -First 1
    if ($svc) {
        [ordered]@{
            Status      = $statusMap[[int]$svc.LicenseStatus]
            ProductName = $svc.Name
            Description = $svc.Description
        }
    }
}

Step 'DISM CheckHealth (slow, ~30s, needs admin)'
$audit.DISMHealth = Try-Get {
    $out = (dism /online /cleanup-image /checkhealth 2>&1) -join "`n"
    if ($out -match '(?i)elevation') { 'requires Administrator' }
    elseif ($out -match '(?i)no component store corruption') { 'No corruption' }
    elseif ($out -match '(?i)corruption was detected.*repaired') { 'Corruption was repaired' }
    elseif ($out -match '(?i)corruption was detected') { 'CORRUPTION DETECTED -- run dism /restorehealth' }
    else { 'unknown' }
}

Step 'Recent install / uninstall events (30 days)'
$audit.RecentSoftwareEvents = @(Try-Get {
    Get-WinEvent -FilterHashtable @{
        LogName='Application'
        ProviderName='MsiInstaller'
        StartTime=(Get-Date).AddDays(-30)
    } -ErrorAction Stop -MaxEvents 30 | Where-Object { $_.Id -in 1033,1034,11707,11725 } | ForEach-Object {
        $msg = ($_.Message -replace '\s+',' ').Trim()
        if ($msg.Length -gt 200) { $msg = $msg.Substring(0,200) + '...' }
        [ordered]@{
            When    = $_.TimeCreated
            Id      = $_.Id
            Action  = switch ($_.Id) { 1033 {'Installed'} 1034 {'Removed'} 11707 {'Install OK'} 11725 {'Removal OK'} default {'?'} }
            Message = $msg
        }
    }
} @())

# --- Privacy ---------------------------------------------------------------
Step 'Privacy / telemetry settings'
$audit.Privacy = [ordered]@{
    TelemetryLevel = Try-Get {
        $reg = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection' -Name AllowTelemetry -ErrorAction Stop).AllowTelemetry
        switch ([int]$reg) { 0 {'Security'} 1 {'Basic / Required'} 2 {'Enhanced'} 3 {'Full / Optional'} default {"Level $reg"} }
    } 'default (no policy set)'
    LocationServiceEnabled = Try-Get {
        (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Sensor\Overrides\{BFA794E4-F964-4FDB-90F6-51056BFE4B44}' -Name SensorPermissionState -ErrorAction Stop).SensorPermissionState -eq 1
    } $null
    ActivityHistoryEnabled = Try-Get {
        $r = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Name PublishUserActivities -ErrorAction Stop
        $r.PublishUserActivities -eq 1
    } 'not configured'
}

}  # end of if ($Deep)

# ----------------------------------------------------------------------------
# Render HTML report
# ----------------------------------------------------------------------------
Write-Host ""
Write-Host "Rendering report..." -ForegroundColor Green

$style = @'
<style>
:root {
  --bg:#0d1117; --fg:#e6edf3; --muted:#8b949e; --accent:#58a6ff;
  --ok:#3fb950; --warn:#f85149; --card:#161b22; --border:#30363d;
}
* { box-sizing: border-box; }
body { margin:0; padding:32px;
  font:14px/1.55 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;
  background:var(--bg); color:var(--fg); }
.container { max-width: 1280px; margin: 0 auto; }
h1 { margin:0 0 4px; font-size:30px; }
h2 { margin:36px 0 12px; padding-bottom:8px;
     border-bottom:1px solid var(--border); color:var(--accent); font-size:20px; }
h3 { margin:16px 0 8px; color:var(--muted); font-weight:600;
     font-size:12px; text-transform:uppercase; letter-spacing:0.5px; }
.meta { color:var(--muted); margin-bottom:24px; }
.muted { color:var(--muted); }
.card { background:var(--card); border:1px solid var(--border);
        border-radius:8px; padding:16px 20px; margin-bottom:12px; }
table { width:100%; border-collapse:collapse; margin:6px 0; }
table.kv th { width:32%; text-align:left; color:var(--muted);
              font-weight:500; padding:6px 8px; vertical-align:top;
              border-bottom:1px solid var(--border); }
table.kv td { padding:6px 8px; word-break:break-word;
              border-bottom:1px solid var(--border); }
table.kv tr:last-child th, table.kv tr:last-child td { border-bottom:0; }
table.grid { font-size:13px; }
table.grid th { background:#1c222b; text-align:left; padding:8px;
                border-bottom:1px solid var(--border); color:var(--muted);
                font-weight:500; }
table.grid td { padding:6px 8px; border-bottom:1px solid var(--border);
                vertical-align:top; }
table.grid tr:hover td { background:#1c222b; }
.ok   { color:var(--ok);   font-weight:600; }
.warn { color:var(--warn); font-weight:600; }
.empty { color:var(--muted); font-style:italic; padding:8px; }
pre { background:#0a0d12; padding:12px; border-radius:6px;
      overflow-x:auto; font-size:12px; border:1px solid var(--border);
      white-space:pre-wrap; word-break:break-all; }
.banner { padding:12px 16px; border-radius:6px; margin-bottom:16px; }
.banner.warn { background:rgba(248,81,73,0.1); border:1px solid var(--warn); }
.banner.info { background:rgba(88,166,255,0.1); border:1px solid var(--accent); }
.summary { display:grid; gap:12px; margin-bottom:24px;
           grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); }
.tile { background:var(--card); border:1px solid var(--border);
        border-radius:8px; padding:14px 16px; }
.tile .label { color:var(--muted); font-size:11px;
               text-transform:uppercase; letter-spacing:0.5px; }
.tile .value { font-size:22px; font-weight:600; margin-top:4px;
               word-break:break-word; }
details { background:var(--card); border:1px solid var(--border);
          border-radius:8px; margin-bottom:12px; }
summary { cursor:pointer; padding:12px 16px; font-weight:600; }
details[open] summary { border-bottom:1px solid var(--border); }
details > .body { padding:12px 16px; }
a { color: var(--accent); }
.footer { margin-top:48px; padding-top:16px; border-top:1px solid var(--border);
          color:var(--muted); font-size:12px; }
.copy-row { display:flex; align-items:center; gap:12px; margin-bottom:8px; }
.copy-btn { background:var(--accent); color:#0d1117; border:0; border-radius:6px;
            padding:6px 12px; font:inherit; font-weight:600; cursor:pointer;
            font-size:13px; transition:background 0.15s; }
.copy-btn:hover { background:#79b8ff; }
.copy-btn.copied { background:var(--ok); color:#0d1117; }
.copy-btn.failed { background:var(--warn); color:#fff; }
.copy-hint { color:var(--muted); font-size:12px; }
</style>
'@

$adminBanner =
    if ($audit.IsAdmin) {
        '<div class="banner info">Running as Administrator &mdash; full data collected.</div>'
    } else {
        '<div class="banner warn">Not running as Administrator &mdash; some data (BitLocker, TPM, full Defender state, some scheduled tasks) may be missing or limited. Re-run from an elevated PowerShell window for a complete picture.</div>'
    }

# Summary tiles
$sysVol = $audit.Volumes | Where-Object { $_.Drive -eq 'C:' } | Select-Object -First 1
$diskBlurb = if ($sysVol) { "$($sysVol.FreeGB) / $($sysVol.SizeGB) GB" } else { 'n/a' }
$batBlurb = if ($audit.Battery -and $null -ne $audit.Battery.HealthPercent) {
    "$($audit.Battery.HealthPercent)%"
} elseif ($audit.Battery) {
    "$($audit.Battery.ChargeRemainingPercent)% charge"
} else { 'no battery' }

$summary = @"
<div class="summary">
  <div class="tile"><div class="label">Hostname</div><div class="value">$(HtmlEscape $audit.Hostname)</div></div>
  <div class="tile"><div class="label">Model</div><div class="value">$(HtmlEscape $audit.System.Model)</div></div>
  <div class="tile"><div class="label">OS</div><div class="value">$(HtmlEscape "$($audit.System.OS) ($($audit.System.Build))")</div></div>
  <div class="tile"><div class="label">CPU load</div><div class="value">$(HtmlEscape "$($audit.Performance.CPULoadPercent)%")</div></div>
  <div class="tile"><div class="label">Memory used</div><div class="value">$(HtmlEscape "$($audit.MemorySummary.UsedPercent)%")</div></div>
  <div class="tile"><div class="label">C: free</div><div class="value">$(HtmlEscape $diskBlurb)</div></div>
  <div class="tile"><div class="label">Battery health</div><div class="value">$(HtmlEscape $batBlurb)</div></div>
  <div class="tile"><div class="label">Uptime</div><div class="value">$(HtmlEscape "$($audit.System.UptimeHours)h")</div></div>
</div>
"@

# Sections
$sections = @()
$sections += "<h2>System</h2><div class='card'>$(Render-KV $audit.System)</div>"
$sections += "<h2>CPU</h2><div class='card'>$(Render-KV $audit.CPU)</div>"
$sections += "<h2>Memory</h2><div class='card'>$(Render-KV $audit.MemorySummary)<h3>Modules</h3>$(Render-Grid $audit.MemoryModules)</div>"
$sections += "<h2>GPU &amp; display</h2><div class='card'>$(Render-Grid $audit.GPU)</div>"
$sections += "<h2>Audio devices</h2><div class='card'>$(Render-Grid $audit.AudioDevices)</div>"
if ($Deep) {
    $sections += "<h2>Monitors (EDID)</h2><div class='card'>$(Render-Grid $audit.Monitors)</div>"
    $sections += "<h2>Thermal sensors</h2><div class='card'>$(Render-Grid $audit.ThermalSensors)</div>"
    $sections += "<details><summary>USB devices ($(@($audit.USBDevices).Count)) &mdash; click to expand</summary><div class='body'>$(Render-Grid $audit.USBDevices)</div></details>"
    $sections += "<details><summary>Bluetooth devices ($(@($audit.BluetoothDevices).Count)) &mdash; click to expand</summary><div class='body'>$(Render-Grid $audit.BluetoothDevices)</div></details>"
    $sections += "<details><summary>PCI devices ($(@($audit.PCIDevices).Count)) &mdash; click to expand</summary><div class='body'>$(Render-Grid $audit.PCIDevices)</div></details>"
}
$sections += "<h2>Storage &mdash; physical disks</h2><div class='card'>$(Render-Grid $audit.PhysicalDisks)</div>"
$sections += "<h2>Storage &mdash; volumes</h2><div class='card'>$(Render-Grid $audit.Volumes)</div>"
$sections += "<h2>Storage &mdash; reliability (SMART)</h2><div class='card'>$(Render-Grid $audit.DiskReliability)</div>"
$sections += "<h2>Largest folders under user profile</h2><div class='card'>$(Render-Grid $audit.LargestUserFolders)</div>"
if ($Deep) {
    $sections += "<details><summary>Top 50 largest files in user profile &mdash; click to expand</summary><div class='body'>$(Render-Grid $audit.LargestFiles)</div></details>"
    $sections += "<h2>System folder sizes</h2><div class='card'>$(Render-KV $audit.SystemFolderSizes)</div>"
    $sections += "<h2>Recycle bin</h2><div class='card'>$(Render-KV ([ordered]@{ TotalGB = $audit.RecycleBinGB }))</div>"
    $sections += "<h2>Volume shadow copies</h2><div class='card'>$(Render-KV $audit.ShadowCopyStorage)</div>"
    $sections += "<h2>ChkDsk results (last boot)</h2><div class='card'>$(Render-Grid $audit.ChkDskResults)</div>"
    $sections += "<h2>NTFS errors (30 days)</h2><div class='card'>$(Render-Grid $audit.NTFSErrors)</div>"
}

if ($audit.Battery) {
    $batLink = if ($audit.Battery.DetailedReportPath) {
        "<p><a href='file:///$([System.Web.HttpUtility]::UrlEncode($audit.Battery.DetailedReportPath))'>Open full powercfg battery report</a></p>"
    } else { '' }
    $batCopy = [ordered]@{}
    foreach ($k in $audit.Battery.Keys) { if ($k -ne 'DetailedReportPath') { $batCopy[$k] = $audit.Battery[$k] } }
    $sections += "<h2>Battery</h2><div class='card'>$(Render-KV $batCopy)$batLink</div>"
} else {
    $sections += "<h2>Battery</h2><div class='card'><p class='empty'>No battery detected (desktop or unsupported).</p></div>"
}

$sections += "<h2>Power plan &amp; timeouts</h2><div class='card'>$(Render-KV $audit.PowerPlan)</div>"
if ($Deep) {
    $sections += "<h2>Power button &amp; lid actions</h2><div class='card'>$(Render-KV $audit.PowerActions)</div>"
    $sections += "<h2>Hibernation &amp; Fast Startup</h2><div class='card'>$(Render-KV $audit.HibernationAndFastStartup)</div>"
}

$sections += "<h2>Network adapters</h2><div class='card'>$(Render-Grid $audit.NetworkAdapters)<h3>DNS</h3>$(Render-Grid $audit.DNS)<h3>Public IP</h3><pre>$(HtmlEscape $audit.PublicIP)</pre><h3>Saved Wi-Fi profiles</h3><pre>$(HtmlEscape ($audit.WiFiProfiles -join "`n"))</pre></div>"
if ($Deep) {
    $sections += "<h2>Wi-Fi current connection</h2><div class='card'>$(Render-KV $audit.WiFiCurrent)</div>"
    $sections += "<h2>Internet connectivity test</h2><div class='card'>$(Render-KV $audit.Connectivity)</div>"
    $sections += "<h2>Public IP geolocation</h2><div class='card'>$(Render-KV $audit.PublicIPGeo)</div>"
    $sections += "<details><summary>Active TCP connections ($(@($audit.NetworkConnections).Count)) &mdash; click to expand</summary><div class='body'>$(Render-Grid $audit.NetworkConnections)</div></details>"
    $sections += "<h2>Routing table (low metric)</h2><div class='card'>$(Render-Grid $audit.Routes)</div>"
    $sections += "<h2>HOSTS file</h2><div class='card'>$(Render-KV $audit.HostsFile)</div>"
    $sections += "<h2>Proxy settings</h2><div class='card'><h3>WinINET</h3>$(Render-KV $audit.ProxySettings.WinINET)<h3>WinHTTP</h3><pre>$(HtmlEscape $audit.ProxySettings.WinHTTP)</pre></div>"
}

$secKV = [ordered]@{
    SecureBoot = $audit.SecureBoot
}
$sections += "<h2>Security</h2><div class='card'><h3>Microsoft Defender</h3>$(Render-KV $audit.Defender)<h3>Firewall profiles</h3>$(Render-Grid $audit.Firewall)<h3>BitLocker</h3>$(Render-Grid $audit.BitLocker)<h3>UAC</h3>$(Render-KV $audit.UAC)<h3>Secure Boot</h3>$(Render-KV $secKV)<h3>TPM</h3>$(Render-KV $audit.TPM)</div>"

$defExclBody = if ($audit.DefenderExclusions -is [System.Collections.IDictionary] -and $audit.DefenderExclusions.Contains('Paths')) {
    "<h3>Paths ($(@($audit.DefenderExclusions.Paths).Count))</h3><pre>$(HtmlEscape (($audit.DefenderExclusions.Paths) -join "`n"))</pre><h3>Processes ($(@($audit.DefenderExclusions.Processes).Count))</h3><pre>$(HtmlEscape (($audit.DefenderExclusions.Processes) -join "`n"))</pre><h3>Extensions ($(@($audit.DefenderExclusions.Extensions).Count))</h3><pre>$(HtmlEscape (($audit.DefenderExclusions.Extensions) -join "`n"))</pre>"
} else { Render-KV $audit.DefenderExclusions }
$sections += "<h2>Defender exclusions</h2><div class='card'>$defExclBody</div>"

if ($Deep) {
    $sections += "<h2>ASR (Attack Surface Reduction) rules</h2><div class='card'>$(Render-Grid $audit.ASRRules)</div>"
    $sections += "<h2>Defender threat history</h2><div class='card'>$(Render-Grid $audit.DefenderThreats)</div>"
    $sections += "<h2>Local Administrators group</h2><div class='card'>$(Render-Grid $audit.LocalAdmins)</div>"
    $sections += "<h2>Failed logons (30 days)</h2><div class='card'>$(Render-Grid $audit.FailedLogons)</div>"
    $sections += "<h2>Stored Windows credentials (names only)</h2><div class='card'>$(Render-Grid $audit.StoredCredentials)</div>"
    $sections += "<h2>Remote access (RDP / SMB1 / WinRM / SSH)</h2><div class='card'>$(Render-KV $audit.RemoteAccess)</div>"
    $sections += "<h2>PowerShell execution policy</h2><div class='card'>$(Render-Grid $audit.PSExecutionPolicy)</div>"
    $sections += "<h2>Startup folder items</h2><div class='card'>$(Render-Grid $audit.StartupFolderItems)</div>"
    foreach ($b in $audit.BrowserExtensions.Keys) {
        $exts = $audit.BrowserExtensions[$b]
        $sections += "<details><summary>$b extensions ($(@($exts).Count)) &mdash; click to expand</summary><div class='body'>$(Render-Grid $exts)</div></details>"
    }
}

$sections += "<h2>Performance snapshot</h2><div class='card'>$(Render-KV $audit.Performance)<h3>Top processes by CPU time</h3>$(Render-Grid $audit.TopByCPUTime)<h3>Top processes by memory</h3>$(Render-Grid $audit.TopByMemory)</div>"

$sections += "<h2>Boot time analysis (last 10 boots)</h2><div class='card'>$(Render-Grid $audit.BootTimes)</div>"
if ($Deep) {
    $sections += "<h2>Memory pressure (current)</h2><div class='card'>$(Render-KV $audit.MemoryPressure)</div>"
    $sections += "<h2>Slow shutdown / resume events</h2><div class='card'>$(Render-Grid $audit.SlowShutdowns)</div>"
}

$sections += "<h2>Startup items</h2><div class='card'>$(Render-Grid $audit.StartupItems)</div>"
$sections += "<h2>Services</h2><div class='card'>$(Render-KV $audit.Services)<h3>Automatic services that aren't running</h3>$(Render-Grid $audit.AutomaticServicesNotRunning)</div>"
$sections += "<h2>Scheduled tasks (non-Microsoft, top 25)</h2><div class='card'>$(Render-Grid $audit.ScheduledTasksRecent)</div>"

$sections += "<h2>Windows Update</h2><div class='card'>$(Render-KV $audit.WindowsUpdate)<h3>Recent hotfixes</h3>$(Render-Grid $audit.HotfixesRecent)</div>"

$sections += "<details><summary>Installed software ($($audit.InstalledSoftwareCount)) &mdash; click to expand</summary><div class='body'>$(Render-Grid $audit.InstalledSoftware)</div></details>"

$sections += "<details><summary>Drivers &mdash; non-Microsoft, top 60 by date (of $($audit.DriverCount) total) &mdash; click to expand</summary><div class='body'>$(Render-Grid $audit.DriversNonMicrosoft)</div></details>"

$sections += "<h2>Dev tool versions</h2><div class='card'>$(Render-KV $audit.DevTools)</div>"
if ($Deep) {
    $sections += "<h2>WSL distros</h2><div class='card'>$(Render-Grid $audit.WSLDistros)</div>"
    $sections += "<h2>Hyper-V VMs</h2><div class='card'>$(Render-Grid $audit.HyperVVMs)</div>"
    $sections += "<h2>Docker containers</h2><div class='card'>$(Render-Grid $audit.DockerContainers)</div>"
    foreach ($k in $audit.IDEExtensions.Keys) {
        $exts = $audit.IDEExtensions[$k]
        $sections += "<details><summary>$k extensions ($(@($exts).Count)) &mdash; click to expand</summary><div class='body'>$(Render-Grid $exts)</div></details>"
    }
    $sections += "<details><summary>winget upgrades available ($(@($audit.WingetUpgrades).Count)) &mdash; click to expand</summary><div class='body'>$(Render-Grid $audit.WingetUpgrades)</div></details>"
}

$crashDumpBlock = if ($audit.CrashDumps -and $audit.CrashDumps.Count -gt 0) {
    "<h3>Recent minidumps (C:\Windows\Minidump)</h3>$(Render-Grid $audit.CrashDumps)"
} else { "<p class='empty'>No minidumps found in C:\Windows\Minidump.</p>" }
$memDumpBlock = if ($audit.MemoryDumpFile) {
    "<h3>Full kernel dump (C:\Windows\MEMORY.DMP)</h3>$(Render-KV $audit.MemoryDumpFile)"
} else { '' }
$sections += "<h2>Crash dumps, BSOD history &amp; RAM diagnostics (90 days)</h2><div class='card'>$crashDumpBlock$memDumpBlock<h3>Unexpected shutdowns (Kernel-Power 41)</h3>$(Render-Grid $audit.UnexpectedShutdowns)<h3>Bug-check events (BSOD, decoded)</h3>$(Render-Grid $audit.BugCheckEvents)<h3>Hardware errors (WHEA-Logger)</h3>$(Render-Grid $audit.HardwareErrors)<h3>Memory Diagnostic results (mdsched.exe)</h3>$(Render-Grid $audit.MemoryDiagnosticResults)</div>"

$sections += "<h2>Recent system errors (7 days)</h2><div class='card'>$(Render-Grid $audit.EventsSystem)</div>"
$sections += "<h2>Recent application errors (7 days)</h2><div class='card'>$(Render-Grid $audit.EventsApplication)</div>"

$sections += "<h2>Reliability index (last 14 days)</h2><div class='card'>$(Render-Grid $audit.ReliabilityScores)</div>"
if ($Deep) {
    $sections += "<h2>Pending reboot indicators</h2><div class='card'>$(Render-KV $audit.PendingReboot)</div>"
    $sections += "<h2>Windows activation</h2><div class='card'>$(Render-KV $audit.WindowsActivation)</div>"
    $sections += "<h2>DISM CheckHealth</h2><div class='card'>$(Render-KV ([ordered]@{ Result = $audit.DISMHealth }))</div>"
    $sections += "<h2>Recent install / uninstall events (30 days)</h2><div class='card'>$(Render-Grid $audit.RecentSoftwareEvents)</div>"
    $sections += "<h2>Privacy / telemetry</h2><div class='card'>$(Render-KV $audit.Privacy)</div>"
}

$jsonRaw = ($audit | ConvertTo-Json -Depth 10)
$sections += "<details><summary>Raw JSON dump</summary><div class='body'><div class='copy-row'><button type='button' class='copy-btn' onclick='copyAuditJson(this)'>Copy JSON</button><span class='copy-hint'>Copies the full report as JSON to your clipboard.</span></div><pre id='audit-json'>$(HtmlEscape $jsonRaw)</pre></div></details>"

$html = @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Windows Audit &mdash; $(HtmlEscape $audit.Hostname)</title>
$style</head>
<body><div class="container">
<h1>Windows Audit</h1>
<div class="meta">$(HtmlEscape $audit.Hostname) &middot; $(HtmlEscape $audit.User) &middot; $(HtmlEscape $audit.RunAt) &middot; PowerShell $(HtmlEscape $audit.PsVersion)</div>
$adminBanner
$summary
$($sections -join "`n")
<div class="footer">Generated by Invoke-WindowsAudit.ps1.</div>
</div>
<script>
function copyAuditJson(btn) {
  var pre = document.getElementById('audit-json');
  if (!pre) return;
  var text = pre.innerText;
  var done = function (ok) {
    var prevText = btn.textContent;
    btn.classList.remove('copied', 'failed');
    btn.classList.add(ok ? 'copied' : 'failed');
    btn.textContent = ok ? ('Copied (' + text.length.toLocaleString() + ' chars)') : 'Copy failed';
    setTimeout(function () {
      btn.classList.remove('copied', 'failed');
      btn.textContent = 'Copy JSON';
    }, 2000);
  };
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(function () { done(true); }, function () { fallback(); });
  } else {
    fallback();
  }
  function fallback() {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    try { done(document.execCommand('copy')); } catch (e) { done(false); }
    document.body.removeChild(ta);
  }
}
</script>
</body></html>
"@

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$reportPath = Join-Path $OutputDir "WindowsAudit-$($audit.Hostname)-$stamp.html"
$jsonPath   = Join-Path $OutputDir "WindowsAudit-$($audit.Hostname)-$stamp.json"

# UTF-8 without BOM is friendliest for browsers
$utf8 = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText($reportPath, $html, $utf8)
[System.IO.File]::WriteAllText($jsonPath, $jsonRaw, $utf8)

Write-Host ""
Write-Host ("Report : {0}" -f $reportPath) -ForegroundColor Green
Write-Host ("JSON   : {0}" -f $jsonPath)   -ForegroundColor Green
if ($audit.Battery -and $audit.Battery.DetailedReportPath) {
    Write-Host ("Battery: {0}" -f $audit.Battery.DetailedReportPath) -ForegroundColor Green
}

if (-not $NoOpen) {
    Start-Process $reportPath
}
