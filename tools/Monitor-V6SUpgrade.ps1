# Read-only upgrade monitor.
#
# This script polls Windows PnP metadata only. It does not open HID handles,
# read input/output/feature reports, send commands, reset, enter boot mode, or
# touch firmware. Run it before starting the official updater and stop it after
# both devices have settled.
[CmdletBinding()]
param(
    [ValidateRange(1,86400)][int]$DurationSeconds = 900,
    [ValidateRange(100,10000)][int]$IntervalMilliseconds = 500,
    [string]$OutputPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'audit\upgrade-monitor.jsonl')
)
$ErrorActionPreference = 'Stop'

$ids = [ordered]@{
    '3554:F515' = 'factory mouse normal'
    '3554:F517' = 'factory receiver normal'
    '3554:F516' = 'factory management composite interface'
    '3554:F40E' = 'mouse boot'
    '3554:F410' = 'receiver boot'
    '395A:000B' = 'V6S 2.5 mouse normal'
    '395A:000C' = 'V6S 2.5 receiver normal'
}

function Get-ObservedUpgradeDevices {
    $rows = foreach ($p in Get-PnpDevice -Class USB -ErrorAction SilentlyContinue) {
        if ($p.InstanceId -notmatch '^USB\\VID_([A-F0-9]{4})&PID_([A-F0-9]{4})\\') { continue }
        $id = '{0}:{1}' -f $Matches[1],$Matches[2]
        if (-not $ids.Contains($id)) { continue }
        $hardware = @((Get-PnpDeviceProperty -InstanceId $p.InstanceId -KeyName DEVPKEY_Device_HardwareIds -ErrorAction SilentlyContinue).Data)
        $label = @((Get-PnpDeviceProperty -InstanceId $p.InstanceId -KeyName DEVPKEY_Device_BusReportedDeviceDesc -ErrorAction SilentlyContinue).Data)
        $friendly = @((Get-PnpDeviceProperty -InstanceId $p.InstanceId -KeyName DEVPKEY_Device_FriendlyName -ErrorAction SilentlyContinue).Data)
        $revision = $null
        foreach ($value in $hardware) {
            if ([string]$value -match 'REV_([A-F0-9]{4})') { $revision = $Matches[1]; break }
        }
        [pscustomobject]@{
            usb_id = $id
            role = $ids[$id]
            present = [bool]$p.Present
            status = [string]$p.Status
            instance_status = [string]$p.Present
            revision = $revision
            product = if ($label.Count) { [string]$label[0] } else { $null }
            friendly_name = if ($friendly.Count) { [string]$friendly[0] } else { $null }
        }
    }
    @($rows | Sort-Object usb_id,revision,present,product,friendly_name -Unique)
}

$parent = Split-Path -Parent $OutputPath
if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
$started = [DateTime]::UtcNow
$deadline = $started.AddSeconds($DurationSeconds)
$last = $null
try {
    while ([DateTime]::UtcNow -lt $deadline) {
        $devices = @(Get-ObservedUpgradeDevices)
        $snapshot = [pscustomobject]@{
            observed_utc = [DateTime]::UtcNow.ToString('o')
            elapsed_ms = [int](([DateTime]::UtcNow - $started).TotalMilliseconds)
            scope = 'Windows PnP metadata only. No HID reports, device commands, reset, boot, erase or flash.'
            devices = $devices
        }
        $json = $snapshot | ConvertTo-Json -Depth 6 -Compress
        if ($json -ne $last) {
            Add-Content -LiteralPath $OutputPath -Value $json -Encoding UTF8
            Write-Output ($snapshot | ConvertTo-Json -Depth 6)
            $last = $json
        }
        Start-Sleep -Milliseconds $IntervalMilliseconds
    }
}
finally {
    $end = [DateTime]::UtcNow
    [pscustomobject]@{
        started_utc = $started.ToString('o')
        ended_utc = $end.ToString('o')
        duration_seconds = [int](($end - $started).TotalSeconds)
        output_path = [IO.Path]::GetFullPath($OutputPath)
        scope = 'Monitor ended. The JSONL file contains only changed PnP snapshots.'
    } | ConvertTo-Json -Depth 4
}
