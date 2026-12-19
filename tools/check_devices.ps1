# Windows PnP inventory only. No HID control transfers, serials or unique instance paths.
$ErrorActionPreference = 'Stop'
$ids = @{
    '3554:F515' = 'legacy wired entry'
    '3554:F517' = 'legacy wireless entry'
    '395A:000B' = '21.21 mouse target'
    '395A:000C' = '21.21 receiver target'
}
$observed = foreach ($p in Get-PnpDevice -Class USB) {
    if ($p.InstanceId -notmatch '^USB\\VID_([A-F0-9]{4})&PID_([A-F0-9]{4})\\') { continue }
    $id = '{0}:{1}' -f $Matches[1], $Matches[2]
    if (-not $ids.ContainsKey($id)) { continue }
    $hw = ($p | Get-PnpDeviceProperty -KeyName DEVPKEY_Device_HardwareIds).Data
    $label = ($p | Get-PnpDeviceProperty -KeyName DEVPKEY_Device_BusReportedDeviceDesc).Data
    $rev = if ($hw[0] -match 'REV_([A-F0-9]{4})') { $Matches[1] } else { $null }
    [pscustomobject]@{
        usb_id = $id
        usb_revision = $rev
        product = $label
        present = [bool]$p.Present
        group = $ids[$id]
    }
}
[pscustomobject]@{
    observed_utc = [DateTime]::UtcNow.ToString('o')
    scope = 'Windows USB IDs only. The revision field is not a verified two-chip firmware version.'
    checked_ids = @($ids.Keys | Sort-Object)
    matches = @($observed | Sort-Object usb_id, usb_revision, present, product -Unique)
} | ConvertTo-Json -Depth 4
