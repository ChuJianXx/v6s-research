[CmdletBinding()]
param(
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $root ("audit\readonly-baseline-" + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ'))
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

function Invoke-ReadOnlyCapture {
    param([string]$ScriptPath, [string]$OutputPath)
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath |
        Set-Content -LiteralPath $OutputPath -Encoding UTF8
    if ($LASTEXITCODE -ne 0) { throw "只读采集失败: $ScriptPath ($LASTEXITCODE)" }
}

Invoke-ReadOnlyCapture (Join-Path $PSScriptRoot 'check_devices.ps1') (Join-Path $OutputDirectory 'devices.json')
Invoke-ReadOnlyCapture (Join-Path $PSScriptRoot 'Inspect-V6SHidInterfaces.ps1') (Join-Path $OutputDirectory 'hid-interfaces.json')
Invoke-ReadOnlyCapture (Join-Path $PSScriptRoot 'check_usb_link.ps1') (Join-Path $OutputDirectory 'usb-link.json')

$runtime = Get-ChildItem '$env:USERPROFILE\.dsh\dsh-runtimes' -Directory -ErrorAction SilentlyContinue |
    Select-Object -First 1
$python = if ($runtime) { Join-Path $runtime.FullName 'dependencies\python\python.exe' }
if (-not (Test-Path $python)) {
    $python = 'python.exe'
}

Push-Location $root
try {
    & $python -B tools\analyze_capture.py 'Scyrox Turbo 8k dongle_v21.21.json' |
        Set-Content -LiteralPath (Join-Path $OutputDirectory 'v21.21-analysis.json') -Encoding UTF8
    if ($LASTEXITCODE -ne 0) { throw 'v21.21 JSON 分析失败' }
    & $python -B tools\check_settings_sync.py |
        Set-Content -LiteralPath (Join-Path $OutputDirectory 'settings-sync.json') -Encoding UTF8
    if ($LASTEXITCODE -ne 0) { throw '设置协议回放失败' }
} finally {
    Pop-Location
}

$manifest = [ordered]@{
    recorded_utc = [DateTime]::UtcNow.ToString('o')
    scope = 'Read-only host enumeration and offline replay. Descriptor queries use zero-access handles. No HID reports, reset, erase or firmware write.'
    files = @(Get-ChildItem -LiteralPath $OutputDirectory -File | ForEach-Object {
        [ordered]@{ name = $_.Name; sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower() }
    })
}
$manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'manifest.json') -Encoding UTF8
Write-Output "已生成只读基线: $OutputDirectory"
