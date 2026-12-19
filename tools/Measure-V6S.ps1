# Run with Windows PowerShell 5.1, which ships with Windows 10 and 11.
[CmdletBinding()]
param([switch]$SelfTest)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Run with powershell.exe (Windows PowerShell 5.1).'
}
$code = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'MouseIntervals.cs') -Raw -Encoding UTF8
Add-Type -TypeDefinition $code -Language CSharp -ReferencedAssemblies System.Windows.Forms,System.Drawing,System.Core
if ($SelfTest) {
    [V6SIntervals]::Check()
} else {
    [V6SIntervals]::Open((Join-Path (Split-Path -Parent $PSScriptRoot) 'measurements'))
}
