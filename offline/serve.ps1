# Windows PowerShell 5.1+. Only the already built document is exposed, on IPv4 loopback.
[CmdletBinding()]
param([switch]$NoLaunch, [int]$Port=0)
$ErrorActionPreference='Stop'
$bundlePath=Join-Path (Split-Path -Parent $PSScriptRoot) 'V6S-Offline.html'
$content=[IO.File]::ReadAllBytes($bundlePath)
$expected=(Get-Content -LiteralPath (Join-Path $PSScriptRoot 'generated\page.sha256') -Encoding ASCII -Raw).Trim()
$sha=[Security.Cryptography.SHA256]::Create()
try { $digest=[BitConverter]::ToString($sha.ComputeHash($content)).Replace('-','') }
finally { $sha.Dispose() }
if ($expected -ne $digest) { throw 'V6S-Offline.html checksum mismatch. Rebuild or restore the original file.' }
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,$Port)
$listener.ExclusiveAddressUse=$true
$listener.Start()
try {
    $portNumber=$listener.LocalEndpoint.Port
    $site="http://127.0.0.1:$portNumber/"
    Write-Host "V6S | Local WebHID | $site"
    Write-Host 'Keep this window open. After finishing, press Ctrl+C to exit.'
    if (-not $NoLaunch) {
        $edge=Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
        if (Test-Path -LiteralPath $edge) {
            Start-Process -FilePath $edge -ArgumentList $site
        } else { Start-Process -FilePath $site }
    }
    while ($true) {
        if (-not $listener.Pending()) {Start-Sleep -Milliseconds 80; continue}
        $client=$listener.AcceptTcpClient()
        try {
            $client.ReceiveTimeout=1800
            $client.SendTimeout=8000
            $stream=$client.GetStream()
            $reader=[IO.StreamReader]::new($stream,[Text.Encoding]::ASCII,$false,1024,$true)
            $line=$reader.ReadLine()
            if (-not $line) {continue}
            $local=$false
            for ($n=0;$n -lt 48;$n++) {
                $header=$reader.ReadLine()
                if (!$header) {break}
                if ($header -ieq "Host: 127.0.0.1:$portNumber") { $local=$true }
            }
            if ($local -and $line -cmatch '^GET / HTTP/1\.[01]$') {
                $head="HTTP/1.1 200 OK`r`nContent-Type: text/html; charset=utf-8`r`nContent-Length: $($content.Length)`r`nX-Content-Type-Options: nosniff`r`nX-Frame-Options: DENY`r`nPermissions-Policy: hid=(self)`r`nCache-Control: no-store`r`nConnection: close`r`n`r`n"
                $h=[Text.Encoding]::ASCII.GetBytes($head)
                $stream.Write($h,0,$h.Length)
                $stream.Write($content,0,$content.Length)
            } else {
                $h=[Text.Encoding]::ASCII.GetBytes("HTTP/1.1 404 Not Found`r`nContent-Length: 0`r`nConnection: close`r`n`r`n")
                $stream.Write($h,0,$h.Length)
            }
        } catch [IO.IOException] { continue }
        finally { $client.Dispose() }
    }
} finally { $listener.Stop() }
