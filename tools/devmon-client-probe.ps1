<#
  devmon-client-probe.ps1 - optional Windows client-side connectivity probe
  for luci-app-devmon outage diagnosis.

  Scope (user-approved):
   - Windows PowerShell 5.1 compatible (Windows 10 built-in), no admin needed,
     no install, no autostart; runs only while this window is open.
   - Checks: router reachability (ICMP), public targets (ICMP + TCP 443),
     DNS via local resolver and via a public DNS server.
   - Logs bounded JSONL locally under $env:LOCALAPPDATA\devmon-probe.
     No browsing history, no credentials, no automatic upload.
   - Marks observation gaps (sleep, network change, paused process) explicitly;
     gaps are NOT recorded as outages.

  Usage:
    powershell -NoProfile -ExecutionPolicy Bypass -File devmon-client-probe.ps1 -RouterHost <router-ip> -IcmpTargets <target1>,<target2> -TcpHost <tcp-host> -DnsHost <dns-name> -DnsServer <dns-server>
    powershell -NoProfile -ExecutionPolicy Bypass -File devmon-client-probe.ps1 -SelfTest
#>
[CmdletBinding()]
param(
    [int]$IntervalSeconds = 5,
    [string]$RouterHost,
    [string[]]$IcmpTargets,
    [string]$TcpHost,
    [int]$TcpPort,
    [string]$DnsHost,
    [string]$DnsServer,
    [string]$LogDir = "$env:LOCALAPPDATA\devmon-probe",
    [int]$LogMaxBytes = 524288,
    [int]$LogKeepFiles = 4,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'
$script:SampleSeq = 0
$script:LastSampleUtc = $null
$script:LastMonoMs = $null

function Write-LogLine {
    param([hashtable]$Obj)
    if (-not (Test-Path -LiteralPath $LogDir)) {
        New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    }
    $logPath = Join-Path $LogDir 'probe.jsonl'
    if ((Test-Path -LiteralPath $logPath) -and ((Get-Item -LiteralPath $logPath).Length -gt $LogMaxBytes)) {
        for ($i = $LogKeepFiles - 1; $i -ge 1; $i--) {
            $src = Join-Path $LogDir ("probe.{0}.jsonl" -f $i)
            $dst = Join-Path $LogDir ("probe.{0}.jsonl" -f ($i + 1))
            if (Test-Path -LiteralPath $src) { Move-Item -LiteralPath $src -Destination $dst -Force }
        }
        Move-Item -LiteralPath $logPath -Destination (Join-Path $LogDir 'probe.1.jsonl') -Force
    }
    $Obj | ConvertTo-Json -Compress | Add-Content -LiteralPath $logPath -Encoding UTF8
}

function Test-Icmp {
    param([string]$Target, [int]$TimeoutMs = 2000)
    try {
        $ping = New-Object System.Net.NetworkInformation.Ping
        $reply = $ping.Send($Target, $TimeoutMs)
        if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
            return @{ ok = $true; ms = [int]$reply.RoundtripTime; detail = '' }
        }
        return @{ ok = $false; ms = -1; detail = ([string]$reply.Status) }
    } catch {
        return @{ ok = $false; ms = -1; detail = 'exception' }
    }
}

function Test-Tcp {
    param([string]$Target, [int]$Port, [int]$TimeoutMs = 3000)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect($Target, $Port, $null, $null)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $connected = $async.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if (-not $connected) { return @{ ok = $false; ms = -1; detail = 'timeout' } }
        $client.EndConnect($async)
        return @{ ok = $true; ms = [int]$sw.ElapsedMilliseconds; detail = '' }
    } catch {
        return @{ ok = $false; ms = -1; detail = 'refused-or-error' }
    } finally {
        try { $client.Close() } catch {}
    }
}

function Test-Dns {
    param([string]$Host_, [string]$Server)
    try {
        $result = Resolve-DnsName -Name $Host_ -DnsOnly -NoHostsFile -QuickTimeout -Server $Server -ErrorAction Stop
        return @{ ok = $true; detail = '' }
    } catch {
        return @{ ok = $false; detail = 'dns-failed' }
    }
}

function Get-IfaceAlias {
    try {
        $cfg = Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1
        if ($cfg) { return [string]$cfg.InterfaceAlias }
    } catch {}
    return ''
}

function Invoke-Sample {
    $script:SampleSeq += 1
    $utc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $monoMs = [System.Diagnostics.Stopwatch]::GetTimestamp() * 1000 / [System.Diagnostics.Stopwatch]::Frequency
    $monoMs = [long]$monoMs

    $gap = ''
    if ($null -ne $script:LastSampleUtc) {
        $ageSec = ([DateTime]::UtcNow - $script:LastSampleUtc).TotalSeconds
        if ($ageSec -gt ($IntervalSeconds * 3)) {
            $gap = 'observation-gap'
        }
    }
    if ($null -ne $script:LastMonoMs) {
        $wallAge = $monoMs - $script:LastMonoMs
        if ($gap -eq '' -and $wallAge -gt ($IntervalSeconds * 3 * 1000)) { $gap = 'observation-gap' }
    }

    $router = Test-Icmp -Target $RouterHost -TimeoutMs 1500
    $icmpResults = @()
    foreach ($t in $IcmpTargets) {
        $r = Test-Icmp -Target $t -TimeoutMs 2000
        $icmpResults += @{ target = $t; ok = $r.ok; ms = $r.ms; detail = $r.detail }
    }
    $tcp = Test-Tcp -Target $TcpHost -Port $TcpPort -TimeoutMs 3000
    $dnsLocal = Test-Dns -Host_ $DnsHost -Server $null
    $dnsPublic = Test-Dns -Host_ $DnsHost -Server $DnsServer
    $iface = Get-IfaceAlias

    $sample = [ordered]@{
        type = 'sample'; seq = $script:SampleSeq; utc = $utc; mono_ms = $monoMs
        iface = $iface; gap = $gap
        router = @{ ok = $router.ok; ms = $router.ms; detail = $router.detail }
        icmp = $icmpResults
        tcp443 = @{ target = "$TcpHost`:$TcpPort"; ok = $tcp.ok; ms = $tcp.ms; detail = $tcp.detail }
        dns_local = @{ ok = $dnsLocal.ok; detail = $dnsLocal.detail }
        dns_public = @{ server = $DnsServer; ok = $dnsPublic.ok; detail = $dnsPublic.detail }
    }
    Write-LogLine $sample
    $line = '[{0}] seq={1} iface={2} router={3} icmp={4}/{5} tcp443={6} dns(local/pub)={7}/{8}' -f `
        $utc, $script:SampleSeq, $iface, `
        ($(if ($router.ok) { 'ok' } else { 'FAIL' })), `
        (@($icmpResults | Where-Object { $_.ok }).Count), @($icmpResults).Count, `
        ($(if ($tcp.ok) { 'ok' } else { 'FAIL' })), `
        ($(if ($dnsLocal.ok) { 'ok' } else { 'FAIL' })), `
        ($(if ($dnsPublic.ok) { 'ok' } else { 'FAIL' }))
    Write-Host $line
    $script:LastSampleUtc = [DateTime]::UtcNow
    $script:LastMonoMs = $monoMs
}

if ($SelfTest) {
    $RouterHost = '127.0.0.1'
    $IcmpTargets = @('127.0.0.1')
    $TcpHost = '127.0.0.1'
    $TcpPort = 443
    $DnsHost = 'localhost'
    $DnsServer = '127.0.0.1'
    $script:LogDir = Join-Path ([System.IO.Path]::GetTempPath()) ('devmon-selftest-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    Invoke-Sample
    $logPath = Join-Path $LogDir 'probe.jsonl'
    if (-not (Test-Path -LiteralPath $logPath)) {
        Write-Error 'SelfTest failed: log file missing'
        exit 1
    }
    $first = Get-Content -LiteralPath $logPath -TotalCount 1 | ConvertFrom-Json
    if (-not $first.router.ok) {
        Write-Error 'SelfTest failed: loopback ping did not succeed'
        exit 1
    }
    Remove-Item -LiteralPath $LogDir -Recurse -Force
    Write-Host 'SelfTest OK'
    exit 0
}

$missing = @()
if ([string]::IsNullOrWhiteSpace($RouterHost)) { $missing += '-RouterHost' }
if ($null -eq $IcmpTargets -or @($IcmpTargets).Count -eq 0 -or @($IcmpTargets | Where-Object { [string]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
    $missing += '-IcmpTargets'
}
if ([string]::IsNullOrWhiteSpace($TcpHost)) { $missing += '-TcpHost' }
if ($TcpPort -lt 1 -or $TcpPort -gt 65535) { $missing += '-TcpPort' }
if ([string]::IsNullOrWhiteSpace($DnsHost)) { $missing += '-DnsHost' }
if ([string]::IsNullOrWhiteSpace($DnsServer)) { $missing += '-DnsServer' }
if ($missing.Count -gt 0) {
    [Console]::Error.WriteLine('Normal mode requires explicit network parameters: ' + ($missing -join ', '))
    exit 2
}

try {
    $handler = {
        try { Write-LogLine @{ type = 'network-change'; utc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') } } catch {}
    }
    $script:NetHandler = [System.Net.NetworkInformation.NetworkAddressChangedEventHandler]$handler
    [System.Net.NetworkInformation.NetworkChange]::add_NetworkAddressChanged($script:NetHandler)
} catch {}

Write-Host 'devmon-client-probe: running. Close this window or press Ctrl+C to stop. Log:' $LogDir
try {
    while ($true) {
        Invoke-Sample
        Start-Sleep -Seconds $IntervalSeconds
    }
} finally {
    try {
        if ($script:NetHandler) {
            [System.Net.NetworkInformation.NetworkChange]::remove_NetworkAddressChanged($script:NetHandler)
        }
    } catch {}
    Write-Host 'devmon-client-probe: stopped.'
}
