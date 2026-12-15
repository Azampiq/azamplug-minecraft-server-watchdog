$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\Watchdog.Core.psm1') -Force

$script:passed = 0
$script:failed = 0

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function Assert-Throws {
    param([scriptblock]$Action, [string]$Message)
    try {
        & $Action
        throw "Expected validation failure: $Message"
    }
    catch {
        if ($_.Exception.Message -like 'Expected validation failure:*') { throw }
    }
}

function Invoke-Test {
    param([string]$Name, [scriptblock]$Test)
    try {
        & $Test
        $script:passed++
        Write-Host "PASS  $Name" -ForegroundColor Green
    }
    catch {
        $script:failed++
        Write-Host "FAIL  $Name - $($_.Exception.Message)" -ForegroundColor Red
    }
}

$validConfig = [ordered]@{
    SshHost = 'mc-vps'
    SshUser = 'watchdog'
    Port = 2222
    IdentityFile = ''
    KnownHostsFile = ''
    SystemdUnit = 'minecraft.service'
    LogPath = '/opt/minecraft/logs/latest.log'
    DiskPath = '/'
    RefreshSeconds = 15
    LogLines = 2000
    ActivityWindowHours = 24
    RecentSessionCount = 8
}

Invoke-Test 'accepts a valid config and rejects command/secret fields' {
    Assert-WatchdogConfig $validConfig
    $unsafe = [ordered]@{}
    foreach ($key in $validConfig.Keys) { $unsafe[$key] = $validConfig[$key] }
    $unsafe['Command'] = 'id'
    Assert-Throws { Assert-WatchdogConfig $unsafe } 'arbitrary command field'
    $withPassword = [ordered]@{}
    foreach ($key in $validConfig.Keys) { $withPassword[$key] = $validConfig[$key] }
    $withPassword['Password'] = 'not-accepted'
    Assert-Throws { Assert-WatchdogConfig $withPassword } 'password field'
}

Invoke-Test 'validates host, port, and absolute Linux paths' {
    $badHost = [ordered]@{}
    foreach ($key in $validConfig.Keys) { $badHost[$key] = $validConfig[$key] }
    $badHost['SshHost'] = '-oProxyCommand=unsafe'
    Assert-Throws { Assert-WatchdogConfig $badHost } 'option-like host'
    $badPort = [ordered]@{}
    foreach ($key in $validConfig.Keys) { $badPort[$key] = $validConfig[$key] }
    $badPort['Port'] = 70000
    Assert-Throws { Assert-WatchdogConfig $badPort } 'out-of-range port'
    $badPath = [ordered]@{}
    foreach ($key in $validConfig.Keys) { $badPath[$key] = $validConfig[$key] }
    $badPath['LogPath'] = 'relative.log'
    Assert-Throws { Assert-WatchdogConfig $badPath } 'relative remote path'
}

Invoke-Test 'constructs fixed read-only command and quotes remote paths safely' {
    $config = [ordered]@{}
    foreach ($key in $validConfig.Keys) { $config[$key] = $validConfig[$key] }
    $config['LogPath'] = "/var/log/mc/'; touch /tmp/not-run; #.log"
    $command = New-WatchdogRemoteCommand $config
    Assert-True ($command.Contains("'/var/log/mc/'" + '"' + "'" + '"' + "'; touch /tmp/not-run; #.log'")) 'POSIX single-quote escaping is absent'
    Assert-True ($command.Contains('systemctl show')) 'systemd read-only status command missing'
    Assert-True ($command.Contains('tail -n 2000')) 'fixed tail line bound missing'
    Assert-True (-not $command.Contains('sudo ')) 'remote command unexpectedly requires privilege escalation'
    Assert-True (-not $command.Contains('ProxyCommand')) 'untrusted option-like text escaped its path argument'
}

Invoke-Test 'parses recent joins, unique players, online estimate, and paired session duration' {
    $reference = [datetime]::ParseExact('2025-12-15 12:10:00', 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    $lines = @(
        '[2025-12-15 12:00:00] [Server thread/INFO]: Steve joined the game',
        '[2025-12-15 12:05:00] [Server thread/INFO]: Steve left the game',
        '[2025-12-15 12:06:00] [Server thread/INFO]: Alex joined the game',
        '[2025-12-15 12:07:00] [Server thread/INFO]: Not a player chat message',
        '[2025-12-15 12:08:00] [Server thread/INFO]: Alex joined the game'
    )
    $activity = Get-MinecraftPlayerActivity -LogLines $lines -ReferenceTime $reference -WindowHours 24 -RecentSessionCount 5
    Assert-True ($activity.JoinCount -eq 3) "expected 3 joins, got $($activity.JoinCount)"
    Assert-True ($activity.UniqueJoinCount -eq 2) "expected 2 unique players, got $($activity.UniqueJoinCount)"
    Assert-True ($activity.OnlinePlayers.Count -eq 1 -and $activity.OnlinePlayers[0] -eq 'Alex') 'online estimate did not use latest player event'
    $completed = @($activity.Sessions | Where-Object { $_.Player -eq 'Steve' -and -not $_.IsOnline })
    Assert-True ($completed.Count -eq 1 -and $completed[0].Duration.TotalMinutes -eq 5) 'paired session duration is incorrect'
}

Invoke-Test 'parses clock-only timestamps across midnight and ignores unrelated log lines' {
    $reference = [datetime]::ParseExact('2025-12-15 00:10:00', 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    $lines = @(
        '[23:55:00] [Server thread/INFO]: NightOwl joined the game',
        '[00:05:00] [Server thread/INFO]: NightOwl left the game',
        'garbled log content'
    )
    $activity = Get-MinecraftPlayerActivity -LogLines $lines -ReferenceTime $reference -WindowHours 24 -RecentSessionCount 5
    Assert-True ($activity.EventCount -eq 2) 'unrelated log line was counted'
    Assert-True ($activity.Sessions[0].Duration.TotalMinutes -eq 10) 'midnight rollover duration is incorrect'
}

Invoke-Test 'parses the redacted sample log' {
    $reference = [datetime]::ParseExact('2025-12-15 12:40:00', 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    $samplePath = Join-Path $PSScriptRoot '..\samples\latest.log'
    $sample = Get-Content -LiteralPath $samplePath -Encoding UTF8
    $activity = Get-MinecraftPlayerActivity -LogLines $sample -ReferenceTime $reference -WindowHours 24 -RecentSessionCount 5
    Assert-True ($activity.EventCount -eq 6) "expected 6 sample events, got $($activity.EventCount)"
    Assert-True ($activity.JoinCount -eq 3 -and $activity.UniqueJoinCount -eq 3) 'sample join counts are incorrect'
    Assert-True ($activity.OnlinePlayers.Count -eq 0) 'sample should contain no currently estimated players'
}

Invoke-Test 'parses remote metrics without inventing missing values' {
    $remote = @'
__WD_UNIT_ACTIVE__=active
__WD_UNIT_SUBSTATE__=running
__WD_MAIN_PID__=1234
__WD_PROCESS_PRESENT__=yes
__WD_UPTIME__=123.45 987.65
__WD_LOAD__=0.10 0.20 0.30 1/100 1234
__WD_MEMORY__=1000000|400000
__WD_DISK__=1024|512|512|50
__WD_LOG_BEGIN__
[12:00:00] [Server thread/INFO]: Steve joined the game
__WD_LOG_END__
'@
    $snapshot = ConvertFrom-WatchdogRemoteOutput -Text $remote
    Assert-True ($snapshot.UnitActive -eq 'active' -and $snapshot.ServerProcessPresent -eq $true) 'systemd/process metrics were not parsed'
    Assert-True ($snapshot.UptimeSeconds -eq 123.45 -and $snapshot.DiskPercent -eq 50) 'uptime/disk metrics were not parsed'
    Assert-True ($snapshot.LogLines.Count -eq 1) 'log output was not bounded to marker section'
    $empty = ConvertFrom-WatchdogRemoteOutput -Text ''
    Assert-True ($null -eq $empty.MemoryTotalBytes -and $null -eq $empty.DiskPercent) 'missing metrics should remain unavailable'
}

Write-Host ''
Write-Host ("Tests: {0} passed, {1} failed" -f $script:passed, $script:failed) -ForegroundColor $(if ($script:failed -eq 0) { 'Green' } else { 'Red' })
if ($script:failed -gt 0) { exit 1 }
