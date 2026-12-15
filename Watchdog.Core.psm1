Set-StrictMode -Version Latest

function Get-ConfigValue {
    param(
        [Parameter(Mandatory = $true)]$Config,
        [Parameter(Mandatory = $true)][string]$Name
    )

    if ($Config -is [System.Collections.IDictionary]) {
        if ($Config.Contains($Name)) { return $Config[$Name] }
        return $null
    }

    $property = $Config.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Assert-WatchdogConfig {
    param([Parameter(Mandatory = $true)]$Config)

    $allowed = @(
        'SshHost', 'SshUser', 'Port', 'IdentityFile', 'KnownHostsFile',
        'SystemdUnit', 'LogPath', 'DiskPath', 'RefreshSeconds', 'LogLines',
        'ActivityWindowHours', 'RecentSessionCount'
    )
    $names = @()
    if ($Config -is [System.Collections.IDictionary]) {
        $names = @($Config.Keys | ForEach-Object { [string]$_ })
    }
    else {
        $names = @($Config.PSObject.Properties | ForEach-Object { $_.Name })
    }

    $unknown = @($names | Where-Object { $_ -notin $allowed })
    if ($unknown.Count -gt 0) {
        throw "Unsupported configuration field(s): $($unknown -join ', '). Arbitrary commands and credentials are not accepted."
    }

    foreach ($required in $allowed) {
        if ($null -eq (Get-ConfigValue -Config $Config -Name $required)) {
            throw "Missing configuration field: $required"
        }
    }

    $hostName = [string](Get-ConfigValue $Config 'SshHost')
    if ($hostName -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$') {
        throw 'SshHost must be a DNS name, IPv4 address, or SSH config alias (letters, digits, dot, underscore, hyphen).'
    }

    $userName = [string](Get-ConfigValue $Config 'SshUser')
    if ($userName -notmatch '^[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?$') {
        throw 'SshUser contains unsupported characters.'
    }

    $port = [int](Get-ConfigValue $Config 'Port')
    if ($port -lt 1 -or $port -gt 65535) { throw 'Port must be between 1 and 65535.' }

    $unit = [string](Get-ConfigValue $Config 'SystemdUnit')
    if ($unit -notmatch '^[A-Za-z0-9_.@:-]{1,128}$') {
        throw 'SystemdUnit contains unsupported characters.'
    }

    foreach ($pathName in @('LogPath', 'DiskPath')) {
        $path = [string](Get-ConfigValue $Config $pathName)
        if (-not $path.StartsWith('/') -or $path -match '[\x00-\x1f\x7f]') {
            throw "$pathName must be an absolute Linux path without control characters."
        }
    }

    foreach ($localPathName in @('IdentityFile', 'KnownHostsFile')) {
        $localPath = [string](Get-ConfigValue $Config $localPathName)
        if ($localPath -match '[\x00-\x1f\x7f]') {
            throw "$localPathName must not contain control characters."
        }
    }

    $refresh = [int](Get-ConfigValue $Config 'RefreshSeconds')
    if ($refresh -lt 3 -or $refresh -gt 3600) { throw 'RefreshSeconds must be between 3 and 3600.' }

    $logLines = [int](Get-ConfigValue $Config 'LogLines')
    if ($logLines -lt 100 -or $logLines -gt 10000) { throw 'LogLines must be between 100 and 10000.' }

    $window = [int](Get-ConfigValue $Config 'ActivityWindowHours')
    if ($window -lt 1 -or $window -gt 168) { throw 'ActivityWindowHours must be between 1 and 168.' }

    $sessionCount = [int](Get-ConfigValue $Config 'RecentSessionCount')
    if ($sessionCount -lt 1 -or $sessionCount -gt 20) { throw 'RecentSessionCount must be between 1 and 20.' }
}

function ConvertTo-PosixSingleQuoted {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)

    $replacement = "'" + '"' + "'" + '"' + "'"
    return "'" + $Value.Replace("'", $replacement) + "'"
}

function New-WatchdogRemoteCommand {
    param([Parameter(Mandatory = $true)]$Config)

    Assert-WatchdogConfig $Config
    $unit = ConvertTo-PosixSingleQuoted ([string](Get-ConfigValue $Config 'SystemdUnit'))
    $logPath = ConvertTo-PosixSingleQuoted ([string](Get-ConfigValue $Config 'LogPath'))
    $diskPath = ConvertTo-PosixSingleQuoted ([string](Get-ConfigValue $Config 'DiskPath'))
    $logLines = [int](Get-ConfigValue $Config 'LogLines')

    $lines = @(
        ('printf "__WD_UNIT_ACTIVE__=%s\n" "$(systemctl show --property=ActiveState --value -- ' + $unit + ' 2>/dev/null)"'),
        ('printf "__WD_UNIT_SUBSTATE__=%s\n" "$(systemctl show --property=SubState --value -- ' + $unit + ' 2>/dev/null)"'),
        ('printf "__WD_MAIN_PID__=%s\n" "$(systemctl show --property=MainPID --value -- ' + $unit + ' 2>/dev/null)"'),
        ('printf "__WD_PROCESS_PRESENT__=%s\n" "$(pid=$(systemctl show --property=MainPID --value -- ' + $unit + ' 2>/dev/null); case "$pid" in ""|0|*[!0-9]*) printf unknown;; *) if test -d "/proc/$pid"; then printf yes; else printf no; fi;; esac)"'),
        'printf "__WD_UPTIME__=%s\n" "$(cat /proc/uptime 2>/dev/null)"',
        'printf "__WD_LOAD__=%s\n" "$(cat /proc/loadavg 2>/dev/null)"',
        'printf "__WD_MEMORY__=%s\n" "$(awk ''/^MemTotal:/ {t=$2} /^MemAvailable:/ {a=$2} END {if (t && a) print t "|" a}'' /proc/meminfo 2>/dev/null)"',
        ('printf "__WD_DISK__=%s\n" "$(df -Pk -- ' + $diskPath + ' 2>/dev/null | awk ''NR==2 {gsub(/%/, "", $5); print $2 "|" $3 "|" $4 "|" $5}'')"'),
        ('printf "__WD_LOG_BEGIN__\n"; tail -n ' + $logLines + ' -- ' + $logPath + ' 2>/dev/null; printf "\n__WD_LOG_END__\n"')
    )
    return $lines -join '; '
}

function ConvertFrom-WatchdogRemoteOutput {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)

    $values = @{}
    foreach ($key in @('UNIT_ACTIVE', 'UNIT_SUBSTATE', 'MAIN_PID', 'PROCESS_PRESENT', 'UPTIME', 'LOAD', 'MEMORY', 'DISK')) {
        $match = [regex]::Match($Text, "(?m)^__WD_${key}__=(.*)$")
        if ($match.Success) { $values[$key] = $match.Groups[1].Value.Trim() }
    }

    $logLines = @()
    $logMatch = [regex]::Match($Text, '(?s)__WD_LOG_BEGIN__\r?\n(.*?)\r?\n__WD_LOG_END__')
    if ($logMatch.Success -and $logMatch.Groups[1].Length -gt 0) {
        $logLines = @($logMatch.Groups[1].Value -split "\r?\n")
    }

    $uptimeSeconds = $null
    if ($values.ContainsKey('UPTIME') -and $values['UPTIME'] -match '^([0-9]+(?:\.[0-9]+)?)\s+') {
        $uptimeSeconds = [double]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture)
    }

    $memoryTotal = $null
    $memoryAvailable = $null
    if ($values.ContainsKey('MEMORY') -and $values['MEMORY'] -match '^(\d+)\|(\d+)$') {
        $memoryTotal = [double]$Matches[1]
        $memoryAvailable = [double]$Matches[2]
    }

    $diskTotal = $null
    $diskUsed = $null
    $diskAvailable = $null
    $diskPercent = $null
    if ($values.ContainsKey('DISK') -and $values['DISK'] -match '^(\d+)\|(\d+)\|(\d+)\|(\d+)$') {
        $diskTotal = [double]$Matches[1] * 1KB
        $diskUsed = [double]$Matches[2] * 1KB
        $diskAvailable = [double]$Matches[3] * 1KB
        $diskPercent = [int]$Matches[4]
    }

    $mainPid = 0
    if ($values.ContainsKey('MAIN_PID') -and $values['MAIN_PID'] -match '^\d+$') {
        $mainPid = [int]$values['MAIN_PID']
    }
    $processPresent = $null
    if ($values.ContainsKey('PROCESS_PRESENT')) {
        if ($values['PROCESS_PRESENT'] -eq 'yes') { $processPresent = $true }
        elseif ($values['PROCESS_PRESENT'] -eq 'no') { $processPresent = $false }
    }

    return [pscustomobject]@{
        UnitActive = if ($values.ContainsKey('UNIT_ACTIVE')) { $values['UNIT_ACTIVE'] } else { $null }
        UnitSubstate = if ($values.ContainsKey('UNIT_SUBSTATE')) { $values['UNIT_SUBSTATE'] } else { $null }
        MainPid = $mainPid
        ServerProcessPresent = $processPresent
        UptimeSeconds = $uptimeSeconds
        LoadAverage = if ($values.ContainsKey('LOAD')) { (($values['LOAD'] -split '\s+')[0..2] -join ' ') } else { $null }
        MemoryTotalBytes = $memoryTotal
        MemoryAvailableBytes = $memoryAvailable
        DiskTotalBytes = $diskTotal
        DiskUsedBytes = $diskUsed
        DiskAvailableBytes = $diskAvailable
        DiskPercent = $diskPercent
        LogLines = $logLines
    }
}

function ConvertTo-LogEventTime {
    param(
        [Parameter(Mandatory = $true)][string]$Value,
        [Parameter(Mandatory = $true)][datetime]$ReferenceTime
    )

    $culture = [Globalization.CultureInfo]::InvariantCulture
    $formats = @('yyyy-MM-dd HH:mm:ss', 'HH:mm:ss')
    foreach ($format in $formats) {
        $parsed = [datetime]::MinValue
        if ([datetime]::TryParseExact($Value, $format, $culture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) {
            if ($format -eq 'HH:mm:ss') {
                $parsed = $ReferenceTime.Date.Add($parsed.TimeOfDay)
                if ($parsed -gt $ReferenceTime.AddMinutes(5)) { $parsed = $parsed.AddDays(-1) }
            }
            return $parsed
        }
    }
    return $null
}

function Get-MinecraftPlayerActivity {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$LogLines,
        [Parameter(Mandatory = $true)][datetime]$ReferenceTime,
        [Parameter(Mandatory = $true)][ValidateRange(1, 168)][int]$WindowHours,
        [Parameter(Mandatory = $true)][ValidateRange(1, 20)][int]$RecentSessionCount
    )

    $events = New-Object 'System.Collections.Generic.List[object]'
    $pattern = '^\[(?<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}|\d{2}:\d{2}:\d{2})\].*?:\s*(?<player>[A-Za-z0-9_]{1,16})\s+(?<action>joined the game|left the game)\s*$'
    foreach ($line in $LogLines) {
        $match = [regex]::Match([string]$line, $pattern)
        if (-not $match.Success) { continue }
        $time = ConvertTo-LogEventTime -Value $match.Groups['time'].Value -ReferenceTime $ReferenceTime
        if ($null -eq $time) { continue }
        $events.Add([pscustomobject]@{
            Time = $time
            Player = $match.Groups['player'].Value
            Action = if ($match.Groups['action'].Value -eq 'joined the game') { 'join' } else { 'leave' }
        })
    }

    $windowStart = $ReferenceTime.AddHours(-$WindowHours)
    $joinEvents = @($events | Where-Object { $_.Action -eq 'join' -and $_.Time -ge $windowStart })
    $uniquePlayers = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($event in $joinEvents) { [void]$uniquePlayers.Add($event.Player) }

    $lastAction = @{}
    $openSessions = @{}
    $sessions = New-Object 'System.Collections.Generic.List[object]'
    foreach ($event in $events) {
        $key = $event.Player.ToLowerInvariant()
        $lastAction[$key] = $event
        if ($event.Action -eq 'join') {
            $openSessions[$key] = $event
        }
        elseif ($openSessions.ContainsKey($key)) {
            $start = $openSessions[$key]
            if ($event.Time -ge $start.Time) {
                $sessions.Add([pscustomobject]@{
                    Player = $event.Player
                    JoinedAt = $start.Time
                    LeftAt = $event.Time
                    Duration = $event.Time - $start.Time
                    IsOnline = $false
                })
            }
            $openSessions.Remove($key)
        }
    }

    foreach ($key in $openSessions.Keys) {
        $start = $openSessions[$key]
        $sessions.Add([pscustomobject]@{
            Player = $start.Player
            JoinedAt = $start.Time
            LeftAt = $null
            Duration = $ReferenceTime - $start.Time
            IsOnline = $true
        })
    }

    $onlinePlayerList = New-Object 'System.Collections.Generic.List[string]'
    foreach ($key in $lastAction.Keys) {
        if ($lastAction[$key].Action -eq 'join') { $onlinePlayerList.Add($lastAction[$key].Player) }
    }
    $onlinePlayers = [string[]]$onlinePlayerList.ToArray()
    [Array]::Sort($onlinePlayers, [StringComparer]::OrdinalIgnoreCase)
    $recentSessions = @($sessions | Sort-Object JoinedAt -Descending | Select-Object -First $RecentSessionCount)

    return [pscustomobject]@{
        EventCount = $events.Count
        JoinCount = $joinEvents.Count
        UniqueJoinCount = $uniquePlayers.Count
        OnlinePlayers = $onlinePlayers
        Sessions = $recentSessions
        WindowStart = $windowStart
        HasActivityData = ($events.Count -gt 0)
    }
}

Export-ModuleMember -Function Assert-WatchdogConfig, ConvertTo-PosixSingleQuoted, New-WatchdogRemoteCommand, ConvertFrom-WatchdogRemoteOutput, Get-MinecraftPlayerActivity
