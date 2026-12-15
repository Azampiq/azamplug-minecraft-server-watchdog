[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'config.json')
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Watchdog.Core.psm1') -Force

function Read-WatchdogConfig {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Configuration file not found: $Path`nCopy config.example.json to config.json and edit the connection settings."
    }
    try {
        $config = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    }
    catch {
        throw "Could not read configuration JSON: $($_.Exception.Message)"
    }
    Assert-WatchdogConfig $config
    return $config
}

function Invoke-WatchdogSsh {
    param($Config)

    $ssh = Get-Command ssh.exe -ErrorAction SilentlyContinue
    if ($null -eq $ssh) { throw 'OpenSSH client ssh.exe was not found. Enable the Windows OpenSSH Client feature.' }

    $hostName = [string]$Config.SshHost
    $sshUser = [string]$Config.SshUser
    $target = "$sshUser@$hostName"
    $arguments = @(
        '-T',
        '-p', [string]$Config.Port,
        '-o', 'BatchMode=yes',
        '-o', 'StrictHostKeyChecking=yes',
        '-o', 'PasswordAuthentication=no',
        '-o', 'KbdInteractiveAuthentication=no',
        '-o', 'ConnectTimeout=8'
    )
    if (-not [string]::IsNullOrWhiteSpace([string]$Config.IdentityFile)) {
        $arguments += @('-i', [Environment]::ExpandEnvironmentVariables([string]$Config.IdentityFile))
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$Config.KnownHostsFile)) {
        $arguments += @('-o', "UserKnownHostsFile=$([Environment]::ExpandEnvironmentVariables([string]$Config.KnownHostsFile))")
    }
    $arguments += @('--', $target, (New-WatchdogRemoteCommand $Config))

    $output = @(& $ssh.Source @arguments 2>&1)
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        $detail = (($output | ForEach-Object { [string]$_ }) -join ' ').Trim()
        if ([string]::IsNullOrWhiteSpace($detail)) { $detail = 'No diagnostic text was returned.' }
        throw "SSH connection/collection failed (exit $exitCode): $detail"
    }
    return ConvertFrom-WatchdogRemoteOutput -Text (($output | ForEach-Object { [string]$_ }) -join "`n")
}

function Format-Bytes {
    param([Nullable[double]]$Value)
    if ($null -eq $Value) { return 'недоступно' }
    if ($Value -ge 1TB) { return ('{0:N1} ТБ' -f ($Value / 1TB)) }
    if ($Value -ge 1GB) { return ('{0:N1} ГБ' -f ($Value / 1GB)) }
    if ($Value -ge 1MB) { return ('{0:N0} МБ' -f ($Value / 1MB)) }
    return ('{0:N0} КБ' -f ($Value / 1KB))
}

function Format-Duration {
    param([timespan]$Value)
    if ($Value.TotalDays -ge 1) { return '{0}д {1:00}ч {2:00}м' -f [int]$Value.TotalDays, $Value.Hours, $Value.Minutes }
    return '{0:00}ч {1:00}м' -f [int]$Value.TotalHours, $Value.Minutes
}

function Write-Rule {
    param([ConsoleColor]$Color = [ConsoleColor]::DarkCyan)
    $width = 96
    try { $width = [Math]::Max(64, [Math]::Min(110, [Console]::WindowWidth - 1)) } catch {}
    Write-Host ('─' * $width) -ForegroundColor $Color
}

function Write-Section {
    param([string]$Title, [ConsoleColor]$Color = [ConsoleColor]::Cyan)
    Write-Host ''
    Write-Host ("  {0}" -f $Title.ToUpperInvariant()) -ForegroundColor $Color
    Write-Rule -Color $Color
}

function Write-Metric {
    param([string]$Label, [string]$Value, [ConsoleColor]$Color = [ConsoleColor]::White)
    Write-Host ('  {0,-27}' -f $Label) -NoNewline -ForegroundColor DarkGray
    Write-Host $Value -ForegroundColor $Color
}

function Show-Dashboard {
    param(
        $Config,
        $Snapshot,
        $Activity,
        [string]$ConnectionError,
        [datetime]$UpdatedAt
    )

    Clear-Host
    Write-Host '  __  __ _____ _   _ _____ _____ ____  _____ _____ ____  ' -ForegroundColor Magenta
    Write-Host ' |  \/  |_   _| \ | | ____| ____|  _ \| ____| ____|  _ \ ' -ForegroundColor Magenta
    Write-Host ' | |\/| | | | |  \| |  _| |  _| | |_) |  _| |  _| | |_) |' -ForegroundColor Cyan
    Write-Host ' | |  | | | | | |\  | |___| |___|  __/| |___| |___|  _ < ' -ForegroundColor Cyan
    Write-Host ' |_|  |_| |_| |_| \_|_____|_____|_|   |_____|_____|_| \_\' -ForegroundColor DarkCyan
    Write-Host ''
    Write-Host '  MINECRAFT SERVER WATCHDOG' -ForegroundColor Yellow
    Write-Host '  VPS LIVE MONITOR  |  PLAYER ACTIVITY DASHBOARD' -ForegroundColor Green
    Write-Host ("  {0}@{1}:{2}  |  systemd: {3}  |  updated: {4}" -f $Config.SshUser, $Config.SshHost, $Config.Port, $Config.SystemdUnit, $UpdatedAt.ToString('yyyy-MM-dd HH:mm:ss')) -ForegroundColor DarkGray
    Write-Rule

    if ($ConnectionError) {
        Write-Section 'SSH connection' Red
        Write-Host ("  ДАННЫЕ НЕ ОБНОВЛЕНЫ: {0}" -f $ConnectionError) -ForegroundColor Red
        Write-Host '  Проверьте SSH, ключ, known_hosts и доступность VPS. Парольная аутентификация отключена.' -ForegroundColor Yellow
    }
    elseif ($null -ne $Snapshot) {
        Write-Section 'Состояние сервера' Green
        $stateColor = if ($Snapshot.UnitActive -eq 'active') { 'Green' } else { 'Red' }
        Write-Metric 'systemd active' $(if ($Snapshot.UnitActive) { $Snapshot.UnitActive } else { 'недоступно' }) $stateColor
        Write-Metric 'systemd substate' $(if ($Snapshot.UnitSubstate) { $Snapshot.UnitSubstate } else { 'недоступно' })
        if ($Snapshot.ServerProcessPresent -eq $true) {
            Write-Metric 'Процесс сервера' "обнаружен (PID $($Snapshot.MainPid))" Green
        }
        elseif ($Snapshot.ServerProcessPresent -eq $false) {
            Write-Metric 'Процесс сервера' 'не обнаружен' Red
        }
        else {
            Write-Metric 'Процесс сервера' 'неизвестно' Yellow
        }
        if ($null -ne $Snapshot.UptimeSeconds) {
            Write-Metric 'Аптайм VPS' (Format-Duration ([timespan]::FromSeconds($Snapshot.UptimeSeconds)))
        }
        else { Write-Metric 'Аптайм VPS' 'недоступно' Yellow }
        Write-Metric 'Load average (1/5/15)' $(if ($Snapshot.LoadAverage) { $Snapshot.LoadAverage } else { 'недоступно' })
        Write-Metric 'Память всего / доступно' ("{0} / {1}" -f (Format-Bytes $Snapshot.MemoryTotalBytes), (Format-Bytes $Snapshot.MemoryAvailableBytes))
        if ($null -ne $Snapshot.DiskPercent) {
            Write-Metric 'Диск (использовано)' ("{0} / {1} ({2}%)" -f (Format-Bytes $Snapshot.DiskUsedBytes), (Format-Bytes $Snapshot.DiskTotalBytes), $Snapshot.DiskPercent) $(if ($Snapshot.DiskPercent -ge 90) { 'Red' } elseif ($Snapshot.DiskPercent -ge 80) { 'Yellow' } else { 'Green' })
        }
        else { Write-Metric 'Диск' 'недоступно' Yellow }

        Write-Section 'Player Activity Dashboard' Magenta
        if ($Activity.HasActivityData) {
            Write-Metric 'Онлайн (оценка по логам)' ("{0} игрок(ов)" -f $Activity.OnlinePlayers.Count) Cyan
            $players = if ($Activity.OnlinePlayers.Count -gt 0) { $Activity.OnlinePlayers -join ', ' } else { 'нет' }
            Write-Metric 'Сейчас в оценке' $players
            Write-Metric "Входы за $($Config.ActivityWindowHours) ч" ([string]$Activity.JoinCount) Yellow
            Write-Metric 'Уникальных игроков за окно' ([string]$Activity.UniqueJoinCount) Green
            Write-Host '  Последние сессии (длительность вычисляется только при наличии пары join/leave):' -ForegroundColor DarkGray
            if ($Activity.Sessions.Count -eq 0) {
                Write-Host '    Нет завершённых или текущих сессий в доступном фрагменте лога.' -ForegroundColor DarkGray
            }
            foreach ($session in $Activity.Sessions) {
                $suffix = if ($session.IsOnline) { '  [сейчас онлайн, оценка]' } elseif ($null -ne $session.LeftAt) { '  [завершена]' } else { '  [время неизвестно]' }
                Write-Host ("    {0,-16} {1}  {2}{3}" -f $session.Player, $session.JoinedAt.ToString('HH:mm'), (Format-Duration $session.Duration), $suffix) -ForegroundColor White
            }
        }
        else {
            Write-Host '  События join/leave не найдены: онлайн, входы и сессии недоступны.' -ForegroundColor Yellow
        }
        Write-Host '  Оценки по доступному фрагменту лога; ротация/рестарт могут скрыть события и изменить результат.' -ForegroundColor DarkYellow
    }

    Write-Host ''
    Write-Rule -Color DarkGray
    Write-Host ("  Автообновление: каждые {0} сек.   [R] обновить сейчас   [Q] выход" -f $Config.RefreshSeconds) -ForegroundColor White
}

try {
    $config = Read-WatchdogConfig -Path $ConfigPath
}
catch {
    Write-Host ("Ошибка конфигурации: {0}" -f $_.Exception.Message) -ForegroundColor Red
    exit 2
}

$snapshot = $null
$activity = $null
$connectionError = $null
$updatedAt = Get-Date
$nextRefresh = [datetime]::MinValue

while ($true) {
    if ((Get-Date) -ge $nextRefresh) {
        try {
            $snapshot = Invoke-WatchdogSsh -Config $config
            $activity = Get-MinecraftPlayerActivity -LogLines $snapshot.LogLines -ReferenceTime (Get-Date) -WindowHours ([int]$config.ActivityWindowHours) -RecentSessionCount ([int]$config.RecentSessionCount)
            $connectionError = $null
        }
        catch {
            $connectionError = $_.Exception.Message
        }
        $updatedAt = Get-Date
        $nextRefresh = $updatedAt.AddSeconds([int]$config.RefreshSeconds)
        Show-Dashboard -Config $config -Snapshot $snapshot -Activity $activity -ConnectionError $connectionError -UpdatedAt $updatedAt
    }

    try {
        if ([Console]::KeyAvailable) {
            $key = [Console]::ReadKey($true).Key
            if ($key -eq [ConsoleKey]::Q -or $key -eq [ConsoleKey]::Escape) { break }
            if ($key -eq [ConsoleKey]::R) { $nextRefresh = [datetime]::MinValue }
        }
    }
    catch {
        Start-Sleep -Seconds ([int]$config.RefreshSeconds)
        $nextRefresh = [datetime]::MinValue
    }
    Start-Sleep -Milliseconds 150
}
