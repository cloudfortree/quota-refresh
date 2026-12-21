param(
    [ValidateSet('install','install-local','ssh-check','status','doctor','models','add-account','batch-login','probe-policy','codex-login','antigravity-login','claude-login','import-auth','sync-local','list-local','wake-test','redeem-card','console','login-url','console-key','access','trash','restore','empty-trash','backup','clear-client-hint')]
    [string]$Action = 'status',
    [string]$Account = '',
    [string]$Label = '',
    [string]$Reason = '',
    [string]$Server,
    [string]$IdentityFile,
    [string]$ConfigPath,
    [string]$ProjectDir = '',
    [string]$CredentialFile,
    [string]$Select = '',
    [string]$Group = '',
    [string]$CardId = '',
    [string]$NextPath = '/',
    [ValidateSet('','codex','antigravity','claude')][string]$Provider = '',
    [ValidateRange(1,20)][int]$Count = 3,
    [int]$ProbeSeconds = 0,
    [int]$MinProbeSeconds = 0,
    [string]$AccelRatios = '',
    [ValidateSet('','on','off')][string]$Enabled = '',
    [ValidateRange(1024,65535)][int]$LocalPort = 8765,
    [ValidateRange(1024,65535)][int]$RemotePort = 8765,
    [ValidateRange(1024,65535)][int]$OAuthPort = 1455,
    [ValidateRange(0,65535)][int]$SshPort = 0,
    [switch]$OAuthForward,
    [switch]$NoBrowser,
    [switch]$Once,
    [switch]$DeviceAuth,
    [switch]$EnableOnRestore,
    [switch]$Verify,
    [switch]$AddToPath,
    [switch]$FirewallHint,
    [switch]$Rotate,
    [switch]$Json,
    [switch]$Notify,
    [switch]$CheckNetwork,
    [switch]$NoClientHint,
    [Alias('Out')][string]$BackupOut,
    [Alias('In')][string]$BackupIn,
    [string]$PassphraseFile,
    [switch]$Encrypt,
    [switch]$DryRun,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$RemoteCli = '/usr/local/bin/quota-refresh'

$compatFlags = @()
if ($Account -and $Account.StartsWith('--')) {
    $compatFlags += $Account
    $Account = ''
}
if ($args) {
    $compatFlags += @($args)
}
foreach ($rawFlag in $compatFlags) {
    switch ($rawFlag) {
        '--firewall-hint' { $FirewallHint = $true }
        '--no-client-hint' { $NoClientHint = $true }
        '--rotate'        { $Rotate = $true }
        '--json'          { $Json = $true }
        '--notify'        { $Notify = $true }
        '--check-network' { $CheckNetwork = $true }
        default { throw "Unsupported argument: $rawFlag" }
    }
}

if ($NoClientHint -and $Action -notin @('console', 'login-url')) { throw '-NoClientHint applies to console or login-url' }
if ($env:QR_DISABLE_CLIENT_HINT -eq '1') { $NoClientHint = $true }
if ($DryRun -and $Force) { throw 'Choose -DryRun or -Force' }
if (($BackupOut -or $Encrypt) -and $Action -ne 'backup') { throw '-BackupOut and -Encrypt apply to backup' }
if (($BackupIn -or $DryRun -or $Force -or $EnableOnRestore) -and $Action -ne 'restore') { throw 'Restore options require restore' }
if ($Action -eq 'backup' -and (-not $BackupOut -or $Account)) { throw 'backup requires -BackupOut <server path>' }
if ($BackupIn -and ($Account -or $EnableOnRestore -or -not ($DryRun -or $Force))) { throw 'Use -BackupIn with -DryRun or -Force alone' }
if (($DryRun -or $Force) -and -not $BackupIn) { throw 'Specify -BackupIn' }
if ($PassphraseFile -and -not ($BackupIn -or $Encrypt)) { throw 'Passphrase file requires encrypted backup or archive restore' }
foreach ($file in @($BackupOut, $BackupIn, $PassphraseFile)) {
    if ($file -and $file -match '[\r\n\0]|^-') { throw 'Invalid remote file path' }
}
if ($Verify -and $Action -ne 'install') { throw '-Verify applies to install' }
if ($AddToPath -and $Action -ne 'install-local') { throw '-AddToPath applies to install-local' }
if ($FirewallHint -and $Action -ne 'access') { throw '-FirewallHint applies to access' }
if ($Rotate -and $Action -ne 'console-key') { throw '-Rotate applies to console-key' }
if (($Json -or $Notify -or $CheckNetwork) -and $Action -ne 'doctor') { throw '-Json, -Notify and -CheckNetwork apply to doctor' }
if ($Account -and ($Account.Length -gt 120 -or $Account -match '[\r\n\0]')) {
    throw 'Invalid account reference'
}
if ($Label -and ($Label.Length -gt 80 -or $Label -match '[\r\n\0]')) {
    throw 'Invalid account label'
}
if ($Reason -and ($Reason.Length -gt 160 -or $Reason -match '[\r\n\0]')) {
    throw 'Invalid trash reason'
}
if ($Group -and ($Group.Length -gt 120 -or $Group -match '[\r\n\0`$"''\\;]')) {
    throw 'Invalid quota group filter'
}
if ($CardId -and ($CardId.Length -gt 120 -or $CardId -match '[^0-9A-Za-z._:-]')) {
    throw 'Invalid reset card ID'
}
if ($AccelRatios -and ($AccelRatios.Length -gt 80 -or $AccelRatios -match '[^0-9.,%\s;>]')) {
    throw 'Invalid acceleration ratios format'
}

function ConvertTo-PosixSingleQuoted([string]$Value) {
    return "'" + $Value.Replace("'", "'""'""'") + "'"
}

function Resolve-UserPath([string]$RawPath) {
    if (-not $RawPath) { return '' }
    $trimmed = $RawPath.Trim()
    $homeDir = [Environment]::GetFolderPath('UserProfile')
    if (-not $homeDir) { $homeDir = $HOME }
    if ($trimmed -eq '~') { return [IO.Path]::GetFullPath($homeDir) }
    if ($trimmed.StartsWith('~/') -or $trimmed.StartsWith('~\')) {
        return [IO.Path]::GetFullPath((Join-Path $homeDir $trimmed.Substring(2)))
    }
    return [IO.Path]::GetFullPath($trimmed)
}

function Get-UserClientDir {
    if ($IsWindows -or $env:OS -eq 'Windows_NT') {
        $localApp = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [Environment]::GetFolderPath('LocalApplicationData') }
        if ($localApp) { return [IO.Path]::GetFullPath((Join-Path $localApp 'QuotaRefresh')) }
    }
    $xdgConfig = if ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME } else { Join-Path $HOME '.config' }
    return [IO.Path]::GetFullPath((Join-Path $xdgConfig 'quota-refresh'))
}

function Get-InstalledScriptTarget {
    if ($IsWindows -or $env:OS -eq 'Windows_NT') {
        return Join-Path (Get-UserClientDir) 'quota-refresh.ps1'
    }
    return [IO.Path]::GetFullPath((Join-Path $HOME '.local/bin/quota-refresh.ps1'))
}

function Write-WindowsCmdShim([string]$ShimPath, [string]$ScriptRef) {
    $shimDir = Split-Path -Parent $ShimPath
    if (-not (Test-Path -LiteralPath $shimDir -PathType Container)) {
        New-Item -ItemType Directory -Path $shimDir -Force | Out-Null
    }
    $content = "@echo off`r`nsetlocal`r`nset `"QR_PS1=$ScriptRef`"`r`nwhere pwsh.exe >nul 2>&1`r`nif not errorlevel 1 (`r`n    pwsh.exe -NoProfile -ExecutionPolicy Bypass -File `"%QR_PS1%`" %*`r`n    goto :done`r`n)`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%QR_PS1%`" %*`r`n:done`r`nexit /b %ERRORLEVEL%`r`n"
    $existing = if (Test-Path -LiteralPath $ShimPath -PathType Leaf) { Get-Content -Raw -LiteralPath $ShimPath -ErrorAction SilentlyContinue } else { '' }
    if ($existing -cne $content) {
        [IO.File]::WriteAllText($ShimPath, $content, [Text.UTF8Encoding]::new($false))
    }
}

function Install-LocalClientScript {
    $currentScript = [IO.Path]::GetFullPath($PSCommandPath)
    $installedTarget = Get-InstalledScriptTarget
    $clientDir = Get-UserClientDir
    $metaPath = Join-Path $clientDir 'client.json'
    $candidateProject = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
    $isRepoCopy = Test-Path -LiteralPath (Join-Path $candidateProject 'quota_refresh/__main__.py') -PathType Leaf
    $meta = [ordered]@{}
    if (Test-Path -LiteralPath $metaPath -PathType Leaf) {
        try {
            $oldMeta = Get-Content -Raw -Encoding utf8 -LiteralPath $metaPath | ConvertFrom-Json -ErrorAction Stop
            if ($oldMeta.projectDir) { $meta['projectDir'] = [string]$oldMeta.projectDir }
            if ($oldMeta.repoScript) { $meta['repoScript'] = [string]$oldMeta.repoScript }
        } catch {}
    }
    if ($isRepoCopy) {
        $meta['projectDir'] = $candidateProject
        $meta['repoScript'] = $currentScript
    }
    $meta['installedScript'] = $installedTarget
    $cmdShimPath = ''
    $pathShimPath = ''
    if ($IsWindows -or $env:OS -eq 'Windows_NT') {
        $cmdShimPath = Join-Path $clientDir 'quota-refresh.cmd'
        $userHome = if ($env:HOME) { $env:HOME } else { [Environment]::GetFolderPath('UserProfile') }
        if ($userHome) {
            $pathShimPath = [IO.Path]::GetFullPath((Join-Path $userHome '.local\bin\quota-refresh.cmd'))
        }
        $meta['cmdShim'] = $cmdShimPath
        if ($pathShimPath) { $meta['pathShim'] = $pathShimPath }
    }
    if ($env:QR_SKIP_AUTO_INSTALL -ne '1' -and $Server -ne 'test.invalid') {
        $targetDir = Split-Path -Parent $installedTarget
        if (-not (Test-Path -LiteralPath $targetDir -PathType Container)) {
            New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
        }
        if (-not (Test-Path -LiteralPath $clientDir -PathType Container)) {
            New-Item -ItemType Directory -Path $clientDir -Force | Out-Null
        }
        if ($currentScript -ne $installedTarget) {
            $needCopy = -not (Test-Path -LiteralPath $installedTarget -PathType Leaf)
            if (-not $needCopy) {
                $srcHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $currentScript).Hash
                $dstHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $installedTarget).Hash
                $needCopy = ($srcHash -ne $dstHash)
            }
            if ($needCopy) {
                Copy-Item -LiteralPath $currentScript -Destination $installedTarget -Force
            }
        }
        if ($cmdShimPath) {
            Write-WindowsCmdShim -ShimPath $cmdShimPath -ScriptRef '%~dp0quota-refresh.ps1'
        }
        if ($pathShimPath) {
            Write-WindowsCmdShim -ShimPath $pathShimPath -ScriptRef $installedTarget
        }
        ($meta | ConvertTo-Json -Depth 4) | Set-Content -Encoding utf8 -LiteralPath $metaPath
    }
    return [pscustomobject]@{
        InstalledScript = $installedTarget
        CmdShim         = $cmdShimPath
        PathShim        = $pathShimPath
        RepoScript      = $(if ($meta.Contains('repoScript')) { [string]$meta['repoScript'] } else { '' })
        ProjectDir      = $(if ($ProjectDir) { Resolve-UserPath $ProjectDir } elseif ($meta.Contains('projectDir')) { [string]$meta['projectDir'] } elseif ($isRepoCopy) { $candidateProject } else { '' })
    }
}

function Parse-PortInRange([object]$RawValue, [int]$Min, [int]$Max, [string]$Label) {
    $parsed = 0
    if (-not [int]::TryParse([string]$RawValue, [ref]$parsed) -or $parsed -lt $Min -or $parsed -gt $Max) {
        throw "$Label must be between $Min and $Max"
    }
    return $parsed
}

function Apply-ConfigObject($Obj) {
    if (-not $Server -and $Obj.server) { $script:Server = [string]$Obj.server }
    if (-not $IdentityFile -and $Obj.identityFile) { $script:IdentityFile = [string]$Obj.identityFile }
    if (-not $script:HasExplicitLocalPort -and $null -ne $Obj.localPort -and [string]$Obj.localPort) {
        $script:LocalPort = Parse-PortInRange $Obj.localPort 1024 65535 'LocalPort'
        $script:HasExplicitLocalPort = $true
    }
    if (-not $script:HasExplicitRemotePort -and $null -ne $Obj.remotePort -and [string]$Obj.remotePort) {
        $script:RemotePort = Parse-PortInRange $Obj.remotePort 1024 65535 'RemotePort'
        $script:HasExplicitRemotePort = $true
    }
    if (-not $script:HasExplicitOAuthPort -and $null -ne $Obj.oauthPort -and [string]$Obj.oauthPort) {
        $script:OAuthPort = Parse-PortInRange $Obj.oauthPort 1024 65535 'OAuthPort'
        $script:HasExplicitOAuthPort = $true
    }
    if (-not $script:HasExplicitSshPort -and $null -ne $Obj.sshPort -and [string]$Obj.sshPort) {
        $script:SshPort = Parse-PortInRange $Obj.sshPort 1 65535 'SshPort'
        $script:HasExplicitSshPort = $true
    }
    if (-not $script:HasExplicitOAuthForward -and $null -ne $Obj.oauthForward) {
        $script:EnableOAuthForward = [bool]$Obj.oauthForward
        $script:HasExplicitOAuthForward = $true
    }
}

$HasExplicitLocalPort = $PSBoundParameters.ContainsKey('LocalPort')
$HasExplicitRemotePort = $PSBoundParameters.ContainsKey('RemotePort')
$HasExplicitOAuthPort = $PSBoundParameters.ContainsKey('OAuthPort')
$HasExplicitSshPort = $PSBoundParameters.ContainsKey('SshPort')
$HasExplicitOAuthForward = $PSBoundParameters.ContainsKey('OAuthForward')
$EnableOAuthForward = [bool]$OAuthForward

if ($ConfigPath) {
    $resolvedCfg = Resolve-UserPath $ConfigPath
    if (-not (Test-Path -LiteralPath $resolvedCfg -PathType Leaf)) {
        throw "Specified -ConfigPath does not exist: $resolvedCfg"
    }
    Apply-ConfigObject (Get-Content -Raw -Encoding utf8 -LiteralPath $resolvedCfg | ConvertFrom-Json -ErrorAction Stop)
}

if ($env:QR_REMOTE_SERVER -and -not $Server) { $Server = $env:QR_REMOTE_SERVER }
if ($env:QR_REMOTE_IDENTITY_FILE -and -not $IdentityFile) { $IdentityFile = $env:QR_REMOTE_IDENTITY_FILE }
if ($env:QR_REMOTE_LOCAL_PORT -and -not $HasExplicitLocalPort) {
    $LocalPort = Parse-PortInRange $env:QR_REMOTE_LOCAL_PORT 1024 65535 'LocalPort'
    $HasExplicitLocalPort = $true
}
if ($env:QR_REMOTE_CONSOLE_PORT -and -not $HasExplicitRemotePort) {
    $RemotePort = Parse-PortInRange $env:QR_REMOTE_CONSOLE_PORT 1024 65535 'RemotePort'
    $HasExplicitRemotePort = $true
}
if ($env:QR_REMOTE_OAUTH_PORT -and -not $HasExplicitOAuthPort) {
    $OAuthPort = Parse-PortInRange $env:QR_REMOTE_OAUTH_PORT 1024 65535 'OAuthPort'
    $HasExplicitOAuthPort = $true
}
if ($env:QR_REMOTE_SSH_PORT -and -not $HasExplicitSshPort) {
    $SshPort = Parse-PortInRange $env:QR_REMOTE_SSH_PORT 1 65535 'SshPort'
    $HasExplicitSshPort = $true
}
if ($env:QR_REMOTE_OAUTH_FORWARD -and -not $HasExplicitOAuthForward) {
    $EnableOAuthForward = ($env:QR_REMOTE_OAUTH_FORWARD.Trim().ToLowerInvariant() -in @('1','true','yes','on'))
    $HasExplicitOAuthForward = $true
}

if ($env:QR_REMOTE_CONFIG) {
    $envCfgPath = Resolve-UserPath $env:QR_REMOTE_CONFIG
    if (-not (Test-Path -LiteralPath $envCfgPath -PathType Leaf)) {
        throw "QR_REMOTE_CONFIG file does not exist: $envCfgPath"
    }
    Apply-ConfigObject (Get-Content -Raw -Encoding utf8 -LiteralPath $envCfgPath | ConvertFrom-Json -ErrorAction Stop)
}

function Test-DirInPathString([string]$PathValue, [string]$TargetDir) {
    if (-not $PathValue -or -not $TargetDir) { return $false }
    $normTarget = [IO.Path]::GetFullPath($TargetDir).TrimEnd('\', '/')
    foreach ($entry in ($PathValue -split [IO.Path]::PathSeparator)) {
        $trimmed = $entry.Trim().Trim('"')
        if (-not $trimmed) { continue }
        try { $normEntry = [IO.Path]::GetFullPath($trimmed).TrimEnd('\', '/') } catch { $normEntry = $trimmed.TrimEnd('\', '/') }
        if ($normEntry.Equals($normTarget, [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

$clientPaths = Install-LocalClientScript
if ($Action -eq 'install-local') {
    $pathShimDir = if ($clientPaths.PathShim) { Split-Path -Parent $clientPaths.PathShim } else { '' }
    $inUserPath = $false
    $pathUpdated = $false
    $pathHint = ''
    if (($IsWindows -or $env:OS -eq 'Windows_NT') -and $pathShimDir) {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $inUserPath = Test-DirInPathString -PathValue $userPath -TargetDir $pathShimDir
        if ($AddToPath -and -not $inUserPath) {
            $newUserPath = if ($userPath -and $userPath.Trim()) { ($userPath.TrimEnd(';')) + ';' + $pathShimDir } else { $pathShimDir }
            [Environment]::SetEnvironmentVariable('Path', $newUserPath, 'User')
            if (-not (Test-DirInPathString -PathValue $env:PATH -TargetDir $pathShimDir)) {
                $env:PATH = if ($env:PATH) { "$env:PATH;$pathShimDir" } else { $pathShimDir }
            }
            $inUserPath = $true
            $pathUpdated = $true
            [Console]::Error.WriteLine("Added $pathShimDir to user PATH. Reopen your terminal to run 'quota-refresh' from any directory.")
        } elseif (-not $inUserPath) {
            $pathHint = "pwsh -NoProfile -File `"$($clientPaths.InstalledScript)`" install-local -AddToPath"
            [Console]::Error.WriteLine("Note: $pathShimDir is not in your user PATH. Run '$pathHint' (or add $pathShimDir to User PATH manually) to run 'quota-refresh' directly from any directory.")
        }
    }
    Write-Output ([ordered]@{
        installed_script = $clientPaths.InstalledScript
        cmd_shim         = $clientPaths.CmdShim
        path_shim        = $clientPaths.PathShim
        path_shim_dir    = $pathShimDir
        in_user_path     = $inUserPath
        path_updated     = $pathUpdated
        path_hint        = $pathHint
        repo_script      = $clientPaths.RepoScript
        config_path      = (Join-Path (Get-UserClientDir) 'remote.json')
    } | ConvertTo-Json -Depth 4)
    exit 0
}

$defaultConfigs = @(
    (Join-Path $PSScriptRoot 'remote.local.json'),
    (Join-Path (Get-UserClientDir) 'remote.json')
)
foreach ($candidate in $defaultConfigs) {
    if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        Apply-ConfigObject (Get-Content -Raw -Encoding utf8 -LiteralPath $candidate | ConvertFrom-Json -ErrorAction Stop)
        break
    }
}

if ($IdentityFile) {
    $IdentityFile = Resolve-UserPath $IdentityFile
}
if ($CredentialFile) {
    $CredentialFile = Resolve-UserPath $CredentialFile
}

if ($LocalPort -lt 1024 -or $LocalPort -gt 65535) { throw 'LocalPort must be between 1024 and 65535' }
if ($RemotePort -lt 1024 -or $RemotePort -gt 65535) { throw 'RemotePort must be between 1024 and 65535' }
if ($OAuthPort -lt 1024 -or $OAuthPort -gt 65535) { throw 'OAuthPort must be between 1024 and 65535' }
if ($SshPort -lt 0 -or $SshPort -gt 65535) { throw 'SshPort must be between 1 and 65535' }
if ($Action -eq 'console' -and $EnableOAuthForward -and $LocalPort -eq $OAuthPort) {
    throw "LocalPort and OAuthPort cannot be the same ($LocalPort). Specify a distinct -LocalPort or -OAuthPort."
}
$expectedCfgHint = Join-Path (Get-UserClientDir) 'remote.json'
if ($Action -ne 'list-local' -and (-not $Server -or $Server.StartsWith('-') -or $Server -notmatch '^(?:[a-zA-Z0-9._-]+@)?(?:[a-zA-Z0-9][a-zA-Z0-9._-]*|\[[a-fA-F0-9:]+\])$')) {
    throw "Specify -Server <user@host|ssh-alias>, set QR_REMOTE_SERVER, or configure $expectedCfgHint (see deploy/remote.example.json)."
}
if ($IdentityFile -and $Action -notin @('list-local', 'ssh-check') -and $Server -ne 'test.invalid' -and -not (Test-Path -LiteralPath $IdentityFile -PathType Leaf)) {
    throw "SSH IdentityFile does not exist: $IdentityFile"
}

function Get-ToolPath([string]$Name) {
    if ($IsWindows -or $env:OS -eq 'Windows_NT') {
        $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
        $preferred = switch ($Name) {
            'ssh' { Join-Path $sysRoot 'System32\OpenSSH\ssh.exe' }
            'scp' { Join-Path $sysRoot 'System32\OpenSSH\scp.exe' }
            'tar' { Join-Path $sysRoot 'System32\tar.exe' }
            default { '' }
        }
        if ($preferred -and (Test-Path -LiteralPath $preferred -PathType Leaf)) {
            return [IO.Path]::GetFullPath($preferred)
        }
    }
    $cmd = Get-Command $Name -CommandType Application -ErrorAction Stop | Select-Object -First 1
    return $cmd.Source
}

function Test-LoopbackPortFree([int]$Port) {
    $listener = $null
    try {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
        $listener.ExclusiveAddressUse = $true
        $listener.Start()
        return $true
    } catch {
        return $false
    } finally {
        if ($listener) { $listener.Stop() }
    }
}

function Request-ConsoleInstanceId {
    $rawId = & $sshBin @sshExecOptions -n -- $Server "sudo -u qrefresh -H $RemoteCli console-id"
    if ($LASTEXITCODE -ne 0 -or -not $rawId) {
        throw 'Unable to verify remote console instance ID'
    }
    $id = ([string]$rawId).Trim()
    if ($id -cnotmatch '^[0-9a-f]{16}$') {
        throw 'Unexpected console instance ID from remote server'
    }
    return $id
}

function Test-ConsoleHealth([uri]$Origin, [string]$ExpectedInstanceId = '') {
    Add-Type -AssemblyName System.Net.Http
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $handler.AllowAutoRedirect = $false
    $http = [Net.Http.HttpClient]::new($handler)
    try {
        $http.Timeout = [TimeSpan]::FromSeconds(5)
        $http.MaxResponseContentBufferSize = 8192
        $reply = $http.GetAsync([uri]::new($Origin, '/health')).GetAwaiter().GetResult()
        try {
            $csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
            $instOk = $true
            if ($ExpectedInstanceId) {
                $instOk = $reply.Headers.Contains('X-QR-Instance') -and (($reply.Headers.GetValues('X-QR-Instance') -join ',').Trim() -ceq $ExpectedInstanceId)
            }
            return (
                $reply.StatusCode -eq 200 -and
                $reply.Headers.Contains('X-Content-Type-Options') -and
                (($reply.Headers.GetValues('X-Content-Type-Options') -join ',') -ieq 'nosniff') -and
                $reply.Headers.Contains('Content-Security-Policy') -and
                (($reply.Headers.GetValues('Content-Security-Policy') -join ',') -ceq $csp) -and
                ($reply.Content.ReadAsStringAsync().GetAwaiter().GetResult() -ceq 'ok') -and
                $instOk
            )
        } finally { $reply.Dispose() }
    } catch {
        return $false
    } finally { $http.Dispose() }
}

function Start-ConsoleTunnel([string[]]$SshArguments, [string]$SshBin = '') {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = if ($SshBin) { $SshBin } else { (Get-Command ssh -CommandType Application | Select-Object -First 1).Source }
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardInput = $true
    if ($null -ne $info.ArgumentList) {
        foreach ($arg in $SshArguments) { $info.ArgumentList.Add($arg) }
    } else {
        $info.Arguments = ($SshArguments | ForEach-Object {
            '"' + (($_ -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1') + '"'
        }) -join ' '
    }
    return [Diagnostics.Process]::Start($info)
}

function Open-TunnelConsole([Diagnostics.Process]$Tunnel, [uri]$Origin, [string]$EntryUrl = '', [string]$ExpectedInstanceId = '', [switch]$NoBrowser, [switch]$Reconnect) {
    $ready = $Tunnel.StandardOutput.ReadLineAsync()
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while (-not $ready.Wait(200)) {
        if ($Tunnel.HasExited -or $deadline.Elapsed.TotalSeconds -ge 60) { throw 'SSH tunnel did not become ready.' }
    }
    if ($Tunnel.HasExited -or $ready.Result -cne 'quota-refresh-forward-ready') { throw 'SSH tunnel startup failed.' }

    Add-Type -AssemblyName System.Net.Http
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $handler.AllowAutoRedirect = $false
    $http = [Net.Http.HttpClient]::new($handler)
    try {
        $http.Timeout = [TimeSpan]::FromSeconds(5)
        $http.MaxResponseContentBufferSize = 8192
        $reply = $http.GetAsync([uri]::new($Origin, '/health')).GetAwaiter().GetResult()
        try {
            $csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
            if ($reply.StatusCode -ne 200 -or
                -not $reply.Headers.Contains('X-Content-Type-Options') -or
                ($reply.Headers.GetValues('X-Content-Type-Options') -join ',') -ine 'nosniff' -or
                -not $reply.Headers.Contains('Content-Security-Policy') -or
                ($reply.Headers.GetValues('Content-Security-Policy') -join ',') -cne $csp -or
                $reply.Content.ReadAsStringAsync().GetAwaiter().GetResult() -cne 'ok' -or
                ($ExpectedInstanceId -and (-not $reply.Headers.Contains('X-QR-Instance') -or ($reply.Headers.GetValues('X-QR-Instance') -join ',').Trim() -cne $ExpectedInstanceId))) {
                throw 'Console health response did not pass validation.'
            }
        } finally { $reply.Dispose() }
    } finally { $http.Dispose() }

    if ($Tunnel.HasExited) { throw 'SSH tunnel exited before console login.' }
    if ($Reconnect) { return }
    if ($NoBrowser) {
        Write-Host "Single-use console login (300s): $EntryUrl"
    } else {
        try { Start-Process $EntryUrl -ErrorAction Stop | Out-Null }
        catch { throw 'The browser could not be opened. Use -NoBrowser for manual login.' }
    }
}

function Read-LocalProviderCredential([string]$Kind) {
    $userHome = [Environment]::GetFolderPath('UserProfile')
    if ($Kind -eq 'codex') {
        $codexHome = if ($env:CODEX_HOME) { Resolve-UserPath $env:CODEX_HOME } else { [IO.Path]::GetFullPath((Join-Path $userHome '.codex')) }
        $authPath = [IO.Path]::GetFullPath((Join-Path $codexHome 'auth.json'))
        if (Test-Path -LiteralPath $authPath -PathType Leaf) {
            return Get-Content -Raw -Encoding utf8 -LiteralPath $authPath
        }
        throw "No local Codex auth.json found at $authPath"
    }
    if ($Kind -eq 'claude') {
        $claudeHome = if ($env:CLAUDE_CONFIG_DIR) { Resolve-UserPath $env:CLAUDE_CONFIG_DIR } else { [IO.Path]::GetFullPath((Join-Path $userHome '.claude')) }
        $credPath = [IO.Path]::GetFullPath((Join-Path $claudeHome '.credentials.json'))
        if (Test-Path -LiteralPath $credPath -PathType Leaf) {
            return Get-Content -Raw -Encoding utf8 -LiteralPath $credPath
        }
        throw "No local Claude Code .credentials.json found at $credPath (macOS stores it in Keychain; export it or use web console OAuth)"
    }
    if ($IsWindows -or $env:OS -eq 'Windows_NT') {
        if (-not ('QuotaRefresh.WinCred' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
namespace QuotaRefresh {
public static class WinCred {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CREDENTIAL {
        public uint Flags;
        public uint Type;
        public string TargetName;
        public string Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public string TargetAlias;
        public string UserName;
    }
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CredReadW(string target, uint type, int reservedFlag, out IntPtr credentialPtr);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern void CredFree(IntPtr cred);
    public static string ReadGeneric(string target) {
        IntPtr ptr;
        if (!CredReadW(target, 1, 0, out ptr) || ptr == IntPtr.Zero) return null;
        try {
            var cred = Marshal.PtrToStructure<CREDENTIAL>(ptr);
            if (cred.CredentialBlob == IntPtr.Zero || cred.CredentialBlobSize == 0) return null;
            var bytes = new byte[cred.CredentialBlobSize];
            Marshal.Copy(cred.CredentialBlob, bytes, 0, bytes.Length);
            return Encoding.UTF8.GetString(bytes);
        } finally {
            CredFree(ptr);
        }
    }
}
}
'@
        }
        $secret = [QuotaRefresh.WinCred]::ReadGeneric('gemini:antigravity')
        if ($secret -and $secret.Trim()) { return $secret }
    }
    $geminiCandidates = @('.gemini/antigravity-cli/antigravity-oauth-token', '.gemini/jetski-standalone-oauth-token') |
        ForEach-Object { [IO.Path]::GetFullPath((Join-Path $userHome $_)) } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
        Sort-Object { (Get-Item -LiteralPath $_).LastWriteTimeUtc } -Descending
    foreach ($candidate in $geminiCandidates) {
        $raw = Get-Content -Raw -Encoding utf8 -LiteralPath $candidate
        if ($raw -and $raw.Trim()) { return $raw }
    }
    throw 'No local Antigravity OAuth credential found in system store or ~/.gemini'
}

function Format-MaskedIdentity([string]$Email) {
    if (-not $Email) { return 'unknown' }
    $at = $Email.IndexOf('@')
    if ($at -le 0) {
        return $(if ($Email.Length -gt 4) { $Email.Substring(0, 4) + '***' } else { '***' })
    }
    $local = $Email.Substring(0, $at)
    $domain = $Email.Substring($at + 1)
    $masked = if ($local.Length -le 2) { $local.Substring(0, 1) + '***' } else { $local.Substring(0, 2) + '***' + $local.Substring($local.Length - 1, 1) }
    return "$masked@$domain"
}

function Get-JwtClaims($Jwt) {
    if (-not $Jwt -or ($Jwt -isnot [string])) { return $null }
    $parts = $Jwt.Split('.')
    if ($parts.Count -ne 3) { return $null }
    try {
        $b64 = $parts[1].Replace('-', '+').Replace('_', '/')
        switch ($b64.Length % 4) {
            2 { $b64 += '==' }
            3 { $b64 += '=' }
        }
        $json = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))
        return ($json | ConvertFrom-Json -ErrorAction Stop)
    } catch {
        return $null
    }
}

function Get-JsonProp($Obj, [string]$Key) {
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Key)) { return $Obj[$Key] }
        return $null
    }
    if ($Obj -is [psobject] -and $Obj.PSObject.Properties[$Key]) { return $Obj.PSObject.Properties[$Key].Value }
    return $null
}

function Get-JsonPropStr($Obj, [string[]]$Keys) {
    foreach ($k in $Keys) {
        $val = Get-JsonProp $Obj $k
        if ($val -is [string] -and $val.Trim()) { return $val.Trim() }
    }
    return ''
}

function Get-JsonPropObj($Obj, [string]$Key) {
    $val = Get-JsonProp $Obj $Key
    if ($null -eq $val -or $val -is [string] -or $val -is [ValueType] -or $val -is [System.Array]) { return $null }
    if ($val -is [System.Collections.IDictionary] -or $val -is [pscustomobject]) { return $val }
    return $null
}

function Get-ProviderFromAccountId([string]$AccountId) {
    if (-not $AccountId) { return '' }
    $low = $AccountId.Trim().ToLowerInvariant()
    if ($low.Contains('@')) { return '' }
    if ($low -cmatch '^(antigravity|claude|codex)(?:_(?:pending_[0-9a-f]{1,16}|[0-9a-f]{6,16}))?$') {
        return $Matches[1]
    }
    return ''
}

function Get-CredentialVendors($Obj, [int]$Depth = 0) {
    $vendors = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    if ($null -eq $Obj -or (-not ($Obj -is [System.Collections.IDictionary] -or $Obj -is [pscustomobject]))) { return @() }
    $rt = Get-JsonPropStr $Obj @('refresh_token','refreshToken')
    if ($rt.StartsWith('1//')) { [void]$vendors.Add('antigravity') }
    elseif ($rt.StartsWith('sk-ant-')) { [void]$vendors.Add('claude') }
    $mode = (Get-JsonPropStr $Obj @('auth_mode','authMode')).ToLowerInvariant()
    if ($mode -in @('chatgpt','codex')) { [void]$vendors.Add('codex') }
    $toks = Get-JsonPropObj $Obj 'tokens'
    if ($null -ne $toks) { [void]$vendors.Add('codex') }
    foreach ($pc in @($Obj, $toks)) {
        $pr = Get-JsonPropObj $pc 'oauth_provenance'
        if ($null -ne $pr -and ((Get-JsonPropStr $pr @('issuer')) -or (Get-JsonPropStr $pr @('client_id')))) {
            [void]$vendors.Add('codex')
        }
    }
    if (Get-JsonPropStr $Obj @('chatgpt_account_id','chatgptAccountId','OPENAI_API_KEY','openai_api_key')) {
        [void]$vendors.Add('codex')
    }
    $nt = Get-JsonPropObj $Obj 'token'
    $co = Get-JsonPropObj $Obj 'claudeAiOauth'
    foreach ($srt in @(
        (Get-JsonPropStr $toks @('refresh_token','refreshToken')),
        (Get-JsonPropStr $nt @('refresh_token','refreshToken')),
        (Get-JsonPropStr $co @('refreshToken','refresh_token'))
    )) {
        if ($srt.StartsWith('1//')) { [void]$vendors.Add('antigravity') }
        elseif ($srt.StartsWith('sk-ant-')) { [void]$vendors.Add('claude') }
    }
    $jwtGoogle = $false
    foreach ($cj in @(
        (Get-JsonPropStr $Obj @('id_token','idToken')),
        (Get-JsonPropStr $toks @('id_token','idToken')),
        (Get-JsonPropStr $nt @('id_token','idToken'))
    )) {
        if ($cj) {
            $claims = Get-JwtClaims $cj
            $iss = (Get-JsonPropStr $claims @('iss')).ToLowerInvariant()
            if ($iss -like '*openai.com*' -or $iss -like '*chatgpt.com*') { [void]$vendors.Add('codex') }
            elseif ($iss -like '*accounts.google.com*') { [void]$vendors.Add('antigravity'); $jwtGoogle = $true }
        }
    }
    if ((Get-JsonPropStr $Obj @('account_id','accountId')) -and (Get-JsonPropStr $Obj @('id_token','idToken')) -and -not $jwtGoogle -and -not $rt.StartsWith('1//')) {
        [void]$vendors.Add('codex')
    }
    if ($null -ne $co -or (Get-JsonPropStr $Obj @('subscriptionType','rateLimitTier'))) {
        [void]$vendors.Add('claude')
    }
    $am = (Get-JsonPropStr $Obj @('auth_method','authMethod')).ToLowerInvariant()
    $ntExp = if ($null -ne $nt) { Get-JsonProp $nt 'expiry' } else { $null }
    $hasNtExp = ($ntExp -is [datetime] -or $ntExp -is [datetimeoffset] -or ($ntExp -is [string] -and $ntExp.Trim()))
    $ntTs = $null
    if ($nt -is [System.Collections.IDictionary] -and $nt.Contains('expiry_timestamp')) { $ntTs = $nt['expiry_timestamp'] }
    elseif ($null -ne $nt -and $nt.PSObject.Properties['expiry_timestamp']) { $ntTs = $nt.PSObject.Properties['expiry_timestamp'].Value }
    $hasNtTs = $false
    if ($null -ne $ntTs -and $ntTs -isnot [bool]) {
        if ($ntTs -is [int] -or $ntTs -is [long] -or $ntTs -is [double] -or $ntTs -is [decimal]) {
            $hasNtTs = ([double]$ntTs -gt 0 -and -not [double]::IsNaN([double]$ntTs) -and -not [double]::IsInfinity([double]$ntTs))
        } elseif ($ntTs -is [string]) {
            $tsTrim = $ntTs.Trim()
            if ($tsTrim -match '^[0-9]+$' -and $tsTrim -match '[1-9]') { $hasNtTs = $true }
        }
    }
    if ($am -in @('consumer','google','antigravity','workspace') -or (Get-JsonPropStr $Obj @('id_token_email')) -or
        ($null -ne $nt -and ($hasNtExp -or $hasNtTs))) {
        [void]$vendors.Add('antigravity')
    }
    if ($Depth -lt 4) {
        foreach ($sub in @($toks, $nt, $co)) {
            if ($null -ne $sub) {
                foreach ($sv in @(Get-CredentialVendors $sub ($Depth + 1))) { [void]$vendors.Add($sv) }
            }
        }
    }
    return @($vendors | Sort-Object)
}

function ConvertTo-MinimalOAuthPayload([string]$RawText, [string]$FilterQuery = '', [string]$Provider = '') {
    $Provider = if ($Provider) { $Provider.Trim().ToLowerInvariant() } else { '' }
    $clean = ($RawText -replace "^\uFEFF", '').Trim()
    if (-not $clean) { throw 'Credential input is empty' }
    if (-not ($clean.StartsWith('{') -or $clean.StartsWith('['))) {
        return $clean
    }
    $parsed = $clean | ConvertFrom-Json -ErrorAction Stop
    $outerMeta = @{}
    if ($parsed -and $parsed.PSObject.Properties['accounts'] -and $null -ne $parsed.accounts -and $parsed.accounts -isnot [string]) {
        foreach ($prop in $parsed.PSObject.Properties) {
            if ($prop.Name -ne 'accounts' -and $null -ne $prop.Value) { $outerMeta[$prop.Name] = $prop.Value }
        }
        $outerVendors = @(Get-CredentialVendors $outerMeta)
        if ($outerVendors.Count -gt 1) {
            throw "Outer credential wrapper contains conflicting vendors: $($outerVendors -join ', ')"
        }
        if ($outerVendors.Count -eq 1 -and $Provider -in @('codex','antigravity','claude') -and $outerVendors[0] -ne $Provider) {
            throw "Outer credential wrapper is for $($outerVendors[0]), not $Provider"
        }
        if ($parsed.accounts -is [System.Collections.IDictionary]) {
            $parsed = @($parsed.accounts.Values)
        } elseif ($parsed.accounts -is [System.Collections.IEnumerable]) {
            $parsed = @($parsed.accounts)
        } elseif ($parsed.accounts -is [pscustomobject]) {
            $parsed = @($parsed.accounts.PSObject.Properties | ForEach-Object { $_.Value })
        }
    } else {
        $outerVendors = @()
    }
    $items = if ($parsed -is [System.Array]) { @($parsed) } else { @($parsed) }
    $selected = $null
    if ($items.Count -eq 1 -and -not $FilterQuery) {
        $selected = $items[0]
    } else {
        $q = $FilterQuery.Trim()
        if ($q.StartsWith('#') -or ($q -match '^\d+$')) {
            $numStr = $q.TrimStart('#')
            if ($numStr -notmatch '^\d+$') { throw "Invalid account index '$q'" }
            $idx = [int]$numStr
            if ($idx -lt 1 -or $idx -gt $items.Count) {
                throw "Account index $q out of range (total $($items.Count) accounts)"
            }
            $selected = $items[$idx - 1]
        } elseif ($q) {
            $matched = @()
            foreach ($item in $items) {
                $tok = $item.tokens
                $claims = Get-JwtClaims $(if ($tok -and $tok.id_token) { $tok.id_token } else { $item.id_token })
                $candFields = @(
                    $item.email, $item.user_email, $item.account_email,
                    $(if ($claims) { $claims.email } else { $null }),
                    $item.workspace_name, $item.workspaceName, $item.account_id, $item.accountId, $item.chatgpt_account_id,
                    $(if ($tok) { $tok.account_id } else { $null }), $(if ($tok) { $tok.accountId } else { $null }),
                    $item.id, $item.name, $item.label
                ) | Where-Object { $_ }
                if ($candFields | Where-Object { ([string]$_).IndexOf($q, [StringComparison]::OrdinalIgnoreCase) -ge 0 }) {
                    $matched += $item
                }
            }
            if ($matched.Count -eq 1) { $selected = $matched[0] }
        }
        if (-not $selected) {
            $previews = for ($i = 0; $i -lt [Math]::Min($items.Count, 15); $i++) {
                $it = $items[$i]
                $tk = $it.tokens
                $cl = Get-JwtClaims $(if ($tk -and $tk.id_token) { $tk.id_token } else { $it.id_token })
                $em = $(if ($it.email) { [string]$it.email } elseif ($it.user_email) { [string]$it.user_email } elseif ($cl -and $cl.email) { [string]$cl.email } else { '' })
                "#$($i + 1) $(Format-MaskedIdentity $em)"
            }
            throw "Select one account with -Select (<email>, <workspace>, or #index). Candidates: $($previews -join ', ')"
        }
    }
    if ($null -eq $selected -or (-not ($selected -is [System.Collections.IDictionary] -or $selected -is [pscustomobject]))) {
        throw 'Credential entry must be a JSON object'
    }
    $itemVendors = @(Get-CredentialVendors $selected)
    $combinedVendors = @($outerVendors + $itemVendors | Sort-Object -Unique)
    if ($combinedVendors.Count -gt 1) {
        throw "Credential contains conflicting vendors: $($combinedVendors -join ', ')"
    }
    $expectedVendor = if ($combinedVendors.Count -eq 1) { [string]$combinedVendors[0] } else { '' }
    if ($expectedVendor -and $Provider -in @('codex','antigravity','claude') -and $expectedVendor -ne $Provider) {
        throw "Credential is for $expectedVendor, not $Provider"
    }
    $selAuthMode = (Get-JsonPropStr $selected @('auth_mode','authMode')).ToLowerInvariant()
    $outAuthMode = (Get-JsonPropStr $outerMeta @('auth_mode','authMode')).ToLowerInvariant()
    $selTokens = Get-JsonPropObj $selected 'tokens'
    $selClaude = Get-JsonPropObj $selected 'claudeAiOauth'
    $selToken = Get-JsonPropObj $selected 'token'
    $outObj = $null
    if ($null -ne $selClaude) {
        $minimalClaude = [ordered]@{}
        foreach ($field in @('refreshToken','subscriptionType','rateLimitTier')) {
            $v = Get-JsonProp $selClaude $field
            if ($null -ne $v -and ([string]$v).Trim()) { $minimalClaude[$field] = $v }
        }
        if (-not $minimalClaude.Contains('refreshToken')) { throw 'Claude credential has no refreshToken; sign in again with Claude Code or use web console OAuth.' }
        $outObj = [ordered]@{ claudeAiOauth = $minimalClaude }
    } elseif ($selAuthMode -eq 'apikey' -or $outAuthMode -eq 'apikey' -or
        ((Get-JsonPropStr $selected @('OPENAI_API_KEY','openai_api_key')) -and $null -eq $selTokens) -or
        (Get-JsonPropStr $selected @('personal_access_token','personalAccessToken'))) {
        throw 'API keys and short-lived personal access tokens are not supported; provide an OAuth refresh_token.'
    } elseif ($null -ne $selTokens) {
        $minimalTokens = [ordered]@{}
        foreach ($field in @('id_token','idToken','access_token','accessToken','refresh_token','refreshToken','account_id','accountId')) {
            $v = Get-JsonProp $selTokens $field
            if ($null -ne $v -and ([string]$v).Trim()) { $minimalTokens[$field] = $v }
        }
        if (-not $minimalTokens.Contains('account_id') -and -not $minimalTokens.Contains('accountId')) {
            $topId = Get-JsonPropStr $selected @('account_id','accountId','chatgpt_account_id','chatgptAccountId')
            if ($topId) { $minimalTokens['account_id'] = $topId }
        }
        $provSrc = Get-JsonPropObj $selTokens 'oauth_provenance'
        if ($null -eq $provSrc) { $provSrc = Get-JsonPropObj $selected 'oauth_provenance' }
        if ($null -eq $provSrc) { $provSrc = Get-JsonPropObj $outerMeta 'oauth_provenance' }
        if ($null -ne $provSrc) {
            $minProv = [ordered]@{}
            foreach ($pf in @('issuer', 'client_id')) {
                $pv = Get-JsonPropStr $provSrc @($pf)
                if ($pv) { $minProv[$pf] = $pv }
            }
            if ($minProv.Count -gt 0) { $minimalTokens['oauth_provenance'] = $minProv }
        }
        $outObj = [ordered]@{ auth_mode = 'chatgpt'; tokens = $minimalTokens }
    } elseif ($null -ne $selToken) {
        $minimalToken = [ordered]@{}
        foreach ($field in @('access_token','accessToken','refresh_token','refreshToken','token_type','expiry','expiry_timestamp','id_token','idToken')) {
            $v = Get-JsonProp $selToken $field
            if ($null -ne $v) { $minimalToken[$field] = $v }
        }
        $amVal = Get-JsonPropStr $selected @('auth_method','authMethod')
        if (-not $amVal) { $amVal = Get-JsonPropStr $outerMeta @('auth_method','authMethod') }
        $outObj = [ordered]@{ token = $minimalToken }
        if ($amVal) {
            $outObj['auth_method'] = $amVal
        } elseif ($expectedVendor -eq 'antigravity' -or (-not $expectedVendor -and $Provider -eq 'antigravity')) {
            $outObj['auth_method'] = 'consumer'
        }
        foreach ($ek in @('id_token','idToken','id_token_email')) {
            $ev = Get-JsonPropStr $selected @($ek)
            if ($ev) { $outObj[$ek] = $ev }
        }
    } else {
        $flat = [ordered]@{}
        foreach ($field in @('auth_mode','authMode','id_token','idToken','access_token','accessToken','refresh_token','refreshToken','account_id','accountId','chatgpt_account_id','chatgptAccountId','expiry_timestamp','auth_method','authMethod','id_token_email','subscriptionType','rateLimitTier')) {
            $sv = Get-JsonProp $selected $field
            if ($null -ne $sv) { $flat[$field] = $sv }
            elseif ($field -notin @('id_token','idToken','access_token','accessToken','refresh_token','refreshToken','account_id','accountId') -and $outerMeta.ContainsKey($field) -and $null -ne $outerMeta[$field]) {
                $flat[$field] = $outerMeta[$field]
            }
        }
        $flatProvSrc = Get-JsonPropObj $selected 'oauth_provenance'
        if ($null -eq $flatProvSrc) { $flatProvSrc = Get-JsonPropObj $outerMeta 'oauth_provenance' }
        if ($null -ne $flatProvSrc) {
            $minProv = [ordered]@{}
            foreach ($pf in @('issuer', 'client_id')) {
                $pv = Get-JsonPropStr $flatProvSrc @($pf)
                if ($pv) { $minProv[$pf] = $pv }
            }
            if ($minProv.Count -gt 0) { $flat['oauth_provenance'] = $minProv }
        }
        $outObj = $flat
    }
    $outVendors = @(Get-CredentialVendors $outObj)
    if ($expectedVendor) {
        $unexpected = @($outVendors | Where-Object { $_ -ne $expectedVendor })
        if ($unexpected.Count -gt 0) {
            throw "Trimmed credential vendor conflict: expected $expectedVendor, got $($outVendors -join ', ')"
        }
        if (-not ($outVendors -contains $expectedVendor)) {
            if ($expectedVendor -eq 'claude') { $outObj = [ordered]@{ claudeAiOauth = [ordered]@{}; accounts = @($outObj) } }
            elseif ($expectedVendor -eq 'codex') { $outObj = [ordered]@{ auth_mode = 'chatgpt'; accounts = @($outObj) } }
            elseif ($expectedVendor -eq 'antigravity') { $outObj = [ordered]@{ auth_method = 'consumer'; accounts = @($outObj) } }
        }
    } elseif ($outVendors.Count -gt 1 -or ($outVendors.Count -eq 1 -and $Provider -in @('codex','antigravity','claude') -and $outVendors[0] -ne $Provider)) {
        throw "Trimmed credential contains conflicting vendors: $($outVendors -join ', ')"
    }
    return ($outObj | ConvertTo-Json -Depth 6 -Compress)
}

function Extract-AntigravityRefreshToken([string]$RawText) {
    $clean = ($RawText -replace "^\uFEFF", '').Trim()
    if (-not $clean) { return '' }
    if (-not $clean.StartsWith('{')) { return $(if ($clean -notmatch '\s') { $clean } else { '' }) }
    try {
        $obj = $clean | ConvertFrom-Json -ErrorAction Stop
        if ($obj.token -and $obj.token.refresh_token) { return ([string]$obj.token.refresh_token).Trim() }
        if ($obj.refresh_token) { return ([string]$obj.refresh_token).Trim() }
    } catch {}
    return ''
}

function Get-LocalCredentialInventory {
    $userHome = [Environment]::GetFolderPath('UserProfile')
    $rows = @()
    $codexHome = if ($env:CODEX_HOME) { Resolve-UserPath $env:CODEX_HOME } else { [IO.Path]::GetFullPath((Join-Path $userHome '.codex')) }
    $cfgToml = [IO.Path]::GetFullPath((Join-Path $codexHome 'config.toml'))
    $storeMode = 'file (default)'
    if (Test-Path -LiteralPath $cfgToml -PathType Leaf) {
        $tomlText = Get-Content -Raw -Encoding utf8 -LiteralPath $cfgToml
        if ($tomlText -match 'cli_auth_credentials_store\s*=\s*"([^"]+)"') { $storeMode = $Matches[1] }
    }
    $authPath = [IO.Path]::GetFullPath((Join-Path $codexHome 'auth.json'))
    if (Test-Path -LiteralPath $authPath -PathType Leaf) {
        try {
            $doc = (Get-Content -Raw -Encoding utf8 -LiteralPath $authPath) | ConvertFrom-Json -ErrorAction Stop
            $claims = Get-JwtClaims $doc.tokens.id_token
            $email = if ($claims -and $claims.email) { Format-MaskedIdentity ([string]$claims.email) } else { 'present' }
            $hasRefresh = [bool]($doc.tokens -and $doc.tokens.refresh_token -and ([string]$doc.tokens.refresh_token).Trim())
            $sourceNote = if ($storeMode -like '*keyring*') { "$authPath (config prefers $storeMode; keyring not read)" } else { "$authPath (store=$storeMode)" }
            $rows += [pscustomobject]@{ Provider = 'codex'; Source = $sourceNote; Identity = $email; Renewable = $hasRefresh }
        } catch {
            $rows += [pscustomobject]@{ Provider = 'codex'; Source = $authPath; Identity = 'unreadable'; Renewable = $false }
        }
    } elseif ($storeMode -like '*keyring*') {
        $rows += [pscustomobject]@{ Provider = 'codex'; Source = "keyring ($storeMode)"; Identity = 'not_inspected'; Renewable = $false }
    }
    $agyRefreshHashes = @{}
    if ($IsWindows -or $env:OS -eq 'Windows_NT') {
        try {
            $rawWin = $null
            if (-not ('QuotaRefresh.WinCred' -as [type])) {
                try { [void](Read-LocalProviderCredential -Kind 'antigravity') } catch {}
            }
            if ('QuotaRefresh.WinCred' -as [type]) {
                $rawWin = [QuotaRefresh.WinCred]::ReadGeneric('gemini:antigravity')
            }
            if ($rawWin -and $rawWin.Trim()) {
                $rt = Extract-AntigravityRefreshToken $rawWin
                $hashSrc = if ($rt) { $rt } else { $rawWin.Trim() }
                $hash = ([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($hashSrc)) | ForEach-Object { $_.ToString('x2') }) -join ''
                if ($rt) { $agyRefreshHashes['windows-credman'] = $hash.Substring(0, 12) }
                $rows += [pscustomobject]@{ Provider = 'antigravity'; Source = 'windows:gemini:antigravity'; Identity = "rt#$($hash.Substring(0,8))"; Renewable = [bool]$rt }
            }
        } catch {}
    }
    foreach ($rel in @('.gemini/antigravity-cli/antigravity-oauth-token', '.gemini/jetski-standalone-oauth-token')) {
        $p = [IO.Path]::GetFullPath((Join-Path $userHome $rel))
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            $rawDisk = (Get-Content -Raw -Encoding utf8 -LiteralPath $p).Trim()
            if ($rawDisk) {
                $rt = Extract-AntigravityRefreshToken $rawDisk
                $hashSrc = if ($rt) { $rt } else { $rawDisk }
                $hash = ([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($hashSrc)) | ForEach-Object { $_.ToString('x2') }) -join ''
                if ($rt) { $agyRefreshHashes[$p] = $hash.Substring(0, 12) }
                $rows += [pscustomobject]@{ Provider = 'antigravity'; Source = $p; Identity = "rt#$($hash.Substring(0,8))"; Renewable = [bool]$rt }
            }
        }
    }
    $claudeHome = if ($env:CLAUDE_CONFIG_DIR) { Resolve-UserPath $env:CLAUDE_CONFIG_DIR } else { [IO.Path]::GetFullPath((Join-Path $userHome '.claude')) }
    $claudeCred = [IO.Path]::GetFullPath((Join-Path $claudeHome '.credentials.json'))
    if (Test-Path -LiteralPath $claudeCred -PathType Leaf) {
        try {
            $cdoc = (Get-Content -Raw -Encoding utf8 -LiteralPath $claudeCred) | ConvertFrom-Json -ErrorAction Stop
            $co = $cdoc.claudeAiOauth
            $crt = if ($co -and $co.refreshToken) { [string]$co.refreshToken } else { '' }
            $chash = if ($crt) { (([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($crt)) | ForEach-Object { $_.ToString('x2') }) -join '').Substring(0, 8) } else { 'none' }
            $tier = if ($co -and $co.subscriptionType) { [string]$co.subscriptionType } else { 'unknown' }
            $rows += [pscustomobject]@{ Provider = 'claude'; Source = $claudeCred; Identity = "$tier rt#$chash"; Renewable = [bool]$crt }
        } catch {
            $rows += [pscustomobject]@{ Provider = 'claude'; Source = $claudeCred; Identity = 'unreadable'; Renewable = $false }
        }
    }
    if (($agyRefreshHashes.Values | Select-Object -Unique).Count -gt 1) {
        Write-Warning 'Local Antigravity system credential store and ~/.gemini disk files hold different refresh_tokens. sync-local prioritizes system store.'
    }
    return $rows
}

if ($Action -eq 'list-local') {
    $inv = @(Get-LocalCredentialInventory)
    if ($inv.Count -eq 0) {
        Write-Host 'No local Codex, Antigravity or Claude credentials detected.'
    } else {
        $inv | Format-Table -AutoSize
    }
    exit 0
}

$sshBin = Get-ToolPath 'ssh'
$sshBaseOptions = @(
    '-o', 'StrictHostKeyChecking=yes',
    '-o', 'ConnectTimeout=12',
    '-o', 'ServerAliveInterval=15',
    '-o', 'ServerAliveCountMax=4',
    '-o', 'TCPKeepAlive=yes',
    '-o', 'ForwardAgent=no',
    '-o', 'ForwardX11=no',
    '-o', 'PermitLocalCommand=no'
)
if ($SshPort -gt 0) { $sshBaseOptions += @('-o', "Port=$SshPort") }
if ($IdentityFile) { $sshBaseOptions += @('-o', 'IdentitiesOnly=yes', '-i', $IdentityFile) }
# Non-forwarding RPC commands clear any LocalForward/DynamicForward from ~/.ssh/config.
$sshExecOptions = @($sshBaseOptions) + @('-o', 'ClearAllForwardings=yes', '-o', 'RequestTTY=no')
# Interactive TTY commands without port forwarding.
$sshTtyOptions = @($sshBaseOptions) + @('-o', 'ClearAllForwardings=yes')
# Port-forwarding commands keep CLI -L bindings and enforce ExitOnForwardFailure.
$sshForwardOptions = @($sshBaseOptions) + @('-o', 'ExitOnForwardFailure=yes')

function Request-ConsoleEntryUrl([int]$Port, [string]$DestPath = '/') {
    $originArg = ConvertTo-PosixSingleQuoted ("http://127.0.0.1:{0}" -f $Port)
    $nextArg = ConvertTo-PosixSingleQuoted $(if ($DestPath) { $DestPath } else { '/' })
    $cmdParts = @("sudo -u qrefresh -H $RemoteCli console-url --origin $originArg --ttl 300 --next $nextArg")
    if (-not $NoClientHint -and $clientPaths.InstalledScript) {
        $cmdParts += ('--installed-script ' + (ConvertTo-PosixSingleQuoted $clientPaths.InstalledScript))
    }
    if (-not $NoClientHint -and $clientPaths.RepoScript) {
        $cmdParts += ('--client-script ' + (ConvertTo-PosixSingleQuoted $clientPaths.RepoScript))
    }
    $entryRaw = & $sshBin @sshExecOptions -n -- $Server ($cmdParts -join ' ')
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $entryUrl = ([string]$entryRaw).Trim()
    $expectedPrefix = [regex]::Escape("http://127.0.0.1:$Port/auth/ssh?ticket=")
    if ($entryUrl -cnotmatch ('^' + $expectedPrefix + '[0-9A-Za-z._%+&=-]+$')) {
        throw 'Unexpected console bootstrap URL from remote server'
    }
    return $entryUrl
}

function Get-PackageFiles([string]$Root, [switch]$IncludeTests) {
    $tracked = $null
    if (Test-Path -LiteralPath (Join-Path $Root '.git')) {
        $tracked = @(git -C $Root ls-files -- quota_refresh deploy tests LICENSE THIRD_PARTY_NOTICES README.md README.zh-CN.md SECURITY.md compose.yaml .dockerignore .gitignore .gitattributes Dockerfile)
        if ($LASTEXITCODE -ne 0) { throw 'Cannot read git index' }
    }
    foreach ($line in Get-Content -LiteralPath (Join-Path $Root 'deploy/package.files') -Encoding utf8) {
        if ($line -cnotmatch '^(release|verify) ([.A-Za-z0-9_][.A-Za-z0-9_/-]*)$' -or $line.Contains('..')) {
            throw 'Invalid package manifest'
        }
        if ($Matches[1] -eq 'verify' -and -not $IncludeTests) { continue }
        $name = $Matches[2]
        if ($null -ne $tracked -and $name -cne 'deploy/package.files' -and $name -cnotin $tracked) {
            throw "Untracked package member: $name"
        }
        $file = Get-Item -Force -LiteralPath (Join-Path $Root $name)
        if ($file.PSIsContainer -or $file.LinkType) { throw "Invalid package member: $name" }
        $parent = $file.Directory
        while ($parent -and $parent.FullName -ne [IO.Path]::GetFullPath($Root)) {
            if ($parent.LinkType) { throw "Linked directory: $name" }
            $parent = $parent.Parent
        }
        $name
    }
}

switch ($Action) {
    'ssh-check' {
        $originUri = [uri]("http://127.0.0.1:$LocalPort/")
        $localState = if (Test-LoopbackPortFree -Port $LocalPort) { 'free' } elseif (Test-ConsoleHealth $originUri) { 'active_console_tunnel' } else { 'occupied_other' }
        $oauthState = if (-not $EnableOAuthForward) { 'opt_in_off' } elseif (Test-LoopbackPortFree -Port $OAuthPort) { 'free' } else { 'occupied' }
        $identExists = if ($IdentityFile) { Test-Path -LiteralPath $IdentityFile -PathType Leaf } else { $null }
        $effective = [ordered]@{}
        $gOut = & $sshBin @sshExecOptions -G -- $Server 2>$null
        if ($LASTEXITCODE -eq 0) {
            foreach ($line in $gOut) {
                if ($line -match '^(hostname|user|port|identitiesonly|forwardagent|forwardx11|clearallforwardings|stricthostkeychecking)\s+(.+)$') {
                    $effective[$Matches[1].ToLowerInvariant()] = $Matches[2].Trim()
                }
            }
        }
        $connected = $false
        $probeStatus = 'ssh_failed'
        $probeOk = $false
        $probeMsg = ''
        if ($identExists -eq $false) {
            $probeMsg = "IdentityFile not found: $IdentityFile"
        } else {
            $probeOut = & $sshBin @sshExecOptions -o BatchMode=yes -n -- $Server "if ! test -x $RemoteCli; then echo cli_missing; elif ! sudo -n -l -u qrefresh $RemoteCli console-id >/dev/null 2>&1; then echo sudo_denied; elif sudo -n -u qrefresh -H $RemoteCli console-id >/dev/null 2>&1; then echo ok; else echo cli_failed; fi" 2>&1
            $connected = $LASTEXITCODE -eq 0
            if ($connected) { $probeStatus = ([string]($probeOut | Select-Object -Last 1)).Trim() }
            $probeOk = $connected -and $probeStatus -ceq 'ok'
            $probeMsg = ([string]($probeOut -join ' ')).Trim()
        }
        Write-Output ([ordered]@{
            ssh_bin          = $sshBin
            server           = $Server
            identity_file    = $(if ($IdentityFile) { $IdentityFile } else { '(from ssh_config / agent)' })
            identity_exists  = $identExists
            local_port       = $LocalPort
            local_port_state = $localState
            remote_port      = $RemotePort
            oauth_port       = $OAuthPort
            oauth_port_state = $oauthState
            ssh_port         = $(if ($SshPort -gt 0) { $SshPort } else { $effective['port'] })
            effective_ssh    = $effective
            connected        = $connected
            probe_status     = $probeStatus
            remote_cli_ok    = $probeOk
            probe_output     = $probeMsg
        } | ConvertTo-Json -Depth 4)
        exit $(if ($probeOk) { 0 } else { 1 })
    }
    'install' {
        $project = $clientPaths.ProjectDir
        if (-not $project -or -not (Test-Path -LiteralPath (Join-Path $project 'quota_refresh/__main__.py') -PathType Leaf)) {
            throw 'Repository source directory not found. Pass -ProjectDir <repo_root> or run install from the cloned repository once.'
        }
        $tarBin = Get-ToolPath 'tar'
        $scpBin = Get-ToolPath 'scp'
        $archive = [IO.Path]::GetFullPath((Join-Path ([IO.Path]::GetTempPath()) ('quota-release-' + [guid]::NewGuid().ToString('N') + '.tgz')))
        try {
            $inputs = @(Get-PackageFiles -Root $project -IncludeTests:$Verify)
            $listBytes = [Text.Encoding]::UTF8.GetBytes(($inputs -join "`n") + "`n")
            $listing = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($listBytes)).ToLowerInvariant()
            & $tarBin -czf $archive -C $project @inputs
            if ($LASTEXITCODE -ne 0) { throw 'Packaging failed' }
            $stageReply = & $sshBin @sshExecOptions -n -o BatchMode=yes -- $Server 'mktemp -d /tmp/quota-release.XXXXXXXX'
            if ($LASTEXITCODE -ne 0 -or -not $stageReply) { throw 'SSH staging failed' }
            $stageDir = ([string]$stageReply).Trim()
            if ($stageDir -cnotmatch '^/tmp/quota-release\.[a-zA-Z0-9]{8}$') { throw 'Unexpected staging path' }
            $remoteFile = '{0}:{1}/release.tgz' -f $Server,$stageDir
            Push-Location (Split-Path -Parent $archive)
            try {
                & $scpBin @sshBaseOptions -o BatchMode=yes -- (Split-Path -Leaf $archive) $remoteFile
            } finally {
                Pop-Location
            }
            if ($LASTEXITCODE -ne 0) { throw 'Upload failed' }
            $digest = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant()
            & $sshBin @sshExecOptions -n -- $Server "cd $stageDir && echo '$digest  release.tgz' | sha256sum -c - && tar -tzf release.tgz > members && echo '$listing  members' | sha256sum -c - && tar -xzf release.tgz && sudo -n sh deploy/install.sh"
            if ($LASTEXITCODE -ne 0) { throw "Install failed; uploaded files remain in $stageDir" }
            if ($Verify) {
                & $sshBin @sshExecOptions -n -- $Server "sudo -n chgrp -R qrefresh $stageDir && chmod -R g+rX,o-rwx $stageDir && sudo -n sh $stageDir/deploy/verify.sh"
                if ($LASTEXITCODE -ne 0) { throw "Installed release failed acceptance; files remain in $stageDir" }
            }
            & $sshBin @sshExecOptions -n -- $Server "rm -rf -- $stageDir"
        } finally {
            if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive }
        }
    }
    'login-url' {
        $entryUrl = Request-ConsoleEntryUrl -Port $LocalPort -DestPath $NextPath
        Write-Output $entryUrl
    }
    'console-key' {
        $cmdParts = @("sudo -u qrefresh -H $RemoteCli console-key")
        if ($Rotate) { $cmdParts += '--rotate' }
        & $sshBin @sshExecOptions -n -- $Server ($cmdParts -join ' ')
    }
    'console' {
        $originUri = [uri]("http://127.0.0.1:$LocalPort/")
        $expectedInstanceId = Request-ConsoleInstanceId
        if (-not (Test-LoopbackPortFree -Port $LocalPort)) {
            if (Test-ConsoleHealth $originUri -ExpectedInstanceId $expectedInstanceId) {
                $entryUrl = Request-ConsoleEntryUrl -Port $LocalPort -DestPath $NextPath
                Write-Host "Reusing verified active SSH console tunnel on $originUri"
                if ($NoBrowser) {
                    Write-Host "Single-use console login (300s): $entryUrl"
                } else {
                    Start-Process $entryUrl -ErrorAction Stop | Out-Null
                }
                exit 0
            }
            throw "Local port $LocalPort is occupied by another process or a tunnel to a different server. Choose another -LocalPort."
        }
        $entryUrl = Request-ConsoleEntryUrl -Port $LocalPort -DestPath $NextPath
        Write-Host "Console address: http://127.0.0.1:$LocalPort/ -> remote 127.0.0.1:$RemotePort   (Ctrl+C closes the SSH tunnel)"
        $remoteHold = 'echo quota-refresh-forward-ready && exec cat >/dev/null'
        $firstConnect = $true
        $backoffSec = 2
        while ($true) {
            if (-not $firstConnect -and (Test-ConsoleHealth $originUri -ExpectedInstanceId $expectedInstanceId)) {
                Write-Host "Another healthy SSH console tunnel is active on $originUri; stopping reconnect loop."
                exit 0
            }
            $forwards = @('-L', ('127.0.0.1:{0}:127.0.0.1:{1}' -f $LocalPort, $RemotePort))
            if ($EnableOAuthForward) {
                if (Test-LoopbackPortFree -Port $OAuthPort) {
                    $forwards += @('-L', ('127.0.0.1:{0}:127.0.0.1:{0}' -f $OAuthPort))
                    if ($firstConnect) {
                        Write-Host "OAuth callback tunnel enabled on 127.0.0.1:$OAuthPort (opt-in via -OAuthForward)."
                    }
                } elseif ($firstConnect) {
                    Write-Host "Local OAuth callback port $OAuthPort is in use; paste the callback URL in the web console after sign-in."
                }
            } elseif ($firstConnect) {
                Write-Host "OAuth callback forwarding is off by default (127.0.0.1:$OAuthPort left free for local Codex client; pass -OAuthForward to enable)."
            }
            $tunnelOpts = @($sshForwardOptions)
            if (-not $firstConnect) { $tunnelOpts += @('-o', 'BatchMode=yes') }
            $tunnel = Start-ConsoleTunnel ($tunnelOpts + @('-T') + $forwards + @('--', $Server, $remoteHold)) -SshBin $sshBin
            try {
                if ($firstConnect) {
                    Open-TunnelConsole $tunnel $originUri $entryUrl -ExpectedInstanceId $expectedInstanceId -NoBrowser:$NoBrowser
                    $firstConnect = $false
                } else {
                    Open-TunnelConsole $tunnel $originUri '' -ExpectedInstanceId $expectedInstanceId -Reconnect
                    Write-Host "SSH console tunnel reconnected on $originUri"
                }
                $backoffSec = 2
                while (-not $tunnel.WaitForExit(500)) {}
                if ($Once) { exit $tunnel.ExitCode }
                Write-Host "SSH tunnel disconnected (exit $($tunnel.ExitCode)); reconnecting in ${backoffSec}s..."
            } catch {
                if ($firstConnect -or $Once) { throw }
                Write-Warning "SSH tunnel reconnect attempt failed: $($_.Exception.Message). Retrying in ${backoffSec}s..."
            } finally {
                try { $tunnel.StandardInput.Close() } catch {}
                if (-not $tunnel.HasExited -and -not $tunnel.WaitForExit(1000)) { $tunnel.Kill() }
                $tunnel.Dispose()
            }
            Start-Sleep -Seconds $backoffSec
            $backoffSec = [Math]::Min(15, $backoffSec * 2)
        }
    }
    'add-account' {
        if (-not $Provider) {
            throw 'Specify -Provider <codex|antigravity|claude> for add-account (-Account is optional; omit to auto-generate a short hex key)'
        }
        $cmdParts = @("sudo -u qrefresh -H $RemoteCli add")
        if ($Account) { $cmdParts += (ConvertTo-PosixSingleQuoted $Account) }
        $cmdParts += $Provider
        if ($Label) { $cmdParts += ('--label ' + (ConvertTo-PosixSingleQuoted $Label)) }
        & $sshBin @sshExecOptions -n -- $Server ($cmdParts -join ' ')
    }
    'batch-login' {
        $prov = if ($Provider) { $Provider } else { 'codex' }
        $jsonRaw = & $sshBin @sshExecOptions -n -- $Server "sudo -u qrefresh -H $RemoteCli batch-login $prov --count $Count"
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Write-Output $jsonRaw
        if ($prov -eq 'codex' -and $EnableOAuthForward) {
            $items = $jsonRaw | ConvertFrom-Json
            $cbPort = if ($items -and $items[0].callback_port) { [int]$items[0].callback_port } else { $OAuthPort }
            if (Test-LoopbackPortFree -Port $cbPort) {
                Write-Host "Forwarding local OAuth callback 127.0.0.1:$cbPort -> remote 127.0.0.1:$cbPort (Ctrl+C when done)..."
                & $sshBin @sshForwardOptions -N -L ("127.0.0.1:{0}:127.0.0.1:{0}" -f $cbPort) -- $Server
            }
        }
    }
    'probe-policy' {
        if (-not $Provider) {
            throw 'Specify -Provider <codex|antigravity|claude> for probe-policy'
        }
        $cmdParts = @("sudo -u qrefresh -H $RemoteCli probe-policy $Provider")
        if ($Enabled) { $cmdParts += "--enabled $Enabled" }
        if ($ProbeSeconds -gt 0) { $cmdParts += "--every $ProbeSeconds" }
        if ($MinProbeSeconds -gt 0) { $cmdParts += "--min-every $MinProbeSeconds" }
        if ($AccelRatios) { $cmdParts += "--ratios $(ConvertTo-PosixSingleQuoted $AccelRatios)" }
        & $sshBin @sshExecOptions -n -- $Server ($cmdParts -join ' ')
    }
    'codex-login' {
        $targetArg = ConvertTo-PosixSingleQuoted $(if ($Account) { $Account } else { 'codex' })
        if ($DeviceAuth) {
            & $sshBin @sshTtyOptions -t -- $Server "sudo -u qrefresh -H $RemoteCli login $targetArg"
        } else {
            # Native `codex login` CLI uses port 1455 only for the duration of this interactive login.
            $nativePort = 1455
            if (Test-LoopbackPortFree -Port $nativePort) {
                & $sshBin @sshForwardOptions -t -L ("127.0.0.1:{0}:127.0.0.1:{0}" -f $nativePort) -- $Server "sudo -u qrefresh -H $RemoteCli login --browser $targetArg"
            } else {
                $hintCmd = '& "' + $clientPaths.InstalledScript + '" console'
                throw "Local port 1455 (used by official Codex CLI) is busy. Use '$hintCmd' and paste the callback URL in the web UI, or pass -DeviceAuth."
            }
        }
    }
    'antigravity-login' {
        $targetArg = ConvertTo-PosixSingleQuoted $(if ($Account) { $Account } else { 'antigravity' })
        & $sshBin @sshTtyOptions -t -- $Server "sudo --preserve-env=SSH_CONNECTION,SSH_TTY -u qrefresh -H $RemoteCli login $targetArg"
    }
    'claude-login' {
        $targetArg = ConvertTo-PosixSingleQuoted $(if ($Account) { $Account } else { 'claude' })
        & $sshBin @sshTtyOptions -t -- $Server "sudo -u qrefresh -H $RemoteCli login $targetArg"
    }
    'import-auth' {
        if (-not $Account) { throw 'Specify -Account <id, prefix, email, or provider> for import-auth' }
        $targetArg = ConvertTo-PosixSingleQuoted $Account
        $rawInput = if ($CredentialFile) {
            Get-Content -Raw -Encoding utf8 -LiteralPath $CredentialFile
        } else {
            [Console]::In.ReadToEnd()
        }
        $hintProv = $Provider
        if (-not $hintProv -and $Account) {
            $hintProv = Get-ProviderFromAccountId $Account
        }
        $payload = ConvertTo-MinimalOAuthPayload -RawText $rawInput -FilterQuery $Select -Provider $hintProv
        $payload | & $sshBin @sshExecOptions -T -- $Server "sudo -u qrefresh -H $RemoteCli import-auth $targetArg"
    }
    'sync-local' {
        $kind = $Provider
        if (-not $kind) {
            if (-not $Account) { $kind = 'codex' }
            else { $kind = Get-ProviderFromAccountId $Account }
            if (-not $kind) { throw 'Specify -Provider codex, antigravity or claude when syncing by email or custom label' }
        }
        $targetArg = ConvertTo-PosixSingleQuoted $(if ($Account) { $Account } else { $kind })
        if ($kind -eq 'claude') {
            Write-Host 'Note: The server refreshes the copied Claude refresh_token, which rotates it; your local Claude Code session may need /login afterwards. Prefer web console OAuth for an independent server session.'
        }
        if ($kind -eq 'codex') {
            Write-Host 'Note: Copying a local Codex refresh_token shares token rotation with your desktop session. Prefer web console browser OAuth for an independent server session.'
        }
        $rawLocal = Read-LocalProviderCredential -Kind $kind
        $payload = ConvertTo-MinimalOAuthPayload -RawText $rawLocal -FilterQuery $Select -Provider $kind
        $payload | & $sshBin @sshExecOptions -T -- $Server "sudo -u qrefresh -H $RemoteCli import-auth $targetArg"
    }
    'wake-test' {
        $targetArg = ConvertTo-PosixSingleQuoted $(if ($Account) { $Account } else { 'antigravity' })
        if ($Group) {
            $escapedGroup = ConvertTo-PosixSingleQuoted $Group
            & $sshBin @sshExecOptions -n -- $Server "sudo -u qrefresh -H $RemoteCli wake-now $targetArg --group $escapedGroup"
        } else {
            & $sshBin @sshExecOptions -n -- $Server "sudo -u qrefresh -H $RemoteCli wake-now $targetArg"
        }
    }
    'redeem-card' {
        $targetArg = ConvertTo-PosixSingleQuoted $(if ($Account) { $Account } else { 'codex' })
        if ($CardId) {
            $escapedCard = ConvertTo-PosixSingleQuoted $CardId
            & $sshBin @sshExecOptions -n -- $Server "sudo -u qrefresh -H $RemoteCli redeem-now $targetArg --card $escapedCard"
        } else {
            & $sshBin @sshExecOptions -n -- $Server "sudo -u qrefresh -H $RemoteCli redeem-now $targetArg"
        }
    }
    'trash' {
        if (-not $Account) { throw 'Specify -Account <id, prefix, email, or label> for trash' }
        $targetArg = ConvertTo-PosixSingleQuoted $Account
        $cmdParts = @("sudo -u qrefresh -H $RemoteCli trash $targetArg")
        if ($Reason) { $cmdParts += ('--reason ' + (ConvertTo-PosixSingleQuoted $Reason)) }
        & $sshBin @sshExecOptions -n -- $Server ($cmdParts -join ' ')
    }
    'clear-client-hint' {
        & $sshBin @sshExecOptions -n -- $Server "sudo -n -u qrefresh -H $RemoteCli clear-client-hint"
    }
    'backup' {
        $cmdParts = @("sudo -n -u qrefresh -H $RemoteCli backup --out " + (ConvertTo-PosixSingleQuoted $BackupOut))
        if ($Encrypt) { $cmdParts += '--encrypt' }
        if ($PassphraseFile) { $cmdParts += ('--passphrase-file ' + (ConvertTo-PosixSingleQuoted $PassphraseFile)) }
        & $sshBin @sshExecOptions -n -- $Server ($cmdParts -join ' ')
    }
    'restore' {
        if ($BackupIn) {
            $cmdParts = @("sudo -n -u qrefresh -H $RemoteCli restore --in " + (ConvertTo-PosixSingleQuoted $BackupIn))
            $cmdParts += $(if ($DryRun) { '--dry-run' } else { '--force' })
            if ($PassphraseFile) { $cmdParts += ('--passphrase-file ' + (ConvertTo-PosixSingleQuoted $PassphraseFile)) }
            & $sshBin @sshExecOptions -n -- $Server ($cmdParts -join ' ')
            exit $LASTEXITCODE
        }
        if (-not $Account) { throw 'Specify -Account <id, prefix, email, or label> for restore' }
        $targetArg = ConvertTo-PosixSingleQuoted $Account
        $cmdParts = @("sudo -u qrefresh -H $RemoteCli restore $targetArg")
        if ($EnableOnRestore) { $cmdParts += '--enable' }
        & $sshBin @sshExecOptions -n -- $Server ($cmdParts -join ' ')
    }
    'empty-trash' {
        & $sshBin @sshExecOptions -n -- $Server "sudo -u qrefresh -H $RemoteCli empty-trash"
    }
    'models' {
        $targetArg = ConvertTo-PosixSingleQuoted $(if ($Account) { $Account } else { 'antigravity' })
        & $sshBin @sshExecOptions -n -- $Server "sudo -u qrefresh -H $RemoteCli models $targetArg"
    }
    'doctor' {
        $cmdParts = @("sudo -u qrefresh -H $RemoteCli doctor")
        if ($Json) { $cmdParts += '--json' }
        if ($Notify) { $cmdParts += '--notify' }
        if ($CheckNetwork) { $cmdParts += '--check-network' }
        & $sshBin @sshExecOptions -n -- $Server ($cmdParts -join ' ')
    }
    'status' {
        & $sshBin @sshExecOptions -n -- $Server "sudo -u qrefresh -H $RemoteCli status"
    }
    'access' {
        $cmdParts = @("sudo -u qrefresh -H $RemoteCli access")
        if ($FirewallHint) { $cmdParts += '--firewall-hint' }
        & $sshBin @sshExecOptions -n -- $Server ($cmdParts -join ' ')
    }
}
exit $LASTEXITCODE
