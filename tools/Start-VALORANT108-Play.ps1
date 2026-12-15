# VALARCHIVE v6.0 - integrated offline launcher with delayed pin bypass (v3)
# The pin bypass patcher LAUNCHES the game, waits for packman to finish its
# .rdata integrity checks, THEN patches .rdata before FSslModule reads
# PinnedPublicKeys.  The patcher stays alive so this launcher can find
# the game process afterwards.
#
#   stage.auth.accounts.riotgames.com -> 127.0.0.1:443  (stage auth bridge)
#   shared.valarchive.a.pvp.net        -> 127.0.0.2:443  (config endpoint, in backend v4.8)
#   Riot Client remoting               -> 127.0.0.1:8888 (backend)
#   game services (SERVICEURL_*)       -> 127.0.0.1:8890 (backend)
#
# All four are trusted through SSL_CERT_FILE = combined-trust.pem
# (v07 backend CA + stage CA). UE4's own CA trust comes from
# Engine\Content\Certificates\cacert.pem placed alongside the game.
#
# Requires backend v4.8+ already running.
# Run from an **Administrator** PowerShell (needed to edit hosts + open game process).
param(
    [string]$GameRoot = 'D:\ValorantPrivate\VALORANT-1.08 Clean',
    [switch]$KeepHosts,   # leave the hosts entries in place after exit (default: remove the ones we added)
    [switch]$SkipPinBypass # skip the pin bypass (for testing - game will fail config fetch)
)
$ErrorActionPreference = 'Stop'
$root      = $PSScriptRoot
$shipping  = Join-Path $GameRoot 'ShooterGame\Binaries\Win64\VALORANT-Win64-Shipping.exe'
$bridge    = Join-Path $root 'VALARCHIVE-StageAuthBridge.py'
$pinBypass = Join-Path $root 'pin-bypass.py'
$logDir    = Join-Path $root 'logs'
$gameLog   = Join-Path $logDir 'VALORANT108-play.log'
$pinLog    = Join-Path $logDir 'pin-bypass.log'
$hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$trustBundle = Join-Path $root 'local-cert\stage-auth-bridge\combined-trust.pem'
$backendRoot = Join-Path $root 'local-cert\v07\valarchive-root.crt'
$ue4CACert   = Join-Path $GameRoot 'Engine\Content\Certificates\cacert.pem'

# host -> loopback alias entries this launcher manages (tagged for clean removal)
$TAG = '# VALARCHIVE'
$wanted = @(
    @{ ip = '127.0.0.1'; name = 'stage.auth.accounts.riotgames.com' },
    @{ ip = '127.0.0.2'; name = 'shared.valarchive.a.pvp.net' }
)

function Test-Endpoint([string]$ip, [int]$port, [int]$ms = 1500) {
    $c = New-Object System.Net.Sockets.TcpClient
    try { $a = $c.BeginConnect($ip, $port, $null, $null); return ($a.AsyncWaitHandle.WaitOne($ms) -and $c.Connected) }
    catch { return $false } finally { $c.Dispose() }
}
function Get-ArchivedClient {
    @(Get-CimInstance Win32_Process -Filter "Name = 'VALORANT-Win64-Shipping.exe'" -ErrorAction SilentlyContinue |
      Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -ieq $shipping) })
}

# ---- admin check (hosts file write + process access) ----
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
          ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this from an Administrator PowerShell (it needs to edit the hosts file and patch the game process).' }

Write-Host 'VALARCHIVE v6.0 launcher (delayed pin bypass v3). Pre-flight checks...' -ForegroundColor Cyan

# ---- [1] client exe ----
if (-not (Test-Path -LiteralPath $shipping)) { throw "Archived client not found: $shipping" }

# ---- [2] backend ports (8888 remoting, 8890 services, 127.0.0.2:443 config) ----
Write-Host '  [1] backend remoting on 8888?'
if (-not (Test-Endpoint '127.0.0.1' 8888)) { throw 'Backend not on 8888. Start it first: .\Start-Backend.ps1' }
Write-Host '  [2] backend game services on 8890?'
if (-not (Test-Endpoint '127.0.0.1' 8890)) { throw 'Backend not on 8890. Start backend v4.8 first.' }
Write-Host '  [3] config endpoint on 127.0.0.2:443?'
if (-not (Test-Endpoint '127.0.0.2' 443)) {
    throw 'Config endpoint (127.0.0.2:443) is not listening. You are on an older backend, or it could not bind 443. Restart backend v4.8 and check its console for a "Config-endpoint listener NOT started" warning.'
}

# ---- [4] trust bundle present and current ----
Write-Host '  [4] combined-trust.pem contains the current backend CA?'
if (-not (Test-Path -LiteralPath $trustBundle)) { throw "Missing $trustBundle. Run VALARCHIVE-StageAuthBridge.py once to create it." }
if (-not (Test-Path -LiteralPath $backendRoot)) { throw "Missing backend CA $backendRoot. Start the backend once to generate it." }
$caOneLine = [regex]::Replace(([IO.File]::ReadAllText($backendRoot)).Trim(), '\s+', '')
$bundleOneLine = [regex]::Replace([IO.File]::ReadAllText($trustBundle), '\s+', '')
if (-not $bundleOneLine.Contains($caOneLine)) {
    throw 'combined-trust.pem does not contain the CURRENT backend CA. If you just regenerated local-cert\v07, re-run VALARCHIVE-StageAuthBridge.py once to rebuild the bundle, then retry.'
}

# Confirm the backend leaf actually carries the config host SAN (v4.8+). Without
# it the game's TLS to shared.valarchive.a.pvp.net fails hostname verification.
$leafText = certutil -dump (Join-Path $root 'local-cert\v07\valarchive-server.crt') 2>$null | Out-String
if ($leafText -and ($leafText -notmatch 'shared\.valarchive\.a\.pvp\.net')) {
    Write-Warning 'The backend server cert does NOT list shared.valarchive.a.pvp.net as a SAN.'
    Write-Warning 'You are still on a pre-v4.8 certificate. Stop everything, rename local-cert\v07 to local-cert\v07-old,'
    Write-Warning 'restart the backend (regenerates the cert with the new name), then re-run the stage bridge, then this launcher.'
    throw 'Pre-v4.8 certificate; aborting before launch.'
}

# ---- [5] UE4 CA cert (Engine\Content\Certificates\cacert.pem) ----
Write-Host '  [5] UE4 cacert.pem in Engine\Content\Certificates?'
if (-not (Test-Path -LiteralPath $ue4CACert)) {
    Write-Warning "UE4 cacert.pem not found at $ue4CACert"
    Write-Warning 'The game needs this for CA trust through its FSslModule.'
    Write-Warning 'Attempting to create it from the backend root CA...'
    $certsDir = Split-Path $ue4CACert -Parent
    New-Item -ItemType Directory -Path $certsDir -Force | Out-Null
    Copy-Item -LiteralPath $backendRoot -Destination $ue4CACert -Force
    Write-Host '      created from backend root CA.' -ForegroundColor Green
} else {
    # Verify it contains the current backend CA
    $ue4CAContent = [regex]::Replace([IO.File]::ReadAllText($ue4CACert), '\s+', '')
    if (-not $ue4CAContent.Contains($caOneLine)) {
        Write-Warning 'UE4 cacert.pem does not contain the CURRENT backend CA. Updating...'
        Copy-Item -LiteralPath $backendRoot -Destination $ue4CACert -Force
        Write-Host '      updated.' -ForegroundColor Green
    } else {
        Write-Host '      present and current.'
    }
}

# ---- [6] pin bypass script ----
if (-not $SkipPinBypass) {
    Write-Host '  [6] pin-bypass.py v3 present?'
    if (-not (Test-Path -LiteralPath $pinBypass)) {
        throw "Missing $pinBypass. This script launches the game, waits for packman, then patches .rdata."
    }
    Write-Host '      present.'
} else {
    Write-Host '  [6] pin bypass SKIPPED (-SkipPinBypass)' -ForegroundColor Yellow
}

New-Item -ItemType Directory -Path $logDir -Force | Out-Null

# ---- [7] hosts entries ----
Write-Host '  [7] hosts entries for the local names?'
$hostsRaw   = Get-Content -LiteralPath $hostsFile -Raw
$addedHosts = @()
foreach ($e in $wanted) {
    $rx = ('^\s*{0}\s+{1}\s*$' -f [regex]::Escape($e.ip), [regex]::Escape($e.name))
    $already = ($hostsRaw -split "`r?`n") | Where-Object { $_ -match $rx }
    if (-not $already) { $addedHosts += $e }
}
if ($addedHosts.Count -gt 0) {
    $backupDir = Join-Path $root 'VALARCHIVE-Hosts-Backups'
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    Copy-Item -LiteralPath $hostsFile -Destination (Join-Path $backupDir ('hosts-backup-{0}.txt' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))) -Force
    $lines = @()
    foreach ($e in $addedHosts) { $lines += ("{0} {1} {2}" -f $e.ip, $e.name, $TAG) }
    Add-Content -LiteralPath $hostsFile -Value ("`r`n" + ($lines -join "`r`n"))
    Write-Host ("      added: " + (($addedHosts | ForEach-Object { $_.name }) -join ', ')) -ForegroundColor Green
} else {
    Write-Host '      all present.'
}
try { ipconfig /flushdns | Out-Null } catch {}

# ---- [8] stage auth bridge on 127.0.0.1:443 (start if nothing is there) ----
$startedBridge = $false
Write-Host '  [8] stage auth bridge on 127.0.0.1:443?'
if (-not (Test-Endpoint '127.0.0.1' 443)) {
    Write-Host '      not running - starting it...'
    if (-not (Test-Path -LiteralPath $bridge)) { throw "Missing $bridge" }
    Start-Process py -ArgumentList @('-3.13', ('"' + $bridge + '"')) -WorkingDirectory $root `
        -RedirectStandardOutput (Join-Path $logDir 'play-bridge.stdout.log') `
        -RedirectStandardError  (Join-Path $logDir 'play-bridge.stderr.log') -WindowStyle Hidden | Out-Null
    for ($i = 0; $i -lt 40 -and -not (Test-Endpoint '127.0.0.1' 443); $i++) { Start-Sleep -Milliseconds 250 }
    if (-not (Test-Endpoint '127.0.0.1' 443)) {
        throw ('Stage bridge did not start: ' + ((Get-Content (Join-Path $logDir 'play-bridge.stderr.log') -Tail 8 -ErrorAction SilentlyContinue) -join ' | '))
    }
    $startedBridge = $true
    Write-Host '      bridge started.'
} else { Write-Host '      already running.' }

$env:SSL_CERT_FILE = $trustBundle
Write-Host "Checks passed. SSL_CERT_FILE = $trustBundle" -ForegroundColor DarkGray

# ---- launch ----
if ((Get-ArchivedClient).Count -gt 0) { throw 'The archived client is already running. Close it first.' }
if (Test-Path -LiteralPath $gameLog) { Remove-Item -LiteralPath $gameLog -Force }
if (Test-Path -LiteralPath $pinLog) { Remove-Item -LiteralPath $pinLog -Force }

$gameArgs = @(
    'ShooterGame', '-windowed', '-log', '-FORCELOGFLUSH', ('-ABSLOG="' + $gameLog + '"'),
    '-remoting-auth-token=localtest', '-remoting-app-port=8888',
    '-subject=c141e7db-19e3-5791-af0c-bf6694928101',
    '-patchline=live', '-ares-deployment=na',
    ('-config-endpoint=https://' + 'shared.valarchive.a.pvp.net')
)

Write-Host ''
if ($SkipPinBypass) {
    # ---- direct launch (no pin bypass) ----
    Write-Host 'Launching archived VALORANT 1.08 (NO pin bypass)...' -ForegroundColor Yellow
    $proc = Start-Process -FilePath $shipping -ArgumentList $gameArgs -WorkingDirectory $GameRoot -PassThru
} else {
    # ---- delayed pin bypass v3: patcher launches game, waits for packman, patches ----
    Write-Host 'Launching via pin bypass v3 (launch -> wait for packman -> patch .rdata)...' -ForegroundColor Green
    Write-Host ("  -config-endpoint=https://shared.valarchive.a.pvp.net  ->  127.0.0.2:443") -ForegroundColor DarkGray
    Write-Host ("  client log: " + $gameLog) -ForegroundColor DarkGray
    Write-Host ("  patcher log: " + $pinLog) -ForegroundColor DarkGray

    # Build the patcher command.  --launch tells it to create the game process.
    # --patch-delay 2 waits 2s before starting to poll for the write window.
    # --keep-alive 10 keeps patcher alive 10s so we can find the game PID.
    # Everything after "--" is forwarded as game arguments.
    $patcherArgs = @(
        '-3.13', ('"' + $pinBypass + '"'),
        '--launch', ('"' + $shipping + '"'),
        '--working-dir', ('"' + $GameRoot + '"'),
        '--patch-delay', '2',
        '--keep-alive', '10',
        '--env', ('"SSL_CERT_FILE=' + $trustBundle + '"'),
        '--'
    ) + $gameArgs

    $pinProc = Start-Process py -ArgumentList $patcherArgs -WorkingDirectory $root -PassThru -Wait `
        -RedirectStandardOutput $pinLog `
        -RedirectStandardError  (Join-Path $logDir 'pin-bypass.stderr.log')

    # Show patcher output
    $pinOutput = Get-Content -LiteralPath $pinLog -ErrorAction SilentlyContinue

    if ($pinProc.ExitCode -eq 0) {
        Write-Host ''
        Write-Host '  >> Pin bypass v3 applied successfully!' -ForegroundColor Green
        $patchLines = $pinOutput | Where-Object { $_ -match 'PATCHED|SUCCESS|Pin bypass active|patches applied|still alive' } | Select-Object -Last 6
        foreach ($l in $patchLines) { Write-Host ("     $l") -ForegroundColor DarkGreen }
    } else {
        Write-Warning 'Pin bypass patcher FAILED!'
        $errLines = $pinOutput | Select-Object -Last 10
        foreach ($l in $errLines) { Write-Warning "  $l" }
        $stderrLines = Get-Content -LiteralPath (Join-Path $logDir 'pin-bypass.stderr.log') -Tail 5 -ErrorAction SilentlyContinue
        foreach ($l in $stderrLines) { Write-Warning "  stderr: $l" }
        Write-Host ''
        Write-Warning 'The game will likely fail at config fetch without the pin bypass.'
        Write-Warning 'If the game crashed during packman init, try increasing --patch-delay.'
    }

    # The patcher already launched the game and kept it alive for --keep-alive seconds.
    # Find the game process now - it should still be running.
    $gamePIDs = Get-ArchivedClient
    if ($gamePIDs.Count -eq 0) {
        # The patcher may have failed to launch the game at all
        if ($pinProc.ExitCode -ne 0) {
            throw 'Pin bypass failed and no game process was created. See pin-bypass.log.'
        }
        # Give WMI a moment to catch up
        Start-Sleep -Seconds 2
        $gamePIDs = Get-ArchivedClient
        if ($gamePIDs.Count -eq 0) {
            # Check pin-bypass.log for the PID and try Get-Process directly
            $pidMatch = $pinOutput | Where-Object { $_ -match 'PID (\d+)' } | Select-Object -Last 1
            if ($pidMatch -match 'PID (\d+)') {
                $directPID = [int]$Matches[1]
                $directProc = Get-Process -Id $directPID -ErrorAction SilentlyContinue
                if ($directProc -and -not $directProc.HasExited) {
                    Write-Host "  Found game via PID from patcher log: $directPID" -ForegroundColor DarkGray
                    $proc = $directProc
                } else {
                    throw "Game process (PID $directPID from patcher) has already exited. The game likely crashed after patching. Check pin-bypass.log - if it says 'died immediately after patching', try increasing --patch-delay."
                }
            } else {
                throw 'Game process not found after patcher ran. Check pin-bypass.log.'
            }
        }
    }
    if (-not $proc) {
        $proc = Get-Process -Id $gamePIDs[0].ProcessId -ErrorAction Stop
    }
}

Write-Host ''
Write-Host 'Game is running. Watch the backend console for /v1/config/na and /session/v1/sessions.' -ForegroundColor Cyan
if (-not $SkipPinBypass) {
    Write-Host 'Pin bypass v3: packman integrity check completed, then .rdata patched.' -ForegroundColor Green
}
Write-Host 'Close the game window (or press Ctrl+C here) to stop watching.' -ForegroundColor Cyan

# ---- watch config + session progress in the game log ----
$sawConfig = $false; $sawSession = $false
try {
    while (-not $proc.HasExited) {
        Start-Sleep -Seconds 2
        if (Test-Path -LiteralPath $gameLog) {
            $t = Get-Content -LiteralPath $gameLog -Raw -ErrorAction SilentlyContinue
            if (-not $sawConfig  -and $t -match 'Config_FetchConfig.*Response Code: \[200\]') {
                $sawConfig = $true;  Write-Host '  >> config fetched (200).' -ForegroundColor Green }
            if (-not $sawSession -and $t -match 'loopState.*MENUS|/session/v1/sessions') {
                $sawSession = $true; Write-Host '  >> session service reached - MENU GOAL!' -ForegroundColor Green }
        }
    }
} finally {
    if (-not $KeepHosts -and $addedHosts.Count -gt 0) {
        try {
            $current = [System.IO.File]::ReadAllLines($hostsFile)
            $keep = foreach ($line in $current) {
                $drop = $false
                foreach ($e in $addedHosts) {
                    if ($line -match ('^\s*{0}\s+{1}\b' -f [regex]::Escape($e.ip), [regex]::Escape($e.name))) { $drop = $true }
                }
                if (-not $drop) { $line }
            }
            [System.IO.File]::WriteAllLines($hostsFile, [string[]]$keep)
            Write-Host 'Removed the hosts entries this launcher added (use -KeepHosts to leave them).' -ForegroundColor DarkGray
        } catch {
            Write-Warning ("Could not auto-remove hosts entries ({0}). They are tagged '{1}' - remove by hand if you like." -f $_.Exception.Message, $TAG)
        }
    }
    Write-Host 'Done. Backend and stage bridge are left running.' -ForegroundColor DarkGray
}
