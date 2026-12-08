<#
.SYNOPSIS
    Updates an existing SecVault installation in place.

.DESCRIPTION
    Exact step order per CLAUDE.md "Update Script  -  Exact Order"  -  do not
    reorder without testing:
      1. sc.exe stop SecVault-App
      2. sc.exe stop SecVault-Engine
      2b. sc.exe stop SecVault-Collector
      3. git pull origin main
      4. npm ci
      5. node lib\migrate.js       (schema migration BEFORE services restart)
      5b. lib\schema-grants.sql    (readonly diagnostic grants -- best-effort)
      5c. sc.exe start SecVault-Collector  (BEFORE the build -- it takes no part
          in a Next.js build, and every second it is down is syslog discarded
          by the OS, not queued. See the block above step 6.)
      6. npm run build
      7. sc.exe start SecVault-Engine
      8. sc.exe start SecVault-App

    Written for PowerShell 5.1  -  see CLAUDE.md "PowerShell (PS5 compatibility)".
    Service state changes (start/stop) are sc.exe only  -  never Start-Service/
    Stop-Service (they can hang a WinRM session). Read-only Get-Service polling
    (`.Status` checks only, e.g. Wait-ServiceStatus below) is fine and used
    deliberately  -  it doesn't change service state and doesn't carry that hang risk.
    Never pipes directly out of try/catch  -  always `$out = cmd; $out | Write-Host`.

    On any step failure: the error is logged, but this script still attempts
    a best-effort recovery by starting both services at the end, rather than
    leaving the app down (per spec).
#>

[CmdletBinding()]
param()

# Set explicitly rather than left inherited from the caller's session. This
# script is invoked directly by an admin ("& Update-SecVault.ps1" per
# CLAUDE.md), so the ambient $ErrorActionPreference is whatever that
# session/profile happens to have -- if it were ever 'Stop' (a common
# hardening default in some admin profiles), every native call below that
# uses `2>&1` (git pull, npm ci, node lib\migrate.js, npm run build) would
# have its normal stderr output (progress text, warnings -- not necessarily
# real failures) converted into a script-halting NativeCommandError before
# the explicit $LASTEXITCODE check below it ever runs -- see CLAUDE.md
# "PowerShell (PS5 compatibility)" / Install-SecVault.ps1's Invoke-Native.
# Setting 'Stop' here (matching Install-SecVault.ps1) makes the script's
# behavior deterministic regardless of caller context, and Invoke-Native
# below still lets each native call's own stderr be inspected without that
# escalation -- $LASTEXITCODE is unaffected either way and remains the
# actual failure signal.
$ErrorActionPreference = 'Stop'

$InstallRoot = 'C:\Apps\SecVault'
$LogDir = 'C:\Apps\SecVault\logs'
$LogFile = Join-Path $LogDir 'update.log'

# ⛔ Bug fixed 2026-07-19, found in a follow-up bug sweep: this ran before
# Write-Log exists (it's defined below) with $ErrorActionPreference already
# 'Stop' -- a failure here (e.g. C:\Apps\SecVault not yet created, a
# permissions issue under the SYSTEM-scheduled-task path) was an uncaught
# terminating error with no Write-Log line and no guaranteed console/stderr
# visibility when launched non-interactively via schtasks. Wrapped so the
# failure is at least reported via Write-Warning (visible in Get-ScheduledTaskInfo/
# Event Viewer's PowerShell log even with no transcript yet) before exiting,
# instead of silently vanishing.
try {
    New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
} catch {
    Write-Warning "Could not create log directory $LogDir -- $($_.Exception.Message)"
    exit 1
}

# The in-app updater (Settings -> Updates, POST /api/system/update) is
# fire-and-forget: it schedules this script as a SYSTEM scheduled task and
# immediately returns { started: true } to the browser, with no live output
# stream. Without a transcript, a run triggered that way leaves NO durable
# record of what happened beyond the plain-text $LogFile below (which only
# captures what Write-Log is explicitly given, not raw native-command output
# that some steps below write straight to Write-Host). Start it as early as
# possible so even an early failure is captured. This is a SEPARATE file from
# $LogFile ('update.log') -- keep both. Mirrors the 2026-07-14 hardening pass
# already applied to the sibling NocVault apps' equivalent scripts (e.g.
# netvault's Update-NetVault.ps1). Best-effort: a transcript that fails to
# start must never block the actual update, and Write-Log isn't defined yet
# at this point in the script, so a start failure is reported via Write-Warning.
$transcriptPath = Join-Path $LogDir "update-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
try { Start-Transcript -Path $transcriptPath -Append | Out-Null } catch { Write-Warning "Could not start transcript: $($_.Exception.Message)" }

$script:hadFailure = $false

function Write-Log {
    param([string]$Message)
    $ts = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
    $line = "[$ts] $Message"
    $line | Write-Host
    Add-Content -Path $LogFile -Value $line
}

# See the $ErrorActionPreference comment above -- routes native calls that
# use `2>&1` through a temporary 'Continue' window so their own stderr can
# never escalate into a script-halting NativeCommandError. $LASTEXITCODE is
# still set normally by the underlying call for real failure detection at
# each call site. Copied from Install-SecVault.ps1 (proven against a real
# server this session).
function Invoke-Native {
    param([Parameter(Mandatory = $true)][scriptblock]$Command)
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    # ⛔ $LASTEXITCODE IS STALE, NOT EMPTY, WHEN A COMMAND NEVER RAN -- AND THIS
    # COPY WAS MISSING THE SEED THAT Install-SecVault.ps1'S COPY HAS HAD ALL
    # ALONG (added here 2026-12-08). If the executable inside $Command cannot be
    # resolved -- schtasks or npm absent from a PATH this process never
    # refreshed, the exact shape CLAUDE.md records for `& git` -- PowerShell
    # raises CommandNotFoundException, 'Continue' above downgrades it to a
    # printed error, and $LASTEXITCODE keeps the PREVIOUS command's value. That
    # is almost always 0, so every `-eq 0` check below reports a step that never
    # happened as a success. ⛔ Found by review on the new SecVaultUpdate
    # registration step, where it would have logged
    # "[OK] SecVaultUpdate registered as an on-demand task" with nothing
    # registered and no [WARN] -- the one signal that a server has no deploy
    # entry point, reading green. It applies to EVERY call site in this file,
    # not just that one. Seeding 9009 (cmd.exe's own "command not found") makes
    # the un-run case fail those checks instead of passing them.
    $global:LASTEXITCODE = 9009
    try {
        & $Command
    } finally {
        $ErrorActionPreference = $prevEAP
    }
}

# `sc.exe start`/`sc.exe stop` return as soon as the SCM accepts the
# request, not once the service has actually reached that state. Used below
# after stopping SecVault-App/SecVault-Engine so npm ci / npm run build
# don't race a still-shutting-down node.exe process that may still hold
# open handles on files under node_modules\ or .next\ (Windows locks these
# for the process's lifetime -- e.g. loaded native addon .node files --
# causing intermittent EBUSY/EPERM errors if npm touches them mid-shutdown).
# Read-only Get-Service polling, not Start-Service/Stop-Service -- see
# CLAUDE.md "Never use PowerShell service cmdlets". Copied from
# Install-SecVault.ps1 (proven against a real server this session).
function Wait-ServiceStatus {
    param(
        [Parameter(Mandatory = $true)][string]$ServiceName,
        [Parameter(Mandatory = $true)][string]$Status,
        [int]$TimeoutSeconds = 30
    )
    $waited = 0
    while ($waited -lt $TimeoutSeconds) {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq $Status) { return $true }
        Start-Sleep -Seconds 1
        $waited++
    }
    return $false
}

function Invoke-Step {
    param(
        [string]$Name,
        [scriptblock]$Action
    )
    Write-Log "Step starting: $Name"
    try {
        & $Action
        Write-Log "Step succeeded: $Name"
        return $true
    } catch {
        $script:hadFailure = $true
        Write-Log "Step FAILED: $Name -- $($_.Exception.Message)"
        return $false
    }
}

Write-Log '=================================================='
Write-Log 'SecVault update starting.'
Write-Log '=================================================='

$repoRoot = Split-Path -Parent $PSScriptRoot

# Shared TLS helpers, used by both installer scripts (one copy, two callers).
$tlsHelpers = Join-Path $PSScriptRoot 'SecVault-Tls.ps1'
if (Test-Path -LiteralPath $tlsHelpers) { . $tlsHelpers }

# ⛔ NSSM lives at ONE exact path and is never on PATH — CLAUDE.md says so, and
# this script had never needed it before the TLS step did. Referencing an
# undefined $NssmExe produced "The expression after '&' in a pipeline element
# produced an object that was not valid", which reads like a PowerShell parsing
# problem rather than "that variable does not exist", and cost a deploy cycle to
# recognise. Defined here, next to the thing that uses it.
$NssmExe = Join-Path $repoRoot 'nssm\nssm-2.24\win64\nssm.exe'

# The in-app updater (POST /api/system/update) now sometimes launches this
# script via a Windows Scheduled Task running as SYSTEM, and SYSTEM has never
# run git in this repo's working copy before (only whichever interactive
# account originally cloned it has). Git >= 2.35.2 (CVE-2022-24765) refuses to
# operate in a repo it doesn't consider "owned" by the current account:
# "fatal: detected dubious ownership in repository at '...'". Register this
# repo as safe for whichever account is running right now (idempotent -- safe
# to add the same path twice) so step 3's git pull can't hit this. Best-effort:
# a failure here must never abort the update -- mirrors the 2026-07-14
# hardening pass already applied to the sibling NocVault apps' equivalent
# scripts (e.g. netvault's Update-NetVault.ps1).
try {
    $null = Invoke-Native { & git config --global --add safe.directory $repoRoot 2>&1 }
} catch {
    Write-Log "  [WARN] Could not register safe.directory for $repoRoot -- $($_.Exception.Message)"
}

# ⛔ Account-mismatch bug fixed 2026-07-17 -- same family as the
# safe.directory fix above, and the SAME bug already found and fixed in
# lib\updateCheck.js (the in-app updater's read-only status check), just
# never ported here to the script that actually performs the update.
#
# secvault is a private repo -- git pull (step 3 below) needs an SSH deploy
# key. This USED to point at $env:USERPROFILE\.ssh\secvault_deploy -- the
# profile of whichever admin ran Install-SecVault.ps1 interactively. That
# works fine when THIS script is also run interactively by that same admin
# ("& Update-SecVault.ps1" per CLAUDE.md's "Deploy After Commit"), which is
# almost certainly why manual updates have been working throughout this
# session's debugging. But the in-app updater (Settings -> Updates ->
# "Update Now", POST /api/system/update) schedules this script as a Windows
# Scheduled Task running as SYSTEM -- and $env:USERPROFILE for SYSTEM
# resolves to a completely different, unrelated profile path with no copy of
# the key at all. That path was never actually exercised/confirmed working
# in this session (all confirmed successful deploys were manual, interactive
# runs) -- it would fail this exact check and exit 1 here, before touching
# any service (safe, but silently never actually updates).
#
# ⛔ Correction (2026-07-17, same day): the fix above assumed
# installer\dependencies\secvault_deploy persists on disk after install --
# CLAUDE.md's own installer documentation describes it as the source file
# Install-SecVault.ps1 copies FROM, gitignored so a `git pull`/`reset --hard`
# can't delete it, and this repo's own earlier research (this session) never
# found anything that explicitly removes it. But that assumption was never
# actually verified against a real deployed server, and it was wrong: a live
# run failed immediately with "SSH deploy key not found:
# ...\installer\dependencies\secvault_deploy" -- confirming that file
# genuinely does not exist at that path on this install (possibly cleaned up
# post-install, or never placed there in the first place on this server).
#
# ⛔ Bug fixed 2026-07-19, found in a follow-up bug sweep: neither location
# checked below is reliably readable by SYSTEM (the account the in-app
# updater's scheduled task actually runs as -- see the long comment chain
# above). Install-SecVault.ps1 now ALSO places a copy at
# C:\ProgramData\SecVault\ssh\secvault_deploy, locked down to SYSTEM +
# BUILTIN\Administrators, specifically so this path has a location that
# works regardless of which account is running. Checked FIRST -- it's the
# only one of the three that is guaranteed correct for both the manual and
# SYSTEM-scheduled invocation paths on any install that's re-run
# Install-SecVault.ps1 since this fix landed. The other two remain as
# fallbacks for an install that hasn't been re-run yet.
$deployKeyMachineWide = 'C:\ProgramData\SecVault\ssh\secvault_deploy'
$deployKeyRepoRelative = Join-Path $repoRoot 'installer\dependencies\secvault_deploy'
$deployKeyUserProfile = "$env:USERPROFILE\.ssh\secvault_deploy"
if (Test-Path $deployKeyMachineWide) {
    $deployKey = $deployKeyMachineWide
} elseif (Test-Path $deployKeyRepoRelative) {
    $deployKey = $deployKeyRepoRelative
} elseif (Test-Path $deployKeyUserProfile) {
    $deployKey = $deployKeyUserProfile
} else {
    Write-Host "  [FAIL] SSH deploy key not found at any of:"
    Write-Host "         $deployKeyMachineWide"
    Write-Host "         $deployKeyRepoRelative"
    Write-Host "         $deployKeyUserProfile"
    Write-Host "         Re-run Install-SecVault.ps1 to configure SSH credentials"
    # ⛔ Bug fixed 2026-07-19, found in a follow-up bug sweep: this was the
    # only exit point in the whole script that skipped Stop-Transcript --
    # every other path falls through to the try/Stop-Transcript/catch at the
    # bottom. Under the SYSTEM-scheduled-task path (see the long comment
    # above), this is also the single most likely real-world failure -- and
    # it left the transcript file open/unflushed indefinitely (until the next
    # script run's Start-Transcript implicitly closes it, if PowerShell even
    # allows that), the exact run that most needed a durable record per this
    # script's own transcript comment at the top.
    try { Stop-Transcript | Out-Null } catch {}
    exit 1
}

# ⛔ Self-heal added 2026-07-18, found live on a real server (thaiunion
# deployment): a server installed/last-Install-SecVault.ps1'd before the
# machine-wide-copy fix above landed never gets it retroactively --
# Install-SecVault.ps1 only places $deployKeyMachineWide at INSTALL time,
# and nothing re-runs that step on update. This server hit exactly that
# gap: `& Update-SecVault.ps1` run manually/interactively worked fine (the
# admin's own profile had a working fallback copy), while the in-app
# "Update Now" button's SYSTEM-scheduled run failed silently on the exact
# check above (SYSTEM has no access to either fallback) -- confirmed via
# Test-Path directly on the server. Fixed by hand once on that server; this
# self-heal exists so no OTHER already-deployed server (or this one again,
# if the file is ever lost) needs the same manual one-off fix. Whenever a
# fallback key resolved instead of the machine-wide one, copy it up now,
# locked down the exact same way Install-SecVault.ps1 does. Best-effort --
# a failure here must not block THIS run (it already has a working key via
# the fallback), only logged so it stays visible.
if ($deployKey -ne $deployKeyMachineWide) {
    Write-Log "  [INFO] Machine-wide deploy key missing -- self-healing from $deployKey"
    try {
        $machineKeyDir = Split-Path $deployKeyMachineWide -Parent
        if (-not (Test-Path $machineKeyDir)) {
            New-Item -ItemType Directory -Force -Path $machineKeyDir | Out-Null
        }
        if (Test-Path $deployKeyMachineWide) {
            icacls $deployKeyMachineWide /reset | Out-Null
        }
        Copy-Item -Path $deployKey -Destination $deployKeyMachineWide -Force
        $out = Invoke-Native { icacls $deployKeyMachineWide /inheritance:r /grant:r 'SYSTEM:R' /grant:r 'BUILTIN\Administrators:R' 2>&1 }
        $out | Write-Host
        Write-Log "  [OK] Deploy key self-healed to $deployKeyMachineWide -- future SYSTEM-scheduled updates will find it directly."
    } catch {
        Write-Log "  [WARN] Could not self-heal machine-wide deploy key: $($_.Exception.Message) -- this run continues fine using $deployKey, but the in-app SYSTEM-scheduled update path may still fail until this is resolved."
    }
}

# Route git's SSH transport straight at this key file via a per-invocation
# core.sshCommand override (step 3 below), instead of relying on whichever
# account's ~/.ssh/config happens to reference it -- same fix, same
# reasoning as lib\updateCheck.js's sshCommandOverride(). UserKnownHostsFile
# points at $env:TEMP rather than anywhere under the running account's
# profile or the repo tree -- $env:TEMP is set and writable for every
# Windows account, including SYSTEM, unconditionally; ssh's default
# known_hosts location (under the account's own profile) is exactly the
# class of account-specific path already responsible for two of this
# session's three updater failures. Not pre-seeded with a hardcoded host
# key -- StrictHostKeyChecking=accept-new still performs its own
# first-connect trust-and-persist, just now with somewhere it can actually
# write the result. BatchMode=yes: never hang on an interactive prompt.
# No quoting around the paths themselves -- git parses core.sshCommand's
# value with its own space-splitting, same as a plain shell command line,
# and (matching this codebase's existing assumption elsewhere for this exact
# class of path, e.g. lib\updateCheck.js's identical override) neither
# $repoRoot nor $env:TEMP contains a space on the current install layout.
# Deliberately avoids nesting quotes inside the already-quoted `-c` argument
# below, which is fragile to reason about correctly across PowerShell's own
# string interpolation, git's config-value parsing, AND git's re-invocation
# of ssh with this string as ITS command line -- three layers, and this
# script cannot be executed/tested outside a real Windows host to verify a
# nested-quoting scheme actually survives all three intact.
$knownHostsPath = Join-Path $env:TEMP 'secvault-update-known_hosts'

# ⛔ Root cause found 2026-07-21, via a diagnostic -v pass captured from a
# real SYSTEM-scheduled run (this file's own git history has the temporary
# diagnostic block that produced it). This was never a key, ACL, or
# profile-loading problem -- it's that bare "ssh" is PATH-resolved, and
# resolves to a DIFFERENT BINARY depending on which account's PATH is in
# effect:
#   - An interactive admin's PATH resolves "ssh" to Windows' own OpenSSH
#     client (C:\Windows\System32\OpenSSH\ssh.exe -- "OpenSSH_for_Windows
#     9.5p1, LibreSSL", reads %USERPROFILE%\.ssh\config). This handles a
#     native Windows path like C:\ProgramData\...\secvault_deploy passed to
#     -i correctly -- confirmed live, authenticated cleanly with zero
#     warnings.
#   - The SYSTEM-scheduled task's PATH instead resolves "ssh" to GIT'S OWN
#     BUNDLED ssh.exe (MSYS2-based -- "OpenSSH_10.3p1, OpenSSL", reads
#     /etc/ssh/ssh_config, an entirely separate build). Confirmed live via
#     -v: it printed "Identity file ... not accessible" for our -i path and
#     NEVER attempted it as a candidate at all -- it silently fell straight
#     to its own default identities (id_rsa/id_ecdsa/id_ed25519 under the
#     SYSTEM profile, none of which exist), then reported "No more
#     authentication methods to try." The machine-wide key, its ACL, and
#     $env:TEMP/$env:USERPROFILE were all confirmed fine in the same pass --
#     none of that was ever the problem.
# Fix: stop relying on PATH resolution entirely -- invoke Windows' own
# OpenSSH client by its full, deterministic path, so both the interactive
# and SYSTEM-scheduled contexts use the SAME, known-working binary
# regardless of which account's PATH ordering would otherwise pick the
# other one. Falls back to bare "ssh" (prior behavior) if that exact path
# doesn't exist on some future install, rather than hard-failing here --
# the identical rationale as this file's other install-path checks.
$win32Ssh = 'C:\Windows\System32\OpenSSH\ssh.exe'
$sshBinary = if (Test-Path $win32Ssh) { $win32Ssh } else { 'ssh' }

# ⛔ SECOND root cause found 2026-07-21, same day, after the fix above
# actually made things worse for one SYSTEM-triggered run: pinning the full
# ssh.exe path above was correct on its own, but every "Identity file ...
# not accessible" warning throughout this entire multi-day saga -- including
# on runs that went on to succeed -- turns out to share ONE underlying cause
# neither earlier fix addressed. `core.sshCommand`'s value is ALWAYS
# interpreted by git's own bundled MSYS2 shell before the named binary ever
# runs, regardless of which binary that is or which account invokes git.
# That shell treats backslash as an ESCAPE CHARACTER in an unquoted word --
# so `C:\ProgramData\SecVault\ssh\secvault_deploy` silently loses every
# backslash, becoming the nonsense path `C:ProgramDataSecVaultsshsecvault_
# deploy` before ssh ever sees the `-i` argument. That explains the "not
# accessible" warning on EVERY prior run without exception -- interactive
# admin runs only ever "succeeded" because that admin's OWN ~/.ssh/config
# (read directly by ssh via a real file API, never touched by this shell)
# quietly carried the connection instead; SYSTEM has no such config, so it
# had nothing to fall back to and failed outright. This same day's ssh.exe
# full-path fix above made it briefly WORSE for one run: now the BINARY
# NAME itself also got shredded the identical way -- confirmed live,
# "C:\Windows\System32\OpenSSH\ssh.exe" arrived at the shell as
# "C:WindowsSystem32OpenSSHssh.exe: command not found".
# Fix: stop using backslashes inside this one command string entirely.
# Forward slashes are not a shell metacharacter to MSYS2 (or any POSIX
# shell), so they survive completely unmangled -- and both Windows' native
# OpenSSH and git's own bundled ssh accept forward-slash paths natively, no
# behavior change on the Windows-API side. Simpler and more robust than
# trying to quote/escape backslashes correctly across the three parsing
# layers this file's own long-standing comment above already flagged as
# fragile to reason about (PowerShell interpolation -> git config-value
# parsing -> git's shell re-invocation of ssh) -- sidesteps that fragility
# instead of trying to solve it.
$sshBinarySlash = $sshBinary -replace '\\', '/'
$deployKeySlash = $deployKey -replace '\\', '/'
$knownHostsPathSlash = $knownHostsPath -replace '\\', '/'
$sshCommand = "$sshBinarySlash -i $deployKeySlash -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$knownHostsPathSlash -o BatchMode=yes"

# -----------------------------------------------------------------------
# 1. Stop SecVault-App
# -----------------------------------------------------------------------
Invoke-Step 'sc.exe stop SecVault-App' {
    $out = sc.exe stop SecVault-App
    $out | Write-Host
    Add-Content -Path $LogFile -Value ($out -join "`n")
    if (-not (Wait-ServiceStatus -ServiceName 'SecVault-App' -Status 'Stopped' -TimeoutSeconds 30)) {
        Write-Log '  [WARN] SecVault-App did not reach Stopped state within 30s -- proceeding anyway.'
    }
}

# -----------------------------------------------------------------------
# 2. Stop SecVault-Engine
# -----------------------------------------------------------------------
Invoke-Step 'sc.exe stop SecVault-Engine' {
    $out = sc.exe stop SecVault-Engine
    $out | Write-Host
    Add-Content -Path $LogFile -Value ($out -join "`n")
    if (-not (Wait-ServiceStatus -ServiceName 'SecVault-Engine' -Status 'Stopped' -TimeoutSeconds 30)) {
        Write-Log '  [WARN] SecVault-Engine did not reach Stopped state within 30s -- proceeding anyway.'
    }
}

# -----------------------------------------------------------------------
# 2a. Collector prerequisites
#
# ⛔ THIS SCRIPT CANNOT REGISTER THE COLLECTOR -- it has no NSSM path, which
# lives only in Install-SecVault.ps1. It only stops and starts the service. So
# on a server installed BEFORE SecVault-Collector existed, the documented
# deploy path (git push -> Update-SecVault.ps1) silently yields no syslog
# ingestion at all: `sc.exe stop` against a non-existent service returns a
# non-zero exit code WITHOUT throwing, so Invoke-Step logs "Step succeeded" and
# the only trace is one buried [WARN].
#
# It cannot be fixed by carrying on quietly. Say it loudly, once, with the
# actual remedy.
#
# The firewall rules below, by contrast, need no NSSM and ARE fixed here --
# they also close a second gap: an operator who changes SYSLOG_UDP_PORT /
# SYSLOG_TCP_PORT in .env.local after install gets a collector that binds,
# reports itself healthy, and receives nothing, because Windows drops the
# datagrams before they reach the socket with no error anywhere.
# -----------------------------------------------------------------------
$collectorRegistered = $true
Invoke-Step 'Collector prerequisites (service registration + firewall)' {
    $svc = Get-Service -Name 'SecVault-Collector' -ErrorAction SilentlyContinue
    if (-not $svc) {
        $script:collectorRegistered = $false
        Write-Log '  [ERROR] SecVault-Collector is NOT REGISTERED on this server.'
        Write-Log '          Syslog ingestion is not running and this script cannot register it.'
        Write-Log '          Run installer\Install-SecVault.ps1 to register the service, then re-run this update.'
    }

    # Idempotent inbound rules for whatever ports are actually configured.
    try {
        $envLocalPath = Join-Path $repoRoot '.env.local'
        $portList = @()
        if (Test-Path $envLocalPath) {
            foreach ($line in (Get-Content -LiteralPath $envLocalPath -Encoding UTF8)) {
                if ($line -match '^\s*SYSLOG_(UDP|TCP)_PORT\s*=\s*(.+)$') {
                    $val = $Matches[2]
                    # Strip an inline comment the same way the app's env loader does.
                    $hash = $val.IndexOf('#')
                    if ($hash -ge 0) { $val = $val.Substring(0, $hash) }
                    foreach ($p in ($val -split ',')) {
                        $t = $p.Trim()
                        if ($t -match '^\d+$') { $portList += $t }
                    }
                }
            }
        }
        if ($portList.Count -eq 0) { $portList = @('514', '1514') }
        foreach ($p in ($portList | Select-Object -Unique)) {
            foreach ($proto in @('UDP', 'TCP')) {
                $sysRule = "SecVault Syslog $proto/$p"
                if (-not (Get-NetFirewallRule -DisplayName $sysRule -ErrorAction SilentlyContinue)) {
                    New-NetFirewallRule -DisplayName $sysRule -Direction Inbound -Protocol $proto -LocalPort $p -Action Allow | Out-Null
                    Write-Log "  Firewall rule added for syslog $proto/$p"
                }
            }
        }
    } catch {
        Write-Log "  [WARN] Could not verify syslog firewall rules: $($_.Exception.Message)"
    }

    # ── ⛔ RESTRICT THE SPOOL AND THE ARCHIVE, ON EVERY DEPLOY ─────────────
    #
    # ⛔ THIS IS THE CALL SITE THAT MATTERS, AND THE INSTALLER'S IS NOT. Every
    # deployed server ALREADY HAS these directories, so hardening them only at
    # creation reaches fresh installs only -- the `CREATE TABLE IF NOT EXISTS`
    # trap, where the diff looks correct and nothing in the field is repaired.
    # v2.225.3 got away with a create-time-ish fix for the BACKUP directory
    # because a nightly job re-applies it; the spool and archive have no such
    # job, so the update IS their repair vehicle. icacls is idempotent, so the
    # healthy case is two cheap calls.
    #
    # ⛔ MEASURED ON PRODUCTION 2026-11-15 (read-only, before any change):
    # `E:\` still grants `BUILTIN\Users:(OI)(CI)(RX)` plus `(CI)(AD)`/`(CI)(WD)`,
    # and both directories inherited it -- confirmed on a real file,
    # `E:\SecVaultArchive\syslog-20261001.log.gz` -> `BUILTIN\Users:(I)(RX)`.
    # The archive is the ONLY copy of the raw line for the ~89% of rows the
    # database strips, and the spool is WRITABLE, which makes it an injection
    # path into `syslog_events` via the collector's startup replay.
    # Full reasoning in SecVault-Acl.ps1.
    #
    # ⛔ NON-FATAL, DELIBERATELY. Refusing here would stop the deploy and
    # therefore the collector, and while it is down datagrams are gone rather
    # than queued. It is recorded on the banner instead.
    try {
        $aclHelpers = Join-Path $PSScriptRoot 'SecVault-Acl.ps1'
        if (-not (Test-Path $aclHelpers)) {
            Write-Log '  [WARN] installer\SecVault-Acl.ps1 not found -- the spool and archive were NOT restricted (not fatal).'
        } else {
            . $aclHelpers
            $spoolDirCfg = ''
            $archiveDirCfg = Join-Path $repoRoot 'archive'
            $envLocalPath = Join-Path $repoRoot '.env.local'
            if (Test-Path $envLocalPath) {
                # -Encoding UTF8 is MANDATORY here: Get-Content decodes with the
                # ANSI codepage, the round-trip bug CLAUDE.md records as an outage.
                foreach ($line in (Get-Content -LiteralPath $envLocalPath -Encoding UTF8)) {
                    if ($line -match '^\s*SYSLOG_(SPOOL|ARCHIVE)_DIR\s*=\s*(.+)$') {
                        $which = $Matches[1]
                        $v = $Matches[2]
                        $hash = $v.IndexOf('#')
                        if ($hash -ge 0) { $v = $v.Substring(0, $hash) }
                        $v = $v.Trim().Trim('"').Trim("'")
                        if ($v) {
                            if ($which -eq 'SPOOL') { $spoolDirCfg = $v } else { $archiveDirCfg = $v }
                        }
                    }
                }
            }
            if (-not $spoolDirCfg) { $spoolDirCfg = Join-Path $repoRoot 'spool' }
            $spoolOk = Protect-SecVaultDirectory -Path $spoolDirCfg -Label 'Syslog spool' `
                           -Logger { param($m) Write-Log $m }
            $archiveOk = Protect-SecVaultDirectory -Path $archiveDirCfg -Label 'Syslog archive' `
                             -Logger { param($m) Write-Log $m }
            # ⛔ A directory that does not exist yet returns $false and is NOT a
            # failure -- it is the normal fresh-install state. Only an actual
            # icacls failure or a surviving non-admin ACE is reported, and both
            # already logged [FAIL] above, so the banner reads the log rather
            # than re-deriving a verdict from a boolean that conflates the two.
            if ((-not $spoolOk) -or (-not $archiveOk)) {
                Write-Log '  Note: one or both syslog data directories were not restricted this run -- see the lines above for which and why.'
            }
        }
    } catch {
        Write-Log "  [WARN] Could not restrict the syslog data directories: $($_.Exception.Message)"
    }
}

# -----------------------------------------------------------------------
# 2b. Stop SecVault-Collector
#
# Stopped with the others so `git pull` and `npm ci` never rewrite files out
# from under a running node process.
#
# A hard kill here is SAFE by design: the collector fsyncs each batch to its
# spool BEFORE inserting and only deletes the spool file once the insert
# succeeds, so anything in flight is replayed on the next start. The wait is
# to let it DRAIN cleanly, which merely avoids a duplicate replay.
# -----------------------------------------------------------------------
Invoke-Step 'sc.exe stop SecVault-Collector' {
    $out = sc.exe stop SecVault-Collector
    $out | Write-Host
    Add-Content -Path $LogFile -Value ($out -join "`n")
    if (-not (Wait-ServiceStatus -ServiceName 'SecVault-Collector' -Status 'Stopped' -TimeoutSeconds 30)) {
        Write-Log '  [WARN] SecVault-Collector did not reach Stopped state within 30s -- proceeding anyway (its spool makes an abrupt stop safe).'
    }
}

# -----------------------------------------------------------------------
# 3. git pull origin main
# -----------------------------------------------------------------------
Invoke-Step 'git pull origin main' {
    Push-Location $repoRoot
    $out = Invoke-Native { git -c "core.sshCommand=$sshCommand" pull origin main 2>&1 }
    Pop-Location
    $out | Write-Host
    Add-Content -Path $LogFile -Value ($out -join "`n")
    if ($LASTEXITCODE -ne 0) {
        throw "git pull exited with code $LASTEXITCODE"
    }
}

# -----------------------------------------------------------------------
# 4. npm ci
# -----------------------------------------------------------------------
Invoke-Step 'npm ci' {
    Push-Location $repoRoot
    $out = Invoke-Native { npm ci 2>&1 }
    Pop-Location
    $out | Write-Host
    Add-Content -Path $LogFile -Value ($out -join "`n")
    if ($LASTEXITCODE -ne 0) {
        throw "npm ci exited with code $LASTEXITCODE"
    }
}

# -----------------------------------------------------------------------
# 5. node lib\migrate.js  (schema migration BEFORE services restart)
# -----------------------------------------------------------------------
# ⛔ Bug fixed 2026-07-19: this step's result was previously discarded (only
# $script:hadFailure was set on failure, which has no gating effect until the
# final summary log line, printed AFTER services are already restarted -- see
# CLAUDE.md's own audit_findings.matched_rule_ids incident for the exact class
# of "column ... does not exist" runtime failure this allowed). npm run build
# does NOT require the DB schema to be current (every DB-hitting route is
# force-dynamic specifically to avoid build-time DB access), so a failed
# migration could still be followed by a successful build and, without this
# capture, an app restart (step 8) against the old/incomplete schema. Captured
# so step 8 can gate on it alongside $buildSucceeded.
$migrateSucceeded = Invoke-Step 'node lib\migrate.js' {
    Push-Location $repoRoot
    $out = Invoke-Native { node lib\migrate.js 2>&1 }
    Pop-Location
    $out | Write-Host
    Add-Content -Path $LogFile -Value ($out -join "`n")
    if ($LASTEXITCODE -ne 0) {
        throw "node lib\migrate.js exited with code $LASTEXITCODE"
    }
}

# -----------------------------------------------------------------------
# 5b. lib\schema-grants.sql  (readonly diagnostic grants -- best-effort)
# -----------------------------------------------------------------------
# CREATE ROLE requires postgres superuser, which secvault_user does not have
# (see CLAUDE.md "Readonly Access for Diagnostics"), so this cannot be part of
# lib\migrate.js above -- same reason Install-SecVault.ps1 applies it as a
# separate step. This step was previously ONLY run by Install-SecVault.ps1,
# which meant every new table added to schema.sql needed a manual
# `psql -U postgres -d secvault -f lib\schema-grants.sql` after every update --
# easy to forget, and CLAUDE.md had to carry a standing reminder about it.
#
# What makes running it here safe: Install-SecVault.ps1 already persists the
# postgres superuser password into .env.local as PG_ADMIN_PASSWORD (see its
# own comment: originally "purely for later manual reference" -- this is that
# reference, used programmatically). schema-grants.sql's own CREATE ROLE
# statements are already guarded with `IF NOT EXISTS` and every GRANT is
# idempotent, so re-running the whole file on every update is always safe,
# not just when a new table was actually added.
#
# Best-effort by design, same as Install-SecVault.ps1's tolerance: a failure
# here (missing .env.local, empty PG_ADMIN_PASSWORD, wrong password after a
# manual PostgreSQL password change, psql.exe not found) must NEVER fail the
# overall update -- these roles are diagnostic-only and not required for the
# app to function. Everything in this step is wrapped so it can only ever
# warn, never throw, regardless of what goes wrong.
# PostgreSQL SERVER settings (lib\pg-server-settings.sql).
#
# Same privilege level, same best-effort tolerance and the same
# PG_ADMIN_PASSWORD source as the readonly-grants step below -- ALTER SYSTEM is
# superuser-only, so it cannot live in schema.sql (run as secvault_user).
#
# Must NEVER fail the update: these are diagnostic settings, and the app runs
# fine without them. A missing password, a missing file or a psql failure warns
# and moves on.
Invoke-Step 'lib\pg-server-settings.sql (server diagnostics)' {
    try {
        $envLocalPath = Join-Path $repoRoot '.env.local'
        if (-not (Test-Path $envLocalPath)) {
            Write-Log '  [WARN] .env.local not found -- skipping server settings (not fatal).'
            return
        }
        $envContent = Get-Content -Path $envLocalPath -Raw -Encoding UTF8
        $pgAdminPassword = $null
        if ($envContent -match '(?m)^PG_ADMIN_PASSWORD=(.*)$') {
            $pgAdminPassword = $matches[1].Trim()
        }
        if ([string]::IsNullOrEmpty($pgAdminPassword)) {
            Write-Log '  [WARN] PG_ADMIN_PASSWORD not set -- skipping server settings (not fatal).'
            return
        }
        $PgBin = 'C:\Program Files\PostgreSQL\16\bin'
        $settingsPath = Join-Path $repoRoot 'lib\pg-server-settings.sql'
        if (-not (Test-Path $settingsPath)) {
            Write-Log "  [WARN] $settingsPath not found -- skipping (not fatal)."
            return
        }
        $env:PGPASSWORD = $pgAdminPassword
        $out = Invoke-Native { & "$PgBin\psql.exe" -U postgres -h localhost -d secvault -f $settingsPath 2>&1 }
        Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
        $out | Write-Host
        Add-Content -Path $LogFile -Value ($out -join "`n")
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1) {
            Write-Log "  [WARN] pg-server-settings.sql exited with code $LASTEXITCODE -- diagnostic settings may be stale. This does not affect application function."
        }
    } catch {
        Write-Log "  [WARN] server settings step failed: $($_.Exception.Message) -- continuing."
    } finally {
        # ⛔ THE SUPERUSER PASSWORD MUST NOT SURVIVE THIS STEP. The inline
        # Remove-Item above only runs on the happy path: anything that threw
        # between setting PGPASSWORD and clearing it (a psql that is not where
        # this script thinks it is, a logging failure) left the POSTGRES
        # SUPERUSER password in this process's environment, where npm run
        # build, node scripts/smoke.js and every later child process inherit
        # it -- and the transcript is written by the same process. The
        # neighbouring grants step clears it on both paths; this one did not.
        # A finally covers both without depending on either being remembered.
        Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
    }
}

Invoke-Step 'lib\schema-grants.sql (readonly grants)' {
    try {
        $envLocalPath = Join-Path $repoRoot '.env.local'
        if (-not (Test-Path $envLocalPath)) {
            Write-Log '  [WARN] .env.local not found -- skipping readonly grants (not fatal).'
            return
        }

        $envContent = Get-Content -Path $envLocalPath -Raw -Encoding UTF8
        $pgAdminPassword = $null
        if ($envContent -match '(?m)^PG_ADMIN_PASSWORD=(.*)$') {
            $pgAdminPassword = $matches[1].Trim()
        }

        if ([string]::IsNullOrEmpty($pgAdminPassword)) {
            Write-Log '  [WARN] PG_ADMIN_PASSWORD not set in .env.local -- skipping readonly grants (not fatal). Run lib\schema-grants.sql manually with the postgres superuser password if needed.'
            return
        }

        $PgBin = 'C:\Program Files\PostgreSQL\16\bin'
        $grantsPath = Join-Path $repoRoot 'lib\schema-grants.sql'
        if (-not (Test-Path $grantsPath)) {
            Write-Log "  [WARN] $grantsPath not found -- skipping readonly grants (not fatal)."
            return
        }

        $env:PGPASSWORD = $pgAdminPassword
        $out = Invoke-Native { & "$PgBin\psql.exe" -U postgres -h localhost -d secvault -f $grantsPath 2>&1 }
        Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
        $out | Write-Host
        Add-Content -Path $LogFile -Value ($out -join "`n")

        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1) {
            Write-Log "  [WARN] schema-grants.sql exited with code $LASTEXITCODE -- claude_readonly/nocvault_readonly may be out of date. This does not affect application function."
        }
    } catch {
        Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
        Write-Log "  [WARN] Applying readonly grants threw an unexpected error -- $($_.Exception.Message). This does not affect application function."
    } finally {
        # Same reason as the step above: the clear must not depend on which
        # path was taken, only on having left the step.
        Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
    }
}

# -----------------------------------------------------------------------
# 5c. Start SecVault-Collector -- BEFORE the build, deliberately
#
# ⛔ MOVED HERE FROM AFTER `npm run build` ON 2026-10-19, REVERSING AN EARLIER
# DELIBERATE CHOICE. The old position carried this reasoning: the collector
# "does not depend on npm run build (no Next.js involvement), but it is gated
# on it anyway rather than being the one service that comes up after a failed
# update -- a half-started system is harder to reason about than a stopped
# one." That is a real argument and it loses to a measurement.
#
# Measured on the reference deployment over three consecutive real deploys,
# from `sc.exe stop SecVault-Collector` to `sc.exe start`: 144s, 178s, 182s.
# Of that ~170s the collector spent ~47s waiting for a Next.js build it has no
# part in. ⛔ WHILE IT IS DOWN THE DATAGRAMS ARE NOT QUEUED, THEY ARE GONE --
# UDP has no retry and nothing is listening on 514, so the OS discards them
# before any socket sees them. Measured ingest on this fleet: ~381 events/sec
# in the quietest hour and ~1,280 in the busiest, i.e. the build alone costs
# between 18,000 and 60,000 permanently lost security events per deploy.
#
# ⛔ AND THE TRADE IS THE ONE THIS PRODUCT MAKES EVERYWHERE ELSE. A broken
# certificate degrades to HTTP rather than refusing to start; collection, CVE
# assessment and alerting run in every licence state including fully expired --
# both because evidence a customer cannot recover outranks a tidy failure
# state. Syslog is the least recoverable data in the system: a failed build can
# be fixed and re-run, a minute of discarded datagrams cannot.
#
# ⛔ THE MIGRATION GATE STAYS, AND IT IS THE ONE THAT MATTERS. The collector
# INSERTs into syslog_events on its very first flush, so starting it against a
# failed schema migration produces nothing but a stream of insert errors. That
# is a real dependency; the build was not.
#
# So a failed BUILD now leaves capture running and the console down, which is a
# half-started system on purpose: the half that cannot catch up later is the
# half that keeps running.
# -----------------------------------------------------------------------
# ⛔ A COLLECTOR THAT FAILED TO START MUST NOT READ AS SUCCESS. Only the SKIP
# case was wired: sc.exe's exit code was never checked, Invoke-Step's return
# value was discarded (unlike $migrateSucceeded / $buildSucceeded), and a failed
# Wait-ServiceStatus only wrote a [WARN] without touching $script:hadFailure.
# So a collector that could not bind -- a stale process on 514, a missing spool
# directory, a crash on first flush -- left hadFailure $false and
# $collectorStartSkipped $false, and the closing banner said "completed
# successfully" while syslog was dead and datagrams were being discarded rather
# than queued. There is no /api/health equivalent for the collector, so nothing
# downstream catches it. That is the same guard-that-cannot-fire shape this
# step's own comment describes fixing for SecVault-App, one branch over.
$collectorStartSkipped = $false
$collectorStartFailed = $false
if ($migrateSucceeded) {
    Invoke-Step 'sc.exe start SecVault-Collector' {
        $out = sc.exe start SecVault-Collector
        $out | Write-Host
        Add-Content -Path $LogFile -Value ($out -join "`n")
        if (-not (Wait-ServiceStatus -ServiceName 'SecVault-Collector' -Status 'Running' -TimeoutSeconds 15)) {
            throw 'SecVault-Collector did not reach Running state within 15s -- check logs\collector-stderr.log.'
        }
    } | Out-Null

    # ⛔ THE SERVICE STATE DECIDES, NOT Invoke-Step's RETURN VALUE. Invoke-Step
    # returns `& $Action` followed by $true, so its value is an ARRAY whenever
    # the action emits anything to the pipeline -- and `-not <array>` is not the
    # test it looks like. Asking the service what it is actually doing is both
    # robust against that and the right question: NSSM restarts a crashing
    # process, so "sc.exe start returned 0" is not "the collector is listening".
    # (Invoke-Step has already set $script:hadFailure on a throw; this is the
    # flag the BANNER needs, which is a separate thing from the run failing.)
    if (-not (Wait-ServiceStatus -ServiceName 'SecVault-Collector' -Status 'Running' -TimeoutSeconds 1)) {
        $collectorStartFailed = $true
        $script:hadFailure = $true
        Write-Log '  [FAIL] SecVault-Collector is NOT running. Syslog ingestion is stopped and datagrams are being DISCARDED by the OS, not queued.'
    }
} else {
    $collectorStartSkipped = $true
    Write-Log '  [SKIP] SecVault-Collector not started -- the schema migration failed, so every insert would error.'
}

# -----------------------------------------------------------------------
# 6. npm run build
# -----------------------------------------------------------------------
# ⛔ Bug fixed 2026-07-19, found in a follow-up bug sweep: Invoke-Step's
# return value (true/false) was never captured anywhere -- every step,
# including this one, ran as a fire-and-forget "best effort recovery"
# regardless of outcome, per the script's own top-of-file doc comment. That's
# a defensible default for most steps (stopping/starting services, the
# best-effort readonly-grants step) but NOT for this one: SecVault-App
# (step 8) runs `next start` directly against .next\ on disk. A failed
# `npm run build` can leave .next\ from a stale PREVIOUS successful build, a
# half-written/corrupted one from the failed run, or (on a fresh install with
# no prior build) missing entirely -- in every case, starting SecVault-App
# afterward either serves stale code silently (looks like a successful
# deploy; isn't) or crash-loops. Capturing the result here so step 8 below
# can gate on it specifically -- SecVault-Engine (step 7) is intentionally
# NOT gated the same way, since engine-worker.js runs directly under `node`
# and has no dependency on the Next.js build output.
$buildSucceeded = Invoke-Step 'npm run build' {
    Push-Location $repoRoot
    $out = Invoke-Native { npm run build 2>&1 }
    Pop-Location
    $out | Write-Host
    Add-Content -Path $LogFile -Value ($out -join "`n")
    if ($LASTEXITCODE -ne 0) {
        throw "npm run build exited with code $LASTEXITCODE"
    }
}

# -----------------------------------------------------------------------
# 7. Start SecVault-Engine
# -----------------------------------------------------------------------
Invoke-Step 'sc.exe start SecVault-Engine' {
    $out = sc.exe start SecVault-Engine
    $out | Write-Host
    Add-Content -Path $LogFile -Value ($out -join "`n")
    if (-not (Wait-ServiceStatus -ServiceName 'SecVault-Engine' -Status 'Running' -TimeoutSeconds 15)) {
        Write-Log '  [WARN] SecVault-Engine did not reach Running state within 15s -- check logs\engine-stderr.log.'
    }
}

# -----------------------------------------------------------------------
# 7b. Register the daily backup task
#
# ⛔ The collector used to be started here. It now starts at step 5c, before
# the build -- see the block there for the measurement that moved it.
#
# ⛔ REGISTER THE BACKUP TASK ON EVERY UPDATE, NOT ONLY AT INSTALL.
#
# It was added to Install-SecVault.ps1 alone, and the reference deployment --
# which upgrades and never reinstalls -- therefore had no backup task at all.
# The script was present, tested and working; nothing was ever going to run it.
# Caught by checking the live box rather than assuming the install path covers
# installs that already exist.
#
# Same shape as this codebase's CREATE TABLE IF NOT EXISTS rule: guarding the
# CREATE path only leaves every already-deployed server silently on the old
# state. Anything an existing install must CATCH UP ON belongs here.
#
# schtasks /f overwrites, so this is idempotent. Best effort and never fatal: a
# machine that cannot register it still has a working SecVault, and the script
# can always be run by hand.
Invoke-Step 'Register the daily backup task' {
    $backupScript = Join-Path $repoRoot 'installer\Backup-SecVault.ps1'
    if (-not (Test-Path $backupScript)) {
        Write-Log '  [WARN] installer\Backup-SecVault.ps1 not found -- no backup task registered.'
        return
    }
    $tr = 'powershell.exe -NonInteractive -ExecutionPolicy Bypass -File "' + $backupScript + '"'
    $out = Invoke-Native { & schtasks /create /tn 'SecVaultBackup' /tr $tr /sc daily /st 02:30 /f /ru SYSTEM 2>&1 }
    if ($LASTEXITCODE -eq 0) {
        Write-Log '  [OK] SecVaultBackup scheduled daily at 02:30.'
    } else {
        Write-Log "  [WARN] Could not register SecVaultBackup (exit $LASTEXITCODE). Run installer\Backup-SecVault.ps1 by hand or schedule it yourself."
        Add-Content -Path $LogFile -Value ($out -join "`n")
    }
}

# -----------------------------------------------------------------------
# ⛔ REGISTER THE ON-DEMAND UPDATE TASK -- THE SAME BOTH-PATHS RULE THE BACKUP
# TASK ABOVE FOLLOWS, FOR THE SAME REASON. Registration was added to
# Install-SecVault.ps1, and the reference deployment upgrades and never
# reinstalls, so without this step it would never have a permanent SecVaultUpdate
# task and app/api/system/update/route.js would keep creating one per deploy --
# the CREATE TABLE IF NOT EXISTS trap, in a scheduled task.
#
# ⛔ WHY A PERMANENT TASK AT ALL: the route used to remove and re-create it on
# every press of Settings -> Update, so a SYSTEM task creation was the normal,
# recurring shape of a SecVault update -- which is the signature of lateral
# movement. The SOC on the reference deployment raised exactly that on
# 2026-12-04 (INC-390775). Registered once, the recurring event is a task RUN,
# which a SOC can allowlist by name.
#
# ⛔ `/sc once /st 00:00` IS A SPENT TRIGGER, MEASURED RATHER THAN ASSUMED
# (probed on production 2026-12-04 at 11:33): schtasks warns that /ST is earlier
# than the current time and creates the task with NextRunTime EMPTY, so it sits
# Ready and fires NOTHING until something runs it explicitly. ⛔ THAT MAKES IT AN
# ON-DEMAND ENTRY POINT, NOT A SCHEDULE, AND IT MUST STAY THAT WAY: a real
# recurring trigger here would be an unattended deploy, restarting all three
# services and losing every syslog datagram while the collector is down (they
# are NOT queued). Do not "fix" the warning by giving it a future time.
#
# ⛔ THIS STEP RUNS BEFORE THE SERVICES COME BACK UP AND MUST NEVER BE FATAL.
# schtasks /f overwrites, so it is idempotent; a machine that cannot register it
# still has a working SecVault, and the route self-heals by creating the task on
# first use. 2>&1 through Invoke-Native because the spent /st warning goes to
# STDERR and a bare native call writing stderr under $ErrorActionPreference =
# 'Stop' raises a NativeCommandError.
# -----------------------------------------------------------------------
Invoke-Step 'Register the on-demand update task' {
    $updateScript = Join-Path $repoRoot 'installer\Update-SecVault.ps1'
    if (-not (Test-Path $updateScript)) {
        Write-Log '  [WARN] installer\Update-SecVault.ps1 not found -- no update task registered.'
        return
    }
    $tr = 'powershell.exe -NonInteractive -ExecutionPolicy Bypass -File "' + $updateScript + '"'
    $out = Invoke-Native { & schtasks /create /tn 'SecVaultUpdate' /tr $tr /sc once /st 00:00 /f /ru SYSTEM 2>&1 }
    if ($LASTEXITCODE -eq 0) {
        Write-Log '  [OK] SecVaultUpdate registered as an on-demand task (no trigger).'
    } else {
        Write-Log "  [WARN] Could not register SecVaultUpdate (exit $LASTEXITCODE). Settings -> Update will create it on first use."
        Add-Content -Path $LogFile -Value ($out -join "`n")
    }
}

# -----------------------------------------------------------------------
# 8. Start SecVault-App -- gated on step 5 (node lib\migrate.js) AND step 6
# (npm run build) actually succeeding. See the $migrateSucceeded comment above
# step 5 and the $buildSucceeded comment above step 6 for why starting this
# service against a failed migration or a failed build is worse than leaving
# it stopped.
# -----------------------------------------------------------------------
# -----------------------------------------------------------------------
# TLS (v2.112.0)
#
# ⛔ ORDERED BEFORE THE APP STARTS AND AFTER THE BUILD, deliberately. The
# certificate must exist and .env.local must agree with it BEFORE node reads
# either, and none of this is worth doing if the build failed.
#
# ⛔ EVERY FAILURE HERE LEAVES THE INSTALL ON PLAIN HTTP, UNCHANGED. TLS is an
# upgrade to a working console; a half-applied TLS switch would be an outage on
# a firewall-management platform, which has its own security cost. Nothing is
# flipped until the certificate is actually on disk.
# -----------------------------------------------------------------------
$tlsEnabled = $false
$previousAppParameters = $null
$previousNextAuthUrl = $null

# ⛔ RE-SOURCE THE HELPERS, AFTER THE PULL. They are dot-sourced at the top of
# this script for availability, which happens BEFORE git pull -- so that copy is
# always one release stale. Re-sourcing here means a fix to SecVault-Tls.ps1
# takes effect on the deploy that delivers it, instead of the one after. (This
# script itself still self-updates and needs two, which is unavoidable: it is
# already parsed and running.)
if (Test-Path -LiteralPath $tlsHelpers) { . $tlsHelpers }

if ($buildSucceeded -and $migrateSucceeded) {
    Invoke-Step 'Enable TLS (certificate + service entry point)' {
        try {
            if (-not (Get-Command New-SecVaultCertificate -ErrorAction SilentlyContinue)) {
                Write-Log '  [WARN] installer\SecVault-Tls.ps1 not found -- leaving the console on plain HTTP.'
                return
            }

            $envLocal = Join-Path $repoRoot '.env.local'
            if (-not (Test-Path -LiteralPath $envLocal)) {
                Write-Log '  [WARN] .env.local not found -- leaving the console on plain HTTP.'
                return
            }

            if (-not (Test-Path -LiteralPath $NssmExe)) {
                Write-Log "  [WARN] nssm not found at $NssmExe -- leaving the console on plain HTTP."
                return
            }

            # ⛔ OPT-IN ON AN EXISTING INSTALL. An upgrade must not change how
            # the product is REACHED without being asked to. The first version
            # of this flipped every upgrade to HTTPS automatically, which is how
            # a routine update turned into a transport change, a failed probe
            # and an outage — on a console whose whole job is to be available
            # when something is wrong.
            #
            # It runs when EITHER:
            #   ENABLE_TLS=true   the operator asked for it (fresh installs set
            #                     this, so new deployments are HTTPS by default)
            #   TLS_CERT_PATH set TLS is already on; keep it working across
            #                     upgrades without needing the flag as well
            #
            # Otherwise the step is a deliberate no-op and the console keeps
            # whatever transport it already had.
            $enableFlag = Get-SecVaultEnvValue -EnvPath $envLocal -Key 'ENABLE_TLS'
            $alreadyOn = Get-SecVaultEnvValue -EnvPath $envLocal -Key 'TLS_CERT_PATH'
            if (($enableFlag -notmatch '^(true|1|yes)$') -and [string]::IsNullOrWhiteSpace($alreadyOn)) {
                Write-Log '  TLS: not requested on this installation (set ENABLE_TLS=true in .env.local to turn it on). Leaving the console exactly as it is.'
                return
            }

            $serverIp = Get-SecVaultEnvValue -EnvPath $envLocal -Key 'SERVER_IP'
            $certDir  = Join-Path $repoRoot 'certs'
            $cert = New-SecVaultCertificate -CertDir $certDir -ServerIp $serverIp -LogFile $LogFile

            if (-not $cert.Success) {
                Write-Log "  [WARN] $($cert.Message) -- leaving the console on plain HTTP."
                return
            }
            Write-Log "  $($cert.Message)"

            # ⛔ Record what we are changing BEFORE changing it. These two values
            # are what the rollback after the service start restores.
            # ⛔ `nssm get` RETURNS UTF-16 WITH EMBEDDED NULs. Feeding that value
            # straight back into `nssm set` truncates it at the first NUL: the
            # rollback wrote "n" instead of
            # "node_modules\next\dist\bin\next start -p 3010", the service could
            # not start at all, and a SAFETY NET became the outage it existed to
            # prevent. That is the worst possible failure for a rollback path.
            #
            # So: strip the NULs, and never trust the result on its own.
            $previousAppParameters = ((& $NssmExe get SecVault-App AppParameters) -replace "`0", '').Trim()
            $previousNextAuthUrl = Get-SecVaultEnvValue -EnvPath $envLocal -Key 'NEXTAUTH_URL'
            $script:previousAppParameters = $previousAppParameters
            $script:previousNextAuthUrl = $previousNextAuthUrl

            Set-SecVaultEnvValue -EnvPath $envLocal -Key 'TLS_CERT_PATH' -Value $cert.CertPath | Out-Null
            Set-SecVaultEnvValue -EnvPath $envLocal -Key 'TLS_KEY_PATH'  -Value $cert.KeyPath  | Out-Null
            Set-SecVaultEnvValue -EnvPath $envLocal -Key 'HTTP_REDIRECT_PORT' -Value '3080' | Out-Null

            # ⛔ NEXTAUTH_URL MUST FOLLOW THE SCHEME. NextAuth builds its callback
            # from this; left on http:// while the server speaks https, the cookie
            # is issued for an origin the browser is not on and every sign-in
            # silently bounces back to the login page with no error anywhere.
            if ($previousNextAuthUrl -and $previousNextAuthUrl -like 'http://*') {
                $httpsUrl = $previousNextAuthUrl -replace '^http://', 'https://'
                Set-SecVaultEnvValue -EnvPath $envLocal -Key 'NEXTAUTH_URL' -Value $httpsUrl | Out-Null
                Write-Log "  NEXTAUTH_URL updated to $httpsUrl"
            }

            # ⛔ next start CANNOT serve TLS -- there is no flag for it in any
            # version -- so the service entry point moves to server.js, which wraps
            # the same Next handler in https.createServer. Rollback is one command:
            #   nssm set SecVault-App AppParameters "node_modules\next\dist\bin\next start -p <APP_PORT>"
            # ⛔ <APP_PORT> IS THIS INSTALL'S OWN PORT, read from .env.local --
            # not 3010, which is only the default. This line used to quote the
            # literal, so an operator copying it onto a moved install would have
            # silently returned the console to a port nothing is firewalled for.
            & $NssmExe set SecVault-App AppParameters 'server.js' | Out-Null
            # ⛔ ONE interpolated string, not 'a' + $b + 'c'. In COMMAND mode
            # PowerShell parses that as five positional arguments; Write-Log has a
            # single [string]$Message and no [CmdletBinding()], so the other four
            # land in $args and vanish. The value silently dropped is the one
            # needed to rebuild the service by hand after a botched rollback.
            Write-Log "  SecVault-App entry point set to server.js (was: $previousAppParameters)"

            $script:tlsEnabled = $true
        } catch {
            Write-Log "  [WARN] TLS setup failed: $($_.Exception.Message) -- leaving the console on plain HTTP."
        }
    }

    # ⛔ STATE THE OUTCOME, because "Step succeeded" does not mean TLS is on.
    # Invoke-Step reports success when the block did not THROW, and every failure
    # path inside it returns early with a [WARN] instead of throwing -- so the
    # first run of this logged "Step succeeded: Enable TLS" immediately after
    # "[WARN] OpenSSL failed", having written no certificate at all. One line
    # that names the real result removes the contradiction.
    if ($tlsEnabled) {
        Write-Log "  TLS: ENABLED -- the console will serve HTTPS after this restart."
    } else {
        Write-Log "  TLS: NOT ENABLED -- the console remains on plain HTTP (see the [WARN] above for why)."
    }
}

# -----------------------------------------------------------------------
# ⛔ "TLS WAS TURNED ON BY THIS RUN" IS NOT "THE CONSOLE SPEAKS HTTPS", AND
# THE SCRIPT USED $tlsEnabled FOR BOTH.
#
# $tlsEnabled is set on the LAST line of the TLS step. Every early return
# inside it leaves it $false -- SecVault-Tls.ps1 not found, .env.local not
# found, nssm not found, the certificate failing to mint, the step throwing --
# and EVERY ONE of those is reachable on a server that is ALREADY serving
# HTTPS. Two things followed from that, both on exactly the run most likely to
# have broken something:
#   (a) the liveness probe and its rollback were SKIPPED entirely;
#   (b) the page sweep was pointed at http://, which server.js answers with a
#       301 -- so a perfectly healthy console reported "completed WITH ERRORS".
#
# The transport is a property of .env.local, not of what this run did, so it is
# read from there. ⛔ It is a SETTING, not a guarantee: lib/tlsConfig.js still
# degrades to plain HTTP when the material will not load ('failed'), which is
# why the probe below tries HTTP second rather than declaring the console dead.
# -----------------------------------------------------------------------
$consoleUsesHttps = $false
if ($tlsEnabled) {
    $consoleUsesHttps = $true
} else {
    try {
        $envLocalForScheme = Join-Path $repoRoot '.env.local'
        if ((Test-Path -LiteralPath $envLocalForScheme) -and (Get-Command Get-SecVaultEnvValue -ErrorAction SilentlyContinue)) {
            $certConfigured = Get-SecVaultEnvValue -EnvPath $envLocalForScheme -Key 'TLS_CERT_PATH'
            $keyConfigured  = Get-SecVaultEnvValue -EnvPath $envLocalForScheme -Key 'TLS_KEY_PATH'
            if ((-not [string]::IsNullOrWhiteSpace($certConfigured)) -and (-not [string]::IsNullOrWhiteSpace($keyConfigured))) {
                $consoleUsesHttps = $true
            }
        }
    } catch {
        Write-Log "  [WARN] Could not read the TLS settings out of .env.local -- $($_.Exception.Message). The console transport is UNKNOWN; the probe below will try HTTPS and then HTTP rather than assume."
        $consoleUsesHttps = $true
    }
}
Write-Log "  Console transport (from .env.local): $(if ($consoleUsesHttps) { 'HTTPS' } else { 'plain HTTP' })"

$appStartSkipped = $false
if ($buildSucceeded -and $migrateSucceeded) {
    Invoke-Step 'sc.exe start SecVault-App' {
        $out = sc.exe start SecVault-App
        $out | Write-Host
        Add-Content -Path $LogFile -Value ($out -join "`n")
        if (-not (Wait-ServiceStatus -ServiceName 'SecVault-App' -Status 'Running' -TimeoutSeconds 15)) {
            Write-Log '  [WARN] SecVault-App did not reach Running state within 15s -- check logs\app-error.log.'
        }
    }
} else {
    $script:hadFailure = $true
    $appStartSkipped = $true
    $skipReason = if (-not $migrateSucceeded) { 'node lib\migrate.js failed above' } else { 'npm run build failed above' }
    Write-Log "  [SKIP] sc.exe start SecVault-App -- $skipReason. Refusing to (re)start the app against a broken/stale build or an incomplete schema. Fix the error, then either re-run this script or start the service manually: sc.exe start SecVault-App"
}


# -----------------------------------------------------------------------
# ⛔ VERIFY THE CONSOLE ACTUALLY ANSWERS, AND ROLL BACK IF IT DOES NOT.
#
# "Service Running" is NOT "app serving": NSSM restarts a crashing process, so
# sc.exe reports Running while node crash-loops forever. Only an HTTP response
# proves the console came back. This is the safety net for the entry-point
# change above -- without it, a bad server.js would leave a firewall-management
# console dark with a green update log.
# -----------------------------------------------------------------------
#
# ⛔ IT RUNS ON EVERY INSTALL, NOT ONLY WHEN THIS RUN TURNED TLS ON. Gating it
# on $tlsEnabled meant a plain-HTTP installation -- and any HTTPS one where the
# TLS step returned early -- got NO liveness probe at all, while CLAUDE.md
# states the updater probes /api/health as a general property of the update.
# -----------------------------------------------------------------------
if (-not $appStartSkipped) {
    Invoke-Step 'Verify the console responds' {
        # ⛔ A PROBE THAT COULD NOT RUN IS NOT A PASS, and this is checked
        # FIRST so the reason is precise. If SecVault-Tls.ps1 could not be
        # dot-sourced, neither Test-SecVaultResponding nor Get-SecVaultEnvValue
        # exists; letting the APP_PORT read throw would report the same
        # condition as an opaque step failure, and silently skipping would let
        # "Step succeeded" stand over a console nobody looked at.
        if (-not (Get-Command Test-SecVaultResponding -ErrorAction SilentlyContinue)) {
            Write-Log '  [ERROR] installer\SecVault-Tls.ps1 could not be loaded, so Test-SecVaultResponding does not exist and THE CONSOLE WAS NEVER PROBED. Check it by hand: /api/health on the app port.'
            $script:hadFailure = $true
            return
        }

        $port = 3010
        $envLocal = Join-Path $repoRoot '.env.local'
        $configured = Get-SecVaultEnvValue -EnvPath $envLocal -Key 'APP_PORT'
        if ($configured) {
            $parsed = 0
            if ([int]::TryParse($configured, [ref]$parsed) -and $parsed -gt 0) { $port = $parsed }
        }

        $answeredHttps = $false
        $answeredHttp = $false
        if ($consoleUsesHttps) {
            $answeredHttps = Test-SecVaultResponding -Port $port -UseHttps -TimeoutSeconds 90
            # ⛔ A configured-but-unloadable certificate DEGRADES to HTTP by
            # design (lib/tlsConfig.js's 'failed' state). Probing only HTTPS
            # would report that live console as dead.
            if (-not $answeredHttps) { $answeredHttp = Test-SecVaultResponding -Port $port -TimeoutSeconds 20 }
        } else {
            $answeredHttp = Test-SecVaultResponding -Port $port -TimeoutSeconds 90
        }

        if ($answeredHttps) {
            Write-Log "  Console is answering on https://<server>:$port"
            return
        }
        if ($answeredHttp -and (-not $consoleUsesHttps)) {
            Write-Log "  Console is answering on http://<server>:$port"
            return
        }

        if ($answeredHttp) {
            # ⛔ 'failed' MUST NEVER LOOK LIKE 'disabled'. TLS is configured and
            # the console is serving plain HTTP, which means the certificate or
            # key could not be loaded. The app is UP, so this is not an outage
            # and not a rollback trigger on its own -- but it is reported at
            # ERROR level, because an operator who asked for TLS is not getting
            # it and nothing else on this box will tell them.
            Write-Log "  [ERROR] TLS is configured in .env.local, but the console answered on PLAIN HTTP on port $port -- the certificate/key could not be loaded. See the TLS banner in logs\app-error.log."
            $script:hadFailure = $true
        } else {
            Write-Log "  [ERROR] The console did NOT answer on port $port within 90s."
            $script:hadFailure = $true
        }

        # ⛔ ROLLBACK ONLY UNDOES WHAT THIS RUN DID. $script:previousAppParameters
        # is captured inside the TLS step, so on a run that did not enter it
        # there is nothing to restore -- and the "documented default" fallback
        # below would put an install that has been serving HTTPS for months back
        # on `next start`, clear its certificate paths and set ENABLE_TLS=false,
        # on the strength of one failed probe this run did not cause. Destroying
        # a working operator's transport is not a safety net.
        if ($tlsEnabled) {
            Write-Log '  Rolling back the entry-point change this run made, back to plain HTTP.'
            try {
                # ⛔ NEVER WRITE A SUSPECT VALUE BACK. The captured value goes
                # through `nssm get`, which can return UTF-16/NUL-laden output or
                # nothing at all; writing that verbatim is what produced an
                # AppParameters of "n" and a service that could not start. If the
                # captured value does not look like the real entry point, fall
                # back to the documented entry point. A rollback must be the one
                # path that cannot fail.
                #
                # ⛔ THE PORT IS INTERPOLATED, NEVER THE 3010 LITERAL. This read
                # `-p 3010` hardcoded, so on any install that moved the console
                # off the default (-AppPort / APP_PORT) this fallback would put
                # SecVault-App back on 3010 while the NEXTAUTH_URL written ~40
                # lines below -- which uses $port, resolved from APP_PORT -- named
                # the real port. NextAuth would then issue its cookie for an
                # origin the browser is not on and every sign-in would bounce
                # silently back to the login page: EXACTLY the failure the
                # NEXTAUTH_URL comment below exists to prevent, reintroduced by
                # the line meant to be the safety net. $port is already in scope.
                $restore = $script:previousAppParameters
                if ([string]::IsNullOrWhiteSpace($restore) -or $restore.Length -lt 10 -or $restore -notmatch 'next') {
                    Write-Log "  [WARN] Captured entry point looked wrong ('$restore') -- restoring the documented default instead."
                    $restore = "node_modules\next\dist\bin\next start -p $port"
                }
                & $NssmExe set SecVault-App AppParameters $restore | Out-Null
                Write-Log "  Entry point restored to: $restore"
                Set-SecVaultEnvValue -EnvPath $envLocal -Key 'TLS_CERT_PATH' -Value '' | Out-Null
                Set-SecVaultEnvValue -EnvPath $envLocal -Key 'TLS_KEY_PATH'  -Value '' | Out-Null

                # ⛔ ALSO CLEAR ENABLE_TLS. Without this the next update re-enters
                # the TLS step (the flag is what gates it), reuses the already-minted
                # certificate, fails the same probe, and rolls back again -- an
                # outage window every single deploy, with nothing in the state
                # recording that it already failed once.
                Set-SecVaultEnvValue -EnvPath $envLocal -Key 'ENABLE_TLS' -Value 'false' | Out-Null

                # ⛔ FORCE http://, NEVER RESTORE THE CAPTURED VALUE.
                #
                # On the FIRST TLS update the captured "previous" value is
                # http:// and restoring it is right. On every update AFTER that,
                # TLS is already on, so the captured value is already https://
                # -- and restoring it here writes an https:// NEXTAUTH_URL onto a
                # server that this rollback has just put back on plain HTTP.
                #
                # NextAuth then issues its cookie for an origin the browser is
                # not on, and every sign-in bounces silently back to the login
                # page with no error anywhere. Meanwhile /api/health answers over
                # HTTP, so the verification probe below counts the box as healthy
                # and the log declares the rollback a success. The safety net
                # would have produced exactly the silent-sign-in-failure it
                # exists to prevent.
                # ⛔ Read the host from .env.local, the same way the TLS step does
                # at line ~805. An earlier draft of this fix referenced $ServerIp
                # and $appPort, neither of which exists in this scope — the exact
                # undefined-variable class that broke the TLS deploy twice today.
                # $port IS in scope (resolved above from APP_PORT).
                $rollbackHost = Get-SecVaultEnvValue -EnvPath $envLocal -Key 'SERVER_IP'
                if ([string]::IsNullOrWhiteSpace($rollbackHost)) { $rollbackHost = '127.0.0.1' }
                Set-SecVaultEnvValue -EnvPath $envLocal -Key 'NEXTAUTH_URL' `
                    -Value ("http://{0}:{1}" -f $rollbackHost, $port) | Out-Null
                $out = sc.exe stop SecVault-App
                Add-Content -Path $LogFile -Value ($out -join "`n")
                Start-Sleep -Seconds 4
                $out = sc.exe start SecVault-App
                Add-Content -Path $LogFile -Value ($out -join "`n")

                if (Test-SecVaultResponding -Port $port -TimeoutSeconds 90) {
                    Write-Log '  Rolled back. The console is answering over plain HTTP again; TLS is OFF.'
                } else {
                    Write-Log '  [ERROR] The console is not answering after rollback either. Check logs\app-error.log.'
                }
                $script:hadFailure = $true
            } catch {
                Write-Log "  [ERROR] Rollback failed: $($_.Exception.Message)"
                $script:hadFailure = $true
            }
        } else {
            Write-Log '  NO ROLLBACK ATTEMPTED -- this run did not change how the console is reached, so there is nothing here to undo. Fix forward: check logs\app-error.log.'
        }
    }
}

# -----------------------------------------------------------------------
# Does every page actually RENDER?
#
# "Service Running" is not "app serving", and the existing probe only proves
# ONE url answers. v2.120.0 shipped a blank /reports page: 2,399 tests passed,
# the build was clean, this updater verified, and the page was a bare digest.
# Every dashboard page is force-dynamic, so `next build` never evaluates one --
# loading them is the only gate that can see it.
#
# NON-FATAL, DELIBERATELY. A failing page is not a reason to roll a whole
# deploy back (the rollback here restores a TLS entry point, which would not fix
# a broken page anyway), and a sweep that could abort an update would be a new
# way for a deploy to fail. It reports, loudly, into the same log the operator
# is already reading -- and it sets hadFailure so the closing banner does not
# say "completed successfully" over a broken page.
#
# SKIPPED, NOT FAILED, when no credentials are configured: SMOKE_USER /
# SMOKE_PASS live in .env.local and no installer provisions them. A skip is
# logged with its reason, never left to look like a pass.
# -----------------------------------------------------------------------
if (-not $appStartSkipped) {
    Invoke-Step 'Verify every page renders' {
        $envLocal = Join-Path $repoRoot '.env.local'
        $smokeUser = Get-SecVaultEnvValue -EnvPath $envLocal -Key 'SMOKE_USER'
        $smokePass = Get-SecVaultEnvValue -EnvPath $envLocal -Key 'SMOKE_PASS'
        if ([string]::IsNullOrWhiteSpace($smokeUser) -or [string]::IsNullOrWhiteSpace($smokePass)) {
            Write-Log '  SKIPPED - SMOKE_USER / SMOKE_PASS are not set in .env.local, so no page could be loaded as a signed-in user.'
            Write-Log '  Set them to a local account WITHOUT MFA to have every page checked on each update.'
            return
        }

        $port = 3010
        $configured = Get-SecVaultEnvValue -EnvPath $envLocal -Key 'APP_PORT'
        if ($configured) {
            $parsed = 0
            if ([int]::TryParse($configured, [ref]$parsed) -and $parsed -gt 0) { $port = $parsed }
        }
        # ⛔ $consoleUsesHttps, NOT $tlsEnabled. Pointing the sweep at http://
        # on a console that speaks HTTPS gets a 301 from server.js's same-port
        # redirect for every page, and the step then reports a healthy console
        # as broken. $tlsEnabled is false on every early return of the TLS
        # step -- all of which are reachable on an install already serving
        # HTTPS. See the $consoleUsesHttps block above.
        $scheme = if ($consoleUsesHttps) { 'https' } else { 'http' }

        $env:SMOKE_URL = "$($scheme)://127.0.0.1:$port"
        $env:SMOKE_USER = $smokeUser
        $env:SMOKE_PASS = $smokePass
        try {
            # PS5 cannot pipe out of try/catch, so capture then log.
            # ⛔ Invoke-Native, NOT a bare call. This was `& node ... 2>&1`
            # directly — the ONE native call in this script that bypassed the
            # helper written for exactly this — and on PS 5.1 `2>&1` wraps each
            # stderr line in a NativeCommandError which, under the ambient
            # $ErrorActionPreference = 'Stop', is TERMINATING. smoke.js prints
            # node's "NODE_TLS_REJECT_UNAUTHORIZED ... makes TLS connections
            # insecure" warning to stderr on every run, so the very first deploy
            # on which the sweep actually ran reported:
            #   Step FAILED: Verify every page renders -- (node:5152) Warning: ...
            # and the banner read "completed WITH ERRORS" — while the sweep had
            # in fact passed 28/28 with exit code 0. A deploy that cries wolf is
            # one nobody reads, which is the same argument CLAUDE.md makes about
            # a permanently amber feed chip.
            # It went unnoticed until now because the step returned early with a
            # SKIP whenever SMOKE_USER/SMOKE_PASS were unset, so node was never
            # launched.
            # ⛔ $LASTEXITCODE IS STALE UNTIL A NATIVE COMMAND SETS IT, AND
            # INSIDE Invoke-Native NOTHING GUARANTEES ONE RAN. $ErrorActionPreference
            # is 'Continue' in there by design, so a command-resolution failure
            # (node not on this account's PATH, scripts\smoke.js missing) writes
            # an error record and returns -- leaving $LASTEXITCODE at whatever
            # the last native call set it to, which is 0 from `sc.exe start`
            # a few steps up. The step would then report a page sweep that never
            # ran as a pass: this codebase's own failed-read-as-a-fact rule,
            # inside the guard written to catch blank pages.
            #
            # So the exit code is captured INSIDE the block, immediately after
            # the call, into a sentinel that starts as $null. $null therefore
            # means "no exit code was ever produced" -- never "0".
            $script:smokeExit = $null
            $out = Invoke-Native {
                & node (Join-Path $repoRoot 'scripts\smoke.js') 2>&1
                $script:smokeExit = $LASTEXITCODE
            }
            $code = $script:smokeExit
            foreach ($line in $out) { Write-Log "  $line" }
            if ($null -eq $code) {
                Write-Log '  [ERROR] The page sweep did not run at all -- node produced no exit code, so scripts\smoke.js was never executed (node not on this account''s PATH, or the file is missing). NO page was checked.'
                $script:hadFailure = $true
            } elseif ($code -ne 0) {
                Write-Log "  [ERROR] One or more pages did not render (exit $code). The app is UP but part of the console is broken."
                Write-Log '  This does not roll the deploy back. Check logs\app-error.log for the digest, and fix forward.'
                $script:hadFailure = $true
            }
        } finally {
            # ⛔ The password must not outlive the step in this process's
            # environment; anything spawned later would inherit it.
            $env:SMOKE_PASS = ''
            $env:SMOKE_USER = ''
            $env:SMOKE_URL  = ''
        }
    }
}

Write-Log '=================================================='
if ($script:hadFailure) {
    # ⛔ Bug fixed 2026-07-19: this line used to unconditionally claim "Both
    # services were still (re)started" even when step 8 above was deliberately
    # SKIPPED (build or migration failure) -- directly contradicting the SKIP
    # line just logged and telling an operator tailing update.log that
    # SecVault-App was restarted when it was deliberately left stopped.
    # ⛔ AND THE SAME BUG WAS STILL PRESENT FOR THE COLLECTOR (fixed 2026-10-19).
    # $collectorStartSkipped was set in two places and READ IN NONE, so a run
    # that deliberately left the collector stopped still reported "Both
    # services were still (re)started" -- a flag that cannot fire, in the exact
    # shape the note above describes fixing for SecVault-App in July. Syslog is
    # the one thing that cannot be caught up afterwards, so its absence is the
    # most important sentence this banner can carry.
    $notStarted = @()
    if ($appStartSkipped) { $notStarted += 'SecVault-App' }
    if ($collectorStartSkipped) { $notStarted += 'SecVault-Collector (NOT started -- the schema migration failed)' }
    if ($collectorStartFailed) { $notStarted += 'SecVault-Collector (FAILED to start -- syslog ingestion is NOT running and datagrams are being discarded, not queued)' }
    # ⛔ AND IT MUST SAY WHEN THE COLLECTOR *IS* UP. Under the old ordering a
    # failed build left the collector down, so a banner that listed only what
    # was skipped was complete. Since the collector now starts BEFORE the build
    # (step 5c) a build failure leaves it CAPTURING -- and an operator who knows
    # the old behaviour reads "completed WITH ERRORS" and concludes syslog is
    # down when it is the one thing still working. That is the inverse of the
    # error the reordering fixed.
    $collectorUp = ($migrateSucceeded -and -not $collectorStartFailed)
    $stillUp = @()
    if ($collectorUp) { $stillUp += 'SecVault-Collector IS running, so syslog capture continues' }
    # ⛔ Reported here too, not only in the elseif below -- $collectorRegistered
    # used to be read ONLY in that branch, which is shadowed by this one, so on
    # the single run where it mattered (not registered AND something else
    # failed) the warning was unreachable and this branch instead claimed "all
    # services were still (re)started" about a service that does not exist.
    if (-not $collectorRegistered) { $notStarted += 'SecVault-Collector (NOT REGISTERED as a service -- run installer\Install-SecVault.ps1)' }

    $tail = ''
    if ($stillUp.Count -gt 0) { $tail = ' ' + ($stillUp -join '; ') + '.' }
    if ($notStarted.Count -gt 0) {
        Write-Log ('SecVault update completed WITH ERRORS  -  see steps above. NOT (re)started: ' + ($notStarted -join '; ') + '. SecVault-Engine was still started as a best-effort recovery.' + $tail)
    } else {
        Write-Log ('SecVault update completed WITH ERRORS  -  see steps above. All services were still (re)started as a best-effort recovery.' + $tail)
    }
} elseif (-not $collectorRegistered) {
    # ⛔ Not "successfully". The app and engine updated fine, but syslog
    # ingestion is not running at all, and a green banner is exactly how that
    # goes unnoticed for weeks.
    Write-Log 'SecVault update completed, BUT SecVault-Collector is not registered  -  syslog ingestion is NOT running.'
    Write-Log 'Run installer\Install-SecVault.ps1 to register the collector service.'
} else {
    Write-Log 'SecVault update completed successfully.'
}
Write-Log '=================================================='

# Best-effort -- if Start-Transcript never succeeded (see top of script), this
# throws harmlessly; never let it mask the update's own success/failure above.
try { Stop-Transcript | Out-Null } catch {}
