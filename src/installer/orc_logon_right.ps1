#region LogonRight
# "Log on as a service" for the agent's service account (sql_auth integrated).
# The orchestrator never grants it by default: it checks each host, and fails the host when the
# right is missing or denied. With -GrantLogonRight it grants the right locally, but only where no
# Group Policy sets that right (a GPO replaces the local list at its next refresh, so a local grant
# would not last); there the host fails and the message names the GPO to change.

# Runs on the target host over WinRM (Windows PowerShell 5.1). Returns
# @{ Status; Message; Gpo; Via }. Status: ok, granted, would_grant, missing, missing_gpo,
# missing_unknown_gpo, denied, error.
$script:LogonRightRemoteScript = {
param($ServiceUser, $Grant, $DryRun)
# Runs on the target host (Windows PowerShell 5.1, as the orchestrator's admin account).
# Checks that ServiceUser, or a group it is in, holds "Log on as a service" and is not in
# "Deny log on as a service"; tells whether a GPO sets those rights; grants the right locally
# only when Grant is set, DryRun is not, and no GPO sets it.
$ErrorActionPreference = 'Stop'
$result = @{ Status = 'error'; Message = ''; Gpo = ''; Via = ''; Admin = 'unknown'; AdminVia = '' }

function SidName($sid) {
    try { return (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { return $sid }
}

try {
    # 1. the account and the groups it is in (S4U logon: the host asks the domain, no delegation needed)
    try {
        $accountSid = (New-Object System.Security.Principal.NTAccount($ServiceUser)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        $result.Message = "cannot resolve $ServiceUser on this host: $($_.Exception.Message)"
        return $result
    }
    # groups Windows would put in the account's logon token (Authz, as the agent installer does):
    # no password, no logon, no delegation needed
    $authzSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class SilkAuthzGroups {
    [StructLayout(LayoutKind.Sequential)] struct LUID { public uint Low; public int High; }
    [StructLayout(LayoutKind.Sequential)] struct SID_AND_ATTRIBUTES { public IntPtr Sid; public uint Attributes; }
    [DllImport("authz.dll", SetLastError = true)] static extern bool AuthzInitializeResourceManager(int flags, IntPtr a, IntPtr b, IntPtr c, string name, out IntPtr rm);
    [DllImport("authz.dll", SetLastError = true)] static extern bool AuthzInitializeContextFromSid(int flags, byte[] sid, IntPtr rm, IntPtr exp, LUID id, IntPtr args, out IntPtr ctx);
    [DllImport("authz.dll", SetLastError = true)] static extern bool AuthzGetInformationFromContext(IntPtr ctx, int infoClass, int size, out int needed, IntPtr buf);
    [DllImport("authz.dll")] static extern bool AuthzFreeContext(IntPtr ctx);
    [DllImport("authz.dll")] static extern bool AuthzFreeResourceManager(IntPtr rm);
    [StructLayout(LayoutKind.Sequential)] struct LSA_UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)] struct LSA_OBJECT_ATTRIBUTES { public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }
    [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr system, ref LSA_OBJECT_ATTRIBUTES attrs, uint access, out IntPtr policy);
    [DllImport("advapi32.dll")] static extern uint LsaEnumerateAccountsWithUserRight(IntPtr policy, ref LSA_UNICODE_STRING right, out IntPtr buffer, out uint count);
    [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr policy, byte[] sid, LSA_UNICODE_STRING[] rights, uint count);
    [DllImport("advapi32.dll")] static extern uint LsaFreeMemory(IntPtr buffer);
    [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr policy);
    [DllImport("advapi32.dll")] static extern int LsaNtStatusToWinError(uint status);
    static LSA_UNICODE_STRING Str(string s) {
        LSA_UNICODE_STRING u = new LSA_UNICODE_STRING();
        u.Buffer = Marshal.StringToHGlobalUni(s);
        u.Length = (ushort)(s.Length * 2);
        u.MaximumLength = (ushort)(s.Length * 2 + 2);
        return u;
    }
    static IntPtr Open(uint access) {
        LSA_OBJECT_ATTRIBUTES a = new LSA_OBJECT_ATTRIBUTES();
        a.Length = Marshal.SizeOf(typeof(LSA_OBJECT_ATTRIBUTES));
        IntPtr policy;
        uint st = LsaOpenPolicy(IntPtr.Zero, ref a, access, out policy);
        if (st != 0) throw new Win32Exception(LsaNtStatusToWinError(st));
        return policy;
    }
    // accounts holding a user right now (local policy plus what Group Policy applied)
    public static string[] Holders(string right) {
        IntPtr policy = Open(0x800 | 0x1);
        LSA_UNICODE_STRING r = Str(right);
        try {
            IntPtr buf; uint count;
            uint st = LsaEnumerateAccountsWithUserRight(policy, ref r, out buf, out count);
            if (st == 0x8000001A) return new string[0]; // STATUS_NO_MORE_ENTRIES: nobody holds it
            if (st != 0) throw new Win32Exception(LsaNtStatusToWinError(st));
            List<string> list = new List<string>();
            for (int i = 0; i < count; i++) {
                list.Add(new SecurityIdentifier(Marshal.ReadIntPtr(buf, i * IntPtr.Size)).Value);
            }
            LsaFreeMemory(buf);
            return list.ToArray();
        } finally { Marshal.FreeHGlobal(r.Buffer); LsaClose(policy); }
    }
    public static void Grant(string sidString, string right) {
        SecurityIdentifier sid = new SecurityIdentifier(sidString);
        byte[] bin = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bin, 0);
        IntPtr policy = Open(0x10 | 0x800);
        LSA_UNICODE_STRING[] r = new LSA_UNICODE_STRING[] { Str(right) };
        try {
            uint st = LsaAddAccountRights(policy, bin, r, 1);
            if (st != 0) throw new Win32Exception(LsaNtStatusToWinError(st));
        } finally { Marshal.FreeHGlobal(r[0].Buffer); LsaClose(policy); }
    }
    public static string[] Get(string sidString) {
        SecurityIdentifier sid = new SecurityIdentifier(sidString);
        byte[] bin = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bin, 0);
        IntPtr rm;
        if (!AuthzInitializeResourceManager(1, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, null, out rm)) throw new Win32Exception();
        try {
            IntPtr ctx;
            if (!AuthzInitializeContextFromSid(0, bin, rm, IntPtr.Zero, new LUID(), IntPtr.Zero, out ctx)) throw new Win32Exception();
            try {
                int size;
                AuthzGetInformationFromContext(ctx, 2, 0, out size, IntPtr.Zero);
                IntPtr buf = Marshal.AllocHGlobal(size);
                try {
                    if (!AuthzGetInformationFromContext(ctx, 2, size, out size, buf)) throw new Win32Exception();
                    int count = Marshal.ReadInt32(buf);
                    int step = Marshal.SizeOf(typeof(SID_AND_ATTRIBUTES));
                    List<string> list = new List<string>();
                    for (int i = 0; i < count; i++) {
                        SID_AND_ATTRIBUTES sa = (SID_AND_ATTRIBUTES)Marshal.PtrToStructure(IntPtr.Add(buf, IntPtr.Size + i * step), typeof(SID_AND_ATTRIBUTES));
                        list.Add(new SecurityIdentifier(sa.Sid).Value);
                    }
                    return list.ToArray();
                } finally { Marshal.FreeHGlobal(buf); }
            } finally { AuthzFreeContext(ctx); }
        } finally { AuthzFreeResourceManager(rm); }
    }
}
'@
    if (-not ('SilkAuthzGroups' -as [type])) {
        Add-Type -TypeDefinition $authzSource
    }
    $groupSids = @()
    $groupsKnown = $false
    $groupError = ''
    try {
        $groupSids = @([SilkAuthzGroups]::Get($accountSid) | Where-Object { $_ -ne $accountSid })
        $groupsKnown = $true
    } catch {
        $groupError = $_.Exception.Message
    }
    if (-not $groupsKnown) {
        # A WinRM session usually cannot ask the domain for another account's groups (no
        # credentials to pass on); the computer account can: read them in a one-shot task as SYSTEM
        $tag = [guid]::NewGuid().ToString('N')
        $taskName = "SilkLogonRightCheck-$tag"
        $taskScript = Join-Path $env:SystemRoot "Temp\silk-groups-$tag.ps1"
        $taskOut = Join-Path $env:SystemRoot "Temp\silk-groups-$tag.txt"
        try {
            $code = "try { Add-Type -TypeDefinition @'`r`n$authzSource`r`n'@`r`n" +
                    "'ok:' + ([SilkAuthzGroups]::Get('$accountSid') -join ',') | Set-Content -Path '$taskOut' -Encoding ASCII } " +
                    "catch { 'error:' + `$_.Exception.Message | Set-Content -Path '$taskOut' -Encoding ASCII }"
            Set-Content -Path $taskScript -Value $code -Encoding UTF8
            $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$taskScript`""
            $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
            Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Force | Out-Null
            Start-ScheduledTask -TaskName $taskName
            $deadline = (Get-Date).AddSeconds(60)
            while (-not (Test-Path $taskOut) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
            Start-Sleep -Milliseconds 300
            $line = if (Test-Path $taskOut) { (Get-Content -Path $taskOut -Raw).Trim() } else { 'error:no answer within 60 s' }
            if ($line.StartsWith('ok:')) {
                $groupSids = @($line.Substring(3).Split(',') | Where-Object { $_ -and $_ -ne $accountSid })
                $groupsKnown = $true
            } else {
                $groupError = "$groupError; as SYSTEM: $($line -replace '^error:', '')"
            }
        } catch {
            $groupError = "$groupError; as SYSTEM: $($_.Exception.Message)"
        } finally {
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
            Remove-Item -Path $taskScript, $taskOut -Force -ErrorAction SilentlyContinue
        }
    }
    $holderSids = @($accountSid) + $groupSids
    if ($ServiceUser.EndsWith('$')) {
        # the service control manager adds NT SERVICE\ALL SERVICES to a managed service account's
        # service logon (not to a user's), and that SID holds the right by default
        $holderSids += 'S-1-5-80-0'
    }

    # local Administrators membership (the agent brings disks online, mounts them, runs VSS and
    # rewrites its config in Program Files): the token groups include the local groups, nested
    # domain groups too; without them only a direct member of the group can be seen
    if ($groupsKnown) {
        if ($groupSids -contains 'S-1-5-32-544') { $result.Admin = 'yes' } else { $result.Admin = 'no' }
    } else {
        try {
            $direct = @(([ADSI]'WinNT://./Administrators,group').psbase.Invoke('Members') | ForEach-Object {
                $bytes = $_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null)
                (New-Object System.Security.Principal.SecurityIdentifier($bytes, 0)).Value })
            if ($direct -contains $accountSid) { $result.Admin = 'yes'; $result.AdminVia = 'direct member' }
        } catch { }
    }

    # 2. does a GPO set the rights? (RSoP of the last policy refresh)
    $gpoNames = @{}
    $rsopKnown = $true
    try {
        $gpos = @(Get-CimInstance -Namespace root\rsop\computer -ClassName RSOP_GPO -ErrorAction Stop)
        foreach ($g in $gpos) { $gpoNames[$g.id] = $g.name }
        $gpoRights = @(Get-CimInstance -Namespace root\rsop\computer -ClassName RSOP_UserPrivilegeRight -ErrorAction Stop |
            Where-Object { $_.precedence -eq 1 -and $_.UserRight -in 'SeServiceLogonRight', 'SeDenyServiceLogonRight' })
    } catch {
        $rsopKnown = $false
        $gpoRights = @()
    }
    $gpoAllow = $gpoRights | Where-Object { $_.UserRight -eq 'SeServiceLogonRight' } | Select-Object -First 1
    $gpoDeny = $gpoRights | Where-Object { $_.UserRight -eq 'SeDenyServiceLogonRight' } | Select-Object -First 1
    $allowGpoName = if ($gpoAllow) { $n = $gpoNames[$gpoAllow.GPOID]; if ($n) { $n } else { $gpoAllow.GPOID } } else { '' }
    $denyGpoName = if ($gpoDeny) { $n = $gpoNames[$gpoDeny.GPOID]; if ($n) { $n } else { $gpoDeny.GPOID } } else { '' }

    # 3. effective rights
    $allowSids = @([SilkAuthzGroups]::Holders('SeServiceLogonRight'))
    $denySids = @([SilkAuthzGroups]::Holders('SeDenyServiceLogonRight'))

    $denied = @($holderSids | Where-Object { $denySids -contains $_ })
    if ($denied.Count -gt 0) {
        $result.Status = 'denied'
        $result.Via = (($denied | ForEach-Object { SidName $_ }) -join ', ')
        $result.Gpo = $denyGpoName
        return $result
    }
    $held = @($holderSids | Where-Object { $allowSids -contains $_ })
    if ($held.Count -gt 0) {
        $result.Status = 'ok'
        $result.Via = (($held | ForEach-Object { SidName $_ }) -join ', ')
        $result.Gpo = $allowGpoName
        return $result
    }
    if (-not $groupsKnown) {
        $result.Message = "cannot read the groups of $ServiceUser on this host ($groupError); it is not listed in 'Log on as a service' itself"
    }
    if ($gpoAllow) {
        $result.Status = 'missing_gpo'
        $result.Gpo = $allowGpoName
        return $result
    }
    if (-not $rsopKnown) {
        $result.Status = 'missing_unknown_gpo'
        return $result
    }
    if (-not $Grant) {
        $result.Status = 'missing'
        return $result
    }
    if ($DryRun) {
        $result.Status = 'would_grant'
        return $result
    }

    # 4. grant locally (LsaAddAccountRights, as services.msc does), then read it back
    try {
        [SilkAuthzGroups]::Grant($accountSid, 'SeServiceLogonRight')
    } catch {
        $result.Message = "granting 'Log on as a service' to $ServiceUser failed: $($_.Exception.Message)"
        return $result
    }
    if (@([SilkAuthzGroups]::Holders('SeServiceLogonRight')) -contains $accountSid) {
        $result.Status = 'granted'
        $result.Via = $ServiceUser
    } else {
        $result.Message = "granted 'Log on as a service' to $ServiceUser, but it is not listed afterwards"
    }
    return $result
} catch {
    $result.Status = 'error'
    $result.Message = "$($_.Exception.Message)"
    return $result
}
}

function GetLogonRightIssue {
    # Message for a host whose check did not pass, or $null when it passed.
    param ([string]$ServiceUser, $Result)
    $right = '"Log on as a service"'
    $groupsNote = if ($Result.Message) { " ($($Result.Message))" } else { '' }
    # the host reads the account's groups with a Kerberos ticket it may have cached for hours
    $staleNote = " If a group that holds the right got the account only recently, run 'klist -li 0x3e7 purge' on the host and check again."
    switch ($Result.Status) {
        'ok'          { return $null }
        'granted'     { return $null }
        'would_grant' { return $null }
        'missing' {
            return "$ServiceUser lacks $right on this host$groupsNote`: add it, or a group it is in, to that right (local security policy), or rerun with -GrantLogonRight to let the orchestrator grant it on this host.$staleNote"
        }
        'missing_gpo' {
            return "$ServiceUser lacks $right on this host$groupsNote, and Group Policy '$($Result.Gpo)' sets that right, so a local grant would be replaced at the next policy refresh and -GrantLogonRight does not grant it. Ask the AD administrator to add $ServiceUser, or a group it is in, to $right in that GPO (Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > User Rights Assignment), then run 'gpupdate /force' on the host.$staleNote"
        }
        'missing_unknown_gpo' {
            return "$ServiceUser lacks $right on this host$groupsNote, and the host's Group Policy result (RSoP) cannot be read, so the orchestrator cannot tell whether a GPO sets that right and does not grant it: add it in local security policy, or in the GPO that sets it"
        }
        'denied' {
            $where = if ($Result.Gpo) { "Group Policy '$($Result.Gpo)'" } else { 'local security policy, or the Group Policy that sets it' }
            return "$ServiceUser is in `"Deny log on as a service`" on this host (via $($Result.Via)): remove it, or the group, from that right ($where)"
        }
        default {
            return "cannot check $right for $ServiceUser on this host: $($Result.Message)"
        }
    }
}

function GetLocalAdminIssue {
    # Message for a host where the service account is not, or cannot be confirmed as, a local
    # administrator, or $null when it is one.
    param ([string]$ServiceUser, $Result)
    $fix = "Add-LocalGroupMember -Group Administrators -Member '$ServiceUser'"
    switch ($Result.Admin) {
        'yes' { return $null }
        'no' {
            return "$ServiceUser is not in the local Administrators group on this host, directly or through a group: the agent needs it to bring disks online, mount them, run VSS and write its configuration. Add it ($fix), or a group it is in, then run again"
        }
        default {
            if ($Result.Status -eq 'error') { return $null }  # the logon right check already failed this host
            return "cannot confirm that $ServiceUser is in the local Administrators group on this host: it is not a direct member and its groups could not be read ($($Result.Message)). The agent needs local admin; add it directly ($fix), then run again"
        }
    }
}

function TestServiceLogonRight {
    <#
    .SYNOPSIS
        Checks "Log on as a service" for the service account on every integrated security host.
    .DESCRIPTION
        Adds an issue to each host where the right is missing or denied, so it is not installed.
        With -Grant (the -GrantLogonRight switch) a missing right is granted where no GPO sets it;
        with -DryRun nothing is changed and such a host is reported as "would grant".
    #>
    param (
        [Parameter(Mandatory=$true)]
        [PSCustomObject]$Config,
        [Parameter(Mandatory=$false)]
        [bool]$Grant = $false,
        [Parameter(Mandatory=$false)]
        [bool]$DryRun = $false,
        [Parameter(Mandatory=$false)]
        [bool]$SkipAdminCheck = $false,
        [Parameter(Mandatory=$false)]
        [int]$MaxConcurrency = 10
    )

    $hosts = @($Config.hosts | Where-Object {
        $_.issues.Count -eq 0 -and $_.install_agent -eq $true -and $_.sql_auth -eq $ENUM_SQL_AUTH_INTEGRATED })
    if ($hosts.Count -eq 0) {
        return
    }
    $grantNote = if ($Grant -and $DryRun) { ' (-GrantLogonRight is skipped in DryRun: nothing is granted)' } elseif ($Grant) { ' (-GrantLogonRight: grant it where no GPO sets it)' } else { '' }
    InfoMessage "Checking local Administrators membership and 'Log on as a service' for the agent service account on $($hosts.Count) host(s)$grantNote..."

    $jobScript = {
        param($HostInfo, $RemoteScriptText, $Grant, $DryRun)
        try {
            $remoteParams = NewWinRMParams -HostInfo $HostInfo
            $r = Invoke-Command @remoteParams -ScriptBlock ([ScriptBlock]::Create($RemoteScriptText)) `
                                -ArgumentList "$($HostInfo.service_user)", $Grant, $DryRun -ErrorAction Stop
            return @{ Status = $r.Status; Message = $r.Message; Gpo = $r.Gpo; Via = $r.Via; Admin = $r.Admin; AdminVia = $r.AdminVia }
        } catch {
            return @{ Status = 'error'; Message = "remote check failed: $($_.Exception.Message)"; Gpo = ''; Via = ''; Admin = 'unknown'; AdminVia = '' }
        }
    }

    $resultProcessor = {
        param($JobInfo)
        $job = $JobInfo.Job
        $hostInfo = $JobInfo.Item
        $serviceUser = "$($hostInfo.service_user)"
        $result = if ($job.State -eq 'Completed') { Receive-Job -Job $job } else { $null }
        if (-not $result) {
            $stdErrOut = Receive-Job -Job $job -ErrorAction SilentlyContinue | Out-String
            $result = @{ Status = 'error'; Message = "check job $($job.State). $stdErrOut"; Gpo = ''; Via = ''; Admin = 'unknown'; AdminVia = '' }
        }
        switch ($result.Status) {
            'ok'          { InfoMessage "Host $($hostInfo.host_addr): $serviceUser has 'Log on as a service' (via $($result.Via))$(if ($result.Gpo) { ", set by Group Policy '$($result.Gpo)'" })" }
            'granted'     { ImportantMessage "Host $($hostInfo.host_addr): granted 'Log on as a service' to $serviceUser (local security policy; no GPO sets that right)" }
            'would_grant' {
                ImportantMessage "Host $($hostInfo.host_addr): DryRun: -GrantLogonRight skipped, nothing changed. $serviceUser lacks 'Log on as a service'; a run without -DryRun grants it (no GPO sets that right)"
                Add-Member -InputObject $hostInfo -MemberType NoteProperty -Name "logon_right_pending" -Value $true -Force
            }
        }
        if ($result.Admin -eq 'yes') {
            InfoMessage "Host $($hostInfo.host_addr): $serviceUser is a local administrator$(if ($result.AdminVia) { " ($($result.AdminVia))" })"
        }
        $adminIssue = GetLocalAdminIssue -ServiceUser $serviceUser -Result $result
        if ($adminIssue -and $SkipAdminCheck) {
            # the customer says the account has the access by another setup: install anyway;
            # the agent fails at start or at its first disk or VSS task if it does not
            WarningMessage "Host $($hostInfo.host_addr): -SkipAdminCheck: installing anyway, although: $adminIssue"
            Add-Member -InputObject $hostInfo -MemberType NoteProperty -Name "admin_check_skipped" -Value $true -Force
            $adminIssue = $null
        }
        foreach ($issue in @($adminIssue, (GetLogonRightIssue -ServiceUser $serviceUser -Result $result))) {
            if ($issue) {
                ErrorMessage "Host $($hostInfo.host_addr): $issue"
                $hostInfo.issues += $issue
            }
        }
        Remove-Job -Job $job -Force
    }

    $remoteText = $script:LogonRightRemoteScript.ToString()
    $jobScriptWithArgs = {
        param($hostInfo)
        & ([ScriptBlock]::Create($using:jobScript)) $hostInfo $using:remoteText $using:Grant $using:DryRun
    }
    Start-BatchJobProcessor -Items $hosts -JobScriptBlock $jobScriptWithArgs -ResultProcessor $resultProcessor -MaxConcurrency $MaxConcurrency -JobDescription "ServiceAccountCheck"

    $failed = @($hosts | Where-Object { $_.issues.Count -gt 0 })
    if ($failed.Count -gt 0) {
        ErrorMessage "SERVICE ACCOUNT CHECK FAILED on $($failed.Count) of $($hosts.Count) host(s): they will NOT be installed. Fix the account on each host as described above and run again:"
        foreach ($h in $failed) {
            ErrorMessage "  - $($h.host_addr) ($($h.service_user)): $($h.issues -join ' | ')"
        }
    } else {
        $skipped = @($hosts | Where-Object { $_.admin_check_skipped })
        $pending = @($hosts | Where-Object { $_.logon_right_pending })
        if ($skipped.Count -gt 0) {
            WarningMessage "Service account check passed on all $($hosts.Count) host(s), but local administrator is NOT confirmed on $($skipped.Count) (-SkipAdminCheck): $(($skipped | ForEach-Object { $_.host_addr }) -join ', ')"
        }
        if ($pending.Count -gt 0) {
            WarningMessage "DryRun: 'Log on as a service' is still missing on $($pending.Count) host(s); a run with -GrantLogonRight and without -DryRun grants it: $(($pending | ForEach-Object { $_.host_addr }) -join ', ')"
        }
        if ($skipped.Count -eq 0 -and $pending.Count -eq 0) {
            ImportantMessage "Service account check passed on all $($hosts.Count) host(s): local administrator and 'Log on as a service'."
        }
    }
}
#endregion LogonRight
