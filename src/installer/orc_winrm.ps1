#region WinRM
# WinRM transport used to reach a host (config key winrm_transport, or -WinRM):
#   auto  - try HTTPS (5986) first, fall back to HTTP (5985). Decided once per host by the
#           connectivity check and stored in host.winrm_resolved for all later calls.
#   https - HTTPS only.
#   http  - HTTP only (the behaviour before winrm_transport existed).
# Over HTTPS the certificate checks (CA, CN, revocation) are skipped so self-signed listener
# certificates work; Kerberos/NTLM still authenticate the user.
#
# The remote calls run inside Start-Job processes, which do not see the functions of this
# script. Start-BatchJobProcessor therefore defines NewWinRMParams and ResolveWinRMTransport
# in every job through GetWinRMJobInitScript. Keep both functions self-contained: no script
# variables, constants or logging functions.

Set-Variable -Name WINRM_TRANSPORTS -Value @('auto', 'https', 'http') -Option AllScope -Scope Script

#region NewWinRMParams
function NewWinRMParams {
    <#
    .SYNOPSIS
        Returns the connection parameters for Invoke-Command / New-PSSession to one host.
    .DESCRIPTION
        Splat the result: Invoke-Command @params -ScriptBlock {...}.
        Contains ComputerName, Credential (credentials auth only) and, for HTTPS,
        UseSSL and a SessionOption that skips the certificate checks.
    .PARAMETER HostInfo
        Host object (host_addr, host_auth, host_user, host_pass, winrm_resolved, winrm_transport).
    .PARAMETER Transport
        'https' or 'http'. Defaults to the transport resolved by the connectivity check.
    .PARAMETER OpenTimeoutMs
        Optional session open timeout in milliseconds.
    #>
    param (
        [Parameter(Mandatory=$true)]
        $HostInfo,
        [Parameter(Mandatory=$false)]
        [string]$Transport,
        [Parameter(Mandatory=$false)]
        [int]$OpenTimeoutMs = 0
    )

    if (-not $Transport) { $Transport = $HostInfo.winrm_resolved }
    # Not resolved yet: a forced transport is used as is, 'auto' falls back to HTTP
    if (-not $Transport -and $HostInfo.winrm_transport -eq 'https') { $Transport = 'https' }

    $params = @{ ComputerName = $HostInfo.host_addr }

    # Literal value of $ENUM_CREDENTIALS: constants are not available inside jobs
    if ($HostInfo.host_auth -eq 'credentials') {
        $params.Credential = New-Object System.Management.Automation.PSCredential($HostInfo.host_user, $HostInfo.host_pass)
    }

    $optionParams = @{}
    if ($OpenTimeoutMs -gt 0) { $optionParams.OpenTimeout = $OpenTimeoutMs }
    if ($Transport -eq 'https') {
        $params.UseSSL = $true
        $optionParams.SkipCACheck = $true
        $optionParams.SkipCNCheck = $true
        $optionParams.SkipRevocationCheck = $true
    }
    if ($optionParams.Count -gt 0) {
        $params.SessionOption = New-PSSessionOption @optionParams
    }
    return $params
}
#endregion NewWinRMParams

#region ResolveWinRMTransport
function ResolveWinRMTransport {
    <#
    .SYNOPSIS
        Picks the WinRM transport for one host.
    .DESCRIPTION
        For winrm_transport 'https' or 'http' returns it unchanged. For 'auto':
          1. TCP check of port 5986 (PortTimeoutMs). Refused or no answer (no listener
             or firewalled): 'http' right away, without waiting for the WinRM open
             timeout. Other errors of the check itself: go on with the probe.
          2. A trivial command over HTTPS (ProbeTimeoutMs). Success: 'https'.
             Authentication error (wrong password, locked account, access denied):
             'https' with AuthError set, so the caller reports it and does not log on
             again over HTTP (each attempt counts as a failed logon: lockout risk).
             Any other error (SSL, listener, timeout): 'http' with the HTTPS error.
        HTTP itself is not probed here: the caller's connectivity test does that.
    .OUTPUTS
        Hashtable: Transport ('https'|'http'), Reason (text for the log),
        HttpsError (or $null), AuthError (or $null).
    #>
    param (
        [Parameter(Mandatory=$true)]
        $HostInfo,
        [Parameter(Mandatory=$false)]
        [int]$ProbeTimeoutMs = 20000,
        [Parameter(Mandatory=$false)]
        [int]$PortTimeoutMs = 7000
    )

    $requested = if ($HostInfo.winrm_transport) { "$($HostInfo.winrm_transport)".ToLower() } else { 'auto' }
    if ($requested -eq 'https' -or $requested -eq 'http') {
        return @{ Transport = $requested; Reason = "winrm_transport is '$requested'"; HttpsError = $null; AuthError = $null }
    }

    # 1. Port check. Only a definite "no HTTPS here" skips the WinRM probe:
    #    - connection refused (RST) or host/network unreachable (ICMP): nothing to reach
    #      on 5986 -> HTTP at once;
    #    - no answer within PortTimeoutMs: a firewall drops the packets -> HTTP, without
    #      waiting the full WinRM timeout. 7 s leaves room for one lost SYN (Windows
    #      retransmits after 3 s), so a slow HTTPS-only host is not sent to HTTP;
    #    - any other error (IPv6 / name resolution in the check itself): run the probe.
    $portState = 'unknown'
    $tcp = $null
    try {
        $ip = $HostInfo.host_addr -as [IPAddress]
        $tcp = if ($ip) { New-Object System.Net.Sockets.TcpClient($ip.AddressFamily) } else { New-Object System.Net.Sockets.TcpClient }
        $connect = $tcp.BeginConnect($HostInfo.host_addr, 5986, $null, $null)
        if ($connect.AsyncWaitHandle.WaitOne($PortTimeoutMs, $false)) {
            $tcp.EndConnect($connect)
            $portState = 'open'
        } else {
            $portState = 'timeout'
        }
    } catch {
        $socketError = $_.Exception.InnerException
        if (-not ($socketError -is [System.Net.Sockets.SocketException])) { $socketError = $_.Exception }
        # Refused, or rejected/unroutable on the way (ICMP unreachable): no HTTPS to wait for
        $noHttps = @(
            [System.Net.Sockets.SocketError]::ConnectionRefused,
            [System.Net.Sockets.SocketError]::HostUnreachable,
            [System.Net.Sockets.SocketError]::NetworkUnreachable,
            [System.Net.Sockets.SocketError]::TimedOut
        )
        if ($socketError -is [System.Net.Sockets.SocketException] -and $noHttps -contains $socketError.SocketErrorCode) {
            $portState = "$($socketError.SocketErrorCode)"
        }
    } finally {
        if ($tcp) { $tcp.Close() }
    }
    if ($portState -ne 'open' -and $portState -ne 'unknown') {
        $httpsError = switch ($portState) {
            'ConnectionRefused' { 'HTTPS (5986) connection refused' }
            'timeout'           { "HTTPS (5986) no answer within $PortTimeoutMs ms" }
            default             { "HTTPS (5986) not reachable: $portState" }
        }
        return @{ Transport = 'http'; Reason = $httpsError; HttpsError = $httpsError; AuthError = $null }
    }

    # 2. WinRM probe over HTTPS
    $probe = NewWinRMParams -HostInfo $HostInfo -Transport 'https' -OpenTimeoutMs $ProbeTimeoutMs
    try {
        Invoke-Command @probe -ScriptBlock { 1 } -ErrorAction Stop | Out-Null
        return @{ Transport = 'https'; Reason = 'HTTPS (5986) connected'; HttpsError = $null; AuthError = $null }
    } catch {
        $httpsError = ("$($_.Exception.Message)" -split "`r?`n")[0].Trim().TrimEnd('.')
        # Win32 codes: 5 access denied, 1326 logon failure, 1327 account restriction,
        # 1329 logon hours, 1330 password expired, 1331 account disabled, 1909 locked out
        $authCodes = @(5, 1326, 1327, 1329, 1330, 1331, 1909)
        $errorCode = $_.Exception.ErrorCode
        $authPattern = 'Access is denied|logon failure|user name or password is incorrect|' +
            'unknown user name|bad password|account .*(locked|disabled|expired)|password .*expired|' +
            'credentials .*(rejected|invalid)'
        if (($errorCode -is [int] -and $authCodes -contains $errorCode) -or $httpsError -match $authPattern) {
            $authError = "$httpsError. Not retried over HTTP; if the credentials work over HTTP, set winrm_transport to http"
            return @{ Transport = 'https'; Reason = "HTTPS (5986) authentication failed: $authError"; HttpsError = $httpsError; AuthError = $authError }
        }
        return @{ Transport = 'http'; Reason = "HTTPS (5986) failed: $httpsError"; HttpsError = $httpsError; AuthError = $null }
    }
}
#endregion ResolveWinRMTransport

#region GetWinRMJobInitScript
function GetWinRMJobInitScript {
    # Start-Job -InitializationScript that defines the WinRM helpers inside a job process
    $definitions = foreach ($name in @('NewWinRMParams', 'ResolveWinRMTransport')) {
        "function global:$name {`n$((Get-Command -Name $name -CommandType Function).Definition)`n}"
    }
    return [ScriptBlock]::Create($definitions -join "`n")
}
#endregion GetWinRMJobInitScript

#region ApplyWinRMTransportSetting
function ApplyWinRMTransportSetting {
    <#
    .SYNOPSIS
        Sets and validates winrm_transport on every host.
    .DESCRIPTION
        Precedence: -WinRM on the command line, then the host entry, then common, then 'auto'.
        Returns $false if a host has an invalid value.
    #>
    param (
        [Parameter(Mandatory=$true)]
        [Array]$HostEntries,
        [Parameter(Mandatory=$false)]
        [string]$Override
    )

    foreach ($hostInfo in $HostEntries) {
        $value = if ($Override) { $Override } elseif ($hostInfo.winrm_transport) { "$($hostInfo.winrm_transport)" } else { 'auto' }
        $value = $value.ToLower()
        if ($WINRM_TRANSPORTS -notcontains $value) {
            ErrorMessage "Host '$($hostInfo.host_addr)' has invalid winrm_transport '$value'. Must be one of: $($WINRM_TRANSPORTS -join ', ')."
            return $false
        }
        Add-Member -InputObject $hostInfo -MemberType NoteProperty -Name "winrm_transport" -Value $value -Force
    }
    return $true
}
#endregion ApplyWinRMTransportSetting
#endregion WinRM
