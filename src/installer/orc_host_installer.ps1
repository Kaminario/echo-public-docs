<#
.SYNOPSIS
    Installs Silk Echo components (Node Agent and VSS Provider) on a remote host.

.DESCRIPTION
    This PowerShell script installs the Silk Node Agent and Silk VSS Provider service on a remote Windows host.
    It connects to Silk Flex to register the host, downloads the required installers, and performs the installation
    with the provided configuration parameters.

    The script requires administrative privileges and assumes that all necessary prerequisites are in place.

.PARAMETER FlexIP
    The IP address of the Silk Flex server.

.PARAMETER FlexToken
    The authentication token for accessing the Silk Flex API.

.PARAMETER DBConnectionString
    The SQL Server connection string for the Silk Node Agent.

.PARAMETER SilkAgentPath
    The local file path to the Silk Node Agent installer.

.PARAMETER SilkVSSPath
    The local file path to the Silk VSS Provider installer.

.PARAMETER SDPId
    The SDP (Silk Data Platform) identifier.

.PARAMETER SDPUsername
    The username for SDP authentication.

.PARAMETER SDPPassword
    The password for SDP authentication.

.PARAMETER MountPointsDirectory
    The directory where mount points for the Silk Node Agent will be created.

.PARAMETER DirectoryToInstall
    The target directory for the installers. This parameter will be passed to both the SilkAgent installer (using /D flag) and VSS installer (using /DIR flag).

.PARAMETER DryRun
    Perform validation and connectivity tests without actually installing the components.
    When enabled, the script will verify downloads, connections, and prerequisites but skip the actual installation steps.

.EXAMPLE
    .\orc_host_installer.ps1 -FlexIP "10.0.0.1" -FlexToken "abc123" -DBConnectionString "server=localhost;..." -SilkAgentPath "C:\Temp\SilkInstallers\agent-installer.exe" -SilkVSSPath "C:\Temp\SilkInstallers\vss-installer.exe" -SDPId "d9b601" -SDPUsername "admin" -SDPPassword "password"

    Installs Silk Echo components with the specified parameters.

.EXAMPLE
    .\orc_host_installer.ps1 -FlexIP "10.0.0.1" -FlexToken "abc123" -DBConnectionString "server=localhost;..." -SilkAgentPath "C:\Temp\SilkInstallers\agent-installer.exe" -SilkVSSPath "C:\Temp\SilkInstallers\vss-installer.exe" -SDPId "d9b601" -SDPUsername "admin" -SDPPassword "password" -DryRun

    Performs validation and connectivity tests without installing the components.

.NOTES
    File Name      : orc_host_installer.ps1
    Author         : Silk.us, Inc.
    Prerequisite   : PowerShell version 5 or higher, Administrator privileges
    Copyright      : (c) 2024 Silk.us, Inc.

.INPUTS
    String parameters for configuration and authentication.

.OUTPUTS
    Installation status messages and logs.

.FUNCTIONALITY
    Remote installation, System administration, Silk Echo deployment
#>

# PowerShell script to install Echo on a remote host
# This script assumes you have the necessary permissions and prerequisites in place.
# It installs the Silk Node Agent and the Silk VSS Provider service.
# Make sure to run this script with administrative privileges.

param (
    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$ConfigJson
)

# Parse JSON configuration
try {
    $Config = $ConfigJson | ConvertFrom-Json
} catch {
    # Not $_ and no rethrow: on Windows PowerShell 5.1 the error holds the whole JSON, secrets included
    throw "Failed to parse ConfigJson parameter (not valid JSON)"
}

# Extract parameters from config
$FlexIP = $Config.flex_host_ip
$FlexToken = $Config.flex_access_token
$DBConnectionString = $Config.sql_connection_string
$SqlAuth = if ($Config.sql_auth) { "$($Config.sql_auth)" } else { "sql" }
$ServiceUser = $Config.service_user
$ServicePassword = $Config.service_password
$AgentLocalSystem = [bool]$Config.agent_local_system
$SilkAgentPath = $Config.agent_path
$SilkVSSPath = $Config.vss_path
$SDPId = $Config.sdp_id
$SDPUsername = $Config.sdp_username
$SDPPassword = $Config.sdp_password
$MountPointsDirectory = $Config.mount_points_directory
$DirectoryToInstall = $Config.install_to_directory
$DryRun = [switch]$Config.is_dry_run
$InstallAgent = [bool]$Config.install_agent
$InstallVSS = [bool]$Config.install_vss
$UpgradeMode = [bool]$Config.upgrade_mode

# print info about params
Write-Host "Parameters:"
Write-Host "  FlexIP: $FlexIP"
Write-Host "  DryRun: $DryRun"
Write-Host "  SilkAgentPath: $SilkAgentPath"
Write-Host "  SilkVSSPath: $SilkVSSPath"
Write-Host "  InstallAgent: $InstallAgent"
Write-Host "  InstallVSS: $InstallVSS"
Write-Host "  DirectoryToInstall: $DirectoryToInstall"
Write-Host "  UpgradeMode: $UpgradeMode"
Write-Host "  SqlAuth: $SqlAuth"
if ($SqlAuth -eq "integrated") {
    Write-Host "  ServiceUser: $ServiceUser"
}


if ($DebugPreference -eq 'Continue' -or $VerbosePreference -eq 'Continue') {
    Write-Host "Debug and Verbose output enabled."
    $DebugPreference = 'Continue'
    $VerbosePreference = 'Continue'
} else {
    Write-Host "Debug and Verbose output disabled."
    $DebugPreference = 'SilentlyContinue'
    $VerbosePreference = 'SilentlyContinue'
}

# suppress progress bar
$ProgressPreference = 'SilentlyContinue'


# ErrorMessage, InfoMessage, DebugMessage, WarningMessage
. ./orc_logging_on_host.ps1
# SkipCertificateCheck
. ./orc_security.ps1
# CallSelfCertEndpoint, CallSDPApi, CallFlexApi
. ./orc_web_client.ps1
# Constants for installer
. ./orc_constants_installer.ps1
# GetMSSQLHostPorts
. ./orc_mssql_discovery.ps1

# global variables
# ============================================================================

# Create SDP credential from passed parameters (only if installing VSS)
if ($InstallVSS -and $SDPUsername -and $SDPPassword) {
    $SDPCredential = New-Object System.Management.Automation.PSCredential($SDPUsername, (ConvertTo-SecureString $SDPPassword -AsPlainText -Force))
} else {
    $SDPCredential = $null
}

Set-Variable -Name SDPCredential -Value $SDPCredential -Scope Global
Set-Variable -Name IsDryRun -Value $DryRun.IsPresent -Scope Global
Set-Variable -Name InstallAgent -Value $InstallAgent -Scope Global
Set-Variable -Name InstallVSS -Value $InstallVSS -Scope Global
Set-Variable -Name UpgradeMode -Value $UpgradeMode -Scope Global
# read by Sanitize (orc_logging_on_host.ps1) to redact the service account password
Set-Variable -Name ServicePassword -Value $ServicePassword -Scope Global
Set-Variable -Name AgentInstallationLogPath -Scope Global
Set-Variable -Name SVSSInstallationLogPath -Scope Global
Set-Variable -Name HostID -Value "$(hostname)" -Scope Global
Set-Variable -Name FlexToken -Value $FlexToken -Scope Global

$SilkAgentDirectory = Split-Path -Path $SilkAgentPath -Parent
Set-Variable -Name AgentInstallationLogPath -Value "$SilkAgentDirectory\install.log" -Scope Global
$SilkVSSDirectory = Split-Path -Path $SilkVSSPath -Parent
Set-Variable -Name SVSSInstallationLogPath -Value "$SilkVSSDirectory\SilkVSSProviderInstall.log" -Scope Global

DebugMessage "Agent installation log path: $AgentInstallationLogPath"
DebugMessage "SVSS installation log path: $SVSSInstallationLogPath"


#region TestFlexConnectivity
function TestFlexConnectivity {
    param (
        [string]$FlexIP,
        [string]$FlexToken
    )
    $ApiEndpoint = '/api/v2/flex/info'
    try {
        $response = CallFlexApi -FlexIP $FlexIP -FlexToken $FlexToken -ApiEndpoint $ApiEndpoint -HttpMethod "GET" -RequestBody $null
        if ($response.StatusCode -eq 200) {
            return $true
        } else {
            ErrorMessage "Failed to call Flex API at $flexApiUrl. Status code: $($response.StatusCode)"
            return $false
        }
    } catch {
        ErrorMessage "Error connecting to Flex: $_"
        return $false
    }
    return $false
}
#endregion TestFlexConnectivity


#region RegisterHostAtFlex
function RegisterHostAtFlex {
    param (
        [string]$FlexIP,
        [string]$FlexToken
    )
    InfoMessage "Registering host at Flex... $HostID"


    $ApiEndpoint = "/api/hostess/v1/hosts/${HostID}"

    InfoMessage "Unregister if exists"
    $response = CallFlexApi -FlexIP $FlexIP -FlexToken $FlexToken -ApiEndpoint $ApiEndpoint -HttpMethod "DELETE" -RequestBody $null
    if ($response.StatusCode -ne 204) {
        ErrorMessage "Failed to unregister host at Flex. Status code: $($response.StatusCode)"
        return ""
    }

    # Register the host at Flex with hostname and db_vendor, hostname like it return from pwsh hostname (not $env:COMPUTERNAME because it is always UPPERCASE)
    $RequestBody = @{
        "db_vendor" = "mssql"
    } | ConvertTo-Json

    try {
        $response = CallFlexApi -FlexIP $FlexIP -FlexToken $FlexToken -ApiEndpoint $ApiEndpoint -HttpMethod "PUT" -RequestBody $RequestBody
        DebugMessage "Response from Flex API: $($response.StatusCode) - $($response.StatusDescription)"
        if ($response.StatusCode -eq 201) {
            #read token from response and return it { "host_id": "string", "db_vendor": "mssql", "token": "string"}
            $responseContent = $response.Content | ConvertFrom-Json
            $token = $responseContent.token
            InfoMessage "Successfully registered host at Flex as $HostID."
            return $token
        } else {
            ErrorMessage "Failed to register host at Flex. Status code: $($response)"
            return ""
        }
    } catch {
        ErrorMessage "Error registering host at Flex: $_"
        return ""
    }
}
#endregion RegisterHostAtFlex

#region createAndTestConnectionString
function createAndTestConnectionString {
    param (
        [string]$DBConnectionString
    )

    # Parse input connection string
    $baseParams = @{}
    $DBConnectionString = $DBConnectionString.Trim()
    $parts = $DBConnectionString -split ';'
    foreach ($part in $parts) {
        if ($part.Trim()) {
            $key, $value = $part -split '=', 2
            $baseParams[$key.Trim()] = $value.Trim()
        }
    }

    # Set application name to SilkAgent
    $baseParams['Application Name'] = 'SilkAgent'

    # currently we support only credentials authentication and will failed if there is no User ID and Password
    if (-not $baseParams.ContainsKey('User ID') -or -not $baseParams.ContainsKey('Password')) {
        ErrorMessage "Connection string must include User ID and Password for SQL authentication"
        return $null
    }

    # If Server is already specified, test that connection first
    if ($baseParams.ContainsKey('Server') -and $baseParams['Server'] -ne '') {
        $connectionStringParts = $baseParams.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }
        $connectionString = [string]::Join(';', $connectionStringParts)

        InfoMessage "Testing provided server: $($baseParams['Server'])"
        if (TestSQLConnection -ConnectionString $connectionString) {
            InfoMessage "Successfully connected to provided server"
            return $connectionString
        } else {
            WarningMessage "Failed to connect to provided server, will try auto-discovery"
        }
    }

    # Auto-discover SQL Server instances and test each one
    $discoveredServers = GetMSSQLHostPorts
    if ($discoveredServers.Count -eq 0) {
        ErrorMessage "No SQL Server instances discovered. Please ensure SQL Server is running."
        return $null
    }

    InfoMessage "Testing $($discoveredServers.Count) discovered SQL Server endpoints..."

    foreach ($serverEndpoint in $discoveredServers) {
        $testParams = $baseParams.Clone()
        $testParams['Server'] = $serverEndpoint

        $connectionStringParts = $testParams.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }
        $connectionString = [string]::Join(';', $connectionStringParts)

        InfoMessage "Testing connection to: $serverEndpoint"
        if (TestSQLConnection -ConnectionString $connectionString) {
            InfoMessage "Successfully connected to SQL Server at: $serverEndpoint"
            return $connectionString
        }
    }

    ErrorMessage "Failed to connect to any discovered SQL Server instances"
    return $null
}
#endregion createAndTestConnectionString


#region TestSQLConnection
function TestSQLConnection {
    param (
        [string]$ConnectionString
    )
    try {
        $sqlConnection = New-Object System.Data.SqlClient.SqlConnection($ConnectionString)
        $sqlConnection.Open()
        $sqlConnection.Close()
        return $true
    } catch {
        DebugMessage "Connection failed: $($_.Exception.Message)"
        return $false
    }
}
#endregion TestSQLConnection


#region PrintAgentInstallationLog
function PrintAgentInstallationLog {
    InfoMessage "======== Agent Installation Log ========"
    if (Test-Path -Path $AgentInstallationLogPath) {
        $logContent = Get-Content -Path $AgentInstallationLogPath
        foreach ($line in $logContent) {
            InfoMessage $line
        }
    } else {
        InfoMessage "No installation log found at $AgentInstallationLogPath"
    }
    InfoMessage "======== End Agent Installation Log ========"
}
#endregion PrintAgentInstallationLog


#region PrintSVSSInstallationLog
function PrintSVSSInstallationLog {
    InfoMessage "======== SVSS Installation Log ========"
    if (Test-Path -Path $SVSSInstallationLogPath) {
        $logContent = Get-Content -Path $SVSSInstallationLogPath
        foreach ($line in $logContent) {
            InfoMessage $line
        }
    } else {
        InfoMessage "No installation log found at $SVSSInstallationLogPath"
    }
    InfoMessage "======== End SVSS Installation Log ========"
}
#endregion PrintSVSSInstallationLog


#region CleanupInstallerFiles
function CleanupInstallerFiles {
    # Remove all files in the directory including the directory itself
    # if install_agent is true remove SilkAgentDirectory

    if ($InstallAgent -and (Test-Path -Path $SilkAgentDirectory)) {
        try {
            Remove-Item -Path $SilkAgentDirectory -Recurse -Force
            InfoMessage "Cleaned up installer files in directory: $SilkAgentDirectory"
        } catch {
            WarningMessage "Failed to cleanup installer files in directory $SilkAgentDirectory`: $_"
        }
    }
    if ($InstallVSS -and (Test-Path -Path $SilkVSSDirectory)) {
        try {
            Remove-Item -Path $SilkVSSDirectory -Recurse -Force
            InfoMessage "Cleaned up installer files in directory: $SilkVSSDirectory"
        } catch {
            WarningMessage "Failed to cleanup installer files in directory $SilkVSSDirectory`: $_"
        }
    }
}
#endregion CleanupInstallerFiles

#region EscapePowershellParameter
function EscapePowershellParameter {
    param (
        [string]$Parameter
    )
    # Spaces and special characters should be handled by PowerShell automatically, but we can ensure they are escaped
    $escapedParameter = $Parameter -replace '([;,])', '`$1'
    return $escapedParameter
}
#endregion EscapePowershellParameter

#region StartProcessWithTimeout
function StartProcessWithTimeout {
    param (
        [Parameter(Mandatory=$true)]
        [string]$FilePath,

        [Parameter(Mandatory=$true)]
        [array]$ArgumentList,

        [Parameter(Mandatory=$false)]
        [int]$TimeoutSeconds = 90,

        [Parameter(Mandatory=$true)]
        [string]$ProcessName
    )

    InfoMessage "Starting installation of $ProcessName from $FilePath with timeout of $TimeoutSeconds seconds"
    try {
        # Convert ArgumentList array to JSON string for safe job parameter passing
        $argsJson = $ArgumentList | ConvertTo-Json -Compress

        # Start installation process with timeout
        $installJob = Start-Job -ScriptBlock {
            param($InstallerPath, $ArgsJson)
            try {
                # Convert JSON back to array
                $Args = $ArgsJson | ConvertFrom-Json
                # Ensure it's an array even if single element
                if ($Args -is [string]) {
                    $Args = @($Args)
                }
                $process = Start-Process -FilePath $InstallerPath -ArgumentList $Args -Wait -NoNewWindow -PassThru
                Write-Host "Process completed with exit code: $($process.ExitCode)"
                return $process.ExitCode
            } catch {
                Write-Error "Process failed: $_"
                return 999
            }
        } -ArgumentList $FilePath, $argsJson

        DebugMessage "Started job with ID $($installJob.Id) for $ProcessName installation"

        # Wait for job completion with timeout
        $waitResult = $installJob | Wait-Job -Timeout $TimeoutSeconds

        if ($waitResult) {
            # Job completed within timeout
            $exitCode = Receive-Job -Job $installJob
            Remove-Job -Job $installJob -Force
            InfoMessage "$ProcessName installation completed with exit code [$exitCode]"
            return @{
                Success = ($exitCode -eq 0)
                Reason = "Completed"
                ExitCode = $exitCode
                ProcessName = $ProcessName
            }
        } else {
            # Installation timed out
            ErrorMessage "$ProcessName installation timed out after $TimeoutSeconds seconds"
            Stop-Job -Job $installJob -ErrorAction SilentlyContinue
            Remove-Job -Job $installJob -Force -ErrorAction SilentlyContinue
            return @{
                Success = $false
                Reason = "Timeout"
                TimeoutSeconds = $TimeoutSeconds
                ProcessName = $ProcessName
            }
        }
    } catch {
        ErrorMessage "Error installing $ProcessName`: $_"
        return @{
            Success = $false
            Reason = "Error"
            ErrorMessage = $_.Exception.Message
            ProcessName = $ProcessName
        }
    }
}
#endregion StartProcessWithTimeout

#region QuoteInstallerValue
function QuoteInstallerValue {
    # Quotes a value for an agent installer option (NSIS GetOptions takes ' or ` quotes).
    # Returns $null if the value contains both quote characters.
    param (
        [string]$Value
    )
    if (-not $Value.Contains("'")) {
        return "'$Value'"
    }
    if (-not $Value.Contains('`')) {
        return '`' + $Value + '`'
    }
    return $null
}
#endregion QuoteInstallerValue

#region createIntegratedConnectionString
function createIntegratedConnectionString {
    <#
    .SYNOPSIS
        Builds the integrated security connection string, without testing it.

    .DESCRIPTION
        Keeps Server when the configuration sets it (sql_server); otherwise takes the first
        endpoint found on the host (localhost first). The connection is not tested: this
        session runs as the WinRM account, while the agent connects as its service account.
    #>
    param (
        [string]$DBConnectionString
    )

    $params = [ordered]@{}
    foreach ($part in ($DBConnectionString.Trim() -split ';')) {
        if ($part.Trim()) {
            $key, $value = $part -split '=', 2
            $params[$key.Trim()] = $value.Trim()
        }
    }
    $params['Integrated Security'] = 'true'
    $params['Application Name'] = 'SilkAgent'

    if (-not $params['Server']) {
        $discoveredServers = @(GetMSSQLHostPorts)
        if ($discoveredServers.Count -eq 0) {
            ErrorMessage "No SQL Server instances discovered. Set sql_server in the configuration."
            return $null
        }
        $ports = @($discoveredServers | ForEach-Object { ($_ -split ',')[-1] } | Select-Object -Unique)
        if ($ports.Count -gt 1) {
            WarningMessage "SQL Server listens on several ports ($($ports -join ', ')). Using $($discoveredServers[0]); set sql_server to pick another instance."
        }
        $params['Server'] = $discoveredServers[0]
        InfoMessage "Discovered SQL Server endpoint: $($params['Server'])"
    } elseif ($params['Server'] -notmatch '\\') {
        # sql_server is not tested here (see above): warn when no SQL Server on this host listens on its port
        $port = if ($params['Server'] -match ',\s*(\d+)\s*$') { $Matches[1] } else { '1433' }
        $discoveredPorts = @(GetMSSQLHostPorts | ForEach-Object { ($_ -split ',')[-1].Trim() } | Select-Object -Unique)
        if ($discoveredPorts.Count -gt 0 -and $discoveredPorts -notcontains $port) {
            WarningMessage "sql_server '$($params['Server'])': no SQL Server on this host listens on port $port (found: $($discoveredPorts -join ', ')). The agent will connect to it as set; check sql_server."
        }
    }

    $parts = $params.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }
    return [string]::Join(';', $parts)
}
#endregion createIntegratedConnectionString

#region WaitAgentServiceRunning
function WaitAgentServiceRunning {
    <#
    .SYNOPSIS
        Waits until the Silk-Agent service runs. Returns $null, or an error message.
    #>
    param (
        [int]$TimeoutSeconds = 30
    )
    $serviceName = "Silk-Agent"
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($service -and $service.Status -eq 'Running') {
            # the agent reports Running before it reads its config: it must still run a few seconds later
            Start-Sleep -Seconds 5
            $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            if ($service -and $service.Status -eq 'Running') {
                InfoMessage "Service $serviceName is running"
                return $null
            }
        }
        Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)

    $status = if ($service) { $service.Status } else { "not installed" }
    $message = "Service $serviceName is not running after install (status: $status)."
    if ($SqlAuth -eq "integrated" -and "$ServiceUser".EndsWith('$')) {
        $message += " Check that the gMSA $ServiceUser is installed on this host (Test-ADServiceAccount), is a local administrator, has the 'Log on as a service' right (local policy, or the GPO that sets it), and has a SQL Server login."
    } elseif ($SqlAuth -eq "integrated") {
        $message += " Check that the password of $ServiceUser is right (no leading or trailing spaces), and that it is a local administrator, has the 'Log on as a service' right, and has a SQL Server login."
    }
    ErrorMessage $message
    return $message
}
#endregion WaitAgentServiceRunning

#region GetAgentInstallerRefusal
function GetAgentInstallerRefusal {
    # Message for a non-zero agent installer exit code, with the "error:" lines of its install.log.
    # Exit code 2: the installer refused (bad account form, wrong password, no logon right,
    # SQL connection failed, gMSA not usable on this host) (a check before the service is replaced leaves it unchanged).
    param (
        [Parameter(Mandatory=$false)]
        $ExitCode
    )
    $reasons = @()
    if (Test-Path -Path $AgentInstallationLogPath) {
        $reasons = @(Get-Content -Path $AgentInstallationLogPath |
            Where-Object { $_ -match '(?i)\berror:' } |
            ForEach-Object { $_.Trim() } |
            Select-Object -Last 5)
    }
    $what = if ("$ExitCode" -eq "2") { "the agent installer refused the installation (exit code 2)" } else { "the agent installer failed with exit code $ExitCode" }
    if ($reasons.Count -gt 0) {
        return "Silk Node Agent: $what. $($reasons -join ' | ')"
    }
    return "Silk Node Agent: $what. See $AgentInstallationLogPath"
}
#endregion GetAgentInstallerRefusal

#region InstallSilkNodeAgent
function InstallSilkNodeAgent {
    param (
        [string]$InstallerFilePath,
        [string]$SQLConnectionString,
        [string]$FlexIP,
        [string]$AgentToken,
        [string]$MountPointsDirectory,
        [string]$InstallDir,
        [string]$ServiceUser = "",
        [string]$ServicePassword = "",
        [bool]$LocalSystem = $false
    )
    InfoMessage "InstallSilkNodeAgent: executable $InstallerFilePath"
    # execute InstallerFilePath
    if (-not (Test-Path -Path $InstallerFilePath)) {
        InfoMessage "Installer file not found at $InstallerFilePath. Exiting script."
        return $false
    }
    # pass argumnets as /DbConnStr='"$sqlConn"'
    InfoMessage "Building arguments with SQLConnectionString='$SQLConnectionString', FlexIP='$FlexIP', AgentToken='[REDACTED]', MountPointsDirectory='$MountPointsDirectory', InstallDir='$InstallDir'"
    $arguments = @(
        '/S', # Silent installation
        "/DbConnStr='$SQLConnectionString'",
        "/FlexHost='$FlexIP'",
        "/Token='$AgentToken'",
        "/MountPointsDirectory='$MountPointsDirectory'"
    )

    # Add /D parameter if InstallDir is provided
    if ($InstallDir -and $InstallDir.Trim() -ne "") {
        $arguments += "/Directory='$InstallDir\SilkAgent'"
    }

    # Integrated security: the agent service runs as ServiceUser
    if ($ServiceUser -and $ServiceUser.EndsWith('$')) {
        # gMSA: no /ServicePassword; the installer checks the gMSA and "Log on as a service" (it does not grant it)
        InfoMessage "Agent service account: gMSA $ServiceUser (integrated security)"
        $arguments += @(
            '/UseIntegratedSecurity',
            "/ServiceUser='$ServiceUser'"
        )
    } elseif ($ServiceUser) {
        $quotedPassword = QuoteInstallerValue -Value $ServicePassword
        if (-not $ServicePassword -or -not $quotedPassword) {
            return @{
                Success = $false
                Reason = "Error"
                Message = "The service account password is empty or contains both ' and `` characters; the agent installer cannot take it"
            }
        }
        InfoMessage "Agent service account: $ServiceUser (integrated security)"
        $arguments += @(
            '/UseIntegratedSecurity',
            "/ServiceUser='$ServiceUser'",
            "/ServicePassword=$quotedPassword"
        )
    } elseif ($LocalSystem) {
        # SQL login: run the service as Local System, also when it ran as a user or gMSA before
        InfoMessage "Agent service account: Local System"
        $arguments += '/LocalSystem'
    }
    DebugMessage "Arguments array: $($arguments -join ' ')"

    # Run installation with timeout
    $installResult = StartProcessWithTimeout `
                        -FilePath $InstallerFilePath `
                        -ArgumentList $arguments `
                        -TimeoutSeconds $INTERNAL_INSTALL_TIMEOUT_SECONDS `
                        -ProcessName "Silk Node Agent"

    if (-not $installResult.Success) {
        # Return detailed failure information to caller
        return @{
            Success = $false
            Reason = $installResult.Reason
            Details = $installResult
            Message = switch ($installResult.Reason) {
                "Timeout" { "Silk Node Agent installation timed out after $($installResult.TimeoutSeconds) seconds" }
                "Error" { "Silk Node Agent installation failed with error: $($installResult.ErrorMessage)" }
                "Completed" { GetAgentInstallerRefusal -ExitCode $installResult.ExitCode }
                default { "Silk Node Agent installation failed" }
            }
        }
    }

    # error handling

    InfoMessage "Silk Node Agent installation completed. Checking installation log at $AgentInstallationLogPath"

    # test log file do not contain "error"
    # if "Installation process succeeded." in log means we are ok
    if (Test-Path -Path $AgentInstallationLogPath) {
        $logContent = Get-Content -Path $AgentInstallationLogPath
        $successMsgFound = $false
        if ($logContent -match "Installation process succeeded.") {
            $successMsgFound = $true
        }
        if (-not $successMsgFound -and $logContent -match "(?i)error") {
            ErrorMessage "Installation log contains errors. Please check the log file at $AgentInstallationLogPath"
            return @{
                Success = $false
                Reason = "LogError"
                Message = "Silk Node Agent installation log contains errors. Check $AgentInstallationLogPath."
                LogPath = $AgentInstallationLogPath
            }
        } else {
            DebugMessage "Silk Node Agent installed successfully."
            return @{
                Success = $true
                Reason = "Completed"
                Message = "Silk Node Agent installed successfully"
                ExitCode = $installResult.ExitCode
            }
        }
    } else {
        ErrorMessage "Installation log file not found at $AgentInstallationLogPath. Installation may have failed."
        return @{
            Success = $false
            Reason = "LogNotFound"
            Message = "Installation log file not found at $AgentInstallationLogPath"
            LogPath = $AgentInstallationLogPath
        }
    }
}
#endregion InstallSilkNodeAgent


#region GetSDPInfo
function GetSDPInfo {
    # we should have sdp floating ip, username and password for vss provider
    param (
        [string]$FlexIP,
        [string]$FlexToken,
        [string]$SDPID = ""
    )
    $ApiEndpoint = '/api/v1/pages/dashboard'
    try {
        $response = CallFlexApi -FlexIP $FlexIP -FlexToken $FlexToken -ApiEndpoint $ApiEndpoint -HttpMethod "GET" -RequestBody $null
        if ($response.StatusCode -ne 200) {
            ErrorMessage "Failed to get SDP info from Flex. Status code: $($response.StatusCode)"
            return $null
        }

        $responseContent = $response.Content | ConvertFrom-Json
        if (-not $responseContent.k2xs) {
            ErrorMessage "No k2xs found in the response from Flex."
            return $null
        }

        if (-not $SDPID) {
            # if SDPID not provided, take the first k2x id
            $SDPID = $responseContent.k2xs[0].id
            InfoMessage "No SDP ID provided. Using first k2x ID: $SDPID"
        }

        # case insensitive search for k2x with given SDPID
        $SDPID = $SDPID.ToLower()
        DebugMessage "Searching for k2x with ID: $SDPID"
        $k2x = $responseContent.k2xs | Where-Object { $_.id.ToLower() -eq $SDPID }
        if (-not $k2x) {
            ErrorMessage "No k2x found with ID $SDPID in the response from Flex."
            return $null
        }

        $sdpInfo = @{
            "id" = $k2x.id
            "version" = $k2x.version
            "mc_floating_ip" = $k2x.mc_floating_ip
            "mc_https_port" = $k2x.mc_https_port
            "credentials" = $null
        }

        DebugMessage "Found k2x with ID $($sdpInfo.id) and version $($sdpInfo.version)"
        return $sdpInfo
    } catch {
        ErrorMessage "Error getting SDP info from Flex: $_"
        return $null
    }
}
#endregion GetSDPInfo


#region ValidateSDPConnection
function ValidateSDPConnection {
    param (
        [string]$SDPHost,
        [string]$SDPPort,
        [System.Management.Automation.PSCredential]$Credential
    )
    $ApiEndpoint = 'system/state'
    DebugMessage "Validating SDP connection for username: $($Credential.UserName)"
    $response = CallSDPApi -SDPHost $SDPHost -SDPPort $SDPPort -ApiEndpoint $ApiEndpoint -Credential $Credential
    if (-not $response) {
        ErrorMessage "Failed to call SDP API at https://${SDPHost}:${SDPPort}/api/v2/$ApiEndpoint"
        return $false
    }

    return $true
}
#endregion ValidateSDPConnection


#region InstallSilkVSSProvider
function InstallSilkVSSProvider {
    param (
        [string]$InstallerFilePath,
        [string]$SDPID,
        [string]$SDPHost,
        [string]$SDPPort,
        [System.Management.Automation.PSCredential]$Credential,
        [string]$InstallDir
    )
    InfoMessage "Installing Silk VSS Provider from $InstallerFilePath"
    # execute InstallerFilePath
    if (-not (Test-Path -Path $InstallerFilePath)) {
        InfoMessage "Installer file not found at $InstallerFilePath. Exiting script."
        return $false
    }

    $arguments = @(
        '/VERYSILENT',
        "/external_ip=$SDPHost",
        "/host_name=$(hostname)",
        "/username=$($Credential.UserName)",
        "/password=$($Credential.GetNetworkCredential().Password)",
        "/log_level_provider=info",
        "/log_level_json=info",
        "/log_level_configurator=info",
        '/check_vg_full=false',
        '/snap_prefix=snap',
        '/retention_policy=Best_Effort_Retention',
        "/LOG=$SVSSInstallationLogPath"
    )

    # Add /DIR parameter if InstallDir is provided
    if ($InstallDir -and $InstallDir.Trim() -ne "") {
        $arguments += "/DIR=$InstallDir\SilkVSS"
    }

    InfoMessage "Silk VSS Provider installation arguments: $arguments"

    # Run installation with timeout
    $installResult = StartProcessWithTimeout `
                        -FilePath $InstallerFilePath `
                        -ArgumentList $arguments `
                        -TimeoutSeconds $INTERNAL_INSTALL_TIMEOUT_SECONDS `
                        -ProcessName "Silk VSS"

    if (-not $installResult.Success) {
        InfoMessage "Silk VSS Provider installation failed. $($installResult | Out-String)"
        # Return detailed failure information to caller
        return @{
            Success = $false
            Reason = $installResult.Reason
            Details = $installResult
            Message = switch ($installResult.Reason) {
                "Timeout" { "Silk VSS Provider installation timed out after $($installResult.TimeoutSeconds) seconds" }
                "Error" { "Silk VSS Provider installation failed with error: $($installResult.ErrorMessage)" }
                default { "Silk VSS Provider installation failed" }
            }
        }
    }

    # error handling
    InfoMessage "Silk VSS Provider installation completed. Checking installation log at $SVSSInstallationLogPath"

    # test log file do not contain "error"
    if (Test-Path -Path $SVSSInstallationLogPath) {
        $logContent = Get-Content -Path $SVSSInstallationLogPath
        $successMsgFound = $false
        if ($logContent -match "Installation process succeeded.") {
            $successMsgFound = $true
        }
        # split log content into lines and find all lines containing "error" or "out of memory" (case insensitive)
        if ( -not $successMsgFound -and $logContent -match "(?i)error") {
            ErrorMessage "Installation log contains errors. Please check the log file at $SVSSInstallationLogPath"
            return @{
                Success = $false
                Reason = "LogError"
                Message = "Silk VSS Provider installation log contains errors. Check $SVSSInstallationLogPath, $($errors -join '; ')"
                LogPath = $SVSSInstallationLogPath
            }
        } else {
            InfoMessage "Silk VSS Provider installed successfully."
            return @{
                Success = $true
                Reason = "Completed"
                Message = "Silk VSS Provider installed successfully"
                ExitCode = $installResult.ExitCode
            }
        }
    } else {
        ErrorMessage "Installation log file not found at $SVSSInstallationLogPath. Installation may have failed."
        return @{
            Success = $false
            Reason = "LogNotFound"
            Message = "Installation log file not found at $SVSSInstallationLogPath"
            LogPath = $SVSSInstallationLogPath
        }
    }
}
#endregion InstallSilkVSSProvider


#region setup_agent
function setup_agent {
    <#
    .SYNOPSIS
        Sets up and installs the Silk Node Agent component only.

    .DESCRIPTION
        This function handles all prerequisites and installation steps for the Silk Node Agent:
        - Creates and validates SQL Server connection string
        - Registers host at Flex to obtain agent token
        - Installs the Silk Node Agent

    .OUTPUTS
        Returns $null on success, or an error message string on failure.
    #>

    InfoMessage "Starting Silk Node Agent setup..."

    # Verify Agent installer exists
    if (-not (Test-Path $SilkAgentPath)) {
        ErrorMessage "Silk Node Agent installer not found at $SilkAgentPath"
        return "Unable to find Silk Node Agent installer at $SilkAgentPath"
    }
    InfoMessage "Silk Node Agent installer found at $SilkAgentPath"

    if ($SqlAuth -eq "integrated") {
        # Integrated security: not tested here, this session runs as the WinRM account, not the service account
        $ConnectionString = createIntegratedConnectionString -DBConnectionString $DBConnectionString
        if (-not $ConnectionString) {
            return "Unable to find a SQL Server instance on the host. Set sql_server in the configuration"
        }
        InfoMessage "Using integrated security connection string: $ConnectionString (service account $ServiceUser)"
    } else {
        # Validate and create SQL Server connection string
        $ConnectionString = createAndTestConnectionString -DBConnectionString $DBConnectionString
        if (-not $ConnectionString) {
            ErrorMessage "Failed to create and test connection string"
            return "Unable to establish connection with any available SQL Server instance. Check SQL Server availability and credentials"
        }
        InfoMessage "Successfully established SQL Server connection with connection string: $ConnectionString"
    }

    # If dry run, skip actual installation
    if ($IsDryRun) {
        InfoMessage "Dry run mode enabled. Skipping Silk Node Agent installation."
        return $null
    }

    # Register host at Flex to obtain agent token
    $AgentToken = RegisterHostAtFlex -FlexIP $FlexIP -FlexToken $FlexToken
    if (-not $AgentToken) {
        ErrorMessage "Failed to register host at Flex"
        return "Failed to register host $HostID with Flex and obtain agent token"
    }

    # Install Silk Node Agent
    $installResult = InstallSilkNodeAgent -InstallerFilePath $SilkAgentPath `
                                        -SQLConnectionString $ConnectionString `
                                        -FlexIP $FlexIP `
                                        -AgentToken $AgentToken `
                                        -MountPointsDirectory $MountPointsDirectory `
                                        -InstallDir $DirectoryToInstall `
                                        -ServiceUser $(if ($SqlAuth -eq "integrated") { $ServiceUser } else { "" }) `
                                        -ServicePassword $(if ($SqlAuth -eq "integrated") { $ServicePassword } else { "" }) `
                                        -LocalSystem ($SqlAuth -ne "integrated" -and $AgentLocalSystem)

    # Print installation log immediately after installation attempt
    PrintAgentInstallationLog

    if (-not $installResult.Success) {
        ErrorMessage "Failed to install Silk Node Agent: $($installResult.Reason)"
        return $installResult.Message
    }

    # The installer does not check that the service started
    $serviceError = WaitAgentServiceRunning
    if ($serviceError) {
        return $serviceError
    }

    InfoMessage "Silk Node Agent installation completed successfully"
    return $null
}
#endregion setup_agent


#region setup_vss
function setup_vss {
    <#
    .SYNOPSIS
        Sets up and installs the Silk VSS Provider component only.

    .DESCRIPTION
        This function handles all prerequisites and installation steps for the Silk VSS Provider:
        - Retrieves SDP information from Flex
        - Validates SDP connection
        - Installs the Silk VSS Provider

    .OUTPUTS
        Returns $null on success, or an error message string on failure.
    #>

    InfoMessage "Starting Silk VSS Provider setup..."

    # Verify VSS installer exists
    if (-not (Test-Path $SilkVSSPath)) {
        ErrorMessage "Silk VSS Provider installer not found at $SilkVSSPath"
        return "Unable to find Silk VSS Provider installer at $SilkVSSPath"
    }
    InfoMessage "Silk VSS Provider installer found at $SilkVSSPath"

    # Get SDP information from Flex
    $SDPInfo = GetSDPInfo -FlexIP $FlexIP -FlexToken $FlexToken -SDPID $SDPId
    if (-not $SDPInfo) {
        ErrorMessage "Failed to get SDP info from Flex"
        return "Unable to retrieve SDP information from Flex server"
    }

    $SDPID = $SDPInfo["id"]
    $SDPVersion = $SDPInfo["version"]
    $SDPHost = $SDPInfo["mc_floating_ip"]
    $SDPPort = $SDPInfo["mc_https_port"]
    InfoMessage "Successfully retrieved SDP info from Flex $SDPID ($SDPVersion) at ${SDPHost}:$SDPPort"

    # Validate SDP connection
    $SdpConnectionValid = ValidateSDPConnection -SDPHost $SDPHost -SDPPort $SDPPort -Credential $SDPCredential
    if (-not $SdpConnectionValid) {
        ErrorMessage "Failed to validate SDP connection"
        return "Unable to establish connection with SDP at ${SDPHost}:${SDPPort}"
    }
    InfoMessage "Successfully validated SDP connection"

    # If dry run, skip actual installation
    if ($IsDryRun) {
        InfoMessage "Dry run mode enabled. Skipping Silk VSS Provider installation."
        return $null
    }

    # Install Silk VSS Provider
    $vssResult = InstallSilkVSSProvider -InstallerFilePath $SilkVSSPath `
                                        -SDPID $SDPID `
                                        -SDPHost $SDPHost `
                                        -SDPPort $SDPPort `
                                        -Credential $SDPCredential `
                                        -InstallDir $DirectoryToInstall

    # Print installation log immediately after installation attempt
    PrintSVSSInstallationLog

    if (-not $vssResult.Success) {
        ErrorMessage "Failed to install Silk VSS Provider: $($vssResult.Reason)"
        return $vssResult.Message
    }

    InfoMessage "Silk VSS Provider installation completed successfully"
    return $null
}
#endregion setup_vss


#region upgrade_only
function upgrade_only {
    <#
    .SYNOPSIS
        Performs upgrade-only installation of Silk Echo components.

    .DESCRIPTION
        This function runs the installers in silent mode without any parameters.
        Used for upgrading existing installations where configuration is already in place.
        Skips all registration and validation steps.

    .OUTPUTS
        Returns $null on success, or an error message string on failure.
    #>

    InfoMessage "Starting Silk Echo upgrade (silent mode)..."

    # Validate that at least one component is enabled
    if (-not $InstallAgent -and -not $InstallVSS) {
        ErrorMessage "No components selected for upgrade. At least one of InstallAgent or InstallVSS must be true."
        return "No components selected for upgrade"
    }

    # Dry run - just validate installers exist
    if ($IsDryRun) {
        InfoMessage "Dry run mode enabled for upgrade."
        if ($InstallAgent) {
            if (-not (Test-Path $SilkAgentPath)) {
                ErrorMessage "Agent installer not found at $SilkAgentPath"
                return "Agent installer not found at $SilkAgentPath"
            }
            InfoMessage "Agent installer found at $SilkAgentPath"
        }
        if ($InstallVSS) {
            if (-not (Test-Path $SilkVSSPath)) {
                ErrorMessage "VSS installer not found at $SilkVSSPath"
                return "VSS installer not found at $SilkVSSPath"
            }
            InfoMessage "VSS installer found at $SilkVSSPath"
        }
        InfoMessage "Dry run: upgrade validation passed"
        return $null
    }

    # Upgrade Agent if enabled
    if ($InstallAgent) {
        InfoMessage "Upgrading Silk Node Agent from $SilkAgentPath..."
        if (-not (Test-Path $SilkAgentPath)) {
            ErrorMessage "Agent installer not found at $SilkAgentPath"
            return "Agent installer not found at $SilkAgentPath"
        }

        $result = StartProcessWithTimeout `
            -FilePath $SilkAgentPath `
            -ArgumentList @('/S') `
            -TimeoutSeconds $INTERNAL_INSTALL_TIMEOUT_SECONDS `
            -ProcessName "Silk Node Agent Upgrade"

        PrintAgentInstallationLog

        if (-not $result.Success) {
            ErrorMessage "Agent upgrade failed: $($result.Reason)"
            return "Agent upgrade failed: $($result.Reason)"
        }
        InfoMessage "Silk Node Agent upgrade completed successfully"
    }

    # Upgrade VSS if enabled
    if ($InstallVSS) {
        InfoMessage "Upgrading Silk VSS Provider from $SilkVSSPath..."
        if (-not (Test-Path $SilkVSSPath)) {
            ErrorMessage "VSS installer not found at $SilkVSSPath"
            return "VSS installer not found at $SilkVSSPath"
        }

        $result = StartProcessWithTimeout `
            -FilePath $SilkVSSPath `
            -ArgumentList @('/VERYSILENT', "/LOG=$SVSSInstallationLogPath") `
            -TimeoutSeconds $INTERNAL_INSTALL_TIMEOUT_SECONDS `
            -ProcessName "Silk VSS Provider Upgrade"

        PrintSVSSInstallationLog

        if (-not $result.Success) {
            ErrorMessage "VSS upgrade failed: $($result.Reason)"
            return "VSS upgrade failed: $($result.Reason)"
        }
        InfoMessage "Silk VSS Provider upgrade completed successfully"
    }

    # Success
    $upgradedComponents = @()
    if ($InstallAgent) { $upgradedComponents += "Silk Node Agent" }
    if ($InstallVSS) { $upgradedComponents += "Silk VSS Provider" }
    InfoMessage "$($upgradedComponents -join ' and ') upgrade completed successfully."

    return $null
}
#endregion upgrade_only

#region setup
function setup{
    <#
    .SYNOPSIS
        Main orchestrator function for Silk Echo component installation.

    .DESCRIPTION
        This function orchestrates the installation of Silk Echo components based on configuration:
        - Tests Flex connectivity (common prerequisite)
        - Calls setup_agent() if InstallAgent is enabled
        - Calls setup_vss() if InstallVSS is enabled

        In upgrade mode, delegates to upgrade_only() which skips registration and validation.

    .OUTPUTS
        Returns $null on success, or an error message string on failure.
    #>

    # Upgrade mode - skip all validation and registration, just run silent installers
    if ($UpgradeMode) {
        return upgrade_only
    }

    InfoMessage "Starting Silk Echo installation setup..."

    # Validate that at least one component is enabled
    if (-not $InstallAgent -and -not $InstallVSS) {
        ErrorMessage "No components selected for installation. At least one of InstallAgent or InstallVSS must be true."
        return "No components selected for installation"
    }

    # Test Flex connectivity (common prerequisite for both components)
    if (-not (TestFlexConnectivity -FlexIP $FlexIP -FlexToken $FlexToken)) {
        ErrorMessage "Flex connectivity test failed"
        return "Failed to establish connection with Flex server at $FlexIP"
    }
    InfoMessage "Successfully connected to Flex"

    # Validate installation directory if specified
    if ($DirectoryToInstall -and $DirectoryToInstall.Trim() -ne "") {
        if (-not (Test-Path -Path $DirectoryToInstall -PathType Container)) {
            ErrorMessage "Installation directory does not exist: $DirectoryToInstall"
            return "Installation directory '$DirectoryToInstall' does not exist or is not a directory"
        }
        InfoMessage "Installation directory validated: $DirectoryToInstall"
    }

    # Install Agent if enabled
    $agentError = $null
    if ($InstallAgent) {
        InfoMessage "Agent installation is enabled"
        $agentError = setup_agent
        if ($agentError) {
            ErrorMessage "Agent setup failed: $agentError"
            return $agentError
        }
    } else {
        InfoMessage "Skipping Silk Node Agent installation (InstallAgent=false)"
    }

    # Install VSS if enabled
    $vssError = $null
    if ($InstallVSS) {
        InfoMessage "VSS installation is enabled"
        $vssError = setup_vss
        if ($vssError) {
            ErrorMessage "VSS setup failed: $vssError"
            return $vssError
        }
    } else {
        InfoMessage "Skipping Silk VSS Provider installation (InstallVSS=false)"
    }

    # Success message
    if ($IsDryRun) {
        InfoMessage "Dry run validation completed successfully. No actual installation was performed."
    } else {
        $installedComponents = @()
        if ($InstallAgent) { $installedComponents += "Silk Node Agent" }
        if ($InstallVSS) { $installedComponents += "Silk VSS Provider" }
        InfoMessage "$($installedComponents -join ' and ') installation completed successfully."
    }

    # Return $null to indicate success
    return $null

}
#endregion setup

#region SetupHost
function SetupHost {
    InfoMessage "Starting Silk Node Agent and VSS Provider installation script..."

    try {
        SetTLSVersion
        SkipCertificateCheck
        $error = setup
    } catch {
        $error = $_.Exception.Message
        ErrorMessage "Unexpected error during setup: $error"
    }

    if ($error) {
        ErrorMessage "Setup completed with errors. Please check the logs for details: $($error)"
        ErrorMessage "Process log files located at:"
        if ($InstallAgent) {
            ErrorMessage " - Silk Node Agent installation log: $AgentInstallationLogPath"
        }
        if ($InstallVSS) {
            ErrorMessage " - Silk VSS Provider installation log: $SVSSInstallationLogPath"
        }
        throw "Setup failed on Host[$env:COMPUTERNAME]. $($error)"
    } else {
        CleanupInstallerFiles
        InfoMessage "Setup completed successfully."
    }
}

SetupHost
#endregion SetupHost
