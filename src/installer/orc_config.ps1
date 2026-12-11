#region ConfigFile


function GenerateConfigTemplate {
    $configPath = Join-Path $PSScriptRoot "config.json"

    # Check if config.json already exists and ask for confirmation
    if (Test-Path -Path $configPath) {
        WarningMessage "Configuration file already exists: $configPath"
        $overwrite = Read-Host "Do you want to overwrite the existing config.json file? (y/N)"
        if ($overwrite -ne 'y' -and $overwrite -ne 'Y') {
            InfoMessage "Configuration template creation cancelled."
            Exit 0
        }
    }

    $useKerberos = Read-Host "Would you like to use Active Directory authentication for the hosts? (Y/n)"
    if ($useKerberos -eq 'Y' -or $useKerberos -eq 'y' -or $useKerberos -eq '') {
        $UseKerberos = $true
    } else {
        $UseKerberos = $false
    }

    $installVss = Read-Host "Would you like to install Silk VSS Provider on the hosts? (Y/n)"
    if ($installVss -eq 'Y' -or $installVss -eq 'y' -or $installVss -eq '') {
        $InstallVSS = $true
    } else {
        $InstallVSS = $false
    }

    Write-Host ""
    Write-Host "Installation Directory Configuration:" -ForegroundColor Yellow
    Write-Host "  - Leave empty to use system default installation paths"
    Write-Host "  - Provide a path (e.g., 'C:\CustomPath') to install components to a custom directory"
    $installDir = Read-Host "Target installation directory (press Enter for default)"
    $InstallToDirectory = $installDir.Trim()

    Write-Host ""
    Write-Host "How the agent connects to SQL Server:" -ForegroundColor Yellow
    Write-Host "  - S: SQL login (sql_user / sql_pass)"
    Write-Host "  - I: Windows integrated security; the agent service runs as a domain user or a gMSA (service_user)"
    $sqlAuthAnswer = Read-Host "SQL authentication for the agent (S/i)"
    $UseIntegrated = ($sqlAuthAnswer.Trim() -eq 'I' -or $sqlAuthAnswer.Trim() -eq 'i')

    $templateConfigJson = '{"installers":{"agent":{"path": ""},"vss": {"path": ""}},"common":{"install_agent":true,"install_vss":true,"install_to_directory":"","sdp_id":"sdp_id","sdp_user":"sdp_user","sdp_pass":"sdp_pass","sql_auth":"sql","sql_user":"sql_user","sql_pass":"sql_pass","service_user":"","service_pass":"","sql_server":"localhost,1433","flex_host_ip":"flex-ip","flex_user":"flex_user","flex_pass":"flex_pass","host_user":"host_user","host_pass":"host_pass","host_auth":"unset","winrm_transport":"auto","mount_points_directory":"C:\\MountPoints"},"hosts":[{"host_addr":"host_ip","sql_user":"sql_user_1","sql_pass":"sql_pass_1"},"host_ip","host_ip"]}'

    # load template as json, make chages, and dump in a pretty way
    $ConfObj = $templateConfigJson | ConvertFrom-Json

    $ConfObj.common.install_vss = $InstallVSS
    $ConfObj.common.install_to_directory = $InstallToDirectory

    if ($UseIntegrated) {
        # the agent logs in to SQL Server as its service account: no SQL login in the config
        $ConfObj.common.sql_auth = $ENUM_SQL_AUTH_INTEGRATED
        $ConfObj.common.PSObject.Properties.Remove('sql_user')
        $ConfObj.common.PSObject.Properties.Remove('sql_pass')
        for ($i = 0; $i -lt $ConfObj.hosts.Count; $i++) {
            if ($ConfObj.hosts[$i] -isnot [string]) {
                $ConfObj.hosts[$i] = $ConfObj.hosts[$i].host_addr
            }
        }
    } else {
        # service_user / service_pass are used only with sql_auth integrated
        $ConfObj.common.sql_auth = $ENUM_SQL_AUTH_SQL
        $ConfObj.common.PSObject.Properties.Remove('service_user')
        $ConfObj.common.PSObject.Properties.Remove('service_pass')
    }

    if ($UseKerberos) {
        $ConfObj.common.host_auth = $ENUM_ACTIVE_DIRECTORY
        if ($ConfObj.common.PSObject.Properties['host_user']) {
            $ConfObj.common.PSObject.Properties.Remove('host_pass')
        }
        if ($ConfObj.common.PSObject.Properties['host_user']) {
            $ConfObj.common.PSObject.Properties.Remove('host_user')
        }
        # update hosts with <hostname> instead of <host_ip>
        for ($i = 0; $i -lt $ConfObj.hosts.Count; $i++) {
            $hostEntry = $ConfObj.hosts[$i]
            if ($hostEntry -is [string]) {
                # Replace string with hostname
                $ConfObj.hosts[$i] = "hostname"
            } else {
                # It's an object, remove host_user and host_pass properties and update host
                if ($hostEntry.PSObject.Properties['host_user']) {
                    $hostEntry.PSObject.Properties.Remove('host_user')
                }
                if ($hostEntry.PSObject.Properties['host_pass']) {
                    $hostEntry.PSObject.Properties.Remove('host_pass')
                }

                $hostEntry.host_addr = "hostname"
            }
        }
    } else {
        $ConfObj.common.host_auth = $ENUM_CREDENTIALS
    }

    try {
        $formattedJson = $ConfObj | ConvertTo-Json -Depth 2

        $formattedJson | Out-File -FilePath $configPath -Encoding UTF8
        Write-Host "Configuration template created successfully: $configPath" -ForegroundColor Green
        Write-Host ""
        Write-Host "Please edit the config.json file with your specific values." -ForegroundColor Yellow
        if ($UseIntegrated) {
            Write-Host "- Set service_user (DOMAIN\user, or DOMAIN\name`$ for a gMSA); leave service_pass empty to be asked, or for a gMSA"
            Write-Host "- Create the SQL login [DOMAIN\name] FROM WINDOWS for the service account first (see readme, Database Authentication Modes)"
        } else {
            Write-Host "- Update SQL credentials and mount point directories as needed"
        }
        Write-Host "- Add or remove hosts as required"
        Write-Host ""
    } catch {
        Write-Error "Failed to create configuration template: $_"
        Exit 1
    }
    Exit 0
}

function GenerateUpgradeConfigTemplate {
    $configPath = Join-Path $PSScriptRoot "config-upgrade.json"

    # Check if file already exists
    if (Test-Path -Path $configPath) {
        WarningMessage "Configuration file already exists: $configPath"
        $overwrite = Read-Host "Do you want to overwrite the existing file? (y/N)"
        if ($overwrite -ne 'y' -and $overwrite -ne 'Y') {
            InfoMessage "Configuration template creation cancelled."
            Exit 0
        }
    }

    Write-Host ""
    Write-Host "Generating UPGRADE mode configuration template..." -ForegroundColor Yellow
    Write-Host "This template contains only fields required for upgrading existing installations." -ForegroundColor Yellow
    Write-Host ""

    $useKerberos = Read-Host "Would you like to use Active Directory authentication for the hosts? (Y/n)"
    if ($useKerberos -eq 'Y' -or $useKerberos -eq 'y' -or $useKerberos -eq '') {
        $UseKerberos = $true
    } else {
        $UseKerberos = $false
    }

    $installVss = Read-Host "Would you like to upgrade Silk VSS Provider on the hosts? (Y/n)"
    if ($installVss -eq 'Y' -or $installVss -eq 'y' -or $installVss -eq '') {
        $InstallVSS = $true
    } else {
        $InstallVSS = $false
    }

    # Minimal template for upgrade mode
    $templateConfigJson = '{"installers":{"agent":{"path":""},"vss":{"path":""}},"common":{"install_agent":true,"install_vss":true,"host_user":"host_user","host_pass":"host_pass","host_auth":"unset","winrm_transport":"auto"},"hosts":["host_ip","host_ip","host_ip"]}'

    $ConfObj = $templateConfigJson | ConvertFrom-Json
    $ConfObj.common.install_vss = $InstallVSS

    if ($UseKerberos) {
        $ConfObj.common.host_auth = $ENUM_ACTIVE_DIRECTORY
        $ConfObj.common.PSObject.Properties.Remove('host_pass')
        $ConfObj.common.PSObject.Properties.Remove('host_user')
        $ConfObj.hosts = @("hostname", "hostname", "hostname")
    } else {
        $ConfObj.common.host_auth = $ENUM_CREDENTIALS
    }

    try {
        $formattedJson = $ConfObj | ConvertTo-Json -Depth 2
        $formattedJson | Out-File -FilePath $configPath -Encoding UTF8
        Write-Host "Upgrade configuration template created: $configPath" -ForegroundColor Green
        Write-Host ""
        Write-Host "Please edit the file with your specific values." -ForegroundColor Yellow
        Write-Host "- Update installer paths (or leave empty to use default URLs)"
        Write-Host "- Add or remove hosts as required"
        Write-Host ""
        Write-Host "Usage: .\orchestrator.ps1 -ConfigPath config-upgrade.json -Upgrade" -ForegroundColor Cyan
        Write-Host ""
    } catch {
        Write-Error "Failed to create configuration template: $_"
        Exit 1
    }
    Exit 0
}


function constructHosts {
    param (
        [Parameter(Mandatory=$true)]
        [PSObject]$CommonConfig,

        [Parameter(Mandatory=$true)]
        [Array]$HostEntries
    )

    # for each host in a list create an object that contains all common properties
    $processedHosts = @()
    foreach ($hostEntry in $HostEntries) {
        $hostObject = New-Object -TypeName PSObject

        # Add all common properties to the new object
        foreach ($property in $CommonConfig.PSObject.Properties) {
            Add-Member -InputObject $hostObject -MemberType NoteProperty -Name $property.Name -Value $property.Value
        }

        if ($hostEntry -is [string]) {
            # If the host is just a string (IP or hostname)
            Add-Member -InputObject $hostObject -MemberType NoteProperty -Name "host_addr" -Value $hostEntry -Force
        } elseif ($hostEntry -is [psobject]) {
            # If the host is an object with specific properties
            foreach ($property in $hostEntry.PSObject.Properties) {
                Add-Member -InputObject $hostObject -MemberType NoteProperty -Name $property.Name -Value $property.Value -Force
            }
        }

        # convert host_pass to secure string
        if ($hostObject.host_pass) {
            $hostObject.host_pass = ConvertTo-SecureString $hostObject.host_pass -AsPlainText -Force
        }
        if ($hostObject.sql_pass) {
            $hostObject.sql_pass = ConvertTo-SecureString $hostObject.sql_pass -AsPlainText -Force
        }
        if ($hostObject.sdp_pass) {
            $hostObject.sdp_pass = ConvertTo-SecureString $hostObject.sdp_pass -AsPlainText -Force
        }
        if ($hostObject.flex_pass) {
            $hostObject.flex_pass = ConvertTo-SecureString $hostObject.flex_pass -AsPlainText -Force
        }
        if ($hostObject.service_pass) {
            $hostObject.service_pass = ConvertTo-SecureString $hostObject.service_pass -AsPlainText -Force
        }

        # Convert to boolean if host overrides with non-boolean value (inherited values are already boolean from common)
        if ($hostObject.install_agent -isnot [bool]) {
            $hostObject.install_agent = [bool]$hostObject.install_agent
        }

        if ($hostObject.install_vss -isnot [bool]) {
            $hostObject.install_vss = [bool]$hostObject.install_vss
        }

        # Validate that at least one component is being installed (after any host-level overrides)
        if (-not $hostObject.install_agent -and -not $hostObject.install_vss) {
            ErrorMessage "Host '$($hostObject.host_addr)' has both install_agent and install_vss set to false. At least one component must be installed."
            return $null
        }

        # Initialize issues field for tracking connectivity and upload problems
        Add-Member -InputObject $hostObject -MemberType NoteProperty -Name "issues" -Value @() -Force

        # remote_installer_paths
        Add-Member -InputObject $hostObject -MemberType NoteProperty -Name "remote_installer_paths" -Value @() -Force

        # sql_connection_string
        Add-Member -InputObject $hostObject -MemberType NoteProperty -Name "sql_connection_string" -Value $null -Force

        # sql_connection_params (parsed connection parameters hashtable)
        Add-Member -InputObject $hostObject -MemberType NoteProperty -Name "sql_connection_params" -Value $null -Force

        # sdp_credentials
        Add-Member -InputObject $hostObject -MemberType NoteProperty -Name "sdp_credential" -Value $null -Force

        if (-not $hostObject.sql_user) {
            Add-Member -InputObject $hostObject -MemberType NoteProperty -Name "sql_user" -Value $null -Force
        }
        if (-not $hostObject.sql_pass) {
            Add-Member -InputObject $hostObject -MemberType NoteProperty -Name "sql_pass" -Value $null -Force
        }

        # sql_auth: "sql" (default) or "integrated"; integrated needs service_user / service_pass
        $sqlAuth = if ($hostObject.sql_auth) { "$($hostObject.sql_auth)".Trim().ToLower() } else { $ENUM_SQL_AUTH_SQL }
        Add-Member -InputObject $hostObject -MemberType NoteProperty -Name "sql_auth" -Value $sqlAuth -Force
        if (-not $hostObject.service_user) {
            Add-Member -InputObject $hostObject -MemberType NoteProperty -Name "service_user" -Value $null -Force
        }
        if (-not $hostObject.service_pass) {
            Add-Member -InputObject $hostObject -MemberType NoteProperty -Name "service_pass" -Value $null -Force
        }
        # service_credential: PSCredential built from service_user / service_pass, see UpdateHostSqlConnectionString
        Add-Member -InputObject $hostObject -MemberType NoteProperty -Name "service_credential" -Value $null -Force

        # Initialize result field for storing job result after installation
        Add-Member -InputObject $hostObject -MemberType NoteProperty -Name "result" -Value $null -Force

        # WinRM transport picked by the connectivity check ('https' or 'http'), see orc_winrm.ps1
        Add-Member -InputObject $hostObject -MemberType NoteProperty -Name "winrm_resolved" -Value $null -Force

        $processedHosts += $hostObject
    }
    return $processedHosts
}

function IsGmsaAccount {
    # A group managed service account name ends in $ (DOMAIN\name$); it has no password to pass
    param (
        [string]$UserName
    )
    return ([string]$UserName).Trim().EndsWith('$')
}

function testSqlAuthSettings {
    # Checks sql_auth and, for integrated security, the service account name.
    # Only the DOMAIN\user form is accepted: GA agent installers (v1.1.23 and older) handle no other form.
    # A gMSA is DOMAIN\name$ (needs an agent installer with the "gmsa" feature, see TestAgentInstallerFeatures).
    param (
        [Parameter(Mandatory=$true)]
        [PSObject]$HostInfo
    )
    $hostAddr = $HostInfo.host_addr
    if ($HostInfo.sql_auth -ne $ENUM_SQL_AUTH_SQL -and $HostInfo.sql_auth -ne $ENUM_SQL_AUTH_INTEGRATED) {
        ErrorMessage "Host '$hostAddr' has invalid sql_auth '$($HostInfo.sql_auth)'. Must be '$ENUM_SQL_AUTH_SQL' or '$ENUM_SQL_AUTH_INTEGRATED'."
        return $false
    }
    if ($HostInfo.sql_auth -ne $ENUM_SQL_AUTH_INTEGRATED) {
        return $true
    }
    if (-not $HostInfo.service_user) {
        ErrorMessage "Host '$hostAddr' uses sql_auth '$ENUM_SQL_AUTH_INTEGRATED' but has no 'service_user'. Update the host or a common section."
        return $false
    }
    if ("$($HostInfo.service_user)" -notmatch '^[^\\/@\s'']+\\[^\\/@\s'']+$') {
        ErrorMessage "Host '$hostAddr' has service_user '$($HostInfo.service_user)'. Use the DOMAIN\user form (for example QALAB\silk, or QALAB\silk-gmsa$ for a gMSA); a UPN (user@domain) and an apostrophe in the name are not supported."
        return $false
    }
    return $true
}

function ReadConfigFile {
    # read the configuration file passed as parameter to this scipt "-Config"
    # ConfigFile can be a full or relative path to the JSON file
    # {
    # "installers": {
    #     "agent": {
    #         "url": "remote_url",
    #         "path": ""
    #     },
    #     "vss": {
    #         "url": "remote_url",
    #         "path": ""
    #     }
    # },
    # "common": {
    #     "sdp_id": "sdp_id",
    #     "sdp_user": "sdp_user",
    #     "sdp_pass": "sdp_pass",
    #     "sql_user": "sql_user",
    #     "sql_pass": "sql_pass",
    #     "sql_server": "localhost,1433", // the agent connects on its own host; empty = discover
    #     "sql_auth": "sql",           // optional: sql (default) or integrated
    #     "service_user": "DOMAIN\\user", // integrated only: account the agent service runs as
    #     "service_pass": "service_pass",  // integrated only: asked for when missing
    #     "flex_host_ip": "flex_host_ip",
    #     "flex_user": "flex_user",
    #     "flex_pass": "flex_pass",
    #     "host_user": "host_user",
    #     "host_pass": "host_pass",
    #     "host_auth": "credentials",  // or "active_directory"
    #     "winrm_transport": "auto",   // optional: auto (default), https, http
    #     "mount_points_directory": "C:\\MountPoints"
    # },
    # "hosts": [
    #     {
    #     "host_addr": "10.30.40.50",
    #     "sql_user": "sql_user_1",
    #     "sql_pass": "sql_pass_1",
    #     },
    #     "10.30.40.51",
    #     "10.30.40.52"
    #     ]
    # }

    param (
        [Parameter(Mandatory=$true)]
        [string]$ConfigFile,

        [Parameter(Mandatory=$false)]
        [switch]$Upgrade,

        # -WinRM from the command line; overrides winrm_transport of the config file
        [Parameter(Mandatory=$false)]
        [string]$WinRMTransport
    )
    if (-Not (Test-Path -Path $ConfigFile)) {
        Write-Error -Message "Configuration file not found: $ConfigFile"
        Exit 1
    }
    try {
        $configText = Get-Content -Path $ConfigFile -Raw -ErrorAction Stop
    } catch {
        ErrorMessage "Cannot read configuration file '$ConfigFile': $($_.Exception.Message)"
        return $null
    }
    if ([string]::IsNullOrWhiteSpace($configText)) {
        ErrorMessage "Configuration file '$ConfigFile' is empty."
        return $null
    }
    try {
        $config = $configText | ConvertFrom-Json
    } catch {
        # Not the exception text: Windows PowerShell 5.1 puts the whole JSON (with passwords) in it
        ErrorMessage "Configuration file '$ConfigFile' is not valid JSON. Check commas, quotes and braces."
        return $null
    }

    # Get the common configuration
    $commonConfig = $config.common

    # Upgrade mode: only require hosts list
    if ($Upgrade.IsPresent) {
        if (-not $config.hosts) {
            ErrorMessage "Configuration file must contain 'hosts' field"
            return $null
        }
    } else {
        # Full install mode: require all credential fields
        if (-not ($config.hosts -and
              $commonConfig.flex_host_ip -and
              $commonConfig.sdp_id -and
              $commonConfig.mount_points_directory -and
              $commonConfig.mount_points_directory -ne "")) {

            ErrorMessage "Configuration file must contain 'hosts', 'flex_host_ip', 'sdp_id', and 'mount_points_directory' fields"
            return $null
        }
    }

    # Validate hosts array is not empty
    if ($config.hosts.Count -eq 0) {
        ErrorMessage "Configuration file must contain at least one host"
        return $null
    }

    # Set default values in common section before constructing hosts (so hosts inherit these defaults)
    if (-not $commonConfig.PSObject.Properties['install_agent']) {
        Add-Member -InputObject $commonConfig -MemberType NoteProperty -Name "install_agent" -Value $true
    } elseif ($commonConfig.install_agent -isnot [bool]) {
        # Convert to boolean only if not already boolean
        $commonConfig.install_agent = [bool]$commonConfig.install_agent
    }

    if (-not $commonConfig.PSObject.Properties['install_vss']) {
        Add-Member -InputObject $commonConfig -MemberType NoteProperty -Name "install_vss" -Value $true
    } elseif ($commonConfig.install_vss -isnot [bool]) {
        # Convert to boolean only if not already boolean
        $commonConfig.install_vss = [bool]$commonConfig.install_vss
    }

    if (-not $commonConfig.PSObject.Properties['install_to_directory']) {
        Add-Member -InputObject $commonConfig -MemberType NoteProperty -Name "install_to_directory" -Value ""
    }

    # Validate at least one component is enabled in common section
    if (-not $commonConfig.install_agent -and -not $commonConfig.install_vss) {
        ErrorMessage "Both install_agent and install_vss are set to false in common section. At least one component must be enabled."
        return $null
    }

    $config.hosts = constructHosts -CommonConfig $commonConfig -HostEntries $config.hosts

    if ($config.hosts -and -not (ApplyWinRMTransportSetting -HostEntries $config.hosts -Override $WinRMTransport)) {
        return $null
    }

    # convert all common.pass to ConvertTo-SecureString
    if ($commonConfig.sdp_pass) {
        $commonConfig.sdp_pass = ConvertTo-SecureString -String $commonConfig.sdp_pass -AsPlainText -Force
    }
    if ($commonConfig.sql_pass) {
        $commonConfig.sql_pass = ConvertTo-SecureString -String $commonConfig.sql_pass -AsPlainText -Force
    }
    if ($commonConfig.flex_pass) {
        $commonConfig.flex_pass = ConvertTo-SecureString -String $commonConfig.flex_pass -AsPlainText -Force
    }
    if ($commonConfig.host_pass) {
        $commonConfig.host_pass = ConvertTo-SecureString -String $commonConfig.host_pass -AsPlainText -Force
    }

    # Check common section for installation flags (default to true if not specified)
    $installAgent = $true
    $installVSS = $true

    if ($commonConfig.PSObject.Properties['install_agent']) {
        $installAgent = [bool]$commonConfig.install_agent
    }
    if ($commonConfig.PSObject.Properties['install_vss']) {
        $installVSS = [bool]$commonConfig.install_vss
    }

    # Validate at least one component is enabled at common level
    if (-not $installAgent -and -not $installVSS) {
        ErrorMessage "Both install_agent and install_vss are set to false in common section. At least one component must be enabled."
        return $null
    }

    # Only ensure installer defaults for components that might be installed
    if ($installAgent) {
        ensureInstallerDefault -Config $config -InstallerName "agent" -DefaultUrl $SilkAgentURL
    } else {
        InfoMessage "Agent installation disabled in common config - skipping agent installer validation"
    }

    if ($installVSS) {
        ensureInstallerDefault -Config $config -InstallerName "vss" -DefaultUrl $SilkVSSURL
    } else {
        InfoMessage "VSS installation disabled in common config - skipping VSS installer validation"
    }

    # Validate installer paths point to existing files (not directories)
    foreach ($name in @('agent', 'vss')) {
        $p = $config.installers.$name.path
        if ($p -and $p -ne "") {
            if (-not (Test-Path -Path $p -PathType Leaf)) {
                ErrorMessage "Installer path for '$name' is not a valid file: $p"
                return $null
            }
        }
    }

    # the sql connection script is optional.

    # Validate that all hosts have unique addresses
    $hostAddresses = @()
    foreach ($hostInfo in $config.hosts) {
        if ($hostAddresses -contains $hostInfo.host_addr) {
            ErrorMessage "Duplicate host address found: '$($hostInfo.host_addr)'. All hosts must have unique IP addresses or hostnames."
            return $null
        }
        $hostAddresses += $hostInfo.host_addr
    }

    # all hosts must have "host_auth"; "flex_host_ip" only required for full install
    foreach ($hostInfo in $config.hosts) {
        if (-not $hostInfo.host_auth) {
            ErrorMessage "Host '$($hostInfo.host_addr)' is missing 'host_auth' property. Update the host or a common section."
            return $null
        }
        # flex_host_ip validation only in full install mode
        if (-not $Upgrade.IsPresent) {
            if (-not $hostInfo.flex_host_ip) {
                ErrorMessage "Host '$($hostInfo.host_addr)' is missing 'flex_host_ip' property. Update the host or a common section."
                return $null
            }
            # Validate flex_host_ip is a valid IP address
            if (-not ($hostInfo.flex_host_ip -as [IPAddress])) {
                ErrorMessage "Host '$($hostInfo.host_addr)' has invalid flex_host_ip '$($hostInfo.flex_host_ip)'. Must be a valid IP address."
                return $null
            }
            if ($hostInfo.install_agent -and -not (testSqlAuthSettings -HostInfo $hostInfo)) {
                return $null
            }
        }
    }

    return $config
}

#region ensureInstallerDefault
function ensureInstallerDefault {
    param (
        [Parameter(Mandatory=$true)]
        [PSCustomObject]$Config,
        [Parameter(Mandatory=$true)]
        [string]$InstallerName,
        [Parameter(Mandatory=$true)]
        [string]$DefaultUrl
    )

    try {
        $url = $Config.installers.$InstallerName.url
        if (-not $url) { throw }
    } catch {
        # installers.<name>.path takes precedence over the URL (EnsureLocalInstallers), so say nothing then
        $path = if ($Config.installers -and $Config.installers.$InstallerName) { $Config.installers.$InstallerName.path } else { $null }
        if (-not $path) {
            InfoMessage "$InstallerName installer URL missing. Using default: $DefaultUrl"
        }
        if (-not $Config.installers) { $Config | Add-Member -NotePropertyName "installers" -NotePropertyValue @{} -Force }
        if (-not $Config.installers.$InstallerName) { $Config.installers | Add-Member -NotePropertyName $InstallerName -NotePropertyValue @{} -Force }
        $Config.installers.$InstallerName | Add-Member -NotePropertyName "url" -NotePropertyValue $DefaultUrl -Force
    }
}

#endregion ensureInstallerDefault

#endregion ConfigFile
