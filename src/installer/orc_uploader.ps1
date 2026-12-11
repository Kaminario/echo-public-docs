#region InstallerUploader

#region GetAgentInstallerFeatures
function GetAgentInstallerFeatures {
    # Features an agent installer declares in its version info: Comments = "features: a, b, c".
    # GA installers (v1.1.23, v1.2.13 and older) declare no features; only the feature list counts, not the version.
    param (
        [string]$InstallerPath
    )
    if (-not $InstallerPath -or -not (Test-Path $InstallerPath)) {
        return @()
    }
    $comments = "$((Get-Item -Path $InstallerPath).VersionInfo.Comments)"
    if ($comments -notmatch '(?i)features:\s*(.*)$') {
        return @()
    }
    return @($Matches[1] -split '[,\s]+' | Where-Object { $_ } | ForEach-Object { $_.ToLower() })
}
#endregion GetAgentInstallerFeatures

#region TestAgentInstallerFeatures
function TestAgentInstallerFeatures {
    <#
    .SYNOPSIS
        Stops before any host is touched if the config needs a feature the agent installer lacks.

    .DESCRIPTION
        A gMSA service account (service_user ending in $) needs an installer with the "gmsa" feature.
        A SQL login or a domain user with a password works with every installer.
        Also sets agent_local_system on each host: true for SQL login hosts when the installer has
        the "local-system" feature, so /LocalSystem moves a host that ran as a user or gMSA back
        to Local System. Older installers keep the existing service account.
    #>
    param (
        [Parameter(Mandatory=$true)]
        [PSCustomObject]$Config,
        [string]$AgentInstallerPath
    )
    $features = GetAgentInstallerFeatures -InstallerPath $AgentInstallerPath
    InfoMessage "Agent installer features: $(if ($features) { $features -join ', ' } else { 'none declared' })"
    $hasLocalSystem = $features -contains 'local-system'
    foreach ($hostInfo in @($Config.hosts)) {
        $isSqlLogin = $hostInfo.sql_auth -ne $ENUM_SQL_AUTH_INTEGRATED
        Add-Member -InputObject $hostInfo -MemberType NoteProperty -Name 'agent_local_system' -Value ($hasLocalSystem -and $isSqlLogin) -Force
    }
    $gmsaHosts = @($Config.hosts | Where-Object {
        $_.install_agent -and $_.sql_auth -eq $ENUM_SQL_AUTH_INTEGRATED -and (IsGmsaAccount -UserName $_.service_user)
    })
    if ($gmsaHosts.Count -eq 0) {
        return $true
    }
    if ($features -contains 'gmsa') {
        return $true
    }
    $hostList = ($gmsaHosts | ForEach-Object { "$($_.host_addr) ($($_.service_user))" }) -join ', '
    ErrorMessage "Agent installer '$AgentInstallerPath' does not support a gMSA service account (hosts: $hostList). Use an agent installer with gMSA support, or a domain user with a password."
    return $false
}
#endregion TestAgentInstallerFeatures

#region EnsureLocalInstallers
function EnsureLocalInstallers {
    param (
        [Parameter(Mandatory=$true)]
        [PSCustomObject]$Config
    )
    # Ensure installers present in local directory

    $localPaths = @{}
    $requiredInstallers = @('agent', 'vss')

    $installFlags = @{}
    $installFlags['agent'] = $Config.common.install_agent
    $installFlags['vss'] = $Config.common.install_vss

    # Process all required installers
    foreach ($installerType in $requiredInstallers) {
        if ( -not $installFlags[$installerType]) {
            InfoMessage "Skipping $installerType installer"
            $localPaths[$installerType] = $null
            continue
        }

        $installerConfig = $Config.installers.$installerType

        if (-not $installerConfig) {
            ErrorMessage "Missing required $installerType installer configuration in config.installers"
            return $null
        }

        # If path is provided and file exists, use it directly
        if ($installerConfig.path) {
            if (Test-Path $installerConfig.path -PathType Leaf) {
                InfoMessage "Using existing $installerType installer at: $($installerConfig.path)"
                $installerPath = $installerConfig.path
            } else {
                # If path is provided but doesn't exist
                ErrorMessage "$installerType installer path specified but file not found: $($installerConfig.path)"
                return $null
            }
        } else {
            if (-not $installerConfig.url) {
                ErrorMessage "No URL specified for $installerType installer in configuration"
                return $null
            }
            $installerPath = downloadInstaller -InstallerURL $installerConfig.url -CacheDir $SilkEchoInstallerCacheDir -InstallerType $installerType
        }

        if ($installerPath) {
            $localPaths[$installerType] = $installerPath
        } else {
            ErrorMessage "Failed to ensure $installerType installer is available locally"
            return $null
        }
    }

    InfoMessage "All installers are available locally"
    return $localPaths
}
#endregion EnsureLocalInstallers

#region downloadInstaller
function downloadInstaller {
    param (
        [Parameter(Mandatory=$true)]
        [string]$InstallerURL,
        [Parameter(Mandatory=$true)]
        [string]$CacheDir,
        [Parameter(Mandatory=$true)]
        [string]$InstallerType
    )


    if (-not $InstallerURL) {
        ErrorMessage "No URL specified for $InstallerType installer in configuration"
        return $null
    }

    # If URL is provided, download to cache

    $fileName = "$InstallerType-installer.exe"
    $localPath = Join-Path $CacheDir $fileName

    # Remove stale cached installer to ensure fresh download
    if (Test-Path $localPath) {
        InfoMessage "Removing cached $InstallerType installer: $localPath"
        Remove-Item -Path $localPath -Force
    }

    InfoMessage "Downloading $InstallerType installer from: $($InstallerURL)"
    try {
        # Use Invoke-WebRequest to download the file
        Invoke-WebRequest -Uri $InstallerURL -OutFile $localPath -UseBasicParsing

        if (Test-Path $localPath) {
            $fileSize = (Get-Item $localPath).Length
            InfoMessage "Downloaded $InstallerType installer ($fileSize bytes) to: $localPath"
            return $localPath
        } else {
            ErrorMessage "Download completed but file not found at: $localPath"
        }
    } catch {
        ErrorMessage "Failed to download $InstallerType installer: $_"
    }
    return $null
}
#endregion downloadInstaller

#region UploadInstallersToHosts
function UploadInstallersToHosts {
    param (
        [Parameter(Mandatory=$true)]
        [Array]$HostInfos,
        [Parameter(Mandatory=$true)]
        [hashtable]$LocalPaths,
        [Parameter(Mandatory=$false)]
        [int]$MaxConcurrency = 10
    )

    # Upload job logic
    $uploadJobScript = {
        param($HostInfo, $LocalPaths, $ENUM_ACTIVE_DIRECTORY, $ENUM_CREDENTIALS)

        $stdErrOut = @()

        # Simplified inline version of copyInstallersToHost
        $remoteRelDir = "Temp\silk-echo-install-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
        $remoteDir = "C:\$remoteRelDir"
        $remotePaths = @{}

        try {
            # Create remote directory
            $scriptBlock = {
                param($RemoteDir)
                if (-not (Test-Path $RemoteDir)) {
                    New-Item -ItemType Directory -Path $RemoteDir -Force | Out-Null
                    Write-Output "Created remote directory: $RemoteDir"
                }
                return $RemoteDir
            }
            $stdErrOut += "Preparing remote directory on $($HostInfo.host_addr)..."
            # WinRM transport (HTTPS/HTTP) as resolved by the connectivity check
            $remoteParams = NewWinRMParams -HostInfo $HostInfo
            $result = Invoke-Command @remoteParams -ScriptBlock $scriptBlock -ArgumentList $remoteDir -ErrorAction Stop

            $stdErrOut += "Remote directory prepared on $($HostInfo.host_addr): $remoteDir"

            # Copy each installer file
            foreach ($installerType in $LocalPaths.Keys) {
                $localPath = $LocalPaths[$installerType]

                # Skip if path is null (installer not needed)
                if ($null -eq $localPath) {
                    $stdErrOut += "Skipping $installerType installer (not required for this host)"
                    continue
                }

                $fileName = Split-Path $localPath -Leaf

                $stdErrOut += "Copying $installerType installer to $($HostInfo.host_addr)..."
                $remotePath = "$remoteDir\$fileName"

                if ($HostInfo.host_auth -eq $ENUM_ACTIVE_DIRECTORY) {
                    # SMB (admin share C$, port 445), not WinRM: winrm_transport does not apply here
                    $remotePathUnc = "\\$($HostInfo.host_addr)\C$\$remoteRelDir\$fileName"
                    Copy-Item -Path $localPath -Destination $remotePathUnc -Force -ErrorAction Stop
                } elseif ($HostInfo.host_auth -eq $ENUM_CREDENTIALS) {
                    $session = New-PSSession @remoteParams -ErrorAction Stop
                    Copy-Item -Path $localPath -Destination $remotePath -ToSession $session -Force -ErrorAction Stop
                    Remove-PSSession $session -ErrorAction SilentlyContinue
                }
                $remotePaths[$installerType] = $remotePath
                $stdErrOut += "Copied $installerType installer to: $remotePath"
            }
            $stdErrOut += "All installers uploaded to $($HostInfo.host_addr)"

            $out = $stdErrOut -join "`n"
            return @{ Success = $true; Error = $null; RemotePaths = $remotePaths; StdErrOut = $out }
        } catch {
            $out = $stdErrOut -join "`n"
            return @{ Success = $false; Error = $_.Exception.Message; RemotePaths = $null; StdErrOut = $out }
        }
    }

    # Result processor
    $resultProcessor = {
        param($JobInfo)

        $job = $JobInfo.Job
        $hostInfo = $JobInfo.Item

        try {
            $testResult = Receive-Job -Job $job

            # write all job debug/info/error messages in to the main script log
            Write-Output $testResult.StdErrOut
            if ($job.State -eq 'Completed') {
                if ($testResult -and $testResult.Success) {
                    # Store remote paths in host object for use by InstallSingleHost
                    $hostInfo.remote_installer_paths = $testResult.RemotePaths
                    InfoMessage "Successfully uploaded installers to $($hostInfo.host_addr)"
                } else {
                    $issue = if ($testResult.Error) { $testResult.Error } else { "Unknown Upload error" }
                    $hostInfo.issues += "Failed to upload installers. $issue"
                    ErrorMessage "Failed to upload installers to $($hostInfo.host_addr). $issue"
                }
            } else {
                $errors = $job.ChildJobs | ForEach-Object { $_.Error } | Where-Object { $_ } | ForEach-Object { $_.ToString() }
                $issue = "Job failed: $($errors | Out-String)"
                $hostInfo.issues += ("Job failed to complete. State: $($job.State)" + $errors)
                ErrorMessage "Upload job failed for $($hostInfo.host_addr): State $($job.State), $issue"
            }
        } catch {
            $hostInfo.issues += "Error while receiving job output: $(_.Exception.Message)"
            ErrorMessage "Upload job failed for $($hostInfo.host_addr): State $($job.State), $issue"
        }

        Remove-Job -Job $job -Force
    }

    # Enhanced job script that includes constants and LocalPaths
    $jobScriptWithParams = {
        param($hostInfo)
        $ENUM_ACTIVE_DIRECTORY = "active_directory"
        $ENUM_CREDENTIALS = "credentials"
        & ([ScriptBlock]::Create($using:uploadJobScript)) $hostInfo $using:LocalPaths $ENUM_ACTIVE_DIRECTORY $ENUM_CREDENTIALS
    }

    # Use generic batch processor
    Start-BatchJobProcessor -Items $HostInfos -JobScriptBlock $jobScriptWithParams -ResultProcessor $resultProcessor -MaxConcurrency $MaxConcurrency -JobDescription "upload"

    # Check upload results and provide summary
    $successfulUploads = @($HostInfos | Where-Object { $_.remote_installer_paths })
    $failedUploads = @($HostInfos | Where-Object { -not $_.remote_installer_paths })

    if ($failedUploads.Count -gt 0) {
        WarningMessage "Upload failed for $($failedUploads.Count) hosts:"
        foreach ($hostInfo in $failedUploads) {
            WarningMessage " - $($hostInfo.host_addr)"
        }
    }

    if ($successfulUploads.Count -gt 0) {
        InfoMessage "Successfully uploaded installers to $($successfulUploads.Count) hosts"
    } else {
        ErrorMessage "Failed to upload installers to any hosts"
    }
}
#endregion UploadInstallersToHosts
#endregion InstallerUploader
