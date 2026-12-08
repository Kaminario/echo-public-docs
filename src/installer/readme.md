Copyright (c) 2025 Silk Technologies, Inc.

This source code is licensed under the MIT license found in the
LICENSE file in the root directory of this source tree.

# Silk Echo Installation Scripts

This directory contains PowerShell scripts for installing Silk Echo components (Node Agent and VSS Provider) on Windows systems, supporting both single-host and multi-host deployments.

## Quick Start (Usage)

### Hosts Setup
```powershell
# Generate configuration template
.\orchestrator.ps1 -CreateConfigTemplate

# Edit the generated config.json with your environment details
# Run validation (dry run)
.\orchestrator.ps1 -ConfigPath config.json -DryRun

# Install on single host
.\orchestrator.ps1 -ConfigPath config.json

# Use custom configuration with different MaxConcurrency
.\orchestrator.ps1 -ConfigPath "config.json" -MaxConcurrency 5

# Validation mode (dry run)
.\orchestrator.ps1 -ConfigPath "config.json" -DryRun

```

### Production Script Generation
```powershell
# Generate production-ready script
.\make-release.ps1
```

## What This System Does

The Silk Echo installer automates the deployment of Silk's data acceleration components across Windows environments:

1. **Silk Node Agent**: Provides data acceleration and caching capabilities
2. **Silk VSS Provider**: Enables Volume Shadow Copy Service integration
3. **Host Registration**: Registers hosts with Silk Flex management server
4. **SQL Server Integration**: Configures database connectivity for the Node Agent
5. **SDP Integration**: Connects to Silk Data Platform for storage services

### Component Installation Architecture

The installer supports **selective component installation**, allowing Agent and VSS to be installed independently:

- **Independent Components**: Agent and VSS installations have no dependencies on each other
- **Optimized Prerequisites**: Only required prerequisites are executed based on enabled components
- **Modular Functions**: `setup_agent()` and `setup_vss()` functions handle component-specific logic
- **Orchestrated Execution**: Main `setup()` function coordinates component installations

### Key System Features
- **Batch Orchestration**: Advanced parallel processing framework with dynamic job scheduling and smart resource management
- **Dynamic Parallel Processing**: Configurable concurrency with immediate job scheduling when slots become available (no fixed batch waiting)
- **Real-time Progress Tracking**: Live progress updates with detailed host status during upload, connectivity testing, and installation phases
- **Early SQL Credential Validation**: Tests SQL credentials on remote hosts before file uploads, with automatic retry prompts on failure
- **Fault Tolerance**: Gracefully continues with valid hosts when some fail validation, upload, or installation
- **State Persistence**: Comprehensive tracking in `processing.json` to prevent duplicate installations and enable safe resumption
- **Timeout Protection**: Multi-tier timeout system (110s internal, 120s orchestrator) with enhanced error reporting
- **Generic Batch Framework**: Reusable batch processing engine supporting multiple operation types with consistent patterns
- **Installation Resumption**: Smart detection of previously completed installations to avoid duplicate work

## Directory Structure

This installer is organized as a modular PowerShell system with the following components:

### Main Scripts
| File | Purpose | Key Features |
|------|---------|--------------|
| **orchestrator.ps1** | Multi-host installation orchestrator | Parallel execution, connectivity validation, batch processing |
| **orc_host_installer.ps1** | Single-host installation script | Node Agent + VSS Provider installation, host registration |
| **make-release.ps1** | Production build script | Creates self-contained deployment package |

### Core Modules (orc_*.ps1)
| Module | Function | Description |
|--------|----------|-------------|
| **orc_constants.ps1** | Global constants | Version info, authentication enums, default URLs, timeout settings |
| **orc_constants_installer.ps1** | Installation constants | Installation-specific timeout and processing constants |
| **orc_common.ps1** | Utility functions | SecureString conversion, AD user detection, output directory validation |
| **orc_logging.ps1** | Centralized logging | Multi-level logging, credential sanitization, real-time progress tracking |
| **orc_config.ps1** | Configuration management | JSON parsing, template generation, host inheritance with enhanced metadata |
| **orc_requirements.ps1** | System validation | PowerShell version, admin privileges checks |

### Authentication & Security
| Module | Function | Description |
|--------|----------|-------------|
| **orc_flex_login.ps1** | Silk Flex authentication | API token management, login endpoints |
| **orc_security.ps1** | TLS and Certificate handling | TLS version, Self-signed cert bypass for dev environments |

### Network & Integration
| Module | Function | Description |
|--------|----------|-------------|
| **orc_web_client.ps1** | HTTP/API client | REST calls to Flex/SDP APIs |
| **orc_host_communication.ps1** | Host connectivity | PowerShell remoting, WinRM validation |
| **orc_winrm.ps1** | WinRM transport | HTTPS-first/HTTP-fallback choice per host, connection parameters for every remote call |
| **orc_mssql.ps1** | SQL Server integration | Connection strings, remote credential validation, retry logic |
| **orc_sdp.ps1** | SDP integration | Silk Data Platform API connectivity |

### Installation Management
| Module | Function | Description |
|--------|----------|-------------|
| **orc_uploader.ps1** | File management | Installer download/caching, remote distribution |
| **orc_invoke_remote_install.ps1** | Remote execution | Individual job management, timeout protection, result processing |
| **orc_batch_installer.ps1** | Batch orchestration | Parallel installation coordination with comprehensive result tracking |
| **orc_generic_batch_processor.ps1** | Generic batch engine | Reusable dynamic parallel job framework with configurable concurrency |
| **orc_tracking.ps1** | State persistence | Installation state tracking, duplicate prevention, resumable operations |
| **orc_host_setup_extractor.ps1** | Script extraction | Dynamic script generation for remote hosts |
| **orc_import_expander.ps1** | Import processing | Inline script expansion for production builds |

### Configuration Files
| File | Purpose | Description |
|------|---------|-------------|
| **config-example.json** | Configuration template | Example with placeholders for all settings |

## Development Guide

### Architecture Overview

The installer follows a modular architecture pattern:

1. **Orchestrator Pattern**: `orchestrator.ps1` coordinates the entire installation process
2. **Module System**: Core functionality split into `orc_*.ps1` modules for maintainability
3. **Configuration Inheritance**: Common settings inherited by host-specific overrides
4. **Parallel Execution**: Concurrent installation across multiple hosts with configurable concurrency
5. **Production Build**: `make-release.ps1` creates single-file deployment packages

### Selective Component Installation Architecture

The installer has been refactored to support independent installation of Agent and VSS components:

#### Function Decomposition

**`setup()` - Main Orchestrator** (`orc_host_installer.ps1:940-1018`)
- Validates at least one component is enabled
- Tests Flex connectivity (shared prerequisite)
- Calls `setup_agent()` if `InstallAgent=true`
- Calls `setup_vss()` if `InstallVSS=true`
- Provides dynamic success messages based on installed components

**`setup_agent()` - Agent Installation** (`orc_host_installer.ps1:806-870`)
- Validates SQL Server connection
- Checks Agent installer file exists
- Registers host at Flex (obtains agent token)
- Installs Silk Node Agent
- Prints installation log immediately after installation

**`setup_vss()` - VSS Installation** (`orc_host_installer.ps1:874-944`)
- Retrieves SDP information from Flex
- Validates SDP connection
- Checks VSS installer file exists
- Installs Silk VSS Provider
- Prints installation log immediately after installation

#### Component Dependencies

**Agent Prerequisites:**
- ✅ Flex connectivity (shared)
- ✅ SQL Server connection validation
- ✅ Host registration at Flex
- ✅ Agent installer file

**VSS Prerequisites:**
- ✅ Flex connectivity (shared)
- ✅ SDP information retrieval
- ✅ SDP connection validation
- ✅ VSS installer file

**No Cross-Dependencies:**
- Agent installation does NOT require VSS components
- VSS installation does NOT require Agent components
- Both can be installed independently or together

#### Installation Flow Optimization

```
┌─────────────────────────────────────────┐
│         setup() Orchestrator            │
├─────────────────────────────────────────┤
│ 1. Validate component selection         │
│ 2. Test Flex connectivity (once)        │
│                                          │
│ ┌─────────────────┐ ┌────────────────┐ │
│ │  setup_agent()  │ │  setup_vss()   │ │
│ │                 │ │                │ │
│ │ • SQL validate  │ │ • Get SDP info │ │
│ │ • Register host │ │ • Validate SDP │ │
│ │ • Install Agent │ │ • Install VSS  │ │
│ │ • Print logs    │ │ • Print logs   │ │
│ └─────────────────┘ └────────────────┘ │
└─────────────────────────────────────────┘
```

#### Configuration Parameters

**Host-level Configuration:**
```json
{
  "host_addr": "192.168.1.10",
  "install_agent": true,  // Default: true
  "install_vss": false    // Default: true
}
```

**Global Variables** (`orc_host_installer.ps1:147-148`)
```powershell
Set-Variable -Name InstallAgent -Value $InstallAgent -Scope Global
Set-Variable -Name InstallVSS -Value $InstallVSS -Scope Global
```

#### Logging Improvements

- **Immediate Log Printing**: Installation logs are printed immediately after each component installs
- **Component-Specific Logs**: Only logs for installed components are displayed
- **Better Debugging**: Logs appear in context, making troubleshooting easier

### Key Development Processes

#### 1. Authentication Flow
```
Host Auth (AD/Credentials) → Flex Login (API Token) → SQL Validation (if Agent) → SDP Validation (if VSS)
```

#### 2. Installation Pipeline
```
Download → Connectivity Test → SQL Validation (if Agent) → Upload → Register (if Agent) → Install Agent (optional) → Install VSS (optional) → Validate
```

#### 3. Parallel Processing Architecture
```
Batch Job Manager → Dynamic Job Scheduler → Result Processor → State Persistence
```

#### 4. Error Handling Strategy
- **Enhanced Error Tracking**: Comprehensive error collection with sanitized credentials and detailed context
- **Multi-level Logging**: DEBUG, INFO, WARN, ERROR with timestamps and host identification
- **Fault-tolerant Processing**: Continue with valid hosts when some fail validation, upload, or installation
- **Timeout Management**: Multi-tier timeout protection (110s internal, 120s orchestrator) with clear timeout reporting
- **State Recovery**: Installation state persistence enables resumption after interruption or failure
- **Detailed Reporting**: Host-by-host status tracking with issue categorization and success/failure analytics
- **Real-time Progress**: Live status updates during long-running batch operations

### Configuration System

The configuration system uses JSON with inheritance patterns:

```json
{
  "common": {
    "shared_property": "value"
  },
  "hosts": [
    {
      "host_addr": "host1",
      "override_property": "host_specific_value"
    },
    "host2"  // Inherits all common properties
  ]
}
```

### SQL Credential Validation

The installer validates SQL credentials **before** uploading files to remote hosts, providing early failure detection:

#### Validation Flow
1. **Connection String Preparation**: SQL connection strings are built with credentials from configuration
2. **Remote Testing**: Each host requiring Agent installation has its SQL credentials tested on the remote host
3. **Smart Retry**: Failed hosts are isolated and retested with new credentials, while successful hosts are not retested
4. **Interactive Prompts**: On failure, the installer prompts for new credentials until successful or user cancels (Ctrl+C)

#### Key Features
- **Remote Execution**: SQL connection tests run on the actual remote host where SQL Server is installed (solving localhost resolution issues)
- **Efficient Retry**: Only failed hosts are retested after credential updates
- **Connection String Reuse**: Parsed connection parameters are stored and reused for efficient credential updates
- **Early Validation**: Credentials are validated before file uploads, saving time and network bandwidth

#### Implementation Details
- **TestSQLConnectionRemote** (`orc_mssql.ps1:22-99`): Tests SQL connection on remote host via PowerShell remoting
- **ValidateHostSQLCredentials** (`orc_mssql.ps1:101-199`): Orchestrates validation with retry logic
- **Integration Point** (`orchestrator.ps1:315-321`): Called after `UpdateHostSqlConnectionString`, before file uploads

### Authentication Modes

- **Active Directory**: Kerberos authentication (requires hostnames, not IPs)
- **Credentials**: Username/password authentication (supports both hostnames and IPs)

#### Configuration Examples

**Kerberos (AD) Authentication:**
```json
{
  "common": { "host_auth": "active_directory" },
  "hosts": ["server01", "server02"]  // Hostnames required
}
```

**Credential Authentication:**
```json
{
  "common": {
    "host_auth": "credentials",
    "host_user": "admin",
    "host_pass": "password"
  },
  "hosts": ["10.1.1.100", "10.1.1.101"]  // IPs supported
}
```

#### WinRM Transport (HTTPS / HTTP)

Every remote call (connectivity check, SQL validation, upload, installation)
takes its connection parameters from `NewWinRMParams` in `orc_winrm.ps1`;
don't call `Invoke-Command -ComputerName` / `New-PSSession` directly.

- `winrm_transport` (`common` or per host) or `-WinRM` (overrides the config):
  `auto` (default), `https`, `http`.
- `auto`: the connectivity check (`ResolveWinRMTransport`) first checks that
  TCP 5986 answers (7 s; refused or no answer goes straight to HTTP), then tries
  HTTPS with a 20 s open timeout, falls back to HTTP (5985), and stores the
  result in `host.winrm_resolved`; later jobs reuse it. One log line per host
  says which transport was used and why HTTPS failed. An authentication error
  over HTTPS (wrong password, locked or disabled account, access denied) is
  reported as is and not retried over HTTP: every failed logon counts toward
  the account lockout threshold.
- HTTPS skips the certificate checks (`-SkipCACheck -SkipCNCheck
  -SkipRevocationCheck`): self-signed listener certificates work; Kerberos/NTLM
  still authenticate. An *expired* listener certificate still fails with "The
  SSL connection cannot be established": replace it with a new self-signed
  certificate and recreate the HTTPS listener (see `installer-release/readme.md`,
  Troubleshooting).
- Jobs run in separate processes, so `Start-BatchJobProcessor` passes the
  helpers to every job with `Start-Job -InitializationScript`
  (`GetWinRMJobInitScript`). Keep the helpers free of script variables.
- AD upload copies over SMB (`\\host\C$`, 445), not WinRM; `credentials` upload
  uses `Copy-Item -ToSession` over WinRM.
- TrustedHosts is updated only for `credentials` hosts not forced to `https`.

```json
{
  "common": { "host_auth": "active_directory", "winrm_transport": "auto" },
  "hosts": ["server01", { "host_addr": "server02", "winrm_transport": "https" }]
}
```

**Database Server Configuration:**
```json
{
  "common": {
    "sql_user": "sa",
    "sql_pass": "password",
    "sql_server": "localhost,1433"  // Optional - server,port format bypasses endpoint discovery
  },
  "hosts": [
    {
      "host_addr": "host1",
      "sql_server": "host1,1433"  // Host-specific database server with port
    },
    "host2"  // Uses common sql_server or performs automatic endpoint discovery
  ]
}
```

**Database Authentication Modes** (`sql_auth`, per host or in `common`):
- **`sql`** (default): SQL login, `sql_user` / `sql_pass` (shown above). Missing
  credentials are asked for, and the login is tested on each host before install.
- **`integrated`**: Windows integrated security. The agent service runs as
  `service_user` and connects with `Integrated Security=true`; no SQL login is used.

```json
{
  "common": {
    "sql_auth": "integrated",
    "service_user": "QALAB\\silk",   // DOMAIN\user only; a UPN (user@domain) is refused
    "service_pass": "password"        // optional: asked for once per account when missing
  },                                  // gMSA: "service_user": "QALAB\\silk-gmsa$", no service_pass
  "hosts": ["host1", { "host_addr": "host2", "sql_server": "host2,1500" }]
}
```

Integrated security notes:
- Prepare the account on every host first: member of the local Administrators group,
  the "Log on as a service" right, and a SQL Server login (`CREATE LOGIN [DOMAIN\user]
  FROM WINDOWS`) with the agent permissions. The orchestrator checks the group and the
  logon right (below; `-GrantLogonRight` can grant the right), not the login. The
  GA agent installer v1.1.23 checks only the password. Installers that declare
  `integrated-security` in their version info also check the account form, the
  logon right and the SQL connection. When a check fails they refuse with exit code 2
  and, for a check before the service is replaced, leave the service unchanged. The orchestrator then fails the host and shows the
  `error:` lines of the installer's `install.log`.
- No SQL connection test runs before install, also not in `-DryRun`: over WinRM it
  would test the WinRM account, not the service account. Without `sql_server` the first
  endpoint found on the host is used (localhost first).
- After install the orchestrator waits up to 30 s for the `Silk-Agent` service to run
  (in both modes); a service that does not start fails the host.
- A password with both `'` and `` ` `` cannot be passed to the agent installer.
- **gMSA** (group managed service account): `service_user` ends in `$`
  (`DOMAIN\name$`, the recommended form; the orchestrator refuses `name$@dns.domain`,
  which also locks the Log On tab in services.msc), no `service_pass` (none is asked
  for). Windows rotates the
  password. Needs an agent installer that declares the `gmsa` feature in its version
  info (`(Get-Item <installer>).VersionInfo.Comments` = `features: ..., gmsa`); with an
  older installer the orchestrator stops before touching any host. Prepare on each
  host: `Install-ADServiceAccount` / `Test-ADServiceAccount` = True, local
  Administrators, "Log on as a service", SQL login `[DOMAIN\name$] FROM WINDOWS`.
- Local administrator (domain user and gMSA): every run, `-DryRun` included, checks on
  each host that `service_user` is in the local Administrators group, directly or
  through a group (the agent brings disks online, mounts them, runs VSS and rewrites
  its configuration in Program Files). A host where it is not, or where that cannot be
  confirmed, fails loudly and is not installed. The orchestrator never adds it: run
  `Add-LocalGroupMember -Group Administrators -Member 'DOMAIN\name'` on the host.
  `-SkipAdminCheck` turns that failure into a warning and installs anyway, for a
  customer whose account has the access by another setup; if it does not, the agent
  fails later (at service start, or at its first disk or VSS task).
- "Log on as a service" (domain user and gMSA): every run, `-DryRun` included, checks
  on each host that `service_user`, or a group it is in, holds the right and is not in
  "Deny log on as a service" (for a gMSA, `NT SERVICE\ALL SERVICES` counts too: Windows
  adds it to a gMSA's service logon, and it holds the right by default; not for a
  user). A host that fails is not installed, and the error says
  what to change. Nothing is granted by default. With `-GrantLogonRight` the
  orchestrator grants a missing right to `service_user` in local security policy, but
  only where no Group Policy sets that right: a GPO replaces the local list at its next
  refresh, so there the host fails, naming the GPO; the AD administrator adds the
  account, or a group it is in, to "Log on as a service" in that GPO. A deny entry is
  never removed. With `-DryRun` the grant is skipped and the hosts are not changed: the
  run lists the hosts where a run without `-DryRun` would grant the right. A WinRM
  session usually cannot read a domain account's groups (it has no credentials to pass
  on to the domain); then only the account itself is checked, in Administrators and in
  "Log on as a service" (a gMSA also through NT SERVICE\ALL SERVICES), and the error
  says the groups could not be read. If the account has the access through a domain
  group, use `-SkipAdminCheck` for the administrator check, or give it the right directly.
  Installers that declare `logon-right-check` check the right again and refuse with
  exit code 2; no installer grants it.
- When the account's password changes, update the service (`silk-agent.exe install
  -user=DOMAIN\user -password=<new>`); otherwise the agent fails at its next start.
- Switching a host back to `sql`: with an agent installer that declares `local-system`
  in its version info, the orchestrator passes `/LocalSystem` for every `sql` host, so
  the service runs as Local System again. Older installers leave the service logon
  alone: the agent keeps running as `service_user` and logs in to SQL with `sql_user`.
  Then run `sc.exe config Silk-Agent obj= LocalSystem` on the host and restart the
  service, or uninstall the agent before you install it. `-Upgrade` never changes the
  service account.

### Selective Installation Usage Examples

#### Example 1: Install Agent Only on Multiple Hosts
```json
{
  "common": {
    "install_agent": true,
    "install_vss": false,
    "flex_host_ip": "192.168.1.100",
    "sql_user": "sa",
    "sql_pass": "password",
    "mount_points_directory": "C:\\MountPoints"
  },
  "hosts": [
    "sql-server-01",
    "sql-server-02",
    "sql-server-03"
  ]
}
```
**Prerequisites executed:** Flex connectivity, SQL validation, Host registration
**Prerequisites skipped:** SDP info retrieval, SDP validation

#### Example 2: Install VSS Only on Backup Servers
```json
{
  "common": {
    "install_agent": false,
    "install_vss": true,
    "flex_host_ip": "192.168.1.100",
    "sdp_id": "12506",
    "sdp_user": "admin",
    "sdp_pass": "password",
    "mount_points_directory": "C:\\MountPoints"
  },
  "hosts": [
    "backup-server-01",
    "backup-server-02"
  ]
}
```
**Prerequisites executed:** Flex connectivity, SDP info retrieval, SDP validation
**Prerequisites skipped:** SQL validation, Host registration

#### Example 3: Mixed Installation Across Hosts
```json
{
  "hosts": [
    {
      "host_addr": "sql-primary-01",
      "install_agent": true,
      "install_vss": true
    },
    {
      "host_addr": "sql-secondary-01",
      "install_agent": true,
      "install_vss": false
    },
    {
      "host_addr": "backup-server-01",
      "install_agent": false,
      "install_vss": true
    }
  ]
}
```

**Note:** `orc_host_installer.ps1` is executed remotely by `orchestrator.ps1` and is not meant for direct invocation. The `InstallAgent` and `InstallVSS` parameters are passed automatically based on the configuration.

### Development Workflow

#### Setting Up Development Environment

```powershell
# 1. Generate configuration template (asks: AD or local host login, VSS, install
#    directory, and SQL login or integrated security for the agent: sets sql_auth)
.\orchestrator.ps1 -CreateConfigTemplate

# 2. Edit the generated config.json with your environment details
notepad config.json

# 3. Validate configuration without making changes
.\orchestrator.ps1 -ConfigPath config.json -DryRun

# 4. Run installation (starts with limited hosts for testing)
.\orchestrator.ps1 -ConfigPath config.json -MaxConcurrency 2

# 5. Enable verbose output for debugging
.\orchestrator.ps1 -ConfigPath config.json -Verbose
```

#### Modifying Core Modules

When modifying `orc_*.ps1` modules:

1. **Test changes locally** with `orchestrator.ps1` in development mode
2. **Validate module imports** - each module should be self-contained
3. **Test production build** with `make-release.ps1` to ensure imports expand correctly
4. **Maintain logging standards** - use consistent logging levels and credential sanitization

#### Production Build Process

```powershell
# Generate production-ready single-file script
.\make-release.ps1

# This creates orchestrator-release.ps1 containing:
# - All orc_*.ps1 modules inlined
# - Expanded imports and dependencies
# - Self-contained deployment package
```

#### Debugging and Troubleshooting

**PowerShell Features:**
```powershell
# Get detailed help
Get-Help .\orchestrator.ps1 -Full

# Enable debug output
.\orchestrator.ps1 -ConfigPath "config.json" -Verbose

# Enable PowerShell debugging
.\orchestrator.ps1 -ConfigPath "config.json" -Debug
```

**Common Development Issues:**
- **Import Errors**: Check module paths and ensure all `orc_*.ps1` files are present
- **Authentication Failures**: Verify host_auth setting matches your environment (AD vs credentials)
- **Network Issues**: Test PowerShell remoting manually: `Test-WSMan <hostname>`
- **Certificate Issues**: Use `-Verbose` to see certificate validation bypasses

## System Requirements

### Development Environment
- Windows OS with PowerShell 5.1+ (Desktop or Core edition)
- Administrator privileges for development machine
- Network access to target hosts and management servers
- Git for version control

### Target Hosts (Installation Targets)
- Windows operating system
- PowerShell remoting enabled (WinRM service)
- SQL Server installed and accessible
- Administrator privileges for installation
- Network access to Flex and SDP management servers

### External Dependencies
- Valid SQL Server connection strings
- Silk Flex server access credentials
- SDP (Silk Data Platform) credentials
- Download URLs for Silk Agent and VSS Provider installers

## API Reference

### orchestrator.ps1 Parameters

| Parameter | Type | Description | Required | Default |
|-----------|------|-------------|----------|---------|
| `ConfigPath` | String | Path to configuration JSON file | No | - |
| `CreateConfigTemplate` | Switch | Generate configuration template | No | false |
| `MaxConcurrency` | Int | Parallel installation limit | No | 10 |
| `DryRun` | Switch | Validation mode (no changes) | No | false |
| `Force` | Switch | Force reprocessing all hosts, ignore completed tracking | No | false |
| `Upgrade` | Switch | Upgrade mode: skip registration, run silent installers only | No | false |
| `WinRM` | String | WinRM transport `auto` / `https` / `http`; overrides `winrm_transport` | No | config, else `auto` |
| `Verbose` | Switch | Verbose logging output | No | false |
| `Debug` | Switch | Debug-level logging | No | false |

### Configuration Schema

**Root Configuration Object:**
```json
{
  "installers": {
    "agent": { "url": "string", "path": "string" },
    "vss": { "url": "string", "path": "string" }
  },
  "common": { /* inherited by all hosts */ },
  "hosts": [ /* array of host objects or strings */ ]
}
```

**Host Configuration Properties:**
| Property | Type | Description | Required |
|----------|------|-------------|----------|
| `host_addr` | String | Hostname or IP address | Yes |
| `host_auth` | String | `"active_directory"` or `"credentials"` | Yes |
| `host_user` | String | Username (if credentials auth) | Conditional |
| `host_pass` | String | Password (if credentials auth) | Conditional |
| `winrm_transport` | String | `"auto"` (HTTPS 5986 first, HTTP 5985 fallback), `"https"` or `"http"` | No (default `auto`) |
| `sql_auth` | String | `"sql"` (SQL login) or `"integrated"` (Windows integrated security) | No (default `sql`) |
| `sql_user` | String | SQL Server username | With `sql` (asked for when missing) |
| `sql_pass` | String | SQL Server password | With `sql` (asked for when missing) |
| `sql_server` | String | Database server instance in "host,port" format (bypasses endpoint discovery) | No |
| `service_user` | String | Account the agent service runs as, `DOMAIN\user` | With `integrated` |
| `service_pass` | String | Password of `service_user` | With `integrated`, not for a gMSA (asked for when missing) |
| `flex_host_ip` | String | Flex management server IP | Yes |
| `flex_user` | String | Flex username | Yes |
| `flex_pass` | String | Flex password | Yes |
| `sdp_id` | String | SDP system identifier | Yes |
| `sdp_user` | String | SDP username | Yes |
| `sdp_pass` | String | SDP password | Yes |
| `mount_points_directory` | String | Directory for mount points | Yes |

### Module Functions

**Core Logging (`orc_logging.ps1`):**
- `ErrorMessage`, `InfoMessage`, `WarningMessage`, `DebugMessage`
- `WriteHostsSummary` - Detailed progress file output with host status
- `DisplayHostsSummary` - Console summary showing counts only
- `AddHostIssueWithProgress` - Real-time progress tracking for host issues
- `SetHostResultWithProgress` - Real-time progress tracking for installation results
- Automatic credential sanitization and timestamped output formatting

**Configuration Management (`orc_config.ps1`):**
- `Get-ConfigFromFile` - Load and validate JSON configuration
- `New-ConfigTemplate` - Interactive template generation
- Host inheritance resolution

**Authentication (`orc_flex_login.ps1`):**
- `Get-FlexAuthToken` - Obtain API authentication token
- Automatic token refresh and session management

**Installation State Tracking (`orc_tracking.ps1`):**
- `LoadCompletedHosts` - Load simple completed hosts list from processing.json
- `SaveCompletedHosts` - Save completed hosts list with timestamps
- `IsHostCompleted` - Check if host exists in completed hosts list
- `MarkHostCompleted` - Mark host as completed with current timestamp
